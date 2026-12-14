package tunnel

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/expand"
)

// --- Rekey test plumbing --------------------------------------------------
//
// rawwire_test.go's helpers speak the wire directly (raw handshake initiator,
// hand-crafted control frames), and the tap/frameSink pair below observes a
// Conn's sending and receiving streams at frame granularity WITHOUT a second
// reader racing the Conn's own reader: the tap wraps the net.Conn on one
// Conn's side and copies every byte its Conn writes (outgoing stream) or
// reads (incoming stream) into a sink once the handshake is done.

// pumpResult carries everything a drain loop read as user data, plus the
// terminal error (nil when the peer closed cleanly).
type pumpResult struct {
	buf []byte
	err error
}

// pumpReads drains c.Read into a buffer until EOF or error, mirroring what a
// real reader goroutine must do to keep the peer's writes flowing on the
// synchronous net.Pipe. Control frames are consumed inside Read and never
// surface here.
func pumpReads(c *Conn, ch chan<- pumpResult) {
	go func() {
		var buf bytes.Buffer
		_, err := io.Copy(&buf, c)
		ch <- pumpResult{buf: buf.Bytes(), err: err}
	}()
}

// echoServe runs a server side that reads frames (pumping control dispatch)
// and echoes every user payload back until the peer's EOF frame. The result
// carries everything the server READ as user data.
func echoServe(t *testing.T, c *Conn) chan pumpResult {
	t.Helper()
	done := make(chan pumpResult, 1)
	go func() {
		var got bytes.Buffer
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			got.Write(buf[:n])
			if err != nil {
				if !errors.Is(err, io.EOF) {
					t.Errorf("echo server read: %v", err)
				}
				done <- pumpResult{buf: got.Bytes()}
				return
			}
			if n > 0 {
				if _, werr := c.Write(buf[:n]); werr != nil {
					t.Errorf("echo server write: %v", werr)
					done <- pumpResult{buf: got.Bytes(), err: werr}
					return
				}
			}
		}
	}()
	return done
}

// tapReadWriter wraps a net.Conn, optionally copying bytes its owner Conn
// reads (incoming stream) and writes (outgoing stream) into frame sinks.
// Parsing is off until beginFrames is called (after the raw handshake), so
// unframed handshake bytes never reach the sinks. The mutex orders beginFrames
// against the Conn goroutines' first post-handshake Read/Write.
type tapReadWriter struct {
	nc      net.Conn
	mu      sync.Mutex
	parsing bool
	in      *frameSink // bytes the Conn reads (peer -> Conn)
	out     *frameSink // bytes the Conn writes (Conn -> peer)
}

func (t *tapReadWriter) Read(p []byte) (int, error) {
	n, err := t.nc.Read(p)
	t.mu.Lock()
	if t.parsing && t.in != nil && n > 0 {
		t.in.Feed(p[:n])
	}
	t.mu.Unlock()
	return n, err
}

func (t *tapReadWriter) Write(p []byte) (int, error) {
	n, err := t.nc.Write(p)
	t.mu.Lock()
	if t.parsing && t.out != nil && n > 0 {
		t.out.Feed(p[:n])
	}
	t.mu.Unlock()
	return n, err
}

func (t *tapReadWriter) beginFrames() {
	t.mu.Lock()
	t.parsing = true
	t.mu.Unlock()
}

func (t *tapReadWriter) Close() error { return t.nc.Close() }

// rawFrame is one parsed frame: the 9-byte header plus the declared body.
type rawFrame struct {
	hdr  [9]byte
	body []byte
}

func (f rawFrame) op() byte { return f.hdr[8] }

// frameSink reassembles raw bytes into frames and hands them to test
// goroutines in wire order.
type frameSink struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newFrameSink() *frameSink {
	s := &frameSink{}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *frameSink) Feed(p []byte) {
	s.mu.Lock()
	s.buf = append(s.buf, p...)
	s.cond.Broadcast()
	s.mu.Unlock()
}

// Next returns the next complete frame, waiting up to d. Post-handshake every
// byte the tap copies is framed, so parsing is strict.
func (s *frameSink) Next(d time.Duration) (rawFrame, error) {
	type result struct {
		f rawFrame
		e error
	}
	done := make(chan result, 1)
	go func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for {
			if s.closed {
				done <- result{e: io.EOF}
				return
			}
			if len(s.buf) >= 9 {
				var f rawFrame
				copy(f.hdr[:], s.buf[:9])
				n := binary.BigEndian.Uint64(f.hdr[:8])
				if want := 9 + int(n); len(s.buf) >= want {
					f.body = s.buf[9:want:want]
					s.buf = s.buf[want:]
					done <- result{f: f}
					return
				}
			}
			s.cond.Wait()
		}
	}()
	select {
	case r := <-done:
		return r.f, r.e
	case <-time.After(d):
		return rawFrame{}, errors.New("frame sink: timed out waiting for a frame")
	}
}

// rawHandshakeInitiator performs the client side of the v3 tunnel handshake
// against a real server Conn, using the aesgcm policy name and the seed's
// v3 handshake key. It exists so tests can place a raw pipe end where the
// initiator would be.
//
// It returns the session's epoch-0 DATA ROOT (see epoch0Root): because a v3
// handshake binds the data keys to the exchange's nonces, the seed is no
// longer what the session's frames are sealed under, and a raw initiator that
// keeps sending frames after the handshake must use this root.
func rawHandshakeInitiator(w io.ReadWriter, seed []byte) ([]byte, error) {
	key, err := expand.ExpandWithInfo(seed, []byte(handshakeInfoV3), macSize)
	if err != nil {
		return nil, err
	}
	name := "aesgcm"
	if _, err := w.Write([]byte{handshakeVersionV3}); err != nil {
		return nil, err
	}
	if _, err := w.Write(nameFieldBytes(name)); err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	if _, err := w.Write(nonce); err != nil {
		return nil, err
	}
	mac1 := hmacSHA256(key, macInput(name, nonce))
	if _, err := w.Write(mac1); err != nil {
		return nil, err
	}
	if hf, ok := w.(interface{ Flush() error }); ok {
		if err := hf.Flush(); err != nil {
			return nil, err
		}
	}
	var serverVersion [1]byte
	if _, err := io.ReadFull(w, serverVersion[:]); err != nil {
		return nil, err
	}
	var serverName [nameField]byte
	if _, err := io.ReadFull(w, serverName[:]); err != nil {
		return nil, err
	}
	serverNonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(w, serverNonce); err != nil {
		return nil, err
	}
	var mac2 [macSize]byte
	if _, err := io.ReadFull(w, mac2[:]); err != nil {
		return nil, err
	}
	serverNameS := string(bytes.TrimRight(serverName[:], "\x00"))
	if serverVersion[0] != handshakeVersionV3 || serverNameS != name ||
		isZeroNonce(serverNonce) || bytes.Equal(serverNonce, nonce) ||
		!hmac.Equal(mac2[:], hmacSHA256(key, mac2InputV3(mac1, serverNameS, serverNonce))) {
		return nil, errors.New("raw initiator: server fields invalid")
	}
	status := handshakeOK
	statusMAC := handshakeStatusMAC(key, status, name, serverNameS, mac1, mac2[:])
	if _, err := w.Write([]byte{status}); err != nil {
		return nil, err
	}
	if _, err := w.Write(statusMAC); err != nil {
		return nil, err
	}
	if hf, ok := w.(interface{ Flush() error }); ok {
		if err := hf.Flush(); err != nil {
			return nil, err
		}
	}
	var final [1]byte
	if _, err := io.ReadFull(w, final[:]); err != nil {
		return nil, err
	}
	var finalMAC [macSize]byte
	if _, err := io.ReadFull(w, finalMAC[:]); err != nil {
		return nil, err
	}
	if final[0] != handshakeOK {
		return nil, errors.New("raw initiator: server reported failure")
	}
	want := handshakeFinalMAC(key, final[0], status, statusMAC, mac1, mac2[:], name, serverNameS)
	if !hmac.Equal(finalMAC[:], want) {
		return nil, errors.New("raw initiator: final MAC mismatch")
	}
	ack := handshakeOK
	ackMAC := handshakeAckMAC(key, ack, finalMAC[:], statusMAC, mac1, mac2[:], name, serverNameS)
	if _, err := w.Write([]byte{ack}); err != nil {
		return nil, err
	}
	if _, err := w.Write(ackMAC); err != nil {
		return nil, err
	}
	if hf, ok := w.(interface{ Flush() error }); ok {
		if err := hf.Flush(); err != nil {
			return nil, err
		}
	}

	// The handshake succeeded under these nonces, so the session's data keys
	// are the nonce-bound ones: hand the caller the root they expand from.
	root, err := dataKeySeedV3(seed, nonce, serverNonce)
	if err != nil {
		return nil, err
	}
	return root, nil
}

// productionSeal seals one raw-frame body under the production header +
// implicit-sequence AAD (the Conn send path), so frames crafted for the
// server/peer's read side open like real wire traffic. Ciphers that ignore
// aad keep the raw Encrypt path.
func productionSealBody(cipher Cipher, hdr []byte, pt []byte) ([]byte, error) {
	return cipher.Encrypt(pt, seqAAD(hdr, 0))
}

// productionOpenBody opens a frame body under the production sequence-bound
// AAD. Ciphers that ignore aad keep the raw Decrypt path. It is what the
// Conn's recv side does at position 0 (the recv counter is reset with the
// key); every frame read in these tests is one the production send path
// produced, so it must be opened the same way.
func productionOpenBody(cipher Cipher, hdr []byte, body []byte) ([]byte, error) {
	return cipher.Decrypt(body, seqAAD(hdr, 0))
}

// openAt opens a captured frame under the frame's AUTHENTICATED key at the
// given implicit sequence position, without touching the live Conn under
// test. The Conn's reader goroutine consumes the same frames, so the
// test-side check must keep its own counter.
func openAt(c Cipher, hdr, body []byte, seq uint64) ([]byte, error) {
	pt, err := c.Decrypt(body, seqAAD(hdr, seq))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	return pt, nil
}

// newRecvClone builds an independent copy of the live recv cipher so the
// test can open a frame under the new key without racing the live reader
// goroutine that consumes the same stream. Sequence counters live in the
// Conn, so the clone carries no counters of its own.
func newRecvClone(c Cipher) Cipher { return c }

// sealRawAt seals pt under the given implicit sequence position. The fake
// peers seal frames at explicit positions because the production send path
// commits the Conn's sequence counter only after the write, and the fake
// initiator does not commit (it is the wire, not the Conn).
func sealRawAt(cipher Cipher, hdr, pt []byte, seq uint64) ([]byte, error) {
	return cipher.Encrypt(pt, seqAAD(hdr, seq))
}

// epoch0Root returns the root a live Conn's epoch-0 data keys actually expand
// from. A handshake-bound session derives it as HKDF-Extract(salt = handshake
// nonces, IKM = seed) (see dataKeySeedV3); an unbound session — "plain", or a
// custom cipher — expands from the raw seed, so this returns the seed.
// Raw-frame crafters and openers take a "seed" argument: for a bound session
// that argument must be this root, because after owner ruling 2026-12-06 the
// seed alone no longer determines a handshake session's key pair.
func epoch0Root(t *testing.T, c *Conn) []byte {
	t.Helper()
	seed := c.seedValue()
	cl, srv := c.v3Nonces.client, c.v3Nonces.server
	if cl == nil || srv == nil {
		return seed
	}
	root, err := dataKeySeedV3(seed, cl, srv)
	if err != nil {
		t.Fatalf("epoch0Root: %v", err)
	}
	return root
}

// craftRekeyInit seals a raw INIT (opRekey, subtype 0) at the given epoch
// under the initiator-role aesgcm cipher built from seed. It returns the
// framed bytes, the ephemeral decapsulation key the fake peer would hold, and
// the sealed plaintext (so a fake that continues the exchange can recover
// nonceI and the kem public key without re-parsing its own frame).
func craftRekeyInitAt(epoch uint32, seed []byte, seq uint64) ([]byte, *mlkem.DecapsulationKey1024, []byte, error) {
	return craftRekeyInitPos(epoch, seed, seq)
}

func craftRekeyInit(epoch uint32, seed []byte) ([]byte, *mlkem.DecapsulationKey1024, []byte, error) {
	return craftRekeyInitPos(epoch, seed, 0)
}

func craftRekeyInitPos(epoch uint32, seed []byte, seq uint64) ([]byte, *mlkem.DecapsulationKey1024, []byte, error) {
	p := NewPolicy()
	cipher, err := p.MakeFor("aesgcm", seed, true)
	if err != nil {
		return nil, nil, nil, err
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, nil, err
	}
	nonceI := make([]byte, rekeyNonceSize)
	if _, err := rand.Read(nonceI); err != nil {
		return nil, nil, nil, err
	}
	pt := make([]byte, 0, rekeyMsgInitSize)
	pt = append(pt, rekeySubInit)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], epoch)
	pt = append(pt, eb[:]...)
	pt = append(pt, dk.EncapsulationKey().Bytes()...)
	pt = append(pt, nonceI...)

	hdrLen := len(pt) + cipher.Overhead()
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(hdrLen))
	hdr[8] = opRekey
	ct, err := sealRawAt(cipher, hdr[:], pt, seq)
	if err != nil {
		return nil, nil, nil, err
	}
	return append(hdr[:], ct...), dk, pt, nil
}

// craftControlFrameRole seals an arbitrary payload under the aesgcm cipher of
// the chosen side (initiator or responder) with the given opcode, at the
// given implicit sequence position.
func craftControlFrameRole(op byte, payload, seed []byte, isClient bool, seq uint64) ([]byte, error) {
	p := NewPolicy()
	cipher, err := p.MakeFor("aesgcm", seed, isClient)
	if err != nil {
		return nil, err
	}
	hdrLen := len(payload) + cipher.Overhead()
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(hdrLen))
	hdr[8] = op
	ct, err := sealRawAt(cipher, hdr[:], payload, seq)
	if err != nil {
		return nil, err
	}
	return append(hdr[:], ct...), nil
}

// craftControlFrame seals an arbitrary payload under the initiator-role
// aesgcm cipher with the given opcode.
func craftControlFrame(op byte, payload, seed []byte) ([]byte, error) {
	return craftControlFrameRole(op, payload, seed, true, 0)
}

// craftControlFrameAt seals a raw frame at an explicit implicit sequence
// position (the frame follows other frames on the stream).
func craftControlFrameAt(op byte, payload, seed []byte, seq uint64) ([]byte, error) {
	return craftControlFrameRole(op, payload, seed, true, seq)
}

// craftControlFrameRoleAt seals a raw frame at an explicit implicit sequence
// position under the chosen side's cipher.
func craftControlFrameRoleAt(op byte, payload, seed []byte, isClient bool, seq uint64) ([]byte, error) {
	return craftControlFrameRole(op, payload, seed, isClient, seq)
}

// --- Rekey rotates keys mid-session --------------------------------

func TestRekeyRoundTrip(t *testing.T) {
	for _, policy := range []string{"aesgcm", "otp", "plain"} {
		t.Run(policy, func(t *testing.T) {
			c1, c2 := newPair(t, policy)
			handshake(t, c1, c2)

			// Traffic on the original key. net.Pipe is synchronous: the
			// Write must run beside the server's read.
			werr := make(chan error, 1)
			go func() {
				_, err := c1.Write([]byte("before"))
				werr <- err
			}()
			buf := make([]byte, 6)
			if _, err := io.ReadFull(c2, buf); err != nil {
				t.Fatalf("server read pre-rekey: %v", err)
			}
			if string(buf) != "before" {
				t.Fatalf("server read %q, want before", buf)
			}
			if err := <-werr; err != nil {
				t.Fatalf("write before rekey: %v", err)
			}

			// Rekey delivers REPLY through the reader goroutine's dispatch,
			// so the initiator's side must be reading during the exchange.
			pumpReads(c1, make(chan pumpResult, 1))
			// The server must also read during the exchange: it dispatches
			// INIT inline, and the "after" frame below queues behind
			// Rekey's send-slot window, so its delivery needs a live reader
			// on c2 while the test goroutine waits for Rekey to return.
			afterRead := make(chan pumpResult, 1)
			pumpReads(c2, afterRead)
			rekeyDone := make(chan error, 1)
			go func() { rekeyDone <- c1.Rekey(context.Background()) }()
			// "after" queues behind Rekey's send-slot window, so it seals
			// strictly after CONFIRM: the first new-key frame.
			afterWrite := make(chan error, 1)
			go func() {
				_, err := c1.Write([]byte("after"))
				afterWrite <- err
			}()
			select {
			case err := <-rekeyDone:
				if err != nil {
					t.Fatalf("Rekey: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Rekey hung")
			}
			// Join the writer before our own CloseWrite. The frame was still
			// queued behind Rekey's send window (the ordering this test
			// pins), but under load the goroutine can be scheduled so late
			// that CloseWrite reaches the send slot first, and the write then
			// legitimately fails as "write after EOF": a sequencing race in
			// the test, never a session behavior.
			select {
			case err := <-afterWrite:
				if err != nil {
					t.Fatalf("write after rekey: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("post-rekey write never completed")
			}
			if c1.KeyEpoch() != 1 {
				t.Fatalf("client epoch = %d, want 1", c1.KeyEpoch())
			}

			// The server's reader consumed INIT and CONFIRM inline (control
			// dispatch); its pump buffer must hold exactly the post-rekey
			// user frame. The pump delivers only at stream end, so close
			// the client's write side to flush it.
			if err := c1.CloseWrite(); err != nil {
				t.Fatalf("client CloseWrite: %v", err)
			}
			var res pumpResult
			select {
			case res = <-afterRead:
			case <-time.After(5 * time.Second):
				t.Fatal("server pump never delivered the post-rekey frame")
			}
			if res.err != nil {
				t.Fatalf("server read post-rekey: %v", res.err)
			}
			if string(res.buf) != "after" {
				t.Fatalf("server read %q, want after", res.buf)
			}
			for i := 0; i < 500 && c2.KeyEpoch() != 1; i++ {
				time.Sleep(10 * time.Millisecond)
			}
			if c2.KeyEpoch() != 1 {
				t.Fatalf("server epoch = %d, want 1 (CONFIRM not adopted)", c2.KeyEpoch())
			}
		})
	}
}

func TestRekeyUnderTraffic(t *testing.T) {
	for _, policy := range []string{"aesgcm", "otp"} {
		t.Run(policy, func(t *testing.T) {
			c1, c2 := newPair(t, policy)
			handshake(t, c1, c2)
			echo := echoServe(t, c2)

			var want []byte
			var wantMu sync.Mutex
			writeDone := make(chan struct{})
			go func() {
				defer close(writeDone)
				for i := 0; i < 100; i++ {
					b := []byte{byte('A' + i%26), byte(i), byte(i >> 8), 'x'}
					wantMu.Lock()
					want = append(want, b...)
					wantMu.Unlock()
					if _, err := c1.Write(b); err != nil {
						t.Errorf("client write %d: %v", i, err)
						return
					}
				}
			}()

			// Client reader runs the whole time: control dispatch must never
			// surface to user reads, and echoes must keep flowing so the
			// server (blocked writing an echo) never wedges the exchange.
			clientOut := make(chan pumpResult, 1)
			pumpReads(c1, clientOut)

			for i := 0; i < 3; i++ {
				if err := c1.Rekey(context.Background()); err != nil {
					t.Fatalf("Rekey %d under traffic: %v", i+1, err)
				}
			}
			<-writeDone
			// CloseWrite queues an EOF frame behind every data frame; it
			// returns once the echo server has READ it, which means every
			// echo has already been written (the server echoes
			// synchronously in its read loop) and consumed by our pump.
			if err := c1.CloseWrite(); err != nil {
				t.Fatalf("client CloseWrite: %v", err)
			}
			res := <-echo
			if err := c2.Close(); err != nil {
				t.Errorf("server close: %v", err)
			}
			// With the transport gone the client pump ends; whatever it
			// collected must be byte-exact.
			cres := <-clientOut
			if cres.err != nil &&
				!errors.Is(cres.err, io.ErrClosedPipe) &&
				!errors.Is(cres.err, ErrTransportClosed) {
				t.Fatalf("client read: %v", cres.err)
			}

			if c1.KeyEpoch() != 3 {
				t.Fatalf("client epoch = %d, want 3", c1.KeyEpoch())
			}
			if c2.KeyEpoch() != 3 {
				t.Fatalf("server epoch = %d, want 3", c2.KeyEpoch())
			}
			if !bytes.Equal(res.buf, want) {
				t.Fatalf("server received stream corrupted: got %d bytes, want %d", len(res.buf), len(want))
			}
			if !bytes.Equal(cres.buf, want) {
				t.Fatalf("client echo stream corrupted: got %d bytes, want %d", len(cres.buf), len(want))
			}
		})
	}
}

// --- Switch discipline and byte-exactness ----------------------------

func TestRekeySequence(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	p := NewPolicy()
	cipherL, err := p.MakeFor("aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := NewConn(l, cipherL, true)
	if err != nil {
		t.Fatal(err)
	}
	c1.SetSeed(seed)

	// Server side wrapped in a tap: csSink sees c1's sending stream,
	// scSink sees c2's sending stream.
	tapA := &tapReadWriter{nc: r}
	cipherR, err := p.MakeFor("aesgcm", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := NewConn(tapA, cipherR, false)
	if err != nil {
		t.Fatal(err)
	}
	c2.SetSeed(seed)

	handshake(t, c1, c2)
	// The v3 handshake swapped both ends to keys bound to its nonces, so the
	// test's own openers must expand the same root the Conns switched to — the
	// seed alone no longer determines the session's key pair.
	if cipherR, err = p.MakeFor("aesgcm", epoch0Root(t, c2), false); err != nil {
		t.Fatal(err)
	}
	if cipherL, err = p.MakeFor("aesgcm", epoch0Root(t, c1), true); err != nil {
		t.Fatal(err)
	}
	csSink, scSink := newFrameSink(), newFrameSink()
	tapA.in, tapA.out = csSink, scSink
	tapA.beginFrames()

	// Both ends need live readers: c1's pump dispatches REPLY for its own
	// Rekey, c2's pump dispatches INIT (writing REPLY) and CONFIRM.
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	// Old-key data frame first.
	if _, err := c1.Write([]byte("DT1")); err != nil {
		t.Fatal(err)
	}
	f, err := csSink.Next(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if f.op() != opData {
		t.Fatalf("first frame op = 0x%02x, want opData", f.op())
	}
	if pt, err := openAt(cipherR, f.hdr[:], f.body, 0); err != nil || string(pt) != "DT1" {
		t.Fatalf("DT1 frame: pt=%q err=%v", pt, err)
	}

	rekeyErr := make(chan error, 1)
	go func() { rekeyErr <- c1.Rekey(context.Background()) }()

	// INIT must arrive on c2's INCOMING stream sealed under the OLD key.
	f, err = csSink.Next(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if f.op() != opRekey {
		t.Fatalf("second frame op = 0x%02x, want opRekey (INIT)", f.op())
	}
	initPT, err := openAt(cipherR, f.hdr[:], f.body, 1)
	if err != nil {
		t.Fatalf("INIT did not open under the old key: %v", err)
	}
	if len(initPT) != rekeyMsgInitSize || initPT[0] != rekeySubInit {
		t.Fatalf("INIT payload malformed: len=%d sub=%d", len(initPT), initPT[0])
	}

	// REPLY is c2's FIRST outgoing frame, sealed BEFORE the send switch
	// (handleRekeyInit writes REPLY, then adopts sendNew): it bridges the key
	// change and must open under the epoch-0 key its receiver still holds —
	// the client's recv key (s2c stream) — carrying subtype REPLY with the
	// pre-switch epoch.
	f, err = scSink.Next(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if f.op() != opRekey {
		t.Fatalf("server first frame op = 0x%02x, want opRekey (REPLY)", f.op())
	}
	replyPT, err := openAt(cipherL, f.hdr[:], f.body, 0)
	if err != nil {
		t.Fatalf("REPLY did not open under the old peer recv key (bridging): %v", err)
	}
	if len(replyPT) != rekeyMsgReplySize || replyPT[0] != rekeySubReply {
		t.Fatalf("REPLY payload malformed: len=%d sub=%d", len(replyPT), replyPT[0])
	}
	if binary.BigEndian.Uint32(replyPT[1:5]) != 0 {
		t.Fatalf("REPLY epoch = %d, want 0", binary.BigEndian.Uint32(replyPT[1:5]))
	}

	// CONFIRM arrives on the incoming stream as c1's LAST old-key frame
	// (k+1 position: bridging frame), right after INIT, before DT2.
	f, err = csSink.Next(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if f.op() != opRekey {
		t.Fatalf("third frame op = 0x%02x, want opRekey (CONFIRM)", f.op())
	}
	confPT, err := openAt(cipherR, f.hdr[:], f.body, 2)
	if err != nil {
		t.Fatalf("CONFIRM did not open under the old key: %v", err)
	}
	if len(confPT) != rekeyMsgConfirmSize || confPT[0] != rekeySubConfirm {
		t.Fatalf("CONFIRM payload malformed: len=%d sub=%d", len(confPT), confPT[0])
	}
	if err := <-rekeyErr; err != nil {
		t.Fatalf("Rekey: %v", err)
	}

	// DT2 is the first frame on the NEW c2s key: old key must fail, new key
	// must succeed once the server reader adopted CONFIRM.
	if _, err := c1.Write([]byte("DT2")); err != nil {
		t.Fatal(err)
	}
	f, err = csSink.Next(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if f.op() != opData {
		t.Fatalf("fourth frame op = 0x%02x, want opData", f.op())
	}
	if _, err := openAt(cipherR, f.hdr[:], f.body, 3); err == nil {
		t.Fatal("DT2 opened under the old recv key: c2s switch point wrong")
	}
	for i := 0; i < 50 && c2.KeyEpoch() != 1; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if c2.KeyEpoch() != 1 {
		t.Fatal("server never adopted CONFIRM")
	}
	// Re-derive the new key by decrypting DT2 with c2's live recvCipher: the
	// reader goroutine installed it at CONFIRM dispatch, and the KeyEpoch
	// spin above synchronized with that install (happens-before via epoch).
	newRecv := newRecvClone(c2.recvCipher)
	pt2, err := openAt(newRecv, f.hdr[:], f.body, 0)
	if err != nil {
		t.Fatalf("DT2 did not open under c2's new recv key: %v", err)
	}
	if string(pt2) != "DT2" {
		t.Fatalf("DT2 plaintext %q, want DT2", pt2)
	}
}

// TestRekeyRepeated pins the switch discipline: a byte-exact session survives
// three back-to-back rekeys with traffic between them, under both stateful
// (otp: both keystreams switch atomically) and AEAD policies.
func TestRekeyRepeatedOTP(t *testing.T)    { repeatedRekeyByteExact(t, "otp") }
func TestRekeyRepeatedAESGCM(t *testing.T) { repeatedRekeyByteExact(t, "aesgcm") }

func repeatedRekeyByteExact(t *testing.T, policy string) {
	t.Helper()
	c1, c2 := newPair(t, policy)
	handshake(t, c1, c2)
	echo := echoServe(t, c2)
	clientOut := make(chan pumpResult, 1)
	pumpReads(c1, clientOut)

	payload := make([]byte, 5000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	want := append([]byte(nil), payload...)

	// Interleave: data, rekey, data, rekey, data, rekey, data. Writes
	// serialize with Rekey on the client's send slot, so the wire order is
	// exactly this order; echoes flow through the pumps in stream order.
	for i := 0; i < 4; i++ {
		chunk := payload[i*1250 : (i+1)*1250]
		if _, err := c1.Write(chunk); err != nil {
			t.Fatalf("write chunk %d: %v", i, err)
		}
		if i < 3 {
			if err := c1.Rekey(context.Background()); err != nil {
				t.Fatalf("Rekey %d: %v", i+1, err)
			}
		}
	}
	// CloseWrite queues EOF behind the last chunk; it returns once the echo
	// server has READ it, so every echo is already written.
	if err := c1.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}
	res := <-echo
	if err := c2.Close(); err != nil {
		t.Errorf("server close: %v", err)
	}
	cres := <-clientOut
	if cres.err != nil &&
		!errors.Is(cres.err, io.ErrClosedPipe) &&
		!errors.Is(cres.err, ErrTransportClosed) {
		t.Fatalf("client read: %v", cres.err)
	}

	if !bytes.Equal(res.buf, want) {
		t.Fatalf("%s byte-exact across 3 rekeys failed: server got %d want %d bytes",
			policy, len(res.buf), len(want))
	}
	if !bytes.Equal(cres.buf, want) {
		t.Fatalf("%s byte-exact across 3 rekeys failed: client got %d want %d bytes",
			policy, len(cres.buf), len(want))
	}
	if c1.KeyEpoch() != 3 || c2.KeyEpoch() != 3 {
		t.Fatalf("epochs = %d/%d, want 3/3", c1.KeyEpoch(), c2.KeyEpoch())
	}
}

// --- Epoch and ordering enforcement -----------------------------------

func TestRekeyStaleEpoch(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	for _, ep := range []uint32{1, 99} {
		c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
		raw, _, _, err := craftRekeyInit(ep, epoch0Root(t, c2))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(raw); err != nil {
			t.Fatal(err)
		}
		res := <-frames
		if !fatalEnded(res.err) {
			t.Fatalf("INIT epoch %d: server err = %v, want fatal ErrProtocol", ep, res.err)
		}
		if c2.KeyEpoch() != 0 {
			t.Fatalf("epoch moved on rejected INIT: %d", c2.KeyEpoch())
		}
		cleanup()
	}
}

func TestRekeyDuplicateInit(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()

	root := epoch0Root(t, c2)
	raw1, _, _, err := craftRekeyInit(0, root)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _, _, err := craftRekeyInitAt(0, root, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw1); err != nil {
		t.Fatal(err)
	}
	// Drain the server's REPLY (written on INIT dispatch) so its writer is
	// free, then send the duplicate. The sealed REPLY is
	// 9 + (rekeyMsgReplySize + aesgcm overhead) = 9 + 1637 + 28 bytes.
	go func() { _, _ = io.ReadFull(w, make([]byte, 9+rekeyMsgReplySize+28)) }()
	if _, err := w.Write(raw2); err != nil {
		t.Fatal(err)
	}
	res := <-frames
	if !fatalEnded(res.err) {
		t.Fatalf("duplicate INIT: server err = %v, want fatal ErrProtocol", res.err)
	}
	if c2.KeyEpoch() != 0 {
		t.Fatalf("epoch moved on duplicate INIT: %d", c2.KeyEpoch())
	}
}

// --- Proofs and binder fail closed ------------------------------------

func TestRekeyBadProof(t *testing.T) {
	// Tampered kemCT: flip one byte of the REPLY's ciphertext field after the
	// fake peer encapsulated; the initiator's proofR check (which covers
	// kemCT) must fail closed. The real Conn plays the exchange's initiator
	// (it calls Rekey); the raw pipe end is the tunnel-handshake initiator
	// and answers the exchange, so the real Conn is the handshake server.
	seed := []byte("tunnel-suite-seed")
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	p := NewPolicy()
	c1, err := NewConnWithPolicy(l, p, "aesgcm", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		root, err := rawHandshakeInitiator(r, seed)
		if err != nil {
			return
		}
		_ = serveFakeInitiator(r, root, fakeOpts{corruptReplyCT: true})
	}()
	if err := c1.Handshake(); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	clientPump := make(chan pumpResult, 1)
	pumpReads(c1, clientPump)

	errc := make(chan error, 1)
	go func() { errc <- c1.Rekey(context.Background()) }()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("Rekey succeeded despite tampered kemCT")
		}
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("Rekey err = %v, want wrapped ErrProtocol", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Rekey did not fail closed")
	}
	// Session death is sticky: later Reads report the fatal error.
	if _, err := c1.Read(make([]byte, 1)); !errors.Is(err, ErrProtocol) {
		t.Fatalf("Read after failed rekey = %v, want ErrProtocol", err)
	}
}

// TestRekeyWrongProofI drives the REAL responder's CONFIRM verification: a
// fake rekey initiator completes INIT/REPLY against a real Conn, then sends a
// CONFIRM whose proofI is wrong. handleRekeyConfirm's proof comparison must
// fail closed — sticky ErrProtocol, epoch unchanged, transport closed. The
// assertions observe the production Conn only; deleting the hmac.Equal check
// in handleRekeyConfirm makes this test fail (mutation-pinned).
func TestRekeyWrongProofI(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()

	fakeDone := make(chan error, 1)
	root := epoch0Root(t, c2)
	go func() { fakeDone <- driveFakeRekeyInitiator(w, root, true) }()

	select {
	case res := <-frames:
		if !errors.Is(res.err, ErrProtocol) {
			t.Fatalf("responder session end = %v, want sticky ErrProtocol", res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("responder did not fail closed on a wrong proofI")
	}
	if ep := c2.KeyEpoch(); ep != 0 {
		t.Fatalf("epoch = %d after a rejected CONFIRM, want 0 (nothing published)", ep)
	}
	if !c2.isClosed() {
		t.Fatal("transport still open after a rejected CONFIRM proof")
	}
	select {
	case err := <-fakeDone:
		if err != nil {
			t.Fatalf("fake rekey initiator: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fake rekey initiator did not observe the transport close")
	}
}

// driveFakeRekeyInitiator plays the rekey INITIATOR half of the exchange over
// rw against a real, handshaken server Conn (the tunnel-handshake server, so
// the real code path under test is the responder's: handleRekeyInit dispatch,
// REPLY writer, handleRekeyConfirm). It sends a well-formed INIT at epoch 0,
// opens the real REPLY and verifies proofR itself (so any failure it returns
// names the fake, not production), then writes CONFIRM — flipping one proofI
// byte when flipProofI — and finally reports how the transport ended: a nil
// return means the real Conn closed it, which is the fail-closed outcome.
func driveFakeRekeyInitiator(rw net.Conn, dataRoot []byte, flipProofI bool) error {
	p := NewPolicy()
	// The fake plays the client role on the wire, so the client-role cipher
	// seals its frames on the c2s stream and opens the server's replies on
	// the s2c stream. dataRoot is the session's epoch-0 data root (epoch0Root),
	// which for a v3 session is the handshake-bound root, not the seed.
	cipher, err := p.MakeFor("aesgcm", dataRoot, true)
	if err != nil {
		return err
	}
	initFrame, dk, initPT, err := craftRekeyInit(0, dataRoot)
	if err != nil {
		return err
	}
	nonceI := append([]byte(nil), initPT[1+4+kem1024KeySize:rekeyMsgInitSize]...)
	kemPub := dk.EncapsulationKey().Bytes()
	if _, err := rw.Write(initFrame); err != nil {
		return err
	}

	// Read REPLY.
	var hdr [9]byte
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return err
	}
	body := make([]byte, int(binary.BigEndian.Uint64(hdr[:8])))
	if _, err := io.ReadFull(rw, body); err != nil {
		return err
	}
	replyPT, err := productionOpenBody(cipher, hdr[:], body)
	if err != nil {
		return err
	}
	if len(replyPT) != rekeyMsgReplySize || replyPT[0] != rekeySubReply {
		return errors.New("fake initiator: REPLY malformed")
	}
	if ep := binary.BigEndian.Uint32(replyPT[1:5]); ep != 0 {
		return fmt.Errorf("fake initiator: REPLY epoch %d, want 0", ep)
	}
	kemCT := append([]byte(nil), replyPT[5:5+kem1024CiphertextSize]...)
	nonceR := append([]byte(nil), replyPT[5+kem1024CiphertextSize:5+kem1024CiphertextSize+rekeyNonceSize]...)
	proofR := replyPT[rekeyMsgReplySize-rekeyProofSize:]

	shared, err := dk.Decapsulate(kemCT)
	if err != nil {
		return err
	}
	var binder [rekeyBinderSize]byte // both ends default: unset binder
	newSeed, err := deriveRekeySeed(rekeySuiteIDMLKEM, shared, nil, nil, nonceI, nonceR, 1, binder)
	if err != nil {
		return err
	}
	proofKey, err := rekeyProofKey(newSeed)
	if err != nil {
		return err
	}
	if want := rekeyProof(proofKey, rekeyRoleResponder, 1, nonceI, nonceR, kemPub, kemCT, nil, nil); !hmac.Equal(want, proofR) {
		return errors.New("fake initiator: REPLY proof mismatch (fake-side derivation drift)")
	}

	// Send CONFIRM, optionally with a corrupted proofI.
	proofI := rekeyProof(proofKey, rekeyRoleInitiator, 1, nonceI, nonceR, kemPub, kemCT, nil, nil)
	if flipProofI {
		proofI = append([]byte(nil), proofI...)
		proofI[len(proofI)-1] ^= 0x01
	}
	confirm := make([]byte, 0, rekeyMsgConfirmSize)
	confirm = append(confirm, rekeySubConfirm)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], 1)
	confirm = append(confirm, eb[:]...)
	confirm = append(confirm, proofI...)
	chdrLen := len(confirm) + cipher.Overhead()
	var chdr [9]byte
	binary.BigEndian.PutUint64(chdr[:8], uint64(chdrLen))
	chdr[8] = opRekey
	ct, err := sealRawAt(cipher, chdr[:], confirm, 1)
	if err != nil {
		return err
	}
	if _, err := rw.Write(append(chdr[:], ct...)); err != nil {
		return err
	}
	// The exchange's fate belongs to the real Conn: drain until the transport
	// ends. The fail-closed kill closes it (peer close reads as EOF here).
	_, err = io.Copy(io.Discard, rw)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func TestRekeyBinderMismatch(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	if err := c1.SetRekeyBinder(bytes.Repeat([]byte{0x11}, rekeyBinderSize)); err != nil {
		t.Fatal(err)
	}
	if err := c2.SetRekeyBinder(bytes.Repeat([]byte{0x22}, rekeyBinderSize)); err != nil {
		t.Fatal(err)
	}
	clientPump := make(chan pumpResult, 1)
	pumpReads(c1, clientPump)
	serverPump := make(chan pumpResult, 1)
	pumpReads(c2, serverPump)

	err := c1.Rekey(context.Background())
	if err == nil {
		t.Fatal("Rekey succeeded with mismatched binders")
	}
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("Rekey err = %v, want ErrProtocol (proof check failed closed)", err)
	}
	// The initiator's fail-closed death takes the transport with it; the
	// server observes the dead session, never a corrupted stream. net.Pipe
	// presents a peer Close as a clean stream end, so the pump ends with a
	// nil error (io.EOF absorbed by io.Copy) or a closed-pipe error
	// depending on scheduling; what must not happen is corruption or a hang.
	res := <-serverPump
	if res.err != nil && !fatalEnded(res.err) {
		t.Fatalf("server err = %v, want clean EOF or fatal session death", res.err)
	}
	if c1.KeyEpoch() != 0 || c2.KeyEpoch() != 0 {
		t.Fatalf("epochs advanced on a failed rekey: %d/%d", c1.KeyEpoch(), c2.KeyEpoch())
	}
}

// --- message sizes pinned -----------------------------------------------------

func TestRekeyMessageSizes(t *testing.T) {
	if rekeyMsgInitSize != 1605 {
		t.Fatalf("INIT size = %d, want 1605", rekeyMsgInitSize)
	}
	if rekeyMsgReplySize != 1637 {
		t.Fatalf("REPLY size = %d, want 1637", rekeyMsgReplySize)
	}
	if rekeyMsgConfirmSize != 37 {
		t.Fatalf("CONFIRM size = %d, want 37", rekeyMsgConfirmSize)
	}
	// The contract §5 rekey size table, asserted per suite as literals.
	// Mutation demonstrated red: changing any literal, or making the
	// per-suite helpers return the suite 0x01 width for every suite,
	// reddens this test.
	if got := rekeyInitPayloadSize(rekeySuiteIDMLKEM); got != 1605 {
		t.Fatalf("suite 0x01 INIT = %d, want 1605", got)
	}
	if got := rekeyReplyPayloadSize(rekeySuiteIDMLKEM); got != 1637 {
		t.Fatalf("suite 0x01 REPLY = %d, want 1637", got)
	}
	if got := rekeyInitPayloadSize(rekeySuiteIDHybrid); got != 1637 {
		t.Fatalf("suite 0x02 INIT = %d, want 1637", got)
	}
	if got := rekeyReplyPayloadSize(rekeySuiteIDHybrid); got != 1669 {
		t.Fatalf("suite 0x02 REPLY = %d, want 1669", got)
	}
}

// --- lifecycle accessors --------------------------------------------------------

func TestRekeyAccessors(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	if !c1.LastKeyChange().IsZero() {
		t.Fatal("LastKeyChange should be zero before any rekey")
	}
	if !c1.LastActivity().IsZero() {
		t.Fatal("LastActivity should be zero before any frame")
	}
	if c1.KeyEpoch() != 0 || c1.FramesSinceKey() != 0 {
		t.Fatal("counters should start at zero")
	}

	handshake(t, c1, c2)
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c1.KeyEpoch() != 1 {
		t.Fatalf("epoch = %d, want 1", c1.KeyEpoch())
	}
	if c1.LastKeyChange().IsZero() {
		t.Fatal("LastKeyChange should be set after rekey")
	}
	if c1.LastActivity().IsZero() {
		t.Fatal("LastActivity should be set after receiving the REPLY")
	}
	// FramesSinceKey counts frames sealed and opened within the current key
	// window. The window resets at each completed key switch, and the three
	// rekey exchange frames are all sealed or opened BEFORE the switch (they
	// ride the old keys), so the counter reads zero immediately after Rekey
	// returns and then counts subsequent user traffic until the next switch.
	if n := c1.FramesSinceKey(); n != 0 {
		t.Fatalf("FramesSinceKey right after rekey = %d, want 0 (exchange frames belong to the old window)", n)
	}
	if _, err := c1.Write([]byte("m1")); err != nil {
		t.Fatal(err)
	}
	if n1 := c1.FramesSinceKey(); n1 != 1 {
		t.Fatalf("FramesSinceKey after one user frame = %d, want 1", n1)
	}
	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n2 := c1.FramesSinceKey(); n2 != 0 {
		t.Fatalf("FramesSinceKey after second rekey = %d, want 0 (window reset)", n2)
	}
	if c1.KeyEpoch() != 2 {
		t.Fatalf("epoch = %d, want 2", c1.KeyEpoch())
	}
}

// --- gating ---------------------------------------------------------------------

func TestRekeyBeforeHandshakeFails(t *testing.T) {
	c1, _ := newPair(t, "aesgcm")
	if err := c1.Rekey(context.Background()); err == nil {
		t.Fatal("Rekey before handshake should fail")
	}
}

func TestRekeyBinderGating(t *testing.T) {
	c1, _ := newPair(t, "aesgcm")
	if err := c1.SetRekeyBinder(make([]byte, 31)); err == nil {
		t.Fatal("31-byte binder accepted")
	}
	if err := c1.SetRekeyBinder(make([]byte, rekeyBinderSize)); err != nil {
		t.Fatalf("32-byte binder rejected: %v", err)
	}
	if err := c1.SetRekeyBinder(make([]byte, rekeyBinderSize)); err == nil {
		t.Fatal("second binder set accepted")
	}

	// After user traffic starts, the binder is locked out.
	c3, c4 := newPair(t, "aesgcm")
	handshake(t, c3, c4)
	pumpReads(c4, make(chan pumpResult, 1)) // drain the server side
	if _, err := c3.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := c3.SetRekeyBinder(make([]byte, rekeyBinderSize)); err == nil {
		t.Fatal("binder set after user traffic accepted")
	}
}

// --- responder-initiated rekey (the ask path drives exactly this) ---------------

func TestServerInitiatedRekey(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	pumpReads(c2, make(chan pumpResult, 1)) // server reader dispatches REPLY
	clientPump := make(chan pumpResult, 1)
	pumpReads(c1, clientPump) // client reader dispatches INIT+CONFIRM roles

	rekeyErr := make(chan error, 1)
	go func() { rekeyErr <- c2.Rekey(context.Background()) }()
	select {
	case err := <-rekeyErr:
		if err != nil {
			t.Fatalf("server-initiated Rekey: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server Rekey hung")
	}
	// CONFIRM rides the client's send path; the pumped reader adopts it.
	for i := 0; i < 50 && c1.KeyEpoch() != 1; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if c1.KeyEpoch() != 1 || c2.KeyEpoch() != 1 {
		t.Fatalf("epochs = %d/%d, want 1/1", c1.KeyEpoch(), c2.KeyEpoch())
	}
}

// --- fake-initiator plumbing ------------------------------------------------------

// rawPeerWait bounds the waits in the raw-peer plumbing (a handshake against
// a raw pipe end, and a server pump that must observe its session end). The
// work on the other side of these waits is FIXED — a fixed seed, a fixed
// policy, a handful of synchronous net.Pipe exchanges — so no fuzz input can
// change how long it takes; only the machine can. Under `go test -fuzz` the
// engine drives GOMAXPROCS coverage-instrumented workers, and on a box that is
// also running the race suites a goroutine parked mid-handshake can simply be
// waiting for a core. The previous 5s budget turned that scheduling wait into
// the FuzzControlFrame flake: the deadline fired for whichever input happened
// to be in flight, so the failing corpus entry differed on every run while
// every saved input passed in isolation. The bound stays as a deadlock
// detector (with a stack dump, above), not as a liveness contract; the test
// binary's own -timeout is still the real hang bound.
const rawPeerWait = 60 * time.Second

// serverFacingFakeInitiator handshakes a real aesgcm SERVER Conn against a raw
// pipe end acting as the initiator. It returns the server, a channel that
// delivers the pump result when the server dies, a writer for raw frames in
// the initiator->server direction, and a cleanup func.
func serverFacingFakeInitiator(t *testing.T, seed []byte) (*Conn, chan pumpResult, net.Conn, func()) {
	t.Helper()
	l, r := net.Pipe()
	p := NewPolicy()
	c2, err := NewConnWithPolicy(r, p, "aesgcm", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	hs := make(chan error, 1)
	go func() {
		_, err := rawHandshakeInitiator(l, seed)
		hs <- err
	}()
	// The server handshake is awaited too: every caller of this helper goes on
	// to craft frames under the session's epoch-0 keys, and a v3 session only
	// binds those keys once its own side of the handshake has returned. Reading
	// the recorded nonces (epoch0Root) before that would race the swap.
	c2hs := make(chan error, 1)
	go func() { c2hs <- c2.Handshake() }()
	hsStart := time.Now()
	select {
	case err := <-hs:
		if err != nil {
			t.Fatalf("raw handshake initiator: %v", err)
		}
	case <-time.After(rawPeerWait):
		// A raw handshake is fixed work (fixed seed and policy, eight
		// synchronous pipe exchanges), so only the box can make it slow —
		// see rawPeerWait. Dump the stacks: the stall names itself instead of
		// blaming whichever fuzz input happened to be in flight.
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		t.Fatalf("raw handshake made no progress in %s (elapsed %s)\n%s",
			rawPeerWait, time.Since(hsStart), buf[:n])
	}
	if err := <-c2hs; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	frames := make(chan pumpResult, 1)
	go func() {
		buf := make([]byte, 4096)
		var got bytes.Buffer
		for {
			n, err := c2.Read(buf)
			got.Write(buf[:n])
			if err != nil {
				// A transport death can surface as the pipe error first; the
				// sticky fatal is the durable observation, so re-Read once
				// the transport is known dead.
				if !errors.Is(err, ErrProtocol) {
					if _, rerr := c2.Read(buf); rerr != nil {
						err = rerr
					}
				}
				frames <- pumpResult{buf: got.Bytes(), err: err}
				return
			}
		}
	}()
	return c2, frames, l, func() { _ = l.Close() }
}

// fatalEnded reports whether a pump ended in a protocol-fatal session death:
// the sticky ErrProtocol, or the raw pipe teardown that races with it (the
// pump goroutine re-reads to surface the sticky error, so ErrProtocol is the
// expected case; the pipe errors are accepted for the scheduling race).
func fatalEnded(err error) bool {
	return errors.Is(err, ErrProtocol) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, ErrTruncated) ||
		errors.Is(err, ErrTransportClosed)
}

// fakeOpts tunes serveFakeInitiator's corruptions.
type fakeOpts struct {
	corruptReplyCT bool // flip one kemCT byte before writing REPLY
	setReplyEpoch  bool // write the REPLY with the explicit epoch (default: the INIT epoch)
	replyEpoch     uint32
	duplicateReply bool    // write the REPLY frame twice, back-to-back
	derivedSeed    []byte  // if set, use this seed instead of the handshake seed for the INIT read and REPLY seal
	captureNewSeed *[]byte // if set, write the rekey-derived new seed here
	// holdConfirm, when non-nil, makes the fake pause before reading the
	// initiator's CONFIRM frame until the channel is closed. On a synchronous
	// net.Pipe this parks the initiator's Rekey goroutine in the CONFIRM write
	// (it holds no publication lock there), widening the reply-set-but-not-yet-
	// committed window so a killer can deterministically land inside it.
	holdConfirm chan struct{}
}

// serveFakeInitiator runs the initiator side of a rekey exchange against a
// real server Conn on rw (already handshaken): it reads INIT, encapsulates,
// writes REPLY, then reads and verifies CONFIRM. Corruption options inject
// the proof and binder failures. It returns the terminal error (nil on success).
//
// dataRoot is the session's epoch-0 data root (rawHandshakeInitiator returns
// it): the frames it opens and seals ride the handshake-bound keys, not the
// seed, for a v3 session.
func serveFakeInitiator(rw net.Conn, dataRoot []byte, opts fakeOpts) error {
	p := NewPolicy()
	// The real Conn here is the exchange initiator but the SERVER half of the
	// session, so its INIT and CONFIRM arrive on the s2c stream and its REPLY
	// is expected on the c2s stream: the client-role cipher seals REPLY with
	// the c2s key and opens the server's frames with the s2c key.
	useSeed := dataRoot
	if opts.derivedSeed != nil {
		useSeed = opts.derivedSeed
	}
	cliCipher, err := p.MakeFor("aesgcm", useSeed, true)
	if err != nil {
		return err
	}
	// Read INIT (header + body).
	hdr := make([]byte, 9)
	if _, err := io.ReadFull(rw, hdr); err != nil {
		return err
	}
	n := binary.BigEndian.Uint64(hdr[:8])
	body := make([]byte, int(n))
	if _, err := io.ReadFull(rw, body); err != nil {
		return err
	}
	initPT, err := productionOpenBody(cliCipher, hdr, body)
	if err != nil {
		return err
	}
	if len(initPT) != rekeyMsgInitSize || initPT[0] != rekeySubInit {
		return errors.New("fake initiator: INIT malformed")
	}
	epoch := binary.BigEndian.Uint32(initPT[1:5])
	kemPub := initPT[5 : 5+kem1024KeySize]
	nonceI := append([]byte(nil), initPT[5+kem1024KeySize:rekeyMsgInitSize]...)

	ek, err := mlkem.NewEncapsulationKey1024(kemPub)
	if err != nil {
		return err
	}
	shared, kemCT := ek.Encapsulate()
	if opts.corruptReplyCT {
		kemCT = append([]byte(nil), kemCT...)
		kemCT[0] ^= 0x01
	}
	nonceR := make([]byte, rekeyNonceSize)
	if _, err := rand.Read(nonceR); err != nil {
		return err
	}
	var binder [rekeyBinderSize]byte // both ends default: unset binder
	newSeed, err := deriveRekeySeed(rekeySuiteIDMLKEM, shared, nil, nil, nonceI, nonceR, epoch+1, binder)
	if err != nil {
		return err
	}
	if opts.captureNewSeed != nil {
		*opts.captureNewSeed = append([]byte(nil), newSeed...)
	}
	proofKey, err := rekeyProofKey(newSeed)
	if err != nil {
		return err
	}
	proofR := rekeyProof(proofKey, rekeyRoleResponder, epoch+1, nonceI, nonceR, kemPub, kemCT, nil, nil)
	reply := make([]byte, 0, rekeyMsgReplySize)
	reply = append(reply, rekeySubReply)
	replyBodyEpoch := epoch
	if opts.setReplyEpoch {
		replyBodyEpoch = opts.replyEpoch
	}
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], replyBodyEpoch)
	reply = append(reply, eb[:]...)
	reply = append(reply, kemCT...)
	reply = append(reply, nonceR...)
	reply = append(reply, proofR...)

	hdrLen := len(reply) + cliCipher.Overhead()
	var rhdr [9]byte
	binary.BigEndian.PutUint64(rhdr[:8], uint64(hdrLen))
	rhdr[8] = opRekey
	rct, err := productionSealBody(cliCipher, rhdr[:], reply)
	if err != nil {
		return err
	}
	if _, err := rw.Write(append(rhdr[:], rct...)); err != nil {
		return err
	}
	if opts.duplicateReply {
		// The second frame is read by the Conn AFTER it swapped keys — it is
		// sealed under the derived new seed at position 0 — so it must
		// authenticate under the new key, not the handshake seed.
		dupCipher, err := p.MakeFor("aesgcm", newSeed, true)
		if err != nil {
			return err
		}
		dupCT, err := sealRawAt(dupCipher, rhdr[:], reply, 0)
		if err != nil {
			return err
		}
		if _, err := rw.Write(append(rhdr[:], dupCT...)); err != nil {
			return err
		}
	}

	// Widen the reply-set-but-not-yet-committed window when the caller wants to
	// race the commit: park here (CONFIRM unread, the initiator blocked writing
	// it) until released.
	if opts.holdConfirm != nil {
		<-opts.holdConfirm
	}

	// Read and verify CONFIRM (sealed under the OLD initiator key, bridging).
	var chdr [9]byte
	if _, err := io.ReadFull(rw, chdr[:]); err != nil {
		return err
	}
	cbody := make([]byte, int(binary.BigEndian.Uint64(chdr[:8])))
	if _, err := io.ReadFull(rw, cbody); err != nil {
		return err
	}
	confPT, err := productionOpenBody(cliCipher, chdr[:], cbody)
	if err != nil {
		return err
	}
	if len(confPT) != rekeyMsgConfirmSize || confPT[0] != rekeySubConfirm {
		return errors.New("fake initiator: CONFIRM malformed")
	}
	confEpoch := binary.BigEndian.Uint32(confPT[1:5])
	if confEpoch != epoch+1 {
		return errors.New("fake initiator: CONFIRM epoch mismatch")
	}
	want := rekeyProof(proofKey, rekeyRoleInitiator, confEpoch, nonceI, nonceR, kemPub, kemCT, nil, nil)
	if !hmac.Equal(want, confPT[5:rekeyMsgConfirmSize]) {
		return errors.New("fake initiator: CONFIRM proof mismatch")
	}
	return nil
}

// The rekey exchange and its epoch are one reservation, and exactly one
// synchronized owner touches the staged proof key.

// TestRekeyRacingInitiators pins that two Rekey calls racing on one
// Conn must never corrupt the epoch or kill the session. The loser takes the
// soft ErrRekeyInProgress reject (cmd/burrow's softRekeyErr classifies that
// sentinel as survivable), no error in the race may be protocol-fatal, and the
// epoch must equal the number of completed exchanges.
// Before the reservation fix a call could read c.rekeyEpoch before a
// completing exchange published it, then send INIT at the stale epoch — the
// peer answered that with a protocol kill, turning a benign local race into a
// dead session.
func TestRekeyRacingInitiators(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	const rounds = 200
	var completed int
	for i := 0; i < rounds; i++ {
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for k := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// The production caller always bounds Rekey (cmd/burrow's
				// lifecycle passes a 10s REPLY-wait deadline), so a stalled
				// exchange must surface as an error, never as a hang here.
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				errs[k] = c1.Rekey(ctx)
			}()
		}
		wg.Wait()

		var wins int
		for _, err := range errs {
			switch {
			case err == nil:
				wins++
			case errors.Is(err, ErrRekeyInProgress):
				// Soft reject: the exchange belongs to the other caller, and
				// the session is untouched. Same sentinel cmd/burrow's
				// softRekeyErr classifies as survivable.
			default:
				t.Fatalf("round %d: Rekey = %v, want success or the soft in-progress reject", i, err)
			}
		}
		if wins == 0 {
			t.Fatalf("round %d: both racing Rekey calls failed", i)
		}
		// Two callers either serialize (both complete, epoch advances twice)
		// or one reserves and the other takes the soft reject. What must never
		// happen is an exchange that publishes the epoch it read before the
		// race: the epoch always equals the number of completed exchanges.
		completed += wins
		if ep := c1.KeyEpoch(); ep != uint32(completed) {
			t.Fatalf("round %d: epoch = %d, want %d (one publish per completed exchange)", i, ep, completed)
		}
	}
	// The peer adopts the last CONFIRM asynchronously; both ends must agree
	// on the epoch the initiator published.
	for i := 0; i < 100 && c2.KeyEpoch() != uint32(completed); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if ep := c2.KeyEpoch(); ep != uint32(completed) {
		t.Fatalf("peer epoch = %d, want %d", ep, completed)
	}
	// The session survived the race: user traffic and a further rekey work.
	if _, err := c1.Write([]byte("alive")); err != nil {
		t.Fatalf("write after racing rekeys: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c1.Rekey(ctx); err != nil {
		t.Fatalf("rekey after racing rekeys: %v", err)
	}
}

// TestRekeyResponderWriteFailureRace drives the responder's one-shot REPLY
// writer against a CONFIRM that is already in flight: the fake initiator
// sends INIT and a CONFIRM it cannot have derived correctly (it never read a
// REPLY), then tears the transport down. The REPLY write fails — nobody is
// reading the raw side and the kill closes it — while the same reader
// dispatches CONFIRM on the staged exchange, so the writer and the reader
// reach the same rekeySt at once. The exchange must die fail-closed with the
// transport, publish no epoch, and never race on the staged proof key.
func TestRekeyResponderWriteFailureRace(t *testing.T) {
	const rounds = 200
	seed := []byte("tunnel-suite-seed")
	// A CONFIRM with the right shape and size but a proof nobody derived:
	// sealed under the old key, so the responder opens it and then rejects it.
	confirmPayload := make([]byte, rekeyMsgConfirmSize)
	confirmPayload[0] = rekeySubConfirm
	confirmPayload[4] = 1 // claims the next epoch

	for i := 0; i < rounds; i++ {
		c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
		// Both frames ride the round's own session keys, which a v3 handshake
		// binds to that session's nonces, so they are crafted per round.
		root := epoch0Root(t, c2)
		confirm, err := craftControlFrameAt(opRekey, confirmPayload, root, 1)
		if err != nil {
			cleanup()
			t.Fatal(err)
		}
		initFrame, _, _, err := craftRekeyInit(0, root)
		if err != nil {
			cleanup()
			t.Fatal(err)
		}
		// net.Pipe is synchronous: each Write returns once the responder's
		// reader has consumed the frame, so INIT is dispatched before CONFIRM
		// is even queued, and the REPLY write is parked (nothing reads the
		// raw side) while CONFIRM is dispatched.
		if _, err := w.Write(initFrame); err != nil {
			cleanup()
			t.Fatalf("round %d: write INIT: %v", i, err)
		}
		if _, err := w.Write(confirm); err != nil && !fatalEnded(err) {
			cleanup()
			t.Fatalf("round %d: write CONFIRM: %v", i, err)
		}
		_ = w.Close()

		select {
		case res := <-frames:
			if !fatalEnded(res.err) {
				cleanup()
				t.Fatalf("round %d: session end = %v, want fail-closed death", i, res.err)
			}
		case <-time.After(rawPeerWait):
			cleanup()
			t.Fatalf("round %d: responder did not die on a failed REPLY write", i)
		}
		if ep := c2.KeyEpoch(); ep != 0 {
			cleanup()
			t.Fatalf("round %d: epoch = %d, want 0 (a failed exchange publishes nothing)", i, ep)
		}
		cleanup()
	}
}

// TestRekeyResponderWrongProofAfterWriteFailure pins two outcomes of a CONFIRM
// the responder cannot verify.
//
// Case 1 is the ownership outcome the race resolves to: when the REPLY write
// has already failed, a later CONFIRM — even one the responder can open — must
// not resurrect the exchange. The staged state is claimed exactly once, under
// rekeyMu, by whoever gets there first. That race is what makes case 1 unable
// to carry this test's name on its own: the parked REPLY write and the CONFIRM
// dispatch both end the session with a fail-closed ErrProtocol death and no
// published epoch, so whichever one wins, the assertions hold with or without
// proof verification.
//
// Case 2 is what makes the name load-bearing. The fake initiator READS the
// REPLY, so the responder's one-shot writer completes and returns without
// claiming the staged exchange, and the transport is never closed by the test:
// proof verification is then the only check left that can reject the CONFIRM
// (right size, right epoch, opens under the old key, wrong proofI). Red
// baseline: delete the hmac.Equal(want, proofI) rejection in
// handleRekeyConfirm and case 2 fails — the responder publishes epoch 1 and
// the session outlives the frame that should have killed it.
func TestRekeyResponderWrongProofAfterWriteFailure(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()

	root := epoch0Root(t, c2)
	initFrame, _, _, err := craftRekeyInit(0, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(initFrame); err != nil {
		t.Fatal(err)
	}
	// Nothing reads the raw side, so the REPLY write parks; a CONFIRM that
	// the responder cannot verify follows it, then the transport dies.
	confirmPayload := bytes.Repeat([]byte{0x7f}, rekeyMsgConfirmSize)
	confirmPayload[0] = rekeySubConfirm
	confirm, err := craftControlFrameAt(opRekey, confirmPayload, root, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(confirm); err != nil && !fatalEnded(err) {
		t.Fatalf("write CONFIRM: %v", err)
	}
	_ = w.Close()

	select {
	case res := <-frames:
		if !fatalEnded(res.err) {
			t.Fatalf("session end = %v, want fail-closed death", res.err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("responder hung with a parked REPLY write")
	}
	if ep := c2.KeyEpoch(); ep != 0 {
		t.Fatalf("epoch = %d, want 0", ep)
	}

	// Case 2: the REPLY reaches the wire, so the writer completes and the
	// staged exchange is still live (claimed by nobody, done=false) when the
	// wrong-proof CONFIRM is dispatched.
	c3, frames3, w3, cleanup3 := serverFacingFakeInitiator(t, seed)
	defer cleanup3()

	initFrame2, _, _, err := craftRekeyInit(0, epoch0Root(t, c3))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w3.Write(initFrame2); err != nil {
		t.Fatal(err)
	}
	// Drain the REPLY: net.Pipe is synchronous, so a complete read is proof
	// the responder's REPLY write SUCCEEDED (and that its writer goroutine
	// returned without claiming the exchange).
	replyErr := make(chan error, 1)
	go func() {
		var hdr [9]byte
		if _, err := io.ReadFull(w3, hdr[:]); err != nil {
			replyErr <- err
			return
		}
		_, err := io.ReadFull(w3, make([]byte, int(binary.BigEndian.Uint64(hdr[:8]))))
		replyErr <- err
	}()
	select {
	case err := <-replyErr:
		if err != nil {
			t.Fatalf("read REPLY: %v", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("responder never wrote REPLY")
	}

	// Right shape, right epoch, sealed under the OLD key so the responder can
	// open it, and a proofI nobody derived: every other check passes, so only
	// proof verification stands between this frame and a published epoch.
	wrongProof := make([]byte, rekeyMsgConfirmSize)
	wrongProof[0] = rekeySubConfirm
	wrongProof[4] = 1 // the epoch the responder staged
	confirm2, err := craftControlFrameAt(opRekey, wrongProof, epoch0Root(t, c3), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w3.Write(confirm2); err != nil {
		t.Fatalf("write wrong-proof CONFIRM: %v", err)
	}

	// The test never closes this transport: the only way the session dies is
	// the proof rejection itself.
	select {
	case res := <-frames3:
		if !errors.Is(res.err, ErrProtocol) {
			t.Fatalf("session end = %v, want the ErrProtocol proof rejection", res.err)
		}
		if !strings.Contains(res.err.Error(), "rekey CONFIRM proof verification failed") {
			t.Fatalf("session end = %v, want the CONFIRM proof verification rejection", res.err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("wrong-proof CONFIRM ended nothing: CONFIRM proof verification is not load-bearing")
	}
	if ep := c3.KeyEpoch(); ep != 0 {
		t.Fatalf("epoch = %d, want 0: a rejected CONFIRM must publish no key", ep)
	}
}

// The per-key frame window is counted per DIRECTION and
// reset at each direction's own cipher switch, and a rekey rebuilds the
// session cipher through the registry key captured at construction — not
// through whatever name the epoch-0 cipher happens to report.

// TestRekeyFrameCountsSurviveDirectionSwitches proves the responder keeps a
// frame it sealed under the NEW key between its own REPLY (send switch) and
// the CONFIRM (recv switch): the shared counter reset at CONFIRM used to
// erase exactly that traffic, lying to the volume-rotation policy about how
// much of the new key was already spent.
func TestRekeyFrameCountsSurviveDirectionSwitches(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	c2, _, l, cleanup := serverFacingFakeInitiator(t, seed)

	replyRead := make(chan struct{})
	driveErr := make(chan error, 1)
	root := epoch0Root(t, c2)
	go func() { driveErr <- driveGapInitiator(l, root, replyRead) }()

	select {
	case <-replyRead:
	case err := <-driveErr:
		t.Fatalf("fake initiator died before REPLY: %v", err)
	case <-time.After(rawPeerWait):
		t.Fatal("fake initiator never read REPLY")
	}

	// The REPLY writer goroutine holds the send slot across the frame write AND the
	// send switch, so this Write queues behind the switch: the gap frame is
	// provably the first frame sealed under the new key.
	if _, err := c2.Write([]byte("gap-frame")); err != nil {
		t.Fatalf("responder write between REPLY and CONFIRM: %v", err)
	}

	// CONFIRM now completes the exchange (the fake sends it once it has read
	// and verified the gap frame under the new key).
	deadline := time.Now().Add(rawPeerWait)
	for c2.KeyEpoch() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("exchange never completed")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Red baseline for this test is the aggregate line: before the split the
	// gap frame's count was erased at CONFIRM, so FramesSinceKey() answered 0
	// while a new-key frame had already been spent. The per-direction
	// breakdown below is the same fact attributed to the right window, and
	// needs the split counters to exist at all.
	if got := c2.FramesSinceKey(); got != 1 {
		t.Fatalf("FramesSinceKey = %d, want 1: the frame sealed between REPLY and CONFIRM was erased by the CONFIRM-time reset", got)
	}
	if got := c2.FramesSealedSinceKey(); got != 1 {
		t.Fatalf("sealed frames under the new key = %d, want 1", got)
	}
	if got := c2.FramesOpenedSinceKey(); got != 0 {
		t.Fatalf("opened frames under the new key = %d, want 0: INIT and CONFIRM opened under the OLD key must not be billed to the new window", got)
	}

	// The EOF frame seals under the live key too and counts exactly once
	// (CloseWrite is idempotent, Close reuses its classification).
	if err := c2.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if got := c2.FramesSinceKey(); got != 2 {
		t.Fatalf("FramesSinceKey after CloseWrite = %d, want 2: the EOF frame must count once", got)
	}
	if got := c2.FramesSealedSinceKey(); got != 2 {
		t.Fatalf("sealed frames after CloseWrite = %d, want 2", got)
	}

	cleanup() // the fake drains until the transport ends
	if err := <-driveErr; err != nil {
		t.Fatalf("fake initiator: %v", err)
	}
}

// TestRekeyConfirmResetsWindowBeforePublish pins the post-conditions of the
// responder's CONFIRM adoption in handleRekeyConfirm: the receive window is
// reset BEFORE the new epoch is published, both inside the same rekeyMu
// critical section. Two consequences:
//
//   - Static (deterministic): after the exchange settles, KeyEpoch has advanced
//     exactly once (== round+1 for the (round+1)-th rekey) and the new key
//     window holds no old-key frames — FramesOpenedSinceKey == 0, because INIT,
//     CONFIRM, and any earlier frames were opened under a prior key and must not
//     be billed to the new window.
//   - Ordering (the load-bearing witness): the instant an observer can read the
//     new epoch — which it does under rekeyMu, exactly as KeyEpoch and the CLI's
//     rekey-urgency poll do — the new window must ALREADY be reset. A concurrent
//     poller therefore must never sample a freshly-advanced epoch together with a
//     non-zero open-count while no post-adoption frame has been opened (the test
//     opens none during the exchange, so a non-zero count can only be a leaked
//     old-key open).
//
// Mutation: two reorders of handleRekeyConfirm (rekey.go:1384-1387) break this.
// (a) Publishing the epoch first and running resetRecvKeyStats AFTER
// c.rekeyMu.Unlock() opens a publish-vs-reset gap: the concurrent pollers, by
// contending on statsMu, stall that late reset behind a poller's statsMu hold, so
// one of them reads the new epoch (rekeyMu, free) while the old-key opens have not
// yet been wiped -> a non-zero FramesOpenedSinceKey at the advanced epoch -> red
// (reliably under -race, the validation mode). (b) Dropping resetRecvKeyStats
// altogether (or moving it outside the section so it does not run before the
// epoch becomes observable) leaves the old-key opens in the new window -> the
// static FramesOpenedSinceKey == 0 assertion fails on round 0, deterministically
// even without -race.
func TestRekeyConfirmResetsWindowBeforePublish(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	// Both sides read during the exchange: the initiator's reader must deliver
	// REPLY to Rekey, and the responder's reader dispatches INIT/CONFIRM inline.
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	// Many independent adoptions so the publish-vs-reset gap, which is a few
	// instructions wide, is caught within the run instead of by luck on a
	// single round. Each round advances the epoch by exactly one.
	const rounds = 40
	for round := 0; round < rounds; round++ {
		wantEpoch := uint32(round + 1)

		// Observers hammer the adoption instant: each, the first time it can read
		// the freshly-published epoch, immediately reads the open window (both
		// under their own locks, so this stays race-clean under -race). Correct
		// code can only ever read 0 there; a reorder leaks the stale count. The
		// several concurrent pollers are deliberate: their contention on statsMu
		// stalls a published-then-unlocked reset behind a poller's statsMu hold,
		// widening the publish-vs-reset gap so the leak is caught every run rather
		// than by luck.
		const pollers = 6
		violated := make(chan uint64, pollers) // buffered so observers never block
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for p := 0; p < pollers; p++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					if c2.KeyEpoch() == wantEpoch {
						if n := c2.FramesOpenedSinceKey(); n != 0 {
							select {
							case violated <- n:
							default:
							}
						}
						return
					}
					runtime.Gosched()
				}
			}()
		}

		if err := c1.Rekey(context.Background()); err != nil {
			close(stop)
			t.Fatalf("round %d: Rekey: %v", round, err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for c2.KeyEpoch() != wantEpoch {
			if time.Now().After(deadline) {
				close(stop)
				t.Fatalf("round %d: responder never adopted epoch %d", round, wantEpoch)
			}
			time.Sleep(time.Millisecond)
		}
		close(stop)
		wg.Wait()
		select {
		case n := <-violated:
			t.Fatalf("round %d: observer read epoch %d while the receive window still held %d frame(s) — reset did not precede the publish (old-key opens leaked into the new window)", round, wantEpoch, n)
		default:
		}

		// Static post-conditions, deterministic on every round.
		if got := c2.FramesOpenedSinceKey(); got != 0 {
			t.Fatalf("round %d: after adoption FramesOpenedSinceKey = %d, want 0 (old-key opens must not survive into the new window)", round, got)
		}
		if got := c2.KeyEpoch(); got != wantEpoch {
			t.Fatalf("round %d: KeyEpoch = %d, want %d (the epoch must advance exactly once per adoption)", round, got, wantEpoch)
		}
	}
}

// driveGapInitiator is driveFakeRekeyInitiator with a gap: after REPLY it
// waits for replyRead, then reads one frame the responder must have sealed
// under the NEW key, verifies it, and only then sends CONFIRM. This pins the
// window to exact wire order.
// dataRoot is the session's epoch-0 data root (epoch0Root), not the seed.
func driveGapInitiator(rw net.Conn, dataRoot []byte, replyRead chan struct{}) error {
	p := NewPolicy()
	cipher, err := p.MakeFor("aesgcm", dataRoot, true)
	if err != nil {
		return err
	}
	initFrame, dk, initPT, err := craftRekeyInit(0, dataRoot)
	if err != nil {
		return err
	}
	nonceI := append([]byte(nil), initPT[1+4+kem1024KeySize:rekeyMsgInitSize]...)
	kemPub := dk.EncapsulationKey().Bytes()
	if _, err := rw.Write(initFrame); err != nil {
		return err
	}

	var hdr [9]byte
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return err
	}
	body := make([]byte, int(binary.BigEndian.Uint64(hdr[:8])))
	if _, err := io.ReadFull(rw, body); err != nil {
		return err
	}
	replyPT, err := productionOpenBody(cipher, hdr[:], body)
	if err != nil {
		return err
	}
	if len(replyPT) != rekeyMsgReplySize || replyPT[0] != rekeySubReply {
		return errors.New("gap initiator: REPLY malformed")
	}
	kemCT := append([]byte(nil), replyPT[5:5+kem1024CiphertextSize]...)
	nonceR := append([]byte(nil), replyPT[5+kem1024CiphertextSize:5+kem1024CiphertextSize+rekeyNonceSize]...)
	proofR := replyPT[rekeyMsgReplySize-rekeyProofSize:]

	shared, err := dk.Decapsulate(kemCT)
	if err != nil {
		return err
	}
	var binder [rekeyBinderSize]byte
	newSeed, err := deriveRekeySeed(rekeySuiteIDMLKEM, shared, nil, nil, nonceI, nonceR, 1, binder)
	if err != nil {
		return err
	}
	proofKey, err := rekeyProofKey(newSeed)
	if err != nil {
		return err
	}
	if want := rekeyProof(proofKey, rekeyRoleResponder, 1, nonceI, nonceR, kemPub, kemCT, nil, nil); !hmac.Equal(want, proofR) {
		return errors.New("gap initiator: REPLY proof mismatch")
	}
	newCipher, err := p.MakeFor("aesgcm", newSeed, true)
	if err != nil {
		return err
	}

	close(replyRead)

	// The gap frame: sealed under the new key, before CONFIRM.
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return err
	}
	gapLen := int(binary.BigEndian.Uint64(hdr[:8]))
	gapBody := make([]byte, gapLen)
	if _, err := io.ReadFull(rw, gapBody); err != nil {
		return err
	}
	gapPT, err := productionOpenBody(newCipher, hdr[:], gapBody)
	if err != nil {
		return fmt.Errorf("gap frame does not open under the new key: %w", err)
	}
	if string(gapPT) != "gap-frame" {
		return fmt.Errorf("gap frame = %q, want %q", gapPT, "gap-frame")
	}

	// CONFIRM: last frame under the old key.
	proofI := rekeyProof(proofKey, rekeyRoleInitiator, 1, nonceI, nonceR, kemPub, kemCT, nil, nil)
	confirm := make([]byte, 0, rekeyMsgConfirmSize)
	confirm = append(confirm, rekeySubConfirm)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], 1)
	confirm = append(confirm, eb[:]...)
	confirm = append(confirm, proofI...)
	chdrLen := len(confirm) + cipher.Overhead()
	var chdr [9]byte
	binary.BigEndian.PutUint64(chdr[:8], uint64(chdrLen))
	chdr[8] = opRekey
	ct, err := sealRawAt(cipher, chdr[:], confirm, 1)
	if err != nil {
		return err
	}
	if _, err := rw.Write(append(chdr[:], ct...)); err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, rw)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
		return nil
	}
	return err
}

// pinnedCipher reports the built-in name while a DIFFERENT constructor builds
// it: exactly the alias a registry allows, and exactly what rekey must not
// resolve through cipher.Name().
type pinnedCipher struct {
	Cipher
}

func (*pinnedCipher) Name() string { return "aesgcm" }

// TestRekeyUsesPinnedRegistryKey registers "quantum" — a custom constructor
// whose cipher advertises the built-in name "aesgcm" — and runs a full rekey.
// Rekey must rebuild through the pinned registry key "quantum", so every
// post-rekey cipher is still the custom one; resolving through Name() instead
// silently swaps the implementation under the session.
func TestRekeyUsesPinnedRegistryKey(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	var built atomic.Int64
	if err := p.RegisterRole("quantum", func(sd []byte, isClient bool) (Cipher, error) {
		c, err := NewAESGCMWithRole(sd, isClient)
		if err != nil {
			return nil, err
		}
		built.Add(1)
		return &pinnedCipher{Cipher: c}, nil
	}); err != nil {
		t.Fatal(err)
	}

	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	c1, err := NewConnWithPolicy(l, p, "quantum", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := NewConnWithPolicy(r, p, "quantum", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	handshake(t, c1, c2)
	// Two constructions at construction plus one per side for the v3 data-key
	// binding (bindDataKeysV3 rebuilds through the captured constructor, so a
	// custom policy is bound too rather than silently skipped).
	if got := built.Load(); got != 4 {
		t.Fatalf("constructor calls after handshake = %d, want 4 (two constructions + two v3 bindings)", got)
	}

	pumpReads(c1, make(chan pumpResult, 1))
	afterRead := make(chan pumpResult, 1)
	pumpReads(c2, afterRead)
	rekeyDone := make(chan error, 1)
	go func() { rekeyDone <- c1.Rekey(context.Background()) }()
	afterWrite := make(chan error, 1)
	go func() {
		_, err := c1.Write([]byte("after"))
		afterWrite <- err
	}()
	select {
	case err := <-rekeyDone:
		if err != nil {
			t.Fatalf("Rekey: %v", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("Rekey hung")
	}
	// Join the writer before CloseWrite: the frame still queues behind
	// Rekey's send window, but racing our own EOF frame against a starved
	// writer goroutine would turn a scheduling delay into "write after EOF".
	select {
	case err := <-afterWrite:
		if err != nil {
			t.Fatalf("write after rekey: %v", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("post-rekey write never completed")
	}
	if err := c1.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}
	var res pumpResult
	select {
	case res = <-afterRead:
	case <-time.After(rawPeerWait):
		t.Fatal("server pump never delivered the post-rekey frame")
	}
	if res.err != nil || string(res.buf) != "after" {
		t.Fatalf("server read post-rekey (%q, %v), want %q", res.buf, res.err, "after")
	}
	deadline := time.Now().Add(rawPeerWait)
	for c2.KeyEpoch() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("server never adopted the rekey")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Join the responder's one-shot REPLY writer before touching its send
	// cipher. That writer performs the send switch INSIDE the send slot and AFTER
	// the REPLY flush, on its own goroutine: wire causality orders the
	// switch before CONFIRM on the wire, but the CONFIRM path that publishes
	// the epoch runs on the reader goroutine and never waits for it, so the
	// epoch says nothing about the switch having completed. The writer's
	// resetSendKeyStats is its last act under statsMu, so a zeroed sealed
	// window is the observable proof it finished — and it gives the field
	// read below its happens-before chain (reading the live field directly
	// is the data race -race caught in the gate's count=100 soak).
	deadline = time.Now().Add(rawPeerWait)
	for c2.FramesSealedSinceKey() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("responder REPLY writer never completed its send switch")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Read the server's send cipher while holding its send slot: the
	// production invariant is that sendCipher is only ever touched while the
	// send slot is held, and a test reading it must honour the same
	// discipline.
	c2.sendSlot <- slotToken
	serverSend := c2.sendCipher
	c2.releaseSendSlot()

	// Every cipher that survived the rekey must still be the pinned custom
	// constructor's product. Resolving the policy by cipher.Name() builds a
	// plain built-in aesgcm here — a silent implementation swap.
	for _, tc := range []struct {
		side   string
		cipher Cipher
	}{
		{"client send", c1.sendCipher},
		{"client recv", c1.recvCipher},
		{"server send", serverSend},
		{"server recv", c2.recvCipher},
	} {
		if _, ok := tc.cipher.(*pinnedCipher); !ok {
			t.Fatalf("%s cipher after rekey is %T, want *pinnedCipher: rekey resolved the policy through cipher.Name() instead of the pinned registry key", tc.side, tc.cipher)
		}
	}
	// Eight constructions total: two at construction (one per Conn), two for
	// the v3 data-key binding, and four through the pinned key during the
	// exchange (the initiator derives its recv and send ciphers, the responder
	// derives both when it seals REPLY).
	if got := built.Load(); got != 8 {
		t.Fatalf("constructor calls after rekey = %d, want 8 (two constructions + two v3 bindings + four rebuilds, all through the pinned key)", got)
	}
}

// TestRekeyAbandonedInitErasesStagedSecrets pins the zeroize discipline on the
// INIT send-path abandonment. When INIT never reaches the wire, abandonInit()
// marks the exchange done — which makes THIS goroutine the eraser, since the
// kill path deliberately leaves a done exchange alone — so it must erase both
// the staged st copies and its own kemPub/nonceI locals. Before the fix the
// abandonment path returned through abandon() alone and left the staged seed
// bytes readable. The mutation-named red run removes the erase calls: the
// staged kemPub slice stays non-nil and non-zero and this test fails.
func TestRekeyAbandonedInitErasesStagedSecrets(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	defer func() { _ = c1.CloseTransport() }()
	defer func() { _ = c2.CloseTransport() }()
	handshake(t, c1, c2)

	// Park the send path so the Rekey INIT reservation/staging happens but
	// the INIT write never acquires the slot, then times out on its ctx.
	parked := make(chan error, 1)
	go func() {
		_, err := c1.Write([]byte("parked, holding the send path"))
		parked <- err
	}()
	waitSendSlotHeld(t, c1, "parked Write")

	// Snapshot the staged INIT material the instant it is published (the
	// rekeyMu critical section that sets ready also exposes c.rekeyCtx).
	// The capture keeps the ORIGINAL slice headers so the erase can be
	// observed in place after the eraser nils the fields, plus a byte copy
	// proving the material was live when captured.
	type staged struct {
		st      *rekeySt
		kemPub  []byte // original header, for observing the in-place erase
		nonceI  []byte // original header
		pubLive []byte // private copy: proves the bytes were non-zero at publish
	}
	got := make(chan staged, 1)
	watchStop := make(chan struct{})
	go func() {
		for {
			select {
			case <-watchStop:
				return
			default:
			}
			c1.rekeyMu.Lock()
			st := c1.rekeyCtx
			if st != nil && st.ready {
				s := staged{st: st, kemPub: st.kemPub, nonceI: st.nonceI,
					pubLive: append([]byte(nil), st.kemPub...)}
				c1.rekeyMu.Unlock()
				got <- s
				return
			}
			c1.rekeyMu.Unlock()
			time.Sleep(time.Millisecond)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := c1.Rekey(ctx)
	close(watchStop)
	if err == nil {
		t.Fatal("Rekey behind a parked send path returned nil, want a bounded error")
	}

	var s staged
	select {
	case s = <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("staged INIT material never became observable")
	}
	if allZero(s.pubLive) {
		t.Fatalf("INIT material was captured already-zeroed (%x); the eraser beat the snapshot", s.pubLive)
	}
	// The abandoned exchange put no byte on the wire and marked itself done,
	// so no other path owes the erase — these bytes must be zero IN PLACE.
	if !allZero(s.kemPub) || !allZero(s.nonceI) {
		t.Fatalf("abandoned INIT left staged material readable: kemPub=%x nonceI=%x", s.kemPub, s.nonceI)
	}
	// And the reservation's fields must be cleared too, so nothing on the
	// Conn still names the erased material.
	if s.st.kemPub != nil || s.st.nonceI != nil || s.st.dk != nil {
		t.Fatalf("abandoned INIT left published fields naming the staged material: kemPub=%v nonceI=%v dk=%v",
			s.st.kemPub != nil, s.st.nonceI != nil, s.st.dk != nil)
	}
	// The abandonment left the session alive: the reservation slot is free.
	c1.rekeyMu.Lock()
	reservationGone := c1.rekeyCtx == nil && c1.rekeyState == rekeyStateIdle
	c1.rekeyMu.Unlock()
	if !reservationGone {
		t.Fatal("abandoned INIT left a reservation behind (ctx or state busy)")
	}
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// TestCloseTransportErasesOwnedSessionSeed pins the teardown sweep of the
// Conn's own session seed: the seed is the root every handshake key and data
// key derives from, the Conn copied it in SetSeed and owns that copy, and
// after the transport dies no derivation can run again — so closing must
// erase the owned copy in place and leave the caller's original untouched.
func TestCloseTransportErasesOwnedSessionSeed(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	defer func() { _ = c2.CloseTransport() }()
	c1.configMu.RLock()
	owned := c1.seed
	c1.configMu.RUnlock()
	if allZero(owned) {
		t.Fatal("Conn never owned a session seed")
	}
	live := append([]byte(nil), owned...)
	if string(live) != "tunnel-suite-seed" {
		t.Fatalf("owned seed is not the SetSeed copy: %q", live)
	}
	if err := c1.CloseTransport(); err != nil {
		t.Fatalf("CloseTransport: %v", err)
	}
	if !allZero(owned) {
		t.Error("session seed still live through its own header after the transport died")
	}
	if got := c1.seedValue(); len(got) != 0 {
		t.Errorf("seedValue after teardown returned %d bytes, want none", len(got))
	}
	// A second teardown must be a no-op, not a double-erase fault.
	if err := c1.CloseTransport(); err != nil {
		t.Fatalf("second CloseTransport: %v", err)
	}
}

// --- control-write deadline: the earliest applicable bound wins -------------

// TestControlWriteDeadlineTakesEarliestBound pins controlWriteDeadline's
// earliest-wins rule: the socket write deadline is the EARLIEST of the ctx
// deadline and now plus the effective write bound, so a configured write
// timeout bounds the control write even when the exchange ctx allows a longer
// wait. A deadline-less ctx with no configured bound stays zero (the write is
// unbounded by design).
//
// Mutation demonstrated red: restoring the pre-fix shape — the ctx deadline
// wins whenever it exists, even when the configured write bound is tighter —
// makes case 1 return the ~5s-out ctx deadline instead of the ~100ms bound,
// and this test goes red: the configured write timeout would no longer reach
// the socket write, and a stalled peer would park the control write for the
// whole ctx window.
func TestControlWriteDeadlineTakesEarliestBound(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	defer func() { _ = c1.CloseTransport(); _ = c2.CloseTransport() }()

	// Case 1: a loose ctx deadline (5s) against a tight configured bound
	// (100ms): the bound is the earliest, so it must win.
	ctxLong, cancelLong := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelLong()
	now := time.Now()
	d := c1.controlWriteDeadline(ctxLong, 100*time.Millisecond)
	if d.IsZero() {
		t.Fatal("deadline is zero: the configured bound never reached the socket write")
	}
	if !d.Before(ctxDeadline(ctxLong)) {
		t.Fatalf("deadline %v is not earlier than the ctx deadline %v: the tighter bound must win",
			d, ctxDeadline(ctxLong))
	}
	if d.Sub(now) > 250*time.Millisecond {
		t.Fatalf("deadline sits %v out, past the 100ms configured bound window", d.Sub(now))
	}

	// Case 2: a tight ctx deadline (50ms) against a loose bound (10s): the
	// ctx deadline is the earliest, so it must win exactly.
	ctxShort, cancelShort := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelShort()
	d = c1.controlWriteDeadline(ctxShort, 10*time.Second)
	if !d.Equal(ctxDeadline(ctxShort)) {
		t.Fatalf("deadline %v != ctx deadline %v: the earlier ctx deadline must win",
			d, ctxDeadline(ctxShort))
	}

	// Case 3: no ctx deadline, configured bound 100ms: now+bound.
	now = time.Now()
	d = c1.controlWriteDeadline(context.Background(), 100*time.Millisecond)
	if !d.After(now.Add(50*time.Millisecond)) || !d.Before(now.Add(300*time.Millisecond)) {
		t.Fatalf("deadline %v is not ~now+100ms without a ctx deadline", d)
	}

	// Case 4: no ctx deadline, no bound: zero (the write stays unbounded).
	if d := c1.controlWriteDeadline(context.Background(), 0); !d.IsZero() {
		t.Fatalf("deadline %v is not zero for an unbounded write", d)
	}
}

// TestRekeyWriteDeadlineBoundsStalledPeer drives the same rule through a real
// exchange: the peer never reads again, so the client's INIT write parks on
// the synchronous pipe unless a deadline bounds it. With a configured write
// timeout of 100ms and a 5s exchange ctx, the write must die at the bound —
// not at the ctx window.
//
// Mutation demonstrated red: restoring the pre-fix controlWriteDeadline (the
// ctx deadline wins even when the configured bound is tighter) parks the INIT
// write for the whole 5s ctx window; the 3s wait below expires and this test
// goes red before the exchange ever returns.
func TestRekeyWriteDeadlineBoundsStalledPeer(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	defer func() { _ = c1.CloseTransport(); _ = c2.CloseTransport() }()
	handshake(t, c1, c2)

	// The server side never reads again: its end of the synchronous pipe is
	// parked, so the client's INIT write can only end on a deadline.
	c1.SetWriteTimeout(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rekeyDone := make(chan error, 1)
	go func() { rekeyDone <- c1.Rekey(ctx) }()
	select {
	case err := <-rekeyDone:
		if err == nil {
			t.Fatal("rekey on a stalled peer returned nil; the INIT write must be bounded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("rekey write parked past the configured write bound (3s elapsed) with a 5s ctx: " +
			"the configured bound never reached the socket write")
	}
}

// --- hybrid-suite rekey: chaining, widths, and configuration on live conns ---

// TestRekeyHybridSuiteRoundTripChained drives three chained rekeys over a
// live pair configured for the hybrid suite, with traffic between them. The
// byte-exact echo across every switch point is itself a chain-consistency
// check: both planes adopted the same chained seed or the streams diverge.
// The chain slot's lifecycle is asserted alongside it — the seed an epoch
// chained FROM is erased in place when the next epoch adopts, and the last
// one standing is erased when the transport dies.
func TestRekeyHybridSuiteRoundTripChained(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("x25519 is not available in fips140-only mode")
	}
	c1, c2 := newPair(t, "aesgcm")
	// The wire-plane session seed is the derivation's fixed width — 32 bytes
	// — and it is also the chain root of a session's first chained epoch.
	// The generic pair helper's convenience seed is shorter than any real
	// session seed, so replace it with a realistic one BEFORE the suite is
	// pinned: production installs the seed at construction and pins the suite
	// while the seed is alive, and SetRekeySuite publishes the epoch-0 root
	// into the chain slot from whatever seed it finds.
	seed := make([]byte, rekeySeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	c1.SetSeed(seed)
	c2.SetSeed(seed)
	if err := c1.SetRekeySuite(rekeySuiteIDHybrid); err != nil {
		t.Fatalf("client SetRekeySuite: %v", err)
	}
	if err := c2.SetRekeySuite(rekeySuiteIDHybrid); err != nil {
		t.Fatalf("server SetRekeySuite: %v", err)
	}
	handshake(t, c1, c2)
	echo := echoServe(t, c2)
	clientOut := make(chan pumpResult, 1)
	pumpReads(c1, clientOut)

	payload := make([]byte, 5000)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	want := append([]byte(nil), payload...)

	var midClient, midServer, finClient, finServer []byte
	for i := 0; i < 4; i++ {
		chunk := payload[i*1250 : (i+1)*1250]
		if _, err := c1.Write(chunk); err != nil {
			t.Fatalf("write chunk %d: %v", i, err)
		}
		if i == 2 {
			// Two chained epochs are adopted; each side now holds epoch 2's
			// seed as its chain contribution. Hold the backing arrays: the
			// third rekey must erase both when it adopts.
			c1.rekeyMu.Lock()
			midClient = c1.rekeyChainSeed
			c1.rekeyMu.Unlock()
			c2.rekeyMu.Lock()
			midServer = c2.rekeyChainSeed
			c2.rekeyMu.Unlock()
			if len(midClient) != rekeySeedSize || len(midServer) != rekeySeedSize {
				t.Fatalf("chain slot after epoch 2 = %d/%d bytes, want %d/%d",
					len(midClient), len(midServer), rekeySeedSize, rekeySeedSize)
			}
			if allZero(midClient) || allZero(midServer) {
				t.Fatal("a chained epoch adopted zeros into the chain slot")
			}
		}
		if i < 3 {
			if err := c1.Rekey(context.Background()); err != nil {
				t.Fatalf("hybrid Rekey %d: %v", i+1, err)
			}
		}
	}
	if ep1, ep2 := c1.KeyEpoch(), c2.KeyEpoch(); ep1 != 3 || ep2 != 3 {
		t.Fatalf("epochs = %d/%d, want 3/3", ep1, ep2)
	}
	if !allZero(midClient) {
		t.Error("initiator kept the replaced chain seed live after adopting epoch 3")
	}
	if !allZero(midServer) {
		t.Error("responder kept the replaced chain seed live after adopting epoch 3")
	}
	c1.rekeyMu.Lock()
	finClient = c1.rekeyChainSeed
	c1.rekeyMu.Unlock()
	c2.rekeyMu.Lock()
	finServer = c2.rekeyChainSeed
	c2.rekeyMu.Unlock()
	if len(finClient) != rekeySeedSize || allZero(finClient) ||
		len(finServer) != rekeySeedSize || allZero(finServer) {
		t.Fatal("the adopted epoch-3 chain seed is missing or zero on one side")
	}

	if err := c1.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}
	res := <-echo
	if err := c2.Close(); err != nil {
		t.Errorf("server close: %v", err)
	}
	cres := <-clientOut
	if cres.err != nil &&
		!errors.Is(cres.err, io.ErrClosedPipe) &&
		!errors.Is(cres.err, ErrTransportClosed) {
		t.Fatalf("client read: %v", cres.err)
	}
	if !bytes.Equal(res.buf, want) || !bytes.Equal(cres.buf, want) {
		t.Fatalf("hybrid chained rekeys broke byte-exact echo: server %d, client %d, want %d bytes",
			len(res.buf), len(cres.buf), len(want))
	}
	// The last chain seed standing is owned by the Conn exactly like the
	// session seed: teardown erases it in place.
	if err := c1.CloseTransport(); err != nil {
		t.Fatalf("client CloseTransport: %v", err)
	}
	if err := c2.CloseTransport(); err != nil {
		t.Fatalf("server CloseTransport: %v", err)
	}
	if !allZero(finClient) {
		t.Error("client chain seed still live after its transport died")
	}
	if !allZero(finServer) {
		t.Error("server chain seed still live after its transport died")
	}
}

// TestRekeyHybridIKMErasureWitness holds the hybrid IKM concatenation through
// the derivation's own seam and pins the erasure: the joined secret is dead
// once the derivation returns, while the three caller-owned contributions it
// joined stay live — they are the callers' to erase, not this call's. The
// 0x01 leg pins the other half of the same rule: its IKM aliases the caller's
// slice, so the derivation erases nothing at all.
func TestRekeyHybridIKMErasureWitness(t *testing.T) {
	var held []byte
	deriveIKMTrap = func(b []byte) { held = b }
	t.Cleanup(func() { deriveIKMTrap = nil })

	randBytes := func(n int) []byte {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	nonceI, nonceR := randBytes(16), randBytes(16)
	var binder [rekeyBinderSize]byte

	kemSS := randBytes(32)
	xSS := randBytes(x25519KeySize)
	prevSeed := randBytes(rekeySeedSize)
	seed, err := deriveRekeySeed(rekeySuiteIDHybrid, kemSS, xSS, prevSeed, nonceI, nonceR, 1, binder)
	if err != nil {
		t.Fatalf("hybrid deriveRekeySeed: %v", err)
	}
	if len(seed) != rekeySeedSize || allZero(seed) {
		t.Fatalf("derived seed = %d bytes, %x", len(seed), seed)
	}
	if len(held) != 32+x25519KeySize+rekeySeedSize {
		t.Fatalf("trap held %d bytes, want the full hybrid concat", len(held))
	}
	if !allZero(held) {
		t.Error("hybrid IKM concat survived the derivation — the joined secret is still live")
	}
	if allZero(kemSS) || allZero(xSS) || allZero(prevSeed) {
		t.Error("derivation erased a caller-owned contribution it does not own")
	}

	// The 0x01 IKM aliases the caller's ML-KEM secret: nothing is erased here,
	// least of all by a sweep meant for the hybrid concat.
	held = nil
	kem01 := randBytes(32)
	if _, err := deriveRekeySeed(rekeySuiteIDMLKEM, kem01, nil, nil, nonceI, nonceR, 1, binder); err != nil {
		t.Fatalf("0x01 deriveRekeySeed: %v", err)
	}
	if held != nil {
		t.Error("0x01 derivation passed a concat to the trap — it aliases the caller's slice")
	}
	if allZero(kem01) {
		t.Error("0x01 derivation erased the caller's aliased secret")
	}
}

// TestRekeyFirstAdoptionRetiresEpochZeroSeed pins the epoch-0 seed's lifetime
// on both suites. On a hybrid session the session seed is erased right after
// the handshake exactly as production does (SetSeed(nil)), and the epoch-0
// chain root it published into the chain slot at pin time is replaced — and
// erased in place — by the first chained adoption; the held backing arrays
// must read all zero on both planes after the adoption, while the chain slot
// holds the adopted epoch seed. The 0x01 control pins the other half: a 0x01
// session never chains and publishes nothing, so its seed stays exactly as
// alive after a rekey as before it.
func TestRekeyFirstAdoptionRetiresEpochZeroSeed(t *testing.T) {
	randBytes := func(n int) []byte {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	// holdSeed captures the Conn's owned seed's backing array with the same
	// discipline the staged-secret traps use: read the field under configMu,
	// keep the slice, observe the array after the event under test.
	holdSeed := func(c *Conn) []byte {
		c.configMu.RLock()
		defer c.configMu.RUnlock()
		return c.seed
	}

	t.Run("hybrid", func(t *testing.T) {
		if fips140.Enforced() {
			t.Skip("x25519 is not available in fips140-only mode")
		}
		c1, c2 := newPair(t, "aesgcm")
		seed := randBytes(rekeySeedSize)
		c1.SetSeed(seed)
		c2.SetSeed(seed)
		if err := c1.SetRekeySuite(rekeySuiteIDHybrid); err != nil {
			t.Fatalf("client SetRekeySuite: %v", err)
		}
		if err := c2.SetRekeySuite(rekeySuiteIDHybrid); err != nil {
			t.Fatalf("server SetRekeySuite: %v", err)
		}
		epoch0Client, epoch0Server := holdSeed(c1), holdSeed(c2)
		if len(epoch0Client) != rekeySeedSize || allZero(epoch0Client) ||
			len(epoch0Server) != rekeySeedSize || allZero(epoch0Server) {
			t.Fatal("the staged epoch-0 seed is missing before the handshake")
		}
		handshake(t, c1, c2)
		// Production erases the owned session seed right after the handshake
		// (SetSeed(nil) on both planes); that erase is what empties the held
		// epoch-0 arrays. The chain slot keeps the published root until the
		// first adoption replaces and erases it in place.
		c1.SetSeed(nil)
		c2.SetSeed(nil)
		echo := echoServe(t, c2)
		clientOut := make(chan pumpResult, 1)
		pumpReads(c1, clientOut)

		payload := randBytes(1250)
		if _, err := c1.Write(payload); err != nil {
			t.Fatalf("write: %v", err)
		}
		// The first chained adoption happens here. Both planes' owned epoch-0
		// seeds were already erased by the production-shaped SetSeed(nil)
		// above, in this goroutine, so both arrays are safe to assert now;
		// the responder-side assertion still waits for <-echo below because
		// the responder's chain-slot replacement happens in its read goroutine.
		if err := c1.Rekey(context.Background()); err != nil {
			t.Fatalf("hybrid Rekey: %v", err)
		}
		if !allZero(epoch0Client) {
			t.Error("initiator kept the epoch-0 session seed live after the first chained adoption")
		}
		c1.rekeyMu.Lock()
		chainClient := c1.rekeyChainSeed
		c1.rekeyMu.Unlock()
		if len(chainClient) != rekeySeedSize || allZero(chainClient) {
			t.Fatal("the adopted epoch-1 chain seed is missing or zero on the initiator")
		}
		// Nothing is read from the responder here. Its slot is published by
		// the read goroutine under rekeyMu, so any read is race-free, but a
		// pre-drain read carries a timing assumption the protocol does not
		// give this goroutine: under load the responder may not have
		// processed the confirmation yet, and an empty slot is not a
		// failure. Every responder assertion waits for <-echo below, which
		// joins that goroutine.
		// A second chained epoch still derives: its chain contribution is the
		// adopted seed, so retiring the epoch-0 root must not disturb it.
		if err := c1.Rekey(context.Background()); err != nil {
			t.Fatalf("second hybrid Rekey: %v", err)
		}
		if err := c1.CloseWrite(); err != nil {
			t.Fatalf("client CloseWrite: %v", err)
		}
		res := <-echo
		// <-echo joins the responder's read goroutine: everything it did
		// while processing the stream — including retiring the epoch-0
		// seed and publishing the adopted chain seeds — now has a
		// happens-before edge to this goroutine.
		if !allZero(epoch0Server) {
			t.Error("responder kept the epoch-0 session seed live after the first chained adoption")
		}
		c1.rekeyMu.Lock()
		chainClientNow := c1.rekeyChainSeed
		c1.rekeyMu.Unlock()
		c2.rekeyMu.Lock()
		chainServerNow := c2.rekeyChainSeed
		c2.rekeyMu.Unlock()
		if len(chainServerNow) != rekeySeedSize || allZero(chainServerNow) ||
			len(chainClientNow) != rekeySeedSize || allZero(chainClientNow) {
			t.Fatal("the chain slot is missing or zero on one side after the second adoption")
		}
		if err := c2.Close(); err != nil {
			t.Errorf("server close: %v", err)
		}
		cres := <-clientOut
		if cres.err != nil &&
			!errors.Is(cres.err, io.ErrClosedPipe) &&
			!errors.Is(cres.err, ErrTransportClosed) {
			t.Fatalf("client read: %v", cres.err)
		}
		if !bytes.Equal(res.buf, payload) || !bytes.Equal(cres.buf, payload) {
			t.Fatal("retiring the epoch-0 seed broke the byte-exact echo")
		}
		if err := c1.CloseTransport(); err != nil {
			t.Fatalf("client CloseTransport: %v", err)
		}
		if err := c2.CloseTransport(); err != nil {
			t.Fatalf("server CloseTransport: %v", err)
		}
	})

	t.Run("ml-kem control", func(t *testing.T) {
		c1, c2 := newPair(t, "aesgcm")
		handshake(t, c1, c2)
		epoch0Client, epoch0Server := holdSeed(c1), holdSeed(c2)
		echo := echoServe(t, c2)
		clientOut := make(chan pumpResult, 1)
		pumpReads(c1, clientOut)

		payload := randBytes(1250)
		if _, err := c1.Write(payload); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := c1.Rekey(context.Background()); err != nil {
			t.Fatalf("0x01 Rekey: %v", err)
		}
		if allZero(epoch0Client) || allZero(epoch0Server) {
			t.Error("a 0x01 rekey erased the session seed — 0x01 sessions never chain and keep it until teardown")
		}
		c1.rekeyMu.Lock()
		chainClient := c1.rekeyChainSeed
		c1.rekeyMu.Unlock()
		if len(chainClient) != 0 {
			t.Error("a 0x01 adoption filled the chain slot — chaining is hybrid-only")
		}
		if err := c1.CloseWrite(); err != nil {
			t.Fatalf("client CloseWrite: %v", err)
		}
		res := <-echo
		if err := c2.Close(); err != nil {
			t.Errorf("server close: %v", err)
		}
		cres := <-clientOut
		if cres.err != nil &&
			!errors.Is(cres.err, io.ErrClosedPipe) &&
			!errors.Is(cres.err, ErrTransportClosed) {
			t.Fatalf("client read: %v", cres.err)
		}
		if !bytes.Equal(res.buf, payload) || !bytes.Equal(cres.buf, payload) {
			t.Fatal("0x01 rekey broke the byte-exact echo")
		}
		if err := c1.CloseTransport(); err != nil {
			t.Fatalf("client CloseTransport: %v", err)
		}
		if err := c2.CloseTransport(); err != nil {
			t.Fatalf("server CloseTransport: %v", err)
		}
	})
}

// TestRekeyFirstDerivationSurvivesSeedErase is the regression witness for the
// pre-existing bug fixed under the owner's ruling of 2026-12-14: the epoch-0
// chain root is the session seed itself, owned in c.seed and erased by
// SetSeed(nil) right after the handshake exactly as production does — so the
// first chained derivation had no chain input left to consume and the hybrid
// derivation refused. The fix publishes the epoch-0 root into the chain slot
// at SetRekeySuite negotiation, while the seed is still alive (pkg/tunnel
// publishEpochZeroChainRoot). This test runs the production shape on both
// planes: seed staged, suite pinned, handshake, owned seed erased — then the
// first rekey must COMPLETE (epoch advances on both ends, new keys adopted)
// and its derivation input bytes must be exactly the session seed the AH3
// goldens pin. If the publish is reverted, Rekey fails at the derivation and
// this test goes red.
func TestRekeyFirstDerivationSurvivesSeedErase(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("x25519 is not available in fips140-only mode")
	}
	c1, c2 := newPair(t, "aesgcm")
	// Production order: the seed is installed at construction, the suite is
	// pinned while the seed is alive, the handshake runs, and the owned seed
	// is erased right after — SetSeed(nil) on both planes, exactly the shape
	// newSessionConn/openPacketSession (daemon) and EstablishClientSession
	// (client) produce.
	seed := make([]byte, rekeySeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	c1.SetSeed(seed)
	c2.SetSeed(seed)
	if err := c1.SetRekeySuite(rekeySuiteIDHybrid); err != nil {
		t.Fatalf("client SetRekeySuite: %v", err)
	}
	if err := c2.SetRekeySuite(rekeySuiteIDHybrid); err != nil {
		t.Fatalf("server SetRekeySuite: %v", err)
	}
	handshake(t, c1, c2)
	c1.SetSeed(nil)
	c2.SetSeed(nil)

	// The owned seed is gone, but the published epoch-0 root survives in the
	// chain slot — that is the whole point of the fix.
	ep0, root := c1.KeyState()
	if ep0 != 0 {
		t.Fatalf("pre-rekey KeyState epoch = %d, want 0", ep0)
	}
	if len(root) != rekeySeedSize || !bytes.Equal(root, seed) {
		t.Fatalf("the published epoch-0 root is not the session seed (%d bytes)", len(root))
	}

	echo := echoServe(t, c2)
	clientOut := make(chan pumpResult, 1)
	pumpReads(c1, clientOut)

	payload := make([]byte, 1250)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := c1.Write(payload); err != nil {
		t.Fatalf("write after seed erase: %v", err)
	}

	// Capture the hybrid IKMs of the FIRST derivation on both sides: the last
	// rekeySeedSize bytes are the chain contribution, and they must be exactly
	// the session seed — the input bytes the AH3 goldens pin.
	ikms := make(chan []byte, 4)
	deriveIKMTrap = func(b []byte) { ikms <- append([]byte(nil), b...) }
	t.Cleanup(func() { deriveIKMTrap = nil })

	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatalf("first hybrid rekey after the seed erase: %v — the epoch-0 chain root did not survive SetSeed(nil)", err)
	}
	waitFor(t, rawPeerWait, "client epoch 1", func() bool { return c1.KeyEpoch() == 1 })
	waitFor(t, rawPeerWait, "server epoch 1", func() bool { return c2.KeyEpoch() == 1 })

	for i := 0; i < 2; i++ {
		var ikm []byte
		select {
		case ikm = <-ikms:
		case <-time.After(rawPeerWait):
			t.Fatalf("only %d of 2 first-derivation hybrid IKMs reached the seam within %s", i, rawPeerWait)
		}
		if len(ikm) < rekeySeedSize {
			t.Fatalf("hybrid IKM width = %d, too narrow to carry the chain contribution", len(ikm))
		}
		prev := ikm[len(ikm)-rekeySeedSize:]
		if !bytes.Equal(prev, seed) {
			t.Fatal("the first derivation's chain input is not the session seed the goldens pin")
		}
	}

	// New keys adopted on both ends: epoch 1, a non-zero 32-byte chain seed,
	// the two sides agreeing, and the seed a valid ESP data-key input.
	ep1c, seed1c := c1.KeyState()
	ep1s, seed1s := c2.KeyState()
	if ep1c != 1 || ep1s != 1 {
		t.Fatalf("epochs at KeyState = %d/%d, want 1/1", ep1c, ep1s)
	}
	if len(seed1c) != rekeySeedSize || len(seed1s) != rekeySeedSize ||
		allZero(seed1c) || allZero(seed1s) {
		t.Fatal("epoch-1 chain seed missing on one side")
	}
	if !bytes.Equal(seed1c, seed1s) {
		t.Fatal("sides disagree on the epoch-1 seed after the first rekey")
	}

	// The chain survives past the first derivation: a second rekey advances
	// the epoch and produces a fresh, distinct seed.
	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatalf("second hybrid rekey: %v", err)
	}
	waitFor(t, rawPeerWait, "client epoch 2", func() bool { return c1.KeyEpoch() == 2 })
	waitFor(t, rawPeerWait, "server epoch 2", func() bool { return c2.KeyEpoch() == 2 })
	ep2c, seed2c := c1.KeyState()
	ep2s, seed2s := c2.KeyState()
	if ep2c != 2 || ep2s != 2 {
		t.Fatalf("epochs at KeyState = %d/%d, want 2/2", ep2c, ep2s)
	}
	if bytes.Equal(seed1c, seed2c) || !bytes.Equal(seed2c, seed2s) {
		t.Fatal("the second rekey did not chain a fresh seed both sides agree on")
	}

	// The data plane stayed intact across the erase and both rekeys.
	if err := c1.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}
	res := <-echo
	if !bytes.Equal(res.buf, payload) {
		t.Fatal("the echo payload does not match after the seed erase and rekeys")
	}
	if err := c2.Close(); err != nil {
		t.Errorf("server close: %v", err)
	}
	cres := <-clientOut
	if cres.err != nil &&
		!errors.Is(cres.err, io.ErrClosedPipe) &&
		!errors.Is(cres.err, ErrTransportClosed) {
		t.Fatalf("client read: %v", cres.err)
	}
	if err := c1.CloseTransport(); err != nil {
		t.Fatalf("client CloseTransport: %v", err)
	}
	if err := c2.CloseTransport(); err != nil {
		t.Fatalf("server CloseTransport: %v", err)
	}

	// Caller-owned-copy discipline: erase everything this test derived from.
	zeroize(seed, root, seed1c, seed1s, seed2c, seed2s)
}

// TestRekeyUnderBothSuitesInOneBuild runs the suite split a shipped binary
// must survive: ONE test binary holds two live tunnel sessions at the same
// time — one default 0x01, one 0x02 negotiated through the hybrid knobs — and
// each completes at least one rekey epoch concurrently. It pins that the suite
// is per-connection state, not process state: each conn's RekeySuite stays its
// own byte through a rekey on the other suite's session, each rekey's proofs
// verify (Rekey returns nil, epochs advance on both planes), and each session's
// traffic still echoes byte-exact with nothing crossing between the pairs.
func TestRekeyUnderBothSuitesInOneBuild(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("x25519 is not available in fips140-only mode")
	}

	mlkemC1, mlkemC2 := newPair(t, "aesgcm")
	hybridC1, hybridC2 := newPair(t, "aesgcm")
	// The hybrid pair stages its 32-byte epoch-0 seed and takes its suite
	// before the handshake in production order — seed first, then the pin,
	// which publishes the seed as the epoch-0 chain root — exactly as a
	// negotiated 0x02 session stages them; the 0x01 pair keeps the plain
	// defaults.
	hybridSeed := make([]byte, rekeySeedSize)
	if _, err := rand.Read(hybridSeed); err != nil {
		t.Fatal(err)
	}
	hybridC1.SetSeed(hybridSeed)
	hybridC2.SetSeed(hybridSeed)
	if err := hybridC1.SetRekeySuite(rekeySuiteIDHybrid); err != nil {
		t.Fatalf("hybrid client SetRekeySuite: %v", err)
	}
	if err := hybridC2.SetRekeySuite(rekeySuiteIDHybrid); err != nil {
		t.Fatalf("hybrid server SetRekeySuite: %v", err)
	}

	// runPlane drives one complete session: handshake, traffic, one rekey,
	// post-rekey traffic, and the close. It returns an error instead of
	// failing the test so both planes can run concurrently on worker
	// goroutines.
	runPlane := func(name string, c1, c2 *Conn, wantSuite byte, payload []byte) error {
		done := make(chan error, 1)
		go func() { done <- c1.Handshake() }()
		if err := c2.Handshake(); err != nil {
			return fmt.Errorf("%s: server handshake: %w (client outcome: %v)", name, err, <-done)
		}
		if err := <-done; err != nil {
			return fmt.Errorf("%s: client handshake: %w", name, err)
		}
		echo := echoServe(t, c2)
		clientOut := make(chan pumpResult, 1)
		pumpReads(c1, clientOut)

		if _, err := c1.Write(payload); err != nil {
			return fmt.Errorf("%s: pre-rekey write: %w", name, err)
		}
		if err := c1.Rekey(context.Background()); err != nil {
			return fmt.Errorf("%s: Rekey: %w", name, err)
		}
		if got := c1.KeyEpoch(); got != 1 {
			return fmt.Errorf("%s: client KeyEpoch after one rekey = %d, want 1", name, got)
		}
		// Post-rekey traffic on the new keys: the suite choice must survive
		// the epoch it was used for, and the proofs that let this traffic
		// flow at all are the rekey's own.
		if _, err := c1.Write(payload); err != nil {
			return fmt.Errorf("%s: post-rekey write: %w", name, err)
		}
		if err := c1.CloseWrite(); err != nil {
			return fmt.Errorf("%s: CloseWrite: %w", name, err)
		}
		res := <-echo
		if err := c2.Close(); err != nil {
			return fmt.Errorf("%s: server close: %w", name, err)
		}
		cres := <-clientOut
		if cres.err != nil &&
			!errors.Is(cres.err, io.ErrClosedPipe) &&
			!errors.Is(cres.err, ErrTransportClosed) {
			return fmt.Errorf("%s: client read: %w", name, cres.err)
		}
		// The echo round-trip also proves the responder processed CONFIRM
		// (in-order frames), so its epoch is observable without a race.
		if got := c2.KeyEpoch(); got != 1 {
			return fmt.Errorf("%s: server KeyEpoch after one rekey = %d, want 1", name, got)
		}
		want := append(append([]byte(nil), payload...), payload...)
		if !bytes.Equal(res.buf, want) || !bytes.Equal(cres.buf, want) {
			return fmt.Errorf("%s: echo across the rekey is not byte-exact on both planes", name)
		}
		// The suite is per-connection state: a rekey completed under this
		// plane's suite leaves this plane's suite byte untouched on both
		// sides, whatever the other plane did concurrently.
		if got := c1.RekeySuite(); got != wantSuite {
			return fmt.Errorf("%s: client RekeySuite = %#02x, want %#02x", name, got, wantSuite)
		}
		if got := c2.RekeySuite(); got != wantSuite {
			return fmt.Errorf("%s: server RekeySuite = %#02x, want %#02x", name, got, wantSuite)
		}
		if err := c1.CloseTransport(); err != nil {
			return fmt.Errorf("%s: client CloseTransport: %w", name, err)
		}
		if err := c2.CloseTransport(); err != nil {
			return fmt.Errorf("%s: server CloseTransport: %w", name, err)
		}
		return nil
	}

	planes := []struct {
		name    string
		c1, c2  *Conn
		suite   byte
		payload []byte
	}{
		{"ml-kem", mlkemC1, mlkemC2, rekeySuiteIDMLKEM, bytes.Repeat([]byte("mlkem-plane"), 120)},
		{"hybrid", hybridC1, hybridC2, rekeySuiteIDHybrid, bytes.Repeat([]byte("hybrid-plane"), 120)},
	}
	errs := make([]error, len(planes))
	var wg sync.WaitGroup
	for i := range planes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := planes[i]
			errs[i] = runPlane(p.name, p.c1, p.c2, p.suite, p.payload)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("plane %s: %v", planes[i].name, err)
		}
	}
}

// TestRekeyHybridCrossWidthRefusal pins the suite's wire signature: a rekey
// INIT whose total width belongs to the other suite is refused by name before
// any state is consulted. The width IS the suite — payload sizes and no
// other field tell the planes which derivation to run — so this check is what
// stops a mislabelled session from deriving on the wrong IKM shape.
func TestRekeyHybridCrossWidthRefusal(t *testing.T) {
	for _, test := range []struct {
		name    string
		suite   byte
		width   int
		wants   string
		skipFIP bool
	}{
		{
			name:    "hybrid refuses the ML-KEM-only width",
			suite:   rekeySuiteIDHybrid,
			width:   rekeyMsgInitSize,
			wants:   fmt.Sprintf("INIT payload %d bytes, want %d", rekeyMsgInitSize, rekeyInitPayloadSize(rekeySuiteIDHybrid)),
			skipFIP: true,
		},
		{
			name:  "ML-KEM-only refuses the hybrid width",
			suite: rekeySuiteIDMLKEM,
			width: rekeyInitPayloadSize(rekeySuiteIDHybrid),
			wants: fmt.Sprintf("INIT payload %d bytes, want %d", rekeyInitPayloadSize(rekeySuiteIDHybrid), rekeyMsgInitSize),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.skipFIP && fips140.Enforced() {
				t.Skip("x25519 is not available in fips140-only mode")
			}
			c1, c2 := newPair(t, "aesgcm")
			if err := c2.SetRekeySuite(test.suite); err != nil {
				t.Fatalf("SetRekeySuite: %v", err)
			}
			handshake(t, c1, c2)
			// An all-zero payload is a subtype-INIT frame of the wrong total
			// width; the width check fires first, before epoch or state.
			err := c2.handleRekeyPayload(make([]byte, test.width))
			if err == nil {
				t.Fatal("a wrong-width INIT was accepted")
			}
			if !errors.Is(err, ErrProtocol) {
				t.Fatalf("refusal = %v, want wrapped ErrProtocol", err)
			}
			if !strings.Contains(err.Error(), test.wants) {
				t.Errorf("refusal %q does not state %q", err, test.wants)
			}
			if ferr := c2.fatal(); ferr == nil {
				t.Error("wrong-width INIT did not leave a sticky fatal")
			}
		})
	}
}

// TestRekeySuiteConfigValidation pins the configuration surface: only the two
// suites this build derives can be selected, the refusal names the value, and
// an unconfigured Conn keeps the ML-KEM-only default — the pre-hybrid wire —
// so enabling the shared derivation code changes nothing for a session that
// was not configured for it.
func TestRekeySuiteConfigValidation(t *testing.T) {
	c1, _ := newPair(t, "aesgcm")
	if got := c1.rekeySuite(); got != rekeySuiteIDMLKEM {
		t.Fatalf("fresh Conn rekey suite = 0x%02x, want the 0x%02x default", got, rekeySuiteIDMLKEM)
	}
	for _, bad := range []byte{0x00, 0x03, 0x12} {
		err := c1.SetRekeySuite(bad)
		if err == nil {
			t.Fatalf("SetRekeySuite(0x%02x) was accepted", bad)
		}
		if !strings.Contains(err.Error(), fmt.Sprintf("0x%02x", bad)) {
			t.Errorf("refusal %q does not name the suite value", err)
		}
	}
	for _, good := range []byte{rekeySuiteIDMLKEM, rekeySuiteIDHybrid} {
		if err := c1.SetRekeySuite(good); err != nil {
			t.Fatalf("SetRekeySuite(0x%02x): %v", good, err)
		}
		if got := c1.rekeySuite(); got != good {
			t.Fatalf("stored suite = 0x%02x, want 0x%02x", got, good)
		}
	}
}

// TestRekeyPreChainingInterop is the deployability witness: a peer that
// speaks the pre-hybrid rekey wire — the 0x01 widths, a derivation with no
// chained contribution, and a proof message carrying no x25519 public keys —
// completes a full rekey against this build's responder and the epoch
// advances. driveFakeRekeyInitiator hand-rolls every byte the older build
// produced; the same harness with a flipped proofI (TestRekeyWrongProofI) is
// the counterproof that this shape still fails closed.
func TestRekeyPreChainingInterop(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()

	fakeDone := make(chan error, 1)
	root := epoch0Root(t, c2)
	go func() { fakeDone <- driveFakeRekeyInitiator(w, root, false) }()

	// Success is visible on the production side only: the CONFIRM verifies,
	// the responder adopts epoch 1, and no fatal is recorded. (The fake
	// finishes by reading; its read ends only when cleanup closes the pipe.)
	adopted := false
	for i := 0; i < 500 && !adopted; i++ {
		if c2.KeyEpoch() == 1 {
			adopted = true
			break
		}
		if err := c2.fatal(); err != nil {
			t.Fatalf("responder ended the session during the pre-hybrid exchange: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !adopted {
		t.Fatalf("responder did not adopt the pre-hybrid rekey (epoch %d)", c2.KeyEpoch())
	}
	if ferr := c2.fatal(); ferr != nil {
		t.Fatalf("sticky fatal after a valid pre-hybrid rekey: %v", ferr)
	}
	if c2.isClosed() {
		t.Fatal("transport closed after a valid pre-hybrid rekey")
	}
	select {
	case res := <-frames:
		if res.err != nil && !errors.Is(res.err, io.EOF) && !errors.Is(res.err, io.ErrClosedPipe) {
			t.Fatalf("responder read pump ended with %v", res.err)
		}
	default:
	}
}
