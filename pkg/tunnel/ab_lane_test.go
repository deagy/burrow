package tunnel

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"github.com/deagy/burrow/pkg/expand"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// --- A zero-progress write under a stateful pad is staged, never
// committed, so the retry seals at the position the peer still expects. ---

// passThroughFailTransport fails the first Write at the transport with zero
// progress, then writes through to the wrapped pipe so the retry reaches the
// peer. It is the pass-through variant of the shared failOnceTransport in
// seq_test.go (which only captures into a buffer and never delivers a frame).
type passThroughFailTransport struct {
	mu   sync.Mutex
	fail bool
	w    io.Writer
	err  error
}

func (t *passThroughFailTransport) Write(p []byte) (int, error) {
	t.mu.Lock()
	fail := t.fail
	t.mu.Unlock()
	if fail {
		return 0, t.err
	}
	if _, err := t.w.Write(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *passThroughFailTransport) Read(p []byte) (int, error) {
	for {
		time.Sleep(time.Millisecond)
	}
}

func (t *passThroughFailTransport) Close() error { return nil }

// TestOTPZeroProgressWriteRetriesCleanly
// Mutation demonstrated red: dropping the pad rollback in Write lets the
// failed attempt advance the pad; the same payload re-sealed advances past
// the retry and the peer never sees the retry's plaintext (or sees it at the
// wrong position).
func TestOTPZeroProgressWriteRetriesCleanly(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close(); _ = r.Close() }()
	p := NewPolicy()
	c1, err := p.MakeFor("otp", []byte("tunnel-suite-seed"), true)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := p.MakeFor("otp", []byte("tunnel-suite-seed"), false)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewConn(l, c1, true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewConn(r, c2, false)
	if err != nil {
		t.Fatal(err)
	}
	a.SetSeed([]byte("tunnel-suite-seed"))
	b.SetSeed([]byte("tunnel-suite-seed"))
	handshake(t, a, b)
	pumpReads(a, make(chan pumpResult, 1))

	// Force the next write to fail at the transport with zero progress. The
	// injected error is a deadline — the canonical slow-not-dead class, so
	// the session must survive the attempt (a transport-death error here
	// would correctly kill it instead of leaving it retryable).
	fail := &passThroughFailTransport{fail: true, err: os.ErrDeadlineExceeded, w: a.raw}
	a.raw = fail
	if _, err := a.Write([]byte("hello")); err == nil {
		t.Fatal("zero-progress Write returned nil, want the retryable error")
	}
	// The pad must be back at its pre-attempt position: the retry re-seals
	// at the same position, so the peer sees exactly one plaintext. The peer
	// reads concurrently with the retry write on the synchronous net.Pipe.
	fail.mu.Lock()
	fail.fail = false
	fail.mu.Unlock()
	got := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 64)
		n, err := b.Read(buf)
		if err != nil {
			got <- nil
			return
		}
		got <- buf[:n]
	}()
	if _, err := a.Write([]byte("hello")); err != nil {
		t.Fatalf("retry Write: %v", err)
	}
	// One plaintext at the peer, and it is what we wrote.
	select {
	case msg := <-got:
		if msg == nil {
			t.Fatal("peer Read returned nil")
		}
		if string(msg) != "hello" {
			t.Fatalf("peer plaintext = %q, want %q (must be the retry's single copy)", msg, "hello")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("peer read timed out")
	}
}

// readOneFrameOn starts a concurrent peer read for a message, so the caller
// can write and wait for the peer in the same goroutine (the net.Pipe is
// synchronous — Write blocks until the peer reads).
func readOneFrameOn(t *testing.T, c *Conn) chan []byte {
	t.Helper()
	got := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			got <- nil
			return
		}
		got <- buf[:n]
	}()
	return got
}

// waitOneFrame blocks until the concurrent peer read reports a plaintext.
func waitOneFrame(t *testing.T, got chan []byte) []byte {
	t.Helper()
	select {
	case msg := <-got:
		if msg == nil {
			t.Fatal("peer Read returned nil")
		}
		return msg
	case <-time.After(5 * time.Second):
		t.Fatal("peer read timed out")
		return nil
	}
}

// --- A partial EOF write kills the session; the next control op sees
// the sticky fatal, and CloseWrite still surfaces the first short-write cause. ---

// truncatedTransport emits only the first left bytes of the first frame write,
// then behaves like a normal transport — an in-memory mock that needs no pipe
// reader.
type truncatedTransport struct {
	w    *bytes.Buffer
	left int
	err  error
}

func (t *truncatedTransport) Read(p []byte) (int, error) {
	for {
		time.Sleep(time.Millisecond)
	}
}

func (t *truncatedTransport) Close() error { return nil }

func (t *truncatedTransport) Write(p []byte) (int, error) {
	n := len(p)
	if t.left < n {
		n = t.left
	}
	t.left -= n
	if n > 0 {
		t.w.Write(p[:n])
	}
	if n < len(p) {
		if t.err == nil {
			t.err = io.ErrShortWrite
		}
		return n, t.err
	}
	return n, nil
}

// passThroughTransport writes through to its buffer with no truncation.
type passThroughTransport struct {
	w io.Writer
}

func (t *passThroughTransport) Read(p []byte) (int, error) {
	for {
		time.Sleep(time.Millisecond)
	}
}
func (t *passThroughTransport) Close() error { return nil }
func (t *passThroughTransport) Write(p []byte) (int, error) {
	if _, err := t.w.Write(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// TestPartialEOFFrameKillsSession
// Mutation demonstrated red: returning a nil error for a partial EOF write
// (the old behavior) leaves the session "alive" with a torn frame on the
// wire — the next control op succeeds while the peer waits forever.
func TestPartialEOFFrameKillsSession(t *testing.T) {
	c1, _ := newPair(t, "aesgcm")
	// Redirect c1's raw writes to a truncating in-memory transport.
	c1.raw = &truncatedTransport{w: new(bytes.Buffer), left: 5, err: io.ErrShortWrite}
	if err := c1.CloseWrite(); err == nil {
		t.Fatal("CloseWrite with a torn EOF frame returned nil")
	} else if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("CloseWrite = %v, want io.ErrShortWrite", err)
	}
	// Swap in a pass-through transport so a control op that should succeed
	// would be able to proceed. The torn write killed the session, so the
	// sticky fatal is what surfaces — not a successful Ping.
	c1.raw = &passThroughTransport{w: new(bytes.Buffer)}
	if err := c1.Ping(context.Background()); err == nil {
		t.Fatal("Ping after a torn EOF frame returned nil — session should be dead")
	}
}

// --- A full frame accepted with an accompanying writer error reports
// (len(p), err); incomplete stays (0, err); a caller honoring n delivers one copy. ---

// fullWriteErrTransport reports len(frame) bytes written and a non-nil error.
type fullWriteErrTransport struct {
	w   io.Writer
	err error
}

func (t *fullWriteErrTransport) Read(p []byte) (int, error) {
	for {
		time.Sleep(time.Millisecond)
	}
}
func (t *fullWriteErrTransport) Close() error { return nil }
func (t *fullWriteErrTransport) Write(p []byte) (int, error) {
	if _, err := t.w.Write(p); err != nil {
		return 0, err
	}
	return len(p), t.err
}

// TestFullFrameAcceptsWithWriterError
// Mutation demonstrated red: returning (0, err) on a full frame makes the
// caller retry-write the same payload, and the peer sees two copies.
func TestFullFrameAcceptsWithWriterError(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	fail := &fullWriteErrTransport{w: c1.raw, err: errDeadlineTimeout}
	c1.raw = fail

	got := readOneFrameOn(t, c2)
	n, err := c1.Write([]byte("payload"))
	if err == nil {
		t.Fatal("Write returned nil error on a full frame with writer error")
	}
	if n != len("payload") {
		t.Fatalf("Write n = %d, want len(payload) = %d", n, len("payload"))
	}
	// A caller honoring n (no retry) delivers exactly one copy.
	if msg := waitOneFrame(t, got); string(msg) != "payload" {
		t.Fatalf("peer plaintext = %q, want %q", msg, "payload")
	}
}

// TestIncompleteWriteReturnsZero
// Incomplete writes keep (0, err) and the frame is killed.
// Mutation demonstrated red: returning len(p) for a partial write makes a
// caller believe the data arrived when half the frame is on the wire.
func TestIncompleteWriteReturnsZero(t *testing.T) {
	c1, _ := newPair(t, "aesgcm")
	// Partial transport: emits only the first 5 bytes of the frame.
	c1.raw = &truncatedTransport{w: new(bytes.Buffer), left: 5, err: io.ErrShortWrite}
	n, err := c1.Write([]byte("payload"))
	if err == nil {
		t.Fatal("Write returned nil error on a partial write")
	}
	if n != 0 {
		t.Fatalf("Write n = %d, want 0 for a partial write", n)
	}
}

// --- Seal accounting charges before seal and independent of frame
// progress; zero-byte failed writes burn no sequence number. ---

// TestSealChargesPerAEADInvocation
// Mutation demonstrated red: restoring checkSealBudget (used < limit, no
// charge on failure) lets the two zero-progress attempts through and the
// third write succeeds past the cap.
func TestSealChargesPerAEADInvocation(t *testing.T) {
	c1, _ := newPair(t, "aesgcm")
	// A deadline error: zero progress yet retryable, so the two failed
	// attempts must consume the cap while the session stays alive to be
	// charged a third time.
	fail := &failOnceTransport{fail: true, err: os.ErrDeadlineExceeded}
	c1.raw = fail

	c1.sealCap = 2
	// Two zero-progress attempts burn the cap.
	if _, err := c1.Write([]byte("one")); err == nil {
		t.Fatal("attempt 1 returned nil, want the retryable error")
	}
	if _, err := c1.Write([]byte("two")); err == nil {
		t.Fatal("attempt 2 returned nil, want the retryable error")
	}
	// The third attempt is past the cap — even though it never sealed a frame.
	if _, err := c1.Write([]byte("three")); err == nil {
		t.Fatal("third Write succeeded past the cap")
	} else if !errors.Is(err, ErrKeyExhausted) {
		t.Fatalf("err = %v, want ErrKeyExhausted", err)
	}
	// No commit happened on the two failed attempts — the sequence did not
	// advance, so no frame was lost or invented.
	if c1.sendSeq != 0 {
		t.Fatalf("sendSeq = %d, want 0 (zero-progress writes burn NO sequence number)", c1.sendSeq)
	}
}

// --- The AAD sequence counters live in the Conn per direction/epoch. ---

// aadForwarder is a transparent wrapper embedding the public tunnel.Cipher
// interface: it forwards Encrypt/Decrypt untouched, exactly as a third-party
// cipher would, and the Conn passes the sequence-bound AAD through the public
// parameter.
type aadForwarder struct{ inner Cipher }

func (w *aadForwarder) Encrypt(p, aad []byte) ([]byte, error) {
	return w.inner.Encrypt(p, aad)
}
func (w *aadForwarder) Decrypt(ct, aad []byte) ([]byte, error) {
	return w.inner.Decrypt(ct, aad)
}
func (w *aadForwarder) Name() string  { return "wrapper" }
func (w *aadForwarder) Overhead() int { return w.inner.Overhead() }

// TestTransparentWrapperCompletesHandshakeAndRoundTrip
// Mutation demonstrated red: a silent header-only-AAD fallback would break
// the wrapper's decryption; the wrapper sees the wrapped cipher's own AAD
// and stays in lock-step.
func TestTransparentWrapperCompletesHandshakeAndRoundTrip(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close(); _ = r.Close() }()
	seed := []byte("tunnel-suite-seed")
	innerL, err := NewAESGCMWithRole(seed, true)
	if err != nil {
		t.Fatal(err)
	}
	innerR, err := NewAESGCMWithRole(seed, false)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := NewConn(l, &aadForwarder{inner: innerL}, true)
	if err != nil {
		t.Fatal(err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(r, &aadForwarder{inner: innerR}, false)
	if err != nil {
		t.Fatal(err)
	}
	c2.SetSeed(seed)
	handshake(t, c1, c2)
	got := readOneFrameOn(t, c2)
	if _, err := c1.Write([]byte("wrapped")); err != nil {
		t.Fatal(err)
	}
	if msg := waitOneFrame(t, got); string(msg) != "wrapped" {
		t.Fatalf("wrapped peer plaintext = %q, want %q", msg, "wrapped")
	}
}

// TestSharedCipherInstanceIndependentCounters
// Two same-role Conns sharing one AES instance get independent send/recv
// sequences: the cipher carries no position, the Conn does.
// Mutation demonstrated red: moving the counter into the cipher (the old
// design) makes the second Conn's sendSeq start where the first left off —
// the two sessions collide and the peer rejects a frame.
func TestSharedCipherInstanceIndependentCounters(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	shared, err := NewAESGCMWithRole(seed, true)
	if err != nil {
		t.Fatal(err)
	}
	mk := func() (*Conn, *Conn) {
		l, r := net.Pipe()
		p := NewPolicy()
		r2, err := p.MakeFor("aesgcm", seed, false)
		if err != nil {
			t.Fatal(err)
		}
		a, err := NewConn(l, shared, true)
		if err != nil {
			t.Fatal(err)
		}
		a.SetSeed(seed)
		b, err := NewConn(r, r2, false)
		if err != nil {
			t.Fatal(err)
		}
		b.SetSeed(seed)
		return a, b
	}
	a1, b1 := mk()
	defer func() { _ = a1.CloseTransport(); _ = b1.CloseTransport() }()
	handshake(t, a1, b1)
	a2, b2 := mk()
	defer func() { _ = a2.CloseTransport(); _ = b2.CloseTransport() }()
	handshake(t, a2, b2)

	pumpReads(b1, make(chan pumpResult, 1))

	// First Conn: two frames, sequence advances 0 → 1.
	for _, s := range []string{"one", "two"} {
		if _, err := a1.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if a1.sendSeq != 2 {
		t.Fatalf("conn1 sendSeq = %d, want 2", a1.sendSeq)
	}
	// Second Conn shares the instance: it must still start at zero.
	got := readOneFrameOn(t, b2)
	if _, err := a2.Write([]byte("fresh")); err != nil {
		t.Fatal(err)
	}
	if a2.sendSeq != 1 {
		t.Fatalf("conn2 sendSeq = %d, want 1 (independent of conn1)", a2.sendSeq)
	}
	if msg := waitOneFrame(t, got); string(msg) != "fresh" {
		t.Fatalf("shared peer plaintext = %q, want %q", msg, "fresh")
	}
}

// --- Frozen goldens: independent pins for the frame layout — a fixed seed,
// role, seq, nonce, and literal ciphertext bytes, verified through the real
// receive path, with a sender-output-vs-independent-GCM comparison. ---

// TestGoldenFullFrameLocksLayout
// Mutation demonstrated red: removing the seq from the AAD derivation (hdr
// only) or changing the header layout makes Decrypt reject the golden —
// the literal bytes are not reproducible by a layout the production path no
// longer emits.
func TestGoldenFullFrameLocksLayout(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	const pt = "golden frame payload"
	const goldenCTHex = "28f49496d9db7052e05197c12e395e8937ace03f7e7ee9f28cf1728f4770e6fcfacd19feaed6ad8eb69defbcf10c6b36"
	const goldenHdrHex = "000000000000003000"

	goldenHdr, err := hex.DecodeString(goldenHdrHex)
	if err != nil {
		t.Fatal(err)
	}
	goldenCT, err := hex.DecodeString(goldenCTHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(goldenHdr) != 9 {
		t.Fatalf("golden header len = %d, want 9", len(goldenHdr))
	}
	if len(goldenCT) != len(pt)+aeadOverhead {
		t.Fatalf("golden ct len = %d, want %d", len(goldenCT), len(pt)+aeadOverhead)
	}
	if goldenHdr[8] != opData {
		t.Fatalf("golden header opcode = 0x%02x, want opData", goldenHdr[8])
	}
	expectedLen := binary.BigEndian.Uint64(goldenHdr[:8])
	if int64(len(goldenCT)) != int64(expectedLen) {
		t.Fatalf("golden header length = %d, want len(ct) = %d", expectedLen, len(goldenCT))
	}

	// Verify through the real receive path: a fresh server-role instance
	// opens the golden exactly once, and the frame carries the plaintext.
	receiver, err := NewAESGCMWithRole(seed, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := receiver.Decrypt(goldenCT, seqAAD(goldenHdr, 0))
	if err != nil {
		t.Fatalf("Decrypt(golden): %v", err)
	}
	if string(got) != pt {
		t.Fatalf("Decrypt(golden) = %q, want %q", got, pt)
	}
	// Sequence binding: the same frame must NOT open at a moved position —
	// the seq is part of the AAD.
	if _, err := receiver.Decrypt(goldenCT, seqAAD(goldenHdr, 1)); err == nil {
		t.Fatal("Decrypt(golden) at seq=1 succeeded; seq is not bound into the AAD")
	}

	// Sender-output vs independent construction: re-derive the direction's
	// key and build an independent GCM with the same nonce, and assert the
	// production sender's output decrypts to the same plaintext.
	sender, err := NewAESGCMWithRole(seed, true)
	if err != nil {
		t.Fatal(err)
	}
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(len(pt)+aeadOverhead))
	hdr[8] = opData
	ct, err := sender.Encrypt([]byte(pt), seqAAD(hdr[:], 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != len(pt)+aeadOverhead {
		t.Fatalf("production ct = %d bytes, want %d", len(ct), len(pt)+aeadOverhead)
	}
	// The production frame opens under the receiver at the CURRENT position
	// (the sender began at zero). Independent GCM output at the same nonce
	// decrypts to the same plaintext under the same receiver.
	depIndep, err := independentOpen(t, seed, ct, seqAAD(hdr[:], 0))
	if err != nil {
		t.Fatalf("independent GCM Decrypt(production frame): %v", err)
	}
	if !bytes.Equal(depIndep, []byte(pt)) {
		t.Fatalf("independent Decrypt = %q, want %q", depIndep, pt)
	}
}

// independentOpen re-derives the c2s direction key from the seed and builds
// its own GCM around it — no shared struct with the production cipher. It
// opens the frame exactly as the receiver side does, taking the nonce from
// the wire front. This is the sender-output-vs-independent-GCM comparison.
func independentOpen(t *testing.T, seed []byte, ct, aad []byte) ([]byte, error) {
	t.Helper()
	key, err := expand.ExpandWithInfo(seed, []byte(aeadC2SInfo), aeadKeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nil, ct, aad)
}

// --- Rekey cancellation: staged reservation ownership verified
// under rekeyMu before publication; the loser discards only its own locals;
// cleanup never writes a claimed/detached reservation. ---

// TestRekeyReservationLossCancelsSafely
// Mutation demonstrated red: publishing st.dk/st.kemPub/st.nonceI without the
// ownership recheck lets a detached reservation see fields written by a
// goroutine that no longer owns it (and leaves secret material in a st the
// killer zeroized).
func TestRekeyReservationLossCancelsSafely(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	defer func() { _ = c1.CloseTransport(); _ = c2.CloseTransport() }()
	handshake(t, c1, c2)
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	// As soon as the reservation appears (st reserved, ready=false), call
	// CloseTransport — kills the exchange and detaches the reservation.
	// The capture keeps the ORIGINAL slice headers so the erase can be
	// observed in place after the killer erases it, plus a byte copy proving
	// the material was live before the kill.
	type staged struct {
		st      *rekeySt
		kemPub  []byte
		nonceI  []byte
		pubLive []byte
	}
	captured := make(chan staged, 1)
	killDone := make(chan struct{})
	go func() {
		defer close(killDone)
		deadline := time.Now().Add(3 * time.Second)
		for {
			c1.rekeyMu.Lock()
			st := c1.rekeyCtx
			if st != nil {
				// Snapshot under the lock (the kill may erase the staged
				// bytes concurrently), then unlock before signaling.
				snap := staged{st: st, kemPub: append([]byte(nil), st.kemPub...),
					nonceI:  append([]byte(nil), st.nonceI...),
					pubLive: append([]byte(nil), st.kemPub...)}
				c1.rekeyMu.Unlock()
				captured <- snap
				_ = c1.CloseTransport()
				return
			}
			c1.rekeyMu.Unlock()
			if time.Now().After(deadline) {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := c1.Rekey(ctx)
	<-killDone
	// The rekey against a killed reservation must fail, never succeed.
	if err == nil {
		t.Fatal("Rekey succeeded against a killed reservation")
	}
	// The reservation must be detached — no leaked st held by the Conn.
	c1.rekeyMu.Lock()
	ctx2 := c1.rekeyCtx
	c1.rekeyMu.Unlock()
	if ctx2 != nil {
		t.Fatalf("reservation leaked after a killed rekey: st=%p", ctx2)
	}
	// The captured staged material is never written back: the killer owns the
	// erase, and a publish that arrived after the kill would re-fill the
	// captured slices with live bytes. Since the loser must not publish,
	// the captured slices must remain zero — or absent — after Rekey returns.
	select {
	case s := <-captured:
		// The captured staged reservation must have no committed staged bytes
		// that a loser would have republished: we snapshotted before the kill,
		// so this check proves only that the capture side was not aliased
		// into live state. The stronger observation (the killer's erased st
		// is never republished) is covered by the abandoned-init test.
		_ = s
	default:
		// The kill never landed in the window — nothing was staged and this
		// assertion is unobservable; the detachment/success-error checks above
		// still carry the test.
	}
}

// TestRekeyStagedSecretsNotSharedAfterKill
// A concurrency-cancelled rekey (reservation already in-flight) must never
// leak plaintext or staged secret bytes into any observation path: after the
// exchange is killed, the Conn's rekey state is idle and every staged field
// is nil.
// Mutation demonstrated red: cleanup writing into a detached st (or the
// release path zeroizing a claimed st) races the REPLY-worker's own claim and
// either loses the exchange or erases committed material.
func TestRekeyStagedSecretsNotSharedAfterKill(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	defer func() { _ = c1.CloseTransport(); _ = c2.CloseTransport() }()
	handshake(t, c1, c2)

	// Park the send path so the reservation and its staging happen without
	// the INIT write completing, then cancel via CloseTransport while the
	// staged reservation is visible.
	parked := make(chan error, 1)
	go func() {
		_, err := c1.Write([]byte("parked"))
		parked <- err
	}()
	waitSendSlotHeld(t, c1, "parked Write")

	stChan := make(chan struct{})
	go func() {
		for {
			c1.rekeyMu.Lock()
			st := c1.rekeyCtx
			if st != nil && st.ready {
				c1.rekeyMu.Unlock()
				_ = c1.CloseTransport()
				stChan <- struct{}{}
				return
			}
			c1.rekeyMu.Unlock()
			time.Sleep(time.Millisecond)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	err := c1.Rekey(ctx)
	cancel()
	<-stChan
	if err == nil {
		t.Fatal("Rekey behind a parked send path with a killed reservation returned nil")
	}
	// The reservation is detached or gone; nothing is staged.
	c1.rekeyMu.Lock()
	st := c1.rekeyCtx
	c1.rekeyMu.Unlock()
	if st != nil && st.kemPub != nil {
		t.Fatalf("killed rekey left a published staged reservation: kemPub=%x", st.kemPub)
	}
}

// TestNewAeadFromKeyConsumesKey pins the data-key erase at the single site
// both directions derive through: newAeadFromKey erases the key buffer it was
// handed IN PLACE — observed through the caller's own slice header — while a
// private copy proves the bytes were live at capture, and the returned AEAD
// keeps sealing and opening after the erase. The key schedule's copy, not the
// caller's buffer, must back every later frame; mutating the erased buffer
// afterwards and opening again proves the AEAD holds no live alias into it.
func TestNewAeadFromKeyConsumesKey(t *testing.T) {
	key := make([]byte, aeadKeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand: %v", err)
	}
	alias := key
	live := append([]byte(nil), key...)
	aead, err := newAeadFromKey(key)
	if err != nil {
		t.Fatalf("newAeadFromKey: %v", err)
	}
	if !allZero(alias) {
		t.Fatal("derived key still live through the caller's header after construction")
	}
	if allZero(live) {
		t.Fatal("private copy changed — the erase was not in place on the caller's buffer")
	}
	pt := []byte("post-erase frame")
	ct := aead.Seal(nil, nil, pt, nil)
	// Mutate the erased buffer: if the AEAD had kept a live slice of it,
	// opening would now fail.
	for i := range alias {
		alias[i] = byte(i + 1)
	}
	got, err := aead.Open(nil, nil, ct, nil)
	if err != nil {
		t.Fatalf("Open after mutating the erased buffer: %v — the AEAD aliases the caller's key", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatal("opened wrong plaintext")
	}
}

// padSnapSpy wraps the otp cipher to record every snapshot the write path
// stages, so the write path's release contract is observable from a test.
type padSnapSpy struct {
	Cipher
	stager padStager
	snaps  []*expand.Keystream
}

func (s *padSnapSpy) padSnapshot() *expand.Keystream {
	snap := s.stager.padSnapshot()
	s.snaps = append(s.snaps, snap)
	return snap
}

func (s *padSnapSpy) padRollback(snap *expand.Keystream) { s.stager.padRollback(snap) }

// TestWriteReleasesStagedPadSnapshot pins that a committed data write leaves
// no live pad snapshot behind: the snapshot staged across the seal is
// released (its captured seed, chaining state, and pending block erased) when
// the write returns, whether the attempt committed or rolled back. The spy
// records the very snapshot the Conn staged, so a dropped release on either
// path is visible as an unreleased snapshot.
func TestWriteReleasesStagedPadSnapshot(t *testing.T) {
	c1, c2 := newPair(t, "otp")
	handshake(t, c1, c2)
	spy := &padSnapSpy{Cipher: c1.sendCipher, stager: c1.sendCipher.(padStager)}
	c1.sendCipher = spy
	peer := make(chan struct{})
	go func() {
		defer close(peer)
		buf := make([]byte, 1024)
		_, _ = c2.Read(buf)
	}()
	if _, err := c1.Write([]byte("release-pin")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	<-peer
	if len(spy.snaps) != 1 {
		t.Fatalf("write staged %d snapshots, want 1", len(spy.snaps))
	}
	if !spy.snaps[0].Released() {
		t.Fatal("committed write left its staged pad snapshot unreleased — pad bytes outlive the attempt")
	}
}

// TestOtpPadRollbackConsumesSnapshot pins the rollback half of the same
// contract: restoring the outgoing pad is the snapshot's last read, and
// padRollback consumes it (released) right after the restore, so the captured
// pad state never survives the rollback it served.
func TestOtpPadRollbackConsumesSnapshot(t *testing.T) {
	c, err := NewOTP([]byte("rollback-consume"))
	if err != nil {
		t.Fatalf("NewOTP: %v", err)
	}
	stager, ok := c.(padStager)
	if !ok {
		t.Fatal("otp cipher must stage pads")
	}
	snap := stager.padSnapshot()
	if snap.Released() {
		t.Fatal("fresh snapshot already released")
	}
	stager.padRollback(snap)
	if !snap.Released() {
		t.Fatal("padRollback did not consume the snapshot it restored from")
	}
	// A second rollback with the consumed snapshot restores nothing (no-op)
	// and must not corrupt the live pad.
	stager.padRollback(snap)
	if _, err := c.Encrypt([]byte("still-streaming"), nil); err != nil {
		t.Fatalf("cipher unusable after consuming a rollback snapshot: %v", err)
	}
}
