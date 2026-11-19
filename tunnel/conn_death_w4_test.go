//go:build unix

package tunnel

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow"
)

// W4c (SPEC-W, H13/H14): the transport-read boundary tells the truth about
// how the peer died, publishes that death to parked control ops, and refuses
// to keep decoding a stream whose frame it already half-consumed.

// rawHandshakeResponder plays the server half of the wire handshake against
// rawHandshakeInitiator and then goes silent: the peer beyond it never reads
// or writes again, so control ops park exactly as they do against a wedged
// process.
func rawHandshakeResponder(rw io.ReadWriter, seed []byte) error {
	key, err := expand.ExpandWithInfo(seed, []byte(handshakeInfo), macSize)
	if err != nil {
		return err
	}
	nameField, err := readName(rw)
	if err != nil {
		return err
	}
	var nonce [nonceSize]byte
	if _, err := io.ReadFull(rw, nonce[:]); err != nil {
		return err
	}
	var mac1 [macSize]byte
	if _, err := io.ReadFull(rw, mac1[:]); err != nil {
		return err
	}
	mac2 := hmacSHA256(key, mac2Input(mac1[:], nameField))
	if err := writeName(rw, nameField); err != nil {
		return err
	}
	if _, err := rw.Write(mac2); err != nil {
		return err
	}
	var clientStatus [1]byte
	if _, err := io.ReadFull(rw, clientStatus[:]); err != nil {
		return err
	}
	var clientStatusMAC [macSize]byte
	if _, err := io.ReadFull(rw, clientStatusMAC[:]); err != nil {
		return err
	}
	final := handshakeOK
	wantStatus := hmacSHA256(key, macInput(nameField, nonce[:]))
	if !hmac.Equal(wantStatus, mac1[:]) || nameField != "aesgcm" ||
		clientStatus[0] != handshakeOK ||
		!hmac.Equal(clientStatusMAC[:], handshakeStatusMAC(key, clientStatus[0],
			nameField, "aesgcm", mac1[:], mac2)) {
		final = handshakeFail
	}
	finalMAC := handshakeFinalMAC(key, final, clientStatus[0], clientStatusMAC[:],
		mac1[:], mac2, nameField, "aesgcm")
	if _, err := rw.Write([]byte{final}); err != nil {
		return err
	}
	if _, err := rw.Write(finalMAC); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(rw, ack[:]); err != nil {
		return err
	}
	var ackMAC [macSize]byte
	if _, err := io.ReadFull(rw, ackMAC[:]); err != nil {
		return err
	}
	if final != handshakeOK || ack[0] != handshakeOK ||
		!hmac.Equal(ackMAC[:], handshakeAckMAC(key, ack[0], finalMAC,
			clientStatusMAC[:], mac1[:], mac2, nameField, "aesgcm")) {
		return errors.New("raw responder: handshake rejected")
	}
	return nil
}

// abruptCloseTCP closes with SO_LINGER on and a zero timeout: the kernel
// discards the socket state and sends RST, which is how a crashed or killed
// peer actually dies — no clean FIN, no EOF frame, often with unread frames
// still queued.
func abruptCloseTCP(t *testing.T, nc net.Conn) {
	t.Helper()
	tc, ok := nc.(*net.TCPConn)
	if !ok {
		t.Fatalf("abruptCloseTCP: %T is not a *net.TCPConn", nc)
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptLinger(int(fd), syscall.SOL_SOCKET, syscall.SO_LINGER,
			&syscall.Linger{Onoff: 1, Linger: 0})
	}); err != nil {
		t.Fatalf("Control: %v", err)
	}
	if serr != nil {
		t.Fatalf("SO_LINGER: %v", serr)
	}
	_ = tc.Close()
}

// tcpClientConn dials addr, completes the wire handshake as the initiator,
// and returns a real client Conn on the live socket. The test owns the
// listener and the accepted peer side, so nothing races this dial for the
// connection.
func tcpClientConn(t *testing.T, addr string, seed []byte) (*Conn, net.Conn) {
	t.Helper()
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := rawHandshakeInitiator(nc, seed); err != nil {
		_ = nc.Close()
		t.Fatalf("raw initiator: %v", err)
	}
	c1, err := NewConnWithPolicy(nc, NewPolicy(), "aesgcm", seed, true)
	if err != nil {
		_ = nc.Close()
		t.Fatalf("NewConnWithPolicy: %v", err)
	}
	return c1, nc
}

// TestAbruptPeerResetReadsBackTruncated pins the state=truncated contract
// against a real RST. A killed peer's socket resets the connection; the
// tunnel must classify that as truncation — sticky, and sticky across our own
// teardown. Before the fix the reset error passed through raw, so cmd/burrow
// saw no ErrTruncated in the end chain, the lifecycle's own Close followed,
// and the session could exit 0 ("V7: ErrTransportClosed is our own teardown")
// against a peer that died mid-stream without an EOF frame.
func TestAbruptPeerResetReadsBackTruncated(t *testing.T) {
	for _, atBoundary := range []bool{false, true} {
		name := "mid-body-peer" + "-queued"
		if atBoundary {
			name = "frame-boundary"
		}
		t.Run(name, func(t *testing.T) {
			seed := []byte("test-seed-42")
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()

			peer := make(chan error, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					peer <- err
					return
				}
				srv, err := NewConnWithPolicy(raw, NewPolicy(), "aesgcm", seed, false)
				if err != nil {
					_ = raw.Close()
					peer <- err
					return
				}
				if err := srv.Handshake(); err != nil {
					_ = raw.Close()
					peer <- err
					return
				}
				for _, msg := range []string{"one", "two", "three"} {
					if _, err := srv.Write([]byte(msg)); err != nil {
						peer <- err
						return
					}
				}
				if atBoundary {
					// Let the frames cross the wire so the client's death
					// lands exactly at a frame boundary, not mid-frame.
					time.Sleep(100 * time.Millisecond)
				}
				abruptCloseTCP(t, raw)
				peer <- nil
			}()

			c1, raw := tcpClientConn(t, ln.Addr().String(), seed)
			defer func() { _ = raw.Close() }()
			_ = peer

			var endErr error
			deadline := time.Now().Add(rawPeerWait)
			for {
				_, err := c1.Read(make([]byte, 16))
				if err != nil {
					endErr = err
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("client never observed the peer's abrupt death")
				}
			}
			if !errors.Is(endErr, ErrTruncated) {
				t.Fatalf("read after abrupt peer death = %v, want ErrTruncated (peer died with no EOF frame)", endErr)
			}
			// The exit-0 lie, pinned at the tunnel boundary: the lifecycle
			// always runs its own Close after the read loop ends (cmd logs a
			// close error — the transport is already dead, so one is
			// expected). Our own teardown must NOT reclassify the peer's
			// death as a clean local close: truncation outranks it
			// (clientSessionEnd checks it first, and V7 reserves
			// ErrTransportClosed for local ends).
			_ = c1.Close()
			if _, err := c1.Read(make([]byte, 16)); !errors.Is(err, ErrTruncated) {
				t.Fatalf("sticky read after local Close = %v, want ErrTruncated (a peer death stays truncation through teardown)", err)
			}
		})
	}
}

// TestTerminalDeathFailsFastParkedRekey pins the publish half: a Rekey
// parked waiting for REPLY must be released by the peer's terminal death,
// not left to burn its whole deadline. The raw peer answers the handshake and
// then never reads again, so the INIT goes into the socket buffer with no
// reply coming; the abrupt close then resets the connection while a reader
// (the shape every production session has) is running.
func TestTerminalDeathFailsFastParkedRekey(t *testing.T) {
	seed := []byte("test-seed-42")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		if err := rawHandshakeResponder(raw, seed); err != nil {
			_ = raw.Close()
			accepted <- nil
			return
		}
		accepted <- raw // parked forever: never read, never written again
	}()

	c1, raw := tcpClientConn(t, ln.Addr().String(), seed)
	defer func() { _ = raw.Close() }()
	peer := <-accepted
	if peer == nil {
		t.Fatal("raw responder handshake failed")
	}
	// The wire handshake already happened (raw responder); the Conn's own
	// admission flag has to reflect it or Rekey would only see the
	// pre-handshake reject.
	c1.markHandshakeDone()

	// Production always runs a reader alongside control ops.
	pumpReads(c1, make(chan pumpResult, 1))

	// Park Rekey well inside its deadline, then kill the peer.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	type outcome struct {
		err error
		el  time.Duration
	}
	done := make(chan outcome, 1)
	go func() {
		start := time.Now()
		err := c1.Rekey(ctx)
		done <- outcome{err, time.Since(start)}
	}()
	time.Sleep(250 * time.Millisecond) // INIT is on the wire; Rekey is parked
	killed := time.Now()
	abruptCloseTCP(t, peer)

	var res outcome
	select {
	case res = <-done:
	case <-time.After(rawPeerWait):
		t.Fatal("Rekey never returned")
	}
	if res.err == nil {
		t.Fatal("Rekey succeeded against a peer that died without replying")
	}
	if errors.Is(res.err, context.DeadlineExceeded) {
		t.Fatalf("Rekey burned its whole deadline instead of failing on the peer's death: %v", res.err)
	}
	if el := time.Since(killed); el > 15*time.Second {
		t.Fatalf("Rekey released %s after the peer died, want fail-fast", el)
	}
	if !errors.Is(res.err, ErrTruncated) && !errors.Is(res.err, ErrProtocol) {
		t.Fatalf("Rekey = %v, want the published terminal death (ErrTruncated)", res.err)
	}
}

// plainFrameConn builds a server-side Conn on a net.Pipe with the plain
// cipher (zero overhead, no handshake needed for raw frame tests), matching
// the established timeout-test shape in conn_test.go.
func plainFrameConn(t *testing.T, timeout time.Duration) (*Conn, net.Conn) {
	t.Helper()
	l, r := net.Pipe()
	t.Cleanup(func() { _ = l.Close() })
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewConn(r, cipher, false)
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadTimeout(timeout)
	return c, l
}

// TestZeroProgressHeaderTimeoutStaysRetryable pins the retryable half of the
// rule: a read timeout that consumed nothing left the stream at a frame
// boundary, so the decoder must keep waiting, not die. This is the liveness
// timeout every idle session rides — if it became terminal, idle peers would
// kill each other.
func TestZeroProgressHeaderTimeoutStaysRetryable(t *testing.T) {
	c, l := plainFrameConn(t, 50*time.Millisecond)

	start := time.Now()
	if _, err := c.Read(make([]byte, 8)); err == nil {
		t.Fatal("Read = nil, want a bounded timeout error")
	} else if errors.Is(err, ErrTruncated) || errors.Is(err, ErrProtocol) {
		t.Fatalf("zero-progress header timeout classified terminal: %v", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("timeout took %s, want bounded by the read deadline", el)
	}
	if c.isClosed() {
		t.Fatal("zero-progress timeout closed the session")
	}

	// Still aligned: a full frame written afterwards decodes exactly.
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], 3)
	hdr[8] = opData
	go func() { _ = writeAll(l, append(hdr[:], []byte("abc")...)) }()
	buf := make([]byte, 8)
	// The read deadline is 50ms, so retry until the goroutine's write lands:
	// each empty timeout is legal, and a phantom header parse would surface
	// as ErrProtocol or ErrFrameTooLarge instead of another clean timeout.
	deadline := time.Now().Add(rawPeerWait)
	for {
		n, err := c.Read(buf)
		switch {
		case err == nil:
			if string(buf[:n]) != "abc" {
				t.Fatalf("decoded %q, want %q (phantom header parse?)", buf[:n], "abc")
			}
			return
		case errors.Is(err, os.ErrDeadlineExceeded):
			if time.Now().After(deadline) {
				t.Fatal("frame never decoded after a zero-progress timeout")
			}
			if strings.Contains(err.Error(), "header") {
				// Retryable errors must not claim a partial-frame stage.
				t.Fatalf("retryable timeout names a frame stage: %v", err)
			}
		default:
			t.Fatalf("Read after zero-progress timeout = %v, want retryable", err)
		}
	}
}

// TestPartialHeaderTimeoutIsStickyNamed pins the terminal half: once bytes of
// a header are consumed, a read failure — even a timeout — desynchronized the
// stream forever. The failure must be sticky, name the stage it died in, and
// never be answered by re-reading the leftover bytes as a new header.
func TestPartialHeaderTimeoutIsStickyNamed(t *testing.T) {
	c, l := plainFrameConn(t, 50*time.Millisecond)
	go func() {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], 3)
		hdr[8] = opData
		_, _ = l.Write(hdr[:4]) // four of nine header bytes, then silence
	}()

	_, err := c.Read(make([]byte, 8))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("Read after partial header = %v, want sticky ErrTruncated", err)
	}
	if !strings.Contains(err.Error(), "header") {
		t.Fatalf("partial-header failure does not name the stage: %v", err)
	}
	// Sticky and stage-stable: later bytes must not resurrect the stream —
	// the leftover four header bytes must not be re-read as the start of a
	// new frame. The write runs on its own goroutine because nothing reads
	// after the decoder died.
	go func() {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], 3)
		hdr[8] = opData
		_, _ = l.Write(append(hdr[4:], []byte("abc")...))
	}()
	if _, err2 := c.Read(make([]byte, 8)); !errors.Is(err2, ErrTruncated) || err2.Error() != err.Error() {
		t.Fatalf("second Read = %v, want the same sticky failure %v", err2, err)
	}
	if err3 := c.fatal(); err3 == nil {
		t.Fatal("sticky decoder failure did not publish a terminal session state")
	}
}

// TestPartialBodyTimeoutIsStickyNamed is the body-stage twin: a frame whose
// ciphertext was half-read is unrecoverable, and the named stage tells the
// operator whether the peer lied about the length or died mid-payload.
func TestPartialBodyTimeoutIsStickyNamed(t *testing.T) {
	c, l := plainFrameConn(t, 50*time.Millisecond)
	go func() {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], 64)
		hdr[8] = opData
		_, _ = l.Write(append(hdr[:], bytes.Repeat([]byte{0xaa}, 10)...))
	}()

	_, err := c.Read(make([]byte, 128))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("Read after partial body = %v, want sticky ErrTruncated", err)
	}
	if !strings.Contains(err.Error(), "body") {
		t.Fatalf("partial-body failure does not name the stage: %v", err)
	}
	// Late bytes must not decode as anything: the decoder is dead and the
	// stream position is unrecoverable. (Own goroutine: nothing reads after
	// the death.)
	go func() {
		_, _ = l.Write(bytes.Repeat([]byte{0xbb}, 54))
	}()
	if _, err2 := c.Read(make([]byte, 128)); !errors.Is(err2, ErrTruncated) || err2.Error() != err.Error() {
		t.Fatalf("second Read = %v, want the same sticky failure %v", err2, err)
	}
}
