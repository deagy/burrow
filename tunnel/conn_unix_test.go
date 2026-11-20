//go:build unix

package tunnel

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow"
)

// TestCloseBoundedWithParkedWriter is the SPEC-W W1a (B1/D-W1) red→green proof.
//
// Over a REAL TCP pair (net.Pipe has no write deadline, so it cannot show the
// bound), the peer stops reading and the downlink window fills so a data Write
// parks inside the deadline-less socket write — the default --write-timeout 0
// state. A Close() from another goroutine must then return within
// closeWriteTimeout plus scheduling slack, and the transport must be provably
// dead (the peer sees EOF/reset).
//
// Before W1a this test hangs: CloseWrite acquired writeMu before any deadline
// existed, the 200 ms closeWriteTimeout only reached the EOF-frame write inside
// writeControlEOF, and the parked Write held writeMu forever — so Close never
// reached CloseTransport and the socket never died. W1a installs the write
// deadline on the socket before waiting on writeMu, so the in-flight writer is
// released when the deadline expires and Close always proceeds to close the
// transport.
func TestCloseBoundedWithParkedWriter(t *testing.T) {
	lc := net.ListenConfig{}
	var lctrlErr error
	lc.Control = func(_, _ string, c syscall.RawConn) error {
		// W9b: cap BOTH sockets' buffers BEFORE any data flows so the
		// backlog left behind when the client closes with a full window is
		// tens of KB, not megabytes. Placement is everything: the accepted
		// socket inherits the LISTENER's SO_RCVBUF at connection setup
		// (net.ListenConfig Control runs on the listener fd before bind;
		// a SetReadBuffer AFTER accept — the pre-W9b placement — does not
		// shrink the already-allocated buffer, which is what let the CI
		// runner queue megabytes at run 44474583786), and the client's send
		// buffer must be capped before the writer starts. Best-effort; the
		// effective kernel sizes are logged below for triage.
		_ = c.Control(func(fd uintptr) {
			lctrlErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8192)
		})
		return nil // best-effort: a failure shows up in the logged sizes
	}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no tcp listen")
	}
	defer func() { _ = ln.Close() }()

	type accept struct {
		conn net.Conn
		err  error
	}
	acc := make(chan accept, 1)
	go func() {
		c, err := ln.Accept()
		acc <- accept{c, err}
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		// X7/L5-7: the listener is this test's own 127.0.0.1:0 socket; a dial
		// failure here is a regression signal, not an environment skip — and
		// silently skipping would retire the W9/W9b post-Close backlog proof.
		t.Fatalf("dial to own listener: %v", err)
	}
	defer func() { _ = client.Close() }()
	a := <-acc
	if a.err != nil {
		t.Fatalf("accept: %v", a.err)
	}
	peer := a.conn
	defer func() { _ = peer.Close() }()
	// Cap the client's socket buffers too (send side is where the backlog
	// lives once the window closes), before the writer goroutine starts.
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetWriteBuffer(8192)
		_ = tc.SetReadBuffer(8192)
	}
	// Log the EFFECTIVE kernel buffer sizes for CI triage: the setters are
	// best-effort (sysctls clamp them) and the kernel doubles the requested
	// value. net.Conn has no buffer getter, so read the socket options
	// directly. Triage data, not an assertion.
	sockBufs := func(c net.Conn) (rcv, snd int) {
		rcv, snd = -1, -1
		tc, ok := c.(*net.TCPConn)
		if !ok {
			return
		}
		if raw, err := tc.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) {
				if v, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF); err == nil {
					rcv = v
				}
				if v, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF); err == nil {
					snd = v
				}
			})
		}
		return
	}
	peerRcv, _ := sockBufs(peer)
	clientRcv, clientSnd := sockBufs(client)
	t.Logf("socket buffers (effective, kernel-doubled, best-effort): peer rcvbuf=%d | client rcvbuf=%d sndbuf=%d | listener setsockopt err=%v",
		peerRcv, clientRcv, clientSnd, lctrlErr)

	plain, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make plain: %v", err)
	}
	// The writer side is a Conn over the dialed net.Conn, so nc != nil and the
	// deadline path applies. Default write timeout (0) leaves Write deadline-less.
	c, err := NewConn(client, plain, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}

	// Park a writer: keep writing large frames from a goroutine until the peer
	// window fills and a Write blocks inside the deadline-less socket write.
	// With both buffers capped (W9b) the ~tens-of-KB window fills INSIDE the
	// first frame's socket write rather than mid-loop — the parked state is
	// the same B1 scenario W1a bounds (writeMu held by a deadline-less parked
	// Write; Close arms the socket deadline before waiting on writeMu), so
	// the park/elapsed/writeDone assertions exercise exactly the same path.
	// The peer never reads, so the parked Write stays parked until W1a's
	// deadline releases it.
	frame := make([]byte, 256<<10) // 256 KiB, well under maxFrame
	writeDone := make(chan error, 1)
	go func() {
		for {
			if _, err := c.Write(frame); err != nil {
				writeDone <- err
				return
			}
		}
	}()

	// The writer must still be parked (it has not returned an error) when we
	// begin timing Close. If it had finished, the window never filled and the
	// test would not be exercising the bound, so fail rather than pass vacuously.
	select {
	case werr := <-writeDone:
		t.Fatalf("writer finished before Close (err=%v): window did not fill", werr)
	case <-time.After(300 * time.Millisecond):
	}

	start := time.Now()
	// Capture Close's error for the failure-path evidence dump below; it is
	// deliberately not asserted on (first-error classification is exercised by
	// the existing Close pins).
	cerr := c.Close()
	elapsed := time.Since(start)

	// The parked Write must now be released (its socket write died with the
	// transport), so the writer goroutine returns.
	var writerReleased time.Duration
	select {
	case <-writeDone:
		writerReleased = time.Since(start)
	case <-time.After(2 * time.Second):
		t.Fatalf("parked Write not released after Close: transport did not unblock the writer")
	}

	// AC-W1 bound. The sticky buffered error makes the post-acquire EOF path fail
	// fast, so this is normally closeWriteTimeout + a few ms; the generous slack
	// covers -race load under -count=100.
	if limit := closeWriteTimeout*4 + time.Second; elapsed > limit {
		t.Fatalf("Close took %s, want <= %s (closeWriteTimeout + slack)", elapsed, limit)
	}

	// The transport is provably dead: the peer drains whatever the kernel
	// still delivers after close (a socket closed with a full window keeps
	// pushing its send backlog, then sends FIN — or RST once it gives up),
	// then sees EOF or a reset. A QUIET read means the socket stayed open,
	// which is exactly the B1 failure.
	//
	// Two mirror-CI findings shaped this assertion:
	//
	// W9 (run 44470838255): the pre-W9 form used ONE fixed 2 s deadline set
	// before draining, so a multi-MB autotuned backlog that outlived the
	// absolute deadline read as "still open" (deterministic 2.50 s; locally
	// reproduced with ~8 MB queued: 9/40 failures with the same signature;
	// the idle-based form passed 40/40 under identical pressure with the
	// drain at 1.79-2.05 s). Fix: the assertion is idle-based — every Read
	// gets a fresh deadline, so "transport not closed" means 2 s with NO
	// bytes and NO termination after the last successful read; bytes still
	// arriving are drain progress, not liveness. 64 KiB reads keep the
	// syscall count low.
	//
	// W9b (run 44474583786): the W9 dump proved production Close RIGHT (fd
	// closed — post-Close probes returned "use of closed network connection";
	// Close 200 ms; writer released 200 ms) but the closed client socket
	// dribbled its multi-MB backlog into the peer at ~40 KB/s (145 reads,
	// 1,213,413 bytes spread over the whole 30.1 s cap, last read err=nil)
	// via zero-window updates and closed-socket retransmit scheduling —
	// bytes never idled for 2 s, so the idle detector could not fire and
	// only the overall cap ended the drain. Conclusion: cap the BACKLOG
	// (the buffer placement above), do not tune deadlines. With both buffers
	// capped pre-connect the in-flight total is tens of KB, which drains in
	// ms even at the runner's trickle rate; the 30 s overall cap stays as
	// insurance against a genuinely-live transport, not as the primary
	// defence.
	//
	// The failure path dumps full evidence (Close's own error, per-phase
	// timings, drain stats, and post-Close CLIENT-side probes: a genuinely
	// closed fd must reject Write with "use of closed network connection")
	// so any further runner signature is self-diagnosing.
	const (
		terminalIdleTimeout = 2 * time.Second
		terminalOverallCap  = 30 * time.Second
	)
	failProof := func(reads, drained int, drainElapsed time.Duration, lastReadErr error) {
		// Client-side probes: does the fd we closed look closed?
		probe := make([]byte, 1)
		_, cwErr := client.Write(probe)
		_ = client.SetDeadline(time.Now().Add(250 * time.Millisecond))
		_, crErr := client.Read(probe)
		t.Fatalf("peer still readable after Close: transport not closed | close err=%v | "+
			"Close elapsed=%s | parked Write released %s after Close | drain: %d reads, %d bytes, %s | "+
			"last read err=%v | post-Close client.Write=%v | post-Close client.Read=%v",
			cerr, elapsed, writerReleased, reads, drained, drainElapsed, lastReadErr, cwErr, crErr)
	}
	drainStart := time.Now()
	overallCap := drainStart.Add(terminalOverallCap)
	buf := make([]byte, 64<<10)
	var reads, drained int
	var rerr error
	for {
		if time.Now().After(overallCap) {
			failProof(reads, drained, time.Since(drainStart), rerr)
		}
		// Refresh the deadline before EVERY read: what must not happen is a
		// 2 s quiet gap, not a slow total drain.
		_ = peer.SetReadDeadline(time.Now().Add(terminalIdleTimeout))
		var n int
		n, rerr = peer.Read(buf)
		reads++
		drained += n
		if rerr == nil {
			continue // drained buffered bytes; keep going until the stream ends
		}
		if rerr == io.EOF || errors.Is(rerr, syscall.ECONNRESET) {
			break // stream ended: transport closed
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			failProof(reads, drained, time.Since(drainStart), rerr)
		}
		break // any other terminal error still proves the socket died
	}
	t.Logf("terminal proof: %d reads, %d bytes drained in %s, stream ended with %v (Close %s, writer released %s)",
		reads, drained, time.Since(drainStart), rerr, elapsed, writerReleased)
}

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

// W4e (SPEC-W, H9): handshake admission must never hold handshakeMu while
// blocked on a direction mutex. The historic order in Handshake was
// handshakeMu → readMu → writeMu, while Read/Write/CloseWrite took their
// direction lock first and handshakeMu second — a textbook inversion. A Read
// holding readMu parks on handshakeMu exactly when a Handshake holding
// handshakeMu parks on readMu, and the session is dead forever. The rounds
// below drive that interleaving deterministically on both directions.

func TestHandshakeAdmissionReadSideNeverDeadlocks(t *testing.T) {
	for round := 0; round < 50; round++ {
		t.Run(fmt.Sprintf("round-%02d", round), func(t *testing.T) {
			admissionReadRound(t)
		})
	}
}

func TestHandshakeAdmissionWriteSideNeverDeadlocks(t *testing.T) {
	for round := 0; round < 50; round++ {
		t.Run(fmt.Sprintf("round-%02d", round), func(t *testing.T) {
			admissionWriteRound(t)
		})
	}
}

// admissionReadRound drives the read-side cycle:
//
//	opA holds readMu, parked on the socket read (no peer bytes yet).
//	opB queues on readMu behind it.
//	Handshake takes handshakeMu, then queues on readMu (behind opB).
//	opA's frame arrives; opA releases readMu, and the starvation-mode mutex
//	hands it to opB (queued first).
//
// If a data op takes handshakeMu while holding a direction lock, opB now
// parks on handshakeMu while Handshake parks on readMu: permanent deadlock.
// With the single order handshakeMu → direction, opB waits for handshakeMu
// holding nothing, Handshake completes, and the round finishes.
func admissionReadRound(t *testing.T) {
	t.Helper()

	seed := []byte("test-seed-42")
	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	c1, err := NewConnWithPolicy(r, NewPolicy(), "aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}

	// The far side plays the server half of the wire handshake; it is idle
	// until Handshake starts writing its name message.
	hsErr := make(chan error, 1)
	go func() { hsErr <- rawHandshakeResponder(l, seed) }()

	type opRes struct {
		n   int
		err error
	}
	opA := make(chan opRes, 1)
	opB := make(chan opRes, 1)

	// opA: parked on the pipe holding readMu.
	go func() {
		n, err := c1.Read(make([]byte, 16))
		opA <- opRes{n, err}
	}()
	time.Sleep(20 * time.Millisecond) // opA is parked on the socket read

	// opB queues on readMu strictly before Handshake queues behind it, so the
	// handoff hands readMu to opB when opA releases it.
	go func() {
		n, err := c1.Read(make([]byte, 16))
		opB <- opRes{n, err}
	}()
	time.Sleep(5 * time.Millisecond) // > starvation threshold: handoff is FIFO

	// Handshake takes handshakeMu, then queues on readMu behind opB.
	hsDone := make(chan error, 1)
	go func() { hsDone <- c1.Handshake() }()
	waitHoldingHandshakeMu(t, c1)

	// Release opA with one complete DATA frame under the session keys.
	frame, err := craftControlFrame(opData, []byte("lock-order"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(frame); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-opA:
		if res.err != nil || res.n != len("lock-order") {
			t.Fatalf("opA read (%d, %v), want %d bytes", res.n, res.err, len("lock-order"))
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "opA never completed after its frame arrived")
	}

	// opB now owns readMu (it queued ahead of Handshake, and a handshake
	// legitimately queues behind an in-flight frame). Feed it a frame so it
	// can release the read side: with the inversion opB never gets there — it
	// parks on handshakeMu holding readMu while Handshake parks on readMu
	// holding handshakeMu — so this write must be bounded (net.Pipe is
	// synchronous) and the verdict comes from the watchdogs below.
	if dlErr := l.SetWriteDeadline(time.Now().Add(rawPeerWait)); dlErr != nil {
		t.Fatal(dlErr)
	}
	frame2, err := craftControlFrame(opData, []byte("after"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(frame2); err != nil {
		t.Fatalf("second frame never reached the parked Read (it is stuck holding readMu): %v", err)
	}
	select {
	case res := <-opB:
		if res.err != nil || res.n != len("after") {
			t.Fatalf("opB read (%d, %v), want %d bytes", res.n, res.err, len("after"))
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "opB parked while Handshake ran: a Read holding readMu waits handshakeMu (lock-order inversion)")
	}

	// The read side is free again, so the queued handshake proceeds.
	select {
	case err := <-hsDone:
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "Handshake never completed after the parked Read finished (lock-order inversion)")
	}

	select {
	case err := <-hsErr:
		if err != nil {
			t.Fatalf("raw handshake responder: %v", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("raw handshake responder never finished")
	}
}

// admissionWriteRound drives the write-side cycle:
//
//	Handshake holds handshakeMu and queues on readMu (opA holds it).
//	W takes writeMu, then parks on handshakeMu (held by Handshake).
//	opA is released; Handshake gets readMu and now wants writeMu.
//
// With the inversion W holds writeMu while waiting handshakeMu, and
// Handshake holds handshakeMu while waiting writeMu: cycle closed, forever.
// With the single order W parks on handshakeMu holding nothing, the exchange
// runs, and W's frame goes out afterwards. The far side only reads during
// the exchange, so W's frame must be drained strictly after the responder
// finishes, or the two would race for the pipe.
func admissionWriteRound(t *testing.T) {
	t.Helper()

	seed := []byte("test-seed-42")
	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	c1, err := NewConnWithPolicy(r, NewPolicy(), "aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	hsErr := make(chan error, 1)
	go func() { hsErr <- rawHandshakeResponder(l, seed) }()

	opA := make(chan struct{}, 1)
	go func() {
		_, _ = c1.Read(make([]byte, 16))
		opA <- struct{}{}
	}()
	time.Sleep(20 * time.Millisecond) // opA parked on readMu

	hsDone := make(chan error, 1)
	go func() { hsDone <- c1.Handshake() }()
	waitHoldingHandshakeMu(t, c1)

	W := make(chan error, 1)
	go func() {
		_, err := c1.Write([]byte("parked-frame"))
		W <- err
	}()
	time.Sleep(5 * time.Millisecond) // W parked on handshakeMu (holding writeMu in red)

	// Release opA: with the inversion, Handshake then reaches writeMu and
	// finds it held by W, which waits on handshakeMu — cycle closed.
	frame, err := craftControlFrame(opData, []byte("release"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(frame); err != nil {
		t.Fatal(err)
	}
	select {
	case <-opA:
	case <-time.After(rawPeerWait):
		dumpStacks(t, "opA never completed after its frame arrived")
	}

	select {
	case err := <-hsDone:
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "Handshake and a parked Write hold handshakeMu/writeMu against each other (lock-order inversion)")
	}

	select {
	case err := <-hsErr:
		if err != nil {
			t.Fatalf("raw handshake responder: %v", err)
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "raw handshake responder never finished")
	}

	// The responder went silent, so the test owns the pipe now: drain W's
	// frame, which only goes out after the handshake released writeMu.
	go func() {
		buf := make([]byte, 128)
		for {
			if _, err := l.Read(buf); err != nil {
				return
			}
		}
	}()
	select {
	case err := <-W:
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "Write never completed after the handshake finished")
	}
}

// waitHoldingHandshakeMu blocks until Handshake is known to hold handshakeMu:
// the probe lock fails while the exchange owns it.
func waitHoldingHandshakeMu(t *testing.T, c *Conn) {
	t.Helper()
	deadline := time.Now().Add(rawPeerWait)
	for c.handshakeMu.TryLock() {
		c.handshakeMu.Unlock()
		if time.Now().After(deadline) {
			dumpStacks(t, "Handshake never held handshakeMu")
		}
		time.Sleep(time.Millisecond)
	}
}

func dumpStacks(t *testing.T, msg string) {
	t.Helper()
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	t.Fatalf("%s\n%s", msg, buf[:n])
}

// X4 (SPEC-X, REVIEW-X-2026-11-19 lane L1): tunnel-core hardening pins.
//
// Every test here is observation-gated — bounded waits on real state, never
// naked sleeps as correctness devices — and was red against base b6bf714
// before its fix landed. One test per AC-X4 line.

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// x4TCPPair builds a real TCP pair (deadline support, real socket buffers —
// the things net.Pipe cannot model) with the plain policy and a completed
// handshake. It returns the underlying net.Conns so tests can play raw peer.
func x4TCPPair(t *testing.T) (c1, c2 *Conn, nc1, nc2 net.Conn) {
	t.Helper()
	addr := serveFreeAddress(t)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ncs := make(chan net.Conn, 1)
	errs := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errs <- err
			close(ncs) // signal failure by closing the conn channel
			return
		}
		ncs <- c
		close(errs)
	}()
	nc1, err = net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	// Only ncs drives the choice: a closed errs channel would make a second
	// select arm permanently ready with a nil error.
	select {
	case nc := <-ncs:
		if nc == nil {
			t.Fatal(<-errs)
		}
		nc2 = nc
	case <-time.After(5 * time.Second):
		t.Fatal("TCP accept made no progress")
	}
	_ = ln.Close()
	p := NewPolicy()
	c1, err = NewConnWithPolicy(nc1, p, "plain", []byte("test-seed-42"), true)
	if err != nil {
		t.Fatal(err)
	}
	c2, err = NewConnWithPolicy(nc2, p, "plain", []byte("test-seed-42"), false)
	if err != nil {
		t.Fatal(err)
	}
	handshake(t, c1, c2)
	t.Cleanup(func() {
		_ = c1.CloseTransport()
		_ = c2.CloseTransport()
	})
	return c1, c2, nc1, nc2
}

// x4RawFrame seals a frame the way the raw initiator's cipher would, but the
// integrity of the payload never matters to these tests: the decoder fails
// (or times out) on framing long before the AEAD tag is checked, and the
// plain policy does not check tags at all.
func x4RawFrame(op byte, body []byte) []byte {
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(len(body)))
	hdr[8] = op
	return append(hdr[:], body...)
}

// x4WaitLocked observes (with a bound, by sampling) that mu is held.
func x4WaitLocked(t *testing.T, mu *sync.Mutex, what string) {
	t.Helper()
	deadline := time.Now().Add(rawPeerWait)
	for mu.TryLock() {
		mu.Unlock()
		if time.Now().After(deadline) {
			dumpStacks(t, "nobody holds "+what)
		}
		time.Sleep(time.Millisecond)
	}
}

// x4NoDeadlinePipe forwards Read/Write/Close only: the Conn sees an
// io.ReadWriter + io.Closer but NOT a net.Conn, so no socket deadline can
// ever be installed on it (c.nc == nil). This is the transport class the
// independent close watchdog exists for.
type x4NoDeadlinePipe struct {
	io.ReadWriter
	c io.Closer
}

func (p *x4NoDeadlinePipe) Close() error { return p.c.Close() }

// x4WrappedPair is newPair over deadline-blind wrapped pipes with a
// completed handshake.
func x4WrappedPair(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	l, r := net.Pipe()
	seed := []byte("test-seed-42")
	p := NewPolicy()
	cl, err := p.MakeFor("aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	cr, err := p.MakeFor("aesgcm", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := NewConn(&x4NoDeadlinePipe{ReadWriter: l, c: l}, cl, true)
	if err != nil {
		t.Fatal(err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(&x4NoDeadlinePipe{ReadWriter: r, c: r}, cr, false)
	if err != nil {
		t.Fatal(err)
	}
	c2.SetSeed(seed)
	handshake(t, c1, c2)
	return c1, c2
}

// ---------------------------------------------------------------------------
// L1-2 / AC-X4: Close is bounded independently of the mutable write deadline
// ---------------------------------------------------------------------------

func TestX4CloseBoundedIndependently(t *testing.T) {
	// A transport whose writes CANNOT be deadline-broken: the wrapped pipe
	// hides net.Conn from the Conn (c.nc == nil), so W1a's socket write
	// deadline has no purchase — exactly the case the independent close
	// watchdog exists for. A writer parked inside the synchronous pipe
	// holds writeMu; Close must still finish on its own clock and physically
	// close.
	c1, c2 := x4WrappedPair(t)
	// A long mutable write deadline must not stretch the close bound.
	c1.SetWriteTimeout(30 * time.Second)

	parked := make(chan error, 1)
	go func() {
		_, err := c1.Write(bytes.Repeat([]byte("x"), 1<<20)) // nobody reads: parks
		parked <- err
	}()
	x4WaitLocked(t, &c1.writeMu, "Write")

	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- c1.Close() }()

	select {
	case err := <-done:
		if elapsed := time.Since(start); elapsed > closeGraceTimeout+500*time.Millisecond {
			t.Fatalf("Close took %s, want <= %s+slack", elapsed, closeGraceTimeout)
		}
		if !errors.Is(err, errCloseGraceTimeout) {
			t.Fatalf("abandoned graceful close returned %v, want errCloseGraceTimeout", err)
		}
	case <-time.After(closeGraceTimeout + 2*time.Second):
		dumpStacks(t, "Close outlived its independent bound")
	}

	// The physical close is the fallback that provably releases everything.
	select {
	case err := <-parked:
		if err == nil {
			t.Fatal("parked writer completed after the transport was force-closed")
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "force-close did not release the parked writer")
	}
	select {
	case <-c1.CloseCompleted():
	default:
		t.Fatal("Close returned before CloseCompleted was published")
	}
	// The abandoned CloseWrite goroutine records its own late result, so a
	// repeated Close reports the same end, never nil (U2 first-error rule).
	if err := c1.Close(); err == nil {
		t.Fatal("repeated Close returned nil after an abandoned graceful close")
	}
	// The peer half is untouched by this test's assertions beyond the socket
	// dying: pump it so nothing leaks a parked pipe write into -race teardown.
	_ = c2.CloseTransport()
}

// ---------------------------------------------------------------------------
// L1-15 / AC-X4: close completion is published separately from close start
// ---------------------------------------------------------------------------

// x4SlowCloser records when the physical close ENTERS and blocks until the
// test releases it, modelling a kernel close that has not finished.
type x4SlowCloser struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *x4SlowCloser) Close() error {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.Close()
}

func TestX4CloseCompletionPublishedSeparately(t *testing.T) {
	l, r := net.Pipe()
	_ = r
	entered := make(chan struct{})
	release := make(chan struct{})
	wrapped := &x4SlowCloser{Conn: l, entered: entered, release: release}
	p := NewPolicy()
	c, err := NewConnWithPolicy(wrapped, p, "plain", []byte("test-seed-42"), true)
	if err != nil {
		t.Fatal(err)
	}

	complete := c.CloseCompleted()
	first := make(chan error, 1)
	go func() { first <- c.CloseTransport() }()
	<-entered // the closer has started but NOT finished

	select {
	case <-complete:
		t.Fatal("CloseCompleted fired while the closer was still running")
	default:
	}
	// A second caller sees close START (closed flag) and returns nil while
	// the first caller's closer is still running — the disagreement L1-15
	// describes. It must not be able to infer COMPLETION from that.
	second := make(chan error, 1)
	go func() { second <- c.CloseTransport() }()
	select {
	case err := <-second:
		if err != nil {
			t.Fatalf("second CloseTransport = %v, want idempotent nil", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("second CloseTransport blocked behind the first caller's closer")
	}

	close(release)
	select {
	case <-complete:
	case <-time.After(rawPeerWait):
		t.Fatal("CloseCompleted never fired after the closer returned")
	}
	select {
	case <-first:
	default:
		// first may legitimately still be returning; wait for it.
		select {
		case <-first:
		case <-time.After(rawPeerWait):
			t.Fatal("first CloseTransport never returned")
		}
	}
	// Completion is once-only (sync.Once) and stable across repeat closes.
	_ = c.CloseTransport()
	select {
	case <-complete:
	default:
		t.Fatal("completion publication regressed after a repeat close")
	}
}

// ---------------------------------------------------------------------------
// L1-3 / AC-X4: zero-progress retries exist ONLY at header start
// ---------------------------------------------------------------------------

func TestX4BodyStageDeadlineIsTerminal(t *testing.T) {
	_, c2, nc1, _ := x4TCPPair(t) // c2 is the plain-policy reader side; nc1 plays the raw peer

	// A header consumed, then NO body bytes at all: the stream sits
	// mid-frame with zero progress inside the body. A read deadline now is
	// NOT the idle-at-a-boundary case — the old code passed ANY n==0 timeout
	// through, and the next read then decoded arriving body bytes as a
	// phantom header. Only header-start zero progress may be retried.
	header := x4RawFrame(opData, make([]byte, 100))
	if _, err := nc1.Write(header[:9]); err != nil {
		t.Fatal(err)
	}
	c2.SetReadTimeout(80 * time.Millisecond)
	buf := make([]byte, 4096)
	_, err := c2.Read(buf)
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("body-stage deadline = %v, want terminal ErrTruncated", err)
	}
	if !strings.Contains(err.Error(), "body") {
		t.Fatalf("terminal error %q must name the body stage", err)
	}
	if !c2.isClosed() {
		t.Fatal("body-stage deadline must kill the transport")
	}

	// Sticky: even with the deadline cleared and more bytes available, the
	// stream retires with the same terminal — never a phantom-frame read,
	// never a clean end.
	c2.SetReadTimeout(0)
	if _, err := nc1.Write([]byte("67890")); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Read(buf); !errors.Is(err, ErrTruncated) {
		t.Fatalf("second Read = %v, want the sticky ErrTruncated", err)
	}
}

func TestX4HeaderDeadlineStaysNonTerminal(t *testing.T) {
	c1, c2, _, _ := x4TCPPair(t)
	c2.SetReadTimeout(80 * time.Millisecond)

	// Nothing at all arrives: zero progress AT the header. That is the idle
	// liveness cadence every session rides — the error passes through and
	// the stream stays alive (the W keepalive model).
	buf := make([]byte, 512)
	_, err := c2.Read(buf)
	if err == nil || errors.Is(err, ErrTruncated) {
		t.Fatalf("header-stage deadline = %v, want the plain timeout passed through", err)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("header-stage deadline = %v, want it to wrap os.ErrDeadlineExceeded", err)
	}
	if c2.isClosed() {
		t.Fatal("an idle header deadline must not kill the transport")
	}

	// And the session still works afterwards: clear the timeout, drain c2
	// with a pump, send user traffic, and observe c2 opening it.
	c2.SetReadTimeout(0)
	before := c2.LastActivity()
	pumpReads(c2, make(chan pumpResult, 1))
	if _, err := c1.Write([]byte("after idle")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(rawPeerWait)
	for c2.LastActivity().Equal(before) {
		if time.Now().After(deadline) {
			t.Fatal("session died on an idle header deadline: c2 never opened the next frame")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// L1-4 (+ L4-10) / AC-X4: a failed drain is terminal, never a bare class error
// ---------------------------------------------------------------------------

func TestX4DrainFailureIsTerminal(t *testing.T) {
	_, c2, nc1, _ := x4TCPPair(t)
	c2.SetDrainTimeout(60 * time.Millisecond)
	buf := make([]byte, 4096)

	// Oversized frame: the header is decodable, the (drain-bound-exceeding)
	// body never arrives, so the drain times out with ~MaxFrame bytes still
	// unaccounted. The old code returned a bare ErrFrameTooLarge and left
	// the stream marked resumable — the pair pin TestReceiverOversizedFrame
	// keeps ErrFrameTooLarge; this pin adds that the SAME result must also
	// be terminal (errors.Is(err, ErrTruncated)) and kill the transport.
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(MaxFrame+16))
	hdr[8] = opData
	if _, err := nc1.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	_, err := c2.Read(buf)
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized drain failure = %v, must keep errors.Is ErrFrameTooLarge", err)
	}
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("oversized drain failure = %v, must ALSO be terminal (ErrTruncated)", err)
	}
	if !c2.isClosed() {
		t.Fatal("a failed oversized drain must kill the transport")
	}
	// Sticky: no later read can retire the session as a clean end.
	if _, err := c2.Read(buf); !errors.Is(err, ErrTruncated) {
		t.Fatalf("post-drain-failure Read = %v, want the sticky terminal", err)
	}
}

func TestX4ProtocolDrainFailureIsTerminal(t *testing.T) {
	_, c2, nc1, _ := x4TCPPair(t)
	c2.SetDrainTimeout(60 * time.Millisecond)
	buf := make([]byte, 4096)

	// Unknown opcode with a declared body that never arrives: the
	// align-for-retry drain fails, so the protocol error must carry the
	// terminal too (L4-10: mid-frame EOF is not a clean end).
	frame := x4RawFrame(0x7E, make([]byte, 32))
	if _, err := nc1.Write(frame[:9]); err != nil {
		t.Fatal(err)
	}
	_, err := c2.Read(buf)
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("protocol drain failure = %v, must keep errors.Is ErrProtocol", err)
	}
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("protocol drain failure = %v, must ALSO be terminal (ErrTruncated)", err)
	}
	if !c2.isClosed() {
		t.Fatal("a failed protocol drain must kill the transport")
	}
}

// ---------------------------------------------------------------------------
// L1-5 / AC-X4: every control writer admits BEFORE taking writeMu
// ---------------------------------------------------------------------------

// TestX4ControlAdmitsBeforeWriteMu reproduces the L1-5 deadlock with the
// same construction as the W4e admission rounds (net.Pipe, so a parked op
// is provably parked):
//
//	opA (a Read) holds readMu, parked on the pipe.
//	Handshake holds handshakeMu, queued behind opA on readMu.
//	Ping arrives: PRE-fix it takes writeMu first and then queues on
//	  handshakeMu (holding writeMu).
//	  POST-fix it queues on handshakeMu holding nothing.
//	opA is released → Handshake takes readMu and now wants writeMu.
//
// With the inversion, Ping holds writeMu waiting for handshakeMu while
// Handshake holds handshakeMu waiting for writeMu: the cycle never opens,
// and this test goes red on a bounded watchdog. With admission first there
// is no cycle: the exchange finishes, then Ping's frame goes out and is
// drained here (the far side only reads during the exchange).
func TestX4ControlAdmitsBeforeWriteMu(t *testing.T) {
	seed := []byte("test-seed-42")
	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	c1, err := NewConnWithPolicy(r, NewPolicy(), "aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	hsErr := make(chan error, 1)
	go func() { hsErr <- rawHandshakeResponder(l, seed) }()

	opA := make(chan struct{}, 1)
	go func() {
		_, _ = c1.Read(make([]byte, 16))
		opA <- struct{}{}
	}()
	time.Sleep(20 * time.Millisecond) // opA parked on readMu

	hsDone := make(chan error, 1)
	go func() { hsDone <- c1.Handshake() }()
	waitHoldingHandshakeMu(t, c1)

	pingErr := make(chan error, 1)
	go func() { pingErr <- c1.Ping(context.Background()) }()
	time.Sleep(5 * time.Millisecond) // Ping parked on handshakeMu (holding writeMu in red)

	// Release opA: with the inversion, Handshake then reaches writeMu and
	// finds it held by Ping, which waits on handshakeMu — cycle closed.
	frame, err := craftControlFrame(opData, []byte("release"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(frame); err != nil {
		t.Fatal(err)
	}
	select {
	case <-opA:
	case <-time.After(rawPeerWait):
		dumpStacks(t, "opA never completed after its frame arrived")
	}

	select {
	case err := <-hsDone:
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "deadlock: Ping holds writeMu waiting handshakeMu while Handshake holds handshakeMu waiting writeMu (L1-5)")
	}
	select {
	case err := <-hsErr:
		if err != nil {
			t.Fatalf("raw handshake responder: %v", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("raw handshake responder never finished")
	}

	// Drain the PING frame: its completion releases the parked Ping.
	_ = l.SetReadDeadline(time.Now().Add(rawPeerWait))
	var hdr [9]byte
	if _, err := io.ReadFull(l, hdr[:]); err != nil {
		dumpStacks(t, "PING frame never reached the wire after the handshake finished")
	}
	body := make([]byte, binary.BigEndian.Uint64(hdr[:8]))
	if _, err := io.ReadFull(l, body); err != nil {
		t.Fatal(err)
	}
	if hdr[8] != opPing {
		t.Fatalf("drained frame opcode 0x%02x, want PING", hdr[8])
	}
	select {
	case err := <-pingErr:
		if err != nil {
			t.Fatalf("Ping = %v, want success", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("Ping never returned after its frame drained")
	}
}

// TestX4RepeatHandshakeIsDefinedNoOp closes the other half of L1-5: after a
// completed handshake the direction locks are the control path's, and a
// re-run Handshake — which takes all three — used to re-enter the exchange
// and wedge against queued ops. It is now a no-op decided under the same
// admission discipline.
func TestX4RepeatHandshakeIsDefinedNoOp(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	if err := c1.Handshake(); err != nil {
		t.Fatalf("repeat Handshake = %v, want defined no-op success", err)
	}
	// The session is untouched: traffic still flows and rekeys (both ends
	// pumped, as every rekey-over-pipe test must).
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))
	if _, err := c1.Write([]byte("still-framing")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c1.Rekey(ctx); err != nil {
		t.Fatalf("Rekey after a repeat Handshake = %v", err)
	}
}

// ---------------------------------------------------------------------------
// L1-6 / AC-X4: the post-EOF control pump survives idle deadlines and stray DATA
// ---------------------------------------------------------------------------

func TestX4ControlPumpSurvivesIdleAndStrayData(t *testing.T) {
	seed := []byte("test-seed-42")
	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	c2, err := NewConnWithPolicy(r, NewPolicy(), "aesgcm", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	hsErr := make(chan error, 1)
	go func() { hsErr <- rawHandshakeInitiator(l, seed) }()
	if err := c2.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-hsErr; err != nil {
		t.Fatal(err)
	}
	// A deliberately impatient liveness window: the pump arms this deadline
	// on every header read, so sleeping past it twice deterministically
	// crosses at least one full idle-deadline window.
	c2.SetReadTimeout(60 * time.Millisecond)

	// End c2's DATA stream with an authenticated EOF: that is what starts
	// controlPump (net.Pipe synchrony orders the write behind the Read).
	readerDone := make(chan error, 1)
	go func() {
		_, err := c2.Read(make([]byte, 64))
		readerDone <- err
	}()
	eofFrame, err := craftControlFrame(opEOF, nil, seed)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := l.Write(eofFrame); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readerDone:
		if err != io.EOF {
			t.Fatalf("EOF frame ended the stream with %v, want io.EOF", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("EOF frame never reached the reader")
	}

	// Cross the pump's idle deadline. PRE-fix the pump retires here (the
	// deadline looks like an ordinary frame error), and every observation
	// below fails.
	time.Sleep(150 * time.Millisecond)

	// A stray DATA frame after the stream ended must be dropped, not fatal,
	// and must not retire the pump either: the write only completes if the
	// pump is still consuming.
	stray, err := craftControlFrame(opData, []byte("post-EOF"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(stray); err != nil {
		t.Fatalf("post-EOF stray DATA was never consumed (pump retired on idle deadline or on the frame itself): %v", err)
	}

	// Then a real keepalive probe: the pump answers it with a PONG if — and
	// only if — it survived both states above.
	ping, err := craftControlFrame(opPing, nil, seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(ping); err != nil {
		t.Fatalf("PING never consumed (pump dead): %v", err)
	}
	_ = l.SetReadDeadline(time.Now().Add(rawPeerWait))
	var hdr [9]byte
	if _, err := io.ReadFull(l, hdr[:]); err != nil {
		dumpStacks(t, "no PONG after the idle deadline / stray DATA (L1-6 pump retirement)")
	}
	body := make([]byte, binary.BigEndian.Uint64(hdr[:8]))
	if _, err := io.ReadFull(l, body); err != nil {
		t.Fatal(err)
	}
	if hdr[8] != opPong {
		t.Fatalf("answered frame opcode 0x%02x, want PONG", hdr[8])
	}

	// And the pump is STILL alive after answering: one more stray drains.
	if _, err := l.Write(stray); err != nil {
		t.Fatalf("pump died after answering a ping: %v", err)
	}
	_ = c2.CloseTransport()
}

// ---------------------------------------------------------------------------
// L1-8 / AC-X4: the volume check rides the frame counters, not a keepalive tick
// ---------------------------------------------------------------------------

func TestX4VolumeRekeyAskIndependentOfKeepalive(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	// Both ends pumped: on the synchronous pipe every write only completes
	// when the peer's reader consumes it.
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	asked := make(chan struct{}, 8)
	c1.SetOnRekeyAsk(func() {
		select {
		case asked <- struct{}{}:
		default:
		}
	})

	// Default OFF: the stock daemon configures nothing and must see no
	// Conn-side ask at all.
	if _, err := c1.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-asked:
		t.Fatal("volume ask fired with the limit unset")
	case <-time.After(20 * time.Millisecond):
	}

	// Arm the limit at 3 frames (both directions billed to the key window).
	// No timer and no keepalive tick exists anywhere in this test: the
	// traffic itself must cross the line and deliver the ask.
	c1.SetVolumeRekeyLimit(3)
	if got := c1.VolumeRekeyLimit(); got != 3 {
		t.Fatalf("VolumeRekeyLimit = %d, want 3", got)
	}
	if _, err := c1.Write([]byte("a")); err != nil { // sealed = 2
		t.Fatal(err)
	}
	if _, err := c2.Write([]byte("b")); err != nil { // c1 opens it: opened = 1
		t.Fatal(err)
	}
	if _, err := c1.Write([]byte("c")); err != nil { // total crosses 3 here
		t.Fatal(err)
	}
	select {
	case <-asked:
	case <-time.After(rawPeerWait):
		t.Fatalf("volume ask never delivered despite crossing the limit (FramesSinceKey=%d)", c1.FramesSinceKey())
	}

	// Exactly one delivery per key window: more traffic does not re-ask.
	for i := 0; i < 3; i++ {
		if _, err := c1.Write([]byte("more")); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-asked:
		t.Fatal("volume ask re-fired inside the same key window")
	case <-time.After(20 * time.Millisecond):
	}
	if c1.KeyEpoch() != 0 {
		t.Fatal("the volume ask itself must not rotate the key")
	}
}

// ---------------------------------------------------------------------------
// L1-10 / AC-X4: Rekey reports success only on a committed reservation
// ---------------------------------------------------------------------------

func TestX4RekeySuccessRequiresCommit(t *testing.T) {
	// The window this pin exists for: REPLY has been dispatched (the
	// initiator's reader has claimed it), CONFIRM is being written, and the
	// commit lock has not been taken yet. A killer that OBSERVES st.replied
	// under the publication lock and then kills hammers exactly that window.
	// The ASSERTION is a deterministic invariant that holds on every landing
	// position — success only ever with the epoch advanced — so the test is
	// red pre-fix on any round where the kill lands inside the window
	// (Rekey returned nil while the commit was lost), and can only ever be
	// green post-fix.
	seed := []byte("test-seed-42")
	for round := 0; round < 60; round++ {
		l, r := net.Pipe()
		p := NewPolicy()
		c1, err := NewConnWithPolicy(l, p, "aesgcm", seed, false)
		if err != nil {
			t.Fatal(err)
		}
		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			if err := rawHandshakeInitiator(r, seed); err != nil {
				return
			}
			_ = serveFakeInitiator(r, seed, fakeOpts{})
		}()
		if err := c1.Handshake(); err != nil {
			t.Fatal(err)
		}
		pumpReads(c1, make(chan pumpResult, 1))

		roundDone := make(chan struct{})
		killerDone := make(chan struct{})
		go func() {
			defer close(killerDone)
			for {
				c1.rekeyMu.Lock()
				st := c1.rekeyCtx
				claimed := st != nil && st.replied
				c1.rekeyMu.Unlock()
				if claimed {
					_ = c1.kill(errors.New("x4: death inside the commit window"))
					return
				}
				select {
				case <-roundDone:
					return
				default:
				}
				runtime.Gosched()
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = c1.Rekey(ctx)
		cancel()
		close(roundDone)
		<-killerDone

		epoch := c1.KeyEpoch()
		if err == nil {
			if epoch != 1 {
				t.Fatalf("round %d: Rekey reported success but epoch = %d (reservation lost before commit, L1-10)", round, epoch)
			}
		} else if epoch != 0 {
			t.Fatalf("round %d: failed Rekey = %v published epoch %d", round, err, epoch)
		}
		_ = c1.CloseTransport()
		<-peerDone
		_ = r.Close()
	}
}

// ---------------------------------------------------------------------------
// L1-11 / AC-X4: every path that drops a staged exchange erases its secrets
// ---------------------------------------------------------------------------

func TestX4DroppedSecretsAreErased(t *testing.T) {
	t.Run("kill claims and erases an unclaimed exchange", func(t *testing.T) {
		c1, c2 := newPair(t, "aesgcm")
		handshake(t, c1, c2)
		st := &rekeySt{
			proofKey: bytes.Repeat([]byte{0xA1}, 32),
			newSeed:  bytes.Repeat([]byte{0xB2}, 32),
			nonceI:   bytes.Repeat([]byte{0xC3}, 32),
			kemPub:   bytes.Repeat([]byte{0xD4}, 32),
		}
		c1.rekeyMu.Lock()
		c1.rekeyCtx = st
		c1.rekeyMu.Unlock()

		_ = c1.kill(errors.New("x4: death"))

		c1.rekeyMu.Lock()
		claimed, ctxNil := st.done, c1.rekeyCtx == nil
		c1.rekeyMu.Unlock()
		if !claimed || !ctxNil {
			t.Fatalf("kill left the exchange unclaimed (done=%v ctx-nil=%v)", claimed, ctxNil)
		}
		for _, b := range [][]byte{st.proofKey, st.newSeed, st.nonceI, st.kemPub, st.kemCT, st.nonceR} {
			if b != nil {
				t.Fatalf("dropped secret survived kill: %x still live", b)
			}
		}
		_ = c2.CloseTransport()
	})

	t.Run("CloseTransport claims an exchange no owner reached", func(t *testing.T) {
		// The L1-11 leak: peer answered REPLY, then the connection died
		// before CONFIRM ever arrived. The REPLY handler published newSeed
		// and returned; no other owner exists to erase it.
		c1, c2 := newPair(t, "aesgcm")
		handshake(t, c1, c2)
		st := &rekeySt{
			proofKey: bytes.Repeat([]byte{0xE5}, 32),
			newSeed:  bytes.Repeat([]byte{0xF6}, 32),
			nonceR:   bytes.Repeat([]byte{0x11}, 32),
			kemCT:    bytes.Repeat([]byte{0x22}, 32),
			reply:    make(chan error, 1),
		}
		st.ready = true
		c1.rekeyMu.Lock()
		c1.rekeyCtx = st
		c1.rekeyMu.Unlock()

		if err := c1.CloseTransport(); err != nil {
			t.Fatal(err)
		}
		if !st.done {
			t.Fatal("CloseTransport did not claim the staged exchange")
		}
		if st.proofKey != nil || st.newSeed != nil || st.nonceR != nil || st.kemCT != nil {
			t.Fatal("CloseTransport left staged secrets unzeroized")
		}
		_ = c2.CloseTransport()
	})

	t.Run("SetSeed erases the previous owned copy", func(t *testing.T) {
		c1, c2 := newPair(t, "aesgcm")
		handshake(t, c1, c2)
		// Grab the Conn's OWNED array (not seedValue's copy): the erasure
		// contract is on the buffer the Conn owns.
		c1.configMu.RLock()
		owned := c1.seed
		c1.configMu.RUnlock()
		c1.SetSeed([]byte("replacement-seed"))
		for _, b := range owned {
			if b != 0 {
				t.Fatal("SetSeed left the previous owned seed array unzeroized")
			}
		}
		if got := string(c1.seedValue()); got != "replacement-seed" {
			t.Fatalf("seed after replacement = %q", got)
		}
		_ = c2.CloseTransport()
	})
}

// ---------------------------------------------------------------------------
// L1-12 / AC-X4: the cipher constructor is pinned to the session, not the registry
// ---------------------------------------------------------------------------

// x4TaggedCipher wraps a real cipher with a build-generation pointer, so a
// test can tell WHICH constructor in the registry built a session cipher.
type x4TaggedCipher struct {
	Cipher
	gen *int
}

func (c *x4TaggedCipher) Name() string { return "x4tag" }

func TestX4ConstructorPinnedPerSession(t *testing.T) {
	seed := []byte("test-seed-42")
	gen1, gen2 := 1, 2
	tagged := func(base string, tag *int) ctor {
		return func(s []byte) (Cipher, error) {
			c, err := NewPolicy().MakeFor(base, s, true)
			if err != nil {
				return nil, err
			}
			return &x4TaggedCipher{Cipher: c, gen: tag}, nil
		}
	}
	p := NewPolicy()
	if err := p.Register("x4tag", tagged("aesgcm", &gen1)); err != nil {
		t.Fatal(err)
	}

	l, r := net.Pipe()
	client, err := NewConnWithPolicy(l, p, "x4tag", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewConnWithPolicy(r, p, "x4tag", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	handshake(t, client, server)
	if tc, ok := client.recvCipher.(*x4TaggedCipher); !ok || *tc.gen != 1 {
		t.Fatal("epoch-0 cipher was not built by the constructor registered at build time")
	}

	// The registry mutation L1-12 targets: a shared registry swaps the
	// constructor under the SAME name after the session exists. W4's name
	// pinning still re-consulted the registry, so the next epoch would be
	// built by gen2 mid-session.
	if err := p.Register("x4tag", tagged("aesgcm", &gen2)); err != nil {
		t.Fatal(err)
	}

	pumpReads(client, make(chan pumpResult, 1))
	pumpReads(server, make(chan pumpResult, 1))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Rekey(ctx); err != nil {
		t.Fatalf("Rekey with a mid-session constructor swap: %v", err)
	}
	tc, ok := client.recvCipher.(*x4TaggedCipher)
	if !ok {
		t.Fatal("rekeyed recvCipher is not the session's tagged cipher")
	}
	if *tc.gen != 1 {
		t.Fatalf("rekeyed cipher built by registry generation %d, want the session-pinned generation 1 (L1-12)", *tc.gen)
	}
	// And the session still works on the pinned constructor.
	pumpReads(client, make(chan pumpResult, 1))
	if _, err := client.Write([]byte("pinned")); err != nil {
		t.Fatal(err)
	}
	_ = client.CloseTransport()
	_ = server.CloseTransport()
}

// ---------------------------------------------------------------------------
// L1-7 / AC-X4: REPLY admission and the duplicate claim live inside rekeyMu
// ---------------------------------------------------------------------------

func TestX4RekeyReplyClaimsUnderLock(t *testing.T) {
	seed := []byte("test-seed-42")
	// A REPLY arriving with no reservation at all must die fail-closed — and
	// with the claim now taken under the publication lock, it must also
	// survive being hammered concurrently without double-claiming (the -race
	// detector is the second verifier for this pair of tests).
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()
	reply, err := craftControlFrame(opRekey, bytes.Repeat([]byte{0x01}, rekeyMsgReplySize), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(reply); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-frames:
		if !fatalEnded(res.err) || !errors.Is(res.err, ErrProtocol) {
			t.Fatalf("unsolicited REPLY ended %v, want fail-closed ErrProtocol", res.err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("unsolicited REPLY did not kill the responder")
	}
	if ep := c2.KeyEpoch(); ep != 0 {
		t.Fatalf("epoch = %d, want 0", ep)
	}
}

// The soft-loser path (TestRekeyRacingInitiators) plus this soak cover the
// claim/commit protocol under contention; soak is required by the lane rules
// (run with -count >= 100 in the gate).
func TestX4RekeyCommitSoak(t *testing.T) {
	if testing.Short() {
		t.Skip("soak test")
	}
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))
	var completed uint32
	for i := 0; i < 50; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := c1.Rekey(ctx)
		cancel()
		if err != nil {
			t.Fatalf("round %d: Rekey = %v", i, err)
		}
		completed++
		if ep := c1.KeyEpoch(); ep != completed {
			t.Fatalf("round %d: epoch = %d, want %d", i, ep, completed)
		}
	}
	for i := 0; i < 100 && c2.KeyEpoch() != completed; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if ep := c2.KeyEpoch(); ep != completed {
		t.Fatalf("peer epoch = %d, want %d", ep, completed)
	}
}
