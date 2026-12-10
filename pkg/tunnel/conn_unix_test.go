//go:build unix

package tunnel

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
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

	"github.com/deagy/burrow/pkg/expand"
)

// TestCloseBoundedWithParkedWriter is a red→green proof.
//
// Over a REAL TCP pair (net.Pipe has no write deadline, so it cannot show the
// bound), the peer stops reading and the downlink window fills so a data Write
// parks inside the deadline-less socket write — the default --write-timeout 0
// state. A Close() from another goroutine must then return within
// closeWriteTimeout plus scheduling slack, and the transport must be provably
// dead (the peer sees EOF/reset).
//
// Before the fix this test hangs: CloseWrite acquired writeMu before any deadline
// existed, the 200 ms closeWriteTimeout only reached the EOF-frame write inside
// writeControlEOF, and the parked Write held writeMu forever — so Close never
// reached CloseTransport and the socket never died. Installing the write
// deadline on the socket before waiting on the send slot, so the in-flight writer is
// released when the deadline expires and Close always proceeds to close the
// transport.
func TestCloseBoundedWithParkedWriter(t *testing.T) {
	lc := net.ListenConfig{}
	var lctrlErr error
	lc.Control = func(_, _ string, c syscall.RawConn) error {
		// Cap BOTH sockets' buffers BEFORE any data flows so the
		// backlog left behind when the client closes with a full window is
		// tens of KB, not megabytes. Placement is everything: the accepted
		// socket inherits the LISTENER's SO_RCVBUF at connection setup
		// (net.ListenConfig Control runs on the listener fd before bind;
		// a SetReadBuffer AFTER accept — an earlier placement — does not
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
		// The listener is this test's own 127.0.0.1:0 socket; a dial
		// failure here is a regression signal, not an environment skip — and
		// silently skipping would retire the post-Close backlog proof.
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
	// With both buffers capped the ~tens-of-KB window fills INSIDE the
	// first frame's socket write rather than mid-loop — the parked state is
	// the same scenario the bounded close covers (the send slot held by a deadline-less parked
	// Write; Close arms the socket deadline before waiting on the send slot), so
	// the park/elapsed/writeDone assertions exercise exactly the same path.
	// The peer never reads, so the parked Write stays parked until the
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
	case err := <-writeDone:
		writerReleased = time.Since(start)
		// The writer was released because its socket write died with the
		// transport, so a terminal error is expected here.
		if err == nil {
			t.Fatal("parked Write returned nil after Close: want the terminal error from the dead transport")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("parked Write not released after Close: transport did not unblock the writer")
	}

	// The bounded-close assertion. The sticky buffered error makes the post-acquire EOF path fail
	// fast, so this is normally closeWriteTimeout + a few ms; the generous slack
	// covers -race load under -count=100.
	if limit := closeWriteTimeout*4 + time.Second; elapsed > limit {
		t.Fatalf("Close took %s, want <= %s (closeWriteTimeout + slack)", elapsed, limit)
	}

	// The transport is provably dead: the peer drains whatever the kernel
	// still delivers after close (a socket closed with a full window keeps
	// pushing its send backlog, then sends FIN — or RST once it gives up),
	// then sees EOF or a reset. A QUIET read means the socket stayed open,
	// which is exactly the hang this test rules out.
	//
	// Two CI failures shaped this assertion:
	//
	// The first (run 44470838255): the original form used ONE fixed 2 s deadline set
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
	// The second (run 44474583786): that dump proved production Close RIGHT (fd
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

// The transport-read boundary tells the truth about
// how the peer died, publishes that death to parked control ops, and refuses
// to keep decoding a stream whose frame it already half-consumed.

// rawHandshakeResponder plays the v3 server half of the wire handshake and
// then goes silent: the peer beyond it never reads or writes again, so
// control ops park exactly as they do against a wedged process.
func rawHandshakeResponder(rw io.ReadWriter, seed []byte) error {
	key, err := expand.ExpandWithInfo(seed, []byte(handshakeInfoV3), macSize)
	if err != nil {
		return err
	}
	var clientVersion [1]byte
	if _, err := io.ReadFull(rw, clientVersion[:]); err != nil {
		return err
	}
	if clientVersion[0] != handshakeVersionV3 {
		return fmt.Errorf("raw responder: client version 0x%02x is not v3", clientVersion[0])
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
	serverNonce := make([]byte, nonceSize)
	if _, err := rand.Read(serverNonce); err != nil {
		return err
	}
	mac2 := hmacSHA256(key, mac2InputV3(mac1[:], nameField, serverNonce))
	if _, err := rw.Write([]byte{handshakeVersionV3}); err != nil {
		return err
	}
	if err := writeName(rw, nameField); err != nil {
		return err
	}
	if _, err := rw.Write(serverNonce); err != nil {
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
	root, err := rawHandshakeInitiator(nc, seed)
	if err != nil {
		_ = nc.Close()
		t.Fatalf("raw initiator: %v", err)
	}
	// The wire handshake just completed is a v3 handshake, so the peer bound its
	// data keys to that exchange's nonces and will not accept seed-only frames.
	// This Conn joins an already-established session, so it is built on the same
	// bound root rather than on the seed (which stays the session's seed for
	// rekey derivation and secret erasure).
	bound, err := NewPolicy().MakeFor("aesgcm", root, true)
	if err != nil {
		_ = nc.Close()
		t.Fatalf("MakeFor: %v", err)
	}
	c1, err := NewConn(nc, bound, true)
	if err != nil {
		_ = nc.Close()
		t.Fatalf("NewConn: %v", err)
	}
	c1.SetSeed(seed)
	return c1, nc
}

// TestAbruptPeerResetReadsBackTruncated pins the state=truncated contract
// against a real RST. A killed peer's socket resets the connection; the
// tunnel must classify that as truncation — sticky, and sticky across our own
// teardown. Before the fix the reset error passed through raw, so cmd/burrow
// saw no ErrTruncated in the end chain, the lifecycle's own Close followed,
// and the session could exit 0 ("ErrTransportClosed is our own teardown")
// against a peer that died mid-stream without an EOF frame.
func TestAbruptPeerResetReadsBackTruncated(t *testing.T) {
	for _, atBoundary := range []bool{false, true} {
		name := "mid-body-peer" + "-queued"
		if atBoundary {
			name = "frame-boundary"
		}
		t.Run(name, func(t *testing.T) {
			seed := []byte("tunnel-suite-seed")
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
			// (clientSessionEnd checks it first, and the classification reserves
			// ErrTransportClosed for local ends).
			_ = c1.Close()
			if _, err := c1.Read(make([]byte, 16)); !errors.Is(err, ErrTruncated) {
				t.Fatalf("sticky read after local Close = %v, want ErrTruncated (a peer death stays truncation through teardown)", err)
			}
		})
	}
}

// TestWriteSideResetClassifiesTruncated pins the send-side half of the
// truncation contract: a real Conn.Write on a socket the kernel reset records
// the terminal error — sticky, fail-closed — instead of passing a raw errno
// through and letting a later Close classify it as nothing.
//
// Mutation: drop the terminalTransportDeath/killTerminalWrite path in
// pkg/tunnel/conn.go writeRawFrame → the write returns the raw errno, not the
// truncation join (red).
func TestWriteSideResetClassifiesTruncated(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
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
	c1.markHandshakeDone()
	peer := <-accepted
	if peer == nil {
		t.Fatal("raw responder handshake failed")
	}
	abruptCloseTCP(t, peer)

	var endErr error
	for i := 0; i < 5; i++ {
		_, endErr = c1.Write([]byte("x"))
		if endErr != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if endErr == nil {
		t.Fatal("write to a reset socket never failed")
	}
	if !errors.Is(endErr, ErrTruncated) {
		t.Fatalf("write-side death = %v, want ErrTruncated (a real Conn.Write on a reset socket)", endErr)
	}
	if !errors.Is(endErr, syscall.ECONNRESET) && !errors.Is(endErr, syscall.EPIPE) {
		t.Fatalf("write-side death = %v, want the cause class alongside ErrTruncated", endErr)
	}
	if !c1.isClosed() {
		t.Fatal("the terminal write death must kill the session (isClosed)")
	}
	// The sticky streamEnd must classify a later CloseWrite as the same
	// truncation, not ErrTransportClosed.
	if err := c1.CloseWrite(); !errors.Is(err, ErrTruncated) {
		t.Fatalf("CloseWrite after terminal write death = %v, want ErrTruncated (the recorded death)", err)
	}
	if err := c1.Close(); !errors.Is(err, ErrTruncated) {
		t.Fatalf("Close after terminal write death = %v, want ErrTruncated, not the local sentinel", err)
	}
}

// TestSealCapCloseReportsFatal pins the seal-budget half of the CloseWrite/Close
// contract: a session that killed itself on the cap reports the recorded
// ErrKeyExhausted through CloseWrite and Close — never the local sentinel.
//
// Mutation: drop the stored-fatal check in transportState / closeWriteWithin →
// CloseWrite reports ErrTransportClosed (red).
func TestSealCapCloseReportsFatal(t *testing.T) {
	c, l := plainFrameConn(t, time.Second)
	defer func() { _ = l.Close() }()
	// A concurrent reader drains the frames so the writes don't park.
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := l.Read(buf); err != nil {
				return
			}
		}
	}()
	c.sealCap = 2
	// Consume two frames; the third seal must kill with ErrKeyExhausted.
	for i := 0; i < 2; i++ {
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	if _, err := c.Write([]byte("x")); !errors.Is(err, ErrKeyExhausted) {
		t.Fatalf("third Write = %v, want ErrKeyExhausted (the cap kill)", err)
	}
	if err := c.CloseWrite(); !errors.Is(err, ErrKeyExhausted) {
		t.Fatalf("CloseWrite after seal-cap kill = %v, want ErrKeyExhausted (never ErrTransportClosed)", err)
	}
	if err := c.Close(); !errors.Is(err, ErrKeyExhausted) {
		t.Fatalf("Close after seal-cap kill = %v, want ErrKeyExhausted (never ErrTransportClosed)", err)
	}
}

// TestPeerDeathCloseReportsFatal pins the peer-death half: after a kill that
// recorded the fatal, Close and CloseWrite report the recorded fatal — never
// ErrTransportClosed.
//
// Mutation: drop the stored-fatal check in transportState / closeWriteWithin →
// Close reports ErrTransportClosed (red).
func TestPeerDeathCloseReportsFatal(t *testing.T) {
	c, l := plainFrameConn(t, time.Second)
	defer func() { _ = l.Close() }()
	_ = c.kill(ErrKeyExhausted) // the recorded fatal path
	if !c.isClosed() {
		t.Fatal("kill must close the transport")
	}
	if err := c.CloseWrite(); !errors.Is(err, ErrKeyExhausted) {
		t.Fatalf("CloseWrite after kill = %v, want ErrKeyExhausted (the recorded fatal)", err)
	}
	if err := c.Close(); !errors.Is(err, ErrKeyExhausted) {
		t.Fatalf("Close after kill = %v, want ErrKeyExhausted (the recorded fatal), not ErrTransportClosed", err)
	}
}

// TestPeerTruncationCloseReportsNonLocal pins the read-side truncation half:
// after a terminal read death tears the session down, Close reports the
// truncation (a non-local cause), never ErrTransportClosed.
//
// Mutation: drop the stored-fatal check in transportState → Close reports
// ErrTransportClosed (red).
func TestPeerTruncationCloseReportsNonLocal(t *testing.T) {
	c, l := plainFrameConn(t, time.Second)
	defer func() { _ = l.Close() }()
	// Simulate a kill recorded through a read-side terminal death:
	end := errors.Join(ErrTruncated, io.ErrUnexpectedEOF)
	_ = c.kill(end)
	if err := c.CloseWrite(); !errors.Is(err, ErrTruncated) {
		t.Fatalf("CloseWrite after peer truncation = %v, want ErrTruncated (a non-local cause)", err)
	}
	if err := c.Close(); !errors.Is(err, ErrTruncated) {
		t.Fatalf("Close after peer truncation = %v, want ErrTruncated (a non-local cause), not ErrTransportClosed", err)
	}
}

// TestTerminalDeathFailsFastParkedRekey pins the publish half: a Rekey
// parked waiting for REPLY must be released by the peer's terminal death,
// not left to burn its whole deadline. The raw peer answers the handshake and
// then never reads again, so the INIT goes into the socket buffer with no
// reply coming; the abrupt close then resets the connection while a reader
// (the shape every production session has) is running.
func TestTerminalDeathFailsFastParkedRekey(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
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

// Handshake admission must never hold handshakeMu while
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

	seed := []byte("tunnel-suite-seed")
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

	// Release opA with one complete DATA frame under the session keys. The
	// raw far end answers as the session's server half, so its frames carry
	// the responder's send key.
	frame, err := craftControlFrameRoleAt(opData, []byte("lock-order"), seed, false, 0)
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
	frame2, err := craftControlFrameRoleAt(opData, []byte("after"), seed, false, 1)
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

	seed := []byte("tunnel-suite-seed")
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
	frame, err := craftControlFrameRoleAt(opData, []byte("release"), seed, false, 0)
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
	// frame, which only goes out after the handshake released the send slot.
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

// Tunnel-core hardening pins.
//
// Every test here is observation-gated — bounded waits on real state, never
// naked sleeps as correctness devices — and was red against base b6bf714
// before its fix landed.

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// tcpPair builds a real TCP pair (deadline support, real socket buffers —
// the things net.Pipe cannot model) with the plain policy and a completed
// handshake. It returns the underlying net.Conns so tests can play raw peer.
func tcpPair(t *testing.T) (c1, c2 *Conn, nc1, nc2 net.Conn) {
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
	c1, err = NewConnWithPolicy(nc1, p, "plain", []byte("tunnel-suite-seed"), true)
	if err != nil {
		t.Fatal(err)
	}
	c2, err = NewConnWithPolicy(nc2, p, "plain", []byte("tunnel-suite-seed"), false)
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

// sealRawFrame seals a frame the way the raw initiator's cipher would, but the
// integrity of the payload never matters to these tests: the decoder fails
// (or times out) on framing long before the AEAD tag is checked, and the
// plain policy does not check tags at all.
func sealRawFrame(op byte, body []byte) []byte {
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(len(body)))
	hdr[8] = op
	return append(hdr[:], body...)
}

// noDeadlinePipe forwards Read/Write/Close only: the Conn sees an
// io.ReadWriter + io.Closer but NOT a net.Conn, so no socket deadline can
// ever be installed on it (c.nc == nil). This is the transport class the
// independent close watchdog exists for.
type noDeadlinePipe struct {
	io.ReadWriter
	c io.Closer
}

func (p *noDeadlinePipe) Close() error { return p.c.Close() }

// wrappedPair is newPair over deadline-blind wrapped pipes with a
// completed handshake.
func wrappedPair(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	l, r := net.Pipe()
	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	cl, err := p.MakeFor("aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	cr, err := p.MakeFor("aesgcm", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := NewConn(&noDeadlinePipe{ReadWriter: l, c: l}, cl, true)
	if err != nil {
		t.Fatal(err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(&noDeadlinePipe{ReadWriter: r, c: r}, cr, false)
	if err != nil {
		t.Fatal(err)
	}
	c2.SetSeed(seed)
	handshake(t, c1, c2)
	return c1, c2
}

// ---------------------------------------------------------------------------
// Close is bounded independently of the mutable write deadline
// ---------------------------------------------------------------------------

// wrappedPairUnhandshaken is wrappedPair without the handshake, for tests
// that need a Conn parked INSIDE the handshake itself.
func wrappedPairUnhandshaken(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	l, r := net.Pipe()
	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	cl, err := p.MakeFor("aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	cr, err := p.MakeFor("aesgcm", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := NewConn(&noDeadlinePipe{ReadWriter: l, c: l}, cl, true)
	if err != nil {
		t.Fatal(err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(&noDeadlinePipe{ReadWriter: r, c: r}, cr, false)
	if err != nil {
		t.Fatal(err)
	}
	c2.SetSeed(seed)
	return c1, c2
}

func TestCloseBoundedIndependently(t *testing.T) {
	// Case A — a writer parked on a transport whose writes CANNOT be
	// deadline-broken: the wrapped pipe hides net.Conn from the Conn
	// (c.nc == nil), so the socket write deadline has no purchase. The
	// send-slot wait inside the graceful close is selectable on its own
	// clock, so CloseWrite gives up at closeWriteTimeout even though the
	// parked writer holds the send path forever; Close then classifies the
	// busy send path as a deadline, physically closes, and the physical
	// close releases the parked writer.
	c1, c2 := wrappedPair(t)
	// A long mutable write deadline must not stretch the close bound.
	c1.SetWriteTimeout(30 * time.Second)

	parked := make(chan error, 1)
	go func() {
		_, err := c1.Write(bytes.Repeat([]byte("x"), 1<<20)) // nobody reads: parks
		parked <- err
	}()
	waitSendSlotHeld(t, c1, "Write")

	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- c1.Close() }()

	select {
	case err := <-done:
		if elapsed := time.Since(start); elapsed > closeWriteTimeout+time.Second {
			t.Fatalf("Close took %s, want <= %s+slack behind a parked writer", elapsed, closeWriteTimeout)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("close behind parked writer returned %v, want the deadline-exceeded class", err)
		}
	case <-time.After(closeWriteTimeout + 3*time.Second):
		dumpStacks(t, "Close outlived its own bound behind a parked writer")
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
	// repeated Close reports the same end, never nil (first-error rule).
	if err := c1.Close(); err == nil {
		t.Fatal("repeated Close returned nil after an abandoned graceful close")
	}
	// The peer half is untouched by this test's assertions beyond the socket
	// dying: pump it so nothing leaks a parked pipe write into -race teardown.
	_ = c2.CloseTransport()

	// Case B — the case the independent watchdog still exists for: a
	// Handshake parked on a deadline-blind READ holds handshakeMu, and the
	// graceful close parks on its admission handoff before the send slot
	// wait can even begin. Nothing on the send path can free it, so only
	// closeGraceTimeout releases Close — via CloseTransport.
	h1, h2 := wrappedPairUnhandshaken(t)
	hs := make(chan error, 1)
	go func() { hs <- h1.Handshake() }()
	waitSendSlotHeld(t, h1, "Handshake")

	doneB := make(chan error, 1)
	startB := time.Now()
	go func() { doneB <- h1.Close() }()

	select {
	case err := <-doneB:
		if elapsed := time.Since(startB); elapsed > closeGraceTimeout+500*time.Millisecond {
			t.Fatalf("Close took %s, want <= %s+slack", elapsed, closeGraceTimeout)
		}
		if !errors.Is(err, ErrCloseGraceTimeout) {
			t.Fatalf("abandoned graceful close returned %v, want ErrCloseGraceTimeout", err)
		}
	case <-time.After(closeGraceTimeout + 2*time.Second):
		dumpStacks(t, "Close outlived its independent bound")
	}
	select {
	case err := <-hs:
		if err == nil {
			t.Fatal("Handshake returned nil after the transport was force-closed")
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "force-close did not release the parked handshake")
	}
	_ = h2.CloseTransport()
}

// ---------------------------------------------------------------------------
// Close completion is published separately from close start
// ---------------------------------------------------------------------------

// slowCloser records when the physical close ENTERS and blocks until the
// test releases it, modelling a kernel close that has not finished.
type slowCloser struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *slowCloser) Close() error {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.Close()
}

func TestCloseCompletionPublishedSeparately(t *testing.T) {
	l, r := net.Pipe()
	_ = r
	entered := make(chan struct{})
	release := make(chan struct{})
	wrapped := &slowCloser{Conn: l, entered: entered, release: release}
	p := NewPolicy()
	c, err := NewConnWithPolicy(wrapped, p, "plain", []byte("tunnel-suite-seed"), true)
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
	// the first caller's closer is still running — the disagreement between
	// start and completion. It must not be able to infer COMPLETION from that.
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
	case err := <-first:
		if err != nil {
			t.Fatalf("first CloseTransport = %v, want idempotent nil", err)
		}
	default:
		// first may legitimately still be returning; wait for it.
		select {
		case err := <-first:
			if err != nil {
				t.Fatalf("first CloseTransport = %v, want idempotent nil", err)
			}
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
// Zero-progress retries exist ONLY at header start
// ---------------------------------------------------------------------------

func TestBodyStageDeadlineIsTerminal(t *testing.T) {
	_, c2, nc1, _ := tcpPair(t) // c2 is the plain-policy reader side; nc1 plays the raw peer

	// A header consumed, then NO body bytes at all: the stream sits
	// mid-frame with zero progress inside the body. A read deadline now is
	// NOT the idle-at-a-boundary case — the old code passed ANY n==0 timeout
	// through, and the next read then decoded arriving body bytes as a
	// phantom header. Only header-start zero progress may be retried.
	header := sealRawFrame(opData, make([]byte, 100))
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

func TestHeaderDeadlineStaysNonTerminal(t *testing.T) {
	c1, c2, _, _ := tcpPair(t)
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
// A failed drain is terminal, never a bare class error
// ---------------------------------------------------------------------------

func TestDrainFailureIsTerminal(t *testing.T) {
	_, c2, nc1, _ := tcpPair(t)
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

func TestProtocolDrainFailureIsTerminal(t *testing.T) {
	_, c2, nc1, _ := tcpPair(t)
	c2.SetDrainTimeout(60 * time.Millisecond)
	buf := make([]byte, 4096)

	// Unknown opcode with a declared body that never arrives: the
	// align-for-retry drain fails, so the protocol error must carry the
	// terminal too (mid-frame EOF is not a clean end).
	frame := sealRawFrame(0x7E, make([]byte, 32))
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
// Every control writer admits BEFORE taking the send slot
// ---------------------------------------------------------------------------

// TestControlAdmitsBeforeWriteMu reproduces the admission deadlock with the
// same construction as the handshake-admission rounds (net.Pipe, so a parked op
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
func TestControlAdmitsBeforeWriteMu(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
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
	frame, err := craftControlFrameRoleAt(opData, []byte("release"), seed, false, 0)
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
		dumpStacks(t, "deadlock: Ping holds writeMu waiting handshakeMu while Handshake holds handshakeMu waiting writeMu")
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

// TestRepeatHandshakeIsDefinedNoOp closes the other half of the admission rule: after a
// completed handshake the direction locks are the control path's, and a
// re-run Handshake — which takes all three — used to re-enter the exchange
// and wedge against queued ops. It is now a no-op decided under the same
// admission discipline.
func TestRepeatHandshakeIsDefinedNoOp(t *testing.T) {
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
// The post-EOF control pump survives idle deadlines and stray DATA
// ---------------------------------------------------------------------------

func TestControlPumpSurvivesIdleAndStrayData(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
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
	go func() {
		_, err := rawHandshakeInitiator(l, seed)
		hsErr <- err
	}()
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
	// The frames this raw peer sends ride the session's epoch-0 keys, which
	// the v3 handshake bound to its nonces (epoch0Root), not the seed.
	root := epoch0Root(t, c2)
	eofFrame, err := craftControlFrameAt(opEOF, nil, root, 0)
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
	stray, err := craftControlFrameAt(opData, []byte("post-EOF"), root, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(stray); err != nil {
		t.Fatalf("post-EOF stray DATA was never consumed (pump retired on idle deadline or on the frame itself): %v", err)
	}

	// Then a real keepalive probe: the pump answers it with a PONG if — and
	// only if — it survived both states above.
	ping, err := craftControlFrameAt(opPing, nil, root, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(ping); err != nil {
		t.Fatalf("PING never consumed (pump dead): %v", err)
	}
	_ = l.SetReadDeadline(time.Now().Add(rawPeerWait))
	var hdr [9]byte
	if _, err := io.ReadFull(l, hdr[:]); err != nil {
		dumpStacks(t, "no PONG after the idle deadline / stray DATA (pump retirement)")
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
// The volume check rides the frame counters, not a keepalive tick
// ---------------------------------------------------------------------------

func TestVolumeRekeyAskIndependentOfKeepalive(t *testing.T) {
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
// Rekey reports success only on a committed reservation
// ---------------------------------------------------------------------------

func TestRekeySuccessRequiresCommit(t *testing.T) {
	// The window this pin exists for: REPLY has been fully published (st.handoff
	// and st.newSeed are set together under the publication lock) and the
	// exchange is still reserved (c.rekeyCtx == st), but the epoch commit has not
	// run yet. The fake responder holds CONFIRM unread so the initiator's Rekey
	// goroutine parks in the CONFIRM write — holding no publication lock — inside
	// that window, and a killer deterministically steals the reservation (clears
	// c.rekeyCtx, records no fatal) while it is parked. The ASSERTION is
	// deterministic: when the reservation is stolen before the commit, Rekey must
	// fail with the "reservation lost" sentinel and must NOT advance the epoch —
	// success is a condition of the commit actually winning the reservation.
	// CONFIRM-unread is what makes the landing position deterministic rather than
	// a race.
	//
	// Mutation: replacing `published := c.rekeyCtx == st` (rekey.go:943) with a
	// value that ignores the reservation check — e.g. `published := true` — lets
	// the commit publish the epoch and return nil even though the reservation was
	// stolen, so every round reports success with the epoch advanced ->
	// TestRekeySuccessRequiresCommit red on round 0.
	seed := []byte("tunnel-suite-seed")
	for round := 0; round < 60; round++ {
		l, r := net.Pipe()
		p := NewPolicy()
		c1, err := NewConnWithPolicy(l, p, "aesgcm", seed, false)
		if err != nil {
			t.Fatal(err)
		}
		// holdConfirm parks the fake responder before it reads CONFIRM, so the
		// initiator's Rekey goroutine blocks in the CONFIRM write (holding no
		// publication lock). By then REPLY has landed (st.replied) and the
		// exchange is still reserved (c.rekeyCtx == st) but the epoch is not
		// yet committed — exactly the window the published-guard at rekey.go:943
		// protects. The reservation is then stolen deterministically inside that
		// window while Rekey is parked.
		holdConfirm := make(chan struct{})
		claimed := make(chan struct{})
		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			root, err := rawHandshakeInitiator(r, seed)
			if err != nil {
				return
			}
			_ = serveFakeInitiator(r, root, fakeOpts{holdConfirm: holdConfirm})
		}()
		if err := c1.Handshake(); err != nil {
			t.Fatal(err)
		}
		pumpReads(c1, make(chan pumpResult, 1))

		roundDone := make(chan struct{})
		killerDone := make(chan struct{})
		// stolenInside records the killer landing strictly inside the commit
		// window: REPLY fully published (st.handoff set under the publication
		// lock together with st.newSeed), CONFIRM parked in its write, the epoch
		// not yet committed (c.rekeyCtx still == st). The steal is landed
		// ATOMICALLY under the publication lock by clearing c.rekeyCtx, so Rekey's
		// commit can no longer read `c.rekeyCtx == st`. Observing st.handoff (not
		// the earlier st.replied) guarantees the REPLY worker already published a
		// valid st.newSeed, so Rekey proceeds past proof-key derivation instead of
		// tripping the worker's detach/erase branch. Crucially the steal records NO
		// fatal error and does NOT close the transport: that keeps Rekey's earlier
		// `c.fatal()` check (rekey.go:883) from short-circuiting before the CONFIRM
		// write, which is what forces execution all the way down to the
		// published-guard we are pinning. With the reservation gone and no fatal
		// set, the correct commit path falls to the `!published` branch and returns
		// the "reservation lost" sentinel without advancing the epoch — a mutant
		// that publishes anyway (`published := true`) instead advances the epoch and
		// returns nil.
		stolenInside := false
		go func() {
			defer close(killerDone)
			for {
				c1.rekeyMu.Lock()
				st := c1.rekeyCtx
				if st != nil && st.handoff {
					c1.rekeyCtx = nil
					c1.rekeyState = rekeyStateIdle
					stolenInside = true
					c1.rekeyMu.Unlock()
					close(claimed)
					return
				}
				c1.rekeyMu.Unlock()
				select {
				case <-roundDone:
					return
				default:
				}
				runtime.Gosched()
			}
		}()
		rekeyResult := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			rekeyResult <- c1.Rekey(ctx)
		}()

		// Let the reservation be stolen, then release CONFIRM so the commit
		// block runs against a reservation Rekey no longer owns.
		select {
		case <-claimed:
		case <-time.After(5 * time.Second):
			_ = r.Close()
			t.Fatalf("round %d: reservation never entered the commit window (REPLY not dispatched)", round)
		}
		close(holdConfirm)
		select {
		case err = <-rekeyResult:
		case <-time.After(5 * time.Second):
			_ = r.Close()
			t.Fatalf("round %d: Rekey did not return after the reservation was stolen", round)
		}
		close(roundDone)
		<-killerDone

		epoch := c1.KeyEpoch()
		if !stolenInside {
			t.Fatalf("round %d: the reservation was never observed inside the commit window (holdConfirm failed to widen it)", round)
		}
		// The steal beat the commit. Reporting success — which a mutant that
		// publishes anyway AND returns nil does — would let the CLI log rekeys=
		// against a key that never rotated.
		if err == nil {
			t.Fatalf("round %d: Rekey reported success though the reservation was stolen before the commit (epoch=%d)", round, epoch)
		}
		if !strings.Contains(err.Error(), "reservation lost") {
			t.Fatalf("round %d: Rekey error = %v, want the !published 'reservation lost' commit failure", round, err)
		}
		if epoch != 0 {
			t.Fatalf("round %d: stolen-before-commit round advanced the epoch to %d (commit published over a lost reservation)", round, epoch)
		}
		_ = r.Close()
		<-peerDone
		_ = c1.CloseTransport()
	}
}

// ---------------------------------------------------------------------------
// Every path that drops a staged exchange erases its secrets
// ---------------------------------------------------------------------------

func TestDroppedSecretsAreErased(t *testing.T) {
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

		_ = c1.kill(errors.New("session death"))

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
		// The leak this pins: peer answered REPLY, then the connection died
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
// The cipher constructor is pinned to the session, not the registry
// ---------------------------------------------------------------------------

// taggedCipher wraps a real cipher with a build-generation pointer, so a
// test can tell WHICH constructor in the registry built a session cipher.
type taggedCipher struct {
	Cipher
	gen *int
}

func (c *taggedCipher) Name() string { return "pintag" }

func TestConstructorPinnedPerSession(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	gen1, gen2 := 1, 2
	tagged := func(base string, tag *int) roleCtor {
		return func(s []byte, isClient bool) (Cipher, error) {
			c, err := NewPolicy().MakeFor(base, s, isClient)
			if err != nil {
				return nil, err
			}
			return &taggedCipher{Cipher: c, gen: tag}, nil
		}
	}
	p := NewPolicy()
	if err := p.RegisterRole("pintag", tagged("aesgcm", &gen1)); err != nil {
		t.Fatal(err)
	}

	l, r := net.Pipe()
	client, err := NewConnWithPolicy(l, p, "pintag", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewConnWithPolicy(r, p, "pintag", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	handshake(t, client, server)
	if tc, ok := client.recvCipher.(*taggedCipher); !ok || *tc.gen != 1 {
		t.Fatal("epoch-0 cipher was not built by the constructor registered at build time")
	}

	// The registry mutation this pins: a shared registry swaps the
	// constructor under the SAME name after the session exists. The earlier
	// name pinning still re-consulted the registry, so the next epoch would be
	// built by gen2 mid-session.
	if err := p.RegisterRole("pintag", tagged("aesgcm", &gen2)); err != nil {
		t.Fatal(err)
	}

	pumpReads(client, make(chan pumpResult, 1))
	pumpReads(server, make(chan pumpResult, 1))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Rekey(ctx); err != nil {
		t.Fatalf("Rekey with a mid-session constructor swap: %v", err)
	}
	tc, ok := client.recvCipher.(*taggedCipher)
	if !ok {
		t.Fatal("rekeyed recvCipher is not the session's tagged cipher")
	}
	if *tc.gen != 1 {
		t.Fatalf("rekeyed cipher built by registry generation %d, want the session-pinned generation 1", *tc.gen)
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
// REPLY admission and the duplicate claim live inside rekeyMu
// ---------------------------------------------------------------------------

func TestRekeyReplyClaimsUnderLock(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	// A REPLY arriving with no reservation at all must die fail-closed — and
	// with the claim now taken under the publication lock, it must also
	// survive being hammered concurrently without double-claiming (the -race
	// detector is the second verifier for this pair of tests).
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()
	reply, err := craftControlFrame(opRekey, bytes.Repeat([]byte{0x01}, rekeyMsgReplySize),
		epoch0Root(t, c2))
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
// claim/commit protocol under contention; the gate runs this soak with
// -count >= 100.
func TestRekeyCommitSoak(t *testing.T) {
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

// cappedTCPConnPair dials a real TCP pair with socket buffers capped the
// suite's zero-window way: the listener caps SO_RCVBUF before bind so the
// accepted socket inherits a small receive buffer (setting it after accept
// does not shrink the buffer already allocated), and the dialed side caps
// both of its buffers before the caller starts writing. A non-reading peer
// then closes its window inside a single big frame instead of behind
// megabytes of autotuned backlog. Setters are best-effort (the kernel
// doubles and clamps); the effective sizes are logged for CI triage.
func cappedTCPConnPair(t *testing.T) (client, peer net.Conn) {
	t.Helper()
	lc := net.ListenConfig{}
	var lctrlErr error
	lc.Control = func(_, _ string, c syscall.RawConn) error {
		_ = c.Control(func(fd uintptr) {
			lctrlErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8192)
		})
		return nil
	}
	addr := serveFreeAddress(t)
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	acc := make(chan error, 1)
	var pc net.Conn
	go func() {
		var aerr error
		pc, aerr = ln.Accept()
		acc <- aerr
	}()
	cl, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial own listener: %v", err)
	}
	if err := <-acc; err != nil {
		_ = cl.Close()
		t.Fatalf("accept: %v", err)
	}
	if tc, ok := cl.(*net.TCPConn); ok {
		_ = tc.SetWriteBuffer(8192)
		_ = tc.SetReadBuffer(8192)
	}
	t.Cleanup(func() { _ = cl.Close() })
	t.Cleanup(func() { _ = pc.Close() })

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
	peerRcv, _ := sockBufs(pc)
	clientRcv, clientSnd := sockBufs(cl)
	t.Logf("socket buffers (effective, kernel-doubled, best-effort): peer rcvbuf=%d | client rcvbuf=%d sndbuf=%d | listener setsockopt err=%v",
		peerRcv, clientRcv, clientSnd, lctrlErr)
	return cl, pc
}

// parkZeroWindowWriter starts a goroutine writing 256 KiB frames until the
// zero-window peer stops absorbing them, and proves the park happened: the
// goroutine has not returned and the Conn's send slot is held. The caller
// owns the returned channels.
func parkZeroWindowWriter(t *testing.T, c *Conn) chan error {
	t.Helper()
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
	select {
	case werr := <-writeDone:
		t.Fatalf("writer finished before parking (err=%v): window did not fill", werr)
	case <-time.After(300 * time.Millisecond):
	}
	waitSendSlotHeld(t, c, "zero-window Write")
	return writeDone
}

// TestLivenessLoopTimesOutWithZeroWindowPeer is a red→green proof of the
// bounded send path on a stalled peer with default timeouts. Over a real TCP
// pair with both sockets' buffers capped, one data Write parks inside the
// deadline-less socket write and holds the send path forever — the default
// --write-timeout 0 state. The test then mirrors the CLI keepalive tick: Ping
// with a tick deadline, then the liveness decision from last-received
// activity. The loop must reach the state the daemon logs as
// state=liveness-timeout within the dead timeout plus margin — every tick
// returning inside its own deadline with the tick's context error — because
// that is exactly what makes the dead check reachable. The exit class is the
// existing one; this test pins only that the loop reaches it.
//
// Mutation: reverting the send-slot acquisition to a plain mutex Lock (the
// pre-semaphore code) deadlocks this test — Ping joins the parked writer on
// the mutex, the loop never ticks again, and the bounded -timeout is the only
// thing that ends the run.
func TestLivenessLoopTimesOutWithZeroWindowPeer(t *testing.T) {
	client, peer := cappedTCPConnPair(t)

	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	cl, err := p.MakeFor("aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	cr, err := p.MakeFor("aesgcm", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := NewConn(client, cl, true)
	if err != nil {
		t.Fatal(err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(peer, cr, false)
	if err != nil {
		t.Fatal(err)
	}
	c2.SetSeed(seed)
	// The handshake runs while the capped sockets still have room — its
	// exchange is a few hundred bytes per direction, far under the cap, so
	// it completes without a reader. After it, c2 NEVER reads: that turns
	// the peer into the zero window.
	handshake(t, c1, c2)
	defer func() { _ = c2.CloseTransport() }()

	writeDone := parkZeroWindowWriter(t, c1)

	// The keepalive tick + liveness decision, same order and same clock the
	// daemon's loop uses.
	const (
		dead      = time.Second
		tick      = 200 * time.Millisecond
		tickSlack = time.Second
	)
	lastActivity := time.Now()
	loopStart := time.Now()
	var ticks int
	var maxTick time.Duration
	var lastErr error
	for time.Since(lastActivity) <= dead { // the state the daemon logs as state=liveness-timeout
		if time.Since(loopStart) > dead+5*time.Second {
			dumpStacks(t, "liveness loop never reached the dead state: a tick never returned")
		}
		tctx, tcancel := context.WithTimeout(context.Background(), tick)
		tStart := time.Now()
		err := c1.Ping(tctx)
		tcancel()
		if el := time.Since(tStart); el > maxTick {
			maxTick = el
		}
		ticks++
		if err != nil {
			lastErr = err
		} else {
			lastActivity = time.Now()
		}
	}
	reached := time.Since(loopStart)
	if ticks < 3 {
		t.Fatalf("liveness loop ticked only %d times before declaring death: a tick must have wedged", ticks)
	}
	if !errors.Is(lastErr, context.DeadlineExceeded) {
		t.Fatalf("last keepalive tick error = %v, want the tick's deadline error", lastErr)
	}
	if maxTick > tick+tickSlack {
		t.Fatalf("a Ping tick took %s, want <= %s (tick bound + slack)", maxTick, tick+tickSlack)
	}
	if reached < dead {
		t.Fatalf("dead state reached after %s, want >= %s (no frame was received)", reached, dead)
	}
	if reached > dead+3*time.Second {
		t.Fatalf("dead state reached after %s, want <= %s + margin", reached, dead)
	}
	// The parked writer is untouched by the failed ticks.
	select {
	case werr := <-writeDone:
		t.Fatalf("parked writer finished during the liveness loop (err=%v)", werr)
	default:
	}

	// And Close still provably kills the session behind the parked writer:
	// bounded, writer released by the physical close.
	closeStart := time.Now()
	_ = c1.Close()
	if el := time.Since(closeStart); el > closeWriteTimeout*4+time.Second {
		t.Fatalf("Close behind parked writer took %s, want <= %s", el, closeWriteTimeout*4+time.Second)
	}
	select {
	case err := <-writeDone:
		// Close killed the session behind the parked writer, so the writer's
		// socket write died with it: a terminal error is expected here.
		if err == nil {
			t.Fatal("parked writer returned nil after Close: want the terminal error from the dead session")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("parked writer not released after Close")
	}
}

// TestCloseWriteBoundedBehindParkedWriter is a red→green proof for the two
// deadline findings on the standalone EOF path.
//
// Case A pins the ownership of the bound: with default timeouts a parked
// writer means the standalone CloseWrite keeps waiting on the send path,
// exactly like a data Write with a zero write timeout — the 200 ms
// closeWriteTimeout is Close's graceful half only, never the standalone
// bound. Under the pre-semaphore mutex CloseWrite parked on the mutex behind
// the deadline-less writer and this phase only ended on the -timeout panic.
//
// Case B pins the ownership of the bound: once a write deadline is
// configured it governs — CloseWrite waits and writes on the session's
// deadline, NOT the internal closeWriteTimeout fallback, so a caller with a
// slow-but-live peer gets its full deadline for the EOF frame.
func TestCloseWriteBoundedBehindParkedWriter(t *testing.T) {
	// Case A — default timeouts: the standalone CloseWrite keeps waiting on
	// the send path behind the deadline-less parked writer (unbounded), and
	// does not disturb the writer in the meantime.
	client, peer := cappedTCPConnPair(t)
	_ = peer // zero-window: never read
	plain, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := NewConn(client, plain, true)
	if err != nil {
		t.Fatal(err)
	}
	writeDone := parkZeroWindowWriter(t, c1)

	cwDone := make(chan error, 1)
	go func() { cwDone <- c1.CloseWrite() }()
	select {
	case err := <-cwDone:
		t.Fatalf("standalone CloseWrite gave up early (err=%v) with no write deadline configured", err)
	case <-time.After(closeWriteTimeout*4 + 500*time.Millisecond):
	}
	// The transport is untouched and the writer is still parked.
	select {
	case werr := <-writeDone:
		t.Fatalf("CloseWrite disturbed the parked writer (err=%v)", werr)
	case <-time.After(300 * time.Millisecond):
	}
	_ = c1.CloseTransport()
	select {
	case err := <-writeDone:
		// CloseTransport killed the transport, so the parked writer's socket
		// write died with it: a terminal error is expected here.
		if err == nil {
			t.Fatal("parked writer returned nil after CloseTransport: want the terminal error from the dead transport")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CloseTransport did not release the parked writer")
	}

	// Case B — configured write deadline governs.
	client2, peer2 := cappedTCPConnPair(t)
	_ = peer2
	c2, err := NewConn(client2, plain, true)
	if err != nil {
		t.Fatal(err)
	}
	const wd = 1 * time.Second
	c2.SetWriteTimeout(wd)
	// A single big frame parks inside the write-deadline-bounded socket
	// write; when the deadline breaks it, the frame is partially emitted
	// and the send slot short-writes — the fail-closed kill is the correct
	// outcome, and the session dies with it (CloseWrite then reports the
	// recorded fatal, ErrTruncated, never the deadline class).
	frame := make([]byte, 256<<10)
	wDone := make(chan error, 1)
	go func() {
		_, err := c2.Write(frame)
		wDone <- err
	}()
	waitSendSlotHeld(t, c2, "deadline-bounded Write")
	time.Sleep(200 * time.Millisecond) // firmly inside the parked window

	err = c2.CloseWrite()
	if err == nil || errors.Is(err, ErrTransportClosed) {
		t.Fatalf("CloseWrite with write deadline after a partial-write kill = %v, want the recorded fatal (never ErrTransportClosed)", err)
	}
	select {
	case err := <-wDone:
		if err == nil {
			t.Fatal("zero-window Write returned nil; window never filled")
		}
	case <-time.After(2*wd + 2*time.Second):
		dumpStacks(t, "write-deadline-bounded Write never released the send path")
	}
	_ = c2.CloseTransport()
}
