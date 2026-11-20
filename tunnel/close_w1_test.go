//go:build unix

package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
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
