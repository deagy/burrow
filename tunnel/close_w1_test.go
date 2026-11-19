package tunnel

import (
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
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
		t.Skipf("dial failed: %v", err)
	}
	defer func() { _ = client.Close() }()
	a := <-acc
	if a.err != nil {
		t.Fatalf("accept: %v", a.err)
	}
	peer := a.conn
	defer func() { _ = peer.Close() }()
	// Shrink the peer's receive buffer so the window fills after a few frames
	// rather than megabytes. Best-effort: a smaller buffer is not guaranteed,
	// but the writer loop fills the window either way.
	if tc, ok := peer.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}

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
	// window fills and a Write blocks inside the socket write. The peer never
	// reads, so the parked Write stays parked until W1a's deadline releases it.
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

	// The transport is provably dead: the peer's read drains whatever made it
	// through the window, then sees EOF or a reset (closing a socket with
	// unsent/unacked data sends FIN only after the kernel has pushed the
	// queued send backlog, or RST once it gives up on it). A QUIET read means
	// the socket stayed open, which is exactly the B1 failure.
	//
	// The assertion is idle-based (W9): every Read gets a fresh deadline, so
	// "transport not closed" means 2 s with NO bytes and NO termination after
	// the last successful read — data still arriving is drain progress, not a
	// live transport. A generous overall cap still fails a genuinely-live
	// transport, and 64 KiB reads keep syscall count low over a multi-MB
	// backlog.
	//
	// Why (mirror-CI run 44470838255, deterministic on the runner, never in
	// ~25 default-config local runs): Close() closes the client socket
	// synchronously, but Linux keeps pushing the queued send backlog after
	// close and only then sends FIN/RST — with autotuned loopback buffers
	// that backlog is megabytes. Locally reproduced on 2 pinned cores
	// (taskset) with 1 MiB frames + a 4 MiB client-side SetWriteBuffer
	// (the wmem_max ceiling, same default the runner has): ~8 MB is queued
	// when the writer parks, and the pre-W9 form — ONE fixed 2 s deadline set
	// before draining — failed 9/40 runs with the exact CI signature
	// (2.50-2.53 s total = 0.3 s park + ~0.2 s Close + a drain that outlived
	// the absolute deadline; "slow to drain" mistaken for "still open"). The
	// idle-based form passed 40/40 under the same pressure with the drain
	// measured at 1.79-2.05 s (~8.2 MB).
	//
	// The failure path still dumps full evidence (Close's own error, per-phase
	// timings, drain stats, and post-Close CLIENT-side probes: a genuinely
	// closed fd must reject Write with "use of closed network connection"), so
	// a runner failure with a DIFFERENT signature — e.g. zero bytes and no
	// FIN/RST for 2 s, meaning the close never reached the kernel or the
	// packet path went silent — is self-diagnosing. (The SetReadBuffer above
	// runs after accept and is best-effort load shaping, not asserted on; do
	// not relocate it unless verified to shrink the queue on both local and
	// CI runners.)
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
