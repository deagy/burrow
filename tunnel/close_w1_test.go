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
	_ = c.Close() // first-error classification is exercised by the existing Close pins
	elapsed := time.Since(start)

	// The parked Write must now be released (its socket write died with the
	// transport), so the writer goroutine returns.
	select {
	case <-writeDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("parked Write not released after Close: transport did not unblock the writer")
	}

	// AC-W1 bound. The sticky buffered error makes the post-acquire EOF path fail
	// fast, so this is normally closeWriteTimeout + a few ms; the generous slack
	// covers -race load under -count=100.
	if limit := closeWriteTimeout*4 + time.Second; elapsed > limit {
		t.Fatalf("Close took %s, want <= %s (closeWriteTimeout + slack)", elapsed, limit)
	}

	// The transport is provably dead: the peer's next read drains whatever made
	// it through the window, then sees EOF or a reset (the close of a socket with
	// unsent/unacked data sends RST). A clean read timeout means the socket stayed
	// open, which is exactly the B1 failure.
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	for {
		_, rerr := peer.Read(buf)
		if rerr == nil {
			continue // drained buffered bytes; keep going until the stream ends
		}
		if rerr == io.EOF || errors.Is(rerr, syscall.ECONNRESET) {
			break // stream ended: transport closed
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("peer still readable after Close: transport not closed")
		}
		break // any other terminal error still proves the socket died
	}
}
