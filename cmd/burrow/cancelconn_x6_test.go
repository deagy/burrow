package main

// X6 cancellation pins (SPEC-X AC-X6, review L3-15): cancellation is bound to
// the CONNECTED socket, not just the dial. Before X6, `burrow dial` could sit
// in the pre-handshake auth exchange — bounded only by --auth-timeout, which
// 0 disables — after SIGINT, and `burrow status` could sit forever on a
// daemon that accepted and then said nothing. Both now fail their blocked
// socket I/O the moment the command's context ends.

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// holdListener accepts connections and never writes a byte: the stall every
// cancellation test exercises.
func x6HoldingListener(t *testing.T) (addr string, accepted <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan struct{})
	go func() {
		held := make([]net.Conn, 0, 8)
		for {
			c, err := ln.Accept()
			if err != nil {
				for _, h := range held {
					_ = h.Close()
				}
				return
			}
			held = append(held, c)
			if len(ch) == 0 {
				close(ch)
			}
		}
	}()
	return ln.Addr().String(), ch
}

// TestX6StatusReadCancellation: a daemon that accepts the status connection
// and then stays silent used to block `burrow status` indefinitely — the
// 4 MiB cap bounds bytes, not time — and SIGINT could not end it. Cancelling
// the command context must end the read promptly with an error.
func TestX6StatusReadCancellation(t *testing.T) {
	path := statusSocketPath(t, "silent-daemon.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }() // hold it, read nothing, until closed
		close(accepted)
		time.Sleep(5 * time.Second)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	type result struct{ err error }
	done := make(chan result, 1)
	go func() {
		_, err := readStatusDocument(ctx, path)
		done <- result{err}
	}()
	<-accepted
	time.Sleep(100 * time.Millisecond) // let the read block for real
	cancel()

	select {
	case r := <-done:
		if r.err == nil {
			t.Error("readStatusDocument returned no error after cancellation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("readStatusDocument stayed blocked after cancellation (L3-15: the socket read ignored ctx)")
	}
}

// TestX6DialAuthCancellation: with --auth-timeout 0 (legal on the dial side)
// a silent server left auth.ClientEstablish in its synchronous reads with no
// deadline at all, and the cancellation-close was only installed after the
// tunnel handshake began — so a signal could not end the session. One
// dialAuthSession against a stalling server must end promptly once the
// process context is cancelled, and the outcome must be classified as the
// signal it was.
func TestX6DialAuthCancellation(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr, accepted := x6HoldingListener(t)

	ctx, cancel := context.WithCancel(context.Background())
	loop := newReconnectLoop(ctx, &reconnectPolicy{}, "alice", io.Discard)
	start := time.Now()
	done := make(chan sessionOutcome, 1)
	go func() {
		done <- dialAuthSession(loop, nil, false, alice.seed, nil, ctx, addr, nil,
			5*time.Second, "aesgcm", "tcp", 1400, 0, 0, "alice", 0,
			&tunFlags{}, &lifecycleFlags{}, strings.NewReader(""), io.Discard, io.Discard)
	}()
	<-accepted
	time.Sleep(100 * time.Millisecond) // the exchange is stalled in its read
	cancel()

	select {
	case out := <-done:
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("the stalled auth exchange took %s to notice cancellation", elapsed)
		}
		if out.err == nil {
			t.Error("the stalled auth session ended without an error")
		}
		if !out.signal {
			t.Errorf("the cancelled session was not classified as a signal: %+v", out)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("dialAuthSession ignored cancellation during the auth exchange (L3-15)")
	}
}

// TestX6InterruptOnContextRetirement pins the watcher contract the dial and
// status paths rely on: while armed, cancellation interrupts the socket; once
// retired, a late cancellation must not touch the socket's deadlines — the
// session that owns the socket afterwards sets deadlines of its own.
func TestX6InterruptOnContextRetirement(t *testing.T) {
	// Armed: cancellation fails a blocked write.
	ctx1, cancel1 := context.WithCancel(context.Background())
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	stop := interruptOnContext(ctx1, a)
	writerDone := make(chan error, 1)
	go func() {
		_, err := a.Write([]byte("never read")) // net.Pipe has no buffer
		writerDone <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel1()
	select {
	case err := <-writerDone:
		stop() // the exchange is over; retire the watcher as its users do
		if err == nil {
			t.Error("the blocked write succeeded through cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not interrupt the armed socket")
	}

	// Retired: cancellation leaves the socket alone.
	ctx2, cancel2 := context.WithCancel(context.Background())
	c, d := net.Pipe()
	defer func() { _ = c.Close(); _ = d.Close() }()
	stop2 := interruptOnContext(ctx2, c)
	stop2()
	stop2() // retiring twice is a no-op
	cancel2()
	time.Sleep(50 * time.Millisecond)
	readerDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 4)
		_, err := c.Read(buf)
		readerDone <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := d.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readerDone:
		if err != nil {
			t.Errorf("the retired socket was still interrupted: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the retired socket lost its peer traffic")
	}
}
