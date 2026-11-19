package tunnel

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	// servePortBase is the first port of the private range the serve tests
	// use. The range is deliberately outside the kernel's ephemeral range:
	// the port allocator hands recently freed ephemeral ports to whatever
	// process asks next, so a test that binds an ephemeral address can have
	// it stolen by another test binary running in parallel, and a test that
	// assumes a probed port stays dead is then broken by an unrelated
	// process. A private range keeps the serve tests deterministic.
	//
	// "Private" means private to this suite, not to the host: another run of
	// the same suite (a gate worktree, a parallel CI job on a shared runner)
	// walks these same hundred ports, so no test may treat a leased number as
	// exclusive to its own process. servePortCounter spreads concurrent runs
	// apart, and requireListenerClosed proves a listener was released without
	// needing the number to be unclaimed.
	servePortBase = 20000
	// servePortCount is how many ports the private range holds.
	servePortCount = 100
)

// servePortCounter drives serveFreeAddresses. One counter walks the whole
// private range so concurrent callers are never handed the same port twice:
// the walk-from-servePortBase this replaced gave every caller the same first
// free port, so two callers could both probe it while it was still free and
// then race to bind it — under `make fuzz` the fuzz engine runs the suite
// concurrently and TestServePoolCancellationClosesEveryAcceptedConn failed
// with "listen tcp 127.0.0.1:20000: bind: address already in use". The
// counter is the same allocation pattern cmd/burrow's reserveAddr uses.
//
// The walk starts at a per-process offset rather than at the base because the
// range is not exclusive to this binary: every other run of this suite on the
// host (a gate worktree, a parallel CI job sharing the runner's namespace)
// walks the same hundred ports from its own counter. Two binaries that both
// start at servePortBase+1 track each other port for port and collide on every
// round; a PID-derived offset makes them interleave instead.
var servePortCounter = int32(os.Getpid() % servePortCount)

// serveFreeAddresses returns n distinct free addresses from the private port
// range. Each address is probed with a listener that is closed immediately so
// the serve loop can bind it itself.
func serveFreeAddresses(t *testing.T, n int) []string {
	t.Helper()
	addrs := make([]string, 0, n)
	for len(addrs) < n {
		var addr string
		for attempt := 0; ; attempt++ {
			if attempt >= servePortCount {
				t.Fatalf("no free address in the private port range %d-%d after %d calls",
					servePortBase, servePortBase+servePortCount-1, len(addrs))
			}
			leaseIndex := atomic.AddInt32(&servePortCounter, 1)
			port := servePortBase + int(leaseIndex%int32(servePortCount))
			addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				// The port is taken (by a leftover listener of an earlier test,
				// for instance); try the next one.
				continue
			}
			if err := ln.Close(); err != nil {
				t.Fatalf("close probe listener %s: %v", addr, err)
			}
			recordLease(addr, leaseIndex, t.Name())
			break
		}
		// Brief pause so a departing socket is out of the way before the
		// caller binds it, as in cmd/burrow's reserveAddr.
		time.Sleep(20 * time.Millisecond)
		addrs = append(addrs, addr)
	}
	return addrs
}

// serveFreeAddress returns one free address from the private port range.
func serveFreeAddress(t *testing.T) string {
	t.Helper()
	return serveFreeAddresses(t, 1)[0]
}

// dialServeAddr dials addr, retrying while the serve loop is still binding
// the listener. The retry avoids a bind probe, which would race the serve
// loop's own bind for the same address.
func dialServeAddr(addr string, timeout time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	var err error
	for {
		var nc net.Conn
		nc, err = net.Dial("tcp", addr)
		if err == nil {
			return nc, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitForServe polls cond until it holds or the deadline passes.
func waitForServe(t *testing.T, cond func() bool, failMsg string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s", failMsg)
}

// silenceServeLogger points the session logger at io.Discard for the duration
// of the test, so an expected handler error does not spam the test output.
func silenceServeLogger(t *testing.T) {
	t.Helper()
	previous := serveLogger.Load()
	serveLogger.Store(log.New(io.Discard, "", 0))
	t.Cleanup(func() { serveLogger.Store(previous) })
}

// TestServeContextMultiClient serves five concurrent clients on one listener
// and requires every one of them to be served, then a sixth, to prove the loop
// keeps running after each handler returned.
func TestServeContextMultiClient(t *testing.T) {
	addr := serveFreeAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var served atomic.Int64
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeContext(ctx, "tcp", addr, "plain", nil, func(*Conn) error {
			served.Add(1)
			return nil
		})
	}()

	const clients = 5
	dialErrs := make(chan error, clients)
	var wg sync.WaitGroup
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			nc, err := dialServeAddr(addr, 5*time.Second)
			if err != nil {
				dialErrs <- err
				return
			}
			defer func() { _ = nc.Close() }()
			// Hold the session open briefly so the handler runs while the
			// client is still connected.
			time.Sleep(20 * time.Millisecond)
			dialErrs <- nil
		}()
	}
	wg.Wait()
	close(dialErrs)
	for err := range dialErrs {
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
	}

	waitForServe(t, func() bool { return served.Load() == clients },
		"serve loop did not serve all clients")

	// Every handler has returned by now, so this connection proves the loop
	// keeps serving after the sessions ended.
	nc, err := dialServeAddr(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial after handlers returned: %v", err)
	}
	defer func() { _ = nc.Close() }()
	waitForServe(t, func() bool { return served.Load() == clients+1 },
		"serve loop stopped serving after the handlers returned")

	select {
	case err := <-errCh:
		t.Fatalf("ServeContext returned early: %v", err)
	default:
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeContext after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeContext did not return after cancellation")
	}
}

// TestServeContextHandlerError requires a failing handler to fail only its
// own session: the serve loop keeps accepting and a second client is served.
func TestServeContextHandlerError(t *testing.T) {
	silenceServeLogger(t)

	addr := serveFreeAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var served atomic.Int64
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeContext(ctx, "tcp", addr, "plain", nil, func(*Conn) error {
			served.Add(1)
			return errors.New("boom")
		})
	}()

	first, err := dialServeAddr(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	defer func() { _ = first.Close() }()
	waitForServe(t, func() bool { return served.Load() == 1 },
		"failing handler was never called")

	// The handler error must not stop the serve loop.
	select {
	case err := <-errCh:
		t.Fatalf("ServeContext returned after a handler error: %v", err)
	default:
	}

	second, err := dialServeAddr(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	defer func() { _ = second.Close() }()
	waitForServe(t, func() bool { return served.Load() == 2 },
		"serve loop stopped after a handler error")

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeContext after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeContext did not return after cancellation")
	}
}

// TestServeContextCancel cancels the serve loop and requires a prompt return
// plus a closed listener.
func TestServeContextCancel(t *testing.T) {
	addr := serveFreeAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeContext(ctx, "tcp", addr, "plain", nil, func(*Conn) error {
			return nil
		})
	}()

	// Wait until the listener is up, then cancel while the loop is blocked in
	// Accept.
	probe, err := dialServeAddr(addr, 5*time.Second)
	if err != nil {
		t.Fatalf("probe dial: %v", err)
	}
	_ = probe.Close()

	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeContext after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeContext did not return promptly after cancellation")
	}

	// The listener must be closed.
	requireListenerClosed(t, addr)
}

// TestServePoolContextRepeatedSessions serves three sequential sessions on a
// two-member pool and requires every member to keep accepting afterwards.
func TestServePoolContextRepeatedSessions(t *testing.T) {
	addrs := serveFreeAddresses(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var served atomic.Int64
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServePoolContext(ctx, "tcp", addrs, "plain", nil, func(*Conn) error {
			served.Add(1)
			return nil
		})
	}()

	// Three sequential sessions, alternating members so both sides of the
	// pool are exercised.
	for i := 0; i < 3; i++ {
		addr := addrs[i%len(addrs)]
		nc, err := dialServeAddr(addr, 5*time.Second)
		if err != nil {
			t.Fatalf("session %d dial %s: %v", i, addr, err)
		}
		_ = nc.Close()
		want := int64(i + 1)
		waitForServe(t, func() bool { return served.Load() == want },
			"pool serve loop did not serve session")
	}

	// Every pool member must still accept: the listeners stay open for the
	// whole life of the serve loop.
	for _, addr := range addrs {
		before := served.Load()
		nc, err := dialServeAddr(addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial pool member %s after the sessions: %v", addr, err)
		}
		_ = nc.Close()
		waitForServe(t, func() bool { return served.Load() == before+1 },
			"pool member stopped accepting between sessions")
	}

	// The listeners are still bound, so the addresses cannot be re-bound.
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			_ = ln.Close()
			t.Fatalf("pool listener %s was closed between sessions", addr)
		}
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServePoolContext after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServePoolContext did not return after cancellation")
	}

	// After the shutdown every listener is closed.
	for _, addr := range addrs {
		requireListenerClosed(t, addr)
	}
}

// TestServePoolContextCap rejects a pool larger than the daemon-mode cap.
func TestServePoolContextCap(t *testing.T) {
	addrs := serveFreeAddresses(t, maxServePoolSize+1)
	err := ServePoolContext(context.Background(), "tcp", addrs, "plain", nil, func(*Conn) error {
		return nil
	})
	if err == nil {
		t.Fatalf("ServePoolContext accepted a %d-member pool", len(addrs))
	}
	if !strings.Contains(err.Error(), "16") {
		t.Fatalf("ServePoolContext cap error = %v, want the cap in the message", err)
	}

	// The cap is checked before binding, so no listener was opened.
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("oversized pool left a listener bound at %s: %v", addr, err)
		}
		_ = ln.Close()
	}
}
