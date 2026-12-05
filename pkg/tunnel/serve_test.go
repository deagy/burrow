package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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

// Cancellation must leave no accepted socket without an
// owner. Each shape drives a backlog of clients into a serve loop and
// cancels while connections are still being accepted and handed off; then
// every client socket must observably close (its read stops blocking), and
// no accept goroutine may outlive the loop.

func TestServeCancellationClosesEveryAcceptedConn(t *testing.T) {
	cancellationClosesBacklog(t, false, false)
}

func TestServePoolCancellationClosesEveryAcceptedConn(t *testing.T) {
	cancellationClosesBacklog(t, false, true)
}

func TestRawCancellationClosesEveryAcceptedConn(t *testing.T) {
	cancellationClosesBacklog(t, true, false)
}

func TestRawPoolCancellationClosesEveryAcceptedConn(t *testing.T) {
	cancellationClosesBacklog(t, true, true)
}

// cancellationClosesBacklog runs one shape: n clients pile onto the
// listener(s), cancel lands with no synchronization against the accept path
// — that unsynchronized moment IS the test — and the serve loop must return
// nil with every accepted socket closed and every accept goroutine gone.
//
// The observable failure being pinned: the handoff channel was buffered, so
// a conn could land in it after the loop's closing drain had finished.
// Nobody owned that socket any more: the client's read hangs forever, the
// descriptor leaks, and the accept goroutine parked mid-send holds it.
func cancellationClosesBacklog(t *testing.T, raw, pool bool) {
	t.Helper()

	const clients = 12
	members := 1
	if pool {
		members = 3
	}
	addrs := serveFreeAddresses(t, members)

	// Goroutine headroom is captured before anything starts; unrelated test
	// residue gets slack, a parked acceptLoop does not fit under it.
	base := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		var err error
		switch {
		case raw && pool:
			err = ServeRawPoolContext(ctx, "tcp", addrs, func(net.Conn) error { return nil })
		case raw:
			err = ServeRawContext(ctx, "tcp", addrs[0], func(net.Conn) error { return nil })
		case pool:
			err = ServePoolContext(ctx, "tcp", addrs, "aesgcm", []byte("tunnel-suite-seed"),
				func(*Conn) error { return nil })
		default:
			err = ServeContext(ctx, "tcp", addrs[0], "aesgcm", []byte("tunnel-suite-seed"),
				func(*Conn) error { return nil })
		}
		serveErr <- err
	}()

	// Dial the backlog. The first dials retry until the listener is bound;
	// after that every dial lands against the live loop, so connections are
	// queued, accepted, and handed off while cancel is in flight.
	conns := make([]net.Conn, 0, clients)
	defer func() {
		for _, nc := range conns {
			_ = nc.Close()
		}
	}()
	dialStart := time.Now()
	for i := 0; i < clients; i++ {
		for {
			if time.Since(dialStart) > rawPeerWait {
				t.Fatalf("dialed only %d of %d clients", len(conns), clients)
			}
			nc, err := net.DialTimeout("tcp", addrs[i%len(addrs)], 2*time.Second)
			if err != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			conns = append(conns, nc)
			break
		}
	}

	cancel()

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("serve returned %v, want nil after cancellation", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("serve loop never returned after cancellation")
	}

	// Ownership proof, observed from the peer side: every socket the server
	// accepted must be CLOSED by the time the loop returns. A clean tunnel
	// close legitimately sends an authenticated EOF frame first, so the
	// proof is not "the first read fails" but "reads END": EOF, a reset, or
	// any terminal error. Only a read that exhausts its deadline names a
	// leak — a server side still open with nobody left to own it.
	var stuck []int
	for i, nc := range conns {
		deadline := time.Now().Add(rawPeerWait)
		for {
			if err := nc.SetReadDeadline(deadline); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			_, err := nc.Read(make([]byte, 1))
			if err == nil {
				continue // bytes of a clean close; the close must still arrive
			}
			if os.IsTimeout(err) || errors.Is(err, os.ErrDeadlineExceeded) {
				stuck = append(stuck, i)
			}
			break // EOF, reset, or any death: the socket is closed
		}
	}
	if len(stuck) > 0 {
		t.Fatalf("%d of %d client sockets stayed open after ServeContext returned (server-side leak): clients %v",
			len(stuck), len(conns), stuck)
	}

	// The accept goroutines must not outlive the loop they fed: a parked
	// sender holding a socket is the same leak seen from inside.
	waitGoroutinesBackTo(t, base+3)
}

// waitGoroutinesBackTo gives the runtime a bounded window to prove that the
// goroutines the serve loop started are gone, and dumps every stack when
// they are not.
func waitGoroutinesBackTo(t *testing.T, ceiling int) {
	t.Helper()
	deadline := time.Now().Add(rawPeerWait)
	for {
		n := runtime.NumGoroutine()
		if n <= ceiling {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			size := runtime.Stack(buf, true)
			t.Fatalf("%d goroutines still live (ceiling %d):\n%s", n, ceiling, buf[:size])
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// tempAcceptErr is an accept error in the retryable class reported through the
// net.Error Timeout signal (the production predicate retired net.Error.Temporary,
// deprecated in the standard library: timeouts are the defined half of it).
type tempAcceptErr struct{}

func (tempAcceptErr) Error() string   { return "temporary accept failure" }
func (tempAcceptErr) Timeout() bool   { return true }
func (tempAcceptErr) Temporary() bool { return true }

// fakeAddr stands in for a bound address on a scripted listener.
type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }

// flakyListener scripts Accept results. Scripted errors in errs are returned
// first, one per call; afterwards Accept blocks until a conn is pushed, a
// error arrives on fail, or the listener is closed.
type flakyListener struct {
	addr    fakeAddr
	errs    []error
	push    chan net.Conn
	fail    chan error
	done    chan struct{}
	closes  sync.Once
	accepts int32
	mu      sync.Mutex
}

func newFlakyListener(addr string) *flakyListener {
	return &flakyListener{
		addr: fakeAddr(addr),
		push: make(chan net.Conn),
		fail: make(chan error),
		done: make(chan struct{}),
	}
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	l.accepts++
	n := int(l.accepts)
	l.mu.Unlock()
	if n <= len(l.errs) {
		return nil, l.errs[n-1]
	}
	select {
	case nc := <-l.push:
		return nc, nil
	case err := <-l.fail:
		return nil, err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *flakyListener) Close() error {
	l.closes.Do(func() { close(l.done) })
	return nil
}

func (l *flakyListener) Addr() net.Addr { return l.addr }

func (l *flakyListener) acceptCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return int(l.accepts)
}

// lineLogger captures the serve logger and can signal the first line matching
// a substring, so tests can gate on log output instead of sleeping.
type lineLogger struct {
	mu    sync.Mutex
	buf   strings.Builder
	want  string
	watch chan struct{}
	fired bool
}

func newLineLogger(want string) *lineLogger {
	return &lineLogger{want: want, watch: make(chan struct{}, 1)}
}

func (l *lineLogger) Write(p []byte) (int, error) {
	l.mu.Lock()
	l.buf.Write(p)
	fire := false
	if l.want != "" && !l.fired && strings.Contains(l.buf.String(), l.want) {
		l.fired = true
		fire = true
	}
	l.mu.Unlock()
	if fire {
		select {
		case l.watch <- struct{}{}:
		default:
		}
	}
	return len(p), nil
}

func (l *lineLogger) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *lineLogger) count(sub string) int { return strings.Count(l.String(), sub) }

// captureServeLog points the package serve logger at a capture for the
// duration of the test and restores the previous logger afterwards.
func captureServeLog(t *testing.T, want string) *lineLogger {
	t.Helper()
	previous := serveLogger.Load()
	cap := newLineLogger(want)
	serveLogger.Store(log.New(cap, "", 0))
	t.Cleanup(func() { serveLogger.Store(previous) })
	return cap
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestServeAcceptRetriesTemporaryError drives three temporary accept failures
// (two via the net.Error Timeout signal, one via a syscall errno) followed by
// a successful accept. The loop must retry, log exactly ONE retry line for the
// run, and then serve the connection.
func TestServeAcceptRetriesTemporaryError(t *testing.T) {
	cap := captureServeLog(t, "accept retrying")

	ln := newFlakyListener("127.0.0.1:20800")
	ln.errs = []error{tempAcceptErr{}, syscall.EMFILE, tempAcceptErr{}}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	served := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- serveRawListeners(ctx, []net.Listener{ln}, func(c net.Conn) error {
			b := make([]byte, 4)
			if _, err := io.ReadFull(c, b); err != nil {
				return err
			}
			served <- string(b)
			return nil
		})
	}()

	c, s := net.Pipe()
	ln.push <- s
	go func() {
		_, _ = c.Write([]byte("ping"))
	}()

	select {
	case got := <-served:
		if got != "ping" {
			t.Errorf("served %q, want ping", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connection accepted after temporary errors was never served")
	}
	_ = c.Close()

	if n := ln.acceptCount(); n < 4 {
		t.Errorf("Accept called %d times, want at least 4 (3 retries + success)", n)
	}
	if n := cap.count("accept retrying"); n != 1 {
		t.Errorf("retry log lines = %d, want exactly 1:\n%s", n, cap.String())
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve after cancel = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after cancel")
	}
	if n := cap.count("accept retrying"); n != 1 {
		t.Errorf("retry log lines after exit = %d, want exactly 1:\n%s", n, cap.String())
	}
}

// TestServeAcceptClosedListenerEndsQuietly checks that a listener closed while
// the context is alive ends the loop by reporting net.ErrClosed, with no death
// line: an orderly stop is not a failure.
func TestServeAcceptClosedListenerEndsQuietly(t *testing.T) {
	cap := captureServeLog(t, "")

	ln := newFlakyListener("127.0.0.1:20801")
	ln.errs = []error{net.ErrClosed}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- serveRawListeners(ctx, []net.Listener{ln}, func(net.Conn) error { return nil })
	}()

	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("serve error = %v, want net.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not end after the listener closed")
	}
	if got := cap.String(); got != "" {
		t.Errorf("closed listener logged %q, want silence", got)
	}
}

// TestServePoolTerminalErrorIsMostRecent fails both pool members with
// permanent errors, ordered so the second failure reaches the loop last. The
// terminal serve error must be the MOST RECENT failure, and each member must
// log its own death naming its index.
func TestServePoolTerminalErrorIsMostRecent(t *testing.T) {
	errZero := errors.New("accept: member zero boom")
	errOne := errors.New("accept: member one boom")

	// Gate on member 0's death line. The death line is written after the
	// error has been queued to the loop, so releasing member 1 afterwards
	// orders the two errors deterministically.
	cap := captureServeLog(t, "member=0")

	ln0 := newFlakyListener("127.0.0.1:20802")
	ln0.errs = []error{errZero}
	ln1 := newFlakyListener("127.0.0.1:20803")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- serveRawListeners(ctx, []net.Listener{ln0, ln1}, func(net.Conn) error { return nil })
	}()

	select {
	case <-cap.watch:
	case <-time.After(5 * time.Second):
		t.Fatal("member 0 death line never appeared")
	}
	ln1.fail <- errOne

	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after every member failed")
	}

	if !errors.Is(err, errOne) {
		t.Errorf("terminal serve error = %v, want the most recent failure %v", err, errOne)
	}
	if errors.Is(err, errZero) {
		t.Errorf("terminal serve error still reports the earlier failure %v: %v", errZero, err)
	}

	waitFor(t, 5*time.Second, "member 1 death line", func() bool {
		return strings.Contains(cap.String(), "member=1")
	})
	logged := cap.String()
	for _, want := range []string{
		"accept loop ended: member=0 addr=127.0.0.1:20802 accept: member zero boom",
		"accept loop ended: member=1 addr=127.0.0.1:20803 accept: member one boom",
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("log missing %q:\n%s", want, logged)
		}
	}
}

// TestAcceptTemporaryClassification pins the retry/terminal split: descriptor
// exhaustion and aborted-connection errnos and Timeout net.Errors retry;
// net.ErrClosed and unknown errors are terminal.
func TestAcceptTemporaryClassification(t *testing.T) {
	retry := []error{
		tempAcceptErr{},
		syscall.EMFILE,
		syscall.ENFILE,
		syscall.ECONNABORTED,
		fmt.Errorf("wrapped: %w", syscall.EMFILE),
	}
	for _, err := range retry {
		if !acceptTemporary(err) {
			t.Errorf("acceptTemporary(%v) = false, want true", err)
		}
	}
	terminal := []error{
		nil,
		net.ErrClosed,
		errors.New("permanent"),
		fmt.Errorf("wrapped: %w", net.ErrClosed),
		syscall.EACCES,
	}
	for _, err := range terminal {
		if acceptTemporary(err) {
			t.Errorf("acceptTemporary(%v) = true, want false", err)
		}
	}
}

// TestRefuseFixedSeedOTPAdviceNamesWorkableRemedies pins the refusal's remedy
// text to remedies the serve API can actually execute. "pass no seed (fresh
// per session)" was the original advice, but no serve path invents a seed and
// the otp constructor rejects an empty one — every session so configured
// fails at construction — so the advice is refused here: the message must
// name another policy or the single-session helpers, and must NOT promise a
// per-session fresh seed through an empty seed argument. Reverting the advice
// text reddens this test on the "pass no seed" and remedy clauses.
func TestRefuseFixedSeedOTPAdviceNamesWorkableRemedies(t *testing.T) {
	err := ServeContext(context.Background(), "tcp", "127.0.0.1:0", "otp",
		bytes.Repeat([]byte("k"), 32), func(*Conn) error { return nil })
	if !errors.Is(err, ErrServePolicyRefused) {
		t.Fatalf("ServeContext(otp, fixed seed) = %v, want ErrServePolicyRefused", err)
	}
	msg := err.Error()
	for _, want := range []string{
		"keystream reuse across sessions", // pinned since the refusal landed
		"another policy",
		"single-session helpers",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("refusal advice %q missing %q", msg, want)
		}
	}
	if strings.Contains(msg, "pass no seed") {
		t.Fatalf("refusal advice still offers the unworkable empty-seed remedy: %q", msg)
	}
}

// TestServeContextOnListeningFiresAfterBind pins the banner-after-bind fix:
// the OnListening hook fires only once a listener actually bound, and never
// on a bind failure.
func TestServeContextOnListeningFiresAfterBind(t *testing.T) {
	addr := serveFreeAddresses(t, 1)[0]
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var fired atomic.Int32
	hook := func(s string) {
		if s != addr {
			t.Errorf("hook addr = %q, want %q", s, addr)
		}
		fired.Add(1)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- ServeContext(ctx, "tcp", addr, "plain", nil, func(*Conn) error { return nil }, hook)
	}()
	waitFor(t, 5*time.Second, "OnListening hook", func() bool { return fired.Load() == 1 })
	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("ServeContext after cancel = %v, want nil", err)
	}
}

// TestServeContextOnListeningNotFiredOnBindFailure pins the other half: when
// the bind itself fails, the hook must NOT fire — a banner printed on a failed
// bind would claim the daemon is serving when it is not.
func TestServeContextOnListeningNotFiredOnBindFailure(t *testing.T) {
	addr := serveFreeAddresses(t, 1)[0]
	// Occupy the address so the bind fails.
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	defer func() { _ = l.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var fired atomic.Int32
	hook := func(s string) { fired.Add(1) }
	err = ServeContext(ctx, "tcp", addr, "plain", nil, func(*Conn) error { return nil }, hook)
	if err == nil {
		t.Fatal("ServeContext on a taken address returned nil, want a bind error")
	}
	if fired.Load() != 0 {
		t.Fatalf("OnListening hook fired %d times, want 0 on bind failure", fired.Load())
	}
}

// TestServePoolContextOnListeningNotFiredOnBindFailure pins the pool-path
// invariant: OnListening fires only once every listener actually bound. When
// one member is taken, the pool bind fails and the hook must NOT fire — a
// banner on a failed pool bind would claim the daemon is serving when it is
// not. One free member + one occupied address.
func TestServePoolContextOnListeningNotFiredOnBindFailure(t *testing.T) {
	addrs := serveFreeAddresses(t, 2)
	l, err := net.Listen("tcp", addrs[1])
	if err != nil {
		t.Fatalf("listen %s: %v", addrs[1], err)
	}
	defer func() { _ = l.Close() }()
	var fired atomic.Int32
	hook := func(string) { fired.Add(1) }
	err = ServePoolContext(context.Background(), "tcp", addrs, "plain", nil, func(*Conn) error { return nil }, hook)
	if err == nil {
		t.Fatal("ServePoolContext on a taken member returned nil, want a bind error")
	}
	if fired.Load() != 0 {
		t.Fatalf("OnListening hook fired %d times, want 0 on bind failure", fired.Load())
	}
}

// TestServeRawPoolContextOnListeningNotFiredOnBindFailure pins the same
// invariant for the raw pool helper: hook never fires on a bind failure.
func TestServeRawPoolContextOnListeningNotFiredOnBindFailure(t *testing.T) {
	addrs := serveFreeAddresses(t, 2)
	l, err := net.Listen("tcp", addrs[1])
	if err != nil {
		t.Fatalf("listen %s: %v", addrs[1], err)
	}
	defer func() { _ = l.Close() }()
	var fired atomic.Int32
	hook := func(string) { fired.Add(1) }
	err = ServeRawPoolContext(context.Background(), "tcp", addrs, func(net.Conn) error { return nil }, hook)
	if err == nil {
		t.Fatal("ServeRawPoolContext on a taken member returned nil, want a bind error")
	}
	if fired.Load() != 0 {
		t.Fatalf("OnListening hook fired %d times, want 0 on bind failure", fired.Load())
	}
}

// TestServeRawContextOnListeningFiresAfterBind pins the same fix for the raw
// serve helper (the daemon path): the hook fires after the bind.
func TestServeRawContextOnListeningFiresAfterBind(t *testing.T) {
	addr := serveFreeAddresses(t, 1)[0]
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var fired atomic.Int32
	hook := func(s string) {
		if s != addr {
			t.Errorf("hook addr = %q, want %q", s, addr)
		}
		fired.Add(1)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- ServeRawContext(ctx, "tcp", addr, func(net.Conn) error { return nil }, hook)
	}()
	waitFor(t, 5*time.Second, "OnListening hook", func() bool { return fired.Load() == 1 })
	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("ServeRawContext after cancel = %v, want nil", err)
	}
}

// TestAcceptRetriesCounted pins the accept_retries counter: a temporary
// accept failure bumps the process-wide count and is visible to the status
// snapshot.
func TestAcceptRetriesCounted(t *testing.T) {
	before := AcceptRetryCount()
	ln := newFlakyListener("127.0.0.1:0")
	ln.errs = []error{tempAcceptErr{}, tempAcceptErr{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conns := make(chan net.Conn, 1)
	errs := make(chan error, 1)
	go func() {
		acceptLoop(ctx, ln, "member", conns, errs)
	}()
	waitFor(t, 5*time.Second, "accept retry", func() bool { return AcceptRetryCount() >= before+2 })
	cancel()
}
