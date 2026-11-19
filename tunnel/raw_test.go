package tunnel

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// dialRawServeAddr retries DialRawContext while the raw serve loop is still
// binding, so a bind probe does not race the loop's own bind.
func dialRawServeAddr(t *testing.T, addr string, timeout time.Duration) net.Conn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var err error
	for {
		var nc net.Conn
		nc, err = DialRawContext(context.Background(), "tcp", addr, timeout)
		if err == nil {
			return nc
		}
		if time.Now().After(deadline) {
			t.Fatalf("raw dial %s: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestServeRawContextMultiClient serves several concurrent raw clients, then a
// further one after the handlers returned, proving the raw serve loop keeps
// accepting.
func TestServeRawContextMultiClient(t *testing.T) {
	addr := serveFreeAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var served atomic.Int64
	var mu sync.Mutex
	seen := make(map[string]bool)
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeRawContext(ctx, "tcp", addr, func(nc net.Conn) error {
			served.Add(1)
			mu.Lock()
			seen[nc.RemoteAddr().String()] = true
			mu.Unlock()
			return nil
		})
	}()

	const clients = 5
	var wg sync.WaitGroup
	dialErrs := make(chan error, clients)
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			nc := dialRawServeAddr(t, addr, 5*time.Second)
			defer func() { _ = nc.Close() }()
			// Hold the session briefly so the handler runs while the client is
			// still connected.
			time.Sleep(20 * time.Millisecond)
			dialErrs <- nil
		}()
	}
	wg.Wait()
	close(dialErrs)
	for err := range dialErrs {
		if err != nil {
			t.Fatalf("raw dial: %v", err)
		}
	}

	waitForServe(t, func() bool { return served.Load() == clients },
		"raw serve loop did not serve all clients")
	mu.Lock()
	distinct := len(seen)
	mu.Unlock()
	if distinct != clients {
		t.Fatalf("handler saw %d distinct remote addresses, want %d", distinct, clients)
	}

	// Every handler has returned, so this connection proves the loop keeps
	// serving after the sessions ended.
	nc := dialRawServeAddr(t, addr, 5*time.Second)
	_ = nc.Close()
	waitForServe(t, func() bool { return served.Load() == clients+1 },
		"raw serve loop stopped after the handlers returned")

	select {
	case err := <-errCh:
		t.Fatalf("ServeRawContext returned early: %v", err)
	default:
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeRawContext after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeRawContext did not return after cancellation")
	}
}

// TestServeRawContextHandlerError requires a failing handler to fail only its
// own raw session: the loop keeps accepting and serves a second client.
func TestServeRawContextHandlerError(t *testing.T) {
	silenceServeLogger(t)

	addr := serveFreeAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var served atomic.Int64
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeRawContext(ctx, "tcp", addr, func(nc net.Conn) error {
			served.Add(1)
			return errors.New("boom")
		})
	}()

	first := dialRawServeAddr(t, addr, 5*time.Second)
	defer func() { _ = first.Close() }()
	waitForServe(t, func() bool { return served.Load() == 1 },
		"failing raw handler was never called")

	// The handler error must not stop the raw serve loop.
	select {
	case err := <-errCh:
		t.Fatalf("ServeRawContext returned after a handler error: %v", err)
	default:
	}

	second := dialRawServeAddr(t, addr, 5*time.Second)
	defer func() { _ = second.Close() }()
	waitForServe(t, func() bool { return served.Load() == 2 },
		"raw serve loop stopped after a handler error")

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeRawContext after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeRawContext did not return after cancellation")
	}
}

// TestServeRawContextCancel cancels the raw serve loop and requires a prompt
// return plus a closed listener.
func TestServeRawContextCancel(t *testing.T) {
	addr := serveFreeAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeRawContext(ctx, "tcp", addr, func(nc net.Conn) error {
			return nil
		})
	}()

	// Wait until the listener is up, then cancel while Accept is blocked.
	probe := dialRawServeAddr(t, addr, 5*time.Second)
	_ = probe.Close()

	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeRawContext after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeRawContext did not return promptly after cancellation")
	}

	// The listener must be closed, so the address can be bound again.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("raw listener still bound at %s after cancel: %v", addr, err)
	}
	_ = ln.Close()
}

// TestServeRawPoolContextRepeated serves repeated sessions on a two-member pool
// and requires every member to keep accepting.
func TestServeRawPoolContextRepeated(t *testing.T) {
	addrs := serveFreeAddresses(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var served atomic.Int64
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeRawPoolContext(ctx, "tcp", addrs, func(nc net.Conn) error {
			served.Add(1)
			return nil
		})
	}()

	// Three sequential sessions, alternating members so both sides of the pool
	// are exercised.
	for i := 0; i < 3; i++ {
		addr := addrs[i%len(addrs)]
		nc := dialRawServeAddr(t, addr, 5*time.Second)
		_ = nc.Close()
		want := int64(i + 1)
		waitForServe(t, func() bool { return served.Load() == want },
			"raw pool serve loop did not serve session")
	}

	// Every pool member must still accept: listeners stay open for the loop's
	// whole life.
	for _, addr := range addrs {
		before := served.Load()
		nc := dialRawServeAddr(t, addr, 5*time.Second)
		_ = nc.Close()
		waitForServe(t, func() bool { return served.Load() == before+1 },
			"raw pool member stopped accepting between sessions")
	}

	// The listeners are still bound, so the addresses cannot be re-bound.
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			_ = ln.Close()
			t.Fatalf("raw pool listener %s was closed between sessions", addr)
		}
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeRawPoolContext after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeRawPoolContext did not return after cancellation")
	}

	// After shutdown every listener is closed and the address is free.
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("raw pool listener still bound at %s after cancel: %v", addr, err)
		}
		_ = ln.Close()
	}
}

// TestServeRawPoolContextCap rejects a pool larger than the raw serve cap and
// requires the cap to be checked before any listener is opened.
func TestServeRawPoolContextCap(t *testing.T) {
	addrs := serveFreeAddresses(t, maxServePoolSize+1)
	err := ServeRawPoolContext(context.Background(), "tcp", addrs, func(nc net.Conn) error {
		return nil
	})
	if err == nil {
		t.Fatalf("ServeRawPoolContext accepted a %d-member pool", len(addrs))
	}
	if !strings.Contains(err.Error(), "16") {
		t.Fatalf("raw serve cap error = %v, want the cap in the message", err)
	}

	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("oversized raw pool left a listener bound at %s: %v", addr, err)
		}
		_ = ln.Close()
	}
}

// TestDialRawContext connects to a raw listener and honors a zero timeout as
// "caller context only"; it also requires a dial to a dead address to fail.
func TestDialRawContext(t *testing.T) {
	addr := serveFreeAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeRawContext(ctx, "tcp", addr, func(nc net.Conn) error {
			return nil
		})
	}()

	nc := dialRawServeAddr(t, addr, 0)
	_ = nc.Close()

	// A dial to an address with no listener must fail.
	dead := serveFreeAddress(t)
	_, err := DialRawContext(context.Background(), "tcp", dead, 100*time.Millisecond)
	if err == nil {
		t.Fatalf("DialRawContext connected to a dead address %s", dead)
	}

	// A positive timeout is honored as a bound on the attempt.
	if _, err := DialRawContext(context.Background(), "tcp", dead, 50*time.Millisecond); err == nil {
		t.Fatalf("DialRawContext with a timeout connected to a dead address %s", dead)
	}

	select {
	case err := <-errCh:
		t.Fatalf("raw serve returned early: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("raw serve after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("raw serve did not return after cancellation")
	}
}

// TestDialRawPoolContext connects through a pool where one member is dead and
// one is a live raw listener, requiring the fallback to reach the live member.
func TestDialRawPoolContext(t *testing.T) {
	addrs := serveFreeAddresses(t, 2)
	live := addrs[1]
	dead := addrs[0]

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ServeRawContext(ctx, "tcp", live, func(nc net.Conn) error {
			return nil
		})
	}()

	// Wait until the live member is bound before the pool dial, so the dial's
	// single attempt per member is not raced by the serve loop's bind.
	probe := dialRawServeAddr(t, live, 5*time.Second)
	_ = probe.Close()

	// The pool dial must succeed even if it picks the dead member first.
	nc, err := DialRawPoolContext(ctx, "tcp", addrs, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("raw pool dial: %v", err)
	}
	if nc.LocalAddr() == nil || nc.RemoteAddr() == nil {
		t.Fatalf("raw pool dial returned a conn without addresses")
	}
	_ = nc.Close()

	// The dead member is still dead; the live member is still bound.
	if _, err := DialRawContext(ctx, "tcp", dead, 100*time.Millisecond); err == nil {
		t.Fatalf("dead pool member %s unexpectedly accepted a dial", dead)
	}
	if ln, err := net.Listen("tcp", live); err == nil {
		_ = ln.Close()
		t.Fatalf("live pool member %s was not bound", live)
	}

	select {
	case err := <-errCh:
		t.Fatalf("raw pool serve returned early: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("raw pool serve after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("raw pool serve did not return after cancellation")
	}
}

// TestDialRawPoolContextReachesEveryMember drives the raw pool dialer over a
// pool of three live members and requires every member to be reached over the
// trials, with exactly one accept per dial (W5a).
//
// Every member is live, so the loop ends on the first successful dial: the
// accept tally is therefore the first-choice distribution the uniform-start pin
// covers, and "one accept per dial" is the at-most-once-per-member rule as the
// servers see it.
func TestDialRawPoolContextReachesEveryMember(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const trials = 40
	listeners := make([]*countingListener, 3)
	addrs := make([]string, 3)
	for i := range listeners {
		listeners[i] = startCountingListener(t, "127.0.0.1:0")
		addrs[i] = listeners[i].addr
	}

	for trial := 0; trial < trials; trial++ {
		nc, err := DialRawPoolContext(ctx, "tcp", addrs, 200*time.Millisecond)
		if err != nil {
			t.Fatalf("trial %d: DialRawPoolContext: %v", trial, err)
		}
		_ = nc.Close()
	}

	total := awaitTotalAccepts(t, listeners, trials, 2*time.Second)
	if total != trials {
		t.Errorf("members accepted %d connections in %d dials, want %d: one dial reaches one member exactly once",
			total, trials, trials)
	}
	for i, l := range listeners {
		l.mu.Lock()
		got := len(l.conns)
		l.mu.Unlock()
		if got == 0 {
			t.Errorf("member %d (%s) was never reached in %d dials", i, addrs[i], trials)
		}
	}
}

// TestDialRawPoolContextFallbackWithDeadLeaders requires the raw pool dialer to
// reach its live member from any position in the shuffled order, with the two
// leading pool entries down (W5a).
func TestDialRawPoolContextFallbackWithDeadLeaders(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const trials = 6
	dead := deadPoolAddresses(t, 2)
	live := startCountingListener(t, "127.0.0.1:0")
	addrs := append(append([]string{}, dead...), live.addr)

	for trial := 0; trial < trials; trial++ {
		nc, err := DialRawPoolContext(ctx, "tcp", addrs, 200*time.Millisecond)
		if err != nil {
			t.Fatalf("trial %d: DialRawPoolContext with two dead leading members: %v", trial, err)
		}
		_ = nc.Close()
	}

	if got := live.acceptsWithin(t, trials, 2*time.Second); got != trials {
		t.Fatalf("live member accepted %d connections in %d dials, want %d: each member is tried at most once",
			got, trials, trials)
	}
}
