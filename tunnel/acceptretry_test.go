package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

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
