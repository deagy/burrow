package packet

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// errPlaneGone is the injected TUN read failure for the plane-death tests.
var errPlaneGone = errors.New("tun device gone")

// failingTUN serves the packets pushed to in, then — once more than failAfter
// reads have happened — fails every read with err. Closing it ends reads with
// io.EOF like a real device teardown.
type failingTUN struct {
	in        chan []byte
	failAfter int
	err       error
	closed    chan struct{}
	once      sync.Once

	mu    sync.Mutex
	reads int
}

func newFailingTUN(failAfter int, err error) *failingTUN {
	return &failingTUN{
		in:        make(chan []byte, 16),
		failAfter: failAfter,
		err:       err,
		closed:    make(chan struct{}),
	}
}

func (f *failingTUN) Read(p []byte) (int, error) {
	f.mu.Lock()
	f.reads++
	n := f.reads
	f.mu.Unlock()
	if f.failAfter > 0 && n > f.failAfter {
		return 0, f.err
	}
	pkt, ok := <-f.in
	if !ok {
		return 0, io.EOF
	}
	return copy(p, pkt), nil
}

func (f *failingTUN) Write(p []byte) (int, error) { return len(p), nil }

func (f *failingTUN) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

// deadEndTUN ends the first read with (0, nil): a clean end nobody asked for.
type deadEndTUN struct{}

func (deadEndTUN) Read([]byte) (int, error)    { return 0, nil }
func (deadEndTUN) Write(p []byte) (int, error) { return len(p), nil }
func (deadEndTUN) Close() error                { return nil }

// planeRecorder collects OnPlaneDeath calls on a buffered channel so tests can
// assert the callback fired, with what, and how often.
type planeRecorder struct {
	calls chan error
}

func newPlaneRecorder() *planeRecorder {
	return &planeRecorder{calls: make(chan error, 8)}
}

func (r *planeRecorder) onPlaneDeath(err error) { r.calls <- err }

// one waits for a call; it fails the test when none arrives.
func (r *planeRecorder) one(t *testing.T, what string) error {
	t.Helper()
	select {
	case err := <-r.calls:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("no plane-death call for %s", what)
		return nil
	}
}

// quiet asserts no call arrives within the grace window.
func (r *planeRecorder) quiet(t *testing.T, within time.Duration) {
	t.Helper()
	select {
	case err := <-r.calls:
		t.Fatalf("unexpected plane-death call: %v", err)
	case <-time.After(within):
	}
}

// TestServerPlaneDeathAfterReads covers AC-U5 at the packet layer: a TUN read
// error that is not the server's own teardown fires OnPlaneDeath exactly once,
// carrying the read error.
func TestServerPlaneDeathAfterReads(t *testing.T) {
	dev := newFailingTUN(2, errPlaneGone)
	rec := newPlaneRecorder()
	srv := NewServer(dev, ServerOptions{OnPlaneDeath: rec.onPlaneDeath})

	addr := netip.MustParseAddr("10.99.0.2")
	stC, stS := net.Pipe()
	defer func() { _ = stC.Close() }()
	sess, err := srv.Register("c1", addr, netip.Addr{}, NewStream(stS))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer sess.Detach()

	// Two packets survive; the third read fails.
	dev.in <- []byte{0x45, 0x01}
	dev.in <- []byte{0x45, 0x02}

	if got := rec.one(t, "the failing read"); !errors.Is(got, errPlaneGone) {
		t.Errorf("plane-death error = %v, want %v", got, errPlaneGone)
	}
	// Exactly once: the loop returns after reporting, and a later Close must
	// not report the expected teardown as a second death.
	rec.quiet(t, 100*time.Millisecond)
	_ = srv.Close()
	rec.quiet(t, 100*time.Millisecond)
}

// TestServerCloseIsQuietTeardown pins the other half of the rule: a read error
// that follows the server's own Close is expected teardown and never reaches
// OnPlaneDeath.
func TestServerCloseIsQuietTeardown(t *testing.T) {
	dev := newFakeTUN()
	rec := newPlaneRecorder()
	srv := NewServer(dev, ServerOptions{OnPlaneDeath: rec.onPlaneDeath})

	if err := srv.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	_ = dev.Close() // unblocks the read with io.EOF, after closed was set
	rec.quiet(t, 200*time.Millisecond)
}

// TestServerCleanEndIsPlaneDeath covers the (0, nil) end: a TUN that ends its
// reads on its own, while nobody closed the server, is a dead plane reported
// with io.EOF as the cause.
func TestServerCleanEndIsPlaneDeath(t *testing.T) {
	rec := newPlaneRecorder()
	srv := NewServer(deadEndTUN{}, ServerOptions{OnPlaneDeath: rec.onPlaneDeath})
	defer func() { _ = srv.Close() }()

	if got := rec.one(t, "the clean end"); !errors.Is(got, io.EOF) {
		t.Errorf("plane-death error = %v, want io.EOF", got)
	}
}
