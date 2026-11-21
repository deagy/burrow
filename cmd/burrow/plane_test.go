package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// errPlaneBoom is the injected TUN read failure for the plane-watcher daemon tests.
var errPlaneBoom = errors.New("tun device gone")

// failReadTun is a TUN device whose every read fails: the server plane dies
// the moment the packet server starts.
type failReadTun struct {
	name  string
	err   error
	once  sync.Once
	clost chan struct{}
}

func (d *failReadTun) Name() string { return d.name }

func (d *failReadTun) Read([]byte) (int, error) { return 0, d.err }

func (d *failReadTun) Write(p []byte) (int, error) { return len(p), nil }

func (d *failReadTun) Close() error {
	d.once.Do(func() { close(d.clost) })
	return nil
}

// installFailReadTun routes openTun for the named device to the failing one.
func installFailReadTun(t *testing.T, dev *failReadTun) {
	t.Helper()
	old := openTun
	openTun = func(name string) (tunDevice, error) {
		if name == dev.name {
			return dev, nil
		}
		return nil, fmt.Errorf("no fake device %q", name)
	}
	t.Cleanup(func() { openTun = old })
}

// planePort carries the PID-derived start offset: the
// 20800-20849 range is "not exclusive to this binary", so two concurrent
// cmd/burrow test processes (a rooted -count=2 pass, a gate worktree, a
// parallel CI job) must not both probe 20801 first and race to bind — the
// bind-collision failure this pattern avoids. Same pattern as reserveCounter.
var planePort = int32(os.Getpid() % 50)

// planeAddr returns a free 127.0.0.1 address in the 20800-20849 range.
func planeAddr(t *testing.T) string {
	t.Helper()
	for i := 0; i < 50; i++ {
		port := 20800 + int(atomic.AddInt32(&planePort, 1)%50)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = ln.Close()
		time.Sleep(20 * time.Millisecond)
		return addr
	}
	t.Fatal("no free port in 20800-20849")
	return ""
}

// TestPlaneWatchPinnedLine pins the plane-watcher wiring unit by unit: the first death
// logs exactly the pinned line, cancels the daemon context once, records the
// first cause, and a nil watcher is inert.
func TestPlaneWatchPinnedLine(t *testing.T) {
	var buf safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	pw := newPlaneWatch(cancel, func(format string, args ...any) {
		_, _ = fmt.Fprintf(&buf, format, args...)
	})

	pw.onPlaneDeath(errPlaneBoom)
	pw.onPlaneDeath(errors.New("second death"))

	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("plane death did not cancel the daemon context")
	}
	if got := buf.String(); got != "state=server-plane-stopped err=tun device gone\n" {
		t.Errorf("plane log = %q, want the pinned line once", got)
	}
	if err := pw.err(); !errors.Is(err, errPlaneBoom) {
		t.Errorf("recorded cause = %v, want the first death %v", err, errPlaneBoom)
	}

	var nilWatch *planeWatch
	nilWatch.onPlaneDeath(errPlaneBoom) // must not panic
	if err := nilWatch.err(); err != nil {
		t.Errorf("nil watcher recorded %v, want nothing", err)
	}
}

// TestPacketDaemonPlaneDeath is the plane-death daemon test: a server TUN that dies
// outside teardown logs the plane-stopped line, still runs the pinned drain
// sequence, and the daemon exits non-zero with the cause.
func TestPacketDaemonPlaneDeath(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	installFailReadTun(t, &failReadTun{name: "srv0", err: errPlaneBoom, clost: make(chan struct{})})

	addr := planeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

	// No signal: the daemon must take itself down.
	err := waitDaemonExit(t, done)
	if err == nil {
		t.Fatal("daemon exited 0 after the server plane died, want non-zero with the cause")
	}
	if !strings.Contains(err.Error(), "server TUN plane stopped") {
		t.Errorf("exit error = %v, want it to name the plane stop", err)
	}
	if !errors.Is(err, errPlaneBoom) || !strings.Contains(err.Error(), errPlaneBoom.Error()) {
		t.Errorf("exit error = %v, want it to carry the cause %v", err, errPlaneBoom)
	}

	logged := stderr.String()
	if got := strings.Count(logged, "state=server-plane-stopped err=tun device gone"); got != 1 {
		t.Errorf("plane-stopped lines = %d, want exactly 1:\n%s", got, logged)
	}
	// The pinned drain sequence must still run to the end.
	if !strings.Contains(logged, "state=draining") {
		t.Errorf("drain sequence missing after plane death:\n%s", logged)
	}
}

// TestPacketDaemonHealthyPlaneQuiet is the other half of that proof: a healthy
// plane stopped by a signal stays silent about plane death and exits clean
// with the pinned sequence.
func TestPacketDaemonHealthyPlaneQuiet(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)

	addr := planeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)
	// Give the plane a moment to prove it is alive (no read failure).
	time.Sleep(200 * time.Millisecond)
	cancel()

	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("healthy daemon exit = %v, want clean", err)
	}
	logged := stderr.String()
	if strings.Contains(logged, "state=server-plane-stopped") {
		t.Errorf("healthy shutdown reported a plane death:\n%s", logged)
	}
	if !strings.Contains(logged, "state=draining") {
		t.Errorf("pinned drain sequence missing:\n%s", logged)
	}
	if !srv.isClosed() {
		t.Error("the packet server must close its device at shutdown")
	}
}
