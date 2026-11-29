package main

import (
	"context"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// pin_test.go pins the two identity-pinning rules that live INSIDE the
// reconnect loop (the flag-gate half lives in dial_pin_test.go), plus the
// per-session transport watcher whose leak the same restructure fixed:
//
//   - the first session's server identity is the pin for every later attempt
//     of the process, so a reconnect onto a different server is terminal;
//   - that bound must not fire when the identity does not change;
//   - the force-close watcher retires with the session that owns the
//     transport instead of parking on the process context.

// TestReconnectRefusesChangedServerIdentity drives the drift rule end to end:
// an unpinned authenticated stdio client establishes session 1 against server
// identity A, truncation triggers an attempt, and the attempt that reaches the
// same address but meets identity B must end the client — not reconnect onto
// it — naming both fingerprints and exiting 1.
func TestReconnectRefusesChangedServerIdentity(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	skA := makeTestServerKey(t, dir)
	skB := makeTestServerKey(t, filepath.Join(dir, "b"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, opsIdentityPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: skA,
		switchAt: 2, sk2: skB, // session 2 onward presents B
		marker: "s", readUp: true, end: make(chan string, 1),
	})
	srv.start()

	stdin, stdinW := io.Pipe()
	defer func() { _ = stdinW.Close() }()
	stdout, stderr := &safeBuffer{}, &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
			"--keepalive", "60ms", "--dead-timeout", "30s", "--reconnect", "5"},
			stdin, stdout, stderr)
	}()

	waitFor(t, 5*time.Second, "session 1 active against identity A", func() bool {
		return strings.Contains(stderr.String(), "server identity=unpinned fingerprint="+skA.fingerprint) &&
			srv.ready.Load() >= 1
	})

	// Kill session 1 raw: the attempt is scheduled and lands on the same
	// address, where the server now presents B.
	srv.end <- "truncate"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(15 * time.Second):
		t.Fatalf("dial never ended; the identity change was not terminal; log:\n%s", stderr.String())
	}
	want := "server identity changed between sessions: first session saw " + skA.fingerprint +
		", this attempt presented " + skB.fingerprint
	if exit == nil || !strings.Contains(exit.Error(), want) {
		t.Fatalf("exit = %v, want it to name the identity change %q\n%s", exit, want, stderr.String())
	}
	if exitCode(exit) != 1 {
		t.Errorf("exit code = %d, want 1 (terminal): %v", exitCode(exit), exit)
	}
	log := stderr.String()
	// The refusal is terminal: the attempt was scheduled, but no session 2
	// was ever accepted, and the run must not keep grinding through the
	// remaining budget.
	if got := strings.Count(log, "reconnect ok "); got != 0 {
		t.Errorf("reconnect-ok lines = %d, want 0 (the changed identity never becomes a session):\n%s", got, log)
	}
	if srv.sessions.Load() != 2 {
		t.Errorf("server sessions = %d, want exactly 2 (the drift check fires before the tunnel handshake):\n%s", srv.sessions.Load(), log)
	}
	if got := strings.Count(log, "reconnect attempt="); got > 2 {
		t.Errorf("attempt lines = %d, want the drift to end the loop early:\n%s", got, log)
	}
}

// TestReconnectSameIdentityNotRefused is the control for the drift bound: with
// one stable server identity, reconnect proceeds exactly as before — the
// refusal line never appears, both sessions log the same fingerprint, and the
// clean end still exits 0. Removing the drift check cannot reddened this test;
// making it fire on equal fingerprints does.
func TestReconnectSameIdentityNotRefused(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, opsIdentityPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		marker: "s", readUp: true, end: make(chan string, 1),
	})
	srv.start()

	stdin, stdinW := io.Pipe()
	stdout, stderr := &safeBuffer{}, &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
			"--keepalive", "60ms", "--dead-timeout", "30s", "--reconnect", "3"},
			stdin, stdout, stderr)
	}()

	waitFor(t, 5*time.Second, "session 1 active", func() bool { return srv.ready.Load() >= 1 })
	srv.end <- "truncate"
	waitFor(t, 10*time.Second, "session 2 established on the same identity", func() bool {
		return strings.Contains(stderr.String(), "reconnect ok attempt=1/3 session=") &&
			srv.ready.Load() >= 2
	})

	_ = stdinW.Close()
	waitFor(t, 5*time.Second, "the server saw the client's stream end at EOF", func() bool {
		return srv.upEOF.Load() >= 1
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 (same identity reconnects and ends clean)\n%s", exit, stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "server identity changed between sessions") {
		t.Errorf("the drift bound fired on an unchanged identity:\n%s", log)
	}
	if got := strings.Count(log, "server identity=unpinned fingerprint="+sk.fingerprint); got != 2 {
		t.Errorf("identity lines for %s = %d, want exactly 2 (both sessions):\n%s", sk.fingerprint, got, log)
	}
}

// countingTransport records force-closes and lets the test observe them.
type countingTransport struct {
	closes chan struct{}
}

func (c *countingTransport) CloseTransport() error {
	select {
	case c.closes <- struct{}{}:
	default:
	}
	return nil
}

// TestTransportWatchersRetireWithSessions pins the watcher fix directly: a
// reconnect loop's process context is cancelled only when the process ends, so
// a force-close watcher that watches only ctx is one leaked goroutine per
// attempt, unbounded by the --reconnect budget. closeTransportOnContext binds
// the watcher to the session instead: after every session's stop has run, the
// watcher goroutines are gone even though ctx was never cancelled. Restoring
// the old bare `go func(){ <-ctx.Done(); close() }()` reddens this test.
func TestTransportWatchersRetireWithSessions(t *testing.T) {
	const sessions = 50
	ctx := context.Background() // never cancelled: the reconnect loop's reality

	before := runtime.NumGoroutine()
	stops := make([]func(), 0, sessions)
	for i := 0; i < sessions; i++ {
		tr := &countingTransport{closes: make(chan struct{}, 1)}
		stops = append(stops, closeTransportOnContext(ctx, tr))
	}
	for _, stop := range stops {
		stop()
	}
	// Give the scheduler a moment, then require the count back at baseline.
	// The bound is generous on purpose: unrelated runtime goroutines may come
	// and go, but 50 parked watchers never leave on their own.
	waitFor(t, 5*time.Second, "all 50 watchers to retire", func() bool {
		return runtime.NumGoroutine() <= before+sessions/5
	})

	// The cancellation half still works: a watcher armed on a live ctx closes
	// the transport when ctx ends, and a stop() before cancellation means the
	// session's own teardown owns the close (no stray force-close).
	tr := &countingTransport{closes: make(chan struct{}, 1)}
	stop := closeTransportOnContext(ctx, tr)
	stop()
	cctx, ccancel := context.WithCancel(context.Background())
	stop2 := closeTransportOnContext(cctx, tr)
	ccancel()
	select {
	case <-tr.closes:
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not force-close the transport")
	}
	stop2()
	// Already stopped + already cancelled: the close runs eagerly.
	tr3 := &countingTransport{closes: make(chan struct{}, 1)}
	dctx, dcancel := context.WithCancel(context.Background())
	dcancel()
	_ = closeTransportOnContext(dctx, tr3)
	select {
	case <-tr3.closes:
	case <-time.After(time.Second):
		t.Fatal("a pre-cancelled ctx must close the transport before returning")
	}
}
