package runner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/daemon"
)

// errPlaneBoom is the injected TUN read failure for the plane-watcher tests.
var errPlaneBoom = errors.New("tun device gone")

// TestPlaneWatchPinnedLine pins the plane-watcher wiring unit by unit: the first death
// logs exactly the pinned line, cancels the daemon context once, records the
// first cause, and a nil watcher is inert.
func TestPlaneWatchPinnedLine(t *testing.T) {
	var buf safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	pw := NewPlaneWatch(cancel, func(format string, args ...any) {
		_, _ = fmt.Fprintf(&buf, format, args...)
	})

	pw.OnPlaneDeath(errPlaneBoom)
	pw.OnPlaneDeath(errors.New("second death"))

	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("plane death did not cancel the daemon context")
	}
	if got := buf.String(); got != "state=server-plane-stopped err=tun device gone\n" {
		t.Errorf("plane log = %q, want the pinned line once", got)
	}
	if err := pw.Err(); !errors.Is(err, errPlaneBoom) {
		t.Errorf("recorded cause = %v, want the first death %v", err, errPlaneBoom)
	}

	var nilWatch *planeWatch
	nilWatch.OnPlaneDeath(errPlaneBoom) // must not panic
	if err := nilWatch.Err(); err != nil {
		t.Errorf("nil watcher recorded %v, want nothing", err)
	}
}

// TestStartDaemonServicesCancelsContextsOnStatusFailure pins the L8 contract: a status-socket bind
// failure is the last startup step, and it must not orphan the termCtx / forceCtx the startup just
// installed (the SIGHUP watcher and the session-work context would live past the failed startup).
func TestStartDaemonServicesCancelsContextsOnStatusFailure(t *testing.T) {
	dir := t.TempDir()
	// A regular file where the socket must bind: ServeStatusSocket refuses it.
	path := filepath.Join(dir, "status.sock")
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatalf("seed path: %v", err)
	}

	r := &DaemonRunner{
		Registry:     daemon.NewRegistry(0),
		Conns:        make(map[string]io.Closer),
		StatusSocket: path,
		Log:          NewLockedWriter(io.Discard),
	}
	// A log writer that is nil would panic inside the refusal path; the
	// helper above is enough.

	_, err := StartDaemonServices(context.Background(), r, nil, StatusMeta{})
	if err == nil {
		t.Fatal("StartDaemonServices succeeded on a non-socket path")
	}
	if r.termCtx == nil || r.termCtx.Err() == nil {
		t.Errorf("termCtx not cancelled on status-socket failure: err=%v", r.termCtx.Err())
	}
	if r.forceCtx == nil || r.forceCtx.Err() == nil {
		t.Errorf("forceCtx not cancelled on status-socket failure: err=%v", r.forceCtx.Err())
	}
}

// TestStartDaemonServicesLegacyV2Warning pins the migration-window startup
// witness: with LegacyV2 on, the daemon says once, at startup, that the
// pre-v3 intake is open and names the per-session line that counts its
// traffic; with the switch off it says nothing about it.
func TestStartDaemonServicesLegacyV2Warning(t *testing.T) {
	for _, tc := range []struct {
		name     string
		legacyV2 bool
		want     bool
	}{{"switch on warns", true, true}, {"switch off is silent", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			r := &DaemonRunner{
				Registry: daemon.NewRegistry(0),
				Conns:    make(map[string]io.Closer),
				LegacyV2: tc.legacyV2,
				Log:      NewLockedWriter(&buf),
			}
			shutdown, err := StartDaemonServices(context.Background(), r, nil, StatusMeta{})
			if err != nil {
				t.Fatalf("StartDaemonServices: %v", err)
			}
			defer shutdown()
			got := strings.Contains(buf.String(), "LegacyV2 = true admits pre-v3")
			if got != tc.want {
				t.Errorf("startup warning present = %v, want %v; log = %q", got, tc.want, buf.String())
			}
		})
	}
}

// TestRunDaemonLifecycleLogsServeErrorDuringShutdown pins the shutdown-truth
// line: a serve error that lands while the shutdown is already running used
// to vanish (the orderly cancellation returned nil with no trace). It is now
// logged flat, and the shutdown's exit verdict stays nil.
func TestRunDaemonLifecycleLogsServeErrorDuringShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the shutdown already started before serve failed
	var buf safeBuffer
	rd := &DaemonRunner{
		Registry: daemon.NewRegistry(0),
		Log:      NewLockedWriter(&buf),
	}
	boom := errors.New("serve boom")
	if err := RunDaemonLifecycle(ctx, rd, 100*time.Millisecond, func() error { return boom }, nil); err != nil {
		t.Fatalf("a shutdown-time serve error changed the exit verdict: %v", err)
	}
	want := "daemon: serve error during shutdown: err=serve boom"
	if !logHasLine(buf.String(), want) {
		t.Errorf("log missing %q:\n%s", want, buf.String())
	}
}

// TestRunDaemonLifecycleLogsServeReturnExpiry pins the other silent gap: when
// the serve loop never reports back, the wait expiry now emits the pinned
// line naming the bound (5s), and the return value is unchanged (nil — the
// cancellation, not the missing report, owns the verdict).
func TestRunDaemonLifecycleLogsServeReturnExpiry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	block := make(chan struct{})
	defer close(block)
	var buf safeBuffer
	rd := &DaemonRunner{
		Registry: daemon.NewRegistry(0),
		Log:      NewLockedWriter(&buf),
	}
	start := time.Now()
	if err := RunDaemonLifecycle(ctx, rd, 100*time.Millisecond, func() error {
		<-block
		return nil
	}, nil); err != nil {
		t.Fatalf("serve-return expiry changed the exit verdict: %v", err)
	}
	want := "daemon: serve loop did not return within 5s"
	if !logHasLine(buf.String(), want) {
		t.Errorf("log missing %q:\n%s", want, buf.String())
	}
	if elapsed := time.Since(start); elapsed < serveReturnWait {
		t.Errorf("returned in %s, before the %s wait could expire", elapsed, serveReturnWait)
	}
}

// TestServeDaemonRefusesAnchorsTheAuditSkipped pins the fail-closed startup
// rule at the flag-path daemon: when governance reports an anchor as not
// read (the audit's missing verdict) while the file is in fact present — the
// window where a file appears between audit and load — the daemon must
// refuse with fs.ErrNotExist exactly as the conf-path up does, NOT fall back
// to re-loading the path ungoverned.
func TestServeDaemonRefusesAnchorsTheAuditSkipped(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	seedPath := filepath.Join(dir, "server.seed")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seedPath, priv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}

	// The injected verdict: both audits skip every path (empty audited map,
	// no refusal) although both files exist.
	skipAll := func(bool, ...string) ([]string, map[string][]byte, error) {
		return nil, map[string][]byte{}, nil
	}
	oldRing, oldSeed := conf.TrustAnchorAuditBytes, conf.PrivateSeedAuditBytes

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serve := func() error {
		return ServeDaemonAuth(ctx, "127.0.0.1:9", nil, "aesgcm", "tcp", 1420,
			time.Second, time.Second, clients, seedPath, time.Second,
			"", 4, time.Second, "", nil, nil, strings.NewReader(""), io.Discard, io.Discard, false, false)
	}

	conf.TrustAnchorAuditBytes = skipAll
	t.Cleanup(func() { conf.TrustAnchorAuditBytes = oldRing })
	err = serve()
	conf.TrustAnchorAuditBytes = oldRing
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "auth: read key ring") {
		t.Fatalf("ring skip err = %v, want a refusal wrapping fs.ErrNotExist at the key ring", err)
	}

	conf.PrivateSeedAuditBytes = skipAll
	t.Cleanup(func() { conf.PrivateSeedAuditBytes = oldSeed })
	err = serve()
	conf.PrivateSeedAuditBytes = oldSeed
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "server key file") {
		t.Fatalf("seed skip err = %v, want a refusal wrapping fs.ErrNotExist at the server key file", err)
	}
}
