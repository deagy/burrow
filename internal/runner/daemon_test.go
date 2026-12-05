package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
