package runner

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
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

	var nilWatch *PlaneWatch
	nilWatch.OnPlaneDeath(errPlaneBoom) // must not panic
	if err := nilWatch.Err(); err != nil {
		t.Errorf("nil watcher recorded %v, want nothing", err)
	}
}
