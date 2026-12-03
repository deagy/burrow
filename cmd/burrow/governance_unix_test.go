//go:build unix

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

// TestHookKilledAsGroupOnTimeout proves the process-group fix: a hook
// that traps SIGTERM and forks a child must leave BOTH the shell and its child
// dead once the timeout fires. Killing only the direct child (the old
// behavior) would orphan the backgrounded `sleep`, leaving it alive.
func TestHookKilledAsGroupOnTimeout(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	// Background a long sleep, record its pid, then wait. Trapping (ignoring)
	// TERM means the shell survives a TERM and only the group SIGKILL ends it.
	script := fmt.Sprintf("trap '' TERM; sleep 300 & echo $! > %s; wait", pidFile)

	logw := &lockedWriter{w: &bytes.Buffer{}}
	start := time.Now()
	err := runHookTimeout(logw, "up", script, "wtun", 500*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("runHookTimeout err = %v, want a timeout", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("timeout took %s, expected ~timeout+waitdelay", elapsed)
	}

	raw, rerr := os.ReadFile(pidFile)
	if rerr != nil {
		t.Fatalf("hook never wrote its child pid: %v", rerr)
	}
	var child int
	if _, perr := fmt.Sscanf(strings.TrimSpace(string(raw)), "%d", &child); perr != nil {
		t.Fatalf("parse child pid %q: %v", raw, perr)
	}

	// The whole group is SIGKILLed on cancel; give it a moment to be reaped.
	deadline := time.Now().Add(5 * time.Second)
	for processAlive(child) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if processAlive(child) {
		t.Errorf("hook child pid %d survived the timeout: group kill did not reach it", child)
		_ = syscall.Kill(child, syscall.SIGKILL) // cleanup before failing hard
	}
}

// TestHookOutputGoesThroughWriter pins that a hook's stdout and stderr land
// on the daemon's writer (not raw os.Stderr), alongside the pinned one-line
// hook summary.
func TestHookOutputGoesThroughWriter(t *testing.T) {
	var buf bytes.Buffer
	logw := &lockedWriter{w: &buf}
	script := "echo HOOK-STDOUT; echo HOOK-STDERR 1>&2"
	if err := runHookTimeout(logw, "up", script, "wtun", 5*time.Second); err != nil {
		t.Fatalf("runHookTimeout: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"HOOK-STDOUT", "HOOK-STDERR", "hook=up tun=wtun exit=0"} {
		if !strings.Contains(out, want) {
			t.Errorf("hook writer missing %q; got:\n%s", want, out)
		}
	}
}
