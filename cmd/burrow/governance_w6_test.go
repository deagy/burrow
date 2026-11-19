//go:build unix

package main

// governance_w6_test.go is the Phase W6e pin (SPEC-W.md AC-W6, review M14,
// ruling D-W4): conf + secret file governance when the up/serve flow runs as
// root, and root-run hooks that die as a process group on timeout with their
// output routed through the daemon's writer rather than raw os.Stderr.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestW6eConfGovernanceAudit exercises auditConfGovernance directly so the
// ruled verdicts (refuse conf-with-hooks, warn the rest, no-op off-root) are
// pinned without needing the test process to be uid 0: the function's `root`
// argument is what gates the audit, not the live euid.
func TestW6eConfGovernanceAudit(t *testing.T) {
	dir := t.TempDir()
	// os.WriteFile masks the mode with the process umask, so set the exact
	// permission bits explicitly afterwards.
	writeMode := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A group/other-writable file (loose) regardless of owner.
	looseConf := writeMode("loose.conf", 0o666)
	// Tight: owner is the running (non-root) user and 0600, so neither loose
	// nor leaky.
	tightConf := writeMode("tight.conf", 0o600)
	// Group-readable secret (leaky).
	leakyKey := writeMode("id.key", 0o644)
	tightKey := writeMode("id.tight", 0o600)

	t.Run("loose conf with hooks refuses", func(t *testing.T) {
		warns, refusal := auditConfGovernance(looseConf, true, true, nil)
		if refusal == nil {
			t.Fatal("loose conf with hooks must refuse (D-W4)")
		}
		if !errors.Is(refusal, ErrConfGovernance) {
			t.Errorf("refusal %v does not wrap ErrConfGovernance", refusal)
		}
		if !strings.Contains(refusal.Error(), "writable outside root; refusing to run root hooks") {
			t.Errorf("refusal line = %q, want the pinned governance refusal text", refusal)
		}
		if len(warns) != 0 {
			t.Errorf("a refusal must not also emit warnings, got %v", warns)
		}
	})

	t.Run("loose conf without hooks warns", func(t *testing.T) {
		warns, refusal := auditConfGovernance(looseConf, true, false, nil)
		if refusal != nil {
			t.Fatalf("loose conf without hooks must only warn, got refusal %v", refusal)
		}
		if len(warns) != 1 || !strings.Contains(warns[0], "writable outside root") {
			t.Errorf("warnings = %v, want one 'writable outside root' line", warns)
		}
		if strings.Contains(warns[0], "refusing") {
			t.Errorf("no-hook warning must not say refusing: %q", warns[0])
		}
	})

	t.Run("group-readable secret warns", func(t *testing.T) {
		warns, refusal := auditConfGovernance(tightConf, true, false, []string{leakyKey})
		if refusal != nil {
			t.Fatalf("tight conf must not refuse: %v", refusal)
		}
		if len(warns) != 1 || !strings.Contains(warns[0], "readable by group or other") {
			t.Errorf("warnings = %v, want one secret-readable warning", warns)
		}
	})

	t.Run("tight conf and tight secret is silent", func(t *testing.T) {
		warns, refusal := auditConfGovernance(tightConf, true, true, []string{tightKey})
		if refusal != nil || len(warns) != 0 {
			t.Errorf("tight everything: refusal=%v warns=%v, want none", refusal, warns)
		}
	})

	t.Run("off-root is a no-op", func(t *testing.T) {
		warns, refusal := auditConfGovernance(looseConf, false, true, []string{leakyKey})
		if refusal != nil || len(warns) != 0 {
			t.Errorf("root=false must no-op: refusal=%v warns=%v", refusal, warns)
		}
	})
}

// processAlive reports whether a process id still exists (signal 0 probe).
func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

// TestW6eHookKilledAsGroupOnTimeout proves the W6e process-group fix: a hook
// that traps SIGTERM and forks a child must leave BOTH the shell and its child
// dead once the timeout fires. Killing only the direct child (the pre-W6e
// behavior) would orphan the backgrounded `sleep`, leaving it alive.
func TestW6eHookKilledAsGroupOnTimeout(t *testing.T) {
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

// TestW6eHookOutputGoesThroughWriter pins that a hook's stdout and stderr land
// on the daemon's writer (not raw os.Stderr), alongside the pinned one-line
// hook summary.
func TestW6eHookOutputGoesThroughWriter(t *testing.T) {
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
