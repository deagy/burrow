//go:build linux

package plat

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// TestSuppressCoreDumpPosture runs the real startup posture in the test
// process and asserts BOTH controls observably took effect through the
// kernel's own state — the dumpable flag reads back 0 via PR_GET_DUMPABLE and
// the core-file soft limit reads back 0 via getrlimit — and that the outcome
// line names both controls with their results. Lowering a soft limit needs no
// privilege, so there is no capability this test could be skipping.
func TestSuppressCoreDumpPosture(t *testing.T) {
	p := SuppressCoreDump()
	if p.DumpableErr != nil {
		t.Fatalf("prctl(PR_SET_DUMPABLE, 0): %v", p.DumpableErr)
	}
	if p.CoreLimitErr != nil {
		t.Fatalf("setrlimit(RLIMIT_CORE, soft=0): %v", p.CoreLimitErr)
	}
	if got, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0); errno != 0 || got != 0 {
		t.Errorf("PR_GET_DUMPABLE reads %d (errno %v), want 0 — the process is still dumpable", got, errno)
	}
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
		t.Fatalf("getrlimit(RLIMIT_CORE): %v", err)
	}
	if lim.Cur != 0 {
		t.Errorf("core-file soft limit is %d, want 0", lim.Cur)
	}
	want := "core-dump suppression: PR_SET_DUMPABLE=suppressed RLIMIT_CORE=suppressed"
	if line := p.LogLine(); line != want {
		t.Errorf("outcome line:\n got %q\nwant %q", line, want)
	}
	// Idempotent: a second install (the posture is process-wide) reports
	// success again, and the line is byte-identical.
	if p2 := SuppressCoreDump(); p2.DumpableErr != nil || p2.CoreLimitErr != nil || p2.LogLine() != want {
		t.Errorf("second SuppressCoreDump: %+v line=%q", p2, p2.LogLine())
	}
	// A refused posture renders its named failure in the same line shape —
	// the startup line must name what did NOT get suppressed.
	failed := CoreDumpPosture{DumpableErr: errors.New("prctl(PR_SET_DUMPABLE, 0): operation not permitted")}
	line := failed.LogLine()
	if !strings.HasPrefix(line, "core-dump suppression: PR_SET_DUMPABLE=failed: prctl") || !strings.HasSuffix(line, "RLIMIT_CORE=suppressed") {
		t.Errorf("failed posture line: %q", line)
	}
	if strings.Contains(line, "\n") {
		t.Error("outcome line is not one line")
	}
}
