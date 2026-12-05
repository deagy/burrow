package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestDialInstallsCoreDumpPostureLine pins that the dial path prints its one
// core-dump outcome line to stderr at startup — before the dead socket is
// even reached — naming both controls. The line is the operator's only signal
// that the crash-posture was taken (or which control the kernel refused), so
// it must appear exactly once per started process.
func TestDialInstallsCoreDumpPostureLine(t *testing.T) {
	var errb bytes.Buffer
	addr := reserveAddr(t, teardownRevocationPortBase)
	err := runContext(context.Background(),
		[]string{"dial", "--addr", addr, "--net", "tcp", "--policy", "plain"},
		strings.NewReader(""), &safeBuffer{}, &errb)
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("dial should fail at the dead socket, got %v", err)
	}
	out := errb.String()
	if strings.Count(out, "core-dump suppression: PR_SET_DUMPABLE=") != 1 {
		t.Fatalf("startup line count:\n%s", out)
	}
	for _, frag := range []string{"PR_SET_DUMPABLE=", "RLIMIT_CORE="} {
		if !strings.Contains(out, frag) {
			t.Errorf("startup line missing %q:\n%s", frag, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "core-dump suppression:") {
			if strings.Contains(line, "\r") || (!strings.Contains(line, "suppressed") && !strings.Contains(line, "failed")) {
				t.Errorf("startup line names no per-control outcome: %q", line)
			}
		}
	}
}

// TestUsageErrorsSkipCoreDumpPostureLine pins the other half of the contract:
// a refused flag combination is a usage answer, not a started process, so it
// must not print the posture line.
func TestUsageErrorsSkipCoreDumpPostureLine(t *testing.T) {
	var errb bytes.Buffer
	if err := runContext(context.Background(), []string{"dial", "--auth-timeout", "-1s"}, strings.NewReader(""), &safeBuffer{}, &errb); err == nil {
		t.Fatal("expected a usage failure")
	}
	if strings.Contains(errb.String(), "core-dump suppression:") {
		t.Errorf("usage failure printed the posture line:\n%s", errb.String())
	}
}
