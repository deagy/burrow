package main

// up_route_lifecycle_test.go pins the AA-A down-cleanup contract on the
// recorder runner: the exact ordered deletion list of a client conf's non-TUN
// routes, the benign-when-absent class (Every route deletion that misses in
// the kernel is the normal case and exits 0), and the one failure class that
// must still be named (a real ip failure). Every assertion below names the
// production mutation it would catch when the production behaviour is wrong.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeReconnectClientConf writes a client conf with a [Tunnel] Reconnect
// budget and AllowedIPs = 0.0.0.0/0 — the exact fixture the retained-coverage
// contract exists for, so the down-cleanup list can carry real gap denies.
func writeReconnectClientConf(t *testing.T, dir, addr, identityFile, serverKeyPath string) string {
	t.Helper()
	p := filepath.Join(dir, "reconnect-client-conf.conf")
	var b strings.Builder
	b.WriteString("[Interface]\nTun = cli0\nAllowedIPs = 0.0.0.0/0\n")
	b.WriteString("[Tunnel]\nReconnect = 5\n")
	b.WriteString("[Server]\n")
	fmt.Fprintf(&b, "Endpoint = %s\n", addr)
	b.WriteString("ClientID = alice\n")
	fmt.Fprintf(&b, "IdentityFile = %s\n", identityFile)
	fmt.Fprintf(&b, "ServerKey = %s\n", serverKeyPath)
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestDownCleanupExactCommandOrder pins the exact ordered deletion list of a
// reconnect client conf: the link down first, then the endpoint pin (bare,
// priority 0 — the kernel wildcard) and the metric-9100 exception in the
// pin's family, then the retained blackhole halves, each in its own family's
// invocation. The bare pin delete goes first on purpose: the kernel's
// wildcard priority removes the lowest-priority match (the metric-0 pin),
// and the explicit-metric exception delete then takes the retained exception —
// reversed, the wildcard would eat the exception and leave the pin behind.
func TestDownCleanupExactCommandOrder(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeReconnectClientConf(t, dir, "127.0.0.1:23501", alice.seedPath, sk.pubPath)

	rec := newRecorderRunner(io.Discard)
	if err := runDown(confPath, io.Discard, rec); err != nil {
		t.Fatalf("down exit: %v", err)
	}
	want := []string{
		"ip link set cli0 down",
		"ip route del 127.0.0.1/32",
		"ip route del 127.0.0.1/32 metric 9100",
		"ip route del blackhole 0.0.0.0/1 metric 9100",
		"ip route del blackhole 128.0.0.0/1 metric 9100",
	}
	if got := cmdLines(rec.commands()); !equalLines(got, want) {
		t.Errorf("down cleanup command order:\n got %q\nwant %q", got, want)
	}
}

// TestDownCleanupBenignWhenAbsent pins the benign-when-absent class: every
// route deletion that the kernel answers with "No such process" (or the
// gone-device class) is the normal case — already-removed routes — and must
// not fail down, and must not be printed as failures either. An absent
// link-down notice is NOT in the benign class: a link-down failure is
// classified separately and is not part of this test.
func TestDownCleanupBenignWhenAbsent(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeReconnectClientConf(t, dir, "127.0.0.1:23502", alice.seedPath, sk.pubPath)

	rec := newRecorderRunner(io.Discard)
	gone := errors.New("netconf: ip exit=1: RTNETLINK answers: No such process")
	for step := 1; step <= 4; step++ {
		rec.queueErr(step, gone)
	}
	stderr := &bytes.Buffer{}
	if err := runDown(confPath, stderr, rec); err != nil {
		t.Fatalf("down with all routes absent must exit 0, got %v", err)
	}
	if got := rec.applyCount(); got != 5 {
		t.Errorf("apply count %d, want 5 (one link-down plus four deletions)", got)
	}
	if s := stderr.String(); strings.Contains(s, "failed") || strings.Contains(s, "not present") {
		t.Errorf("stderr = %q, want no failure or not-present notice for absent routes", s)
	}
}

// TestDownCleanupRealFailureVisible pins the other half: a route deletion
// that fails for a reason that stays visible (here, EPERM on the metric-9100
// exception delete) must be named on stderr and must not hide behind the
// benign class. down still exits 0 — a teardown that exits non-zero on an
// already-unclean host teaches the supervisor to ignore it.
func TestDownCleanupRealFailureVisible(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeReconnectClientConf(t, dir, "127.0.0.1:23503", alice.seedPath, sk.pubPath)

	rec := newRecorderRunner(io.Discard)
	permErr := errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted")
	// Step 2 is the metric-9100 exception delete; the rest succeed.
	rec.queueErr(2, permErr)
	stderr := &bytes.Buffer{}
	if err := runDown(confPath, stderr, rec); err != nil {
		t.Fatalf("down with a named failure must still exit 0, got %v", err)
	}
	got := stderr.String()
	if !strings.Contains(got, "down: ip route del 127.0.0.1/32 metric 9100 failed: netconf: ip exit=2: RTNETLINK answers: Operation not permitted") {
		t.Errorf("stderr = %q, want the named metric-9100 exception failure", got)
	}
	if strings.Contains(got, "not present") {
		t.Errorf("stderr = %q, must not claim the route is absent", got)
	}
}
