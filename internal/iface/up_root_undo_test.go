package iface

// up_root_undo_test.go — the rooted netns tests for the route book across the
// re-pin (F4/F13/F14): the retained undo names the live shape after a re-pin,
// and install validates a pre-existing exception instead of adopting on
// existence alone. Each scenario runs inside a fresh network namespace
// (unshare --net), sees the real kernel, and is gated on root like the
// re-pin suite.
//
// Re-run pattern:
//
//	go test -race -count=1 -run 'TestRootGapRetainedUndoAfterRepin|TestRootGapInstallAdoptsStaleException' ./cmd/burrow/
//
// Under BURROW_REQUIRE_ROOT=1 a skip becomes a failure.

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// rootUndoNetnsEnv marks the re-executed child that runs the scenario inside a
// fresh network namespace.
const rootUndoNetnsEnv = "BURROW_TEST_ROOT_UNDO_NETNS"

// rootUndoChildGate is the root-axis gate for the undo scenarios: skip without
// --unshare, fail when required.
func rootUndoChildGate(t *testing.T, reason string) {
	t.Helper()
	if requireRootRequested() {
		t.Fatalf("%s=1 but the root axis could not run: %s", rootAxisEnv, reason)
	}
	t.Skip(reason)
}

func rootUndoNetns(t *testing.T, scenario func(t *testing.T)) {
	t.Helper()
	if os.Getenv(rootUndoNetnsEnv) == "1" {
		scenario(t)
		return
	}
	if os.Geteuid() != 0 {
		rootUndoChildGate(t, "undo test needs root to unshare a network namespace (it must run under sudo)")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		rootUndoChildGate(t, fmt.Sprintf("no unshare binary: %v", err))
	}
	if _, err := exec.LookPath("ip"); err != nil {
		rootUndoChildGate(t, fmt.Sprintf("no ip binary: %v", err))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", "--net", os.Args[0],
		"-test.run", "^"+t.Name()+"$", "-test.count", "1", "-test.timeout", "55s")
	cmd.Env = append(os.Environ(), rootUndoNetnsEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("netns child failed: %v\n%s", err, out)
	}
	t.Logf("netns child passed:\n%s", out)
}

// buildUndoTopology builds the two-egress topology: the endpoint is off-link
// behind the first gateway (A: gw0/ep0, via 10.99.0.1) and the second egress
// (B: gw2/ep2, via 10.98.0.1) stands in for the uplink after the machine
// moves. It returns the prefix and the endpoint address.
func buildUndoTopology(t *testing.T) (endpoint string) {
	t.Helper()
	mustNetCmd(t, "link", "set", "lo", "up")
	mustNetCmd(t, "link", "add", "gw0", "type", "veth", "peer", "name", "ep0")
	mustNetCmd(t, "addr", "add", "10.99.0.1/30", "dev", "gw0")
	mustNetCmd(t, "link", "set", "gw0", "up")
	mustNetCmd(t, "addr", "add", "10.99.0.2/30", "dev", "ep0")
	mustNetCmd(t, "link", "set", "ep0", "up")
	mustNetCmd(t, "route", "add", "default", "via", "10.99.0.1", "dev", "ep0")
	mustNetCmd(t, "link", "add", "gw2", "type", "veth", "peer", "name", "ep2")
	mustNetCmd(t, "addr", "add", "10.98.0.1/30", "dev", "gw2")
	mustNetCmd(t, "link", "set", "gw2", "up")
	mustNetCmd(t, "addr", "add", "10.98.0.2/30", "dev", "ep2")
	mustNetCmd(t, "link", "set", "ep2", "up")
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "del", "gw0").Run()
		_ = exec.Command("ip", "link", "del", "gw2").Run()
	})
	return "192.0.2.30"
}

// undoRoutesAtMetric runs `ip route show exact <addr>/32` and reports whether
// any metric-9100 route survives, plus the raw output.
func undoRoutesAtMetric(t *testing.T, addr string) (metric9100 string, survived bool) {
	t.Helper()
	out, err := exec.Command("ip", "route", "show", "exact", addr+"/32").CombinedOutput()
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "metric 9100") {
			return line, true
		}
	}
	return "", false
}

// switchEgress replaces the namespace's default route with the second egress.
func switchEgress(t *testing.T) {
	t.Helper()
	mustNetCmd(t, "route", "del", "default")
	mustNetCmd(t, "route", "add", "default", "via", "10.98.0.1", "dev", "ep2")
}

// TestRootGapRetainedUndoAfterRepin is the C1 rooted test: install the gap
// exception via egress A, re-pin it onto egress B with a different gateway and
// device, then walk the retained undo — the bare form must delete the live
// shape, leave nothing behind, and report zero failures.
//
// Production mutation: the retained undo keeps the install-time via/dev — the
// delete answers ESRCH and exits 1 on a clean stop, or strands the replacement
// route when the old device is gone.
func TestRootGapRetainedUndoAfterRepin(t *testing.T) {
	rootUndoNetns(t, runRootGapRetainedUndoScenario)
}

func runRootGapRetainedUndoScenario(t *testing.T) {
	endpoint := buildUndoTopology(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	g := NewGapGuard(NewExecRunner(discardWriter{}), DefaultEgress, false)
	if err := g.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, endpoint+":443"); err != nil {
		t.Fatalf("gap install: %v", err)
	}

	// Install asserted BEFORE the re-pin: off-link pin naming the first egress.
	out, err := routeGet(t, endpoint)
	if err != nil {
		t.Fatalf("ip route get %s: %v\n%s", endpoint, err, out)
	}
	if !strings.Contains(out, "via 10.99.0.1") || !strings.Contains(out, "dev ep0") {
		t.Fatalf("pre-repin pin: %q", out)
	}

	// The uplink changes: the default moves to the second egress. The kernel
	// flushes the device-attached exception (the predecessor's route died with
	// its device here — the test simulates the same shape with a clean default
	// switch). repinEndpoints must re-pin onto the new egress.
	switchEgress(t)
	mustNetCmd(t, "route", "del", endpoint+"/32")
	if err := g.repinEndpoints(ctx); err != nil {
		t.Fatalf("repinEndpoints: %v", err)
	}
	out, err = routeGet(t, endpoint)
	if err != nil {
		t.Fatalf("ip route get %s after re-pin: %v\n%s", endpoint, err, out)
	}
	if !strings.Contains(out, "via 10.98.0.1") || !strings.Contains(out, "dev ep2") {
		t.Fatalf("re-pinned pin: %q", out)
	}

	// The walk must delete the live shape: bare delete, no failures.
	failed, benign := g.stack.Undo()
	if failed != 0 {
		t.Errorf("stack.Undo() failed=%d (benign=%d), want failed==0", failed, benign)
	}
	if line, survived := undoRoutesAtMetric(t, endpoint); survived {
		t.Errorf("metric-9100 route survived the undo: %q", line)
	}
}

// TestRootGapInstallAdoptsStaleException is the C3 rooted test: a predecessor
// exception whose via/dev matches the current egress is adopted (logged, undo
// pushed, nothing replaced); the same exception with a changed egress is
// replaced (logged naming the prior shape, undo pushed). Either way the stack
// must walk cleanly and leave nothing behind.
//
// Production mutation: install adopts on existence alone (no kernel compare,
// no undo push, no log line) — the stale exception survives the install.
func TestRootGapInstallAdoptsStaleException(t *testing.T) {
	rootUndoNetns(t, runRootGapInstallAdoptsScenario)
}

func runRootGapInstallAdoptsScenario(t *testing.T) {
	endpoint := buildUndoTopology(t)

	// Predecessor's exception, written the way the install path writes it:
	// via 10.99.0.1 on ep0 at metric 9100.
	mustNetCmd(t, "route", "replace", endpoint+"/32", "via", "10.99.0.1", "dev", "ep0", "metric", "9100")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// --- adoption half: the machine is on the original egress ---
	// 1. install → the exception is exactly what the current default wants:
	//    adopted (not replaced), undo pushed, route untouched.
	var adoptBuf strings.Builder
	g := NewGapGuard(NewExecRunner(discardWriter{}), DefaultEgress, false)
	g.SetStderr(&adoptBuf)
	if err := g.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, endpoint+":443"); err != nil {
		t.Fatalf("gap install (adoption): %v", err)
	}
	if !strings.Contains(adoptBuf.String(), "adopting pre-existing exception for "+endpoint) {
		t.Errorf("adoption line missing from stderr: %q", adoptBuf.String())
	}
	out, err := routeGet(t, endpoint)
	if err != nil {
		t.Fatalf("ip route get %s: %v\n%s", endpoint, err, out)
	}
	if !strings.Contains(out, "via 10.99.0.1") || !strings.Contains(out, "dev ep0") {
		t.Errorf("adopted pin changed shape: %q", out)
	}
	if failed, _ := g.stack.Undo(); failed != 0 {
		t.Errorf("stack.Undo() failed=%d, want 0 (adopted route)", failed)
	}
	if line, survived := undoRoutesAtMetric(t, endpoint); survived {
		t.Errorf("metric-9100 route survived the adoption undo: %q", line)
	}

	// --- replacement half: the uplink changed to the second egress ---
	mustNetCmd(t, "route", "replace", endpoint+"/32", "via", "10.99.0.1", "dev", "ep0", "metric", "9100")
	switchEgress(t)
	var replaceBuf strings.Builder
	g2 := NewGapGuard(NewExecRunner(discardWriter{}), DefaultEgress, false)
	g2.SetStderr(&replaceBuf)
	if err := g2.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, endpoint+":443"); err != nil {
		t.Fatalf("gap install (stale): %v", err)
	}
	if !strings.Contains(replaceBuf.String(), "replacing stale exception for "+endpoint) {
		t.Errorf("stale-replacement line missing from stderr: %q", replaceBuf.String())
	}
	if !strings.Contains(replaceBuf.String(), "via 10.99.0.1") || !strings.Contains(replaceBuf.String(), "dev ep0") {
		t.Errorf("replacement line does not name the prior shape: %q", replaceBuf.String())
	}
	out, err = routeGet(t, endpoint)
	if err != nil {
		t.Fatalf("ip route get %s after replace: %v\n%s", endpoint, err, out)
	}
	if !strings.Contains(out, "dev ep2") {
		t.Errorf("stale exception survived the install: %q", out)
	}
	if failed, _ := g2.stack.Undo(); failed != 0 {
		t.Errorf("stack.Undo() failed=%d, want 0 (replaced route)", failed)
	}
	if line, survived := undoRoutesAtMetric(t, endpoint); survived {
		t.Errorf("metric-9100 route survived the replacement undo: %q", line)
	}
}
