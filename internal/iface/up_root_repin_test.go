package iface

// up_root_repin_test.go — the rooted netns test for the pre-redial exception
// re-pin: the gap redial re-derives the endpoint exception from
// kernel truth. The test runs inside a fresh network namespace (unshare --net)
// with a veth pair, so every route mutation is private to the child. The
// scenario is: install gap coverage, verify the off-link pin form actually
// reaches the kernel (`ip route get <ep>` names the veth with `via`), verify
// the blackhole swallows outside traffic (8.8.8.8 fails with EINVAL), then
// delete the exception outright to simulate the uplink's route flush, and
// assert that repinEndpoints restores it. A stale-egress exception
// (metric 9100 pointing at the wrong device) is replaced with the current
// default. Every assertion is comment-named to the production mutation it
// catches — a guard that refuses to re-derive from kernel truth leaves every
// redial swallowed by the blackhole the guard installed.
//
// Re-run pattern (like pkg/tun, minus its unshare-only wrap):
//	go test -race -count=1 -run TestRootGapRepinAfterRouteFlush ./cmd/burrow/
//
// Gated on root + unshare + ip; a plain unprivileged `go test ./...` keeps an
// honest skip. Under BURROW_REQUIRE_ROOT=1 the skip becomes a failure.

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

// rootGapRepinNetnsEnv marks the re-executed child that runs the scenario
// inside a fresh network namespace (unshare --net). Same capture-by-env
// pattern as the same-name-replacement precedent in pkg/tun: the child's
// routes are private to the namespace and die with it.
const rootGapRepinNetnsEnv = "BURROW_TEST_ROOT_GAP_NETNS"

// skipOrFatalOnRootAxis is the root-axis gate the tun tests use, applied to
// the (unshare argv) prerequisite: skip without --unshare, fail when
// required. The override is applied identically to the child.
func skipOrFatalOnRootAxis(t *testing.T, reason string) {
	t.Helper()
	if requireRootRequested() {
		t.Fatalf("%s=1 but the root axis could not run: %s", rootAxisEnv, reason)
	}
	t.Skip(reason)
}

// runRootGapRepinTest re-executes the scenario in an unshared netns.
func TestRootGapRepinAfterRouteFlush(t *testing.T) {
	if os.Getenv(rootGapRepinNetnsEnv) == "1" {
		runRootGapRepinScenario(t)
		return
	}
	if os.Geteuid() != 0 {
		skipOrFatalOnRootAxis(t, "gap repin test needs root to unshare a network namespace (it must run under sudo)")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		skipOrFatalOnRootAxis(t, fmt.Sprintf("no unshare binary: %v", err))
	}
	if _, err := exec.LookPath("ip"); err != nil {
		skipOrFatalOnRootAxis(t, fmt.Sprintf("no ip binary: %v", err))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", "--net", os.Args[0],
		"-test.run", "^"+t.Name()+"$", "-test.count", "1", "-test.timeout", "55s")
	cmd.Env = append(os.Environ(), rootGapRepinNetnsEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("netns child failed: %v\n%s", err, out)
	}
	t.Logf("netns child passed:\n%s", out)
}

// mustNetCmd runs `ip ...` and aborts the scenario rather than continuing on a
// failed topology build or re-pin mutation — a silent skip here would let the
// assertions below run against a stale kernel.
func mustNetCmd(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// routeGet runs `ip route get <addr>` and returns its output.
func routeGet(t *testing.T, addr string) (string, error) {
	t.Helper()
	out, err := exec.Command("ip", "route", "get", addr).CombinedOutput()
	return string(out), err
}

// runRootGapRepinScenario is the netns content: build a veth pair, a default
// route, and a gap guard over a TEST-NET-1 endpoint, then drive the re-pin
// scenarios against the real kernel.
func runRootGapRepinScenario(t *testing.T) {
	const (
		// veth pair: gw (namespace-gateway side, 10.99.0.1/30) <-> ep
		// (endpoint side, 10.99.0.2/30).
		gwDev  = "gw0"
		epDev  = "ep0"
		gwAddr = "10.99.0.1/30"
		epAddr = "10.99.0.2/30"
		// The endpoint is off-link behind the gateway: TEST-NET-1 is
		// reserved (not real), mirroring a configuration reachable only via
		// a next hop.
		endpoint = "192.0.2.30"
	)
	mustNetCmd(t, "link", "set", "lo", "up")
	mustNetCmd(t, "link", "add", gwDev, "type", "veth", "peer", "name", epDev)
	mustNetCmd(t, "addr", "add", gwAddr, "dev", gwDev)
	mustNetCmd(t, "link", "set", gwDev, "up")
	mustNetCmd(t, "addr", "add", epAddr, "dev", epDev)
	mustNetCmd(t, "link", "set", epDev, "up")
	mustNetCmd(t, "route", "add", "default", "via", "10.99.0.1", "dev", epDev)
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "del", gwDev).Run()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	g := NewGapGuard(NewExecRunner(discardWriter{}), DefaultEgress, false)
	if err := g.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, endpoint+":443"); err != nil {
		t.Fatalf("gap install: %v", err)
	}
	t.Cleanup(func() { _, _ = g.stack.Undo() })

	// Test A (off-link pin form): the pin must be visible to the
	// kernel — `ip route get <ep>` names the veth with the via, never the
	// blackhole. Production mutation: pin the exception with `ip route add`
	// only (no via, or wrong dev/gateway) — 8.8.8.8 still blackholes but the
	// endpoint lookup falls back to the default, which is not the pinned route.
	out, err := routeGet(t, endpoint)
	if err != nil {
		t.Fatalf("ip route get %s: %v\n%s", endpoint, err, out)
	}
	if !strings.Contains(out, "via 10.99.0.1") {
		t.Errorf("ip route get %s output %q: want the off-link pin (via 10.99.0.1)", endpoint, out)
	}
	if !strings.Contains(out, "dev "+epDev) {
		t.Errorf("ip route get %s output %q: want dev %s", endpoint, out, epDev)
	}

	// Test A-2: the gap must swallow outside traffic — a blackhole at the
	// /1 halves must beat the physical default for any outside address.
	// Production mutation: the deny is applied with flags the kernel ignores,
	// so 8.8.8.8 resolves to the physical default (test would pass if the
	// blackhole was dropped, or if the plugin-B filter missed the halves).
	// Some iproute2 builds print "Invalid argument", others "RTNETLINK
	// answers: ..." — any rejection with exit != 0 is the pinned behavior,
	// so only the exit status carries the assertion (the output is logged).
	out, err = routeGet(t, "8.8.8.8")
	if err == nil {
		t.Fatalf("8.8.8.8 must be swallowed by the gap: got %q", out)
	}

	// Test B (simulated route flush): delete the exception outright — the
	// uplink flushed every route through the old egress. The blackholes
	// survive (they carry no dev). repinEndpoints must re-derive the pin
	// from the kernel and restore it. Production mutation: the in-memory
	// pinned map short-circuits the kernel check and the re-pin is skipped.
	mustNetCmd(t, "route", "del", endpoint+"/32")
	if err := g.repinEndpoints(ctx); err != nil {
		t.Fatalf("repinEndpoints: %v", err)
	}
	out, err = routeGet(t, endpoint)
	if err != nil {
		t.Fatalf("ip route get %s after flush+repin: %v\n%s", endpoint, err, out)
	}
	if !strings.Contains(out, "via 10.99.0.1") || !strings.Contains(out, "dev "+epDev) {
		t.Errorf("endpoint pin was not restored after flush: %q", out)
	}

	// Test C (stale egress): replace the exception with a metric-9100 route
	// pointing at the WRONG device (lo) — the uplink flushed the gateway and
	// the kernel answered the exception as if it still existed. repinEndpoints
	// must replace it with the current default's egress. Production mutation:
	// the kernel-truth check is skipped for addresses the in-memory map
	// claims pinned — the stale pin survives and the redial still blackholes.
	mustNetCmd(t, "route", "replace", endpoint+"/32", "dev", "lo", "metric", "9100")
	if err := g.repinEndpoints(ctx); err != nil {
		t.Fatalf("repinEndpoints (stale egress): %v", err)
	}
	out, err = routeGet(t, endpoint)
	if err != nil {
		t.Fatalf("ip route get %s after stale-egress repin: %v\n%s", endpoint, err, out)
	}
	if !strings.Contains(out, "dev "+epDev) {
		t.Errorf("stale exception survived the re-pin: %q (want dev %s)", out, epDev)
	}
	if !strings.Contains(out, "via 10.99.0.1") {
		t.Errorf("stale exception survived the re-pin: %q (want via 10.99.0.1)", out)
	}

	// Test D (kernel-holds no-op): a re-pin pass with the exception already
	// held exactly as the kernel-truth answer — no replace must run, and the
	// command count is unchanged. Production mutation: always replace on
	// every redial (re-pin churn).
	before := g.stack.Len()
	if err := g.repinEndpoints(ctx); err != nil {
		t.Fatalf("repinEndpoints (no-op): %v", err)
	}
	if after := g.stack.Len(); after != before {
		t.Errorf("re-pin that found the kernel already holding the exception recorded %d new undo entries (want 0)", after-before)
	}
}

// discardWriter is an io.Writer that routes nothing. Named, not anonymous,
// so it also documents that the rooted test applies real commands for real
// observability and never logs to a file.
type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
