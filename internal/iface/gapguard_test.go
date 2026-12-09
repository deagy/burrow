package iface

// gapguard_test.go pins the gap guard's own seams: the main-table LPM
// derivation the re-pin answers egress questions with, the policy-rule
// ambiguity warning, and the pre-dial endpoint re-resolution the reconnect
// loop runs before every redial.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestParseMainRoutes pins the main-table parser against the lines the ip
// binary prints: the default line expanded to the family's whole space, type
// routes carrying their prefix second, the metric field (omitted at metric 0),
// and lines the parser cannot make sense of skipped.
func TestParseMainRoutes(t *testing.T) {
	out := strings.Join([]string{
		"default dev eth-test metric 100",
		"198.51.100.0/24 dev static-eth",
		"blackhole 192.0.2.30/32 metric 9100",
		"10.0.0.0/8 via 10.99.0.1 dev phys-eth metric 50",
		"garbage line",
	}, "\n")
	routes := parseMainRoutes(out, false)
	if len(routes) != 4 {
		t.Fatalf("parseMainRoutes = %d routes, want 4 (garbage skipped): %+v", len(routes), routes)
	}
	// default expands to the v4 whole space.
	if routes[0].prefix != netip.MustParsePrefix(defaultRouteCIDR) || routes[0].dev != "eth-test" || routes[0].metric != 100 {
		t.Errorf("default line = %+v", routes[0])
	}
	// a metric-0 line parses without the omitted field.
	if routes[1].prefix != netip.MustParsePrefix("198.51.100.0/24") || routes[1].dev != "static-eth" || routes[1].metric != 0 {
		t.Errorf("static line = %+v", routes[1])
	}
	// the type route carries its prefix second.
	if routes[2].prefix != netip.MustParsePrefix("192.0.2.30/32") || routes[2].metric != 9100 {
		t.Errorf("blackhole line = %+v", routes[2])
	}
	if routes[3].via != "10.99.0.1" || routes[3].dev != "phys-eth" || routes[3].metric != 50 {
		t.Errorf("via line = %+v", routes[3])
	}
	// the v6 mirror expands default to the v6 whole space.
	v6 := parseMainRoutes("default via fe80::1 dev eth6 metric 100\n", true)
	if len(v6) != 1 || v6[0].prefix != netip.MustParsePrefix(defaultRoute6CIDR) || v6[0].via != "fe80::1" {
		t.Errorf("v6 default line = %+v", v6)
	}
}

// TestLpmWinnerExcludesOwnedAndPrefersLongest pins the longest-prefix answer:
// a static operator route covering the address beats the default, the
// guard's own metric-9100 routes never answer the question about their own
// coverage, ties on prefix length break on the lowest metric, and a route
// without a device never wins.
func TestLpmWinnerExcludesOwnedAndPrefersLongest(t *testing.T) {
	addr := netip.MustParseAddr("198.51.100.9")
	out := strings.Join([]string{
		"default via 192.0.2.1 dev phys-eth metric 100",
		"198.51.100.0/24 dev static-eth",
		"blackhole 198.51.100.9/32 metric 9100",
		"198.51.100.0/24 dev twin-eth metric 5",
	}, "\n")
	// The static /24 wins over the default: the winner's device is kept
	// verbatim, and the metric-9100 blackhole (Burrow's own coverage) never
	// competes.
	want := EgressRoute{Dev: "static-eth"}
	got, ok := lpmWinner(parseMainRoutes(out, false), addr)
	if !ok || got != want {
		t.Errorf("lpmWinner = %+v (ok=%v), want %+v", got, ok, want)
	}
	// Ties on prefix length break on the lowest metric: the /24 twin at
	// metric 5 beats the /24 at metric 0... no — the lower metric wins, and
	// metric 5 is lower than... the untagged twin parses metric 0; metric 5
	// is higher, so the metric-0 twin must win.
	out2 := strings.Join([]string{
		"default dev phys-eth metric 100",
		"198.51.100.0/24 dev twin-low metric 5",
		"198.51.100.0/24 dev twin-high",
	}, "\n")
	got2, ok2 := lpmWinner(parseMainRoutes(out2, false), addr)
	if !ok2 || got2.Dev != "twin-high" {
		t.Errorf("tie-break = %+v (ok=%v), want dev twin-high (metric 0 beats metric 5)", got2, ok2)
	}
	// A route without a device cannot carry traffic and never wins.
	out3 := "default via 192.0.2.1\n198.51.100.0/24 dev\n"
	if _, ok3 := lpmWinner(parseMainRoutes(out3, false), addr); ok3 {
		t.Errorf("device-less routes must not win: %+v", ok3)
	}
	// Only Burrow-owned routes present: no answer.
	out4 := "blackhole 198.51.100.9/32 metric 9100\n198.51.100.0/24 dev static-eth metric 9100\n"
	if _, ok4 := lpmWinner(parseMainRoutes(out4, false), addr); ok4 {
		t.Errorf("owned-only table must not answer: %+v", ok4)
	}
}

// TestWantEgressDerivesFromLpmNotDefault pins the re-pin's egress derivation:
// the answer is the main table's longest-prefix match minus Burrow-owned
// routes, so a static operator route or a second NIC answers instead of the
// default. Production mutation this test catches: regress the derivation to
// the main-table default — a static non-default route class would pin the
// endpoint onto the default's egress and the redial would follow the wrong
// path.
func TestWantEgressDerivesFromLpmNotDefault(t *testing.T) {
	g, _ := newTestGap(t)
	g.show = func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main") {
			return strings.Join([]string{
				"default via 192.0.2.1 dev phys-eth metric 100",
				"198.51.100.0/24 dev static-eth",
			}, "\n"), nil
		}
		return "", nil
	}
	want, err := g.wantEgress(context.Background(), netip.MustParseAddr("198.51.100.9"))
	if err != nil {
		t.Fatalf("wantEgress: %v", err)
	}
	if want.Dev != "static-eth" || want.Via != "" {
		t.Errorf("wantEgress = %+v, want the static route's egress (dev static-eth, no via)", want)
	}
	// The v6 family reads the v6 table.
	g.show = func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "-6") && strings.Contains(joined, "show table main") {
			return "2001:db8:dead::/48 dev v6-static\n", nil
		}
		return "", nil
	}
	want6, err := g.wantEgress(context.Background(), netip.MustParseAddr("2001:db8:dead::9"))
	if err != nil {
		t.Fatalf("wantEgress v6: %v", err)
	}
	if want6.Dev != "v6-static" {
		t.Errorf("wantEgress v6 = %+v, want dev v6-static", want6)
	}
}

// TestRepinPreservesExceptionMatchingStaticRoute pins the still-valid
// exception under the LPM derivation: an exception the kernel already holds
// with exactly the static route's egress is left alone — the derivation must
// not rewrite it onto the default.
func TestRepinPreservesExceptionMatchingStaticRoute(t *testing.T) {
	addr := netip.MustParseAddr("198.51.100.9")
	var applied []string
	rec := &simpleRecorder{applied: &applied}
	resolve := func(context.Context, string) (EgressRoute, error) {
		return EgressRoute{Dev: "static-eth"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	g.show = func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main") {
			return strings.Join([]string{
				"default via 192.0.2.1 dev phys-eth metric 100",
				"198.51.100.0/24 dev static-eth",
			}, "\n"), nil
		}
		if strings.Contains(joined, "route show exact") {
			return "198.51.100.9 dev static-eth metric 9100\n", nil
		}
		return "", nil
	}
	g.pinnedAddrs = []netip.Addr{addr}
	g.pinned = map[string]bool{"198.51.100.9": true}
	if err := g.repinEndpoints(context.Background()); err != nil {
		t.Fatalf("repinEndpoints: %v", err)
	}
	if len(applied) != 0 {
		t.Errorf("commands applied: %v, want none — the held exception already matches the static route", applied)
	}
}

// TestWantEgressWarnsOnPolicyRuleAmbiguity pins the warning shape: a policy
// rule ahead of main that could route the address through a table the
// main-table derivation never sees warns once per address; the standard
// local/main/default trio never warns; an unreadable rule list warns nothing.
func TestWantEgressWarnsOnPolicyRuleAmbiguity(t *testing.T) {
	savedWarned := policyRuleWarned
	policyRuleWarned = map[string]bool{}
	t.Cleanup(func() { policyRuleWarned = savedWarned })

	addr := netip.MustParseAddr("198.51.100.9")
	var warnBuf strings.Builder
	g, _ := newTestGap(t)
	g.warn = func(format string, args ...any) {
		_, _ = fmt.Fprintf(&warnBuf, format, args...)
	}
	g.show = func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.Contains(joined, "show table main"):
			return "default via 192.0.2.1 dev phys-eth metric 100\n", nil
		case strings.Contains(joined, "rule show"):
			return strings.Join([]string{
				"0:\tfrom all lookup local",
				"100:\tfrom all to 198.51.100.9 lookup 100",
				"32766:\tfrom all lookup main",
				"32767:\tfrom all lookup default",
			}, "\n"), nil
		}
		return "", nil
	}
	if _, err := g.wantEgress(context.Background(), addr); err != nil {
		t.Fatalf("wantEgress: %v", err)
	}
	if !strings.Contains(warnBuf.String(), "198.51.100.9") {
		t.Errorf("warning missing the address: %q", warnBuf.String())
	}
	if !policyRuleWarned[addr.String()] {
		t.Errorf("warning not recorded for dedupe: %+v", policyRuleWarned)
	}
	// The second call for the same address warns nothing again.
	warnBuf.Reset()
	if _, err := g.wantEgress(context.Background(), addr); err != nil {
		t.Fatalf("wantEgress second: %v", err)
	}
	if warnBuf.Len() != 0 {
		t.Errorf("second call warned again: %q", warnBuf.String())
	}
	// The standard trio never warns.
	warnBuf.Reset()
	g.show = func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.Contains(joined, "show table main"):
			return "default via 192.0.2.1 dev phys-eth metric 100\n", nil
		case strings.Contains(joined, "rule show"):
			return strings.Join([]string{
				"0:\tfrom all lookup local",
				"32766:\tfrom all lookup main",
				"32767:\tfrom all lookup default",
			}, "\n"), nil
		}
		return "", nil
	}
	other := netip.MustParseAddr("203.0.113.7")
	if _, err := g.wantEgress(context.Background(), other); err != nil {
		t.Fatalf("wantEgress trio: %v", err)
	}
	if warnBuf.Len() != 0 {
		t.Errorf("standard trio must not warn: %q", warnBuf.String())
	}
	// An unreadable rule list warns nothing.
	warnBuf.Reset()
	g.show = func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "rule show") {
			return "", errors.New("ip rule: boom")
		}
		return "default via 192.0.2.1 dev phys-eth metric 100\n", nil
	}
	if _, err := g.wantEgress(context.Background(), netip.MustParseAddr("203.0.113.9")); err != nil {
		t.Fatalf("wantEgress unreadable rules: %v", err)
	}
	if warnBuf.Len() != 0 {
		t.Errorf("unreadable rule list must warn nothing: %q", warnBuf.String())
	}
}

// TestReresolveEndpointInstallsExceptionBeforeDial pins the pre-dial
// re-resolution: a hostname endpoint under coverage resolves to a fresh
// address, the fresh address's exception is derived from the main table and
// installed before the dial returns, and the dial target follows the fresh
// resolution (the last-known-good the dial carries).
func TestReresolveEndpointInstallsExceptionBeforeDial(t *testing.T) {
	g, rec := newTestGap(t)
	g.covered = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	g.lastGood = netip.MustParseAddr("198.51.100.5")
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("198.51.100.9")}}, nil
	}
	if err := g.reresolveEndpoint(context.Background(), "vpn.example.com:443"); err != nil {
		t.Fatalf("reresolveEndpoint: %v", err)
	}
	// The fresh address's exception is installed at the gap metric.
	found := false
	for _, c := range rec.Commands() {
		joined := strings.Join(c, " ")
		if strings.Contains(joined, "route replace 198.51.100.9/32") && strings.Contains(joined, "metric 9100") {
			found = true
		}
	}
	if !found {
		t.Errorf("commands: %v, want a metric-9100 exception replace for the fresh address", cmdLines(rec.Commands()))
	}
	if g.lastGood != netip.MustParseAddr("198.51.100.9") {
		t.Errorf("lastGood = %v, want the freshly resolved address", g.lastGood)
	}
	// The dial target follows: the exception-before-dial ordering is the
	// loop's seam — the kernel holds the exception and the dial carries the
	// fresh address.
	if got := g.dialAddr("vpn.example.com:443"); got != "198.51.100.9:443" {
		t.Errorf("dialAddr = %q, want the fresh address carrying the conf port", got)
	}
}

// TestReresolveEndpointFallsBackToCachedLastGood pins the fallback: a lookup
// the coverage swallows is not fatal — the cached last-known-good stands in
// and no command runs.
func TestReresolveEndpointFallsBackToCachedLastGood(t *testing.T) {
	g, rec := newTestGap(t)
	g.covered = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	g.lastGood = netip.MustParseAddr("198.51.100.5")
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return nil, errors.New("dial tcp: lookup vpn.example.com: i/o timeout")
	}
	if err := g.reresolveEndpoint(context.Background(), "vpn.example.com:443"); err != nil {
		t.Fatalf("reresolveEndpoint: %v, want nil — the fallback is not a failure", err)
	}
	if g.lastGood != netip.MustParseAddr("198.51.100.5") {
		t.Errorf("lastGood = %v, want the cached address unchanged", g.lastGood)
	}
	if len(rec.Commands()) != 0 {
		t.Errorf("commands: %v, want none — the fallback runs nothing", cmdLines(rec.Commands()))
	}
}

// TestReresolveEndpointLiteralAndUncovered pins the two no-op classes: a
// literal endpoint needs no resolution (the lookup is never called), and a
// resolved address outside the installed coverage needs no exception (the
// deny does not swallow it) — though the dial target still follows the fresh
// resolution.
func TestReresolveEndpointLiteralAndUncovered(t *testing.T) {
	lookupCalls := 0
	g, rec := newTestGap(t)
	g.covered = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		lookupCalls++
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.9")}}, nil
	}
	// A literal endpoint: no lookup, nothing changes.
	g.lastGood = netip.MustParseAddr("198.51.100.5")
	if err := g.reresolveEndpoint(context.Background(), "198.51.100.7:443"); err != nil {
		t.Fatalf("reresolveEndpoint literal: %v", err)
	}
	if lookupCalls != 0 {
		t.Errorf("lookup calls = %d, want 0 for a literal endpoint", lookupCalls)
	}
	if g.lastGood != netip.MustParseAddr("198.51.100.5") {
		t.Errorf("lastGood = %v, want unchanged for a literal endpoint", g.lastGood)
	}
	// An uncovered resolved address: no exception, the dial follows.
	if err := g.reresolveEndpoint(context.Background(), "vpn.example.com:443"); err != nil {
		t.Fatalf("reresolveEndpoint uncovered: %v", err)
	}
	if lookupCalls != 1 {
		t.Errorf("lookup calls = %d, want 1", lookupCalls)
	}
	for _, c := range rec.Commands() {
		joined := strings.Join(c, " ")
		if strings.Contains(joined, "203.0.113.9") && strings.Contains(joined, "metric 9100") {
			t.Errorf("commands: %v, want no exception for an uncovered address", cmdLines(rec.Commands()))
		}
	}
	if g.lastGood != netip.MustParseAddr("203.0.113.9") {
		t.Errorf("lastGood = %v, want the fresh resolution (the dial carries it)", g.lastGood)
	}
}

// rootStaticEgressNetnsEnv marks the re-executed child that runs the scenario
// inside a fresh network namespace (unshare --net): the child's routes are
// private to the namespace and die with it. Same capture-by-env pattern as the
// gap-repin precedent in engine_test.go.
const rootStaticEgressNetnsEnv = "BURROW_TEST_ROOT_STATIC_EGRESS_NETNS"

// TestRootStaticEgressRepinNetns is the rooted regression: an endpoint
// reachable ONLY through a static non-default route keeps its /32 exception on
// the static egress across two redials, and the pre-dial re-resolution seam
// installs the fresh address's exception before the dial — with the cached
// address standing in when the lookup fails under coverage. Production
// mutations this test catches: regress the re-pin's egress derivation to the
// main-table default (the exception lands on the default's device and the
// redial follows the wrong path); skip the pre-dial re-resolution (the cached
// address keeps every redial on the old one).
func TestRootStaticEgressRepinNetns(t *testing.T) {
	if os.Getenv(rootStaticEgressNetnsEnv) == "1" {
		runRootStaticEgressRepinScenario(t)
		return
	}
	if os.Geteuid() != 0 {
		skipOrFatalOnRootAxis(t, "static-egress repin test needs root to unshare a network namespace (it must run under sudo)")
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
	cmd.Env = append(os.Environ(), rootStaticEgressNetnsEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("netns child failed: %v\n%s", err, out)
	}
	t.Logf("netns child passed:\n%s", out)
}

// runRootStaticEgressRepinScenario is the netns content: two veth pairs, a
// static route to the endpoint that is NOT the default's path, and a gap guard
// whose re-pin and pre-dial re-resolution run against the real kernel.
func runRootStaticEgressRepinScenario(t *testing.T) {
	const (
		// veth pair 1: gw0 (gateway side, 10.99.0.1/30) <-> ep0 (endpoint
		// side, 10.99.0.2/30). The endpoint is off-link behind the gateway.
		gwDev  = "gw0"
		epDev  = "ep0"
		gwAddr = "10.99.0.1/30"
		epAddr = "10.99.0.2/30"
		// veth pair 2: gw1 (10.98.0.1/30) <-> ep1 (10.98.0.2/30) — the
		// default route leaves through ep1, so the default's egress is a
		// DIFFERENT device from the static route's.
		gw1Dev  = "gw1"
		ep1Dev  = "ep1"
		gw1Addr = "10.98.0.1/30"
		ep1Addr = "10.98.0.2/30"
		// The endpoint is TEST-NET-1 (reserved, not real): reachable only
		// via the static 192.0.2.0/24 route, never the default.
		endpoint = "192.0.2.30"
	)
	mustNetCmd(t, "link", "set", "lo", "up")
	mustNetCmd(t, "link", "add", gwDev, "type", "veth", "peer", "name", epDev)
	mustNetCmd(t, "addr", "add", gwAddr, "dev", gwDev)
	mustNetCmd(t, "link", "set", gwDev, "up")
	mustNetCmd(t, "addr", "add", epAddr, "dev", epDev)
	mustNetCmd(t, "link", "set", epDev, "up")
	mustNetCmd(t, "link", "add", gw1Dev, "type", "veth", "peer", "name", ep1Dev)
	mustNetCmd(t, "addr", "add", gw1Addr, "dev", gw1Dev)
	mustNetCmd(t, "link", "set", gw1Dev, "up")
	mustNetCmd(t, "addr", "add", ep1Addr, "dev", ep1Dev)
	mustNetCmd(t, "link", "set", ep1Dev, "up")
	// The static route: the endpoint's only path, and NOT the default.
	mustNetCmd(t, "route", "add", "192.0.2.0/24", "via", "10.99.0.1", "dev", epDev)
	mustNetCmd(t, "route", "add", "default", "via", "10.98.0.1", "dev", ep1Dev)
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "del", gwDev).Run()
		_ = exec.Command("ip", "link", "del", gw1Dev).Run()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	g := newGapGuard(NewExecRunner(discardWriter{}), defaultEgress, false)
	if err := g.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, endpoint+":443"); err != nil {
		t.Fatalf("gap install: %v", err)
	}
	t.Cleanup(func() { _, _ = g.stack.Undo() })

	// The endpoint stays reachable through the static route's egress: the
	// /32 exception carries the static next hop and device, never the
	// default's.
	out, err := routeGet(t, endpoint)
	if err != nil {
		t.Fatalf("ip route get %s: %v\n%s", endpoint, err, out)
	}
	if !strings.Contains(out, "via 10.99.0.1") || !strings.Contains(out, "dev "+epDev) {
		t.Errorf("endpoint exception does not carry the static egress: %q", out)
	}
	// Outside traffic is still swallowed by the gap.
	if out, err = routeGet(t, "8.8.8.8"); err == nil {
		t.Fatalf("8.8.8.8 must be swallowed by the gap: got %q", out)
	}

	// Redial 1 (simulated uplink flush): the exception is gone; the re-pin
	// must re-derive it from the main table's longest-prefix match — the
	// static /24, not the default — and restore it on the static egress.
	mustNetCmd(t, "route", "del", endpoint+"/32", "metric", "9100")
	if err := g.repinEndpoints(ctx); err != nil {
		t.Fatalf("repinEndpoints (redial 1): %v", err)
	}
	out, err = routeGet(t, endpoint)
	if err != nil {
		t.Fatalf("ip route get %s after flush+repin: %v\n%s", endpoint, err, out)
	}
	if !strings.Contains(out, "via 10.99.0.1") || !strings.Contains(out, "dev "+epDev) {
		t.Errorf("re-pin did not keep the static egress: %q (want via 10.99.0.1 dev %s)", out, epDev)
	}
	if strings.Contains(out, "dev "+ep1Dev) {
		t.Errorf("re-pin followed the DEFAULT's device: %q (want the static route's)", out)
	}

	// Redial 2: the kernel already holds exactly the static egress — the
	// re-pin is a no-op and records nothing, and the /32 keeps its shape.
	before := g.stack.Len()
	if err := g.repinEndpoints(ctx); err != nil {
		t.Fatalf("repinEndpoints (redial 2): %v", err)
	}
	if after := g.stack.Len(); after != before {
		t.Errorf("no-op re-pin recorded %d new undo entries (want 0)", after-before)
	}
	out, err = routeGet(t, endpoint)
	if err != nil {
		t.Fatalf("ip route get %s after second repin: %v\n%s", endpoint, err, out)
	}
	if !strings.Contains(out, "via 10.99.0.1") || !strings.Contains(out, "dev "+epDev) {
		t.Errorf("the /32 lost the static egress across the second redial: %q", out)
	}

	// The dial carries the last-known-good address and its path resolves
	// through the static route — the dial the redial makes succeeds at the
	// routing layer.
	if got := g.dialAddr(endpoint + ":443"); got != endpoint+":443" {
		t.Errorf("dialAddr = %q, want %q", got, endpoint+":443")
	}
	if out, err = routeGet(t, g.lastGood.String()); err != nil {
		t.Fatalf("ip route get %s (the dial target): %v\n%s", g.lastGood, err, out)
	}

	// Pre-dial re-resolution: a hostname endpoint under coverage resolves to
	// a fresh address; the fresh address's exception is derived from the
	// main-table truth (the static route) and installed against the real
	// kernel BEFORE the dial returns, and the dial target follows it.
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.0.2.31")}}, nil
	}
	if err := g.reresolveEndpoint(ctx, "vpn.example.test:443"); err != nil {
		t.Fatalf("reresolveEndpoint: %v", err)
	}
	out, err = routeGet(t, "192.0.2.31")
	if err != nil {
		t.Fatalf("ip route get 192.0.2.31 after re-resolution: %v\n%s", err, out)
	}
	if !strings.Contains(out, "via 10.99.0.1") || !strings.Contains(out, "dev "+epDev) {
		t.Errorf("fresh address's exception does not carry the static egress: %q", out)
	}
	if g.lastGood != netip.MustParseAddr("192.0.2.31") {
		t.Errorf("lastGood = %v, want the freshly resolved address the dial carries", g.lastGood)
	}
	if got := g.dialAddr("vpn.example.test:443"); got != "192.0.2.31:443" {
		t.Errorf("dialAddr = %q, want the fresh address carrying the conf port", got)
	}

	// The fallback: a lookup the coverage swallows is not fatal — the cached
	// last-known-good stands in and the walk grows nothing.
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return nil, errors.New("dial tcp: lookup vpn.example.test: i/o timeout")
	}
	before = g.stack.Len()
	if err := g.reresolveEndpoint(ctx, "vpn.example.test:443"); err != nil {
		t.Fatalf("reresolveEndpoint (fallback): %v, want nil — the fallback is not a failure", err)
	}
	if g.lastGood != netip.MustParseAddr("192.0.2.31") {
		t.Errorf("lastGood = %v, want the cached address unchanged", g.lastGood)
	}
	if after := g.stack.Len(); after != before {
		t.Errorf("fallback grew the walk by %d entries (want 0)", after-before)
	}
}
