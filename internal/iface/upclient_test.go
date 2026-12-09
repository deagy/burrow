package iface

// upclient_test.go pins the up-client's endpoint-pin ownership machinery: the
// exact-route parser, the suitability predicate that leaves a suitable
// operator route in place, the prior-state save/restore pair, and the teardown
// ownership rule that drops the undo when a foreign route has taken over the
// replacement.

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestParseExactRoutes pins the exact-route parser against the lines the ip
// binary prints: normal routes (metric field omitted at metric 0), type routes
// carrying their prefix second, and lines the parser cannot make sense of
// skipped. Two kernel facts gate the lines: only lines at the queried prefix
// answer `route show exact <dest>`, and route-table output never carries the
// route-get-only fields src/uid/cache — a line carrying one is a lookup
// answer, not a route-table line.
func TestParseExactRoutes(t *testing.T) {
	out := strings.Join([]string{
		"192.0.2.30 via 10.99.0.1 dev ep0",
		"192.0.2.30 via 10.99.0.1 dev ep0 metric 50",
		"blackhole 192.0.2.31",
		"unreachable 192.0.2.32 dev ep0",
		"garbage",
	}, "\n")
	lines := parseExactRoutes(out, "192.0.2.30/32")
	if len(lines) != 2 {
		t.Fatalf("parseExactRoutes = %d lines, want 2 (other-prefix and garbage lines skipped): %+v", len(lines), lines)
	}
	if lines[0].via != "10.99.0.1" || lines[0].dev != "ep0" || lines[0].metric != 0 {
		t.Errorf("metric-0 line = %+v", lines[0])
	}
	if lines[1].metric != 50 {
		t.Errorf("metric-50 line = %+v", lines[1])
	}
	if lines[0].prefix != netip.MustParsePrefix("192.0.2.30/32") {
		t.Errorf("bare-address line prefix = %v, want the host-length prefix", lines[0].prefix)
	}
	// The prefix gate: lines at the queried prefix parse, type routes carry
	// their prefix second, and lines at any other prefix are not answers.
	all := parseExactRoutes(out, "")
	if len(all) != 4 {
		t.Fatalf("parseExactRoutes with no dest = %d lines, want 4 (garbage skipped): %+v", len(all), all)
	}
	if all[2].typ != "blackhole" || all[3].typ != "unreachable" {
		t.Errorf("type lines = %+v", all)
	}
	if all[2].prefix != netip.MustParsePrefix("192.0.2.31/32") {
		t.Errorf("type line prefix = %v, want 192.0.2.31/32", all[2].prefix)
	}
	gated := parseExactRoutes("blackhole 192.0.2.31\nunreachable 192.0.2.32 dev ep0\n", "192.0.2.31/32")
	if len(gated) != 1 || gated[0].typ != "blackhole" {
		t.Errorf("prefix-gated parse = %+v, want only the blackhole at the queried prefix", gated)
	}
	// The route-get-field gate: a line carrying src/uid/cache is a lookup
	// answer, not a route-table line, even at the queried prefix.
	routeGet := parseExactRoutes("192.0.2.30 dev eth-test scope link src 192.0.2.30\n", "192.0.2.30/32")
	if len(routeGet) != 0 {
		t.Errorf("route-get-shaped line parsed = %+v, want skipped", routeGet)
	}
}

// TestOperatorRouteSuitable pins the leave-alone decision: a suitable operator
// route — a normal route with a device, not Burrow's own gap coverage — makes
// the endpoint reachable without Burrow's pin, so the plan registers no undo.
// A type route (a blackhole carries nothing), a device-less route, and the
// guard's own metric-9100 coverage are all unsuitable: the pin must be
// installed over them. A route-get-shaped answer (a line carrying src) is not
// a route-table line at all: the pin installs.
func TestOperatorRouteSuitable(t *testing.T) {
	const dest = "192.0.2.30/32"
	suitable := []string{
		"192.0.2.30 via 10.99.0.1 dev operator-eth\n",
		"192.0.2.30 dev operator-eth metric 50\n",
		// A suitable route coexisting with Burrow's coverage still wins: the
		// question is whether ANY suitable line exists.
		"blackhole 192.0.2.30 metric 9100\n192.0.2.30 dev operator-eth\n",
	}
	for _, out := range suitable {
		if !operatorRouteSuitable(out, dest) {
			t.Errorf("operatorRouteSuitable(%q) = false, want true", out)
		}
	}
	unsuitable := []string{
		"",                                   // nothing there: the pin installs
		"blackhole 192.0.2.30 metric 9100\n", // Burrow's own coverage only
		"192.0.2.30 metric 9100\n",           // an on-link coverage-only shape
		"blackhole 192.0.2.30\n",             // a type route carries nothing
		"192.0.2.30 via 10.99.0.1\n",         // no device: no egress to carry traffic
		// A route-get-shaped answer: route-table output never carries src, so
		// this line is a lookup answer, not a route at the destination.
		"192.0.2.30 dev operator-eth scope link src 192.0.2.30\n",
		// A line at another prefix is not an answer to the exact query.
		"198.51.100.9 dev operator-eth\n",
	}
	for _, out := range unsuitable {
		if operatorRouteSuitable(out, dest) {
			t.Errorf("operatorRouteSuitable(%q) = true, want false", out)
		}
	}
}

// TestPriorStateRestoreAndHeld pins the save/restore pair: a metric-0 type
// route at the prefix is the prior state a metric-0 replace destroys — its
// type and restore argv are recorded — while a route at any other metric
// coexists with the pin and is never destroyed. The held predicate answers
// whether the kernel still holds the saved type at metric 0 (never destroyed,
// or it came back): no restore owed.
func TestPriorStateRestoreAndHeld(t *testing.T) {
	typ, restore := priorStateRestore("blackhole 192.0.2.31\n", false, "192.0.2.31/32")
	if typ != "blackhole" {
		t.Errorf("prior type = %q, want blackhole", typ)
	}
	want := []string{"ip", "route", "add", "blackhole", "192.0.2.31/32"}
	if len(restore) != len(want) {
		t.Fatalf("restore = %v, want %v", restore, want)
	}
	for i := range want {
		if restore[i] != want[i] {
			t.Fatalf("restore = %v, want %v", restore, want)
		}
	}
	// The v6 mirror carries -6.
	typ6, restore6 := priorStateRestore("unreachable 2001:db8::31\n", true, "2001:db8::31/128")
	if typ6 != "unreachable" || len(restore6) != 6 || restore6[1] != "-6" {
		t.Errorf("v6 restore = %q %v", typ6, restore6)
	}
	// A normal prior route is suitable and never replaced: nothing destroyed.
	if typ, restore := priorStateRestore("192.0.2.30 dev operator-eth\n", false, "192.0.2.30/32"); typ != "" || restore != nil {
		t.Errorf("normal prior route = %q %v, want (\"\", nil)", typ, restore)
	}
	// A type route at another metric coexists with the pin: not destroyed.
	if typ, restore := priorStateRestore("blackhole 192.0.2.31 metric 50\n", false, "192.0.2.31/32"); typ != "" || restore != nil {
		t.Errorf("metric-50 type route = %q %v, want (\"\", nil)", typ, restore)
	}
	// Held: the saved type still at metric 0.
	if !priorTypeHeld("blackhole 192.0.2.31\n", "blackhole", "192.0.2.31/32") {
		t.Errorf("held metric-0 type route must read held")
	}
	if priorTypeHeld("blackhole 192.0.2.31 metric 50\n", "blackhole", "192.0.2.31/32") {
		t.Errorf("metric-50 type route must not read as the saved prior state")
	}
	if priorTypeHeld("192.0.2.30 dev ep0\n", "blackhole", "192.0.2.30/32") {
		t.Errorf("a normal route must not read as the saved prior type")
	}
}

// TestUndoWouldDeleteForeign pins the teardown ownership rule's question: the
// kernel delete matches on the fields it names and ignores the metric it does
// not, so the undo must not run when the first matching line is a route Burrow
// does not own. Burrow's own routes answer false — its metric-9100 coverage
// (an early delete is the same teardown outcome) and its metric-0 replacement
// (the exact shape it installed); a foreign route at another metric the undo
// reaches, or a metric-0 route of a different shape the bare undo reaches,
// answers true; nothing matching answers false (the delete is ESRCH-benign).
func TestUndoWouldDeleteForeign(t *testing.T) {
	// An off-link pin: undo names prefix, via, and dev.
	o := endpointPinOwnership{
		dest: "192.0.2.30/32",
		via:  "10.99.0.1",
		dev:  "ep0",
		undo: []string{"ip", "route", "del", "192.0.2.30/32", "via", "10.99.0.1", "dev", "ep0"},
	}
	cases := []struct {
		name string
		out  string
		want bool
	}{
		{
			name: "burrow replacement intact",
			out:  "192.0.2.30 via 10.99.0.1 dev ep0\n",
			want: false,
		},
		{
			name: "burrow coverage deleted early",
			out:  "blackhole 192.0.2.30 metric 9100\n192.0.2.30 via 10.99.0.1 dev ep0\n",
			want: false, // the undo names no type, so the blackhole never matches
		},
		{
			name: "foreign route at another metric coexisting with the replacement",
			out:  "192.0.2.30 via 10.99.0.1 dev ep0\n192.0.2.30 via 10.99.0.1 dev ep0 metric 50\n",
			want: false, // the kernel deletes the FIRST matching line: Burrow's metric-0, the foreign metric-50 survives
		},
		{
			name: "foreign route at another metric with the replacement gone",
			out:  "192.0.2.30 via 10.99.0.1 dev ep0 metric 50\n",
			want: true, // the undo reaches it and the kernel would delete the foreign route
		},
		{
			name: "foreign metric-0 route the via undo does not reach",
			out:  "192.0.2.30 via 10.99.0.2 dev ep0\n",
			want: false, // the undo names the via: a different via never matches
		},
		{
			name: "nothing matches",
			out:  "",
			want: false, // ESRCH-benign
		},
		{
			name: "foreign type route never matches a shape delete",
			out:  "blackhole 192.0.2.30\n",
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := undoWouldDeleteForeign(tc.out, o); got != tc.want {
				t.Errorf("undoWouldDeleteForeign(%q) = %v, want %v", tc.out, got, tc.want)
			}
		})
	}
	// An on-link pin: the undo names no via, so the via field is a wildcard —
	// a metric-0 line on the device whose shape is exactly the on-link
	// replacement is Burrow's own, while a foreign via-shaped line (at any
	// metric the undo reaches) must answer true.
	onLink := endpointPinOwnership{dest: "192.0.2.30/32", dev: "ep0"}
	if undoWouldDeleteForeign("192.0.2.30 dev ep0\n", onLink) {
		t.Errorf("on-link pin: the metric-0 on-link shape is Burrow's own replacement")
	}
	if !undoWouldDeleteForeign("192.0.2.30 via 10.99.0.2 dev ep0\n", onLink) {
		t.Errorf("on-link pin: a foreign via-shaped metric-0 line must answer true")
	}
	if !undoWouldDeleteForeign("192.0.2.30 via 10.99.0.2 dev ep0 metric 3\n", onLink) {
		t.Errorf("on-link pin: a foreign metric line the undo reaches must answer true")
	}
	if undoWouldDeleteForeign("192.0.2.30 dev other-eth metric 3\n", onLink) {
		t.Errorf("on-link pin: a line on another device never matches the undo")
	}
}

// TestDropUndoCmd pins the walk edit: the first recorded command equal to the
// argv is removed and reported; an absent argv reports false and changes
// nothing.
func TestDropUndoCmd(t *testing.T) {
	rec := NewRecorderRunner(io.Discard)
	walk := NewUndoStack(rec)
	a := []string{"ip", "route", "del", "192.0.2.30/32", "via", "10.99.0.1", "dev", "ep0"}
	b := []string{"ip", "route", "del", "192.0.2.31/32", "metric", "9100"}
	walk.Push(a)
	walk.Push(b)
	walk.Push(a) // a duplicate: only the FIRST equal entry goes
	if !dropUndoCmd(walk, a) {
		t.Fatalf("dropUndoCmd = false, want true")
	}
	if len(walk.cmds) != 2 {
		t.Fatalf("cmds = %d, want 2: %v", len(walk.cmds), walk.cmds)
	}
	if walk.cmds[0][3] != "192.0.2.31/32" {
		t.Errorf("remaining first entry = %v, want the 192.0.2.31 entry", walk.cmds[0])
	}
	if dropUndoCmd(walk, []string{"ip", "route", "del", "198.51.100.9/32"}) {
		t.Errorf("dropUndoCmd on an absent argv = true, want false")
	}
}

// TestRecordPinOwnership pins the record builder: a probed read with a
// metric-0 type route records the prior type and its restore argv; an
// unreadable read records the undo and shape only.
func TestRecordPinOwnership(t *testing.T) {
	s := &upSession{}
	o := s.recordPinOwnership("192.0.2.31/32", false, "10.99.0.1", "ep0",
		[]string{"ip", "route", "del", "192.0.2.31/32", "via", "10.99.0.1", "dev", "ep0"},
		"blackhole 192.0.2.31\n", true)
	if o.priorTyp != "blackhole" || o.restore == nil || o.restore[3] != "blackhole" {
		t.Errorf("ownership record = %+v, want the blackhole prior state", o)
	}
	if o.dest != "192.0.2.31/32" || o.via != "10.99.0.1" || o.dev != "ep0" {
		t.Errorf("ownership shape = %+v", o)
	}
	// Unreadable plan-time read: undo and shape only, the teardown re-reads.
	o2 := s.recordPinOwnership("192.0.2.30/32", false, "", "ep0",
		[]string{"ip", "route", "del", "192.0.2.30/32", "dev", "ep0"}, "", false)
	if o2.priorTyp != "" || o2.restore != nil {
		t.Errorf("unreadable read = %+v, want no prior state recorded", o2)
	}
}

// TestShowArgv pins the read-only kernel query the ownership rule runs: the
// exact-route lines at the pin's prefix, in the pin's family.
func TestShowArgv(t *testing.T) {
	v4 := endpointPinOwnership{dest: "192.0.2.30/32"}
	got := v4.showArgv()
	want := []string{"ip", "-o", "route", "show", "exact", "192.0.2.30/32"}
	if len(got) != len(want) {
		t.Fatalf("showArgv = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("showArgv = %v, want %v", got, want)
		}
	}
	v6 := endpointPinOwnership{dest: "2001:db8::30/128", v6: true}
	got6 := v6.showArgv()
	if got6[1] != "-6" {
		t.Errorf("v6 showArgv = %v, want -6 in second position", got6)
	}
}

// rootPinOwnershipNetnsEnv marks the re-executed child that runs the scenario
// inside a fresh network namespace (unshare --net): the child's routes are
// private to the namespace and die with it. Same capture-by-env pattern as the
// gap-repin precedent in engine_test.go.
const rootPinOwnershipNetnsEnv = "BURROW_TEST_ROOT_PIN_OWNERSHIP_NETNS"

// TestRootEndpointPinOwnershipNetns is the rooted regression for the endpoint
// pin's ownership rule: a suitable operator route already reaching the
// endpoint is left in place with no undo registered (the suitability predicate
// reads the real kernel), and when the pin IS installed, the saved prior state
// is restored only while Burrow still owns the replacement — a foreign route
// that has taken the replacement over keeps its route and the undo is dropped.
// Production mutations this test catches: install the pin unconditionally over
// an operator route (the operator's route is replaced and the undo churns);
// restore unconditionally at teardown (the restore runs over a foreign route
// Burrow does not own); run the undo unconditionally (the delete reaches a
// foreign route at another metric).
func TestRootEndpointPinOwnershipNetns(t *testing.T) {
	if os.Getenv(rootPinOwnershipNetnsEnv) == "1" {
		runRootEndpointPinOwnershipScenario(t)
		return
	}
	if os.Geteuid() != 0 {
		skipOrFatalOnRootAxis(t, "pin-ownership test needs root to unshare a network namespace (it must run under sudo)")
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
	cmd.Env = append(os.Environ(), rootPinOwnershipNetnsEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("netns child failed: %v\n%s", err, out)
	}
	t.Logf("netns child passed:\n%s", out)
}

// runRootEndpointPinOwnershipScenario is the netns content: an off-link
// endpoint behind a gateway, and the ownership rule's reads and mutations run
// against the real kernel.
func runRootEndpointPinOwnershipScenario(t *testing.T) {
	const (
		gwDev  = "gw0"
		epDev  = "ep0"
		gwAddr = "10.99.0.1/30"
		epAddr = "10.99.0.2/30"
		// The endpoint is TEST-NET-1 (reserved, not real): off-link behind
		// the gateway, so the pin carries a next hop.
		endpoint = "192.0.2.30"
	)
	mustNetCmd(t, "link", "set", "lo", "up")
	mustNetCmd(t, "link", "add", gwDev, "type", "veth", "peer", "name", epDev)
	mustNetCmd(t, "addr", "add", gwAddr, "dev", gwDev)
	mustNetCmd(t, "link", "set", gwDev, "up")
	mustNetCmd(t, "addr", "add", epAddr, "dev", epDev)
	mustNetCmd(t, "link", "set", epDev, "up")
	// The endpoint's static path: reachable even before any pin exists.
	mustNetCmd(t, "route", "add", "192.0.2.0/24", "via", "10.99.0.1", "dev", epDev)
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "del", gwDev).Run()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Part A — the leave-alone decision: a suitable operator route at the
	// endpoint /32 already reaches it. The suitability predicate reads the
	// REAL kernel and answers true, so the plan leaves the route in place and
	// registers no undo for it (the same destination alone is no collision).
	mustNetCmd(t, "route", "replace", endpoint+"/32", "via", "10.99.0.1", "dev", epDev)
	out, err := defaultRouteShow(ctx, []string{"ip", "-o", "route", "show", "exact", endpoint + "/32"})
	if err != nil {
		t.Fatalf("exact-route read for %s: %v\n%s", endpoint, err, out)
	}
	if !operatorRouteSuitable(out, endpoint+"/32") {
		t.Errorf("operator route at %s read unsuitable: %q (want the pin left in place, no undo)", endpoint, out)
	}

	// Part B1 — the saved prior state: a metric-0 blackhole the operator put
	// at a second address is the prior state a metric-0 replace destroys. The
	// probe records its type and restore argv; Burrow's replacement installs
	// over it; at teardown the replacement is still owned (the undo would
	// delete Burrow's own route), the prior state is NOT held (the replace
	// destroyed it), so the restore is owed — and after the walk deletes the
	// replacement, the restore puts the blackhole back.
	const second = "192.0.2.31"
	mustNetCmd(t, "route", "replace", "blackhole", second+"/32")
	probeOut, err := defaultRouteShow(ctx, []string{"ip", "-o", "route", "show", "exact", second + "/32"})
	if err != nil {
		t.Fatalf("exact-route read for %s: %v\n%s", second, err, probeOut)
	}
	priorTyp, restore := priorStateRestore(probeOut, false, second+"/32")
	if priorTyp != "blackhole" || restore == nil {
		t.Fatalf("prior state = %q %v, want blackhole with a restore argv", priorTyp, restore)
	}
	undo := []string{"ip", "route", "del", second + "/32", "via", "10.99.0.1", "dev", epDev}
	own := endpointPinOwnership{dest: second + "/32", via: "10.99.0.1", dev: epDev, undo: undo, priorTyp: priorTyp, restore: restore}
	run := NewExecRunner(discardWriter{})
	walk := NewUndoStack(run)
	walk.Push(undo)
	// Burrow's replacement: the metric-0 replace overwrites the blackhole.
	mustNetCmd(t, "route", "replace", second+"/32", "via", "10.99.0.1", "dev", epDev)
	out, err = defaultRouteShow(ctx, own.showArgv())
	if err != nil {
		t.Fatalf("exact-route read for %s after replace: %v\n%s", second, err, out)
	}
	if undoWouldDeleteForeign(out, own) {
		t.Fatalf("teardown would skip the undo: %q (Burrow owns the replacement)", out)
	}
	if priorTypeHeld(out, own.priorTyp, own.dest) {
		t.Fatalf("prior state reads held: %q (the replace destroyed it, the restore is owed)", out)
	}
	if failed, _ := walk.Undo(); failed > 0 {
		t.Fatalf("undo walk failed (%d):\n%s", failed, out)
	}
	if err := run.Apply(restore); err != nil {
		t.Fatalf("pin restore: %v\n%s", err, out)
	}
	out, err = defaultRouteShow(ctx, own.showArgv())
	if err != nil {
		t.Fatalf("exact-route read after restore: %v\n%s", err, out)
	}
	if !strings.Contains(out, "blackhole") {
		t.Errorf("prior state not restored: %q (want the blackhole back)", out)
	}

	// Part B2 — the foreign takeover: Burrow's replacement at the first
	// address is deleted and a foreign route at another metric takes its
	// place. The undo would reach the foreign route (the kernel delete
	// ignores the metric it does not name), so the ownership rule drops the
	// undo from the walk — and the walk then leaves the foreign route in
	// place.
	mustNetCmd(t, "route", "replace", endpoint+"/32", "via", "10.99.0.1", "dev", epDev)
	undo30 := []string{"ip", "route", "del", endpoint + "/32", "via", "10.99.0.1", "dev", epDev}
	own30 := endpointPinOwnership{dest: endpoint + "/32", via: "10.99.0.1", dev: epDev, undo: undo30}
	walk30 := NewUndoStack(run)
	walk30.Push(undo30)
	// The operator takes the replacement over: Burrow's metric-0 route goes,
	// a foreign same-shape route at metric 50 lands.
	mustNetCmd(t, "route", "del", endpoint+"/32", "via", "10.99.0.1", "dev", epDev)
	mustNetCmd(t, "route", "replace", endpoint+"/32", "via", "10.99.0.1", "dev", epDev, "metric", "50")
	out, err = defaultRouteShow(ctx, own30.showArgv())
	if err != nil {
		t.Fatalf("exact-route read after foreign takeover: %v\n%s", err, out)
	}
	if !undoWouldDeleteForeign(out, own30) {
		t.Fatalf("foreign route not flagged: %q (the undo would delete it)", out)
	}
	if !dropUndoCmd(walk30, undo30) {
		t.Fatalf("undo not dropped from the walk")
	}
	if failed, _ := walk30.Undo(); failed > 0 {
		t.Fatalf("walk after drop failed (%d):\n%s", failed, out)
	}
	out, err = defaultRouteShow(ctx, own30.showArgv())
	if err != nil {
		t.Fatalf("exact-route read after walk: %v\n%s", err, out)
	}
	if !strings.Contains(out, "metric 50") {
		t.Errorf("foreign route did not survive the teardown: %q (want the metric-50 route left in place)", out)
	}
}
