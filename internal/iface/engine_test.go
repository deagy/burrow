package iface

import (
	"context"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/tunnel"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cmdLines(cmds [][]string) []string {
	lines := make([]string, 0, len(cmds))
	for _, c := range cmds {
		lines = append(lines, strings.Join(c, " "))
	}
	return lines
}

func equalLines(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// newTestGap builds a retained-coverage guard on a recorder with a fixed
// egress answer, so the emitted command family and formatting are observed
// without a daemon or a device. The show seam is stubbed to emulate the kernel
// holding exactly the exceptions the guard has applied through the recorder:
// the read-only kernel truth the pre-redial re-pin consults, so the decision
// logic under test runs while nothing touches a real routing table. A command
// that the recorder has not applied reads as "no exception".
func newTestGap(t *testing.T) (*gapGuard, *RecorderRunner) {
	t.Helper()
	rec := NewRecorderRunner(io.Discard)
	resolve := func(context.Context, string) (EgressRoute, error) {
		return EgressRoute{Dev: "eth-test"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	g.show = func(_ context.Context, argv []string) (string, error) {
		// The main table is a canned physical default: no real kernel.
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main") {
			return "default dev eth-test metric 100\n", nil
		}
		// An exact-prefix show reads as held iff the recorder applied a
		// metric-9100 exception for that prefix — and the LAST such command
		// wins, so a delete (a gap prune, an undo walk) reads as gone the way
		// a kernel's table would after it.
		prefix := ""
		for i, f := range argv {
			if f == "exact" && i+1 < len(argv) {
				prefix = argv[i+1]
			}
		}
		if prefix == "" {
			return "", nil
		}
		held, dev := false, "eth-test"
		for _, c := range rec.Commands() {
			hasPrefix, hasMetric9100 := false, false
			for _, tok := range c {
				if tok == prefix {
					hasPrefix = true
				}
				if tok == "9100" {
					hasMetric9100 = true
				}
			}
			if !hasPrefix || !hasMetric9100 {
				continue
			}
			// The bare undo form names no dev; the installed shape does.
			for i, tok := range c {
				if tok == "dev" && i+1 < len(c) {
					dev = c[i+1]
				}
			}
			held = !cmdHas(c, "del")
		}
		if !held {
			return "", nil
		}
		return fmt.Sprintf("%s dev %s metric 9100\n", prefix, dev), nil
	}
	return g, rec
}

// cmdHas reports whether argv contains token.
func cmdHas(argv []string, token string) bool {
	for _, a := range argv {
		if a == token {
			return true
		}
	}
	return false
}

// TestGapCoverageSessionPinsSocketAddressOnly pins the family rule of the
// per-session widen: the pre-dial install fans the endpoint's resolved legs out
// (every candidate the deny would swallow), but a session pins ONLY the address
// its own socket carried, in that address's family. A dual-stack name therefore
// gains no v6 exception from a v4 session — the gap dials the socket address
// (lastGood), never a leg no socket used — while the v6 deny halves the record
// delivered still install, each in its own family.
//
// Mutation this catches: restore the fan-out in ensureSession (pin every
// address endpointAddrs returns) — the v6 leg is pinned by the v4 session and
// the "no v6 pin" assertion fails.
func TestGapCoverageSessionPinsSocketAddressOnly(t *testing.T) {
	// A dual-stack endpoint name is one dial but two addresses, and the deny
	// set covers each leg only in its own family: the IPv4 deny swallows the
	// v4 leg (pinned at install, `ip route`), and the IPv6 deny — which the
	// delivered session brings — covers the v6 leg's family, into which the
	// v4 socket address never routes.
	g, rec := newTestGap(t)
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("203.0.113.7")},
			{IP: net.ParseIP("2001:db8::7")},
		}, nil
	}
	ctx := context.Background()
	if err := g.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, "srv.example:12345"); err != nil {
		t.Fatalf("install: %v", err)
	}
	want := []string{
		"ip -o route get 203.0.113.7",
		"ip route replace 203.0.113.7/32 dev eth-test metric 9100",
		"ip route replace blackhole 0.0.0.0/1 metric 9100",
		"ip route replace blackhole 128.0.0.0/1 metric 9100",
	}
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
		t.Fatalf("install over a dual-stack name:\n got %q\nwant %q", got, want)
	}
	// The session's socket carried the v4 leg.
	if err := g.ensureSession(ctx, nil, []netip.Prefix{netip.MustParsePrefix("::/0")}, "203.0.113.7"); err != nil {
		t.Fatalf("ensureSession: %v", err)
	}
	want2 := []string{
		// The widening adds the v6 deny halves and nothing else: the v4 pin
		// is already held, and the v6 leg gets no exception because no
		// socket ever carried it.
		"ip -6 route replace blackhole ::/1 metric 9100",
		"ip -6 route replace blackhole 8000::/1 metric 9100",
	}
	if got := cmdLines(rec.Commands())[len(want):]; !equalLines(got, want2) {
		t.Errorf("session widening over a dual-stack name:\n got %q\nwant %q", got, want2)
	}
	if got := g.pinnedAddrs; len(got) != 1 || got[0].String() != "203.0.113.7" {
		t.Errorf("pinnedAddrs = %v, want only the socket address 203.0.113.7", got)
	}
}

// TestGapCoverageSessionPrunesUnusedLeg pins the prune half of the same ruling:
// the pre-dial install pins every leg the deny would swallow, and once a
// session authenticates on one of them, the leg it did NOT use is deleted at
// the gap metric. A stale pin from an earlier session is removed the same way
// when the socket address changes, and the current address, already pinned, is
// never re-added.
//
// Mutation this catches: drop pruneStalePins (or make it delete the keep
// address) — the stale /32 survives the session, or the live pin is deleted.
func TestGapCoverageSessionPrunesUnusedLeg(t *testing.T) {
	const real, unused = "203.0.113.7", "10.9.9.9"
	g, rec := newTestGap(t)
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP(real)},
			{IP: net.ParseIP(unused)},
		}, nil
	}
	ctx := context.Background()
	// Pre-dial fan-out: both v4 legs are under the deny, so both are pinned.
	if err := g.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, "srv.example:12345"); err != nil {
		t.Fatalf("install: %v", err)
	}
	// The session authenticates over `real`: no new pin is installed (the
	// socket address is already pinned) and the unused leg is deleted.
	if err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, real); err != nil {
		t.Fatalf("ensureSession: %v", err)
	}
	got := cmdLines(rec.Commands())
	if last := got[len(got)-1]; last != "ip route del "+unused+"/32 metric 9100" {
		t.Errorf("the session must prune the leg it never dialled; last command %q in\n got %q", last, got)
	}
	if n := countApplyContaining(rec, "route", "replace", unused+"/32"); n != 1 {
		t.Errorf("the unused leg was installed %d times, want only the pre-dial pin\n got %q", n, got)
	}
	if recHasApply(rec, "route", "del", real+"/32", "metric", "9100") {
		t.Errorf("the session deleted the socket address it pinned: %q", got)
	}
	if pins := g.pinnedAddrs; len(pins) != 1 || pins[0].String() != real {
		t.Errorf("pinnedAddrs = %v, want only %s", pins, real)
	}

	// A second session whose socket lands on the other leg: that leg is pinned
	// first (its exception was just pruned, so the kernel is asked again), and
	// only then is the previous session's pin deleted.
	if err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, unused); err != nil {
		t.Fatalf("ensureSession (failover): %v", err)
	}
	got = cmdLines(rec.Commands())
	if !recHasApply(rec, "route", "replace", unused+"/32", "dev", "eth-test", "metric", "9100") {
		t.Errorf("failover leg was not pinned: %q", got)
	}
	if last := got[len(got)-1]; last != "ip route del "+real+"/32 metric 9100" {
		t.Errorf("the stale pin must be deleted after the new leg is pinned; last command %q in\n got %q", last, got)
	}
	if pins := g.pinnedAddrs; len(pins) != 1 || pins[0].String() != unused {
		t.Errorf("pinnedAddrs after failover = %v, want only %s", pins, unused)
	}

	// The already-pinned current address adds no command at all.
	before := rec.ApplyCount()
	if err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, unused); err != nil {
		t.Fatalf("ensureSession (same leg): %v", err)
	}
	if got := rec.ApplyCount() - before; got != 0 {
		t.Errorf("the common path applied %d commands, want 0", got)
	}
}

// TestGapCoveragePruneFailureIsNotFatal pins the best-effort half: when the
// kernel refuses the stale exception delete, the failure is named on one gap
// line, the address stays in the retained bookkeeping (so the loop's undo walk
// still owns it), and a healthy session is never ended by it.
//
// Mutation this catches: return the delete error from ensureSession (the
// session dies over a cleanup that is nobody's emergency), or drop the address
// from pinnedAddrs anyway (the retained walk stops owning a live route).
func TestGapCoveragePruneFailureIsNotFatal(t *testing.T) {
	const real, unused = "203.0.113.7", "10.9.9.9"
	g, rec := newTestGap(t)
	var buf strings.Builder
	g.SetStderr(&buf)
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP(real)},
			{IP: net.ParseIP(unused)},
		}, nil
	}
	ctx := context.Background()
	if err := g.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, "srv.example:12345"); err != nil {
		t.Fatalf("install: %v", err)
	}
	// The delete of the unused leg is the only command the session run
	// applies; make that one fail.
	rec.QueueErr(rec.ApplyCount(), errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted"))
	if err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, real); err != nil {
		t.Fatalf("ensureSession must survive a failed prune, got %v", err)
	}
	if !strings.Contains(buf.String(), "up: gap coverage: stale exception for "+unused+" not removed:") {
		t.Errorf("stderr = %q, want the named removal failure", buf.String())
	}
	if !g.pinned[unused] {
		t.Errorf("the address whose delete failed must stay in the retained bookkeeping")
	}
}

func TestGapCoverageUnmapsV4MappedEndpoint(t *testing.T) {
	// A v4-mapped socket or conf address must be exception-pinned as the v4
	// /32 the v4 deny halves actually swallow. Formatted as written it is an
	// IPv6 /128 (or a /32 glued onto v6 syntax) — an exception covering v6
	// space the deny set never touched, while the real v4 leg stays blackholed
	// and the redial dies.
	g, rec := newTestGap(t)
	ctx := context.Background()
	if err := g.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, "[::ffff:203.0.113.7]:12345"); err != nil {
		t.Fatalf("install: %v", err)
	}
	if err := g.ensureSession(ctx, nil, nil, "::ffff:203.0.113.7"); err != nil {
		t.Fatalf("ensureSession: %v", err)
	}
	want := []string{
		"ip -o route get 203.0.113.7",
		"ip route replace 203.0.113.7/32 dev eth-test metric 9100",
		"ip route replace blackhole 0.0.0.0/1 metric 9100",
		"ip route replace blackhole 128.0.0.0/1 metric 9100",
	}
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
		t.Errorf("v4-mapped endpoint coverage:\n got %q\nwant %q", got, want)
	}
}

// TestGapWidenFailureDegradesAndRetries pins the mid-session widen contract:
// ensureSession surfaces the failure (the caller turns it into one warning and
// the session continues, not an out.err overwrite), and the next attempt
// retries — coverage is monotonic, so a pinned exception or installed deny is
// never double-applied.
//
// Mutation: surface the failure as a terminal end (out.err overwrite, session
// aborts) → the retry keeps failing or the pinned address double-installs (red).
func TestGapWidenFailureDegradesAndRetries(t *testing.T) {
	g, _ := newTestGap(t)
	ctx := context.Background()

	// The failing resolver makes the widen's egress lookup die (the failure
	// path the session widen has to survive).
	g.resolve = func(context.Context, string) (EgressRoute, error) {
		return EgressRoute{}, errors.New("injected egress failure")
	}
	// The address is blackholed by the v4 deny halves, so the pin actually
	// runs and the resolver failure surfaces as the widen's own error.
	err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, "203.0.113.7")
	if err == nil {
		t.Fatal("ensureSession must surface the widen failure")
	}
	if !strings.Contains(err.Error(), "injected egress failure") {
		t.Errorf("ensureSession err = %v, want the injected egress failure", err)
	}
	// The failing widen must not mark the prefixes denied: the next attempt
	// re-runs the pin and the deny.
	if g.denied["0.0.0.0/1"] || g.denied["128.0.0.0/1"] {
		t.Error("a failed widen must not mark the deny halves denied; retry would skip the deny install")
	}

	// The operator's next attempt: the resolver recovers; the widen installs
	// BOTH the pinned exception and the deny halves in one pass.
	g.resolve = func(context.Context, string) (EgressRoute, error) {
		return EgressRoute{Dev: "eth-test"}, nil
	}
	if err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, "203.0.113.7"); err != nil {
		t.Fatalf("retry ensureSession: %v", err)
	}
	if !g.denied["0.0.0.0/1"] || !g.denied["128.0.0.0/1"] {
		t.Error("the retry must install the deny halves (coverage monotonic)")
	}
	// A third call adds nothing — coverage monotonic, no double pin, no
	// double deny.
	if got := len(g.covered); got != 2 {
		t.Errorf("covered = %d, want 2 (the retry's v4 halves)", got)
	}
}

// simpleRecorder is the minimal NetconfRunner that captures argv lines into a
// slice for inspection, logging nothing.
type simpleRecorder struct {
	applied *[]string
}

func (r *simpleRecorder) Apply(argv []string) error {
	*r.applied = append(*r.applied, strings.Join(argv, " "))
	return nil
}
func (r *simpleRecorder) Log(argv []string, exitCode int, firstOutputLine string) {}

// TestGapGuardBareHostArgument pins the endpoint-resolution seam: a hostname
// Endpoint must reach the resolver as the bare host, never as host:port.
//
// Production mutation this test catches: pass the conf's host:port form back
// to the resolver — LookupIPAddr answers "no such host" and a hostname Endpoint
// with any gap coverage refuses to start, which is the refused-start the bug
// made common.
func TestGapGuardBareHostArgument(t *testing.T) {
	rec := NewRecorderRunner(io.Discard)
	resolve := func(context.Context, string) (EgressRoute, error) {
		return EgressRoute{Dev: "eth-test"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	var gotCall string
	g.lookup = func(_ context.Context, host string) ([]net.IPAddr, error) {
		gotCall = host
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}}, nil
	}
	g.show = func(_ context.Context, argv []string) (string, error) {
		return "", nil // no kernel knowledge: record stands in
	}
	// A hostname endpoint must drive BOTH the probe and the exception.
	if err := g.install(context.Background(), []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")}, "vpn.example.com:443"); err != nil {
		t.Fatalf("install: %v (resolver must not be handed host:port)", err)
	}
	if gotCall != "vpn.example.com" {
		t.Errorf("resolver received %q, want the bare host %q", gotCall, "vpn.example.com")
	}
}

// TestGapRepinReplacesMissingAndStaleException pins the pre-redial kernel walk:
// an address the kernel no longer holds is replaced, an address whose
// exception points at a stale egress is replaced with the new default's
// egress, and an address the kernel already holds exactly is left alone.
//
// Production mutation this test catches: regress the guard to the in-memory
// pin map — every repin is skipped and nothing is re-derived, which left the
// gap swallowing redials after an uplink flush.
func TestGapRepinReplacesMissingAndStaleException(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.51.100.9")}
	show := func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main") {
			return "default via 192.0.2.1 dev new-eth\n", nil
		}
		// kernelException's exact-prefix show: no answer for .7 (missing),
		// stale-egress answer for .9.
		if strings.Contains(joined, "route show exact") {
			prefix := ""
			for i, f := range argv {
				if f == "exact" && i+1 < len(argv) {
					prefix = argv[i+1]
				}
			}
			if prefix == "203.0.113.7/32" {
				return "", nil
			}
			if prefix == "198.51.100.9/32" {
				return "198.51.100.9 dev old-eth metric 9100\n", nil
			}
		}
		return "", nil
	}
	applied := []string{}
	rec := &simpleRecorder{applied: &applied}
	resolve := func(context.Context, string) (EgressRoute, error) {
		return EgressRoute{Dev: "new-eth", Via: "192.0.2.1"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	g.show = show
	g.pinnedAddrs = addrs
	g.pinned = map[string]bool{
		"203.0.113.7":  true,
		"198.51.100.9": true,
	}
	if err := g.repinEndpoints(context.Background()); err != nil {
		t.Fatalf("repinEndpoints: %v", err)
	}
	// Both addresses must be replaced with the new default's egress.
	if len(applied) < 2 {
		t.Fatalf("commands applied: %v, want 2 re-pins", applied)
	}
	joined := strings.Join(applied, "; ")
	if !strings.Contains(joined, "ip route replace 203.0.113.7/32") || !strings.Contains(joined, "ip route replace 198.51.100.9/32") {
		t.Errorf("expected replace commands for both addresses lacking kernel truth: %s", joined)
	}
	if !strings.Contains(joined, "dev new-eth") {
		t.Errorf("re-pin must point at the kernel's new egress (new-eth): %s", joined)
	}
}

// TestGapRepinNoOpWhenKernelHolds pins the no-op: an address whose metric-9100
// exception is already held with the current default's egress is left alone.
func TestGapRepinNoOpWhenKernelHolds(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.7")
	var applied []string
	rec := &simpleRecorder{applied: &applied}
	resolve := func(context.Context, string) (EgressRoute, error) {
		return EgressRoute{Dev: "eth-test"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	g.show = func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main") {
			return "default dev eth-test metric 100\n", nil
		}
		return "203.0.113.7 dev eth-test metric 9100\n", nil
	}
	g.pinnedAddrs = []netip.Addr{addr}
	g.pinned = map[string]bool{"203.0.113.7": true}
	if err := g.repinEndpoints(context.Background()); err != nil {
		t.Fatalf("repinEndpoints: %v", err)
	}
	if len(applied) != 0 {
		t.Errorf("commands applied: %v, want none — the kernel already holds the exception", applied)
	}
}

// TestGapDialAddrLastKnownGood pins the gap dial selection: the conf endpoint
// while no last-known-good exists, the last-known-good address (with the conf
// port) once a session has recorded one.
func TestGapDialAddrLastKnownGood(t *testing.T) {
	rec := NewRecorderRunner(io.Discard)
	resolve := func(context.Context, string) (EgressRoute, error) {
		return EgressRoute{Dev: "eth-test"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	if got := g.dialAddr("203.0.113.7:443"); got != "203.0.113.7:443" {
		t.Errorf("no lastGood: dialAddr = %q, want the conf endpoint", got)
	}
	g.lastGood = netip.MustParseAddr("198.51.100.9")
	if got := g.dialAddr("203.0.113.7:443"); got != "198.51.100.9:443" {
		t.Errorf("lastGood: dialAddr = %q, want %q", got, "198.51.100.9:443")
	}
}

// TestGapDialPoolRewritesHostsToLastKnownGood pins the pool branch of the
// last-known-good rewrite: under a blackholed DNS (the resolver stub fails
// after the first resolution), an attempt that dials a Ports pool with a
// hostname must rewrite every member's host to the resolved IP and keep its
// port.
//
// Production mutation this test catches: drop the rewrite in the pool branch
// (or take the pool from dialAddr) and attempt 2+ re-resolves the hostname
// into the blackhole — the rewritten members assertion fails.
func TestGapDialPoolRewritesHostsToLastKnownGood(t *testing.T) {
	g, _ := newTestGap(t)
	calls := 0
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		calls++
		if calls == 1 {
			return []net.IPAddr{{IP: net.ParseIP("203.0.113.9")}}, nil
		}
		return nil, errors.New("dns blackholed")
	}
	ctx := context.Background()
	// First resolution — a successful install-time lookup — then the gap
	// swallows the resolver for every later query.
	addrs, err := g.endpointAddrs(ctx, "vpn.example.com:443")
	if err != nil {
		t.Fatalf("endpointAddrs: %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "203.0.113.9" {
		t.Fatalf("first resolution = %v, want 203.0.113.9", addrs)
	}
	g.lastGood = addrs[0]
	if calls != 1 {
		t.Fatalf("lookup calls = %d, want exactly 1 (no re-resolution at attempt 2)", calls)
	}

	pool, err := tunnel.ParsePortPool("vpn.example.com", "443,8443")
	if err != nil {
		t.Fatal(err)
	}
	rw := g.dialPoolAddr(pool)
	want := []string{"203.0.113.9:443", "203.0.113.9:8443"}
	if len(rw) != len(want) {
		t.Fatalf("dialPoolAddr = %v, want %v", rw, want)
	}
	for i := range want {
		if rw[i] != want[i] {
			t.Errorf("member %d = %q, want %q", i, rw[i], want[i])
		}
	}
	// The guard's next resolution call must stay zero: the attempt must not
	// ask the resolver the gap itself blackholed.
	if calls != 1 {
		t.Errorf("lookup calls after rewrite = %d, want 1 (attempt 2+ must not re-resolve)", calls)
	}

	// A nil guard and a guard with no lastGood leave the pool untouched.
	if got := (*gapGuard)(nil).dialPoolAddr(pool); !equalStrings(got, pool) {
		t.Errorf("nil gap: dialPoolAddr = %v, want the pool untouched %v", got, pool)
	}
	g2, _ := newTestGap(t)
	if got := g2.dialPoolAddr(pool); !equalStrings(got, pool) {
		t.Errorf("no lastGood: dialPoolAddr = %v, want the pool untouched %v", got, pool)
	}
}

// TestGapDialCompanionLine pins the added line naming the address the dial
// attempt actually carries. The pinned `dialing` line is untouched; this is
// an addition only.
//
// Production mutation this test catches: delete the companion emission (or
// the dialCompanion helper) and the line never appears or carries a stale
// endpoint — the assertion below fails.
func TestGapDialCompanionLine(t *testing.T) {
	g, _ := newTestGap(t)
	if line := g.dialCompanion("vpn.example.com:443", nil); line != "" {
		t.Errorf("no lastGood: companion = %q, want none", line)
	}
	g.lastGood = netip.MustParseAddr("198.51.100.9")
	if line := g.dialCompanion("vpn.example.com:443", nil); line != "up: gap coverage: dialing last-known-good 198.51.100.9:443 for endpoint vpn.example.com:443" {
		t.Errorf("companion = %q, want the last-known-good line", line)
	}

	pool, err := tunnel.ParsePortPool("vpn.example.com", "443,8443")
	if err != nil {
		t.Fatal(err)
	}
	line := g.dialCompanion("", pool)
	if line == "" {
		t.Fatalf("pool companion line missing")
	}
	for _, want := range []string{"198.51.100.9:443", "198.51.100.9:8443", "vpn.example.com:443", "vpn.example.com:8443"} {
		if !strings.Contains(line, want) {
			t.Errorf("pool companion %q missing %q", line, want)
		}
	}
}

// TestDefaultEgressPolicyTableRetainsPolicyVia pins the parse-level
// contract the install relies on — the same one the rooted gate
// asserts against the kernel: a policy-table selection keeps its next hop
// in policyVia (the owning table can carry it) while via stays empty
// (the main table cannot carry it). The warning for the drop is emitted by
// the install path's refuse/failure branch (see
// up_policy_table_pin_test.go), not by the resolver.
//
// Production mutation this test catches: drop the policyVia retention in
// parseEgressRoute — the owning-table pin installs without its gateway.
func TestDefaultEgressPolicyTableRetainsPolicyVia(t *testing.T) {
	dir := t.TempDir()
	shimPath := filepath.Join(dir, "ip")
	shim := `echo "$*" >> "` + dir + `/log"
case "$*" in
  *"route get 203.0.113.7"*) echo "203.0.113.7 via 192.0.2.1 dev eth0 table 100 metric 1024" ;;
  *) echo "127.0.0.1 dev eth-test scope link" ;;
esac
`
	if err := os.WriteFile(shimPath, []byte("#!/bin/sh\n"+shim), 0o700); err != nil {
		t.Fatal(err)
	}
	path := dir + string(os.PathListSeparator) + os.Getenv("PATH")
	savedPath := os.Getenv("PATH")
	t.Setenv("PATH", path)
	defer func() { _ = os.Setenv("PATH", savedPath) }()

	r, err := defaultEgress(context.Background(), "203.0.113.7")
	if err != nil {
		t.Fatalf("defaultEgress: %v", err)
	}
	if r.Via != "" {
		t.Errorf("via = %q, want dropped (policy table cannot be copied into main)", r.Via)
	}
	if r.PolicyVia != "192.0.2.1" {
		t.Errorf("policyVia = %q, want 192.0.2.1 (the owning table can carry it)", r.PolicyVia)
	}
	if r.Table != "100" {
		t.Errorf("table = %q, want 100", r.Table)
	}
}

// TestEnsureSessionNeverResolves pins the ruling that a live session asks no
// resolver: the address it pins is the one its authenticated socket carried, so
// a blackholed DNS name (the deny set can swallow the resolver too) can neither
// degrade nor delay the widen. The only address a session cannot pin is one that
// is not an address at all — a unix-domain transport — and that is named on one
// line while the deny coverage still installs.
//
// Production mutation this test catches: restore the resolver call in
// ensureSession — the failing lookup below logs the old degradation warning and
// the "no warnings" assertion fails.
func TestEnsureSessionNeverResolves(t *testing.T) {
	g, rec := newTestGap(t)
	var buf strings.Builder
	g.warn = func(format string, args ...any) {
		_, _ = fmt.Fprintf(&buf, format, args...)
	}
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return nil, errors.New("a live session must not consult the resolver")
	}
	ctx := context.Background()
	if err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, "203.0.113.7"); err != nil {
		t.Fatalf("ensureSession: %v", err)
	}
	want := []string{
		"ip -o route get 203.0.113.7",
		"ip route replace 203.0.113.7/32 dev eth-test metric 9100",
		"ip route replace blackhole 0.0.0.0/1 metric 9100",
		"ip route replace blackhole 128.0.0.0/1 metric 9100",
	}
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
		t.Errorf("session pin from the socket address alone:\n got %q\nwant %q", got, want)
	}
	if got := buf.String(); got != "" {
		t.Errorf("warnings = %q, want none: nothing resolves mid-session", got)
	}

	// A session whose transport carries no host address installs the coverage
	// and pins nothing, and names why on one line.
	g2, rec2 := newTestGap(t)
	var buf2 strings.Builder
	g2.warn = func(format string, args ...any) {
		_, _ = fmt.Fprintf(&buf2, format, args...)
	}
	if err := g2.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, "not-an-address"); err != nil {
		t.Fatalf("ensureSession (no socket address): %v", err)
	}
	want2 := []string{
		"ip route replace blackhole 0.0.0.0/1 metric 9100",
		"ip route replace blackhole 128.0.0.0/1 metric 9100",
	}
	if got := cmdLines(rec2.Commands()); !equalLines(got, want2) {
		t.Errorf("coverage without a session pin:\n got %q\nwant %q", got, want2)
	}
	if got := buf2.String(); !strings.Contains(got, "not-an-address") || !strings.Contains(got, "unparseable") {
		t.Errorf("warning = %q, want the unparseable socket address named", got)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// testEgressPolicyTable is the egress the pre-session probe reports for a
// policy-table selection: the device the kernel chose, the next hop it
// named (kept separately because the main table cannot carry it), and the
// table that served the selection.
func testEgressPolicyTable(dev, via, table string) EgressRoute {
	return EgressRoute{Dev: dev, Via: "", PolicyVia: via, Table: table}
}

// TestInstallPolicyTablePin pins the successful install: the route is
// applied, the installed line carries the table, prefix, next hop and
// device, the undo entry is pushed (LIFO), and the warning stays silent.
//
// Production mutation this test catches: drop the main-table fall-through
// (the caller always falls back to the warn+on-link path) — the installed
// line assertion fails.
func TestInstallPolicyTablePin(t *testing.T) {
	for _, tc := range []struct{ name, host, bits string }{
		{name: "v4", host: "203.0.113.7", bits: "/32"},
		{name: "v6", host: "2001:db8::7", bits: "/128"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			egress := testEgressPolicyTable("ep0", "192.0.2.1", "100")
			var buf strings.Builder
			rec := NewRecorderRunner(&buf)
			undo := NewUndoStack(rec)
			errOut := &strings.Builder{}
			savedOut := policyTableWarnOut
			savedWarned := policyTableWarned
			policyTableWarnOut = &buf
			policyTableWarned = map[string]bool{}
			t.Cleanup(func() {
				policyTableWarnOut = savedOut
				policyTableWarned = savedWarned
			})

			ok := installPolicyTablePin(rec, undo, tc.host, egress, errOut)
			if !ok {
				t.Fatalf("installPolicyTablePin returned false")
			}

			wantPrefix := tc.host + tc.bits
			if !recHasApply(rec, "route", "replace", wantPrefix, "via", "192.0.2.1", "dev", "ep0", "table", "100") {
				t.Errorf("applied commands = %v, want a replace of %s via 192.0.2.1 dev ep0 table 100", rec.Commands(), wantPrefix)
			}
			if undo.Len() != 1 {
				t.Errorf("undo entries = %d, want 1 (the delete)", undo.Len())
			}
			got := errOut.String()
			for _, want := range []string{"table 100", wantPrefix, "via 192.0.2.1", "dev ep0"} {
				if !strings.Contains(got, want) {
					t.Errorf("installed line %q missing %q", got, want)
				}
			}
			if strings.Contains(buf.String(), "gateway not copyable") {
				t.Errorf("installed install emitted the fallback warning: %q", buf.String())
			}
		})
	}
}

// TestInstallPolicyTablePinFailureWarns pins the refuse/failure case: when
// the owning-table install fails, the pin is not pushed, the warning fires
// (one per host+table), and the caller can still take the on-link fallback.
//
// Production mutation this test catches: drop the failure branch (return
// true on apply failure) — the warning assertion fails.
func TestInstallPolicyTablePinFailureWarns(t *testing.T) {
	egress := testEgressPolicyTable("ep0", "192.0.2.1", "100")
	savedOut := policyTableWarnOut
	savedWarned := policyTableWarned
	policyTableWarnOut = &strings.Builder{}
	policyTableWarned = map[string]bool{}
	t.Cleanup(func() {
		policyTableWarnOut = savedOut
		policyTableWarned = savedWarned
	})

	var buf strings.Builder
	rec := NewRecorderRunner(&buf)
	rec.QueueErr(0, errors.New("table 100 not found"))
	undo := NewUndoStack(rec)
	errOut := &strings.Builder{}

	if ok := installPolicyTablePin(rec, undo, "203.0.113.7", egress, errOut); ok {
		t.Fatalf("installPolicyTablePin returned true on a failed apply")
	}
	if undo.Len() != 0 {
		t.Errorf("undo entries = %d, want 0 (install failed)", undo.Len())
	}
	if errOut.String() != "" {
		t.Errorf("installed line emitted on a failed install: %q", errOut.String())
	}
	got := policyTableWarnOut.(*strings.Builder).String()
	for _, want := range []string{"table 100", "203.0.113.7/32", "on-link", "ep0"} {
		if !strings.Contains(got, want) {
			t.Errorf("warning %q missing %q", got, want)
		}
	}

	// A second failure for the same (host, table) deduplicates the warning.
	rec2 := NewRecorderRunner(&buf)
	rec2.QueueErr(0, errors.New("table 100 not found"))
	undo2 := NewUndoStack(rec2)
	if ok := installPolicyTablePin(rec2, undo2, "203.0.113.7", egress, errOut); ok {
		t.Fatalf("installPolicyTablePin (second) returned true on a failed apply")
	}
	if got := policyTableWarnOut.(*strings.Builder).String(); strings.Count(got, "endpoint route served") != 1 {
		t.Errorf("second failure warned again (%d lines), want deduplicated", strings.Count(got, "endpoint route served"))
	}
}

// TestEgressPolicyTableRetainsPolicyVia pins the parse-level contract the
// install relies on: a policy-table selection keeps its next hop in
// policyVia (the owning table can carry it), drops it from via (the main
// table cannot), and keeps the table.
//
// Production mutation this test catches: drop the policyVia retention in
// parseEgressRoute — every install becomes un-installable and the rooted
// gate goes red.
func TestEgressPolicyTableRetainsPolicyVia(t *testing.T) {
	r, err := parseEgressRoute("203.0.113.7 via 192.0.2.1 dev ep0 table 100 metric 1024")
	if err != nil {
		t.Fatal(err)
	}
	if r.Via != "" {
		t.Errorf("via = %q, want dropped (main table cannot carry the gateway)", r.Via)
	}
	if r.PolicyVia != "192.0.2.1" {
		t.Errorf("policyVia = %q, want 192.0.2.1", r.PolicyVia)
	}
	if r.Table != "100" {
		t.Errorf("table = %q, want 100", r.Table)
	}
}

// TestEgressMainTableKeepsVia pins the non-policy-table shape is unchanged.
func TestEgressMainTableKeepsVia(t *testing.T) {
	r, err := parseEgressRoute("203.0.113.7 via 192.0.2.1 dev ep0")
	if err != nil {
		t.Fatal(err)
	}
	if r.Via != "192.0.2.1" || r.Table != "" || r.PolicyVia != "" {
		t.Errorf("main Table: got via=%q table=%q policyVia=%q, want via=192.0.2.1 table='' policyVia=''", r.Via, r.Table, r.PolicyVia)
	}
}

// recHasApply reports whether the recorder applied argv matching the wanted
// token sequence (a contiguous slice of some argv).
func recHasApply(r *RecorderRunner, tokens ...string) bool {
	for _, argv := range r.Commands() {
		joined := make([]string, 0, len(argv))
		joined = append(joined, argv...)
		for i := 0; i+len(tokens) <= len(joined); i++ {
			match := true
			for j, tok := range tokens {
				if joined[i+j] != tok {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
	}
	return false
}

// countApplyContaining counts the recorded commands carrying the wanted token
// sequence (a contiguous slice of the command's argv).
func countApplyContaining(r *RecorderRunner, tokens ...string) int {
	n := 0
	for _, argv := range r.Commands() {
		for i := 0; i+len(tokens) <= len(argv); i++ {
			match := true
			for j, tok := range tokens {
				if argv[i+j] != tok {
					match = false
					break
				}
			}
			if match {
				n++
				break
			}
		}
	}
	return n
}

const rootPolicyTableNetnsEnv = "BURROW_TEST_ROOT_POLICY_TABLE"

func TestRootPolicyTablePinInstalledInOwningTable(t *testing.T) {
	if os.Getenv(rootPolicyTableNetnsEnv) == "1" {
		runRootPolicyTableScenario(t)
		return
	}
	if os.Geteuid() != 0 {
		skipOrFatalOnRootAxis(t, "policy-table pin test needs root to unshare a network namespace (it must run under sudo)")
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
	cmd.Env = append(os.Environ(), rootPolicyTableNetnsEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("netns child failed: %v\n%s", err, out)
	}
	t.Logf("netns child passed:\n%s", out)
}

// runRootPolicyTableScenario is the netns content: a veth pair with a
// default route, a policy rule so the endpoint resolves through table 100,
// then the production install → kernel-truth asserts → LIFO undo asserts.
func runRootPolicyTableScenario(t *testing.T) {
	const (
		gwDev    = "gw0"
		epDev    = "ep0"
		gwAddr   = "10.99.0.1/30"
		epAddr   = "10.99.0.2/30"
		endpoint = "192.0.2.30"
		table    = "100"
	)
	mustNetCmd(t, "link", "set", "lo", "up")
	mustNetCmd(t, "link", "add", gwDev, "type", "veth", "peer", "name", epDev)
	mustNetCmd(t, "addr", "add", gwAddr, "dev", gwDev)
	mustNetCmd(t, "link", "set", gwDev, "up")
	mustNetCmd(t, "addr", "add", epAddr, "dev", epDev)
	mustNetCmd(t, "link", "set", epDev, "up")
	mustNetCmd(t, "route", "add", "default", "via", "10.99.0.1", "dev", epDev)
	// The operator-side policy configuration: the endpoint resolves through
	// table 100 (its own /32 via the gateway), not the main-table default.
	// The guard's own main-table pin cannot carry that gateway — the same
	// shape the next-hop-drop defect is about.
	mustNetCmd(t, "route", "replace", endpoint+"/32", "via", "10.99.0.1", "dev", epDev, "table", table)
	mustNetCmd(t, "rule", "add", "to", endpoint, "lookup", table, "priority", "100")
	t.Cleanup(func() {
		_ = exec.Command("ip", "rule", "del", "to", endpoint, "lookup", table).Run()
		_ = exec.Command("ip", "link", "del", gwDev).Run()
	})

	// The production resolver must report the policy-table selection.
	ctx := context.Background()
	egress, err := defaultEgress(ctx, endpoint)
	if err != nil {
		t.Fatalf("defaultEgress: %v", err)
	}
	if egress.Table != table {
		t.Fatalf("egress table = %q, want %q (the policy table must be active)", egress.Table, table)
	}
	if egress.PolicyVia != "10.99.0.1" {
		t.Fatalf("egress policyVia = %q, want 10.99.0.1", egress.PolicyVia)
	}
	if egress.Via != "" {
		t.Fatalf("egress via = %q, want dropped (main table cannot carry the gateway)", egress.Via)
	}

	// The owning table already carries the operator's route before the
	// install — the pin is replaced with the same (host, gateway, device).
	if out := showRouteTable(t, table); !strings.Contains(out, endpoint) {
		t.Fatalf("table %s must already route the endpoint before install:\n%s", table, out)
	}

	// Install through the production function.
	run := NewExecRunner(io.Discard)
	undo := NewUndoStack(run)
	var stderr strings.Builder
	if !installPolicyTablePin(run, undo, endpoint, egress, &stderr) {
		t.Fatalf("installPolicyTablePin returned false; stderr:\n%s", stderr.String())
	}
	if line := stderr.String(); !strings.Contains(line, "pinned") || !strings.Contains(line, endpoint) {
		t.Fatalf("installed line missing the pinned prefix:\n%s", line)
	}

	// The route exists in the owning table, with the pin shape: the /32,
	// the same next hop and device.
	if out := showRouteTable(t, table); !strings.Contains(out, endpoint) || !strings.Contains(out, "via 10.99.0.1") {
		t.Fatalf("table %s does not carry the pin:\n%s", table, out)
	}

	// Endpoint resolution goes through the owning table.
	if out, err := exec.Command("ip", "route", "get", endpoint).CombinedOutput(); err != nil {
		t.Fatalf("ip route get %s: %v\n%s", endpoint, err, out)
	} else {
		if !strings.Contains(string(out), "via 10.99.0.1") || !strings.Contains(string(out), "table 100") {
			t.Fatalf("resolution %s does not go through the owning table:\n%s", endpoint, out)
		}
	}

	// LIFO cleanup: the undo deletes the route, and resolution now falls
	// through the main-table default (the pin is gone).
	if failed, _ := undo.Undo(); failed > 0 {
		t.Fatalf("undo failed (%d):\n%s", failed, showRouteTable(t, table))
	}
	if out := showRouteTable(t, table); strings.Contains(out, endpoint) {
		t.Fatalf("table %s still carries the endpoint after the undo:\n%s", table, out)
	}
}

func showRouteTable(t *testing.T, table string) string {
	t.Helper()
	out, err := exec.Command("ip", "route", "show", "table", table).CombinedOutput()
	if err != nil {
		t.Fatalf("ip route show table %s: %v\n%s", table, err, out)
	}
	return string(out)
}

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

	g := newGapGuard(NewExecRunner(discardWriter{}), defaultEgress, false)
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

	g := newGapGuard(NewExecRunner(discardWriter{}), defaultEgress, false)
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
	g := newGapGuard(NewExecRunner(discardWriter{}), defaultEgress, false)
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
	g2 := newGapGuard(NewExecRunner(discardWriter{}), defaultEgress, false)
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

// TestInstallV6EndpointPolicyTablePinMatrix pins the (family × table) v6
// policy-table install: a non-main table gets the in-table pin with via, a
// failed in-table install warns (once), and the main-table / empty-table
// shapes emit nothing — the main-table v6 command list stays byte-identical
// to today's (the plan prints its commands from the same closure, so nothing
// here adds or reorders an output line).
//
// Production mutation this test catches: delete the v6 pin call
// (installV6EndpointPolicyTablePin) — the applied-command assertion fails.
func TestInstallV6EndpointPolicyTablePinMatrix(t *testing.T) {
	savedOut := policyTableWarnOut
	savedWarned := policyTableWarned
	policyTableWarnOut = &strings.Builder{}
	policyTableWarned = map[string]bool{}
	t.Cleanup(func() {
		policyTableWarnOut = savedOut
		policyTableWarned = savedWarned
	})

	t.Run("v6 + non-main table: in-table pin with via", func(t *testing.T) {
		policyTableWarned = map[string]bool{}
		var buf strings.Builder
		rec := NewRecorderRunner(&buf)
		undo := NewUndoStack(rec)
		errOut := &strings.Builder{}
		egress6 := EgressRoute{Dev: "ep0", Via: "", PolicyVia: "2001:db8::1", Table: "100"}
		installV6EndpointPolicyTablePin(rec, undo, "2001:db8::7", egress6, errOut)

		if !recHasApply(rec, "route", "replace", "2001:db8::7/128", "via", "2001:db8::1", "dev", "ep0", "table", "100") {
			t.Errorf("commands = %v, want in-table pin with via", cmdLines(rec.Commands()))
		}
		if !recHasApply(rec, "-6") {
			t.Errorf("commands = %v, want an ip -6 pin", cmdLines(rec.Commands()))
		}
		if undo.Len() != 1 {
			t.Errorf("undo entries = %d, want 1", undo.Len())
		}
		if errOut.String() == "" {
			t.Errorf("installed line missing")
		}
		if strings.Contains(policyTableWarnOut.(*strings.Builder).String(), "gateway not copyable") {
			t.Errorf("installed install emitted the fallback warning: %q", policyTableWarnOut.(*strings.Builder).String())
		}
	})

	t.Run("v6 + failed in-table install: warning fires once", func(t *testing.T) {
		policyTableWarned = map[string]bool{}
		policyTableWarnOut = &strings.Builder{}
		var buf strings.Builder
		rec := NewRecorderRunner(&buf)
		rec.QueueErr(0, errors.New("table 100 not found"))
		undo := NewUndoStack(rec)
		errOut := &strings.Builder{}
		egress6 := EgressRoute{Dev: "ep0", Via: "", PolicyVia: "2001:db8::1", Table: "100"}
		installV6EndpointPolicyTablePin(rec, undo, "2001:db8::7", egress6, errOut)

		got := policyTableWarnOut.(*strings.Builder).String()
		for _, want := range []string{"table 100", "2001:db8::7/128", "on-link", "ep0"} {
			if !strings.Contains(got, want) {
				t.Errorf("warning %q missing %q", got, want)
			}
		}
		if undo.Len() != 0 {
			t.Errorf("undo entries = %d, want 0", undo.Len())
		}
		// Second call dedupes the warning.
		installV6EndpointPolicyTablePin(rec, undo, "2001:db8::7", egress6, errOut)
		if strings.Count(policyTableWarnOut.(*strings.Builder).String(), "endpoint route served") != 1 {
			t.Errorf("warning not deduplicated: %q", policyTableWarnOut.(*strings.Builder).String())
		}
	})

	t.Run("v6 + main table: no-op, no warning", func(t *testing.T) {
		policyTableWarned = map[string]bool{}
		policyTableWarnOut = &strings.Builder{}
		var buf strings.Builder
		rec := NewRecorderRunner(&buf)
		undo := NewUndoStack(rec)
		errOut := &strings.Builder{}
		egress6 := EgressRoute{Dev: "ep0", Via: "2001:db8::1", PolicyVia: "", Table: "main"}
		installV6EndpointPolicyTablePin(rec, undo, "2001:db8::7", egress6, errOut)

		if got := rec.Commands(); len(got) != 0 {
			t.Errorf("main-table v6 install emitted %v, want nothing", cmdLines(got))
		}
		if undo.Len() != 0 {
			t.Errorf("undo entries = %d, want 0", undo.Len())
		}
		if errOut.String() != "" {
			t.Errorf("installed line on a main-table selection: %q", errOut.String())
		}
		if strings.Contains(policyTableWarnOut.(*strings.Builder).String(), "endpoint route served") {
			t.Errorf("main-table v6 emitted a warning: %q", policyTableWarnOut.(*strings.Builder).String())
		}
	})

	t.Run("v6 + empty table: no-op, no warning", func(t *testing.T) {
		policyTableWarned = map[string]bool{}
		policyTableWarnOut = &strings.Builder{}
		var buf strings.Builder
		rec := NewRecorderRunner(&buf)
		undo := NewUndoStack(rec)
		errOut := &strings.Builder{}
		egress6 := EgressRoute{Dev: "ep0", Via: "2001:db8::1"}
		installV6EndpointPolicyTablePin(rec, undo, "2001:db8::7", egress6, errOut)

		if got := rec.Commands(); len(got) != 0 {
			t.Errorf("empty-table v6 install emitted %v, want nothing", cmdLines(got))
		}
		if strings.Contains(policyTableWarnOut.(*strings.Builder).String(), "endpoint route served") {
			t.Errorf("empty-table v6 emitted a warning: %q", policyTableWarnOut.(*strings.Builder).String())
		}
	})

	t.Run("v6 + non-main table, unsatisfiable selection (no policyVia): warning fires", func(t *testing.T) {
		policyTableWarned = map[string]bool{}
		policyTableWarnOut = &strings.Builder{}
		var buf strings.Builder
		rec := NewRecorderRunner(&buf)
		undo := NewUndoStack(rec)
		errOut := &strings.Builder{}
		egress6 := EgressRoute{Dev: "ep0", Table: "100"}
		installV6EndpointPolicyTablePin(rec, undo, "2001:db8::7", egress6, errOut)

		if got := rec.Commands(); len(got) != 0 {
			t.Errorf("unsatisfiable v6 selection emitted %v, want nothing", cmdLines(got))
		}
		if !strings.Contains(policyTableWarnOut.(*strings.Builder).String(), "gateway not copyable") {
			t.Errorf("warning missing: %q", policyTableWarnOut.(*strings.Builder).String())
		}
	})
}

// TestRequireConfPolicyRegisteredMatrix pins the conf-path fail-closed policy
// gate (the 2026-12 review ruling's fail-closed policy call): an explicit
// otp/plain policy refuses unless the
// conf carries Experimental = true, naming the file, the offending value, and
// the fix. The flag path is untouched (pinned in cmd/burrow/main_test.go).
func TestRequireConfPolicyRegisteredMatrix(t *testing.T) {
	cases := []struct {
		name         string
		policy       string
		explicit     bool
		experimental bool
		wantErr      bool
	}{
		{"default policy (not explicit) allows", "", false, false, false},
		{"aesgcm explicit allows", "aesgcm", true, false, false},
		{"aesgcm explicit with experimental allows", "aesgcm", true, true, false},
		{"plain not explicit allows", "plain", false, false, false},
		{"plain explicit, no experimental refuses", "plain", true, false, true},
		{"plain explicit with experimental allows", "plain", true, true, false},
		{"otp explicit, no experimental refuses", "otp", true, false, true},
		{"otp explicit with experimental allows", "otp", true, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := requireConfPolicyRegistered("/tmp/x.conf", tc.policy, tc.explicit, tc.experimental)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected refusal, got nil")
				}
				want := fmt.Sprintf("burrow: up: policy %q requires experimental = true; set experimental=true in /tmp/x.conf to run policy=%s", tc.policy, tc.policy)
				if err.Error() != want {
					t.Errorf("refusal = %q, want %q", err.Error(), want)
				}
			} else if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// TestUpClientConfPolicyGate pins the gate at the up path: UpClient refuses
// an explicit otp/plain conf without Experimental = true before any device or
// dial work, with the verbatim refusal text.
func TestUpClientConfPolicyGate(t *testing.T) {
	for _, policy := range []string{"otp", "plain"} {
		t.Run(policy, func(t *testing.T) {
			cc := &conf.Client{
				Path:     "/tmp/x.conf",
				Shared:   &conf.Tunnel{Policy: policy},
				Auth:     &conf.Auth{},
				Endpoint: &conf.Endpoint{},
				Life:     &conf.Lifecycle{},
				Tun:      &conf.Tun{Queue: 256},
			}
			cc.ExplicitPolicy = true
			err := UpClient(context.Background(), cc, io.Discard, io.Discard,
				NewDryRunRunner(io.Discard), nil, nil, true)
			if err == nil {
				t.Fatal("expected refusal")
			}
			want := fmt.Sprintf("burrow: up: policy %q requires experimental = true; set experimental=true in /tmp/x.conf to run policy=%s", policy, policy)
			if err.Error() != want {
				t.Errorf("refusal = %q, want %q", err.Error(), want)
			}
		})
	}
}

// TestUpServerConfPolicyGate pins the server side of the same gate.
func TestUpServerConfPolicyGate(t *testing.T) {
	for _, policy := range []string{"otp", "plain"} {
		t.Run(policy, func(t *testing.T) {
			sc := &conf.Server{
				Path:     "/tmp/x.conf",
				Shared:   &conf.Tunnel{Policy: policy},
				Auth:     &conf.Auth{},
				Endpoint: &conf.Endpoint{Addr: "127.0.0.1:5000"},
				Life:     &conf.Lifecycle{},
				Tun:      &conf.Tun{Queue: 256},
				Daemon:   &conf.Daemon{},
			}
			sc.ExplicitPolicy = true
			err := UpServer(context.Background(), strings.NewReader(""), sc, io.Discard, io.Discard,
				NewDryRunRunner(io.Discard), nil, true)
			if err == nil {
				t.Fatal("expected refusal")
			}
			want := fmt.Sprintf("burrow: up: policy %q requires experimental = true; set experimental=true in /tmp/x.conf to run policy=%s", policy, policy)
			if err.Error() != want {
				t.Errorf("refusal = %q, want %q", err.Error(), want)
			}
		})
	}
}

// writeDownTestClientConf writes a minimal client conf for the down-phase
// unit pins: [Interface] with the route set and [Server] with the endpoint.
// The identity file is a real temp file so the conf loads clean.
func writeDownTestClientConf(t *testing.T, dir, endpoint, allowedIPs string) string {
	t.Helper()
	idPath := filepath.Join(dir, "id.key")
	if err := os.WriteFile(idPath, []byte("test identity\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	skPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(skPath, []byte("test server key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "down-test.conf")
	var b strings.Builder
	b.WriteString("[Interface]\nTun = cli0\n")
	if allowedIPs != "" {
		b.WriteString("AllowedIPs = " + allowedIPs + "\n")
	}
	b.WriteString("[Server]\n")
	b.WriteString("Endpoint = " + endpoint + "\n")
	b.WriteString("ClientID = alice\n")
	b.WriteString("IdentityFile = " + idPath + "\n")
	b.WriteString("ServerKey = " + skPath + "\n")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// stubDownSeams replaces the resolver and the kernel-read seams for the
// duration of the test and restores both afterwards. The show stub answers
// the main-table read with `mainTable` and the exact-prefix read with
// `exactOut`.
func stubDownSeams(t *testing.T, resolve func(context.Context, string) ([]net.IPAddr, error), mainTable, exactOut string) {
	t.Helper()
	savedLookup, savedShow := downEndpointLookup, defaultRouteShow
	t.Cleanup(func() {
		downEndpointLookup = savedLookup
		defaultRouteShow = savedShow
	})
	downEndpointLookup = resolve
	defaultRouteShow = func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main") {
			return mainTable, nil
		}
		if strings.Contains(joined, "show exact") {
			return exactOut, nil
		}
		return "", nil
	}
}

// TestDownEndpointPinsHostnameSplitDefault pins the M3 fix at the unit level:
// a hostname endpoint behind the split default (0.0.0.0/1 + 128.0.0.0/1 —
// never the literal 0.0.0.0/0) must have its endpoint /32 deleted, because
// `up` pinned the address the resolver answered and the split halves carry
// every address. The predicate is evaluated per RESOLVED address, never on
// the bare hostname: a literal-only check let `up` install and `down` leave
// the pin behind. The blackhole phase is conf-derived and separate — no DNS,
// no kernel read — and teardown applies it first (the blackholes can block
// the post-kill resolution).
//
// Mutation: compute the predicate on the hostname instead of the resolved
// address and this test goes red (no endpoint deletes emitted).
func TestDownEndpointPinsHostnameSplitDefault(t *testing.T) {
	dir := t.TempDir()
	confPath := writeDownTestClientConf(t, dir, "vpn.example.test:51820", "0.0.0.0/1, 128.0.0.0/1")

	stubDownSeams(t,
		func(_ context.Context, host string) ([]net.IPAddr, error) {
			if host != "vpn.example.test" {
				t.Errorf("resolved host = %q, want vpn.example.test (port stripped)", host)
			}
			return []net.IPAddr{{IP: net.IPv4(203, 0, 113, 7)}}, nil
		},
		"", // clean main table: no markers, only the fresh resolution
		"", // exact read empty: no line at the pin's prefix → the bare delete goes
	)

	bhCmds, bhNote := DownBlackholeRoutes(confPath)
	if bhNote != "" {
		t.Errorf("blackhole note = %q, want empty", bhNote)
	}
	wantBH := []string{
		"ip route del blackhole 0.0.0.0/1 metric 9100",
		"ip route del blackhole 128.0.0.0/1 metric 9100",
	}
	if got := cmdLines(bhCmds); !equalLines(got, wantBH) {
		t.Errorf("blackhole deletes:\n got %q\nwant %q", got, wantBH)
	}

	cmds, note := DownEndpointPins(confPath)
	if note != "" {
		t.Errorf("endpoint note = %q, want empty", note)
	}
	want := []string{
		"ip route del 203.0.113.7/32",
		"ip route del 203.0.113.7/32 metric 9100",
	}
	if got := cmdLines(cmds); !equalLines(got, want) {
		t.Errorf("endpoint deletes:\n got %q\nwant %q", got, want)
	}
}

// TestDownEndpointPinsResolveFailureFallsBackToOwnedMarkers pins the
// resolution-failure fallback: the note names the failure verbatim and the
// owned-route markers still get deleted — never a silent skip. The marker
// line is the kernel's bare host-route rendering at the gap metric; the
// marker-driven delete is the metric-9100 form only (the marker is the
// ownership proof, no bare wildcard at it).
func TestDownEndpointPinsResolveFailureFallsBackToOwnedMarkers(t *testing.T) {
	dir := t.TempDir()
	confPath := writeDownTestClientConf(t, dir, "vpn.example.test:51820", "0.0.0.0/1, 128.0.0.0/1")

	lookupErr := errors.New("dial tcp: lookup vpn.example.test: i/o timeout")
	stubDownSeams(t,
		func(_ context.Context, host string) ([]net.IPAddr, error) {
			return nil, lookupErr
		},
		"203.0.113.7 dev lo scope link metric 9100\n", // the stale installed exception
		"",
	)

	cmds, note := DownEndpointPins(confPath)
	want := fmt.Sprintf("endpoint %q unresolved: %v; endpoint pins not re-derived, owned-route markers deleted instead", "vpn.example.test", lookupErr)
	if note != want {
		t.Errorf("note = %q,\nwant %q", note, want)
	}
	wantCmds := []string{"ip route del 203.0.113.7/32 metric 9100"}
	if got := cmdLines(cmds); !equalLines(got, wantCmds) {
		t.Errorf("marker deletes:\n got %q\nwant %q", got, wantCmds)
	}
}

// TestDownEndpointPinsDNSRotationDeletesStaleMarker pins the post-kill DNS
// rotation: the resolver answers the NEW address while the kernel's main
// table still carries the metric-9100 exception at the address the name used
// to resolve to. The fresh resolution deletes the new address's pin under
// the predicate; the stale marker is deleted by the marker itself (the
// metric-9100 form only — a bare wildcard at it could reach a foreign
// route). The endpoint /32 is never stranded.
//
// Mutation: drop the owned-route marker fallback and this test goes red (the
// stale exception survives).
func TestDownEndpointPinsDNSRotationDeletesStaleMarker(t *testing.T) {
	dir := t.TempDir()
	confPath := writeDownTestClientConf(t, dir, "vpn.example.test:51820", "0.0.0.0/1, 128.0.0.0/1")

	stubDownSeams(t,
		func(_ context.Context, host string) ([]net.IPAddr, error) {
			// The rotation: the name now answers a different address.
			return []net.IPAddr{{IP: net.IPv4(203, 0, 113, 9)}}, nil
		},
		"203.0.113.7 dev lo scope link metric 9100\n", // the stale installed exception
		"", // the new address has no line → the bare delete goes
	)

	cmds, note := DownEndpointPins(confPath)
	if note != "" {
		t.Errorf("note = %q, want empty", note)
	}
	want := []string{
		"ip route del 203.0.113.9/32",
		"ip route del 203.0.113.9/32 metric 9100",
		"ip route del 203.0.113.7/32 metric 9100",
	}
	if got := cmdLines(cmds); !equalLines(got, want) {
		t.Errorf("rotation deletes:\n got %q\nwant %q", got, want)
	}
}

// TestDownEndpointPinsBareDelOwnershipGate pins the ownership rule on the
// standalone down: the bare pin delete carries no type, device, or next hop,
// so it reaches whatever line sits at the lowest metric — a foreign operator
// route at another metric must survive, while Burrow's own metric-0 pin (or
// the absent class) gets the delete. The metric-9100 exception delete needs
// no gate: the marker is Burrow's exclusive ownership proof.
func TestDownEndpointPinsBareDelOwnershipGate(t *testing.T) {
	t.Run("foreign metric: bare delete withheld, exception delete still goes", func(t *testing.T) {
		dir := t.TempDir()
		confPath := writeDownTestClientConf(t, dir, "203.0.113.7:51820", "0.0.0.0/1, 128.0.0.0/1")
		stubDownSeams(t,
			func(_ context.Context, host string) ([]net.IPAddr, error) {
				t.Errorf("a literal endpoint must not resolve (host = %q)", host)
				return nil, errors.New("must not be called")
			},
			"",
			"203.0.113.7 dev eth0 metric 50\n", // the foreign operator route
		)
		cmds, note := DownEndpointPins(confPath)
		if note != "" {
			t.Errorf("note = %q, want empty", note)
		}
		want := []string{"ip route del 203.0.113.7/32 metric 9100"}
		if got := cmdLines(cmds); !equalLines(got, want) {
			t.Errorf("foreign-metric deletes:\n got %q\nwant %q", got, want)
		}
	})

	t.Run("metric 0: Burrow's own pin, bare delete goes", func(t *testing.T) {
		dir := t.TempDir()
		confPath := writeDownTestClientConf(t, dir, "203.0.113.7:51820", "0.0.0.0/1, 128.0.0.0/1")
		stubDownSeams(t,
			func(_ context.Context, host string) ([]net.IPAddr, error) {
				return nil, errors.New("must not be called")
			},
			"",
			"203.0.113.7 dev lo scope link\n", // metric 0: the kernel omits the field
		)
		cmds, _ := DownEndpointPins(confPath)
		want := []string{
			"ip route del 203.0.113.7/32",
			"ip route del 203.0.113.7/32 metric 9100",
		}
		if got := cmdLines(cmds); !equalLines(got, want) {
			t.Errorf("metric-0 deletes:\n got %q\nwant %q", got, want)
		}
	})
}
