package iface

// gap_family_test.go — address-family rules of the retained-coverage guard
// (split from cmd/burrow/up_family_test.go, whose daemon-spawning
// TestUpFamilyMatrix stays in package main). Each case pins the command
// family and ordering against the recorder.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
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
	g := NewGapGuard(rec, resolve, false)
	g.show = func(_ context.Context, argv []string) (string, error) {
		// The main-table default is a canned physical route: no real kernel.
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main default") {
			return "default dev eth-test metric 100\n", nil
		}
		// An exact-prefix show reads as held iff the recorder applied a
		// metric-9100 exception for that prefix.
		prefix := ""
		for i, f := range argv {
			if f == "exact" && i+1 < len(argv) {
				prefix = argv[i+1]
			}
		}
		if prefix == "" {
			return "", nil
		}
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
			dev := "eth-test"
			for i, tok := range c {
				if tok == "dev" && i+1 < len(c) {
					dev = c[i+1]
				}
			}
			return fmt.Sprintf("%s dev %s metric 9100\n", prefix, dev), nil
		}
		return "", nil
	}
	return g, rec
}

func TestGapCoveragePinsEachResolvedFamilyLeg(t *testing.T) {
	// A dual-stack endpoint name is one dial but two addresses, and the deny
	// set covers each leg only in its own family: the IPv4 deny swallows the
	// v4 leg (pinned at install, `ip route`), and the IPv6 deny — which the
	// delivered session brings — swallows the v6 leg (pinned when it arrives,
	// `ip -6 route`). Each leg's exception carries its own family's probe.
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
	if err := g.ensureSession(ctx, nil, []netip.Prefix{netip.MustParsePrefix("::/0")}, "203.0.113.7", "srv.example:12345"); err != nil {
		t.Fatalf("ensureSession: %v", err)
	}
	want2 := []string{
		// The v6 leg, now that IPv6 coverage exists, pinned in its own
		// family; the already-pinned v4 leg adds nothing.
		"ip -6 -o route get 2001:db8::7",
		"ip -6 route replace 2001:db8::7/128 dev eth-test metric 9100",
		"ip -6 route replace blackhole ::/1 metric 9100",
		"ip -6 route replace blackhole 8000::/1 metric 9100",
	}
	if got := cmdLines(rec.Commands())[len(want):]; !equalLines(got, want2) {
		t.Errorf("session widening over a dual-stack name:\n got %q\nwant %q", got, want2)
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
	if err := g.ensureSession(ctx, nil, nil, "::ffff:203.0.113.7", ""); err != nil {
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
	err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, "203.0.113.7", "203.0.113.7")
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
	if err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, "203.0.113.7", "203.0.113.7"); err != nil {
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
