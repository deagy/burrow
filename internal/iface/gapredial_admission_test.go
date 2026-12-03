package iface

// gapredial_admission_test.go — gap-redial engine-unit coverage (split from
// the daemon-spawning cluster in cmd/burrow): the gap dials the last-known-good
// resolved address instead of re-resolving through the deny it installed, and
// the pre-redial exception re-pin re-derives itself from kernel truth.

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
)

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
	g := NewGapGuard(rec, resolve, false)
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
		if strings.Contains(joined, "show table main default") {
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
	g := NewGapGuard(rec, resolve, false)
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
	g := NewGapGuard(rec, resolve, false)
	g.show = func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main default") {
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
	g := NewGapGuard(rec, resolve, false)
	if got := g.dialAddr("203.0.113.7:443"); got != "203.0.113.7:443" {
		t.Errorf("no lastGood: dialAddr = %q, want the conf endpoint", got)
	}
	g.lastGood = netip.MustParseAddr("198.51.100.9")
	if got := g.dialAddr("203.0.113.7:443"); got != "198.51.100.9:443" {
		t.Errorf("lastGood: dialAddr = %q, want %q", got, "198.51.100.9:443")
	}
}

// TestParseMainDefaultTable pins the main-table default parser against the
// lines the ip binary prints — including a via and a missing-dev case.
func TestParseMainDefaultTable(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    EgressRoute
		wantErr bool
	}{
		{
			name:  "dev only",
			input: "default dev eth-test metric 100\n",
			want:  EgressRoute{Dev: "eth-test"},
		},
		{
			name:  "dev with via",
			input: "default via 192.0.2.1 dev eth-test metric 100\n",
			want:  EgressRoute{Dev: "eth-test", Via: "192.0.2.1"},
		},
		{
			name:  "ipv6",
			input: "default via fe80::1 dev eth-test metric 100\n",
			want:  EgressRoute{Dev: "eth-test", Via: "fe80::1"},
		},
		{
			name:    "no default",
			input:   "10.0.0.0/8 dev tunnel0 metric 100\n",
			wantErr: true,
		},
		{
			name:    "empty",
			input:   "",
			wantErr: true,
		},
		{
			name:    "default without dev",
			input:   "default via 192.0.2.1\n",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseMainDefault(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Errorf("ParseMainDefault(%q) = %+v, want an error", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseMainDefault(%q): %v", tc.input, err)
			}
			if got != tc.want {
				t.Errorf("ParseMainDefault(%q) = %+v, want %+v", tc.input, got, tc.want)
			}
		})
	}
}
