package iface

// up_gap_reach_test.go — reconnect-reachability fixes: a pool conf under a
// re-resolution that fails must still dial the last-known-good address, and
// every degradation the gap guard makes is announced. Each assertion
// comment-names the production mutation it catches.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/tunnel"
)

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
// ParseEgressRoute — the owning-table pin installs without its gateway.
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

	r, err := DefaultEgress(context.Background(), "203.0.113.7")
	if err != nil {
		t.Fatalf("DefaultEgress: %v", err)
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

// TestEnsureSessionAnnouncesUnresolved pins the consequence-named line when
// the endpoint's resolution fails mid-session. It must stay visible so the
// degradation to socket-address-only pinning can be diagnosed.
//
// Production mutation this test catches: restore the bare `addrs = nil`
// discard (no log) — the warning assertion fails.
func TestEnsureSessionAnnouncesUnresolved(t *testing.T) {
	g, _ := newTestGap(t)
	var buf strings.Builder
	g.warn = func(format string, args ...any) {
		_, _ = fmt.Fprintf(&buf, format, args...)
	}
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return nil, errors.New("dns blackholed")
	}
	ctx := context.Background()
	err := g.ensureSession(ctx, nil, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, "203.0.113.7", "srv.example:12345")
	if err != nil {
		t.Fatalf("ensureSession: %v", err)
	}
	got := buf.String()
	for _, want := range []string{"srv.example:12345", "unresolved", "socket address only"} {
		if !strings.Contains(got, want) {
			t.Errorf("warning %q missing %q", got, want)
		}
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
