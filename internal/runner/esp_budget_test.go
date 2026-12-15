package runner

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/auth"
)

// The daemon-side ESP outer-MTU budget unit tests (owner's ruling of
// 2026-12-15): the per-session budget rule the daemon applies at session open
// mirrors the client's local-budget rule. These tests drive the pure override
// path — no kernel, no routing table — and the userspace posture's
// byte-identical behavior. The live-route path reads the routing table and is
// witnessed on the root axis (esp_mtu_root_test.go).

// TestEspSessionBudgetOverrideTable drives the pure override path of the
// per-session ESP budget rule: the configured esp_outer_mtu override computes
// the UDP-encap budget without touching the routing table, so the computation
// is table-driven on the outer peer's address family.
func TestEspSessionBudgetOverrideTable(t *testing.T) {
	cases := []struct {
		name       string
		remote     string
		override   int
		wantBudget int
	}{
		{name: "v4 outer, default-topology override", remote: "198.51.100.7:1234", override: 1500, wantBudget: 1424},
		{name: "v6 outer, default-topology override", remote: "[2001:db8::1]:1234", override: 1500, wantBudget: 1404},
		{name: "v4 outer, small override", remote: "198.51.100.7:1234", override: 1400, wantBudget: 1324},
		{name: "v6 outer, small override", remote: "[2001:db8::1]:1234", override: 1400, wantBudget: 1304},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &DaemonRunner{ESPOuterMTUSet: true, ESPOuterMTU: tc.override}
			budget, outerMTU, outerIP, override, err := r.espSessionBudget(tc.remote)
			if err != nil {
				t.Fatalf("espSessionBudget(%q): %v, want nil", tc.remote, err)
			}
			if !override {
				t.Error("override = false, want true with ESPOuterMTUSet set")
			}
			if outerMTU != tc.override {
				t.Errorf("outerMTU = %d, want the override %d", outerMTU, tc.override)
			}
			if outerIP == nil {
				t.Error("outerIP = nil, want the parsed peer address")
			}
			if budget != tc.wantBudget {
				t.Errorf("budget = %d, want %d", budget, tc.wantBudget)
			}
		})
	}
}

// TestEspSessionBudgetUnusablePeer names the refusals for a remote whose host
// cannot serve as the outer peer: no port, or an unparseable host. The outer
// peer is always the TCP remote's host in production; these are the defensive
// branches.
func TestEspSessionBudgetUnusablePeer(t *testing.T) {
	cases := []struct {
		name   string
		remote string
	}{
		{name: "host without a port", remote: "198.51.100.7"},
		{name: "unparseable host", remote: "not-a-host:1234"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &DaemonRunner{ESPOuterMTUSet: true, ESPOuterMTU: 1500}
			_, _, _, _, err := r.espSessionBudget(tc.remote)
			if err == nil {
				t.Fatalf("espSessionBudget(%q): nil error, want the unusable-peer refusal", tc.remote)
			}
			if !strings.Contains(err.Error(), "unusable") {
				t.Errorf("error = %q, want it to name the unusable peer", err)
			}
		})
	}
}

// TestNewSessionConnEspBudgetClamp pins the daemon-side session rule end to
// end on the pure override path: the effective assignment MTU is
// min(configured --mtu, budget) under the ESP data plane, a budget under the
// device floor refuses with its named sentinel and never clamps, and the
// userspace posture is untouched — the effective MTU stays the configured
// --mtu even with the override set, byte for byte. The session-log lines are
// asserted too: the ESP success lines name the budget's source, the refusal
// lines carry the rejected idiom, and the userspace path logs no ESP line.
func TestNewSessionConnEspBudgetClamp(t *testing.T) {
	cases := []struct {
		name       string
		espMode    bool
		mtu        int
		override   int
		remote     string
		wantEff    int
		wantErrSub string
		wantSent   error
		wantEspLog bool
	}{
		{name: "ESP clamps the configured MTU to the v4 budget", espMode: true, mtu: 1500, override: 1500, remote: "198.51.100.7:1234", wantEff: 1424, wantEspLog: true},
		{name: "ESP clamps the configured MTU to the v6 budget", espMode: true, mtu: 1500, override: 1500, remote: "[fd00:20::2]:1234", wantEff: 1404, wantEspLog: true},
		{name: "ESP keeps a configured MTU under the budget", espMode: true, mtu: 1300, override: 1500, remote: "198.51.100.7:1234", wantEff: 1300, wantEspLog: true},
		{name: "userspace ignores the override", espMode: false, mtu: 1420, override: 1500, remote: "198.51.100.7:1234", wantEff: 1420},
		{name: "floor refusal on a v4 override budget of 24", espMode: true, mtu: 1500, override: 100, remote: "198.51.100.7:1234", wantErrSub: "breaches the device floor", wantSent: ErrDaemonESPBudgetBelowFloorOverride},
		{name: "floor refusal on a v6 override budget of 4", espMode: true, mtu: 1500, override: 100, remote: "[fd00:20::2]:1234", wantErrSub: "breaches the device floor", wantSent: ErrDaemonESPBudgetBelowFloorOverride},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logBuf bytes.Buffer
			r := &DaemonRunner{
				Policy:         "aesgcm",
				Mtu:            tc.mtu,
				ESPMode:        tc.espMode,
				ESPOuterMTUSet: true,
				ESPOuterMTU:    tc.override,
				Log:            NewLockedWriter(&logBuf),
			}
			nc, peer := net.Pipe()
			t.Cleanup(func() { _ = peer.Close() })
			sess := &auth.Session{Seed: make([]byte, 32)}
			c, eff, err := r.newSessionConn(nc, sess, "s1", tc.remote)
			if tc.wantErrSub != "" {
				if err == nil {
					t.Fatal("newSessionConn: nil error, want the floor refusal")
				}
				if !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Errorf("error = %q, want it to contain %q", err, tc.wantErrSub)
				}
				if tc.wantSent != nil && !errors.Is(err, tc.wantSent) {
					t.Errorf("error does not wrap the named sentinel %v", tc.wantSent)
				}
				if c != nil {
					t.Errorf("Conn = %v on refusal, want nil", c)
				}
				if !strings.Contains(logBuf.String(), "state=rejected") {
					t.Errorf("session log = %q, want the rejected line", logBuf.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("newSessionConn: %v, want nil", err)
			}
			if eff != tc.wantEff {
				t.Errorf("effective assignment MTU = %d, want %d", eff, tc.wantEff)
			}
			espLogged := strings.Contains(logBuf.String(), "esp budget")
			if espLogged != tc.wantEspLog {
				t.Errorf("session log ESP budget line present = %v, want %v (log: %q)", espLogged, tc.wantEspLog, logBuf.String())
			}
			_ = c.Close()
		})
	}
}
