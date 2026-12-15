package iface

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/tunnel"
)

// The ESP-budget session-log lines (owner's ruling of 2026-12-15): the honored
// budget is reported in the session log line in the stderr idiom the neighbor
// pins use — the override source names the configured value, and a refused
// budget is reported by the named error instead, with no log line. The witnesses
// call buildPlan directly over a plain-cipher transport on a net.Pipe: the
// RemoteAddr of a generic ReadWriter is nil, so the outer peer falls back to
// the conf endpoint address, and every scenario below terminates at a named
// refusal before any command runs — no host state is consulted or mutated.

func espBudgetTestSession(t *testing.T, override bool, outerMTU int) (*upSession, *tunnel.Conn, *bytes.Buffer) {
	t.Helper()
	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	plain, err := tunnel.NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make plain: %v", err)
	}
	c, err := tunnel.NewConn(l, plain, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	var stderr bytes.Buffer
	shared := &conf.Tunnel{
		DataPlane: conf.DataPlaneESP,
		Policy:    "plain",
	}
	if override {
		shared.ESPOuterMTUSet = true
		shared.ESPOuterMTU = outerMTU
	}
	s := &upSession{
		cc: &conf.Client{
			Shared: shared,
			Tun:    &conf.Tun{Name: "burrow0"},
		},
		ep:     &conf.Endpoint{Addr: "10.98.0.2:24100"},
		pool:   []string{"10.98.0.2:24100"},
		dryRun: false,
		stderr: &stderr,
	}
	return s, c, &stderr
}

// TestESPBudgetOverrideSourceSessionLogLine pins the override-source report:
// a configured esp_outer_mtu of 1500 on an IPv4 outer path computes the
// default-topology budget of 1424, the session log line names it and the
// configured value, and the plan phase then continues to the next gate — the
// record's own device MTU floor refuses a 30-byte assignment by name, proving
// the ESP block passed without consulting live netlink.
func TestESPBudgetOverrideSourceSessionLogLine(t *testing.T) {
	s, c, stderr := espBudgetTestSession(t, true, 1500)
	rec := runner.NetinfoRecord{
		TunIP: netip.MustParseAddr("10.98.1.1"),
		Mtu:   30, // refuses at the record-MTU floor AFTER the ESP block passed
	}
	p, ok := s.buildPlan(c, rec)
	if ok {
		t.Fatal("buildPlan admitted a 30-byte device MTU, want the named floor refusal")
	}
	if !errors.Is(s.out.Err, conf.ErrMTULinkMin) {
		t.Fatalf("buildPlan refused with %v, want the link-minimum sentinel from the record-MTU floor", s.out.Err)
	}
	want := "up: ESP budget 1424 computed from configured esp_outer_mtu 1500\n"
	if got := stderr.String(); !strings.Contains(got, want) {
		t.Errorf("session log lines = %q, want the override-source line %q", got, want)
	}
	if p.mtu != 30 {
		t.Errorf("plan MTU = %d, want the uncapped record MTU 30 (the 1424 budget does not cap it)", p.mtu)
	}
}

// TestESPBudgetOverrideFloorRefusal pins the override-source refusal: a
// configured esp_outer_mtu of 100 on an IPv4 outer path computes a budget of
// 24, which refuses under the 68-byte link minimum by the named override
// sentinel. The refusal quotes the computed budget and the override value, and
// the session log line stays silent — a refused budget is reported by the
// named error alone.
func TestESPBudgetOverrideFloorRefusal(t *testing.T) {
	s, c, stderr := espBudgetTestSession(t, true, 100)
	rec := runner.NetinfoRecord{
		TunIP: netip.MustParseAddr("10.98.1.1"),
		Mtu:   1500,
	}
	_, ok := s.buildPlan(c, rec)
	if ok {
		t.Fatal("buildPlan admitted a budget of 24 under the device floor, want refusal")
	}
	if !errors.Is(s.out.Err, ErrESPBudgetBelowFloorOverride) {
		t.Fatalf("buildPlan refused with %v, want the override-floor sentinel", s.out.Err)
	}
	msg := s.out.Err.Error()
	if !strings.Contains(msg, "ESP budget 24") {
		t.Errorf("refusal message %q does not quote the computed budget 24", msg)
	}
	if !strings.Contains(msg, "esp_outer_mtu override (100)") {
		t.Errorf("refusal message %q does not name the configured override value", msg)
	}
	if got := stderr.String(); strings.Contains(got, "ESP budget") {
		t.Errorf("session log lines = %q, want silence on the refusal path", got)
	}
}

// TestESPBudgetDryRunSilent pins the dry-run silence: the ESP block gates on
// !s.dryRun, so a dry run neither computes a budget nor writes the session log
// line — its pins stay deterministic. The plan still refuses the record's own
// floor by name, before any command runs.
func TestESPBudgetDryRunSilent(t *testing.T) {
	s, c, stderr := espBudgetTestSession(t, true, 1500)
	s.dryRun = true
	rec := runner.NetinfoRecord{
		TunIP: netip.MustParseAddr("10.98.1.1"),
		Mtu:   30,
	}
	_, ok := s.buildPlan(c, rec)
	if ok {
		t.Fatal("buildPlan admitted a 30-byte device MTU, want the named floor refusal")
	}
	if !errors.Is(s.out.Err, conf.ErrMTULinkMin) {
		t.Fatalf("buildPlan refused with %v, want the link-minimum sentinel", s.out.Err)
	}
	if got := stderr.String(); got != "" {
		t.Errorf("dry-run session log lines = %q, want silence", got)
	}
}
