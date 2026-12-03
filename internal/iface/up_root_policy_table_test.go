package iface

// up_root_policy_table_test.go — the rooted netns test for the owning-table
// endpoint pin: with a policy table active, the endpoint pin is installed
// in the owning table, the endpoint resolution goes through it, and the
// LIFO undo removes it. Mirrors the gap-repin scenario's unshare-wrap: the
// child runs inside a fresh network namespace, so every route mutation is
// private to it.

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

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
	egress, err := DefaultEgress(ctx, endpoint)
	if err != nil {
		t.Fatalf("DefaultEgress: %v", err)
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
	if !InstallPolicyTablePin(run, undo, endpoint, egress, &stderr) {
		t.Fatalf("InstallPolicyTablePin returned false; stderr:\n%s", stderr.String())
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
