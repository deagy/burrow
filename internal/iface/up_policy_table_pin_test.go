package iface

// up_policy_table_pin_test.go — the owning-table pin: a policy-table egress
// selects the pin's next hop, so the main-table pin cannot carry it. The
// fix installs the same /32 inside the owning table (not into main), keeping
// the main-table pin on-link as the documented fallback. The warning fires
// only when the owning-table install fails (the refuse/failure case).

import (
	"errors"
	"strings"
	"testing"
)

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

			ok := InstallPolicyTablePin(rec, undo, tc.host, egress, errOut)
			if !ok {
				t.Fatalf("InstallPolicyTablePin returned false")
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

	if ok := InstallPolicyTablePin(rec, undo, "203.0.113.7", egress, errOut); ok {
		t.Fatalf("InstallPolicyTablePin returned true on a failed apply")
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
	if ok := InstallPolicyTablePin(rec2, undo2, "203.0.113.7", egress, errOut); ok {
		t.Fatalf("InstallPolicyTablePin (second) returned true on a failed apply")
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
// ParseEgressRoute — every install becomes un-installable and the rooted
// gate goes red.
func TestEgressPolicyTableRetainsPolicyVia(t *testing.T) {
	r, err := ParseEgressRoute("203.0.113.7 via 192.0.2.1 dev ep0 table 100 metric 1024")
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
	r, err := ParseEgressRoute("203.0.113.7 via 192.0.2.1 dev ep0")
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
