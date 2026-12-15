package xfrm

import "testing"

// TestMTUBudget pins the ESP outer-MTU budget arithmetic. The four
// default-topology tuples on an outer path of 1500 bytes are the pinned values
// the owner ruled on 2026-12-15; the edge cases pin the floor boundary and the
// zero-budget boundary so a dropped term in the overhead sum turns this red.
func TestMTUBudget(t *testing.T) {
	cases := []struct {
		name       string
		outerMTU   int
		outerIsV6  bool
		udpEncapOn bool
		want       int
	}{
		// Default-topology pins on outer 1500 (the shipped espinudp encap is on).
		{"v4 encap 1500", 1500, false, true, 1424},
		{"v4 bare 1500", 1500, false, false, 1440},
		{"v6 encap 1500", 1500, true, true, 1404},
		{"v6 bare 1500", 1500, true, false, 1420},
		// Encap toggles add exactly the 16-byte UDP + marker overhead.
		{"v4 encap minus bare", 1500, false, true, 1424},
		{"v6 encap minus bare", 1500, true, true, 1404},
		// v6 floor boundary: outer 1376 - 96 (v6+encap overhead) = 1280 exactly.
		{"v6 encap at 1280 floor", 1376, true, true, 1280},
		{"v6 encap one below floor", 1375, true, true, 1279},
		// v4 floor boundary: outer 76 - 76 (v4+encap overhead) = 0.
		{"v4 encap zero budget", 76, false, true, 0},
		// Bare overhead deltas: v6 bare is 80, v4 bare is 60.
		{"v6 bare 1420 from 1500", 1500, true, false, 1420},
		{"v4 bare 1440 from 1500", 1500, false, false, 1440},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MTUBudget(tc.outerMTU, tc.outerIsV6, tc.udpEncapOn)
			if got != tc.want {
				t.Fatalf("MTUBudget(%d, v6=%t, encap=%t) = %d, want %d", tc.outerMTU, tc.outerIsV6, tc.udpEncapOn, got, tc.want)
			}
		})
	}
}

// TestMTUBudgetOverheadTerms pins that each overhead term contributes exactly
// its documented size, so removing or changing any one term is observable.
func TestMTUBudgetOverheadTerms(t *testing.T) {
	// Baseline: bare v4 has no encap. Adding encap must drop the budget by 16.
	bare := MTUBudget(1500, false, false)
	encapped := MTUBudget(1500, false, true)
	if bare-encapped != 16 {
		t.Fatalf("encap term must be 16 bytes: bare=%d encapped=%d delta=%d", bare, encapped, bare-encapped)
	}
	// v6 outer header is 20 bytes larger than v4.
	v4 := MTUBudget(1500, false, false)
	v6 := MTUBudget(1500, true, false)
	if v4-v6 != 20 {
		t.Fatalf("outer header delta must be 20 bytes: v4=%d v6=%d delta=%d", v4, v6, v4-v6)
	}
	// The full v4+encap overhead on outer 1500 is 76, leaving 1424.
	if got := MTUBudget(1500, false, true); got != 1424 {
		t.Fatalf("v4+encap budget on 1500 = %d, want 1424", got)
	}
	// The full v6+encap overhead on outer 1500 is 96, leaving 1404.
	if got := MTUBudget(1500, true, true); got != 1404 {
		t.Fatalf("v6+encap budget on 1500 = %d, want 1404", got)
	}
}
