package runner

import (
	"fmt"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/daemon"
)

// TestHandshakeAdmissionBudget pins the semaphore sizing formula and its
// non-blocking acquire/release/idempotency semantics.
func TestHandshakeAdmissionBudget(t *testing.T) {
	t.Run("sizing is max(2*maxClients,64)", func(t *testing.T) {
		cases := []struct {
			maxClients int
			want       int
		}{
			{0, 64},   // unlimited registry -> floor
			{1, 64},   // 2 < 64 -> floor
			{40, 80},  // 80 > 64 -> 2x
			{64, 128}, //
			{1000, 2000},
		}
		for _, tc := range cases {
			if got := NewHandshakeAdmission(tc.maxClients).limit; got != tc.want {
				t.Errorf("NewHandshakeAdmission(%d).limit = %d, want %d", tc.maxClients, got, tc.want)
			}
		}
	})

	t.Run("acquire is non-blocking and release frees a slot", func(t *testing.T) {
		h := NewHandshakeAdmission(1) // limit 64
		var releases []func()
		for i := 0; i < 64; i++ {
			rel, ok := h.acquire(fmt.Sprintf("10.0.%d.%d:1", i/256, i%256))
			if !ok {
				t.Fatalf("acquire %d failed with cap 64", i)
			}
			releases = append(releases, rel)
		}
		if h.held.Load() != 64 {
			t.Fatalf("held = %d, want 64", h.held.Load())
		}
		// Budget full: the next acquire must refuse, not block.
		if _, ok := h.acquire("192.0.2.1:1"); ok {
			t.Fatal("acquire succeeded past the cap (it must refuse)")
		}
		// Release one; the next now succeeds.
		releases[0]()
		if _, ok := h.acquire("192.0.2.2:1"); !ok {
			t.Fatal("acquire failed after a slot was released")
		}
	})

	t.Run("release is idempotent", func(t *testing.T) {
		h := NewHandshakeAdmission(1)
		rel, ok := h.acquire("203.0.113.1:1")
		if !ok {
			t.Fatal("first acquire failed")
		}
		rel()
		rel() // second call must not over-free
		if h.held.Load() != 0 {
			t.Errorf("held = %d after double release, want 0", h.held.Load())
		}
		// The single slot is still fully available.
		if _, ok := h.acquire("203.0.113.2:1"); !ok {
			t.Fatal("slot not reusable after idempotent release")
		}
	})
}

// TestHandshakeAdmissionPerSourceCap pins the per-source bound (H3): a
// source over the per-source cap is refused without taking a global slot,
// whether or not the global budget still has headroom — one flooding host
// cannot freeze the budget for every other source. The pending= in the
// refusal line is the per-source occupancy, not the global budget.
func TestHandshakeAdmissionPerSourceCap(t *testing.T) {
	h := NewHandshakeAdmission(1) // global limit 64, per-source cap 4
	src := "10.9.0.1:1"
	var parked []func()
	for i := 0; i < perSourceCap; i++ {
		rel, ok, pending, reason := h.acquireMeasured(src)
		if !ok {
			t.Fatalf("acquire %d from %s refused with headroom: reason=%s", i, src, reason)
		}
		if pending != i+1 {
			t.Errorf("acquire %d: pending = %d, want %d", i, pending, i+1)
		}
		if reason != "" {
			t.Errorf("acquire %d: reason = %q, want empty", i, reason)
		}
		parked = append(parked, rel)
	}
	// The 5th acquire from the same source is refused by the per-source cap.
	rel, ok, pending, reason := h.acquireMeasured(src)
	if ok {
		rel()
		t.Fatal("acquire past the per-source cap succeeded")
	}
	if rel != nil {
		t.Fatal("a refused acquire returned a release func")
	}
	if pending != perSourceCap {
		t.Errorf("refusal pending = %d, want the per-source occupancy %d", pending, perSourceCap)
	}
	if reason != reasonPerSource {
		t.Errorf("refusal reason = %q, want %q", reason, reasonPerSource)
	}
	// A different source is not affected by the flooded source.
	otherRel, otherOK := h.acquire("10.9.0.2:1")
	if !otherOK {
		t.Fatal("a different source was refused while the per-source cap was the only blocker")
	}
	// Releasing the 4 slots drains the per-source bucket; the source can be
	// admitted again without the global budget being touched.
	for _, rel := range parked {
		rel()
	}
	otherRel()
	rel, ok, _, reason = h.acquireMeasured(src)
	if !ok {
		t.Fatalf("source %s re-refused after releasing its slots: reason=%s", src, reason)
	}
	rel()
	if h.held.Load() != 0 {
		t.Errorf("held = %d after all releases, want 0", h.held.Load())
	}
}

// TestHandshakeAdmissionPerSourceMapDoesNotLeak pins the map-hygiene rule:
// both decrement sites delete a bucket whose count reaches zero, so the
// per-source map is bounded by the LIVE pre-auth population, not by every
// address the daemon has ever admitted. Before the fix each distinct source
// left a permanent zero-count key and a long-lived daemon grew the map
// without bound.
func TestHandshakeAdmissionPerSourceMapDoesNotLeak(t *testing.T) {
	h := NewHandshakeAdmission(1) // global limit 64, per-source cap 4

	// The release site: acquire+release from far more distinct sources than
	// the budget, sequentially so every acquire has headroom.
	const n = 200
	for i := 0; i < n; i++ {
		rel, ok := h.acquire(fmt.Sprintf("10.5.%d.%d:7", i/256, i%256))
		if !ok {
			t.Fatalf("acquire %d refused with headroom", i)
		}
		rel()
	}
	h.perSrcMu.Lock()
	live := len(h.perSrc)
	h.perSrcMu.Unlock()
	if live != 0 {
		t.Fatalf("perSrc holds %d keys after acquire+release of %d distinct sources, want 0", live, n)
	}

	// The budget-refusal site: the default branch's decrement reaches zero
	// too (no other slot from that source is held) and must delete.
	var releases []func()
	for i := 0; i < h.limit; i++ {
		rel, ok := h.acquire(fmt.Sprintf("10.6.%d.%d:7", i/256, i%256))
		if !ok {
			t.Fatalf("fill acquire %d refused with headroom", i)
		}
		releases = append(releases, rel)
	}
	if rel, ok := h.acquire("192.0.2.99:7"); ok {
		rel()
		t.Fatal("acquire past the global budget succeeded")
	}
	for _, rel := range releases {
		rel()
	}
	h.perSrcMu.Lock()
	live = len(h.perSrc)
	h.perSrcMu.Unlock()
	if live != 0 {
		t.Errorf("perSrc holds %d keys after the budget refusal and all releases, want 0", live)
	}
}

// TestHandshakeAdmissionGlobalBudgetStillEnforced is the fairness control:
// a source over the per-source cap is refused WITHOUT consuming a global
// slot, so the global budget is only spent by sources that made it in.
func TestHandshakeAdmissionGlobalBudgetStillEnforced(t *testing.T) {
	h := NewHandshakeAdmission(1) // limit 64, per-source cap 4
	// Fill the global budget from distinct sources with NO per-source
	// pressure: 64 distinct sources, one slot each.
	var releases []func()
	for i := 0; i < h.limit; i++ {
		rel, ok := h.acquire(fmt.Sprintf("10.2.%d.%d:1", i/256, i%256))
		if !ok {
			t.Fatalf("acquire %d refused with headroom", i)
		}
		releases = append(releases, rel)
	}
	// A new source is refused by the global budget.
	rel, ok, pending, reason := h.acquireMeasured("192.0.2.1:1")
	if ok {
		rel()
		t.Fatal("acquire past the global budget succeeded")
	}
	if pending != h.limit {
		t.Errorf("budget refusal pending = %d, want %d", pending, h.limit)
	}
	if reason != "budget" {
		t.Errorf("budget refusal reason = %q, want %q", reason, "budget")
	}
	for _, rel := range releases {
		rel()
	}
}

// TestRefusalCountersSurfaceInSnapshot pins the review ruling on status
// counters: refusals and
// refusals_dropped are additive snapshot counters, and every refusal line
// that could not reach the queue is counted (the silent-drop count).
func TestRefusalCountersSurfaceInSnapshot(t *testing.T) {
	r := &DaemonRunner{
		Registry:  daemon.NewRegistry(0),
		Policy:    "aesgcm",
		StartedAt: time.Now(),
		// A bounded queue with no drainer: every line past 64 is dropped.
		refuseCh: make(chan string, refusalLogQueue),
	}
	// Drain the queue slots without the log ever writing.
	for i := 0; i < refusalLogQueue+3; i++ {
		r.logOverloaded(fmt.Sprintf("s%d", i), "127.0.0.1:1", 1, 1, "budget")
	}
	// A hello-deadline-style refusal goes through the same counters.
	r.logRefusal("x", "127.0.0.2:1", "hello-deadline")

	snap := r.BuildStatusSnapshot(StatusMeta{Listening: "127.0.0.1:20600", MaxClients: 0})
	if snap.Refusals != refusalLogQueue+4 {
		t.Errorf("refusals = %d, want %d", snap.Refusals, refusalLogQueue+4)
	}
	if snap.RefusalsDropped != 4 {
		t.Errorf("refusals_dropped = %d, want 4 (3 budget-queue overflow + 1 hello-deadline)", snap.RefusalsDropped)
	}
}
