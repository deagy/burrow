package runner

import (
	"testing"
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
			rel, ok := h.acquire()
			if !ok {
				t.Fatalf("acquire %d failed with cap 64", i)
			}
			releases = append(releases, rel)
		}
		if h.held.Load() != 64 {
			t.Fatalf("held = %d, want 64", h.held.Load())
		}
		// Budget full: the next acquire must refuse, not block.
		if _, ok := h.acquire(); ok {
			t.Fatal("acquire succeeded past the cap (it must refuse)")
		}
		// Release one; the next now succeeds.
		releases[0]()
		if _, ok := h.acquire(); !ok {
			t.Fatal("acquire failed after a slot was released")
		}
	})

	t.Run("release is idempotent", func(t *testing.T) {
		h := NewHandshakeAdmission(1)
		rel, ok := h.acquire()
		if !ok {
			t.Fatal("first acquire failed")
		}
		rel()
		rel() // second call must not over-free
		if h.held.Load() != 0 {
			t.Errorf("held = %d after double release, want 0", h.held.Load())
		}
		// The single slot is still fully available.
		if _, ok := h.acquire(); !ok {
			t.Fatal("slot not reusable after idempotent release")
		}
	})
}
