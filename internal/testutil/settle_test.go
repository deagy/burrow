package testutil

import (
	"strings"
	"testing"
	"time"
)

// TestSettleGreenOnCleanAction pins the pass path: an action whose goroutines
// retire leaves the count back at the baseline, and Settle returns nil.
func TestSettleGreenOnCleanAction(t *testing.T) {
	err := Settle(2*time.Second, 0, func() {
		done := make(chan struct{})
		go func() { close(done) }()
	})
	if err != nil {
		t.Fatalf("Settle on a clean action = %v, want nil", err)
	}
}

// TestSettleRedOnLeakingAction pins the fail path and its witness: a goroutine
// parked for the whole bound reddens Settle, and the error names the surplus
// and carries the stack dump that identifies it. The leaked goroutine is
// released before the test returns so the suite leaves no residue of its own.
func TestSettleRedOnLeakingAction(t *testing.T) {
	parked := make(chan struct{})
	defer close(parked) // release the leak so the next run of this package is clean

	err := Settle(150*time.Millisecond, 0, func() {
		go func() { <-parked }()
	})
	if err == nil {
		t.Fatal("Settle on a leaked goroutine = nil, want the surplus named")
	}
	if !strings.Contains(err.Error(), "did not settle") {
		t.Errorf("error does not name the failure: %q", err.Error())
	}
	// The witness half: a bare count cannot be debugged, so the dump must be
	// in the error, and it must show the parked goroutine.
	if !strings.Contains(err.Error(), "goroutine ") || !strings.Contains(err.Error(), "testutil") {
		t.Errorf("error missing the stack dump of the surplus:\n%s", err.Error())
	}
}

// TestSettleSlackAbsorbsHeadroom pins what slack is for: a live-but-benign
// extra goroutine fits under the ceiling instead of reddening the settle.
func TestSettleSlackAbsorbsHeadroom(t *testing.T) {
	parked := make(chan struct{})
	defer close(parked)

	err := Settle(150*time.Millisecond, 1, func() {
		go func() { <-parked }()
	})
	if err != nil {
		t.Fatalf("Settle with slack 1 and one parked goroutine = %v, want nil", err)
	}
}

// TestCheckWrappersPassUnderRealT exercises the t-bound wrappers on the pass
// path; their fail path is Settle's error, already pinned red above, and the
// wrappers add only t.Error reporting on top of it.
func TestCheckWrappersPassUnderRealT(t *testing.T) {
	mark := Mark()
	Check(t, 2*time.Second, 0, func() {
		done := make(chan struct{})
		go func() { close(done) }()
	})
	CheckSince(t, mark, 2*time.Second, 0)
}
