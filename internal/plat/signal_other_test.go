//go:build !unix

package plat

import (
	"os"
	"testing"
)

// TestWatchIdentityReloadUnsupportedOffUnix pins the other half of the seam:
// off unix there is no reload signal, the caller is told so, and nothing is
// registered (so no signal can arrive on the caller's channel). Mutation
// named: returning true here reddens this test on the cross build that
// compiles it, and would leave a client believing it can reload when the
// signal it waits for does not exist.
func TestWatchIdentityReloadUnsupportedOffUnix(t *testing.T) {
	if IdentityReloadSignal != nil {
		t.Errorf("IdentityReloadSignal = %v, want no reload signal off unix", IdentityReloadSignal)
	}
	ch := make(chan os.Signal, 1)
	stop, ok := WatchIdentityReload(ch)
	if ok {
		t.Error("WatchIdentityReload reported a reload signal off unix")
	}
	stop()
	if len(ch) != 0 {
		t.Errorf("channel holds %v after an unsupported watch", len(ch))
	}
}
