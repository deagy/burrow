//go:build unix

package plat

import (
	"syscall"
	"testing"
)

// TestNoFollowConstIsPortable keeps the build-tag seam honest: the unix
// constants are the real O_NOFOLLOW/O_NONBLOCK and the non-unix fallback is
// 0 (pinned by TestNoFollowConstFallbackIsZero). Mutation named: replacing
// either constant with a wrong value turns this test red; dropping the flag
// at a call site instead turns that caller's refusal witness red
// (TestEvidenceFileRefusesSymlink, TestAnchorSymlinkRefused).
func TestNoFollowConstIsPortable(t *testing.T) {
	if NoFollow != syscall.O_NOFOLLOW {
		t.Errorf("NoFollow = %v, want syscall.O_NOFOLLOW on unix", NoFollow)
	}
	if Nonblock != syscall.O_NONBLOCK {
		t.Errorf("Nonblock = %v, want syscall.O_NONBLOCK on unix", Nonblock)
	}
}
