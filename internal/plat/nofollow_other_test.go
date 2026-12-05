//go:build !unix

package plat

import "testing"

// TestNoFollowConstFallbackIsZero pins the other half of the seam claim:
// off unix both flags degrade to 0 so the composed open flags stay the plain
// open flags, and the regular-file fstat at each caller is the remaining
// guard. Mutation named: any non-zero fallback turns this test red on the
// cross build that compiles it.
func TestNoFollowConstFallbackIsZero(t *testing.T) {
	if NoFollow != 0 {
		t.Errorf("NoFollow = %v, want 0 off unix", NoFollow)
	}
	if Nonblock != 0 {
		t.Errorf("Nonblock = %v, want 0 off unix", Nonblock)
	}
}
