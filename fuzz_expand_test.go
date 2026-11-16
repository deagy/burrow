package expand

import (
	"bytes"
	"testing"
)

// FuzzExpand exercises Expand and ExpandWithInfo across arbitrary seeds and
// small lengths, asserting neither panics and that each is deterministic: two
// calls on identical inputs must yield identical bytes. A negative length is
// mapped into range (0..200) so the target stays fast; an empty seed is a valid
// input that simply yields a (nil, error) from both functions.
func FuzzExpand(f *testing.F) {
	f.Add([]byte("github.com/deagy/burrow"), 0)
	f.Add([]byte("correct horse battery staple"), 100)
	f.Add([]byte("seed"), 32)
	f.Add([]byte("a"), 1)

	f.Fuzz(func(t *testing.T, seed []byte, length int) {
		if length < 0 {
			length = -length
		}
		if length > 200 {
			length = 200
		}

		a, _ := Expand(seed, length)
		b, _ := Expand(seed, length)
		if !bytes.Equal(a, b) {
			t.Fatalf("Expand not deterministic across calls")
		}

		info := []byte("domain")
		c, _ := ExpandWithInfo(seed, info, length)
		d, _ := ExpandWithInfo(seed, info, length)
		if !bytes.Equal(c, d) {
			t.Fatalf("ExpandWithInfo not deterministic across calls")
		}
	})
}
