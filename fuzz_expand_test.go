package expand

import (
	"bytes"
	"errors"
	"testing"
)

// FuzzExpand exercises Expand and ExpandWithInfo across arbitrary seeds and
// small lengths. X7 (finding L5-5) replaced the determinism-only oracle,
// which passed on any input class where Expand merely errored (both calls
// returned (nil, err) and compared equal), with the accepted contract:
//
//   - a non-empty seed must succeed (outside FIPS 140-only mode, where a
//     short seed is the one sanctioned ErrShortSeed skip) and return exactly
//     `length` bytes;
//   - the prefix invariant Expand(seed, n) == Expand(seed, m)[:n] must hold
//     for n <= m — the counter-mode KDF is internally consistent across
//     32-byte block boundaries, which the 32-byte goldens never exercised;
//   - domain separation must actually separate: for non-empty info and an
//     output of at least one full block (BlockSize = 32 bytes),
//     Expand(seed, n) != ExpandWithInfo(seed, info, n) — a collision there
//     is a 2^-256 event. Shorter outputs skip only this clause: a 1-byte
//     collision is a 1/256 event, not a defect (found by the fuzzer, kept
//     as corpus regression seed fc36fdd9a4cd472e);
//   - determinism across calls, as before.
//
// A negative length is mapped into range (0..200) so the target stays fast;
// an empty seed is a valid input that simply yields an error from both
// functions.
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

		a, err := Expand(seed, length)
		if len(seed) == 0 {
			// The accepted (nil, error) shape for an empty seed.
			if err == nil {
				t.Fatalf("Expand with empty seed returned no error")
			}
			a = nil
		} else if errors.Is(err, ErrShortSeed) {
			return // FIPS 140-only mode refusing a short HMAC key
		} else if err != nil {
			t.Fatalf("Expand(non-empty seed, %d) = err %v, want success", length, err)
		} else if len(a) != length {
			t.Fatalf("Expand(_, %d) returned %d bytes, want %d", length, len(a), length)
		}

		b, err2 := Expand(seed, length)
		if (err == nil) != (err2 == nil) || !bytes.Equal(a, b) {
			t.Fatalf("Expand not deterministic across calls")
		}

		info := []byte("domain")
		c, cerr := ExpandWithInfo(seed, info, length)
		d, cerr2 := ExpandWithInfo(seed, info, length)
		if (cerr == nil) != (cerr2 == nil) || !bytes.Equal(c, d) {
			t.Fatalf("ExpandWithInfo not deterministic across calls")
		}
		if len(seed) > 0 && length > 0 && !errors.Is(cerr, ErrShortSeed) {
			if cerr != nil {
				t.Fatalf("ExpandWithInfo(non-empty seed, info, %d) = err %v, want success", length, cerr)
			}
			if len(c) != length {
				t.Fatalf("ExpandWithInfo(_, _, %d) returned %d bytes, want %d", length, len(c), length)
			}
			// Domain separation: two domains must not produce one equal
			// FULL BLOCK of output (a 2^-256 event). Below BlockSize the
			// comparison is not a cryptographic statement at all — a
			// one-byte collision is a 1/256 event, which the fuzzer found
			// within seconds (corpus fc36fdd9a4cd472e) — so the pin
			// applies only where it actually means something.
			if length >= BlockSize && bytes.Equal(a, c) {
				t.Fatalf("Expand and ExpandWithInfo agree on %d bytes: info did not separate", length)
			}
			// Prefix invariant: half the output must be the prefix of the
			// whole, for both functions. This crosses block boundaries for
			// every length above BlockSize.
			half := length / 2
			if pa, perr := Expand(seed, half); perr != nil || !bytes.Equal(pa, a[:half]) {
				t.Fatalf("Expand prefix violated: Expand(seed, %d) is not the prefix of Expand(seed, %d) (err=%v)", half, length, perr)
			}
			if pc, perr := ExpandWithInfo(seed, info, half); perr != nil || !bytes.Equal(pc, c[:half]) {
				t.Fatalf("ExpandWithInfo prefix violated: %d-byte output is not the prefix of the %d-byte output (err=%v)", half, length, perr)
			}
		}
	})
}
