package expand

import (
	"bytes"
	"errors"
	"testing"
)

// FuzzExpand exercises Expand, ExpandWithInfo and the continuous Keystream
// across arbitrary seeds, lengths and chunk sizes. The determinism-only
// oracle was replaced with the accepted contract, because it passed on any
// input class where Expand merely errored (both calls returned (nil, err) and
// compared equal):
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
//   - determinism across calls, as before;
//   - continuous-stream continuity: Next(c1) ++ Next(c2) ++ ... ==
//     Expand(seed, total) over fuzzed chunk sizes (a keystream that
//     regenerates a block each loop, discarding the unread pad tail, fails
//     here for any chunk size that crosses a 32-byte block boundary);
//   - mid-block Snapshot/Restore: after >=1 block and into the tail,
//     snapshot, advance, Restore, re-advance — the restored stream reproduces
//     the pre-restore bytes exactly (a counter-forced-0 snapshot or an
//     aliased pending buffer fails here).
//
// A negative length is mapped into range (0..200) so the target stays fast;
// an empty seed is a valid input that simply yields an error from both
// functions.
func FuzzExpand(f *testing.F) {
	f.Add([]byte("github.com/deagy/burrow"), 0, 1, 1)
	f.Add([]byte("correct horse battery staple"), 100, 7, 9)
	f.Add([]byte("seed"), 32, 5, 3)
	f.Add([]byte("a"), 1, 1, 1)
	// fc36fdd9a4cd472e: seed with a NUL byte and a negative length, the known
	// 1-byte collision seed kept as a regression input.
	f.Add([]byte("gith)b.com/deagy/bu\x00row"), -1, 3, 4)

	f.Fuzz(func(t *testing.T, seed []byte, length, c1, c2 int) {
		if length < 0 {
			length = -length
		}
		if length > 200 {
			length = 200
		}
		if c1 < 1 {
			c1 = 1
		}
		if c1 > 100 {
			c1 = 100
		}
		if c2 < 1 {
			c2 = 1
		}
		if c2 > 100 {
			c2 = 100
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

		// Continuous-stream continuity: Next(c1) then Next(c2), cycling,
		// must byte-equal the one-shot Expand over the same total — this
		// is the property that kills a keystream that regenerates a block
		// each loop call.
		if len(seed) > 0 && !errors.Is(err, ErrShortSeed) {
			ks, err := NewKeystream(seed)
			if err != nil {
				t.Fatalf("NewKeystream: %v", err)
			}
			var assembled []byte
			toggle := false
			for len(assembled) < length {
				chunk := c1
				if toggle {
					chunk = c2
				}
				toggle = !toggle
				if chunk > length-len(assembled) {
					chunk = length - len(assembled)
				}
				if chunk < 1 {
					break
				}
				cb, err := ks.Next(chunk)
				if err != nil {
					t.Fatalf("Keystream.Next(%d): %v", chunk, err)
				}
				assembled = append(assembled, cb...)
			}
			if !bytes.Equal(assembled, a) {
				t.Fatalf("Keystream continuity broken: assembled %d bytes != Expand(seed, %d)", len(assembled), length)
			}

			// Mid-block Snapshot -> advance -> Restore -> re-advance must
			// reproduce the bytes exactly. Advance past BlockSize so the
			// snapshot lands mid-block with a non-empty pending tail.
			// (length 0..200 means the tail is exercised whenever it is nonzero.)
			ks2, err := NewKeystream(seed)
			if err != nil {
				t.Fatalf("NewKeystream: %v", err)
			}
			// Always advance >= one full block so the snapshot lands
			// mid-block with a non-empty pending tail.
			adv := BlockSize + 1
			if _, err := ks2.Next(adv); err != nil {
				t.Fatalf("Keystream.Next(%d): %v", adv, err)
			}
			snap := ks2.Snapshot()
			want, err := ks2.Next(length)
			if err != nil {
				t.Fatalf("Keystream.Next(%d): %v", length, err)
			}
			ks2.Restore(snap)
			got, err := ks2.Next(length)
			if err != nil {
				t.Fatalf("Keystream.Next(%d) after Restore: %v", length, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("Restore did not reproduce the pre-advance stream (%d bytes)", len(want))
			}
			// Snapshot outputs must match the snapshot's own view: Restore
			// then Next on the restored stream is the snapshot's bytes.
			direct, err := snap.Next(length)
			if err != nil {
				t.Fatalf("snapshot.Next(%d): %v", length, err)
			}
			if !bytes.Equal(got, direct) {
				t.Fatalf("restored stream diverged from the snapshot's own bytes (%d bytes)", len(direct))
			}
		}
	})
}
