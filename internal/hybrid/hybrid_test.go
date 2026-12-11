// Tests for the shared derivation: the known answers are pinned from the
// expansion the two planes already produce, the suffix is concatenated into the
// info string rather than padded to it, and the helper leaves every caller
// buffer it was handed exactly as it found it. The contract's §5 rule — one
// derivation — is what these vectors defend: a helper that diverges from the
// session's answer or the rekey's answer is two derivations wearing one name.
package hybrid

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// risingBytes fills width bytes with base+i, the fixture pattern the rekey and
// hybrid derivation tests share: distinct, ordered, and reproducible without a
// random source or a clock.
func risingBytes(base byte, width int) []byte {
	b := make([]byte, width)
	for i := range b {
		b[i] = byte(int(base) + i)
	}
	return b
}

// TestDeriveKnownAnswers pins the expansion for the two call shapes the contract
// describes. The session vector is the hybrid suite's combined input — the
// ML-KEM shared secret followed by the X25519 shared secret, no salt, empty
// suffix — so its info string is the bare label. The rekey vector is a chained
// epoch: KEM secret, X25519 secret and the previous epoch's seed as the IKM,
// the nonces as the salt, and the epoch and binder as the suffix.
//
// The vectors are hex because that is what a review can re-check by hand: a
// recomputation against the same helper proves nothing on its own, which is why
// the session vector is also pinned through the handshake's own known-answer
// test in the package that calls it here.
func TestDeriveKnownAnswers(t *testing.T) {
	for _, test := range []struct {
		name   string
		ikm    []byte
		salt   []byte
		label  string
		suffix []byte
		want   string
	}{
		{
			name:   "session, hybrid suite",
			ikm:    risingBytes(0xa0, 64),
			label:  "burrow:session:v4",
			suffix: nil,
			want:   "7dc105d766437afce6184a163f919df53dcc064a0858afa635f6c3a5564b2adc",
		},
		{
			name:   "rekey, chained epoch",
			ikm:    risingBytes(0x10, 96),
			salt:   risingBytes(0x50, 64),
			label:  "burrow:rekey:v1",
			suffix: append([]byte{0x00, 0x00, 0x00, 0x07}, risingBytes(0xb0, 32)...),
			want:   "596e8b06472c0c2e730073b4cec2c5f52961fd025c7a8aca4aa54472066937db",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := Derive(test.ikm, test.salt, test.label, test.suffix)
			if err != nil {
				t.Fatalf("Derive: %v", err)
			}
			if len(got) != SeedSize {
				t.Fatalf("seed width = %d, want %d", len(got), SeedSize)
			}
			if hex.EncodeToString(got) != test.want {
				t.Errorf("Derive = %s, want the pinned vector %s", hex.EncodeToString(got), test.want)
			}
			// Re-deriving the same inputs must reproduce the same answer: the
			// helper holds no state and consumes nothing, so a second call is
			// the evidence for both.
			again, err := Derive(test.ikm, test.salt, test.label, test.suffix)
			if err != nil {
				t.Fatalf("Derive (second call): %v", err)
			}
			if !bytes.Equal(got, again) {
				t.Errorf("same inputs derived %s then %s", hex.EncodeToString(got), hex.EncodeToString(again))
			}
		})
	}
}

// TestDeriveSuffixIsConcatenatedNotPadded pins the one property the session
// derivation depends on: an empty suffix leaves the info string exactly the
// label, so routing the session through this helper cannot move the session
// known answer. Padding the suffix instead would be a different info string and
// a different seed, which is why the contract forbids it.
func TestDeriveSuffixIsConcatenatedNotPadded(t *testing.T) {
	ikm := risingBytes(0x33, 32)
	salt := risingBytes(0x77, 32)

	joined, err := Derive(ikm, salt, "burrow:rekey:v1", []byte{0x00, 0x00, 0x00, 0x02})
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	split, err := Derive(ikm, salt, "burrow:rekey:v1\x00\x00\x00\x02", nil)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if !bytes.Equal(joined, split) {
		t.Errorf("suffix as a separate argument gave %x, as part of the label gave %x — the suffix must be concatenated into info", joined, split)
	}

	padded, err := Derive(ikm, salt, "burrow:rekey:v1", []byte{0x00, 0x00, 0x00, 0x02, 0, 0, 0, 0})
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if bytes.Equal(joined, padded) {
		t.Error("a zero-padded suffix derived the same value as an unpadded one — padding would silently redefine the derivation")
	}

	bare, err := Derive(ikm, salt, "burrow:rekey:v1", nil)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if bytes.Equal(bare, joined) {
		t.Error("an empty suffix derived the same value as a populated one — the suffix is being ignored")
	}
}

// TestDeriveSeparatesEachInput pins that the IKM, the salt, the label and the
// suffix each change the answer. The rekey path relies on epoch and binder
// separation through this helper, so a suffix that is quietly dropped would let
// two epochs share a key.
func TestDeriveSeparatesEachInput(t *testing.T) {
	// base returns fresh copies of the reference inputs on every call, so each
	// case mutates one value without disturbing the next.
	base := func() ([]byte, []byte, string, []byte) {
		suffix := make([]byte, 4+32)
		binary.BigEndian.PutUint32(suffix, 4)
		copy(suffix[4:], risingBytes(0xb0, 32))
		return risingBytes(0x10, 96), risingBytes(0x50, 64), "burrow:rekey:v1", suffix
	}
	ikm, salt, label, suffix := base()
	want, err := Derive(ikm, salt, label, suffix)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}

	for _, test := range []struct {
		name   string
		mutate func(ikm, salt []byte, lbl *string, suf []byte)
	}{
		{
			name:   "epoch differs",
			mutate: func(_ []byte, _ []byte, _ *string, suf []byte) { binary.BigEndian.PutUint32(suf, 5) },
		},
		{
			name:   "binder differs",
			mutate: func(_ []byte, _ []byte, _ *string, suf []byte) { suf[len(suf)-1] ^= 0x01 },
		},
		{
			name:   "salt differs",
			mutate: func(_ []byte, salt []byte, _ *string, _ []byte) { salt[0] ^= 0x01 },
		},
		{
			name:   "ikm differs",
			mutate: func(ikm []byte, _ []byte, _ *string, _ []byte) { ikm[0] ^= 0x01 },
		},
		{
			name:   "label differs",
			mutate: func(_ []byte, _ []byte, lbl *string, _ []byte) { *lbl = "burrow:rekey:v2" },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			vIk, vSalt, vLabel, vSuffix := base()
			test.mutate(vIk, vSalt, &vLabel, vSuffix)
			got, err := Derive(vIk, vSalt, vLabel, vSuffix)
			if err != nil {
				t.Fatalf("Derive: %v", err)
			}
			if bytes.Equal(got, want) {
				t.Errorf("%s produced the same seed %x as the base inputs", test.name, got)
			}
		})
	}
}

// TestDeriveDoesNotTouchCallerBuffers pins the purity half of the contract with
// pkg/auth: this helper neither writes nor erases what it was handed, so the
// window that owns an erase still owns it. A helper that cleared the IKM behind
// the caller's back would erase a value the caller still needs — and for a
// chained epoch, that value is the previous epoch's seed.
func TestDeriveDoesNotTouchCallerBuffers(t *testing.T) {
	ikm := risingBytes(0x10, 96)
	salt := risingBytes(0x50, 64)
	ikmBefore := append([]byte(nil), ikm...)
	saltBefore := append([]byte(nil), salt...)

	if _, err := Derive(ikm, salt, "burrow:rekey:v1", []byte{0x00, 0x00, 0x00, 0x01}); err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if !bytes.Equal(ikm, ikmBefore) {
		t.Error("Derive modified the caller's IKM buffer")
	}
	if !bytes.Equal(salt, saltBefore) {
		t.Error("Derive modified the caller's salt buffer")
	}

	// Erasing afterwards must not change a later derivation from a fresh copy:
	// the helper reads, it does not remember.
	erased := append([]byte(nil), ikmBefore...)
	for i := range erased {
		erased[i] = 0
	}
	if bytes.Equal(erased, ikmBefore) {
		t.Fatal("fixture is already zero")
	}
	cleared, err := Derive(erased, saltBefore, "burrow:rekey:v1", []byte{0x00, 0x00, 0x00, 0x01})
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	untouched, err := Derive(ikmBefore, saltBefore, "burrow:rekey:v1", []byte{0x00, 0x00, 0x00, 0x01})
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	if bytes.Equal(cleared, untouched) {
		t.Error("a zeroed IKM derived the same seed as the real one — the IKM is not reaching the expansion")
	}
}
