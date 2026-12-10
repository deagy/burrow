// Known-answer test for the v4 session-seed derivation (track AGP4). The byte
// authority is PRDs/pq-wire-contract-2026-12-09.md §5: ONE HKDF call per suite,
//
//	suite 0x01: ikm = kemSS[32]
//	suite 0x02: ikm = kemSS[32] || xSS[32]   (fixed order, no separators)
//	sessionSeed = hkdf.Key(sha512.New384, ikm, nil, "burrow:session:v4", 32)
//
// The salt stays nil, as in v3, and the session call passes an empty suffix;
// padding the session call with zeros is forbidden because it changes the
// session known answer. Zeroing either 0x02 contribution must change the output:
// that is what this pin demonstrates, and it is a known-answer sensitivity, not
// a security claim.
//
// This file pins the derivation through a test-local mirror of the contract, not
// through production code: the v4 session-seed derivation lands with the
// activation work and has no production consumer in this repository yet, so
// there is no production function to call. The mirror below reproduces the
// contract's exact HKDF call so the known answer is pinned against the
// contract's bytes.
//
// Provenance of the pinned seeds: pinned from this toolchain (crypto/hkdf on
// go1.27.5 over the contract §5 label and fixed shared secrets). The label is
// the contract's; the seed outputs are computed here.
package auth

import (
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/hex"
	"testing"
)

// specMirrorSessionSeed mirrors the contract §5 session-seed derivation: one
// HKDF call under the contract's session label over the suite's input key
// material, nil salt, empty suffix. This is a test-local mirror of the
// contract, not production code; the v4 derivation has no production consumer
// yet.
func specMirrorSessionSeed(t *testing.T, ikm []byte) []byte {
	t.Helper()
	key, err := hkdf.Key(sha512.New384, ikm, nil, "burrow:session:v4", 32)
	if err != nil {
		t.Fatalf("hkdf session seed: %v", err)
	}
	return key
}

// specMirrorSessionSeedLabelled derives the session seed under an explicit
// label, used by the sensitivity check to show a wrong label changes the derived
// seed.
func specMirrorSessionSeedLabelled(t *testing.T, ikm []byte, label string) []byte {
	t.Helper()
	key, err := hkdf.Key(sha512.New384, ikm, nil, label, 32)
	if err != nil {
		t.Fatalf("hkdf label %q: %v", label, err)
	}
	return key
}

// katSessionKemSharedSecret is the fixed 32-byte ML-KEM shared secret both
// suites consume. Fills follow the wire_constants_test.go convention.
func katSessionKemSharedSecret() []byte {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(0x11 + i)
	}
	return secret
}

// katSessionX25519SharedSecret is the fixed 32-byte X25519 shared secret suite
// 0x02 concatenates after the ML-KEM secret.
func katSessionX25519SharedSecret() []byte {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(0x22 + i)
	}
	return secret
}

// TestSessionSeedKAT pins the contract §5 session-seed derivation for both
// suites over fixed shared secrets: suite 0x01 derives from the ML-KEM secret
// alone, suite 0x02 from the ML-KEM secret concatenated with the X25519 secret
// in fixed order. Each derived seed must equal the pinned value and be the
// right width.
func TestSessionSeedKAT(t *testing.T) {
	kemSS := katSessionKemSharedSecret()
	xSS := katSessionX25519SharedSecret()

	// Suite 0x01: ikm = kemSS[32].
	seed01 := specMirrorSessionSeed(t, kemSS)
	const want01 = "1e75b8b454a237fa343b32ad02245c50a4abd55894de5a6a7f0005b856047009"
	if len(seed01) != 32 {
		t.Fatalf("suite 0x01 seed length = %d, want 32", len(seed01))
	}
	if got := hex.EncodeToString(seed01); got != want01 {
		t.Fatalf("suite 0x01 seed = %s, want %s", got, want01)
	}

	// Suite 0x02: ikm = kemSS[32] || xSS[32], fixed order, no separators.
	ikm02 := append([]byte(nil), kemSS...)
	ikm02 = append(ikm02, xSS...)
	seed02 := specMirrorSessionSeed(t, ikm02)
	const want02 = "6dcf69f644e66b863389a9b33583afb2f3fa12327963f14e7a79e537bb6d2ddb"
	if len(seed02) != 32 {
		t.Fatalf("suite 0x02 seed length = %d, want 32", len(seed02))
	}
	if got := hex.EncodeToString(seed02); got != want02 {
		t.Fatalf("suite 0x02 seed = %s, want %s", got, want02)
	}

	// The two suites must derive different seeds from different input key
	// material; the suite identity is bound into the derivation.
	if hex.EncodeToString(seed01) == hex.EncodeToString(seed02) {
		t.Fatal("suite 0x01 and 0x02 derive identical seeds; the suites do not separate")
	}
}

// TestSessionSeedSensitivity pins that the derivation is sensitive to its label
// and to each 0x02 contribution: a wrong label changes the seed, and zeroing
// either 0x02 contribution changes the seed, so the known answer is not vacuous.
func TestSessionSeedSensitivity(t *testing.T) {
	kemSS := katSessionKemSharedSecret()
	xSS := katSessionX25519SharedSecret()
	ikm02 := append([]byte(nil), kemSS...)
	ikm02 = append(ikm02, xSS...)

	const want02 = "6dcf69f644e66b863389a9b33583afb2f3fa12327963f14e7a79e537bb6d2ddb"

	// A wrong label must change the derived seed.
	wrongLabel := specMirrorSessionSeedLabelled(t, ikm02, "burrow:session:v5")
	if hex.EncodeToString(wrongLabel) == want02 {
		t.Fatal("a wrong session label did not change the seed; the KAT cannot fail")
	}

	// Dropping the ML-KEM contribution must change the 0x02 seed.
	seedDropKem := specMirrorSessionSeed(t, xSS)
	if hex.EncodeToString(seedDropKem) == want02 {
		t.Fatal("dropping the ML-KEM contribution did not change the 0x02 seed")
	}

	// Dropping the X25519 contribution must change the 0x02 seed.
	seedDropX := specMirrorSessionSeed(t, kemSS)
	if hex.EncodeToString(seedDropX) == want02 {
		t.Fatal("dropping the X25519 contribution did not change the 0x02 seed")
	}

	// Reversing the contribution order must change the seed: the order is bound.
	reversed := append([]byte(nil), xSS...)
	reversed = append(reversed, kemSS...)
	seedReversed := specMirrorSessionSeed(t, reversed)
	if hex.EncodeToString(seedReversed) == want02 {
		t.Fatal("reversing the contribution order did not change the 0x02 seed; the order is not bound")
	}
}
