// Known-answer test for the v4 session-seed derivation. The byte authority is
// PRDs/pq-wire-contract-2026-12-09.md §5: ONE HKDF call per suite,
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
// The pins are held against PRODUCTION, deriveV4SessionSeed, so the function
// that will sign real sessions is the thing under test. A test-local mirror of
// the contract's HKDF call is kept alongside it and the two must agree: the
// mirror is what proves production implements the contract's bytes rather than
// merely being self-consistent, and production alone could not say which of the
// two had drifted.
//
// Provenance of the pinned seeds: pinned from this toolchain (crypto/hkdf on
// go1.27.5 over the contract §5 label and fixed shared secrets). The label is
// the contract's; the seed outputs are computed here.
package auth

import (
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"testing"
)

// specMirrorSessionSeed mirrors the contract §5 session-seed derivation: one
// HKDF call under the contract's session label over the suite's input key
// material, nil salt, empty suffix. This is a test-local mirror of the
// contract, not production code; TestSessionSeedMatchesContractMirror is what
// ties it to production.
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
// seed. Production takes no label argument — the label is fixed inside it — so
// label sensitivity can only be shown against the mirror.
func specMirrorSessionSeedLabelled(t *testing.T, ikm []byte, label string) []byte {
	t.Helper()
	key, err := hkdf.Key(sha512.New384, ikm, nil, label, 32)
	if err != nil {
		t.Fatalf("hkdf label %q: %v", label, err)
	}
	return key
}

// mustV4SessionSeed calls the production derivation. Production zeroizes the
// secrets it consumes, so the copies go in and the caller's values survive for
// the next row; a test that passed its fixtures directly would silently test
// with zeroed input after the first call.
func mustV4SessionSeed(t *testing.T, suiteFlags byte, kemSharedSecret, xSharedSecret []byte) []byte {
	t.Helper()
	kem := append([]byte(nil), kemSharedSecret...)
	x := append([]byte(nil), xSharedSecret...)
	seed, err := deriveV4SessionSeed(suiteFlags, kem, x, nil)
	if err != nil {
		t.Fatalf("deriveV4SessionSeed(suite 0x%02x): %v", suiteFlags, err)
	}
	return seed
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
// in fixed order. Each derived seed must equal the pinned value and be the right
// width.
func TestSessionSeedKAT(t *testing.T) {
	kemSS := katSessionKemSharedSecret()
	xSS := katSessionX25519SharedSecret()

	const want01 = "1e75b8b454a237fa343b32ad02245c50a4abd55894de5a6a7f0005b856047009"
	const want02 = "6dcf69f644e66b863389a9b33583afb2f3fa12327963f14e7a79e537bb6d2ddb"

	// Suite 0x01: ikm = kemSS[32].
	seed01 := mustV4SessionSeed(t, suiteIDMLKEM1024, kemSS, nil)
	if len(seed01) != 32 {
		t.Fatalf("suite 0x01 seed length = %d, want 32", len(seed01))
	}
	if got := hex.EncodeToString(seed01); got != want01 {
		t.Fatalf("suite 0x01 seed = %s, want %s", got, want01)
	}

	// Suite 0x02: ikm = kemSS[32] || xSS[32], fixed order, no separators.
	seed02 := mustV4SessionSeed(t, suiteIDHybrid, kemSS, xSS)
	if len(seed02) != 32 {
		t.Fatalf("suite 0x02 seed length = %d, want 32", len(seed02))
	}
	if got := hex.EncodeToString(seed02); got != want02 {
		t.Fatalf("suite 0x02 seed = %s, want %s", got, want02)
	}

	// The presentation and chaining flags ride in the same byte as the suite
	// identifier and must not move the derivation: they are negotiated
	// behaviour, not key material, and the transcript already binds them.
	if got := hex.EncodeToString(mustV4SessionSeed(t, suiteIDHybrid|suiteFlagPresentationRequest, kemSS, xSS)); got != want02 {
		t.Errorf("suite 0x%02x seed = %s, want the suite 0x02 answer %s", suiteIDHybrid|suiteFlagPresentationRequest, got, want02)
	}

	// The two suites must derive different seeds from different input key
	// material; the suite identity is bound into the derivation.
	if hex.EncodeToString(seed01) == hex.EncodeToString(seed02) {
		t.Fatal("suite 0x01 and 0x02 derive identical seeds; the suites do not separate")
	}
}

// TestSessionSeedMatchesContractMirror asserts production and the test-local
// contract mirror agree, for both suites. Either side alone is a tautology: the
// mirror cannot catch production drifting from the contract, and production
// cannot catch the contract reading changing.
func TestSessionSeedMatchesContractMirror(t *testing.T) {
	kemSS := katSessionKemSharedSecret()
	xSS := katSessionX25519SharedSecret()
	ikm02 := append(append([]byte(nil), kemSS...), xSS...)

	for _, test := range []struct {
		name       string
		suiteFlags byte
		xSS        []byte
		mirrorIKM  []byte
	}{
		{"suite 0x01", suiteIDMLKEM1024, nil, kemSS},
		{"suite 0x02", suiteIDHybrid, xSS, ikm02},
	} {
		t.Run(test.name, func(t *testing.T) {
			production := mustV4SessionSeed(t, test.suiteFlags, kemSS, test.xSS)
			mirror := specMirrorSessionSeed(t, test.mirrorIKM)
			if hex.EncodeToString(production) != hex.EncodeToString(mirror) {
				t.Errorf("production seed %x, contract mirror %x", production, mirror)
			}
		})
	}
}

// TestSessionSeedSuiteContradictionsRefused pins that production refuses a
// shared-secret shape the negotiated suite does not carry, rather than deriving
// a seed from material the peer never sent. A suite that silently ignores an
// absent or extra contribution would let the two peers derive different secrets
// and still agree on a seed nobody authenticated.
func TestSessionSeedSuiteContradictionsRefused(t *testing.T) {
	kemSS := katSessionKemSharedSecret()
	xSS := katSessionX25519SharedSecret()
	short := make([]byte, seedSize-1)
	long := make([]byte, seedSize+1)

	for _, test := range []struct {
		name       string
		suiteFlags byte
		kemSS      []byte
		xSS        []byte
	}{
		{"0x01 carrying an x25519 secret", suiteIDMLKEM1024, kemSS, xSS},
		{"0x02 without an x25519 secret", suiteIDHybrid, kemSS, nil},
		{"0x02 with a short x25519 secret", suiteIDHybrid, kemSS, short},
		{"0x02 with a long x25519 secret", suiteIDHybrid, kemSS, long},
		{"short KEM secret", suiteIDMLKEM1024, short, nil},
		{"long KEM secret", suiteIDHybrid, long, xSS},
		{"absent KEM secret", suiteIDHybrid, nil, xSS},
	} {
		t.Run(test.name, func(t *testing.T) {
			seed, err := deriveV4SessionSeed(test.suiteFlags, test.kemSS, test.xSS, nil)
			if err == nil {
				t.Fatalf("derived %x from a suite/secret mismatch", seed)
			}
			if !errors.Is(err, ErrKey) {
				t.Errorf("refusal = %v, want ErrKey", err)
			}
		})
	}
}

// TestSessionSeedSensitivity pins that the production derivation is sensitive to
// each 0x02 contribution and to the contribution order, so the known answer is
// not vacuous. Label sensitivity is the one row that runs against the mirror,
// because production fixes the label internally.
func TestSessionSeedSensitivity(t *testing.T) {
	kemSS := katSessionKemSharedSecret()
	xSS := katSessionX25519SharedSecret()
	ikm02 := append(append([]byte(nil), kemSS...), xSS...)

	const want02 = "6dcf69f644e66b863389a9b33583afb2f3fa12327963f14e7a79e537bb6d2ddb"

	// A wrong label must change the derived seed.
	wrongLabel := specMirrorSessionSeedLabelled(t, ikm02, "burrow:session:v5")
	if hex.EncodeToString(wrongLabel) == want02 {
		t.Fatal("a wrong session label did not change the seed; the KAT cannot fail")
	}

	// The mirror's view of a 32-byte ikm that carries only the X25519 half must
	// differ from the answer; production refuses that shape outright, which is
	// the stronger statement and is pinned in its own test.
	if hex.EncodeToString(specMirrorSessionSeed(t, xSS)) == want02 {
		t.Fatal("dropping the ML-KEM contribution did not change the 0x02 seed")
	}

	// Zeroing the X25519 contribution must change the production seed, so the
	// hybrid half is in the input and not merely accepted. An absent half is a
	// different case — production refuses it outright, pinned in its own test —
	// so this row supplies the width and not the value.
	zeroed := make([]byte, seedSize)
	if got := hex.EncodeToString(mustV4SessionSeed(t, suiteIDHybrid, kemSS, zeroed)); got == want02 {
		t.Fatal("an all-zero x25519 contribution did not change the 0x02 seed")
	}

	// Reversing the contribution order must change the seed: the order is bound.
	if got := hex.EncodeToString(mustV4SessionSeed(t, suiteIDHybrid, xSS, kemSS)); got == want02 {
		t.Fatal("reversing the contribution order did not change the 0x02 seed; the order is not bound")
	}
}
