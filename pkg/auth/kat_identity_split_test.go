// Known-answer test for the identity-key split, the derivation that turns ONE
// 32-byte master seed into the ML-DSA-87 and Ed25519 identity seeds (track
// AGP4). The byte authority is PRDs/pq-wire-contract-2026-12-09.md §2:
//
//	ml_dsa_seed   = hkdf.Key(sha512.New384, masterSeed, nil, "burrow:identity:v4:ml-dsa-87", 32)
//	ed25519_seed  = hkdf.Key(sha512.New384, masterSeed, nil, "burrow:identity:v4:ed25519", 32)
//
// The split uses crypto/hkdf, never the expand package's key derivation. The domain-separation labels are the point of the pin: changing one
// label must change the derived seed, so the known answer is sensitive to the
// labels rather than passing no matter what.
//
// This file pins the derivation through a test-local mirror of the contract and
// against the production consumer that already performs the same split:
// auth.ExportClientBundle (load.go) derives the ML-DSA-87/Ed25519 identity
// seeds from one master seed under the contract's domain-separation labels and
// returns the public bundle. The mirror below reproduces the contract's exact
// HKDF call, and the equality pin at the bottom of this file checks that the
// mirror's derived keys reproduce the production derivation.
//
// Provenance of the pinned seeds: generated HERE by crypto/hkdf on this
// toolchain (go1.27.5) over the contract's labels and a fixed master seed — the
// labels are the contract's, the seed outputs are computed here, so the pinned
// values are a regression pin of this derivation, not external known answers
// copied from a published vector set.
package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/hex"
	"testing"
)

// specMirrorIdentitySplit mirrors the contract §2 identity-key split: it derives
// the ML-DSA-87 and Ed25519 identity seeds from one master seed with the
// contract's domain-separation labels. This is a test-local mirror of the
// contract; the production consumer of the same split is auth.ExportClientBundle
// in load.go, which the equality pin below compares against.
func specMirrorIdentitySplit(t *testing.T, masterSeed []byte) (mlDsaSeed, ed25519Seed []byte) {
	t.Helper()
	var err error
	mlDsaSeed, err = hkdf.Key(sha512.New384, masterSeed, nil, "burrow:identity:v4:ml-dsa-87", 32)
	if err != nil {
		t.Fatalf("hkdf ML-DSA identity seed: %v", err)
	}
	ed25519Seed, err = hkdf.Key(sha512.New384, masterSeed, nil, "burrow:identity:v4:ed25519", 32)
	if err != nil {
		t.Fatalf("hkdf Ed25519 identity seed: %v", err)
	}
	return mlDsaSeed, ed25519Seed
}

// specMirrorIdentitySplitLabelled derives one identity seed under an explicit
// label, used by the sensitivity check to show a wrong domain-separation label
// changes the derived seed.
func specMirrorIdentitySplitLabelled(t *testing.T, masterSeed []byte, label string) []byte {
	t.Helper()
	key, err := hkdf.Key(sha512.New384, masterSeed, nil, label, 32)
	if err != nil {
		t.Fatalf("hkdf label %q: %v", label, err)
	}
	return key
}

// katIdentityMasterSeed is the fixed 32-byte master seed the identity split is
// pinned against. Fills follow the wire_constants_test.go convention.
func katIdentityMasterSeed() []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(0x42 + i)
	}
	return seed
}

// TestIdentitySplitKAT pins the contract §2 identity-key split over a fixed
// master seed. The pinned seed values are generated here by crypto/hkdf over
// the contract's labels — a regression pin, not an external known answer. Both
// derived identity seeds must equal the pinned values, and each must be the
// right width. Changing one domain-separation label changes the derived seed
// and turns the pin red, so the pin is sensitive to the labels.
func TestIdentitySplitKAT(t *testing.T) {
	masterSeed := katIdentityMasterSeed()
	if len(masterSeed) != 32 {
		t.Fatalf("master seed length = %d, want 32", len(masterSeed))
	}

	mlDsaSeed, ed25519Seed := specMirrorIdentitySplit(t, masterSeed)

	const wantMLDsa = "d56bed90498fb99887127baed267982600c789e9e277a493017dc4d2ddef6db9"
	const wantEd25519 = "f7f03f4087ec42d9dc193edbd460f87c268fb5af65153e870589f144b8573bfa"

	if len(mlDsaSeed) != 32 {
		t.Fatalf("ML-DSA identity seed length = %d, want 32", len(mlDsaSeed))
	}
	if len(ed25519Seed) != 32 {
		t.Fatalf("Ed25519 identity seed length = %d, want 32", len(ed25519Seed))
	}
	if got := hex.EncodeToString(mlDsaSeed); got != wantMLDsa {
		t.Fatalf("ML-DSA identity seed = %s, want %s", got, wantMLDsa)
	}
	if got := hex.EncodeToString(ed25519Seed); got != wantEd25519 {
		t.Fatalf("Ed25519 identity seed = %s, want %s", got, wantEd25519)
	}
}

// TestIdentitySplitLabelSensitivity pins that the domain-separation labels
// carry the pin: deriving the ML-DSA seed under a wrong label produces a
// different seed than the pinned one, so a label bump turns the known answer red
// rather than passing silently.
func TestIdentitySplitLabelSensitivity(t *testing.T) {
	masterSeed := katIdentityMasterSeed()
	mlDsaSeed, ed25519Seed := specMirrorIdentitySplit(t, masterSeed)
	const wantMLDsa = "d56bed90498fb99887127baed267982600c789e9e277a493017dc4d2ddef6db9"

	// A wrong parameter-set label must change the derived seed.
	wrong := specMirrorIdentitySplitLabelled(t, masterSeed, "burrow:identity:v4:ml-dsa-65")
	if hex.EncodeToString(wrong) == wantMLDsa {
		t.Fatal("a wrong domain-separation label did not change the ML-DSA seed; the KAT cannot fail")
	}

	// The two contract labels must produce distinct seeds from one master seed.
	if hex.EncodeToString(mlDsaSeed) == hex.EncodeToString(ed25519Seed) {
		t.Fatal("the two identity labels produce identical seeds; the domain tags do not separate")
	}
}

// TestIdentitySplitMirrorReproducesProductionDerivation pins that the mirror
// derives exactly what production derives: auth.ExportClientBundle (load.go)
// performs the same contract §2 split over the same master seed, so the public
// keys built from the mirror's identity seeds must equal the two halves of the
// production bundle. Changing a production domain-separation label moves the
// bundle's halves while the mirror's stay put, turning this pin red.
func TestIdentitySplitMirrorReproducesProductionDerivation(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)

	masterSeed := katIdentityMasterSeed()
	mlDsaSeed, ed25519Seed := specMirrorIdentitySplit(t, masterSeed)

	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mlDsaSeed)
	if err != nil {
		t.Fatalf("NewPrivateKey ML-DSA-87 from mirror seed: %v", err)
	}
	mlPub := mlPriv.Public().(*mldsa.PublicKey).Bytes()
	edPriv := ed25519.NewKeyFromSeed(ed25519Seed)
	edPub := edPriv.Public().(ed25519.PublicKey)

	bundle, err := ExportClientBundle(masterSeed)
	if err != nil {
		t.Fatalf("ExportClientBundle: %v", err)
	}
	if len(bundle) != bundleSize {
		t.Fatalf("production bundle = %d bytes, want %d", len(bundle), bundleSize)
	}
	if !bytes.Equal(bundle[:bundleSize-ed25519.PublicKeySize], mlPub) {
		t.Fatal("the production bundle's ML-DSA half differs from the mirror-derived key; the mirror no longer reproduces the production split")
	}
	if !bytes.Equal(bundle[bundleSize-ed25519.PublicKeySize:], edPub) {
		t.Fatal("the production bundle's Ed25519 half differs from the mirror-derived key; the mirror no longer reproduces the production split")
	}
}
