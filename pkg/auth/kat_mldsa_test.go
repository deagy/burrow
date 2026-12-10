// Known-answer tests for ML-DSA-87, the post-quantum signature algorithm the
// v4 identity layer requires (track AGP4). The byte authority for the v4 suite
// is PRDs/pq-wire-contract-2026-12-09.md §2: ML-DSA-87 public key 2592 bytes,
// signature 4627 bytes, seed 32 bytes.
//
// Availability of crypto/mldsa on this toolchain (go1.27.5, linux/arm64),
// established by compiling and running, not assumed:
//
//   - Plain build (no GOFIPS140): fips140.Version() == "latest", module not
//     enabled; crypto/mldsa GenerateKey/SignDeterministic SUCCEED (sig 4627,
//     pk 2592). No FIPS module selection is required for the default posture.
//   - GOFIPS140=v1.26.0 (the module pinned in the Makefile's FIPS_MODULE):
//     crypto/mldsa SUCCEEDS; the deterministic signature is byte-identical to
//     the plain build.
//   - GOFIPS140=v1.0.0: crypto/mldsa refuses with the verbatim error
//     "mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0". The
//     tests below skip in that posture rather than fail, because the refusal is
//     the documented module behavior, not a known-answer mismatch.
//
// Provenance of the deterministic signature vector: pinned from this toolchain.
// FIPS 204 publishes no ML-DSA known-answer vectors, so there is no published
// vector to copy; the signature is computed by crypto/mldsa on go1.27.5 from a
// fixed seed and message and stored in testdata/kat/mldsa87-deterministic.sig.hex.
// Production signing is randomized, so only the deterministic path is pinned as
// a known answer; the randomized path gets a shape/verify pin only.
package auth

import (
	"crypto/fips140"
	"crypto/mldsa"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// katDir is where the AGP4 primitive known-answer fixtures live, kept distinct
// from testdata/goldens (which the wire-freeze gate tracks for codec fixtures).
var katDir = filepath.Join("testdata", "kat")

// katReadSigHex reads a known-answer signature fixture and decodes it. Fixtures
// are one hex line per row with a trailing newline, so the read trims space.
func katReadSigHex(t *testing.T, file string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(katDir, file))
	if err != nil {
		t.Fatalf("read KAT fixture %s: %v", file, err)
	}
	buf, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("KAT fixture %s is not hex: %v", file, err)
	}
	return buf
}

// katSkipIfMLDSAUnavailable skips the ML-DSA known-answer tests when the
// selected FIPS module declines crypto/mldsa, which module v1.0.0 does. The
// decision is driven by the refusal itself rather than by a module-version
// string, so a version bump cannot turn a skip into a misleading failure or a
// failure into a silent skip. On every posture where the module accepts the
// algorithm (latest, v1.26.0) the tests run.
func katSkipIfMLDSAUnavailable(t *testing.T) {
	t.Helper()
	if _, err := mldsa.GenerateKey(mldsa.MLDSA87()); err != nil &&
		strings.Contains(err.Error(), "unavailable in FIPS 140-3") {
		t.Skip("crypto/mldsa is unavailable under the selected FIPS module " + fips140.Version() +
			"; the known-answer pin runs under the latest or v1.26.0 module")
	}
}

// katMLDSASeed is the fixed 32-byte seed the deterministic known answer is
// pinned against. Fills follow the wire_constants_test.go convention.
func katMLDSASeed() []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(0xA0 + i)
	}
	return seed
}

// katMLDSAMessage is the fixed message the deterministic known answer signs.
func katMLDSAMessage() []byte {
	return []byte("burrow AGP4 ML-DSA-87 deterministic known-answer")
}

// TestMLDSADeterministicSignKAT pins the deterministic ML-DSA-87 signature over
// a fixed seed and message: SignDeterministic must reproduce the pinned fixture
// byte-for-byte, the signature must verify against the derived public key, and
// the signature/public-key sizes must equal the contract §2 widths. Flipping one
// seed byte changes the signature and turns the pin red, so the known answer is
// not vacuous.
func TestMLDSADeterministicSignKAT(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)

	seed := katMLDSASeed()
	message := katMLDSAMessage()

	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pk := sk.Public().(*mldsa.PublicKey)

	signature, err := sk.SignDeterministic(message, nil)
	if err != nil {
		t.Fatalf("SignDeterministic: %v", err)
	}

	// Contract §2 widths, measured on this toolchain.
	if len(signature) != mldsa.MLDSA87().SignatureSize() {
		t.Fatalf("signature length = %d, want %d", len(signature), mldsa.MLDSA87().SignatureSize())
	}
	if len(pk.Bytes()) != mldsa.MLDSA87().PublicKeySize() {
		t.Fatalf("public key length = %d, want %d", len(pk.Bytes()), mldsa.MLDSA87().PublicKeySize())
	}
	if len(signature) != 4627 || len(pk.Bytes()) != 2592 {
		t.Fatalf("ML-DSA-87 sizes drift from the contract: sig=%d pk=%d, want sig=4627 pk=2592",
			len(signature), len(pk.Bytes()))
	}

	// The deterministic signature must equal the pinned fixture.
	want := katReadSigHex(t, "mldsa87-deterministic.sig.hex")
	if hex.EncodeToString(signature) != hex.EncodeToString(want) {
		t.Fatalf("deterministic signature does not match the pinned fixture (got %d bytes, want %d)",
			len(signature), len(want))
	}

	// The pinned signature must verify against the derived public key.
	if err := mldsa.Verify(pk, message, signature, nil); err != nil {
		t.Fatalf("deterministic signature does not verify: %v", err)
	}
}

// TestMLDSARandomizedSignShapeVerify pins the randomized signing path by shape
// and verification only, since production signatures are not reproducible: a
// fixed key and message must produce signatures that verify, at the contract §2
// widths, and two signings must differ (the randomness is real).
func TestMLDSARandomizedSignShapeVerify(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)

	seed := katMLDSASeed()
	message := katMLDSAMessage()

	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	pk := sk.Public().(*mldsa.PublicKey)

	if len(seed) != 32 {
		t.Fatalf("seed length = %d, want 32", len(seed))
	}

	first, err := sk.Sign(nil, message, nil)
	if err != nil {
		t.Fatalf("Sign (first): %v", err)
	}
	second, err := sk.Sign(nil, message, nil)
	if err != nil {
		t.Fatalf("Sign (second): %v", err)
	}

	if len(first) != 4627 || len(second) != 4627 {
		t.Fatalf("randomized signature widths drift: %d and %d, want 4627", len(first), len(second))
	}
	if err := mldsa.Verify(pk, message, first, nil); err != nil {
		t.Fatalf("first randomized signature does not verify: %v", err)
	}
	if err := mldsa.Verify(pk, message, second, nil); err != nil {
		t.Fatalf("second randomized signature does not verify: %v", err)
	}
	if hex.EncodeToString(first) == hex.EncodeToString(second) {
		t.Fatal("two randomized signatures are identical; the signing path is not actually randomized")
	}
}

// TestMLDSAParameterSetSensitivity pins that the parameter set matters: signing
// under ML-DSA-65 produces a signature that does not verify against an ML-DSA-87
// public key, so a wrong-parameter build turns the known answer red rather than
// passing silently.
func TestMLDSAParameterSetSensitivity(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)

	seed := katMLDSASeed()
	message := katMLDSAMessage()

	sk87, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		t.Fatalf("NewPrivateKey ML-DSA-87: %v", err)
	}
	pk87 := sk87.Public().(*mldsa.PublicKey)

	sig87, err := sk87.SignDeterministic(message, nil)
	if err != nil {
		t.Fatalf("SignDeterministic ML-DSA-87: %v", err)
	}
	if err := mldsa.Verify(pk87, message, sig87, nil); err != nil {
		t.Fatalf("ML-DSA-87 signature does not verify against its own key: %v", err)
	}

	// A ML-DSA-65 key over the same seed must not verify against the ML-DSA-87
	// public key: the parameter set is bound into the signature.
	sk65, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatalf("NewPrivateKey ML-DSA-65: %v", err)
	}
	sig65, err := sk65.SignDeterministic(message, nil)
	if err != nil {
		t.Fatalf("SignDeterministic ML-DSA-65: %v", err)
	}
	if err := mldsa.Verify(pk87, message, sig65, nil); err == nil {
		t.Fatal("a ML-DSA-65 signature verifies against a ML-DSA-87 key; the parameter set is not bound")
	}
}
