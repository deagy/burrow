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
// Provenance of the deterministic signature vector: generated HERE by the
// pinned crypto/mldsa module on this toolchain (go1.27.5) from a fixed seed
// and message, and stored in testdata/kat/mldsa87-deterministic.sig.hex. It
// is a regression pin of this module's deterministic path, not an external
// known answer copied from a published vector set; the pin below re-signs the
// same input and compares against the stored answer, and the determinism
// cross-check above (plain build vs pinned FIPS module) is the evidence that
// the stored answer is reproducible. Cross-implementation corroboration
// against a second ML-DSA implementation is a later item. Production signing
// is randomized, so the deterministic path is the only pinned path; the
// randomized path gets a shape/verify pin only.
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
// a fixed seed and message. The pinned fixture is generated here by the module
// (a regression pin, not an external known answer), so the assertions are: the
// fixture bytes are reproduced byte-for-byte, the signature verifies against the
// derived public key (round trip), the signature/public-key sizes equal the
// contract §2 widths, and the negative controls below all refuse — wrong
// message, wrong seed, wrong context, truncated signature. Flipping one seed
// byte changes the signature and turns the pin red, so the pin is not vacuous.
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

	// Negative controls: the signature is bound to its message, its key, its
	// signing context, and its length, so anything that is not exactly it must
	// refuse. Each refusal was measured on this toolchain before the assertion
	// was written; a binding defect turns the matching control red.
	wrongMessage := append([]byte(nil), message...)
	wrongMessage[len(wrongMessage)-1] ^= 0x01
	if err := mldsa.Verify(pk, wrongMessage, signature, nil); err == nil {
		t.Fatal("a signature verified against a wrong message; the message is not bound")
	}

	wrongSeed := katMLDSASeed()
	wrongSeed[0] ^= 0x01
	skWrong, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), wrongSeed)
	if err != nil {
		t.Fatalf("NewPrivateKey (wrong seed): %v", err)
	}
	sigWrong, err := skWrong.SignDeterministic(message, nil)
	if err != nil {
		t.Fatalf("SignDeterministic (wrong seed): %v", err)
	}
	if err := mldsa.Verify(pk, message, sigWrong, nil); err == nil {
		t.Fatal("a signature from a wrong seed verified against this key; the key is not bound")
	}

	ctxSig, err := sk.SignDeterministic(message, &mldsa.Options{Context: "burrow identity ctx"})
	if err != nil {
		t.Fatalf("SignDeterministic (with context): %v", err)
	}
	if err := mldsa.Verify(pk, message, ctxSig, &mldsa.Options{Context: "burrow identity ctx"}); err != nil {
		t.Fatalf("signature does not verify against its own context: %v", err)
	}
	if err := mldsa.Verify(pk, message, ctxSig, &mldsa.Options{Context: "other ctx"}); err == nil {
		t.Fatal("a signature verified under a wrong context; the context is not bound")
	}
	if err := mldsa.Verify(pk, message, ctxSig, nil); err == nil {
		t.Fatal("a context-bound signature verified under an empty context; the context is not bound")
	}

	if err := mldsa.Verify(pk, message, signature[:len(signature)-1], nil); err == nil {
		t.Fatal("a truncated signature verified; the signature length is not checked")
	}
}

// TestMLDSARandomizedSignShapeVerify pins the randomized signing path by shape
// and verification only — it is not a known answer, since production signatures
// are not reproducible: a fixed key and message must produce signatures that
// verify, at the contract §2 widths, and two signings must differ (the
// randomness is real).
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
// under ML-DSA-65 produces signatures that do not verify against an ML-DSA-87
// public key — both at the ML-DSA-65 natural width, where the width mismatch
// alone could explain the refusal, and padded to the ML-DSA-87 width, where the
// length matches and the refusal can only come from the parameter-set binding —
// so a wrong-parameter build turns the known answer red rather than passing
// silently.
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

	// Natural-width case: a ML-DSA-65 key over the same seed must not verify
	// against the ML-DSA-87 public key. The refusal here could be explained by
	// the width mismatch alone — the ML-DSA-65 signature is 3,309 bytes while
	// the ML-DSA-87 signature width is 4,627 — so on its own this case does not
	// prove the parameter set is bound.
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

	// Discriminating case: pad the ML-DSA-65 signature to the full ML-DSA-87
	// signature width so the length matches the 87 verifier's expectation. The
	// refusal can no longer be a length artifact: measured on this toolchain it
	// is "mldsa: invalid signature" — the wrong-parameter signature fails
	// verification against the 87 key at equal width, which is the binding
	// path, not the width check. This case is the new signal: if a build were
	// to accept it, the parameter set would not be bound and the test goes red.
	padded := append([]byte(nil), sig65...)
	padded = append(padded, make([]byte, mldsa.MLDSA87().SignatureSize()-len(sig65))...)
	if len(padded) != mldsa.MLDSA87().SignatureSize() {
		t.Fatalf("padded signature length = %d, want %d", len(padded), mldsa.MLDSA87().SignatureSize())
	}
	if err := mldsa.Verify(pk87, message, padded, nil); err == nil {
		t.Fatal("a padded ML-DSA-65 signature verifies against a ML-DSA-87 key at the full width; the parameter set is not bound")
	}
}
