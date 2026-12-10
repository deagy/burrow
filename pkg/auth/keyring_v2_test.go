package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"strings"
	"testing"
)

// TestKeyRingV2AcceptsRealBundleRoundTrip pins the accepted v2 shape: a ring
// whose bundle is real identity material (ExportClientBundle's derivation)
// parses, and Bundle() hands back the exact bytes. The component-size pin
// keeps the bundle's ML-DSA figure tied to the constructor's figure.
func TestKeyRingV2AcceptsRealBundleRoundTrip(t *testing.T) {
	if bundleSize-ed25519.PublicKeySize != mldsa.MLDSA87().PublicKeySize() {
		t.Fatalf("bundle ML-DSA figure = %d, want %d", bundleSize-ed25519.PublicKeySize, mldsa.MLDSA87().PublicKeySize())
	}
	master := bytes.Repeat([]byte{0x77}, 32)
	bundle, err := ExportClientBundle(master)
	if err != nil {
		t.Fatalf("derive fixture bundle: %v", err)
	}
	doc := v2RingJSON([]string{v2EntryJSON("laptop", hex.EncodeToString(bundle), "10.66.0.2", "fd66::2")})
	ring, err := ParseKeyRingV2([]byte(doc))
	if err != nil {
		t.Fatalf("valid v2 ring refused: %v", err)
	}
	got, ok := ring.Bundle("laptop")
	if !ok || !bytes.Equal(got, bundle) {
		t.Fatalf("Bundle round-trip mismatch (ok=%v)", ok)
	}
}

// TestKeyRingV2RefusesAllZeroMLDSAPub pins that an all-zero ML-DSA half is
// refused at parse time. The stdlib constructor only length-checks its input,
// so the parser must reject the degenerate encoding itself rather than rely
// on the constructor.
func TestKeyRingV2RefusesAllZeroMLDSAPub(t *testing.T) {
	edPub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	bundle := append(make([]byte, bundleSize-ed25519.PublicKeySize), edPub...)
	doc := v2RingJSON([]string{v2EntryJSON("laptop", hex.EncodeToString(bundle), "10.66.0.2", "fd66::2")})
	_, err := ParseKeyRingV2([]byte(doc))
	if err == nil {
		t.Fatal("all-zero ML-DSA component accepted, want refusal")
	}
	if !strings.Contains(err.Error(), `"laptop"`) || !strings.Contains(err.Error(), "ML-DSA") {
		t.Errorf("error = %q, want it to name the client and the ML-DSA half", err.Error())
	}
	if !strings.Contains(strings.ToLower(err.Error()), "zero") {
		t.Errorf("error = %q, want degenerate-key wording", err.Error())
	}
}

// TestKeyRingV2RefusesAllZeroEd25519Pub pins that an all-zero ed25519 half is
// refused at parse time through the same validator the v1 loader uses.
func TestKeyRingV2RefusesAllZeroEd25519Pub(t *testing.T) {
	master := bytes.Repeat([]byte{0x77}, 32)
	bundle, err := ExportClientBundle(master)
	if err != nil {
		t.Fatalf("derive fixture bundle: %v", err)
	}
	zeroed := append(append([]byte(nil), bundle[:bundleSize-ed25519.PublicKeySize]...), make([]byte, ed25519.PublicKeySize)...)
	doc := v2RingJSON([]string{v2EntryJSON("laptop", hex.EncodeToString(zeroed), "10.66.0.2", "fd66::2")})
	_, err = ParseKeyRingV2([]byte(doc))
	if err == nil {
		t.Fatal("all-zero ed25519 component accepted, want refusal")
	}
	if !strings.Contains(err.Error(), `"laptop"`) || !strings.Contains(err.Error(), "ed25519") || !strings.Contains(err.Error(), "all-zero") {
		t.Errorf("error = %q, want it to name the client, the ed25519 half, and the degenerate encoding", err.Error())
	}
}

// TestKeyRingV2RefusesWrongLengthMLDSAPub pins the per-component length rule:
// the ML-DSA half must carry exactly the constructor's figure. Through the
// public parser a 2,624-byte bundle always splits to exactly 2592/32, so this
// rule is exercised at the component validator itself.
func TestKeyRingV2RefusesWrongLengthMLDSAPub(t *testing.T) {
	err := validateV2MLDSAPub("laptop", make([]byte, bundleSize-ed25519.PublicKeySize-1))
	if err == nil {
		t.Fatal("wrong-length ML-DSA component accepted, want refusal")
	}
	want := `auth: v2 public key for "laptop": ML-DSA-87 component is 2591 bytes, want 2592`
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

// TestKeyRingV2RefusesTruncatedBundle pins the existing byte-count refusal: a
// bundle short of the contract figure refuses with the parser's own count
// message, before either half is validated.
func TestKeyRingV2RefusesTruncatedBundle(t *testing.T) {
	short := strings.Repeat("ab", bundleSize-1) // 2,623 bytes
	doc := v2RingJSON([]string{v2EntryJSON("laptop", short, "10.66.0.2", "fd66::2")})
	_, err := ParseKeyRingV2([]byte(doc))
	if err == nil {
		t.Fatal("truncated bundle accepted, want refusal")
	}
	want := `auth: v2 public key for "laptop" is 2623 bytes, want 2624`
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}
