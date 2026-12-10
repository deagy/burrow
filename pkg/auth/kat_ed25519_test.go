// Known-answer tests for Ed25519, the signature algorithm the v3/v4 identity
// layer uses (track AGP4). The vectors below are the published RFC 8032 §7.1
// test vectors, used verbatim: a published vector is never edited to match
// what this toolchain produces. If Go's crypto/ed25519 ever disagreed with a
// published vector, that disagreement would be a finding to report, not a
// vector to rewrite.
//
// Provenance of every vector here: published (RFC 8032 §7.1), not pinned from
// this toolchain. The RFC numbers the empty-message case TEST 1, the single
// byte 0x72 TEST 2, and the two-byte message af82 TEST 3.
package auth

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

// ed25519Vector is one published RFC 8032 §7.1 known-answer case: a fixed
// secret key, a fixed message, and the published signature over it.
type ed25519Vector struct {
	name      string
	secret    string // hex, 32 bytes
	public    string // hex, 32 bytes
	message   string // hex
	signature string // hex, 64 bytes
}

// TestEd25519RFC8032Vectors pins the published RFC 8032 §7.1 vectors: for each
// case the public key derived from the secret key, the signature over the
// message, and the verification of that signature must all equal the published
// bytes. A mutation of any vector byte (secret, message, or signature) turns
// the corresponding case red, so the pin cannot pass vacuously.
func TestEd25519RFC8032Vectors(t *testing.T) {
	vectors := []ed25519Vector{
		{
			// RFC 8032 TEST 1: empty message.
			name:      "TEST 1 empty message",
			secret:    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
			public:    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
			message:   "",
			signature: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
		},
		{
			// RFC 8032 TEST 2: single byte 0x72.
			name:      "TEST 2 single byte 0x72",
			secret:    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
			public:    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
			message:   "72",
			signature: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
		},
		{
			// RFC 8032 TEST 3: two bytes af82.
			name:      "TEST 3 two bytes af82",
			secret:    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
			public:    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
			message:   "af82",
			signature: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
		},
	}

	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			secret, err := hex.DecodeString(v.secret)
			if err != nil {
				t.Fatalf("decode secret: %v", err)
			}
			message, err := hex.DecodeString(v.message)
			if err != nil {
				t.Fatalf("decode message: %v", err)
			}

			// The public key derived from the published secret key must equal
			// the published public key.
			privateKey := ed25519.NewKeyFromSeed(secret)
			publicKey := privateKey.Public().(ed25519.PublicKey)
			if hex.EncodeToString(publicKey) != v.public {
				t.Fatalf("public key = %s, want %s", hex.EncodeToString(publicKey), v.public)
			}

			// The signature over the published message must equal the published
			// signature, and must verify against the published public key.
			signature := ed25519.Sign(privateKey, message)
			if hex.EncodeToString(signature) != v.signature {
				t.Fatalf("signature = %s, want %s", hex.EncodeToString(signature), v.signature)
			}
			if !ed25519.Verify(publicKey, message, signature) {
				t.Fatal("published signature does not verify against the published public key")
			}
		})
	}
}

// TestEd25519VectorSensitivity pins that each published vector is not vacuous:
// flipping one byte of the message changes the signature, so the KAT above
// would go red on a wrong message rather than passing no matter what.
func TestEd25519VectorSensitivity(t *testing.T) {
	// RFC 8032 TEST 2 inputs, with the message byte flipped.
	secret, err := hex.DecodeString("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	message := []byte{0x72}
	published := "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"

	base := ed25519.Sign(ed25519.NewKeyFromSeed(secret), message)
	if hex.EncodeToString(base) != published {
		t.Fatalf("baseline signature = %s, want %s", hex.EncodeToString(base), published)
	}

	mutated := append([]byte(nil), message...)
	mutated[0] ^= 0xff
	changed := ed25519.Sign(ed25519.NewKeyFromSeed(secret), mutated)
	if hex.EncodeToString(changed) == published {
		t.Fatal("flipping the message byte did not change the signature; the KAT cannot fail")
	}
}
