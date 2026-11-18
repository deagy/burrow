// Degenerate Ed25519 public key policy: one intake check for every place a
// public key enters burrow.
package auth

import (
	"bytes"
	"crypto/ed25519"
	"errors"
)

// identityElementEncoding is the canonical compressed encoding of the Ed25519
// identity element (the neutral element of the group): y = 1, x = 0, sign bit
// 0 — the byte 0x01 followed by 31 zero bytes.
var identityElementEncoding = [ed25519.PublicKeySize]byte{0x01}

// allZeroEncoding is the 32-byte all-zero string: a non-canonical encoding
// (y = 0 is not the y-coordinate of any curve point in the prime-order group)
// that Go's verifier nonetheless decodes to a neutral-element-like point.
var allZeroEncoding = [ed25519.PublicKeySize]byte{}

// ValidatePublicKey rejects the two degenerate Ed25519 public keys burrow
// must never accept: the identity element and the all-zero encoding.
//
// The forge these enable is invisible to ed25519.Verify itself. Verification
// checks [S]B = R + [k]A, with A the public key, R the first half of the
// signature, S the second half, and k = SHA-512(R || A || message) reduced
// mod L. If A is the identity element then [k]A is the identity for EVERY k,
// so k — the only value that binds the signature to the message — drops out
// of the equation entirely. The signature R = identity encoding, S = 0 then
// satisfies [0]B = identity = identity + identity for ANY message: anyone can
// sign anything under the identity public key, without any secret. The probe
// this comment is pinned by (see TestValidatePublicKey) shows
// ed25519.Verify returning true for two different messages under one such
// key/signature pair. The all-zero key behaves the same way at the verifier.
// A key ring, a pinned server-key file, or a wire-presented identity holding
// one of these values therefore verifies forgeries, which is why the check
// runs at every intake, not inside the verify call sites.
//
// Small-order (low-order) points are deliberately accepted. Their subgroup
// collapses the [k]A term to a handful of candidates, which weakens binding
// under a search, but it does not give the message-independent universal
// forgery the identity element does; rejecting them would mean full canonical
// point validation, which needs the non-stdlib edwards25519 package burrow
// stays out of (ruling D6: stdlib crypto only).
func ValidatePublicKey(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("ed25519 public key must be exactly 32 bytes")
	}
	if bytes.Equal(pub, identityElementEncoding[:]) {
		return errors.New("ed25519 public key is the identity element (every signature verifies: R=identity, S=0 for any message)")
	}
	if bytes.Equal(pub, allZeroEncoding[:]) {
		return errors.New("ed25519 public key is the all-zero encoding (no curve point; the same R=identity, S=0 forgery applies)")
	}
	return nil
}
