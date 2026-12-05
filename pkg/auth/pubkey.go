// Degenerate Ed25519 public key policy: one intake check for every place a
// public key enters burrow.
package auth

import (
	"crypto/ed25519"
	"errors"
)

// smallOrderEncodings is the complete masked blocklist of Ed25519 public-key
// encodings that decode to a point of order <= 8 (the small-order subgroup:
// identity, one order-2 point, order-4 points, four order-8 points).
//
// Each entry is a 32-byte little-endian y value with the sign bit of byte 31
// masked off. The mask is what makes the blocklist complete over every
// encoding Go's verifier accepts:
//
//   - The sign bit only selects x vs -x. Negation is (x, y) -> (-x, y), so a
//     point and its negation have the same y and the same order; masking the
//     sign bit blocks both encodings of each point (and the x = 0 variants,
//     where the bit changes nothing).
//   - Go's verifier (unlike strict RFC 8032 decoding) accepts unreduced
//     encodings: the masked 255-bit integer is reduced mod p = 2^255 - 19.
//     The only unreduced masked values that land on small-order points are
//     p and p+1, which reduce to 0 (order 4) and 1 (identity) — larger
//     offsets p+2..p+18 reduce to y = 2..18, none of which is on the curve
//     as a small-order point (they are either not y-coordinates at all or
//     full-order points).
//
// The seven values are derived and verified from the curve equation, not
// copied from memory: TestSmallOrderBlocklistDerivation in
// pkg/auth/pubkey_test.go enumerates the 8-torsion with math/big
// (affine group law over p = 2^255 - 19, d = -121665/121666) and asserts
// that every blocked masked y has order <= 8, that every encoding of every
// enumerated small-order point is blocked, and that sampled real public
// keys have order > 8. The same seven values are the reject list of
// libsodium's ge_frombytes small-order check (its ed25519_ref10
// ge25519_has_small_order blacklist, compared the same masked way).
var smallOrderEncodings = []struct {
	y      [ed25519.PublicKeySize]byte
	reason string
}{
	{
		// y = 0: order 4 (x^2 = -1; sqrt(-1) exists since p = 1 mod 4).
		[ed25519.PublicKeySize]byte{},
		"an all-zero encoding (y = 0), a small-order point of order 4: R = identity, S = 0 verifies about one message in four",
	},
	{
		// y = 1: the identity element.
		[ed25519.PublicKeySize]byte{0x01},
		"the identity element (every signature verifies: R=identity, S=0 for any message)",
	},
	{
		// y = 2707385501144840649318225287225658788936804267575313519463743609750303402022: order 8.
		[ed25519.PublicKeySize]byte{
			0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0,
			0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
			0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39,
			0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
		},
		"a small-order point of order 8: R = identity, S = 0 verifies about one message in eight",
	},
	{
		// y = 55188659117513257062467267217118295137698188065244968500265048394206261417927: order 8.
		[ed25519.PublicKeySize]byte{
			0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
			0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
			0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
			0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
		},
		"a small-order point of order 8: R = identity, S = 0 verifies about one message in eight",
	},
	{
		// y = p - 1 = -1: the order-2 point (0, -1).
		[ed25519.PublicKeySize]byte{
			0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
		},
		"an encoding of y = -1, the small-order point of order 2: R = identity, S = 0 verifies about one message in two",
	},
	{
		// y = p: unreduced alias of 0, order 4.
		[ed25519.PublicKeySize]byte{
			0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
		},
		"an unreduced encoding of y = 0 (the all-zero alias), a small-order point of order 4: R = identity, S = 0 verifies about one message in four",
	},
	{
		// y = p + 1: unreduced alias of the identity element.
		[ed25519.PublicKeySize]byte{
			0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
		},
		"an unreduced encoding of the identity element (every signature verifies: R=identity, S=0 for any message)",
	},
}

// ValidatePublicKey rejects every Ed25519 public-key encoding that decodes to
// a small-order point (order <= 8), which burrow must never accept.
//
// The forge these enable is invisible to ed25519.Verify itself. Verification
// checks [S]B = R + [k]A, with A the public key, R the first half of the
// signature, S the second half, and k = SHA-512(R || A || message) reduced
// mod L. If A is the identity element then [k]A is the identity for EVERY k,
// so k — the only value that binds the signature to the message — drops out
// of the equation entirely. The signature R = identity encoding, S = 0 then
// satisfies [0]B = identity = identity + identity for ANY message: anyone can
// sign anything under the identity public key, without any secret. The probe
// this comment is pinned by (see TestIdentityElementForgeryVerifies) shows
// ed25519.Verify returning true for two different messages under one such
// key/signature pair, for every encoding of the identity point, canonical or
// not. The remaining small-order points weaken binding the same way per
// message: with A of order n, the forgery R = identity, S = 0 verifies
// exactly when k = 0 mod n — about one message in n — so the order-2 point
// forges half of messages, the order-4 point (which is what the all-zero
// encoding decodes to: the earlier note claiming it "behaves the same way"
// as the identity and represents "no curve point" was imprecise; it is a
// real curve point of order 4) about one in four, and the order-8 points
// about one in eight. A key ring, a pinned server-key file, or a
// wire-presented identity holding one of these values therefore verifies
// forgeries, which is why the check runs at every intake, not inside the
// verify call sites.
//
// This closes an earlier deferral, which
// accepted small-order points on the belief that rejecting them needed full
// canonical point validation through the non-stdlib edwards25519 package.
// It does not: the small-order test is a masked byte comparison against the
// seven encodings above — stdlib-only pure byte arithmetic, exactly the
// check libsodium performs in ge_frombytes. (Non-canonical encodings of
// FULL-ORDER points, e.g. y = p + k for k in 2..18, remain accepted: they
// bind like any other point, and Go's verifier accepts them anyway.)
func ValidatePublicKey(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("ed25519 public key must be exactly 32 bytes")
	}
	var masked [ed25519.PublicKeySize]byte
	copy(masked[:], pub)
	masked[31] &= 0x7f // the sign bit selects x vs -x; same point order either way
	for _, e := range smallOrderEncodings {
		if masked == e.y {
			return errors.New("ed25519 public key is " + e.reason)
		}
	}
	return nil
}

// Note: this is stricter than the earlier review ruling on identity
// elements (reject the identity element
// (order 1) at every public-key intake; full small-order rejection via
// filippo.io/edwards25519 was deferred). The code now rejects all seven small-order
// encodings with stdlib-only byte arithmetic, so no dependency is needed for the
// full check; the deferral is moot.
