// x25519.go carries the X25519 half of the hybrid suite: one ephemeral key
// pair, the peer shared secret, and burrow's own refusal of hostile peer public
// keys. The shared secret is a second contribution to the derivation in
// hybrid.go; PRDs/pq-wire-contract-2026-12-09.md §4/§5 is the byte authority
// for where the public key travels and what the secret is mixed into. Both the
// handshake and every rekey epoch reach the curve through this file, so a peer
// encoding refused at handshake is refused the same way at rekey.
//
// Why X25519 rides alongside ML-KEM-1024 at all, stated once here because the
// answer changes what the hybrid is allowed to claim: X25519 is a hedge against
// a CLASSICAL break of ML-KEM — a break of the module-lattice assumption, by
// ordinary mathematics — and NOT a second quantum backstop. Curve25519 key
// agreement falls to a quantum adversary running Shor's algorithm, so the
// suite's post-quantum claim rests on ML-KEM-1024 and ML-DSA-87 alone, and no
// comment, document or status output may describe the X25519 contribution as
// carrying a quantum property.
//
// The refusal posture below follows contract §5 exactly. A clamped X25519
// scalar is always a multiple of 8, so every peer encoding whose point has
// order dividing 8 — on the curve or on its twist — multiplies to the identity,
// whose encoding is all zero: an attacker who sends such a key learns the
// shared secret by guessing zero. The crypto/ecdh implementation refuses that
// all-zero result, so the refusal POINT is the ECDH call itself, and
// NewPublicKey is not the check (it accepts any 32 bytes). The table in
// PeerKeyIsLowOrder is defence in depth against a different failure: a stdlib
// that stopped refusing would hand back an all-zero secret that our own
// enumeration still catches.
package hybrid

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

// KeySize is the width of an X25519 public key, shared secret, and every
// encoding in the hostile enumeration below.
const KeySize = 32

// ErrPeerKey names burrow's refusal of an X25519 peer public key that cannot
// carry a session secret: a wrong width, an encoding the implementation will not
// decode, or a low-order encoding. Every refusal built from it names the suite
// and the offending value, and where the x25519 implementation refused first it
// wraps that error too, so a caller can branch on burrow's reason without
// losing the underlying cause.
var ErrPeerKey = errors.New("x25519 peer public key rejected")

// ErrSharedSecret names an x25519 result burrow will not mix: a shared secret
// whose width is not SeedSize. It cannot happen with the standard library; it is
// refused rather than assumed, because the value goes straight into a derivation
// whose output width is the same constant.
var ErrSharedSecret = errors.New("x25519 shared secret rejected")

// lowOrderPeerPublicKeys are the canonical (bit 255 clear) encodings of the
// u-coordinates whose points have order dividing 8: the order-2 u-coordinate,
// the two order-4 u-coordinates, and the two order-8 u-coordinates. Bit 255 is
// masked before the comparison because X25519 key decoding discards it, so each
// entry also covers its bit-255 twin; the field element is reduced as well,
// which is why the non-canonical encodings p and p+1 are caught by the entries
// for 0 and 1. The order-8 u-coordinates are identified by their property, which
// the tests re-derive from the group law rather than from this list: doubling one
// reaches an order-4 u-coordinate, doubling again reaches the order-2 one, and
// the x25519 implementation refuses the original outright.
var lowOrderPeerPublicKeys = [][]byte{
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
		0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
	{0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
		0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57},
}

// fieldPrime is 2^255 - 19, the prime the u-coordinate lives in. The low-order
// property belongs to the FIELD ELEMENT and not to the 32 bytes: key decoding
// masks bit 255 and then reduces modulo this prime, so an encoding that is at
// least p denotes the same point as its residue. Only a residue below 19 has a
// second, non-canonical encoding, which is exactly why the contract's fourteen
// hostile encodings are seven byte patterns over five field elements — p and p+1
// are the non-canonical twins of 0 and 1.
//
// The prime is computed rather than typed: a seventy-eight-digit literal is a
// typo waiting to happen, and a prime that is off by a small constant leaves
// every canonical encoding classified correctly while silently missing exactly
// the two non-canonical ones this file exists to catch.
// TestFieldPrimeIsTheCurvePrime pins the computed value against the decimal
// literal so the computation, too, is under test.
var fieldPrime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// lowOrderResidues are the residues of the table above, computed once so the
// check is a comparison rather than a division per candidate.
var lowOrderResidues = func() []*big.Int {
	residues := make([]*big.Int, 0, len(lowOrderPeerPublicKeys))
	for _, encoding := range lowOrderPeerPublicKeys {
		residues = append(residues, FieldElement(encoding))
	}
	return residues
}()

// FieldElement decodes a peer encoding the way X25519 decoding does: bit 255
// masked, the remaining bytes read little-endian, reduced modulo p. The input
// must be KeySize bytes.
func FieldElement(encoding []byte) *big.Int {
	bigEndian := make([]byte, len(encoding))
	for i, b := range encoding {
		bigEndian[len(encoding)-1-i] = b
	}
	if len(bigEndian) > 0 {
		bigEndian[0] &= 0x7f
	}
	return new(big.Int).Mod(new(big.Int).SetBytes(bigEndian), fieldPrime)
}

// PeerKeyIsLowOrder reports whether a peer encoding denotes one of the low-order
// u-coordinates above. Bit 255 is masked and the value reduced modulo p first,
// because both are what the field decoder does: the property belongs to the
// field element, so comparing raw bytes would miss p and p+1, which decode to 0
// and 1.
func PeerKeyIsLowOrder(peerPublicKey []byte) bool {
	if len(peerPublicKey) != KeySize {
		return false
	}
	element := FieldElement(peerPublicKey)
	for _, low := range lowOrderResidues {
		if element.Cmp(low) == 0 {
			return true
		}
	}
	return false
}

// GenerateKey generates one ephemeral X25519 key pair. The pair is per flight:
// contract §5 puts a fresh contribution in every session and every rekey epoch,
// so a reused pair would make the hybrid contribution predictable without
// making it any stronger. Under GODEBUG=fips140-only the x25519 implementation
// refuses to generate at all, which is consistent with the hybrid suite not
// being an available suite in that mode. The error is the standard library's
// own, so the caller names the suite and its own reason.
func GenerateKey() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// SharedSecret performs the X25519 agreement that produces the second
// contribution to the derivation. The peer encoding is checked for width,
// decoded, and multiplied; the x25519 implementation's own refusal is the
// primary low-order check (contract §5) and is wrapped, not replaced, so the
// reported reason is burrow's and the cause is still reachable. The enumeration
// is consulted only after a successful multiplication, to catch a peer encoding
// that an implementation stopped refusing.
//
// suiteFlags is the negotiated suite byte, named in every refusal so a rejection
// says which session it ended. SharedSecret erases the secret it allocated on
// every refusal path; the caller owns the returned slice.
func SharedSecret(local *ecdh.PrivateKey, peerPublicKey []byte, suiteFlags byte) ([]byte, error) {
	if len(peerPublicKey) != KeySize {
		return nil, fmt.Errorf("%w: suite 0x%02x x25519 peer public key wants %d bytes, got %d",
			ErrPeerKey, suiteFlags, KeySize, len(peerPublicKey))
	}
	peer, err := ecdh.X25519().NewPublicKey(peerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: suite 0x%02x x25519 peer public key %s: %w",
			ErrPeerKey, suiteFlags, hex.EncodeToString(peerPublicKey), err)
	}
	shared, err := local.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("%w: suite 0x%02x x25519 peer public key %s: %w",
			ErrPeerKey, suiteFlags, hex.EncodeToString(peerPublicKey), err)
	}
	if len(shared) != SeedSize {
		erase(shared)
		return nil, fmt.Errorf("%w: suite 0x%02x x25519 shared secret must be %d bytes, got %d",
			ErrSharedSecret, suiteFlags, SeedSize, len(shared))
	}
	if PeerKeyIsLowOrder(peerPublicKey) {
		// The multiplication succeeded, so the implementation accepted a
		// low-order encoding. Our own enumeration still refuses it.
		erase(shared)
		return nil, fmt.Errorf("%w: suite 0x%02x x25519 peer public key %s is a low-order encoding the x25519 implementation accepted",
			ErrPeerKey, suiteFlags, hex.EncodeToString(peerPublicKey))
	}
	return shared, nil
}

// erase overwrites a secret in place. It is in place and idempotent, so a caller
// that also holds its own erase for another window is safe.
func erase(secret []byte) {
	for i := range secret {
		secret[i] = 0
	}
}
