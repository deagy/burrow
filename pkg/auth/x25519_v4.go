package auth

import (
	"crypto/ecdh"
	"fmt"

	"github.com/deagy/burrow/internal/hybrid"
)

// The x25519 half of the hybrid exchange lives in internal/hybrid: the field
// arithmetic, the low-order rejection table, and the refusal wording are shared
// with rekey derivation so a fix to one plane cannot become a bug in the other.
// This file is the handshake's adapter — it binds those primitives to suite
// 0x02 and reports refusals in this package's vocabulary.
//
// X25519 here is a hedge against a classical break of ML-KEM-1024, not a second
// quantum backstop; both suites reach the curve through the same guard, and the
// guard does not depend on the peer behaving. Refusal posture per
// PRDs/pq-wire-contract-2026-12-09.md §5.

// ErrX25519PeerKey reports an x25519 peer public key the handshake refuses. It
// is the shared guard's sentinel, not a copy: a refusal raised during rekey and
// one raised here are the same condition, and a caller that branches on this
// name sees both.
var ErrX25519PeerKey = hybrid.ErrPeerKey

// newV4X25519Ephemeral generates one fresh x25519 ephemeral for suite 0x02.
// The key is used for exactly one handshake and never reuses a previous
// handshake's key.
func newV4X25519Ephemeral() (*ecdh.PrivateKey, error) {
	key, err := hybrid.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("%w: suite 0x%02x x25519 ephemeral key generation: %w", ErrKey, suiteIDHybrid, err)
	}
	return key, nil
}

// v4X25519SharedSecret performs the suite 0x02 x25519 exchange and returns the
// 32-byte raw shared secret. It refuses a peer public key of the wrong width,
// one the x25519 implementation itself rejects, and one the table in
// internal/hybrid knows to be low order even when the exchange succeeded.
func v4X25519SharedSecret(local *ecdh.PrivateKey, peerPublicKey []byte) ([]byte, error) {
	return hybrid.SharedSecret(local, peerPublicKey, suiteIDHybrid)
}
