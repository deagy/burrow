package runner

import (
	"crypto/ed25519"
	"fmt"
	"os"

	"github.com/deagy/burrow/pkg/auth"
)

// LoadServerKeySeed reads the daemon's server identity seed: a file holding
// exactly the 32 raw Ed25519 seed bytes written by server-keygen. It returns
// the seed and the public key derived from it, so callers never need the
// private key itself. The strictness mirrors how --identity-file is read
// today: an exact-size check, no mode rule on read.
func LoadServerKeySeed(path string) (seed []byte, pub []byte, err error) {
	seed, err = os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("server key file %s: %w", path, err)
	}
	return LoadServerKeySeedBytes(path, seed)
}

// LoadServerKeySeedBytes derives the public key from exactly the audited seed
// bytes the daemon read, so the fingerprint it logs describes the bytes it
// will actually authenticate with.
func LoadServerKeySeedBytes(path string, seed []byte) (seedOut []byte, pub []byte, err error) {
	if len(seed) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("server key file %s: expected %d bytes, got %d", path, ed25519.SeedSize, len(seed))
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	pub = make([]byte, ed25519.PublicKeySize)
	copy(pub, privateKey.Public().(ed25519.PublicKey))
	ZeroizePrivateKey(privateKey)
	// The derived identity is what the world pins and verifies; a seed
	// that derives a degenerate key is refused here, before any session.
	if err := auth.ValidatePublicKey(ed25519.PublicKey(pub)); err != nil {
		return nil, nil, fmt.Errorf("server key file %s: %w", path, err)
	}
	return seed, pub, nil
}

// ZeroizePrivateKey clears a transient derived Ed25519 private key in place.
// The derived key is a copy of the seed's bytes; the loader never returns
// it, so a zeroed copy is the only surviving residue.
func ZeroizePrivateKey(k []byte) {
	for i := range k {
		k[i] = 0
	}
}
