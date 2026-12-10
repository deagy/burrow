package runner

import (
	"crypto/ed25519"
	"fmt"
	"os"

	"github.com/deagy/burrow/pkg/auth"
)

// LoadServerKeySeed reads the daemon's server identity seed: a file holding
// exactly the 32 raw Ed25519 master-seed bytes written by server-keygen. It
// returns the seed and the derived v4 public bundle (ML-DSA-87 pubkey ||
// Ed25519 element), whose fingerprint is what the daemon logs and what clients
// pin and verify. The strictness mirrors how --identity-file is read today: an
// exact-size check, no mode rule on read.
func LoadServerKeySeed(path string) (seed []byte, bundle []byte, err error) {
	seed, err = os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("server key file %s: %w", path, err)
	}
	return LoadServerKeySeedBytes(path, seed)
}

// LoadServerKeySeedBytes derives the public bundle from exactly the audited seed
// bytes the daemon read, so the fingerprint it logs describes the identity it
// will actually present. The bundle is the same material the client verifies
// (auth.ExportClientBundle uses the v4 identity split labels), and its Ed25519
// element is checked for degeneracy here, before any session.
func LoadServerKeySeedBytes(path string, seed []byte) (seedOut []byte, bundle []byte, err error) {
	if len(seed) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("server key file %s: expected %d bytes, got %d", path, ed25519.SeedSize, len(seed))
	}
	bundle, err = auth.ExportClientBundle(seed)
	if err != nil {
		return nil, nil, fmt.Errorf("server key file %s: %w", path, err)
	}
	if err := auth.ValidatePublicKey(ed25519.PublicKey(bundle[len(bundle)-ed25519.PublicKeySize:])); err != nil {
		return nil, nil, fmt.Errorf("server key file %s: %w", path, err)
	}
	return seed, bundle, nil
}

// ZeroizePrivateKey clears a transient derived Ed25519 private key in place.
// The derived key is a copy of the seed's bytes; the loader never returns
// it, so a zeroed copy is the only surviving residue.
func ZeroizePrivateKey(k []byte) {
	for i := range k {
		k[i] = 0
	}
}
