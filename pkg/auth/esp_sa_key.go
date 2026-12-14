package auth

import (
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/binary"
	"fmt"

	"github.com/deagy/burrow/internal/xfrm"
)

// The ESP SA keying plane (owner's ruling of 2026-12-13): the kernel carries
// the data plane in RFC 4106 AES-GCM ESP, so both ends derive one SA key pair
// from the session's epoch seed — the fresh ML-KEM-derived seed of the epoch
// in force, never a static value — domain-separated per direction. The labels
// follow the tunnel data keys' c2s/s2c pattern exactly, and the derivation is
// pinned by TestESPSAKeyGoldens:
//
//	info     = "burrow:esp:v1:key:c2s" || uint32BE(epoch) || uint32BE(spi)
//	           for the client-to-server direction; the s2c label for the
//	           reverse direction.
//	material = hkdf.Key(sha512.New384, ikm = epochSeed[32], salt = nil,
//	                    info, 36)
//
// Byte encoding: direction rides in the domain label (the c2s/s2c label
// pattern the tunnel AEAD keys use — no separate direction byte exists), and
// epoch and SPI each ride as one big-endian uint32 appended to the info
// string — the same field encoding the rekey derivation gives its epoch. The
// output is EXACTLY 36 octets ordered AES key (32) first, RFC 4106 salt (4)
// last: the kernel's rfc4106 setkey parses blob[0:32] as the AES key and
// blob[32:36] as the salt, so the KDF output order is key || salt. The salt
// never travels on the wire; it rides inside the installed SA state.
//
// Salt uniqueness is what the SPI binding buys: two SAs of one session take
// different random SPIs, and since the SPI rides in the info, their 4-octet
// salts never coincide (owner's ruling: a per-SA salt is mandatory). The
// epoch seed itself stays the caller's — this derivation is not its last
// consumer, so it is never erased here; the returned key material is
// caller-owned and the installer erases it once the kernel SA has consumed
// it, the same discipline the tunnel package gives its expanded roots.

const (
	// espSAKeyMaterialSize is the RFC 4106 AES-256-GCM AEAD blob width (the
	// ruled suite, ICV 128-bit): the AES key (32 octets) plus the salt (4).
	espSAKeyMaterialSize = 36
	// espKeyC2SInfo domain-separates the client-to-server SA key from the
	// server-to-client key and from every other derivation of the same epoch
	// seed (the session seed, the handshake MAC key, the rekey chain).
	espKeyC2SInfo = "burrow:esp:v1:key:c2s"
	// espKeyS2CInfo domain-separates the server-to-client SA key.
	espKeyS2CInfo = "burrow:esp:v1:key:s2c"
)

// DeriveESPSAKey derives one direction's ESP SA key material from a session's
// epoch seed, binding the epoch and the SA's random 32-bit SPI into the info
// string under the direction's label. It returns the install material with the
// SPI, direction, and ruled replay window filled; the ownership selectors and
// lifetimes are the installer's to fill. A seed of any width other than the
// epoch seed's, or a direction outside the two, is refused rather than
// silently derived.
func DeriveESPSAKey(epochSeed []byte, epoch uint32, spi uint32, dir xfrm.Direction) (xfrm.SAMaterial, error) {
	if len(epochSeed) != seedSize {
		return xfrm.SAMaterial{}, fmt.Errorf("%w: ESP SA derivation needs a %d-byte epoch seed, got %d",
			ErrKey, seedSize, len(epochSeed))
	}
	var label string
	switch dir {
	case xfrm.DirectionC2S:
		label = espKeyC2SInfo
	case xfrm.DirectionS2C:
		label = espKeyS2CInfo
	default:
		return xfrm.SAMaterial{}, fmt.Errorf("%w: ESP SA derivation direction %d is not a direction this build derives",
			ErrKey, dir)
	}
	suffix := make([]byte, 8)
	binary.BigEndian.PutUint32(suffix[0:4], epoch)
	binary.BigEndian.PutUint32(suffix[4:8], spi)
	defer zeroize(suffix)
	material, err := hkdf.Key(sha512.New384, epochSeed, nil, label+string(suffix), espSAKeyMaterialSize)
	if err != nil {
		return xfrm.SAMaterial{}, fmt.Errorf("%w: ESP SA hkdf: %v", ErrKey, err)
	}
	return xfrm.SAMaterial{
		SPI:          spi,
		Direction:    dir,
		KeyMaterial:  material,
		ReplayWindow: xfrm.DefaultReplayWindow,
	}, nil
}
