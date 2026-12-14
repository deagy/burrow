// Package xfrm holds the SA-material types the kernel ESP install consumes.
// It carries no dependencies and no netlink: the types are the data shape the
// installer hands to the kernel, and the key derivation that fills them lives
// in pkg/auth beside the session's other key derivations.
package xfrm

import "net/netip"

// Direction is one ESP SA's traffic direction. The values are internal
// markers only — nothing on the wire carries them: the derivation
// domain-separates the two directions by its label (the c2s/s2c label pattern
// the tunnel data keys use), so a direction outside these two is refused
// rather than silently derived under one of them.
type Direction uint8

const (
	// DirectionC2S is the client-to-server (initiator-to-responder) direction.
	DirectionC2S Direction = 1
	// DirectionS2C is the server-to-client (responder-to-initiator) direction.
	DirectionS2C Direction = 2
)

// DefaultReplayWindow is the legacy anti-replay window every SA carries: ESN
// is off, so the kernel's classic 32-bit sliding window applies (owner's
// ruling of 2026-12-13).
const DefaultReplayWindow uint32 = 32

// SAMaterial is one security association's install material: the SPI and
// direction identify it, KeyMaterial carries the RFC 4106 AEAD blob, and the
// remaining fields are what the installer fills before the kernel SA goes in.
//
// KeyMaterial is caller-owned: it holds the session's key material in clear,
// so the installer must erase it once the kernel SA has consumed it, exactly
// as the tunnel package erases the roots it expands. ReqID and Ifid are the
// per-instance ownership tokens the installer assigns (ownership rides reqid
// plus the xfrm-interface ID, and deletion is by selector only); the lifetimes
// are the soft and hard expiry seconds. All of those fields start zero: the
// derivation fills only what the keying plane decides (SPI, direction, key
// material, replay window).
type SAMaterial struct {
	// Src and Dst are the SA's outer peer addresses: the endpoints the tunnel
	// rides between. A zero Addr is unset and encodes as no address pair,
	// leaving the SA address-agnostic; both ends of one session share the
	// pair, so the inbound side installs it swapped.
	Src netip.Addr
	Dst netip.Addr
	// SPI is the 32-bit security parameter index: random per SA, never
	// sequential or predictable, so rekey timing stays invisible to an
	// on-path observer.
	SPI uint32
	// Direction is the SA's traffic direction.
	Direction Direction
	// KeyMaterial is the RFC 4106 AES-GCM AEAD blob, exactly 36 octets: the
	// AES-256 key (32) first, the 4-octet salt last — the order the kernel's
	// rfc4106 setkey parses. Caller-owned; erase after install.
	KeyMaterial []byte
	// ReqID is the installer-assigned unique request identifier.
	ReqID int
	// Mark is the firewall mark the derivation contract fills with zero. The
	// installer no longer serializes it: the kernel's xfrm-interface topology
	// scrubs skb->mark to zero, so a marked SA or policy could never match an
	// interface flow, and kernel law forces mark-free objects (owner's ruling
	// of 2026-12-13). The field stays in the material shape because the
	// derivation fills it and pkg/auth's contract pins it at zero.
	Mark int
	// EncapSport and EncapDstPort are the ESP-in-UDP encapsulation ports:
	// when both are set the SA carries the espinudp encap template and the
	// kernel wraps outbound ESP in UDP between them (the NAT-T shape the
	// encap socket decapsulates). Zero on either leaves the SA as bare ESP.
	EncapSport   uint16
	EncapDstPort uint16
	// ReplayWindow is the anti-replay window width (DefaultReplayWindow).
	ReplayWindow uint32
	// SoftLifetimeSeconds is the soft expiry the installer sets.
	SoftLifetimeSeconds uint32
	// HardLifetimeSeconds is the hard expiry the installer sets.
	HardLifetimeSeconds uint32
	// Ifid is the xfrm-interface ID the SA binds to. Zero means unbound:
	// netlink serializes the attribute only when it is non-zero, so an unset
	// binding needs no guard.
	Ifid uint32
}
