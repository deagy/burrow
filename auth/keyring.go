// Key ring: the server's pinned set of client IDs and Ed25519 public keys.
package auth

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sort"
)

// Entry is one client identity in the key ring.
type Entry struct {
	ID        string
	PublicKey ed25519.PublicKey // 32 bytes
	TunIP     netip.Addr        // zero = unset
}

// KeyRing holds validated client identities. Its fields are unexported.
type KeyRing struct {
	byID      map[string]ed25519.PublicKey
	ids       []string
	tunIPByID map[string]netip.Addr
}

// NewKeyRing validates entries and builds a key ring.
//
// IDs must be unique and 1..64 bytes; every public key must be exactly 32
// bytes. Empty entries are allowed (a ring with no clients).
func NewKeyRing(entries []Entry) (*KeyRing, error) {
	byID := make(map[string]ed25519.PublicKey, len(entries))
	ids := make([]string, 0, len(entries))
	tunIPByID := make(map[string]netip.Addr, len(entries))
	seenIP := make(map[string]string, len(entries))
	for _, e := range entries {
		if !validClientID(e.ID) {
			return nil, fmt.Errorf("auth: key ring ID %q must be 1..64 bytes", e.ID)
		}
		if len(e.PublicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("auth: key ring public key for %q must be %d bytes", e.ID, ed25519.PublicKeySize)
		}
		if _, exists := byID[e.ID]; exists {
			return nil, fmt.Errorf("auth: duplicate key ring ID %q", e.ID)
		}
		if e.TunIP.IsValid() {
			key := e.TunIP.String()
			if other, ok := seenIP[key]; ok {
				return nil, fmt.Errorf("auth: duplicate key ring tun_ip %s (%q and %q)", e.TunIP, other, e.ID)
			}
			seenIP[key] = e.ID
			tunIPByID[e.ID] = e.TunIP
		}
		byID[e.ID] = append(ed25519.PublicKey(nil), e.PublicKey...)
		ids = append(ids, e.ID)
	}
	sort.Strings(ids)
	return &KeyRing{byID: byID, ids: ids, tunIPByID: tunIPByID}, nil
}

// LoadKeyRing reads and validates the clients.json key ring.
//
// Expected format:
//
//	{"clients":[{"id":"alice","public_key":"<64 hex chars>","tun_ip":"10.77.0.2"}]}
//
// tun_ip is optional; when present it must be a canonical IPv4 address, and two
// entries may not share one.
func LoadKeyRing(path string) (*KeyRing, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("auth: read key ring: %w", err)
	}

	var file struct {
		Clients []struct {
			ID        string `json:"id"`
			PublicKey string `json:"public_key"`
			TunIP     string `json:"tun_ip,omitempty"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("auth: parse key ring: %w", err)
	}

	entries := make([]Entry, 0, len(file.Clients))
	for _, c := range file.Clients {
		raw, err := hex.DecodeString(c.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("auth: decode public key for %q: %w", c.ID, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("auth: public key for %q is %d bytes, want %d", c.ID, len(raw), ed25519.PublicKeySize)
		}
		var tunIP netip.Addr
		if c.TunIP != "" {
			tunIP, err = parseTunIP(c.TunIP)
			if err != nil {
				return nil, fmt.Errorf("auth: key ring %q: %w", c.ID, err)
			}
		}
		entries = append(entries, Entry{ID: c.ID, PublicKey: ed25519.PublicKey(raw), TunIP: tunIP})
	}
	return NewKeyRing(entries)
}

// parseTunIP parses a tun_ip string as a canonical IPv4 address.
func parseTunIP(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is not a valid address: %w", s, err)
	}
	a4 := a.Unmap()
	if !a4.Is4() {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is not an IPv4 address", s)
	}
	if a4.String() != s {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is not in canonical dotted-quad form", s)
	}
	return a4, nil
}

// TunIP returns the assigned TUN IPv4 for id. The bool reports whether the
// entry carried a tun_ip.
func (k *KeyRing) TunIP(id string) (netip.Addr, bool) {
	if k == nil {
		return netip.Addr{}, false
	}
	ip, ok := k.tunIPByID[id]
	return ip, ok
}

// Lookup returns a copy of the pinned public key for id.
func (k *KeyRing) Lookup(id string) (ed25519.PublicKey, bool) {
	if k == nil {
		return nil, false
	}
	key, ok := k.byID[id]
	if !ok {
		return nil, false
	}
	return append(ed25519.PublicKey(nil), key...), true
}

// IDs returns the client IDs in sorted order.
func (k *KeyRing) IDs() []string {
	if k == nil {
		return nil
	}
	out := append([]string(nil), k.ids...)
	return out
}
