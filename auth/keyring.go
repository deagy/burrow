// Key ring: the server's pinned set of client IDs and Ed25519 public keys.
package auth

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// Entry is one client identity in the key ring.
type Entry struct {
	ID        string
	PublicKey ed25519.PublicKey // 32 bytes
}

// KeyRing holds validated client identities. Its fields are unexported.
type KeyRing struct {
	byID map[string]ed25519.PublicKey
	ids  []string
}

// NewKeyRing validates entries and builds a key ring.
//
// IDs must be unique and 1..64 bytes; every public key must be exactly 32
// bytes. Empty entries are allowed (a ring with no clients).
func NewKeyRing(entries []Entry) (*KeyRing, error) {
	byID := make(map[string]ed25519.PublicKey, len(entries))
	ids := make([]string, 0, len(entries))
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
		byID[e.ID] = append(ed25519.PublicKey(nil), e.PublicKey...)
		ids = append(ids, e.ID)
	}
	sort.Strings(ids)
	return &KeyRing{byID: byID, ids: ids}, nil
}

// LoadKeyRing reads and validates the clients.json key ring.
//
// Expected format:
//
//	{"clients":[{"id":"alice","public_key":"<64 hex chars>"}]}
func LoadKeyRing(path string) (*KeyRing, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("auth: read key ring: %w", err)
	}

	var file struct {
		Clients []struct {
			ID        string `json:"id"`
			PublicKey string `json:"public_key"`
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
		entries = append(entries, Entry{ID: c.ID, PublicKey: ed25519.PublicKey(raw)})
	}
	return NewKeyRing(entries)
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
