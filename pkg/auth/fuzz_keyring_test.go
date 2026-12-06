package auth

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

// FuzzKeyRing drives ParseKeyRing over arbitrary bytes. The ring document is
// attacker-influenced (it is loaded from a file the operator edits, and the
// daemon hashes and parses the same bytes), so no input may panic, and a
// document that PARSES must already satisfy every invariant NewKeyRing builds:
// IDs unique, sorted, and 1..64 bytes; every pinned key 32 bytes and
// non-degenerate; and the optional tun_ip / tun6_ip assignments unique across
// the ring.
//
// Mutation: dropping a NewKeyRing/ParseKeyRing guard — the duplicate-ID, the
// 32-byte key length, the ValidatePublicKey degenerate-key intake, or the
// duplicate tun_ip / tun6_ip checks — lets a ring that violates one of those
// invariants parse to success, so the matching assertion below fails ->
// FuzzKeyRing red. The seed corpus pins a representative of each shape.
func FuzzKeyRing(f *testing.F) {
	f.Add([]byte(`{"clients":[{"id":"alice","public_key":"` + hexKey(1) + `","tun_ip":"10.77.0.2","tun6_ip":"fd00::2"}]}`))
	f.Add([]byte(`{"clients":[{"id":"alice","public_key":"` + hexKey(1) + `","tun_ip":"10.77.0.2"},{"id":"bob","public_key":"` + hexKey(2) + `","tun_ip":"10.77.0.3"}]}`))
	f.Add([]byte(`{"clients":[]}`))
	f.Add([]byte(`{"clients":[{"id":"alice","public_key":"` + hexKey(1) + `"},{"id":"alice","public_key":"` + hexKey(2) + `"}]}`))                                         // duplicate id
	f.Add([]byte(`{"clients":[{"id":"alice","public_key":"` + hexKey(1) + `","tun_ip":"10.77.0.2"},{"id":"bob","public_key":"` + hexKey(2) + `","tun_ip":"10.77.0.2"}]}`)) // dup tun_ip
	f.Add([]byte(`{"clients":[{"id":"alice","public_key":"00"}]}`))                                                                                                        // short key
	f.Add([]byte(`{"clients":[{"id":"alice","pubkey":"` + hexKey(1) + `"}]}`))                                                                                             // unknown key
	f.Add([]byte(`{"clients":[{"id":"","public_key":"` + hexKey(1) + `"}]}`))                                                                                              // empty id
	f.Add([]byte(`{"clients":[{"id":"alice","public_key":"0abc"}]}`))                                                                                                      // odd-length hex

	f.Fuzz(func(t *testing.T, data []byte) {
		ring, err := ParseKeyRing(data)
		if err != nil {
			return // refused — acceptable for any input
		}
		if ring == nil {
			t.Fatal("ParseKeyRing returned a nil ring with a nil error")
		}

		ids := ring.IDs()
		seen := make(map[string]bool, len(ids))
		for i, id := range ids {
			if seen[id] {
				t.Fatalf("IDs() contains duplicate %q", id)
			}
			seen[id] = true
			if l := len(id); l < 1 || l > 64 {
				t.Fatalf("ring ID %q has length %d, want 1..64", id, l)
			}
			if i > 0 && ids[i-1] > id {
				t.Fatalf("IDs() not sorted: %q after %q", id, ids[i-1])
			}
		}
		if len(ids) != len(ring.byID) {
			t.Fatalf("IDs() length %d != byID length %d", len(ids), len(ring.byID))
		}

		v4Seen := make(map[string]string, len(ids))
		v6Seen := make(map[string]string, len(ids))
		for id := range ring.byID {
			if !seen[id] {
				t.Fatalf("byID key %q is missing from IDs()", id)
			}
			key, ok := ring.Lookup(id)
			if !ok {
				t.Fatalf("Lookup(%q) failed for an id present in the ring", id)
			}
			if len(key) != ed25519.PublicKeySize {
				t.Fatalf("stored key for %q is %d bytes, want %d", id, len(key), ed25519.PublicKeySize)
			}
			if verr := ValidatePublicKey(key); verr != nil {
				t.Fatalf("ring accepted a degenerate key for %q: %v", id, verr)
			}
			if ip, ok := ring.TunIP(id); ok && ip.IsValid() {
				k := ip.String()
				if other, dup := v4Seen[k]; dup {
					t.Fatalf("duplicate tun_ip %s (%q and %q)", k, other, id)
				}
				v4Seen[k] = id
			}
			if ip6, ok := ring.Tun6IP(id); ok && ip6.IsValid() {
				k := ip6.String()
				if other, dup := v6Seen[k]; dup {
					t.Fatalf("duplicate tun6_ip %s (%q and %q)", k, other, id)
				}
				v6Seen[k] = id
			}
		}
	})
}

// hexKey derives a guaranteed-valid (canonical, non-degenerate) Ed25519 public
// key from a fixed seed byte and returns its 64-hex-char encoding, so the seed
// corpora carry keys ParseKeyRing accepts.
func hexKey(seed byte) string {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	return hex.EncodeToString(ed25519.NewKeyFromSeed(s).Public().(ed25519.PublicKey))
}
