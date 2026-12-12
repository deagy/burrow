// Key ring: the server's pinned set of client IDs and Ed25519 public keys.
package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Entry is one client identity in the key ring. PublicKey is the opaque
// identity bundle the contract defines (contract §2): ML-DSA-87 public key
// followed by the Ed25519 public key, exactly bundleSize bytes. Alg names the
// identity suite and must be ringV2Suite.
type Entry struct {
	ID        string
	Alg       string     // identity suite; only ringV2Suite is admitted
	PublicKey []byte     // identity bundle, bundleSize bytes
	TunIP     netip.Addr // zero = unset
	Tun6IP    netip.Addr // zero = unset
}

// RingKey is one identity key of one client entry: the suite name, the
// decoded bundle, the optional validity window, the revocation flag, and the
// operator note. NotBefore and NotAfter are the parsed not_before/not_after
// values; the zero time means the window is unbounded in that direction.
// Selector is the first IdentitySelectorSize raw bytes of SHA-384 over the
// bundle (contract §2 identity material; it is an operator label, never a
// wire field), and it is unique among the keys of one ID — two keys of one ID
// with the same selector are refused at load.
type RingKey struct {
	ID        string
	Alg       string    // identity suite; only ringV2Suite is admitted
	Bundle    []byte    // identity bundle, bundleSize bytes
	Selector  []byte    // first IdentitySelectorSize raw bytes of SHA-384(Bundle)
	NotBefore time.Time // zero = unbounded start
	NotAfter  time.Time // zero = unbounded end
	Revoked   bool      // revoked: true stays visible in the file and denies the key
	Note      string    // free-text operator annotation, never interpreted
}

// SelectorString renders the selector as 16 lowercase hex characters, the
// form refusal lines and reports name it in.
func (rk RingKey) SelectorString() string {
	return hex.EncodeToString(rk.Selector)
}

// Fingerprint returns the BUNDLE-family fingerprint of the key: the same
// digest its selector truncates, rendered as hex by IdentityFingerprint.
func (rk RingKey) Fingerprint() string {
	return IdentityFingerprint(rk.Bundle)
}

// ActiveAt reports whether the key is usable at now: not revoked, and inside
// its validity window expanded outward by IdentityClockSkew on both ends. An
// unbounded direction is always satisfied.
func (rk RingKey) ActiveAt(now time.Time) bool {
	return rk.validityVerdict(now) == nil
}

// validityVerdict is the shared judgment behind ActiveAt and the per-key
// verdict API: nil means usable, otherwise it names the refusal.
func (rk RingKey) validityVerdict(now time.Time) error {
	if rk.Revoked {
		return errKeyRevoked
	}
	if !rk.NotBefore.IsZero() && now.Before(rk.NotBefore.Add(-IdentityClockSkew)) {
		return errKeyNotYetValid
	}
	if !rk.NotAfter.IsZero() && !now.Before(rk.NotAfter.Add(IdentityClockSkew)) {
		return errKeyExpired
	}
	return nil
}

// KeyRing holds validated client identities. Its fields are unexported. The
// ring stores every key of every client; admission reads the whole bundle via
// Bundle, and component-level consumers (eviction, pins) compare the Ed25519
// component via Lookup. byID and the TUN maps keep the first key of each ID in
// document order, the single-key view the pre-multi-key consumers read; Keys
// hands out the full key list. Version records the ring schema the loader
// detected, and Warnings carries the per-document load advisories (superseded
// schema lines, identities accepted but inactive) for the caller to report.
type KeyRing struct {
	byID      map[string][]byte
	ids       []string
	tunIPByID map[string]netip.Addr
	tun6ByID  map[string]netip.Addr
	keysByKey map[string][]RingKey
	version   RingShape
	warnings  []string
}

// NewKeyRing validates entries and builds a key ring.
//
// IDs must be unique and 1..64 bytes; every entry must name the admitted
// algorithm (ringV2Suite); every public key must be the bundleSize-byte
// identity bundle, and both of its halves must be usable key material. Empty
// entries are allowed (a ring with no clients).
func NewKeyRing(entries []Entry) (*KeyRing, error) {
	byID := make(map[string][]byte, len(entries))
	ids := make([]string, 0, len(entries))
	tunIPByID := make(map[string]netip.Addr, len(entries))
	tun6ByID := make(map[string]netip.Addr, len(entries))
	keysByKey := make(map[string][]RingKey, len(entries))
	seenIP := make(map[string]string, len(entries))
	seen6 := make(map[string]string, len(entries))
	for _, e := range entries {
		if !validClientID(e.ID) {
			return nil, fmt.Errorf("auth: key ring ID %q must be 1..64 bytes", e.ID)
		}
		if e.Alg == "" {
			return nil, fmt.Errorf("auth: key ring entry %q: missing required \"alg\"; this build admits only %q", e.ID, ringV2Suite)
		}
		if e.Alg != ringV2Suite {
			return nil, fmt.Errorf("auth: key ring entry %q: unknown algorithm %q; this build admits only %q", e.ID, e.Alg, ringV2Suite)
		}
		if len(e.PublicKey) != bundleSize {
			return nil, fmt.Errorf("auth: key ring public key for %q must be %d bytes", e.ID, bundleSize)
		}
		if err := validateV2MLDSAPub(e.ID, e.PublicKey[:mlDSAPubKeySize]); err != nil {
			return nil, err
		}
		// A degenerate key (identity element, all-zero) verifies forged
		// signatures, so the ring refuses it at intake.
		if err := ValidatePublicKey(ed25519.PublicKey(e.PublicKey[mlDSAPubKeySize:])); err != nil {
			return nil, fmt.Errorf("auth: key ring public key for %q: %w", e.ID, err)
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
		if e.Tun6IP.IsValid() {
			key := e.Tun6IP.String()
			if other, ok := seen6[key]; ok {
				return nil, fmt.Errorf("auth: duplicate key ring tun6_ip %s (%q and %q)", e.Tun6IP, other, e.ID)
			}
			seen6[key] = e.ID
			tun6ByID[e.ID] = e.Tun6IP
		}
		byID[e.ID] = append([]byte(nil), e.PublicKey...)
		ids = append(ids, e.ID)
		keysByKey[e.ID] = []RingKey{newRingKey(e.ID, e.PublicKey)}
	}
	sort.Strings(ids)
	return &KeyRing{
		byID:      byID,
		ids:       ids,
		tunIPByID: tunIPByID,
		tun6ByID:  tun6ByID,
		keysByKey: keysByKey,
		// A ring built from entries carries one single-key identity per ID:
		// the v2 entry shape. Document loads overwrite the verdict with the
		// schema actually detected.
		version: RingShapeV2,
	}, nil
}

// newRingKey derives the selector-bearing key record for one validated bundle
// with no validity window and no revocation — the shape every v2 entry and
// every programmatically built Entry has.
func newRingKey(id string, bundle []byte) RingKey {
	return RingKey{ID: id, Alg: ringV2Suite, Bundle: bundle, Selector: IdentitySelector(bundle)}
}

// LoadKeyRing reads and validates the clients.json key ring at path. The read
// is bounded: a ring at or over MaxKeyRingBytes is refused by name (path, byte
// count, cap) before any parser sees bytes, and an oversize file is never
// truncated into a parse. It is a thin wrapper over ParseKeyRing so a caller
// that already holds the bytes can validate exactly those bytes (the daemon's
// startup and reload hash the file once and parse the same buffer, so the
// reported sha256 can never describe bytes other than the ring it validated).
//
// Expected format (contract §2):
//
//	{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"<2,624-byte bundle in hex>","tun_ip":"10.77.0.2","tun6_ip":"fd00::2"}]}
//
// tun_ip is optional; when present it must be a canonical IPv4 address that is
// deliverable to a client (not unspecified, loopback, link-local, multicast, or
// broadcast), and two entries may not share one. tun6_ip is optional too, with
// the same strictness for IPv6 (canonical, true IPv6, not unspecified, loopback,
// link-local, or multicast), and its own uniqueness check: an IPv4 and an IPv6
// address never collide with each other.
func LoadKeyRing(path string) (*KeyRing, error) {
	data, err := ReadKeyRingBounded(path)
	if err != nil {
		var oversize *ErrKeyRingOversize
		if errors.As(err, &oversize) {
			// The bounded read's refusal already names path, byte count and
			// cap; wrapping it would bury the figures behind the read wording.
			return nil, err
		}
		return nil, fmt.Errorf("auth: read key ring: %w", err)
	}
	return ParseKeyRing(data)
}

// ParseKeyRing validates an already-read clients.json document held in data.
// This build loads v3 ring documents natively — entries carrying a "keys"
// array of identity keys, each naming the identity suite with the bundleSize-
// byte identity bundle as its public key (contract §2) — and reads v2
// documents (entry-level "alg" and "public_key") for one compatibility
// release, emitting one superseded-schema warning per v2 client. A document
// classified v1 — entries without "alg" or "keys", or a document that
// establishes no ring structure carrying client identities — is refused with
// the refusal text that names the offending client, the expected algorithm,
// the expected bundle size, and the key size actually found. There is no
// compatibility read path for v1: v1 documents are never parsed, upgraded, or
// accepted. A v1-shaped document whose clients array is empty (null, an empty
// object, or an empty/null clients array) carries no client identity to name,
// and loads as the empty ring.
//
// A structurally valid document whose identity is not usable right now —
// every key expired, not yet valid, or revoked — is ACCEPTED at load with a
// warning naming the ID and its latest expiry, and denied per ID at
// authentication (see CheckIdentity). Load is a schema gate, never an
// liveness gate: one bad-clock or one expired certificate must not refuse a
// whole ring and take every other client down with it.
//
// Structural defects are diagnosed before the version verdict speaks: a
// repeated key, a case-variant key, an unknown key, trailing bytes, syntax
// errors, or incompleteness are named rather than masked by the schema
// verdict, so the operator sees the defect itself.
//
// Parsing is strict: an unknown field is refused, and a repeated key
// or a key that differs from a known one only in case is refused, so what a
// reviewer or grep reads in the file is exactly what the daemon authenticates.
func ParseKeyRing(data []byte) (*KeyRing, error) {
	// Invalid UTF-8 anywhere in the document is refused before any decode:
	// the decode substitutes invalid bytes inside string values, so an id
	// carrying them would otherwise be accepted as its substituted form.
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("auth: parse key ring: document contains invalid UTF-8")
	}
	switch ClassifyKeyRing(data) {
	case RingShapeV1:
		// The v1 schema's structural walker runs first so a defect in the
		// document is named before the version refusal.
		if err := checkRingKeys(data); err != nil {
			return nil, fmt.Errorf("auth: parse key ring: %v", err)
		}
		return loadV1ShapedDocument(data)
	case RingShapeMalformed:
		if err := checkRingV2Keys(data); err != nil {
			return nil, fmt.Errorf("auth: parse key ring: %v", err)
		}
		return nil, fmt.Errorf("auth: parse key ring: malformed key ring document")
	case RingShapeV3:
		// The full v3 parse validates every entry and every key, then the
		// validated entries build the loadable ring; inactive identities
		// land as load warnings, never as refusals.
		v3, err := ParseKeyRingV3(data)
		if err != nil {
			return nil, err
		}
		return v3.load()
	}
	// v2 shape: read-compat for one release. The full v2 parse validates
	// every entry, then the validated entries build the loadable ring with
	// one superseded-schema warning per client.
	v2, err := ParseKeyRingV2(data)
	if err != nil {
		return nil, err
	}
	return v2.loadCompat()
}

// loadV1ShapedDocument refuses a document classified v1, or loads the empty
// ring when the document carries no client identity to name. The refusal
// names the first v1-shaped entry (the first entry without "alg"), the
// algorithm this build expects, the expected bundle size, and the key size
// the entry actually carried. When the public_key value is absent or not
// valid hex the byte count cannot be decoded, and the refusal reports 0.
func loadV1ShapedDocument(data []byte) (*KeyRing, error) {
	var file struct {
		Clients []struct {
			ID        string `json:"id"`
			PublicKey string `json:"public_key"`
			TunIP     string `json:"tun_ip,omitempty"`
			Tun6IP    string `json:"tun6_ip,omitempty"`
		} `json:"clients"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("auth: parse key ring: %w", err)
	}
	// The streaming decode stops after the first value; trailing bytes are
	// refused explicitly, with the same wording the v2 path uses.
	if off := dec.InputOffset(); off < int64(len(data)) {
		if rest := bytes.TrimLeft(data[off:], " \t\r\n"); len(rest) > 0 {
			return nil, fmt.Errorf("auth: parse key ring: invalid character %q after top-level value", rest[0])
		}
	}
	if len(file.Clients) == 0 {
		// No client identity to name; the document loads as the empty ring.
		ring, err := NewKeyRing(nil)
		if err != nil {
			return nil, err
		}
		ring.version = RingShapeV1
		return ring, nil
	}
	first := file.Clients[0]
	size := 0
	if raw, err := hex.DecodeString(first.PublicKey); err == nil {
		size = len(raw)
	}
	return nil, fmt.Errorf("auth: parse key ring: client %q: v1 ring — expected alg %q, expected %s-byte bundle, got %d-byte key",
		first.ID, ringV2Suite, groupThousands(bundleSize), size)
}

// groupThousands renders n with comma grouping (2624 -> "2,624") so the
// refusal text reports the bundle figure the way the ring schema documents it.
func groupThousands(n int) string {
	s := strconv.Itoa(n)
	out := make([]byte, 0, len(s)+(len(s)/3))
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, byte(c))
	}
	return string(out)
}

// v2Entries converts a validated v2 ring into the entries the loadable ring
// stores, keeping the suite name, bundle, and TUN assignments intact.
func v2Entries(v2 *KeyRingV2) []Entry {
	entries := make([]Entry, 0, len(v2.ids))
	for _, id := range v2.ids {
		bundle, ok := v2.Bundle(id)
		if !ok {
			continue // unreachable: ids and byID agree
		}
		entry := Entry{ID: id, Alg: ringV2Suite, PublicKey: bundle}
		if ip, ok := v2.TunIP(id); ok {
			entry.TunIP = ip
		}
		if ip, ok := v2.Tun6IP(id); ok {
			entry.Tun6IP = ip
		}
		entries = append(entries, entry)
	}
	return entries
}

// IdentityClockSkew is the fixed clock-skew allowance applied outward on both
// ends of a key's validity window when judging expiry: a key becomes valid 5
// minutes before its not_before and stays usable 5 minutes after its
// not_after. The daemon's wall clock is authoritative; the allowance is fixed
// rather than configured so every judge (load warning, handshake, rekey)
// agrees on the same boundary.
const IdentityClockSkew = 5 * time.Minute

// Expiry timestamps in ring documents are canonical RFC 3339 UTC with no
// fractional seconds (2027-12-09T00:00:00Z), the same form the trusted-key
// pin file uses for its not_after line. The layout is deliberately stricter
// than time.RFC3339: an offset form, fractional seconds, or a lowercase
// designator is a defect the operator should see, not a tolerance to absorb.
const ringTimeLayout = "2006-01-02T15:04:05Z"

// parseRingTime parses one canonical expiry timestamp. time.Parse tolerates a
// fractional-second field even when the layout does not name one, so the
// parse is followed by a canonical round-trip check: what comes out must
// render back to exactly the bytes that came in.
func parseRingTime(s string) (time.Time, error) {
	t, err := time.Parse(ringTimeLayout, s)
	if err != nil || t.Format(ringTimeLayout) != s {
		return time.Time{}, fmt.Errorf("%q is not a canonical RFC 3339 UTC timestamp (%s expected)", s, ringTimeLayout)
	}
	return t.UTC(), nil
}

// Identity-key lifecycle verdicts. They are wrapped with the identity, key
// selector, and fingerprint the refusal names, so callers branch with
// errors.Is and operators read which key was refused and why. A structurally
// valid identity whose keys are all refused lands in one of these; it is a
// per-identity denial at authentication, never a whole-ring load refusal.
var (
	errKeyRevoked     = errors.New("identity key revoked")
	errKeyNotYetValid = errors.New("identity key not yet valid")
	errKeyExpired     = errors.New("identity key expired")
)

// ErrKeyRevoked, ErrKeyNotYetValid and ErrKeyExpired name the three reasons a
// present identity key is refused at authentication. They are the errors
// CheckKey and CheckIdentity wrap, matched with errors.Is.
var (
	ErrKeyRevoked     = errKeyRevoked
	ErrKeyNotYetValid = errKeyNotYetValid
	ErrKeyExpired     = errKeyExpired
)

// Keys returns the identity keys of id in document order — the order an
// authentication attempt walks them — or nil when the ring has no entry for
// id. Each returned key carries its selector, validity window, revocation
// flag, and note; revoked keys stay in the list, they are refused by verdict,
// never hidden.
func (k *KeyRing) Keys(id string) []RingKey {
	if k == nil {
		return nil
	}
	list := k.keysByKey[id]
	if list == nil {
		return nil
	}
	out := make([]RingKey, 0, len(list))
	for _, rk := range list {
		rk.Bundle = append([]byte(nil), rk.Bundle...)
		rk.Selector = append([]byte(nil), rk.Selector...)
		out = append(out, rk)
	}
	return out
}

// DetectedVersion reports the ring schema the loader detected for the
// document this ring came from: RingShapeV3 for a keys[] document,
// RingShapeV2 for a superseded single-key document read through the one-
// release compatibility path (or built from entries), and RingShapeV1 only
// for the empty v1-shaped document that loads as an empty ring. Reporters
// name the version so an operator can see which clients still ride the
// superseded schema.
func (k *KeyRing) DetectedVersion() RingShape {
	if k == nil {
		return RingShapeMalformed
	}
	return k.version
}

// Warnings returns the per-document load advisories: one superseded-schema
// line per v2 client, and one line per identity that loaded cleanly but has
// no usable key right now. Warnings never accompany an error — everything in
// them loaded, nothing in them is refused as a document — and the caller
// (the daemon at startup and reload, and the ring checker) reports them.
func (k *KeyRing) Warnings() []string {
	if k == nil {
		return nil
	}
	return append([]string(nil), k.warnings...)
}

// CheckKey judges the one key of id that the given selector selects at time
// now, applying the revocation flag and the validity window expanded outward
// by IdentityClockSkew. It returns the selected key with a nil error when the
// key is usable; refusals name the identity, the selected key's selector and
// its fingerprint, and wrap ErrKeyRevoked, ErrKeyNotYetValid or
// ErrKeyExpired for callers to branch on. An unknown id, or an id with no key
// carrying that selector, is refused without a lifecycle sentinel: there is
// no key there to have expired.
func (k *KeyRing) CheckKey(id string, selector []byte, now time.Time) (RingKey, error) {
	if k == nil {
		return RingKey{}, fmt.Errorf("auth: key ring is nil; identity %q not found", id)
	}
	list := k.keysByKey[id]
	if list == nil {
		return RingKey{}, fmt.Errorf("auth: key ring has no identity %q", id)
	}
	for _, rk := range list {
		if !bytes.Equal(rk.Selector, selector) {
			continue
		}
		if err := rk.validityVerdict(now); err != nil {
			return RingKey{}, fmt.Errorf("auth: %w: identity %q key selector %s fingerprint %s",
				err, id, rk.SelectorString(), rk.Fingerprint())
		}
		out := rk
		out.Bundle = append([]byte(nil), rk.Bundle...)
		out.Selector = append([]byte(nil), rk.Selector...)
		return out, nil
	}
	return RingKey{}, fmt.Errorf("auth: identity %q has no key with selector %s", id, hex.EncodeToString(selector))
}

// CheckIdentity judges an identity as a whole at time now: it returns nil
// when at least one of the identity's keys is usable — an authentication
// attempt can succeed with some key of the ID — and otherwise a refusal that
// names the identity and wraps one lifecycle sentinel. When the keys refuse
// for mixed reasons the reported reason is the dominant one: revoked outranks
// everything, expired outranks not-yet-valid, because those are the states an
// operator can act on (rotate, re-issue). The per-key selectors and
// fingerprints ride on CheckKey, the seam the handshake walks.
func (k *KeyRing) CheckIdentity(id string, now time.Time) error {
	if k == nil {
		return fmt.Errorf("auth: key ring is nil; identity %q not found", id)
	}
	list := k.keysByKey[id]
	if list == nil {
		return fmt.Errorf("auth: key ring has no identity %q", id)
	}
	revoked, expired, future := 0, 0, 0
	for _, rk := range list {
		switch err := rk.validityVerdict(now); {
		case err == nil:
			return nil
		case errors.Is(err, errKeyRevoked):
			revoked++
		case errors.Is(err, errKeyExpired):
			expired++
		default:
			future++
		}
	}
	switch {
	case revoked > 0:
		return fmt.Errorf("auth: %w: identity %q refused, %d of %d keys revoked", errKeyRevoked, id, revoked, len(list))
	case expired > 0:
		return fmt.Errorf("auth: %w: identity %q refused, %d of %d keys expired (latest not_after %s)", errKeyExpired, id, expired, len(list), latestExpiry(list))
	default:
		return fmt.Errorf("auth: %w: identity %q refused, %d of %d keys not yet valid (earliest not_before %s)", errKeyNotYetValid, id, future, len(list), earliestStart(list))
	}
}

// ActiveKeys returns the keys of id that pass the lifecycle judgment at now,
// in document order — the attempt order an authenticator walks. An empty
// result means the identity is denied right now (CheckIdentity names why).
func (k *KeyRing) ActiveKeys(id string, now time.Time) []RingKey {
	if k == nil {
		return nil
	}
	var out []RingKey
	for _, rk := range k.keysByKey[id] {
		if rk.validityVerdict(now) != nil {
			continue
		}
		rk.Bundle = append([]byte(nil), rk.Bundle...)
		rk.Selector = append([]byte(nil), rk.Selector...)
		out = append(out, rk)
	}
	return out
}

// latestExpiry renders the latest not_after among the keys, or "unbounded"
// when any key has no not_after; earliestStart is the mirror image for
// not_before. Both render canonical ring timestamps so a report line can be
// grep'd back into the file.
func latestExpiry(list []RingKey) string {
	latest := time.Time{}
	for _, rk := range list {
		if rk.NotAfter.IsZero() {
			return "unbounded"
		}
		if rk.NotAfter.After(latest) {
			latest = rk.NotAfter
		}
	}
	return latest.Format(ringTimeLayout)
}

func earliestStart(list []RingKey) string {
	earliest := time.Time{}
	for _, rk := range list {
		if rk.NotBefore.IsZero() {
			return "unbounded"
		}
		if earliest.IsZero() || rk.NotBefore.Before(earliest) {
			earliest = rk.NotBefore
		}
	}
	return earliest.Format(ringTimeLayout)
}

// v2CompatWarning renders the one superseded-schema warning line a v2 client
// earns at load: it names the client, the detected schema, and the schema the
// entry must move to.
func v2CompatWarning(id string) string {
	return fmt.Sprintf("key ring client %q: v2 ring schema is superseded by the v3 keys[] schema; re-issue this entry as v3 before the next release", id)
}

// inactiveIdentityWarning renders the accepted-at-load warning for an
// identity with no usable key right now: it names the ID, the reason, and the
// latest expiry the operator needs to judge the entry.
func inactiveIdentityWarning(id string, list []RingKey) string {
	allRevoked := true
	for _, rk := range list {
		if !rk.Revoked {
			allRevoked = false
			break
		}
	}
	if allRevoked {
		return fmt.Sprintf("key ring identity %q: accepted at load, but all %d keys are revoked; the identity is denied until a key is re-issued", id, len(list))
	}
	return fmt.Sprintf("key ring identity %q: accepted at load, but no key is usable now; latest expiry %s", id, latestExpiry(list))
}

// loadCompat builds the loadable ring from a validated v2 document for the
// one-release compatibility window: the entries load exactly as before, and
// every v2 client earns one warning naming its ID and the superseded schema.
func (v2 *KeyRingV2) loadCompat() (*KeyRing, error) {
	ring, err := NewKeyRing(v2Entries(v2))
	if err != nil {
		return nil, err
	}
	ring.version = RingShapeV2
	ring.warnings = make([]string, 0, len(v2.ids))
	for _, id := range v2.ids {
		ring.warnings = append(ring.warnings, v2CompatWarning(id))
	}
	return ring, nil
}

// ringObjectSchema names the exact keys one object of the ring format may
// carry, and what schema (if any) governs each key's value. A nil value schema
// means "any JSON value, keys below it unchecked": the values the ring defines
// are strings, so anything structured below them is a type error the decode
// reports, not a key-strictness concern.
type ringObjectSchema struct {
	fields map[string]ringValueSchema
}

type ringValueSchema struct {
	obj  *ringObjectSchema // the value is an object with these keys
	list *ringObjectSchema // the value is an array whose elements are objects with these keys
}

var (
	ringClientSchema = &ringObjectSchema{fields: map[string]ringValueSchema{
		"id":         {},
		"public_key": {},
		"tun_ip":     {},
		"tun6_ip":    {},
	}}
	ringTopSchema = &ringObjectSchema{fields: map[string]ringValueSchema{
		"clients": {list: ringClientSchema},
	}}
)

// checkRingKeys walks the raw ring JSON token by token and rejects, before any
// decoding, an object key that repeats inside its object (json's last-wins
// otherwise lets an appended entry override the reviewed one), a key that
// matches a known one only case-insensitively (json's case-insensitive field
// match otherwise accepts "Public_Key" and "ID"), or a key the schema does not
// name at that position. Syntax errors surface from the same decoder the
// decode uses, so a malformed ring keeps its established error text.
func checkRingKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return walkRingValue(dec, ringValueSchema{obj: ringTopSchema})
}

func walkRingValue(dec *json.Decoder, vs ringValueSchema) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil // scalar value; its type is the decode's concern
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := keyTok.(string)
			if seen[key] {
				return fmt.Errorf("duplicate key %q", key)
			}
			seen[key] = true
			if vs.obj != nil {
				field, ok := vs.obj.fields[key]
				if !ok {
					for name := range vs.obj.fields {
						if strings.EqualFold(name, key) {
							return fmt.Errorf("key %q differs in case from %q; ring keys are case-sensitive", key, name)
						}
					}
					return fmt.Errorf("unknown key %q", key)
				}
				if err := walkRingValue(dec, field); err != nil {
					return err
				}
				continue
			}
			if err := skipRingValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume the closing brace
		return err
	case '[':
		for dec.More() {
			if vs.list != nil {
				if err := walkRingValue(dec, ringValueSchema{obj: vs.list}); err != nil {
					return err
				}
				continue
			}
			if err := skipRingValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume the closing bracket
		return err
	}
	return nil
}

// skipRingValue consumes one complete value of any shape without inspecting
// it, used below positions the schema does not govern.
func skipRingValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if _, isDelim := tok.(json.Delim); !isDelim {
		return nil
	}
	for depth := 1; depth > 0; {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if d, isDelim := t.(json.Delim); isDelim {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

// checkRingV2Keys walks a v2-schema ring document token by token and reports
// its structural defects before ParseKeyRing's version gate speaks: repeated
// keys, unknown or case-variant keys, syntax errors, trailing bytes, and
// incompleteness are named here rather than masked by the schema verdict.
// Incomplete input is distinguished from invalid syntax: a walk that dies at
// end-of-stream reports the incompleteness, and anything else surfaces the
// decoder's own error text.
func checkRingV2Keys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkRingValue(dec, ringValueSchema{obj: ringV2TopSchema}); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("ring document is incomplete: %w", err)
		}
		return err
	}
	if off := dec.InputOffset(); off < int64(len(data)) {
		if rest := bytes.TrimLeft(data[off:], " \t\r\n"); len(rest) > 0 {
			return fmt.Errorf("invalid character %q after top-level value", rest[0])
		}
	}
	return nil
}

// parseTunIP parses a tun_ip string as a canonical IPv4 address. The address
// must also be deliverable to a client through a tunnel device: the unspecified
// address is not a host, the loopback range belongs to the host that owns it,
// link-local addresses are scoped to a link the peer is not on, and multicast
// and the limited broadcast address are group addresses rather than a
// destination. Refusing them here is the load-stage half of the assignment
// gate (the daemon re-checks the same properties at the assignment site, see
// cmd/burrow/assignment.go), so a ring cannot be accepted at startup and then
// hand a client an address it cannot be routed to.
func parseTunIP(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is not a valid address: %w", s, err)
	}
	a4 := a.Unmap()
	if !a4.Is4() {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is not an IPv4 address", s)
	}
	if a4.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is the unspecified address", s)
	}
	if a4.IsLoopback() {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is a loopback address", s)
	}
	if a4.IsLinkLocalUnicast() {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is a link-local address", s)
	}
	if a4.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is a multicast address", s)
	}
	if a4.Compare(netip.AddrFrom4([4]byte{255, 255, 255, 255})) == 0 {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is the broadcast address", s)
	}
	if a4.String() != s {
		return netip.Addr{}, fmt.Errorf("tun_ip %q is not in canonical dotted-quad form", s)
	}
	return a4, nil
}

// parseTun6IP parses a tun6_ip string as a canonical IPv6 address. The address
// must be a true IPv6 (IPv4 and IPv4-mapped forms are rejected) and must not be
// the unspecified, loopback, link-local, or multicast address. Global unicast
// and unique-local addresses are both accepted.
func parseTun6IP(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("tun6_ip %q is not a valid address: %w", s, err)
	}
	// Is4In6 catches the IPv4-mapped form (::ffff:10.0.0.1), which netip keeps
	// address-family-agnostic and reports as Is6; Unmap catches plain IPv4.
	if !a.Is6() || a.Is4In6() || a.Unmap().Is4() {
		return netip.Addr{}, fmt.Errorf("tun6_ip %q is not an IPv6 address", s)
	}
	if a.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("tun6_ip %q is the unspecified address", s)
	}
	if a.IsLoopback() {
		return netip.Addr{}, fmt.Errorf("tun6_ip %q is a loopback address", s)
	}
	if a.IsLinkLocalUnicast() {
		return netip.Addr{}, fmt.Errorf("tun6_ip %q is a link-local address", s)
	}
	if a.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("tun6_ip %q is a multicast address", s)
	}
	if a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("tun6_ip %q is a zone-scoped address", s)
	}
	if a.String() != s {
		return netip.Addr{}, fmt.Errorf("tun6_ip %q is not in canonical form", s)
	}
	return a, nil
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

// Tun6IP returns the assigned TUN IPv6 for id. The bool reports whether the
// entry carried a tun6_ip.
func (k *KeyRing) Tun6IP(id string) (netip.Addr, bool) {
	if k == nil {
		return netip.Addr{}, false
	}
	ip, ok := k.tun6ByID[id]
	return ip, ok
}

// Lookup returns a copy of the Ed25519 component of the pinned identity
// bundle for id: the last ed25519.PublicKeySize bytes of the bundle.
// Session decisions — admission, eviction, bundle pins — compare the full
// bundle through Bundle, because comparing this half alone misses a rotation
// of the post-quantum half; the accessor remains as an element-level view
// for tooling and tests.
func (k *KeyRing) Lookup(id string) (ed25519.PublicKey, bool) {
	if k == nil {
		return nil, false
	}
	bundle, ok := k.byID[id]
	if !ok {
		return nil, false
	}
	return append(ed25519.PublicKey(nil), bundle[mlDSAPubKeySize:]...), true
}

// Bundle returns a copy of the pinned identity bundle for id: the full
// bundleSize bytes, ML-DSA-87 public key followed by the Ed25519 public key.
func (k *KeyRing) Bundle(id string) ([]byte, bool) {
	if k == nil {
		return nil, false
	}
	bundle, ok := k.byID[id]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), bundle...), true
}

// KeyRingV2 returns the same entries in the v2 ring representation. The
// daemon loads one ring; the flight path consults ServerConfig.KeyRingV2. For
// a v3-loaded ring each entry exposes its first key in document order — the
// single-key view the pre-multi-key consumers read; the full key list and the
// per-key lifecycle judgment live on KeyRing (Keys, ActiveKeys, CheckKey).
func (k *KeyRing) KeyRingV2() *KeyRingV2 {
	if k == nil {
		return nil
	}
	byID := make(map[string]ringV2Entry, len(k.ids))
	for _, id := range k.ids {
		byID[id] = ringV2Entry{
			alg:    ringV2Suite,
			bundle: append([]byte(nil), k.byID[id]...),
			tunIP:  k.tunIPByID[id],
			tun6IP: k.tun6ByID[id],
		}
	}
	return &KeyRingV2{
		byID:      byID,
		ids:       append([]string(nil), k.ids...),
		tunIPByID: maps.Clone(k.tunIPByID),
		tun6ByID:  maps.Clone(k.tun6ByID),
	}
}

// MarshalJSON renders the ring in the schema it was loaded as (contract §2):
// a v3-loaded ring renders entries sorted by id, each carrying id, the keys
// array in document order (alg, public_key in hex, and only the optional
// fields the key actually carries), and the optional TUN addresses. Rings
// built from entries or loaded through the v2 compatibility path render in
// the superseded v2 single-key schema. Both forms round-trip through
// ParseKeyRing.
func (k *KeyRing) MarshalJSON() ([]byte, error) {
	if k == nil {
		return nil, errors.New("auth: marshal key ring: nil ring")
	}
	if k.version == RingShapeV3 {
		return k.marshalV3()
	}
	type wireEntry struct {
		ID        string `json:"id"`
		Alg       string `json:"alg"`
		PublicKey string `json:"public_key"`
		TunIP     string `json:"tun_ip,omitempty"`
		Tun6IP    string `json:"tun6_ip,omitempty"`
	}
	type wireRing struct {
		Clients []wireEntry `json:"clients"`
	}
	ring := wireRing{Clients: make([]wireEntry, 0, len(k.ids))}
	for _, id := range k.ids {
		entry := wireEntry{ID: id, Alg: ringV2Suite, PublicKey: hex.EncodeToString(k.byID[id])}
		if ip, ok := k.tunIPByID[id]; ok {
			entry.TunIP = ip.String()
		}
		if ip, ok := k.tun6ByID[id]; ok {
			entry.Tun6IP = ip.String()
		}
		ring.Clients = append(ring.Clients, entry)
	}
	return json.Marshal(ring)
}

// marshalV3 renders a v3-loaded ring in the keys[] schema: keys in document
// order so the file a reviewer reads is the file the daemon loaded, optional
// key fields emitted only when the key carries them, expiry timestamps in the
// canonical ring form, and revoked emitted only when true (revoked:false
// reads the same as absent, so it is not written back).
func (k *KeyRing) marshalV3() ([]byte, error) {
	type wireKey struct {
		Alg       string `json:"alg"`
		PublicKey string `json:"public_key"`
		NotBefore string `json:"not_before,omitempty"`
		NotAfter  string `json:"not_after,omitempty"`
		Note      string `json:"note,omitempty"`
		Revoked   bool   `json:"revoked,omitempty"`
	}
	type wireEntry struct {
		ID     string    `json:"id"`
		Keys   []wireKey `json:"keys"`
		TunIP  string    `json:"tun_ip,omitempty"`
		Tun6IP string    `json:"tun6_ip,omitempty"`
	}
	type wireRing struct {
		Clients []wireEntry `json:"clients"`
	}
	ring := wireRing{Clients: make([]wireEntry, 0, len(k.ids))}
	for _, id := range k.ids {
		entry := wireEntry{ID: id}
		for _, rk := range k.keysByKey[id] {
			wk := wireKey{
				Alg:       rk.Alg,
				PublicKey: hex.EncodeToString(rk.Bundle),
				Revoked:   rk.Revoked,
				Note:      rk.Note,
			}
			if !rk.NotBefore.IsZero() {
				wk.NotBefore = rk.NotBefore.Format(ringTimeLayout)
			}
			if !rk.NotAfter.IsZero() {
				wk.NotAfter = rk.NotAfter.Format(ringTimeLayout)
			}
			entry.Keys = append(entry.Keys, wk)
		}
		if ip, ok := k.tunIPByID[id]; ok {
			entry.TunIP = ip.String()
		}
		if ip, ok := k.tun6ByID[id]; ok {
			entry.Tun6IP = ip.String()
		}
		ring.Clients = append(ring.Clients, entry)
	}
	return json.Marshal(ring)
}

// IDs returns the client IDs in sorted order.
func (k *KeyRing) IDs() []string {
	if k == nil {
		return nil
	}
	out := append([]string(nil), k.ids...)
	return out
}

// RingShape is the shape classifier's verdict on a key-ring document.
type RingShape int

const (
	// RingShapeMalformed is a document that is not a ring document at all:
	// unreadable JSON, a non-object top level, keys the ring format does not
	// name, or entries that are not objects.
	RingShapeMalformed RingShape = iota
	// RingShapeV1 is the superseded schema: entries carrying id, public_key,
	// and optionally tun_ip/tun6_ip, with no "alg" key. This build refuses
	// v1 documents at load (ParseKeyRing names the client, the expected
	// algorithm, and the expected bundle size).
	RingShapeV1
	// RingShapeV2 is the superseded single-key schema, read for one
	// compatibility release: entries that carry the "alg" key naming the
	// identity suite and the full identity bundle as the public key. Parsed
	// and loaded by ParseKeyRing (each client earning one superseded-schema
	// warning); ParseKeyRingV2 parses the same schema into the v2
	// representation.
	RingShapeV2
	// RingShapeV3 is the schema this build loads natively: entries carry a
	// "keys" array of identity keys, each naming the suite and the identity
	// bundle, with optional not_before/not_after validity bounds, an optional
	// note, and an optional revoked flag. Parsed by ParseKeyRingV3 and
	// loaded by ParseKeyRing.
	RingShapeV3
)

// String names the shape for logs and reports: "malformed", "v1", "v2", or
// "v3".
func (s RingShape) String() string {
	switch s {
	case RingShapeMalformed:
		return "malformed"
	case RingShapeV1:
		return "v1"
	case RingShapeV2:
		return "v2"
	case RingShapeV3:
		return "v3"
	}
	return fmt.Sprintf("RingShape(%d)", int(s))
}

// ClassifyKeyRing reports the shape of a key-ring document without refusing
// it: v1 documents classify positively, v2 documents (entries carrying the
// "alg" key) classify positively, v3 documents (entries carrying the "keys"
// array) classify positively, and everything else — garbage, truncated text
// that never established a ring structure — classifies malformed. The
// classifier never panics and never refuses; loadability is the parser's
// concern, not this one's.
//
// Shape is decided by field presence and absence, the way the ring schema
// defines it: a top-level null or an empty object decodes to the empty ring
// today and classifies v1; a "clients" array whose entries carry "keys" is v3
// even if the document is truncated after the "keys" key was seen, and one
// whose entries carry "alg" is v2 even if the document is truncated after the
// "alg" key was seen (a recognizable header, not malformed); an entry-level
// key the schema does not name does not change the shape — it is a load
// refusal, not a shape verdict. When a document carries evidence of both v2
// and v3 entries, v3 outranks: the keys[] schema is the newer shape claim.
//
// Schema evidence is kept separate from structural validity: once an entry has
// supplied "alg" or "keys", a later structural defect — a repeated "clients"
// key, a scalar entry, an extra top-level key — does not erase the evidence.
// The verdict stays the schema the evidence named, and the parser reports the
// defect. A "clients": null value records no evidence but does not end the
// walk either, so evidence in a later "clients" array still classifies.
func ClassifyKeyRing(data []byte) RingShape {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return RingShapeMalformed
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		if tok == nil {
			// A top-level null decodes to the empty ring today.
			return RingShapeV1
		}
		return RingShapeMalformed
	}
	if delim != '{' {
		return RingShapeMalformed
	}
	sawClients := false
	sawV2 := false
	sawV3 := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return shapeAfterTruncation(sawV3, sawV2)
		}
		key, _ := keyTok.(string)
		if key != "clients" {
			// A top-level key the ring format does not name is a structural
			// defect; evidence already gathered outranks it.
			if sawV3 {
				return RingShapeV3
			}
			if sawV2 {
				return RingShapeV2
			}
			return RingShapeMalformed
		}
		sawClients = true
		valTok, err := dec.Token()
		if err != nil {
			return shapeAfterTruncation(sawV3, sawV2)
		}
		valDelim, isValDelim := valTok.(json.Delim)
		if !isValDelim {
			if valTok == nil {
				// "clients": null decodes to the empty ring today. It records
				// no schema evidence, but it does not end the walk either: a
				// later "clients" array may still carry schema evidence.
				continue
			}
			if sawV3 {
				return RingShapeV3
			}
			if sawV2 {
				return RingShapeV2
			}
			return RingShapeMalformed
		}
		if valDelim != '[' {
			if sawV3 {
				return RingShapeV3
			}
			if sawV2 {
				return RingShapeV2
			}
			return RingShapeMalformed
		}
		for dec.More() {
			elemTok, err := dec.Token()
			if err != nil {
				return shapeAfterTruncation(sawV3, sawV2)
			}
			elemDelim, isElemDelim := elemTok.(json.Delim)
			if !isElemDelim {
				if sawV3 {
					return RingShapeV3
				}
				if sawV2 {
					return RingShapeV2
				}
				return RingShapeMalformed
			}
			if elemDelim != '{' {
				if sawV3 {
					return RingShapeV3
				}
				if sawV2 {
					return RingShapeV2
				}
				return RingShapeMalformed
			}
			for dec.More() {
				entryKeyTok, err := dec.Token()
				if err != nil {
					return shapeAfterTruncation(sawV3, sawV2)
				}
				entryKey, _ := entryKeyTok.(string)
				if entryKey == "alg" {
					sawV2 = true
				}
				if entryKey == "keys" {
					sawV3 = true
				}
				if err := skipRingValue(dec); err != nil {
					return shapeAfterTruncation(sawV3, sawV2)
				}
			}
			if _, err := dec.Token(); err != nil {
				return shapeAfterTruncation(sawV3, sawV2)
			}
		}
		if _, err := dec.Token(); err != nil {
			return shapeAfterTruncation(sawV3, sawV2)
		}
	}
	if _, err := dec.Token(); err != nil {
		return shapeAfterTruncation(sawV3, sawV2)
	}
	if !sawClients {
		// An empty object decodes to the empty ring today.
		return RingShapeV1
	}
	if sawV3 {
		return RingShapeV3
	}
	if sawV2 {
		return RingShapeV2
	}
	return RingShapeV1
}

// shapeAfterTruncation resolves a walk that died mid-document — whether from
// incompleteness or from invalid syntax: a header whose "keys" or "alg" key
// was already seen stays the schema that evidence names (recognizable,
// truncated), one that never saw either is malformed. Schema evidence
// outranks the defect that ended the walk, and v3 evidence outranks v2.
func shapeAfterTruncation(sawV3, sawV2 bool) RingShape {
	if sawV3 {
		return RingShapeV3
	}
	if sawV2 {
		return RingShapeV2
	}
	return RingShapeMalformed
}

// ringV2Suite is the only algorithm a v2 ring entry may name in this build.
const ringV2Suite = "ml-dsa-87+ed25519"

// RingV2Algorithm is the identity suite every v2 key ring entry must name:
// the hybrid ML-DSA-87 + Ed25519 bundle defined in contract §2. Exported so
// producers of ring documents and ring fixtures name the same value the
// parser admits.
const RingV2Algorithm = ringV2Suite

// IdentityBundleSize is the byte length of a v2 identity bundle:
// ML-DSA-87 public key (2,592 bytes) followed by the Ed25519 public key
// (32 bytes), per contract §2.
const IdentityBundleSize = bundleSize

// mlDSAPubKeySize is the ML-DSA-87 public-key figure the first half of a v2
// bundle must carry: the bundle is ML-DSA-87 pubkey[2592] || Ed25519
// pubkey[32] = 2,624 bytes, so the ML-DSA half is the bundle minus the
// ed25519 half.
const mlDSAPubKeySize = bundleSize - ed25519.PublicKeySize

var (
	ringV2ClientSchema = &ringObjectSchema{fields: map[string]ringValueSchema{
		"id":         {},
		"alg":        {},
		"public_key": {},
		"tun_ip":     {},
		"tun6_ip":    {},
	}}
	ringV2TopSchema = &ringObjectSchema{fields: map[string]ringValueSchema{
		"clients": {list: ringV2ClientSchema},
	}}
	// ringV3KeySchema governs one element of an entry's keys array: the
	// suite name and identity bundle are required, the validity window,
	// revocation flag, and operator note are optional, and nothing else may
	// appear — the same strictness the entry objects are walked with.
	ringV3KeySchema = &ringObjectSchema{fields: map[string]ringValueSchema{
		"alg":        {},
		"public_key": {},
		"not_before": {},
		"not_after":  {},
		"note":       {},
		"revoked":    {},
	}}
	ringV3ClientSchema = &ringObjectSchema{fields: map[string]ringValueSchema{
		"id":      {},
		"keys":    {list: ringV3KeySchema},
		"tun_ip":  {},
		"tun6_ip": {},
	}}
	ringV3TopSchema = &ringObjectSchema{fields: map[string]ringValueSchema{
		"clients": {list: ringV3ClientSchema},
	}}
)

// ringV2Entry is one client identity in a v2 ring: the suite name, the decoded
// public bundle, and the optional TUN addresses.
type ringV2Entry struct {
	alg    string
	bundle []byte
	tunIP  netip.Addr
	tun6IP netip.Addr
}

// KeyRingV2 holds validated v2 ring entries. Its fields are unexported. It is
// the v2-schema representation of the same entries the loadable KeyRing
// holds; a ring loaded through ParseKeyRing exposes it through KeyRing.KeyRingV2.
type KeyRingV2 struct {
	byID      map[string]ringV2Entry
	ids       []string
	tunIPByID map[string]netip.Addr
	tun6ByID  map[string]netip.Addr
}

// ParseKeyRingV2 validates a v2 ring document held in data. It applies the
// same strictness as ParseKeyRing — unknown fields refused, repeated keys and
// case variants refused, trailing bytes refused, TUN addresses canonical and
// deliverable, IDs unique — plus the v2 schema's own rules: every entry must
// name "alg", and this build admits only "ml-dsa-87+ed25519"; every public key
// must be the 2,624-byte bundle in hex, and both halves must be usable key
// material: the ML-DSA-87 half must decode through the constructor and
// round-trip through Bytes(), and the ed25519 half must pass
// ValidatePublicKey.
func ParseKeyRingV2(data []byte) (*KeyRingV2, error) {
	// Invalid UTF-8 anywhere in the document is refused before any decode,
	// for the same reason ParseKeyRing refuses it: the decode substitutes
	// invalid bytes inside string values, so an id carrying them would
	// otherwise be accepted as its substituted form.
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("auth: parse key ring v2: document contains invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkRingValue(dec, ringValueSchema{obj: ringV2TopSchema}); err != nil {
		return nil, fmt.Errorf("auth: parse key ring v2: %v", err)
	}
	var file struct {
		Clients []struct {
			ID        string `json:"id"`
			Alg       string `json:"alg"`
			PublicKey string `json:"public_key"`
			TunIP     string `json:"tun_ip,omitempty"`
			Tun6IP    string `json:"tun6_ip,omitempty"`
		} `json:"clients"`
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("auth: parse key ring v2: %w", err)
	}
	if off := dec.InputOffset(); off < int64(len(data)) {
		if rest := bytes.TrimLeft(data[off:], " \t\r\n"); len(rest) > 0 {
			return nil, fmt.Errorf("auth: parse key ring v2: invalid character %q after top-level value", rest[0])
		}
	}

	byID := make(map[string]ringV2Entry, len(file.Clients))
	ids := make([]string, 0, len(file.Clients))
	tunIPByID := make(map[string]netip.Addr, len(file.Clients))
	tun6ByID := make(map[string]netip.Addr, len(file.Clients))
	seenIP := make(map[string]string, len(file.Clients))
	seen6 := make(map[string]string, len(file.Clients))
	for _, c := range file.Clients {
		if !validClientID(c.ID) {
			return nil, fmt.Errorf("auth: v2 key ring ID %q must be 1..64 bytes", c.ID)
		}
		if c.Alg == "" {
			return nil, fmt.Errorf("auth: v2 key ring entry %q: missing required \"alg\"; this build admits only %q", c.ID, ringV2Suite)
		}
		if c.Alg != ringV2Suite {
			return nil, fmt.Errorf("auth: v2 key ring entry %q: unknown algorithm %q; this build admits only %q", c.ID, c.Alg, ringV2Suite)
		}
		raw, err := hex.DecodeString(c.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("auth: v2 decode public key for %q: %w", c.ID, err)
		}
		if len(raw) != bundleSize {
			return nil, fmt.Errorf("auth: v2 public key for %q is %d bytes, want %d", c.ID, len(raw), bundleSize)
		}
		if err := validateV2MLDSAPub(c.ID, raw[:mlDSAPubKeySize]); err != nil {
			return nil, err
		}
		if err := ValidatePublicKey(ed25519.PublicKey(raw[mlDSAPubKeySize:])); err != nil {
			return nil, fmt.Errorf("auth: v2 public key for %q: %w", c.ID, err)
		}
		var tunIP netip.Addr
		if c.TunIP != "" {
			tunIP, err = parseTunIP(c.TunIP)
			if err != nil {
				return nil, fmt.Errorf("auth: v2 key ring %q: %w", c.ID, err)
			}
		}
		var tun6IP netip.Addr
		if c.Tun6IP != "" {
			tun6IP, err = parseTun6IP(c.Tun6IP)
			if err != nil {
				return nil, fmt.Errorf("auth: v2 key ring %q: %w", c.ID, err)
			}
		}
		if _, exists := byID[c.ID]; exists {
			return nil, fmt.Errorf("auth: v2 duplicate key ring ID %q", c.ID)
		}
		if tunIP.IsValid() {
			key := tunIP.String()
			if other, ok := seenIP[key]; ok {
				return nil, fmt.Errorf("auth: v2 duplicate key ring tun_ip %s (%q and %q)", tunIP, other, c.ID)
			}
			seenIP[key] = c.ID
			tunIPByID[c.ID] = tunIP
		}
		if tun6IP.IsValid() {
			key := tun6IP.String()
			if other, ok := seen6[key]; ok {
				return nil, fmt.Errorf("auth: v2 duplicate key ring tun6_ip %s (%q and %q)", tun6IP, other, c.ID)
			}
			seen6[key] = c.ID
			tun6ByID[c.ID] = tun6IP
		}
		byID[c.ID] = ringV2Entry{alg: c.Alg, bundle: append([]byte(nil), raw...), tunIP: tunIP, tun6IP: tun6IP}
		ids = append(ids, c.ID)
	}
	sort.Strings(ids)
	return &KeyRingV2{byID: byID, ids: ids, tunIPByID: tunIPByID, tun6ByID: tun6ByID}, nil
}

// validateV2MLDSAPub proves one v2 ring entry's ML-DSA-87 public half is
// usable key material, naming the entry with the established v2 refusal
// prefix. validateRingMLDSAPub is the shared judgment; the context names the
// entry (and, for a v3 key, which key of the entry) so the refusal line
// points at the exact element of the document.
func validateV2MLDSAPub(id string, mlPart []byte) error {
	return validateRingMLDSAPub(fmt.Sprintf("v2 public key for %q", id), mlPart)
}

func validateRingMLDSAPub(context string, mlPart []byte) error {
	if len(mlPart) != mldsa.MLDSA87().PublicKeySize() {
		return fmt.Errorf("auth: %s: ML-DSA-87 component is %d bytes, want %d", context, len(mlPart), mldsa.MLDSA87().PublicKeySize())
	}
	allZero := true
	for _, b := range mlPart {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return fmt.Errorf("auth: %s: ML-DSA-87 component is the all-zero encoding; a degenerate key is not usable identity material", context)
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mlPart)
	if err != nil {
		return fmt.Errorf("auth: %s: ML-DSA-87 component: %w", context, err)
	}
	if !bytes.Equal(pk.Bytes(), mlPart) {
		return fmt.Errorf("auth: %s: ML-DSA-87 component does not round-trip through the constructor", context)
	}
	return nil
}

// IDs returns the client IDs in sorted order.
func (k *KeyRingV2) IDs() []string {
	if k == nil {
		return nil
	}
	out := append([]string(nil), k.ids...)
	return out
}

// Bundle returns a copy of the pinned public bundle for id.
func (k *KeyRingV2) Bundle(id string) ([]byte, bool) {
	if k == nil {
		return nil, false
	}
	e, ok := k.byID[id]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), e.bundle...), true
}

// TunIP returns the assigned TUN IPv4 for id. The bool reports whether the
// entry carried a tun_ip.
func (k *KeyRingV2) TunIP(id string) (netip.Addr, bool) {
	if k == nil {
		return netip.Addr{}, false
	}
	ip, ok := k.tunIPByID[id]
	return ip, ok
}

// Tun6IP returns the assigned TUN IPv6 for id. The bool reports whether the
// entry carried a tun6_ip.
func (k *KeyRingV2) Tun6IP(id string) (netip.Addr, bool) {
	if k == nil {
		return netip.Addr{}, false
	}
	ip, ok := k.tun6ByID[id]
	return ip, ok
}

// ringV3Entry is one client identity in a v3 ring: its keys in document
// order, and the optional TUN addresses.
type ringV3Entry struct {
	keys   []RingKey
	tunIP  netip.Addr
	tun6IP netip.Addr
}

// KeyRingV3 holds validated v3 ring entries: the representation of a keys[]
// document before it becomes a loadable KeyRing. Its fields are unexported.
// ParseKeyRing parses and loads a v3 document in one step; this type is what
// the parse produces and load consumes.
type KeyRingV3 struct {
	byID      map[string]ringV3Entry
	ids       []string
	tunIPByID map[string]netip.Addr
	tun6ByID  map[string]netip.Addr
}

// ParseKeyRingV3 validates a v3 ring document held in data. It applies the
// same strictness as ParseKeyRingV2 — unknown fields refused, repeated keys
// and case variants refused, trailing bytes refused, TUN addresses canonical
// and deliverable, IDs unique — plus the v3 schema's own rules: every entry
// must carry a non-empty "keys" array; every key must name "alg" (this build
// admits only "ml-dsa-87+ed25519") and carry the 2,624-byte bundle in hex
// with both halves usable; not_before and not_after are optional canonical
// RFC 3339 UTC timestamps, and an omitted bound is unbounded in that
// direction; revoked must be a JSON boolean (revoked:false reads the same as
// absent); note is free text. Two keys of one ID may not share a selector —
// the selector is derived from the bundle, so a repeated selector is a
// repeated key wearing a new note.
func ParseKeyRingV3(data []byte) (*KeyRingV3, error) {
	// Invalid UTF-8 anywhere in the document is refused before any decode,
	// for the same reason ParseKeyRing refuses it: the decode substitutes
	// invalid bytes inside string values, so an id carrying them would
	// otherwise be accepted as its substituted form.
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("auth: parse key ring v3: document contains invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkRingValue(dec, ringValueSchema{obj: ringV3TopSchema}); err != nil {
		return nil, fmt.Errorf("auth: parse key ring v3: %v", err)
	}
	var file struct {
		Clients []struct {
			ID   string `json:"id"`
			Keys []struct {
				Alg       string `json:"alg"`
				PublicKey string `json:"public_key"`
				NotBefore string `json:"not_before,omitempty"`
				NotAfter  string `json:"not_after,omitempty"`
				Note      string `json:"note,omitempty"`
				Revoked   bool   `json:"revoked,omitempty"`
			} `json:"keys"`
			TunIP  string `json:"tun_ip,omitempty"`
			Tun6IP string `json:"tun6_ip,omitempty"`
		} `json:"clients"`
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("auth: parse key ring v3: %w", err)
	}
	if off := dec.InputOffset(); off < int64(len(data)) {
		if rest := bytes.TrimLeft(data[off:], " \t\r\n"); len(rest) > 0 {
			return nil, fmt.Errorf("auth: parse key ring v3: invalid character %q after top-level value", rest[0])
		}
	}

	byID := make(map[string]ringV3Entry, len(file.Clients))
	ids := make([]string, 0, len(file.Clients))
	tunIPByID := make(map[string]netip.Addr, len(file.Clients))
	tun6ByID := make(map[string]netip.Addr, len(file.Clients))
	seenIP := make(map[string]string, len(file.Clients))
	seen6 := make(map[string]string, len(file.Clients))
	for _, c := range file.Clients {
		if !validClientID(c.ID) {
			return nil, fmt.Errorf("auth: v3 key ring ID %q must be 1..64 bytes", c.ID)
		}
		if c.Keys == nil {
			return nil, fmt.Errorf("auth: v3 key ring entry %q: missing required \"keys\" array; every v3 entry carries one or more identity keys", c.ID)
		}
		if len(c.Keys) == 0 {
			return nil, fmt.Errorf("auth: v3 key ring entry %q: \"keys\" array is empty; every v3 entry carries at least one identity key", c.ID)
		}
		var tunIP netip.Addr
		var err error
		if c.TunIP != "" {
			tunIP, err = parseTunIP(c.TunIP)
			if err != nil {
				return nil, fmt.Errorf("auth: v3 key ring %q: %w", c.ID, err)
			}
		}
		var tun6IP netip.Addr
		if c.Tun6IP != "" {
			tun6IP, err = parseTun6IP(c.Tun6IP)
			if err != nil {
				return nil, fmt.Errorf("auth: v3 key ring %q: %w", c.ID, err)
			}
		}
		keys := make([]RingKey, 0, len(c.Keys))
		seenSelector := make(map[[IdentitySelectorSize]byte]int, len(c.Keys))
		for i, ck := range c.Keys {
			if ck.Alg == "" {
				return nil, fmt.Errorf("auth: v3 key ring entry %q key %d: missing required \"alg\"; this build admits only %q", c.ID, i, ringV2Suite)
			}
			if ck.Alg != ringV2Suite {
				return nil, fmt.Errorf("auth: v3 key ring entry %q key %d: unknown algorithm %q; this build admits only %q", c.ID, i, ck.Alg, ringV2Suite)
			}
			raw, err := hex.DecodeString(ck.PublicKey)
			if err != nil {
				return nil, fmt.Errorf("auth: v3 decode public key for %q key %d: %w", c.ID, i, err)
			}
			if len(raw) != bundleSize {
				return nil, fmt.Errorf("auth: v3 public key for %q key %d is %d bytes, want %d", c.ID, i, len(raw), bundleSize)
			}
			if err := validateRingMLDSAPub(fmt.Sprintf("v3 public key for %q key %d", c.ID, i), raw[:mlDSAPubKeySize]); err != nil {
				return nil, err
			}
			if err := ValidatePublicKey(ed25519.PublicKey(raw[mlDSAPubKeySize:])); err != nil {
				return nil, fmt.Errorf("auth: v3 public key for %q key %d: %w", c.ID, i, err)
			}
			var notBefore, notAfter time.Time
			if ck.NotBefore != "" {
				notBefore, err = parseRingTime(ck.NotBefore)
				if err != nil {
					return nil, fmt.Errorf("auth: v3 key ring entry %q key %d: not_before: %w", c.ID, i, err)
				}
			}
			if ck.NotAfter != "" {
				notAfter, err = parseRingTime(ck.NotAfter)
				if err != nil {
					return nil, fmt.Errorf("auth: v3 key ring entry %q key %d: not_after: %w", c.ID, i, err)
				}
			}
			rk := RingKey{
				ID:        c.ID,
				Alg:       ck.Alg,
				Bundle:    append([]byte(nil), raw...),
				Selector:  IdentitySelector(raw),
				NotBefore: notBefore,
				NotAfter:  notAfter,
				Revoked:   ck.Revoked,
				Note:      ck.Note,
			}
			var sel [IdentitySelectorSize]byte
			copy(sel[:], rk.Selector)
			if first, dup := seenSelector[sel]; dup {
				return nil, fmt.Errorf("auth: v3 key ring entry %q: duplicate key selector %s (keys %d and %d)", c.ID, rk.SelectorString(), first, i)
			}
			seenSelector[sel] = i
			keys = append(keys, rk)
		}
		if _, exists := byID[c.ID]; exists {
			return nil, fmt.Errorf("auth: v3 duplicate key ring ID %q", c.ID)
		}
		if tunIP.IsValid() {
			key := tunIP.String()
			if other, ok := seenIP[key]; ok {
				return nil, fmt.Errorf("auth: v3 duplicate key ring tun_ip %s (%q and %q)", tunIP, other, c.ID)
			}
			seenIP[key] = c.ID
			tunIPByID[c.ID] = tunIP
		}
		if tun6IP.IsValid() {
			key := tun6IP.String()
			if other, ok := seen6[key]; ok {
				return nil, fmt.Errorf("auth: v3 duplicate key ring tun6_ip %s (%q and %q)", tun6IP, other, c.ID)
			}
			seen6[key] = c.ID
			tun6ByID[c.ID] = tun6IP
		}
		byID[c.ID] = ringV3Entry{keys: keys, tunIP: tunIP, tun6IP: tun6IP}
		ids = append(ids, c.ID)
	}
	sort.Strings(ids)
	return &KeyRingV3{byID: byID, ids: ids, tunIPByID: tunIPByID, tun6ByID: tun6ByID}, nil
}

// IDs returns the client IDs in sorted order.
func (k *KeyRingV3) IDs() []string {
	if k == nil {
		return nil
	}
	return append([]string(nil), k.ids...)
}

// Keys returns copies of the identity keys of id in document order, or nil
// when the ring has no entry for id.
func (k *KeyRingV3) Keys(id string) []RingKey {
	if k == nil {
		return nil
	}
	list := k.byID[id].keys
	if list == nil {
		return nil
	}
	out := make([]RingKey, 0, len(list))
	for _, rk := range list {
		rk.Bundle = append([]byte(nil), rk.Bundle...)
		rk.Selector = append([]byte(nil), rk.Selector...)
		out = append(out, rk)
	}
	return out
}

// TunIP returns the assigned TUN IPv4 for id. The bool reports whether the
// entry carried a tun_ip.
func (k *KeyRingV3) TunIP(id string) (netip.Addr, bool) {
	if k == nil {
		return netip.Addr{}, false
	}
	ip, ok := k.tunIPByID[id]
	return ip, ok
}

// Tun6IP returns the assigned TUN IPv6 for id. The bool reports whether the
// entry carried a tun6_ip.
func (k *KeyRingV3) Tun6IP(id string) (netip.Addr, bool) {
	if k == nil {
		return netip.Addr{}, false
	}
	ip, ok := k.tun6ByID[id]
	return ip, ok
}

// load turns a validated v3 document into the loadable ring. Structural
// validation already happened in ParseKeyRingV3; what happens here is the
// load-time judgment: an identity with no usable key right now is ACCEPTED —
// it earns one warning naming the ID and its latest expiry — because load is
// a schema gate, not a liveness gate. Refusing the whole ring for one expired
// certificate would take every other client down with it, and would make the
// common single edit (rotate an expired ID and revoke a retired one) fail
// exactly the half the operator most needs to land: the revocation.
func (v3 *KeyRingV3) load() (*KeyRing, error) {
	now := time.Now()
	byID := make(map[string][]byte, len(v3.ids))
	keysByKey := make(map[string][]RingKey, len(v3.ids))
	var warnings []string
	for _, id := range v3.ids {
		entry := v3.byID[id]
		byID[id] = append([]byte(nil), entry.keys[0].Bundle...)
		keysByKey[id] = entry.keys
		if len(activeKeysAt(entry.keys, now)) == 0 {
			warnings = append(warnings, inactiveIdentityWarning(id, entry.keys))
		}
	}
	return &KeyRing{
		byID:      byID,
		ids:       append([]string(nil), v3.ids...),
		tunIPByID: maps.Clone(v3.tunIPByID),
		tun6ByID:  maps.Clone(v3.tun6ByID),
		keysByKey: keysByKey,
		version:   RingShapeV3,
		warnings:  warnings,
	}, nil
}

// activeKeysAt is the package-internal judgment shared by KeyRingV3.load and
// KeyRing.ActiveKeys: the keys of one list usable at now, in document order.
func activeKeysAt(list []RingKey, now time.Time) []RingKey {
	out := make([]RingKey, 0, len(list))
	for _, rk := range list {
		if rk.validityVerdict(now) != nil {
			continue
		}
		out = append(out, rk)
	}
	return out
}
