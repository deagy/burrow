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
	"net/netip"
	"sort"
	"strings"
	"unicode/utf8"
)

// Entry is one client identity in the key ring.
type Entry struct {
	ID        string
	PublicKey ed25519.PublicKey // 32 bytes
	TunIP     netip.Addr        // zero = unset
	Tun6IP    netip.Addr        // zero = unset
}

// KeyRing holds validated client identities. Its fields are unexported.
type KeyRing struct {
	byID      map[string]ed25519.PublicKey
	ids       []string
	tunIPByID map[string]netip.Addr
	tun6ByID  map[string]netip.Addr
}

// NewKeyRing validates entries and builds a key ring.
//
// IDs must be unique and 1..64 bytes; every public key must be exactly 32
// bytes. Empty entries are allowed (a ring with no clients).
func NewKeyRing(entries []Entry) (*KeyRing, error) {
	byID := make(map[string]ed25519.PublicKey, len(entries))
	ids := make([]string, 0, len(entries))
	tunIPByID := make(map[string]netip.Addr, len(entries))
	tun6ByID := make(map[string]netip.Addr, len(entries))
	seenIP := make(map[string]string, len(entries))
	seen6 := make(map[string]string, len(entries))
	for _, e := range entries {
		if !validClientID(e.ID) {
			return nil, fmt.Errorf("auth: key ring ID %q must be 1..64 bytes", e.ID)
		}
		if len(e.PublicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("auth: key ring public key for %q must be %d bytes", e.ID, ed25519.PublicKeySize)
		}
		// A degenerate key (identity element, all-zero) verifies forged
		// signatures, so the ring refuses it at intake.
		if err := ValidatePublicKey(e.PublicKey); err != nil {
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
		byID[e.ID] = append(ed25519.PublicKey(nil), e.PublicKey...)
		ids = append(ids, e.ID)
	}
	sort.Strings(ids)
	return &KeyRing{byID: byID, ids: ids, tunIPByID: tunIPByID, tun6ByID: tun6ByID}, nil
}

// LoadKeyRing reads and validates the clients.json key ring at path. The read
// is bounded: a ring at or over MaxKeyRingBytes is refused by name (path, byte
// count, cap) before any parser sees bytes, and an oversize file is never
// truncated into a parse. It is a thin wrapper over ParseKeyRing so a caller
// that already holds the bytes can validate exactly those bytes (the daemon's
// startup and reload hash the file once and parse the same buffer, so the
// reported sha256 can never describe bytes other than the ring it validated).
//
// Expected format:
//
//	{"clients":[{"id":"alice","public_key":"<64 hex chars>","tun_ip":"10.77.0.2","tun6_ip":"fd00::2"}]}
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
// Its validation rules and error texts are identical to LoadKeyRing's after the
// read; LoadKeyRing is the file-reading entry point and ParseKeyRing is the
// byte-slice entry point the daemon uses so the bytes it hashes are the bytes it
// validates.
//
// A document containing invalid UTF-8 anywhere is refused before any decode:
// the decode substitutes invalid bytes inside string values, so an id carrying
// them would otherwise be accepted as its substituted form.
//
// A document whose entries carry the v2 ring schema's "alg" key is refused by
// name: this build admits v1 rings only, and the v2 schema is parsed
// (ParseKeyRingV2) but not loaded until the ring schema admission step. A v2
// document's own structural defects — repeated keys, trailing bytes, syntax
// errors, incompleteness — are diagnosed before that version refusal, so the
// operator sees the defect itself rather than the schema verdict.
//
// Parsing is strict: an unknown field is refused, and a repeated key
// or a key that differs from a known one only in case is refused, so what a
// reviewer or grep reads in the file is exactly what the daemon authenticates.
// Before this, json.Unmarshal's leniency let a duplicate key or a case variant
// ("Public_Key", "ID", a second "clients" array) silently win, so the appended
// attacker key authenticated while the listed one was reviewed.
func ParseKeyRing(data []byte) (*KeyRing, error) {
	// Invalid UTF-8 anywhere in the document is refused before any decode:
	// the decode substitutes invalid bytes inside string values, so an id
	// carrying them would otherwise be accepted as its substituted form.
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("auth: parse key ring: document contains invalid UTF-8")
	}
	if ClassifyKeyRing(data) == RingShapeV2 {
		// Structural errors are reported before the version gate, so a v2
		// document's own defects — repeated keys, trailing bytes, syntax
		// errors, incompleteness — are diagnosed instead of masked by the
		// version rejection.
		if err := checkRingV2Keys(data); err != nil {
			return nil, fmt.Errorf("auth: parse key ring: %v", err)
		}
		return nil, fmt.Errorf("auth: parse key ring: v2 ring schema document; this build admits v1 rings only")
	}
	if err := checkRingKeys(data); err != nil {
		return nil, fmt.Errorf("auth: parse key ring: %v", err)
	}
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
	// json.Unmarshal rejects trailing bytes; the streaming Decode above stops
	// after the first value, so the same check is done explicitly here with the
	// same wording. The walker already refused every non-canonical key, so
	// DisallowUnknownFields stays a backstop rather than the primary unknown-key
	// line.
	if off := dec.InputOffset(); off < int64(len(data)) {
		if rest := bytes.TrimLeft(data[off:], " \t\r\n"); len(rest) > 0 {
			return nil, fmt.Errorf("auth: parse key ring: invalid character %q after top-level value", rest[0])
		}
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
		var tun6IP netip.Addr
		if c.Tun6IP != "" {
			tun6IP, err = parseTun6IP(c.Tun6IP)
			if err != nil {
				return nil, fmt.Errorf("auth: key ring %q: %w", c.ID, err)
			}
		}
		entries = append(entries, Entry{ID: c.ID, PublicKey: ed25519.PublicKey(raw), TunIP: tunIP, Tun6IP: tun6IP})
	}
	return NewKeyRing(entries)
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

// RingShape is the shape classifier's verdict on a key-ring document.
type RingShape int

const (
	// RingShapeMalformed is a document that is not a ring document at all:
	// unreadable JSON, a non-object top level, keys the ring format does not
	// name, or entries that are not objects.
	RingShapeMalformed RingShape = iota
	// RingShapeV1 is the schema this build loads today: entries carrying id,
	// public_key, and optionally tun_ip/tun6_ip, with no "alg" key.
	RingShapeV1
	// RingShapeV2 is the schema defined for the next admission step: entries
	// that carry the "alg" key naming the identity suite. Recognized but not
	// loaded by this build (ParseKeyRingV2 parses it; ParseKeyRing refuses it
	// by name until the ring schema admission step).
	RingShapeV2
)

// String names the shape for logs and reports: "malformed", "v1", or "v2".
func (s RingShape) String() string {
	switch s {
	case RingShapeMalformed:
		return "malformed"
	case RingShapeV1:
		return "v1"
	case RingShapeV2:
		return "v2"
	}
	return fmt.Sprintf("RingShape(%d)", int(s))
}

// ClassifyKeyRing reports the shape of a key-ring document without refusing
// it: v1 documents classify positively, v2 documents (entries carrying the
// "alg" key) classify positively, and everything else — garbage, truncated
// text that never established a ring structure — classifies malformed. The
// classifier never panics and never refuses; loadability is the parser's
// concern, not this one's.
//
// Shape is decided by field presence and absence, the way the ring schema
// defines it: a top-level null or an empty object decodes to the empty ring
// today and classifies v1; a "clients" array whose entries carry "alg" is v2
// even if the document is truncated after the "alg" key was seen (a
// recognizable v2 header, not malformed); an entry-level key the schema does
// not name does not change the shape — it is a load refusal, not a shape
// verdict.
//
// Schema evidence is kept separate from structural validity: once an entry has
// supplied "alg", a later structural defect — a repeated "clients" key, a
// scalar entry, an extra top-level key — does not erase the evidence. The
// verdict stays the schema the evidence named, and the parser reports the
// defect. A "clients": null value records no evidence but does not end the
// walk either, so evidence in a later "clients" array still classifies v2.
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
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return shapeAfterTruncation(sawV2)
		}
		key, _ := keyTok.(string)
		if key != "clients" {
			// A top-level key the ring format does not name is a structural
			// defect; evidence already gathered outranks it.
			if sawV2 {
				return RingShapeV2
			}
			return RingShapeMalformed
		}
		sawClients = true
		valTok, err := dec.Token()
		if err != nil {
			return shapeAfterTruncation(sawV2)
		}
		valDelim, isValDelim := valTok.(json.Delim)
		if !isValDelim {
			if valTok == nil {
				// "clients": null decodes to the empty ring today. It records
				// no schema evidence, but it does not end the walk either: a
				// later "clients" array may still carry "alg" evidence.
				continue
			}
			if sawV2 {
				return RingShapeV2
			}
			return RingShapeMalformed
		}
		if valDelim != '[' {
			if sawV2 {
				return RingShapeV2
			}
			return RingShapeMalformed
		}
		for dec.More() {
			elemTok, err := dec.Token()
			if err != nil {
				return shapeAfterTruncation(sawV2)
			}
			elemDelim, isElemDelim := elemTok.(json.Delim)
			if !isElemDelim {
				if sawV2 {
					return RingShapeV2
				}
				return RingShapeMalformed
			}
			if elemDelim != '{' {
				if sawV2 {
					return RingShapeV2
				}
				return RingShapeMalformed
			}
			for dec.More() {
				entryKeyTok, err := dec.Token()
				if err != nil {
					return shapeAfterTruncation(sawV2)
				}
				entryKey, _ := entryKeyTok.(string)
				if entryKey == "alg" {
					sawV2 = true
				}
				if err := skipRingValue(dec); err != nil {
					return shapeAfterTruncation(sawV2)
				}
			}
			if _, err := dec.Token(); err != nil {
				return shapeAfterTruncation(sawV2)
			}
		}
		if _, err := dec.Token(); err != nil {
			return shapeAfterTruncation(sawV2)
		}
	}
	if _, err := dec.Token(); err != nil {
		return shapeAfterTruncation(sawV2)
	}
	if !sawClients {
		// An empty object decodes to the empty ring today.
		return RingShapeV1
	}
	if sawV2 {
		return RingShapeV2
	}
	return RingShapeV1
}

// shapeAfterTruncation resolves a walk that died mid-document — whether from
// incompleteness or from invalid syntax: a v2 header whose "alg" key was
// already seen stays v2 (recognizable, truncated), one that never saw it is
// malformed. Schema evidence outranks the defect that ended the walk.
func shapeAfterTruncation(sawV2 bool) RingShape {
	if sawV2 {
		return RingShapeV2
	}
	return RingShapeMalformed
}

// ringV2Suite is the only algorithm a v2 ring entry may name in this build.
const ringV2Suite = "ml-dsa-87+ed25519"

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
// parsed but not loaded by this build: the daemon's load path still admits v1
// rings only until the ring schema admission step.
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
// usable key material. The stdlib constructor only length-checks its input —
// it accepts the all-zero encoding and hands it back unchanged — so the
// degenerate encoding is refused here before the constructor runs; anything
// the constructor does accept must then round-trip through Bytes() unchanged.
func validateV2MLDSAPub(id string, mlPart []byte) error {
	if len(mlPart) != mldsa.MLDSA87().PublicKeySize() {
		return fmt.Errorf("auth: v2 public key for %q: ML-DSA-87 component is %d bytes, want %d", id, len(mlPart), mldsa.MLDSA87().PublicKeySize())
	}
	allZero := true
	for _, b := range mlPart {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return fmt.Errorf("auth: v2 public key for %q: ML-DSA-87 component is the all-zero encoding; a degenerate key is not usable identity material", id)
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mlPart)
	if err != nil {
		return fmt.Errorf("auth: v2 public key for %q: ML-DSA-87 component: %w", id, err)
	}
	if !bytes.Equal(pk.Bytes(), mlPart) {
		return fmt.Errorf("auth: v2 public key for %q: ML-DSA-87 component does not round-trip through the constructor", id)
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
