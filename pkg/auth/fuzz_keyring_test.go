package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzKeyRing drives ParseKeyRing over arbitrary bytes. The ring document is
// attacker-influenced (it is loaded from a file the operator edits, and the
// daemon hashes and parses the same bytes), so no input may panic, and a
// document that PARSES must already satisfy every invariant NewKeyRing builds:
// IDs unique and 1..64 bytes; every entry naming the admitted suite with a
// legal, non-degenerate identity bundle; and the optional tun_ip / tun6_ip
// assignments unique across the ring.
//
// Accept/reject is decided by an oracle built from the ring invariants,
// independently of the parser: ringOracle walks the document's own JSON shape
// against the schema contract and checks the invariants itself, and the target
// requires ParseKeyRing to AGREE with that classification in both directions —
// a document the oracle accepts must parse with a nil error, a document the
// oracle refuses must produce a non-nil error. The old defect treated ANY
// error as a valid outcome, so a parser that refused everything passed; the
// oracle-accept side is what distinguishes "correctly refused" from
// "over-refused".
//
// The load path admits only the v2 ring schema: an entry must name the suite
// field "alg" with the admitted value and carry the suite's bundle figure.
// v1-shaped documents (entries without the suite field) are refused at load.
// The seed corpus pins a representative of each shape, including the v2
// grammar shapes (bundle-length key without the suite field, wrong-length key,
// suite-labeled document) that entered with the v2 admission rules, so their
// verdicts stay pinned here as admission moves.
//
// Mutation: dropping a NewKeyRing/ParseKeyRing guard — the duplicate-ID, the
// key-length rule, the degenerate-key intake, or the duplicate tun_ip /
// tun6_ip checks — lets a ring that violates one of those invariants parse to
// success, so the oracle-reject side (or the matching assertion below) fails
// -> FuzzKeyRing red.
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
	// v2 grammar shapes and wrong-length/degenerate keys: documents without
	// the suite field are refused at load (v1 shape), a suite-labeled entry
	// with a wrong-length key is refused by the bundle rule, and degenerate
	// keys are refused by intake — all pinned so the shapes stay covered.
	f.Add([]byte(`{"clients":[{"id":"laptop","public_key":"` + strings.Repeat("ab", bundleSize) + `"}]}`)) // bundle-length key, no suite field
	f.Add([]byte(`{"clients":[{"id":"laptop","public_key":"` + strings.Repeat("cd", 64) + `"}]}`))         // wrong-length key
	f.Add([]byte(`{"clients":[{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"` + hexKey(3) + `"}]}`))
	f.Add([]byte(`{"clients":[{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"` + strings.Repeat("ef", bundleSize) + `"}]}`))
	f.Add([]byte(`{"clients":[{"id":"laptop","public_key":"` + strings.Repeat("00", 32) + `"}]}`))   // all-zero degenerate key
	f.Add([]byte(`{"clients":[{"id":"laptop","public_key":"01` + strings.Repeat("00", 31) + `"}]}`)) // identity degenerate key

	f.Fuzz(func(t *testing.T, data []byte) {
		oracleEntries, accept := ringOracle(data)
		ring, err := ParseKeyRing(data)
		switch {
		case accept && err != nil:
			t.Fatalf("oracle accepts the document but ParseKeyRing refused it: %v", err)
		case !accept && err == nil:
			t.Fatalf("oracle refuses the document but ParseKeyRing accepted it")
		case err != nil:
			return // both sides refuse: agreement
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
		if len(ids) != len(oracleEntries) {
			t.Fatalf("ring holds %d entries, the oracle accepted %d", len(ids), len(oracleEntries))
		}

		oracleByID := make(map[string]ringOracleEntry, len(oracleEntries))
		for _, e := range oracleEntries {
			oracleByID[e.id] = e
		}
		for _, e := range oracleEntries {
			if _, ok := ring.byID[e.id]; !ok {
				t.Fatalf("oracle accepted entry %q, but the ring dropped it", e.id)
			}
		}

		v4Seen := make(map[string]string, len(ids))
		v6Seen := make(map[string]string, len(ids))
		for id := range ring.byID {
			if !seen[id] {
				t.Fatalf("byID key %q is missing from IDs()", id)
			}
			e, ok := oracleByID[id]
			if !ok {
				t.Fatalf("ring carries id %q the oracle did not accept", id)
			}
			key, ok := ring.Lookup(id)
			if !ok {
				t.Fatalf("Lookup(%q) failed for an id present in the ring", id)
			}
			// The admitted suite (pq-wire-contract-2026-12-09.md §2) stores the
			// public bundle as ML-DSA-87 pubkey[2592] || Ed25519 pubkey[32] =
			// 2,624 bytes. Lookup hands out the Ed25519 half (the admission
			// half for pre-bundle sessions); Bundle hands out the full figure.
			if len(key) != ed25519.PublicKeySize {
				t.Fatalf("Lookup(%q) returned %d bytes, want %d (bundle Ed25519 half)", id, len(key), ed25519.PublicKeySize)
			}
			if verr := ValidatePublicKey(key); verr != nil {
				t.Fatalf("ring accepted a degenerate Ed25519 half for %q: %v", id, verr)
			}
			if bundle, ok := ring.Bundle(id); !ok || len(bundle) != bundleSize {
				t.Fatalf("Bundle(%q) = %d bytes (ok=%v), want %d (suite bundle figure)", id, len(bundle), ok, bundleSize)
			}
			if ip, ok := ring.TunIP(id); ok && ip.IsValid() {
				k := ip.String()
				if other, dup := v4Seen[k]; dup {
					t.Fatalf("duplicate tun_ip %s (%q and %q)", k, other, id)
				}
				v4Seen[k] = id
				if k != e.tunIP {
					t.Fatalf("ring tun_ip %s for %q != oracle tun_ip %s", k, id, e.tunIP)
				}
			} else if e.tunIP != "" {
				t.Fatalf("oracle entry %q carries tun_ip %s, but the ring dropped it", id, e.tunIP)
			}
			if ip6, ok := ring.Tun6IP(id); ok && ip6.IsValid() {
				k := ip6.String()
				if other, dup := v6Seen[k]; dup {
					t.Fatalf("duplicate tun6_ip %s (%q and %q)", k, other, id)
				}
				v6Seen[k] = id
				if k != e.tun6IP {
					t.Fatalf("ring tun6_ip %s for %q != oracle tun6_ip %s", k, id, e.tun6IP)
				}
			} else if e.tun6IP != "" {
				t.Fatalf("oracle entry %q carries tun6_ip %s, but the ring dropped it", id, e.tun6IP)
			}
		}
	})
}

// ringOracleEntry is the oracle's view of one accepted ring entry: the ID and
// the optional tunnel assignments in canonical form. Every accepted entry
// carries the admitted identity suite, so the entry does not restate it.
type ringOracleEntry struct {
	id     string
	tunIP  string // "" = unset
	tun6IP string // "" = unset
}

// ringOracle classifies data against the ring schema contract and the ring
// invariants, independently of ParseKeyRing: it walks the document's own JSON
// shape (key strictness, structure) with its own schema constants, decodes the
// entry field values with its own type rules, and checks each entry's
// invariants (ID bounds, suite field, bundle length and content for the suite,
// degenerate-key intake on the bundle's Ed25519 half, tunnel-address rules,
// uniqueness). It returns the accepted entries and whether the document must
// parse with a nil error.
//
// The oracle deliberately does NOT call ParseKeyRing, NewKeyRing or
// ValidatePublicKey: agreement between the oracle's verdict and the parser's
// outcome is what FuzzKeyRing asserts in both directions, so a parser that
// refuses everything fails the oracle-accept side and one that accepts too
// much fails the oracle-reject side.
func ringOracle(data []byte) ([]ringOracleEntry, bool) {
	if !utf8.Valid(data) {
		return nil, false // invalid bytes are refused before any decode
	}
	if !ringOracleShape(data) {
		return nil, false
	}
	var doc oracleRawDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, false // a value type the schema's rules refuse
	}
	entries := make([]ringOracleEntry, 0, len(doc.Clients))
	seenID := make(map[string]bool, len(doc.Clients))
	seenIP := make(map[string]bool, len(doc.Clients))
	seen6 := make(map[string]bool, len(doc.Clients))
	for _, raw := range doc.Clients {
		id, ok := oracleStringValue(raw.ID)
		if !ok || len(id) < 1 || len(id) > 64 {
			return nil, false
		}
		if seenID[id] {
			return nil, false
		}
		seenID[id] = true
		// The load path admits only the v2 suite field: an entry must name it
		// with exactly the admitted value. A missing, null, empty, or unknown
		// alg is a refusal.
		alg, ok := oracleStringValue(raw.Alg)
		if !ok || alg != ringV2Suite {
			return nil, false
		}
		keyHex, ok := oracleStringValue(raw.PublicKey)
		if !ok {
			return nil, false
		}
		key, err := hex.DecodeString(keyHex)
		if err != nil {
			return nil, false
		}
		if len(key) != bundleSize {
			return nil, false
		}
		// The suite's ML-DSA-87 half must not be the all-zero encoding, must
		// decode, and must round-trip as a public key; the oracle checks it
		// with the crypto package directly, staying independent of the
		// parser's validation helper.
		mlPart := key[:bundleSize-ed25519.PublicKeySize]
		allZero := true
		for _, b := range mlPart {
			if b != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return nil, false
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mlPart)
		if err != nil || !bytes.Equal(pk.Bytes(), mlPart) {
			return nil, false
		}
		// The bundle's Ed25519 half must be a legal, non-degenerate public key.
		if oracleKeyDegenerate(key[bundleSize-ed25519.PublicKeySize:]) {
			return nil, false
		}
		var tunIP, tun6IP string
		if v, ok := oracleStringValue(raw.TunIP); ok && v != "" {
			if tunIP, ok = oracleTunIP(v); !ok {
				return nil, false
			}
			if seenIP[tunIP] {
				return nil, false
			}
			seenIP[tunIP] = true
		}
		if v, ok := oracleStringValue(raw.Tun6IP); ok && v != "" {
			if tun6IP, ok = oracleTun6IP(v); !ok {
				return nil, false
			}
			if seen6[tun6IP] {
				return nil, false
			}
			seen6[tun6IP] = true
		}
		entries = append(entries, ringOracleEntry{id: id, tunIP: tunIP, tun6IP: tun6IP})
	}
	return entries, true
}

// oracleRawDoc mirrors the ring document's shape for the oracle's own value
// analysis: entry fields are captured raw so the oracle applies its own type
// rules (string or null) instead of the decode's.
type oracleRawDoc struct {
	Clients []struct {
		ID        json.RawMessage `json:"id"`
		Alg       json.RawMessage `json:"alg"`
		PublicKey json.RawMessage `json:"public_key"`
		TunIP     json.RawMessage `json:"tun_ip"`
		Tun6IP    json.RawMessage `json:"tun6_ip"`
	} `json:"clients"`
}

var (
	oracleTopKeys   = []string{"clients"}
	oracleEntryKeys = []string{"id", "alg", "public_key", "tun_ip", "tun6_ip"}
)

// ringOracleShape walks the document's key structure against the schema
// contract with its own walker: the top object names exactly the "clients"
// key, the clients list's elements are objects naming exactly the entry keys,
// and a repeated key, a key that differs from a known one only in case, or a
// key the schema does not name is refused. Value types are the decode's
// concern (oracleRawDoc above), and trailing bytes are refused by the decode
// itself.
func ringOracleShape(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return false // EOF or syntax error
	}
	if tok == nil {
		return true // top-level null: the decode gives the zero ring
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim || delim != '{' {
		return false // a top-level scalar or array: the decode type-errors
	}
	seen := make(map[string]bool)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return false
		}
		key, _ := keyTok.(string)
		if seen[key] {
			return false // duplicate key
		}
		seen[key] = true
		if key != "clients" {
			for _, name := range oracleTopKeys {
				if strings.EqualFold(name, key) {
					return false // case variant
				}
			}
			return false // unknown key
		}
		if !oracleWalkClients(dec) {
			return false
		}
	}
	_, err = dec.Token() // consume the closing brace
	return err == nil
}

// oracleWalkClients walks the clients value: a list whose elements are objects
// walked with the entry-key schema, a null (the decode gives no entries), or a
// value the decode type-errors. Nested structures below an element are skipped
// here; the decode's type rules refuse them.
func oracleWalkClients(dec *json.Decoder) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return true // scalar or null: the decode's type rules decide
	}
	if delim != '[' {
		return false // an object or other delimiter where the schema demands a list
	}
	for dec.More() {
		elemTok, err := dec.Token()
		if err != nil {
			return false
		}
		if d, ok := elemTok.(json.Delim); ok {
			if d != '{' {
				if !oracleSkipValue(dec) {
					return false
				}
				continue
			}
			if !oracleWalkEntry(dec) {
				return false
			}
			continue
		}
		// A literal (null, true, false, number, string): skipped here; a null
		// element decodes to the zero entry (empty ID, refused), the others
		// type-error in the decode.
	}
	_, err = dec.Token() // consume the closing bracket
	return err == nil
}

// oracleWalkEntry walks one entry object: keys must be named by the schema,
// unique, and exact-case; the values are ungoverned here (the decode's type
// rules decide them in oracleRawDoc).
func oracleWalkEntry(dec *json.Decoder) bool {
	seen := make(map[string]bool)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return false
		}
		key, _ := keyTok.(string)
		if seen[key] {
			return false // duplicate key
		}
		seen[key] = true
		known := false
		for _, name := range oracleEntryKeys {
			if key == name {
				known = true
				break
			}
			if strings.EqualFold(name, key) {
				return false // case variant
			}
		}
		if !known {
			return false // unknown key
		}
		if !oracleSkipValue(dec) {
			return false
		}
	}
	_, err := dec.Token() // consume the closing brace
	return err == nil
}

// oracleSkipValue consumes one complete value of any shape without inspecting
// it, used below positions the schema does not govern.
func oracleSkipValue(dec *json.Decoder) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	if _, isDelim := tok.(json.Delim); !isDelim {
		return true
	}
	for depth := 1; depth > 0; {
		t, err := dec.Token()
		if err != nil {
			return false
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
	return true
}

// oracleStringValue returns the string a field value carries, or false when
// the value is a type the schema's rules refuse. A missing field or a null
// gives the empty string, the same semantics the decode gives a string field.
func oracleStringValue(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", true
	}
	if raw[0] != '"' {
		return "", false // number, bool, object, array
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// oracleKeyDegenerate reports whether a key is one of the small-order
// encodings the intake policy refuses: the masked sign-bit comparison against
// the seven little-endian y values pubkey.go's ValidatePublicKey blocks (the
// oracle re-implements the blocklist locally so it stays independent of the
// code it checks).
var oracleSmallOrderEncodings = [7][ed25519.PublicKeySize]byte{
	{},
	{0x01},
	{
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0,
		0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39,
		0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	},
	{
		0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
		0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
		0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
	},
	{
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{
		0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{
		0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
}

func oracleKeyDegenerate(key []byte) bool {
	var masked [ed25519.PublicKeySize]byte
	copy(masked[:], key)
	masked[31] &= 0x7f // the sign bit selects x vs -x; same point order either way
	for _, y := range oracleSmallOrderEncodings {
		if masked == y {
			return true
		}
	}
	return false
}

// oracleTunIP applies the intake rule for a tun_ip string: a canonical IPv4
// address that is deliverable to a client through a tunnel device (not the
// unspecified, loopback, link-local, multicast, or broadcast address). The
// oracle re-implements the rule locally so it stays independent of the parser.
func oracleTunIP(s string) (string, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	a4 := a.Unmap()
	if !a4.Is4() || a4.IsUnspecified() || a4.IsLoopback() || a4.IsLinkLocalUnicast() || a4.IsMulticast() {
		return "", false
	}
	if a4.Compare(netip.AddrFrom4([4]byte{255, 255, 255, 255})) == 0 {
		return "", false // the limited broadcast address
	}
	if a4.String() != s {
		return "", false // not in canonical dotted-quad form
	}
	return a4.String(), true
}

// oracleTun6IP applies the intake rule for a tun6_ip string: a canonical true
// IPv6 address (IPv4 and IPv4-mapped forms refused), not the unspecified,
// loopback, link-local, or multicast address, and not zone-scoped.
func oracleTun6IP(s string) (string, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	if !a.Is6() || a.Is4In6() || a.Unmap().Is4() {
		return "", false
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return "", false
	}
	if a.Zone() != "" {
		return "", false
	}
	if a.String() != s {
		return "", false
	}
	return a.String(), true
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
