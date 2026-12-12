package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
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
// The load path admits the v3 ring schema (entries carrying a keys[] list of
// identity keys, each naming the suite field "alg" with the admitted value and
// the suite's bundle figure, with optional canonical-UTC validity windows, a
// note, and a revocation flag) and reads v2 documents (entry-level suite field
// and bundle) for one compatibility release. The document version is decided
// by key evidence: any entry naming "keys" is v3, else any entry naming "alg"
// is v2, else v1 — and v1-shaped documents with entries are refused at load.
// The oracle classifies the same way with its own walk and requires the
// parser's DetectedVersion to agree. The seed corpus pins a representative of
// each shape, including the v2 grammar shapes (bundle-length key without the
// suite field, wrong-length key, suite-labeled document) that entered with the
// v2 admission rules, so their verdicts stay pinned here as admission moves.
//
// Mutation: dropping a NewKeyRing/ParseKeyRing guard — the duplicate-ID, the
// key-length rule, the degenerate-key intake, the duplicate tun_ip /
// tun6_ip checks, the v3 per-entry required "keys" array, the duplicate
// selector rule inside one entry, the canonical expiry form, or the whole-ring
// load acceptance of inactive (expired / not-yet-valid / revoked) identities —
// lets a ring that violates one of those invariants parse to success, or
// refuses one the schema accepts, so the oracle-reject or oracle-accept side
// fails -> FuzzKeyRing red.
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
	// v3 grammar shapes: a keys[] list makes the document v3. The inactive
	// document (expired, revoked, and not-yet-valid keys) must ACCEPT at load;
	// the empty list, the duplicate selector inside one entry, and the
	// non-canonical expiry form must refuse. These mirror the committed seed
	// corpus files so the shapes stay pinned in-source too.
	v3BundleA := strings.Repeat("01", mlDSAPubKeySize) + hexKey(9)
	v3BundleB := strings.Repeat("01", mlDSAPubKeySize) + hexKey(10)
	f.Add([]byte(`{"clients":[{"id":"alice","keys":[{"alg":"ml-dsa-87+ed25519","public_key":"` + v3BundleA + `"},{"alg":"ml-dsa-87+ed25519","public_key":"` + v3BundleB + `","not_before":"2020-01-01T00:00:00Z","not_after":"2021-01-01T00:00:00Z","revoked":true,"note":"retired"}]}]}`))
	f.Add([]byte(`{"clients":[{"id":"alice","keys":[{"alg":"ml-dsa-87+ed25519","public_key":"` + v3BundleA + `","not_before":"2999-01-01T00:00:00Z"}]},{"id":"bob","keys":[{"alg":"ml-dsa-87+ed25519","public_key":"` + v3BundleB + `"}],"tun_ip":"10.77.0.2"}]}`))
	f.Add([]byte(`{"clients":[{"id":"a","keys":[]}]}`))                                                                                                                          // empty keys list
	f.Add([]byte(`{"clients":[{"id":"a","keys":[{"alg":"ml-dsa-87+ed25519","public_key":"` + v3BundleA + `"},{"alg":"ml-dsa-87+ed25519","public_key":"` + v3BundleA + `"}]}]}`)) // duplicate selector
	f.Add([]byte(`{"clients":[{"id":"a","keys":[{"alg":"ml-dsa-87+ed25519","public_key":"` + v3BundleA + `","not_after":"2027-12-09 00:00:00Z"}]}]}`))                           // non-canonical expiry form

	f.Fuzz(func(t *testing.T, data []byte) {
		oracleEntries, oracleVersion, accept := ringOracle(data)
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
		if v := ring.DetectedVersion(); v != oracleVersion {
			t.Fatalf("ring reports version %v, the oracle classified the document %v", v, oracleVersion)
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
			} else if !bytes.Equal(bundle, e.keys[0]) {
				t.Fatalf("Bundle(%q) is not the entry's first admitted key bundle", id)
			}
			ringKeys := ring.Keys(id)
			if len(ringKeys) != len(e.keys) {
				t.Fatalf("ring holds %d keys for %q, the oracle admitted %d", len(ringKeys), id, len(e.keys))
			}
			for i, kb := range e.keys {
				rk := ringKeys[i]
				if !bytes.Equal(rk.Bundle, kb) {
					t.Fatalf("ring key %d for %q is not the oracle's admitted bundle %d", i, id, i)
				}
				sum := sha512.Sum384(kb)
				if want := sum[:IdentitySelectorSize]; !bytes.Equal(rk.Selector, want) {
					t.Fatalf("ring key %d for %q carries selector %x, want the first %d raw digest bytes %x",
						i, id, rk.Selector, IdentitySelectorSize, want)
				}
			}
			// Keys hands out copies: mutating a handed-out bundle must not
			// reach back into the ring's own storage.
			ringKeys[0].Bundle[0] ^= 0xff
			if b2, ok := ring.Bundle(id); !ok || !bytes.Equal(b2, e.keys[0]) {
				t.Fatal("Keys() handed out an alias into the ring")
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

// ringOracleEntry is the oracle's view of one accepted ring entry: the ID, the
// admitted identity key bundles in document order, and the optional tunnel
// assignments in canonical form. A v2 entry carries exactly one bundle; a v3
// entry carries its keys[] list. Every admitted bundle names the admitted
// identity suite, so the entry does not restate the suite.
type ringOracleEntry struct {
	id     string
	keys   [][]byte // admitted bundles, document order; never empty
	tunIP  string   // "" = unset
	tun6IP string   // "" = unset
}

// ringOracle classifies data against the ring schema contract and the ring
// invariants, independently of ParseKeyRing: it walks the document's own JSON
// shape (key strictness, structure) with its own schema constants, classifies
// the document version by key evidence ("keys" makes an entry v3, "alg" makes
// it v2, else v1), decodes the entry and key field values with its own type
// rules, and checks each entry's invariants (ID bounds, suite field, bundle
// length and content for the suite, degenerate-key intake on the bundle's
// Ed25519 half, canonical expiry timestamps, per-entry selector uniqueness,
// tunnel-address rules, uniqueness). It returns the accepted entries, the
// version the parser must report, and whether the document must parse with a
// nil error. Inactive identities (expired, not-yet-valid, or revoked keys) are
// accepted by the oracle — load accepts them and authentication denies them —
// so no clock enters the oracle and its verdicts are stable across runs.
//
// The oracle deliberately does NOT call ParseKeyRing, NewKeyRing or
// ValidatePublicKey: agreement between the oracle's verdict and the parser's
// outcome is what FuzzKeyRing asserts in both directions, so a parser that
// refuses everything fails the oracle-accept side and one that accepts too
// much fails the oracle-reject side.
func ringOracle(data []byte) ([]ringOracleEntry, RingShape, bool) {
	if !utf8.Valid(data) {
		return nil, RingShapeMalformed, false // invalid bytes are refused before any decode
	}
	if !ringOracleShape(data) {
		return nil, RingShapeMalformed, false
	}
	var doc oracleRawDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, RingShapeMalformed, false // a value type the schema's rules refuse
	}
	// Version evidence, decided the way the schema contract decides it: any
	// entry naming "keys" makes the document v3, else any entry naming "alg"
	// makes it v2, else it is v1-shaped and only the empty ring survives load.
	version := RingShapeV1
	for _, raw := range doc.Clients {
		if len(raw.Keys) > 0 {
			version = RingShapeV3
			break
		}
	}
	if version == RingShapeV1 {
		for _, raw := range doc.Clients {
			if len(raw.Alg) > 0 {
				version = RingShapeV2
				break
			}
		}
	}
	if version == RingShapeV1 && len(doc.Clients) > 0 {
		return nil, version, false // v1-shaped entries are refused at load
	}
	entries := make([]ringOracleEntry, 0, len(doc.Clients))
	seenID := make(map[string]bool, len(doc.Clients))
	seenIP := make(map[string]bool, len(doc.Clients))
	seen6 := make(map[string]bool, len(doc.Clients))
	for _, raw := range doc.Clients {
		id, ok := oracleStringValue(raw.ID)
		if !ok || len(id) < 1 || len(id) > 64 {
			return nil, version, false
		}
		if seenID[id] {
			return nil, version, false
		}
		seenID[id] = true
		var bundles [][]byte
		switch version {
		case RingShapeV3:
			// A v3 entry names keys[] plus the tunnel fields: the v2 entry
			// fields alg and public_key are unknown there, and the list must
			// be present, non-empty, an array of strict key objects, and
			// selector-unique within the entry.
			if len(raw.Keys) == 0 || raw.Keys[0] != '[' || len(raw.Alg) > 0 || len(raw.PublicKey) > 0 {
				return nil, version, false
			}
			var keyElems []json.RawMessage
			if err := json.Unmarshal(raw.Keys, &keyElems); err != nil {
				return nil, version, false // an element the decode's struct rule refuses
			}
			seenSel := make(map[[IdentitySelectorSize]byte]bool, len(keyElems))
			for _, el := range keyElems {
				if !oracleWalkKeyObject(el) {
					return nil, version, false
				}
				var k oracleRawKey
				if err := json.Unmarshal(el, &k); err != nil {
					return nil, version, false
				}
				alg, ok := oracleStringValue(k.Alg)
				if !ok || alg != ringV2Suite {
					return nil, version, false
				}
				keyHex, ok := oracleStringValue(k.PublicKey)
				if !ok {
					return nil, version, false
				}
				key, err := hex.DecodeString(keyHex)
				if err != nil || !oracleBundleRules(key) {
					return nil, version, false
				}
				if !oracleRingTimeOK(k.NotBefore) || !oracleRingTimeOK(k.NotAfter) {
					return nil, version, false
				}
				if _, ok := oracleStringValue(k.Note); !ok {
					return nil, version, false
				}
				if s := string(k.Revoked); len(k.Revoked) > 0 && s != "null" && s != "true" && s != "false" {
					return nil, version, false // the decode's bool rule refuses every other value
				}
				sum := sha512.Sum384(key)
				var sel [IdentitySelectorSize]byte
				copy(sel[:], sum[:IdentitySelectorSize])
				if seenSel[sel] {
					return nil, version, false // duplicate selector inside one identity
				}
				seenSel[sel] = true
				bundles = append(bundles, key)
			}
			if len(bundles) == 0 {
				return nil, version, false // the keys[] list must carry at least one key
			}
		default: // RingShapeV2: the entry itself names the suite field and bundle.
			alg, ok := oracleStringValue(raw.Alg)
			if !ok || alg != ringV2Suite {
				return nil, version, false
			}
			keyHex, ok := oracleStringValue(raw.PublicKey)
			if !ok {
				return nil, version, false
			}
			key, err := hex.DecodeString(keyHex)
			if err != nil || !oracleBundleRules(key) {
				return nil, version, false
			}
			bundles = [][]byte{key}
		}
		var tunIP, tun6IP string
		if v, ok := oracleStringValue(raw.TunIP); ok && v != "" {
			if tunIP, ok = oracleTunIP(v); !ok {
				return nil, version, false
			}
			if seenIP[tunIP] {
				return nil, version, false
			}
			seenIP[tunIP] = true
		}
		if v, ok := oracleStringValue(raw.Tun6IP); ok && v != "" {
			if tun6IP, ok = oracleTun6IP(v); !ok {
				return nil, version, false
			}
			if seen6[tun6IP] {
				return nil, version, false
			}
			seen6[tun6IP] = true
		}
		entries = append(entries, ringOracleEntry{id: id, keys: bundles, tunIP: tunIP, tun6IP: tun6IP})
	}
	return entries, version, true
}

// oracleRawDoc mirrors the ring document's shape for the oracle's own value
// analysis: entry fields are captured raw so the oracle applies its own type
// rules (string or null) instead of the decode's.
type oracleRawDoc struct {
	Clients []struct {
		ID        json.RawMessage `json:"id"`
		Alg       json.RawMessage `json:"alg"`
		Keys      json.RawMessage `json:"keys"`
		PublicKey json.RawMessage `json:"public_key"`
		TunIP     json.RawMessage `json:"tun_ip"`
		Tun6IP    json.RawMessage `json:"tun6_ip"`
	} `json:"clients"`
}

// oracleRawKey mirrors one v3 keys[] element with raw values, for the same
// reason oracleRawDoc mirrors the entry.
type oracleRawKey struct {
	Alg       json.RawMessage `json:"alg"`
	PublicKey json.RawMessage `json:"public_key"`
	NotBefore json.RawMessage `json:"not_before"`
	NotAfter  json.RawMessage `json:"not_after"`
	Note      json.RawMessage `json:"note"`
	Revoked   json.RawMessage `json:"revoked"`
}

var (
	oracleTopKeys   = []string{"clients"}
	oracleEntryKeys = []string{"id", "alg", "keys", "public_key", "tun_ip", "tun6_ip"}
	oracleKeyKeys   = []string{"alg", "public_key", "not_before", "not_after", "note", "revoked"}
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

// oracleWalkKeyObject walks one v3 keys[] element: it must be an object whose
// keys are named by the key schema, unique, and exact-case; the value types
// are decided afterwards from the element's raw field values.
func oracleWalkKeyObject(raw []byte) bool {
	if len(raw) == 0 || raw[0] != '{' {
		return false // a non-object element: the parser's walk or decode refuses it
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if _, err := dec.Token(); err != nil { // consume the '{'
		return false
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
		known := false
		for _, name := range oracleKeyKeys {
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

// oracleBundleRules applies the suite's bundle invariants to a decoded public
// bundle: the suite's exact figure; an ML-DSA-87 half that is not the all-zero
// encoding, decodes, and round-trips as a public key (checked with the crypto
// package directly, staying independent of the parser's validation helper);
// and an Ed25519 half that is a legal, non-degenerate public key.
func oracleBundleRules(key []byte) bool {
	if len(key) != bundleSize {
		return false
	}
	mlPart := key[:bundleSize-ed25519.PublicKeySize]
	allZero := true
	for _, b := range mlPart {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mlPart)
	if err != nil || !bytes.Equal(pk.Bytes(), mlPart) {
		return false
	}
	return !oracleKeyDegenerate(key[bundleSize-ed25519.PublicKeySize:])
}

// oracleRingTimeOK applies the expiry timestamp rule locally: an absent or
// null timestamp is unbounded that direction, any other value must be a
// canonical RFC 3339 UTC instant — a parse with the fixed layout followed by a
// round-trip back to exactly the input bytes, the oracle's own copy of the
// rule so it stays independent of parseRingTime.
func oracleRingTimeOK(raw json.RawMessage) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return true
	}
	if raw[0] != '"' {
		return false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return false
	}
	const layout = "2006-01-02T15:04:05Z"
	t, err := time.Parse(layout, s)
	return err == nil && t.Format(layout) == s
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
