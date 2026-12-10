package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzKeyRingV2 drives ParseKeyRingV2 over arbitrary bytes. The v2 ring
// document is attacker-influenced the same way the v1 ring is — it is loaded
// from a file the operator edits, and the daemon parses the same bytes — so
// no input may panic, and a document that PARSES must already satisfy every
// invariant ParseKeyRingV2's intake builds: IDs unique and 1..64 bytes; every
// entry names the one admitted suite; every public key is the 2,624-byte
// contract bundle whose ML-DSA-87 half is usable, non-degenerate key material
// and whose Ed25519 half is non-degenerate; and the optional tun_ip / tun6_ip
// assignments are unique across the ring.
//
// Accept/reject is decided by an oracle built from the v2 ring invariants,
// independently of the parser: ringV2Oracle walks the document's own JSON
// shape against the v2 schema contract and checks the invariants itself, and
// the target requires ParseKeyRingV2 to AGREE with that classification in
// both directions — a document the oracle accepts must parse with a nil
// error, a document the oracle refuses must produce a non-nil error naming a
// cause. Treating any error as a valid outcome would let a parser that
// refuses everything pass; the oracle-accept side is what distinguishes
// "correctly refused" from "over-refused".
//
// Mutation: dropping an intake guard — the missing or unknown "alg" refusal,
// the bundle-length rule, the all-zero ML-DSA-87 refusal, the
// ValidatePublicKey degenerate-key intake, the duplicate-ID and duplicate
// tun_ip / tun6_ip checks, or the shape walk's unknown-key, duplicate-key and
// case-variant refusals — lets a ring that violates one of those invariants
// parse to success, so the oracle-reject side (or the matching assertion
// below) fails -> FuzzKeyRingV2 red. The seed corpus pins a representative of
// each shape: a truncated bundle, an all-zero ML-DSA half, a wrong-width key,
// an unknown schema-version field, a v1-shaped document, and one accepted v2
// ring so the oracle-accept side stays honest.
func FuzzKeyRingV2(f *testing.F) {
	f.Add([]byte(`{"clients":[{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"` + strings.Repeat("01", mlDSAPubKeySize) + hexKey(7) + `","tun_ip":"10.77.0.2"}]}`))
	f.Add([]byte(`{"clients":[{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"` + strings.Repeat("01", 32)))                                   // truncated bundle
	f.Add([]byte(`{"clients":[{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"` + strings.Repeat("00", mlDSAPubKeySize) + hexKey(3) + `"}]}`)) // all-zero ML-DSA half
	f.Add([]byte(`{"clients":[{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"` + strings.Repeat("ab", 64) + `"}]}`))                          // wrong-width key
	f.Add([]byte(`{"clients":[{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"` + strings.Repeat("01", mlDSAPubKeySize) + hexKey(7) + `","schema_version":2}]}`))
	f.Add([]byte(`{"clients":[{"id":"alice","public_key":"` + hexKey(1) + `"}]}`)) // v1-shaped ring

	f.Fuzz(func(t *testing.T, data []byte) {
		oracleEntries, accept := ringV2Oracle(data)
		ring, err := ParseKeyRingV2(data)
		switch {
		case accept && err != nil:
			t.Fatalf("oracle accepts the document but ParseKeyRingV2 refused it: %v", err)
		case !accept && err == nil:
			t.Fatalf("oracle refuses the document but ParseKeyRingV2 accepted it")
		case err != nil:
			// A refusal must name a cause: every ring refusal in this package
			// carries the "auth: " prefix.
			if msg := err.Error(); msg == "" || !strings.HasPrefix(msg, "auth: ") {
				t.Fatalf("ParseKeyRingV2 refused with an error that names no cause: %q", msg)
			}
			return
		}
		if ring == nil {
			t.Fatal("ParseKeyRingV2 returned a nil ring with a nil error")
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

		oracleByID := make(map[string]ringV2OracleEntry, len(oracleEntries))
		for _, e := range oracleEntries {
			oracleByID[e.id] = e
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
			bundle, ok := ring.Bundle(id)
			if !ok {
				t.Fatalf("Bundle(%q) failed for an id present in the ring", id)
			}
			// The stored bundle is the document's own key bytes: the parse
			// preserved them.
			if !bytes.Equal(bundle, e.bundle) {
				t.Fatalf("stored bundle for %q differs from the document's key bytes", id)
			}
			if len(bundle) != bundleSize {
				t.Fatalf("bundle for %q is %d bytes, want %d", id, len(bundle), bundleSize)
			}
			mlPart := bundle[:mlDSAPubKeySize]
			edPart := bundle[mlDSAPubKeySize:]
			if oracleMLDSADegenerate(mlPart) {
				t.Fatalf("ring accepted the all-zero ML-DSA-87 encoding for %q", id)
			}
			// The ML-DSA half must be usable key material: the constructor
			// accepts it and hands the same encoding back.
			pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mlPart)
			if err != nil {
				t.Fatalf("ring accepted an ML-DSA-87 half for %q the constructor refuses: %v", id, err)
			}
			if !bytes.Equal(pk.Bytes(), mlPart) {
				t.Fatalf("ring's ML-DSA-87 half for %q does not round-trip through the constructor", id)
			}
			if verr := ValidatePublicKey(ed25519.PublicKey(edPart)); verr != nil {
				t.Fatalf("ring accepted a degenerate Ed25519 half for %q: %v", id, verr)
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
		for _, e := range oracleEntries {
			if _, ok := ring.byID[e.id]; !ok {
				t.Fatalf("oracle accepted entry %q, but the ring dropped it", e.id)
			}
		}
	})
}

// ringV2OracleEntry is the oracle's view of one accepted v2 ring entry: the
// ID, the document's own decoded public bundle, and the optional tunnel
// assignments in canonical form.
type ringV2OracleEntry struct {
	id     string
	bundle []byte // decoded public bundle, the oracle's own view
	tunIP  string // "" = unset
	tun6IP string // "" = unset
}

var (
	oracleV2TopKeys   = []string{"clients"}
	oracleV2EntryKeys = []string{"id", "alg", "public_key", "tun_ip", "tun6_ip"}
)

// oracleRawDocV2 mirrors the v2 ring document's shape for the oracle's own
// value analysis: entry fields are captured raw so the oracle applies its own
// type rules (string or null) instead of the decode's.
type oracleRawDocV2 struct {
	Clients []struct {
		ID        json.RawMessage `json:"id"`
		Alg       json.RawMessage `json:"alg"`
		PublicKey json.RawMessage `json:"public_key"`
		TunIP     json.RawMessage `json:"tun_ip"`
		Tun6IP    json.RawMessage `json:"tun6_ip"`
	} `json:"clients"`
}

// ringV2Oracle classifies data against the v2 ring schema contract and the
// ring invariants, independently of ParseKeyRingV2: it walks the document's
// own JSON shape (key strictness, structure) with its own schema constants,
// decodes the entry field values with its own type rules, and checks each
// entry's invariants (ID bounds, the admitted suite, bundle length, the
// all-zero ML-DSA-87 refusal, degenerate-key intake, tunnel-address rules,
// uniqueness). It returns the accepted entries and whether the document must
// parse with a nil error.
//
// The oracle deliberately does NOT call ParseKeyRingV2: agreement between the
// oracle's verdict and the parser's outcome is what FuzzKeyRingV2 asserts in
// both directions, so a parser that refuses everything fails the
// oracle-accept side and one that accepts too much fails the oracle-reject
// side. The ML-DSA validity rules are re-implemented locally: the stdlib
// constructor only length-checks its input, so the all-zero encoding is the
// one degenerate case the oracle must refuse itself.
func ringV2Oracle(data []byte) ([]ringV2OracleEntry, bool) {
	// The parsers refuse a document that is not valid UTF-8 before they decode
	// it, because the JSON decoder substitutes invalid bytes inside a string
	// value and reports no error at all, so an id would be accepted already
	// rewritten. The oracle applies the same predicate first: without it the
	// two disagree in the direction this target asserts hardest — the seed
	// `invalid-utf8-id` is exactly an accepted-id the parser refuses, and any
	// mutation that drops a non-UTF-8 byte into a string produces it during a
	// fuzzing run.
	if !utf8.Valid(data) {
		return nil, false
	}
	if !ringV2OracleShape(data) {
		return nil, false
	}
	var doc oracleRawDocV2
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, false // a value type the schema's rules refuse
	}
	entries := make([]ringV2OracleEntry, 0, len(doc.Clients))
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
		if oracleMLDSADegenerate(key[:mlDSAPubKeySize]) {
			return nil, false
		}
		if oracleKeyDegenerate(key[mlDSAPubKeySize:]) {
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
		entries = append(entries, ringV2OracleEntry{id: id, bundle: append([]byte(nil), key...), tunIP: tunIP, tun6IP: tun6IP})
	}
	return entries, true
}

// oracleMLDSADegenerate reports whether the ML-DSA-87 half is the all-zero
// encoding: the stdlib constructor only length-checks its input and hands an
// all-zero encoding back unchanged, so this is the one degenerate case the
// intake refuses before the constructor runs. The oracle re-implements the
// rule locally so it stays independent of the code it checks.
func oracleMLDSADegenerate(mlPart []byte) bool {
	for _, b := range mlPart {
		if b != 0 {
			return false
		}
	}
	return true
}

// ringV2OracleShape walks the document's key structure against the v2 schema
// contract with its own walker: the top object names exactly the "clients"
// key, the clients list's elements are objects naming exactly the v2 entry
// keys, and a repeated key, a key that differs from a known one only in case,
// or a key the schema does not name is refused. Value types are the decode's
// concern (oracleRawDocV2 above), and trailing bytes are refused by the
// decode itself.
func ringV2OracleShape(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return false // EOF or syntax error
	}
	if tok == nil {
		return true // top-level null: the decode gives the empty ring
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
			for _, name := range oracleV2TopKeys {
				if strings.EqualFold(name, key) {
					return false // case variant
				}
			}
			return false // unknown key
		}
		if !oracleWalkClientsV2(dec) {
			return false
		}
	}
	_, err = dec.Token() // consume the closing brace
	return err == nil
}

// oracleWalkClientsV2 walks the clients value: a list whose elements are
// objects walked with the v2 entry-key schema, a null (the decode gives no
// entries), or a value the decode type-errors. Nested structures below an
// element are skipped here; the decode's type rules refuse them.
func oracleWalkClientsV2(dec *json.Decoder) bool {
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
			if !oracleWalkEntryV2(dec) {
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

// oracleWalkEntryV2 walks one entry object: keys must be named by the v2
// schema, unique, and exact-case; the values are ungoverned here (the decode's
// type rules decide them in oracleRawDocV2).
func oracleWalkEntryV2(dec *json.Decoder) bool {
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
		for _, name := range oracleV2EntryKeys {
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
