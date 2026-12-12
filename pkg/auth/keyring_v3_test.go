package auth

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// v3 ring fixtures use deterministic bundles (keyRingPubHex) and fixed
// calendar dates so expiry judgments are reproducible without a clock.
const v3ExpiredHex = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

// v3KeyJSON builds one keys[] element with optional fields appended in a
// fixed order; pass fragments like `"not_after":"..."` or `"revoked":true`.
func v3KeyJSON(bundleHex string, opts ...string) string {
	parts := append([]string{fmt.Sprintf(`"alg":"ml-dsa-87+ed25519","public_key":"%s"`, bundleHex)}, opts...)
	return "{" + strings.Join(parts, ",") + "}"
}

// v3DocJSON builds a keys[] document from pre-rendered entry JSON.
func v3DocJSON(entries ...string) string {
	return `{"clients":[` + strings.Join(entries, ",") + `]}`
}

func v3EntryJSON(id string, keys string, opts ...string) string {
	parts := append([]string{fmt.Sprintf(`"id":"%s","keys":[%s]`, id, keys)}, opts...)
	return "{" + strings.Join(parts, ",") + "}"
}

// TestParseKeyRingV3Accepts pins the shapes a v3 document may take: required
// keys[] with the optional validity window, note, and revocation flag, and
// the round-trip through MarshalJSON back into ParseKeyRing.
func TestParseKeyRingV3Accepts(t *testing.T) {
	bundleA := keyRingPubHex(1)
	bundleB := keyRingPubHex(2)
	cases := []struct {
		name    string
		doc     string
		wantIDs []string
		wantKey func(t *testing.T, keys []RingKey)
	}{
		{
			name:    "single active key, all bounds omitted",
			doc:     v3DocJSON(v3EntryJSON("alice", v3KeyJSON(bundleA))),
			wantIDs: []string{"alice"},
			wantKey: func(t *testing.T, keys []RingKey) {
				k := keys[0]
				if k.Revoked || k.Note != "" || !k.NotBefore.IsZero() || !k.NotAfter.IsZero() {
					t.Fatalf("optional fields set on a bare key: %+v", k)
				}
				if !k.ActiveAt(time.Now()) {
					t.Fatal("unbounded key must be active at any time")
				}
			},
		},
		{
			name: "multi-key with window note and revoked:false",
			doc: v3DocJSON(v3EntryJSON("alice",
				strings.Join([]string{
					v3KeyJSON(bundleA, `"not_before":"2020-01-01T00:00:00Z"`, `"not_after":"2999-01-01T00:00:00Z"`, `"note":"primary"`),
					v3KeyJSON(bundleB, `"revoked":false`, `"note":"rotation candidate"`),
				}, ","),
				`"tun_ip":"10.77.0.2"`, `"tun6_ip":"fd00::2"`)),
			wantIDs: []string{"alice"},
			wantKey: func(t *testing.T, keys []RingKey) {
				if len(keys) != 2 {
					t.Fatalf("keys = %d, want 2", len(keys))
				}
				if keys[0].Note != "primary" || keys[1].Note != "rotation candidate" {
					t.Fatalf("notes not preserved: %q %q", keys[0].Note, keys[1].Note)
				}
				if keys[1].Revoked {
					t.Fatal(`revoked:false must read as unrevoked`)
				}
				if keys[0].NotBefore.IsZero() || keys[0].NotAfter.IsZero() {
					t.Fatal("window bounds dropped")
				}
			},
		},
		{
			name:    "revoked:true loads and stays visible",
			doc:     v3DocJSON(v3EntryJSON("bob", v3KeyJSON(bundleA, `"revoked":true`, `"note":"retired"`))),
			wantIDs: []string{"bob"},
			wantKey: func(t *testing.T, keys []RingKey) {
				if !keys[0].Revoked {
					t.Fatal("revoked key lost")
				}
				if keys[0].ActiveAt(time.Now()) {
					t.Fatal("revoked key must never be active")
				}
			},
		},
		{
			name:    "expired window is structurally valid",
			doc:     v3DocJSON(v3EntryJSON("old", v3KeyJSON(bundleA, `"not_after":"2020-01-01T00:00:00Z"`))),
			wantIDs: []string{"old"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v3, err := ParseKeyRingV3([]byte(tc.doc))
			if err != nil {
				t.Fatalf("ParseKeyRingV3: %v", err)
			}
			if got := v3.IDs(); strings.Join(got, ",") != strings.Join(tc.wantIDs, ",") {
				t.Fatalf("IDs = %v, want %v", got, tc.wantIDs)
			}
			for _, id := range tc.wantIDs {
				keys := v3.Keys(id)
				if len(keys) == 0 {
					t.Fatalf("no keys for %q", id)
				}
				for _, k := range keys {
					if len(k.Bundle) != bundleSize || len(k.Selector) != IdentitySelectorSize {
						t.Fatalf("key material sizes wrong: bundle %d selector %d", len(k.Bundle), len(k.Selector))
					}
					if !bytes.Equal(k.Selector, IdentitySelector(k.Bundle)) {
						t.Fatal("selector not derived from bundle")
					}
				}
				if tc.wantKey != nil {
					tc.wantKey(t, keys)
				}
			}
			// Load and round-trip: the rendered document parses back with
			// the same key count, selectors, and revocation flags.
			ring, err := ParseKeyRing([]byte(tc.doc))
			if err != nil {
				t.Fatalf("ParseKeyRing: %v", err)
			}
			out, err := ring.MarshalJSON()
			if err != nil {
				t.Fatalf("MarshalJSON: %v", err)
			}
			again, err := ParseKeyRing(out)
			if err != nil {
				t.Fatalf("re-parse of rendered ring: %v (rendered %s)", err, out)
			}
			for _, id := range tc.wantIDs {
				a, b := ring.Keys(id), again.Keys(id)
				if len(a) != len(b) {
					t.Fatalf("round-trip lost keys for %q: %d -> %d", id, len(a), len(b))
				}
				for i := range a {
					if !bytes.Equal(a[i].Selector, b[i].Selector) || a[i].Revoked != b[i].Revoked ||
						!a[i].NotBefore.Equal(b[i].NotBefore) || !a[i].NotAfter.Equal(b[i].NotAfter) {
						t.Fatalf("round-trip changed key %d of %q", i, id)
					}
				}
			}
			if strings.Contains(tc.doc, `"revoked":true`) && !strings.Contains(string(out), `"revoked":true`) {
				t.Fatalf("round-trip dropped revoked:true: %s", out)
			}
		})
	}
}

// TestParseKeyRingV3Refuses pins the strictness guarantees on the new schema
// level: the unknown-field, duplicate-key, and case-variant refusals the v2
// walk enforced at entry level now also hold inside keys[], and the v3-only
// rules (keys required and non-empty, canonical timestamps, selector
// uniqueness per ID) refuse by name.
func TestParseKeyRingV3Refuses(t *testing.T) {
	good := keyRingPubHex(1)
	dupBundle := keyRingPubHex(2)
	cases := []struct {
		name    string
		doc     string
		wantSub string
	}{
		{
			name:    "keys missing",
			doc:     `{"clients":[{"id":"a"}]}`,
			wantSub: `missing required "keys" array`,
		},
		{
			name:    "keys null",
			doc:     `{"clients":[{"id":"a","keys":null}]}`,
			wantSub: `missing required "keys" array`,
		},
		{
			name:    "keys empty",
			doc:     `{"clients":[{"id":"a","keys":[]}]}`,
			wantSub: `"keys" array is empty`,
		},
		{
			name:    "key alg missing",
			doc:     fmt.Sprintf(`{"clients":[{"id":"a","keys":[{"public_key":"%s"}]}]}`, good),
			wantSub: `missing required "alg"`,
		},
		{
			name:    "key alg unknown",
			doc:     fmt.Sprintf(`{"clients":[{"id":"a","keys":[{"alg":"ed25519","public_key":"%s"}]}]}`, good),
			wantSub: `unknown algorithm "ed25519"`,
		},
		{
			name:    "key public_key bad hex",
			doc:     `{"clients":[{"id":"a","keys":[{"alg":"ml-dsa-87+ed25519","public_key":"zz"}]}]}`,
			wantSub: `v3 decode public key for "a" key 0`,
		},
		{
			name:    "key public_key wrong length",
			doc:     fmt.Sprintf(`{"clients":[{"id":"a","keys":[{"alg":"ml-dsa-87+ed25519","public_key":"%s"}]}]}`, v3ExpiredHex[:64]),
			wantSub: `is 32 bytes, want 2624`,
		},
		{
			name:    "not_after non-canonical offset form",
			doc:     v3DocJSON(v3EntryJSON("a", v3KeyJSON(good, `"not_after":"2027-12-09T00:00:00+00:00"`))),
			wantSub: `not_after: "2027-12-09T00:00:00+00:00" is not a canonical RFC 3339 UTC timestamp`,
		},
		{
			name:    "not_before fractional seconds",
			doc:     v3DocJSON(v3EntryJSON("a", v3KeyJSON(good, `"not_before":"2020-01-01T00:00:00.5Z"`))),
			wantSub: `not_before: "2020-01-01T00:00:00.5Z" is not a canonical`,
		},
		{
			name:    "not_after space separator",
			doc:     v3DocJSON(v3EntryJSON("a", v3KeyJSON(good, `"not_after":"2027-12-09 00:00:00Z"`))),
			wantSub: `not_after: "2027-12-09 00:00:00Z" is not a canonical`,
		},
		{
			name:    "revoked non-boolean",
			doc:     v3DocJSON(v3EntryJSON("a", v3KeyJSON(good, `"revoked":"yes"`))),
			wantSub: `cannot unmarshal string`,
		},
		{
			name:    "unknown field inside key",
			doc:     v3DocJSON(v3EntryJSON("a", v3KeyJSON(good, `"expires":"2027-12-09T00:00:00Z"`))),
			wantSub: `unknown key "expires"`,
		},
		{
			name:    "duplicate field inside key",
			doc:     fmt.Sprintf(`{"clients":[{"id":"a","keys":[{"alg":"ml-dsa-87+ed25519","public_key":"%s","public_key":"%s"}]}]}`, good, dupBundle),
			wantSub: `duplicate key "public_key"`,
		},
		{
			name:    "case variant inside key",
			doc:     fmt.Sprintf(`{"clients":[{"id":"a","keys":[{"alg":"ml-dsa-87+ed25519","Public_Key":"%s"}]}]}`, good),
			wantSub: `differs in case`,
		},
		{
			name:    "unknown field at entry level",
			doc:     v3DocJSON(v3EntryJSON("a", v3KeyJSON(good), `"expires":"later"`)),
			wantSub: `unknown key "expires"`,
		},
		{
			name:    "duplicate keys array in entry",
			doc:     fmt.Sprintf(`{"clients":[{"id":"a","keys":[%s],"keys":[%s]}]}`, v3KeyJSON(good), v3KeyJSON(dupBundle)),
			wantSub: `duplicate key "keys"`,
		},
		{
			name:    "case-variant keys array",
			doc:     fmt.Sprintf(`{"clients":[{"id":"a","Keys":[%s]}]}`, v3KeyJSON(good)),
			wantSub: `differs in case`,
		},
		{
			name: "duplicate selector within one ID",
			doc: v3DocJSON(v3EntryJSON("a", strings.Join([]string{
				v3KeyJSON(good, `"note":"first"`),
				v3KeyJSON(good, `"note":"same bundle again"`),
			}, ","))),
			wantSub: `duplicate key selector`,
		},
		{
			name:    "duplicate ID",
			doc:     v3DocJSON(v3EntryJSON("a", v3KeyJSON(good)), v3EntryJSON("a", v3KeyJSON(dupBundle))),
			wantSub: `v3 duplicate key ring ID "a"`,
		},
		{
			name: "duplicate tun_ip across entries",
			doc: v3DocJSON(
				v3EntryJSON("a", v3KeyJSON(good), `"tun_ip":"10.77.0.2"`),
				v3EntryJSON("b", v3KeyJSON(dupBundle), `"tun_ip":"10.77.0.2"`)),
			wantSub: `duplicate key ring tun_ip 10.77.0.2 ("a" and "b")`,
		},
		{
			name:    "entry-level alg inside a v3 entry",
			doc:     fmt.Sprintf(`{"clients":[{"id":"a","alg":"ml-dsa-87+ed25519","keys":[{"alg":"ml-dsa-87+ed25519","public_key":"%s"}]}]}`, good),
			wantSub: `unknown key "alg"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseKeyRingV3([]byte(tc.doc))
			if err == nil {
				t.Fatalf("expected refusal, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err, tc.wantSub)
			}
			// The load path refuses too — a structurally dead document
			// never becomes a ring.
			if _, err := ParseKeyRing([]byte(tc.doc)); err == nil {
				t.Fatal("ParseKeyRing accepted a refused document")
			}
		})
	}
}

// TestSelectorUniqueAcrossIDsNotEnforced pins the deliberate scope of the
// selector-uniqueness rule: two different IDs may pin the same bundle (and
// therefore the same selector) — uniqueness is per identity, because the
// authentication walk only ever compares keys of one ID.
func TestSelectorUniqueAcrossIDsNotEnforced(t *testing.T) {
	bundle := keyRingPubHex(3)
	doc := v3DocJSON(
		v3EntryJSON("a", v3KeyJSON(bundle)),
		v3EntryJSON("b", v3KeyJSON(bundle)),
	)
	ring, err := ParseKeyRing([]byte(doc))
	if err != nil {
		t.Fatalf("shared bundle across IDs must load: %v", err)
	}
	sa, sb := ring.Keys("a")[0].Selector, ring.Keys("b")[0].Selector
	if !bytes.Equal(sa, sb) {
		t.Fatal("same bundle must derive the same selector")
	}
}

// TestDetectedVersionExposure pins the version the ring checker reports:
// v3 for a keys[] document, v2 for a superseded single-key document read
// through the compatibility path, and v1 only for the empty v1-shaped
// document that loads as an empty ring. Truncation after the keys header
// still classifies v3.
func TestDetectedVersionExposure(t *testing.T) {
	bundle := keyRingPubHex(4)
	cases := []struct {
		name       string
		doc        string
		wantShape  RingShape
		wantVer    RingShape
		wantWarnes int
	}{
		{name: "v3 keys document", doc: v3DocJSON(v3EntryJSON("a", v3KeyJSON(bundle))), wantShape: RingShapeV3, wantVer: RingShapeV3},
		{name: "v2 single-key document", doc: fmt.Sprintf(`{"clients":[{"id":"a","alg":"ml-dsa-87+ed25519","public_key":"%s"}]}`, bundle), wantShape: RingShapeV2, wantVer: RingShapeV2, wantWarnes: 1},
		{name: "empty v1 document", doc: `{"clients":[]}`, wantShape: RingShapeV1, wantVer: RingShapeV1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyKeyRing([]byte(tc.doc)); got != tc.wantShape {
				t.Fatalf("ClassifyKeyRing = %v, want %v", got, tc.wantShape)
			}
			ring, err := ParseKeyRing([]byte(tc.doc))
			if err != nil {
				t.Fatalf("ParseKeyRing: %v", err)
			}
			if got := ring.DetectedVersion(); got != tc.wantVer {
				t.Fatalf("DetectedVersion = %v, want %v", got, tc.wantVer)
			}
			if got := len(ring.Warnings()); got != tc.wantWarnes {
				t.Fatalf("warnings = %d, want %d: %v", got, tc.wantWarnes, ring.Warnings())
			}
		})
	}
	if got := ClassifyKeyRing([]byte(`{"clients":[{"id":"a","keys"`)); got != RingShapeV3 {
		t.Fatalf("truncated after keys header: ClassifyKeyRing = %v, want v3", got)
	}
	if got := ClassifyKeyRing([]byte(`{"clients":[{"id":"a","keys":[` + v3KeyJSON(bundle) + `],"alg":"ml-dsa-87+ed25519"}]}`)); got != RingShapeV3 {
		t.Fatalf("mixed v2+v3 evidence: ClassifyKeyRing = %v, want v3 to outrank", got)
	}
}

// TestV2ReadCompatOneWarningPerClient pins the compatibility release: a v2
// document loads, every v2 client earns exactly one warning naming the
// client, and the identities are fully usable through the same per-ID API a
// v3 ring exposes.
func TestV2ReadCompatOneWarningPerClient(t *testing.T) {
	doc := fmt.Sprintf(`{"clients":[
		{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"%s","tun_ip":"10.77.0.2"},
		{"id":"bob","alg":"ml-dsa-87+ed25519","public_key":"%s","tun_ip":"10.77.0.3"}
	]}`, keyRingPubHex(5), keyRingPubHex(6))
	ring, err := ParseKeyRing([]byte(doc))
	if err != nil {
		t.Fatalf("v2 document must load for one release: %v", err)
	}
	if got := ring.DetectedVersion(); got != RingShapeV2 {
		t.Fatalf("DetectedVersion = %v, want v2", got)
	}
	warnings := ring.Warnings()
	if len(warnings) != 2 {
		t.Fatalf("warnings = %d, want one per v2 client: %v", len(warnings), warnings)
	}
	for i, id := range []string{"alice", "bob"} {
		w := warnings[i]
		if !strings.Contains(w, `"`+id+`"`) || !strings.Contains(w, "v2") || !strings.Contains(w, "v3") {
			t.Fatalf("warning %d does not name client and both schemas: %q", i, w)
		}
	}
	// A v2 identity exposes exactly one key with the right selector and is
	// usable through the per-ID lifecycle API.
	for _, id := range []string{"alice", "bob"} {
		keys := ring.Keys(id)
		if len(keys) != 1 {
			t.Fatalf("%s: keys = %d, want 1", id, len(keys))
		}
		if !bytes.Equal(keys[0].Selector, IdentitySelector(keys[0].Bundle)) {
			t.Fatalf("%s: selector not derived from bundle", id)
		}
		if err := ring.CheckIdentity(id, time.Now()); err != nil {
			t.Fatalf("CheckIdentity(%s): %v", id, err)
		}
		if _, err := ring.CheckKey(id, keys[0].Selector, time.Now()); err != nil {
			t.Fatalf("CheckKey(%s): %v", id, err)
		}
	}
	// The superseded single-key view the flight path reads still agrees.
	if _, ok := ring.KeyRingV2().Bundle("alice"); !ok {
		t.Fatal("KeyRingV2 view lost alice")
	}
}

// TestInactiveIdentityAcceptedAtLoad pins the load-time judgment: one edit
// containing an expired identity and a revoked identity loads as a whole —
// the revocation always lands — each inactive identity earns one warning
// naming it, the expired identity's warning carries its latest expiry, and
// both are denied per ID at authentication.
func TestInactiveIdentityAcceptedAtLoad(t *testing.T) {
	doc := v3DocJSON(
		v3EntryJSON("carol", strings.Join([]string{
			v3KeyJSON(keyRingPubHex(7), `"not_after":"2020-01-01T00:00:00Z"`, `"note":"lapsed"`),
			v3KeyJSON(keyRingPubHex(8), `"not_after":"2021-06-30T23:59:59Z"`),
		}, ",")),
		v3EntryJSON("bob", v3KeyJSON(keyRingPubHex(9), `"revoked":true`, `"note":"retired device"`)),
	)
	ring, err := ParseKeyRing([]byte(doc))
	if err != nil {
		t.Fatalf("one expired + one revoked identity must not refuse the ring: %v", err)
	}
	warnings := strings.Join(ring.Warnings(), "\n")
	if !strings.Contains(warnings, `"carol"`) || !strings.Contains(warnings, "2021-06-30T23:59:59Z") {
		t.Fatalf("warning must name carol and her latest expiry: %q", warnings)
	}
	if !strings.Contains(warnings, `"bob"`) || !strings.Contains(warnings, "revoked") {
		t.Fatalf("warning must name bob and the revocation: %q", warnings)
	}
	// The revocation landed and stays visible in the parsed output.
	bobKeys := ring.Keys("bob")
	if len(bobKeys) != 1 || !bobKeys[0].Revoked {
		t.Fatalf("bob's revocation lost: %+v", bobKeys)
	}
	if err := ring.CheckIdentity("bob", time.Now()); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("CheckIdentity(bob) = %v, want ErrKeyRevoked", err)
	}
	if err := ring.CheckIdentity("carol", time.Now()); !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("CheckIdentity(carol) = %v, want ErrKeyExpired", err)
	}
	// The refusal names what the operator needs: ID, selector, fingerprint.
	_, err = ring.CheckKey("bob", bobKeys[0].Selector, time.Now())
	if !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("CheckKey(bob) = %v, want ErrKeyRevoked", err)
	}
	if !strings.Contains(err.Error(), bobKeys[0].SelectorString()) || !strings.Contains(err.Error(), bobKeys[0].Fingerprint()) {
		t.Fatalf("refusal must name selector and fingerprint: %v", err)
	}
	if len(ring.ActiveKeys("bob", time.Now())) != 0 || len(ring.ActiveKeys("carol", time.Now())) != 0 {
		t.Fatal("inactive identities must have no active keys")
	}
	// Revoked stays visible through the rendered document too (the file is
	// not rewritten to hide it).
	out, err := ring.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	if !strings.Contains(string(out), `"revoked":true`) {
		t.Fatalf("rendered ring dropped revoked flag: %s", out)
	}
	// An unknown identity is refused without a lifecycle sentinel.
	if err := ring.CheckIdentity("nobody", time.Now()); err == nil ||
		errors.Is(err, ErrKeyRevoked) || errors.Is(err, ErrKeyExpired) || errors.Is(err, ErrKeyNotYetValid) {
		t.Fatalf("unknown identity refusal wrong: %v", err)
	}
}

// TestKeyValidityWindowSkew pins the fixed outward skew: a key becomes valid
// five minutes before its not_before and stops being usable exactly five
// minutes after its not_after.
func TestKeyValidityWindowSkew(t *testing.T) {
	base := time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)
	start := base.Format(ringTimeLayout)
	doc := v3DocJSON(
		v3EntryJSON("window", v3KeyJSON(keyRingPubHex(10),
			`"not_before":"`+start+`"`,
			`"not_after":"`+base.Add(24*time.Hour).Format(ringTimeLayout)+`"`)),
	)
	ring, err := ParseKeyRing([]byte(doc))
	if err != nil {
		t.Fatalf("ParseKeyRing: %v", err)
	}
	key := ring.Keys("window")[0]
	cases := []struct {
		name   string
		now    time.Time
		active bool
		want   error
	}{
		{"one second before the early edge", base.Add(-IdentityClockSkew - time.Second), false, ErrKeyNotYetValid},
		{"exactly at the early edge", base.Add(-IdentityClockSkew), true, nil},
		{"one second before not_before", base.Add(-time.Second), true, nil},
		{"one second before not_after", base.Add(24*time.Hour - time.Second), true, nil},
		{"exactly at the late edge", base.Add(24*time.Hour + IdentityClockSkew), false, ErrKeyExpired},
		{"one second past the late edge", base.Add(24*time.Hour + IdentityClockSkew + time.Second), false, ErrKeyExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := key.ActiveAt(tc.now); got != tc.active {
				t.Fatalf("ActiveAt(%v) = %v, want %v", tc.now, got, tc.active)
			}
			_, err := ring.CheckKey("window", key.Selector, tc.now)
			if tc.want == nil && err != nil {
				t.Fatalf("CheckKey: unexpected %v", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("CheckKey = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestIdentitySelectorVectors pins the published selector vectors exactly:
// the selector is the first 8 raw bytes of SHA-384 over the packed bundle,
// IdentityFingerprint is the same digest as hex, and the trap column — the
// first 8 hex CHARACTERS of the fingerprint — is NOT the selector.
func TestIdentitySelectorVectors(t *testing.T) {
	cases := []struct {
		name       string
		bundleFill byte
		wantFP     string
		wantSelHex string
		trapHex8   string
	}{
		{
			name:       "all-zero bundle",
			bundleFill: 0x00,
			wantFP:     "dc01efef3b12b8e9a70b88b7e7d03ce8aaa459df73bb1b98de87ab5ca9fbabd2974d464caf275510b79342f9ea3a2be3",
			wantSelHex: "dc01efef3b12b8e9",
			trapHex8:   "dc01efef",
		},
		{
			name:       "all-ones bundle",
			bundleFill: 0xff,
			wantFP:     "27ee4a52c430b637b48bfba809b51bd48e2f54402f03b1d5176ffc3ff245368cf25afb90dd815e19842431ca60529841",
			wantSelHex: "27ee4a52c430b637",
			trapHex8:   "27ee4a52",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bundle := bytes.Repeat([]byte{tc.bundleFill}, IdentityBundleSize)
			fp := IdentityFingerprint(bundle)
			if fp != tc.wantFP {
				t.Fatalf("IdentityFingerprint = %s, want %s", fp, tc.wantFP)
			}
			sel := IdentitySelector(bundle)
			if len(sel) != IdentitySelectorSize {
				t.Fatalf("selector is %d bytes, want %d", len(sel), IdentitySelectorSize)
			}
			if got := hex.EncodeToString(sel); got != tc.wantSelHex {
				t.Fatalf("selector = %s, want %s", got, tc.wantSelHex)
			}
			// The raw-bytes rule: the selector is the digest prefix, not a
			// text truncation of the hex rendering.
			digest := sha512.Sum384(bundle)
			if !bytes.Equal(sel, digest[:IdentitySelectorSize]) {
				t.Fatal("selector is not the raw digest prefix")
			}
			// The trap column: first 8 hex characters of the fingerprint
			// (4 raw bytes) are a different, shorter value.
			if trap := fp[:8]; trap == hex.EncodeToString(sel) {
				t.Fatalf("selector collapsed to the hex-truncation trap %q", trap)
			}
			if tc.trapHex8 != fp[:8] {
				t.Fatalf("trap column moved: %q vs %q", tc.trapHex8, fp[:8])
			}
		})
	}
	// A programmatically built ring derives the same selector for its key.
	ring, err := NewKeyRing([]Entry{{ID: "x", Alg: RingV2Algorithm, PublicKey: testBundleFromSeed(bytes.Repeat([]byte{1}, 32))}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	if got := ring.Keys("x")[0].Selector; !bytes.Equal(got, IdentitySelector(ring.Keys("x")[0].Bundle)) {
		t.Fatal("entry-built ring key missing derived selector")
	}
}

// TestCheckKeyUnknownSelector pins the selector-addressing refusals: an ID
// with no key carrying the selector, and a selector over an unknown ID, are
// refusals without a lifecycle sentinel — there is no key there to expire.
func TestCheckKeyUnknownSelector(t *testing.T) {
	ring, err := ParseKeyRing([]byte(v3DocJSON(v3EntryJSON("alice", v3KeyJSON(keyRingPubHex(11))))))
	if err != nil {
		t.Fatalf("ParseKeyRing: %v", err)
	}
	real := ring.Keys("alice")[0].Selector
	other := append([]byte(nil), real...)
	other[0] ^= 0xff
	if _, err := ring.CheckKey("alice", other, time.Now()); err == nil ||
		strings.Contains(err.Error(), "expired") || strings.Contains(err.Error(), "revoked") {
		t.Fatalf("unknown selector refusal wrong: %v", err)
	}
	if _, err := ring.CheckKey("nobody", real, time.Now()); err == nil {
		t.Fatal("unknown identity must be refused")
	}
	// The returned key is a copy: writing through it cannot poison the ring.
	got, err := ring.CheckKey("alice", real, time.Now())
	if err != nil {
		t.Fatalf("CheckKey: %v", err)
	}
	got.Bundle[0] ^= 0xff
	if ring.Keys("alice")[0].Bundle[0] == got.Bundle[0] {
		t.Fatal("CheckKey handed out the stored bundle, not a copy")
	}
}

// TestFlight1HelloCarriesNoSelector pins the wire contract: flight 1 is
// byte-identical to the pre-selector grammar — version, suite flags, id
// length, id, mode — asserted against a committed golden, with room for no
// selector of any form.
func TestFlight1HelloCarriesNoSelector(t *testing.T) {
	hello := v4Hello{SuiteFlags: suiteIDMLKEM1024, ClientID: []byte("phase-ai1"), Mode: "stdio"}
	encoded, err := encodeV4Hello(hello)
	if err != nil {
		t.Fatalf("encodeV4Hello: %v", err)
	}
	golden := readV4Golden(t, "flight1-hello-v4.hex")
	raw, err := hex.DecodeString(golden)
	if err != nil {
		t.Fatalf("golden is not hex: %v", err)
	}
	if !bytes.Equal(encoded, raw) {
		t.Fatalf("flight 1 bytes changed: got %x, golden %x", encoded, golden)
	}
	// version[1] + suite_flags[1] + id_len[1] + id[n] + mode[1]: an 8-byte
	// selector (raw or hex) cannot fit in this frame.
	if want := 4 + len(hello.ClientID); len(encoded) != want {
		t.Fatalf("flight 1 is %d bytes, want %d (no room taken by a selector)", len(encoded), want)
	}
	back, err := parseV4Hello(encoded)
	if err != nil {
		t.Fatalf("parseV4Hello: %v", err)
	}
	if back.SuiteFlags != hello.SuiteFlags || string(back.ClientID) != string(hello.ClientID) || back.Mode != hello.Mode {
		t.Fatalf("round-trip changed hello: %+v", back)
	}
}
