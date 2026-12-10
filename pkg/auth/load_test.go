// load_test.go pins the bounded key-ring read, the shape classifier, the v2
// ring schema parser, and the offline per-holder bundle export (track AGP6).
package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestMaxKeyRingBytesPinned holds the ceiling constant equal to the value
// internal/conf's maxAnchorBytes carries: conf's refusal golden test pins
// maxAnchorBytes == 1048576, this test pins MaxKeyRingBytes == 1048576, and
// together the two pins keep the reused value equal on both sides of the
// import boundary (pkg/auth cannot import internal/conf).
func TestMaxKeyRingBytesPinned(t *testing.T) {
	if MaxKeyRingBytes != 1048576 {
		t.Fatalf("MaxKeyRingBytes = %d, want 1048576 (the value internal/conf's maxAnchorBytes carries)", MaxKeyRingBytes)
	}
}

// capTestRing builds a v1-shaped ring of n entries with unique IDs and
// valid, distinct-from-zero seeds. The bounded-read refusal arms never reach
// the parser, so the document shape is immaterial there and this v1-sized
// fixture keeps the padding arithmetic in a useful range.
func capTestRing(n int) string {
	var b strings.Builder
	b.WriteString(`{"clients":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":"c%05d","public_key":%q}`, i, hexKey(byte(i%250+1)))
	}
	b.WriteString("]}")
	return b.String()
}

// testBundleHexFromSeed renders the hex of the v2 identity bundle derived
// from a repeated seed byte: the ML-DSA-87 test public key followed by the
// Ed25519 public key of that seed.
func testBundleHexFromSeed(seed byte) string {
	return hex.EncodeToString(testBundleFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)))
}

// capTestRingV2 builds an admitted v2 ring of n entries with unique IDs and
// valid identity bundles. Each entry is roughly 5.3KB of hex, so the count
// that fits under the 1 MiB cap is bounded by the bundle, not by the ID.
func capTestRingV2(n int) string {
	var b strings.Builder
	b.WriteString(`{"clients":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":"c%05d","alg":%q,"public_key":%q}`, i, ringV2Suite, testBundleHexFromSeed(byte(i%250+1)))
	}
	b.WriteString("]}")
	return b.String()
}

// padToSize pads s with trailing spaces (which ParseKeyRing tolerates) to an
// exact byte length, so the boundary arms test the cap at the byte, not by
// guesswork.
func padToSize(s string, target int) string {
	pad := target - len(s)
	if pad <= 0 {
		panic(fmt.Sprintf("padToSize: base %d bytes already meets target %d", len(s), target))
	}
	return s + strings.Repeat(" ", pad)
}

// TestReadKeyRingBoundedAcceptsUnderCap is the accepted arm of the ceiling at
// real intake: a ring one byte under the cap loads through the same bounded
// read and parser the daemon uses. v2 identity bundles are 2,624 bytes each
// (5,248 hex chars per entry), so the admitted client count fits the ceiling
// rather than the other way around.
func TestReadKeyRingBoundedAcceptsUnderCap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	const clients = 190 // 190 v2 entries ≈ 1.01 MB, under the 1 MiB ceiling
	file := padToSize(capTestRingV2(clients), MaxKeyRingBytes-1)
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := ReadKeyRingBounded(path)
	if err != nil {
		t.Fatalf("ring at cap-1 refused: %v", err)
	}
	if len(raw) != MaxKeyRingBytes-1 {
		t.Fatalf("bounded read saw %d bytes, want %d", len(raw), MaxKeyRingBytes-1)
	}
	ring, err := LoadKeyRing(path)
	if err != nil {
		t.Fatalf("ring at cap-1 refused at LoadKeyRing: %v", err)
	}
	if got := len(ring.IDs()); got != clients {
		t.Fatalf("ring loaded %d clients, want %d", got, clients)
	}
}

// TestReadKeyRingBoundedRefusesAtCap is the refused arm: a ring at the cap is
// refused by name — path, byte count, cap — with nil bytes (never truncated),
// and a larger file is detected at the cap boundary rather than sized.
func TestReadKeyRingBoundedRefusesAtCap(t *testing.T) {
	dir := t.TempDir()
	base := capTestRing(10000)

	atCap := filepath.Join(dir, "at-cap.json")
	if err := os.WriteFile(atCap, []byte(padToSize(base, MaxKeyRingBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := ReadKeyRingBounded(atCap)
	if err == nil {
		t.Fatal("ring at cap accepted, want named refusal")
	}
	var oversize *ErrKeyRingOversize
	if !errors.As(err, &oversize) {
		t.Fatalf("refusal is %T, want *ErrKeyRingOversize", err)
	}
	if oversize.Bytes != MaxKeyRingBytes || oversize.Cap != MaxKeyRingBytes {
		t.Fatalf("refusal figures %d bytes/cap %d, want %d/%d", oversize.Bytes, oversize.Cap, MaxKeyRingBytes, MaxKeyRingBytes)
	}
	want := fmt.Sprintf("burrow: key ring %s: %d bytes, cap %d bytes", atCap, MaxKeyRingBytes, MaxKeyRingBytes)
	if err.Error() != want {
		t.Fatalf("refusal text %q, want %q", err.Error(), want)
	}
	if raw != nil {
		t.Fatal("refusal returned bytes, want nil (never truncated)")
	}
	// The same named refusal comes out of LoadKeyRing unwrapped, so the daemon's
	// failure line names all three figures.
	if _, err := LoadKeyRing(atCap); err == nil || err.Error() != want {
		t.Fatalf("LoadKeyRing refusal %v, want %q", err, want)
	}

	overCap := filepath.Join(dir, "over-cap.json")
	if err := os.WriteFile(overCap, []byte(padToSize(base, MaxKeyRingBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = ReadKeyRingBounded(overCap)
	var oversize2 *ErrKeyRingOversize
	if !errors.As(err, &oversize2) {
		t.Fatalf("ring over cap: refusal is %T, want *ErrKeyRingOversize", err)
	}
	if oversize2.Bytes != MaxKeyRingBytes+1 {
		t.Fatalf("over-cap read saw %d bytes, want %d", oversize2.Bytes, MaxKeyRingBytes+1)
	}

	// A much larger file is DETECTED at the cap boundary, not sized: the read
	// stops at cap+1 no matter how big the file is.
	huge := filepath.Join(dir, "huge.json")
	if err := os.WriteFile(huge, []byte(strings.Repeat("x", 2*MaxKeyRingBytes+7)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = ReadKeyRingBounded(huge)
	var oversize3 *ErrKeyRingOversize
	if !errors.As(err, &oversize3) {
		t.Fatalf("huge file: refusal is %T, want *ErrKeyRingOversize", err)
	}
	if oversize3.Bytes != MaxKeyRingBytes+1 {
		t.Fatalf("huge file read saw %d bytes, want %d (detected, not sized)", oversize3.Bytes, MaxKeyRingBytes+1)
	}
}

// TestCheckKeyRingBytesBothArms pins the byte-based half of the cap for the
// daemon's audited-byte intake: bytes under the cap pass, bytes at or over it
// are refused by name before any parser sees them.
func TestCheckKeyRingBytesBothArms(t *testing.T) {
	path := "/some/ring.json"
	if err := CheckKeyRingBytes(path, make([]byte, MaxKeyRingBytes-1)); err != nil {
		t.Fatalf("cap-1 bytes refused: %v", err)
	}
	err := CheckKeyRingBytes(path, make([]byte, MaxKeyRingBytes))
	var oversize *ErrKeyRingOversize
	if !errors.As(err, &oversize) {
		t.Fatalf("cap bytes: refusal is %T, want *ErrKeyRingOversize", err)
	}
	if oversize.Bytes != MaxKeyRingBytes {
		t.Fatalf("cap bytes refusal names %d, want %d", oversize.Bytes, MaxKeyRingBytes)
	}
	err = CheckKeyRingBytes(path, make([]byte, MaxKeyRingBytes+1))
	if !errors.As(err, &oversize) || oversize.Bytes != MaxKeyRingBytes+1 {
		t.Fatalf("cap+1 bytes: refusal %v, want named %d bytes", err, MaxKeyRingBytes+1)
	}
}

// v2EntryJSON builds one v2 ring entry with the canonical field order.
func v2EntryJSON(id, pubHex, tunIP, tun6IP string) string {
	return fmt.Sprintf(`{"id":%q,"alg":%q,"public_key":%q,"tun_ip":%q,"tun6_ip":%q}`,
		id, ringV2Suite, pubHex, tunIP, tun6IP)
}

// v2RingJSON wraps entries into a v2 ring document.
func v2RingJSON(entries []string) string {
	return `{"clients":[` + strings.Join(entries, ",") + `]}`
}

// TestClassifyKeyRing pins the shape classifier's documented vocabulary: v1 and
// v2 both classify positively, garbage classifies malformed without panicking,
// and a truncated-but-recognizable v2 header classifies v2, not malformed.
func TestClassifyKeyRing(t *testing.T) {
	validV1 := `{"clients":[{"id":"alice","public_key":` + strconv.Quote(hexKey(0x42)) + `}]}`
	v2Doc := `{"clients":[{"id":"laptop","alg":` + strconv.Quote(ringV2Suite) + `,"public_key":` + strconv.Quote(strings.Repeat("ab", bundleSize)) + `}]}`
	truncatedV2 := `{"clients":[{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"ab`

	tests := []struct {
		name string
		doc  string
		want RingShape
	}{
		{"valid v1", validV1, RingShapeV1},
		{"empty object", `{}`, RingShapeV1},
		{"top-level null", `null`, RingShapeV1},
		{"empty clients array", `{"clients":[]}`, RingShapeV1},
		{"clients null", `{"clients":null}`, RingShapeV1},
		{"valid v2", v2Doc, RingShapeV2},
		{"truncated v2 header", truncatedV2, RingShapeV2},
		{"truncated before alg", `{"clients":[{"id":"l`, RingShapeMalformed},
		{"garbage text", `not json`, RingShapeMalformed},
		{"scalar top", `123`, RingShapeMalformed},
		{"string top", `"str"`, RingShapeMalformed},
		{"array top", `[1,2]`, RingShapeMalformed},
		{"extra top key", `{"clients":[],"extra":1}`, RingShapeMalformed},
		{"clients scalar", `{"clients":5}`, RingShapeMalformed},
		{"clients object", `{"clients":{}}`, RingShapeMalformed},
		{"scalar entry", `{"clients":[5]}`, RingShapeMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ClassifyKeyRing([]byte(tt.doc)); got != tt.want {
				t.Fatalf("ClassifyKeyRing(%q) = %s, want %s", tt.doc, got, tt.want)
			}
		})
	}

	// Prefix sweep: every prefix of a valid v2 document classifies without
	// panicking, and the prefix that carries the "alg" key classifies v2.
	for i := 0; i <= len(v2Doc); i++ {
		_ = ClassifyKeyRing([]byte(v2Doc[:i]))
	}
	algPrefix := v2Doc[:strings.Index(v2Doc, `"alg"`)+len(`"alg"`)]
	if got := ClassifyKeyRing([]byte(algPrefix)); got != RingShapeV2 {
		t.Fatalf("prefix through the alg key = %s, want v2", got)
	}

	if RingShapeMalformed.String() != "malformed" || RingShapeV1.String() != "v1" || RingShapeV2.String() != "v2" {
		t.Fatalf("shape names: %s/%s/%s, want malformed/v1/v2", RingShapeMalformed, RingShapeV1, RingShapeV2)
	}
}

// TestParseKeyRingV1RefusedAtLoad pins the load-path verdict per the ring
// contract: a v1-shaped document is refused by name — client, expected
// algorithm, expected bundle size, actual size — while a valid v2 document
// loads through the same entry point, and a v1 document's own structural
// defects (unknown or case-variant keys) keep their established walker
// refusals ahead of the schema verdict.
func TestParseKeyRingV1RefusedAtLoad(t *testing.T) {
	_, err := ParseKeyRing([]byte(`{"clients":[{"id":"alice","public_key":` + strconv.Quote(hexKey(0x42)) + `}]}`))
	want := `auth: parse key ring: client "alice": v1 ring — expected alg "ml-dsa-87+ed25519", expected 2,624-byte bundle, got 32-byte key`
	if err == nil || err.Error() != want {
		t.Fatalf("v1 document refusal %v, want %q", err, want)
	}

	v2Doc := v2RingJSON([]string{v2EntryJSON("laptop", testBundleHexFromSeed(0x42), "10.66.0.2", "fd66::2")})
	ring, err := ParseKeyRing([]byte(v2Doc))
	if err != nil {
		t.Fatalf("valid v2 document refused: %v", err)
	}
	if _, ok := ring.Lookup("laptop"); !ok {
		t.Fatal("v2 ring lost laptop")
	}
	bundle, ok := ring.Bundle("laptop")
	if !ok || hex.EncodeToString(bundle) != testBundleHexFromSeed(0x42) {
		t.Fatalf("v2 ring bundle for laptop = %x/%v, want the pinned bundle", bundle, ok)
	}

	// Unknown and case-variant keys inside a v1-shaped entry keep their
	// established walker refusals.
	_, err = ParseKeyRing([]byte(`{"clients":[{"id":"a","public_key":` + strconv.Quote(hexKey(0x42)) + `,"extra":1}]}`))
	if err == nil || !strings.Contains(err.Error(), `unknown key "extra"`) {
		t.Fatalf("unknown entry key refusal %v, want unknown key \"extra\"", err)
	}
	_, err = ParseKeyRing([]byte(`{"clients":[{"id":"a","public_key":` + strconv.Quote(hexKey(0x42)) + `,"Public_Key":` + strconv.Quote(hexKey(0x43)) + `}]}`))
	if err == nil || !strings.Contains(err.Error(), "differs in case") {
		t.Fatalf("case-variant key refusal %v, want case-variant wording", err)
	}
}

// TestParseKeyRingV2Schema pins the v2 schema parser under unit tests: a valid
// two-client ring loads with sorted IDs, 2,624-byte bundles, and TUN
// addresses; every schema violation refuses with a named, client-identifying
// text. The load path's ParseKeyRing admits exactly the documents this parser
// accepts (it dispatches here for v2-shaped input), so these refusals are the
// ones an operator sees at load.
func TestParseKeyRingV2Schema(t *testing.T) {
	fillHex := strings.Repeat("ab", bundleSize) // 5,248 hex chars -> 2,624 bytes
	valid := v2RingJSON([]string{
		v2EntryJSON("laptop", fillHex, "10.66.0.2", "fd66::2"),
		v2EntryJSON("desktop", fillHex, "10.66.0.3", "fd66::3"),
	})
	ring, err := ParseKeyRingV2([]byte(valid))
	if err != nil {
		t.Fatalf("valid v2 ring refused: %v", err)
	}
	ids := ring.IDs()
	if len(ids) != 2 || ids[0] != "desktop" || ids[1] != "laptop" {
		t.Fatalf("v2 ring IDs %v, want [desktop laptop] sorted", ids)
	}
	bundle, ok := ring.Bundle("laptop")
	if !ok || len(bundle) != bundleSize {
		t.Fatalf("laptop bundle %d bytes (ok=%v), want %d", len(bundle), ok, bundleSize)
	}
	// Bundle hands back a copy: mutating it cannot disturb the pinned ring.
	bundle[0] = 0xFF
	again, _ := ring.Bundle("laptop")
	if again[0] == 0xFF {
		t.Fatal("Bundle returned the ring's own bytes, want a copy")
	}
	if ip, ok := ring.TunIP("laptop"); !ok || ip.String() != "10.66.0.2" {
		t.Fatalf("laptop tun_ip %v (ok=%v), want 10.66.0.2", ip, ok)
	}
	if ip6, ok := ring.Tun6IP("desktop"); !ok || ip6.String() != "fd66::3" {
		t.Fatalf("desktop tun6_ip %v (ok=%v), want fd66::3", ip6, ok)
	}
	if _, ok := ring.Bundle("ghost"); ok {
		t.Fatal("Bundle found a missing client")
	}

	tests := []struct {
		name string
		doc  string
		want string
	}{
		{
			"missing alg names the client",
			v2RingJSON([]string{`{"id":"laptop","public_key":` + strconv.Quote(fillHex) + `}`}),
			`auth: v2 key ring entry "laptop": missing required "alg"; this build admits only "ml-dsa-87+ed25519"`,
		},
		{
			"unknown alg names the client and the value",
			`{"clients":[{"id":"laptop","alg":"ed25519","public_key":` + strconv.Quote(fillHex) + `,"tun_ip":"10.66.0.2","tun6_ip":"fd66::2"}]}`,
			`auth: v2 key ring entry "laptop": unknown algorithm "ed25519"; this build admits only "ml-dsa-87+ed25519"`,
		},
		{
			"wrong bundle length names count and want",
			v2RingJSON([]string{v2EntryJSON("laptop", strings.Repeat("ab", ed25519.PublicKeySize), "10.66.0.2", "fd66::2")}),
			`auth: v2 public key for "laptop" is 32 bytes, want 2624`,
		},
		{
			"bad hex names the client",
			v2RingJSON([]string{v2EntryJSON("laptop", "zz", "10.66.0.2", "fd66::2")}),
			`auth: v2 decode public key for "laptop": `,
		},
		{
			"duplicate ID",
			v2RingJSON([]string{
				v2EntryJSON("laptop", fillHex, "10.66.0.2", "fd66::2"),
				v2EntryJSON("laptop", fillHex, "10.66.0.3", "fd66::3"),
			}),
			`auth: v2 duplicate key ring ID "laptop"`,
		},
		{
			"duplicate tun_ip",
			v2RingJSON([]string{
				v2EntryJSON("laptop", fillHex, "10.66.0.2", "fd66::2"),
				v2EntryJSON("desktop", fillHex, "10.66.0.2", "fd66::3"),
			}),
			`auth: v2 duplicate key ring tun_ip 10.66.0.2 ("laptop" and "desktop")`,
		},
		{
			"duplicate tun6_ip",
			v2RingJSON([]string{
				v2EntryJSON("laptop", fillHex, "10.66.0.2", "fd66::2"),
				v2EntryJSON("desktop", fillHex, "10.66.0.3", "fd66::2"),
			}),
			`auth: v2 duplicate key ring tun6_ip fd66::2 ("laptop" and "desktop")`,
		},
		{
			"unknown entry key",
			`{"clients":[{"id":"laptop","alg":` + strconv.Quote(ringV2Suite) + `,"public_key":` + strconv.Quote(fillHex) + `,"tun_ip":"10.66.0.2","tun6_ip":"fd66::2","extra":1}]}`,
			`auth: parse key ring v2: unknown key "extra"`,
		},
		{
			"empty ID",
			v2RingJSON([]string{v2EntryJSON("", fillHex, "10.66.0.2", "fd66::2")}),
			`auth: v2 key ring ID "" must be 1..64 bytes`,
		},
		{
			"loopback tun_ip refused like v1's",
			v2RingJSON([]string{v2EntryJSON("laptop", fillHex, "127.0.0.1", "fd66::2")}),
			`auth: v2 key ring "laptop": tun_ip "127.0.0.1" is a loopback address`,
		},
		{
			"trailing garbage",
			valid + "x",
			`auth: parse key ring v2: invalid character 'x' after top-level value`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseKeyRingV2([]byte(tt.doc))
			if err == nil {
				t.Fatal("refusal expected, got nil error")
			}
			if tt.want != "" && !strings.HasPrefix(err.Error(), tt.want) {
				t.Fatalf("refusal %q, want prefix %q", err.Error(), tt.want)
			}
		})
	}

	// The walker's key strictness carries over to the v2 schema: an unknown
	// entry key, a case variant, and a repeated key refuse with the v2 prefix.
	unknown := `{"clients":[{"id":"laptop","alg":` + strconv.Quote(ringV2Suite) + `,"public_key":` + strconv.Quote(fillHex) + `,"extra":1}]}`
	if _, err := ParseKeyRingV2([]byte(unknown)); err == nil || !strings.Contains(err.Error(), `unknown key "extra"`) {
		t.Fatalf("unknown v2 entry key refusal %v, want unknown key \"extra\"", err)
	}
	caseVariant := `{"clients":[{"id":"laptop","ALG":` + strconv.Quote(ringV2Suite) + `,"public_key":` + strconv.Quote(fillHex) + `}]}`
	if _, err := ParseKeyRingV2([]byte(caseVariant)); err == nil || !strings.Contains(err.Error(), "differs in case") {
		t.Fatalf("case-variant v2 key refusal %v, want case-variant wording", err)
	}
	repeated := `{"clients":[{"id":"laptop","id":"desktop","alg":` + strconv.Quote(ringV2Suite) + `,"public_key":` + strconv.Quote(fillHex) + `}]}`
	if _, err := ParseKeyRingV2([]byte(repeated)); err == nil || !strings.Contains(err.Error(), `duplicate key "id"`) {
		t.Fatalf("repeated v2 key refusal %v, want duplicate key wording", err)
	}
	// A v1-shaped document (no alg) refuses with the missing-alg text.
	v1Doc := `{"clients":[{"id":"alice","public_key":` + strconv.Quote(hexKey(0x42)) + `}]}`
	if _, err := ParseKeyRingV2([]byte(v1Doc)); err == nil || !strings.Contains(err.Error(), `missing required "alg"`) {
		t.Fatalf("v1 document into v2 parser %v, want missing-alg refusal", err)
	}
}

// TestExportClientBundle pins the offline per-holder export: the bundle is the
// contract's public material (ML-DSA-87 pubkey || Ed25519 pubkey = 2,624
// bytes), derived from the master seed through the same identity split the
// known-answer mirror pins, and the seed never leaves the caller.
func TestExportClientBundle(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)

	seed := katMLDSASeed()
	bundle, err := ExportClientBundle(seed)
	if err != nil {
		t.Fatalf("export refused: %v", err)
	}
	if len(bundle) != bundleSize {
		t.Fatalf("bundle %d bytes, want %d", len(bundle), bundleSize)
	}

	// The halves match the identity-split mirror's derivation exactly: the
	// production split in load.go and the KAT mirror in kat_identity_split_test.go
	// must agree byte for byte.
	mlDsaSeed, ed25519Seed := specMirrorIdentitySplit(t, seed)
	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mlDsaSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantML := mlPriv.Public().(*mldsa.PublicKey).Bytes()
	edPriv := ed25519.NewKeyFromSeed(ed25519Seed)
	wantEd := edPriv.Public().(ed25519.PublicKey)
	want := append([]byte(nil), wantML...)
	want = append(want, wantEd...)
	if len(want) != bundleSize {
		t.Fatalf("mirror-derived bundle %d bytes, want %d", len(want), bundleSize)
	}
	if string(bundle) != string(want) {
		t.Fatal("exported bundle differs from the mirror derivation")
	}

	// Determinism and seed sensitivity.
	again, err := ExportClientBundle(seed)
	if err != nil || string(again) != string(bundle) {
		t.Fatalf("export not deterministic: %v", err)
	}
	other := make([]byte, 32)
	for i := range other {
		other[i] = byte(0xC0 + i)
	}
	otherBundle, err := ExportClientBundle(other)
	if err != nil {
		t.Fatal(err)
	}
	if string(otherBundle) == string(bundle) {
		t.Fatal("different seeds produced the same bundle")
	}

	// Wrong-sized seeds refuse by name.
	for _, n := range []int{31, 33} {
		if _, err := ExportClientBundle(make([]byte, n)); err == nil ||
			!strings.Contains(err.Error(), fmt.Sprintf("must be 32 bytes, got %d", n)) {
			t.Fatalf("%d-byte seed refusal %v, want named 32-byte wording", n, err)
		}
	}

	// The fingerprint renders over the bundle as 96 hex chars (SHA-384).
	if fp := IdentityFingerprint(bundle); len(fp) != 96 {
		t.Fatalf("bundle fingerprint %q (%d chars), want 96 hex", fp, len(fp))
	}
}

// canonicalV2Entry is the measured single-key v2 ring entry the growth-ceiling
// literals pin against: one client, full bundle hex, both TUN addresses.
func canonicalV2Entry() string {
	return v2EntryJSON("laptop", strings.Repeat("ab", bundleSize), "10.66.0.2", "fd66::2")
}

// TestKeyRingGrowthCeilingLiterals pins the measured per-entry byte cost and
// the derived ceiling as literals, per the ceiling ruling: the ceiling is
// derived (cap divided by the measured entry size), never a bare literal, and
// one byte of entry growth must break the pin.
func TestKeyRingGrowthCeilingLiterals(t *testing.T) {
	entry := canonicalV2Entry()
	measuredCost := len(entry)
	// Pinned literals: the measured canonical entry cost, the overlap-pair cost
	// (two entries plus the separating comma), and the ceilings derived from
	// them. Any change to the entry's shape or the bundle's length moves these
	// numbers and fails this test.
	const wantCost = 5346
	const wantPairCost = 2*wantCost + 1
	const wantCeiling = MaxKeyRingBytes / wantCost
	const wantPairCeiling = MaxKeyRingBytes / wantPairCost
	if measuredCost != wantCost {
		t.Fatalf("measured v2 entry cost %d bytes, want %d", measuredCost, wantCost)
	}
	pair := entry + "," + entry
	if len(pair) != wantPairCost {
		t.Fatalf("overlap pair cost %d bytes, want %d", len(pair), wantPairCost)
	}
	if got := MaxKeyRingBytes / measuredCost; got != wantCeiling {
		t.Fatalf("derived ceiling %d, want %d", got, wantCeiling)
	}
	if got := MaxKeyRingBytes / len(pair); got != wantPairCeiling {
		t.Fatalf("derived pair ceiling %d, want %d", got, wantPairCeiling)
	}
	// One byte of entry growth: a longer TUN address moves the measured cost by
	// exactly one byte, which the pinned literal refuses — growth must fail the
	// pin, never slip through it.
	grown := strings.Replace(entry, "fd66::2", "fd66::22", 1)
	if len(grown) != measuredCost+1 {
		t.Fatalf("grown entry cost %d, want %d (one byte more)", len(grown), measuredCost+1)
	}
}

// fortyClientV2Fixture builds the 40 single-key client ring fixture: unique IDs,
// unique TUN addresses, full 2,624-byte bundles (5,248 hex chars each).
func fortyClientV2Fixture() (ring string, hexTotal int) {
	entries := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		pubHex := strings.Repeat("ab", bundleSize)
		entries = append(entries, v2EntryJSON(fmt.Sprintf("client-%02d", i), pubHex,
			fmt.Sprintf("10.66.0.%d", i+1), fmt.Sprintf("fd66::%d", i+1)))
		hexTotal += len(pubHex)
	}
	return v2RingJSON(entries), hexTotal
}

// TestFortyClientV2Fixture runs the 40 single-key client fixture through the
// real intake: the bounded read accepts it, the v2 parser validates it fully,
// and the load path now admits the document — the ring loads with sorted IDs
// and full bundles.
func TestFortyClientV2Fixture(t *testing.T) {
	ringDoc, hexTotal := fortyClientV2Fixture()
	if hexTotal != 209920 {
		t.Fatalf("fixture bundle hex total %d, want 209920 (40 x 5248)", hexTotal)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "clients-v2.json")
	if err := os.WriteFile(path, []byte(ringDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	const wantFileSize = 214075 // measured: 209920 bundle hex + JSON structure
	if len(ringDoc) != wantFileSize {
		t.Fatalf("fixture file size %d bytes, want %d", len(ringDoc), wantFileSize)
	}
	raw, err := ReadKeyRingBounded(path)
	if err != nil {
		t.Fatalf("40-client fixture refused at bounded read: %v", err)
	}
	if len(raw) != len(ringDoc) {
		t.Fatalf("bounded read saw %d bytes, want %d", len(raw), len(ringDoc))
	}
	ring, err := ParseKeyRingV2(raw)
	if err != nil {
		t.Fatalf("40-client fixture refused at v2 parser: %v", err)
	}
	ids := ring.IDs()
	if len(ids) != 40 {
		t.Fatalf("fixture parsed %d clients, want 40", len(ids))
	}
	for i, id := range ids {
		want := fmt.Sprintf("client-%02d", i)
		if id != want {
			t.Fatalf("ID %d is %q, want %q (sorted)", i, id, want)
		}
		bundle, ok := ring.Bundle(id)
		if !ok || len(bundle) != bundleSize {
			t.Fatalf("%s bundle %d bytes (ok=%v), want %d", id, len(bundle), ok, bundleSize)
		}
		if ip, ok := ring.TunIP(id); !ok || ip.String() != fmt.Sprintf("10.66.0.%d", i+1) {
			t.Fatalf("%s tun_ip %v (ok=%v)", id, ip, ok)
		}
	}
	// The load path admits the document: the daemon's ring carries all 40.
	ring2, err := LoadKeyRing(path)
	if err != nil {
		t.Fatalf("load path refused the v2 fixture: %v", err)
	}
	if ids := ring2.IDs(); len(ids) != 40 {
		t.Fatalf("load path loaded %d clients, want 40", len(ids))
	}
	if bundle, ok := ring2.Bundle("client-00"); !ok || len(bundle) != bundleSize {
		t.Fatalf("load path bundle for client-00 %d bytes (ok=%v), want %d", len(bundle), ok, bundleSize)
	}
}

// fortyClientOverlapFixture builds the 40-client overlap fixture: 80 entries,
// two per client (migration overlap), every ID and TUN address unique.
func fortyClientOverlapFixture() (ring string, hexTotal int) {
	entries := make([]string, 0, 80)
	for i := 0; i < 80; i++ {
		pubHex := strings.Repeat("ab", bundleSize)
		entries = append(entries, v2EntryJSON(fmt.Sprintf("client-%02d%c", i/2, 'a'+byte(i%2)), pubHex,
			fmt.Sprintf("10.66.1.%d", i+1), fmt.Sprintf("fd66::%d", i+1)))
		hexTotal += len(pubHex)
	}
	return v2RingJSON(entries), hexTotal
}

// TestFortyClientOverlapFixture runs the 80-entry overlap fixture through the
// real intake: bounded read accepts, v2 parser validates all 80, load path
// admits all 80 entries.
func TestFortyClientOverlapFixture(t *testing.T) {
	ringDoc, hexTotal := fortyClientOverlapFixture()
	if hexTotal != 419840 {
		t.Fatalf("overlap fixture bundle hex total %d, want 419840 (80 x 5248)", hexTotal)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "clients-overlap.json")
	if err := os.WriteFile(path, []byte(ringDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	const wantFileSize = 428235 // measured: 419840 bundle hex + JSON structure
	if len(ringDoc) != wantFileSize {
		t.Fatalf("overlap fixture file size %d bytes, want %d", len(ringDoc), wantFileSize)
	}
	raw, err := ReadKeyRingBounded(path)
	if err != nil {
		t.Fatalf("overlap fixture refused at bounded read: %v", err)
	}
	ring, err := ParseKeyRingV2(raw)
	if err != nil {
		t.Fatalf("overlap fixture refused at v2 parser: %v", err)
	}
	if ids := ring.IDs(); len(ids) != 80 {
		t.Fatalf("overlap fixture parsed %d entries, want 80", len(ids))
	}
	ring2, err := LoadKeyRing(path)
	if err != nil {
		t.Fatalf("load path refused the overlap fixture: %v", err)
	}
	if ids := ring2.IDs(); len(ids) != 80 {
		t.Fatalf("load path loaded %d entries, want 80", len(ids))
	}
}

// TestRefusedReloadRetainsPreviousGeneration pins the intake half of the
// retention rule: a refused reload produces no generation — the bounded read
// hands back nil bytes and the loader hands back a nil ring — while the
// previously loaded ring stays fully valid. The daemon-level retention (the
// running ring keeps serving through a failed reload) is pinned by
// cmd/burrow's reload failure matrix, which stays green because every refusal
// text the matrix computes is unchanged for non-oversize failures.
func TestRefusedReloadRetainsPreviousGeneration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	good := v2RingJSON([]string{
		v2EntryJSON("alice", testBundleHexFromSeed(0x42), "", ""),
		v2EntryJSON("bob", testBundleHexFromSeed(0x43), "", ""),
	})
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	gen1, err := LoadKeyRing(path)
	if err != nil {
		t.Fatalf("first generation refused: %v", err)
	}

	// Oversize: named refusal, nil bytes, no generation.
	oversizePath := filepath.Join(dir, "oversize.json")
	oversizeDoc := padToSize(capTestRing(10000), MaxKeyRingBytes)
	if err := os.WriteFile(oversizePath, []byte(oversizeDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := ReadKeyRingBounded(oversizePath)
	if err == nil || raw != nil {
		t.Fatalf("oversize read: err %v, bytes %v, want named refusal and nil bytes", err, raw != nil)
	}
	if _, err := LoadKeyRing(oversizePath); err == nil {
		t.Fatal("oversize ring loaded, want named refusal")
	}

	// Malformed and v1: nil ring, named refusal.
	malformedPath := filepath.Join(dir, "malformed.json")
	if err := os.WriteFile(malformedPath, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ring, err := LoadKeyRing(malformedPath); ring != nil || err == nil {
		t.Fatalf("malformed ring: ring %v err %v, want nil ring and error", ring, err)
	}
	v1Path := filepath.Join(dir, "v1.json")
	v1Doc := `{"clients":[{"id":"alice","public_key":` + strconv.Quote(hexKey(0x42)) + `}]}`
	if err := os.WriteFile(v1Path, []byte(v1Doc), 0o600); err != nil {
		t.Fatal(err)
	}
	ring, err := LoadKeyRing(v1Path)
	want := `auth: parse key ring: client "alice": v1 ring — expected alg "ml-dsa-87+ed25519", expected 2,624-byte bundle, got 32-byte key`
	if ring != nil || err == nil || err.Error() != want {
		t.Fatalf("v1 ring: ring %v err %v, want nil ring and refusal %q", ring, err, want)
	}

	// The previous generation is untouched: every refused intake left it whole.
	if _, ok := gen1.Lookup("alice"); !ok {
		t.Fatal("previous generation lost alice after refused reloads")
	}
	if _, ok := gen1.Lookup("bob"); !ok {
		t.Fatal("previous generation lost bob after refused reloads")
	}
	if ids := gen1.IDs(); len(ids) != 2 {
		t.Fatalf("previous generation has %d clients, want 2", len(ids))
	}
}
