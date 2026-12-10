package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// testMLDSAPub is the process-wide fixed ML-DSA-87 public half used by ring
// fixtures: every fixture bundle shares it, so key generation runs once per
// test binary.
var testMLDSAPub = sync.OnceValue(func() []byte {
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{0x5A}, 32))
	if err != nil {
		panic(err)
	}
	return priv.Public().(*mldsa.PublicKey).Bytes()
})

// testBundleOf wraps an Ed25519 public key in a valid v2 identity bundle:
// the shared ML-DSA-87 public half followed by the given Ed25519 key. Ring
// fixtures use it so v3 admission (which verifies against the Ed25519
// component) and v4 intake (which validates both halves) both accept.
func testBundleOf(edPub ed25519.PublicKey) []byte {
	return append(append([]byte(nil), testMLDSAPub()...), edPub...)
}

// testBundleFromSeed builds a valid v2 identity bundle whose Ed25519
// component is the key for seed.
func testBundleFromSeed(seed []byte) []byte {
	return testBundleOf(publicFromSeed(seed))
}

// keyRingPubHex returns a deterministic identity bundle hex string for fixtures.
func keyRingPubHex(b byte) string {
	return hex.EncodeToString(testBundleFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize)))
}

// TestKeyRingTun6Parse pins parse strictness: parseTun6IP accepts global
// unicast and unique-local addresses in canonical form, and rejects everything
// else with an error that names the tun6_ip field and the offending class.
func TestKeyRingTun6Parse(t *testing.T) {
	valid := []string{
		"2001:db8::1",  // global unicast
		"fd00::1",      // unique local
		"2001:db8::ff", // global unicast, no leading-zero ambiguity
	}
	for _, s := range valid {
		got, err := parseTun6IP(s)
		if err != nil {
			t.Errorf("parseTun6IP(%q): unexpected error %v", s, err)
			continue
		}
		if want := netip.MustParseAddr(s); got.Compare(want) != 0 {
			t.Errorf("parseTun6IP(%q) = %v, want %v", s, got, want)
		}
		if got.Zone() != "" {
			t.Errorf("parseTun6IP(%q) kept zone %q", s, got.Zone())
		}
	}

	invalid := []struct {
		in   string
		want string
	}{
		{"::", `tun6_ip "::" is the unspecified address`},
		{"::1", `tun6_ip "::1" is a loopback address`},
		{"fe80::1", `tun6_ip "fe80::1" is a link-local address`},
		{"fe80::", `tun6_ip "fe80::" is a link-local address`},
		{"ff02::1", `tun6_ip "ff02::1" is a multicast address`},
		{"::ffff:10.0.0.1", `tun6_ip "::ffff:10.0.0.1" is not an IPv6 address`},
		{"::ffff:0a00:0101", `tun6_ip "::ffff:0a00:0101" is not an IPv6 address`},
		{"10.0.0.2", `tun6_ip "10.0.0.2" is not an IPv6 address`},
		{"FD00::1", `tun6_ip "FD00::1" is not in canonical form`},
		{"fd00:0:0:0:0:0:0:1", `tun6_ip "fd00:0:0:0:0:0:0:1" is not in canonical form`},
		{"0FD0::1", `tun6_ip "0FD0::1" is not in canonical form`},
		{"2001:DB8::1", `tun6_ip "2001:DB8::1" is not in canonical form`},
		{"2001:db8::1/64", `tun6_ip "2001:db8::1/64" is not a valid address`},
		{"not-an-ip", `tun6_ip "not-an-ip" is not a valid address`},
		{"", `tun6_ip "" is not a valid address`},
		{"fd00::2%eth0", `tun6_ip "fd00::2%eth0" is a zone-scoped address`},
	}
	for _, c := range invalid {
		got, err := parseTun6IP(c.in)
		if err == nil {
			t.Errorf("parseTun6IP(%q) = %v, want error %q", c.in, got, c.want)
			continue
		}
		// The parse-failure class wraps the netip error, so its message carries
		// the ParseAddr detail after a colon; every other class is exact.
		if strings.Contains(c.want, "is not a valid address") {
			if !strings.HasPrefix(err.Error(), c.want+": ") {
				t.Errorf("parseTun6IP(%q) error = %q, want prefix %q", c.in, err, c.want)
			}
		} else if err.Error() != c.want {
			t.Errorf("parseTun6IP(%q) error = %q, want %q", c.in, err, c.want)
		}
		if got.IsValid() {
			t.Errorf("parseTun6IP(%q) returned %v alongside an error, want zero Addr", c.in, got)
		}
	}
}

// TestKeyRingTunIPParse pins the same strictness on tun_ip: canonical IPv4 in
// the dotted-quad form, and an address a client can actually be routed to. Each
// refused class has its own message, so an operator editing a ring learns which
// assumption broke; dropping any one predicate re-admits exactly its class,
// which is the mutation this table turns red on.
func TestKeyRingTunIPParse(t *testing.T) {
	valid := []string{
		"10.77.0.2",
		"192.168.1.10",
		"203.0.113.7",
	}
	for _, s := range valid {
		got, err := parseTunIP(s)
		if err != nil {
			t.Errorf("parseTunIP(%q): unexpected error %v", s, err)
			continue
		}
		if want := netip.MustParseAddr(s); got.Compare(want) != 0 {
			t.Errorf("parseTunIP(%q) = %v, want %v", s, got, want)
		}
	}

	invalid := []struct{ in, want string }{
		{"", `tun_ip "" is not a valid address`},
		{"10.77.0", `tun_ip "10.77.0" is not a valid address`},
		{"010.77.0.2", `tun_ip "010.77.0.2" is not a valid address`},
		{"2001:db8::1", `tun_ip "2001:db8::1" is not an IPv4 address`},
		{"::ffff:10.0.0.1", `tun_ip "::ffff:10.0.0.1" is not in canonical dotted-quad form`},
		{"0.0.0.0", `tun_ip "0.0.0.0" is the unspecified address`},
		{"127.0.0.1", `tun_ip "127.0.0.1" is a loopback address`},
		{"127.5.6.7", `tun_ip "127.5.6.7" is a loopback address`},
		{"169.254.1.1", `tun_ip "169.254.1.1" is a link-local address`},
		{"224.0.0.5", `tun_ip "224.0.0.5" is a multicast address`},
		{"255.255.255.255", `tun_ip "255.255.255.255" is the broadcast address`},
	}
	for _, c := range invalid {
		got, err := parseTunIP(c.in)
		if err == nil {
			t.Errorf("parseTunIP(%q) = %v, want error %q", c.in, got, c.want)
			continue
		}
		// The parse-failure class wraps the netip error, so its message carries
		// the ParseAddr detail after a colon; every other class is exact.
		if strings.Contains(c.want, "is not a valid address") {
			if !strings.HasPrefix(err.Error(), c.want+": ") {
				t.Errorf("parseTunIP(%q) error = %q, want prefix %q", c.in, err, c.want)
			}
		} else if err.Error() != c.want {
			t.Errorf("parseTunIP(%q) error = %q, want %q", c.in, err, c.want)
		}
		if got.IsValid() {
			t.Errorf("parseTunIP(%q) returned %v alongside an error, want zero Addr", c.in, got)
		}
	}

	// The same refusal through the file entry point, with the ring-level
	// wrapper intact: whatever path loads a ring refuses it whole.
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	body := `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"` + keyRingPubHex(0xAA) + `","tun_ip":"127.0.0.1"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write ring: %v", err)
	}
	if _, err := LoadKeyRing(path); err == nil {
		t.Fatal("LoadKeyRing accepted a loopback tun_ip")
	} else if !strings.Contains(err.Error(), `key ring "alice": tun_ip "127.0.0.1" is a loopback address`) {
		t.Errorf("LoadKeyRing err = %v, want the entry-wrapped loopback refusal", err)
	}
}

// TestKeyRingTun6 pins tun6_ip at the ring level: it is optional and
// round-trips next to tun_ip, a v6-only entry is valid, uniqueness for tun6_ip
// uses a map separate from tun_ip, and the LoadKeyRing error format is
// unchanged.
func TestKeyRingTun6(t *testing.T) {
	dir := t.TempDir()
	pubHex := keyRingPubHex(0xAA)

	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	// Both fields set, plus a v6-only entry and a v4-only entry.
	bothPath := write("both.json", `{"clients":[
		{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun_ip":"10.77.0.2","tun6_ip":"fd00::2"},
		{"id":"bob","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun6_ip":"2001:db8::1"},
		{"id":"carol","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun_ip":"10.77.0.3"},
		{"id":"dave","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`"}
	]}`)
	ring, err := LoadKeyRing(bothPath)
	if err != nil {
		t.Fatalf("LoadKeyRing(both): %v", err)
	}
	if ip, ok := ring.Tun6IP("alice"); !ok || ip.Compare(netip.MustParseAddr("fd00::2")) != 0 {
		t.Errorf("Tun6IP(alice) = %v/%v, want fd00::2/true", ip, ok)
	}
	if ip, ok := ring.Tun6IP("bob"); !ok || ip.Compare(netip.MustParseAddr("2001:db8::1")) != 0 {
		t.Errorf("Tun6IP(bob) = %v/%v, want 2001:db8::1/true", ip, ok)
	}
	if ip, ok := ring.TunIP("alice"); !ok || ip.Compare(netip.MustParseAddr("10.77.0.2")) != 0 {
		t.Errorf("TunIP(alice) = %v/%v, want 10.77.0.2/true (tun_ip must still load)", ip, ok)
	}
	if ip, ok := ring.Tun6IP("carol"); ok {
		t.Errorf("Tun6IP(carol) = %v/%v, want zero/false for a v4-only entry", ip, ok)
	}
	if ip, ok := ring.TunIP("bob"); ok {
		t.Errorf("TunIP(bob) = %v/%v, want zero/false for a v6-only entry", ip, ok)
	}
	if ip, ok := ring.Tun6IP("dave"); ok || ip.IsValid() {
		t.Errorf("Tun6IP(dave) = %v/%v, want zero/false when tun6_ip is absent", ip, ok)
	}
	if ip, ok := ring.Tun6IP("nobody"); ok {
		t.Errorf("Tun6IP(nobody) = %v/%v, want zero/false for an unknown ID", ip, ok)
	}
	var nilRing *KeyRing
	if ip, ok := nilRing.Tun6IP("alice"); ok || ip.IsValid() {
		t.Errorf("nil ring Tun6IP = %v/%v, want zero/false", ip, ok)
	}

	// Uniqueness: duplicate v6 across two IDs fails, naming both.
	dup := []Entry{
		{ID: "alice", Alg: ringV2Suite, PublicKey: testBundleFromSeed(bytes.Repeat([]byte{0xAB}, ed25519.SeedSize)), Tun6IP: netip.MustParseAddr("fd00::2")},
		{ID: "bob", Alg: ringV2Suite, PublicKey: testBundleFromSeed(bytes.Repeat([]byte{0xAC}, ed25519.SeedSize)), Tun6IP: netip.MustParseAddr("fd00::2")},
	}
	if _, err := NewKeyRing(dup); err == nil {
		t.Fatal("NewKeyRing must reject duplicate tun6_ip")
	} else if want := `auth: duplicate key ring tun6_ip fd00::2 ("alice" and "bob")`; err.Error() != want {
		t.Errorf("NewKeyRing duplicate tun6_ip error = %q, want %q", err, want)
	}
	dupPath := write("dup6.json", `{"clients":[
		{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun6_ip":"fd00::2"},
		{"id":"bob","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun6_ip":"fd00::2"}
	]}`)
	if _, err := LoadKeyRing(dupPath); err == nil {
		t.Error("LoadKeyRing must reject duplicate tun6_ip")
	} else if want := `auth: v2 duplicate key ring tun6_ip fd00::2 ("alice" and "bob")`; err.Error() != want {
		t.Errorf("LoadKeyRing duplicate tun6_ip error = %q, want %q", err, want)
	}

	// Separate maps: an IPv4 and an IPv6 that share a suffix never collide, in
	// either direction.
	crossPath := write("cross.json", `{"clients":[
		{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun_ip":"10.0.0.2","tun6_ip":"fd00::3"},
		{"id":"bob","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun_ip":"10.0.0.3","tun6_ip":"fd00::2"}
	]}`)
	ring, err = LoadKeyRing(crossPath)
	if err != nil {
		t.Fatalf("LoadKeyRing(cross): %v", err)
	}
	if ip, ok := ring.TunIP("alice"); !ok || ip.Compare(netip.MustParseAddr("10.0.0.2")) != 0 {
		t.Errorf("TunIP(alice) = %v/%v, want 10.0.0.2/true", ip, ok)
	}
	if ip, ok := ring.Tun6IP("bob"); !ok || ip.Compare(netip.MustParseAddr("fd00::2")) != 0 {
		t.Errorf("Tun6IP(bob) = %v/%v, want fd00::2/true", ip, ok)
	}

	// Rejected tun6_ip values surface through the load path's error format:
	// auth: v2 key ring %q: %w.
	badCases := []struct {
		name string
		body string
		want string
	}{
		{"loopback", `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun6_ip":"::1"}]}`,
			`auth: v2 key ring "alice": tun6_ip "::1" is a loopback address`},
		{"link_local", `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun6_ip":"fe80::1"}]}`,
			`auth: v2 key ring "alice": tun6_ip "fe80::1" is a link-local address`},
		{"mapped", `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun6_ip":"::ffff:10.0.0.1"}]}`,
			`auth: v2 key ring "alice": tun6_ip "::ffff:10.0.0.1" is not an IPv6 address`},
		{"non_canonical", `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun6_ip":"FD00::1"}]}`,
			`auth: v2 key ring "alice": tun6_ip "FD00::1" is not in canonical form`},
		{"cidr_form", `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun6_ip":"2001:db8::1/64"}]}`,
			`auth: v2 key ring "alice": tun6_ip "2001:db8::1/64" is not a valid address`},
		{"ipv4_in_tun6", `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun6_ip":"10.0.0.2"}]}`,
			`auth: v2 key ring "alice": tun6_ip "10.0.0.2" is not an IPv6 address`},
	}
	for _, c := range badCases {
		p := write(c.name+".json", c.body)
		_, err := LoadKeyRing(p)
		if err == nil {
			t.Errorf("%s: LoadKeyRing must reject tun6_ip", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: LoadKeyRing error = %q, want it to contain %q", c.name, err, c.want)
		}
	}

	// A rejected tun6_ip must not change how a rejected tun_ip reports.
	v4Path := write("v4-bad.json", `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun_ip":"2001:db8::1"}]}`)
	if _, err := LoadKeyRing(v4Path); err == nil {
		t.Error("LoadKeyRing must still reject a non-IPv4 tun_ip")
	} else if want := `auth: v2 key ring "alice": tun_ip "2001:db8::1" is not an IPv4 address`; !strings.Contains(err.Error(), want) {
		t.Errorf("tun_ip error = %q, want it to contain %q", err, want)
	}
}

// TestKeyRingShapeEvidenceSeparateFromStructure pins that schema evidence is
// kept separate from structural validity: once an entry has supplied "alg", a
// later structural defect does not erase the evidence, and the verdict stays
// the schema the evidence named. The last two cases pin behavior that is
// unchanged: a v1 document with a repeated "clients" key still classifies v1,
// and a document that never established v2 evidence still classifies malformed.
func TestKeyRingShapeEvidenceSeparateFromStructure(t *testing.T) {
	v2Entry := `{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"` + strings.Repeat("ab", bundleSize) + `"}`
	cases := []struct {
		name string
		doc  string
		want RingShape
	}{
		{"v2 evidence survives a second clients null", `{"clients":[` + v2Entry + `],"clients":null}`, RingShapeV2},
		{"clients null before v2 evidence", `{"clients":null,"clients":[` + v2Entry + `]}`, RingShapeV2},
		{"v2 evidence survives a scalar entry", `{"clients":[` + v2Entry + `,5]}`, RingShapeV2},
		{"v2 evidence survives an extra top-level key", `{"clients":[` + v2Entry + `],"extra":1}`, RingShapeV2},
		{"v1 document with a repeated clients key stays v1", `{"clients":[],"clients":[]}`, RingShapeV1},
		{"no evidence stays malformed", `{"clients":[],"extra":1}`, RingShapeMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ClassifyKeyRing([]byte(c.doc)); got != c.want {
				t.Errorf("ClassifyKeyRing(%s) = %s, want %s", c.doc, got, c.want)
			}
		})
	}
}

// TestParseKeyRingStructuralErrorsBeforeVersionGate pins that a document's own
// structural defects are diagnosed before any schema verdict speaks: the defect
// text surfaces instead of the v1 refusal or a decode error, and incomplete
// input is distinguished from invalid syntax.
func TestParseKeyRingStructuralErrorsBeforeVersionGate(t *testing.T) {
	v2Entry := `{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"` + strings.Repeat("ab", bundleSize) + `"}`
	v1Refusal := "v1 ring — expected alg"
	cases := []struct {
		name string
		doc  string
		want string
	}{
		{"repeated clients key", `{"clients":[` + v2Entry + `],"clients":[]}`, `auth: parse key ring v2: duplicate key "clients"`},
		{"trailing bytes", `{"clients":[` + v2Entry + `]}x`, `auth: parse key ring v2: invalid character 'x' after top-level value`},
		{"incomplete document", `{"clients":[{"id":"l","alg":"ml-dsa-87+ed25519","public_key":"ab`, `auth: parse key ring v2: unexpected EOF`},
		{"v1 document repeated clients key", `{"clients":[{"id":"a","public_key":"ab"}],"clients":[]}`, `auth: parse key ring: duplicate key "clients"`},
		{"v1 document unknown key", `{"clients":[{"id":"a","bogus":1,"public_key":"ab"}]}`, `auth: parse key ring: unknown key "bogus"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseKeyRing([]byte(c.doc))
			if err == nil {
				t.Fatalf("ParseKeyRing(%s) = nil, want error", c.doc)
			}
			if err.Error() != c.want {
				t.Errorf("ParseKeyRing(%s) error = %q, want %q", c.doc, err.Error(), c.want)
			}
		})
	}
	t.Run("syntax error is not masked by the v1 refusal", func(t *testing.T) {
		doc := `{"clients":[{"id":"a","public_key":"ab"}],}`
		_, err := ParseKeyRing([]byte(doc))
		if err == nil {
			t.Fatalf("ParseKeyRing(%s) = nil, want error", doc)
		}
		if strings.Contains(err.Error(), v1Refusal) {
			t.Errorf("ParseKeyRing(%s) error = %q, want the syntax defect, not the version refusal", doc, err)
		}
		if !strings.Contains(err.Error(), "invalid character") {
			t.Errorf("ParseKeyRing(%s) error = %q, want it to name the syntax defect", doc, err.Error())
		}
	})
}

// TestKeyRingRefusesInvalidUTF8BeforeDecode pins that a document carrying
// invalid UTF-8 is refused before any decode, so an id carrying invalid bytes
// cannot be accepted as its substituted form. The control pins that a valid id
// still loads.
func TestKeyRingRefusesInvalidUTF8BeforeDecode(t *testing.T) {
	pubHex := keyRingPubHex(0xAA)
	bundleHex := strings.Repeat("ab", bundleSize)
	badID := append([]byte(`{"clients":[{"id":"`), 0xff, 0xfe)
	badID = append(badID, []byte(`","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`"}]}`)...)
	if _, err := ParseKeyRing(badID); err == nil || !strings.Contains(err.Error(), "invalid UTF-8") {
		t.Errorf("ParseKeyRing on invalid UTF-8 id: err = %v, want the invalid UTF-8 refusal", err)
	}
	path := filepath.Join(t.TempDir(), "clients.json")
	if err := os.WriteFile(path, badID, 0o600); err != nil {
		t.Fatalf("write ring: %v", err)
	}
	if _, err := LoadKeyRing(path); err == nil || !strings.Contains(err.Error(), "invalid UTF-8") {
		t.Errorf("LoadKeyRing on invalid UTF-8 id: err = %v, want the invalid UTF-8 refusal", err)
	}
	v2BadID := append([]byte(`{"clients":[{"id":"`), 0xff, 0xfe)
	v2BadID = append(v2BadID, []byte(`","alg":"ml-dsa-87+ed25519","public_key":`+bundleHex+`"}]}`)...)
	if _, err := ParseKeyRingV2(v2BadID); err == nil || !strings.Contains(err.Error(), "invalid UTF-8") {
		t.Errorf("ParseKeyRingV2 on invalid UTF-8 id: err = %v, want the invalid UTF-8 refusal", err)
	}
	control := `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `"}]}`
	if _, err := ParseKeyRing([]byte(control)); err != nil {
		t.Errorf("ParseKeyRing on valid id: unexpected error %v", err)
	}
}
