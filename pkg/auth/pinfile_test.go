// Tests for the v2 pin file format: the line grammar, the loud per-line
// refusals that name the offending line, and expiry filtering. The pin file is
// the operator's list of trusted server identities; a typo must point at its
// own line instead of silently dropping a trusted identity or admitting a
// dial with fewer pins than the operator thinks they have.
package auth

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// pinFixtureBundle returns a deterministic bundle-shaped value plus its real
// fingerprint. Any 2,624-byte string is a bundle for parser purposes; the
// parser checks shape and fingerprint agreement, not key validity.
func pinFixtureBundle(b byte) ([]byte, string) {
	bundle := bytes.Repeat([]byte{b}, bundleSize)
	return bundle, IdentityFingerprint(bundle)
}

// pinFixtureLine renders one honest pin file line for the fixture bundle.
func pinFixtureLine(b byte) string {
	bundle, fp := pinFixtureBundle(b)
	return fp + " " + hex.EncodeToString(bundle)
}

func TestParsePinFileHonestFile(t *testing.T) {
	bundleA, fpA := pinFixtureBundle(0xA1)
	bundleB, fpB := pinFixtureBundle(0xB2)
	body := "" +
		"# rotation window: old key until the cutover, new key after\n" +
		"\n" +
		fpA + " " + hex.EncodeToString(bundleA) + " not_after=2027-12-09T00:00:00Z # expires at cutover\n" +
		"   \n" +
		fpB + " " + hex.EncodeToString(bundleB) + "\n"

	entries, err := ParsePinFileBytes("/etc/burrow/server.pin", []byte(body))
	if err != nil {
		t.Fatalf("honest file refused: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("parsed %d entries, want 2", len(entries))
	}
	if entries[0].Fingerprint != fpA || !bytes.Equal(entries[0].Bundle, bundleA) {
		t.Errorf("entry 1 = (%s, %d bytes), want (%s, %d bytes)", entries[0].Fingerprint, len(entries[0].Bundle), fpA, bundleSize)
	}
	if want := time.Date(2027, 12, 9, 0, 0, 0, 0, time.UTC); !entries[0].HasNotAfter || !entries[0].NotAfter.Equal(want) {
		t.Errorf("entry 1 not_after = %v (set=%v), want %s", entries[0].NotAfter, entries[0].HasNotAfter, want)
	}
	if entries[1].Fingerprint != fpB || !bytes.Equal(entries[1].Bundle, bundleB) || entries[1].HasNotAfter {
		t.Errorf("entry 2 = (%s, %d bytes, expiry=%v), want (%s, %d bytes, no expiry)",
			entries[1].Fingerprint, len(entries[1].Bundle), entries[1].HasNotAfter, fpB, bundleSize)
	}
}

func TestParsePinFileRefusalsNameLineNumbers(t *testing.T) {
	bundle, fp := pinFixtureBundle(0xC3)
	hexBundle := hex.EncodeToString(bundle)

	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "fingerprint only, no bundle",
			body: fp + "\n",
			want: "pin file /p.pin: line 1: want \"<fingerprint> <bundle>\" with an optional \"not_after=<RFC3339>\", got 1 field(s)",
		},
		{
			name: "four fields",
			body: fp + " " + hexBundle + " not_after=2027-12-09T00:00:00Z extra\n",
			want: "pin file /p.pin: line 1: want \"<fingerprint> <bundle>\" with an optional \"not_after=<RFC3339>\", got 4 field(s)",
		},
		{
			name: "fingerprint too short",
			body: fp[:95] + " " + hexBundle + "\n",
			want: "pin file /p.pin: line 1: fingerprint must be 96 lowercase hex characters, got \"" + fp[:95] + "\"",
		},
		{
			name: "fingerprint uppercase",
			body: strings.ToUpper(fp) + " " + hexBundle + "\n",
			want: "pin file /p.pin: line 1: fingerprint must be 96 lowercase hex characters",
		},
		{
			name: "bundle is not hex",
			body: fp + " zzz\n",
			want: "pin file /p.pin: line 1: identity bundle is not hex:",
		},
		{
			name: "bundle wrong size",
			body: fp + " " + hexBundle[:5246] + "\n",
			want: "pin file /p.pin: line 1: identity bundle must be 2624 bytes of hex, got 2623 bytes",
		},
		{
			name: "fingerprint does not match the bundle",
			body: pinFixtureBundleLineWrongPair(),
			want: "pin file /p.pin: line 1: fingerprint does not match the bundled identity (bundle fingerprints ",
		},
		{
			name: "unknown third field",
			body: fp + " " + hexBundle + " until=2027\n",
			want: "pin file /p.pin: line 1: unknown field \"until=2027\" (the optional third field is not_after=<RFC3339>)",
		},
		{
			name: "not_after is not RFC 3339",
			body: fp + " " + hexBundle + " not_after=december\n",
			want: "pin file /p.pin: line 1: not_after is not an RFC 3339 instant:",
		},
		{
			name: "the second line carries the crime",
			body: "# comment\n\n" + fp + " " + hexBundle + " not_after=2027-13-45\n",
			want: "pin file /p.pin: line 3: not_after is not an RFC 3339 instant:",
		},
		{
			name: "only comments and blanks",
			body: "# nothing trusted here\n\n   \n",
			want: "pin file /p.pin: no entries",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePinFileBytes("/p.pin", []byte(tc.body))
			if err == nil {
				t.Fatalf("malformed line accepted:\n%s", tc.body)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

// pinFixtureBundleLineWrongPair renders a line whose fingerprint belongs to a
// different bundle than the one on the line.
func pinFixtureBundleLineWrongPair() string {
	_, fpOther := pinFixtureBundle(0xD4)
	bundle, _ := pinFixtureBundle(0xC3)
	return fpOther + " " + hex.EncodeToString(bundle) + "\n"
}

func TestParsePinFileMismatchNamesTheTrueFingerprint(t *testing.T) {
	_, fpOther := pinFixtureBundle(0xD4)
	bundle, fpReal := pinFixtureBundle(0xC3)
	_, err := ParsePinFileBytes("/p.pin", []byte(fpOther+" "+hex.EncodeToString(bundle)+"\n"))
	if err == nil {
		t.Fatal("fingerprint/bundle pair from two different identities accepted")
	}
	if !strings.Contains(err.Error(), fpReal) {
		t.Errorf("error = %q, want it to name the bundle's true fingerprint %s", err, fpReal)
	}
}

func TestParsePinFileDuplicateEntriesAccepted(t *testing.T) {
	body := pinFixtureLine(0xE1) + "\n" + pinFixtureLine(0xE1) + "\n"
	entries, err := ParsePinFileBytes("/p.pin", []byte(body))
	if err != nil {
		t.Fatalf("duplicate pinned identity refused: %v", err)
	}
	if len(entries) != 2 {
		t.Errorf("parsed %d entries, want 2 (the same identity pinned twice is the same identity)", len(entries))
	}
}

func TestValidPinBundlesDropsExpiredAndRefusesAgedOutFiles(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	expired, err := time.Parse(time.RFC3339, "2026-12-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	live, err := time.Parse(time.RFC3339, "2027-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	bundleA, fpA := pinFixtureBundle(0xA1)
	bundleB, fpB := pinFixtureBundle(0xB2)
	bundleC, fpC := pinFixtureBundle(0xC3)

	entries := []PinEntry{
		{Fingerprint: fpA, Bundle: bundleA, NotAfter: expired, HasNotAfter: true},
		{Fingerprint: fpB, Bundle: bundleB, NotAfter: live, HasNotAfter: true},
		{Fingerprint: fpC, Bundle: bundleC},
	}
	bundles, kept, err := ValidPinBundles("/p.pin", entries, now)
	if err != nil {
		t.Fatalf("mixed-expiry file refused: %v", err)
	}
	if len(bundles) != 2 || !bytes.Equal(bundles[0], bundleB) || !bytes.Equal(bundles[1], bundleC) {
		t.Errorf("kept bundles = %d entries, want the live entry then the never-expiring one", len(bundles))
	}
	if len(kept) != 2 || kept[0] != fpB || kept[1] != fpC {
		t.Errorf("kept fingerprints = %v, want [%s %s]", kept, fpB, fpC)
	}

	agedOut := []PinEntry{
		{Fingerprint: fpA, Bundle: bundleA, NotAfter: expired, HasNotAfter: true},
		{Fingerprint: fpB, Bundle: bundleB, NotAfter: live, HasNotAfter: true},
	}
	_, _, err = ValidPinBundles("/p.pin", agedOut, now.Add(40*24*time.Hour))
	if err == nil {
		t.Fatal("a file whose every entry expired admitted the dial")
	}
	if !strings.Contains(err.Error(), "pin file /p.pin: every pinned identity has expired (last not_after 2027-01-01T00:00:00Z)") {
		t.Errorf("error = %q, want it to name the file and the last expiry", err)
	}

	// An entry expires once now is strictly after not_after, not at it.
	atInstant := []PinEntry{{Fingerprint: fpA, Bundle: bundleA, NotAfter: expired, HasNotAfter: true}}
	if _, _, err := ValidPinBundles("/p.pin", atInstant, expired); err != nil {
		t.Errorf("entry valid AT its not_after instant was dropped: %v", err)
	}
	if _, _, err := ValidPinBundles("/p.pin", atInstant, expired.Add(time.Nanosecond)); err == nil {
		t.Error("entry after its not_after instant was kept")
	}
}
