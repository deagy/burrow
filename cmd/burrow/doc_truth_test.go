package main

// doc_truth_test.go binds the operator documents to the code they
// describe, so a documentation typo reddens a test the same way a code typo
// would. Three bindings live here:
//
//   - the conf samples in USAGE.md ("The conf file") are loaded through the
//     real conf loaders, and the values the prose says they carry are asserted
//     on the parsed structures;
//   - the refusal lines quoted in the post-quantum (v4) section of
//     UPGRADING.md must equal, byte for byte, the refusal goldens the emitters
//     are pinned to in pkg/auth, pkg/tunnel and internal/conf;
//   - the artifact shapes the documents name (the v2 key-ring entry, the v2
//     pin-file line, and the v1-ring refusal sentence) are produced from the
//     documented shape and fed to the real parsers, both accepting and
//     refusing as the documents say they do.

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/testutil"
	"github.com/deagy/burrow/pkg/auth"
)

// usageDocSection returns the body of USAGE.md after the given heading, up to
// the next heading of the same or higher level.
func usageDocSection(t *testing.T, heading string) string {
	t.Helper()
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "USAGE.md"))
	if err != nil {
		t.Fatalf("read USAGE.md: %v", err)
	}
	text := string(raw)
	i := strings.Index(text, heading)
	if i < 0 {
		t.Fatalf("USAGE.md has no heading %q", heading)
	}
	return text[i:]
}

// upgradingDoc returns the text of UPGRADING.md at the module root.
func upgradingDoc(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "UPGRADING.md"))
	if err != nil {
		t.Fatalf("read UPGRADING.md: %v", err)
	}
	return string(raw)
}

// readGolden reads a refusal golden and returns it with the trailing newline
// trimmed (the goldens are single-line files; the emitters produce the line
// without a newline).
func readGoldenDocTruth(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatalf("read golden %s: %v", rel, err)
	}
	return strings.TrimSuffix(string(raw), "\n")
}

// confBlockAfterMarker returns the contents of the first fenced ```ini block
// after the marker line, or fails. The marker is matched by prefix so the
// heading em-dash text can be reworded without touching this file.
func confBlockAfterMarker(t *testing.T, doc, marker string) string {
	t.Helper()
	i := strings.Index(doc, marker)
	if i < 0 {
		t.Fatalf("document has no marker %q", marker)
	}
	rest := doc[i:]
	const fence = "```ini\n"
	start := strings.Index(rest, fence)
	if start < 0 {
		t.Fatalf("no ```ini block after %q", marker)
	}
	rest = rest[start+len(fence):]
	end := strings.Index(rest, "\n```")
	if end < 0 {
		t.Fatalf("unterminated ```ini block after %q", marker)
	}
	return rest[:end]
}

func writeConfFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

// TestUsageConfSamplesLoadThroughRealLoader feeds both conf samples from the
// "The conf file" section of USAGE.md through the same loaders `up` uses, and
// asserts the values the surrounding prose describes. A doc typo, a key that
// no longer exists, or a re-added active LegacyV2 line reddens this test at
// load time, exactly as it reddens the operator.
func TestUsageConfSamplesLoadThroughRealLoader(t *testing.T) {
	section := usageDocSection(t, "### The conf file")
	dir := t.TempDir()

	clientBody := confBlockAfterMarker(t, section, "Client conf — dials a daemon")
	clientPath := writeConfFile(t, dir, "client.conf", clientBody)
	cc, err := conf.LoadClientConf(clientPath)
	if err != nil {
		t.Fatalf("the documented client conf sample does not load: %v", err)
	}
	if cc.Auth == nil || cc.Auth.ClientID != "alice" {
		t.Errorf("sample [Server] ClientID did not parse to \"alice\" as the prose says: %+v", cc.Auth)
	}
	if cc.Auth == nil || cc.Auth.IdentityFile != "/etc/burrow/alice.key" {
		t.Errorf("sample [Server] IdentityFile did not parse to /etc/burrow/alice.key: %+v", cc.Auth)
	}
	if cc.Auth == nil || cc.Auth.ServerKey != "/etc/burrow/server.key.pub" {
		t.Errorf("sample [Server] ServerKey did not parse to /etc/burrow/server.key.pub — the element-pin sample the prose names: %+v", cc.Auth)
	}
	if cc.Endpoint == nil || cc.Endpoint.Addr != "203.0.113.10:9000" {
		t.Errorf("sample [Server] Endpoint did not parse to 203.0.113.10:9000: %+v", cc.Endpoint)
	}

	daemonBody := confBlockAfterMarker(t, section, "Server (daemon) conf")
	daemonPath := writeConfFile(t, dir, "server.conf", daemonBody)
	sc, err := conf.LoadServerConf(daemonPath)
	if err != nil {
		t.Fatalf("the documented daemon conf sample does not load (an active retired key would refuse here): %v", err)
	}
	if sc.Endpoint == nil || sc.Endpoint.Addr != "0.0.0.0:9000" {
		t.Errorf("sample [Daemon] Listen did not parse to 0.0.0.0:9000: %+v", sc.Endpoint)
	}
	if sc.Auth == nil || sc.Auth.ClientKeyFile != "/etc/burrow/clients.json" {
		t.Errorf("sample [Daemon] ClientKeyFile did not parse to /etc/burrow/clients.json: %+v", sc.Auth)
	}
	if sc.Auth == nil || sc.Auth.ServerKeyFile != "/etc/burrow/server.key" {
		t.Errorf("sample [Daemon] ServerKeyFile did not parse to /etc/burrow/server.key: %+v", sc.Auth)
	}
	if sc.Daemon == nil || sc.Daemon.StatusSocket != "/run/burrow/burrow.sock" {
		t.Errorf("sample [Daemon] StatusSocket did not parse to /run/burrow/burrow.sock: %+v", sc.Daemon)
	}
}

// TestUpgradingQuotesGoldenRefusals binds every refusal line the post-quantum
// section of UPGRADING.md quotes to the golden its emitter is pinned to. The
// document must carry the emitter's bytes, not a paraphrase.
func TestUpgradingQuotesGoldenRefusals(t *testing.T) {
	up := upgradingDoc(t)
	cases := []struct {
		which  string
		golden string
	}{
		{"auth version refusal", filepath.Join("pkg", "auth", "testdata", "goldens", "protocol-v4-refusal.txt")},
		{"auth suite refusal", filepath.Join("pkg", "auth", "testdata", "goldens", "v4-suite-refusal.txt")},
		{"fips suite refusal", filepath.Join("pkg", "auth", "testdata", "goldens", "suite-0x02-not-in-fips-refusal.txt")},
		{"tunnel version refusal", filepath.Join("pkg", "tunnel", "testdata", "goldens", "tunnel-protocol-v4-refusal.txt")},
		{"retired LegacyV2 load refusal", filepath.Join("internal", "conf", "testdata", "goldens", "stale-legacyv2-key.txt")},
	}
	for _, tc := range cases {
		line := readGoldenDocTruth(t, tc.golden)
		// The quote must stand as its own backtick-delimited span: a
		// paraphrase that merely extends the golden ("...v4 or newer") still
		// contains the golden as a prefix, so a bare Contains check would
		// accept it. A delimited span cannot.
		if !strings.Contains(up, "`"+line+"`") {
			t.Errorf("UPGRADING.md does not quote %s verbatim as a delimited span; golden bytes are %q", tc.which, line)
		}
	}
	// The v1-ring sentence is quoted with the emitter's prefix and the same
	// placeholders; the golden holds the fragment after the prefix.
	frag := readGoldenDocTruth(t, filepath.Join("internal", "conf", "testdata", "goldens", "v1-ring-refusal.txt"))
	if !strings.Contains(up, "`auth: parse key ring: "+frag+"`") {
		t.Errorf("UPGRADING.md does not quote the v1-ring refusal verbatim as a delimited span: %q", frag)
	}
	// The unpinned-dial refusal quoted in the upgrade sequence must equal the
	// CLI golden.
	dial := readGoldenDocTruth(t, filepath.Join("cmd", "burrow", "testdata", "goldens", "unpinned-dial-refusal.txt"))
	if !strings.Contains(up, "`"+dial+"`") {
		t.Errorf("UPGRADING.md does not quote the unpinned-dial refusal verbatim as a delimited span: %q", dial)
	}
	// The retired-key note the "retired LegacyV2 key" section of USAGE.md
	// shows its operator must carry the same note text the loader emits.
	usage := usageDocSection(t, "### The retired LegacyV2 key")
	golden := readGoldenDocTruth(t, filepath.Join("internal", "conf", "testdata", "goldens", "stale-legacyv2-key.txt"))
	note := golden[strings.Index(golden, "unknown key LegacyV2"):]
	if !strings.Contains(usage, note) {
		t.Errorf("USAGE.md retired-LegacyV2 section does not carry the loader's note text verbatim: %q", note)
	}
}

// TestDocumentedArtifactShapesParseFeedsRealParsers builds the two artifact
// shapes the documents name — the v2 key-ring entry and the v2 pin-file line —
// from exactly those shapes and feeds them to the real parsers. It also pins
// the refusals the documents promise for broken shapes: a ring entry without
// its alg and a pin line whose bundle does not hash to its fingerprint.
func TestDocumentedArtifactShapesParseFeedsRealParsers(t *testing.T) {
	id := testutil.MakeIdentity(t, t.TempDir(), "alice")
	bundle := testutil.IdentityBundle(t, id)
	bundleHex := hex.EncodeToString(bundle)
	fp := auth.IdentityFingerprint(bundle)

	// The shape is the documented JSON line with the documented placeholder
	// filled by the real bundle.
	ringDoc := `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"` + bundleHex + `"}]}`
	ring, err := auth.ParseKeyRing([]byte(ringDoc))
	if err != nil {
		t.Fatalf("the documented v2 ring shape does not parse: %v", err)
	}
	if n := len(ring.IDs()); n != 1 {
		t.Errorf("documented ring parsed to %d clients, want 1", n)
	}

	// The documented missing-alg promise: an entry without "alg" is refused
	// naming the entry and the only admitted algorithm. The refusal fires when
	// the document carries v2 evidence elsewhere (a second entry with the
	// documented alg), which is the shape a real clients.json takes after one
	// entry loses its key.
	noAlg := `{"clients":[{"id":"alice","public_key":"` + bundleHex + `"},{"id":"bob","alg":"ml-dsa-87+ed25519","public_key":"` + bundleHex + `"}]}`
	if _, err := auth.ParseKeyRingV2([]byte(noAlg)); err == nil ||
		!strings.Contains(err.Error(), `missing required "alg"`) ||
		!strings.Contains(err.Error(), "ml-dsa-87+ed25519") {
		t.Errorf("ring entry without alg = %v, want a refusal naming the missing alg and the admitted algorithm", err)
	}

	// The documented pin-file line: <fingerprint> <bundle-hex>.
	pinLine := fp + " " + bundleHex + "\n"
	entries, err := auth.ParsePinFileBytes("server.pins", []byte(pinLine))
	if err != nil {
		t.Fatalf("the documented pin-file line does not parse: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("pin file parsed to %d entries, want 1", len(entries))
	}

	// The documented fingerprint binding: the bundle must hash to the
	// fingerprint on the line. Flip one hex digit of the bundle; the parse
	// must refuse.
	tampered := fp + " " + tamperHex(bundleHex) + "\n"
	if _, err := auth.ParsePinFileBytes("server.pins", []byte(tampered)); err == nil {
		t.Error("pin line with a bundle that does not hash to its fingerprint parsed clean; the documented fingerprint binding is not enforced at parse")
	}
}

// tamperHex flips the low bit of the last hex pair.
func tamperHex(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	b[len(b)-1] ^= 0x01
	return hex.EncodeToString(b)
}
