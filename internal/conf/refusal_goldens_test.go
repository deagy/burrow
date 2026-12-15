package conf

// refusal_goldens_test.go is text preparation for the refusal texts the
// post-quantum handshake activation emits. It
// pins them as goldens under testdata/goldens/, proves the hint machinery
// (closestKey/retiredKeyNote) against the key table the live loader uses,
// and pins that [Tunnel] Experimental still unlocks only otp/plain.
//
// This file changes no behavior and registers no configuration key. For the texts conf
// does not emit today, the golden pins the literal the
// spec committed the emitting code to, and the emitting code shipped with the
// activation; the tests say so plainly rather than inventing the behavior.
// Where conf emits the text today, the test pins it through the real code path.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/auth"
)

// readGolden reads a golden file under testdata/goldens/ and returns its exact
// content with trailing whitespace trimmed.
func readGolden(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("testdata", "goldens", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v", path, err)
	}
	return strings.TrimRight(string(data), " \t\r\n")
}

// TestGoldenStaleLegacyV2KeyRefusal pins the stale-LegacyV2 key refusal at load.
// The key is retired: it is absent from daemonKeys and registered in
// retiredKeys (the sanctioned hint-table region), so a conf writing it is
// refused by checkKeys through the retiredKeyNote hint.
// TestConfDaemonLegacyV2Refused pins the refusal acceptance;
// TestLegacyV2KeyRefusalGoldenBoundToEmitter binds the golden to the text the
// loader actually produces.
func TestGoldenStaleLegacyV2KeyRefusal(t *testing.T) {
	want := "conf: <path>:<line>: unknown key LegacyV2 in [Daemon] (retired: the LegacyV2 handshake window was removed when the post-quantum v4 handshake became the only one; delete the key)"
	got := readGolden(t, "stale-legacyv2-key.txt")
	if got != want {
		t.Errorf("golden stale-legacyv2-key.txt =\n  %q\nwant\n  %q", got, want)
	}
	// Refused at load naming the key, riding the retiredKeyNote hint.
	for _, frag := range []string{"unknown key LegacyV2 in [Daemon]", "(retired:", "; delete the key)"} {
		if !strings.Contains(got, frag) {
			t.Errorf("golden missing committed fragment %q", frag)
		}
	}
	// The note is registered: retiredKeyNote hints for legacyv2 with the
	// golden's note wording.
	note := "retired: the LegacyV2 handshake window was removed when the post-quantum v4 handshake became the only one; delete the key"
	if got := retiredKeyNote("Daemon", "legacyv2"); got != note {
		t.Errorf("retiredKeyNote(Daemon, legacyv2) = %q, want the registered note", got)
	}
}

// TestRetiredKeyNoteMachineryRealPath proves the hint machinery works today
// through the real code path, and against a local copy of the server key table
// that carries the pin keys the loader registers, so the hints are proven
// against the tables refusals read as the table grows.
func TestRetiredKeyNoteMachineryRealPath(t *testing.T) {
	// Today's real path: a retired [Daemon] key is refused with its full note.
	// checkKeys (conf.go:372-386) emits "conf: %s:%d: unknown key %s in [%s] (note)"
	// where the note is retiredKeys["daemon/handshake"] (conf.go:392-394).
	note := "retired: the handshake flag and this key were removed when the authenticated v2 handshake became the only one; delete the key"
	body := "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\nHandshake = v1\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n"
	p := writeConf(t, "retired-handshake.conf", body)
	if _, err := LoadServerConf(p); err == nil {
		t.Fatal("LoadServerConf with retired Handshake key = nil, want refusal")
	} else if want := fmt.Sprintf("conf: %s:5: unknown key Handshake in [Daemon] (%s)", p, note); err.Error() != want {
		t.Errorf("error =\n  %q\nwant\n  %q", err.Error(), want)
	}

	// retiredKeyNote lookups: the registered note today, "" for a live key and
	// for a key the loader has not retired.
	if got := retiredKeyNote("Daemon", "handshake"); got != note {
		t.Errorf("retiredKeyNote(Daemon, handshake) = %q, want the registered note", got)
	}
	if got := retiredKeyNote("Server", "endpoint"); got != "" {
		t.Errorf("retiredKeyNote(Server, endpoint) = %q, want \"\" (live keys carry no note)", got)
	}

	// The real daemon table after the key's retirement: a stale LegacyV2 key
	// is refused, named, and carries the retired note — not a did-you-mean
	// suggestion, because no live key is within the typo bound.
	sec := &IniSection{Name: "Daemon", Line: 1, Keys: []iniKey{{Key: "LegacyV2", Value: "true", Line: 5}}}
	err := checkKeys("real.conf", sec, daemonKeys, "Daemon")
	if err == nil || !strings.Contains(err.Error(), "unknown key LegacyV2 in [Daemon]") {
		t.Fatalf("checkKeys with the real daemon table = %v, want unknown key LegacyV2 in [Daemon]", err)
	}
	if !strings.Contains(err.Error(), retiredKeyNote("Daemon", "legacyv2")) {
		t.Errorf("refusal does not carry the registered retired note: %v", err)
	}
	if strings.Contains(err.Error(), "did you mean") {
		t.Errorf("refusal carries a did-you-mean suggestion beside the retired note: %v", err)
	}
	if cand := closestKey("legacyv2", daemonKeys); cand != "" {
		t.Errorf("closestKey(legacyv2, daemon table) = %q, want \"\" (no key within the typo bound)", cand)
	}
	if cand := closestKey("legacyv3", daemonKeys); cand != "" {
		t.Errorf("closestKey(legacyv3, daemon table) = %q, want \"\" (no key within the typo bound)", cand)
	}

	// The server table with InsecureUnpinned and the pin-file keys (the
	// local copy keeps the typo-bound probes below stable as the table grows).
	futureServer := map[string]bool{}
	for k := range serverKeys {
		futureServer[k] = true
	}
	futureServer["insecureunpinned"] = true
	futureServer["pin"] = true
	futureServer["trustedfingerprints"] = true

	// The server table registers InsecureUnpinned, so an exact spelling is a
	// live key (closestKey returns the key itself at distance 0); the future
	// table gives a deterministic hint for a typo of it, and for a distance-2
	// typo of a live key. Short keys (len <= 4) use bound 1: one edit lands,
	// two do not.
	if cand := closestKey("insecureunpinned", serverKeys); cand != "insecureunpinned" {
		t.Errorf("closestKey(insecureunpinned, server table) = %q, want \"insecureunpinned\" (registered live key)", cand)
	}
	if cand := closestKey("insecureunpinnud", futureServer); cand != "insecureunpinned" {
		t.Errorf("closestKey(insecureunpinnud, future server table) = %q, want \"insecureunpinned\"", cand)
	}
	if cand := closestKey("serverkeyyy", serverKeys); cand != "serverkey" {
		t.Errorf("closestKey(serverkeyyy, server table) = %q, want \"serverkey\" (distance-2 typo within bound)", cand)
	}
	if cand := closestKey("hos", serverKeys); cand != "host" {
		t.Errorf("closestKey(hos, server table) = %q, want \"host\"", cand)
	}
	if cand := closestKey("hots", serverKeys); cand != "" {
		t.Errorf("closestKey(hots, server table) = %q, want \"\" (distance 2 exceeds the short-key bound of 1)", cand)
	}
}

// TestGoldenInsecureUnpinnedRefusal pins the [Server] pin-source refusal
// line, which names all three pin sources (ServerKey, Pin,
// TrustedFingerprints) and the [Server] InsecureUnpinned opt-in — the
// refusal must not name only one source when three are valid. The real-path
// assertion below binds the golden byte-for-byte to what LoadClientConf
// actually emits: the golden's "<path>" placeholder is exactly the operator's
// typed path the emitter substitutes, so golden == emitter output modulo the
// path. The refusal does not ride [Tunnel] Experimental.
func TestGoldenInsecureUnpinnedRefusal(t *testing.T) {
	want := "conf: <path>: [Server] requires one pin source: ServerKey, Pin, or TrustedFingerprints; set [Server] InsecureUnpinned = true to admit a dial without a pin"
	got := readGolden(t, "insecure-unpinned-refusal.txt")
	if got != want {
		t.Errorf("golden insecure-unpinned-refusal.txt =\n  %q\nwant\n  %q", got, want)
	}
	// All three pin sources must be named: the loader admits any one of
	// them, so a refusal naming only ServerKey understates the valid set.
	for _, src := range []string{"ServerKey", "Pin", "TrustedFingerprints"} {
		if !strings.Contains(got, src) {
			t.Errorf("golden missing pin source %q; the refusal must name all three", src)
		}
	}
	// The opt-in key is [Server] InsecureUnpinned (a client conf key).
	if !strings.Contains(got, "[Server] InsecureUnpinned") {
		t.Errorf("golden missing the opt-in key naming [Server] InsecureUnpinned")
	}
	// The refusal does not ride [Tunnel] Experimental.
	if strings.Contains(got, "Experimental") {
		t.Errorf("golden mentions Experimental; the refusal must not ride the unlock")
	}
	// Contract §8 file-error rule: names the operator's typed path.
	if !strings.Contains(got, "<path>") {
		t.Errorf("golden missing the operator's typed path placeholder")
	}

	// The real code path: a client conf with no pin source and no opt-in is
	// refused with the golden line, byte-for-byte (operator path substituted
	// for the golden's <path> placeholder).
	body := "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\n"
	p := writeConf(t, "no-serverkey.conf", body)
	if _, err := LoadClientConf(p); err == nil {
		t.Fatal("LoadClientConf without ServerKey = nil, want refusal")
	} else if wantErr := strings.ReplaceAll(want, "<path>", p); err.Error() != wantErr {
		t.Errorf("error =\n  %q\nwant\n  %q", err.Error(), wantErr)
	}
}

// admitsOnlyRe extracts the algorithm suite a ring-parser refusal names as the
// only one the build admits; wantBytesRe extracts the expected bundle size a
// parser refusal names. Both figures appear only in text the parser produces.
var (
	admitsOnlyRe = regexp.MustCompile(`admits only "([^"]+)"`)
	wantBytesRe  = regexp.MustCompile(`want (\d+)`)
)

// groupThousands renders n with thousands separators, matching the figure
// style the goldens commit to (2624 -> "2,624").
func groupThousands(n int) string {
	digits := strconv.Itoa(n)
	if len(digits) <= 3 {
		return digits
	}
	first := len(digits) % 3
	if first == 0 {
		first = 3
	}
	out := make([]byte, 0, len(digits)+len(digits)/3)
	out = append(out, digits[:first]...)
	for i := first; i < len(digits); i += 3 {
		out = append(out, ',')
		out = append(out, digits[i:i+3]...)
	}
	return string(out)
}

// TestGoldenV1RingRefusal pins the v1-ring load refusal. No production code
// prints this text today: the v1 ring is the schema the current build loads,
// and the refusal is committed wording the product requirements document's
// compatibility matrix commits a later build to emit at load time.
//
// The golden is bound to production rather than to a literal in this test: its
// two figures — the expected algorithm suite and the expected bundle size — are
// the same figures the ring parser enforces today, printed in its own refusal
// lines. The test drives the parser, extracts both figures from the real
// refusals, reconstructs the golden from them, and compares byte for byte. A
// change to either figure in the parser reddens this test.
func TestGoldenV1RingRefusal(t *testing.T) {
	// Committed wording, product requirements document compatibility matrix.
	want := "client \"<id>\": v1 ring — expected alg \"ml-dsa-87+ed25519\", expected 2,624-byte bundle, got <size>-byte key"
	got := readGolden(t, "v1-ring-refusal.txt")
	if got != want {
		t.Errorf("golden v1-ring-refusal.txt =\n  %q\nwant\n  %q", got, want)
	}

	// Drive the real parser: an entry whose algorithm is not the admitted suite
	// is refused with a line naming the suite the build admits.
	_, err := auth.ParseKeyRingV2([]byte(`{"clients":[{"id":"link","alg":"wrong-suite","public_key":"aabb"}]}`))
	if err == nil {
		t.Fatal("ParseKeyRingV2 with an unadmitted algorithm = nil, want refusal")
	}
	m := admitsOnlyRe.FindStringSubmatch(err.Error())
	if m == nil {
		t.Fatalf("parser refusal %q does not name the admitted algorithm suite", err)
	}
	suite := m[1]

	// With the admitted suite, a bundle of the wrong width is refused with a
	// line naming the expected bundle size.
	doc := fmt.Sprintf(`{"clients":[{"id":"link","alg":%q,"public_key":"aabb"}]}`, suite)
	if _, err := auth.ParseKeyRingV2([]byte(doc)); err == nil {
		t.Fatal("ParseKeyRingV2 with an undersized bundle = nil, want refusal")
	} else {
		m = wantBytesRe.FindStringSubmatch(err.Error())
		if m == nil {
			t.Fatalf("parser refusal %q does not name the expected bundle size", err)
		}
	}
	bundle, convErr := strconv.Atoi(m[1])
	if convErr != nil {
		t.Fatalf("parse expected bundle size %q: %v", m[1], convErr)
	}

	// The golden's figures must be the figures production enforces.
	bound := fmt.Sprintf("client \"<id>\": v1 ring — expected alg %q, expected %s-byte bundle, got <size>-byte key", suite, groupThousands(bundle))
	if got != bound {
		t.Errorf("golden v1-ring-refusal.txt =\n  %q\nwant the figures production enforces\n  %q", got, bound)
	}
}

// TestGoldenOversizeRingRefusal pins the oversize-ring refusal. The golden
// pins the committed wording; the cap figure it names is bound to the enforced
// cap constant — the conf-side cap and the bounded reader's cap must be the
// same number, and the golden's figure must match that number by reference,
// not by a literal of its own. The prefix is pinned as burrow's, a genuine
// ownership pin. TestOversizeRefusalGoldenBoundToEmitter drives one real
// oversize read through the bounded reader and links the golden to the text
// the reader actually produces.
func TestGoldenOversizeRingRefusal(t *testing.T) {
	want := "burrow: key ring <path>: <size> bytes, cap 1048576 bytes"
	got := readGolden(t, "oversize-ring-refusal.txt")
	if got != want {
		t.Errorf("golden oversize-ring-refusal.txt =\n  %q\nwant\n  %q", got, want)
	}
	// The refusal names the byte count and the cap.
	if !strings.Contains(got, "<size> bytes") {
		t.Errorf("golden missing the byte-count placeholder")
	}
	if !strings.Contains(got, "cap ") {
		t.Errorf("golden missing the cap")
	}
	// The cap is the enforced constant in both packages that own a cap, not a
	// literal pinned against a literal: halving either cap constant reddens
	// this cross-reference.
	if maxAnchorBytes != auth.MaxKeyRingBytes {
		t.Errorf("maxAnchorBytes = %d, want %d (the bounded reader's cap constant)", maxAnchorBytes, auth.MaxKeyRingBytes)
	}
	if !strings.Contains(got, fmt.Sprintf("cap %d bytes", maxAnchorBytes)) {
		t.Errorf("golden cap figure does not match the enforced cap constant (%d)", maxAnchorBytes)
	}
	// The refusal is burrow's to emit, so the prefix is burrow's.
	if !strings.HasPrefix(got, "burrow:") {
		t.Errorf("golden prefix = %q, want \"burrow:\" (the refusal is burrow's, not conf's)", got)
	}
	// One real oversize read through the bounded reader: the refusal text it
	// produces, with the read's path and byte count substituted into the
	// golden's placeholders, must equal the golden byte for byte.
	oversize, produced := oversizeRefusal(t)
	if substituted := substituteGoldenPlaceholders(produced, oversize); got != substituted {
		t.Errorf("produced refusal after substitution =\n  %q\nwant golden\n  %q", substituted, got)
	}
}

// TestConfExperimentalUnlockScope pins that [Tunnel] Experimental still unlocks
// only otp and plain (contract §8:355-356), so a later change
// cannot silently widen it. The gates that
// consume Experimental live in cmd/burrow/main.go:647-648 (flag path) and
// internal/iface/engine.go:474-482 (conf path), pinned by tests in those
// packages (cmd/burrow/main_test.go TestPolicyDowngradeRequiresExperimental;
// internal/iface/engine_test.go). This test pins the conf-side half: the
// [Tunnel] key table, the admitted-policy universe, and the unlock-scope
// derivation, so widening any of them reddens this pin.
func TestConfExperimentalUnlockScope(t *testing.T) {
	// [Tunnel] key table is exactly {writetimeout, reconnect, experimental}
	// plus the ruled QKD session-key surface (owner's ruling of 2026-12-09)
	// plus the ruled data-plane posture key (owner's ruling of 2026-12-13)
	// plus the ruled ESP outer-MTU override key (owner's ruling of
	// 2026-12-15): Experimental is still the only unlock key, and no other
	// unlock key can ride in without reddening this pin. The QKD keys are a
	// credential and knob surface, DataPlane is a posture selector, and
	// esp_outer_mtu is a budget override, none of them unlocks.
	wantTunnel := map[string]bool{
		"writetimeout": true, "reconnect": true, "experimental": true,
		"qkdsource": true, "qkdfile": true, "qkdapi": true, "qkdchannel": true,
		"qkdfailmode": true, "qkdpollinterval": true, "qkdfetchdeadline": true,
		"dataplane":     true,
		"esp_outer_mtu": true,
	}
	if len(tunnelKeys) != len(wantTunnel) {
		t.Errorf("tunnelKeys has %d keys, want %d: %v", len(tunnelKeys), len(wantTunnel), tunnelKeys)
	}
	for k := range wantTunnel {
		if !tunnelKeys[k] {
			t.Errorf("tunnelKeys missing %q", k)
		}
	}
	for k := range tunnelKeys {
		if !wantTunnel[k] {
			t.Errorf("tunnelKeys has unexpected key %q", k)
		}
	}

	// The admitted-policy universe is exactly {plain, otp, aesgcm}
	// (ValidPolicyName, conf.go:199-205). Experimental cannot widen it: a value
	// outside the universe is refused even with Experimental = true.
	for _, p := range []string{"plain", "otp", "aesgcm"} {
		if !ValidPolicyName(p) {
			t.Errorf("ValidPolicyName(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"aesgmc", "AESGCM", "chacha20", "otp2", "PLAIN", ""} {
		if ValidPolicyName(p) {
			t.Errorf("ValidPolicyName(%q) = true, want false", p)
		}
	}

	// Unlock scope: among candidate policy names, the conf-admitted ones minus
	// the authenticated default (aesgcm, cmd/burrow/main.go:645) are exactly
	// {otp, plain} — the set Experimental unlocks. The candidate list carries
	// widening values (chacha20, aesgmc), so a fourth admitted policy reddens
	// this derivation (Experimental must not widen the unlock).
	candidates := []string{"plain", "otp", "aesgcm", "chacha20", "aesgmc"}
	weak := map[string]bool{}
	for _, p := range candidates {
		if ValidPolicyName(p) && p != "aesgcm" {
			weak[p] = true
		}
	}
	if len(weak) != 2 || !weak["otp"] || !weak["plain"] {
		t.Errorf("weak-policy set = %v, want exactly {otp plain}", weak)
	}

	// Real path: Experimental = true loads and carries the opt-in; Policy = otp
	// (a weak policy) loads at the conf layer (the gate is downstream); a Policy
	// outside the universe is refused even with Experimental = true.
	const serverBlock = "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = s\n"
	p := writeConf(t, "exp-otp.conf", serverBlock+"Policy = otp\n[Interface]\nTun = t\n[Tunnel]\nExperimental = true\n")
	cc, err := LoadClientConf(p)
	if err != nil {
		t.Fatalf("client conf Experimental=true Policy=otp = %v, want load", err)
	}
	if !cc.Shared.Experimental {
		t.Error("Shared.Experimental = false, want true")
	}
	p2 := writeConf(t, "exp-badpolicy.conf", serverBlock+"Policy = chacha20\n[Interface]\nTun = t\n[Tunnel]\nExperimental = true\n")
	if _, err := LoadClientConf(p2); err == nil || !strings.Contains(err.Error(), `Policy "chacha20" is not one of plain|otp|aesgcm`) {
		t.Errorf("client conf Experimental=true Policy=chacha20 = %v, want refusal naming the universe", err)
	}
}
