package conf

// refusal_goldens_test.go is track AGP7 of the preparation phase: text
// preparation for the refusal texts AG-activate will emit (PQR-24/34). It
// pins them as goldens under testdata/goldens/, proves the hint machinery
// (closestKey/retiredKeyNote) against the key table AGA2/AGA6 will produce,
// and pins that [Tunnel] Experimental still unlocks only otp/plain.
//
// This track changes no behavior and registers no configuration key (that rides
// AGA6). For the texts conf does not emit today, the golden pins the literal the
// spec commits AG-activate to emit, and the emitting code arrives in AG-activate
// (AGA2/AGA5/AGA6); the tests say so plainly rather than inventing the behavior.
// Where conf emits the text today, the test pins it through the real code path.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

// TestGoldenStaleLegacyV2KeyRefusal pins the stale-LegacyV2 key refusal at load
// (AGA2). conf does NOT emit this text today:
// legacyv2 is a valid [Daemon] key today (daemonKeys, conf.go:734-739; parsed at
// conf.go:1283-1292), so a conf writing it loads fine — TestConfDaemonLegacyV2
// pins today's acceptance. AGA2 deletes the key from the table and registers the
// retired-key note in retiredKeys, the sanctioned hint-table region conf.go:367-
// 382 that AGA2's grep gate excludes; at that point
// checkKeys (conf.go:372-386) emits this text through the existing machinery.
// The note wording is owed by AGA2: no spec commits it, so the golden composes
// one in the style of the existing daemon/handshake note (conf.go:392-394).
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
	// The note is not registered yet: retiredKeyNote declines to hint for
	// legacyv2 until AGA2 adds the daemon/legacyv2 entry.
	if note := retiredKeyNote("Daemon", "legacyv2"); note != "" {
		t.Errorf("retiredKeyNote(Daemon, legacyv2) = %q, want \"\" until AGA2 registers the note", note)
	}
}

// TestRetiredKeyNoteMachineryRealPath proves the hint machinery works today
// through the real code path, and against the key table AGA2/AGA6 will produce
// as track AGP7 requires, so the hints are proven before the table changes.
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
	// for a key AGA2 has not retired yet.
	if got := retiredKeyNote("Daemon", "handshake"); got != note {
		t.Errorf("retiredKeyNote(Daemon, handshake) = %q, want the registered note", got)
	}
	if got := retiredKeyNote("Server", "endpoint"); got != "" {
		t.Errorf("retiredKeyNote(Server, endpoint) = %q, want \"\" (live keys carry no note)", got)
	}

	// AGA2's future daemon table: daemonKeys minus legacyv2. A stale LegacyV2
	// key is refused and named, with no did-you-mean candidate — the retired
	// note, not a suggestion, is the only hint AGA2 can attach.
	futureDaemon := map[string]bool{}
	for k := range daemonKeys {
		if k != "legacyv2" {
			futureDaemon[k] = true
		}
	}
	sec := &IniSection{Name: "Daemon", Line: 1, Keys: []iniKey{{Key: "LegacyV2", Value: "true", Line: 5}}}
	err := checkKeys("future.conf", sec, futureDaemon, "Daemon")
	if err == nil || !strings.Contains(err.Error(), "unknown key LegacyV2 in [Daemon]") {
		t.Fatalf("checkKeys with AGA2 future daemon table = %v, want unknown key LegacyV2 in [Daemon]", err)
	}
	if strings.Contains(err.Error(), "retired:") || strings.Contains(err.Error(), "did you mean") {
		t.Errorf("refusal carries a hint before AGA2 registers daemon/legacyv2: %v", err)
	}
	if cand := closestKey("legacyv2", futureDaemon); cand != "" {
		t.Errorf("closestKey(legacyv2, AGA2 future daemon table) = %q, want \"\" (no key within the typo bound)", cand)
	}
	if cand := closestKey("legacyv3", futureDaemon); cand != "" {
		t.Errorf("closestKey(legacyv3, AGA2 future daemon table) = %q, want \"\" (no key within the typo bound)", cand)
	}

	// AGA6's future server table: serverKeys plus InsecureUnpinned and the
	// pin-file keys (AGA6).
	futureServer := map[string]bool{}
	for k := range serverKeys {
		futureServer[k] = true
	}
	futureServer["insecureunpinned"] = true
	futureServer["pin"] = true
	futureServer["trustedfingerprints"] = true

	// Today's table gives no hint for InsecureUnpinned (the key is not
	// registered yet); the future table gives a deterministic hint for a typo of
	// it, and for a distance-2 typo of a live key. Short keys (len <= 4) use
	// bound 1: one edit lands, two do not.
	if cand := closestKey("insecureunpinned", serverKeys); cand != "" {
		t.Errorf("closestKey(insecureunpinned, today server table) = %q, want \"\" (key not registered today)", cand)
	}
	if cand := closestKey("insecureunpinnud", futureServer); cand != "insecureunpinned" {
		t.Errorf("closestKey(insecureunpinnud, AGA6 future server table) = %q, want \"insecureunpinned\"", cand)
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

// TestGoldenInsecureUnpinnedRefusal pins the [Server] InsecureUnpinned refusal
// line (D-PQ6 settled naming; AGA6). conf does NOT
// emit this line today: insecureunpinned is not a server key yet (serverKeys,
// conf.go:729-733), so a conf writing it gets the generic unknown-key refusal
// with no hint. The related text conf DOES emit today is the ServerKey-required
// refusal (requiredError, conf.go:830-831; enforced at conf.go:1131-1135), which
// AGA6 extends with the opt-in mention. The golden's wording is owed by AGA6: no
// spec commits it, so the golden composes one naming the opt-in key per D-PQ6
// and contract §8:352-356, and asserting it does not ride [Tunnel] Experimental
// (PQR-24).
func TestGoldenInsecureUnpinnedRefusal(t *testing.T) {
	want := "conf: <path>: [Server].ServerKey is required; set [Server] InsecureUnpinned = true to admit a dial without a pin"
	got := readGolden(t, "insecure-unpinned-refusal.txt")
	if got != want {
		t.Errorf("golden insecure-unpinned-refusal.txt =\n  %q\nwant\n  %q", got, want)
	}
	// D-PQ6: the opt-in key is [Server] InsecureUnpinned (a client conf key).
	if !strings.Contains(got, "[Server] InsecureUnpinned") {
		t.Errorf("golden missing D-PQ6 opt-in key naming [Server] InsecureUnpinned")
	}
	// PQR-24: the refusal does not ride [Tunnel] Experimental.
	if strings.Contains(got, "Experimental") {
		t.Errorf("golden mentions Experimental; PQR-24 forbids the refusal riding the unlock")
	}
	// Contract §8 file-error rule: names the operator's typed path.
	if !strings.Contains(got, "<path>") {
		t.Errorf("golden missing the operator's typed path placeholder")
	}

	// Today's related text through the real code path: a client conf without
	// ServerKey is refused by requiredError. AGA6 extends this anchor.
	body := "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\n"
	p := writeConf(t, "no-serverkey.conf", body)
	if _, err := LoadClientConf(p); err == nil {
		t.Fatal("LoadClientConf without ServerKey = nil, want refusal")
	} else if wantErr := fmt.Sprintf("conf: %s: [Server].ServerKey is required", p); err.Error() != wantErr {
		t.Errorf("error =\n  %q\nwant\n  %q", err.Error(), wantErr)
	}
}

// TestGoldenV1RingRefusal pins the v1-ring load refusal (D-PQ10; AGA5). conf
// does NOT emit this text today, and neither does
// pkg/auth: the v1 ring is today's accepted schema (LoadKeyRing/ParseKeyRing,
// pkg/auth/keyring.go:97-171, load it; the PRD §4.4 matrix's pre-AG column says
// "loads"). The emitting code arrives in AGA5 (the ring-load path in pkg/auth).
// The golden pins the literal the PRD §4.4 matrix commits AG-activate to emit
// (prd-pq-authentication-v4-2026-12-09.md:258), naming the client, the expected
// algorithm, and the expected size.
func TestGoldenV1RingRefusal(t *testing.T) {
	// Committed literal, PRD §4.4 matrix, AG-activate column (prd:258).
	want := "client \"<id>\": v1 ring — expected alg \"ml-dsa-87+ed25519\", expected 2,624-byte bundle, got <size>-byte key"
	got := readGolden(t, "v1-ring-refusal.txt")
	if got != want {
		t.Errorf("golden v1-ring-refusal.txt =\n  %q\nwant\n  %q", got, want)
	}
	// D-PQ10: names the client, the expected algorithm, and the
	// expected size.
	for _, frag := range []string{
		"client \"<id>\"",
		"expected alg \"ml-dsa-87+ed25519\"",
		"expected 2,624-byte bundle",
		"got <size>-byte key",
	} {
		if !strings.Contains(got, frag) {
			t.Errorf("golden missing committed fragment %q", frag)
		}
	}
}

// TestGoldenOversizeRingRefusal pins the oversize-ring refusal (AGP6's
// bounded-read ruling; AGA5). conf does NOT emit this
// text today: the ring is read unbounded (pkg/auth/keyring.go:98 os.ReadFile;
// internal/runner/status_server.go:262), so no size refusal exists. maxAnchorBytes
// (audit.go:20) is enforced today only on the anchor path (audit.go:319-341). The
// bounded read arrives in AGP6 (a named function both processes and the preflight
// call, emitting burrow's refusal before the parser sees the bytes), and the
// load refusal in AGA5. The golden's wording is owed by AGP6/AGA5: no spec
// commits it, so the golden composes one naming the byte count and the cap, with
// the cap figure equal to the enforced constant maxAnchorBytes (1 << 20 = 1048576).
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
	// The cap is the enforced constant, not a literal in the text.
	if maxAnchorBytes != 1048576 {
		t.Errorf("maxAnchorBytes = %d, want 1048576 (1 << 20)", maxAnchorBytes)
	}
	if !strings.Contains(got, fmt.Sprintf("cap %d bytes", maxAnchorBytes)) {
		t.Errorf("golden cap figure does not match maxAnchorBytes (%d)", maxAnchorBytes)
	}
	// The refusal is burrow's to emit, so the prefix is burrow's.
	if !strings.HasPrefix(got, "burrow:") {
		t.Errorf("golden prefix = %q, want \"burrow:\" (the refusal is burrow's, not conf's)", got)
	}
}

// TestConfExperimentalUnlockScope pins that [Tunnel] Experimental still unlocks
// only otp and plain (PQR-24; contract §8:355-356; AGA6), so a later phase
// cannot silently widen it. The gates that
// consume Experimental live in cmd/burrow/main.go:647-648 (flag path) and
// internal/iface/engine.go:474-482 (conf path), pinned by tests in those
// packages (cmd/burrow/main_test.go TestPolicyDowngradeRequiresExperimental;
// internal/iface/engine_test.go). This test pins the conf-side half: the
// [Tunnel] key table, the admitted-policy universe, and the unlock-scope
// derivation, so widening any of them reddens this pin.
func TestConfExperimentalUnlockScope(t *testing.T) {
	// [Tunnel] key table is exactly {writetimeout, reconnect, experimental}
	// (conf.go:745-749): Experimental is the only opt-in, and no other unlock
	// key can ride in without reddening this pin.
	wantTunnel := map[string]bool{"writetimeout": true, "reconnect": true, "experimental": true}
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
	// this derivation (PQR-24: Experimental must not widen the unlock).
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
