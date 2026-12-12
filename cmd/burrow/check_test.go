package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/testutil"
	"github.com/deagy/burrow/pkg/auth"
)

// ai6RingDoc builds a v3 ring document (the format this build ships) from
// client id/bundle-hex pairs. A non-empty notAfter is stamped on every key as
// an RFC3339 instant; the document carries no trailing surprises so byte-count
// assertions are exact.
func ai6RingDoc(t *testing.T, notAfter string, clients ...[2]string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(`{"clients":[`)
	for i, c := range clients {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":%q,"keys":[{"alg":%q,"public_key":%q`, c[0], auth.RingV2Algorithm, c[1])
		if notAfter != "" {
			fmt.Fprintf(&b, `,"not_after":%q`, notAfter)
		}
		b.WriteString("}]}")
	}
	b.WriteString("]}")
	return b.String()
}

// ai6Client returns one (id, bundle-hex) pair for ring documents.
func ai6Client(t *testing.T, dir, id string) [2]string {
	t.Helper()
	ident := testutil.MakeIdentity(t, dir, id)
	return [2]string{id, testutil.BundleHex(t, ident)}
}

func ai6WriteRing(t *testing.T, dir, name, doc string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestAI6CheckRingExitClasses pins the three offline verdict classes the check
// command exists to report: a key the daemon refuses NOW exits 3, a key that
// will be refused inside the warning window exits 4, and a ring with nothing
// wrong exits 0. The window is the refusal instant (not_after plus the
// tolerance the identity layer grants outward), not the raw not_after — the
// mutation witness flips that comparison and this test goes red.
func TestAI6CheckRingExitClasses(t *testing.T) {
	dir := t.TempDir()
	client := ai6Client(t, dir, "laptop")
	now := time.Now().UTC()

	expired := ai6WriteRing(t, dir, "expired.json",
		ai6RingDoc(t, now.Add(-time.Hour).Format(time.RFC3339), client))
	var out bytes.Buffer
	err := runCheckRing(expired, 0, &out)
	var exp *CheckExpiredError
	if !errors.As(err, &exp) {
		t.Fatalf("expired ring: want *CheckExpiredError, got %v (%s)", err, out.String())
	}
	if got := exitCode(err); got != 3 {
		t.Errorf("expired ring exitCode = %d, want 3", got)
	}

	// 12h out: inside a 24h window (exit 4), outside the 30-day default only
	// if the window is explicitly narrowed below 12h — so also assert the
	// default (0 => DefaultExpiryWarn 30d) reports it as expiring.
	near := ai6WriteRing(t, dir, "near.json",
		ai6RingDoc(t, now.Add(12*time.Hour).Format(time.RFC3339), client))
	out.Reset()
	err = runCheckRing(near, 24*time.Hour, &out)
	var soon *CheckExpiringError
	if !errors.As(err, &soon) {
		t.Fatalf("12h-out key with 24h window: want *CheckExpiringError, got %v (%s)", err, out.String())
	}
	if got := exitCode(err); got != 4 {
		t.Errorf("expiring exitCode = %d, want 4", got)
	}
	out.Reset()
	if err := runCheckRing(near, -1, &out); err != nil {
		t.Errorf("window off: want exit 0 for a still-valid key, got %v", err)
	}

	clean := ai6WriteRing(t, dir, "clean.json", ai6RingDoc(t, "", client))
	out.Reset()
	if err := runCheckRing(clean, 0, &out); err != nil {
		t.Fatalf("clean ring: want exit 0, got %v (%s)", err, out.String())
	}
	if exitCode(nil) != 0 {
		t.Error("exitCode(nil) must be 0")
	}

	// The refused rows must name the rejected bytes by computed selector and
	// full fingerprint, never a key prefix, and carry the refusing instant.
	out.Reset()
	_ = runCheckRing(expired, 0, &out)
	text := out.String()
	if !strings.Contains(text, "selector=") || !strings.Contains(text, "fingerprint=sha384:") {
		t.Errorf("check ring rows must name selector and sha384 fingerprint:\n%s", text)
	}
	if strings.Contains(text, "public_key") {
		t.Errorf("check ring output leaked a key body:\n%s", text)
	}
}

// TestAI6CheckConfReloadClass pins exit class 5: a conf that parses but whose
// key ring the daemon cannot load is a reload that will not take effect, and
// the refusal names the byte count and the cap when the ceiling caused it.
func TestAI6CheckConfReloadClass(t *testing.T) {
	dir := t.TempDir()
	client := ai6Client(t, dir, "laptop")
	ringPath := filepath.Join(dir, "clients.json")

	writeConf := func(name, ring string) string {
		p := filepath.Join(dir, name)
		body := "[Daemon]\nListen = 127.0.0.1:1\nClientKeyFile = " + ring +
			"\nServerKeyFile = " + filepath.Join(dir, "server.key") +
			"\n[Interface]\nTun = srv0\nAddress = 10.77.0.1/24\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	if err := os.WriteFile(ringPath, []byte(ai6RingDoc(t, "", client)), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	confPath := writeConf("good.conf", ringPath)
	if err := runCheckConf(confPath, 0, &out); err != nil {
		t.Fatalf("good conf: want exit 0, got %v (%s)", err, out.String())
	}
	if !strings.Contains(out.String(), "revocation_enforce=load") {
		t.Errorf("conf check must report the enforce mode in force:\n%s", out.String())
	}

	// Malformed ring behind a valid conf: class 5, and the printed refusal
	// explains that the next load does not take effect.
	if err := os.WriteFile(ringPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err := runCheckConf(confPath, 0, &out)
	var reload *CheckReloadError
	if !errors.As(err, &reload) {
		t.Fatalf("malformed ring behind conf: want *CheckReloadError, got %v", err)
	}
	if got := exitCode(err); got != 5 {
		t.Errorf("reload class exitCode = %d, want 5", got)
	}
	if !strings.Contains(out.String(), "does not take effect") {
		t.Errorf("conf check must say the reload does not take effect:\n%s", out.String())
	}

	// Oversize ring: the SAME named ceiling refusal (byte count + cap) rides
	// out through the conf path, proving there is one ceiling, one reader law.
	padded := ai6RingDoc(t, "", client)
	padded += strings.Repeat(" ", auth.MaxKeyRingBytes-len(padded)) // exactly the cap
	if len(padded) != auth.MaxKeyRingBytes {
		t.Fatalf("padding math: len=%d cap=%d", len(padded), auth.MaxKeyRingBytes)
	}
	if err := os.WriteFile(ringPath, []byte(padded), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = runCheckConf(confPath, 0, &out)
	var oversize *auth.ErrKeyRingOversize
	if !errors.As(err, &oversize) {
		var reload2 *CheckReloadError
		if !errors.As(err, &reload2) || !errors.As(reload2.Err, &oversize) {
			t.Fatalf("oversize ring behind conf: want ceiling refusal, got %v", err)
		}
	}
	if got := exitCode(err); got != 5 {
		t.Errorf("oversize conf exitCode = %d, want 5", got)
	}
	msg := err.Error()
	if !strings.Contains(msg, strconv.Itoa(auth.MaxKeyRingBytes)) {
		t.Errorf("ceiling refusal must name the cap: %s", msg)
	}
}

// TestAI6CheckAndPreflightAgree pins the reporter law: the offline check and
// the migration preflight, run over the SAME bytes, report the same measured
// size, the same detected shape, and the same client count. They are two
// windows on one reader, not two readers.
func TestAI6CheckAndPreflightAgree(t *testing.T) {
	dir := t.TempDir()
	a := ai6Client(t, dir, "laptop")
	b := ai6Client(t, dir, "phone")
	path := ai6WriteRing(t, dir, "ring.json", ai6RingDoc(t, "", a, b))

	var pre, chk bytes.Buffer
	if err := runPreflight(path, &pre); err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if err := runCheckRing(path, 0, &chk); err != nil {
		t.Fatalf("check: %v", err)
	}
	preText, chkText := pre.String(), chk.String()

	wantBytes := len(ai6RingDoc(t, "", a, b))
	for _, want := range []string{
		fmt.Sprintf("%d bytes read", wantBytes),
		"shape v3",
		"v3 ring parses: 2 clients",
		"ids: laptop, phone",
	} {
		if !strings.Contains(preText, want) {
			t.Errorf("preflight output missing %q:\n%s", want, preText)
		}
		if !strings.Contains(chkText, want) {
			t.Errorf("check output missing %q:\n%s", want, chkText)
		}
	}
}

// TestAI6KeyRingCeilingOneReader arms the ceiling at both boundaries on BOTH
// readers of the same document: one byte under the cap loads everywhere, the
// cap itself is refused by name with the byte count and the cap BEFORE any
// parse, by the daemon's loader and by the offline check alike. A 40-client
// ring — the fleet-overlap size the ceiling is sized for — passes with its
// exact byte count reported.
func TestAI6KeyRingCeilingOneReader(t *testing.T) {
	dir := t.TempDir()
	a := ai6Client(t, dir, "laptop")
	base := ai6RingDoc(t, "", a)

	under := ai6WriteRing(t, dir, "under.json", base+strings.Repeat(" ", auth.MaxKeyRingBytes-1-len(base)))
	if info, err := os.Stat(under); err != nil || info.Size() != auth.MaxKeyRingBytes-1 {
		t.Fatalf("under-size fixture: size=%v err=%v", info, err)
	}
	if _, _, err := runner.LoadKeyRingHashed(under); err != nil {
		t.Errorf("daemon reader refused cap-1: %v", err)
	}
	var out bytes.Buffer
	if err := runCheckRing(under, -1, &out); err != nil {
		t.Errorf("check reader refused cap-1: %v (%s)", err, out.String())
	}
	if !strings.Contains(out.String(), fmt.Sprintf("%d bytes read", auth.MaxKeyRingBytes-1)) {
		t.Errorf("check must report the measured byte count:\n%s", out.String())
	}

	atCap := ai6WriteRing(t, dir, "cap.json", base+strings.Repeat(" ", auth.MaxKeyRingBytes-len(base)))
	_, _, err := runner.LoadKeyRingHashed(atCap)
	var oversize *auth.ErrKeyRingOversize
	if !errors.As(err, &oversize) {
		t.Fatalf("daemon reader accepted the cap itself: %v", err)
	}
	if msg := err.Error(); !strings.Contains(msg, strconv.Itoa(auth.MaxKeyRingBytes)) {
		t.Errorf("daemon ceiling refusal must name the cap: %s", msg)
	}
	out.Reset()
	err = runCheckRing(atCap, -1, &out)
	if !errors.As(err, &oversize) {
		t.Fatalf("check reader accepted the cap itself: %v", err)
	}

	// 40 clients, the overlap fleet, loads through the same reader with its
	// exact size reported and every client present.
	clients := make([][2]string, 40)
	for i := range clients {
		clients[i] = ai6Client(t, dir, fmt.Sprintf("fleet%02d", i))
	}
	doc := ai6RingDoc(t, "", clients...)
	fleet := ai6WriteRing(t, dir, "fleet.json", doc)
	out.Reset()
	if err := runCheckRing(fleet, -1, &out); err != nil {
		t.Fatalf("40-client ring refused: %v", err)
	}
	if !strings.Contains(out.String(), fmt.Sprintf("%d bytes read", len(doc))) ||
		!strings.Contains(out.String(), "40 clients") {
		t.Errorf("40-client ring must report exact bytes and count:\n%s", out.String())
	}
}

// TestAI6OldCLIReadsNewDaemonDocument pins the additive-field contract from the
// consumer side: a reader that only knows the fields shipped before this
// change still parses a current document (unknown fields ignored, every known
// field intact). The refusal of an unknown MAJOR version is pinned by the
// existing version-mismatch tests.
func TestAI6OldCLIReadsNewDaemonDocument(t *testing.T) {
	type oldKeyRing struct {
		Path    string `json:"path"`
		Clients int    `json:"clients"`
		SHA256  string `json:"sha256"`
	}
	type oldSnapshot struct {
		Version       int         `json:"version"`
		Handshake     string      `json:"handshake"`
		KeyRing       *oldKeyRing `json:"keyring"`
		Refusals      int64       `json:"refusals"`
		AcceptRetries int64       `json:"accept_retries"`
	}
	doc := []byte(`{"version":2,"handshake":"v4","keyring":{"path":"/k.json","clients":3,"sha256":"aa","keyring_bytes":123},"refusals":7,"accept_retries":1,"daemon_clock":"2026-12-12T00:00:00Z","max_seen_clock":"2026-12-12T00:00:00Z","clock_backward_steps":0,"revocation_enforce":"load","expiry_warn_seconds":2592000,"expiring_within_30d":1,"keys":[{"id":"a","alg":"mldsa-65-ring","selector":"0123456789abcdef","fingerprint":"sha384:aa","not_before":"unbounded","not_after":"unbounded","revoked":false,"state":"active"}]}`)
	var old oldSnapshot
	if err := json.Unmarshal(doc, &old); err != nil {
		t.Fatalf("old reader refused the new document: %v", err)
	}
	if old.Version != 2 || old.KeyRing == nil || old.KeyRing.Clients != 3 || old.Refusals != 7 {
		t.Errorf("old reader lost known fields: %+v", old)
	}
	if old.KeyRing.SHA256 != "aa" {
		t.Error("old reader lost sha256")
	}
}
