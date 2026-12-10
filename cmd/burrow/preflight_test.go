package main

// preflight_test.go is the `burrow preflight` surface: the accepted v1 and v2
// arms, the malformed refusal, the oversize refusal pinned verbatim (byte
// count and cap, exactly one command prefix), the ceiling-minus-one arm, the
// missing-file refusal, the read-only guarantee, and the dispatch gate that
// refuses the root tunnel flags. Every fixture is deterministic: fixed key
// seeds, fixed lengths, no wall-clock dependency.
import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/auth"
)

// preflightWriteRing writes doc at name under dir with mode 0600 and returns
// the path.
func preflightWriteRing(t *testing.T, dir, name, doc string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write ring %s: %v", path, err)
	}
	return path
}

// preflightV1RingDoc is the deterministic v1 fixture: two clients whose
// public keys come from fixed 32-byte seeds.
func preflightV1RingDoc() string {
	alice := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	bob := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	return `{"clients":[{"id":"alice","public_key":"` + hex.EncodeToString(alice) +
		`"},{"id":"bob","public_key":"` + hex.EncodeToString(bob) + `"}]}`
}

// preflightV2RingDoc is the deterministic v2 fixture: one client whose public
// key is the real 2,624-byte bundle derived from a fixed master seed.
func preflightV2RingDoc(t *testing.T) string {
	t.Helper()
	master := bytes.Repeat([]byte{0x33}, 32)
	bundle, err := auth.ExportClientBundle(master)
	if err != nil {
		t.Fatalf("derive fixture bundle: %v", err)
	}
	if len(bundle) != 2624 {
		t.Fatalf("fixture bundle %d bytes, want 2624", len(bundle))
	}
	return `{"clients":[{"id":"laptop","alg":"ml-dsa-87+ed25519","public_key":"` +
		hex.EncodeToString(bundle) + `"}]}`
}

// TestPreflightAcceptsV1Ring pins the accepted v1 output exactly: the byte
// count the bounded read saw, the shape, and the daemon loader's verdict on
// the bytes just read (entry count and sorted client ids). Mutation: drop the
// loader call or change the report wording and this goes red.
func TestPreflightAcceptsV1Ring(t *testing.T) {
	dir := t.TempDir()
	doc := preflightV1RingDoc()
	path := preflightWriteRing(t, dir, "clients.json", doc)

	var stdout, stderr bytes.Buffer
	err := run([]string{"preflight", path}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("preflight on a valid v1 ring: %v", err)
	}
	if exitCode(err) != 0 {
		t.Errorf("exitCode = %d, want 0", exitCode(err))
	}
	want := fmt.Sprintf("burrow preflight: %s: %d bytes read, shape v1\n"+
		"burrow preflight: %s: v1 ring loads: 2 clients, ids: alice, bob\n",
		path, len(doc), path)
	if stdout.String() != want {
		t.Errorf("stdout =\n%q\nwant\n%q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

// TestPreflightAcceptsV2RingAndStatesV1Only pins the v2 arm: the document
// parses today so an operator can validate a post-activation ring, and the
// report states plainly that this build's daemon admits v1 rings only.
// Mutation: drop the admission note or the v2 parse and this goes red.
func TestPreflightAcceptsV2RingAndStatesV1Only(t *testing.T) {
	dir := t.TempDir()
	doc := preflightV2RingDoc(t)
	path := preflightWriteRing(t, dir, "clients.json", doc)

	var stdout, stderr bytes.Buffer
	err := run([]string{"preflight", path}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("preflight on a valid v2 ring: %v", err)
	}
	want := fmt.Sprintf("burrow preflight: %s: %d bytes read, shape v2\n"+
		"burrow preflight: %s: v2 ring parses: 1 clients, ids: laptop; this build's daemon admits v1 rings only\n",
		path, len(doc), path)
	if stdout.String() != want {
		t.Errorf("stdout =\n%q\nwant\n%q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

// TestPreflightReportsMalformedRing pins the malformed arm: the document is
// reported, never panicked on, and the returned error is the daemon parser's
// own refusal composed with the preflight wording. The refusal text is taken
// from the parser itself so the pin cannot drift from the daemon's wording.
// Mutation: panic or swallow the malformed document and this goes red.
func TestPreflightReportsMalformedRing(t *testing.T) {
	dir := t.TempDir()
	path := preflightWriteRing(t, dir, "clients.json", "{")

	var stdout, stderr bytes.Buffer
	err := run([]string{"preflight", path}, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("preflight on a malformed ring: want refusal, got nil")
	}
	if exitCode(err) != 1 {
		t.Errorf("exitCode = %d, want 1", exitCode(err))
	}
	// The shape line is reported before the refusal; the refusal itself is
	// the parser's text verbatim, prefixed once.
	if !strings.Contains(stdout.String(), fmt.Sprintf("burrow preflight: %s: 1 bytes read, shape malformed", path)) {
		t.Errorf("stdout missing the malformed shape line:\n%q", stdout.String())
	}
	_, parseErr := auth.ParseKeyRing([]byte("{"))
	if parseErr == nil {
		t.Fatal("parser accepted the malformed fixture; fixture is wrong")
	}
	want := fmt.Sprintf("burrow: preflight %s: malformed ring: %v", path, parseErr)
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	if strings.Count(err.Error(), "burrow:") != 1 {
		t.Errorf("command prefix appears %d times, want exactly 1: %q", strings.Count(err.Error(), "burrow:"), err.Error())
	}
}

// TestPreflightRefusesOversizeRingByName pins the exit path of the ceiling:
// the refusal is the named error verbatim — path, byte count, cap — with the
// command prefix appearing exactly once (the prefix is inside the error text,
// so wrapping it would produce a doubled prefix), a nonzero exit, and no
// report line emitted before the refusal. Mutation: swallow the refusal, drop
// the byte count or the cap, or double the prefix and this goes red.
func TestPreflightRefusesOversizeRingByName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	// A ring at exactly the cap: the bounded read sees the whole file and
	// refuses at the cap boundary, naming the count it read.
	if err := os.WriteFile(path, bytes.Repeat([]byte{' '}, auth.MaxKeyRingBytes), 0o600); err != nil {
		t.Fatalf("write oversize ring: %v", err)
	}

	var stdout, stderr bytes.Buffer
	err := run([]string{"preflight", path}, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("preflight on an oversize ring: want refusal, got nil")
	}
	if exitCode(err) != 1 {
		t.Errorf("exitCode = %d, want 1", exitCode(err))
	}
	var oversize *auth.ErrKeyRingOversize
	if !errors.As(err, &oversize) {
		t.Fatalf("refusal is %T, want *auth.ErrKeyRingOversize", err)
	}
	if oversize.Bytes != auth.MaxKeyRingBytes || oversize.Cap != auth.MaxKeyRingBytes {
		t.Errorf("refusal figures: bytes=%d cap=%d, want both %d", oversize.Bytes, oversize.Cap, auth.MaxKeyRingBytes)
	}
	want := fmt.Sprintf("burrow: key ring %s: %d bytes, cap %d bytes", path, auth.MaxKeyRingBytes, auth.MaxKeyRingBytes)
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	if strings.Count(err.Error(), "burrow:") != 1 {
		t.Errorf("command prefix appears %d times, want exactly 1: %q", strings.Count(err.Error(), "burrow:"), err.Error())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty: the refusal lands before any report line", stdout.String())
	}
}

// TestPreflightAcceptsRingOneByteUnderCap is the accepted arm of the ceiling:
// a ring one byte below the cap reads whole and loads, so the boundary is
// proven at the real intake, not only in the parser.
func TestPreflightAcceptsRingOneByteUnderCap(t *testing.T) {
	dir := t.TempDir()
	doc := preflightV1RingDoc()
	// Trailing whitespace is tolerated by the parser, so the fixture pads to
	// exactly ceiling-1 bytes and stays a valid v1 ring.
	pad := auth.MaxKeyRingBytes - 1 - len(doc)
	if pad < 0 {
		t.Fatalf("fixture %d bytes exceeds ceiling-1", len(doc))
	}
	path := preflightWriteRing(t, dir, "clients.json", doc+strings.Repeat(" ", pad))

	var stdout bytes.Buffer
	err := run([]string{"preflight", path}, strings.NewReader(""), &stdout, io.Discard)
	if err != nil {
		t.Fatalf("preflight on a ceiling-1 ring: %v", err)
	}
	want := fmt.Sprintf("burrow preflight: %s: %d bytes read, shape v1\n"+
		"burrow preflight: %s: v1 ring loads: 2 clients, ids: alice, bob\n",
		path, auth.MaxKeyRingBytes-1, path)
	if stdout.String() != want {
		t.Errorf("stdout =\n%q\nwant\n%q", stdout.String(), want)
	}
}

// TestPreflightMissingRingNamesPath pins the missing-file refusal: the read
// error names the path and exits nonzero.
func TestPreflightMissingRingNamesPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "no-such-ring.json")

	var stdout bytes.Buffer
	err := run([]string{"preflight", path}, strings.NewReader(""), &stdout, io.Discard)
	if err == nil {
		t.Fatal("preflight on a missing ring: want refusal, got nil")
	}
	if exitCode(err) != 1 {
		t.Errorf("exitCode = %d, want 1", exitCode(err))
	}
	want := fmt.Sprintf("burrow: read key ring %s: open %s: no such file or directory", path, path)
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}

// TestPreflightNeverMutates pins the read-only guarantee: after a preflight
// run the directory holds the ring file and nothing else — no pidfile, no
// socket, no rename — and the ring file itself is untouched.
func TestPreflightNeverMutates(t *testing.T) {
	dir := t.TempDir()
	doc := preflightV1RingDoc()
	path := preflightWriteRing(t, dir, "clients.json", doc)

	var stdout bytes.Buffer
	err := run([]string{"preflight", path}, strings.NewReader(""), &stdout, io.Discard)
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir after preflight: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "clients.json" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("directory after preflight holds %v, want only [clients.json]", names)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ring after preflight: %v", err)
	}
	if string(after) != doc {
		t.Errorf("ring file changed under preflight")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat ring after preflight: %v", err)
	}
	if info.Mode() != os.FileMode(0o600) {
		t.Errorf("ring mode = %v after preflight, want 0600", info.Mode())
	}
}

// TestPreflightRejectsRootPersistentFlags pins the dispatch gate: preflight
// takes no tunnel configuration, so a handed root persistent flag is refused
// by name instead of being silently ignored. Mutation: drop the gate wiring
// for preflight and this goes red.
func TestPreflightRejectsRootPersistentFlags(t *testing.T) {
	dir := t.TempDir()
	path := preflightWriteRing(t, dir, "clients.json", preflightV1RingDoc())

	err := run([]string{"preflight", "--policy", "plain", path}, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil {
		t.Fatal("preflight --policy: want refusal, got nil")
	}
	want := "burrow: preflight does not honor the global tunnel flag(s) --policy; this command takes no tunnel configuration"
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}
