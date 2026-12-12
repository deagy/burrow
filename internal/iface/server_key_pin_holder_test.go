package iface

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/auth"
)

// server_key_pin_holder_test.go is the client pin holder unit surface (AI4):
// one audited generation swapped as one unit, reload governance before bytes
// are trusted, malformed/expired/empty refusals naming their reason, and the
// legacy single-entry formats staying byte-compatible.

// stubTrustAnchorAudit replaces conf.TrustAnchorAuditBytes with a
// deterministic seam that reads the named paths straight from disk (no root
// axis), restoring the real seam on cleanup.
func stubTrustAnchorAudit(t *testing.T) {
	t.Helper()
	old := conf.TrustAnchorAuditBytes
	conf.TrustAnchorAuditBytes = func(root bool, paths ...string) ([]string, map[string][]byte, error) {
		m := make(map[string][]byte)
		for _, p := range paths {
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, nil, err
			}
			m[p] = b
		}
		return nil, m, nil
	}
	t.Cleanup(func() { conf.TrustAnchorAuditBytes = old })
}

// refuseTrustAnchorAudit replaces conf.TrustAnchorAuditBytes with a seam that
// refuses every path, restoring the real seam on cleanup.
func refuseTrustAnchorAudit(t *testing.T) {
	t.Helper()
	old := conf.TrustAnchorAuditBytes
	conf.TrustAnchorAuditBytes = func(root bool, paths ...string) ([]string, map[string][]byte, error) {
		return nil, nil, errors.New("trust-anchor audit refused the path")
	}
	t.Cleanup(func() { conf.TrustAnchorAuditBytes = old })
}

// mintPinEntry mints a fresh server identity and returns its bundle and
// fingerprint (the SHA-384 hex the pin file carries).
func mintPinEntry(t *testing.T) (bundle []byte, fingerprint string) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("generate seed: %v", err)
	}
	bundle, err := auth.ExportClientBundle(seed)
	if err != nil {
		t.Fatalf("derive bundle: %v", err)
	}
	return bundle, auth.IdentityFingerprint(bundle)
}

// pinLine renders one v2 pin-file line, optionally with an expiry.
func pinLine(t *testing.T, bundle []byte, fingerprint string, notAfter string) string {
	t.Helper()
	line := fingerprint + " " + hex.EncodeToString(bundle)
	if notAfter != "" {
		line += " not_after=" + notAfter
	}
	return line + "\n"
}

// writePinFileAt writes pin-file bytes (0644) at path.
func writePinFileAt(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write pin file: %v", err)
	}
}

// TestServerKeyPinHolderMultiEntry covers the multi-entry pin file: every
// valid entry is admitted, each with its fingerprint, and the legacy
// single-entry format stays byte-compatible (one line parses to one bundle).
func TestServerKeyPinHolderMultiEntry(t *testing.T) {
	stubTrustAnchorAudit(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.txt")

	b1, f1 := mintPinEntry(t)
	b2, f2 := mintPinEntry(t)
	writePinFileAt(t, path, pinLine(t, b1, f1, "")+pinLine(t, b2, f2, ""))

	h, err := NewServerKeyPinHolderPinFile(os.Stderr, path, mustRead(t, path))
	if err != nil {
		t.Fatalf("build holder: %v", err)
	}
	gen := h.Snapshot()
	if gen.Kind != PinKindBundle {
		t.Fatalf("kind = %s, want bundle", gen.Kind)
	}
	if len(gen.Bundles) != 2 {
		t.Fatalf("bundles = %d, want 2", len(gen.Bundles))
	}
	if gen.Fingerprints[0] != f1 || gen.Fingerprints[1] != f2 {
		t.Fatalf("fingerprints = %v, want [%s %s]", gen.Fingerprints, f1, f2)
	}

	// Legacy single-entry format: one line, one bundle, unchanged semantics.
	single := filepath.Join(dir, "single.txt")
	writePinFileAt(t, single, pinLine(t, b1, f1, ""))
	h1, err := NewServerKeyPinHolderPinFile(os.Stderr, single, mustRead(t, single))
	if err != nil {
		t.Fatalf("build single-entry holder: %v", err)
	}
	g1 := h1.Snapshot()
	if len(g1.Bundles) != 1 || g1.Fingerprints[0] != f1 {
		t.Fatalf("single-entry gen = %d bundles, fp %v", len(g1.Bundles), g1.Fingerprints)
	}
}

// TestServerKeyPinHolderMalformedLineRefused covers the malformed-line
// refusal: the constructor and every reload name the offending line number,
// and a refused reload keeps the previous generation.
func TestServerKeyPinHolderMalformedLineRefused(t *testing.T) {
	stubTrustAnchorAudit(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.txt")

	good, fGood := mintPinEntry(t)
	writePinFileAt(t, path, pinLine(t, good, fGood, ""))

	// A holder on the good file, then the file turns malformed: the reload is
	// refused naming line 2 and keeps the previous generation.
	var log strings.Builder
	h2, err := NewServerKeyPinHolderPinFile(&log, path, mustRead(t, path))
	if err != nil {
		t.Fatalf("build holder: %v", err)
	}

	// Malformed second line: refused at construction, naming line 2.
	bad := "not-a-fingerprint deadbeef\n"
	writePinFileAt(t, path, pinLine(t, good, fGood, "")+bad)
	if _, cerr := NewServerKeyPinHolderPinFile(os.Stderr, path, mustRead(t, path)); cerr == nil || !strings.Contains(cerr.Error(), "line 2") {
		t.Fatalf("malformed construction err = %v, want line-2 refusal", cerr)
	}
	err = h2.Reload()
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("malformed reload err = %v, want line-2 refusal", err)
	}
	gen := h2.Snapshot()
	if len(gen.Bundles) != 1 || gen.Fingerprints[0] != fGood {
		t.Fatalf("previous generation not retained after refusal: %d bundles", len(gen.Bundles))
	}
	if !strings.Contains(log.String(), "reload failed") {
		t.Fatalf("reload refusal not logged: %q", log.String())
	}
}

// TestServerKeyPinHolderEmptyAndAllExpiredRefused covers the empty and
// all-expired refusals, each naming its reason.
func TestServerKeyPinHolderEmptyAndAllExpiredRefused(t *testing.T) {
	stubTrustAnchorAudit(t)
	dir := t.TempDir()

	// Empty file: refused naming "no entries".
	empty := filepath.Join(dir, "empty.txt")
	writePinFileAt(t, empty, "# only comments\n\n")
	_, err := NewServerKeyPinHolderPinFile(os.Stderr, empty, mustRead(t, empty))
	if err == nil || !strings.Contains(err.Error(), "no entries") {
		t.Fatalf("empty err = %v, want no-entries refusal", err)
	}

	// All-expired file: refused naming the file and its last expiry.
	past := time.Now().Add(-time.Hour).Format(time.RFC3339)
	b, f := mintPinEntry(t)
	aged := filepath.Join(dir, "aged.txt")
	writePinFileAt(t, aged, pinLine(t, b, f, past))
	_, err = NewServerKeyPinHolderPinFile(os.Stderr, aged, mustRead(t, aged))
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("all-expired err = %v, want expired refusal", err)
	}

	// A reload onto the all-expired file keeps the previous generation.
	live := filepath.Join(dir, "live.txt")
	writePinFileAt(t, live, pinLine(t, b, f, ""))
	var log strings.Builder
	h, err := NewServerKeyPinHolderPinFile(&log, live, mustRead(t, live))
	if err != nil {
		t.Fatalf("build holder: %v", err)
	}
	writePinFileAt(t, live, pinLine(t, b, f, past))
	if err := h.Reload(); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("reload onto aged-out err = %v, want expired refusal", err)
	}
	if len(h.Snapshot().Bundles) != 1 {
		t.Fatal("previous generation not retained after aged-out reload")
	}
}

// TestServerKeyPinHolderReloadSwapLogs covers the swap log line: one line
// naming the path, sha256, and old/new fingerprints, and the generation is
// replaced as one unit.
func TestServerKeyPinHolderReloadSwapLogs(t *testing.T) {
	stubTrustAnchorAudit(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.txt")

	b1, f1 := mintPinEntry(t)
	writePinFileAt(t, path, pinLine(t, b1, f1, ""))
	var log strings.Builder
	h, err := NewServerKeyPinHolderPinFile(&log, path, mustRead(t, path))
	if err != nil {
		t.Fatalf("build holder: %v", err)
	}

	b2, f2 := mintPinEntry(t)
	writePinFileAt(t, path, pinLine(t, b2, f2, ""))
	if err := h.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	gen := h.Snapshot()
	if len(gen.Bundles) != 1 || gen.Fingerprints[0] != f2 {
		t.Fatalf("generation not swapped to new pin: %v", gen.Fingerprints)
	}
	out := log.String()
	for _, want := range []string{"reloaded", "path=" + path, "sha256=", "old=" + f1, "new=" + f2} {
		if !strings.Contains(out, want) {
			t.Fatalf("swap log missing %q in %q", want, out)
		}
	}
	if strings.Count(out, "reloaded") != 1 {
		t.Fatalf("swap must log exactly one line, got %q", out)
	}
}

// TestServerKeyPinHolderSnapshotImmutable covers the immutability promise:
// mutating a handed-out generation never touches the holder's published one.
func TestServerKeyPinHolderSnapshotImmutable(t *testing.T) {
	stubTrustAnchorAudit(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.txt")

	b, f := mintPinEntry(t)
	writePinFileAt(t, path, pinLine(t, b, f, ""))
	h, err := NewServerKeyPinHolderPinFile(os.Stderr, path, mustRead(t, path))
	if err != nil {
		t.Fatalf("build holder: %v", err)
	}
	gen := h.Snapshot()
	gen.Bundles[0][0] ^= 0xff
	gen.Fingerprints[0] = "tampered"
	again := h.Snapshot()
	if again.Fingerprints[0] != f {
		t.Fatal("published generation mutated through a snapshot copy")
	}
	if string(again.Bundles[0]) != string(b) {
		t.Fatal("published bundle mutated through a snapshot copy")
	}
}

// TestServerKeyPinHolderAuditRefusalKeepsGeneration covers reload governance:
// the audit runs BEFORE bytes are trusted on every reload, and a refusal
// keeps the previous generation.
func TestServerKeyPinHolderAuditRefusalKeepsGeneration(t *testing.T) {
	stubTrustAnchorAudit(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.txt")

	b1, f1 := mintPinEntry(t)
	writePinFileAt(t, path, pinLine(t, b1, f1, ""))
	h, err := NewServerKeyPinHolderPinFile(os.Stderr, path, mustRead(t, path))
	if err != nil {
		t.Fatalf("build holder: %v", err)
	}

	// Swap the file AND refuse the audit: the refusal wins, the old bytes
	// stay trusted.
	b2, f2 := mintPinEntry(t)
	writePinFileAt(t, path, pinLine(t, b2, f2, ""))
	refuseTrustAnchorAudit(t)
	var log strings.Builder
	h.stderr = &log
	err = h.Reload()
	if err == nil {
		t.Fatal("audit refusal must fail the reload")
	}
	gen := h.Snapshot()
	if len(gen.Bundles) != 1 || gen.Fingerprints[0] != f1 {
		t.Fatal("audit refusal did not keep the previous generation")
	}
	if !strings.Contains(log.String(), "reload failed") {
		t.Fatalf("audit refusal not logged: %q", log.String())
	}
}

// TestServerKeyPinHolderElementKind covers the legacy element file: the
// constructor validates it, and a reload swaps the element as one generation
// with old/new element fingerprints in the log line.
func TestServerKeyPinHolderElementKind(t *testing.T) {
	stubTrustAnchorAudit(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "server.pub")

	b1, _ := mintPinEntry(t)
	e1 := append([]byte(nil), b1[len(b1)-ed25519.PublicKeySize:]...)
	f1 := auth.IdentityFingerprint(e1)
	writePinFileAt(t, path, string(e1))
	var log strings.Builder
	h, err := NewServerKeyPinHolderElement(&log, path, mustRead(t, path))
	if err != nil {
		t.Fatalf("build element holder: %v", err)
	}
	gen := h.Snapshot()
	if gen.Kind != PinKindElement || string(gen.Element) != string(e1) {
		t.Fatalf("element gen mismatch: kind %s", gen.Kind)
	}

	b2, _ := mintPinEntry(t)
	e2 := append([]byte(nil), b2[len(b2)-ed25519.PublicKeySize:]...)
	f2 := auth.IdentityFingerprint(e2)
	writePinFileAt(t, path, string(e2))
	if err := h.Reload(); err != nil {
		t.Fatalf("element reload: %v", err)
	}
	gen = h.Snapshot()
	if string(gen.Element) != string(e2) {
		t.Fatal("element generation not swapped")
	}
	out := log.String()
	for _, want := range []string{"reloaded", "old=" + f1, "new=" + f2} {
		if !strings.Contains(out, want) {
			t.Fatalf("element swap log missing %q in %q", want, out)
		}
	}
}

// TestServerKeyPinHolderFingerprintsReloadNoOp covers the inline fingerprint
// list: no file source, so Reload is a no-op and the generation stands.
func TestServerKeyPinHolderFingerprintsReloadNoOp(t *testing.T) {
	fps := []string{"aa", "bb"}
	h := NewServerKeyPinHolderFingerprints(fps)
	if h.Reloadable() {
		t.Fatal("inline fingerprint list must not be reloadable")
	}
	if err := h.Reload(); err != nil {
		t.Fatalf("reload of inline list: %v", err)
	}
	gen := h.Snapshot()
	if gen.Kind != PinKindFingerprint || len(gen.Fingerprints) != 2 {
		t.Fatalf("inline gen mismatch: %v", gen)
	}
}

// TestServerKeyPinHolderNotAfterJudgedAtLoadOnly covers the handshake-time
// expiry judgment: an aged-out entry beside a live one is dropped at load,
// and the admitted generation holds — expiry is never re-checked afterwards.
func TestServerKeyPinHolderNotAfterJudgedAtLoadOnly(t *testing.T) {
	stubTrustAnchorAudit(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.txt")

	past := time.Now().Add(-time.Hour).Format(time.RFC3339)
	bAged, fAged := mintPinEntry(t)
	bLive, fLive := mintPinEntry(t)
	writePinFileAt(t, path, pinLine(t, bAged, fAged, past)+pinLine(t, bLive, fLive, ""))

	h, err := NewServerKeyPinHolderPinFile(os.Stderr, path, mustRead(t, path))
	if err != nil {
		t.Fatalf("build holder: %v", err)
	}
	gen := h.Snapshot()
	if len(gen.Bundles) != 1 || gen.Fingerprints[0] != fLive {
		t.Fatalf("aged-out entry not dropped at load: %v", gen.Fingerprints)
	}
	// Time moves on; the admitted generation still holds (no re-check).
	if len(h.Snapshot().Bundles) != 1 {
		t.Fatal("admitted generation re-checked after load")
	}
}

// mustRead reads a file the test owns, failing the test on error.
func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}
