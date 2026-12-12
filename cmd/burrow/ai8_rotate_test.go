package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
)

// ai8OperatorLine pins the operator summary line both keygens print after
// generating: the SHA-384 fingerprint of the NEW bundle in the sha384: form
// the status document uses, the new key's selector, and — when --validity was
// given — the not_after the operator records as the ring entry's not_after.
// It is a separate line: the established `id=…`/`server-key fingerprint=…`
// lines keep their exact form.
var ai8OperatorLine = regexp.MustCompile(`(?m)^keygen: fingerprint=sha384:([0-9a-f]{96}) selector=([0-9a-f]{16})( not_after=(\S+))?$`)

// ai8Run runs a burrow command and returns its stderr.
func ai8Run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	stderr := &safeBuffer{}
	err := runContext(context.Background(), args, strings.NewReader(""), &safeBuffer{}, stderr)
	return stderr.String(), err
}

// ai8Operator asserts the operator line is present and well-formed, returning
// (fingerprint, selector, not_after-or-empty).
func ai8Operator(t *testing.T, stderr string) (string, string, string) {
	t.Helper()
	m := ai8OperatorLine.FindStringSubmatch(stderr)
	if m == nil {
		t.Fatalf("stderr lacks the operator summary line %q:\n%s", ai8OperatorLine.String(), stderr)
	}
	return m[1], m[2], m[4]
}

// ai8NewBundle derives the bundle a seed file's bytes produce.
func ai8NewBundle(t *testing.T, seed []byte) []byte {
	t.Helper()
	bundle, err := auth.ExportClientBundle(seed)
	if err != nil {
		t.Fatalf("ExportClientBundle: %v", err)
	}
	return bundle
}

// ai8NoTemps asserts the directory holds no publish temporaries: rotation
// writes through the same staged path as every other generator and must
// leave no dot-temp behind on success.
func ai8NoTemps(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("temporary %q left in %s", e.Name(), dir)
		}
	}
}

// TestAI8IdentityRotateKeepsPreviousMaterial verifies --rotate writes the new
// identity in place at both destinations and keeps the previous material of
// each as <path>.bak — the drill's recovery point. The backup must carry the
// OLD seed and the OLD public bundle, the live files the NEW ones, and the
// operator line must name the NEW key's fingerprint and selector.
func TestAI8IdentityRotateKeepsPreviousMaterial(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "alice.key")
	pubPath := filepath.Join(dir, "alice.pub")

	stderr, err := ai8Run(t, "identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", pubPath)
	if err != nil {
		t.Fatalf("first generation: %v\n%s", err, stderr)
	}
	oldSeed := readSeedFile(t, seedPath)
	oldPub, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read public: %v", err)
	}

	stderr, err = ai8Run(t, "identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", pubPath, "--rotate")
	if err != nil {
		t.Fatalf("rotate: %v\n%s", err, stderr)
	}

	newSeed := readSeedFile(t, seedPath)
	if bytes.Equal(newSeed, oldSeed) {
		t.Fatal("rotate kept the same seed: no new key was generated")
	}
	bakSeed := readSeedFile(t, seedPath+".bak")
	if !bytes.Equal(bakSeed, oldSeed) {
		t.Error("alice.key.bak does not hold the OLD seed")
	}
	newPub, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read new public: %v", err)
	}
	if bytes.Equal(newPub, oldPub) {
		t.Error("public file unchanged after rotate")
	}
	bakPub, err := os.ReadFile(pubPath + ".bak")
	if err != nil {
		t.Fatalf("read public backup: %v", err)
	}
	if !bytes.Equal(bakPub, oldPub) {
		t.Error("alice.pub.bak does not hold the OLD public bundle")
	}

	assertMode(t, seedPath, 0o600)
	assertMode(t, seedPath+".bak", 0o600)
	assertMode(t, pubPath, 0o644)
	assertMode(t, pubPath+".bak", 0o644)
	ai8NoTemps(t, dir)

	fingerprint, selector, notAfter := ai8Operator(t, stderr)
	bundle := ai8NewBundle(t, newSeed)
	if fingerprint != sum384Hex(bundle) {
		t.Errorf("operator fingerprint sha384:%s names a key other than the NEW one (%s)", fingerprint, sum384Hex(bundle))
	}
	if want := hex.EncodeToString(auth.IdentitySelector(bundle)); selector != want {
		t.Errorf("operator selector %s does not match the NEW bundle's selector %s", selector, want)
	}
	if notAfter != "" {
		t.Errorf("not_after printed without --validity: %q", notAfter)
	}
	assertNoSeedLeak(t, "identity-keygen rotate log", []byte(stderr), newSeed)
	assertNoSeedLeak(t, "identity-keygen rotate backup", bakSeed, newSeed)
}

// TestAI8PlainRegenStillRefused proves --rotate did not weaken the standing
// guard: a plain re-run over an existing identity still refuses with the same
// message naming the existing fingerprint, and creates no backup.
func TestAI8PlainRegenStillRefused(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "alice.key")
	pubPath := filepath.Join(dir, "alice.pub")

	stderr, err := ai8Run(t, "identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", pubPath)
	if err != nil {
		t.Fatalf("first generation: %v\n%s", err, stderr)
	}
	m := regexp.MustCompile(`(?m)^id=alice fingerprint=([0-9a-f]{96})$`).FindStringSubmatch(stderr)
	if m == nil {
		t.Fatalf("generation line missing from:\n%s", stderr)
	}
	before := readSeedFile(t, seedPath)

	_, err = ai8Run(t, "identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", pubPath)
	if err == nil {
		t.Fatal("plain re-run over an existing identity was accepted")
	}
	if !strings.Contains(err.Error(), "already holds identity fingerprint="+m[1]) ||
		!strings.Contains(err.Error(), "pass --force to overwrite") {
		t.Errorf("refusal lost the guard wording: %v", err)
	}
	if !bytes.Equal(readSeedFile(t, seedPath), before) {
		t.Error("refused re-run changed the seed")
	}
	if _, err := os.Stat(seedPath + ".bak"); !os.IsNotExist(err) {
		t.Error("a refused plain re-run created a backup")
	}
}

// TestAI8RotateConflictsNameFlags proves each confused invocation is refused
// by name: --force beside --rotate (rotate already owns the in-place path),
// --rotate and --validity beside --retire (retirement is not a generation),
// and a --validity that is not positive.
func TestAI8RotateConflictsNameFlags(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "alice.key")
	pubPath := filepath.Join(dir, "alice.pub")
	if _, err := ai8Run(t, "identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", pubPath); err != nil {
		t.Fatalf("seed the fixture: %v", err)
	}

	cases := []struct {
		name    string
		args    []string
		wantSub string
	}{
		{"rotate with force", []string{"identity-keygen", "--id", "bob", "--out", seedPath, "--public-key-file", pubPath, "--rotate", "--force"}, "--force"},
		{"rotate with retire", []string{"identity-keygen", "--id", "alice", "--retire", "--rotate"}, "--rotate"},
		{"validity with retire", []string{"identity-keygen", "--id", "alice", "--retire", "--validity", "1h"}, "--validity"},
		{"zero validity", []string{"identity-keygen", "--id", "bob", "--out", filepath.Join(dir, "b.key"), "--public-key-file", filepath.Join(dir, "b.pub"), "--validity", "0"}, "positive Go duration"},
		{"negative validity", []string{"identity-keygen", "--id", "bob", "--out", filepath.Join(dir, "b.key"), "--public-key-file", filepath.Join(dir, "b.pub"), "--validity", "-1h"}, "positive Go duration"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stderr, err := ai8Run(t, tc.args...)
			if err == nil {
				t.Fatalf("invocation accepted: %v\n%s", tc.args, stderr)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("refusal %v does not name %q", err, tc.wantSub)
			}
		})
	}
	// The identity command never reached generation: bob.key was never written
	// by the refused invocations above only if refusal preceded the write —
	// the zero/negative cases share the same --out, so check the first-round
	// effect exactly: rotate+force over bob's destinations wrote nothing.
	if _, err := os.Stat(filepath.Join(dir, "b.key")); !os.IsNotExist(err) {
		t.Error("a refused invocation wrote its private destination")
	}
}

// TestAI8ValidityWithoutRotateAllowed proves the recorded-window flag stands
// on its own: a fresh key may carry the window the operator records as the
// ring entry's not_after, so the command prints that instant without --rotate.
func TestAI8ValidityWithoutRotateAllowed(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "fresh.key")
	pubPath := filepath.Join(dir, "fresh.pub")

	stderr, err := ai8Run(t, "identity-keygen", "--id", "fresh", "--out", seedPath, "--public-key-file", pubPath, "--validity", "8760h")
	if err != nil {
		t.Fatalf("--validity without --rotate refused: %v\n%s", err, stderr)
	}
	_, _, notAfter := ai8Operator(t, stderr)
	if notAfter == "" {
		t.Fatal("--validity given but no not_after printed")
	}
	ai8AssertWindow(t, notAfter, 8760*time.Hour)
}

// ai8AssertWindow checks the printed not_after is the requested window ahead
// of now (one-second truncation of the RFC3339 form tolerated to five minutes
// either way, so a slow machine cannot fail it).
func ai8AssertWindow(t *testing.T, notAfter string, window time.Duration) {
	t.Helper()
	instant, err := time.Parse(time.RFC3339, notAfter)
	if err != nil {
		t.Fatalf("not_after %q is not RFC3339: %v", notAfter, err)
	}
	delta := time.Until(instant) - window
	if delta < -5*time.Minute || delta > 5*time.Minute {
		t.Errorf("not_after %q is %v from the %v window", notAfter, delta, window)
	}
}

// TestAI8RotateBackupFailureWritesNothing injects a backup failure — the
// <path>.bak name is held by a directory — and proves the rotation refused
// BEFORE writing: the live seed is unchanged and no public backup appeared.
// The single good seed survived an attempted rotate exactly as it stood.
func TestAI8RotateBackupFailureWritesNothing(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "alice.key")
	pubPath := filepath.Join(dir, "alice.pub")
	if _, err := ai8Run(t, "identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", pubPath); err != nil {
		t.Fatalf("seed the fixture: %v", err)
	}
	before := readSeedFile(t, seedPath)
	if err := os.Mkdir(seedPath+".bak", 0o755); err != nil {
		t.Fatalf("block the backup name: %v", err)
	}

	stderr, err := ai8Run(t, "identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", pubPath, "--rotate", "--validity", "8760h")
	if err == nil {
		t.Fatalf("rotate with a blocked backup was accepted\n%s", stderr)
	}
	if !strings.Contains(err.Error(), "rotate backup") {
		t.Errorf("failure does not name the backup step: %v", err)
	}
	if !bytes.Equal(readSeedFile(t, seedPath), before) {
		t.Error("failed backup still replaced the seed")
	}
	if _, err := os.Stat(pubPath + ".bak"); !os.IsNotExist(err) {
		t.Error("failed backup wrote the public destination backup anyway")
	}
	ai8NoTemps(t, dir)
}

// TestAI8ServerRotateMatchesIdentitySurface proves both keygens present the
// same rotation surface: in-place rewrite, <path>.bak of both destinations
// holding the previous material, the same operator line shape naming the NEW
// server bundle, and the same --validity reporting.
func TestAI8ServerRotateMatchesIdentitySurface(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "server.key")
	pubPath := seedPath + ".pub"

	stderr, err := ai8Run(t, "server-keygen", "--out", seedPath)
	if err != nil {
		t.Fatalf("first generation: %v\n%s", err, stderr)
	}
	oldSeed := readSeedFile(t, seedPath)
	oldPub, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read public: %v", err)
	}

	stderr, err = ai8Run(t, "server-keygen", "--out", seedPath, "--rotate", "--validity", "8760h")
	if err != nil {
		t.Fatalf("rotate: %v\n%s", err, stderr)
	}

	newSeed := readSeedFile(t, seedPath)
	if bytes.Equal(newSeed, oldSeed) {
		t.Fatal("server rotate kept the same seed")
	}
	if bak := readSeedFile(t, seedPath+".bak"); !bytes.Equal(bak, oldSeed) {
		t.Error("server.key.bak does not hold the OLD seed")
	}
	newPub, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read new public: %v", err)
	}
	if bytes.Equal(newPub, oldPub) {
		t.Error("server public file unchanged after rotate")
	}
	if bak, err := os.ReadFile(pubPath + ".bak"); err != nil {
		t.Fatalf("read public backup: %v", err)
	} else if !bytes.Equal(bak, oldPub) {
		t.Error("server.key.pub.bak does not hold the OLD public key")
	}
	ai8NoTemps(t, dir)

	fingerprint, selector, notAfter := ai8Operator(t, stderr)
	bundle := ai8NewBundle(t, newSeed)
	if fingerprint != sum384Hex(bundle) {
		t.Errorf("operator fingerprint sha384:%s names a key other than the NEW server one (%s)", fingerprint, sum384Hex(bundle))
	}
	if want := hex.EncodeToString(auth.IdentitySelector(bundle)); selector != want {
		t.Errorf("operator selector %s does not match the NEW server bundle's selector %s", selector, want)
	}
	if notAfter == "" {
		t.Fatal("--validity given but no not_after printed")
	}
	ai8AssertWindow(t, notAfter, 8760*time.Hour)
	assertNoSeedLeak(t, "server-keygen rotate log", []byte(stderr), newSeed)

	// And the standing guard still refuses a plain re-run of the server keygen.
	_, err = ai8Run(t, "server-keygen", "--out", seedPath)
	if err == nil || !strings.Contains(err.Error(), "already exists; pass --force to overwrite") {
		t.Errorf("plain server re-run lost its guard wording: %v", err)
	}
}
