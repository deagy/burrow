package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// TestAuditFollowsOpenFile pins (b): once openConfSnapshot has fstat'ed
// and read the descriptor, later PATHNAME state — chmod, a swapped inode, or
// outright deletion — cannot change the verdict, and the bytes that would
// feed the root hooks are exactly the audited bytes.
func TestAuditFollowsOpenFile(t *testing.T) {
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)
	alice := makeTestIdentity(t, dir, "alice")
	const addr = "127.0.0.1:20481"

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "UpCmd = true")
	// Loose AFTER writing: os.WriteFile masks the mode with the umask, so set
	// the exact bits explicitly.
	if err := os.Chmod(confPath, 0o666); err != nil {
		t.Fatal(err)
	}

	snap, err := openConfSnapshot(confPath)
	if err != nil {
		t.Fatalf("openConfSnapshot: %v", err)
	}
	if snap.GovErr != nil {
		t.Fatal("snapshot must capture metadata from the open fd")
	}
	if !snap.Gov.Loose {
		t.Fatalf("snapshot gov = %+v, want the loose 0666 metadata", snap.Gov)
	}

	// Mutate the PATHNAME after the snapshot, three ways at once, so a
	// hypothetical late path-based observation sees a different file than the
	// descriptor did: chmod to tight AND swap in a different inode (tight
	// mode, no hooks, different tun) AND prove it is really a different file.
	replacement := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath)
	if err := os.Chmod(confPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	// Rewrite the replacement to name a different device, so the parsed-bytes
	// half of the claim is observable too.
	replBody := "[Interface]\nTun = swapped0\n[Server]\nEndpoint = " + addr +
		"\nClientID = alice\nIdentityFile = " + alice.seedPath + "\nServerKey = " + sk.pubPath + "\n"
	if err := os.WriteFile(replacement, []byte(replBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, confPath); err != nil {
		t.Fatal(err)
	}

	// (b1) The verdict follows the OPEN file: the original inode was loose
	// with hooks, so the privileged audit REFUSES even though the pathname
	// now holds a tight, hookless conf — the state the pre-fix post-parse
	// re-stat would have blessed.
	warns, refusal := auditConfSnapshot(snap.Gov, snap.GovErr, true, true, nil)
	if refusal == nil || !errors.Is(refusal, ErrConfGovernance) {
		t.Fatalf("audit after pathname swap = refusal %v, want the ErrConfGovernance refusal of the ORIGINAL inode", refusal)
	}
	if !strings.Contains(refusal.Error(), "writable outside root") {
		t.Errorf("refusal %q must carry the pinned loose line", refusal)
	}
	if !strings.Contains(refusal.Error(), "mode 0666") {
		t.Errorf("refusal %q must quote the ORIGINAL mode, not the swapped-in 0600", refusal)
	}
	if len(warns) != 0 {
		t.Errorf("a refusal must not also emit warnings, got %v", warns)
	}

	// (b2) The parsed half is the same snapshot: mode detection and
	// validation act on the audited bytes, not the swapped-in file.
	mode, err := confModeFromSections(confPath, snap.Sections)
	if err != nil || mode != confModeClient {
		t.Fatalf("snapshot mode = %q, %v, want client (the swapped inode keeps [Server] in this fixture, but the audited bytes must win regardless)", mode, err)
	}
	cc, err := clientConfFromSections(confPath, snap.Sections)
	if err != nil {
		t.Fatalf("clientConfFromSections: %v", err)
	}
	if cc.Tun.Name != "cli0" || cc.Tun.UpCmd != "true" {
		t.Errorf("snapshot conf = tun %q upCmd %q, want the ORIGINAL cli0/true bytes", cc.Tun.Name, cc.Tun.UpCmd)
	}

	// (b3) Control: a fresh path-based load NOW sees the swapped inode, so
	// the test really replaced the pathname's file — an audit bound to the
	// path would have seen 0600/hookless and passed.
	fresh, err := LoadClientConf(confPath)
	if err != nil || fresh.Tun.Name != "swapped0" {
		t.Fatalf("fresh LoadClientConf = tun %v, err %v, want the swapped-in inode to be live at the path", fresh, err)
	}
}

// TestRemoveAfterOpenStillRefuses pins the finding's other half: with the
// pathname gone, the pre-fix re-stat FAILED and the gate PASSED. The
// fd-bound metadata is still in hand, so the refusal stands.
func TestRemoveAfterOpenStillRefuses(t *testing.T) {
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)
	alice := makeTestIdentity(t, dir, "alice")

	confPath := writeUpClientConf(t, dir, "127.0.0.1:20482", alice.seedPath, sk.pubPath, "UpCmd = true")
	if err := os.Chmod(confPath, 0o666); err != nil {
		t.Fatal(err)
	}
	snap, err := openConfSnapshot(confPath)
	if err != nil {
		t.Fatalf("openConfSnapshot: %v", err)
	}
	if err := os.Remove(confPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(confPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("path still observable: %v", err)
	}

	if _, refusal := auditConfSnapshot(snap.Gov, snap.GovErr, true, true, nil); refusal == nil || !errors.Is(refusal, ErrConfGovernance) {
		t.Errorf("audit after path deletion = %v, want the refusal the fd metadata supports (pre-fix: stat failure passed)", refusal)
	}
}

// TestDownLoadsLooseConf pins (c, second half): the audit placement is
// unchanged — the shared loader and the down teardown do not gain a
// governance refusal, loose conf or not.
func TestDownLoadsLooseConf(t *testing.T) {
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)
	alice := makeTestIdentity(t, dir, "alice")

	confPath := writeUpClientConf(t, dir, "127.0.0.1:20483", alice.seedPath, sk.pubPath, "UpCmd = true")
	if err := os.Chmod(confPath, 0o666); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadClientConf(confPath); err != nil {
		t.Fatalf("the shared loader must not refuse a loose conf: %v", err)
	}
	rec := newRecorderRunner(io.Discard)
	if err := runDown(confPath, io.Discard, rec); err != nil {
		t.Fatalf("down on a loose conf must not refuse: %v", err)
	}
	want := []string{
		"ip link set cli0 down",
		"ip route del 127.0.0.1/32",
		"ip route del 127.0.0.1/32 metric 9100",
	}
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}
}

// This section is the ring-hash pin:
// the key ring the daemon reports the hash of is exactly the bytes it
// validated. The companion pin — the status socket never clobbers a
// non-socket file — lives in status_test.go, beside the socket it exercises.

// TestRingHashMatchesLoadedBytes pins that loadKeyRingHashed reports the
// sha256 of the exact bytes it parsed (single read), and that the read/parse
// error texts match what auth.LoadKeyRing reports so a missing or malformed ring
// reads the same as before.
func TestRingHashMatchesLoadedBytes(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := dir + "/clients.json"
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})

	raw, err := os.ReadFile(clients)
	if err != nil {
		t.Fatal(err)
	}
	wantSHA := sha256.Sum256(raw)

	ring, sha, err := loadKeyRingHashed(clients)
	if err != nil {
		t.Fatalf("loadKeyRingHashed: %v", err)
	}
	if sha != hex.EncodeToString(wantSHA[:]) {
		t.Errorf("hash = %s, want sha256 of the loaded bytes %s", sha, hex.EncodeToString(wantSHA[:]))
	}
	got := ring.IDs()
	if len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Errorf("ring ids = %v, want [alice bob]", got)
	}

	t.Run("missing ring reports the auth read error", func(t *testing.T) {
		_, _, err := loadKeyRingHashed(dir + "/absent.json")
		if err == nil || !strings.Contains(err.Error(), "auth: read key ring") {
			t.Errorf("err = %v, want it to wrap auth: read key ring", err)
		}
	})

	t.Run("malformed ring reports the auth parse error", func(t *testing.T) {
		bad := dir + "/bad.json"
		if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := loadKeyRingHashed(bad)
		if err == nil || !strings.Contains(err.Error(), "auth: parse key ring") {
			t.Errorf("err = %v, want it to wrap auth: parse key ring", err)
		}
	})
}

// TestReloadNeedsNoTempDir is the reload-safety pin.
// The validation temp file once lived beside the ring instead of $TMPDIR;
// the loader that replaced it deleted the temp file entirely — reload now parses the bytes it
// hashed, through the same loadKeyRingHashed the startup path uses — so the
// property holds by construction: no temp file exists anywhere, TMPDIR
// cannot matter, and nothing can be left beside the ring. The assertion is
// unchanged (reload succeeds with TMPDIR pointed at a nonexistent dir and the
// ring directory stays free of burrow-keyring-* artifacts); what changed is
// that it now holds because the loader writes nothing at all. The companion
// read-only-ring-directory case is TestReloadReadOnlyRingDir in
// keyring_unix_test.go, which the old temp-file design could not pass.
func TestReloadNeedsNoTempDir(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := dir + "/clients.json"
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	raw, err := os.ReadFile(clients)
	if err != nil {
		t.Fatal(err)
	}
	wantSHA := sha256.Sum256(raw)

	t.Setenv("TMPDIR", "/nonexistent")

	ring, sha, err := loadKeyRingHashed(clients)
	if err != nil {
		t.Fatalf("reload load with TMPDIR=/nonexistent: %v (reload must not depend on any temp dir)", err)
	}
	if sha != hex.EncodeToString(wantSHA[:]) {
		t.Errorf("reload hash = %s, want %s", sha, hex.EncodeToString(wantSHA[:]))
	}
	if got := ring.IDs(); len(got) != 1 || got[0] != "alice" {
		t.Errorf("reload ring ids = %v, want [alice]", got)
	}

	// The ring directory sees no loader artifact of any generation.
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "burrow-keyring-") {
			t.Errorf("temp file %q left behind in the ring directory", e.Name())
		}
	}
}

// TestDownLooseConfWarning pins the teardown-side warning: down never refuses
// the conf, but a writable-outside-root conf is surfaced on the same stderr
// the operator reads, naming the mode and owner — the same looseness `up`
// refused.
//
// Mutation: drop the warning block in runDown and the scenario below logs
// nothing on stderr.
func TestDownLooseConfWarning(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)
	alice := makeTestIdentity(t, dir, "alice")
	confPath := writeUpClientConf(t, dir, "127.0.0.1:20483", alice.seedPath, sk.pubPath, "UpCmd = true")
	if err := os.Chmod(confPath, 0o666); err != nil {
		t.Fatal(err)
	}
	recorder := newRecorderRunner(io.Discard)
	var stderr bytes.Buffer
	if err := runDown(confPath, &stderr, recorder); err != nil {
		t.Fatalf("down: %v", err)
	}
	if !strings.Contains(stderr.String(), "writable outside root") {
		t.Errorf("down on a loose conf did not surface the looseness: stderr=%q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "mode 0666") {
		t.Errorf("down warning line must name the mode: stderr=%q", stderr.String())
	}
}
