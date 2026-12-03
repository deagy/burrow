package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This section is the conf-audit pin (a blocker finding): the privileged conf audit is bound to the OPEN file — the
// descriptor whose bytes were parsed — not to a pathname state observed after
// parsing. Proven here:
//
//	(a) metadata that cannot be obtained REFUSES, where the pre-fix audit
//	    re-STATed the pathname and passed on any stat failure ("files that
//	    cannot be stat'ed are skipped");
//	(b) chmod, inode swap, or deletion of the PATHNAME after the snapshot's
//	    open does not move the governance verdict, and the parsed bytes stay
//	    the audited bytes;
//	(c) the ruled loose/leaky shapes are unchanged, the snapshot read stays
//	    bounded by maxConfBytes, and `down` still loads a loose conf without
//	    refusing (the audit placement stays at the up/serve entries).

// fakeFileInfo is an fs.FileInfo whose Sys carries no platform metadata: the
// seam that produces govOK=false without racing the kernel, mirroring what
// f.Stat can yield on a filesystem without unix ownership semantics.
type fakeFileInfo struct{}

func (fakeFileInfo) Name() string       { return "x.conf" }
func (fakeFileInfo) Size() int64        { return 1 }
func (fakeFileInfo) Mode() fs.FileMode  { return 0o600 }
func (fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (fakeFileInfo) IsDir() bool        { return false }
func (fakeFileInfo) Sys() any           { return nil }

// TestMetadataMissingRefuses pins (a): the governance view is built from
// metadata that the audit can actually rule on, and when it cannot, a
// privileged caller REFUSES instead of passing.
func TestMetadataMissingRefuses(t *testing.T) {
	// Metadata without platform stat maps to not-ok, it does not silently
	// rule "tight".
	if _, ok := governanceFromInfo("/x.conf", fakeFileInfo{}); ok {
		t.Fatal("Sys()-less metadata must map to govOK=false")
	}

	gov := governanceFile{path: "/gone/absent.conf"}
	warns, refusal := auditConfSnapshot(gov, errors.New("governance metadata unavailable"), true, true, nil)
	if refusal == nil {
		t.Fatal("missing metadata must REFUSE a privileged caller (it used to pass)")
	}
	if !errors.Is(refusal, ErrConfGovernance) {
		t.Errorf("refusal %v does not wrap ErrConfGovernance", refusal)
	}
	if !strings.Contains(refusal.Error(), "metadata") {
		t.Errorf("refusal %q must name the metadata failure", refusal)
	}
	if len(warns) != 0 {
		t.Errorf("a refusal must not also emit warnings, got %v", warns)
	}

	// Fail closed even with no hooks configured: with no metadata no verdict
	// (warn-vs-refuse) can be computed at all.
	if _, refusal := auditConfSnapshot(gov, errors.New("governance metadata unavailable"), true, false, nil); refusal == nil {
		t.Error("missing metadata must refuse even without hooks (fail closed)")
	}

	// Root-only semantics survive: off-root the audit stays a no-op.
	if warns, refusal := auditConfSnapshot(gov, errors.New("governance metadata unavailable"), false, true, nil); refusal != nil || len(warns) != 0 {
		t.Errorf("root=false must no-op: refusal=%v warns=%v", refusal, warns)
	}

	// The pathname-based wrapper: a conf path that cannot be stat'ed used to
	// PASS the gate (err != nil failed the `err == nil && conf.loose` test);
	// it now refuses.
	absent := filepath.Join(t.TempDir(), "absent.conf")
	if _, refusal := auditConfGovernance(absent, true, true, nil); refusal == nil || !errors.Is(refusal, ErrConfGovernance) {
		t.Errorf("auditConfGovernance on an unstat-able path = %v, want an ErrConfGovernance refusal", refusal)
	}

	// The snapshot loader surfaces a failed open as the same read error the
	// legacy loader used, and the flow itself does not invent a second one.
	if _, err := openConfSnapshot(absent); err == nil || !strings.Contains(err.Error(), "read") {
		t.Errorf("openConfSnapshot on a missing file = %v, want a read error", err)
	}
}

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
	if snap.govErr != nil {
		t.Fatal("snapshot must capture metadata from the open fd")
	}
	if !snap.gov.loose {
		t.Fatalf("snapshot gov = %+v, want the loose 0666 metadata", snap.gov)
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
	warns, refusal := auditConfSnapshot(snap.gov, snap.govErr, true, true, nil)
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
	mode, err := confModeFromSections(confPath, snap.sections)
	if err != nil || mode != confModeClient {
		t.Fatalf("snapshot mode = %q, %v, want client (the swapped inode keeps [Server] in this fixture, but the audited bytes must win regardless)", mode, err)
	}
	cc, err := clientConfFromSections(confPath, snap.sections)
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

	if _, refusal := auditConfSnapshot(snap.gov, snap.govErr, true, true, nil); refusal == nil || !errors.Is(refusal, ErrConfGovernance) {
		t.Errorf("audit after path deletion = %v, want the refusal the fd metadata supports (pre-fix: stat failure passed)", refusal)
	}
}

// TestRuledShapesUnchanged pins (c, first half): the loose refusal and
// leaky warning keep their ruled shapes through the fd-bound core, with the
// conf verdict taken from the open descriptor's metadata.
func TestRuledShapesUnchanged(t *testing.T) {
	dir := t.TempDir()
	writeMode := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	looseConf := writeMode("loose.conf", 0o666)
	tightConf := writeMode("tight.conf", 0o600)
	leakyKey := writeMode("id.key", 0o644)

	looseGov, err := inspectGovernanceFile(looseConf)
	if err != nil {
		t.Fatal(err)
	}
	warns, refusal := auditConfSnapshot(looseGov, nil, true, true, nil)
	if refusal == nil || !errors.Is(refusal, ErrConfGovernance) {
		t.Fatalf("loose conf with hooks must still refuse, got %v", refusal)
	}
	if !strings.Contains(refusal.Error(), "writable outside root; refusing to run root hooks") || len(warns) != 0 {
		t.Errorf("refusal shape changed: %q / warns %v", refusal, warns)
	}

	if _, refusal := auditConfSnapshot(looseGov, nil, true, false, nil); refusal != nil {
		t.Errorf("loose conf without hooks must only warn, got %v", refusal)
	}

	tightGov, err := inspectGovernanceFile(tightConf)
	if err != nil {
		t.Fatal(err)
	}
	warns, refusal = auditConfSnapshot(tightGov, nil, true, true, []string{leakyKey})
	if refusal != nil {
		t.Fatalf("tight conf must not refuse: %v", refusal)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "readable by group or other") {
		t.Errorf("leaky secret warning changed: %v", warns)
	}
}

// TestSnapshotStaysBounded pins that the fd-bound read keeps the
// maxConfBytes ceiling: the bound is enforced by the LimitReader, not only
// by the advisory stat.
func TestSnapshotStaysBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.conf")
	data := bytes.Repeat([]byte("# x\n"), maxConfBytes/4+16) // > maxConfBytes
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openConfSnapshot(p); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("oversized snapshot = %v, want a too-large refusal", err)
	}
	// The legacy loader keeps its identical cap.
	if _, err := parseINI(p); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("oversized parseINI = %v, want a too-large refusal", err)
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
	if got := cmdLines(rec.commands()); !equalLines(got, want) {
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

// TestMetadataUnavailableWrapsUnderlyingError pins the ELOOP/errno wrap: a
// conf path that cannot be stat'ed (a symlink loop) refuses with the
// underlying error named, not a bare "metadata unavailable".
//
// Mutation: drop the %v/%w wrap of the underlying stat error and the refusal
// names only the sentinel, losing the errno.
func TestMetadataUnavailableWrapsUnderlyingError(t *testing.T) {
	dir := t.TempDir()
	loop := filepath.Join(dir, "loop.conf")
	if err := os.Symlink("loop.conf", loop); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, refusal := auditConfGovernance(loop, true, true, nil)
	if refusal == nil {
		t.Fatal("a symlink loop at the conf path must REFUSE")
	}
	if !errors.Is(refusal, ErrConfGovernance) {
		t.Errorf("refusal %v does not wrap ErrConfGovernance", refusal)
	}
	if !strings.Contains(refusal.Error(), "too many levels") {
		t.Errorf("refusal %q must name the underlying ELOOP error, got: %v", refusal, refusal)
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
