//go:build unix

package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/auth"
)

// TestKeyRingReloadPropagatesOpenError pins the reload path's failure report:
// when the audited read fails on the holder's path, the reload failure line
// must report THAT failure — the error the audited read recorded for this very
// path, wrapped the way auth.LoadKeyRing wraps reads — instead of synthesising
// "file does not exist" or reopening the path unaudited to invent a
// diagnostic. The running ring must stay in service untouched.
//
// The failure is produced by removing the directory that holds the ring, so
// the open fails the same way for root and non-root and the pinned text holds
// on both gate axes. A chmod-0o000 precondition does not: root bypasses DAC
// permission bits, the audited read then succeeds, and the same test passes
// for a reason that has nothing to do with what it claims to pin.
func TestKeyRingReloadPropagatesOpenError(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "ring-dir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(sub, "clients.json")
	writeClientsFile(t, clients, alice)

	ring, ringSHA, err := LoadKeyRingHashed(clients)
	if err != nil {
		t.Fatal(err)
	}
	logBuf := &safeBuffer{}
	r := &DaemonRunner{
		Policy:  "aesgcm",
		KeyRing: NewKeyRingHolder(ring, clients, ringSHA),
		Log:     NewLockedWriter(logBuf),
	}

	if err := os.RemoveAll(sub); err != nil {
		t.Fatal(err)
	}

	r.ReloadKeyRing()

	want := fmt.Sprintf("daemon keyring reload failed path=%s: auth: read key ring: open %s: no such file or directory", clients, clients)
	if !logHasLine(logBuf.String(), want) {
		t.Fatalf("reload failure line must name the audited read's failure at the path:\nhave: %q\nwant line: %q", logBuf.String(), want)
	}
	// The synthesised fallback is the failure this pin exists to prevent: it
	// drops the path and the operation, and it is what a reader of the old
	// code produced for every cause.
	if strings.Contains(logBuf.String(), "file does not exist") {
		t.Fatalf("an open failure must not be reported as the synthesised fallback: %q", logBuf.String())
	}
	// The running ring is untouched: same generation, same accepted bytes.
	gotRing, gotPath, gotSHA := r.KeyRing.Snapshot()
	if gotRing != ring || gotPath != clients || gotSHA != ringSHA {
		t.Fatalf("failed reload must leave the holder untouched: got %p/%s/%s", gotRing, gotPath, gotSHA)
	}
}

// TestKeyRingReloadPermissionDenied pins the cause reload failures are most
// often reported for in the field: a ring the daemon may stat but not read is
// reported with its own "permission denied" text, never as "file does not
// exist". It runs unprivileged only — root ignores the mode bits, so on the
// rooted gate axis the 0o000 precondition cannot be created at all, and that
// axis is covered by the open-error pin above.
func TestKeyRingReloadPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses DAC permission bits, so a 0o000 file is readable and the precondition cannot be created")
	}
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)

	ring, ringSHA, err := LoadKeyRingHashed(clients)
	if err != nil {
		t.Fatal(err)
	}
	logBuf := &safeBuffer{}
	r := &DaemonRunner{
		Policy:  "aesgcm",
		KeyRing: NewKeyRingHolder(ring, clients, ringSHA),
		Log:     NewLockedWriter(logBuf),
	}

	if err := os.Chmod(clients, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(clients, 0o600) })

	r.ReloadKeyRing()

	want := fmt.Sprintf("daemon keyring reload failed path=%s: auth: read key ring: open %s: permission denied", clients, clients)
	if !logHasLine(logBuf.String(), want) {
		t.Fatalf("reload failure line must name the permission failure at the path:\nhave: %q\nwant line: %q", logBuf.String(), want)
	}
	if strings.Contains(logBuf.String(), "file does not exist") {
		t.Fatalf("a permission failure must not be reported as not-found: %q", logBuf.String())
	}
	// The running ring is untouched: same generation, same accepted bytes.
	gotRing, gotPath, gotSHA := r.KeyRing.Snapshot()
	if gotRing != ring || gotPath != clients || gotSHA != ringSHA {
		t.Fatalf("failed reload must leave the holder untouched: got %p/%s/%s", gotRing, gotPath, gotSHA)
	}
}

// TestKeyRingReloadMissingFile pins that the genuine not-found case keeps
// reporting not-found — with the exact text auth.LoadKeyRing produces for the
// same path — without the reload ever reopening the path. Pre-fix the reload
// reopened to diagnose; this test refuses the reopen (it can observe a
// different file state than the audited read did).
func TestKeyRingReloadMissingFile(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)

	ring, ringSHA, err := LoadKeyRingHashed(clients)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(clients); err != nil {
		t.Fatal(err)
	}
	// The reference text: how auth.LoadKeyRing wraps the read failure for
	// the vanished path. The reload must report exactly this without calling
	// LoadKeyRing itself.
	_, loadErr := auth.LoadKeyRing(clients)
	if loadErr == nil {
		t.Fatal("expected LoadKeyRing to fail on the removed path")
	}
	logBuf := &safeBuffer{}
	r := &DaemonRunner{
		Policy:  "aesgcm",
		KeyRing: NewKeyRingHolder(ring, clients, ringSHA),
		Log:     NewLockedWriter(logBuf),
	}

	r.ReloadKeyRing()

	want := fmt.Sprintf("daemon keyring reload failed path=%s: %v", clients, loadErr)
	if !logHasLine(logBuf.String(), want) {
		t.Fatalf("reload of a vanished ring must keep the pinned not-found line:\nhave: %q\nwant line: %q", logBuf.String(), want)
	}
	gotRing, gotPath, gotSHA := r.KeyRing.Snapshot()
	if gotRing != ring || gotPath != clients || gotSHA != ringSHA {
		t.Fatalf("failed reload must leave the holder untouched: got %p/%s/%s", gotRing, gotPath, gotSHA)
	}
}
