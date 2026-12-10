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

// TestKeyRingReloadPermissionDenied pins the reload path's failure report:
// when the audited read fails with a permission error, the reload failure
// line must report THAT failure — the audited read's own error, wrapped the
// way auth.LoadKeyRing wraps reads — instead of synthesising "file does not
// exist" or reopening the path unaudited to invent a diagnostic. The running
// ring must stay in service untouched.
func TestKeyRingReloadPermissionDenied(t *testing.T) {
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
