//go:build unix

package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSIGHUPLiveProcessReload is the one test that raises a real SIGHUP at
// the test process through the installed default handler: it must reach the
// reload entry point, log the success line, and swap the holder. Cancellation
// then stops the watcher, which runs signal.Stop before the test ends.
func TestSIGHUPLiveProcessReload(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	ring, ringSHA, err := LoadKeyRingHashed(clients)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}

	logbuf := &safeBuffer{}
	r := &DaemonRunner{
		Policy:  "aesgcm",
		KeyRing: NewKeyRingHolder(ring, clients, ringSHA),
		Log:     NewLockedWriter(logbuf),
	}
	ctx, cancel := context.WithCancel(context.Background())
	// The real default watcher (not the fake): this is what a deployed daemon
	// installs. The cleanup cancels and waits for the loop to return, which
	// happens only after signal.Stop has uninstalled the handler.
	done := r.watchKeyRingReloadWith(ctx, DaemonSignalWatcher)
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the SIGHUP watcher did not stop after cancellation")
		}
	})

	// Edit the ring the way an operator does, then signal this process.
	writeClientsFile(t, clients, alice, bob)
	newSHA := sha256HexFile(t, clients)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("kill self with SIGHUP: %v", err)
	}
	want := fmt.Sprintf("daemon keyring reloaded path=%s clients=2 sha256=%s", clients, newSHA)
	waitFor(t, 10*time.Second, "the reload line from the real SIGHUP handler", func() bool {
		return logHasLine(logbuf.String(), want)
	})
	if _, _, sha := r.KeyRing.Snapshot(); sha != newSHA {
		t.Errorf("holder sha256 = %s, want the reloaded bytes %s", sha, newSHA)
	}
}

// TestEvidenceFileRefusesSymlink pins the symlink guard on the shared opener every
// evidence write goes through: a trailing symlink is refused (ELOOP turned
// into the refusal) instead of followed, and a non-regular target (here
// /dev/null) is refused after the open. Both the truncate open (seed-source)
// and the append open (daemon per-session records) share the guard; without
// it a symlink planted by a directory writer aimed a root daemon's appends —
// or a seed-source's O_TRUNC — at any file on the box.
func TestEvidenceFileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "watched.log")
	if err := os.WriteFile(target, []byte("do not touch me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "evidence.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if _, err := OpenEvidenceFile(link, false); err == nil || !strings.Contains(err.Error(), "is a symlink; refusing to follow it") {
		t.Errorf("truncate open of a symlinked evidence file = %v, want the symlink refusal", err)
	}
	if _, err := OpenEvidenceFile(link, true); err == nil || !strings.Contains(err.Error(), "is a symlink; refusing to follow it") {
		t.Errorf("append open of a symlinked evidence file = %v, want the symlink refusal", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "do not touch me\n" {
		t.Errorf("the symlink's referent changed through the refused opens: %q", got)
	}

	if _, err := OpenEvidenceFile("/dev/null", true); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("append open of /dev/null = %v, want the regular-file refusal", err)
	}

	// A plain regular file still opens in both modes.
	plain := filepath.Join(dir, "plain.json")
	for _, appendMode := range []bool{false, true} {
		f, err := OpenEvidenceFile(plain, appendMode)
		if err != nil {
			t.Fatalf("open plain file (append=%v): %v", appendMode, err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestEvidenceFileRefusesHardlink pins the aliased-file guard: a second name
// for the evidence inode means the write also writes content somebody else
// pointed at that inode, so both the truncate open (seed-source) and the
// append open (daemon records) refuse nlink > 1 — and, because truncation now
// rides the verified descriptor instead of the open, the refusal arrives with
// the bystander's bytes intact. Mutations named: deleting the nlink check
// makes both refusals red (the opens succeed); moving truncation back to
// O_TRUNC on the open makes the intact-target assertion red (the truncate
// lands before any check runs).
func TestEvidenceFileRefusesHardlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "witness.log")
	if err := os.WriteFile(target, []byte("do not truncate me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dir, "evidence.json")
	if err := os.Link(target, linked); err != nil {
		t.Fatal(err)
	}

	for _, appendMode := range []bool{false, true} {
		if _, err := OpenEvidenceFile(linked, appendMode); err == nil || !strings.Contains(err.Error(), "hard links; refusing to write through an aliased file") {
			t.Errorf("open of a hardlinked evidence file (append=%v) = %v, want the aliased-file refusal", appendMode, err)
		}
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "do not truncate me\n" {
		t.Errorf("the hardlink target changed through the refused opens: %q", got)
	}

	// The checks still truncate a plain single-link file, through the fd.
	plain := filepath.Join(dir, "plain.json")
	if err := os.WriteFile(plain, []byte("stale record"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenEvidenceFile(plain, false)
	if err != nil {
		t.Fatalf("open plain file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(plain); err != nil || len(raw) != 0 {
		t.Errorf("single-link truncate open left %q (err %v), want an empty file", raw, err)
	}
}

// TestNoFollowConstIsPortable keeps the build-tag seam honest: the unix
// constant is the real O_NOFOLLOW and the fallback is 0.
func TestNoFollowConstIsPortable(t *testing.T) {
	if oNoFollow != syscall.O_NOFOLLOW {
		t.Errorf("oNoFollow = %v, want syscall.O_NOFOLLOW on unix", oNoFollow)
	}
}
