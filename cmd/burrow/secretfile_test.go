//go:build unix

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// secretfile_test.go pins the atomic secret-publish helper: an existing target
// is refused without --force and left byte-identical, replaced atomically with
// it, the published mode is exactly the requested one with no write-then-chmod
// window, and a symlink destination is replaced rather than followed.

// inodeOf returns the inode number of path, used to prove a refused target keeps
// its original inode (it was never opened for writing).
func inodeOf(t *testing.T, path string) uint64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	stt, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("no Stat_t for %s", path)
	}
	return stt.Ino
}

// assertOnlyFiles fails unless dir contains exactly the given names. It proves a
// failed publish left no leftover .<base>.tmp* artifact behind.
func assertOnlyFiles(t *testing.T, dir string, names ...string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(ents) != len(names) {
		got := make([]string, 0, len(ents))
		for _, e := range ents {
			got = append(got, e.Name())
		}
		t.Fatalf("dir holds %v, want exactly %v", got, names)
	}
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	for _, e := range ents {
		if !set[e.Name()] {
			t.Fatalf("dir holds unexpected entry %q (want exactly %v)", e.Name(), names)
		}
	}
}

// TestWriteSecretFileRefusesExisting pins the no-force refuse: an existing
// target is refused with an error naming the path and wrapping fs.ErrExist, the
// target keeps its exact bytes and inode, and no temp artifact survives.
func TestWriteSecretFileRefusesExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	sentinel := []byte("the original secret bytes")
	if err := os.WriteFile(path, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	before := inodeOf(t, path)

	err := writeSecretFile(path, []byte("new secret"), false)
	if err == nil {
		t.Fatal("writeSecretFile overwrote an existing target without force")
	}
	if !errors.Is(err, fs.ErrExist) {
		t.Errorf("refusal does not wrap fs.ErrExist: %v", err)
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("refusal does not name the path %q: %v", path, err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(sentinel) {
		t.Errorf("the refused target changed: got %q, want %q", got, sentinel)
	}
	if after := inodeOf(t, path); after != before {
		t.Errorf("the refused target was rewritten: inode changed %d -> %d", before, after)
	}
	assertOnlyFiles(t, dir, "secret")
}

// TestWriteSecretFileForceReplaces pins the force replace: the target's bytes
// become the new content with mode 0600, and an inherited looser mode is
// corrected to 0600 (the published mode is the helper's, never the old file's).
func TestWriteSecretFileForceReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	// Pre-existing target with the world-readable mode a write-then-chmod bug
	// would otherwise leave behind.
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := writeSecretFile(path, []byte("new secret"), true); err != nil {
		t.Fatalf("force replace: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new secret" {
		t.Errorf("force replace wrote %q, want %q", got, "new secret")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("published mode = %v, want 0600", st.Mode().Perm())
	}
	assertOnlyFiles(t, dir, "secret")
}

// TestWriteSecretFileModeAtPublish pins that a fresh secret lands at 0600 and a
// non-secret public-key target lands at 0644: the published inode carries the
// requested mode from creation (the temp is 0600 while bytes are in flight and
// is widened only for a non-0600 mode before publish), so there is no
// write-then-chmod window in which a secret is readable under looser
// permissions at its final name.
func TestWriteSecretFileModeAtPublish(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := writeSecretFile(secret, []byte("s"), false); err != nil {
		t.Fatal(err)
	}
	assertMode(t, secret, 0o600)

	pub := filepath.Join(dir, "public")
	if err := writePublishedFile(pub, []byte("p"), 0o644, false); err != nil {
		t.Fatal(err)
	}
	assertMode(t, pub, 0o644)

	// The non-secret path keeps the same refuse semantics.
	if err := writePublishedFile(pub, []byte("p2"), 0o644, false); !errors.Is(err, fs.ErrExist) {
		t.Errorf("public refuse without force = %v, want fs.ErrExist", err)
	}
}

// TestWriteSecretFileSymlinkReplaced pins that --force replaces a symlink
// destination instead of writing through it: the link is gone, the bytes are a
// regular file at the target name, and the link's referent is untouched.
func TestWriteSecretFileSymlinkReplaced(t *testing.T) {
	dir := t.TempDir()
	referent := filepath.Join(dir, "referent")
	if err := os.WriteFile(referent, []byte("referent bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(referent, link); err != nil {
		t.Fatal(err)
	}

	if err := writeSecretFile(link, []byte("new"), true); err != nil {
		t.Fatalf("force replace symlink: %v", err)
	}
	// The link itself is now a regular file, not a symlink.
	st, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		t.Error("the symlink was not replaced (still a symlink)")
	}
	got, err := os.ReadFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Errorf("link content = %q, want %q", got, "new")
	}
	// The referent was never written through.
	refBytes, err := os.ReadFile(referent)
	if err != nil {
		t.Fatal(err)
	}
	if string(refBytes) != "referent bytes" {
		t.Errorf("the symlink referent was modified: %q", refBytes)
	}
}

// TestWriteSecretFileSymlinkRefused pins that without force an existing symlink
// destination is refused without following it: the link stays a symlink and its
// referent keeps its bytes.
func TestWriteSecretFileSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	referent := filepath.Join(dir, "referent")
	if err := os.WriteFile(referent, []byte("referent bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(referent, link); err != nil {
		t.Fatal(err)
	}

	err := writeSecretFile(link, []byte("new"), false)
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("refusal = %v, want fs.ErrExist", err)
	}
	st, lerr := os.Lstat(link)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if st.Mode()&os.ModeSymlink == 0 {
		t.Error("a refused symlink write replaced the link")
	}
	refBytes, rerr := os.ReadFile(referent)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(refBytes) != "referent bytes" {
		t.Errorf("the symlink referent was modified on a refused write: %q", refBytes)
	}
}

// TestWriteSecretFileMissingDir pins that a missing parent directory fails fast
// and leaves nothing behind.
func TestWriteSecretFileMissingDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "secret")
	if err := writeSecretFile(path, []byte("x"), false); err == nil {
		t.Fatal("expected an error writing into a missing directory")
	}
}
