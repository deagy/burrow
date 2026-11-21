//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// seed_source_secret_test.go pins the atomic secret write: the seed file write routes through the
// atomic secret helper, so the seed lands at 0600 with no write-then-chmod
// window, and a pre-existing seed file is replaced atomically (force).

func TestWriteSeedFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seed.bin")

	// Fresh write: mode 0600 at the final name from the moment it appears.
	if err := writeSeedFile(path, []byte{0x01, 0x02, 0x03}); err != nil {
		t.Fatalf("writeSeedFile: %v", err)
	}
	assertMode(t, path, 0o600)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "\x01\x02\x03" {
		t.Errorf("seed content = %q, want %q", got, "\x01\x02\x03")
	}

	// Overwrite an existing file that was created with loose perms: the
	// published file is corrected to 0600 and holds only the new bytes.
	if err := os.WriteFile(path, []byte("old-seed"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := writeSeedFile(path, []byte("new-seed")); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	got, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-seed" {
		t.Errorf("overwritten seed = %q, want %q", got, "new-seed")
	}
	assertMode(t, path, 0o600)
	// No leftover .<base>.tmp* artifact.
	assertOnlyFiles(t, dir, "seed.bin")
}
