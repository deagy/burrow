package seedlayer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// writeSecretFile publishes data at path atomically with the given mode.
//
// This is seedlayer's own copy of the atomic-publish helper that cmd/burrow
// also carries. The two packages have no dependency edge on purpose: seedlayer
// stays stdlib-only and importable without the CLI, so the implementation is
// duplicated rather than shared through an internal package (duplication was
// accepted to keep the change surgical; revisit if a third copy is needed).
//
// The bytes are written to a sibling temp file created 0600, fsynced, and only
// then moved into place, so a secret (mode 0600) is never readable under looser
// permissions at any point of the write, and a non-secret target (the public
// key, mode 0644) is widened to its final mode only after every byte is on disk
// and before the file is visible at path. There is no write-then-chmod window.
//
// force selects the publish primitive: with force the temp is renamed onto path
// (atomic replace, never following a symlink at path); without force the temp is
// hard-linked onto path, which refuses an existing path atomically and likewise
// never follows a symlink at path. A non-nil error wraps fs.ErrExist when an
// existing target is refused, and the temp is removed on every failure path.
//
// Two controls make the publish race-safe in a directory another user can
// write to (no sticky bit): the final mode is set with fchmod on the temp's OWN
// descriptor before that descriptor closes — a chmod by path would follow a
// symlink swapped onto the temp name and put the published mode on some
// unrelated file the attacker chose — and after the publish the file at path
// must still be the very inode that was written (os.SameFile identity), so a
// symlink or file swapped in between close and publish cannot publish someone
// else's content under this call's success return.
func writeSecretFile(path string, data []byte, mode fs.FileMode, force bool) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	published := false
	defer func() {
		if !published {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if mode != 0o600 {
		if err := tmp.Chmod(mode); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("set mode of %s: %w", path, err)
		}
	}
	// Identity of the inode everything below must end up publishing.
	written, err := tmp.Stat()
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("identify temporary file %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	if publishTestHook != nil {
		publishTestHook(tmpName, path)
	}

	if force {
		if err := os.Rename(tmpName, path); err != nil {
			return fmt.Errorf("publish %s: %w", path, err)
		}
		published = true
		return verifyPublishedIdentity(path, written)
	}
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists: %w", path, fs.ErrExist)
		}
		return fmt.Errorf("publish %s: %w", path, err)
	}
	published = true
	if err := os.Remove(tmpName); err != nil {
		return fmt.Errorf("remove temporary file %s: %w", tmpName, err)
	}
	return verifyPublishedIdentity(path, written)
}

// verifyPublishedIdentity checks that the file now living at path is the inode
// that was written and fsynced above. A mismatch means the temp name or the
// target was swapped between the close and the publish, so what reached path is
// not what this call wrote — the publish REFUSES rather than report success on
// an attacker's file.
func verifyPublishedIdentity(path string, written os.FileInfo) error {
	pub, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("publish %s: verify: %w", path, err)
	}
	if !os.SameFile(written, pub) {
		return fmt.Errorf("publish %s: the published file is not the file that was written", path)
	}
	return nil
}

// publishTestHook, when non-nil, runs once per publish between closing the
// temp and the publish primitive. Tests use it to stage the symlink-swap race
// (swap the temp name behind the publish) deterministically, at the exact
// window the fchmod and identity controls are there to close. Production
// leaves it nil.
var publishTestHook func(tmpName, path string)
