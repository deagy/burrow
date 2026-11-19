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
// duplicated rather than shared through an internal package (declined this
// cycle to keep the Phase W diff surgical; revisit if a third copy is needed).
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
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	if mode != 0o600 {
		if err := os.Chmod(tmpName, mode); err != nil {
			return fmt.Errorf("set mode of %s: %w", path, err)
		}
	}

	if force {
		if err := os.Rename(tmpName, path); err != nil {
			return fmt.Errorf("publish %s: %w", path, err)
		}
		published = true
		return nil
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
	return nil
}
