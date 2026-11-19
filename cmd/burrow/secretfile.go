package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// writeSecretFile publishes data at path atomically with mode 0600.
//
// A secret is never readable at looser permissions at any point of the write:
// the bytes go to a sibling temp file created 0600 in the target's directory,
// are fsynced there, and only then move into place at path. There is no
// write-then-chmod window — the file at path is either the old content or the
// new content at its final mode, never a freshly-truncated file holding new
// bytes under stale permissions.
//
// When force is false and path already exists the write is refused atomically:
// the returned error wraps fs.ErrExist and names path, and the existing target
// is left untouched. When force is true an existing target is replaced
// atomically (a reader sees either the whole old file or the whole new one,
// never a partial file).
//
// A symlink at path is replaced, never followed: the bytes land at path as a
// regular file and the link's referent is left alone.
//
// The atomic refuse uses os.Link onto the target. link(2) fails with EEXIST when
// path exists and does not dereference path when it is a symlink, so a single
// call both refuses an existing target and leaves a symlink referent untouched.
// renameat2(RENAME_NOREPLACE) would express the same thing but is not exposed by
// the Go standard library, so os.Link is the portable stdlib recipe; this choice
// is pinned here and exercised by secretfile_test.go.
func writeSecretFile(path string, data []byte, force bool) error {
	return writePublishedFile(path, data, 0o600, force)
}

// writePublishedFile is the shared atomic-publish implementation behind
// writeSecretFile. mode is the mode of the published file. The bytes are always
// written to a 0600 temp first, so a mode looser than 0600 (the non-secret
// public-key targets) is applied only after every byte is on disk and still
// before the file is visible at path; a secret (mode 0600) is never exposed at
// looser permissions at all.
//
// The temp is named ".<base>.tmp*" so it sorts next to the target and is hidden
// from directory listings that skip dot-files; it is removed on every failure
// path so a failed publish leaves no partial artifact behind.
func writePublishedFile(path string, data []byte, mode fs.FileMode, force bool) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	// Once the temp exists, every early return removes it: a failed write never
	// leaves a half-written secret sitting in the directory.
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
	// Widen the temp to the requested mode only now that its content is
	// complete; this runs before the file is visible at path, so path never
	// shows a more-permissive file with bytes still in flight. For secrets
	// mode is already 0600 and this is skipped.
	if mode != 0o600 {
		if err := os.Chmod(tmpName, mode); err != nil {
			return fmt.Errorf("set mode of %s: %w", path, err)
		}
	}

	if force {
		// rename(2) is atomic within a directory and replaces an existing
		// path, including a symlink, without following it.
		if err := os.Rename(tmpName, path); err != nil {
			return fmt.Errorf("publish %s: %w", path, err)
		}
		published = true
		return nil
	}

	// link(2) onto the target refuses an existing path atomically and, unlike
	// an open(O_TRUNC)/write, never follows a symlink at path.
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists: %w", path, fs.ErrExist)
		}
		return fmt.Errorf("publish %s: %w", path, err)
	}
	published = true
	// The target now shares the temp's inode; drop the temp name. The content
	// and mode are already those of the final file.
	if err := os.Remove(tmpName); err != nil {
		return fmt.Errorf("remove temporary file %s: %w", tmpName, err)
	}
	return nil
}
