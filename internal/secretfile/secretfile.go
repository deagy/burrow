// Package secretfile publishes files atomically with a guaranteed mode.
//
// This is the single implementation of the atomic-publish helper that
// cmd/burrow and pkg/seedlayer each carried as a near-clone. The fold keeps
// both packages' load-bearing controls — temp-first 0600 writes, fsync,
// fchmod-before-close, refuse-or-replace publish, and post-publish inode
// identity — in one place so the two call sites cannot drift again. An
// internal package keeps both properties the duplication was written to
// protect: the implementation stays stdlib-only and pkg/seedlayer imports
// no CLI code (the internal/ edge stays inside this module).
package secretfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// WriteSecret publishes data at path atomically with mode 0600.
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
// never a partial file). A failed publish never modifies the target and leaves
// no temp artifact behind.
//
// A symlink at path is replaced, never followed: the bytes land at path as a
// regular file and the link's referent is left alone.
func WriteSecret(path string, data []byte, force bool) error {
	return Write(path, data, 0o600, force)
}

// Write publishes data at path atomically with the given mode. WriteSecret is
// this function pinned to 0600; use Write when the target is a non-secret
// file (the public-key targets at 0644).
//
// The bytes are always written to a 0600 temp first, so a mode looser than
// 0600 is applied only after every byte is on disk and still before the file
// is visible at path; a secret (mode 0600) is never exposed at looser
// permissions at all.
//
// The temp is named ".<base>.tmp*" so it sorts next to the target and is
// hidden from directory listings that skip dot-files; it is removed on every
// failure path so a failed publish leaves no partial artifact behind.
//
// force selects the publish primitive. With force the temp is renamed onto
// path: rename(2) is atomic within a directory and replaces an existing path,
// including a symlink, without following it. Without force the temp is
// hard-linked onto path: link(2) refuses an existing path atomically (EEXIST,
// wrapped as fs.ErrExist) and does not dereference a symlink there, so a
// single call both refuses an existing target and leaves a symlink referent
// untouched. renameat2(RENAME_NOREPLACE) would express the same thing but is
// not exposed by the Go standard library, so os.Link is the portable stdlib
// recipe; this choice is pinned here and exercised by the unix tests.
//
// Two controls make the publish race-safe in a directory another user can
// write to (no sticky bit): the final mode is set with fchmod on the temp's
// OWN descriptor before the descriptor closes — a chmod by path would follow
// a symlink swapped onto the temp name and put the published mode on some
// unrelated file the attacker chose — and after the publish the file at path
// must still be the very inode that was written (st_dev+st_ino identity, the
// same comparison the status-socket owner check makes), so a symlink or file
// swapped in between close and publish cannot publish someone else's content
// under this call's success return. os.SameFile is that identity check.
func Write(path string, data []byte, mode fs.FileMode, force bool) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp")
	if err != nil {
		// The refusal names the operator's target path, not the directory
		// alone and never the hidden temp file's name: the target is what the
		// operator typed.
		return fmt.Errorf("create temporary file for %s: %w", path, targetCause(err))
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
		return fmt.Errorf("write %s: %w", path, targetCause(err))
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", path, targetCause(err))
	}
	// Widen the temp to the requested mode through its own descriptor, before
	// the fd closes and long before the file is visible at path. For secrets
	// mode is already 0600 and this is skipped.
	if mode != 0o600 {
		if err := tmp.Chmod(mode); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("set mode of %s: %w", path, targetCause(err))
		}
	}
	// Identity of the inode everything below must end up publishing.
	written, err := tmp.Stat()
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("identify %s: %w", path, targetCause(err))
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, targetCause(err))
	}
	if publishTestHook != nil {
		publishTestHook(tmpName, path)
	}

	if force {
		// rename(2) is atomic within a directory and replaces an existing
		// path, including a symlink, without following it.
		if err := os.Rename(tmpName, path); err != nil {
			return fmt.Errorf("publish %s: %w", path, targetCause(err))
		}
		published = true
		return verifyPublishedIdentity(path, written)
	}

	// link(2) onto the target refuses an existing path atomically and, unlike
	// an open(O_TRUNC)/write, never follows a symlink at path.
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists: %w", path, fs.ErrExist)
		}
		return fmt.Errorf("publish %s: %w", path, targetCause(err))
	}
	published = true
	if cleanupTestHook != nil {
		cleanupTestHook(tmpName, path)
	}
	// The identity check runs immediately after the publish and before the
	// temp-name cleanup: its outcome is the publish's verdict and must never
	// be replaced or masked by a cleanup failure. A cleanup failure is
	// reported alongside it (joined when the verification also failed) rather
	// than discarding it.
	verifyErr := verifyPublishedIdentity(path, written)
	// The target now shares the temp's inode; drop the temp name. The content
	// and mode are already those of the final file.
	if err := os.Remove(tmpName); err != nil {
		cleanupErr := fmt.Errorf("publish %s: temp cleanup failed: %w", path, targetCause(err))
		if verifyErr != nil {
			return errors.Join(verifyErr, cleanupErr)
		}
		return cleanupErr
	}
	return verifyErr
}

// verifyPublishedIdentity checks that the file now living at path is the inode
// that was written and fsynced above. The entry at path is examined with Lstat,
// not Stat: a symlink planted at path after the publish must be judged as the
// symlink itself, never followed to whatever it points at — following would let
// a symlink whose referent happens to share the written inode satisfy the
// check. A mismatch means the temp name or the target was swapped between the
// close and the publish, so what reached path is not what this call wrote — the
// publish REFUSES rather than report success on an attacker's file.
func verifyPublishedIdentity(path string, written os.FileInfo) error {
	pub, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("publish %s: verify: %w", path, err)
	}
	// A symlink at path is never the file that was written: reject it outright
	// rather than letting it satisfy the check, whether its referent shares the
	// written inode or the link's own inode number reuses the written file's
	// after the temp name was removed. Judge the entry as it stands.
	if pub.Mode()&os.ModeSymlink != 0 || !os.SameFile(written, pub) {
		return fmt.Errorf("publish %s: the published file is not the file that was written", path)
	}
	return nil
}

// targetCause returns cause in a form whose printed text never echoes the
// hidden temp file's name. The temp's syscall errors carry that name in their
// own text — os.LinkError prints "op old -> new" with old being the temp, and
// fs.PathError prints "op path" with path being the temp — while contract §8
// requires file errors to name the target path the operator typed, never the
// temp file. The returned error prints "<op>: <reason>" instead and keeps the
// original as its unwrap target, so errors.Is/errors.As still traverse to the
// syscall cause unchanged.
func targetCause(cause error) error {
	var linkErr *os.LinkError
	var pathErr *fs.PathError
	switch {
	case errors.As(cause, &linkErr):
		return &causeText{op: linkErr.Op, reason: linkErr.Err, cause: cause}
	case errors.As(cause, &pathErr):
		return &causeText{op: pathErr.Op, reason: pathErr.Err, cause: cause}
	default:
		return cause
	}
}

// causeText prints a syscall cause as "<op>: <reason>" without the temp file's
// name that fs.PathError and os.LinkError carry, and Unwrap hands back the
// original error so errors.Is/errors.As traverse through it to the syscall
// cause.
type causeText struct {
	op     string
	reason error
	cause  error
}

func (e *causeText) Error() string { return fmt.Sprintf("%s: %s", e.op, e.reason) }

func (e *causeText) Unwrap() error { return e.cause }

// publishTestHook, when non-nil, runs once per publish between closing the
// temp and the publish primitive. Tests use it to stage the symlink-swap race
// (swap the temp name behind the publish) deterministically, at the exact
// window the fchmod and identity controls are there to close. Production
// leaves it nil.
var publishTestHook func(tmpName, path string)

// cleanupTestHook, when non-nil, runs once per non-force publish between the
// publish primitive succeeding and the post-publish identity check and temp
// cleanup. Tests use it to stage the post-publish window deterministically —
// a cleanup that fails, or a publication target swapped after the link — at
// the exact window those controls are there to guard. Production leaves it
// nil.
var cleanupTestHook func(tmpName, path string)
