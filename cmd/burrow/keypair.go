package main

// keypair.go is the keypair staging seam: the
// identity and server keygens publish two files in sequence — the private
// seed first, the public key second. An atomic publish leaves each target
// wholly old or wholly new, but a disk failure on the SECOND publish used to
// return the error and walk away with the new private seed already in place
// beside the stale public key: a pair no peer pins and no operator chose.
// Staging captures the first target's content before any publish and, when
// the second publish fails, puts the pair back the way it was — restoring
// the captured bytes if the run replaced a file, removing the new file if
// the run created it. The cause error survives unchanged on a successful
// restore; a failed restore joins both errors.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/deagy/burrow/internal/secretfile"
)

// stagedFile is one captured publish target: its content as the run found it
// and whether it existed at all.
type stagedFile struct {
	path string
	old  []byte
	had  bool
	mode fs.FileMode
}

// stageFile captures path's current content before a publish. The mode is
// what a restore republishes with (the private targets are 0600 secrets). A
// capture failure other than "not there" refuses the run up front: without
// the old bytes there is no honest rollback if a later publish fails.
func stageFile(path string, mode fs.FileMode) (stagedFile, error) {
	old, err := os.ReadFile(path)
	switch {
	case err == nil:
		return stagedFile{path: path, old: old, had: true, mode: mode}, nil
	case errors.Is(err, fs.ErrNotExist):
		return stagedFile{path: path, mode: mode}, nil
	default:
		return stagedFile{}, fmt.Errorf("burrow: stage %s: %w", path, err)
	}
}

// restore returns cause after putting the captured state back: the old bytes
// republished atomically at the captured mode, or the file removed when this
// run created it. A restore failure is joined to cause so the operator sees
// both the failed publish and the failed undo.
func (s stagedFile) restore(cause error) error {
	if s.had {
		if err := secretfile.Write(s.path, s.old, s.mode, true); err != nil {
			return errors.Join(cause, fmt.Errorf("burrow: restore %s: %w", s.path, err))
		}
		return cause
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(cause, fmt.Errorf("burrow: restore %s: %w", s.path, err))
	}
	return cause
}
