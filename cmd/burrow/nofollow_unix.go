//go:build unix

package main

import "syscall"

// oNoFollow is the open flag that fails (ELOOP) instead of following a
// trailing symlink. X6/L2-6 uses it so an evidence file planted as a link to
// some other file in a directory this process may write to can never be
// truncated or appended through. On platforms without the flag it is 0 and
// the fstat regular-file check in openEvidenceFile still bounds what the
// open may touch.
const oNoFollow = syscall.O_NOFOLLOW
