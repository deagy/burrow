//go:build unix

package runner

import "syscall"

// oNoFollow is the open flag that fails (ELOOP) instead of following a
// trailing symlink. It is used so an evidence file planted as a link to
// some other file in a directory this process may write to can never be
// truncated or appended through. On platforms without the flag it is 0 and
// the fstat regular-file check in OpenEvidenceFile still bounds what the
// open may touch.
const oNoFollow = syscall.O_NOFOLLOW
