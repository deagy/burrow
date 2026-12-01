//go:build unix

package main

import "syscall"

// oNoFollow is the open flag that fails (ELOOP) instead of following a
// trailing symlink. It is used so an evidence file planted as a link to
// some other file in a directory this process may write to can never be
// truncated or appended through. On platforms without the flag it is 0 and
// the fstat regular-file check in openEvidenceFile still bounds what the
// open may touch.
const oNoFollow = syscall.O_NOFOLLOW

// oNonblock is the open flag that makes a blocking-open of a FIFO fail
// (EAGAIN) instead of parking the process; the fstat S_ISREG check in
// openAnchorFile is what actually refuses non-regular anchors.
const oNonblock = syscall.O_NONBLOCK
