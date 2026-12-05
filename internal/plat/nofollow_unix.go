//go:build unix

package plat

import "syscall"

// NoFollow is the open flag that fails (ELOOP) instead of following a
// trailing symlink. On platforms without the flag it is 0 and the fstat
// regular-file check at the caller still bounds what the open may touch.
// Callers that rely on this seam: the conf trust-anchor open, the runner
// evidence-file open (an evidence file planted as a link to some other file
// in a writable directory can never be truncated or appended through), and
// the status-lock open.
const NoFollow = syscall.O_NOFOLLOW

// Nonblock is the open flag that makes a blocking-open of a FIFO fail
// (EAGAIN) instead of parking the process; the fstat S_ISREG check at the
// caller is what actually refuses non-regular anchors.
const Nonblock = syscall.O_NONBLOCK
