//go:build unix

package conf

import "syscall"

// oNoFollow is the open flag that fails (ELOOP) instead of following a
// trailing symlink. On platforms without the flag it is 0 and the fstat
// regular-file check in openAnchorFile still bounds what the open may touch.
const oNoFollow = syscall.O_NOFOLLOW

// oNonblock is the open flag that makes a blocking-open of a FIFO fail
// (EAGAIN) instead of parking the process; the fstat S_ISREG check in
// openAnchorFile is what actually refuses non-regular anchors.
const oNonblock = syscall.O_NONBLOCK
