//go:build unix

package main

import (
	"errors"
	"os"
	"syscall"
)

// fileOwnerUID reports the owning uid of info's underlying file. info comes
// from Stat/Lstat/fstat on this same machine, so on unix it always carries a
// *syscall.Stat_t; the bool is false only if it somehow does not, and callers
// fail closed on that.
func fileOwnerUID(info os.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// sameFileIdentity reports whether a and b (from Stat/Lstat of the same
// pathname at different times) name the SAME object — st_dev and st_ino
// equal — which is the ownership proof the status-socket cleanup uses.
// A metadata shape that is not *syscall.Stat_t is reported as unprovable
// (fail closed) rather than a silent false, so the caller can log it.
func sameFileIdentity(a, b os.FileInfo) (bool, error) {
	as, ok1 := a.Sys().(*syscall.Stat_t)
	bs, ok2 := b.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 {
		return false, errUnprovableIdentity
	}
	return as.Dev == bs.Dev && as.Ino == bs.Ino, nil
}

// isConnectionRefused reports whether err is a connect refusal: nobody is
// listening on the socket. The platform-set match is unix-only (this file's
// build tag); non-unix builds report false explicitly.
func isConnectionRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

// fileNlink reports the hard-link count of info's inode. A count above 1
// means another name points at the same content, which the evidence-file
// writer refuses to truncate or append through. info comes from an fstat on
// unix, where the count is always present; the zero from a metadata shape
// without Stat_t cannot occur on this platform.
func fileNlink(info os.FileInfo) uint64 {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return uint64(st.Nlink)
}
