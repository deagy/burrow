//go:build unix

package main

import (
	"os"
	"syscall"
)

// fileOwnerUID reports the owning uid of info's underlying file. info comes
// from Stat/Lstat/fstat on this same machine, so on unix it always carries a
// *syscall.Stat_t; the bool is false only if it somehow does not, and callers
// fail closed on that (REVIEW-X L3-1).
func fileOwnerUID(info os.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// sameFileIdentity reports whether a and b (from Stat/Lstat of the same
// pathname at different times) name the SAME object — st_dev and st_ino
// equal — which is the ownership proof the status-socket cleanup uses (X3,
// L3-13).
func sameFileIdentity(a, b os.FileInfo) bool {
	as, ok1 := a.Sys().(*syscall.Stat_t)
	bs, ok2 := b.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && as.Dev == bs.Dev && as.Ino == bs.Ino
}
