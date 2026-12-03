//go:build unix

package conf

import (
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
