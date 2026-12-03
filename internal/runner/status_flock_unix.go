//go:build unix

package runner

import (
	"os"
	"syscall"
)

// errFlockHeld is the "already exclusively locked" answer: on unix it is the
// errno flock answers with when a live holder owns the lock.
var errFlockHeld = syscall.EWOULDBLOCK

// tryFlockExclusive takes a non-blocking exclusive flock on f. The lock is
// released when f is closed.
func tryFlockExclusive(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
