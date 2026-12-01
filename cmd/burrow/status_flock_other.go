//go:build !unix

package main

import (
	"errors"
	"os"
)

// errFlockHeld never occurs off unix: flock is a unix device, and the daemon
// (TUN, netlink, abstract sockets) only runs there anyway. The lock is a
// successful no-op off unix, matching the oNoFollow=0 precedent.
var errFlockHeld = errors.New("status lock held by another owner")

// tryFlockExclusive is a no-op off unix.
func tryFlockExclusive(*os.File) error { return nil }
