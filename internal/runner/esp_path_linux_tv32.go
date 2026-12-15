//go:build linux && (386 || arm)

package runner

import (
	"time"

	"golang.org/x/sys/unix"
)

// espPathRecvTimeout builds the SO_RCVTIMEO timeval for the ESP path probe on
// 32-bit linux, where unix.Timeval's Sec/Usec fields are int32. The seconds and
// microseconds are truncated exactly as the 64-bit construction does, so the
// receive timeout is identical on every linux platform (owner's ruling of
// 2026-12-14).
func espPathRecvTimeout(d time.Duration) unix.Timeval {
	return unix.Timeval{
		Sec:  int32(d / time.Second),
		Usec: int32(d % time.Second / time.Microsecond),
	}
}
