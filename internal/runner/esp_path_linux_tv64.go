//go:build linux && !386 && !arm

package runner

import (
	"time"

	"golang.org/x/sys/unix"
)

// espPathRecvTimeout builds the SO_RCVTIMEO timeval for the ESP path probe on
// 64-bit linux, where unix.Timeval's Sec/Usec fields are int64. The seconds and
// microseconds are truncated exactly as the 32-bit construction does, so the
// receive timeout is identical on every linux platform (owner's ruling of
// 2026-12-14).
func espPathRecvTimeout(d time.Duration) unix.Timeval {
	return unix.Timeval{
		Sec:  int64(d / time.Second),
		Usec: int64(d % time.Second / time.Microsecond),
	}
}
