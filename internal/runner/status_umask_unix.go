//go:build unix

package runner

import "syscall"

// hideSocketMode sets the process umask so a socket bound immediately after
// this call is created without group/other bits, and returns the previous
// mask for restoreSocketMode. The status socket's file is only mode-chmod'ed
// to 0600 AFTER the bind; without this, the default umask window between
// net.Listen and the Chmod exposes the socket to group/other for the length
// of that window.
func hideSocketMode() int { return syscall.Umask(0o077) }

// restoreSocketMode puts back the mask hideSocketMode returned.
func restoreSocketMode(old int) { syscall.Umask(old) }
