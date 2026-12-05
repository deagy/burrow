//go:build !unix

package runner

// hideSocketMode is a documented no-op off unix: umask is a unix concept, so
// Windows has no process-wide creation mask to tighten and the bind-window
// exposure cannot be closed there. The explicit Chmod(path, 0o600) after the
// bind still runs on every platform; off unix that Chmod is the only mode
// control, and it lands after the socket file exists. The status socket is a
// local diagnostic surface; the caveat is recorded here so the cross build
// does not silently claim the unix bind-window guarantee.
func hideSocketMode() int { return 0 }

// restoreSocketMode: the no-op counterpart of hideSocketMode.
func restoreSocketMode(old int) {}
