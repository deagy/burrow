//go:build !unix

package main

import "os"

// fileOwnerUID: unix ownership metadata (st_uid) does not exist off unix, so
// the owner cannot be known and governance callers fail closed on false
// (the same fail-closed semantics on every platform).
func fileOwnerUID(info os.FileInfo) (int, bool) { return 0, false }

// sameFileIdentity: st_ino/st_dev identity does not exist off unix, so a
// non-unix build can NEVER prove that two observations name the same object.
// The conservative answer — refuse to remove the path — is therefore the
// only honest behavior: it returns (false, errUnprovableIdentity) so the
// ownership-aware cleanup logs the reason and leaves the path alone instead
// of silently treating every path as foreign.
func sameFileIdentity(a, b os.FileInfo) (bool, error) { return false, errUnprovableIdentity }

// isConnectionRefused: a unix-domain socket cannot be dialed off unix, so a
// "refused" dial can never occur on this platform set. Returning false is
// the explicit conservative answer — the stale-socket rule only ever sees
// dial errors of other kinds (unknown network, permission), which the
// caller refuses to treat as stale.
func isConnectionRefused(err error) bool { return false }

// fileNlink: unix hard-link counts are not tracked off unix; the aliased-file
// refusal on the evidence writer is a unix hardening control, so off unix
// every file reports the single link it is named by.
func fileNlink(info os.FileInfo) uint64 { return 1 }
