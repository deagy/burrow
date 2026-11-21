//go:build !unix

package main

import "os"

// fileOwnerUID: unix ownership metadata (st_uid) does not exist off unix, so
// the owner cannot be known and governance callers fail closed on false
// (the same fail-closed semantics on every platform).
func fileOwnerUID(info os.FileInfo) (int, bool) { return 0, false }

// sameFileIdentity: st_ino identity does not exist off unix, so the
// status-socket cleanup never unlinks a path it cannot prove it owns — the
// conservative answer on platforms where unix sockets do not bind anyway.
func sameFileIdentity(a, b os.FileInfo) bool { return false }
