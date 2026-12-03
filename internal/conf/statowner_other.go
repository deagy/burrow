//go:build !unix

package conf

import "os"

// fileOwnerUID: unix ownership metadata (st_uid) does not exist off unix, so
// the owner cannot be known and governance callers fail closed on false.
func fileOwnerUID(info os.FileInfo) (int, bool) { return 0, false }
