// coredump.go is the startup core-dump suppression seam: every long-lived
// process that holds session secrets (the daemon, an authenticated or one-shot
// dial, and the conf/flag `up` client) calls SuppressCoreDump once at startup
// and logs the single outcome line. The point is the crash path: a core file
// inherits the heap, and the heap holds the handshake's shared secrets, the
// derived keys, and the pad material. The two platform files carry the
// syscalls (linux) and the no-op (everywhere else); the line shape lives here
// so every call site prints byte-identically.
package plat

import "fmt"

// CoreDumpPosture reports the outcome of SuppressCoreDump's two startup
// adjustments, one field per control. A nil error means the adjustment took
// effect (or, off linux, that no adjustment exists to attempt — postureValue
// says which); a non-nil error names the failure the caller must log.
// Best-effort by contract: neither failure is fatal — a hardened posture that
// a constrained kernel refuses must not stop the tunnel.
type CoreDumpPosture struct {
	// DumpableErr is the error from PR_SET_DUMPABLE=0, the prctl that makes
	// the process non-dumpable so a post-crash core carries no secret pages.
	DumpableErr error
	// CoreLimitErr is the error from lowering the RLIMIT_CORE soft limit to
	// zero, which stops a core file from being written at all. Lowering a
	// soft limit needs no privilege, so a non-nil error here is a real
	// kernel refusal, not a missing capability.
	CoreLimitErr error
}

// LogLine renders the one startup outcome line naming both controls and both
// results. It is one line per process by construction: every call site writes
// exactly this string to its stderr at startup, and each syscall's failure
// text rides along in its field.
func (p CoreDumpPosture) LogLine() string {
	return fmt.Sprintf("core-dump suppression: PR_SET_DUMPABLE=%s RLIMIT_CORE=%s",
		postureValue(p.DumpableErr), postureValue(p.CoreLimitErr))
}
