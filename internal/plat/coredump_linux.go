//go:build linux

package plat

import (
	"fmt"
	"syscall"
)

// SuppressCoreDump makes the process non-dumpable and lowers the core-file
// size limit to zero. Secrets are the product: the handshake derives ML-KEM
// shared secrets, session keys, and pad material that only survive their own
// erasure until a crash hands the heap to a world-readable core file on a
// multi-tenant host. Each adjustment is independent; each failure is the
// caller's to log once, never fatal here.
func SuppressCoreDump() CoreDumpPosture {
	var p CoreDumpPosture
	// syscall.Prctl is defined only on some architectures, so the prctl goes
	// through RawSyscall: three argument slots, the third unused, and the
	// errno return converted with the classic zero-check so success never
	// yields a typed-nil error inside a non-nil interface.
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); errno != 0 {
		p.DumpableErr = fmt.Errorf("prctl(PR_SET_DUMPABLE, 0): %w", syscall.Errno(errno))
	}
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
		p.CoreLimitErr = fmt.Errorf("getrlimit(RLIMIT_CORE): %w", err)
	} else if lim.Cur != 0 {
		// Lower the soft limit only: the hard limit stays untouched, so the
		// change is exactly the range that needs no privilege.
		lim.Cur = 0
		if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
			p.CoreLimitErr = fmt.Errorf("setrlimit(RLIMIT_CORE, soft=0): %w", err)
		}
	}
	return p
}

// postureValue renders one adjustment's outcome for the startup line: a
// suppressed control, or the named kernel refusal that left it unsuppressed.
func postureValue(err error) string {
	if err == nil {
		return "suppressed"
	}
	return "failed: " + err.Error()
}
