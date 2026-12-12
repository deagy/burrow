//go:build unix

package plat

import (
	"os"
	"os/signal"
	"syscall"
)

// IdentityReloadSignal is the signal a client watches to re-read its pinned
// server-identity generation: SIGUSR1, which is what the shipped unit's
// ExecReload sends. It is deliberately not SIGHUP — SIGHUP keeps its full
// teardown meaning on the client — and it is never a shutdown signal, because
// a reload must not look like an exit to the supervisor.
const IdentityReloadSignal = syscall.SIGUSR1

// WatchIdentityReload registers c for IdentityReloadSignal and returns the
// matching stop function and true. The caller owns the channel: it must call
// stop before closing the channel, and signals that arrive after stop are
// dropped by os/signal rather than queued.
func WatchIdentityReload(c chan<- os.Signal) (stop func(), ok bool) {
	signal.Notify(c, IdentityReloadSignal)
	return func() { signal.Stop(c) }, true
}
