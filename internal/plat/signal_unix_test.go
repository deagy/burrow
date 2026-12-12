//go:build unix

package plat

import (
	"os"
	"syscall"
	"testing"
	"time"
)

// TestWatchIdentityReloadDeliversSigusr1 keeps the reload seam honest on the
// platform that has it: the watched signal is SIGUSR1 (what the shipped unit's
// ExecReload sends) and a real SIGUSR1 reaches the caller's channel. Mutation
// named: watching any other signal, or returning false here, turns this test
// red; deleting the watch at a call site instead turns that call site's reload
// coverage red, and substituting a signal that does not exist off unix is what
// the cross build refuses to compile.
func TestWatchIdentityReloadDeliversSigusr1(t *testing.T) {
	if IdentityReloadSignal != syscall.SIGUSR1 {
		t.Fatalf("IdentityReloadSignal = %v, want syscall.SIGUSR1 on unix", IdentityReloadSignal)
	}

	ch := make(chan os.Signal, 1)
	stop, ok := WatchIdentityReload(ch)
	if !ok {
		t.Fatal("WatchIdentityReload reported no reload signal on unix")
	}
	defer stop()

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatalf("raise SIGUSR1: %v", err)
	}
	select {
	case got := <-ch:
		if got != IdentityReloadSignal {
			t.Errorf("delivered %v, want %v", got, IdentityReloadSignal)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SIGUSR1 never reached the watched channel")
	}

	// After stop, os/signal drops the registration, so a later signal must not
	// be queued for the caller: a reload that arrives after the session ended
	// must not be replayed onto whatever the caller does next.
	stop()
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatalf("raise SIGUSR1 after stop: %v", err)
	}
	select {
	case got := <-ch:
		t.Errorf("signal %v delivered after stop", got)
	case <-time.After(100 * time.Millisecond):
	}
}
