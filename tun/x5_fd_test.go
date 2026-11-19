//go:build linux

package tun

// x5_fd_test.go (X5): the StopIO keeper is the one descriptor X3 added to
// the device's fd set, and the M12 rule is that NO burrow descriptor may
// reach a hook child. It is created with F_DUPFD_CLOEXEC; this asserts the
// flag directly and the no-inheritance end-to-end by descriptor IDENTITY,
// the same method L4-18 prescribes (numbers are recycled, identities are
// not). Root-gated exactly like the rest of the real-device suite.

import (
	"os"
	"syscall"
	"testing"
)

// TestX5KeeperFdNotInheritedByChild opens a real device, splits it with
// StopIO, and proves the keeper fd (a) carries O_CLOEXEC in its own fdinfo
// and (b) is absent from a forked child's fd table by identity.
// Observation gate: a CLOEXEC-free dup handed to the child through
// ExtraFiles — real inheritance — MUST be found by the same scan, and its
// parent-side copy is CLOEXEC'd so the child's expected keeper-identity
// count is exactly one; the keeper leaking through exec would make it two.
func TestX5KeeperFdNotInheritedByChild(t *testing.T) {
	dev := openReal(t, "b5x-keeper")
	if err := dev.StopIO(); err != nil {
		t.Fatalf("StopIO: %v", err)
	}
	dev.mu.Lock()
	keeper := dev.keeper
	dev.mu.Unlock()
	if keeper < 0 {
		t.Skipf("StopIO degraded to destroy here (no keeper): %v", dev.Close())
	}

	if flags := fdOpenFlags(t, keeper); flags&uint64(syscall.O_CLOEXEC) == 0 {
		t.Errorf("keeper fd flags = %#o, missing O_CLOEXEC (%#o)", flags, syscall.O_CLOEXEC)
	}

	inherited, err := syscall.Dup(keeper)
	if err != nil {
		t.Fatalf("dup keeper fd: %v", err)
	}
	defer func() { _ = syscall.Close(inherited) }()
	if _, _, e := syscall.RawSyscall(syscall.SYS_FCNTL, uintptr(inherited), uintptr(syscall.F_SETFD), uintptr(syscall.FD_CLOEXEC)); e != 0 {
		t.Fatalf("set CLOEXEC on parent-side dup: %v", e)
	}

	identities := childFdIdentities(t, []*os.File{os.NewFile(uintptr(inherited), "dup-keeper")})

	kdev, kino := fdTargetIdentity(t, keeper)
	hits := 0
	for _, id := range identities {
		if id.dev == kdev && id.ino == kino {
			hits++
		}
	}
	if hits == 0 {
		t.Errorf("detector blind: the ExtraFiles dup of the keeper (dev %d ino %d) was not found in the child", kdev, kino)
	}
	if hits > 1 {
		t.Errorf("keeper identity appears %d times in child, want 1 (the ExtraFiles copy only): the keeper itself leaked past O_CLOEXEC", hits)
	}
}
