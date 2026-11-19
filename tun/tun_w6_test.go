//go:build linux

package tun

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// tun_w6_test.go is the Phase W6c→W6d pin for the TUN file-descriptor hygiene
// finding (review M12): the device fd and the netlink fd are opened close-on-exec,
// the device fd is non-blocking, and Close wakes a blocked Read without racing it
// onto a recycled fd number. Every test here opens a REAL device, so it is
// root-gated exactly like the rest of the real-device suite (gateAction): it
// skips off-root and fails as root if the device is unavailable.

// fdOpenFlags reads /proc/self/fdinfo/<fd> and returns its octal `flags` field.
func fdOpenFlags(t *testing.T, fd int) uint64 {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		t.Fatalf("read fdinfo for fd %d: %v", fd, err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "flags:" {
			v, err := strconv.ParseUint(f[1], 8, 64)
			if err != nil {
				t.Fatalf("parse fdinfo flags %q: %v", f[1], err)
			}
			return v
		}
	}
	t.Fatalf("no flags line in fdinfo for fd %d", fd)
	return 0
}

// TestW6dDeviceFdIsCloexecNonblock asserts the wrapped device fd carries
// O_CLOEXEC (so no `ip`/hook child inherits the plaintext packet device) and
// O_NONBLOCK (so the Go runtime poller owns it and Close wakes a blocked read).
func TestW6dDeviceFdIsCloexecNonblock(t *testing.T) {
	dev := openReal(t, "bwr-flags")
	flags := fdOpenFlags(t, int(dev.file.Fd()))
	if flags&uint64(syscall.O_CLOEXEC) == 0 {
		t.Errorf("device fd flags = %#o, missing O_CLOEXEC (%#o)", flags, syscall.O_CLOEXEC)
	}
	if flags&uint64(syscall.O_NONBLOCK) == 0 {
		t.Errorf("device fd flags = %#o, missing O_NONBLOCK (%#o)", flags, syscall.O_NONBLOCK)
	}
}

// childFdIdentity is one (st_dev, st_ino) identity plus the path a child
// reported it at, from `stat -L` (which dereferences the /proc/self/fd
// symlink, so the identity is the TARGET file's, not procfs').
type childFdIdentity struct {
	path     string
	dev, ino uint64
}

// childFdIdentities enumerates every descriptor of a freshly forked child of
// the test process (with extra fds passed through ExtraFiles) and returns
// each one's target identity.
func childFdIdentities(t *testing.T, extraFiles []*os.File) []childFdIdentity {
	t.Helper()
	if _, err := exec.LookPath("stat"); err != nil {
		t.Skipf("stat(1) unavailable, cannot compare descriptor targets: %v", err)
	}
	c := exec.Command("sh", "-c", `for f in /proc/self/fd/*; do stat -L -c "%n %d %i" "$f" 2>/dev/null; done`)
	c.ExtraFiles = extraFiles
	out, err := c.Output()
	if err != nil {
		t.Fatalf("enumerate child fd identities: %v", err)
	}
	var got []childFdIdentity
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		dev, err1 := strconv.ParseUint(f[1], 10, 64)
		ino, err2 := strconv.ParseUint(f[2], 10, 64)
		if err1 != nil || err2 != nil {
			continue // unparseable identity: not in our inode space
		}
		got = append(got, childFdIdentity{path: f[0], dev: dev, ino: ino})
	}
	if len(got) == 0 {
		t.Fatalf("child reported no stat-able fds (output: %q)", out)
	}
	return got
}

// fdTargetIdentity is the (st_dev, st_ino) identity of the file an fd of
// THIS process points at — the identity the child comparison uses.
func fdTargetIdentity(t *testing.T, fd int) (dev, ino uint64) {
	t.Helper()
	fi, err := os.Stat(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		t.Fatalf("stat target of fd %d: %v", fd, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("fd %d: metadata carries no Stat_t", fd)
	}
	return uint64(st.Dev), st.Ino
}

// TestW6dDeviceFdNotInheritedByChild (rewritten by X5, L4-18) proves the
// O_CLOEXEC bit end to end by descriptor TARGET identity (st_dev, st_ino),
// not fd number: numbers are recycled the moment CLOEXEC does its job, so
// the historic number-based check reported an unrelated inherited pipe as a
// leak. Observation gate for the detector itself: a deliberately
// CLOEXEC-free duplicate handed over through ExtraFiles — real inheritance
// — MUST be found by the same identity comparison.
func TestW6dDeviceFdNotInheritedByChild(t *testing.T) {
	dev := openReal(t, "bwr-inherit")
	fd := int(dev.file.Fd())

	// Positive control: dup(2) never sets CLOEXEC, and exec.Cmd clears it on
	// ExtraFiles children anyway — so this target must show up in the child.
	inherited, err := syscall.Dup(fd)
	if err != nil {
		t.Fatalf("dup device fd: %v", err)
	}
	defer func() { _ = syscall.Close(inherited) }()

	identities := childFdIdentities(t, []*os.File{os.NewFile(uintptr(inherited), "dup-device")})

	dev_, ino := fdTargetIdentity(t, fd)
	var sawInherited bool
	for _, id := range identities {
		if id.dev == dev_ && id.ino == ino {
			if strings.HasSuffix(id.path, "/"+strconv.Itoa(fd)) {
				// Present at the device's own number in the child: the
				// device fd itself leaked (O_CLOEXEC missing).
				t.Errorf("device fd (dev %d ino %d) present in child at fd %s (O_CLOEXEC missing)", dev_, ino, id.path)
			}
			sawInherited = true
		}
	}
	if !sawInherited {
		t.Errorf("detector blind: the deliberately-inherited dup of the device (dev %d ino %d) was not found in the child", dev_, ino)
	}
}

// TestW6dCloseWakesBlockedRead parks a Read in the poller with no traffic
// pending, then Closes from another goroutine and asserts the Read wakes inside
// the read window. This is the "Close can't race an in-flight syscall onto a
// recycled fd and blocked reads wake on close" half of M12; the -race detector
// (run with -count=100) covers the concurrency.
func TestW6dCloseWakesBlockedRead(t *testing.T) {
	dev := openReal(t, "bwr-rdclose")

	woken := make(chan error, 1)
	go func() {
		_, err := dev.Read(make([]byte, 65535))
		woken <- err
	}()
	// Give the reader time to enter the poller before Close runs.
	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	if err := dev.Close(); err != nil {
		t.Logf("Close returned: %v", err)
	}
	select {
	case err := <-woken:
		if err == nil {
			t.Errorf("blocked Read returned no error after Close")
		}
		if elapsed := time.Since(start); elapsed > readWindow {
			t.Errorf("Read woke after %s, want within %s", elapsed, readWindow)
		}
	case <-time.After(readWindow):
		t.Fatalf("blocked Read did not wake within %s of Close", readWindow)
	}
}
