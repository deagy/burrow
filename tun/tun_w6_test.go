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

// TestW6dDeviceFdNotInheritedByChild proves the O_CLOEXEC bit end to end: a child
// process forked while the device is open must not see the device fd in its own
// /proc/self/fd. Without CLOEXEC the child would inherit the raw packet device.
func TestW6dDeviceFdNotInheritedByChild(t *testing.T) {
	dev := openReal(t, "bwr-inherit")
	fd := int(dev.file.Fd())

	out, err := exec.Command("ls", "-1", "/proc/self/fd").Output()
	if err != nil {
		t.Fatalf("enumerate child fds: %v", err)
	}
	for _, line := range strings.Fields(string(out)) {
		if n, err := strconv.Atoi(line); err == nil && n == fd {
			t.Errorf("device fd %d leaked into the child's fd table (O_CLOEXEC missing)", fd)
		}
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
