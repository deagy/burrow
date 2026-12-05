//go:build linux

package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	// probeCIDR is the address space the real-device tests assign to the test
	// interface. Nothing else in the repo uses 10.254.99.0/24 (the root suite in
	// cmd/burrow drives 10.77.0.0/24 and 10.78.0.0/24), so the root suites can run
	// in parallel without fighting over the host's route table.
	probeCIDR = "10.254.99.1/24"

	// probeHost is an address inside probeCIDR that no host interface owns. A UDP
	// datagram to it is routed out through the test interface — TUN interfaces are
	// NOARP, so the kernel emits the packet immediately — which is how these tests
	// get a packet into the device's read queue.
	probeHost = "10.254.99.2"
	probePort = "45678"

	// readWindow bounds every real-device Read. The kernel queues the probe packet
	// as soon as the datagram is sent, so a read that does not return inside this
	// window is a regression, not a slow machine.
	readWindow = 3 * time.Second

	// probeMark is the payload marker the read-back assertions look for.
	probeMark = "burrow-tun-probe"
)

// gateAction is the root gate's decision for a failed Open: "skip" when the
// environment cannot host a TUN device at all, "fail" when a device was expected
// to work and did not.
//
// The two branches must stay separate:
//
//   - ENOENT (no /dev/net/tun node, the usual shape of a rootless container that
//     runs its tests as root) means there is no device to exercise for anyone, so
//     the honest answer is a skip with a reason.
//   - EPERM/EACCES means the node is there and TUNSETIFF refused CAP_NET_ADMIN.
//     Unprivileged that is the documented skip condition; running as root it means
//     the environment promised root without the capability, and a root-gated suite
//     must fail loudly instead of reporting a green run it never performed.
//
// root is a parameter rather than an os.Geteuid call inside, so
// TestOpenGateDecisions can pin every branch without changing the test process's
// privileges. tun/tun_test.go and the root-gated up-flow test in
// cmd/burrow/up_test.go both gate on tun.Open and keep the same decision table.
func gateAction(err error, root bool) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "skip"
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		if root {
			return "fail"
		}
		return "skip"
	default:
		return "fail"
	}
}

// TestOpenGateDecisions pins the gate's branch logic against synthesized errors,
// which is the only way to prove the ENOENT and the as-root EPERM branches
// independently of the privileges and the device node of the machine running the
// suite.
func TestOpenGateDecisions(t *testing.T) {
	cases := []struct {
		name string
		err  error
		root bool
		want string
	}{
		{"device node absent, unprivileged", &fs.PathError{Op: "open", Path: "/dev/net/tun", Err: syscall.ENOENT}, false, "skip"},
		{"device node absent, root", syscall.ENOENT, true, "skip"},
		{"device node absent, wrapped, root", fmt.Errorf("open tun: %w", os.ErrNotExist), true, "skip"},
		{"capability denied, unprivileged", syscall.EPERM, false, "skip"},
		{"capability denied, root", syscall.EPERM, true, "fail"},
		{"node not readable, unprivileged", syscall.EACCES, false, "skip"},
		{"node not readable, root", syscall.EACCES, true, "fail"},
		{"capability denied, wrapped, root", fmt.Errorf("TUNSETIFF: %w", syscall.EPERM), true, "fail"},
		{"anything else, root", syscall.EINVAL, true, "fail"},
		{"anything else, unprivileged", syscall.EINVAL, false, "fail"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := gateAction(tc.err, tc.root); got != tc.want {
				t.Errorf("gateAction(%v, root=%v) = %q, want %q", tc.err, tc.root, got, tc.want)
			}
		})
	}
}

// rootAxisEnv is the root-axis switch: with
// BURROW_REQUIRE_ROOT=1 every skip of the root-requiring axis becomes a
// failure, so a CI runner where the rooted suite silently never ran cannot
// report green. The twin of rootAxisEnv in cmd/burrow/helpers_test.go; the
// two tables keep moving together, exactly like gateAction/tunGateAction.
const rootAxisEnv = "BURROW_REQUIRE_ROOT"

// requireRootRequested reports whether the process was asked to fail closed
// on the root axis.
func requireRootRequested() bool { return os.Getenv(rootAxisEnv) == "1" }

// rootAxisAction is gateAction with the root-axis override applied: a "skip"
// verdict plus BURROW_REQUIRE_ROOT=1 means the axis was required and the
// environment will not run it — a failure, not a skip.
func rootAxisAction(err error, root, requireRoot bool) string {
	if action := gateAction(err, root); action == "skip" && requireRoot {
		return "fail"
	} else {
		return action
	}
}

// rootAxisSkipAction is the override-table entry for root-axis prerequisites
// a test checks DIRECTLY — stat(1)/unshare availability, running as root, the
// StopIO keeper existing — where there is no Open error to feed gateAction.
// The verdict comes from the switch alone: an absent prerequisite is a "skip"
// when the axis is optional and a "fail" when it was required.
// TestRootAxisActions pins both rows.
func rootAxisSkipAction(requireRoot bool) string {
	if requireRoot {
		return "fail"
	}
	return "skip"
}

// skipOrFatalOnRootAxis routes every non-Open root-axis skip in this package
// through one decision — the twin of skipOrFatalOnOpenFailure in
// cmd/burrow/helpers_test.go applied to prerequisites instead of tun.Open.
// Without BURROW_REQUIRE_ROOT the site keeps its honest skip with the reason,
// byte-comparable to what these sites did before (ordinary unprivileged dev
// runs are unchanged); with the switch set, a prerequisite that stops a
// root-axis test from running fails the test: the switch exists precisely so a
// rooted suite that silently never ran cannot report green.
func skipOrFatalOnRootAxis(t *testing.T, reason string) {
	t.Helper()
	switch rootAxisSkipAction(requireRootRequested()) {
	case "skip":
		t.Skip(reason)
	case "fail":
		t.Fatalf("%s=1 but the root axis could not run: %s", rootAxisEnv, reason)
	}
}

// TestRootAxisActions pins the override table for this package (the twin of
// cmd/burrow's TestRootAxisActions).
func TestRootAxisActions(t *testing.T) {
	cases := []struct {
		name        string
		err         error
		root        bool
		requireRoot bool
		want        string
	}{
		{"device node absent, unprivileged, axis not required", syscall.ENOENT, false, false, "skip"},
		{"device node absent, unprivileged, axis required", syscall.ENOENT, false, true, "fail"},
		{"device node absent, root, axis required", syscall.ENOENT, true, true, "fail"},
		{"capability denied, unprivileged, axis required", syscall.EPERM, false, true, "fail"},
		{"capability denied, root, axis required", syscall.EPERM, true, true, "fail"},
		{"capability denied, root, axis not required stays fail", syscall.EPERM, true, false, "fail"},
		{"EINVAL, axis required", syscall.EINVAL, false, true, "fail"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := rootAxisAction(tc.err, tc.root, tc.requireRoot); got != tc.want {
				t.Errorf("rootAxisAction(%v, root=%v, requireRoot=%v) = %q, want %q", tc.err, tc.root, tc.requireRoot, got, tc.want)
			}
		})
	}
	// The non-Open prerequisite rows behind skipOrFatalOnRootAxis: the
	// skip → fail flip must be pinned behavior, not just a code path.
	for _, tc := range []struct {
		name        string
		requireRoot bool
		want        string
	}{
		{"prerequisite absent, axis not required", false, "skip"},
		{"prerequisite absent, axis required", true, "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rootAxisSkipAction(tc.requireRoot); got != tc.want {
				t.Errorf("rootAxisSkipAction(requireRoot=%v) = %q, want %q", tc.requireRoot, got, tc.want)
			}
		})
	}
}

// mustNetCmd runs an iproute2 command required by a real-device test. These
// tests only get this far when the device opened, i.e. as root with
// CAP_NET_ADMIN, so a failed command is a broken environment and must be said
// out loud rather than logged and worked around.
func mustNetCmd(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
	}
}

// openReal opens a real device and applies the root gate. With
// BURROW_REQUIRE_ROOT=1 the honest-skip branches fail instead (a required axis
// that did not run is red, never a green skip).
func openReal(t *testing.T, name string) *Device {
	t.Helper()
	dev, err := Open(name)
	if err != nil {
		switch rootAxisAction(err, os.Geteuid() == 0, requireRootRequested()) {
		case "skip":
			t.Skipf("TUN device unavailable here: %v", err)
		case "fail":
			if requireRootRequested() {
				t.Fatalf("%s=1 but the root axis could not run: Open(%q): %v", rootAxisEnv, name, err)
			}
			t.Fatalf("Open(%q): %v", name, err)
		}
	}
	t.Cleanup(func() {
		if err := dev.Close(); err != nil {
			t.Logf("cleanup Close(%s): %v", dev.Name(), err)
		}
	})
	return dev
}

// openConfigured opens a real device, raises it and gives it probeCIDR. The
// interface must be UP for the kernel to route anything out of it (writes to a
// DOWN device return EIO), and the address is what creates the kernel route that
// makes sendProbe egress through the device.
func openConfigured(t *testing.T, name string) *Device {
	t.Helper()
	dev := openReal(t, name)
	mustNetCmd(t, "link", "set", dev.Name(), "up")
	mustNetCmd(t, "addr", "add", probeCIDR, "dev", dev.Name())
	// No address cleanup is registered: Close deletes the interface, and with it
	// its addresses and routes (see Device.Close). openReal's Close cleanup runs
	// even when a subtest closed the device first, because Close is idempotent.
	return dev
}

// craftIPv4 builds a minimal 60-byte IPv4 header (version 4, IHL 5) with the given
// destination and source addresses so the tun driver accepts the write.
func craftIPv4(dst, src string) []byte {
	p := make([]byte, 60)
	p[0] = 0x45                            // version 4, IHL 5
	binary.BigEndian.PutUint16(p[2:4], 60) // total length lives at offset 2
	p[8] = 17                              // protocol (UDP; arbitrary but valid)
	if s := net.ParseIP(src); s != nil {
		copy(p[12:16], s.To4())
	}
	if d := net.ParseIP(dst); d != nil {
		copy(p[16:20], d.To4())
	}
	return p
}

// sendProbe makes the kernel emit one IPv4 packet through dev: a UDP datagram to
// an address inside the interface's own subnet is routed out through the device
// (and TUN is NOARP, so nothing waits for a neighbour lookup) and lands in the
// device's read queue.
//
// Writing into the device does not do this. dev.Write enters the kernel's input
// stack; it never comes back to Read, which is why the previous version of these
// tests spent their whole life on a best-effort timeout.
func sendProbe(t *testing.T, payload string) {
	t.Helper()
	conn, err := net.Dial("udp", net.JoinHostPort(probeHost, probePort))
	if err != nil {
		t.Fatalf("dial probe peer: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("send probe: %v", err)
	}
}

// readOutcome is one real-device Read: the bytes it delivered plus whichever
// error ended it (nil, or ErrShortBuffer, or an unexpected error the caller
// fails on).
type readOutcome struct {
	packet      []byte
	shortBuffer bool
	err         error
}

// readIPv4 reads one IPv4 packet (or its prefix, when bufSize truncates it) from
// dev within readWindow, failing the test on timeout or on an unexpected error.
// shortBuffer is set when the device answered a too-small buffer with
// ErrShortBuffer instead of delivering bytes.
//
// Kernel-originated noise on the interface — an IPv6 router solicitation from the
// autoconf link-local address, for instance — shares the queue with the probe, so
// non-IPv4 packets are discarded until the probe shows up or the window expires.
// The first byte survives truncation, so the same filter works for the
// short-buffer read.
func readIPv4(t *testing.T, dev *Device, bufSize int) readOutcome {
	t.Helper()
	deadline := time.Now().Add(readWindow)
	for {
		window := time.Until(deadline)
		if window <= 0 {
			t.Fatalf("no IPv4 packet from %s within %s", dev.Name(), readWindow)
		}
		// Re-sent every attempt: the kernel queues one probe packet per datagram,
		// so a first datagram consumed by unrelated traffic cannot starve the read.
		sendProbe(t, probeMark)
		res := make(chan readOutcome, 1)
		go func() {
			buf := make([]byte, bufSize)
			n, err := dev.Read(buf)
			out := readOutcome{packet: buf[:n], err: err}
			if errors.Is(err, ErrShortBuffer) {
				out.shortBuffer = true
			}
			res <- out
		}()
		select {
		case out := <-res:
			if out.shortBuffer {
				return out
			}
			if out.err != nil {
				t.Fatalf("Read(%d bytes) on %s: %v", bufSize, dev.Name(), out.err)
			}
			if len(out.packet) > 0 && out.packet[0] == 0x45 {
				return out
			}
			// Not the probe (IPv6, ARP, ...): loop and try again inside the window.
		case <-time.After(window):
			t.Fatalf("Read(%d bytes) on %s did not return within %s", bufSize, dev.Name(), readWindow)
		}
	}
}

// TestTunOpenRoundTrip exercises the tun.Device API against a real device. The
// root gate (gateAction) skips when the environment has no TUN device or no
// CAP_NET_ADMIN; once the device is open every assertion here is mandatory,
// including the short-buffer and read-back paths, which are what make the
// Open/ioctl/Read/Write encoding in tun_linux.go observable at all.
func TestTunOpenRoundTrip(t *testing.T) {
	dev := openConfigured(t, "burrow-test-0")

	t.Run("Name", func(t *testing.T) {
		if got, want := dev.Name(), "burrow-test-0"; got != want {
			t.Errorf("Name() = %q, want %q", got, want)
		}
	})

	t.Run("Write", func(t *testing.T) {
		pkt := craftIPv4("10.254.99.2", "10.254.99.1")
		n, err := dev.Write(pkt)
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
		if n != len(pkt) {
			t.Errorf("Write n = %d, want %d", n, len(pkt))
		}
	})

	t.Run("ShortBuffer", func(t *testing.T) {
		// Read a queued packet into a 10-byte buffer. Two outcomes are correct and
		// both are pinned here; anything else (a timeout, an unrelated error, a
		// short read that is not the packet's prefix) fails the test.
		//
		//   - ErrShortBuffer: a kernel that refuses to truncate a short read, which
		//     is the contract documented in tun.go.
		//   - a truncated prefix: what Linux mainline actually does.
		//     drivers/net/tun.c tun_chr_read_iter ends in
		//     `ret = min_t(ssize_t, ret, len)`, so the tail is silently discarded.
		//     Verified on this host (6.18.33): a 51-byte packet read into buffers
		//     of 1, 2, 4, 5 and 10 bytes returns 1, 2, 4, 5 and 10 bytes with no
		//     error, and the packet is consumed.
		out := readIPv4(t, dev, 10)
		if out.shortBuffer {
			return // the documented contract; nothing more to assert
		}
		if len(out.packet) != 10 {
			t.Errorf("short-buffer Read returned %d bytes, want the 10-byte prefix: % x", len(out.packet), out.packet)
		}
		if len(out.packet) > 0 && out.packet[0] != 0x45 {
			t.Errorf("short-buffer Read first byte = 0x%x, want 0x45 (the queued IPv4 packet's prefix)", out.packet[0])
		}
	})

	t.Run("RoundTrip", func(t *testing.T) {
		// The read-back is mandatory: this is the only assertion in the package
		// that proves a packet the kernel routed out really reaches the reader, so
		// an Open/ioctl/flag-encoding regression cannot survive it.
		out := readIPv4(t, dev, 65535)
		got := out.packet
		if len(got) < 20 {
			t.Fatalf("read-back packet is %d bytes, want at least a 20-byte IPv4 header: % x", len(got), got)
		}
		if got[0] != 0x45 {
			t.Errorf("read-back first byte = 0x%x, want 0x45", got[0])
		}
		if ihl := int(got[0]&0x0f) * 4; ihl != 20 {
			t.Errorf("read-back IHL = %d bytes, want 20", ihl)
		}
		if total := int(binary.BigEndian.Uint16(got[2:4])); total != len(got) {
			t.Errorf("read-back total length = %d, Read returned %d bytes", total, len(got))
		}
		if got[9] != 17 {
			t.Errorf("read-back protocol = %d, want 17 (the probe is UDP)", got[9])
		}
		if dst := net.IP(got[16:20]); !dst.Equal(net.ParseIP(probeHost).To4()) {
			t.Errorf("read-back destination = %s, want %s", dst, probeHost)
		}
		if src := net.IP(got[12:16]); !src.Equal(net.ParseIP("10.254.99.1").To4()) {
			t.Errorf("read-back source = %s, want the interface address 10.254.99.1", src)
		}
		if !strings.Contains(string(got), probeMark) {
			t.Errorf("read-back packet does not carry the probe payload: % x", got)
		}
	})

	t.Run("IdempotentClose", func(t *testing.T) {
		if err := dev.Close(); err != nil {
			t.Errorf("Close #1 = %q, want nil", err)
		}
		if err := dev.Close(); err != nil {
			t.Errorf("Close #2 = %q, want nil (idempotent)", err)
		}
	})
}

// TestReadEMSGSIZEContract pins the EMSGSIZE to ErrShortBuffer mapping inside
// Read by walking the function's syntax tree.
//
// A behavioural test cannot pin it on Linux: tun_chr_read_iter truncates a short
// read (`ret = min_t(ssize_t, ret, len)`) instead of failing it, so read(2) on a
// TUN fd never returns EMSGSIZE — verified on this host (6.18.33-microsoft-
// standard-WSL2, arm64) with 1-, 2-, 4-, 5- and 10-byte buffers against a
// 51-byte queued packet, all of which returned bytes and a nil error. The
// ShortBuffer subtest above therefore accepts both the documented and the
// observed kernel behaviour; this pin is what makes deleting the mapping —
// a mutation that survived every non-root test in the repo and every
// root test too — fail instead of shipping.
//
// Parsing the source rather than grepping keeps the teeth without the string
// fragility the repo already accepted in
// cmd/burrow/keyring_unix_test.go:TestSIGHUPRegistrationSites: renames and
// reformatting survive, deleting the mapping does not.
func TestReadEMSGSIZEContract(t *testing.T) {
	const file = "tun_linux.go"
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}

	var readDecl *ast.FuncDecl
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Read" || fn.Recv == nil {
			continue
		}
		readDecl = fn
		break
	}
	if readDecl == nil {
		t.Fatal("tun_linux.go: no method named Read found")
	}

	var mapped bool
	ast.Inspect(readDecl, func(n ast.Node) bool {
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		if !isEMSGSIZECheck(ifStmt.Cond) {
			return true
		}
		// The branch that asks about EMSGSIZE must be the one that yields
		// ErrShortBuffer; anything else is a different contract. ErrShortBuffer is a
		// package-level var here, so it appears as a bare identifier; the selector
		// form is accepted too so the pin does not depend on the package it lives in.
		returnStmt := false
		shortBuffer := false
		ast.Inspect(ifStmt.Body, func(m ast.Node) bool {
			switch v := m.(type) {
			case *ast.Ident:
				if v.Name == "ErrShortBuffer" {
					shortBuffer = true
				}
			case *ast.SelectorExpr:
				if v.Sel.Name == "ErrShortBuffer" {
					shortBuffer = true
				}
			}
			if _, ok := m.(*ast.ReturnStmt); ok {
				returnStmt = true
			}
			return true
		})
		if returnStmt && shortBuffer {
			mapped = true
		}
		return true
	})

	if !mapped {
		t.Error("tun_linux.go Read must map a syscall EMSGSIZE read error to ErrShortBuffer " +
			"(errors.Is(err, syscall.EMSGSIZE) -> return ErrShortBuffer); " +
			"if this mapping is being removed on purpose, update ErrShortBuffer's contract in tun.go and this test together")
	}
}

// isEMSGSIZECheck reports whether cond is `errors.Is(<something>, syscall.EMSGSIZE)`.
func isEMSGSIZECheck(cond ast.Expr) bool {
	call, ok := cond.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return false
	}
	fn, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || fn.Sel.Name != "Is" {
		return false
	}
	pkg, ok := fn.X.(*ast.Ident)
	if !ok || pkg.Name != "errors" {
		return false
	}
	errno, ok := call.Args[1].(*ast.SelectorExpr)
	if !ok || errno.Sel.Name != "EMSGSIZE" {
		return false
	}
	pkgName, ok := errno.X.(*ast.Ident)
	return ok && pkgName.Name == "syscall"
}

// Pins the TUN file-descriptor hygiene rule: the device fd and the netlink fd
// are opened close-on-exec,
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

// TestDeviceFdIsCloexecNonblock asserts the wrapped device fd carries
// O_CLOEXEC (so no `ip`/hook child inherits the plaintext packet device) and
// O_NONBLOCK (so the Go runtime poller owns it and Close wakes a blocked read).
func TestDeviceFdIsCloexecNonblock(t *testing.T) {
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
		// Both callers are real-device (root-axis) tests: if the axis ran and
		// stat is missing, the identity comparison — including the detector's
		// observation gate — never executed, which is exactly the green-but-
		// never-ran shape BURROW_REQUIRE_ROOT exists to refuse.
		skipOrFatalOnRootAxis(t, fmt.Sprintf("stat(1) unavailable, cannot compare descriptor targets: %v", err))
	}
	// `exit 0` because the loop's status is the LAST stat's status, and an
	// entry the glob saw can be gone by the time stat runs (transient fds of
	// the shell itself); a missing line only matters for the identity we
	// grep for, and those (pipes 0-2, the ExtraFiles copy at 3) are stable
	// for the child's whole life.
	c := exec.Command("sh", "-c", `for f in /proc/self/fd/*; do stat -L -c "%n %d %i" "$f" 2>/dev/null; done; exit 0`)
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

// TestDeviceFdNotInheritedByChild proves the
// O_CLOEXEC bit end to end by descriptor TARGET identity (st_dev, st_ino),
// not fd number: numbers are recycled the moment CLOEXEC does its job, so
// the historic number-based check reported an unrelated inherited pipe as a
// leak. Observation gate for the detector itself: a deliberately
// CLOEXEC-free duplicate handed over through ExtraFiles — real inheritance
// — MUST be found by the same identity comparison.
func TestDeviceFdNotInheritedByChild(t *testing.T) {
	dev := openReal(t, "bwr-inherit")
	fd := int(dev.file.Fd())

	// Positive control: dup(2) never sets CLOEXEC — set it explicitly on the
	// parent-side copy so it is NOT inherited itself — and hand the fd to
	// exec.Cmd through ExtraFiles, which the child receives close-on-exec
	// CLEARED (documented ExtraFiles semantics). Exactly one child entry
	// must therefore carry the device identity: the ExtraFiles copy. The
	// device fd's own entry is what a CLOEXEC failure would add.
	inherited, err := syscall.Dup(fd)
	if err != nil {
		t.Fatalf("dup device fd: %v", err)
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_FCNTL, uintptr(inherited), uintptr(syscall.F_SETFD), uintptr(syscall.FD_CLOEXEC)); e != 0 {
		t.Fatalf("set CLOEXEC on parent-side dup: %v", e)
	}

	// Single owner of the dup'd fd: the os.NewFile wrapper, closed
	// explicitly below. os.NewFile documents that its finalizer may close
	// the descriptor at an arbitrary later GC ("Do not close the returned
	// descriptor; that could cause a later close of f to close an unrelated
	// descriptor"), so closing the raw number while the wrapper is alive is
	// a deferred double close — the finalizer's close lands on whatever fd
	// recycled the number, which is how a full-package run killed unrelated
	// fds (a pump fd, a netlink socket, the /proc/self/fd dir fd) with
	// EBADF. An explicit Close makes the finalizer a no-op.
	dupFile := os.NewFile(uintptr(inherited), "dup-device")
	defer func() { _ = dupFile.Close() }()
	identities := childFdIdentities(t, []*os.File{dupFile})

	dev_, ino := fdTargetIdentity(t, fd)
	hits := 0
	for _, id := range identities {
		if id.dev == dev_ && id.ino == ino {
			hits++
		}
	}
	if hits == 0 {
		t.Errorf("detector blind: the deliberately-inherited ExtraFiles dup of the device (dev %d ino %d) was not found in the child", dev_, ino)
	}
	if hits > 1 {
		t.Errorf("device (dev %d ino %d) appears %d times in child, want 1 (the ExtraFiles copy only): the device fd itself leaked past O_CLOEXEC", dev_, ino, hits)
	}
}

// TestCloseWakesBlockedRead parks a Read in the poller with no traffic
// pending, then Closes from another goroutine and asserts the Read wakes inside
// the read window. This is the "Close can't race an in-flight syscall onto a
// recycled fd and blocked reads wake on close" half of the fd-hygiene rule; the -race detector
// (run with -count=100) covers the concurrency.
func TestCloseWakesBlockedRead(t *testing.T) {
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

// Interface identity and split teardown.
//
//   - Close must delete the link THIS handle opened, never a same-name
//     replacement created after it (netns test).
//   - StopIO must wake the pumps while keeping the interface alive until
//     Close destroys it (rooted device test).
//
// Both tests are written against the plain Open/Close surface so each is a
// behavior red, not a compile red: the identity test only uses Open/Close and
// sysfs, and the StopIO test reaches the method through an inline interface
// assertion that fails (red) on a tree without StopIO.

// netnsReexecEnv marks the re-executed child that runs the scenario inside a
// fresh network namespace (unshare --net), where same-name churn is private
// to the test.
const netnsReexecEnv = "BURROW_TEST_NETNS"

// ipLinkIndex resolves a link's ifindex with `ip -o link show`, the way the
// kernel answers it over netlink — netlink sockets follow the PROCESS
// network namespace, so this sees the unshared child's private interfaces
// (sysfs would not: it belongs to the mount namespace). A non-existent link
// returns an error, which is the "link gone" signal.
func ipLinkIndex(t *testing.T, name string) (int, error) {
	t.Helper()
	out, err := exec.Command("ip", "-o", "link", "show", name).Output()
	if err != nil {
		return 0, err
	}
	// Line shape: "12: brw-rep0: <POINTOPOINT,...> mtu 1500 ..."
	i := strings.Index(string(out), ":")
	if i <= 0 {
		return 0, errors.New("unparsable ip output: " + string(out))
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out[:i])))
	if err != nil {
		return 0, err
	}
	return n, nil
}

// openDeviceForTest opens a device applying the shared root gate, WITHOUT registering a
// cleanup close: these tests control Close explicitly because Close is the
// behavior under test. A best-effort Close still runs via t.Cleanup so a
// failed assertion does not strand an interface.
func openDeviceForTest(t *testing.T, name string) *Device {
	t.Helper()
	dev, err := Open(name)
	if err != nil {
		switch rootAxisAction(err, os.Geteuid() == 0, requireRootRequested()) {
		case "skip":
			t.Skipf("TUN device unavailable here: %v", err)
		case "fail":
			if requireRootRequested() {
				t.Fatalf("%s=1 but the root axis could not run: Open(%q): %v", rootAxisEnv, name, err)
			}
			t.Fatalf("Open(%q): %v", name, err)
		}
	}
	t.Cleanup(func() { _ = dev.Close() })
	return dev
}

func TestCloseDeletesOwnLinkNotSameNameReplacement(t *testing.T) {
	if os.Getenv(netnsReexecEnv) == "1" {
		runNetnsIdentityScenario(t)
		return
	}
	if os.Geteuid() != 0 {
		skipOrFatalOnRootAxis(t, "same-name replacement test needs root to unshare a network namespace (it must run under sudo)")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		skipOrFatalOnRootAxis(t, fmt.Sprintf("no unshare binary: %v", err))
	}
	cmd := exec.Command("unshare", "--net", os.Args[0],
		"-test.run", "^"+t.Name()+"$", "-test.count", "1", "-test.timeout", "60s")
	cmd.Env = append(os.Environ(), netnsReexecEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("netns child failed: %v\n%s", err, out)
	}
	t.Logf("netns child passed:\n%s", out)
}

// runNetnsIdentityScenario is the interface-identity scenario: open a device,
// have its interface deleted from underneath it and the name reused by a new
// link, then Close the original handle. The replacement must survive.
func runNetnsIdentityScenario(t *testing.T) {
	const name = "brw-rep0"
	d1 := openDeviceForTest(t, name)
	idx1, err := ipLinkIndex(t, name)
	if err != nil {
		t.Fatalf("first device link missing: %v", err)
	}

	// Delete d1's link out from under the handle, then bind the name to a
	// fresh interface: same name, different identity.
	mustNetCmd(t, "link", "del", name)
	d2 := openDeviceForTest(t, name)
	idx2, err := ipLinkIndex(t, name)
	if err != nil {
		t.Fatalf("replacement link missing: %v", err)
	}
	if idx2 == idx1 {
		t.Fatalf("replacement reused ifindex %d; test cannot tell the links apart", idx1)
	}

	// Closing the original handle must destroy ITS link (already gone: that
	// is success) and leave the replacement alone.
	if err := d1.Close(); err != nil {
		t.Fatalf("Close of the original handle: %v", err)
	}
	if got, err := ipLinkIndex(t, name); err != nil || got != idx2 {
		t.Fatalf("same-name replacement did not survive Close of the old handle: index=%d err=%v, want %d", got, err, idx2)
	}

	// The replacement's own handle still destroys its link.
	if err := d2.Close(); err != nil {
		t.Fatalf("Close of the replacement handle: %v", err)
	}
	if _, err := ipLinkIndex(t, name); err == nil {
		t.Fatalf("replacement link survived its own Close: still present")
	}
}

// TestCloseDeletesRenamedLinkNotSameNameReplacement is the fd-derived-identity
// fd-identity proof. Open a device, rename ITS interface from outside, then
// hand the now-free original name to a second device. Closing the first handle
// must destroy the interface it actually opened — the renamed one, tracked by the
// index captured from its descriptor — and leave the second device (which now
// owns the original name) untouched.
//
// Mutation it pins: "at Close, resolve the delete target by looking up the
// retained name NOW instead of the descriptor-derived index." After the rename
// the retained name maps to the SECOND device, so that mutation destroys the
// wrong link and both assertions below go red.
func TestCloseDeletesRenamedLinkNotSameNameReplacement(t *testing.T) {
	if os.Getenv(netnsReexecEnv) == "1" {
		runNetnsRenameIdentityScenario(t)
		return
	}
	if os.Geteuid() != 0 {
		skipOrFatalOnRootAxis(t, "rename-identity test needs root to unshare a network namespace (it must run under sudo)")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		skipOrFatalOnRootAxis(t, fmt.Sprintf("no unshare binary: %v", err))
	}
	cmd := exec.Command("unshare", "--net", os.Args[0],
		"-test.run", "^"+t.Name()+"$", "-test.count", "1", "-test.timeout", "60s")
	cmd.Env = append(os.Environ(), netnsReexecEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("netns child failed: %v\n%s", err, out)
	}
	t.Logf("netns child passed:\n%s", out)
}

// runNetnsRenameIdentityScenario is the body of the rename proof, run inside a
// fresh network namespace so the renamed interface and its reused name are
// private to the child.
func runNetnsRenameIdentityScenario(t *testing.T) {
	const name0 = "brw-idr0" // the name both handles claim
	const name1 = "brw-idr1" // what we rename the first device's interface to
	d1 := openDeviceForTest(t, name0)
	idxA, err := ipLinkIndex(t, name0)
	if err != nil {
		t.Fatalf("first device link missing under %s: %v", name0, err)
	}

	// Rename d1's interface out from under the handle. A freshly opened TUN is
	// DOWN, so the rename is permitted; the ifindex is unchanged by a rename.
	mustNetCmd(t, "link", "set", name0, "name", name1)
	if got, err := ipLinkIndex(t, name1); err != nil || got != idxA {
		t.Fatalf("rename did not move ifindex %d to %s: index=%d err=%v", idxA, name1, got, err)
	}

	// The original name is now free; a fresh device binds it. IFF_TUN_EXCL
	// permits this because the renamed link no longer answers to name0.
	d2 := openDeviceForTest(t, name0)
	idxB, err := ipLinkIndex(t, name0)
	if err != nil {
		t.Fatalf("second device link missing under %s: %v", name0, err)
	}
	if idxB == idxA {
		t.Fatalf("second device reused ifindex %d; test cannot tell the links apart", idxA)
	}

	// Closing the first handle must destroy the interface it opened (now
	// name1), and leave name0 — owned by d2 — alive.
	if err := d1.Close(); err != nil {
		t.Fatalf("Close of the renamed-handle owner: %v", err)
	}
	if _, err := ipLinkIndex(t, name1); err == nil {
		t.Errorf("the renamed interface (%s) survived Close of the handle that opened it: by-name delete was skipped", name1)
	}
	if got, err := ipLinkIndex(t, d2.Name()); err != nil || got != idxB {
		t.Errorf("same-name replacement (%s) did not survive Close of the renamed handle: index=%d err=%v, want %d", d2.Name(), got, err, idxB)
	}
	// d2's own handle (registered cleanup) destroys its link.
}

// TestCloseWithoutIdentityDoesNotDeleteByName pins the fail-closed half of
// a handle that has no descriptor-derived identity must
// refuse to delete by name at teardown. A live device holds an interface whose
// name a separately-constructed, identity-less handle shares; closing that ghost
// must fail closed and leave the name-matching interface standing, because
// deleting by name is exactly the wrong-link hazard this ioctl removes.
//
// Mutation it pins: "restore the destructive name-fallback delete (when the
// index is unknown, issue RTM_DELLINK for the handle's name)." Under that
// mutation the ghost's Close removes the live interface by name and the
// "still standing" assertion goes red.
func TestCloseWithoutIdentityDoesNotDeleteByName(t *testing.T) {
	if os.Getenv(netnsReexecEnv) == "1" {
		runNetnsIdentitylessCloseScenario(t)
		return
	}
	if os.Geteuid() != 0 {
		skipOrFatalOnRootAxis(t, "identity-less close test needs root to unshare a network namespace (it must run under sudo)")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		skipOrFatalOnRootAxis(t, fmt.Sprintf("no unshare binary: %v", err))
	}
	cmd := exec.Command("unshare", "--net", os.Args[0],
		"-test.run", "^"+t.Name()+"$", "-test.count", "1", "-test.timeout", "60s")
	cmd.Env = append(os.Environ(), netnsReexecEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("netns child failed: %v\n%s", err, out)
	}
	t.Logf("netns child passed:\n%s", out)
}

// runNetnsIdentitylessCloseScenario is the body of the fail-closed proof.
func runNetnsIdentitylessCloseScenario(t *testing.T) {
	const name = "brw-idn0"
	real := openDeviceForTest(t, name) // its fd keeps the interface alive
	idxA, err := ipLinkIndex(t, name)
	if err != nil {
		t.Fatalf("live device link missing under %s: %v", name, err)
	}

	// A handle that lost its descriptor-derived identity (ifindex 0), sharing
	// the live interface's name. No file/keeper of its own: closing it can do
	// nothing except try to delete the link.
	ghost := &Device{name: real.Name(), ifindex: 0, keeper: -1}
	if err := ghost.Close(); err == nil {
		t.Fatalf("Close of an identity-less handle reported success: expected a fail-closed refusal, not a silent delete")
	}

	// The decisive half: the name-matching interface must still be standing.
	// deleteLink's name fallback would have removed it here.
	if got, err := ipLinkIndex(t, name); err != nil || got != idxA {
		t.Errorf("an identity-less Close deleted the name-matching interface %s: index=%d err=%v, want %d still present", name, got, err, idxA)
	}
	// The real handle still owns the interface; its registered cleanup Close
	// destroys it.
}

func TestStopIOStopsPacketsButKeepsInterface(t *testing.T) {
	const name = "brw-io0"
	dev := openDeviceForTest(t, name)

	// Inline interface: on a tree without StopIO the assertion itself is the
	// failure (behavioral red, file still compiles).
	s, ok := interface{}(dev).(interface{ StopIO() error })
	if !ok {
		t.Fatal("*tun.Device has no StopIO: packet I/O cannot stop while the interface lives")
	}

	if _, err := ipLinkIndex(t, name); err != nil {
		t.Fatalf("fresh device link missing: %v", err)
	}
	if err := s.StopIO(); err != nil {
		t.Fatalf("StopIO: %v", err)
	}
	// The interface, its identity, and the sysfs entry are still there for a
	// --down-cmd hook to act on.
	if _, err := ipLinkIndex(t, name); err != nil {
		t.Fatalf("StopIO destroyed the interface: %v", err)
	}
	// And packet I/O is over: a Read returns the closed-device error rather
	// than parking forever.
	p := make([]byte, 64)
	if n, err := dev.Read(p); err == nil {
		t.Fatalf("Read after StopIO returned %d bytes with nil error, want closed-device error", n)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("Close after StopIO: %v", err)
	}
	if _, err := ipLinkIndex(t, name); err == nil {
		t.Fatalf("Close did not destroy the held interface: still present")
	}
}

// The StopIO keeper is the one descriptor the split-teardown work added to
// the device's fd set, and the rule is that NO burrow descriptor may
// reach a hook child. It is created with F_DUPFD_CLOEXEC; this asserts the
// flag directly and the no-inheritance end-to-end by descriptor IDENTITY
// (numbers are recycled, identities are not). Root-gated exactly like the
// rest of the real-device suite.

// TestKeeperFdNotInheritedByChild opens a real device, splits it with
// StopIO, and proves the keeper fd (a) carries O_CLOEXEC in its own fdinfo
// and (b) is absent from a forked child's fd table by identity.
// Observation gate: a CLOEXEC-free dup handed to the child through
// ExtraFiles — real inheritance — MUST be found by the same scan, and its
// parent-side copy is CLOEXEC'd so the child's expected keeper-identity
// count is exactly one; the keeper leaking through exec would make it two.
func TestKeeperFdNotInheritedByChild(t *testing.T) {
	dev := openReal(t, "brw-keeper")
	if err := dev.StopIO(); err != nil {
		t.Fatalf("StopIO: %v", err)
	}
	dev.mu.Lock()
	keeper := dev.keeper
	dev.mu.Unlock()
	if keeper < 0 {
		// A StopIO that returned nil yet holds no keeper: the pin is on the
		// KEEPING descriptor's CLOEXEC flag, so with no keeper the pin has
		// nothing to observe and the test silently never ran. The
		// degraded-to-destroy path is StopIO's documented fd-exhaustion
		// emergency fallback, not a supported alternate mode — and it
		// reports a non-nil error, which the StopIO check above already
		// fails out on — so on the required axis this state is a failure,
		// not a skip. No explicit Close either way: openReal registered an
		// idempotent t.Cleanup close (the old dev.Close() call sat in the
		// Skipf argument — a side effect in a log line).
		skipOrFatalOnRootAxis(t, "StopIO returned nil but holds no keeper: the keeper CLOEXEC pin has nothing to observe")
	}

	if flags := fdOpenFlags(t, keeper); flags&uint64(syscall.O_CLOEXEC) == 0 {
		t.Errorf("keeper fd flags = %#o, missing O_CLOEXEC (%#o)", flags, syscall.O_CLOEXEC)
	}

	inherited, err := syscall.Dup(keeper)
	if err != nil {
		t.Fatalf("dup keeper fd: %v", err)
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_FCNTL, uintptr(inherited), uintptr(syscall.F_SETFD), uintptr(syscall.FD_CLOEXEC)); e != 0 {
		t.Fatalf("set CLOEXEC on parent-side dup: %v", e)
	}

	// Same single-owner rule as TestDeviceFdNotInheritedByChild: the
	// os.NewFile wrapper owns the parent-side dup and is closed explicitly;
	// the raw number must not be closed alongside it, or the wrapper's GC
	// finalizer later closes a recycled fd.
	dupFile := os.NewFile(uintptr(inherited), "dup-keeper")
	defer func() { _ = dupFile.Close() }()
	identities := childFdIdentities(t, []*os.File{dupFile})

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

// TestStopIOCloseRaceLeavesNoKeeper is the L7 leak witness: StopIO's dup→re-lock window is
// exactly where Close can run in between. A leaked keeper duplicate would
// survive a closing Close (Close takes d.keeper under the same lock; a StopIO
// racing it must close the dup it made). The test loops the two calls past the
// race many times and asserts the device ends with no keeper surviving: the
// post-condition is dev.keeper == -1 and the process fd table back at its
// pre-open baseline — the baseline is taken BEFORE the device is opened, so a
// clean single-close teardown (pump and keeper both retired) returns the count
// to exactly that number. A keeper that leaks lands one ABOVE the baseline; a
// double close lands one BELOW it (it killed a recycled number). Sampling the
// baseline after the open inverts both cases: the leak passes and the clean
// release fails.
func TestStopIOCloseRaceLeavesNoKeeper(t *testing.T) {
	// Resolve fd count once per iteration as the baseline.
	countFds := func() int {
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatalf("read /proc/self/fd: %v", err)
		}
		return len(fds)
	}
	deadline := time.Now().Add(30 * time.Second)
	for i := 0; i < 200 && time.Now().Before(deadline); i++ {
		name := fmt.Sprintf("brw-leak-%d", i%10)
		target := countFds()
		dev := openReal(t, name) // self-cleans via cleanup Close

		stopDone := make(chan error, 1)
		go func() { stopDone <- dev.StopIO() }()
		// Close races the dup window: sometimes before, sometimes during.
		time.Sleep(time.Duration(i%3) * time.Millisecond)
		if err := dev.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := <-stopDone; err != nil {
			t.Fatalf("StopIO: %v", err)
		}

		// The device must be closed and no keeper outstanding. openReal's
		// cleanup Close is idempotent, so it is safe to run again here.
		dev.mu.Lock()
		keeper := dev.keeper
		closed := dev.closed
		dev.mu.Unlock()
		if !closed {
			t.Error("device not closed after Close")
		}
		if keeper >= 0 {
			t.Errorf("keeper leaked after Close: fd %d survived", keeper)
		}
		if got := countFds(); got != target {
			t.Errorf("fd count drifted across StopIO/Close race: baseline=%d after=%d (> baseline: leaked keeper duplicate; < baseline: double close of a recycled fd)", target, got)
		}
	}
}
