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
// privileges. tun/tun_test.go and cmd/burrow/up_root_test.go both gate on
// tun.Open and keep the same decision table.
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

// rootAxisEnv is the X7 root-axis switch (SPEC-X AC-X7, finding L5-3): with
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
// BURROW_REQUIRE_ROOT=1 the honest-skip branches fail instead (X7 root axis:
// a required axis that did not run is red, never a green skip).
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
	dev := openConfigured(t, "burrow-o-test-0")

	t.Run("Name", func(t *testing.T) {
		if got, want := dev.Name(), "burrow-o-test-0"; got != want {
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
// mutation TUN-M1, which survived every non-root test in the repo and every
// root test too — fail instead of shipping.
//
// Parsing the source rather than grepping keeps the teeth without the string
// fragility the repo already accepted in
// cmd/burrow/keyring_reload_test.go:TestSIGHUPRegistrationSites: renames and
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
