package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// helpers_test.go holds the test helpers shared by every suite in this package:
// the port allocator every phase range uses, and the root gate the TUN-backed
// suites share.

// Per-phase port bases. Each phase owns a disjoint 100-port range so its suites
// stay separable in `ss`/`netstat` output and cannot collide with each other
// (tunnel uses 20000-20099). Every call site passes the base its phase has
// always used; the ranges match the phase headers in the test files.
const (
	phaseOBase = 20100 // Phase O: packet-mode daemons (main_test.go)
	phasePBase = 20200 // Phase P: rekey/keepalive, netinfo suites
	phaseQBase = 20300 // Phase Q: interface configuration (SPEC-Q.md range)
	phaseRBase = 20400 // Phase R: server identity suites
	phaseSBase = 20500 // Phase S: dual-stack up suites
	phaseTBase = 20600 // Phase T: status/daemon control suites
	phaseUBase = 20700 // Phase U: daemon lifecycle, half-close, U8 suites
	phaseVBase = 20900 // Phase V: one handshake, honest stdio exits (SPEC-V.md range)
	phaseWBase = 21000 // Phase W: bounded teardown, revocation truth (SPEC-W.md range)
	phaseYBase = 21100 // Phase Y: bounded reconnect suites
	// Phase X (SPEC-X) lanes each own a hundred so the parallel lanes of
	// wave 1 cannot probe each other's ports.
	phaseX1Base = 21200 // SPEC-X X1: packet admission + plane contract
	phaseX2Base = 21300 // SPEC-X X2: daemon termination owner
	phaseX3Base = 21400 // SPEC-X X3: state identity (device/socket/route)
	phaseX4Base = 21500 // SPEC-X X4: tunnel core hardening
	phaseX5Base = 21600 // SPEC-X X5: portability suites
	phaseX6Base = 21700 // SPEC-X X6: conf/ring/load consistency
	phaseX7Base = 21800 // SPEC-X X7: gate/CI/doc truth
)

// reserveCounter drives reserveAddr. One counter serves every range: the ranges
// are disjoint (see the bases above), so port values cannot collide between
// phases even though the counter advances for all of them. The per-phase
// counters this replaced cycled the same 100 ports from the same base; only the
// order in which a range is walked differs.
//
// W11: the walk starts at a PID-derived offset, not at each base's zero, for
// the same reason tunnel's servePortCounter does (W10, commit 40ce852): the
// ranges are not exclusive to this binary. A second cmd/burrow test run — the
// rooted trio invoking this package twice via -count, a gate worktree, or a
// parallel CI job on a shared runner — walks the same hundred ports from its
// own counter, and two counters that both start at 0 track each other
// port-for-port and hand out identical leases until the range wraps.
var reserveCounter = int32(os.Getpid() % 100)

// reserveAddr reserves a free 127.0.0.1 address in the 100-port range that starts
// at base. Every phase keeps its own base so the suites stay separable in
// `ss`/`netstat` output and cannot collide with each other (tunnel uses
// 20000-20099; Phases O-U use 20100-20799), and each call site passes the base
// its phase has always used.
//
// The probe listener is closed before the address is handed back, then the call
// sleeps briefly so a departing socket is out of TIME_WAIT before the caller
// binds it. This is the allocation pattern every phaseXAddr copy used; those
// copies are gone and this is the only implementation.
func reserveAddr(t *testing.T, base int) string {
	t.Helper()
	return reserveAddrOn(t, "127.0.0.1", base)
}

// reserveAddrOn is reserveAddr for a caller that needs a specific local host,
// currently only the IPv6-literal endpoint guard (up_ipv6_test.go), whose
// endpoint has to parse as an IPv6 literal.
func reserveAddrOn(t *testing.T, host string, base int) string {
	t.Helper()
	for i := 0; i < 100; i++ {
		port := base + int(atomic.AddInt32(&reserveCounter, 1)%100)
		addr := net.JoinHostPort(host, fmt.Sprint(port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = ln.Close()
		time.Sleep(20 * time.Millisecond)
		return addr
	}
	t.Fatalf("no free port in %d-%d", base, base+99)
	return ""
}

// tunGateAction is the root gate's decision for a failed tun.Open: "skip" when
// the environment cannot host a TUN device at all, "fail" when a device was
// expected to work and did not. It is the cmd/burrow twin of gateAction in
// tun/tun_test.go, and the two tables must keep moving together.
//
//   - ENOENT (no /dev/net/tun node — the usual shape of a container that runs its
//     tests as root but was not given the device) is an honest skip: there is no
//     device for anyone to exercise.
//   - EPERM/EACCES means the node exists and TUNSETIFF refused CAP_NET_ADMIN.
//     Unprivileged that is the documented skip condition; as root it means the
//     environment promised root without the capability, and a root-gated suite
//     must say so instead of reporting a green run it never performed.
//
// root is a parameter rather than an os.Geteuid call inside so
// TestTunGateActions can pin every branch without changing the privileges of the
// test process.
func tunGateAction(err error, root bool) string {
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

// TestTunGateActions pins the root gate's branch logic against synthesized
// errors, which is the only way to prove the ENOENT branch and the as-root
// EPERM branch independently of the machine running the suite.
func TestTunGateActions(t *testing.T) {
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
			if got := tunGateAction(tc.err, tc.root); got != tc.want {
				t.Errorf("tunGateAction(%v, root=%v) = %q, want %q", tc.err, tc.root, got, tc.want)
			}
		})
	}
}

// rootAxisEnv is the X7 root-axis switch (SPEC-X AC-X7, finding L5-3, ruling
// Q2 of 2026-11-19): with BURROW_REQUIRE_ROOT=1 every skip in the
// root-requiring axis becomes a failure, so a CI runner on which the rooted
// suite silently never ran (no /dev/net/tun, no CAP_NET_ADMIN, no unshare)
// cannot report green. The U12 skip semantics stay exactly as they were for
// ordinary unprivileged development runs, where the variable is unset and an
// absent device remains an honest skip with a reason.
const rootAxisEnv = "BURROW_REQUIRE_ROOT"

// requireRootRequested reports whether the process was asked to fail closed
// on the root axis.
func requireRootRequested() bool { return os.Getenv(rootAxisEnv) == "1" }

// rootAxisAction is tunGateAction with the root-axis override applied: a
// "skip" verdict plus BURROW_REQUIRE_ROOT=1 means the axis was required and
// the environment will not run it — that is a failure, not a skip.
func rootAxisAction(err error, root, requireRoot bool) string {
	if action := tunGateAction(err, root); action == "skip" && requireRoot {
		return "fail"
	} else {
		return action
	}
}

// TestRootAxisActions pins the override table: it must flip every skip branch
// to fail and must never change a "fail" verdict (the U12 table stays the
// single source for the underlying decisions).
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

// skipOrFatalOnOpenFailure applies tunGateAction to a failed tun.Open: skip with
// a reason when the environment cannot host the device, fail with a reason when
// it should have been able to. With BURROW_REQUIRE_ROOT=1 even the honest-skip
// branches fail — that is the whole point of the root-axis job (rootAxisEnv).
func skipOrFatalOnOpenFailure(t *testing.T, what string, err error) {
	t.Helper()
	reason := fmt.Sprintf("%s: %v", what, err)
	switch rootAxisAction(err, os.Geteuid() == 0, requireRootRequested()) {
	case "skip":
		t.Skipf("TUN device unavailable here: %s", reason)
	case "fail":
		if requireRootRequested() {
			t.Fatalf("%s=1 but the root axis could not run: %s", rootAxisEnv, reason)
		}
		t.Fatalf("TUN device expected but unavailable: %s", reason)
	}
}
