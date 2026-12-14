package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
)

// helpers_test.go holds the test helpers shared by every suite in this package:
// the port allocator every suite range uses, and the root gate the TUN-backed
// suites share.

// Per-suite-group port bases. Each group owns a disjoint 100-port range so its
// suites stay separable in `ss`/`netstat` output and cannot collide with each
// other (tunnel uses 20000-20099). Every call site passes the base its group
// has always used; the ranges match the suite groupings in the test files.
const (
	packetModePortBase         = 20100 // packet-mode daemons (main_test.go)
	rekeyNetinfoPortBase       = 20200 // rekey/keepalive, netinfo suites
	ifaceConfigPortBase        = 20300 // interface configuration suites
	serverIdentityPortBase     = 20400 // server identity suites
	dualStackUpPortBase        = 20500 // dual-stack up suites
	statusControlPortBase      = 20600 // status/daemon control suites
	lifecyclePortBase          = 20700 // daemon lifecycle, half-close, spoofing suites
	handshakeStdioPortBase     = 20900 // one handshake, honest stdio exits
	teardownRevocationPortBase = 21000 // bounded teardown, revocation truth
	reconnectPortBase          = 21100 // bounded reconnect suites
	// The admission-era suites each own a hundred so the parallel suites
	// cannot probe each other's ports.
	packetAdmissionPortBase  = 21200 // packet admission + plane contract
	terminationOwnerPortBase = 21300 // daemon termination owner
	stateIdentityPortBase    = 21400 // state identity (device/socket/route)
	tunnelHardeningPortBase  = 21500 // tunnel core hardening
	portabilityPortBase      = 21600 // portability suites
	confRingPortBase         = 21700 // conf/ring/load consistency
	gateTruthPortBase        = 21800 // gate/CI/doc truth
	familyMatrixPortBase     = 21900 // endpoint/coverage address-family matrix suites
	opsIdentityPortBase      = 22000 // build identity, identity pinning, anchor governance
	exitHonestyPortBase      = 23100 // exit-shape honesty suites
	admissionOrderPortBase   = 23200 // admission-order suites
	afPortBase               = 23300 // health-timeout eviction reconnect suite
	espE2EPortBase           = 24200 // ESP end-to-end kernel witness suite
)

// reserveCounter drives reserveAddr. One counter serves every range: the ranges
// are disjoint (see the bases above), so port values cannot collide between
// groups even though the counter advances for all of them. The per-group
// counters this replaced cycled the same 100 ports from the same base; only the
// order in which a range is walked differs.
//
// The walk starts at a PID-derived offset, not at each base's zero, for
// the same reason tunnel's servePortCounter does (commit 40ce852): the
// ranges are not exclusive to this binary. A second cmd/burrow test run — the
// rooted trio invoking this package twice via -count, a gate worktree, or a
// parallel CI job on a shared runner — walks the same hundred ports from its
// own counter, and two counters that both start at 0 track each other
// port-for-port and hand out identical leases until the range wraps.
var reserveCounter = int32(os.Getpid() % 100)

// reserveAddr reserves a free 127.0.0.1 address in the 100-port range that starts
// at base. Every group keeps its own base so the suites stay separable in
// `ss`/`netstat` output and cannot collide with each other (tunnel uses
// 20000-20099; the suite ranges here use 20100-22099), and each call site
// passes the base its group has always used.
//
// The probe listener is closed before the address is handed back, then the call
// sleeps briefly so a departing socket is out of TIME_WAIT before the caller
// binds it. This is the allocation pattern every per-group copy used; those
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

// buildBurrowBinary compiles the package's binary into a temp dir for
// subprocess tests (exit classes, signal contracts, root convergence).
func buildBurrowBinary(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "burrow")
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("build burrow binary: %v", err)
	}
	return out
}

// rootAxisEnv is the root-axis switch (ruled 2026-11-19): with
// BURROW_REQUIRE_ROOT=1 every skip in the root-requiring axis becomes a
// failure, so a CI runner on which the rooted suite silently never ran (no
// /dev/net/tun, no CAP_NET_ADMIN, no unshare) cannot report green. The
// established skip semantics stay exactly as they were for ordinary
// unprivileged development runs, where the variable is unset and an absent
// device remains an honest skip with a reason.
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
// to fail and must never change a "fail" verdict (the underlying gate table
// stays the single source for the base decisions).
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

// requireRootAxis gates the end-to-end root audit tests: root runs them,
// non-root skips, and a required-but-unavailable root axis fails.
func requireRootAxis(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		if requireRootRequested() {
			t.Fatalf("%s=1 but this process is not root; the root audit axis must run", rootAxisEnv)
		}
		t.Skip("root axis: not running as root")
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

// handWiredRunner builds the hand-wired runner the white-box governance
// tests drive directly (same shape as the reload-concurrency test).
func handWiredRunner(t *testing.T, ctx context.Context, ringPath string) *runner.DaemonRunner {
	t.Helper()
	ring, err := auth.LoadKeyRing(ringPath)
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	logbuf := &safeBuffer{}
	return &runner.DaemonRunner{
		Registry:    daemon.NewRegistry(0),
		Conns:       make(map[string]io.Closer),
		Policy:      "aesgcm",
		KeyRing:     runner.NewKeyRingHolder(ring, ringPath, sha256HexFile(t, ringPath)),
		AuthTimeout: 10 * time.Second,
		Ctx:         ctx,
		Stdin:       runner.NewLockedReader(strings.NewReader("")),
		Stdout:      runner.NewLockedWriter(io.Discard),
		Log:         runner.NewLockedWriter(logbuf),
	}
}
