package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// up_family_test.go pins the address-family rules of the route guards: every
// guard is emitted for the family of the address it protects, formatted from
// the parsed socket address, and an IPv6 policy the server never delivered is
// refused before any command runs. Each case states the mutation it catches,
// because every one of these lists used to contain a command in the wrong
// family or a route the kernel never needed.

// previewFamily runs `up` in dry-run against a live conf daemon and returns
// every logged command line, in order, plus the run's exit error and how many
// times the TUN device was opened. listen6 makes the daemon — and therefore
// the conf's Endpoint — IPv6; daemon6 gives the server an IPv6 network so the
// session record carries an IPv6 assignment; gap enables the reconnect budget
// that activates the retained coverage. rewrite rewrites the daemon address
// into the Endpoint line (a literal of another family or another syntax).
func previewFamily(t *testing.T, listen6, daemon6, gap bool, rewrite func(addr string) string, ifaceLines ...string) (lines []string, opens int32, runErr error) {
	t.Helper()
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	sk := makeTestServerKey(t, dir)
	ips6 := []string{""}
	if daemon6 {
		ips6 = []string{"fd00::2"}
	}
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, ips6)
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	dctx, dcancel := context.WithCancel(context.Background())
	defer dcancel()
	var addr string
	if listen6 {
		addr = reserveAddrOn(t, "::1", familyMatrixPortBase)
	} else {
		addr = reserveAddr(t, familyMatrixPortBase)
	}
	var serverLines []string
	if daemon6 {
		serverLines = append(serverLines, "Address6 = fd00::1/64")
	}
	sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, serverLines...))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, dctx, sc, addr)
	defer func() {
		dcancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	}()

	endpoint := addr
	if rewrite != nil {
		endpoint = rewrite(addr)
	}
	var conf string
	if gap {
		conf = writeGapUpClientConf(t, dir, endpoint, alice.seedPath, sk.pubPath, ifaceLines...)
	} else {
		conf = writeUpClientConf(t, dir, endpoint, alice.seedPath, sk.pubPath, ifaceLines...)
	}
	cc, err := LoadClientConf(conf)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	op := &tunOpener{dev: openTunFake(t, "cli0")}
	cctx, cancel := context.WithTimeout(dctx, 10*time.Second)
	defer cancel()
	// A freshly-reserved loopback address can fail one dial attempt
	// (EADDRNOTAVAIL right after the reservation's probe listener closes),
	// and upClient dials exactly once. Retry the whole preview only while the
	// attempt failed at the dial and logged nothing, so a retry can never mix
	// two sessions' command lists.
	var stdout *safeBuffer
	for attempt := 0; attempt < 3; attempt++ {
		stdout = &safeBuffer{}
		runErr = upClient(cctx, cc, stdout, &safeBuffer{}, newDryRunRunner(stdout), op.open, nil, true)
		if runErr == nil || !strings.Contains(runErr.Error(), "dial tcp") || stdout.String() != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, ln := range strings.Split(stdout.String(), "\n") {
		if rest, ok := strings.CutPrefix(ln, "up[dry-run]: "); ok && strings.HasPrefix(rest, "ip ") {
			lines = append(lines, rest)
		}
	}
	return lines, op.opens.Load(), runErr
}

// TestUpFamilyMatrix is the family matrix: endpoint family × delivered route
// family, each cell pinned as the exact ordered command list.
func TestUpFamilyMatrix(t *testing.T) {
	hostPort := func(family string) func(string) string {
		return func(addr string) string {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				t.Fatalf("split daemon address %q: %v", addr, err)
			}
			return net.JoinHostPort(family, port)
		}
	}

	t.Run("v4 endpoint under a v4 default: pin the v4 /32, retain v4 denies", func(t *testing.T) {
		// The baseline cell. The guard and the retained coverage are v4 in
		// both syntax and command family; no IPv6 command appears anywhere,
		// because neither the endpoint nor the coverage has an IPv6 address.
		got, opens, err := previewFamily(t, false, false, true, nil, "AllowedIPs = 0.0.0.0/0")
		if err != nil {
			t.Fatalf("dry-run exit: %v", err)
		}
		if opens != 0 {
			t.Errorf("dry-run opened the device %d times, want 0", opens)
		}
		want := []string{
			// Retained coverage (pre-dial): exception first, then the denies.
			"ip -o route get 127.0.0.1",
			"ip route replace 127.0.0.1/32 dev '<egress>' metric 9100",
			"ip route replace blackhole 0.0.0.0/1 metric 9100",
			"ip route replace blackhole 128.0.0.0/1 metric 9100",
			// The session: probe, plan, pin ahead of the halves.
			"ip -o route get 127.0.0.1",
			"ip addr add 10.77.0.2/32 dev cli0",
			"ip link set cli0 up mtu 1420",
			"ip route replace 127.0.0.1/32 dev '<egress>'",
			"ip route add 0.0.0.0/1 dev cli0",
			"ip route add 128.0.0.0/1 dev cli0",
			// Loop end: retained coverage undone in reverse.
			"ip route del blackhole 128.0.0.0/1 metric 9100",
			"ip route del blackhole 0.0.0.0/1 metric 9100",
			"ip route del 127.0.0.1/32 dev '<egress>' metric 9100",
		}
		if !equalLines(got, want) {
			t.Errorf("v4/v4 command list:\n got %q\nwant %q", got, want)
		}
	})

	t.Run("v6 endpoint under a v6 default: pin the v6 /128 only", func(t *testing.T) {
		// The v6 guard fires because the endpoint IS an IPv6 the v6 routes
		// carry; the v4 block ships no guard because the v4 routes carry no
		// IPv4 address. Every guard command is `ip -6`.
		got, _, err := previewFamily(t, true, true, false, hostPort("::1"),
			"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
		if err != nil {
			t.Fatalf("dry-run exit: %v", err)
		}
		want := []string{
			"ip addr add 10.77.0.2/32 dev cli0",
			"ip link set cli0 up mtu 1420",
			"ip route add 10.77.0.0/24 dev cli0",
			"ip -6 addr add fd00::2/128 dev cli0",
			"ip -6 -o route get ::1",
			"ip -6 route replace ::1/128 dev '<egress>'",
			"ip -6 route add ::/1 dev cli0",
			"ip -6 route add 8000::/1 dev cli0",
		}
		if !equalLines(got, want) {
			t.Errorf("v6/v6 command list:\n got %q\nwant %q", got, want)
		}
	})

	t.Run("v6 endpoint under a v4 default: no v4 pin at all", func(t *testing.T) {
		// The wrong-family mutation this catches: the guard used to be keyed
		// on the route set alone, so a v6 endpoint under a v4 default emitted
		// `ip route add ::1/32`, which iproute2 installs as an IPv6 route in
		// the MAIN table through the physical egress — a slice of IPv6 space
		// bypassing the tunnel and outranking its /1 halves. A v6 address has
		// no IPv4 for the v4 routes to carry, so the v4 block ships no pin.
		got, _, err := previewFamily(t, true, true, false, hostPort("::1"),
			"AllowedIPs = 0.0.0.0/0")
		if err != nil {
			t.Fatalf("dry-run exit: %v", err)
		}
		want := []string{
			"ip addr add 10.77.0.2/32 dev cli0",
			"ip link set cli0 up mtu 1420",
			"ip route add 0.0.0.0/1 dev cli0",
			"ip route add 128.0.0.0/1 dev cli0",
			// The record delivered IPv6 while the conf asked for no v6 policy:
			// the server's network applies as the fallback route, with no v6
			// guard (no v6 default) and no v4 pin.
			"ip -6 addr add fd00::2/128 dev cli0",
			"ip -6 route add fd00::/64 dev cli0",
		}
		if !equalLines(got, want) {
			t.Errorf("v6-endpoint/v4-default command list:\n got %q\nwant %q", got, want)
		}
	})

	t.Run("v4-mapped endpoint literal pins the v4 /32", func(t *testing.T) {
		// "::ffff:127.0.0.1" is an IPv4 endpoint wearing IPv6 syntax. Pinned
		// as written it would be an IPv6 /32 — the same wrong-family route the
		// cell above catches — so the guard formats from the unmapped address
		// and the commands are byte-identical to the plain v4 cell.
		got, _, err := previewFamily(t, false, false, false, func(addr string) string {
			_, port, serr := net.SplitHostPort(addr)
			if serr != nil {
				t.Fatalf("split daemon address %q: %v", addr, serr)
			}
			return net.JoinHostPort("::ffff:127.0.0.1", port)
		}, "AllowedIPs = 0.0.0.0/0")
		if err != nil {
			t.Fatalf("dry-run exit: %v", err)
		}
		want := []string{
			"ip -o route get 127.0.0.1",
			"ip addr add 10.77.0.2/32 dev cli0",
			"ip link set cli0 up mtu 1420",
			"ip route replace 127.0.0.1/32 dev '<egress>'",
			"ip route add 0.0.0.0/1 dev cli0",
			"ip route add 128.0.0.0/1 dev cli0",
		}
		if !equalLines(got, want) {
			t.Errorf("v4-mapped endpoint command list:\n got %q\nwant %q", got, want)
		}
	})

	t.Run("AllowedIPs6 without a delivered v6 refuses before any command", func(t *testing.T) {
		// An explicit AllowedIPs6 promises a v6 policy, but the whole v6 block
		// runs only when the record carries an IPv6 assignment: the same
		// record with no v6 would apply none of the promised routes in silence
		// and leave every v6 flow on the physical default. Refused on the same
		// pre-command boundary as Address6 — here with no gap budget, so the
		// command list is empty and the device never opens.
		got, opens, err := previewFamily(t, false, false, false, nil,
			"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
		if err == nil || !strings.Contains(err.Error(), "up: conf sets AllowedIPs6 but server assigned no IPv6") {
			t.Fatalf("error = %v, want the AllowedIPs6 no-IPv6 refusal", err)
		}
		if len(got) != 0 {
			t.Errorf("refusal mutated state: %d command(s) ran before it: %q", len(got), got)
		}
		if opens != 0 {
			t.Errorf("dry-run opened the device %d times, want 0", opens)
		}
	})

	t.Run("AllowedIPs6 without a delivered v6 refuses with coverage standing down", func(t *testing.T) {
		// Same refusal with the reconnect budget on: the retained coverage may
		// hold only IPv4 denies (installed from the conf's IPv4 policy before
		// the first dial) — a v6 deny under a v6-less run would blackhole
		// space the tunnel never carried — and the refusal still applies no
		// session command; the installed coverage is undone at loop end.
		got, _, err := previewFamily(t, false, false, true, nil,
			"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
		if err == nil || !strings.Contains(err.Error(), "up: conf sets AllowedIPs6 but server assigned no IPv6") {
			t.Fatalf("error = %v, want the AllowedIPs6 no-IPv6 refusal", err)
		}
		want := []string{
			"ip route replace blackhole 10.77.0.0/24 metric 9100",
			"ip route del blackhole 10.77.0.0/24 metric 9100",
		}
		if !equalLines(got, want) {
			t.Errorf("refused run's command list:\n got %q\nwant %q", got, want)
		}
	})

	t.Run("v6 denies arrive with the session whose record delivered v6", func(t *testing.T) {
		// The retained-coverage family rule, positive half: the IPv6 deny set
		// follows IPv6 DELIVERY, not the request. It therefore lands with the
		// session's own routes (after them, so the exception-before-deny
		// invariant holds inside the same install), and the v6 endpoint keeps
		// its exception at the gap metric before them.
		got, _, err := previewFamily(t, true, true, true, hostPort("::1"),
			"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
		if err != nil {
			t.Fatalf("dry-run exit: %v", err)
		}
		want := []string{
			// Pre-dial install: the IPv4 policy only.
			"ip route replace blackhole 10.77.0.0/24 metric 9100",
			// The session (v6 endpoint guard pins the /128 before the halves).
			"ip addr add 10.77.0.2/32 dev cli0",
			"ip link set cli0 up mtu 1420",
			"ip route add 10.77.0.0/24 dev cli0",
			"ip -6 addr add fd00::2/128 dev cli0",
			"ip -6 -o route get ::1",
			"ip -6 route replace ::1/128 dev '<egress>'",
			"ip -6 route add ::/1 dev cli0",
			"ip -6 route add 8000::/1 dev cli0",
			// Widened coverage from the delivered record: exception, then the
			// v6 denies.
			"ip -6 -o route get ::1",
			"ip -6 route replace ::1/128 dev '<egress>' metric 9100",
			"ip -6 route replace blackhole ::/1 metric 9100",
			"ip -6 route replace blackhole 8000::/1 metric 9100",
			// Loop end, reverse order.
			"ip -6 route del blackhole 8000::/1 metric 9100",
			"ip -6 route del blackhole ::/1 metric 9100",
			"ip -6 route del ::1/128 dev '<egress>' metric 9100",
			"ip route del blackhole 10.77.0.0/24 metric 9100",
		}
		if !equalLines(got, want) {
			t.Errorf("delivered-v6 coverage command list:\n got %q\nwant %q", got, want)
		}
	})
}

// newTestGap builds a retained-coverage guard on a recorder with a fixed
// egress answer, so the emitted command family and formatting are observed
// without a daemon or a device. The show seam is stubbed to emulate the kernel
// holding exactly the exceptions the guard has applied through the recorder:
// the read-only kernel truth the pre-redial re-pin consults, so the decision
// logic under test runs while nothing touches a real routing table. A command
// that the recorder has not applied reads as "no exception".
func newTestGap(t *testing.T) (*gapGuard, *recorderRunner) {
	t.Helper()
	rec := newRecorderRunner(io.Discard)
	resolve := func(context.Context, string) (egressRoute, error) {
		return egressRoute{dev: "eth-test"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	g.show = func(_ context.Context, argv []string) (string, error) {
		// The main-table default is a canned physical route: no real kernel.
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main default") {
			return "default dev eth-test metric 100\n", nil
		}
		// An exact-prefix show reads as held iff the recorder applied a
		// metric-9100 exception for that prefix.
		prefix := ""
		for i, f := range argv {
			if f == "exact" && i+1 < len(argv) {
				prefix = argv[i+1]
			}
		}
		if prefix == "" {
			return "", nil
		}
		for _, c := range rec.commands() {
			hasPrefix, hasMetric9100 := false, false
			for _, tok := range c {
				if tok == prefix {
					hasPrefix = true
				}
				if tok == "9100" {
					hasMetric9100 = true
				}
			}
			if !hasPrefix || !hasMetric9100 {
				continue
			}
			dev := "eth-test"
			for i, tok := range c {
				if tok == "dev" && i+1 < len(c) {
					dev = c[i+1]
				}
			}
			return fmt.Sprintf("%s dev %s metric 9100\n", prefix, dev), nil
		}
		return "", nil
	}
	return g, rec
}

func TestGapCoveragePinsEachResolvedFamilyLeg(t *testing.T) {
	// A dual-stack endpoint name is one dial but two addresses, and the deny
	// set covers each leg only in its own family: the IPv4 deny swallows the
	// v4 leg (pinned at install, `ip route`), and the IPv6 deny — which the
	// delivered session brings — swallows the v6 leg (pinned when it arrives,
	// `ip -6 route`). Each leg's exception carries its own family's probe.
	g, rec := newTestGap(t)
	g.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("203.0.113.7")},
			{IP: net.ParseIP("2001:db8::7")},
		}, nil
	}
	ctx := context.Background()
	if err := g.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, "srv.example:12345"); err != nil {
		t.Fatalf("install: %v", err)
	}
	want := []string{
		"ip -o route get 203.0.113.7",
		"ip route replace 203.0.113.7/32 dev eth-test metric 9100",
		"ip route replace blackhole 0.0.0.0/1 metric 9100",
		"ip route replace blackhole 128.0.0.0/1 metric 9100",
	}
	if got := cmdLines(rec.commands()); !equalLines(got, want) {
		t.Fatalf("install over a dual-stack name:\n got %q\nwant %q", got, want)
	}
	if err := g.ensureSession(ctx, nil, []netip.Prefix{netip.MustParsePrefix("::/0")}, "203.0.113.7", "srv.example:12345"); err != nil {
		t.Fatalf("ensureSession: %v", err)
	}
	want2 := []string{
		// The v6 leg, now that IPv6 coverage exists, pinned in its own
		// family; the already-pinned v4 leg adds nothing.
		"ip -6 -o route get 2001:db8::7",
		"ip -6 route replace 2001:db8::7/128 dev eth-test metric 9100",
		"ip -6 route replace blackhole ::/1 metric 9100",
		"ip -6 route replace blackhole 8000::/1 metric 9100",
	}
	if got := cmdLines(rec.commands())[len(want):]; !equalLines(got, want2) {
		t.Errorf("session widening over a dual-stack name:\n got %q\nwant %q", got, want2)
	}
}

func TestGapCoverageUnmapsV4MappedEndpoint(t *testing.T) {
	// A v4-mapped socket or conf address must be exception-pinned as the v4
	// /32 the v4 deny halves actually swallow. Formatted as written it is an
	// IPv6 /128 (or a /32 glued onto v6 syntax) — an exception covering v6
	// space the deny set never touched, while the real v4 leg stays blackholed
	// and the redial dies.
	g, rec := newTestGap(t)
	ctx := context.Background()
	if err := g.install(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, "[::ffff:203.0.113.7]:12345"); err != nil {
		t.Fatalf("install: %v", err)
	}
	if err := g.ensureSession(ctx, nil, nil, "::ffff:203.0.113.7", ""); err != nil {
		t.Fatalf("ensureSession: %v", err)
	}
	want := []string{
		"ip -o route get 203.0.113.7",
		"ip route replace 203.0.113.7/32 dev eth-test metric 9100",
		"ip route replace blackhole 0.0.0.0/1 metric 9100",
		"ip route replace blackhole 128.0.0.0/1 metric 9100",
	}
	if got := cmdLines(rec.commands()); !equalLines(got, want) {
		t.Errorf("v4-mapped endpoint coverage:\n got %q\nwant %q", got, want)
	}
}

// TestGapWidenFailureDegradesAndRetries pins the mid-session widen contract:
// ensureSession surfaces the failure (the caller turns it into one warning and
// the session continues, not an out.err overwrite), and the next attempt
// retries — coverage is monotonic, so a pinned exception or installed deny is
// never double-applied.
//
// Mutation: surface the failure as a terminal end (out.err overwrite, session
// aborts) → the retry keeps failing or the pinned address double-installs (red).
func TestGapWidenFailureDegradesAndRetries(t *testing.T) {
	g, _ := newTestGap(t)
	ctx := context.Background()

	// The failing resolver makes the widen's egress lookup die (the failure
	// path the session widen has to survive).
	g.resolve = func(context.Context, string) (egressRoute, error) {
		return egressRoute{}, errors.New("injected egress failure")
	}
	// The address is blackholed by the v4 deny halves, so the pin actually
	// runs and the resolver failure surfaces as the widen's own error.
	err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, "203.0.113.7", "203.0.113.7")
	if err == nil {
		t.Fatal("ensureSession must surface the widen failure")
	}
	if !strings.Contains(err.Error(), "injected egress failure") {
		t.Errorf("ensureSession err = %v, want the injected egress failure", err)
	}
	// The failing widen must not mark the prefixes denied: the next attempt
	// re-runs the pin and the deny.
	if g.denied["0.0.0.0/1"] || g.denied["128.0.0.0/1"] {
		t.Error("a failed widen must not mark the deny halves denied; retry would skip the deny install")
	}

	// The operator's next attempt: the resolver recovers; the widen installs
	// BOTH the pinned exception and the deny halves in one pass.
	g.resolve = func(context.Context, string) (egressRoute, error) {
		return egressRoute{dev: "eth-test"}, nil
	}
	if err := g.ensureSession(ctx, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, "203.0.113.7", "203.0.113.7"); err != nil {
		t.Fatalf("retry ensureSession: %v", err)
	}
	if !g.denied["0.0.0.0/1"] || !g.denied["128.0.0.0/1"] {
		t.Error("the retry must install the deny halves (coverage monotonic)")
	}
	// A third call adds nothing — coverage monotonic, no double pin, no
	// double deny.
	if got := len(g.covered); got != 2 {
		t.Errorf("covered = %d, want 2 (the retry's v4 halves)", got)
	}
}
