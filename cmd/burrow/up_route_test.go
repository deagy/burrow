package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/iface"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// up_route_test.go is the route-plan pin (the masked-fallback fix and the
// default-route-guard low finding). Two behaviours changed in up.go and are
// pinned here against the recorder runner:
//
//   - The AllowedIPs(/AllowedIPs6) fallback prefix is MASKED, so a route derived
//     from the assigned address names the network it belongs to (10.77.0.0/24)
//     rather than the host address with a prefix glued on (10.77.0.2/24), which
//     `ip route add` refuses outright.
//   - The default-route guard fires for ANY effective route that would carry the
//     endpoint into the tunnel — a split default (0.0.0.0/1 + 128.0.0.0/1) or a
//     plain supernet that contains the endpoint — not only the literal 0.0.0.0/0.
//     The endpoint /32 is pinned ahead of the first carrying route, and a route
//     set with no literal default keeps emitting its routes and never a `default`.

// installIPShim installs an `ip` shim in dir that answers every `ip ... route get`
// probe with the given body (so the egress resolver parses a fixed device).
func installIPShim(t *testing.T, dir, body string) {
	t.Helper()
	p := filepath.Join(dir, "ip")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// runClientWithEgressProbe starts a v4 daemon, runs `up` with cc against it on a recorder,
// waits for the whole apply plan, cancels, and returns the recorded argv lines.
// The daemon is torn down before returning. egressBody is the `ip route get`
// shim output (it pins the egress device the guard writes the /32 to). sk is the
// SAME server key the conf pins via [Server].ServerKey, so the handshake confirms.
func runClientWithEgressProbe(t *testing.T, cc *clientConf, addr string, alice testIdentity, sk testServerKey, egressBody string) []string {
	t.Helper()
	dir := t.TempDir()
	installIPShim(t, dir, egressBody)

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	done, cancel := runUpClientAsync(daemonCtx, cc, &safeBuffer{}, rec, op)
	waitFor(t, 5*time.Second, "the full apply plan", func() bool { return rec.ApplyCount() >= 3 })
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	return cmdLines(rec.Commands())
}

func TestFallbackPrefixIsMasked(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, teardownRevocationPortBase)
	sk := makeTestServerKey(t, dir)
	// A conf-path daemon (Address = 10.77.0.1/24) sends netinfo prefix=24, which
	// the AllowedIPs fallback uses. (The flag path sends prefix=0 -> a /32 host
	// route, which masking leaves unchanged, so only the conf path can show the
	// masked network.)
	sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	// AllowedIPs unset -> fallback = tun_ip/prefix masked = 10.77.0.0/24, not the
	// assigned host 10.77.0.2/24 (which `ip route add` rejects).
	cc, err := LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	installIPShim(t, dir, `echo "127.0.0.1 dev eth-test scope link src 127.0.0.1"`)
	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	done, cancel := runUpClientAsync(daemonCtx, cc, &safeBuffer{}, rec, op)
	waitFor(t, 5*time.Second, "the fallback apply plan", func() bool { return rec.ApplyCount() >= 3 })
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}

	got := cmdLines(rec.Commands())
	if !containsLine(got, "ip route add 10.77.0.0/24 dev cli0") {
		t.Errorf("masked fallback route 10.77.0.0/24 missing:\n%v", got)
	}
	for _, c := range got {
		if strings.HasPrefix(c, "ip route add 10.77.0.2/24 ") {
			t.Errorf("unmasked fallback %q emitted (the pre-fix bug):\n%v", c, got)
		}
	}
}

func TestGuardPinsBeforeSplitDefault(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)
	sk := makeTestServerKey(t, dir)
	// A split default (the wg-quick "everything but the LAN" idiom) covers every
	// IPv4 address without naming 0.0.0.0/0. 127.0.0.1 (the endpoint) falls in
	// 0.0.0.0/1, so the guard must pin the endpoint /32 AHEAD of that route and
	// never emit a literal default.
	cc, err := LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 0.0.0.0/1,128.0.0.0/1"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	got := runClientWithEgressProbe(t, cc, addr, alice, sk, `echo "127.0.0.1 dev eth-test scope link src 127.0.0.1"`)
	host, _, _ := net.SplitHostPort(addr) // 127.0.0.1
	want := []string{
		"ip -o route get " + host,
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route replace " + host + "/32 dev eth-test",
		"ip route add 0.0.0.0/1 dev cli0",
		"ip route add 128.0.0.0/1 dev cli0",
		// Teardown LIFO.
		"ip route del 128.0.0.0/1 dev cli0",
		"ip route del 0.0.0.0/1 dev cli0",
		"ip route del " + host + "/32 dev eth-test",
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
	}
	if !equalLines(got, want) {
		t.Errorf("split-default guard commands:\n got %v\nwant %v", got, want)
	}
	for _, c := range got {
		if strings.Contains(c, " add default ") || strings.Contains(c, " del default ") {
			t.Errorf("split-default route set must not emit a literal default: %q", c)
		}
	}
}

func TestGuardPinsBeforeCarryingSupernet(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)
	sk := makeTestServerKey(t, dir)
	// No default anywhere, but 127.0.0.0/8 carries the endpoint 127.0.0.1, so the
	// endpoint /32 must be pinned ahead of that route; 8.8.8.8/32 follows as-is.
	cc, err := LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 127.0.0.0/8,8.8.8.8/32"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	got := runClientWithEgressProbe(t, cc, addr, alice, sk, `echo "127.0.0.1 dev eth-test scope link src 127.0.0.1"`)
	host, _, _ := net.SplitHostPort(addr)
	want := []string{
		"ip -o route get " + host,
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route replace " + host + "/32 dev eth-test",
		"ip route add 127.0.0.0/8 dev cli0",
		"ip route add 8.8.8.8/32 dev cli0",
		"ip route del 8.8.8.8/32 dev cli0",
		"ip route del 127.0.0.0/8 dev cli0",
		"ip route del " + host + "/32 dev eth-test",
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
	}
	if !equalLines(got, want) {
		t.Errorf("carrying-supernet guard commands:\n got %v\nwant %v", got, want)
	}
}

func TestNoGuardWhenEndpointNotCarried(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)
	sk := makeTestServerKey(t, dir)
	// The tunnel network does not contain the endpoint 127.0.0.1, so no guard:
	// no egress probe, no endpoint /32, just the configured route.
	cc, err := LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 10.77.0.0/24"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	// The shim would answer a probe, but none must be issued.
	got := runClientWithEgressProbe(t, cc, addr, alice, sk, `echo "127.0.0.1 dev eth-test scope link src 127.0.0.1"`)
	want := []string{
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route add 10.77.0.0/24 dev cli0",
		"ip route del 10.77.0.0/24 dev cli0",
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
	}
	if !equalLines(got, want) {
		t.Errorf("unguarded route set commands:\n got %v\nwant %v", got, want)
	}
	for _, c := range got {
		if strings.Contains(c, "route get") {
			t.Errorf("endpoint not carried must not probe egress: %q", c)
		}
	}
}

func containsLine(lines []string, want string) bool {
	for _, l := range lines {
		if l == want {
			return true
		}
	}
	return false
}

// The default-route guard must reproduce the endpoint's real
// pre-session path. Two defects are pinned here:
//
//   - An off-link endpoint is reached through a next hop; the pinned /32
//     must carry "via <gw>" (and its undo), because a /32 written "dev <dev>"
//     alone is installed on-link, ARPs for the endpoint on the egress device,
//     and the transport loses its route.
//   - The /32 must name the address the session socket actually carries: a
//     DNS endpoint resolves, and "ip route add localhost/32" is not a route.

// TestGuardPinCarriesNextHop pins the via form: the `ip -o route get` shim
// answers with a next hop, and both the applied and the undone /32 must
// reproduce it.
func TestGuardPinCarriesNextHop(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, stateIdentityPortBase)
	sk := makeTestServerKey(t, dir)
	cc, err := LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 127.0.0.0/8"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	got := runClientWithEgressProbe(t, cc, addr, alice, sk,
		`echo "127.0.0.1 via 10.99.0.1 dev eth-test proto kernel scope link src 10.99.0.2"`)
	host, _, _ := net.SplitHostPort(addr)
	if !containsLine(got, "ip route replace "+host+"/32 via 10.99.0.1 dev eth-test") {
		t.Errorf("endpoint /32 lost the next hop (add):\n%v", got)
	}
	if !containsLine(got, "ip route del "+host+"/32 via 10.99.0.1 dev eth-test") {
		t.Errorf("endpoint /32 lost the next hop (del):\n%v", got)
	}
	for _, c := range got {
		if strings.HasPrefix(c, "ip route replace "+host+"/32 dev") {
			t.Errorf("via-less on-link pin emitted for an off-link endpoint: %q", c)
		}
	}
}

// TestGuardPinsResolvedEndpointAddress runs the session against a
// "localhost" endpoint: the guard must pin the address the connected socket
// carries (127.0.0.1), not the conf string. The shim answers every route get
// with the same body, so the only signal is which host the probe and the
// /32 name.
func TestGuardPinsResolvedEndpointAddress(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, stateIdentityPortBase)
	sk := makeTestServerKey(t, dir)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	// The daemon listens on addr (127.0.0.1:port); the client endpoint names
	// it through the resolver.
	cc, err := LoadClientConf(writeUpClientConf(t, dir, "localhost:"+port, alice.seedPath, sk.pubPath,
		"AllowedIPs = 127.0.0.0/8"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	got := runClientWithEgressProbe(t, cc, addr, alice, sk,
		`echo "127.0.0.1 dev eth-test scope link src 127.0.0.1"`)
	if !containsLine(got, "ip -o route get 127.0.0.1") {
		t.Errorf("egress probe did not name the resolved endpoint address:\n%v", got)
	}
	if !containsLine(got, "ip route replace 127.0.0.1/32 dev eth-test") {
		t.Errorf("guard did not pin the resolved endpoint address:\n%v", got)
	}
	for _, c := range got {
		if strings.Contains(c, "localhost") {
			t.Errorf("conf endpoint string leaked into a route command: %q", c)
		}
	}
}

// ---------------------------------------------------------------------------
// Retained deny coverage across the reconnect gap, /1 default halves, and
// post-apply selection verification.
// ---------------------------------------------------------------------------

// writeGapUpClientConf writes a client conf with a [Tunnel] Reconnect budget
// (the gap coverage only exists while the loop does) plus caller [Interface]
// lines.
func writeGapUpClientConf(t *testing.T, dir, addr, identityFile, serverKeyPath string, ifaceLines ...string) string {
	t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("gap-client-%d.conf", atomic.AddInt32(&upConfSeq, 1)))
	var b strings.Builder
	b.WriteString("[Interface]\nTun = cli0\n")
	for _, l := range ifaceLines {
		b.WriteString(l + "\n")
	}
	b.WriteString("[Tunnel]\nReconnect = 5\n")
	b.WriteString("[Server]\n")
	fmt.Fprintf(&b, "Endpoint = %s\nClientID = alice\nIdentityFile = %s\nServerKey = %s\n", addr, identityFile, serverKeyPath)
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// installGapIPShim installs an `ip` shim that logs every probe to dir/probe.log,
// answers the selection probes as if devName owned the default, and answers
// every other route get with egressBody (the physical path). Slowly faithful on
// the gap exception: a `route show exact` for an address whose add/replace was
// logged echoes the metric-9100 exception back, so the kernel-truth seam the
// redial re-pin reads behaves like a real kernel holding exactly what the
// guard applied.
func installGapIPShim(t *testing.T, dir, devName, egressBody string) {
	t.Helper()
	shim := `echo "$*" >> "` + dir + `/probe.log"
case "$*" in
  *"route get 1.1.1.1"*|*"route get 200.0.0.1"*) echo "` + iface.SelectionProbe4Low + ` dev ` + devName + ` scope link" ;;
  *" route show exact "*)
    prefix=$(echo "$*" | sed -n 's/.*exact \([^ ]*\).*/\1/p')
    if grep -qs "route add $prefix " "` + dir + `/probe.log" || grep -qs "route replace $prefix " "` + dir + `/probe.log"; then
      echo "$prefix dev eth-test metric 9100"
    fi
    ;;
  *) echo "` + egressBody + `" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte("#!/bin/sh\n"+shim), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func probeLogHas(dir, want string) bool {
	log, err := os.ReadFile(filepath.Join(dir, "probe.log"))
	return err == nil && strings.Contains(string(log), want)
}

// TestGapDeniesRetainedAcrossSessionUndo pins the whole gap story in one
// ordered command list: the deny halves and the endpoint exception are
// installed BEFORE the first session, sit outside the per-session LIFO undo
// (a session teardown must not clear them — that deletion-before-redial is
// what leaked traffic through the physical default), the default lands as the
// two /1 halves rather than a literal default, and the deny coverage is
// removed only when the loop ends, in reverse order. It also pins the
// destruction identity rule: teardown never deletes a link by name — the
// interface dies through the device's own descriptor-derived identity at
// close — and never destroys a device it does not own.
func TestGapDeniesRetainedAcrossSessionUndo(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)
	sk := makeTestServerKey(t, dir)
	installGapIPShim(t, dir, "cli0", "127.0.0.1 dev eth-test scope link src 127.0.0.1")

	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	cli := newFakeTun("cli0")
	installFakeTuns(t, newFakeTun("srv0"), cli)
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

	cc, err := LoadClientConf(writeGapUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	// The runner's command log goes into the same probe.log the shim reads:
	// the shim emulates the kernel, and the kernel holds exactly what this
	// guard applied — so the shim's "route show exact" grep is answered from
	// the same record the process keeps.
	probeFile, err := os.OpenFile(filepath.Join(dir, "probe.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = probeFile.Close() })
	rec := newRecorderRunner(probeFile)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	done, cancel := runUpClientAsync(daemonCtx, cc, &safeBuffer{}, rec, op)
	waitFor(t, 5*time.Second, "session plus retained coverage", func() bool {
		return rec.ApplyCount() >= 9 && probeLogHas(dir, "route get "+iface.SelectionProbe4High)
	})
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}

	host, _, _ := net.SplitHostPort(addr) // 127.0.0.1
	want := []string{
		// Retained coverage, installed once before the first dial: the
		// endpoint exception first (its prefix must beat the deny from the
		// first moment the deny exists), then the two deny halves.
		"ip -o route get " + host,
		"ip route replace " + host + "/32 dev eth-test metric 9100",
		"ip route replace blackhole 0.0.0.0/1 metric 9100",
		"ip route replace blackhole 128.0.0.0/1 metric 9100",
		// The session, with its own metric-0 pin and /1 halves.
		"ip -o route get " + host,
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route replace " + host + "/32 dev eth-test",
		"ip route add 0.0.0.0/1 dev cli0",
		"ip route add 128.0.0.0/1 dev cli0",
		// Per-session teardown, LIFO — and NO deny command among it:
		// the retained coverage survives the gap.
		"ip route del 128.0.0.0/1 dev cli0",
		"ip route del 0.0.0.0/1 dev cli0",
		"ip route del " + host + "/32 dev eth-test",
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
		// The loop ended: only now is the coverage removed, in reverse.
		"ip route del blackhole 128.0.0.0/1 metric 9100",
		"ip route del blackhole 0.0.0.0/1 metric 9100",
		"ip route del " + host + "/32 metric 9100",
	}
	got := cmdLines(rec.Commands())
	if !equalLines(got, want) {
		t.Errorf("gap-coverage command list:\n got %v\nwant %v", got, want)
	}
	for _, c := range got {
		if strings.Contains(c, "link del") {
			t.Errorf("teardown deleted a link by name (the wrong-device hazard): %q", c)
		}
		if strings.Contains(c, " add default ") || strings.Contains(c, " del default ") {
			t.Errorf("default emitted as a literal instead of the /1 halves: %q", c)
		}
	}
	// The interface died through the device object's own close (which carries
	// the descriptor-derived identity on a real device) — not through any
	// by-name delete in the list above.
	if !cli.isClosed() {
		t.Error("device was never closed: the interface outlived the session")
	}
}

// TestSelectionNotConfirmedFailsClosed pins the honest abort: when the tunnel
// did not win the default after apply (here the probe keeps answering the
// physical device), the session must end non-zero naming the probe, and the
// deferred teardown must undo everything — no half-applied state, no exit 0.
func TestSelectionNotConfirmedFailsClosed(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)
	sk := makeTestServerKey(t, dir)
	// Every probe — endpoint egress AND selection — answers dev eth-test: the
	// guard is happy, the selection check is not.
	installIPShim(t, dir, `echo "127.0.0.1 dev eth-test scope link src 127.0.0.1"`)

	savedDeadline, savedInterval := iface.SelectionVerifyDeadline, iface.SelectionVerifyInterval
	iface.SelectionVerifyDeadline, iface.SelectionVerifyInterval = 400*time.Millisecond, 50*time.Millisecond
	defer func() { iface.SelectionVerifyDeadline, iface.SelectionVerifyInterval = savedDeadline, savedInterval }()

	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

	cc, err := LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	done, cancel := runUpClientAsync(daemonCtx, cc, &safeBuffer{}, rec, op)
	defer cancel()
	err = awaitDone(t, "up client", done)
	if err == nil {
		t.Fatal("a lost default selection must exit non-zero")
	}
	for _, want := range []string{"default-route selection not confirmed", "route get " + iface.SelectionProbe4Low, "want cli0"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("selection error %q missing %q", err, want)
		}
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	// Nothing half-applied: both halves are undone through the session's LIFO
	// teardown even though the session aborted before traffic ever ran.
	got := cmdLines(rec.Commands())
	for _, want := range []string{"ip route del 0.0.0.0/1 dev cli0", "ip route del 128.0.0.0/1 dev cli0", "ip addr del 10.77.0.2/32 dev cli0", "ip link set cli0 down"} {
		if !containsLine(got, want) {
			t.Errorf("aborted session left state unapplied/undone, missing %q:\n%v", want, got)
		}
	}
}

// TestDefaultSelectionRetriesThenConfirms exercises the confirmation loop
// directly: transient wrong answers are retried within the window until the
// tunnel wins (the kernel route table can lag the install by one rtnl cycle),
// a persistently wrong answer exhausts the window and reports the probe that
// lost, and a resolver failure counts as a lost probe rather than a pass.
func TestDefaultSelectionRetriesThenConfirms(t *testing.T) {
	savedDeadline, savedInterval := iface.SelectionVerifyDeadline, iface.SelectionVerifyInterval
	iface.SelectionVerifyDeadline, iface.SelectionVerifyInterval = 2*time.Second, 10*time.Millisecond
	defer func() { iface.SelectionVerifyDeadline, iface.SelectionVerifyInterval = savedDeadline, savedInterval }()
	ctx := context.Background()

	calls := 0
	flimsy := func(context.Context, string) (egressRoute, error) {
		calls++
		if calls <= 3 {
			return egressRoute{Dev: "wlan0"}, nil
		}
		return egressRoute{Dev: "cli0"}, nil
	}
	if err := verifyDefaultSelection(ctx, flimsy, "cli0", true, false); err != nil {
		t.Errorf("selection that wins after retries must pass, got %v", err)
	}

	losing := func(context.Context, string) (egressRoute, error) { return egressRoute{Dev: "wlan0"}, nil }
	err := verifyDefaultSelection(ctx, losing, "cli0", true, false)
	if err == nil || !strings.Contains(err.Error(), "not confirmed") || !strings.Contains(err.Error(), iface.SelectionProbe4Low) {
		t.Errorf("persistently wrong selection must fail naming the probe, got %v", err)
	}
	if strings.Contains(err.Error(), iface.SelectionProbe6Low) {
		t.Errorf("v4-only request probed v6: %v", err)
	}
	if !strings.Contains(err.Error(), "200.0.0.1") && strings.Contains(err.Error(), "1.1.1.1") {
		// Both halves probed; the reported failure names the first losing one.
		t.Log("first losing probe reported")
	}

	broken := func(_ context.Context, host string) (egressRoute, error) {
		return egressRoute{}, fmt.Errorf("ip route get %s: Network is unreachable", host)
	}
	if err := verifyDefaultSelection(ctx, broken, "cli0", false, true); err == nil {
		t.Error("resolver failure must not pass the selection check")
	}

	// A cancel mid-check is the operator signal winning, not a failure.
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	if err := verifyDefaultSelection(cctx, losing, "cli0", true, true); err != nil {
		t.Errorf("cancelled selection check must end as the signal wins, got %v", err)
	}
}

// TestOpenDeviceRetriesExclusiveBusy pins the reconnect re-open window: an
// exclusive TUN open answers EBUSY while the previous session's destroy is
// still draining the name, so the reconnect path retries EBUSY within the
// window and succeeds the moment the name frees. A non-reconnect run
// (retryBusy=false) gets the historical single attempt, and a non-EBUSY
// failure — a foreign device truly holding the name — is reported unchanged
// without burning the window.
func TestOpenDeviceRetriesExclusiveBusy(t *testing.T) {
	savedDeadline, savedInterval := iface.DeviceReopenDeadline, iface.DeviceReopenInterval
	iface.DeviceReopenDeadline, iface.DeviceReopenInterval = 2*time.Second, 5*time.Millisecond
	defer func() { iface.DeviceReopenDeadline, iface.DeviceReopenInterval = savedDeadline, savedInterval }()

	busyThenFree := func(calls *int) func(string) (tunDevice, error) {
		return func(string) (tunDevice, error) {
			*calls++
			if *calls <= 2 {
				return nil, syscall.EBUSY
			}
			return &fakeTun{name: "cli0"}, nil
		}
	}
	calls := 0
	dev, err := openDevice(context.Background(), busyThenFree(&calls), "cli0", true)
	if err != nil || dev == nil {
		t.Errorf("reconnect re-open must ride out two EBUSY answers, got dev=%v err=%v", dev, err)
	}
	if calls != 3 {
		t.Errorf("retries consumed %d attempts, want 3 (two EBUSY, one success)", calls)
	}

	calls = 0
	dev, err = openDevice(context.Background(), busyThenFree(&calls), "cli0", false)
	if dev != nil || err == nil {
		t.Errorf("single-attempt path must neither retry nor pretend success: dev=%v err=%v", dev, err)
	}
	if calls != 1 {
		t.Errorf("single-attempt path made %d attempts, want 1", calls)
	}

	permErr := errors.New("no such device")
	calls = 0
	never := func(string) (tunDevice, error) { calls++; return nil, permErr }
	if _, err := openDevice(context.Background(), never, "cli0", true); !errors.Is(err, permErr) {
		t.Errorf("a non-EBUSY failure must surface unchanged, got %v", err)
	}
	if calls != 1 {
		t.Errorf("non-EBUSY failure retried %d times, want 1", calls)
	}

	// A genuine conflict (EBUSY for the whole window) reports the busy error
	// rather than hanging or succeeding on a device it never got.
	still := 0
	conflict := func(string) (tunDevice, error) { still++; return nil, syscall.EBUSY }
	if dev, err := openDevice(context.Background(), conflict, "cli0", true); dev != nil || !errors.Is(err, syscall.EBUSY) {
		t.Errorf("an exhausted EBUSY window must report EBUSY, got dev=%v err=%v", dev, err)
	}
}

// TestGapGuardDryRunPreview pins the no-mutation preview: with a reconnect
// budget, the dry-run transcript shows the retained deny coverage, the
// endpoint exception through the placeholder egress, the /1 halves, and the
// coverage removal at loop end — and still opens no device and applies
// nothing.
func TestGapGuardDryRunPreview(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
	sk := makeTestServerKey(t, dir)
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

	cc, err := LoadClientConf(writeGapUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	stdout := &safeBuffer{}
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
	defer cancel()
	if err := upClient(cctx, cc, stdout, &safeBuffer{}, newDryRunRunner(stdout), op.open, nil, true); err != nil {
		t.Fatalf("dry-run exit: %v", err)
	}
	if got := op.opens.Load(); got != 0 {
		t.Errorf("dry-run opened the device %d times, want 0", got)
	}
	out := stdout.String()
	host, _, _ := net.SplitHostPort(addr)
	for _, want := range []string{
		"up[dry-run]: ip route replace " + host + "/32 dev '<egress>' metric 9100\n",
		"up[dry-run]: ip route replace blackhole 0.0.0.0/1 metric 9100\n",
		"up[dry-run]: ip route replace blackhole 128.0.0.0/1 metric 9100\n",
		"up[dry-run]: ip route add 0.0.0.0/1 dev cli0\n",
		"up[dry-run]: ip route add 128.0.0.0/1 dev cli0\n",
		"up[dry-run]: ip route del blackhole 128.0.0.0/1 metric 9100\n",
		"up[dry-run]: ip route del " + host + "/32 metric 9100\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run preview missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "link del") {
		t.Errorf("dry-run preview deletes a link by name:\n%s", out)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}
