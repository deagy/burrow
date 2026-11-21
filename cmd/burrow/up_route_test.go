package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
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
	waitFor(t, 5*time.Second, "the full apply plan", func() bool { return rec.applyCount() >= 3 })
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	return cmdLines(rec.commands())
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
	waitFor(t, 5*time.Second, "the fallback apply plan", func() bool { return rec.applyCount() >= 3 })
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}

	got := cmdLines(rec.commands())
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
		"ip route add " + host + "/32 dev eth-test",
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
		"ip route add " + host + "/32 dev eth-test",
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
	if !containsLine(got, "ip route add "+host+"/32 via 10.99.0.1 dev eth-test") {
		t.Errorf("endpoint /32 lost the next hop (add):\n%v", got)
	}
	if !containsLine(got, "ip route del "+host+"/32 via 10.99.0.1 dev eth-test") {
		t.Errorf("endpoint /32 lost the next hop (del):\n%v", got)
	}
	for _, c := range got {
		if strings.HasPrefix(c, "ip route add "+host+"/32 dev") {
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
	if !containsLine(got, "ip route add 127.0.0.1/32 dev eth-test") {
		t.Errorf("guard did not pin the resolved endpoint address:\n%v", got)
	}
	for _, c := range got {
		if strings.Contains(c, "localhost") {
			t.Errorf("conf endpoint string leaked into a route command: %q", c)
		}
	}
}
