package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/tun"
)

// up_root_test.go is the single root-gated up-flow test,
// extended to a dual-stack run: real TUN devices
// and the real `ip` binary, driven by the production seams of the up.go flows
// (newExecRunner, openTunDevice, defaultEgress) instead of the recorder and
// fake devices the up_test.go suites pin the command sequence with. Server and
// client both run upServer/upClient against a loopback endpoint; the applied
// state is verified by observing the artifact: `ip -j addr show` for both
// families (`inet` and `inet6`), `ip -6 route` for the v6 route set, and one
// real `ping6` from the client device to the server's v6 device address.
// Teardown is verified the same way, and `down` is then exercised twice against
// the destroyed interface (exit 0 either time).
//
// The v6 topology mirrors the v4 one: the client's assigned `tun6_ip` lives
// INSIDE the daemon's `Address6` prefix (so the daemon's device prefix route is
// what hands return traffic to the TUN, where the v6 demux table finishes the
// job), while the two devices keep disjoint v4 subnets so
// their auto-generated link routes cannot collide in the host's one main table.
// The client's `AllowedIPs6` is a single /128 host route to the server's v6
// address: the v6 mirror of the documented v4 recipe (`ip route add
// 10.77.0.1/32 dev burrow0`), and the one v6 prefix that does not collide with
// the server device's auto route for the same /64.
//
// Gated on root (CAP_NET_ADMIN): the tun.Open probe below runs through
// tunGateAction in helpers_test.go — it skips on EPERM/EACCES (unprivileged) and
// on ENOENT (no /dev/net/tun), and fails when the process is root and the device
// was still refused, so plain `go test ./...` stays green unrooted while a root
// run that silently cannot create a device says so. The ping6 leg skips when the
// host has no ping6 binary. Rooted invocation (sudo breaks goenv shims, so pin
// the PATH):
//
//	sudo -n env PATH=/home/deagy/.goenv/versions/1.27.1/bin:$PATH \
//	  go test -race -count=1 -run TestUpRealIPCommands ./cmd/burrow/

// ipLinkDump is the subset of one `ip -j addr show` object the test reads.
// The field names are iproute2's JSON keys: ifname, mtu, operstate, flags,
// and per-address addr_info with family, local, and prefixlen.
type ipLinkDump struct {
	Ifname    string `json:"ifname"`
	MTU       int    `json:"mtu"`
	Operstate string `json:"operstate"`
	Flags     []string
	AddrInfo  []ipAddrInfo `json:"addr_info"`
}

type ipAddrInfo struct {
	Family     string
	Local      string
	Prefixlen  int
	Deprecated bool
	Tentative  bool
}

// rootIP runs a real `ip` subcommand and returns stdout with stderr attached
// to any failure message.
func rootIP(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("ip", args...)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, errb.String())
	}
	return out.String(), nil
}

// rootAddrShow returns the parsed `ip -j addr show dev <name>` object for one
// interface, or an error when the interface does not exist (iproute2 emits an
// empty JSON array and exits 1 in that case).
func rootAddrShow(t *testing.T, name string) (ipLinkDump, error) {
	t.Helper()
	out, err := rootIP(t, "-j", "addr", "show", "dev", name)
	if err != nil {
		return ipLinkDump{}, err
	}
	var links []ipLinkDump
	if err := json.Unmarshal([]byte(out), &links); err != nil {
		return ipLinkDump{}, fmt.Errorf("parse ip -j addr show %s: %w (%s)", name, err, out)
	}
	if len(links) == 0 {
		return ipLinkDump{}, fmt.Errorf("interface %s not present", name)
	}
	return links[0], nil
}

// hasAddr reports whether the dump carries a usable <addr>/<bits> address
// (deprecated and tentative addresses are excluded).
func (l ipLinkDump) hasAddr(addr string, bits int) bool {
	for _, a := range l.AddrInfo {
		if a.Family == "inet" && a.Local == addr && a.Prefixlen == bits && !a.Deprecated && !a.Tentative {
			return true
		}
	}
	return false
}

// hasAddr6 reports whether the dump carries a usable IPv6 <addr>/<bits>
// address (deprecated and tentative addresses are excluded).
func (l ipLinkDump) hasAddr6(addr string, bits int) bool {
	for _, a := range l.AddrInfo {
		if a.Family == "inet6" && a.Local == addr && a.Prefixlen == bits && !a.Deprecated && !a.Tentative {
			return true
		}
	}
	return false
}

func (l ipLinkDump) hasFlag(f string) bool {
	for _, x := range l.Flags {
		if x == f {
			return true
		}
	}
	return false
}

// rootV6State returns the host's IPv6 address and route state for the two test
// devices plus the main-table v6 routes that mention them. It is the diagnostic
// captured when the ping6 leg fails, so a failure reports observed state rather
// than a redesign guess.
func rootV6State(t *testing.T, names ...string) string {
	t.Helper()
	var b strings.Builder
	for _, n := range names {
		out, err := rootIP(t, "-6", "addr", "show", "dev", n)
		fmt.Fprintf(&b, "ip -6 addr show dev %s (err=%v):\n%s", n, err, out)
	}
	for _, n := range names {
		out, err := rootIP(t, "-6", "route", "show", "dev", n)
		fmt.Fprintf(&b, "ip -6 route show dev %s (err=%v):\n%s", n, err, out)
	}
	out, err := rootIP(t, "-6", "route", "show")
	fmt.Fprintf(&b, "ip -6 route show (err=%v):\n%s", err, out)
	return b.String()
}

// rootPing6 runs exactly one real ping6 from the client side, bound to the
// client device and its v6 address (`-I <src6>%<dev>`: SO_BINDTODEVICE plus a
// source bind). The binding is what makes the leg mean anything: in this test's
// single network namespace the server's v6 device address is also a host-local
// address, so an unbound ping6 would be answered by the kernel's local route
// without ever reaching the tunnel. Bound to the client device, the request must
// leave through the client TUN, ride the tunnel, be uplinked by the daemon, and
// be answered on a return path that goes out the daemon's v6 device-prefix route
// into the daemon TUN, where the v6 demux table hands it back to the session
// (the v6 return-path hazard). bin is the resolved ping6 path the caller looked up so a
// host without the binary can skip this leg before the flows start.
// rootLinkCounters returns the RX and TX packet counters iproute2 reports for
// one device. On a TUN device RX counts packets the daemon wrote into the host
// (an uplinked packet arriving from the peer) and TX counts packets the kernel
// sent out the device (an applied plan step's traffic entering the tunnel), so
// the counters around a ping are the artifact that the ICMP actually crossed the
// tunnel rather than the host's own local routes.
func rootLinkCounters(t *testing.T, name string) (rx, tx int64) {
	t.Helper()
	out, err := rootIP(t, "-s", "-j", "link", "show", "dev", name)
	if err != nil {
		t.Logf("ip -s -j link show dev %s: %v", name, err)
		return 0, 0
	}
	var links []struct {
		Stats64 struct {
			RX struct {
				Packets int64 `json:"packets"`
			} `json:"rx"`
			TX struct {
				Packets int64 `json:"packets"`
			} `json:"tx"`
		} `json:"stats64"`
	}
	if err := json.Unmarshal([]byte(out), &links); err != nil || len(links) == 0 {
		t.Logf("parse ip -s -j link show dev %s: err=%v out=%s", name, err, out)
		return 0, 0
	}
	return links[0].Stats64.RX.Packets, links[0].Stats64.TX.Packets
}

func rootPing6(t *testing.T, bin, src6, dev, dst6 string, stateDevs ...string) {
	t.Helper()
	devs := append([]string{dev}, stateDevs...)
	before := make([][2]int64, len(devs))
	for i, d := range devs {
		rx0, tx0 := rootLinkCounters(t, d)
		before[i] = [2]int64{rx0, tx0}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-c1", "-W2", "-I", src6+"%"+dev, dst6)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	runErr := cmd.Run()
	t.Logf("ping6 -c1 -W2 -I %s%%%s %s:\n%s%s", src6, dev, dst6, out.String(), errb.String())
	clientTXDelta := int64(0)
	for i, d := range devs {
		rx, tx := rootLinkCounters(t, d)
		if i == 0 {
			clientTXDelta = tx - before[i][1]
		}
		t.Logf("device %s counters around the ping: rx %d->%d (delta %d), tx %d->%d (delta %d)",
			d, before[i][0], rx, rx-before[i][0], before[i][1], tx, tx-before[i][1])
	}
	if runErr != nil {
		t.Errorf("ping6 %s -> %s via %s failed: %v: %s\n%s",
			src6, dst6, dev, runErr, errb.String(), rootV6State(t, devs...))
	} else if clientTXDelta < 1 {
		// The reply proves the round trip; the client-device TX delta pins the
		// request's egress through the tunnel, so a hypothetical future answer
		// from a host-local route could not pass this check unnoticed.
		t.Errorf("ping6 succeeded but client device %s TX counter did not move (%d), so the request did not egress the tunnel", dev, clientTXDelta)
	}
}

func TestUpRealIPCommands(t *testing.T) {
	// Root gate first, before any mutation: the decision table lives in
	// tunGateAction (helpers_test.go), shared with the probe in tun/tun_test.go.
	// Unprivileged (EPERM/EACCES) or a host with no /dev/net/tun (ENOENT) skip;
	// running as root and still being refused a device fails, so a root suite
	// that silently never ran cannot report green. The probe device is closed
	// immediately; closing the fd destroys it with its kernel state.
	probe, err := tun.Open("burrow-q-probe")
	if err != nil {
		skipOrFatalOnOpenFailure(t, "root probe tun.Open burrow-q-probe", err)
	}
	_ = probe.Close()

	// The ping6 leg needs the ping6 binary. A host without it skips that one
	// leg (logged, never silent) and still runs every artifact assertion.
	ping6Bin, ping6Err := exec.LookPath("ping6")

	// Distinct names and a distinct port so nothing collides with the
	// fake-device suites or with a host's usual burrow0. The server and the
	// client sit in disjoint subnets: both flows mutate the host's one main
	// route table, and the server's auto-generated link route for its own
	// /24 would otherwise collide with the client's explicit route add
	// ("RTNETLINK answers: File exists"). The v6 pair mirrors PRODUCTION
	// addressing instead: the client's assigned tun6_ip sits inside the
	// daemon's Address6 prefix (fd50:78::/64), because that prefix route is
	// what hands return traffic to the daemon TUN for the v6 demux to finish
	// (the v6 return-path hazard); the client therefore only routes a /128 host route to
	// the server's v6 address, which cannot collide with that /64.
	const (
		srvName  = "burrow-q-root-s"
		cliName  = "burrow-q-root-c"
		srvCIDR  = "10.78.0.1/24"
		cliIP    = "10.77.0.2"
		cliCIDR  = "10.77.0.0/24"
		srvIP6   = "fd50:78::1"
		srvCIDR6 = srvIP6 + "/64"
		cliIP6   = "fd50:78::2"
		route6   = srvIP6 + "/128"
	)

	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{cliIP}, []string{cliIP6})
	// One server identity shared by both confs: the daemon signs with the seed,
	// the client pins the public key, so the session verifies.
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, ifaceConfigPortBase)

	// Server: [Interface] Tun/Address/Address6/MTU + [Daemon] Listen/
	// ClientKeyFile. The up_test.go writers hardcode srv0/cli0, so the root
	// test writes its own confs with its own device names.
	srvConf := writeRootServerConf(t, dir, srvName, addr, srvCIDR, clients, sk.seedPath, "Address6 = "+srvCIDR6)
	srvOut := &safeBuffer{}
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- upServer(ctx, strings.NewReader(""), mustLoadServer(t, srvConf), io.Discard, srvOut, newExecRunner(srvOut), openTunDevice, false)
	}()
	// The serving line follows the applied device state: upServer applies
	// addr add + link up mtu before it binds and logs.
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(srvOut.String(), "daemon serving on "+addr+" [tcp]")
	})

	// The server's real device state, observed through the ip binary.
	srv, err := rootAddrShow(t, srvName)
	if err != nil {
		t.Fatalf("server device state: %v\nup log:\n%s", err, srvOut.String())
	}
	if !srv.hasAddr("10.78.0.1", 24) {
		t.Errorf("server %s lacks %s: %+v", srvName, srvCIDR, srv.AddrInfo)
	}
	// The conf's Address6 is applied on the same device, right after the v4
	// address step, so the prefix travels to clients
	// as prefix6 and the device owns the tunnel's v6 network.
	if !srv.hasAddr6(srvIP6, 64) {
		t.Errorf("server %s lacks %s: %+v", srvName, srvCIDR6, srv.AddrInfo)
	}
	if srv.MTU != defaultPacketMTU {
		t.Errorf("server %s mtu = %d, want %d", srvName, srv.MTU, defaultPacketMTU)
	}
	if !srv.hasFlag("UP") || !srv.hasFlag("LOWER_UP") {
		t.Errorf("server %s not up: operstate=%s flags=%v", srvName, srv.Operstate, srv.Flags)
	}

	// Client: [Interface] Tun/AllowedIPs/Address6/AllowedIPs6 + [Server]
	// Endpoint/ClientID/IdentityFile. AllowedIPs pins the route set explicitly
	// so no default route touches the host stack: a real main-table
	// `default dev <tun>` would race the machine's own default route.
	cliConf := writeRootClientConf(t, dir, cliName, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = "+cliCIDR,
		"Address6 = "+cliIP6,
		"AllowedIPs6 = "+route6)
	cliOut := &safeBuffer{}
	cctx, cliCancel := context.WithCancel(ctx)
	cliDone := make(chan error, 1)
	go func() {
		cliDone <- upClient(cctx, mustLoadClient(t, cliConf), io.Discard, cliOut, newExecRunner(cliOut), openTunDevice, nil, false)
	}()

	// The netinfo line proves the client read the server-assigned record
	// (prefix 24 is the server conf's Address prefix; ip6/prefix6 are the ring
	// tun6_ip and the server conf's Address6 prefix). It is logged before the
	// apply plan runs, so the device state below is polled, not assumed.
	waitFor(t, 10*time.Second, "the netinfo record line", func() bool {
		return strings.Contains(cliOut.String(), "netinfo client=alice ip="+cliIP+" prefix=24 mtu=1420 ip6="+cliIP6+" prefix6=64\n")
	})

	var cli ipLinkDump
	waitFor(t, 5*time.Second, "the applied client device state", func() bool {
		d, err := rootAddrShow(t, cliName)
		if err != nil {
			cli = ipLinkDump{}
			return false
		}
		cli = d
		return d.hasAddr(cliIP, 32) && d.hasAddr6(cliIP6, 128) &&
			d.MTU == defaultPacketMTU && d.hasFlag("UP") && d.hasFlag("LOWER_UP")
	})
	if !cli.hasAddr(cliIP, 32) {
		t.Errorf("client %s lacks %s/32: %+v", cliName, cliIP, cli.AddrInfo)
	}
	// The record's v6 assignment lands as a point-to-point /128, mirroring the
	// v4 /32 point-to-point form.
	if !cli.hasAddr6(cliIP6, 128) {
		t.Errorf("client %s lacks %s/128: %+v", cliName, cliIP6, cli.AddrInfo)
	}
	if cli.MTU != defaultPacketMTU {
		t.Errorf("client %s mtu = %d, want %d", cliName, cli.MTU, defaultPacketMTU)
	}
	if !cli.hasFlag("UP") || !cli.hasFlag("LOWER_UP") {
		t.Errorf("client %s not up: operstate=%s flags=%v", cliName, cli.Operstate, cli.Flags)
	}
	// The conf's route really landed on the device.
	var routeOut string
	var routeErr error
	deadline := time.Now().Add(5 * time.Second)
	for {
		routeOut, routeErr = rootIP(t, "-4", "route", "show", cliCIDR)
		if routeErr == nil && strings.Contains(routeOut, "dev "+cliName) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s route on %s: ip show: %v, out=%q\nclient device: %+v\nclient log:\n%s",
				cliCIDR, cliName, routeErr, routeOut, cli, cliOut.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// The AllowedIPs6 entry landed as a v6 route on the same device.
	deadline = time.Now().Add(5 * time.Second)
	for {
		routeOut, routeErr = rootIP(t, "-6", "route", "show", route6)
		if routeErr == nil && strings.Contains(routeOut, "dev "+cliName) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s v6 route on %s: ip show: %v, out=%q\nclient device: %+v\nclient log:\n%s\n%s",
				route6, cliName, routeErr, routeOut, cli, cliOut.String(), rootV6State(t, cliName, srvName))
		}
		time.Sleep(50 * time.Millisecond)
	}

	// One real ping6 from the client side to the server's v6 device address
	// Hosts without the ping6 binary skip this one leg.
	if ping6Err != nil {
		t.Logf("ping6 leg skipped: host has no ping6 binary (%v)", ping6Err)
	} else {
		rootPing6(t, ping6Bin, cliIP6, cliName, srvIP6, srvName)
	}

	// End the client session; the deferred teardown (v6 route del, v6 addr del,
	// v4 route del, v4 addr del, link down, device close — the undo walk
	// derives each family from the address text) runs inside upClient before it
	// returns. Closing the device removes both families outright, which is what
	// the disappearance check below observes.
	cliCancel()
	if err := awaitDone(t, "up client", cliDone); err != nil {
		t.Fatalf("up client exit: %v\nclient log:\n%s", err, cliOut.String())
	}
	if _, err := rootAddrShow(t, cliName); err == nil {
		t.Errorf("client interface %s still exists after teardown", cliName)
	}

	// down on the destroyed interface: exactly the idempotent exit-0 path,
	// twice (the idempotent down contract).
	if err := runDown(cliConf, io.Discard, newExecRunner(io.Discard)); err != nil {
		t.Errorf("down after teardown: %v, want exit 0", err)
	}
	if err := runDown(cliConf, io.Discard, newExecRunner(io.Discard)); err != nil {
		t.Errorf("second down after teardown: %v, want exit 0", err)
	}

	// End the daemon; its teardown removes the server address and link.
	cancel()
	if err := awaitDone(t, "up server", srvDone); err != nil {
		t.Fatalf("up server exit: %v\nserver log:\n%s", err, srvOut.String())
	}
	if _, err := rootAddrShow(t, srvName); err == nil {
		t.Errorf("server interface %s still exists after teardown", srvName)
	}
	if err := runDown(srvConf, io.Discard, newExecRunner(io.Discard)); err != nil {
		t.Errorf("down after server teardown: %v, want exit 0", err)
	}

	// Zero debris: no burrow-q-* interface the test family may have created
	// survives, and no route still points at the test subnets in either
	// family. (Scoped to the test's burrow-q- prefix and its own subnets so a
	// host's production burrow0 cannot fail the check spuriously.)
	if out, err := rootIP(t, "-o", "link", "show"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "burrow-q-") {
				t.Errorf("device debris after teardown: %s", line)
			}
		}
	}
	for _, probe := range []struct{ family, needle string }{
		{"-4", "10.77.0."}, {"-4", "10.78.0."}, {"-6", "fd50:78::"},
	} {
		out, err := rootIP(t, probe.family, "route", "show")
		if err == nil && strings.Contains(out, probe.needle) {
			t.Errorf("route debris after teardown (%s route matching %s):\n%s", probe.family, probe.needle, out)
		}
	}
}

// mustLoadConf* are the root test's conf loaders; a parse failure is fatal
// with the loader's file:line message.
func mustLoadServer(t *testing.T, path string) *serverConf {
	t.Helper()
	sc, err := LoadServerConf(path)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	return sc
}

func mustLoadClient(t *testing.T, path string) *clientConf {
	t.Helper()
	cc, err := LoadClientConf(path)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	return cc
}

// writeRootServerConf / writeRootClientConf write confs under the test's own
// device names, which the shared up_test.go writers cannot request.
func writeRootServerConf(t *testing.T, dir, tunName, addr, cidr, clientsPath, serverKeyFilePath string, ifaceLines ...string) string {
	t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("root-server-%d.conf", atomic.AddInt32(&upConfSeq, 1)))
	var b strings.Builder
	b.WriteString("[Interface]\nTun = " + tunName + "\nAddress = " + cidr + "\n")
	for _, l := range ifaceLines {
		b.WriteString(l + "\n")
	}
	b.WriteString("MTU = 1420\n[Daemon]\n")
	fmt.Fprintf(&b, "Listen = %s\n", addr)
	fmt.Fprintf(&b, "ClientKeyFile = %s\n", clientsPath)
	fmt.Fprintf(&b, "ServerKeyFile = %s\n", serverKeyFilePath)
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeRootClientConf(t *testing.T, dir, tunName, addr, identityFile, serverKeyPath string, ifaceLines ...string) string {
	t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("root-client-%d.conf", atomic.AddInt32(&upConfSeq, 1)))
	var b strings.Builder
	b.WriteString("[Interface]\nTun = " + tunName + "\n")
	for _, l := range ifaceLines {
		b.WriteString(l + "\n")
	}
	b.WriteString("[Server]\n")
	fmt.Fprintf(&b, "Endpoint = %s\n", addr)
	b.WriteString("ClientID = alice\n")
	fmt.Fprintf(&b, "IdentityFile = %s\n", identityFile)
	fmt.Fprintf(&b, "ServerKey = %s\n", serverKeyPath)
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeRootGapClientConf writes a root client conf with a [Tunnel] reconnect
// budget — the retained deny coverage exists exactly while the loop does.
func writeRootGapClientConf(t *testing.T, dir, tunName, addr, identityFile, serverKeyPath string, ifaceLines ...string) string {
	t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("root-gap-client-%d.conf", atomic.AddInt32(&upConfSeq, 1)))
	var b strings.Builder
	b.WriteString("[Interface]\nTun = " + tunName + "\n")
	for _, l := range ifaceLines {
		b.WriteString(l + "\n")
	}
	b.WriteString("[Tunnel]\nReconnect = 5\n")
	b.WriteString("[Server]\n")
	fmt.Fprintf(&b, "Endpoint = %s\n", addr)
	b.WriteString("ClientID = alice\n")
	fmt.Fprintf(&b, "IdentityFile = %s\n", identityFile)
	fmt.Fprintf(&b, "ServerKey = %s\n", serverKeyPath)
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestUpRootGapCoverageAndSelection is the root-gated proof of the two kernel
// claims the fake-device suites can only assert command lists for:
//
// (1) Selection: with AllowedIPs = 0.0.0.0/0 applied as the two /1 halves, a
// real `ip -4 route get 8.8.8.8` names the tunnel device while the session is
// up — the halves beat the machine's own pre-existing default on prefix
// length, on this host, in the real kernel.
//
// (2) The gap: when the daemon dies, the session's device (and every route on
// it) is destroyed, and the RETAINED blackhole coverage — installed before the
// first dial, untouched by the per-session undo — is what the route lookup
// then finds: 8.8.8.8 resolves to a dead end instead of silently falling back
// to the physical default, while the transport endpoint's exception route
// keeps `ip route get <endpoint>` working so the redial can happen.
//
// (3) The cleanup: when the loop ends, the retained coverage is gone — no
// blackhole halves, no metric-9100 leftovers, no interface.
func TestUpRootGapCoverageAndSelection(t *testing.T) {
	probe, err := tun.Open("burrow-qg-probe")
	if err != nil {
		skipOrFatalOnOpenFailure(t, "root probe tun.Open burrow-qg-probe", err)
	}
	_ = probe.Close()

	const (
		srvName = "burrow-q-gap-s"
		cliName = "burrow-q-gap-c"
		srvCIDR = "10.79.0.1/24"
		cliIP   = "10.76.0.2"
	)

	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{cliIP})
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split endpoint %q: %v", addr, err)
	}

	// Daemon on its own cancel so it can die while the client loop lives.
	dctx, daemonCancel := context.WithCancel(ctx)
	srvConf := writeRootServerConf(t, dir, srvName, addr, srvCIDR, clients, sk.seedPath)
	srvOut := &safeBuffer{}
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- upServer(dctx, strings.NewReader(""), mustLoadServer(t, srvConf), io.Discard, srvOut, newExecRunner(srvOut), openTunDevice, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(srvOut.String(), "daemon serving on "+addr+" [tcp]")
	})

	// Client with a reconnect budget and a full default request.
	cliConf := writeRootGapClientConf(t, dir, cliName, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0")
	cliOut := &safeBuffer{}
	cctx, cliCancel := context.WithCancel(ctx)
	var cliErr atomic.Value
	cliEnded := make(chan struct{})
	go func() {
		err := upClient(cctx, mustLoadClient(t, cliConf), io.Discard, cliOut, newExecRunner(cliOut), openTunDevice, nil, false)
		cliErr.Store(&err) // pointer: a nil error would panic in atomic.Value.Store
		close(cliEnded)
	}()
	defer func() {
		cliCancel()
		select {
		case <-cliEnded:
		case <-time.After(15 * time.Second):
		}
	}()

	// (1) Session: the tunnel owns the default — one probe address in each
	// half must resolve through the tunnel device (the selection the
	// post-apply verification checks in production; here the root test checks
	// the verifier itself against the real kernel).
	for _, probeAddr := range []string{"8.8.8.8", "200.0.0.1"} {
		getDeadline := time.Now().Add(10 * time.Second)
		var lastOut string
		var lastErr error
		for time.Now().Before(getDeadline) {
			select {
			case <-cliEnded:
				t.Fatalf("client exited early while waiting for route get %s via %s: %v\nlog:\n%s",
					probeAddr, cliName, *(cliErr.Load().(*error)), cliOut.String())
			default:
			}
			lastOut, lastErr = rootIP(t, "-4", "route", "get", probeAddr)
			if lastErr == nil && strings.Contains(lastOut, "dev "+cliName) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if lastErr != nil || !strings.Contains(lastOut, "dev "+cliName) {
			t.Fatalf("route get %s never resolved via %s: last=%q err=%v\nlog:\n%s",
				probeAddr, cliName, lastOut, lastErr, cliOut.String())
		}
	}

	// Kill the daemon: the session ends and the loop re-dials into nothing —
	// a long gap to observe.
	daemonCancel()
	<-srvDone

	// (2) The gap: after the session teardown destroyed the device and its
	// routes, the retained blackholes are what the lookup finds — the probe
	// address must NOT resolve through the tunnel device anymore, and must
	// not silently return via the physical default either. Poll until the
	// session routes are gone; every failure to name the device from then on
	// is the deny holding.
	gapDeadline := time.Now().Add(10 * time.Second)
	sawDenied := false
	for time.Now().Before(gapDeadline) {
		out, err := rootIP(t, "-4", "route", "get", "8.8.8.8")
		if err != nil || !strings.Contains(out, "dev "+cliName) {
			// Lookup failed outright (blackhole answers the local route
			// lookup with an error) or resolved away from the dead tunnel.
			sawDenied = true
			if bh, bhErr := rootIP(t, "-4", "route", "show", "type", "blackhole"); bhErr == nil &&
				strings.Contains(bh, "0.0.0.0/1") && strings.Contains(bh, "128.0.0.0/1") &&
				strings.Contains(bh, "metric "+gapDenyMetric) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawDenied {
		t.Fatalf("after the session died, route get 8.8.8.8 kept resolving through the dead tunnel (cleartext leak):\n%s", cliOut.String())
	}
	bh, bhErr := rootIP(t, "-4", "route", "show", "type", "blackhole")
	if bhErr != nil || !strings.Contains(bh, "0.0.0.0/1") || !strings.Contains(bh, "128.0.0.0/1") || !strings.Contains(bh, "metric "+gapDenyMetric) {
		t.Fatalf("retained deny coverage missing in the gap: ip route show type blackhole: %v out=%q\nclient log:\n%s", bhErr, bh, cliOut.String())
	}
	// The transport endpoint stays reachable through the gap — its exception
	// route beats the deny halves — otherwise the redial could not happen.
	if out, err := rootIP(t, "-4", "route", "get", host); err != nil {
		t.Fatalf("endpoint %s unreachable during the gap: %v out=%q", host, err, out)
	}
	// The interface itself is gone by now (its destruction is what exposed
	// the gap); the retained routes are not on it.
	waitFor(t, 5*time.Second, "the destroyed client device", func() bool {
		_, err := rootAddrShow(t, cliName)
		return err != nil
	})

	// (3) End the loop: the retained coverage must leave with it.
	cliCancel()
	<-cliEnded
	if leftover, err := rootIP(t, "-4", "route", "show", "type", "blackhole"); err == nil &&
		(strings.Contains(leftover, "0.0.0.0/1") || strings.Contains(leftover, "128.0.0.0/1")) {
		t.Errorf("blackhole coverage survived the loop end:\n%s", leftover)
	}
	if leftover, err := rootIP(t, "-4", "route", "show"); err == nil && strings.Contains(leftover, "metric "+gapDenyMetric) {
		t.Errorf("metric-%s coverage survived the loop end:\n%s", gapDenyMetric, leftover)
	}
	if _, err := rootAddrShow(t, cliName); err == nil {
		t.Errorf("client interface %s survived the loop end", cliName)
	}
}

// TestUpRootKill9DownUpConverges is the kill-9 convergence proof (down-cleanup
// step 2, the SIGHUP cancel-set ruling): a hard-killed client strands the non-TUN routes it installed
// (the per-session endpoint pin on the physical egress survives the device
// death untouched), `burrow down` deletes them, and the second `up` then
// converges against a clean host. The client is run as a real subprocess so
// its death is a real SIGKILL, not a in-process cancel — the case exec
// site-file exists for.
//
// The two phases:
//
// (1) Start the daemon in-process, run the client as a real subprocess, wait
//
//	for the tunnel to own the default, then SIGKILL the client.
//
// (2) Assert the endpoint pin survives the kill-9, then run `burrow down`
//
//	and the pin is gone, then a second `up` must install and use the
//	tunnel — the convergence.
func TestUpRootKill9DownUpConverges(t *testing.T) {
	requireRootAxis(t)
	probe, err := tun.Open("burrow-q-convp")
	if err != nil {
		skipOrFatalOnOpenFailure(t, "root probe tun.Open burrow-q-convp", err)
	}
	_ = probe.Close()

	const (
		srvName = "burrow-q-conv-s"
		cliName = "burrow-q-conv-c"
		srvCIDR = "10.78.0.1/24"
		cliIP   = "10.78.0.2"
	)

	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{cliIP})
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// New base for the new root-suite: 23500.
	addr := reserveAddr(t, 23500)
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split endpoint %q: %v", addr, err)
	}

	// Phase 1: the daemon runs in-process.
	dctx, daemonCancel := context.WithCancel(ctx)
	srvConf := writeRootServerConf(t, dir, srvName, addr, srvCIDR, clients, sk.seedPath)
	srvOut := &safeBuffer{}
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- upServer(dctx, strings.NewReader(""), mustLoadServer(t, srvConf), io.Discard, srvOut, newExecRunner(srvOut), openTunDevice, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(srvOut.String(), "daemon serving on "+addr+" [tcp]")
	})

	// Phase 1: the client is a real subprocess, killed with SIGKILL.
	bin := buildBurrowBinary(t)
	cliConf := writeRootGapClientConf(t, dir, cliName, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0")

	cmd := exec.Command(bin, "up", cliConf)
	var firstErr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &firstErr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start first client: %v", err)
	}
	waitFor(t, 15*time.Second, "the tunnel owning the default", func() bool {
		out, err := rootIP(t, "-4", "route", "get", "8.8.8.8")
		return err == nil && strings.Contains(out, "dev "+cliName)
	})
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	_, _ = cmd.Process.Wait()

	// The device dies with the process; the endpoint pin does NOT (it lives
	// on the physical egress the tunnel bypassed).
	waitFor(t, 10*time.Second, "the destroyed client device", func() bool {
		_, err := rootAddrShow(t, cliName)
		return err != nil
	})
	out, err := rootIP(t, "-4", "route", "show")
	if err != nil {
		t.Fatalf("route show: %v", err)
	}
	// A host route to a local address renders without its /32 (the kernel
	// moves it to the local table), so the pin is identified line-wise by
	// the endpoint address and the gap metric, not by prefix syntax.
	pinHeld := func(routes string) bool {
		for _, line := range strings.Split(routes, "\n") {
			if strings.Contains(line, host) && strings.Contains(line, "metric "+gapDenyMetric) {
				return true
			}
		}
		return false
	}
	if !pinHeld(out) {
		t.Fatalf("endpoint pin stranded after SIGKILL is missing:\n%s", out)
	}

	// Phase 2: down deletes the stranded pin; the second up must converge.
	down := exec.Command(bin, "down", cliConf)
	var downErr bytes.Buffer
	down.Stderr = &downErr
	if err := down.Run(); err != nil {
		t.Fatalf("down: %v\n%s", err, downErr.String())
	}
	out, err = rootIP(t, "-4", "route", "show")
	if err != nil {
		t.Fatalf("route show after down: %v", err)
	}
	if pinHeld(out) {
		t.Errorf("endpoint pin survived down:\n%s", out)
	}

	second := exec.Command(bin, "up", cliConf)
	var secondErr bytes.Buffer
	second.Stdout = io.Discard
	second.Stderr = &secondErr
	if err := second.Start(); err != nil {
		t.Fatalf("start second client: %v", err)
	}
	waitFor(t, 15*time.Second, "the second tunnel owning the default", func() bool {
		out, err := rootIP(t, "-4", "route", "get", "8.8.8.8")
		return err == nil && strings.Contains(out, "dev "+cliName)
	})
	// Clean end via SIGINT — the convergence proof is the tunnel coming back,
	// so the exit code here is not pinned.
	_ = second.Process.Signal(syscall.SIGINT)
	done := make(chan error, 1)
	go func() { done <- second.Wait() }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		_ = second.Process.Kill()
		t.Fatalf("second client did not exit on SIGINT\noutput:\n%s", secondErr.String())
	}
	daemonCancel()
	if err := waitDaemonExit(t, srvDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}
