package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/tun"
)

// up_root_test.go is the single root-gated Phase Q test (SPEC-Q.md Test plan):
// real TUN devices and the real `ip` binary, driven by the production seams of
// the up.go flows (newExecRunner, openTunDevice, defaultEgress) instead of the
// recorder and fake devices the up_test.go suites pin the command sequence
// with. Server and client both run upServer/upClient against a loopback
// endpoint; the applied state is verified by observing the artifact:
// `ip -j addr show`. Teardown is verified the same way, and `down` is then
// exercised twice against the destroyed interface (exit 0 either time).
//
// Gated on root (CAP_NET_ADMIN): the tun.Open probe below skips on
// EPERM/EACCES (the tun/tun_test.go precedent), so plain `go test ./...`
// stays green unrooted. Rooted invocation:
//
//	sudo -n env PATH=$PATH go test -race -run TestUpRealIPCommands ./cmd/burrow/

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

func (l ipLinkDump) hasFlag(f string) bool {
	for _, x := range l.Flags {
		if x == f {
			return true
		}
	}
	return false
}

func TestUpRealIPCommands(t *testing.T) {
	// Root gate first, before any mutation: without CAP_NET_ADMIN the probe
	// fails with EPERM/EACCES and the test skips, which is a pass (the
	// tun/tun_test.go:TestTunOpenRoundTrip precedent). The probe device is
	// closed immediately; closing the fd destroys it with its kernel state.
	probe, err := tun.Open("burrow-q-probe")
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("no CAP_NET_ADMIN: %v", err)
		}
		t.Fatalf("root probe tun.Open: %v", err)
	}
	_ = probe.Close()

	// Distinct names and a distinct port so nothing collides with the
	// fake-device suites or with a host's usual burrow0. The server and the
	// client sit in disjoint subnets: both flows mutate the host's one main
	// route table, and the server's auto-generated link route for its own
	// /24 would otherwise collide with the client's explicit route add
	// ("RTNETLINK answers: File exists").
	const (
		srvName = "burrow-q-root-s"
		cliName = "burrow-q-root-c"
		srvCIDR = "10.78.0.1/24"
		cliIP   = "10.77.0.2"
		cliCIDR = "10.77.0.0/24"
	)

	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{cliIP})
	// One server identity shared by both confs: the daemon signs with the seed,
	// the client pins the public key, so the session verifies.
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := phaseQAddr(t)

	// Server: [Interface] Tun/Address/MTU + [Daemon] Listen/ClientKeyFile.
	// The up_test.go writers hardcode srv0/cli0, so the root test writes its
	// own confs with its own device names.
	srvConf := writeRootServerConf(t, dir, srvName, addr, srvCIDR, clients, sk.seedPath)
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
	if srv.MTU != defaultPacketMTU {
		t.Errorf("server %s mtu = %d, want %d", srvName, srv.MTU, defaultPacketMTU)
	}
	if !srv.hasFlag("UP") || !srv.hasFlag("LOWER_UP") {
		t.Errorf("server %s not up: operstate=%s flags=%v", srvName, srv.Operstate, srv.Flags)
	}

	// Client: [Interface] Tun/AllowedIPs + [Server] Endpoint/ClientID/
	// IdentityFile. AllowedIPs pins the route set explicitly so no default
	// route touches the host stack: a real main-table `default dev <tun>`
	// would race the machine's own default route.
	cliConf := writeRootClientConf(t, dir, cliName, addr, alice.seedPath, sk.pubPath, "AllowedIPs = "+cliCIDR)
	cliOut := &safeBuffer{}
	cctx, cliCancel := context.WithCancel(ctx)
	cliDone := make(chan error, 1)
	go func() {
		cliDone <- upClient(cctx, mustLoadClient(t, cliConf), io.Discard, cliOut, newExecRunner(cliOut), openTunDevice, nil, false)
	}()

	// The netinfo line proves the client read the server-assigned record
	// (prefix 24 is the server conf's Address prefix). It is logged before
	// the apply plan runs, so the device state below is polled, not assumed.
	waitFor(t, 10*time.Second, "the netinfo record line", func() bool {
		return strings.Contains(cliOut.String(), "netinfo client=alice ip="+cliIP+" prefix=24 mtu=1420 ip6=none prefix6=none\n")
	})

	var cli ipLinkDump
	waitFor(t, 5*time.Second, "the applied client device state", func() bool {
		d, err := rootAddrShow(t, cliName)
		if err != nil {
			cli = ipLinkDump{}
			return false
		}
		cli = d
		return d.hasAddr(cliIP, 32) && d.MTU == defaultPacketMTU && d.hasFlag("UP") && d.hasFlag("LOWER_UP")
	})
	if !cli.hasAddr(cliIP, 32) {
		t.Errorf("client %s lacks %s/32: %+v", cliName, cliIP, cli.AddrInfo)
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

	// End the client session; the deferred teardown (route del, addr del,
	// link down, device close) runs inside upClient before it returns.
	cliCancel()
	if err := awaitDone(t, "up client", cliDone); err != nil {
		t.Fatalf("up client exit: %v\nclient log:\n%s", err, cliOut.String())
	}
	if _, err := rootAddrShow(t, cliName); err == nil {
		t.Errorf("client interface %s still exists after teardown", cliName)
	}

	// down on the destroyed interface: exactly the idempotent exit-0 path,
	// twice (the SPEC-Q.md down contract).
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
func writeRootServerConf(t *testing.T, dir, tunName, addr, cidr, clientsPath, serverKeyFilePath string) string {
	t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("root-server-%d.conf", atomic.AddInt32(&upConfSeq, 1)))
	body := fmt.Sprintf("[Interface]\nTun = %s\nAddress = %s\nMTU = 1420\n[Daemon]\nListen = %s\nClientKeyFile = %s\nServerKeyFile = %s\n", tunName, cidr, addr, clientsPath, serverKeyFilePath)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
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
