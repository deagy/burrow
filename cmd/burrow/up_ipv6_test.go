package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/deagy/burrow/internal/iface"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// up_ipv6_test.go is the dual-stack test slice: the dual-stack loopback e2e
// (plan order pinned end to end plus
// the exact extended netinfo line), the v6-off discipline on a v6-enabled daemon,
// the mismatch matrix, the AllowedIPs6 fallback, the v6 default-route guard
// (v6-literal endpoint) and its unguarded counterpart (v4 endpoint), and the
// dry-run transcripts for both shapes. All root-free: conf-path daemons and
// clients run against fake TUN devices through the recorder runner, and the only
// real process is the `ip` shim behind PATH for the live egress probe (the
// up_test.go precedent).

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

// writeTunClientsDual writes a key ring whose entries carry tun_ip and tun6_ip.
// ips6[i]=="" leaves that entry with no tun6_ip (the v6-off case for that client).
func writeTunClientsDual(t *testing.T, path string, ids []testIdentity, ips, ips6 []string) {
	t.Helper()
	type entry struct {
		ID        string `json:"id"`
		PublicKey string `json:"public_key"`
		TunIP     string `json:"tun_ip,omitempty"`
		Tun6IP    string `json:"tun6_ip,omitempty"`
	}
	file := struct {
		Clients []entry `json:"clients"`
	}{}
	for i, id := range ids {
		e := entry{ID: id.id, PublicKey: id.pubHex}
		if i < len(ips) {
			e.TunIP = ips[i]
		}
		if i < len(ips6) {
			e.Tun6IP = ips6[i]
		}
		file.Clients = append(file.Clients, e)
	}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

var sConfSeq int32

// sWriteServerConf writes a conf-path server conf with [Interface] Tun=srv0,
// Address = 10.77.0.1/24, then any extra ifaceLines (e.g. "Address6 = ..."), and
// the [Daemon] section. serverKeyFilePath must match the client's pinned key.
func sWriteServerConf(t *testing.T, dir, addr, clientsPath, serverKeyFilePath string, ifaceLines ...string) string {
	t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("srv6-%d.conf", atomic.AddInt32(&sConfSeq, 1)))
	var b strings.Builder
	b.WriteString("[Interface]\nTun = srv0\nAddress = 10.77.0.1/24\n")
	for _, l := range ifaceLines {
		b.WriteString(l + "\n")
	}
	b.WriteString("[Daemon]\n")
	fmt.Fprintf(&b, "Listen = %s\n", addr)
	fmt.Fprintf(&b, "ClientKeyFile = %s\n", clientsPath)
	fmt.Fprintf(&b, "ServerKeyFile = %s\n", serverKeyFilePath)
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// startConfServer starts a conf-path daemon (upServer) on a fake srv0 device,
// blocks until the listen address accepts a connection (upServer logs its
// serving line just before the bind goroutine runs, and upClient's dial does not
// retry), and returns the daemon's done channel for the caller to cancel + reap.
// The daemon applies its device plan through a fresh recorder (not under test).
func startConfServer(t *testing.T, ctx context.Context, sc *serverConf, addr string) <-chan error {
	t.Helper()
	op := &tunOpener{dev: newFakeTun("srv0")}
	done := make(chan error, 1)
	go func() {
		done <- upServer(ctx, strings.NewReader(""), sc, os.Stdout, &safeBuffer{}, newRecorderRunner(os.Stdout), op.open, false)
	}()
	// Readiness barrier: poll-dial until the daemon accepts (or 5s elapses).
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return done
		}
		select {
		case err := <-done:
			t.Fatalf("conf daemon exited before serving: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("conf daemon did not start serving on %s: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// Dual-stack loopback e2e — plan order pinned end to end + line
// ---------------------------------------------------------------------------

func TestUpIPv6DualStack(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, dualStackUpPortBase)
	sk := makeTestServerKey(t, dir)

	sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"Address = 10.77.0.2", "AllowedIPs = 10.77.0.0/24",
		"Address6 = fd00::2", "AllowedIPs6 = fd00::/64")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := newRecorderRunner(os.Stdout)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)

	// The extended netinfo line, with the assigned v6 and the server prefix6.
	waitFor(t, 5*time.Second, "the dual-stack netinfo log line", func() bool {
		return strings.Contains(stderr.String(),
			"netinfo client=alice ip=10.77.0.2 prefix=24 mtu=1420 ip6=fd00::2 prefix6=64\n")
	})
	waitFor(t, 5*time.Second, "the full dual-stack apply plan", func() bool {
		return rec.ApplyCount() >= 5
	})
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}

	want := []string{
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route add 10.77.0.0/24 dev cli0",
		"ip -6 addr add fd00::2/128 dev cli0",
		"ip -6 route add fd00::/64 dev cli0",
		// Teardown, LIFO: v6 route, v6 addr, then the v4 block in reverse.
		"ip -6 route del fd00::/64 dev cli0",
		"ip -6 addr del fd00::2/128 dev cli0",
		"ip route del 10.77.0.0/24 dev cli0",
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
	}
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}

	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// ---------------------------------------------------------------------------
// v6-off discipline on a v6-enabled daemon (ring entry without tun6_ip)
// ---------------------------------------------------------------------------

func TestUpIPv6OffOnV6Daemon(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	// v6-enabled daemon (server has Address6) but the ring entry has NO tun6_ip.
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{""})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, dualStackUpPortBase)
	sk := makeTestServerKey(t, dir)

	sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	// The client is silent on Address6 (dual-stack is opt-in; a v6-off client
	// never asks the daemon for v6).
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := newRecorderRunner(os.Stdout)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)

	waitFor(t, 5*time.Second, "the v6-off netinfo log line", func() bool {
		return strings.Contains(stderr.String(),
			"netinfo client=alice ip=10.77.0.2 prefix=24 mtu=1420 ip6=none prefix6=none\n")
	})
	waitFor(t, 5*time.Second, "the v4-only apply plan", func() bool {
		return rec.ApplyCount() >= 3
	})
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}

	got := cmdLines(rec.Commands())
	for _, c := range got {
		if strings.Contains(c, " -6 ") {
			t.Errorf("unexpected v6 command for a v6-off client: %q", c)
		}
	}
	want := []string{
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route add 10.77.0.0/24 dev cli0",
		"ip route del 10.77.0.0/24 dev cli0",
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
	}
	if !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}

	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Mismatch matrix — both rules fail with zero commands
// ---------------------------------------------------------------------------

func TestUpIPv6MismatchRules(t *testing.T) {
	t.Run("conf Address6 differs from the assigned tun6_ip", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
		installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		defer daemonCancel()
		addr := reserveAddr(t, dualStackUpPortBase)
		sk := makeTestServerKey(t, dir)
		sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}
		daemonDone := startConfServer(t, daemonCtx, sc, addr)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address6 = fd00::9")
		cc, err := LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := newRecorderRunner(os.Stdout)
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		done, cancel := runUpClientAsync(daemonCtx, cc, &safeBuffer{}, rec, op)
		defer cancel()

		err = awaitDone(t, "up client", done)
		if err == nil || !strings.Contains(err.Error(), "address mismatch: conf fd00::9, server assigned fd00::2") {
			t.Fatalf("error = %v, want the v6 address-mismatch message", err)
		}
		if got := op.opens.Load(); got != 0 {
			t.Errorf("device opened %d times before the gate, want 0", got)
		}
		if got := rec.ApplyCount(); got != 0 {
			t.Errorf("commands applied %d before the gate, want 0", got)
		}
		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("conf Address6 set but the record carries no v6", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		// v6-enabled daemon but no ring tun6_ip → record v6 off.
		writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{""})
		installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		defer daemonCancel()
		addr := reserveAddr(t, dualStackUpPortBase)
		sk := makeTestServerKey(t, dir)
		sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}
		daemonDone := startConfServer(t, daemonCtx, sc, addr)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address6 = fd00::2")
		cc, err := LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := newRecorderRunner(os.Stdout)
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		done, cancel := runUpClientAsync(daemonCtx, cc, &safeBuffer{}, rec, op)
		defer cancel()

		err = awaitDone(t, "up client", done)
		if err == nil || !strings.Contains(err.Error(), "up: conf sets Address6 but server assigned no IPv6") {
			t.Fatalf("error = %v, want the no-IPv6 fail-closed message", err)
		}
		if got := op.opens.Load(); got != 0 {
			t.Errorf("device opened %d times before the gate, want 0", got)
		}
		if got := rec.ApplyCount(); got != 0 {
			t.Errorf("commands applied %d before the gate, want 0", got)
		}
		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})
	t.Run("conf AllowedIPs6 set but the record carries no v6", func(t *testing.T) {
		// The same fail-closed boundary as Address6: an explicit v6 policy on
		// a record with no v6 would apply none of its routes in silence and
		// leave every v6 flow on the physical default, so the run refuses
		// before the first command and mutates nothing.
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		// v6-enabled daemon but no ring tun6_ip → record v6 off.
		writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{""})
		installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		defer daemonCancel()
		addr := reserveAddr(t, dualStackUpPortBase)
		sk := makeTestServerKey(t, dir)
		sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}
		daemonDone := startConfServer(t, daemonCtx, sc, addr)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = fd00::/64")
		cc, err := LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := newRecorderRunner(os.Stdout)
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		done, cancel := runUpClientAsync(daemonCtx, cc, &safeBuffer{}, rec, op)
		defer cancel()

		err = awaitDone(t, "up client", done)
		if err == nil || !strings.Contains(err.Error(), "up: conf sets AllowedIPs6 but server assigned no IPv6") {
			t.Fatalf("error = %v, want the AllowedIPs6 no-IPv6 fail-closed message", err)
		}
		if got := op.opens.Load(); got != 0 {
			t.Errorf("device opened %d times before the gate, want 0", got)
		}
		if got := rec.ApplyCount(); got != 0 {
			t.Errorf("commands applied %d before the gate, want 0", got)
		}
		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})
}

// ---------------------------------------------------------------------------
// AllowedIPs6 fallback (unset -> tun6/prefix6-or-128, masked)
// ---------------------------------------------------------------------------

func TestUpIPv6FallbackRoutes(t *testing.T) {
	cases := []struct {
		name       string
		server6    string // server [Interface].Address6 (sets the record prefix6)
		wantRoute6 string // expected fallback route prefix
	}{
		// The fallback is MASKED, so a prefix shorter than a
		// host route names the network the assignment belongs to (fd00::/64),
		// not the assigned address with a prefix glued on (the old fd00::2/64,
		// which `ip -6 route add` rejects). A /128 is already a host route, so
		// masking it is the identity and it stays fd00::2/128.
		{"prefix6 from the server conf", "fd00::1/64", "fd00::/64"},
		{"prefix6 zero falls back to /128", "fd00::/0", "fd00::2/128"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
			installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

			daemonCtx, daemonCancel := context.WithCancel(context.Background())
			defer daemonCancel()
			addr := reserveAddr(t, dualStackUpPortBase)
			sk := makeTestServerKey(t, dir)
			sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = "+tc.server6))
			if err != nil {
				t.Fatalf("load server conf: %v", err)
			}
			daemonDone := startConfServer(t, daemonCtx, sc, addr)

			// AllowedIPs6 unset: the v6 route set falls back to tun6/prefix6-or-128.
			confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
			cc, err := LoadClientConf(confPath)
			if err != nil {
				t.Fatalf("load client conf: %v", err)
			}

			rec := newRecorderRunner(os.Stdout)
			op := &tunOpener{dev: openTunFake(t, "cli0")}
			stderr := &safeBuffer{}
			done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)
			waitFor(t, 5*time.Second, "the dual-stack netinfo line", func() bool {
				return strings.Contains(stderr.String(), "ip6=fd00::2")
			})
			waitFor(t, 5*time.Second, "the apply plan", func() bool { return rec.ApplyCount() >= 5 })
			cancel()
			if err := awaitDone(t, "up client", done); err != nil {
				t.Fatalf("up client exit: %v", err)
			}

			wantAdd := "ip -6 route add " + tc.wantRoute6 + " dev cli0"
			var found bool
			for _, c := range cmdLines(rec.Commands()) {
				if c == wantAdd {
					found = true
				}
			}
			if !found {
				t.Errorf("fallback v6 route %q not in plan:\n%v", wantAdd, cmdLines(rec.Commands()))
			}
			daemonCancel()
			if err := waitDaemonExit(t, daemonDone); err != nil {
				t.Fatalf("daemon exit: %v", err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// v6 default-route guard (v6-literal endpoint) pins the endpoint /128
// ---------------------------------------------------------------------------

func TestUpIPv6Guard(t *testing.T) {
	dir := t.TempDir()
	// The `ip` shim backs the live egress probe (defaultEgress runs `ip -o route
	// get <host>` directly; the runner's apply only records the v6 probe step).
	// The halves' selection probes answer "dev cli0" so the selection
	// confirmation passes; the endpoint's v6 egress probe keeps answering the
	// physical device, pinning the guard's /128 target independently.
	ipShimPath := filepath.Join(dir, "ip")
	shim := `echo "$*" >> "` + dir + `/probe.log"
case "$*" in
  *"route get 2001:db8::1"*|*"route get fc00::1"*) echo "2001:db8::1 dev cli0 metric 1024" ;;
  *) echo "2001:db8:: dev eth6-test metric 1024" ;;
esac
`
	if err := os.WriteFile(ipShimPath, []byte("#!/bin/sh\n"+shim), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddrOn(t, "::1", dualStackUpPortBase) // [::1]:port — an IPv6 literal endpoint
	sk := makeTestServerKey(t, dir)
	sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := newRecorderRunner(os.Stdout)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)
	// Wait for the whole plan (the live egress probe has already returned by then:
	// it runs synchronously at plan-build time, before the forwarder blocks).
	// Wait for the whole plan and the last selection probe (the live egress
	// probe has already returned by then: it runs synchronously at plan-build
	// time). Waiting for the probe log keeps the cancel from landing mid-probe.
	waitFor(t, 5*time.Second, "the guarded v6 plan", func() bool {
		if rec.ApplyCount() < 8 {
			return false
		}
		log, err := os.ReadFile(filepath.Join(dir, "probe.log"))
		return err == nil && strings.Contains(string(log), "route get fc00::1")
	})
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}

	host, _, _ := net.SplitHostPort(addr) // "::1"
	want := []string{
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route add 10.77.0.0/24 dev cli0",
		"ip -6 addr add fd00::2/128 dev cli0",
		"ip -6 -o route get " + host,
		"ip -6 route replace " + host + "/128 dev eth6-test",
		"ip -6 route add ::/1 dev cli0",
		"ip -6 route add 8000::/1 dev cli0",
		// Teardown LIFO: the halves (in reverse), guard, (probe has no
		// undo), v6 addr, v4. The v6 default landed as the two /1 halves —
		// a literal v6 default installs at metric 1024 and silently loses
		// selection to any lower-metric pre-existing default.
		"ip -6 route del 8000::/1 dev cli0",
		"ip -6 route del ::/1 dev cli0",
		"ip -6 route del " + host + "/128 dev eth6-test",
		"ip -6 addr del fd00::2/128 dev cli0",
		"ip route del 10.77.0.0/24 dev cli0",
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
	}
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}

	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestUpIPv6V4EndpointUnguarded asserts the documented limitation: a v4 endpoint
// applies the v6 default unguarded — no `ip -6 route get`, no endpoint /128.
func TestUpIPv6V4EndpointUnguarded(t *testing.T) {
	dir := t.TempDir()
	// The v6 default is still selection-verified after apply: the shim answers
	// the probes as if the tunnel won. The probes run outside the recorded
	// plan (direct exec), so "no route get recorded" below stays true.
	ipShimPath := filepath.Join(dir, "ip")
	shim := `echo "$*" >> "` + dir + `/probe.log"
echo "2001:db8::1 dev cli0 metric 1024"
`
	if err := os.WriteFile(ipShimPath, []byte("#!/bin/sh\n"+shim), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, dualStackUpPortBase) // 127.0.0.1 — a v4 endpoint
	sk := makeTestServerKey(t, dir)
	sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := newRecorderRunner(os.Stdout)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)
	waitFor(t, 5*time.Second, "the unguarded v6 plan", func() bool {
		if rec.ApplyCount() < 6 {
			return false
		}
		log, err := os.ReadFile(filepath.Join(dir, "probe.log"))
		return err == nil && strings.Contains(string(log), "route get fc00::1")
	})
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}

	for _, c := range cmdLines(rec.Commands()) {
		if strings.Contains(c, "route get") {
			t.Errorf("unguarded v6 default must not probe egress, got %q", c)
		}
	}
	want := []string{
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route add 10.77.0.0/24 dev cli0",
		"ip -6 addr add fd00::2/128 dev cli0",
		"ip -6 route add ::/1 dev cli0",
		"ip -6 route add 8000::/1 dev cli0",
		"ip -6 route del 8000::/1 dev cli0",
		"ip -6 route del ::/1 dev cli0",
		"ip -6 addr del fd00::2/128 dev cli0",
		"ip route del 10.77.0.0/24 dev cli0",
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
	}
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}

	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Dry-run transcripts for both shapes (client + server)
// ---------------------------------------------------------------------------

// TestGapCoverageV6FamilyGuard pins the family discipline of retained coverage:
// a v4-only protected set denies only v4 halves (no v6 blackhole that could
// swallow a v6 path the tunnel never carried), and the v6 halves are denied by
// the session whose record actually DELIVERED an IPv6 assignment — the same
// delivery rule the session's address gate enforces — and only after that
// session's own v6 routes are in place.
func TestGapCoverageV6FamilyGuard(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	shim := `case "$*" in
   *"route get 1.1.1.1"*|*"route get 200.0.0.1"*) echo "` + iface.SelectionProbe4Low + ` dev cli0 scope link" ;;
   *"route get 2001:db8::1"*|*"route get fc00::1"*) echo "` + iface.SelectionProbe6Low + ` dev cli0 metric 1024" ;;
   *) echo "127.0.0.1 dev eth-test scope link src 127.0.0.1" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte("#!/bin/sh\n"+shim), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// v4-only protection, v4-only record: no v6 deny may appear.
	t.Run("v4-only coverage denies only v4 halves", func(t *testing.T) {
		clients := filepath.Join(dir, "v4-clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		defer daemonCancel()
		addr := reserveAddr(t, familyMatrixPortBase)
		daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

		cc, err := LoadClientConf(writeGapUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0"))
		if err != nil {
			t.Fatalf("load v4-only gap conf: %v", err)
		}
		rec := newRecorderRunner(io.Discard)
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		done, cancel := runUpClientAsync(daemonCtx, cc, &safeBuffer{}, rec, op)
		waitFor(t, 5*time.Second, "v4-only gap session", func() bool { return rec.ApplyCount() >= 9 })
		cancel()
		if err := awaitDone(t, "up client", done); err != nil {
			t.Fatalf("v4-only gap client exit: %v", err)
		}
		for _, c := range cmdLines(rec.Commands()) {
			if strings.HasPrefix(c, "ip -6 route replace blackhole") || strings.HasPrefix(c, "ip -6 route del blackhole") {
				t.Errorf("v4-only protection emitted a v6 deny: %q", c)
			}
		}
		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	// The v6 halves arrive with the session the record delivered IPv6 to.
	t.Run("a delivered IPv6 assignment denies the v6 halves after its routes", func(t *testing.T) {
		clients := filepath.Join(dir, "dual-clients.json")
		writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		defer daemonCancel()
		addr := reserveAddr(t, familyMatrixPortBase)
		sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}
		daemonDone := startConfServer(t, daemonCtx, sc, addr)

		cc6, err := LoadClientConf(writeGapUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0", "AllowedIPs6 = ::/0"))
		if err != nil {
			t.Fatalf("load dual-stack gap conf: %v", err)
		}
		rec := newRecorderRunner(io.Discard)
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		done, cancel := runUpClientAsync(daemonCtx, cc6, &safeBuffer{}, rec, op)
		waitFor(t, 5*time.Second, "dual-stack gap session", func() bool { return rec.ApplyCount() >= 15 })
		cancel()
		if err := awaitDone(t, "dual-stack gap client", done); err != nil {
			t.Fatalf("dual-stack gap client exit: %v", err)
		}
		got := cmdLines(rec.Commands())
		for _, want := range []string{
			"ip -6 route replace blackhole ::/1 metric 9100",
			"ip -6 route replace blackhole 8000::/1 metric 9100",
			"ip -6 route del blackhole 8000::/1 metric 9100",
			"ip -6 route del blackhole ::/1 metric 9100",
		} {
			if !containsLine(got, want) {
				t.Errorf("dual-stack gap coverage missing %q:\n%v", want, got)
			}
		}
		// Delivery, not request: the deny comes after the session's own v6
		// route, never before the tunnel ever carried v6.
		deny, half := -1, -1
		for i, c := range got {
			if c == "ip -6 route replace blackhole ::/1 metric 9100" && deny < 0 {
				deny = i
			}
			if c == "ip -6 route add 8000::/1 dev cli0" {
				half = i
			}
		}
		if deny < 0 || half < 0 || deny < half {
			t.Errorf("v6 deny installed at %d must follow the session's v6 route at %d:\n%v", deny, half, got)
		}
		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})
}

func TestUpIPv6DryRunClient(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, dualStackUpPortBase)
	sk := makeTestServerKey(t, dir)
	sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"Address = 10.77.0.2", "AllowedIPs = 10.77.0.0/24",
		"Address6 = fd00::2", "AllowedIPs6 = fd00::/64")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := newRecorderRunner(os.Stdout)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stdout := &bytes.Buffer{}
	cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
	defer cancel()
	if err := upClient(cctx, cc, stdout, &safeBuffer{}, rec, op.open, nil, true); err != nil {
		t.Fatalf("dry-run exit: %v", err)
	}
	if got := op.opens.Load(); got != 0 {
		t.Errorf("dry-run opened the device %d times, want 0", got)
	}
	if got := rec.ApplyCount(); got != 0 {
		t.Errorf("dry-run applied %d commands, want 0", got)
	}

	out := stdout.String()
	for _, want := range []string{
		"up[dry-run]: tun=cli0 address=10.77.0.2/32 mtu=1420 prefix=24 routes=10.77.0.0/24 ip6=fd00::2 prefix6=64\n",
		"up[dry-run]: ip addr add 10.77.0.2/32 dev cli0\n",
		"up[dry-run]: ip link set cli0 up mtu 1420\n",
		"up[dry-run]: ip route add 10.77.0.0/24 dev cli0\n",
		"up[dry-run]: ip -6 addr add fd00::2/128 dev cli0\n",
		"up[dry-run]: ip -6 route add fd00::/64 dev cli0\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run stdout missing %q:\n%s", want, out)
		}
	}

	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestUpIPv6DryRunGuard pins the guard placement in the dry-run plan (the probe
// step then the pinned /128 with the egress placeholder, then the default).
func TestUpIPv6DryRunGuard(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddrOn(t, "::1", dualStackUpPortBase)
	sk := makeTestServerKey(t, dir)
	sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := newRecorderRunner(os.Stdout)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stdout := &bytes.Buffer{}
	cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
	defer cancel()
	if err := upClient(cctx, cc, stdout, &safeBuffer{}, rec, op.open, nil, true); err != nil {
		t.Fatalf("dry-run exit: %v", err)
	}

	host, _, _ := net.SplitHostPort(addr)
	out := stdout.String()
	probe := "up[dry-run]: ip -6 -o route get " + host + "\n"
	guard := "up[dry-run]: ip -6 route replace " + host + "/128 dev '<egress>'\n"
	dflt := "up[dry-run]: ip -6 route add ::/1 dev cli0\n"
	dflt2 := "up[dry-run]: ip -6 route add 8000::/1 dev cli0\n"
	pi, gi, di := strings.Index(out, probe), strings.Index(out, guard), strings.Index(out, dflt)
	if pi < 0 || gi < 0 || di < 0 || !strings.Contains(out, dflt2) {
		t.Fatalf("dry-run guard lines missing:\n%s", out)
	}
	if pi >= gi || gi >= di {
		t.Errorf("guard placement wrong: probe@%d guard@%d default@%d\n%s", pi, gi, di, out)
	}

	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

func TestUpIPv6DryRunServer(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})

	addr := reserveAddr(t, dualStackUpPortBase)
	sk := makeTestServerKey(t, dir)
	sc, err := LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := newRecorderRunner(os.Stdout)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stdout := &bytes.Buffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := upServer(ctx, strings.NewReader(""), sc, stdout, &safeBuffer{}, rec, op.open, true); err != nil {
		t.Fatalf("dry-run exit: %v", err)
	}
	if got := op.opens.Load(); got != 0 {
		t.Errorf("dry-run opened the device %d times, want 0", got)
	}
	out := stdout.String()
	for _, want := range []string{
		"up[dry-run]: tun=srv0 address=10.77.0.1/24 mtu=1420\n",
		"up[dry-run]: ip addr add 10.77.0.1/24 dev srv0\n",
		"up[dry-run]: ip addr add fd00::1/64 dev srv0\n",
		"up[dry-run]: ip link set srv0 up mtu 1420\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run stdout missing %q:\n%s", want, out)
		}
	}
	// The v6 addr step lands after the v4 addr step and before link up.
	v4i := strings.Index(out, "ip addr add 10.77.0.1/24 dev srv0")
	v6i := strings.Index(out, "ip addr add fd00::1/64 dev srv0")
	li := strings.Index(out, "ip link set srv0 up mtu 1420")
	if v4i < 0 || v6i <= v4i || li <= v6i {
		t.Errorf("server v6 step position wrong: v4@%d v6@%d link@%d\n%s", v4i, v6i, li, out)
	}
}
