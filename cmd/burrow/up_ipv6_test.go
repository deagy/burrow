package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// up_ipv6_test.go is the Phase S T-S04 test slice (SPEC-S.md "Test plan",
// AC-S5..AC-S9): the dual-stack loopback e2e (plan order pinned end to end plus
// the exact extended netinfo line), the v6-off discipline on a v6-enabled daemon,
// the mismatch matrix, the AllowedIPs6 fallback, the v6 default-route guard
// (v6-literal endpoint) and its unguarded counterpart (v4 endpoint), and the
// dry-run transcripts for both shapes. All root-free: conf-path daemons and
// clients run against fake TUN devices through the recorder runner, and the only
// real process is the `ip` shim behind PATH for the live egress probe (the
// up_test.go precedent).

// ---------------------------------------------------------------------------
// Phase S test port allocation (range 20500-20599)
// ---------------------------------------------------------------------------

var phaseSPort int32

func phaseSAddr(t *testing.T) string {
	t.Helper()
	return phaseSAddrFam(t, "127.0.0.1")
}

// phaseSAddr6 reserves a v6 loopback port from the same range, used by the
// v6-literal-endpoint guard test (the endpoint must parse as an IPv6 literal).
func phaseSAddr6(t *testing.T) string {
	t.Helper()
	return phaseSAddrFam(t, "::1")
}

func phaseSAddrFam(t *testing.T, host string) string {
	t.Helper()
	for i := 0; i < 100; i++ {
		port := 20500 + int(atomic.AddInt32(&phaseSPort, 1)%100)
		addr := net.JoinHostPort(host, fmt.Sprint(port))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		ln.Close()
		time.Sleep(20 * time.Millisecond)
		return addr
	}
	t.Fatal("no free port in 20500-20599")
	return ""
}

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
// AC-S7/AC-S9: dual-stack loopback e2e — plan order pinned end to end + line
// ---------------------------------------------------------------------------

func TestUpIPv6DualStack(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := phaseSAddr(t)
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
		return rec.applyCount() >= 5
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
	if got := cmdLines(rec.commands()); !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}

	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// ---------------------------------------------------------------------------
// AC-S9: v6-off discipline on a v6-enabled daemon (ring entry without tun6_ip)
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
	addr := phaseSAddr(t)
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
		return rec.applyCount() >= 3
	})
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}

	got := cmdLines(rec.commands())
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
// AC-S7: mismatch matrix — both rules fail with zero commands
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
		addr := phaseSAddr(t)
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
		if got := rec.applyCount(); got != 0 {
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
		addr := phaseSAddr(t)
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
		if got := rec.applyCount(); got != 0 {
			t.Errorf("commands applied %d before the gate, want 0", got)
		}
		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})
}

// ---------------------------------------------------------------------------
// AC-S7: AllowedIPs6 fallback (unset → tun6/prefix6-or-128)
// ---------------------------------------------------------------------------

func TestUpIPv6FallbackRoutes(t *testing.T) {
	cases := []struct {
		name       string
		server6    string // server [Interface].Address6 (sets the record prefix6)
		wantRoute6 string // expected fallback route prefix
	}{
		{"prefix6 from the server conf", "fd00::1/64", "fd00::2/64"},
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
			addr := phaseSAddr(t)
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
			waitFor(t, 5*time.Second, "the apply plan", func() bool { return rec.applyCount() >= 5 })
			cancel()
			if err := awaitDone(t, "up client", done); err != nil {
				t.Fatalf("up client exit: %v", err)
			}

			wantAdd := "ip -6 route add " + tc.wantRoute6 + " dev cli0"
			var found bool
			for _, c := range cmdLines(rec.commands()) {
				if c == wantAdd {
					found = true
				}
			}
			if !found {
				t.Errorf("fallback v6 route %q not in plan:\n%v", wantAdd, cmdLines(rec.commands()))
			}
			daemonCancel()
			if err := waitDaemonExit(t, daemonDone); err != nil {
				t.Fatalf("daemon exit: %v", err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// AC-S7: v6 default-route guard (v6-literal endpoint) pins the endpoint /128
// ---------------------------------------------------------------------------

func TestUpIPv6Guard(t *testing.T) {
	dir := t.TempDir()
	// The `ip` shim backs the live egress probe (defaultEgress runs `ip -o route
	// get <host>` directly; the runner's apply only records the v6 probe step).
	ipShimPath := filepath.Join(dir, "ip")
	if err := os.WriteFile(ipShimPath, []byte("#!/bin/sh\necho \"2001:db8:: dev eth6-test metric 1024\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := phaseSAddr6(t) // [::1]:port — an IPv6 literal endpoint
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
	waitFor(t, 5*time.Second, "the guarded v6 plan", func() bool { return rec.applyCount() >= 7 })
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
		"ip -6 route add " + host + "/128 dev eth6-test",
		"ip -6 route add default dev cli0",
		// Teardown LIFO: default, guard, (probe has no undo), v6 addr, v4.
		"ip -6 route del default dev cli0",
		"ip -6 route del " + host + "/128 dev eth6-test",
		"ip -6 addr del fd00::2/128 dev cli0",
		"ip route del 10.77.0.0/24 dev cli0",
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
	}
	if got := cmdLines(rec.commands()); !equalLines(got, want) {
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
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := phaseSAddr(t) // 127.0.0.1 — a v4 endpoint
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
	waitFor(t, 5*time.Second, "the unguarded v6 plan", func() bool { return rec.applyCount() >= 5 })
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}

	for _, c := range cmdLines(rec.commands()) {
		if strings.Contains(c, "route get") {
			t.Errorf("unguarded v6 default must not probe egress, got %q", c)
		}
	}
	want := []string{
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route add 10.77.0.0/24 dev cli0",
		"ip -6 addr add fd00::2/128 dev cli0",
		"ip -6 route add default dev cli0",
		"ip -6 route del default dev cli0",
		"ip -6 addr del fd00::2/128 dev cli0",
		"ip route del 10.77.0.0/24 dev cli0",
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
	}
	if got := cmdLines(rec.commands()); !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}

	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// ---------------------------------------------------------------------------
// AC-S7/AC-S8: dry-run transcripts for both shapes (client + server)
// ---------------------------------------------------------------------------

func TestUpIPv6DryRunClient(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := phaseSAddr(t)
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
	if got := rec.applyCount(); got != 0 {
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
	addr := phaseSAddr6(t)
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
	guard := "up[dry-run]: ip -6 route add " + host + "/128 dev '<egress>'\n"
	dflt := "up[dry-run]: ip -6 route add default dev cli0\n"
	pi, gi, di := strings.Index(out, probe), strings.Index(out, guard), strings.Index(out, dflt)
	if pi < 0 || gi < 0 || di < 0 {
		t.Fatalf("dry-run guard lines missing:\n%s", out)
	}
	if !(pi < gi && gi < di) {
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

	addr := phaseSAddr(t)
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
	if !(v4i >= 0 && v6i > v4i && li > v6i) {
		t.Errorf("server v6 step position wrong: v4@%d v6@%d link@%d\n%s", v4i, v6i, li, out)
	}
}
