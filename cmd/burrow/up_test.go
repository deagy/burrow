package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// up_test.go pins the Phase Q conf-path flows: the exact applied-command
// sequence and teardown order for `up`, the fail-closed mismatch and
// malformed-egress gates, LIFO rollback on apply failure, idempotent `down`,
// the dry-run preview for both shapes, and lifecycle keys flowing through
// the conf. All tests run root-free: the flows take a recorder runner and a
// fake device, and the only real process executed is an sh shim for `ip`
// behind PATH (the TestTunHookLifecycle precedent).

// tunOpener counts device opens and delegates to the fake-device seam.
type tunOpener struct {
	opens atomic.Int32
	dev   tunDevice
}

func (o *tunOpener) open(name string) (tunDevice, error) {
	o.opens.Add(1)
	if o.dev == nil || o.dev.Name() != name {
		return nil, fmt.Errorf("no fake device %q", name)
	}
	return o.dev, nil
}

// writeUpClientConf writes a client conf (with a pinned [Server].ServerKey)
// and returns its path. serverKeyPath is the raw public key file the client
// pins; it must match the daemon the test pairs this conf with.
func writeUpClientConf(t *testing.T, dir, addr, identityFile, serverKeyPath string, ifaceLines ...string) string {
	t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("client-%d.conf", atomic.AddInt32(&upConfSeq, 1)))
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("Tun = cli0\n")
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

var upConfSeq int32

// writeUpServerConf writes a server conf (with a required [Daemon].ServerKeyFile)
// and returns its path. serverKeyFilePath is the raw seed file the daemon signs
// proofs with; it must match the ServerKey the paired client pins.
func writeUpServerConf(t *testing.T, dir, addr, clientsPath, serverKeyFilePath string, daemonLines ...string) string {
	t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("server-%d.conf", atomic.AddInt32(&upConfSeq, 1)))
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("Tun = srv0\n")
	b.WriteString("Address = 10.77.0.1/24\n")
	b.WriteString("[Daemon]\n")
	fmt.Fprintf(&b, "Listen = %s\n", addr)
	fmt.Fprintf(&b, "ClientKeyFile = %s\n", clientsPath)
	fmt.Fprintf(&b, "ServerKeyFile = %s\n", serverKeyFilePath)
	// AC-X2/1 (X2/L3-7) made the drain window real: a live session now rides
	// the full [Daemon].ShutdownTimeout before the force-close, where the
	// pre-X2 daemon exited the instant cancel landed. These suites are not
	// under test for long-window behaviour, so the shared conf pins a short
	// window (which also exercises the ShutdownTimeout knob); every awaitDone
	// budget stays clearly above it, so the assertion is "done arrives within
	// shutdown-timeout + margin", not "within the default". A caller that
	// needs a different window passes its own ShutdownTimeout line, which
	// suppresses this default.
	if !hasDaemonKey(daemonLines, "ShutdownTimeout") {
		b.WriteString("ShutdownTimeout = 1s\n")
	}
	for _, l := range daemonLines {
		b.WriteString(l + "\n")
	}
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// hasDaemonKey reports whether a caller-supplied [Daemon] line already sets
// the named key (case-insensitive, "Key = value" form), so writeUpServerConf's
// defaults never duplicate a key a caller configured.
func hasDaemonKey(lines []string, key string) bool {
	for _, l := range lines {
		name, _, ok := strings.Cut(l, "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), key) {
			return true
		}
	}
	return false
}

// cmdLines flattens a recorder's argvs to space-joined strings for pinning.
func cmdLines(cmds [][]string) []string {
	out := make([]string, len(cmds))
	for i, c := range cmds {
		out[i] = strings.Join(c, " ")
	}
	return out
}

func equalLines(got []string, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// runUpClientAsync starts upClient on its own context and returns the done
// channel plus its cancel.
func runUpClientAsync(ctx context.Context, cc *clientConf, stderr io.Writer, run netconfRunner, op *tunOpener) (<-chan error, context.CancelFunc) {
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- upClient(cctx, cc, io.Discard, stderr, run, op.open, nil, false)
	}()
	return done, cancel
}

// awaitDone fails the test unless done returns within 5s and reports err. The
// budget must clearly exceed the drain window the shared confs configure
// (writeUpServerConf pins ShutdownTimeout = 1s; live sessions legitimately
// ride that window per AC-X2/1), so it reads as "shutdown-timeout + margin".
// Every awaited exit is either a client (returns on cancel) or a server whose
// sessions have already ended or ride the 1s window.
func awaitDone(t *testing.T, label string, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not finish", label)
		return nil
	}
}

func TestUpClientAppliesCommands(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, phaseQBase)
	sk := makeTestServerKey(t, dir)
	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, dstderr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)

	waitFor(t, 5*time.Second, "the netinfo log line", func() bool {
		return strings.Contains(stderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})
	cancel()
	if err := awaitDone(t, "up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	if got := op.opens.Load(); got != 1 {
		t.Errorf("device opened %d times, want 1", got)
	}

	want := []string{
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route add 10.77.0.0/24 dev cli0",
		// Teardown, LIFO: route del, addr del, link down.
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

// openTunFake returns the fake device installed under name by installFakeTuns.
func openTunFake(t *testing.T, name string) tunDevice {
	t.Helper()
	d, err := openTun(name)
	if err != nil {
		t.Fatalf("fake device %s: %v", name, err)
	}
	return d
}

func TestUpClientMismatch(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, phaseQBase)
	sk := makeTestServerKey(t, dir)
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address = 10.77.0.9")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	done, cancel := runUpClientAsync(daemonCtx, cc, &safeBuffer{}, rec, op)
	defer cancel()

	err = awaitDone(t, "up client", done)
	if err == nil {
		t.Fatal("up client must fail on address mismatch")
	}
	if !strings.Contains(err.Error(), "address mismatch: conf 10.77.0.9, server assigned 10.77.0.2") {
		t.Errorf("error = %v, want the address-mismatch message", err)
	}
	// Fail-closed: the device was never opened and no command was applied.
	if got := op.opens.Load(); got != 0 {
		t.Errorf("device opened %d times before the mismatch gate, want 0", got)
	}
	if got := rec.applyCount(); got != 0 {
		t.Errorf("commands applied %d before the mismatch gate, want 0", got)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

func TestUpServerLoopback(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseQBase)
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
	sc, err := LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- upServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving on "+addr+" [tcp] policy=aesgcm max_clients=64 handshake=v2\n")
	})

	// Two packet-plane clients complete the v2 handshake and consume the
	// network-info record, proving the conf-path serve loop matches the flag
	// path end to end.
	for i, id := range []testIdentity{alice, bob} {
		c, err := dialModeConn(t, ctx, addr, id, "packet")
		if err != nil {
			t.Fatalf("dial %s: %v", id.id, err)
		}
		defer func() { _ = c.Close() }()
		nr, err := decodeNetinfo(c)
		if err != nil {
			t.Fatalf("read record as %s: %v", id.id, err)
		}
		wantIP := fmt.Sprintf("10.77.0.%d", i+2)
		if nr.tunIP.String() != wantIP {
			t.Errorf("%s record ip = %s, want %s", id.id, nr.tunIP, wantIP)
		}
		if nr.mtu != 1420 {
			t.Errorf("%s record mtu = %d, want 1420", id.id, nr.mtu)
		}
	}

	cancel()
	if err := awaitDone(t, "up server", done); err != nil {
		t.Fatalf("up server exit: %v", err)
	}
	want := []string{
		"ip addr add 10.77.0.1/24 dev srv0",
		"ip link set srv0 up mtu 1420",
		// Teardown: addr del, link down (no routes applied server-side).
		"ip addr del 10.77.0.1/24 dev srv0",
		"ip link set srv0 down",
	}
	if got := cmdLines(rec.commands()); !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}
	if dev := op.dev.(*fakeTun); !dev.isClosed() {
		t.Error("device must be closed after teardown")
	}
}

func TestUpServerSendsPrefix(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseQBase)
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
	sc, err := LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	done := make(chan error, 1)
	go func() {
		done <- upServer(ctx, strings.NewReader(""), sc, io.Discard, &safeBuffer{}, rec, op.open, false)
	}()

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = c.Close() }()
	nr, err := decodeNetinfo(c)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	// The record prefix is the conf [Interface].Address prefix (24), asserted
	// from the client side.
	if nr.prefix != 24 {
		t.Errorf("record prefix = %d, want 24 (the conf Address prefix)", nr.prefix)
	}
	if nr.tunIP.String() != "10.77.0.2" {
		t.Errorf("record ip = %s, want 10.77.0.2", nr.tunIP)
	}
	if nr.mtu != 1420 {
		t.Errorf("record mtu = %d, want 1420", nr.mtu)
	}
	cancel()
	if err := awaitDone(t, "up server", done); err != nil {
		t.Fatalf("up server exit: %v", err)
	}
}

func TestUpDefaultRouteGuard(t *testing.T) {
	dir := t.TempDir()
	ipShim := func(body string) {
		t.Helper()
		p := filepath.Join(dir, "ip")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	}

	t.Run("endpoint /32 via egress precedes the default", func(t *testing.T) {
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

		installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		defer daemonCancel()
		addr := reserveAddr(t, phaseQBase)
		sk := makeTestServerKey(t, t.TempDir())
		daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

		ipShim(`echo "127.0.0.1 dev eth-test scope link src 127.0.0.1"`)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0,10.99.0.0/24")
		cc, err := LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := newRecorderRunner(io.Discard)
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		stderr := &safeBuffer{}
		done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)
		// Wait for the whole apply plan (route-get probe + five device
		// commands) so the route-get shim process has definitely exited
		// before the cancel: cancelling mid-exec would SIGKILL it and turn
		// a clean session end into an egress-lookup failure.
		waitFor(t, 5*time.Second, "the full apply plan", func() bool {
			return rec.applyCount() >= 6
		})
		cancel()
		if err := awaitDone(t, "up client", done); err != nil {
			t.Fatalf("up client exit: %v", err)
		}

		want := []string{
			"ip -o route get 127.0.0.1",
			"ip addr add 10.77.0.2/32 dev cli0",
			"ip link set cli0 up mtu 1420",
			"ip route add 10.99.0.0/24 dev cli0",
			"ip route add 127.0.0.1/32 dev eth-test",
			"ip route add default dev cli0",
			// Teardown, LIFO.
			"ip route del default dev cli0",
			"ip route del 127.0.0.1/32 dev eth-test",
			"ip route del 10.99.0.0/24 dev cli0",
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
	})

	t.Run("malformed route-get output aborts before the device opens", func(t *testing.T) {
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients-2.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

		installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		defer daemonCancel()
		addr := reserveAddr(t, phaseQBase)
		sk := makeTestServerKey(t, t.TempDir())
		daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

		ipShim(`echo "RTNETLINK answers: Network is unreachable"`)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0")
		cc, err := LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := newRecorderRunner(io.Discard)
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		done, cancel := runUpClientAsync(daemonCtx, cc, &safeBuffer{}, rec, op)
		defer cancel()

		err = awaitDone(t, "up client", done)
		if err == nil {
			t.Fatal("up client must fail when route-get output is unparseable")
		}
		if !strings.Contains(err.Error(), "no dev <iface> field") {
			t.Errorf("error = %v, want the malformed-route-get message", err)
		}
		if got := op.opens.Load(); got != 0 {
			t.Errorf("device opened %d times, want 0 (abort before device open)", got)
		}
		want := []string{"ip -o route get 127.0.0.1"}
		if got := cmdLines(rec.commands()); !equalLines(got, want) {
			t.Errorf("applied commands:\n got %v\nwant %v", got, want)
		}
		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})
}

func TestUpRollback(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, phaseQBase)
	sk := makeTestServerKey(t, t.TempDir())
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24,10.99.0.0/24")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
	// Step 2 is the first route add: it fails, and only the two applied
	// commands (addr add, link up) get undone in LIFO order afterwards.
	routeErr := errors.New("netconf: ip exit=2: RTNETLINK answers: Network is unreachable")
	rec.queueErr(2, routeErr)

	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)
	defer cancel()

	err = awaitDone(t, "up client", done)
	if err == nil {
		t.Fatal("up client must exit non-zero when an apply fails")
	}
	if !strings.Contains(err.Error(), "up: ip route add 10.77.0.0/24 dev cli0") {
		t.Errorf("error = %v, want it to name the failed command", err)
	}
	want := []string{
		"ip addr add 10.77.0.2/32 dev cli0",
		"ip link set cli0 up mtu 1420",
		"ip route add 10.77.0.0/24 dev cli0",
		// Undo of the two applied steps (walk: addr del), then the final
		// link down that ends every teardown.
		"ip addr del 10.77.0.2/32 dev cli0",
		"ip link set cli0 down",
	}
	if got := cmdLines(rec.commands()); !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}
	if dev := op.dev.(*fakeTun); !dev.isClosed() {
		t.Error("device must be closed after rollback")
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

func TestDownIdempotent(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeUpClientConf(t, dir, "127.0.0.1:20399", alice.seedPath, sk.pubPath)

	t.Run("success runs exactly one command", func(t *testing.T) {
		rec := newRecorderRunner(io.Discard)
		if err := runDown(confPath, io.Discard, rec); err != nil {
			t.Fatalf("down exit: %v", err)
		}
		want := []string{"ip link set cli0 down"}
		if got := cmdLines(rec.commands()); !equalLines(got, want) {
			t.Errorf("applied commands:\n got %v\nwant %v", got, want)
		}
	})

	t.Run("missing interface logs and exits 0", func(t *testing.T) {
		rec := newRecorderRunner(io.Discard)
		rec.queueErr(0, errors.New("netconf: ip exit=1: Cannot find device \"cli0\""))
		stderr := &bytes.Buffer{}
		if err := runDown(confPath, stderr, rec); err != nil {
			t.Fatalf("down must exit 0 on a missing interface, got %v", err)
		}
		if !strings.Contains(stderr.String(), "down: interface cli0 not present\n") {
			t.Errorf("stderr = %q, want the not-present notice", stderr.String())
		}
		want := []string{"ip link set cli0 down"}
		if got := cmdLines(rec.commands()); !equalLines(got, want) {
			t.Errorf("applied commands:\n got %v\nwant %v", got, want)
		}
	})

	t.Run("runs twice against the never-created device", func(t *testing.T) {
		rec := newRecorderRunner(io.Discard)
		rec.queueErr(0, errors.New("netconf: ip exit=1: Cannot find device \"cli0\""))
		rec.queueErr(1, errors.New("netconf: ip exit=1: Cannot find device \"cli0\""))
		for i := 0; i < 2; i++ {
			if err := runDown(confPath, io.Discard, rec); err != nil {
				t.Fatalf("second down must also exit 0, got %v", err)
			}
		}
		if got := rec.applyCount(); got != 2 {
			t.Errorf("commands applied %d, want 2 (one per down)", got)
		}
	})
}

func TestUpDryRunClient(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, phaseQBase)
	sk := makeTestServerKey(t, dir)
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stdout := &bytes.Buffer{}
	cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
	defer cancel()
	err = upClient(cctx, cc, stdout, &safeBuffer{}, rec, op.open, nil, true)
	if err != nil {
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
		"up[dry-run]: tun=cli0 address=10.77.0.2/32 mtu=1420 prefix=none routes=10.77.0.0/24\n",
		"up[dry-run]: ip addr add 10.77.0.2/32 dev cli0\n",
		"up[dry-run]: ip link set cli0 up mtu 1420\n",
		"up[dry-run]: ip route add 10.77.0.0/24 dev cli0\n",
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

func TestUpDryRunServer(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	addr := reserveAddr(t, phaseQBase)
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
	sc, err := LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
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
	if got := rec.applyCount(); got != 0 {
		t.Errorf("dry-run applied %d commands, want 0", got)
	}
	out := stdout.String()
	for _, want := range []string{
		"up[dry-run]: tun=srv0 address=10.77.0.1/24 mtu=1420\n",
		"up[dry-run]: ip addr add 10.77.0.1/24 dev srv0\n",
		"up[dry-run]: ip link set srv0 up mtu 1420\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run stdout missing %q:\n%s", want, out)
		}
	}

	// No listener bound: the conf's Listen address is still free.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Errorf("Listen address %s was bound by the dry-run: %v", addr, err)
	} else {
		_ = ln.Close()
	}
}

func TestUpLifecycleKeys(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseQBase)
	// A conf RekeyMax at ms scale drives the Phase P monitor unchanged: a raw
	// v2 client that never rekeys is evicted at 2x rekey-max with
	// state=rekey-timeout, exactly as on the flag path.
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath, "RekeyMax = 150ms")
	sc, err := LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- upServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = c.Close() }()

	waitFor(t, 5*time.Second, "the rekey-timeout eviction", func() bool {
		return strings.Contains(stderr.String(), "state=rekey-timeout")
	})
	log := stderr.String()
	if !strings.Contains(log, "rekeys=0") {
		t.Errorf("evicted session must report rekeys=0:\n%s", log)
	}
	cancel()
	if err := awaitDone(t, "up server", done); err != nil {
		t.Fatalf("up server exit: %v", err)
	}
}
