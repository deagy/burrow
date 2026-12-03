package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// up_test.go pins the conf-path flows: the exact applied-command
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
	// The drain-window fix made this real: a live session now rides
	// the full [Daemon].ShutdownTimeout before the force-close, where the
	// pre-fix daemon exited the instant cancel landed. These suites are not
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
// ride that window), so it reads as "shutdown-timeout + margin".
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
	addr := reserveAddr(t, ifaceConfigPortBase)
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
	d, err := runner.OpenTun(name)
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
	addr := reserveAddr(t, ifaceConfigPortBase)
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
	addr := reserveAddr(t, ifaceConfigPortBase)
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
		return strings.Contains(stderr.String(), "daemon serving on "+addr+" [tcp] policy=aesgcm max_clients=64 handshake=v2")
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
		if nr.TunIP.String() != wantIP {
			t.Errorf("%s record ip = %s, want %s", id.id, nr.TunIP, wantIP)
		}
		if nr.Mtu != 1420 {
			t.Errorf("%s record mtu = %d, want 1420", id.id, nr.Mtu)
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

// TestUpServerCapacityRefusesBeforeAssignment pins the capacity gate on the
// conf path: a daemon started from a conf with [Daemon].MaxClients honours that
// cap BEFORE it writes a client's assignment record, so the over-capacity
// client ends on "server closed before assignment" and the `up` client paired
// with it applies nothing at all — no address, no route, no link, no device
// open — while the admitted client keeps her session and the status document
// reports exactly the session that was admitted.
//
// The runner the conf constructor builds used to leave maxClients unset, so the
// pre-record gate was skipped and only the registry refused the client
// afterwards: dropping the maxClients field from that constructor is the
// mutation this test turns red on, and so is moving the reservation back to a
// read of the live session count (which two simultaneous arrivals both pass).
func TestUpServerCapacityRefusesBeforeAssignment(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
	sock := statusSocketPath(t, "capacity.sock")
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath,
		"MaxClients = 1", "StatusSocket = "+sock)
	sc, err := LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	dstderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- upServer(ctx, strings.NewReader(""), sc, io.Discard, dstderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the serving line with the conf cap", func() bool {
		return strings.Contains(dstderr.String(), "policy=aesgcm max_clients=1 handshake=v2")
	})

	// The admitted client still receives her record on the conf path: the gate
	// refuses the surplus, not everyone.
	ca, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = ca.Close() }()
	if _, err := decodeNetinfo(ca); err != nil {
		t.Fatalf("alice's record: %v (the cap gate must not refuse the admitted client)", err)
	}
	waitFor(t, 5*time.Second, "alice active", func() bool {
		return strings.Contains(dstderr.String(), "client=alice") &&
			strings.Contains(dstderr.String(), "state=active")
	})

	// The over-capacity client gets no record at all: the first read of the
	// session ends on the closed connection.
	cb, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("dial bob: %v", err)
	}
	defer func() { _ = cb.Close() }()
	if _, err := decodeNetinfo(cb); err == nil {
		t.Fatal("over-capacity client received an assignment record on the conf path")
	} else if !strings.Contains(err.Error(), "server closed before assignment") {
		t.Fatalf("over-capacity decode err = %v, want %q", err, "netinfo: server closed before assignment")
	}
	waitFor(t, 5*time.Second, "the cap rejection", func() bool {
		return strings.Contains(dstderr.String(), "client=bob") &&
			strings.Contains(dstderr.String(), "state=rejected") &&
			strings.Contains(dstderr.String(), "client cap reached")
	})
	for _, line := range strings.Split(dstderr.String(), "\n") {
		if strings.Contains(line, "client=bob") && strings.Contains(line, "state=active") {
			t.Errorf("the over-capacity client reached active:\n%s", dstderr.String())
		}
	}

	// The truth the operator can query: the document reports the one session
	// that was admitted, not the one that was refused.
	snap := parseStatusDocument(t, dialStatusDocument(t, sock))
	if len(snap.Sessions) != 1 || snap.Sessions[0].Client != "alice" {
		t.Errorf("status sessions after the refusal = %+v, want exactly alice", snap.Sessions)
	}

	// The conf client form of the same client: it dials, reads, and refuses to
	// configure anything. A record-stage refusal is a connect-class failure, so
	// it keeps its reconnect policy and never reaches the apply plan — the
	// device must not even be opened.
	bobConf := filepath.Join(dir, "bob-client.conf")
	if err := os.WriteFile(bobConf, []byte(fmt.Sprintf(
		"[Interface]\nTun = cli0\n[Server]\nEndpoint = %s\nClientID = bob\nIdentityFile = %s\nServerKey = %s\n",
		addr, bob.seedPath, sk.pubPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	cc, err := LoadClientConf(bobConf)
	if err != nil {
		t.Fatalf("load bob client conf: %v", err)
	}
	brec := newRecorderRunner(io.Discard)
	bop := &tunOpener{dev: openTunFake(t, "cli0")}
	bsb := &safeBuffer{}
	bdone, bcancel := runUpClientAsync(ctx, cc, bsb, brec, bop)
	defer bcancel()
	// The refusal is the same gate the raw dial met: the daemon turns the
	// conf client away for the same reason, and the client never prints an
	// assignment line because it never received one.
	waitFor(t, 10*time.Second, "bob's conf client refused by the same gate", func() bool {
		n := 0
		for _, line := range strings.Split(dstderr.String(), "\n") {
			if strings.Contains(line, "client=bob") && strings.Contains(line, "client cap reached") {
				n++
			}
		}
		return n >= 2
	})
	if strings.Contains(bsb.String(), "netinfo client=bob") {
		t.Errorf("refused conf client logged an assignment line:\n%s", bsb.String())
	}
	if n := brec.applyCount(); n != 0 {
		t.Errorf("refused conf client applied %d commands, want 0 (an assignment it does not get to use)", n)
	}
	if n := bop.opens.Load(); n != 0 {
		t.Errorf("refused conf client opened the device %d times, want 0", n)
	}
	// Honest exit: the refused client ends non-zero naming the missing
	// assignment, rather than reporting a session it never had. Await the
	// client's OWN exit before cancelling: the refusal's exit class is
	// decided by whichever arrives first at the netinfo read — the daemon's
	// authenticated EOF or a local cancel — so cancelling first let the
	// client report "transport closed" instead of the assignment cause
	// under full-package load (gate pass 6).
	if err := awaitDone(t, "refused up client", bdone); err == nil {
		t.Fatal("refused up client exited cleanly, want the missing-assignment failure")
	} else if !strings.Contains(err.Error(), "server closed before assignment") {
		t.Errorf("refused up client exit = %v, want the missing-assignment cause", err)
	}

	// The refusal never cost the admitted client her session or the daemon its
	// cap accounting: after alice leaves, the slot is free again.
	_ = ca.Close()
	_ = cb.Close()
	waitFor(t, 5*time.Second, "the document to drop both rows", func() bool {
		return len(parseStatusDocument(t, dialStatusDocument(t, sock)).Sessions) == 0
	})
	c2, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("dial bob after alice left: %v", err)
	}
	defer func() { _ = c2.Close() }()
	if nr, err := decodeNetinfo(c2); err != nil {
		t.Fatalf("bob's record once a slot freed: %v (a leaked reservation keeps the cap full)", err)
	} else if nr.TunIP.String() != "10.77.0.3" {
		t.Errorf("bob record ip = %s, want 10.77.0.3", nr.TunIP)
	}

	cancel()
	if err := awaitDone(t, "up server", done); err != nil {
		t.Fatalf("up server exit: %v", err)
	}
}

// TestUpServerRefusesUndeliverableAssignment pins the conf path's pre-device
// gate: a ring whose entry cannot be delivered through the daemon's own device
// stops the daemon before it binds, applies no command, and never opens the
// device. The two shapes are the two halves of the gate — an address the device
// itself answers to, which only the conf path can see, and an address no host
// can be routed to, which the key-ring load refuses first.
func TestUpServerRefusesUndeliverableAssignment(t *testing.T) {
	cases := []struct {
		name    string
		tunIP   string
		wantErr string
	}{
		{
			name:    "entry is the daemon's own device address",
			tunIP:   "10.77.0.1",
			wantErr: "own device address",
		},
		{
			name:    "entry is a loopback address",
			tunIP:   "127.0.0.1",
			wantErr: `tun_ip "127.0.0.1" is a loopback address`,
		},
		{
			name:    "entry is the broadcast address",
			tunIP:   "255.255.255.255",
			wantErr: `is the broadcast address`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeTunClients(t, clients, []testIdentity{alice}, []string{tc.tunIP})

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := reserveAddr(t, ifaceConfigPortBase)
			sk := makeTestServerKey(t, dir)
			confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
			sc, err := LoadServerConf(confPath)
			if err != nil {
				t.Fatalf("load server conf: %v", err)
			}
			rec := newRecorderRunner(io.Discard)
			op := &tunOpener{dev: newFakeTun("srv0")}
			// The gate is pre-device: upServer returns the cause before it opens
			// anything. It runs on a goroutine so a daemon that skipped the gate
			// reports a bounded refusal instead of sitting in its accept loop
			// until the package timeout (and the fake device keeps such a run
			// in-process instead of touching a real TUN).
			installFakeTuns(t, newFakeTun("srv0"))
			srvDone := make(chan error, 1)
			go func() {
				srvDone <- upServer(ctx, strings.NewReader(""), sc, io.Discard, &safeBuffer{}, rec, op.open, false)
			}()
			var srvErr error
			select {
			case srvErr = <-srvDone:
			case <-time.After(5 * time.Second):
				cancel()
				select {
				case srvErr = <-srvDone:
				case <-time.After(5 * time.Second):
					t.Fatal("upServer kept serving with an undeliverable assignment: the pre-device gate never ran")
				}
			}
			if srvErr == nil {
				t.Fatal("upServer started with an undeliverable assignment, want a refusal")
			}
			if !strings.Contains(srvErr.Error(), tc.wantErr) {
				t.Errorf("upServer err = %v, want it to name %q", srvErr, tc.wantErr)
			}
			if n := rec.applyCount(); n != 0 {
				t.Errorf("refused daemon applied %d commands, want 0", n)
			}
			if n := op.opens.Load(); n != 0 {
				t.Errorf("refused daemon opened the device %d times, want 0", n)
			}
		})
	}
}

// startRecordServer authenticates v2 packet clients against the ring at
// clientsPath, writes one crafted assignment record, and holds the session
// open. It is the shape no current server produces on its own: the record the
// client must judge for itself, including an assignment whose MTU cannot carry
// the IPv6 address it also carries.
func startRecordServer(t *testing.T, ctx context.Context, addr, clientsPath string, sk testServerKey, send netinfoRecord) {
	t.Helper()
	keyRing, err := auth.LoadKeyRing(clientsPath)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = nc.Close() }()
				sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{
					KeyRing: keyRing, Timeout: 5 * time.Second, Plane: "packet", ServerPrivateKeySeed: sk.seed,
				})
				if err != nil {
					return
				}
				c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
				auth.Zeroize(sess)
				if err != nil {
					return
				}
				if err := c.Handshake(); err != nil {
					return
				}
				c.SetSeed(nil)
				if err := runner.WriteNetinfoRecord(c, send.TunIP, send.Tun6, send.Prefix, send.Prefix6, send.Mtu); err != nil {
					return
				}
				<-ctx.Done()
				_ = c.Close()
			}()
		}
	}()
}

// TestUpClientRefusesAssignmentBelowIPv6Minimum pins the client half of the
// MTU gate: a record that assigns an IPv6 address on a device MTU under the
// IPv6 minimum is refused before a single command runs, because the kernel
// removes the v6 address rather than keep it on such a link — the client would
// otherwise report an address it does not have. The same record at the minimum
// applies normally.
func TestUpClientRefusesAssignmentBelowIPv6Minimum(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)

	cases := []struct {
		name    string
		mtu     int
		wantErr string // "" = accepted, assert on the applied MTU instead
	}{
		{name: "v6 assignment under the ipv6 minimum", mtu: 1279, wantErr: "1280"},
		{name: "v6 assignment below the link minimum", mtu: 40, wantErr: "minimum IPv4 link MTU"},
		{name: "v6 assignment at the ipv6 minimum", mtu: 1280},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			installFakeTuns(t, newFakeTun("cli0"))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := reserveAddr(t, ifaceConfigPortBase)
			startRecordServer(t, ctx, addr, clients, sk, netinfoRecord{
				Version: runner.NetinfoVersion,
				TunIP:   netip.MustParseAddr("10.77.0.2"),
				Prefix:  24,
				Mtu:     tc.mtu,
				Tun6:    netip.MustParseAddr("fd00:b0::2"),
				Prefix6: 64,
			})

			confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath)
			cc, err := LoadClientConf(confPath)
			if err != nil {
				t.Fatalf("load client conf: %v", err)
			}
			rec := newRecorderRunner(io.Discard)
			op := &tunOpener{dev: openTunFake(t, "cli0")}
			done, ccancel := runUpClientAsync(ctx, cc, &safeBuffer{}, rec, op)
			defer ccancel()
			if tc.wantErr == "" {
				waitFor(t, 5*time.Second, "the client's setup commands", func() bool {
					return rec.applyCount() >= 3
				})
				ccancel()
			}

			err = awaitDone(t, "up client", done)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("up client exit = %v, want the assignment applied at MTU %d", err, tc.mtu)
				}
				got := cmdLines(rec.commands())
				if !containsLine(got, "ip link set cli0 up mtu "+strconv.Itoa(tc.mtu)) {
					t.Errorf("applied commands %v, want the device brought up at mtu %d", got, tc.mtu)
				}
				var sawV6 bool
				for _, l := range got {
					if strings.Contains(l, "fd00:b0::2") {
						sawV6 = true
					}
				}
				if !sawV6 {
					t.Errorf("applied commands %v, want the assigned IPv6 address configured", got)
				}
				return
			}
			if err == nil {
				t.Fatalf("up client accepted an assignment at MTU %d, want the refusal naming %q", tc.mtu, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("up client err = %v, want it to name %q", err, tc.wantErr)
			}
			// Pre-command refusal: nothing was configured, so there is
			// nothing to undo.
			if n := rec.applyCount(); n != 0 {
				t.Errorf("refused client applied %d commands, want 0", n)
			}
			if n := op.opens.Load(); n != 0 {
				t.Errorf("refused client opened the device %d times, want 0", n)
			}
		})
	}
}

// containsLine lives in up_route_test.go (the shared recorder assertion helper).

func TestUpServerSendsPrefix(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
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
	if nr.Prefix != 24 {
		t.Errorf("record prefix = %d, want 24 (the conf Address prefix)", nr.Prefix)
	}
	if nr.TunIP.String() != "10.77.0.2" {
		t.Errorf("record ip = %s, want 10.77.0.2", nr.TunIP)
	}
	if nr.Mtu != 1420 {
		t.Errorf("record mtu = %d, want 1420", nr.Mtu)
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
		addr := reserveAddr(t, ifaceConfigPortBase)
		sk := makeTestServerKey(t, t.TempDir())
		daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

		// The halves' selection probes answer "dev cli0" (the tunnel won);
		// the endpoint's egress probe answers the physical path, so the pin
		// and the selection confirmation are pinned independently. The probe
		// log lets the test wait out the whole selection confirmation before
		// cancelling: cancelling mid-probe would SIGKILL it and turn a clean
		// session end into an egress-lookup failure.
		ipShim(`echo "$*" >> "` + dir + `/probe.log"
case "$*" in
  *"route get 1.1.1.1"*|*"route get 200.0.0.1"*) echo "1.1.1.1 dev cli0 scope link" ;;
  *) echo "127.0.0.1 dev eth-test scope link src 127.0.0.1" ;;
esac`)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0,10.99.0.0/24")
		cc, err := LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := newRecorderRunner(io.Discard)
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		stderr := &safeBuffer{}
		done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)
		// Wait for the whole apply plan (route-get probe + six device
		// commands) and for the last selection probe to have returned, so
		// both the egress probe and the selection confirmation are complete
		// before the cancel.
		waitFor(t, 5*time.Second, "the full apply plan", func() bool {
			if rec.applyCount() < 7 {
				return false
			}
			log, err := os.ReadFile(filepath.Join(dir, "probe.log"))
			return err == nil && strings.Contains(string(log), "route get 200.0.0.1")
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
			"ip route replace 127.0.0.1/32 dev eth-test",
			"ip route add 0.0.0.0/1 dev cli0",
			"ip route add 128.0.0.0/1 dev cli0",
			// Teardown, LIFO. The default landed as the two /1 halves, never
			// a literal default (which would EEXIST against the machine's
			// own default or lose a metric war), and the endpoint /32 sits
			// ahead of both halves.
			"ip route del 128.0.0.0/1 dev cli0",
			"ip route del 0.0.0.0/1 dev cli0",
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
		addr := reserveAddr(t, ifaceConfigPortBase)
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
	addr := reserveAddr(t, ifaceConfigPortBase)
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

	t.Run("success runs the link down and the conf's route deletions", func(t *testing.T) {
		rec := newRecorderRunner(io.Discard)
		if err := runDown(confPath, io.Discard, rec); err != nil {
			t.Fatalf("down exit: %v", err)
		}
		// The client conf names an endpoint; the per-session pin and the
		// metric-9100 exception are derivable from it, so down deletes both.
		want := []string{
			"ip link set cli0 down",
			"ip route del 127.0.0.1/32",
			"ip route del 127.0.0.1/32 metric 9100",
		}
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
		want := []string{
			"ip link set cli0 down",
			"ip route del 127.0.0.1/32",
			"ip route del 127.0.0.1/32 metric 9100",
		}
		if got := cmdLines(rec.commands()); !equalLines(got, want) {
			t.Errorf("applied commands:\n got %v\nwant %v", got, want)
		}
	})

	t.Run("runs twice against the never-created device", func(t *testing.T) {
		rec := newRecorderRunner(io.Discard)
		rec.queueErr(0, errors.New("netconf: ip exit=1: Cannot find device \"cli0\""))
		rec.queueErr(3, errors.New("netconf: ip exit=1: Cannot find device \"cli0\""))
		for i := 0; i < 2; i++ {
			if err := runDown(confPath, io.Discard, rec); err != nil {
				t.Fatalf("second down must also exit 0, got %v", err)
			}
		}
		// Three applies per down: link down + the two endpoint-pin deletions.
		if got := rec.applyCount(); got != 6 {
			t.Errorf("commands applied %d, want 6 (three per down)", got)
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
	addr := reserveAddr(t, ifaceConfigPortBase)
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

	addr := reserveAddr(t, ifaceConfigPortBase)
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
	addr := reserveAddr(t, ifaceConfigPortBase)
	// A conf RekeyMax at ms scale drives the rekey monitor unchanged: a raw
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

// Session teardown hook semantics for the `up` client.
//
//   - The --down-cmd hook runs after packet I/O stopped but BEFORE the TUN
//     device is destroyed, so the hook sees a live interface (event order
//     recorded on the fake device around the pinned hook=down line).
//   - A setup that failed partway (the first applied command errored) never
//     reached the up phase, and its teardown must not run --down-cmd.

// recordingTun records, onto the session's stderr in session order, the two device
// events the hook ordering is about: packet I/O stopping (the adapter's
// Close lands here for a device that implements StopIO) and the destroy.
type recordingTun struct {
	*fakeTun
	mu sync.Mutex
	w  io.Writer
}

func (x *recordingTun) mark(ev string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	_, _ = fmt.Fprintf(x.w, "x3ev: %s\n", ev)
}

// StopIO is the wake-the-pumps half. The fake's Close is what unblocks its
// Read/Write, so the wake and the "I/O stopped" marker are the same event.
func (x *recordingTun) StopIO() error {
	x.mark("stopio")
	return x.fakeTun.Close()
}

// Close is the destroy half: after it the interface is gone.
func (x *recordingTun) Close() error {
	x.mark("close")
	return x.fakeTun.Close()
}

// TestUpClientDownHookSeesLiveInterface drives the conf-path `up` client
// to each session end (authenticated peer EOF, and a cancel) and asserts the
// teardown order: packet I/O stops first, --down-cmd runs against the still
// existing interface, and the device close destroys it last.
func TestUpClientDownHookSeesLiveInterface(t *testing.T) {
	for _, mode := range []string{"eof", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
			sk := makeTestServerKey(t, dir)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := reserveAddr(t, stateIdentityPortBase)
			endCmd := make(chan string, 1)
			exitClassServer(t, ctx, addr, clients, sk, endCmd)

			confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
				"AllowedIPs = 10.77.0.0/24", "DownCmd = /bin/true")
			cc, err := LoadClientConf(confPath)
			if err != nil {
				t.Fatal(err)
			}
			cc.Life = &lifecycleFlags{Keepalive: 60 * time.Millisecond, KeepaliveSet: true, DeadTimeout: 200 * time.Millisecond, DeadSet: true}

			stderr := &safeBuffer{}
			xdev := &recordingTun{fakeTun: newFakeTun("cli0"), w: stderr}
			rec := newRecorderRunner(io.Discard)
			op := &tunOpener{dev: xdev}
			done, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
			defer clientCancel()
			waitFor(t, 5*time.Second, "netinfo (session established)", func() bool {
				return strings.Contains(stderr.String(), "netinfo client=alice")
			})
			if mode == "eof" {
				endCmd <- "eof"
			} else {
				clientCancel()
			}
			if err := awaitDone(t, "up client", done); err != nil {
				t.Fatalf("up client exit: %v", err)
			}

			log := stderr.String()
			stopAt := strings.Index(log, "x3ev: stopio")
			hookAt := strings.Index(log, "hook=down")
			closeAt := strings.Index(log, "x3ev: close")
			switch {
			case stopAt < 0:
				t.Errorf("packet I/O never stopped through the stop-IO path (device Close ran instead):\n%s", log)
			case hookAt < 0:
				t.Errorf("--down-cmd did not run at session end:\n%s", log)
			case closeAt < 0:
				t.Errorf("device was never destroyed:\n%s", log)
			case stopAt >= hookAt || hookAt >= closeAt:
				t.Errorf("teardown order is stop=%d hook=%d close=%d, want stop < hook < close:\n%s", stopAt, hookAt, closeAt, log)
			}
		})
	}
}

// TestUpClientNoDownHookAfterEarlyApplyFailure pins the counterpart rule:
// when the first plan command fails after the session was established, the
// up/setup phase never completed, and running --down-cmd would tear down
// state the operator's script never brought up. The conf configures ONLY
// --down-cmd: with an up hook configured the historic tree already skipped,
// so the no-up-hook shape is the one that regressed.
func TestUpClientNoDownHookAfterEarlyApplyFailure(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, stateIdentityPortBase)
	endCmd := make(chan string, 1)
	exitClassServer(t, ctx, addr, clients, sk, endCmd)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 10.77.0.0/24", "DownCmd = /bin/true")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}

	rec := newRecorderRunner(io.Discard)
	rec.queueErr(0, errors.New("boom"))
	stderr := &safeBuffer{}
	op := &tunOpener{dev: newFakeTun("cli0")}
	done, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
	defer clientCancel()

	if err := awaitDone(t, "up client", done); err == nil {
		t.Fatalf("up client exited clean despite the queued apply failure")
	}
	log := stderr.String()
	// The session must have been established and the plan attempted, or the
	// absence of the hook below would prove nothing.
	if !strings.Contains(log, "netinfo client=alice") {
		t.Fatalf("no session was established; test proves nothing:\n%s", log)
	}
	if rec.applyCount() < 1 {
		t.Fatalf("the plan never reached apply; test proves nothing (applies=%d):\n%s", rec.applyCount(), log)
	}
	if strings.Contains(log, "hook=down") {
		t.Errorf("--down-cmd ran for a setup that never completed:\n%s", log)
	}
}

// TestDownDistinguishesIpFailure is the down-error bullet: a teardown command
// that fails for a reason OTHER than a missing device must say so instead of
// mislabelling every failure as "not present". The exit stays 0 either way,
// per the down contract.
func TestDownDistinguishesIpFailure(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeUpClientConf(t, dir, "127.0.0.1:20850", alice.seedPath, sk.pubPath)

	rec := newRecorderRunner(io.Discard)
	rec.queueErr(0, errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted"))
	stderr := &bytes.Buffer{}
	if err := runDown(confPath, stderr, rec); err != nil {
		t.Fatalf("down must still exit 0 when ip fails, got %v", err)
	}
	got := stderr.String()
	if !strings.Contains(got, "down: ip link set cli0 down failed: netconf: ip exit=2: RTNETLINK answers: Operation not permitted\n") {
		t.Errorf("stderr = %q, want the named ip failure", got)
	}
	if strings.Contains(got, "not present") {
		t.Errorf("stderr = %q, must not claim the interface is absent", got)
	}
}

// TestUpServerUndoIncompleteExitsNonZero is the undo-failure bullet: when an undo
// command fails during teardown, `up` prints the counted line and exits
// non-zero instead of reporting a clean run with a half-undone interface.
func TestUpServerUndoIncompleteExitsNonZero(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
	sc, err := LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
	// Step order: apply addr add (0), apply link up (1), undo addr del (2),
	// teardown link down (3). Failing the undo walk's only command must be
	// reported and flip the exit status.
	rec.queueErr(2, errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted"))
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- upServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving on "+addr)
	})
	cancel()
	exit := awaitDone(t, "up server", done)

	want := "up: undo incomplete: 1 of 1 commands failed"
	if exit == nil || !strings.Contains(exit.Error(), want) {
		t.Errorf("upServer exit = %v, want it to carry %q", exit, want)
	}
	if !strings.Contains(stderr.String(), want+"\n") {
		t.Errorf("stderr must carry the counted undo line %q:\n%s", want, stderr.String())
	}
}

// errGoneDevice and errEPerm are the two undo failure classes as the production
// execRunner words them: the kernel saying the interface is gone (which the
// teardown wanted anyway) and a real failure the operator must act on.
var (
	errGoneDevice = errors.New(`netconf: ip exit=2: Cannot find device "cli0"`)
	errEPerm      = errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted")
)

// TestUndoFailureBenignClassifiesGoneDevice is the benign-failure classifier: the
// gone-device class is benign, everything else counts. "No such process" (a
// route that is simply not there) and the missing-ip-binary error are pinned as
// counted on purpose — the exemption is about the device being gone, not about
// any undo command that happens not to work.
func TestUndoFailureBenignClassifiesGoneDevice(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		benign bool
	}{
		{"route del on a deleted link", errGoneDevice, true},
		{"v6 addr del on a deleted link", errors.New(`netconf: ip exit=2: Cannot find device "burrow0"`), true},
		{"addr label already gone", errors.New("netconf: ip exit=2: inet6 label ::2/128 does not exist"), true},
		{"link already gone (netlink)", errors.New("netconf: ip exit=2: No such device"), true},
		{"operation not permitted", errEPerm, false},
		{"route not present", errors.New("netconf: ip exit=2: RTNETLINK answers: No such process"), false},
		{"bad argument", errors.New("netconf: ip exit=2: RTNETLINK answers: Invalid argument"), false},
		{"ip missing from PATH", errors.New(`netconf: "ip" not found on PATH`), false},
		{"empty command", errors.New("netconf: empty command"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := undoFailureBenign(tc.err); got != tc.benign {
				t.Errorf("undoFailureBenign(%v) = %v, want %v", tc.err, got, tc.benign)
			}
		})
	}
}

// TestUndoTeardownGoneDeviceIsComplete pins undoTeardown on both halves of the
// benign/gone-device rule: a walk whose only failures are gone-device neither prints nor sets an
// exit cause, while one real failure keeps the counted line and the cause, with
// the benign ones named alongside it.
func TestUndoTeardownGoneDeviceIsComplete(t *testing.T) {
	t.Run("benign only exits clean", func(t *testing.T) {
		var buf bytes.Buffer
		rec := newRecorderRunner(&buf)
		stack := newUndoStack(rec)
		stack.Push([]string{"ip", "route", "del", "10.0.0.0/24", "dev", "cli0"})
		stack.Push([]string{"ip", "addr", "del", "10.0.0.1/32", "dev", "cli0"})
		rec.queueErr(0, errGoneDevice)
		rec.queueErr(1, errGoneDevice)

		stderr := &bytes.Buffer{}
		var retErr error
		undoTeardown(stderr, stack, &retErr)
		if retErr != nil {
			t.Errorf("exit cause = %v, want nil: the link died with its routes", retErr)
		}
		if strings.Contains(stderr.String(), "undo incomplete") {
			t.Errorf("stderr = %q, want no undo-incomplete line", stderr.String())
		}
	})

	t.Run("one real failure counts", func(t *testing.T) {
		var buf bytes.Buffer
		rec := newRecorderRunner(&buf)
		stack := newUndoStack(rec)
		stack.Push([]string{"ip", "route", "del", "10.0.0.0/24", "dev", "cli0"})
		stack.Push([]string{"ip", "addr", "del", "10.0.0.1/32", "dev", "cli0"})
		rec.queueErr(0, errGoneDevice)
		rec.queueErr(1, errEPerm)

		stderr := &bytes.Buffer{}
		var retErr error
		undoTeardown(stderr, stack, &retErr)
		want := "up: undo incomplete: 1 of 2 commands failed (1 already gone)"
		if retErr == nil || retErr.Error() != want {
			t.Errorf("exit cause = %v, want %q", retErr, want)
		}
		if !strings.Contains(stderr.String(), want+"\n") {
			t.Errorf("stderr = %q, want the counted line %q", stderr.String(), want)
		}
	})
}

// TestUpClientTeardownAfterDeviceGone is the rooted regression as a root-free
// fake-runner test: the server closed the tunnel, ForwardClient closed the
// device (which deletes the link with its addresses and routes), and every undo
// command that then ran named a device that was already gone. That teardown is
// complete — `up` must exit 0 and print no undo-incomplete line — while the same
// flow with one real undo failure still counts it and exits non-zero.
func TestUpClientTeardownAfterDeviceGone(t *testing.T) {
	// apply order for a v4 client conf with one AllowedIPs entry:
	// 0 addr add, 1 link up, 2 route add, 3 route del, 4 addr del, 5 link down.
	const (
		undoRouteDel = 3
		undoAddrDel  = 4
		linkDown     = 5
	)

	run := func(t *testing.T, undoErrs map[int]error) (string, []string, error) {
		t.Helper()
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

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
		cc, err := LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		cmdLog := &bytes.Buffer{}
		rec := newRecorderRunner(cmdLog)
		for step, err := range undoErrs {
			rec.queueErr(step, err)
		}
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		stderr := &safeBuffer{}
		done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)
		waitFor(t, 5*time.Second, "the netinfo log line", func() bool {
			return strings.Contains(stderr.String(), "netinfo client=alice")
		})
		cancel()
		exit := awaitDone(t, "up client", done)
		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
		return stderr.String(), cmdLines(rec.commands()), exit
	}

	t.Run("gone-device undos exit 0", func(t *testing.T) {
		stderr, cmds, exit := run(t, map[int]error{
			undoRouteDel: errGoneDevice,
			undoAddrDel:  errGoneDevice,
			linkDown:     errGoneDevice,
		})
		if exit != nil {
			t.Errorf("up client exit = %v, want 0: the routes died with the link\nstderr:\n%s", exit, stderr)
		}
		if strings.Contains(stderr, "undo incomplete") {
			t.Errorf("stderr must not blame a clean teardown:\n%s", stderr)
		}
		// The undo walk really ran (and really failed) — the fix is in the
		// accounting, not in skipping the commands.
		applied := strings.Join(cmds, "\n")
		for _, want := range []string{"ip route del 10.77.0.0/24 dev cli0", "ip addr del 10.77.0.2/32 dev cli0"} {
			if !strings.Contains(applied, want) {
				t.Errorf("undo command %q never ran:\n%v", want, cmds)
			}
		}
	})

	t.Run("a real undo failure still counts", func(t *testing.T) {
		stderr, _, exit := run(t, map[int]error{
			undoRouteDel: errGoneDevice,
			undoAddrDel:  errEPerm,
		})
		want := "up: undo incomplete: 1 of 2 commands failed (1 already gone)"
		if exit == nil || !strings.Contains(exit.Error(), want) {
			t.Errorf("up client exit = %v, want it to carry %q", exit, want)
		}
		if !strings.Contains(stderr, want+"\n") {
			t.Errorf("stderr must carry the counted undo line %q:\n%s", want, stderr)
		}
	})
}
