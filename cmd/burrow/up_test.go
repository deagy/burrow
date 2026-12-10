package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/testutil"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tun"
	"github.com/deagy/burrow/pkg/tunnel"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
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
	dev   runner.TunDevice
}

func (o *tunOpener) open(name string) (runner.TunDevice, error) {
	o.opens.Add(1)
	if o.dev == nil || o.dev.Name() != name {
		return nil, fmt.Errorf("no fake device %q", name)
	}
	return o.dev, nil
}

// upConfSpec describes one `burrow up` test conf so the six writers in this file
// share a single renderer. The [Interface] block emits Tun, then ifaceExtra
// (fixed leading lines such as a server's Address or a reconnect client's
// AllowedIPs), then the caller-supplied ifaceLines, then ifaceTail (fixed
// trailing [Interface] lines such as a root server's MTU). When tunnelReconnect
// is non-zero a [Tunnel] Reconnect block precedes the role section. roleClient
// writes [Server] Endpoint/ClientID/IdentityFile/ServerKey from
// identityFile+serverKey; roleServer writes [Daemon]
// Listen/ClientKeyFile/ServerKeyFile, then a shutdownTimeout line when
// non-empty, then daemonLines. Each writer keeps its own fileName so the bytes
// on disk are identical to the hand-rolled writers these replace (the conf
// bytes feed pinned netconf-log assertions, so they must not drift).
type upConfSpec struct {
	fileName        string
	tun             string
	ifaceExtra      []string
	ifaceLines      []string
	ifaceTail       []string
	tunnelReconnect int
	role            string
	addr            string
	identityFile    string // client: pinned identity seed
	serverKey       string // client: pinned server public key file
	clientsFile     string // server: ClientKeyFile
	serverKeyFile   string // server: ServerKeyFile (raw seed)
	shutdownTimeout string // server: emit "ShutdownTimeout = X" when non-empty
	daemonLines     []string
}

const (
	roleClient = "client"
	roleServer = "server"
)

// renderUpConf builds the conf bytes for spec.
func renderUpConf(s upConfSpec) string {
	var b strings.Builder
	b.WriteString("[Interface]\nTun = " + s.tun + "\n")
	for _, l := range s.ifaceExtra {
		b.WriteString(l + "\n")
	}
	for _, l := range s.ifaceLines {
		b.WriteString(l + "\n")
	}
	for _, l := range s.ifaceTail {
		b.WriteString(l + "\n")
	}
	if s.tunnelReconnect != 0 {
		fmt.Fprintf(&b, "[Tunnel]\nReconnect = %d\n", s.tunnelReconnect)
	}
	switch s.role {
	case roleClient:
		b.WriteString("[Server]\n")
		fmt.Fprintf(&b, "Endpoint = %s\n", s.addr)
		b.WriteString("ClientID = alice\n")
		fmt.Fprintf(&b, "IdentityFile = %s\n", s.identityFile)
		fmt.Fprintf(&b, "ServerKey = %s\n", s.serverKey)
	case roleServer:
		b.WriteString("[Daemon]\n")
		fmt.Fprintf(&b, "Listen = %s\n", s.addr)
		fmt.Fprintf(&b, "ClientKeyFile = %s\n", s.clientsFile)
		fmt.Fprintf(&b, "ServerKeyFile = %s\n", s.serverKeyFile)
		if s.shutdownTimeout != "" {
			fmt.Fprintf(&b, "ShutdownTimeout = %s\n", s.shutdownTimeout)
		}
		for _, l := range s.daemonLines {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// writeUpConfFile writes spec's bytes to dir/fileName and returns the path.
func writeUpConfFile(t *testing.T, dir string, s upConfSpec) string {
	t.Helper()
	p := filepath.Join(dir, s.fileName)
	if err := os.WriteFile(p, []byte(renderUpConf(s)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeUpClientConf writes a client conf (with a pinned [Server].ServerKey)
// and returns its path. serverKeyPath is the raw public key file the client
// pins; it must match the daemon the test pairs this conf with.
func writeUpClientConf(t *testing.T, dir, addr, identityFile, serverKeyPath string, ifaceLines ...string) string {
	t.Helper()
	return writeUpConfFile(t, dir, upConfSpec{
		fileName:     fmt.Sprintf("client-%d.conf", atomic.AddInt32(&upConfSeq, 1)),
		tun:          "cli0",
		ifaceLines:   ifaceLines,
		role:         roleClient,
		addr:         addr,
		identityFile: identityFile,
		serverKey:    serverKeyPath,
	})
}

var upConfSeq int32

// writeUpServerConf writes a server conf (with a required [Daemon].ServerKeyFile)
// and returns its path. serverKeyFilePath is the raw seed file the daemon signs
// proofs with; it must match the ServerKey the paired client pins.
func writeUpServerConf(t *testing.T, dir, addr, clientsPath, serverKeyFilePath string, daemonLines ...string) string {
	t.Helper()
	s := upConfSpec{
		fileName:      fmt.Sprintf("server-%d.conf", atomic.AddInt32(&upConfSeq, 1)),
		tun:           "srv0",
		ifaceExtra:    []string{"Address = 10.77.0.1/24"},
		role:          roleServer,
		addr:          addr,
		clientsFile:   clientsPath,
		serverKeyFile: serverKeyFilePath,
		daemonLines:   daemonLines,
	}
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
		s.shutdownTimeout = "1s"
	}
	return writeUpConfFile(t, dir, s)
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

// runUpClientAsync starts iface.UpClient on its own context and returns the done
// channel plus its cancel.
func runUpClientAsync(ctx context.Context, cc *conf.Client, stderr io.Writer, run iface.NetconfRunner, op *tunOpener) (<-chan error, context.CancelFunc) {
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- iface.UpClient(cctx, cc, io.Discard, stderr, run, op.open, nil, false)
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
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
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
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// openTunFake returns the fake device installed under name by installFakeTuns.
func openTunFake(t *testing.T, name string) runner.TunDevice {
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
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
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
	if got := rec.ApplyCount(); got != 0 {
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
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving on "+addr+" [tcp] policy=aesgcm max_clients=64 handshake=v4")
	})

	// Two packet-plane clients complete the v4 handshake and consume the
	// network-info record, proving the conf-path serve loop matches the flag
	// path end to end.
	for i, id := range []testIdentity{alice, bob} {
		c, err := dialModeConn(t, ctx, addr, id, "packet")
		if err != nil {
			t.Fatalf("dial %s: %v", id.id, err)
		}
		defer func() { _ = c.Close() }()
		nr, err := runner.DecodeNetinfo(c)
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
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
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
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	dstderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, dstderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the serving line with the conf cap", func() bool {
		return strings.Contains(dstderr.String(), "policy=aesgcm max_clients=1 handshake=v4")
	})

	// The admitted client still receives her record on the conf path: the gate
	// refuses the surplus, not everyone.
	ca, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = ca.Close() }()
	if _, err := runner.DecodeNetinfo(ca); err != nil {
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
	if _, err := runner.DecodeNetinfo(cb); err == nil {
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
	cc, err := conf.LoadClientConf(bobConf)
	if err != nil {
		t.Fatalf("load bob client conf: %v", err)
	}
	brec := iface.NewRecorderRunner(io.Discard)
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
	if n := brec.ApplyCount(); n != 0 {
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
	if nr, err := runner.DecodeNetinfo(c2); err != nil {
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
			sc, err := conf.LoadServerConf(confPath)
			if err != nil {
				t.Fatalf("load server conf: %v", err)
			}
			rec := iface.NewRecorderRunner(io.Discard)
			op := &tunOpener{dev: newFakeTun("srv0")}
			// The gate is pre-device: iface.UpServer returns the cause before it opens
			// anything. It runs on a goroutine so a daemon that skipped the gate
			// reports a bounded refusal instead of sitting in its accept loop
			// until the package timeout (and the fake device keeps such a run
			// in-process instead of touching a real TUN).
			installFakeTuns(t, newFakeTun("srv0"))
			srvDone := make(chan error, 1)
			go func() {
				srvDone <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, &safeBuffer{}, rec, op.open, false)
			}()
			var srvErr error
			select {
			case srvErr = <-srvDone:
			case <-time.After(5 * time.Second):
				cancel()
				select {
				case srvErr = <-srvDone:
				case <-time.After(5 * time.Second):
					t.Fatal("iface.UpServer kept serving with an undeliverable assignment: the pre-device gate never ran")
				}
			}
			if srvErr == nil {
				t.Fatal("iface.UpServer started with an undeliverable assignment, want a refusal")
			}
			if !strings.Contains(srvErr.Error(), tc.wantErr) {
				t.Errorf("iface.UpServer err = %v, want it to name %q", srvErr, tc.wantErr)
			}
			if n := rec.ApplyCount(); n != 0 {
				t.Errorf("refused daemon applied %d commands, want 0", n)
			}
			if n := op.opens.Load(); n != 0 {
				t.Errorf("refused daemon opened the device %d times, want 0", n)
			}
		})
	}
}

// startRecordServer authenticates packet clients against the ring at
// clientsPath, writes one crafted assignment record, and holds the session
// open. It is the shape no current server produces on its own: the record the
// client must judge for itself, including an assignment whose MTU cannot carry
// the IPv6 address it also carries.
func startRecordServer(t *testing.T, ctx context.Context, addr, clientsPath string, sk testServerKey, send runner.NetinfoRecord) {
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
					KeyRing: keyRing, KeyRingV2: keyRing.KeyRingV2(), Timeout: 5 * time.Second, Plane: "packet", ServerPrivateKeySeed: sk.seed,
				})
				if err != nil {
					return
				}
				c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
				auth.Zeroize(sess)
				if err != nil {
					return
				}
				c.SetHandshakeV4(true)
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
			startRecordServer(t, ctx, addr, clients, sk, runner.NetinfoRecord{
				Version: runner.NetinfoVersion,
				TunIP:   netip.MustParseAddr("10.77.0.2"),
				Prefix:  24,
				Mtu:     tc.mtu,
				Tun6:    netip.MustParseAddr("fd00:b0::2"),
				Prefix6: 64,
			})

			confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath)
			cc, err := conf.LoadClientConf(confPath)
			if err != nil {
				t.Fatalf("load client conf: %v", err)
			}
			rec := iface.NewRecorderRunner(io.Discard)
			op := &tunOpener{dev: openTunFake(t, "cli0")}
			done, ccancel := runUpClientAsync(ctx, cc, &safeBuffer{}, rec, op)
			defer ccancel()
			if tc.wantErr == "" {
				waitFor(t, 5*time.Second, "the client's setup commands", func() bool {
					return rec.ApplyCount() >= 3
				})
				ccancel()
			}

			err = awaitDone(t, "up client", done)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("up client exit = %v, want the assignment applied at MTU %d", err, tc.mtu)
				}
				got := cmdLines(rec.Commands())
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
			if n := rec.ApplyCount(); n != 0 {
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
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	done := make(chan error, 1)
	go func() {
		done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, &safeBuffer{}, rec, op.open, false)
	}()

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = c.Close() }()
	nr, err := runner.DecodeNetinfo(c)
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
		cc, err := conf.LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := iface.NewRecorderRunner(io.Discard)
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		stderr := &safeBuffer{}
		done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)
		// Wait for the whole apply plan (route-get probe + six device
		// commands) and for the last selection probe to have returned, so
		// both the egress probe and the selection confirmation are complete
		// before the cancel.
		waitFor(t, 5*time.Second, "the full apply plan", func() bool {
			if rec.ApplyCount() < 7 {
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
		if got := cmdLines(rec.Commands()); !equalLines(got, want) {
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
		cc, err := conf.LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := iface.NewRecorderRunner(io.Discard)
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
		if got := cmdLines(rec.Commands()); !equalLines(got, want) {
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
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	// Step 2 is the first route add: it fails, and only the two applied
	// commands (addr add, link up) get undone in LIFO order afterwards.
	routeErr := errors.New("netconf: ip exit=2: RTNETLINK answers: Network is unreachable")
	rec.QueueErr(2, routeErr)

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
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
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
		rec := iface.NewRecorderRunner(io.Discard)
		if err := runDown(confPath, io.Discard, rec); err != nil {
			t.Fatalf("down exit: %v", err)
		}
		// The client conf names only an endpoint — no routes, so the guard
		// never installed a pin, and down must not delete one (M2).
		want := []string{"ip link set cli0 down"}
		if got := cmdLines(rec.Commands()); !equalLines(got, want) {
			t.Errorf("applied commands:\n got %v\nwant %v", got, want)
		}
	})

	t.Run("missing interface logs and exits 0", func(t *testing.T) {
		rec := iface.NewRecorderRunner(io.Discard)
		rec.QueueErr(0, errors.New("netconf: ip exit=1: Cannot find device \"cli0\""))
		stderr := &bytes.Buffer{}
		if err := runDown(confPath, stderr, rec); err != nil {
			t.Fatalf("down must exit 0 on a missing interface, got %v", err)
		}
		if !strings.Contains(stderr.String(), "down: interface cli0 not present\n") {
			t.Errorf("stderr = %q, want the not-present notice", stderr.String())
		}
		want := []string{"ip link set cli0 down"}
		if got := cmdLines(rec.Commands()); !equalLines(got, want) {
			t.Errorf("applied commands:\n got %v\nwant %v", got, want)
		}
	})

	t.Run("runs twice against the never-created device", func(t *testing.T) {
		rec := iface.NewRecorderRunner(io.Discard)
		rec.QueueErr(0, errors.New("netconf: ip exit=1: Cannot find device \"cli0\""))
		rec.QueueErr(1, errors.New("netconf: ip exit=1: Cannot find device \"cli0\""))
		for i := 0; i < 2; i++ {
			if err := runDown(confPath, io.Discard, rec); err != nil {
				t.Fatalf("second down must also exit 0, got %v", err)
			}
		}
		// One apply per down: link down. No guard (routes-less conf), no
		// gap-coverage lines.
		if got := rec.ApplyCount(); got != 2 {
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
	addr := reserveAddr(t, ifaceConfigPortBase)
	sk := makeTestServerKey(t, dir)
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stdout := &bytes.Buffer{}
	cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
	defer cancel()
	err = iface.UpClient(cctx, cc, stdout, &safeBuffer{}, rec, op.open, nil, true)
	if err != nil {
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
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stdout := &bytes.Buffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := iface.UpServer(ctx, strings.NewReader(""), sc, stdout, &safeBuffer{}, rec, op.open, true); err != nil {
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
	// client that never rekeys is evicted at 2x rekey-max with
	// state=rekey-timeout, exactly as on the flag path.
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath, "RekeyMax = 150ms")
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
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
			cc, err := conf.LoadClientConf(confPath)
			if err != nil {
				t.Fatal(err)
			}
			cc.Life = &conf.Lifecycle{Keepalive: 60 * time.Millisecond, KeepaliveSet: true, DeadTimeout: 200 * time.Millisecond, DeadSet: true}

			stderr := &safeBuffer{}
			xdev := &recordingTun{fakeTun: newFakeTun("cli0"), w: stderr}
			rec := iface.NewRecorderRunner(io.Discard)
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

// TestUpClientDownHookFailureEndsSession pins the exit contract for a failing
// --down-cmd on the conf path: the hook's own pinned line still names it, the
// teardown still completes (the device is destroyed and the undo walk runs), but
// the session no longer reports clean. A hook that failed is state the
// operator's script never cleaned up, and `up` must say so in its exit status.
//
// Mutation this catches: discard the hook error again (`_ =`) — the client
// exits clean after a failed teardown and the first assertion fails.
func TestUpClientDownHookFailureEndsSession(t *testing.T) {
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
		"AllowedIPs = 10.77.0.0/24", "DownCmd = /bin/false")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}

	dev := newFakeTun("cli0")
	stderr := &safeBuffer{}
	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: dev}
	done, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
	defer clientCancel()
	waitFor(t, 5*time.Second, "netinfo (session established)", func() bool {
		return strings.Contains(stderr.String(), "netinfo client=alice")
	})
	// The peer ends the session cleanly: without the failing hook this run
	// would exit 0, which is exactly what the ruling changed.
	endCmd <- "eof"
	err = awaitDone(t, "up client", done)
	if err == nil || !strings.Contains(err.Error(), "down hook") {
		t.Fatalf("up client exit = %v, want a non-zero end naming the down hook", err)
	}
	log := stderr.String()
	if !strings.Contains(log, "hook=down tun=cli0 exit=1") {
		t.Errorf("stderr = %q, want the pinned hook line naming the failure", log)
	}
	if !dev.isClosed() {
		t.Error("a failing hook must not skip the rest of the teardown")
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
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	rec.QueueErr(0, errors.New("boom"))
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
	if rec.ApplyCount() < 1 {
		t.Fatalf("the plan never reached apply; test proves nothing (applies=%d):\n%s", rec.ApplyCount(), log)
	}
	if strings.Contains(log, "hook=down") {
		t.Errorf("--down-cmd ran for a setup that never completed:\n%s", log)
	}
}

// TestDownDistinguishesIpFailure is the down-error bullet: a teardown command
// that fails for a reason OTHER than a missing device must say so instead of
// mislabelling every failure as "not present", and it must say the teardown is
// incomplete and exit non-zero — the route or link that could not be deleted is
// still in the table, and a wrapper needs the status to branch on it.
func TestDownDistinguishesIpFailure(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeUpClientConf(t, dir, "127.0.0.1:20850", alice.seedPath, sk.pubPath)

	rec := iface.NewRecorderRunner(io.Discard)
	rec.QueueErr(0, errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted"))
	stderr := &bytes.Buffer{}
	err := runDown(confPath, stderr, rec)
	if err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("down err = %v, want a non-zero exit carrying the real ip cause", err)
	}
	got := stderr.String()
	if !strings.Contains(got, "down: ip link set cli0 down failed: netconf: ip exit=2: RTNETLINK answers: Operation not permitted\n") {
		t.Errorf("stderr = %q, want the named ip failure", got)
	}
	if !strings.Contains(got, "down: incomplete teardown\n") {
		t.Errorf("stderr = %q, want the incomplete-teardown summary line", got)
	}
	if strings.Contains(got, "not present") {
		t.Errorf("stderr = %q, must not claim the interface is absent", got)
	}
}

// TestDownAbsentIsComplete pins the exit half of the idempotent contract that
// survives the ruling: a teardown that finds the objects already gone — no
// interface, no route — achieved its goal and exits 0 with no incomplete line,
// because `down` is what an ExecStopPost runs after a kill -9.
//
// Mutation this catches: report the absent classes through the aggregate (every
// post-kill teardown exits non-zero) or drop the gone-object branches.
func TestDownAbsentIsComplete(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeUpClientConf(t, dir, "127.0.0.1:20852", alice.seedPath, sk.pubPath)

	gone := errors.New("netconf: ip exit=2: Cannot find device \"cli0\"")
	rec := iface.NewRecorderRunner(io.Discard)
	rec.QueueErr(0, gone)
	stderr := &bytes.Buffer{}
	if err := runDown(confPath, stderr, rec); err != nil {
		t.Fatalf("down with only absent objects: %v, want exit 0", err)
	}
	if got := stderr.String(); !strings.Contains(got, "down: interface cli0 not present\n") || strings.Contains(got, "incomplete") {
		t.Errorf("stderr = %q, want the gone-interface notice and no incomplete line", got)
	}
}

// TestDownEveryRealFailureIsCollected pins that one summary line covers a
// teardown with several real failures, and that each cause survives in the
// returned error: an operator running `burrow down` in a script needs the
// status to be wrong in no direction — neither clean when the table still
// carries routes, nor vague about which command failed.
//
// Mutation this catches: return on the first failure (the second command's
// failure is lost, so the reported set of leftovers is incomplete).
func TestDownEveryRealFailureIsCollected(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeReconnectClientConf(t, dir, "127.0.0.1:20853", alice.seedPath, sk.pubPath)

	rec := iface.NewRecorderRunner(io.Discard)
	rec.QueueErr(0, errors.New("link busy"))
	rec.QueueErr(1, errors.New("pin busy"))
	stderr := &bytes.Buffer{}
	err := runDown(confPath, stderr, rec)
	if err == nil {
		t.Fatal("down must exit non-zero when teardown commands fail")
	}
	for _, want := range []string{"link busy", "pin busy"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to carry %q", err, want)
		}
	}
	if got := strings.Count(stderr.String(), "down: incomplete teardown"); got != 1 {
		t.Errorf("stderr = %q, want exactly one summary line, got %d", stderr.String(), got)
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
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	// Step order: apply addr add (0), apply link up (1), undo addr del (2),
	// teardown link down (3). Failing the undo walk's only command must be
	// reported and flip the exit status.
	rec.QueueErr(2, errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted"))
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving on "+addr)
	})
	cancel()
	exit := awaitDone(t, "up server", done)

	want := "up: undo incomplete: 1 of 1 commands failed"
	if exit == nil || !strings.Contains(exit.Error(), want) {
		t.Errorf("iface.UpServer exit = %v, want it to carry %q", exit, want)
	}
	if !strings.Contains(stderr.String(), want+"\n") {
		t.Errorf("stderr must carry the counted undo line %q:\n%s", want, stderr.String())
	}
}

// startUpServerConfDaemon boots the conf-path server plane (iface.UpServer) on
// a recorder runner and a fake device, waits for the serving line, and returns
// the exit channel plus the stderr buffer. Step order on the recorder is the
// one TestUpServerUndoIncompleteExitsNonZero pins: addr add (0), link up (1),
// undo addr del (2), teardown link down (3).
func startUpServerConfDaemon(t *testing.T, ctx context.Context, dir string, rec iface.NetconfRunner, dev *fakeTun) (<-chan error, *safeBuffer) {
	t.Helper()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	addr := reserveAddr(t, ifaceConfigPortBase)
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	op := &tunOpener{dev: dev}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving on "+addr)
	})
	return done, stderr
}

// TestUpServerLinkDownFailureExitsNonZero pins the exit-promotion mirror of
// the client plane's rule: a daemon plane whose teardown link-down fails for
// a real reason on an otherwise-clean run must exit non-zero carrying the
// cleanup error, and must log the same line shape the client plane logs.
func TestUpServerLinkDownFailureExitsNonZero(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := iface.NewRecorderRunner(io.Discard)
	// Step 3 is the teardown link down; a real failure (not the gone-device
	// class) must reach the exit.
	rec.QueueErr(3, errEPerm)
	done, stderr := startUpServerConfDaemon(t, ctx, dir, rec, newFakeTun("srv0"))
	cancel()
	exit := awaitDone(t, "up server", done)

	if exit == nil {
		t.Fatalf("clean run with a failing teardown link down exited 0:\n%s", stderr.String())
	}
	if !strings.Contains(exit.Error(), "up: link down:") || !strings.Contains(exit.Error(), errEPerm.Error()) {
		t.Errorf("exit = %v, want it to carry %q and the cleanup cause", exit, "up: link down:")
	}
	want := "up: link down: err=" + errEPerm.Error()
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr must carry the link-down line %q:\n%s", want, stderr.String())
	}
}

// TestUpServerLinkDownGoneDeviceStaysBenign is the benign half: the kernel
// saying the device is gone is the goal state the teardown was reaching for —
// the line is still logged, but the exit status stays unchanged.
func TestUpServerLinkDownGoneDeviceStaysBenign(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := iface.NewRecorderRunner(io.Discard)
	rec.QueueErr(3, errGoneDevice)
	done, stderr := startUpServerConfDaemon(t, ctx, dir, rec, newFakeTun("srv0"))
	cancel()
	if exit := awaitDone(t, "up server", done); exit != nil {
		t.Fatalf("the gone-device class changed the exit status: %v", exit)
	}
	want := "up: link down: err=" + errGoneDevice.Error()
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr must still log the link-down answer %q:\n%s", want, stderr.String())
	}
}

// TestUpServerPacketCloseFailureExitsNonZero pins the promotion for the
// packet server's Close (which carries the device close failure): on a clean
// run it is logged in its existing line shape AND reaches the exit status.
func TestUpServerPacketCloseFailureExitsNonZero(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := iface.NewRecorderRunner(io.Discard)
	srv := newFakeTun("srv0")
	sentinel := errors.New("boom-srvclose")
	srv.closeErr = sentinel
	done, stderr := startUpServerConfDaemon(t, ctx, dir, rec, srv)
	cancel()
	exit := awaitDone(t, "up server", done)

	if exit == nil {
		t.Fatalf("clean run with a failing packet server close exited 0:\n%s", stderr.String())
	}
	if !strings.Contains(exit.Error(), sentinel.Error()) {
		t.Errorf("exit = %v, want it to carry the close cause %q", exit, sentinel.Error())
	}
	if !strings.Contains(stderr.String(), "up: packet server close: err=") {
		t.Errorf("stderr must carry the packet-close line:\n%s", stderr.String())
	}
}

// errGoneDevice and errEPerm are the two undo failure classes as the production
// iface.ExecRunner words them: the kernel saying the interface is gone (which the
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
			if got := iface.UndoFailureBenign(tc.err); got != tc.benign {
				t.Errorf("iface.UndoFailureBenign(%v) = %v, want %v", tc.err, got, tc.benign)
			}
		})
	}
}

// TestUndoTeardownGoneDeviceIsComplete pins iface.UndoTeardown on both halves of the
// benign/gone-device rule: a walk whose only failures are gone-device neither prints nor sets an
// exit cause, while one real failure keeps the counted line and the cause, with
// the benign ones named alongside it.
func TestUndoTeardownGoneDeviceIsComplete(t *testing.T) {
	t.Run("benign only exits clean", func(t *testing.T) {
		var buf bytes.Buffer
		rec := iface.NewRecorderRunner(&buf)
		stack := iface.NewUndoStack(rec)
		stack.Push([]string{"ip", "route", "del", "10.0.0.0/24", "dev", "cli0"})
		stack.Push([]string{"ip", "addr", "del", "10.0.0.1/32", "dev", "cli0"})
		rec.QueueErr(0, errGoneDevice)
		rec.QueueErr(1, errGoneDevice)

		stderr := &bytes.Buffer{}
		var retErr error
		iface.UndoTeardown(stderr, stack, &retErr)
		if retErr != nil {
			t.Errorf("exit cause = %v, want nil: the link died with its routes", retErr)
		}
		if strings.Contains(stderr.String(), "undo incomplete") {
			t.Errorf("stderr = %q, want no undo-incomplete line", stderr.String())
		}
	})

	t.Run("one real failure counts", func(t *testing.T) {
		var buf bytes.Buffer
		rec := iface.NewRecorderRunner(&buf)
		stack := iface.NewUndoStack(rec)
		stack.Push([]string{"ip", "route", "del", "10.0.0.0/24", "dev", "cli0"})
		stack.Push([]string{"ip", "addr", "del", "10.0.0.1/32", "dev", "cli0"})
		rec.QueueErr(0, errGoneDevice)
		rec.QueueErr(1, errEPerm)

		stderr := &bytes.Buffer{}
		var retErr error
		iface.UndoTeardown(stderr, stack, &retErr)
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
		cc, err := conf.LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		cmdLog := &bytes.Buffer{}
		rec := iface.NewRecorderRunner(cmdLog)
		for step, err := range undoErrs {
			rec.QueueErr(step, err)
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
		return stderr.String(), cmdLines(rec.Commands()), exit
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
	sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, serverLines...))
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
	var confPath string
	if gap {
		confPath = writeGapUpClientConf(t, dir, endpoint, alice.seedPath, sk.pubPath, ifaceLines...)
	} else {
		confPath = writeUpClientConf(t, dir, endpoint, alice.seedPath, sk.pubPath, ifaceLines...)
	}
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	op := &tunOpener{dev: openTunFake(t, "cli0")}
	cctx, cancel := context.WithTimeout(dctx, 10*time.Second)
	defer cancel()
	// A freshly-reserved loopback address can fail one dial attempt
	// (EADDRNOTAVAIL right after the reservation's probe listener closes),
	// and iface.UpClient dials exactly once. Retry the whole preview only while the
	// attempt failed at the dial and logged nothing, so a retry can never mix
	// two sessions' command lists.
	var stdout *safeBuffer
	for attempt := 0; attempt < 3; attempt++ {
		stdout = &safeBuffer{}
		runErr = iface.UpClient(cctx, cc, stdout, &safeBuffer{}, iface.NewDryRunRunner(stdout), op.open, nil, true)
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
			"ip route del 127.0.0.1/32 metric 9100",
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
			"ip -6 route del ::1/128 metric 9100",
			"ip route del blackhole 10.77.0.0/24 metric 9100",
		}
		if !equalLines(got, want) {
			t.Errorf("delivered-v6 coverage command list:\n got %q\nwant %q", got, want)
		}
	})
}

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
		Alg       string `json:"alg"`
		PublicKey string `json:"public_key"`
		TunIP     string `json:"tun_ip,omitempty"`
		Tun6IP    string `json:"tun6_ip,omitempty"`
	}
	file := struct {
		Clients []entry `json:"clients"`
	}{}
	for i, id := range ids {
		e := entry{ID: id.id, Alg: auth.RingV2Algorithm, PublicKey: hex.EncodeToString(testutil.IdentityBundle(t, testutil.Identity{ID: id.id, Seed: id.seed}))}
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

// startConfServer starts a conf-path daemon (iface.UpServer) on a fake srv0 device,
// blocks until the listen address accepts a connection (iface.UpServer logs its
// serving line just before the bind goroutine runs, and iface.UpClient's dial does not
// retry), and returns the daemon's done channel for the caller to cancel + reap.
// The daemon applies its device plan through a fresh recorder (not under test).
func startConfServer(t *testing.T, ctx context.Context, sc *conf.Server, addr string) <-chan error {
	t.Helper()
	op := &tunOpener{dev: newFakeTun("srv0")}
	done := make(chan error, 1)
	go func() {
		done <- iface.UpServer(ctx, strings.NewReader(""), sc, os.Stdout, &safeBuffer{}, iface.NewRecorderRunner(os.Stdout), op.open, false)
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

	sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"Address = 10.77.0.2", "AllowedIPs = 10.77.0.0/24",
		"Address6 = fd00::2", "AllowedIPs6 = fd00::/64")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(os.Stdout)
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

	sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	// The client is silent on Address6 (dual-stack is opt-in; a v6-off client
	// never asks the daemon for v6).
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(os.Stdout)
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
		sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}
		daemonDone := startConfServer(t, daemonCtx, sc, addr)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address6 = fd00::9")
		cc, err := conf.LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := iface.NewRecorderRunner(os.Stdout)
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
		sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}
		daemonDone := startConfServer(t, daemonCtx, sc, addr)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address6 = fd00::2")
		cc, err := conf.LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := iface.NewRecorderRunner(os.Stdout)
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
		sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}
		daemonDone := startConfServer(t, daemonCtx, sc, addr)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = fd00::/64")
		cc, err := conf.LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		rec := iface.NewRecorderRunner(os.Stdout)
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
			sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = "+tc.server6))
			if err != nil {
				t.Fatalf("load server conf: %v", err)
			}
			daemonDone := startConfServer(t, daemonCtx, sc, addr)

			// AllowedIPs6 unset: the v6 route set falls back to tun6/prefix6-or-128.
			confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
			cc, err := conf.LoadClientConf(confPath)
			if err != nil {
				t.Fatalf("load client conf: %v", err)
			}

			rec := iface.NewRecorderRunner(os.Stdout)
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
	// The `ip` shim backs the live egress probe (iface.DefaultEgress runs `ip -o route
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
	sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(os.Stdout)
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
// TestUpIPv6PolicyTablePin pins the production v6 policy-table wiring end to
// end: the up path, NOT the helper, installs the endpoint pin inside the
// owning table when the pre-session lookup names one. The ip shim answers the
// endpoint probe with a policy-table selection (via/dropped shape, table 100)
// and the selection probes as if the tunnel won; the recorder's applied-command
// list must carry the in-table pin with its gateway (table 100). Deleting the
// production call (installV6EndpointPolicyTablePin inside upClientSession)
// drops the line and turns this test red.
func TestUpIPv6PolicyTablePin(t *testing.T) {
	dir := t.TempDir()
	ipShimPath := filepath.Join(dir, "ip")
	shim := `echo "$*" >> "` + dir + `/probe.log"
case "$*" in
  *"route get ::1"*) echo "::1 via 2001:db8::1 dev ep0 table 100 metric 1024" ;;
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
	sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(os.Stdout)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)
	// Wait for the whole plan and the probe log (same discipline as
	// TestUpIPv6Guard); the cancel must not land mid-probe.
	waitFor(t, 5*time.Second, "the table-100 v6 plan", func() bool {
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

	// The production v6 policy-table install must appear in the applied-command
	// list: the pin inside the owning table, carrying the gateway. Deleting the
	// production call drops this line (TestUpIPv6PolicyTablePin is the wiring
	// pin for that call).
	want := "ip -6 route replace ::1/128 via 2001:db8::1 dev ep0 table 100"
	found := false
	for _, c := range cmdLines(rec.Commands()) {
		if c == want {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("applied commands missing the in-table pin %q:\n%v", want, cmdLines(rec.Commands()))
	}

	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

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
	sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(os.Stdout)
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

		cc, err := conf.LoadClientConf(writeGapUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0"))
		if err != nil {
			t.Fatalf("load v4-only gap conf: %v", err)
		}
		rec := iface.NewRecorderRunner(io.Discard)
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
		sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}
		daemonDone := startConfServer(t, daemonCtx, sc, addr)

		cc6, err := conf.LoadClientConf(writeGapUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0", "AllowedIPs6 = ::/0"))
		if err != nil {
			t.Fatalf("load dual-stack gap conf: %v", err)
		}
		rec := iface.NewRecorderRunner(io.Discard)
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
	sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"Address = 10.77.0.2", "AllowedIPs = 10.77.0.0/24",
		"Address6 = fd00::2", "AllowedIPs6 = fd00::/64")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(os.Stdout)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stdout := &bytes.Buffer{}
	cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
	defer cancel()
	if err := iface.UpClient(cctx, cc, stdout, &safeBuffer{}, rec, op.open, nil, true); err != nil {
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
	sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(os.Stdout)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stdout := &bytes.Buffer{}
	cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
	defer cancel()
	if err := iface.UpClient(cctx, cc, stdout, &safeBuffer{}, rec, op.open, nil, true); err != nil {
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
	sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := iface.NewRecorderRunner(os.Stdout)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stdout := &bytes.Buffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := iface.UpServer(ctx, strings.NewReader(""), sc, stdout, &safeBuffer{}, rec, op.open, true); err != nil {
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

// The root-gated up-flow test (this file) is the single root-gated up-flow test,
// extended to a dual-stack run: real TUN devices
// and the real `ip` binary, driven by the production seams of the up.go flows
// (iface.NewExecRunner, runner.OpenTunDevice, iface.DefaultEgress) instead of the recorder and
// fake devices the up_test.go suites pin the command sequence with. Server and
// client both run iface.UpServer/iface.UpClient against a loopback endpoint; the applied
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
		srvDone <- iface.UpServer(ctx, strings.NewReader(""), mustLoadServer(t, srvConf), io.Discard, srvOut, iface.NewExecRunner(srvOut), runner.OpenTunDevice, false)
	}()
	// The serving line follows the applied device state: iface.UpServer applies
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
	if srv.MTU != conf.DefaultPacketMTU {
		t.Errorf("server %s mtu = %d, want %d", srvName, srv.MTU, conf.DefaultPacketMTU)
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
		cliDone <- iface.UpClient(cctx, mustLoadClient(t, cliConf), io.Discard, cliOut, iface.NewExecRunner(cliOut), runner.OpenTunDevice, nil, false)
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
			d.MTU == conf.DefaultPacketMTU && d.hasFlag("UP") && d.hasFlag("LOWER_UP")
	})
	if !cli.hasAddr(cliIP, 32) {
		t.Errorf("client %s lacks %s/32: %+v", cliName, cliIP, cli.AddrInfo)
	}
	// The record's v6 assignment lands as a point-to-point /128, mirroring the
	// v4 /32 point-to-point form.
	if !cli.hasAddr6(cliIP6, 128) {
		t.Errorf("client %s lacks %s/128: %+v", cliName, cliIP6, cli.AddrInfo)
	}
	if cli.MTU != conf.DefaultPacketMTU {
		t.Errorf("client %s mtu = %d, want %d", cliName, cli.MTU, conf.DefaultPacketMTU)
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
	// derives each family from the address text) runs inside iface.UpClient before it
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
	if err := runDown(cliConf, io.Discard, iface.NewExecRunner(io.Discard)); err != nil {
		t.Errorf("down after teardown: %v, want exit 0", err)
	}
	if err := runDown(cliConf, io.Discard, iface.NewExecRunner(io.Discard)); err != nil {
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
	if err := runDown(srvConf, io.Discard, iface.NewExecRunner(io.Discard)); err != nil {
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
func mustLoadServer(t *testing.T, path string) *conf.Server {
	t.Helper()
	sc, err := conf.LoadServerConf(path)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	return sc
}

func mustLoadClient(t *testing.T, path string) *conf.Client {
	t.Helper()
	cc, err := conf.LoadClientConf(path)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	return cc
}

// writeRootServerConf / writeRootClientConf write confs under the test's own
// device names, which the shared up_test.go writers cannot request.
func writeRootServerConf(t *testing.T, dir, tunName, addr, cidr, clientsPath, serverKeyFilePath string, ifaceLines ...string) string {
	t.Helper()
	return writeUpConfFile(t, dir, upConfSpec{
		fileName:      fmt.Sprintf("root-server-%d.conf", atomic.AddInt32(&upConfSeq, 1)),
		tun:           tunName,
		ifaceExtra:    []string{"Address = " + cidr},
		ifaceLines:    ifaceLines,
		ifaceTail:     []string{"MTU = 1420"},
		role:          roleServer,
		addr:          addr,
		clientsFile:   clientsPath,
		serverKeyFile: serverKeyFilePath,
	})
}

func writeRootClientConf(t *testing.T, dir, tunName, addr, identityFile, serverKeyPath string, ifaceLines ...string) string {
	t.Helper()
	return writeUpConfFile(t, dir, upConfSpec{
		fileName:     fmt.Sprintf("root-client-%d.conf", atomic.AddInt32(&upConfSeq, 1)),
		tun:          tunName,
		ifaceLines:   ifaceLines,
		role:         roleClient,
		addr:         addr,
		identityFile: identityFile,
		serverKey:    serverKeyPath,
	})
}

// writeRootGapClientConf writes a root client conf with a [Tunnel] reconnect
// budget — the retained deny coverage exists exactly while the loop does.
func writeRootGapClientConf(t *testing.T, dir, tunName, addr, identityFile, serverKeyPath string, ifaceLines ...string) string {
	t.Helper()
	return writeUpConfFile(t, dir, upConfSpec{
		fileName:        fmt.Sprintf("root-gap-client-%d.conf", atomic.AddInt32(&upConfSeq, 1)),
		tun:             tunName,
		ifaceLines:      ifaceLines,
		tunnelReconnect: 5,
		role:            roleClient,
		addr:            addr,
		identityFile:    identityFile,
		serverKey:       serverKeyPath,
	})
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
		srvDone <- iface.UpServer(dctx, strings.NewReader(""), mustLoadServer(t, srvConf), io.Discard, srvOut, iface.NewExecRunner(srvOut), runner.OpenTunDevice, false)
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
		err := iface.UpClient(cctx, mustLoadClient(t, cliConf), io.Discard, cliOut, iface.NewExecRunner(cliOut), runner.OpenTunDevice, nil, false)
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
	if err := <-srvDone; err != nil {
		t.Logf("killed daemon exited with %v (tolerated: the kill is the point; the gap below is the assertion)", err)
	}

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
				strings.Contains(bh, "metric "+iface.GapDenyMetric) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawDenied {
		t.Fatalf("after the session died, route get 8.8.8.8 kept resolving through the dead tunnel (cleartext leak):\n%s", cliOut.String())
	}
	bh, bhErr := rootIP(t, "-4", "route", "show", "type", "blackhole")
	if bhErr != nil || !strings.Contains(bh, "0.0.0.0/1") || !strings.Contains(bh, "128.0.0.0/1") || !strings.Contains(bh, "metric "+iface.GapDenyMetric) {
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
	if leftover, err := rootIP(t, "-4", "route", "show"); err == nil && strings.Contains(leftover, "metric "+iface.GapDenyMetric) {
		t.Errorf("metric-%s coverage survived the loop end:\n%s", iface.GapDenyMetric, leftover)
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
		srvDone <- iface.UpServer(dctx, strings.NewReader(""), mustLoadServer(t, srvConf), io.Discard, srvOut, iface.NewExecRunner(srvOut), runner.OpenTunDevice, false)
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
			if strings.Contains(line, host) && strings.Contains(line, "metric "+iface.GapDenyMetric) {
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
	case err := <-done:
		if err != nil {
			t.Logf("second client exited with %v (tolerated: the convergence proof is the tunnel coming back, not the exit code)", err)
		}
	case <-time.After(15 * time.Second):
		_ = second.Process.Kill()
		t.Fatalf("second client did not exit on SIGINT\noutput:\n%s", secondErr.String())
	}
	daemonCancel()
	if err := waitDaemonExit(t, srvDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// hostnameKill9NetnsEnv marks the re-executed child that runs the hostname
// endpoint kill-9 scenario inside a fresh network + mount namespace
// (unshare --net --mount): the test's hosts file is bind-mounted onto
// /etc/hosts there, so the endpoint name resolves through a file the test
// controls and can rotate mid-test — the DNS-rotation case the marker-driven
// teardown exists for. Same capture-by-env pattern as the gap-repin precedent
// in internal/iface.
const hostnameKill9NetnsEnv = "BURROW_TEST_HOSTNAME_KILL9_NETNS"

// The child captures the parent's fixtures by env: every file and the built
// binary live in the shared temp dir, and the namespace sees them as-is.
const (
	hostnameNetnsDirEnv     = "BURROW_HOSTNAME_KILL9_DIR"
	hostnameNetnsBinEnv     = "BURROW_HOSTNAME_KILL9_BIN"
	hostnameNetnsAddrEnv    = "BURROW_HOSTNAME_KILL9_ADDR"
	hostnameNetnsSrvConfEnv = "BURROW_HOSTNAME_KILL9_SRVCONF"
	hostnameNetnsCliConfEnv = "BURROW_HOSTNAME_KILL9_CLICONF"
	hostnameNetnsHostsEnv   = "BURROW_HOSTNAME_KILL9_HOSTS"
)

const (
	af4SrvName     = "burrow-q-af4-s"
	af4CliName     = "burrow-q-af4-c"
	af4SrvCIDR     = "10.80.0.1/24"
	af4CliIP       = "10.81.0.2"
	af4EndpointKey = "burrow-af4.test"
	// af4StaleAddr is what the endpoint key resolves to while the daemon
	// listens on it; af4RotatedAddr is what the same key resolves to after the
	// hosts file is rewritten — the address the stranded pins name.
	af4StaleAddr   = "127.0.0.1"
	af4RotatedAddr = "203.0.113.9"
)

// TestUpRootHostnameKill9RotateDownConverges is the rooted proof of the
// hostname-endpoint teardown fix: a DNS-name endpoint under a split default
// (0.0.0.0/1 + 128.0.0.0/1) — the guard fires through the halves carrying the
// resolved endpoint, never through a literal default — is pinned by `up` at the
// address its socket resolved to; a hard kill strands the endpoint exception
// and the retained blackholes; a DNS rotation moves the name to a new address;
// and `down` must still delete the endpoint route: the blackholes go first
// (they can block the endpoint resolution), then the name resolves to its NEW
// address, and the metric-9100 markers name the OLD address, so the stranded
// exception cannot survive the rotation. The second `up` then converges — the
// documented kill -9 recovery.
//
// The scenario runs in a fresh network + mount namespace: the test's hosts file
// is bind-mounted onto /etc/hosts, so the endpoint name resolves through a file
// the test rotates mid-run, and every route the test reads is private to the
// namespace (they die with it).
func TestUpRootHostnameKill9RotateDownConverges(t *testing.T) {
	if os.Getenv(hostnameKill9NetnsEnv) == "1" {
		runHostnameKill9RotateScenario(t)
		return
	}
	requireRootAxis(t)
	probe, err := tun.Open("burrow-q-af4p")
	if err != nil {
		skipOrFatalOnOpenFailure(t, "root probe tun.Open burrow-q-af4p", err)
	}
	_ = probe.Close()
	for _, name := range []string{"unshare", "mount", "ip"} {
		if _, err := exec.LookPath(name); err != nil {
			if requireRootRequested() {
				t.Fatalf("%s=1 but the root axis could not run: no %s binary: %v", rootAxisEnv, name, err)
			}
			t.Skipf("root axis: no %s binary: %v", name, err)
		}
	}

	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{af4CliIP})
	sk := makeTestServerKey(t, dir)

	// New base for the hostname kill-9 root suite: 23510.
	addr := reserveAddr(t, 23510)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split endpoint %q: %v", addr, err)
	}

	// The hosts file the namespace bind-mounts onto /etc/hosts: the endpoint key
	// resolves to the loopback address the daemon listens on.
	hosts := filepath.Join(dir, "hosts")
	writeHostnameHosts(t, hosts, af4StaleAddr)

	srvConf := writeRootServerConf(t, dir, af4SrvName, addr, af4SrvCIDR, clients, sk.seedPath)
	cliConf := writeRootHostnameSplitClientConf(t, dir, af4CliName, af4EndpointKey+":"+port, alice.seedPath, sk.pubPath)

	bin := buildBurrowBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", "--net", "--mount", os.Args[0],
		"-test.run", "^"+t.Name()+"$", "-test.count", "1", "-test.timeout", "110s")
	cmd.Env = append(os.Environ(),
		hostnameKill9NetnsEnv+"=1",
		hostnameNetnsDirEnv+"="+dir,
		hostnameNetnsBinEnv+"="+bin,
		hostnameNetnsAddrEnv+"="+addr,
		hostnameNetnsSrvConfEnv+"="+srvConf,
		hostnameNetnsCliConfEnv+"="+cliConf,
		hostnameNetnsHostsEnv+"="+hosts,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hostname kill-9 netns child failed: %v\n%s", err, out)
	}
}

// writeHostnameHosts writes the hosts file the kill-9 namespace bind-mounts
// onto /etc/hosts: one entry mapping the endpoint key to addr. Rewriting the
// same path keeps the inode, so the bind mount shows the rotated bytes.
func writeHostnameHosts(t *testing.T, path, addr string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(addr+"\t"+af4EndpointKey+"\n"), 0o644); err != nil {
		t.Fatalf("write hosts fixture: %v", err)
	}
}

// writeRootHostnameSplitClientConf writes a root client conf with a DNS-name
// endpoint and the split default — the fixture the hostname teardown fix exists
// for: the guard fires through the two /1 halves carrying the resolved endpoint
// address, never through a literal default, so a literal-only teardown check let
// `up` pin the endpoint and `down` leave its /32 behind.
func writeRootHostnameSplitClientConf(t *testing.T, dir, tunName, endpoint, identityFile, serverKeyPath string) string {
	t.Helper()
	return writeUpConfFile(t, dir, upConfSpec{
		fileName:        fmt.Sprintf("root-hostname-split-client-%d.conf", atomic.AddInt32(&upConfSeq, 1)),
		tun:             tunName,
		ifaceLines:      []string{"AllowedIPs = 0.0.0.0/1, 128.0.0.0/1"},
		tunnelReconnect: 5,
		role:            roleClient,
		addr:            endpoint,
		identityFile:    identityFile,
		serverKey:       serverKeyPath,
	})
}

// runHostnameKill9RotateScenario runs inside the unshared network + mount
// namespace: the hosts fixture is bind-mounted onto /etc/hosts, the daemon
// listens on the namespace's own loopback, and every route read is private to
// the namespace.
func runHostnameKill9RotateScenario(t *testing.T) {
	t.Helper()
	dir := os.Getenv(hostnameNetnsDirEnv)
	bin := os.Getenv(hostnameNetnsBinEnv)
	addr := os.Getenv(hostnameNetnsAddrEnv)
	srvConf := os.Getenv(hostnameNetnsSrvConfEnv)
	cliConf := os.Getenv(hostnameNetnsCliConfEnv)
	hosts := os.Getenv(hostnameNetnsHostsEnv)
	for _, kv := range [][2]string{
		{"dir", dir}, {"bin", bin}, {"addr", addr},
		{"srvConf", srvConf}, {"cliConf", cliConf}, {"hosts", hosts},
	} {
		if kv[1] == "" {
			t.Fatalf("hostname kill-9 netns child: missing %s fixture env", kv[0])
		}
	}

	// The namespace is private: lo comes up (the kernel gives it the loopback
	// address), and the hosts fixture replaces /etc/hosts so the endpoint key
	// resolves through the file the test rotates.
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("ip link set lo up: %v\n%s", err, out)
	}
	if out, err := exec.Command("mount", "--bind", hosts, "/etc/hosts").CombinedOutput(); err != nil {
		t.Fatalf("mount --bind hosts onto /etc/hosts: %v\n%s", err, out)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Phase 1: the daemon runs in-process; in this namespace 127.0.0.1 is the
	// namespace's own loopback.
	dctx, daemonCancel := context.WithCancel(ctx)
	srvOut := &safeBuffer{}
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- iface.UpServer(dctx, strings.NewReader(""), mustLoadServer(t, srvConf), io.Discard, srvOut, iface.NewExecRunner(srvOut), runner.OpenTunDevice, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(srvOut.String(), "daemon serving on "+addr+" [tcp]")
	})

	// Phase 1: the client is a real subprocess, killed with SIGKILL.
	cmd := exec.Command(bin, "up", cliConf)
	var firstErr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &firstErr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start client: %v", err)
	}
	waitFor(t, 15*time.Second, "the tunnel owning the default", func() bool {
		out, err := rootIP(t, "-4", "route", "get", "8.8.8.8")
		return err == nil && strings.Contains(out, "dev "+af4CliName)
	})
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	_, _ = cmd.Process.Wait()

	// The device dies with the process; the endpoint exception and the retained
	// blackholes do NOT (they live on the physical egress and the main table).
	waitFor(t, 10*time.Second, "the destroyed client device", func() bool {
		_, err := rootAddrShow(t, af4CliName)
		return err != nil
	})
	out, err := rootIP(t, "-4", "route", "show")
	if err != nil {
		t.Fatalf("route show: %v", err)
	}
	// The hard kill strands the endpoint exception at the address the key
	// resolved to, plus the two blackhole halves: the static claim the teardown
	// order exists for (the blackholes can block the endpoint resolution).
	if !hostnameMarkerHeld(out, af4StaleAddr) {
		t.Fatalf("endpoint exception stranded after SIGKILL is missing:\n%s", out)
	}
	if !hostnameBlackholesHeld(out) {
		t.Fatalf("retained blackholes stranded after SIGKILL are missing:\n%s", out)
	}

	// Phase 2: the DNS rotation. The same inode is rewritten (the bind mount
	// shows the new bytes), so the key now resolves to a fresh address while the
	// stranded exception still sits at the old one.
	writeHostnameHosts(t, hosts, af4RotatedAddr)

	// Phase 2: down deletes the stranded routes. The blackholes go first (they
	// can block the resolution), then the key resolves to its NEW address, and
	// the metric-9100 markers name the OLD address — the exception cannot
	// survive the rotation. Exit 0: every failure here is of the gone-object
	// class (the device is absent, the fresh-address deletes answer ESRCH).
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
	if hostnameMarkerHeld(out, af4StaleAddr) {
		t.Errorf("endpoint exception survived down after the DNS rotation:\n%s", out)
	}
	if hostnameBlackholesHeld(out) {
		t.Errorf("blackhole coverage survived down:\n%s", out)
	}
	// Documented limitation: the metric-0 session pin at the stale address has
	// no marker (metric 0 is not Burrow's exclusive marker) and a bare delete
	// there could reach a foreign operator route, so the stale pin stays rather
	// than being deleted (engine.go DownEndpointPins). It is pinned here so the
	// limitation stays observable; the next `up` reuses it as the endpoint route
	// — the ownership rule reads a suitable prior pin as already reaching the
	// endpoint and registers no undo for it.
	if !hostnamePinHeld(out, af4StaleAddr) {
		t.Errorf("the stale metric-0 endpoint pin unexpectedly vanished (documented limitation moved):\n%s", out)
	}

	// Phase 3: restore the key and the second up must converge — the documented
	// kill -9 recovery.
	writeHostnameHosts(t, hosts, af4StaleAddr)
	second := exec.Command(bin, "up", cliConf)
	var secondErr bytes.Buffer
	second.Stdout = io.Discard
	second.Stderr = &secondErr
	if err := second.Start(); err != nil {
		t.Fatalf("start second client: %v", err)
	}
	waitFor(t, 15*time.Second, "the second tunnel owning the default", func() bool {
		out, err := rootIP(t, "-4", "route", "get", "8.8.8.8")
		return err == nil && strings.Contains(out, "dev "+af4CliName)
	})
	// Clean end via SIGINT — the convergence proof is the tunnel coming back,
	// so the exit code here is not pinned.
	_ = second.Process.Signal(syscall.SIGINT)
	done := make(chan error, 1)
	go func() { done <- second.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Logf("second client exited with %v (tolerated: the convergence proof is the tunnel coming back, not the exit code)", err)
		}
	case <-time.After(15 * time.Second):
		_ = second.Process.Kill()
		t.Fatalf("second client did not exit on SIGINT\noutput:\n%s", secondErr.String())
	}
	daemonCancel()
	if err := waitDaemonExit(t, srvDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// hostnameMarkerHeld reports whether the route output holds a Burrow marker
// line (the endpoint address at the gap metric) naming addr. A host route
// renders bare (no /32), so the line is identified by the address and the gap
// metric, not by prefix syntax.
func hostnameMarkerHeld(routes, addr string) bool {
	for _, line := range strings.Split(routes, "\n") {
		if strings.Contains(line, addr) && strings.Contains(line, "metric "+iface.GapDenyMetric) {
			return true
		}
	}
	return false
}

// hostnameBlackholesHeld reports whether the retained deny coverage (the two
// /1 halves at the gap metric) is still in the table.
func hostnameBlackholesHeld(routes string) bool {
	return strings.Contains(routes, "blackhole 0.0.0.0/1 metric "+iface.GapDenyMetric) &&
		strings.Contains(routes, "blackhole 128.0.0.0/1 metric "+iface.GapDenyMetric)
}

// hostnamePinHeld reports whether a metric-0 endpoint pin line naming addr is
// still in the table. The kernel renders the metric-0 line without its metric
// field, so a metriced line at the same address is coverage or exception, not
// the pin.
func hostnamePinHeld(routes, addr string) bool {
	for _, line := range strings.Split(routes, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != addr {
			continue
		}
		if strings.Contains(line, "metric ") {
			continue
		}
		return true
	}
	return false
}

// writeReconnectClientConf writes a client conf with a [Tunnel] Reconnect
// budget and AllowedIPs = 0.0.0.0/0 — the exact fixture the retained-coverage
// contract exists for, so the down-cleanup list can carry real gap denies.
func writeReconnectClientConf(t *testing.T, dir, addr, identityFile, serverKeyPath string) string {
	t.Helper()
	return writeUpConfFile(t, dir, upConfSpec{
		fileName:        "reconnect-client-conf.conf",
		tun:             "cli0",
		ifaceExtra:      []string{"AllowedIPs = 0.0.0.0/0"},
		tunnelReconnect: 5,
		role:            roleClient,
		addr:            addr,
		identityFile:    identityFile,
		serverKey:       serverKeyPath,
	})
}

// TestDownCleanupExactCommandOrder pins the exact ordered deletion list of a
// reconnect client conf: the link down first, then the retained blackhole
// halves, each in its own family's invocation, then the endpoint pin (bare,
// priority 0 — the kernel wildcard) and the metric-9100 exception in the
// pin's family. The blackholes go before the endpoint deletes on purpose:
// after a hard kill they can block the endpoint resolution, so the deletes
// that unblock it precede the resolution the endpoint deletes ride on. Within
// one address the bare pin delete goes first: the kernel's wildcard priority
// removes the lowest-priority match (the metric-0 pin), and the
// explicit-metric exception delete then takes the retained exception —
// reversed, the wildcard would eat the exception and leave the pin behind.
func TestDownCleanupExactCommandOrder(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeReconnectClientConf(t, dir, "127.0.0.1:23501", alice.seedPath, sk.pubPath)

	rec := iface.NewRecorderRunner(io.Discard)
	if err := runDown(confPath, io.Discard, rec); err != nil {
		t.Fatalf("down exit: %v", err)
	}
	want := []string{
		"ip link set cli0 down",
		"ip route del blackhole 0.0.0.0/1 metric 9100",
		"ip route del blackhole 128.0.0.0/1 metric 9100",
		"ip route del 127.0.0.1/32",
		"ip route del 127.0.0.1/32 metric 9100",
	}
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
		t.Errorf("down cleanup command order:\n got %q\nwant %q", got, want)
	}
}

// TestDownCleanupBenignWhenAbsent pins the benign-when-absent class: every
// route deletion that the kernel answers with "No such process" (or the
// gone-device class) is the normal case — already-removed routes — and must
// not fail down, and must not be printed as failures either. An absent
// link-down notice is NOT in the benign class: a link-down failure is
// classified separately and is not part of this test.
func TestDownCleanupBenignWhenAbsent(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeReconnectClientConf(t, dir, "127.0.0.1:23502", alice.seedPath, sk.pubPath)

	rec := iface.NewRecorderRunner(io.Discard)
	gone := errors.New("netconf: ip exit=1: RTNETLINK answers: No such process")
	for step := 1; step <= 4; step++ {
		rec.QueueErr(step, gone)
	}
	stderr := &bytes.Buffer{}
	if err := runDown(confPath, stderr, rec); err != nil {
		t.Fatalf("down with all routes absent must exit 0, got %v", err)
	}
	if got := rec.ApplyCount(); got != 5 {
		t.Errorf("apply count %d, want 5 (one link-down plus four deletions)", got)
	}
	if s := stderr.String(); strings.Contains(s, "failed") || strings.Contains(s, "not present") {
		t.Errorf("stderr = %q, want no failure or not-present notice for absent routes", s)
	}
}

// TestDownCleanupRealFailureVisible pins the other half: a route deletion
// that fails for a reason that stays visible (here, EPERM on the metric-9100
// exception delete) must be named on stderr and must not hide behind the
// benign class — and because the exception is still in the table, the teardown
// is incomplete, so `down` says so and exits non-zero.
func TestDownCleanupRealFailureVisible(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeReconnectClientConf(t, dir, "127.0.0.1:23503", alice.seedPath, sk.pubPath)

	rec := iface.NewRecorderRunner(io.Discard)
	permErr := errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted")
	// Index 4 is the metric-9100 exception delete (link down, then the two
	// blackhole halves, then the endpoint pin's bare delete); the rest succeed.
	rec.QueueErr(4, permErr)
	stderr := &bytes.Buffer{}
	err := runDown(confPath, stderr, rec)
	if err == nil || !strings.Contains(err.Error(), "ip route del 127.0.0.1/32 metric 9100") {
		t.Fatalf("down with a named failure must exit non-zero carrying the failed command, got %v", err)
	}
	got := stderr.String()
	if !strings.Contains(got, "down: ip route del 127.0.0.1/32 metric 9100 failed: netconf: ip exit=2: RTNETLINK answers: Operation not permitted") {
		t.Errorf("stderr = %q, want the named metric-9100 exception failure", got)
	}
	if !strings.Contains(got, "down: incomplete teardown\n") {
		t.Errorf("stderr = %q, want the incomplete-teardown summary line", got)
	}
	if strings.Contains(got, "not present") {
		t.Errorf("stderr = %q, must not claim the route is absent", got)
	}
}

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
func runClientWithEgressProbe(t *testing.T, cc *conf.Client, addr string, alice testIdentity, sk testServerKey, egressBody string) []string {
	t.Helper()
	dir := t.TempDir()
	installIPShim(t, dir, egressBody)

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

	rec := iface.NewRecorderRunner(io.Discard)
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
	sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath))
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	daemonDone := startConfServer(t, daemonCtx, sc, addr)

	// AllowedIPs unset -> fallback = tun_ip/prefix masked = 10.77.0.0/24, not the
	// assigned host 10.77.0.2/24 (which `ip route add` rejects).
	cc, err := conf.LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	installIPShim(t, dir, `echo "127.0.0.1 dev eth-test scope link src 127.0.0.1"`)
	rec := iface.NewRecorderRunner(io.Discard)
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
	cc, err := conf.LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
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
	cc, err := conf.LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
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
	cc, err := conf.LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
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
	cc, err := conf.LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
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
	cc, err := conf.LoadClientConf(writeUpClientConf(t, dir, "localhost:"+port, alice.seedPath, sk.pubPath,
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

	cc, err := conf.LoadClientConf(writeGapUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0"))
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
	rec := iface.NewRecorderRunner(probeFile)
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

	cc, err := conf.LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	rec := iface.NewRecorderRunner(io.Discard)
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
	flimsy := func(context.Context, string) (iface.EgressRoute, error) {
		calls++
		if calls <= 3 {
			return iface.EgressRoute{Dev: "wlan0"}, nil
		}
		return iface.EgressRoute{Dev: "cli0"}, nil
	}
	if err := iface.VerifyDefaultSelection(ctx, flimsy, "cli0", true, false); err != nil {
		t.Errorf("selection that wins after retries must pass, got %v", err)
	}

	losing := func(context.Context, string) (iface.EgressRoute, error) { return iface.EgressRoute{Dev: "wlan0"}, nil }
	err := iface.VerifyDefaultSelection(ctx, losing, "cli0", true, false)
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

	broken := func(_ context.Context, host string) (iface.EgressRoute, error) {
		return iface.EgressRoute{}, fmt.Errorf("ip route get %s: Network is unreachable", host)
	}
	if err := iface.VerifyDefaultSelection(ctx, broken, "cli0", false, true); err == nil {
		t.Error("resolver failure must not pass the selection check")
	}

	// A cancel mid-check is the operator signal winning, not a failure.
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	if err := iface.VerifyDefaultSelection(cctx, losing, "cli0", true, true); err != nil {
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

	busyThenFree := func(calls *int) func(string) (runner.TunDevice, error) {
		return func(string) (runner.TunDevice, error) {
			*calls++
			if *calls <= 2 {
				return nil, syscall.EBUSY
			}
			return &fakeTun{name: "cli0"}, nil
		}
	}
	calls := 0
	dev, err := iface.OpenDevice(context.Background(), busyThenFree(&calls), "cli0", true)
	if err != nil || dev == nil {
		t.Errorf("reconnect re-open must ride out two EBUSY answers, got dev=%v err=%v", dev, err)
	}
	if calls != 3 {
		t.Errorf("retries consumed %d attempts, want 3 (two EBUSY, one success)", calls)
	}

	calls = 0
	dev, err = iface.OpenDevice(context.Background(), busyThenFree(&calls), "cli0", false)
	if dev != nil || err == nil {
		t.Errorf("single-attempt path must neither retry nor pretend success: dev=%v err=%v", dev, err)
	}
	if calls != 1 {
		t.Errorf("single-attempt path made %d attempts, want 1", calls)
	}

	permErr := errors.New("no such device")
	calls = 0
	never := func(string) (runner.TunDevice, error) { calls++; return nil, permErr }
	if _, err := iface.OpenDevice(context.Background(), never, "cli0", true); !errors.Is(err, permErr) {
		t.Errorf("a non-EBUSY failure must surface unchanged, got %v", err)
	}
	if calls != 1 {
		t.Errorf("non-EBUSY failure retried %d times, want 1", calls)
	}

	// A genuine conflict (EBUSY for the whole window) reports the busy error
	// rather than hanging or succeeding on a device it never got.
	still := 0
	conflict := func(string) (runner.TunDevice, error) { still++; return nil, syscall.EBUSY }
	if dev, err := iface.OpenDevice(context.Background(), conflict, "cli0", true); dev != nil || !errors.Is(err, syscall.EBUSY) {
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

	cc, err := conf.LoadClientConf(writeGapUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	stdout := &safeBuffer{}
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
	defer cancel()
	if err := iface.UpClient(cctx, cc, stdout, &safeBuffer{}, iface.NewDryRunRunner(stdout), op.open, nil, true); err != nil {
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

// stopIOCloseErrTun models the real device shape: StopIO is a clean no-error
// wake of packet I/O (the destroy is deferred to the session teardown), while
// the final Close — the destroy — fails. The fake must not implement
// runner.IoStoppable at all, or runner.IoStopCloser would return StopIO's nil and the
// Close path below would never be exercised.
type stopIOCloseErrTun struct {
	*fakeTun
	closeErr error
}

func (x *stopIOCloseErrTun) StopIO() error { _ = x.fakeTun.Close(); return nil }

func (x *stopIOCloseErrTun) Close() error { return x.closeErr }

// TestUpClientTeardownFailureExitsNonZero pins the exit-status rule for a
// successful session whose teardown fails: the tun-close error must reach
// the exit status (runner.StageLocal, non-zero), never logged-and-ignored.
//
// Production mutation this test catches: drop the two teardown-failure
// branches in the deferred teardown — the session exits 0 and this
// assertion fails.
func TestUpClientTeardownFailureExitsNonZero(t *testing.T) {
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

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}

	sentinel := errors.New("boom-close")
	xdev := &stopIOCloseErrTun{fakeTun: newFakeTun("cli0"), closeErr: sentinel}
	stderr := &safeBuffer{}
	op := &tunOpener{dev: xdev}
	done, clientCancel := runUpClientAsync(ctx, cc, stderr, iface.NewRecorderRunner(io.Discard), op)
	defer clientCancel()
	waitFor(t, 5*time.Second, "netinfo (session established)", func() bool {
		return strings.Contains(stderr.String(), "netinfo client=alice")
	})
	endCmd <- "eof"
	exit := awaitDone(t, "up client", done)

	if exit == nil {
		t.Fatalf("successful session with a failing device close exited 0:\n%s", stderr.String())
	}
	if !strings.Contains(exit.Error(), "boom-close") {
		t.Errorf("exit = %v, want it to carry the close error %q", exit, sentinel.Error())
	}
	if !strings.Contains(stderr.String(), "up: tun close: err=boom-close") {
		t.Errorf("stderr must carry the close line:\n%s", stderr.String())
	}
}

// TestUpClientDeviceCloseErrorExitsNonZeroThroughJoinedEnd pins the packet
// layer's joined end through runner.ClientSessionEnd: a device without StopIO whose
// Close fails produces a non-nil joined end, and the classifier exits
// non-zero — even with the cancellation the end produced racing in behind it.
//
// Production mutation this test catches: drop the device-close part of
// closeResources (or swallow it in runner.ClientSessionEnd) — the joined end is
// nil and this assertion fails.
func TestUpClientDeviceCloseErrorExitsNonZeroThroughJoinedEnd(t *testing.T) {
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

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}

	sentinel := errors.New("boom-close-joined")
	xdev := newFakeTun("cli0")
	xdev.closeErr = sentinel
	op := &tunOpener{dev: xdev}
	stderr := &safeBuffer{}
	done, clientCancel := runUpClientAsync(ctx, cc, stderr, iface.NewRecorderRunner(io.Discard), op)
	defer clientCancel()
	waitFor(t, 5*time.Second, "netinfo (session established)", func() bool {
		return strings.Contains(stderr.String(), "netinfo client=alice")
	})
	endCmd <- "eof"
	exit := awaitDone(t, "up client", done)

	if exit == nil {
		t.Fatalf("session with a failing device close exited 0:\n%s", stderr.String())
	}
	if !strings.Contains(exit.Error(), "boom-close-joined") {
		t.Errorf("exit = %v, want it to carry the close error %q", exit, sentinel.Error())
	}
}

var (
	errPhysicalPinGone = errors.New(`netconf: ip exit=2: RTNETLINK answers: No such process`)
)

// physicalPinESRCHRunner fails the endpoint-pin delete with ESRCH: what a
// kernel that has already flushed the route answers. Every other command
// passes through the recorder unchanged. The real session flow only invokes
// it through the apply seam, so nothing here executes a command.
type pinESRCHRunner struct {
	inner *iface.RecorderRunner
}

func (r *pinESRCHRunner) Apply(argv []string) error {
	joined := strings.Join(argv, " ")
	if strings.Contains(joined, "route del ") && strings.Contains(joined, "127.0.0.1/32") {
		return errPhysicalPinGone
	}
	return r.inner.Apply(argv)
}

func (r *pinESRCHRunner) Log(argv []string, exitCode int, firstOutputLine string) {
	r.inner.Log(argv, exitCode, firstOutputLine)
}

// TestUndoStackPhysicalPinESRCHIsAchieved is the C2 class: the pin delete
// failing ESRCH is counted as benign on a physical-egress pin, while a live
// TUN addr delete failing the same way stays a real failure; and a EPERM on
// the pin delete stays a real failure.
//
// Production mutation: drop the physical-egress tolerance from the walk —
// every ESRCH pin delete counts as failed, the line is emitted, the exit
// cause is set, and this test goes red.
func TestUndoStackPhysicalPinESRCHIsAchieved(t *testing.T) {
	physicalPinDel := []string{"ip", "route", "del", "127.0.0.1/32", "via", "10.99.0.1", "dev", "ep0"}
	tunAddrDel := []string{"ip", "addr", "del", "10.77.0.2/32", "dev", "cli0"}
	tunRouteDel := []string{"ip", "route", "del", "10.77.0.0/24", "dev", "cli0"}

	t.Run("ESRCH on the physical pin is benign", func(t *testing.T) {
		var buf bytes.Buffer
		rec := iface.NewRecorderRunner(&buf)
		stack := iface.NewUndoStack(rec)
		stack.SetPhysicalEgress("ep0")
		stack.Push(tunAddrDel)
		stack.Push(tunRouteDel)
		stack.Push(physicalPinDel)
		// LIFO: pin(0) -> tunRoute(1) -> addr(2)
		rec.QueueErr(0, errPhysicalPinGone)
		failed, benign := stack.Undo()
		if failed != 0 {
			t.Errorf("failed=%d, want 0: the physical pin is gone, the teardown wanted that", failed)
		}
		if benign != 1 {
			t.Errorf("benign=%d, want 1 (the pin)", benign)
		}
	})

	t.Run("ESRCH on a live TUN route del stays a real failure", func(t *testing.T) {
		var buf bytes.Buffer
		rec := iface.NewRecorderRunner(&buf)
		stack := iface.NewUndoStack(rec)
		stack.SetPhysicalEgress("ep0")
		stack.Push(tunRouteDel)
		// LIFO: tunRoute(0)
		rec.QueueErr(0, errPhysicalPinGone)
		failed, benign := stack.Undo()
		if failed != 1 || benign != 0 {
			t.Errorf("failed=%d benign=%d, want failed=1 benign=0", failed, benign)
		}
	})

	t.Run("ESRCH on a live TUN addr del stays a real failure", func(t *testing.T) {
		var buf bytes.Buffer
		rec := iface.NewRecorderRunner(&buf)
		stack := iface.NewUndoStack(rec)
		stack.SetPhysicalEgress("ep0")
		stack.Push(tunAddrDel)
		rec.QueueErr(0, errPhysicalPinGone)
		failed, benign := stack.Undo()
		if failed != 1 || benign != 0 {
			t.Errorf("failed=%d benign=%d, want failed=1 benign=0", failed, benign)
		}
	})

	t.Run("EPERM on the physical pin stays a real failure", func(t *testing.T) {
		var buf bytes.Buffer
		rec := iface.NewRecorderRunner(&buf)
		stack := iface.NewUndoStack(rec)
		stack.SetPhysicalEgress("ep0")
		stack.Push(physicalPinDel)
		rec.QueueErr(0, errEPerm)
		failed, benign := stack.Undo()
		if failed != 1 || benign != 0 {
			t.Errorf("failed=%d benign=%d, want failed=1 benign=0", failed, benign)
		}
	})

	t.Run("no physical egress configured: ESRCH on the pin stays a failure", func(t *testing.T) {
		var buf bytes.Buffer
		rec := iface.NewRecorderRunner(&buf)
		stack := iface.NewUndoStack(rec)
		stack.Push(physicalPinDel)
		rec.QueueErr(0, errPhysicalPinGone)
		failed, benign := stack.Undo()
		if failed != 1 || benign != 0 {
			t.Errorf("failed=%d benign=%d, want failed=1 benign=0", failed, benign)
		}
	})
}

// TestUpClientCleanEndWithPhysicalPinGone pins the F13 e2e: the endpoint pin
// delete fails ESRCH on a clean session end; the teardown reports no failure,
// the run exits 0 and no undo-incomplete line prints.
func TestUpClientCleanEndWithPhysicalPinGone(t *testing.T) {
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

	// AllowedIPs must carry the endpoint (127.0.0.1) so the per-session
	// endpoint pin is emitted ahead of the routing entries.
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 127.0.0.0/8")
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	cmdLog := &bytes.Buffer{}
	rec := iface.NewRecorderRunner(cmdLog)
	wrapped := &pinESRCHRunner{inner: rec}
	stderr := &safeBuffer{}
	// The egress is a fake: the recorder runs no real command, and the pin
	// undo is the physical-egress route delete this test instruments.
	fakeEgress := func(context.Context, string) (iface.EgressRoute, error) {
		return iface.EgressRoute{Dev: "ep0", Via: "10.99.0.1"}, nil
	}
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	cctx, cancel := context.WithCancel(daemonCtx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- iface.UpClient(cctx, cc, io.Discard, stderr, wrapped, op.open, fakeEgress, false)
	}()
	waitFor(t, 5*time.Second, "the netinfo log line", func() bool {
		return strings.Contains(stderr.String(), "netinfo client=alice")
	})
	cancel()
	exit := awaitDone(t, "up client", done)
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	if exit != nil {
		t.Errorf("up client exit = %v, want 0: the physical pin is gone, the teardown wanted that\nstderr:\n%s", exit, stderr)
	}
	if strings.Contains(stderr.String(), "undo incomplete") {
		t.Errorf("stderr must not blame a clean teardown:\n%s", stderr.String())
	}
}

// TestDownRouteGuardSymmetry pins the down-route finality rule:
// `up`'s guard install (the per-endpoint /32|/128 the route guard emits ahead
// of the first route that carries the endpoint) and `down`'s cleanup (the
// per-endpoint pin deletes) must agree per address family — a guard-false
// run installs no guard routes AND deletes none, a guard-true run installs
// and deletes symmetrically. Each cell drives the dry-run install output
// AND the runDown command list from the same conf, per family and per
// endpoint literal.
func TestDownRouteGuardSymmetry(t *testing.T) {
	t.Run("v4 guard-false: non-default non-carrying routes install nothing, delete nothing", func(t *testing.T) {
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
		cc, err := conf.LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		op := &tunOpener{dev: openTunFake(t, "cli0")}
		stdout := &bytes.Buffer{}
		cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
		defer cancel()
		if err := iface.UpClient(cctx, cc, stdout, &safeBuffer{}, iface.NewRecorderRunner(io.Discard), op.open, nil, true); err != nil {
			t.Fatalf("dry-run exit: %v", err)
		}
		if out := stdout.String(); strings.Contains(out, "route replace 127.0.0.1/32") {
			t.Errorf("guard-false dry-run must not emit the endpoint pin:\n%s", out)
		}

		rec := iface.NewRecorderRunner(io.Discard)
		if err := runDown(confPath, io.Discard, rec); err != nil {
			t.Fatalf("down exit: %v", err)
		}
		want := []string{
			"ip link set cli0 down",
			"ip route del blackhole 10.77.0.0/24 metric 9100",
		}
		if got := cmdLines(rec.Commands()); !equalLines(got, want) {
			t.Errorf("guard-false down deleted:\n got %v\nwant %v", got, want)
		}

		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("v4 guard-true: default route installs the pin, down deletes it symmetrically", func(t *testing.T) {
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

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0")
		cc, err := conf.LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		op := &tunOpener{dev: openTunFake(t, "cli0")}
		stdout := &bytes.Buffer{}
		cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
		defer cancel()
		if err := iface.UpClient(cctx, cc, stdout, &safeBuffer{}, iface.NewRecorderRunner(io.Discard), op.open, nil, true); err != nil {
			t.Fatalf("dry-run exit: %v", err)
		}
		if out := stdout.String(); !strings.Contains(out, "route replace 127.0.0.1/32") {
			t.Errorf("guard-true dry-run must emit the endpoint pin:\n%s", out)
		}

		rec := iface.NewRecorderRunner(io.Discard)
		if err := runDown(confPath, io.Discard, rec); err != nil {
			t.Fatalf("down exit: %v", err)
		}
		want := []string{
			"ip link set cli0 down",
			"ip route del blackhole 0.0.0.0/1 metric 9100",
			"ip route del blackhole 128.0.0.0/1 metric 9100",
			"ip route del 127.0.0.1/32",
			"ip route del 127.0.0.1/32 metric 9100",
		}
		if got := cmdLines(rec.Commands()); !equalLines(got, want) {
			t.Errorf("guard-true down:\n got %v\nwant %v", got, want)
		}

		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("v6 guard-false: non-default non-carrying v6 routes install nothing, delete nothing", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
		installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		defer daemonCancel()
		addr := reserveAddrOn(t, "::1", dualStackUpPortBase)
		sk := makeTestServerKey(t, dir)
		sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}
		daemonDone := startConfServer(t, daemonCtx, sc, addr)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
			"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = fd00::/64")
		cc, err := conf.LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		op := &tunOpener{dev: openTunFake(t, "cli0")}
		stdout := &bytes.Buffer{}
		cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
		defer cancel()
		if err := iface.UpClient(cctx, cc, stdout, &safeBuffer{}, iface.NewRecorderRunner(io.Discard), op.open, nil, true); err != nil {
			t.Fatalf("dry-run exit: %v", err)
		}
		if out := stdout.String(); strings.Contains(out, "route replace") {
			t.Errorf("guard-false dry-run must not emit any endpoint pin:\n%s", out)
		}

		rec := iface.NewRecorderRunner(io.Discard)
		if err := runDown(confPath, io.Discard, rec); err != nil {
			t.Fatalf("down exit: %v", err)
		}
		want := []string{
			"ip link set cli0 down",
			"ip route del blackhole 10.77.0.0/24 metric 9100",
			"ip -6 route del blackhole fd00::/64 metric 9100",
		}
		if got := cmdLines(rec.Commands()); !equalLines(got, want) {
			t.Errorf("guard-false down deleted:\n got %v\nwant %v", got, want)
		}

		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("v6 guard-true: v6 default route installs the /128, down deletes it symmetrically", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClientsDual(t, clients, []testIdentity{alice}, []string{"10.77.0.2"}, []string{"fd00::2"})
		installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		defer daemonCancel()
		addr := reserveAddrOn(t, "::1", dualStackUpPortBase)
		sk := makeTestServerKey(t, dir)
		sc, err := conf.LoadServerConf(sWriteServerConf(t, dir, addr, clients, sk.seedPath, "Address6 = fd00::1/64"))
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}
		daemonDone := startConfServer(t, daemonCtx, sc, addr)

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
			"AllowedIPs = 10.77.0.0/24", "AllowedIPs6 = ::/0")
		cc, err := conf.LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		op := &tunOpener{dev: openTunFake(t, "cli0")}
		stdout := &bytes.Buffer{}
		cctx, cancel := context.WithTimeout(daemonCtx, 10*time.Second)
		defer cancel()
		if err := iface.UpClient(cctx, cc, stdout, &safeBuffer{}, iface.NewRecorderRunner(io.Discard), op.open, nil, true); err != nil {
			t.Fatalf("dry-run exit: %v", err)
		}
		if out := stdout.String(); !strings.Contains(out, "route replace ::1/128") {
			t.Errorf("guard-true dry-run must emit the v6 endpoint pin:\n%s", out)
		}

		rec := iface.NewRecorderRunner(io.Discard)
		if err := runDown(confPath, io.Discard, rec); err != nil {
			t.Fatalf("down exit: %v", err)
		}
		want := []string{
			"ip link set cli0 down",
			"ip route del blackhole 10.77.0.0/24 metric 9100",
			"ip -6 route del blackhole ::/1 metric 9100",
			"ip -6 route del blackhole 8000::/1 metric 9100",
			"ip -6 route del ::1/128",
			"ip -6 route del ::1/128 metric 9100",
		}
		if got := cmdLines(rec.Commands()); !equalLines(got, want) {
			t.Errorf("guard-true down:\n got %v\nwant %v", got, want)
		}

		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})
}
