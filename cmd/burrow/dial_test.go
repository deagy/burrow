package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/testutil"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// dial_pin_test.go pins the server-identity pin requirement: every authenticated
// dial — stdio or --tun — without a server identity pin is refused with a named
// error and a hint, and --insecure-unpinned restores the prior unpinned
// behavior (byte-identical identity line).

// TestDialTunRequiresPin pins the refusal: --tun with no --server-key fails
// before any connection, naming the flag, the missing pin, and the opt-out.
func TestDialTunRequiresPin(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)

	err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0"},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("an unpinned --tun dial was accepted")
	}
	msg := err.Error()
	for _, want := range []string{"an authenticated dial requires a pinned server identity", "--server-key", "--insecure-unpinned", "[Server] InsecureUnpinned"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal missing %q: %v", want, err)
		}
	}
	// The refusal happens before the socket opens: the dead address is never
	// reached, so the error is not a connection error.
	if strings.Contains(msg, "connection refused") {
		t.Errorf("the refusal happened after connecting, not before: %v", err)
	}
}

// TestDialTunInsecureUnpinnedProceeds pins that --insecure-unpinned clears the
// gate: the dial proceeds past validation to the (dead) socket and fails there,
// not at the pin check.
func TestDialTunInsecureUnpinnedProceeds(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)

	err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("expected the dial to fail at the dead socket")
	}
	if strings.Contains(err.Error(), "pinned server identity") {
		t.Errorf("--insecure-unpinned was not honored: %v", err)
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("dial did not reach the connect stage as expected: %v", err)
	}
}

// TestDialTunPinnedProceeds pins that a --tun dial with --server-key clears the
// gate without needing --insecure-unpinned.
func TestDialTunPinnedProceeds(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, teardownRevocationPortBase)

	err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", sk.pubPath},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("expected the dial to fail at the dead socket")
	}
	if strings.Contains(err.Error(), "pinned server identity") {
		t.Errorf("a pinned --tun dial was refused: %v", err)
	}
}

// TestStdioDialRequiresPin pins that the pin requirement covers the stdio
// authenticated dial too: no --server-key and no --insecure-unpinned is refused
// before any connection, with the same named error as the --tun shape.
func TestStdioDialRequiresPin(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)

	err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("an unpinned stdio dial was accepted")
	}
	msg := err.Error()
	for _, want := range []string{"an authenticated dial requires a pinned server identity", "--server-key", "--insecure-unpinned", "[Server] InsecureUnpinned"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal missing %q: %v", want, err)
		}
	}
	if strings.Contains(msg, "connection refused") {
		t.Errorf("the refusal happened after connecting, not before: %v", err)
	}
}

// TestStdioDialUnpinnedProceeds pins the two ways a stdio authenticated dial
// still proceeds unpinned-or-pinned past the gate: --insecure-unpinned and a
// real --server-key both reach the (dead) socket instead of the pin check.
func TestStdioDialUnpinnedProceeds(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"insecure-unpinned", []string{"--insecure-unpinned"}},
		{"pinned", []string{"--server-key", sk.pubPath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := reserveAddr(t, teardownRevocationPortBase)
			args := append([]string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath}, tc.args...)
			err := runContext(context.Background(), args,
				strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
			if err == nil {
				t.Fatal("expected the dial to fail at the dead socket")
			}
			if strings.Contains(err.Error(), "pinned server identity") {
				t.Errorf("%s was not honored: %v", tc.name, err)
			}
			if !strings.Contains(err.Error(), "connection refused") {
				t.Errorf("dial did not reach the connect stage as expected: %v", err)
			}
		})
	}
}

// TestDialTunInsecureUnpinnedLine proves the opt-out restores today's behavior
// end to end: an authenticated --tun dial with --insecure-unpinned against a
// real daemon logs exactly one byte-identical unpinned identity line carrying
// the server's fingerprint.
func TestDialTunInsecureUnpinnedLine(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, teardownRevocationPortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dstderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath},
		strings.NewReader(""), &safeBuffer{}, dstderr)
	waitFor(t, 5*time.Second, "the daemon server-key line", func() bool {
		return strings.Contains(dstderr.String(), "daemon server-key fingerprint="+sk.fingerprint+"\n")
	})

	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
			strings.NewReader("never-read"), io.Discard, cstderr)
	}()
	waitFor(t, 5*time.Second, "the unpinned identity line", func() bool {
		return strings.Contains(cstderr.String(), "server identity=unpinned fingerprint="+sk.fingerprint+"\n")
	})
	state, fp := countIdentityLines(t, cstderr.String())
	if state != "unpinned" || fp != sk.fingerprint {
		t.Errorf("client identity line = (%s, %s), want (unpinned, %s)", state, fp, sk.fingerprint)
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	// The client's own exit status is not what this test pins — the identity
	// line above is. The --tun client may exit with a TUN error once the line
	// is logged, because TUN teardown races the session it is tearing down.
	// Recorded rather than discarded so a red run here is readable at all.
	if err := <-cdone; err != nil {
		t.Logf("--tun client exited with %v (tolerated: the identity line is the assertion)", err)
	}
}

// TestDialTunPinnedMatrix pins the full pin matrix on the packet plane against
// one real pinned daemon: a real --tun client carrying the correct --server-key
// verifies the server identity and establishes the session (one verified line,
// session active), and the same --tun client with the wrong --server-key fails
// ClientEstablish with the byte-identical auth mismatch line and logs no
// identity line. The stdio-path wrong-pin twin already ships as
// TestServerIdentityPinnedRejectsAttacker; this adds the packet-plane shape.
func TestDialTunPinnedMatrix(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	wrong := makeTestServerKey(t, filepath.Join(dir, "wrong"))
	srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv, cli)

	addr := reserveAddr(t, teardownRevocationPortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, dstderr)

	// (a) correct pin: the session establishes and logs one verified line.
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", sk.pubPath},
			strings.NewReader("never-read"), io.Discard, cstderr)
	}()
	waitFor(t, 5*time.Second, "the pinned packet session", func() bool {
		return strings.Contains(dstderr.String(), "state=active")
	})
	if state, fp := countIdentityLines(t, cstderr.String()); state != "verified" || fp != sk.fingerprint {
		t.Errorf("pinned client identity line = (%s, %s), want (verified, %s)", state, fp, sk.fingerprint)
	}

	// (b) wrong pin: the proof is rejected at ClientEstablish, before any
	// session. --server-key carries the 32-byte Ed25519 element, so the pin
	// compares against the presented bundle's element half and the refusal
	// names the element mismatch line with both element fingerprints.
	wstderr := &safeBuffer{}
	werr := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", wrong.pubPath},
		strings.NewReader("never-read"), io.Discard, wstderr)
	want := "auth: server identity element mismatch: pinned " +
		auth.IdentityFingerprint(wrong.pub) + ", presented " + auth.IdentityFingerprint(sk.pub)
	if werr == nil || !strings.Contains(werr.Error(), want) {
		t.Fatalf("wrong-pin dial err = %v, want it to contain the byte-identical line %q", werr, want)
	}
	if identityLineRe.MatchString(wstderr.String()) {
		t.Errorf("a rejected session must not log an identity line: %q", wstderr.String())
	}

	cancel()
	// Same tolerance as the unpinned twin above: this test pins the identity
	// line and the session, both asserted above, and the client's exit after
	// cancel can carry a TUN error from the fake device closing under it.
	if err := <-cdone; err != nil {
		t.Logf("pinned --tun client exited with %v (tolerated: session and identity line are the assertions)", err)
	}
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// pin_test.go pins the two identity-pinning rules that live INSIDE the
// reconnect loop (the flag-gate half lives in dial_pin_test.go), plus the
// per-session transport watcher whose leak the same restructure fixed:
//
//   - the first session's server identity is the pin for every later attempt
//     of the process, so a reconnect onto a different server is terminal;
//   - that bound must not fire when the identity does not change;
//   - the force-close watcher retires with the session that owns the
//     transport instead of parking on the process context.

// TestReconnectRefusesChangedServerIdentity drives the drift rule end to end:
// an unpinned authenticated stdio client establishes session 1 against server
// identity A, truncation triggers an attempt, and the attempt that reaches the
// same address but meets identity B must end the client — not reconnect onto
// it — naming both fingerprints and exiting 1.
func TestReconnectRefusesChangedServerIdentity(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	skA := makeTestServerKey(t, dir)
	skB := makeTestServerKey(t, filepath.Join(dir, "b"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, opsIdentityPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: skA,
		switchAt: 2, sk2: skB, // session 2 onward presents B
		marker: "s", readUp: true, end: make(chan string, 1),
	})
	srv.start()

	stdin, stdinW := io.Pipe()
	defer func() { _ = stdinW.Close() }()
	stdout, stderr := &safeBuffer{}, &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
			"--keepalive", "60ms", "--dead-timeout", "30s", "--reconnect", "5"},
			stdin, stdout, stderr)
	}()

	waitFor(t, 5*time.Second, "session 1 active against identity A", func() bool {
		return strings.Contains(stderr.String(), "server identity=unpinned fingerprint="+skA.fingerprint) &&
			srv.ready.Load() >= 1
	})

	// Kill session 1 raw: the attempt is scheduled and lands on the same
	// address, where the server now presents B.
	srv.end <- "truncate"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(15 * time.Second):
		t.Fatalf("dial never ended; the identity change was not terminal; log:\n%s", stderr.String())
	}
	want := "server identity changed between sessions: first session saw " + skA.fingerprint +
		", this attempt presented " + skB.fingerprint
	if exit == nil || !strings.Contains(exit.Error(), want) {
		t.Fatalf("exit = %v, want it to name the identity change %q\n%s", exit, want, stderr.String())
	}
	if exitCode(exit) != 1 {
		t.Errorf("exit code = %d, want 1 (terminal): %v", exitCode(exit), exit)
	}
	log := stderr.String()
	// The refusal is terminal: the attempt was scheduled, but no session 2
	// was ever accepted, and the run must not keep grinding through the
	// remaining budget.
	if got := strings.Count(log, "reconnect ok "); got != 0 {
		t.Errorf("reconnect-ok lines = %d, want 0 (the changed identity never becomes a session):\n%s", got, log)
	}
	if srv.sessions.Load() != 2 {
		t.Errorf("server sessions = %d, want exactly 2 (the drift check fires before the tunnel handshake):\n%s", srv.sessions.Load(), log)
	}
	if got := strings.Count(log, "reconnect attempt="); got > 2 {
		t.Errorf("attempt lines = %d, want the drift to end the loop early:\n%s", got, log)
	}
}

// TestReconnectSameIdentityNotRefused is the control for the drift bound: with
// one stable server identity, reconnect proceeds exactly as before — the
// refusal line never appears, both sessions log the same fingerprint, and the
// clean end still exits 0. Removing the drift check cannot reddened this test;
// making it fire on equal fingerprints does.
func TestReconnectSameIdentityNotRefused(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, opsIdentityPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		marker: "s", readUp: true, end: make(chan string, 1),
	})
	srv.start()

	stdin, stdinW := io.Pipe()
	stdout, stderr := &safeBuffer{}, &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
			"--keepalive", "60ms", "--dead-timeout", "30s", "--reconnect", "3"},
			stdin, stdout, stderr)
	}()

	waitFor(t, 5*time.Second, "session 1 active", func() bool { return srv.ready.Load() >= 1 })
	srv.end <- "truncate"
	waitFor(t, 10*time.Second, "session 2 established on the same identity", func() bool {
		return strings.Contains(stderr.String(), "reconnect ok attempt=1/3 session=") &&
			srv.ready.Load() >= 2
	})

	_ = stdinW.Close()
	waitFor(t, 5*time.Second, "the server saw the client's stream end at EOF", func() bool {
		return srv.upEOF.Load() >= 1
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 (same identity reconnects and ends clean)\n%s", exit, stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "server identity changed between sessions") {
		t.Errorf("the drift bound fired on an unchanged identity:\n%s", log)
	}
	if got := strings.Count(log, "server identity=unpinned fingerprint="+sk.fingerprint); got != 2 {
		t.Errorf("identity lines for %s = %d, want exactly 2 (both sessions):\n%s", sk.fingerprint, got, log)
	}
}

// countingTransport records force-closes and lets the test observe them.
type countingTransport struct {
	closes chan struct{}
}

func (c *countingTransport) CloseTransport() error {
	select {
	case c.closes <- struct{}{}:
	default:
	}
	return nil
}

// TestTransportWatchersRetireWithSessions pins the watcher fix directly: a
// reconnect loop's process context is cancelled only when the process ends, so
// a force-close watcher that watches only ctx is one leaked goroutine per
// attempt, unbounded by the --reconnect budget. runner.CloseTransportOnContext binds
// the watcher to the session instead: after every session's stop has run, the
// watcher goroutines are gone even though ctx was never cancelled. Restoring
// the old bare `go func(){ <-ctx.Done(); close() }()` reddens this test.
func TestTransportWatchersRetireWithSessions(t *testing.T) {
	const sessions = 50
	ctx := context.Background() // never cancelled: the reconnect loop's reality

	// The settle bound is generous on purpose (it lives in the helper's slack
	// argument): unrelated runtime goroutines come and go under the slack,
	// while 50 parked watchers never leave on their own. The bound is also
	// what reddens the check — a leaked watcher is a surplus past it, not a
	// silent pass.
	testutil.Check(t, 5*time.Second, sessions/5, func() {
		stops := make([]func(), 0, sessions)
		for i := 0; i < sessions; i++ {
			tr := &countingTransport{closes: make(chan struct{}, 1)}
			stops = append(stops, runner.CloseTransportOnContext(ctx, tr))
		}
		for _, stop := range stops {
			stop()
		}
	})

	// The cancellation half still works: a watcher armed on a live ctx closes
	// the transport when ctx ends, and a stop() before cancellation means the
	// session's own teardown owns the close (no stray force-close).
	tr := &countingTransport{closes: make(chan struct{}, 1)}
	stop := runner.CloseTransportOnContext(ctx, tr)
	stop()
	cctx, ccancel := context.WithCancel(context.Background())
	stop2 := runner.CloseTransportOnContext(cctx, tr)
	ccancel()
	select {
	case <-tr.closes:
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not force-close the transport")
	}
	stop2()
	// Already stopped + already cancelled: the close runs eagerly.
	tr3 := &countingTransport{closes: make(chan struct{}, 1)}
	dctx, dcancel := context.WithCancel(context.Background())
	dcancel()
	_ = runner.CloseTransportOnContext(dctx, tr3)
	select {
	case <-tr3.closes:
	case <-time.After(time.Second):
		t.Fatal("a pre-cancelled ctx must close the transport before returning")
	}
}

// reconnect_test.go pins the reconnect engine and policy surface: the attempt
// schedule (exponential, capped at 30 s, fully jittered from crypto/rand) and
// the 600 s survival reset, the three pinned log lines byte-exact with no
// key material in them (the unit half — the e2e half lands with the
// wiring lane), and the policy surface: the 0..1000 bound, the
// [Tunnel] Reconnect conf key, the flag-vs-conf disagreement refusal, and the
// refusal of --reconnect on paths that have no authenticated session to
// reconnect.

// TestReconnectCLI pins the bound rule at the CLI seam: the bound is enforced pre-dial on
// both client commands, --reconnect is refused on the unauthenticated one-shot
// stdio dial and on serve, an up run on a server conf is refused, and a flag
// that disagrees with the conf is refused — always with exit 1, and with no
// reconnect line ever written.
func TestReconnectCLI(t *testing.T) {
	dir := t.TempDir()
	// A real 32-byte Ed25519 seed, so the accepted authenticated dial reaches the
	// socket instead of stopping on the identity.
	identity := filepath.Join(dir, "alice.key")
	seed := bytes.Repeat([]byte{0x2a}, ed25519.SeedSize)
	if err := os.WriteFile(identity, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	serverKey := filepath.Join(dir, "server.pub")
	clientConfPath := filepath.Join(dir, "client.conf")
	serverConfPath := filepath.Join(dir, "server.conf")

	// 127.0.0.1:1 has nothing behind it. A run that reached the socket reports a
	// transport error, which is how the "rejected pre-dial" half of that rule is
	// observed: a refusal case must never contain one.
	const dialReached = "dial tcp"

	clientConfBody := func(body string) string {
		return "[Server]\nEndpoint = 127.0.0.1:1\nClientID = alice\nIdentityFile = " + identity +
			"\nServerKey = " + serverKey + "\n[Interface]\nTun = cli0\n" + body
	}
	if err := os.WriteFile(serverConfPath, []byte("[Daemon]\nListen = 127.0.0.1:1\nClientKeyFile = "+
		filepath.Join(dir, "clients.json")+"\nServerKeyFile = "+serverKey+
		"\n[Interface]\nTun = srv0\nAddress = 10.77.0.1/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		args     []string
		confBody string // non-empty: CONF resolves to a fresh client conf with this [Tunnel] body
		wantErr  string // exact, when non-empty
		contains []string
		accepted bool
		// reconnects marks an accepted case whose engine is ENABLED (a
		// non-zero budget that reaches the socket). Since the engine was wired in, such a
		// run drives the engine for real: its pinned lines are the positive
		// proof the surface was accepted. Accepted cases without it keep the
		// default-off guarantee: an engine that is off logs no reconnect line ever.
		reconnects bool
	}{
		{
			name:    "one-shot stdio dial refused",
			args:    []string{"dial", "--addr", "127.0.0.1:1", "--policy", "plain", "--reconnect", "3"},
			wantErr: runner.ReconnectAuthRequiredMsg,
		},
		{
			name:    "one-shot stdio dial refuses even an explicit 0",
			args:    []string{"dial", "--addr", "127.0.0.1:1", "--policy", "plain", "--reconnect", "0"},
			wantErr: runner.ReconnectAuthRequiredMsg,
		},
		{
			name: "authenticated dial above the bound refused pre-dial",
			args: []string{"dial", "--addr", "127.0.0.1:1", "--client-id", "alice", "--identity-file", identity,
				"--reconnect", "1001"},
			wantErr: "burrow: --reconnect must be 0..1000, got 1001",
		},
		{
			name: "authenticated dial negative refused pre-dial",
			args: []string{"dial", "--addr", "127.0.0.1:1", "--client-id", "alice", "--identity-file", identity,
				"--reconnect", "-1"},
			wantErr: "burrow: --reconnect must be 0..1000, got -1",
		},
		{
			name: "authenticated dial inside the bound is accepted",
			args: []string{"dial", "--addr", "127.0.0.1:1", "--dial-timeout", "1s",
				"--client-id", "alice", "--identity-file", identity, "--reconnect", "5", "--insecure-unpinned"},
			accepted:   true,
			reconnects: true,
			// The run gets all the way to the socket and fails there, which is
			// the proof that the policy surface accepted it.
			contains: []string{"raw dial"},
		},
		{
			name:     "serve refuses the flag outright",
			args:     []string{"serve", "--addr", "127.0.0.1:1", "--policy", "plain", "--reconnect", "3"},
			contains: []string{"unknown flag", "--reconnect"},
		},
		{
			name: "serve --daemon refuses the flag too",
			args: []string{"serve", "--daemon", "--addr", "127.0.0.1:1",
				"--client-key-file", filepath.Join(dir, "clients.json"),
				"--server-key-file", serverKey, "--reconnect", "3"},
			contains: []string{"unknown flag", "--reconnect"},
		},
		{
			name:    "up on a server conf refuses the flag",
			args:    []string{"up", "--reconnect", "2", "SERVER"},
			wantErr: runner.ReconnectClientOnlyMsg,
		},
		{
			name:     "up on a client conf above the bound refused pre-dial",
			args:     []string{"up", "--reconnect", "5000", "CONF"},
			confBody: "",
			wantErr:  "burrow: --reconnect must be 0..1000, got 5000",
		},
		{
			name:     "up flag disagreeing with the conf is refused",
			args:     []string{"up", "--reconnect", "5", "CONF"},
			confBody: "[Tunnel]\nReconnect = 3\n",
			contains: []string{"--reconnect 5", "[Tunnel] Reconnect 3", "conflicts"},
		},
		{
			name:     "up flag equal to the conf is accepted",
			args:     []string{"up", "--reconnect", "5", "CONF"},
			confBody: "[Tunnel]\nReconnect = 5\n",
			accepted: true,
		},
		{
			name:     "up conf-only key is accepted",
			args:     []string{"up", "CONF"},
			confBody: "[Tunnel]\nReconnect = 5\n",
			accepted: true,
		},
		{
			name:     "up flag-only is accepted",
			args:     []string{"up", "--reconnect", "1", "CONF"},
			confBody: "",
			accepted: true,
		},
		{
			name:     "up default is accepted",
			args:     []string{"up", "CONF"},
			confBody: "",
			accepted: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := make([]string, len(tc.args))
			copy(args, tc.args)
			for i, a := range args {
				switch a {
				case "CONF":
					if err := os.WriteFile(clientConfPath, []byte(clientConfBody(tc.confBody)), 0o600); err != nil {
						t.Fatal(err)
					}
					args[i] = clientConfPath
				case "SERVER":
					args[i] = serverConfPath
				}
			}
			var stderr bytes.Buffer
			err := runContext(context.Background(), args, strings.NewReader(""), io.Discard, &stderr)

			if tc.accepted {
				// The accepted cases prove the reconnect surface never refused the
				// run. They still fail (no server behind 127.0.0.1:1, or the
				// pinned key file is absent). A case whose engine is enabled
				// drives it for real once the engine is wired in: its attempt lines and
				// the exhaustion line with the last failure are the proof. Every
				// other accepted case must print no reconnect line at all — the
				// default-off guarantee for an engine that is off.
				for _, leak := range []string{"--reconnect", runner.ReconnectAuthRequiredMsg, runner.ReconnectClientOnlyMsg} {
					if err != nil && strings.Contains(err.Error(), leak) {
						t.Errorf("accepted run reported %q, want no reconnect refusal", err)
					}
				}
				out := stderr.String()
				if tc.reconnects {
					for _, want := range []string{
						"reconnect attempt=1/5 in=",
						"reconnect attempt=5/5 in=",
						"reconnect exhausted attempts=5 last=connect-failed",
					} {
						if !strings.Contains(out, want) {
							t.Errorf("accepted reconnecting run missing %q:\n%s", want, out)
						}
					}
					if strings.Count(out, "reconnect attempt=") != 5 {
						t.Errorf("accepted reconnecting run burned %d attempts, want 5:\n%s",
							strings.Count(out, "reconnect attempt="), out)
					}
				} else if strings.Contains(out, "reconnect ") {
					t.Errorf("accepted run with the engine off logged reconnect lines:\n%s", out)
				}
				for _, sub := range tc.contains {
					if err == nil || !strings.Contains(err.Error(), sub) {
						t.Errorf("accepted run error = %v, want it to reach %q", err, sub)
					}
				}
				return
			}

			if err == nil {
				t.Fatalf("run was accepted, want refusal (%s / %q)", tc.wantErr, tc.contains)
			}
			if got := exitCode(err); got != 1 {
				t.Errorf("exit code = %d, want 1 (%v)", got, err)
			}
			if tc.wantErr != "" && err.Error() != tc.wantErr {
				t.Errorf("error = %q, want %q", err, tc.wantErr)
			}
			for _, sub := range tc.contains {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q does not contain %q", err, sub)
				}
			}
			// Every refusal here is a pre-dial validation refusal: a run that
			// reached the socket reports the socket, not the policy.
			if strings.Contains(err.Error(), dialReached) {
				t.Errorf("the run reached the socket before refusing: %v", err)
			}
		})
	}
}

// TestReconnectFlagIsDocumented keeps the flag discoverable on both client
// commands, in the same shape as the other client lifecycle flags.
func TestReconnectFlagIsDocumented(t *testing.T) {
	for _, cmd := range []string{"dial", "up"} {
		var out bytes.Buffer
		err := runContext(context.Background(), []string{cmd, "--help"}, strings.NewReader(""), io.Discard, &out)
		if code := exitCode(err); code != 0 {
			t.Fatalf("%s --help exit = %d (%v)", cmd, code, err)
		}
		if !strings.Contains(out.String(), "--reconnect") {
			t.Errorf("%s --help does not document --reconnect:\n%s", cmd, out.String())
		}
	}
	// serve never takes it, so its help must not advertise it either.
	var out bytes.Buffer
	if err := runContext(context.Background(), []string{"serve", "--help"}, strings.NewReader(""), io.Discard, &out); exitCode(err) != 0 {
		t.Fatalf("serve --help: %v", err)
	}
	if strings.Contains(out.String(), "--reconnect") {
		t.Errorf("serve help advertises a flag it refuses:\n%s", out.String())
	}
}

// rekeyFatalPeer authenticates one stdio-plane client, completes the tunnel
// handshake, then drains the raw socket without answering a single burrow frame
// (burrow layer dead, TCP alive) — the startHalfOpenServer shape — while
// counting the client's REKEY frames (opcode 0x02, the 9-byte header is
// plaintext). On the truncate command it kills the raw transport with no EOF
// frame, which fails the parked rekey exchange terminally instead of letting it
// burn the 10 s REPLY deadline.
func rekeyFatalPeer(t *testing.T, ctx context.Context, addr, clientsPath string, sk testServerKey,
	endCmd <-chan string, rekeyFrames *atomic.Int64) {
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
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{
			KeyRing: keyRing, KeyRingV2: keyRing.KeyRingV2(), Timeout: 5 * time.Second, ServerPrivateKeySeed: sk.seed, Plane: "",
		})
		if err != nil {
			_ = nc.Close()
			return
		}
		c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
		auth.Zeroize(sess)
		if err != nil {
			_ = nc.Close()
			return
		}
		c.SetHandshakeV4(true)
		if err := c.Handshake(); err != nil {
			_ = nc.Close()
			return
		}
		c.SetSeed(nil)
		// The peer's Conn never reads again, so this drain owns the wire: it can
		// count frames without competing with a frame reader.
		go func() {
			hdr := make([]byte, 9)
			for {
				if _, err := io.ReadFull(nc, hdr); err != nil {
					return
				}
				length := binary.BigEndian.Uint64(hdr[:8])
				if length > 1<<20 {
					return // nothing this peer sends is oversized: framing is off
				}
				if _, err := io.CopyN(io.Discard, nc, int64(length)); err != nil {
					return
				}
				if hdr[8] == 0x02 { // tunnel's opRekey
					rekeyFrames.Add(1)
				}
			}
		}()
		select {
		case <-ctx.Done():
			_ = nc.Close()
		case <-endCmd:
			_ = nc.Close() // raw death, no EOF frame: the parked exchange fails now
		}
	}()
}

// TestRekeyFailureIsTerminal executes the client's terminal rekey-failure path
// (lifecycle.go doRekey's default branch), which was proved dead to
// every test in the repository: a panic injected into that branch left the suite
// green at dcbc071. Deleting the branch, downgrading it to a soft retry, dropping
// its stop(), or misnaming the reason all ship undetected — and forward secrecy
// is what the rotation exists to protect.
//
// The scenario parks a real rekey exchange in flight against a peer that answers
// nothing, then kills that peer's transport: the parked Rekey comes back with a
// terminal error, which is the same default branch a malformed REPLY or a
// failed CONFIRM write takes. The assertions are the contract the branch owns:
// the pinned line exactly once, the reason that drives the exit, the exit itself,
// and no retry (a retrying loop at --rekey 50ms would log many such lines).
//
// The exit is only reachable through the branch: the peer is silent, the client's
// stdin never ends, and nothing here sends a signal, so with the branch neutered
// nothing cancels the session and this test hangs at its own deadline instead.
func TestRekeyFailureIsTerminal(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, rekeyNetinfoPortBase)
	endCmd := make(chan string, 1)
	var rekeyFrames atomic.Int64
	rekeyFatalPeer(t, ctx, addr, clients, sk, endCmd, &rekeyFrames)

	args := []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
		// Rekey fast; keep the liveness bound far outside the test window so the
		// rekey failure is the only cause that can end this session.
		"--rekey", "50ms", "--keepalive", "100ms", "--dead-timeout", "30s"}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, args, blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()
	waitFor(t, 5*time.Second, "the dial line", func() bool {
		return strings.Contains(stderr.String(), "dialing "+addr+" [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n")
	})
	// Observation gate: an INIT is on the wire, so the exchange is parked when
	// its transport is taken away below.
	waitFor(t, 5*time.Second, "a rekey INIT on the wire", func() bool {
		return rekeyFrames.Load() >= 1
	})
	endCmd <- "truncate"

	waitFor(t, 5*time.Second, "the rekey-failed state line", func() bool {
		return strings.Contains(stderr.String(), "client=alice state=rekey-failed err=")
	})

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited after the terminal rekey failure; log:\n%s", stderr.String())
	}
	if exit == nil {
		t.Fatalf("dial exit = 0 after a terminal rekey failure, want exit 1 naming rekey-failed\n%s", stderr.String())
	}
	if code := exitCode(exit); code == 0 {
		t.Fatalf("exitCode(%v) = 0, want 1", exit)
	}
	if got := errString(exit); got != "burrow: session ended by client lifecycle: rekey-failed" {
		t.Errorf("dial exit = %q, want exactly the rekey-failed lifecycle text", got)
	}
	log := stderr.String()
	// The pinned line, exactly once: one failed exchange and no retry, fail
	// closed. A retrying loop would repeat it at the 50 ms tick.
	if got := strings.Count(log, "client=alice state=rekey-failed err="); got != 1 {
		t.Errorf("rekey-failed line count = %d, want exactly 1 (never retry):\n%s", got, log)
	}
	if strings.Contains(log, "client=alice rekey epoch=") {
		t.Errorf("a failed rekey logged a success line:\n%s", log)
	}
	// The recorded reason outranks the truncation the same peer death caused
	// (the documented precedence), so rekey-failed is the only state this
	// session reports.
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "state=") && !strings.Contains(line, "state=rekey-failed") {
			t.Errorf("session reported a state beside rekey-failed: %q\nfull log:\n%s", line, log)
		}
	}
	// And the INIT count stops growing: the exchange was abandoned, not re-issued.
	frozen := rekeyFrames.Load()
	time.Sleep(200 * time.Millisecond)
	if got := rekeyFrames.Load(); got != frozen {
		t.Errorf("rekey INIT frames kept growing after the terminal failure: %d then %d", frozen, got)
	}
}

// respawnServer is the "kill and respawn" fake: one address serving session
// after session, like a daemon that keeps being restarted. Every session runs a
// complete fresh handshake (auth, tunnel, and in packet mode its own
// network-info record carrying the address the test chose for that session
// index), and ends when the test commands it through end. Nothing about a
// previous session survives into the next one — that is the point.
type respawnServer struct {
	t          *testing.T
	ctx        context.Context
	addr       string
	ring       string // client key ring path
	sk         testServerKey
	plane      string // "" stdio | "packet"
	ipFor      func(n int) netip.Addr
	ip6For     func(n int) netip.Addr
	prefix     int
	marker     string // stdio: prefix for one unique stdout line per session
	readUp     bool   // stdio: drain and record each session's up-direction bytes
	countRekey bool   // stdio: raw-drain and count REKEY frames instead
	// closeOnUpEnd (stdio, with readUp): tear the session down the moment its
	// up-direction stream ends — the client half-closed (EOF frame) or the
	// transport died. This is what a real peer does on a half-close, and it is
	// what lets a stdin-fault test observe the forwarder's published error as
	// the session's dominant cause instead of a later liveness-timeout.
	closeOnUpEnd bool

	// switchAt/sk2 let one server present a DIFFERENT identity from session
	// switchAt onward, so a reconnect test can reach the same address and meet
	// a different server identity. Chosen by the atomic session index, so
	// there is no data race on the swap.
	switchAt int // 0: never switch
	sk2      testServerKey

	sessions atomic.Int64 // accepted and established session indexes
	ready    atomic.Int64 // sessions whose handshake (and record) is done
	consumed atomic.Int64 // test-side: sessions already commanded to die
	upEOF    atomic.Int64 // stdio: sessions whose up-direction stream ended at a real EOF
	rekeys   atomic.Int64
	end      chan string // "truncate" | "eof" ends the current session

	mu     sync.Mutex
	upText []string // per-session up-direction text (1-based index padded at 0)
}

func newRespawnServer(t *testing.T, ctx context.Context, s *respawnServer) *respawnServer {
	t.Helper()
	s.mu.Lock()
	s.upText = []string{""}
	s.mu.Unlock()
	return s
}

// start begins accepting. The test controls when the address comes up, which is
// what lets the first dial itself be a reconnectable attempt.
func (s *respawnServer) start() {
	s.t.Helper()
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		s.t.Fatalf("listen: %v", err)
	}
	go func() {
		<-s.ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.session(nc)
		}
	}()
}

func (s *respawnServer) session(nc net.Conn) {
	n := int(s.sessions.Add(1))
	keyRing, err := auth.LoadKeyRing(s.ring)
	if err != nil {
		_ = nc.Close()
		return
	}
	sk := s.sk
	if s.switchAt > 0 && n >= s.switchAt && len(s.sk2.seed) == ed25519.SeedSize {
		sk = s.sk2
	}
	sess, err := auth.ServerEstablish(s.ctx, nc, auth.ServerConfig{
		KeyRing: keyRing, KeyRingV2: keyRing.KeyRingV2(), Timeout: 5 * time.Second, ServerPrivateKeySeed: sk.seed, Plane: s.plane,
	})
	if err != nil {
		_ = nc.Close() // the admission refusal the "rejected" trigger row reads
		return
	}
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
	auth.Zeroize(sess)
	if err != nil {
		_ = nc.Close()
		return
	}
	c.SetHandshakeV4(true)
	if err := c.Handshake(); err != nil {
		_ = nc.Close()
		return
	}
	c.SetSeed(nil)
	if s.plane == "packet" {
		ip := netip.MustParseAddr("10.77.0.2")
		if s.ipFor != nil {
			ip = s.ipFor(n)
		}
		var ip6 netip.Addr
		if s.ip6For != nil {
			ip6 = s.ip6For(n)
		}
		pfx := s.prefix
		if pfx == 0 {
			pfx = 24
		}
		if err := runner.WriteNetinfoRecord(c, ip, ip6, pfx, 0, 1420); err != nil {
			_ = nc.Close()
			return
		}
	}
	if s.marker != "" {
		_, _ = fmt.Fprintf(c, "%s-%d\n", s.marker, n)
	}
	switch {
	case s.readUp:
		// Record each session's up-direction bytes as they arrive, so a test
		// can observe delivery mid-session rather than only at its end, and
		// count the sessions whose stream ended at a real EOF (the client's
		// stdin drained and half-closed) rather than a teardown error.
		go func() {
			buf := make([]byte, 4096)
			for {
				nr, rerr := c.Read(buf)
				s.mu.Lock()
				for len(s.upText) <= n {
					s.upText = append(s.upText, "")
				}
				s.upText[n] += string(buf[:nr])
				s.mu.Unlock()
				if rerr == io.EOF {
					s.upEOF.Add(1)
					if s.closeOnUpEnd {
						// The client half-closed: a real peer ends the session
						// here, so the client's down pump sees the close and
						// runner.Completion runs on the forwarder's published error.
						_ = c.Close()
						_ = nc.Close()
					}
					return
				}
				if rerr != nil {
					if s.closeOnUpEnd {
						_ = c.Close()
						_ = nc.Close()
					}
					return
				}
			}
		}()
	case s.countRekey:
		// Nobody reads the Conn, so this drain owns the wire: it counts REKEY
		// frames (opcode 0x02; the 9-byte header is plaintext) while the
		// client's parked exchange waits for an answer that never comes.
		go func() {
			hdr := make([]byte, 9)
			for {
				if _, err := io.ReadFull(nc, hdr); err != nil {
					return
				}
				length := binary.BigEndian.Uint64(hdr[:8])
				if length > 1<<20 {
					return
				}
				if _, err := io.CopyN(io.Discard, nc, int64(length)); err != nil {
					return
				}
				if hdr[8] == 0x02 {
					s.rekeys.Add(1)
				}
			}
		}()
	}
	s.ready.Add(1)

	select {
	case <-s.ctx.Done():
		_ = c.Close()
		_ = nc.Close()
	case mode := <-s.end:
		switch mode {
		case "truncate": // raw socket death, no EOF frame
			_ = nc.Close()
			<-s.ctx.Done()
			_ = c.Close()
		case "eof": // authenticated EOF frame; the socket stays open
			_ = c.CloseWrite()
			<-s.ctx.Done()
			_ = c.Close()
			_ = nc.Close()
		}
	}
}

func (s *respawnServer) up(n int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < len(s.upText) {
		return s.upText[n]
	}
	return ""
}

// reconnectLineGuard is the key-material guard: a reconnect line, or the refusal line that names
// a refused attempt, carries no long hex blob (no seed, key, or binder
// material). The session id is 32 hex characters, below the blob bound.
var reconnectLineGuard = regexp.MustCompile(`[0-9a-f]{64,}`)

func checkReconnectLineGuard(t *testing.T, log string) {
	t.Helper()
	for _, line := range strings.Split(log, "\n") {
		if (strings.HasPrefix(line, "reconnect ") || strings.Contains(line, " state=rejected ")) &&
			reconnectLineGuard.MatchString(line) {
			t.Errorf("reconnect line leaks a long hex blob: %q", line)
		}
	}
}

// dialLine is the exact per-session dial line a stdio dial writes.
func dialLine(addr string) string {
	return "dialing " + addr + " [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n"
}

// TestStdioTruncateReconnectThenCleanEOF is the truncated-stdio reconnect end-to-end: a stdio
// client with --reconnect whose server dies (raw truncation) mid-session, with
// local stdin still open, reconnects into a full fresh session, keeps feeding
// it from the same stdin in order (nothing swallowed), never repeats
// stdout, and ends 0 on the next session's clean EOF.
func TestStdioTruncateReconnectThenCleanEOF(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		marker: "s", readUp: true, end: make(chan string, 1),
	})
	srv.start()

	stdin, stdinW := io.Pipe()
	stdout, stderr := &safeBuffer{}, &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
			"--keepalive", "60ms", "--dead-timeout", "30s", "--reconnect", "3"},
			stdin, stdout, stderr)
	}()

	waitFor(t, 5*time.Second, "session 1 dialing line", func() bool {
		return strings.Contains(stderr.String(), dialLine(addr)) && srv.ready.Load() >= 1
	})
	// Stdin rides the relay: the chunk must reach session 1's server.
	if _, err := fmt.Fprintln(stdinW, "hello-1"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "hello-1 at the server", func() bool { return strings.Contains(srv.up(1), "hello-1") })

	// Kill the server's socket while the client's stdin is still open: the
	// session ends truncated, the relay parks, and the attempt is scheduled.
	srv.end <- "truncate"
	waitFor(t, 5*time.Second, "the scheduled attempt", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/3 in=") &&
			strings.Contains(stderr.String(), "reason=truncated")
	})
	waitFor(t, 5*time.Second, "session 2 active (fresh dial + ok line)", func() bool {
		return strings.Count(stderr.String(), dialLine(addr)) == 2 &&
			strings.Contains(stderr.String(), "reconnect ok attempt=1/3 session=") &&
			srv.ready.Load() >= 2
	})

	// The relay rule across the gap: the same stdin, in order, delivered to session 2.
	if _, err := fmt.Fprintln(stdinW, "hello-2"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "hello-2 at the new server", func() bool { return strings.Contains(srv.up(2), "hello-2") })

	// Drained stdin: closing stdin must reach the session as a real
	// stream end (the relay's EOF sentinel), not hang the relay and not read as
	// a truncation.
	_ = stdinW.Close()
	waitFor(t, 5*time.Second, "the server saw the client's stream end at EOF", func() bool {
		return srv.upEOF.Load() >= 1
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 (truncated session reconnected, last session ended clean)\n%s", exit, stderr.String())
	}

	log := stderr.String()
	if got := strings.Count(log, "state=truncated"); got != 1 {
		t.Errorf("truncation lines = %d, want exactly 1 (one per dead session):\n%s", got, log)
	}
	if got := strings.Count(log, "reconnect attempt="); got != 1 {
		t.Errorf("attempt lines = %d, want 1:\n%s", got, log)
	}
	if got := strings.Count(log, "reconnect ok "); got != 1 {
		t.Errorf("ok lines = %d, want 1 (the first session never reconnects):\n%s", got, log)
	}
	if strings.Contains(log, "reconnect exhausted") {
		t.Errorf("a successful reconnect reported exhaustion:\n%s", log)
	}
	// No duplicate stdout: every stdout marker arrived exactly once — no reset, no
	// duplication across the session boundary.
	for _, want := range []string{"s-1", "s-2"} {
		if got := strings.Count(stdout.String(), want); got != 1 {
			t.Errorf("stdout marker %s appeared %d times, want exactly 1:\n%s", want, got, stdout.String())
		}
	}
	// And no reconnect or refusal line carried key material.
	checkReconnectLineGuard(t, log)
}

// TestRekeyFailureReconnects is the rekey-failed trigger row end-to-end: a parked
// rekey exchange whose transport dies ends the session terminally for the
// lifecycle (state=rekey-failed, never retried there) but reconnectably for the
// process — a full fresh session, the ok line, and a clean 0 exit after.
func TestRekeyFailureReconnects(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		countRekey: true, end: make(chan string, 1),
	})
	srv.start()

	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
			// Rekey fast; the liveness bound is outside the test window so the
			// rekey failure is the only cause that can end a session.
			"--rekey", "50ms", "--keepalive", "100ms", "--dead-timeout", "30s", "--reconnect", "3"},
			blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()
	waitFor(t, 5*time.Second, "a rekey INIT on the wire", func() bool { return srv.rekeys.Load() >= 1 })
	srv.end <- "truncate" // the parked exchange dies with its transport

	// One kill, two witnesses. The parked rekey exchange fails terminally for the
	// lifecycle (its pinned line, unchanged from the one-session world), and the
	// transport dies mid-exchange so the down pump reports truncation. Both are
	// reconnect rows: `state=rekey-failed` -> yes and
	// `truncated end (state=truncated) / transport error` -> yes —
	// and the pinned line format lets reason= carry either name from the existing
	// vocabulary. Whichever the session loop's classifier observes first names the
	// attempt, per the deliberate decision order in dial.go: a lifecycle
	// reason that exists outranks the truncation the same teardown caused, but the
	// down pump can publish truncation first. So the attempt line's reason is
	// genuinely one of {rekey-failed, truncated} — a race in EMISSION ORDER
	// between two true rows, not an unpinned verdict (observed ~50/50 across
	// repeated runs). What is pinned below so the alternation cannot hide a
	// regression: the reason is exactly that set, named exactly once for
	// attempt=1, and the lifecycle's own client=alice state=rekey-failed line
	// appears at most once and only beside the reason that names it. That line
	// is a third row of the same race, not a second deterministic row: doRekey
	// waits for the REPLY on a ctx derived from the session's, and the
	// session's cancellation and the transport's death are two arms of one
	// select, observed in whichever order the runner schedules them.
	// Cancellation first makes the rekey error wrap context.Canceled, which the
	// lifecycle classifies soft, and a soft rekey failure writes no line at all
	// because the session is already dying under a reason the classifier names.
	// The row that must exist is the attempt row, so that is the row the wait
	// below bounds.
	//
	// The bound is generous on purpose: an attempt-1 delay is a full-jitter
	// draw under a one-second base and the ok row needs a whole fresh session
	// after it, so a tight bound times out on a loaded runner's schedule rather
	// than on a missing row, and a generous bound costs nothing unless the row
	// never lands.
	attempt := regexp.MustCompile(`^reconnect attempt=1/3 in=[0-9.]+s reason=(\S+)$`)
	waitForLog(t, 20*time.Second, "the failed session scheduled an attempt", stderr,
		func(log string) bool { return strings.Contains(log, "reconnect attempt=1/3 in=") })
	waitForLog(t, 20*time.Second, "the reconnected session active", stderr, func(log string) bool {
		return strings.Contains(log, "reconnect ok attempt=1/3 session=") &&
			strings.Count(log, dialLine(addr)) == 2 && srv.ready.Load() >= 2
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 after a successful reconnect\n%s", exit, stderr.String())
	}
	log := stderr.String()
	// The attempt line carries exactly one reason, drawn exactly from the two
	// trigger rows this kill can produce; no third value and no duplicate reason can
	// hide in the alternation.
	var attemptReasons []string
	for _, line := range strings.Split(log, "\n") {
		if m := attempt.FindStringSubmatch(line); m != nil {
			attemptReasons = append(attemptReasons, m[1])
		}
	}
	if got := strings.Count(log, "reconnect attempt="); got != 1 || len(attemptReasons) != 1 {
		t.Fatalf("attempt lines = %d (captured reasons %v), want exactly 1:\n%s", got, attemptReasons, log)
	}
	switch attemptReasons[0] {
	case "rekey-failed", "truncated":
	default:
		t.Errorf("attempt=1 reason=%q, want rekey-failed or truncated (the two trigger rows this kill produces):\n%s", attemptReasons[0], log)
	}
	if got := strings.Count(log, "reconnect ok "); got != 1 {
		t.Errorf("ok lines = %d, want 1 (only the failed session reconnects):\n%s", got, log)
	}
	// The dead session's own vocabulary, unchanged from the one-session world:
	// the lifecycle's rekey-failed line plus its close-time twin, and at most one
	// of each. Exactly one exchange failed, and the reconnected session reported
	// no failure at all. The line is bounded rather than required because it
	// rides the same select as the cancellation: it is there when the lifecycle
	// observed the transport death, and legitimately absent when the session was
	// cancelled out from under the parked exchange. What is required is that it
	// never appears beside a reason that does not name it, and that a run with no
	// rekey row at all ends on the other true trigger this kill produces.
	if got := strings.Count(log, "client=alice state=rekey-failed err="); got > 1 {
		t.Errorf("rekey-failed lines = %d, want at most 1 (only the dead session reports it):\n%s", got, log)
	}
	if got := strings.Count(log, "client=alice state=rekey-failed err="); got == 0 && attemptReasons[0] != "truncated" {
		t.Errorf("attempt=1 reason=%q with no rekey-failed line: the truncation the same teardown caused is the only verdict that stands without it:\n%s", attemptReasons[0], log)
	}
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "state=") &&
			!strings.Contains(line, "state=rekey-failed") && !strings.Contains(line, "state=truncated") {
			t.Errorf("a session reported a state beside the failed rekey and its truncation: %q\n%s", line, log)
		}
	}
	checkReconnectLineGuard(t, log)
}

// TestAuthRefusalIsLoggedAndRetried is the rejected trigger row: a client the
// ring does not know is turned away, and every turn-away is both logged (the
// operator's whole diagnosis) and charged against the budget, with the last
// failure and exit 1 at exhaustion.
func TestAuthRefusalIsLoggedAndRetried(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice) // bob is not in the ring
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	srv.start()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "bob", "--identity-file", alice.seedPath, "--reconnect", "2", "--insecure-unpinned"},
		blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want non-zero (exit 1) after exhausting refusals\n%s", err, stderr.String())
	}
	log := stderr.String()
	if got := strings.Count(log, "client=bob state=rejected err="); got != 3 {
		// One refusal per refused session: the initial session plus the two
		// re-establishments the budget allows.
		t.Errorf("refusal lines = %d, want 3 (the initial session and both attempts):\n%s", got, log)
	}
	if !strings.Contains(log, "reconnect exhausted attempts=2 last=rejected") {
		t.Errorf("missing the pinned exhaustion line naming rejected:\n%s", log)
	}
	if got := strings.Count(log, "reconnect attempt="); got != 2 {
		t.Errorf("attempt lines = %d, want 2:\n%s", got, log)
	}
	// The refused sessions never reached the tunnel layer: no dial line, no
	// state line from the end classifier beside the refusal.
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "dialing ") {
			t.Errorf("a refused client logged a dial line: %q\n%s", line, log)
		}
	}
	checkReconnectLineGuard(t, log)
}

// TestIdentityMismatchIsTerminal is the identity trigger row: a pin that does not
// match the server's proof is a config fact, so the run ends immediately —
// exit 1, zero attempts, no reconnect line ever.
func TestIdentityMismatchIsTerminal(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	otherDir := filepath.Join(dir, "other")
	if err := os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wrong := makeTestServerKey(t, otherDir) // the pin the client holds

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	srv.start()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath,
		"--server-key", wrong.pubPath, "--reconnect", "5"},
		blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want exit 1 (identity mismatch is terminal)\n%s", err, stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "reconnect ") {
		t.Errorf("an identity mismatch burned reconnect attempts:\n%s", log)
	}
	if got := srv.sessions.Load(); got != 1 {
		t.Errorf("the fake served %d connections, want exactly 1 (zero retries):\n%s", got, log)
	}
	if !strings.Contains(err.Error(), "identity") {
		t.Errorf("exit = %v, want it to name the identity failure", err)
	}
}

// TestFirstDialFailureIsRetried pins the ruled behavior that the FIRST dial is an
// attempt like any other. Nothing listens yet; the server comes up while the
// client is backing off, and the run then succeeds.
func TestFirstDialFailureIsRetried(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	// No start(): the address is dark for the first attempts.

	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--reconnect", "6", "--insecure-unpinned"},
			blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()

	waitFor(t, 10*time.Second, "the first scheduled attempt", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/6 in=") &&
			strings.Contains(stderr.String(), "reason=connect-failed")
	})
	srv.start() // the respawned daemon finally answers

	waitFor(t, 10*time.Second, "a reconnected session active", func() bool {
		return strings.Contains(stderr.String(), "reconnect ok attempt=") && srv.ready.Load() >= 1
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 (a late server is no failure to a reconnecting client)\n%s", exit, stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "reconnect exhausted") {
		t.Errorf("the client gave up while the server came up:\n%s", log)
	}
	checkReconnectLineGuard(t, log)
}

// TestExhaustionPinsLastFailure pins the exhaustion shape: the budget spent on
// a server that dies every session, the attempt ladder, the exhaustion line
// naming the last state, exit 1 carrying that last failure, and exactly one
// truncation line per dead session.
func TestExhaustionPinsLastFailure(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	srv.start()
	// Every session dies the moment it is up.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if srv.ready.Load() > srv.consumed.Load() {
				srv.consumed.Add(1)
				select {
				case srv.end <- "truncate":
				case <-ctx.Done():
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
		"--keepalive", "60ms", "--dead-timeout", "30s", "--reconnect", "2"},
		blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want exit 1 carrying the last failure\n%s", err, stderr.String())
	}
	log := stderr.String()
	for _, want := range []string{
		"reconnect attempt=1/2 in=", "reconnect attempt=2/2 in=",
		"reconnect exhausted attempts=2 last=truncated",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("missing pinned line %q:\n%s", want, log)
		}
	}
	// Three dead sessions (first + two attempts), one truncation line each.
	if got := strings.Count(log, "state=truncated"); got != 3 {
		t.Errorf("truncation lines = %d, want 3 (one per dead session):\n%s", got, log)
	}
	// Each of the three dead sessions reached the active state before it was
	// killed, so each attempt that succeeded in establishing one reports it:
	// the ok line names the attempt, never the survival.
	if got := strings.Count(log, "reconnect ok "); got != 2 {
		t.Errorf("ok lines = %d, want 2 (one per re-established session):\n%s", got, log)
	}
	checkReconnectLineGuard(t, log)
}

// TestSignalDuringBackoffExitsZero pins the signal rule: SIGINT (the process context
// ending) while the client is waiting out a backoff interrupts the wait, exits
// 0, and starts no further session.
func TestSignalDuringBackoffExitsZero(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase) // nothing ever listens here

	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--reconnect", "5",
			"--insecure-unpinned"},
			blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()

	// Observation gate: the wait is running (the attempt line names its delay).
	waitFor(t, 10*time.Second, "the scheduled attempt (waiting out its delay)", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/5 in=")
	})
	cancel() // the operator's SIGINT

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("exit = %v, want 0 (a signal during the backoff is a class-3 local close)\n%s", err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the signal never interrupted the backoff wait\n%s", stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "reconnect attempt=2/5") {
		t.Errorf("a signal during the backoff charged another attempt:\n%s", log)
	}
	if strings.Contains(log, "reconnect exhausted") {
		t.Errorf("a signalled exit reported exhaustion:\n%s", log)
	}
}

// TestUpReconnectReappliesNewRecord proves the new-record rule without root: the conf-path
// client reconnects onto a server that assigned a DIFFERENT address, and the
// rebuilt interface is configured from the NEW session's record — the dead
// session's state is undone first (LIFO), then the new address, MTU, and routes
// are applied from the new record, and the pinned ok line names the new one.
func TestUpReconnectReappliesNewRecord(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	srv0, cli0 := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv0, cli0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		plane: "packet",
		// Session 1 owns 10.77.0.2; the respawned server reassigns.
		ipFor: func(n int) netip.Addr {
			if n == 1 {
				return netip.MustParseAddr("10.77.0.2")
			}
			return netip.MustParseAddr("10.99.0.2")
		},
		end: make(chan string, 1),
	})
	srv.start()

	confPath := filepath.Join(dir, "client.conf")
	if err := os.WriteFile(confPath, []byte(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = "+addr+"\nClientID = alice\n"+
			"IdentityFile = "+alice.seedPath+"\nServerKey = "+sk.pubPath+"\n"+
			"[Tunnel]\nReconnect = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if cc.Shared.Reconnect != 2 {
		t.Fatalf("conf Reconnect did not reach the client flags: %+v", cc.Shared)
	}
	// Liveness outside the window so only the test's kills end sessions.
	cc.Life = &conf.Lifecycle{Keepalive: 60 * time.Millisecond, KeepaliveSet: true, DeadTimeout: 30 * time.Second, DeadSet: true}
	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
	defer clientCancel()

	waitFor(t, 5*time.Second, "session 1 configured from its record", func() bool {
		return containsLine(cmdLines(rec.Commands()), "ip addr add 10.77.0.2/32 dev cli0") &&
			strings.Contains(stderr.String(), "netinfo client=alice ip=10.77.0.2")
	})
	// Kill session 1 now that its state is provably applied.
	srv.end <- "truncate"
	waitFor(t, 5*time.Second, "session 2 active with the NEW assignment", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/2 in=") &&
			strings.Contains(stderr.String(), "reconnect ok attempt=1/2 session=") &&
			strings.Contains(stderr.String(), "ip=10.99.0.2 ip6=none") && srv.ready.Load() >= 2
	})
	waitFor(t, 5*time.Second, "the rebuilt interface carries the new address", func() bool {
		return containsLine(cmdLines(rec.Commands()), "ip addr add 10.99.0.2/32 dev cli0")
	})

	srv.end <- "eof"
	var exit error
	select {
	case exit = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("up client never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0\n%s", exit, stderr.String())
	}

	// The rollback ordering, read off the applied-command sequence: the
	// dead session's undo walk (addr del 10.77.0.2) completes BEFORE the new
	// session's state lands (addr add 10.99.0.2).
	cmds := cmdLines(rec.Commands())
	oldAdd := indexLine(cmds, "ip addr add 10.77.0.2/32 dev cli0")
	oldDel := indexLine(cmds, "ip addr del 10.77.0.2/32 dev cli0")
	newAdd := indexLine(cmds, "ip addr add 10.99.0.2/32 dev cli0")
	if oldAdd < 0 || oldDel < 0 || newAdd < 0 {
		t.Fatalf("address commands missing from the applied sequence:\n%s", strings.Join(cmds, "\n"))
	}
	if oldAdd >= oldDel || oldDel >= newAdd {
		t.Errorf("command order: old add=%d, old del=%d, new add=%d — want add < del < add (undo the dead session, then apply the new record):\n%s",
			oldAdd, oldDel, newAdd, strings.Join(cmds, "\n"))
	}
	// The dead session's netinfo line named the old address; the ok line named
	// the new one — never a stale record.
	if got := strings.Count(stderr.String(), "netinfo client=alice"); got != 2 {
		t.Errorf("netinfo lines = %d, want 2 (one per session):\n%s", got, stderr.String())
	}
	checkReconnectLineGuard(t, stderr.String())
}

// TestStdioRelayReadErrorExitsNonZero pins the non-EOF stdin read fix: a non-EOF stdin read
// error under --reconnect must exit non-zero naming the stdin fault, matching
// the engine-off path. The relay records the error sticky and first-wins, and
// closes the pipe with CloseWithError so the session's forwarder sees the real
// fault instead of a polite EOF.
//
// Mutation: drop the readErr sticky (record only eof) → the pipe closes with a
// plain Close, the forwarder sees io.EOF, the session classifies clean, and
// the exit is 0 — this test goes red.
func TestStdioRelayReadErrorExitsNonZero(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, exitHonestyPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
		readUp: true, closeOnUpEnd: true,
	})
	srv.start()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--reconnect", "2", "--insecure-unpinned"},
		errReader{err: syscall.EIO}, io.Discard, stderr)
	if err == nil || exitCode(err) == 0 {
		t.Fatalf("exit = %v, want non-zero naming the stdin fault\n%s", err, stderr.String())
	}
	// The exit must name the stdin fault itself, not a downstream symptom: the
	// error chain carries the real errno (EIO renders as "input/output error").
	if !errors.Is(err, syscall.EIO) {
		t.Errorf("exit = %v, want it to name the stdin fault (EIO)\n%s", err, stderr.String())
	}
}

// indexLine returns the index of the line equal to want, or -1.
func indexLine(lines []string, want string) int {
	for i, l := range lines {
		if l == want {
			return i
		}
	}
	return -1
}

// TestDialAuthSignalRacedHandshakeCleanExit pins the clean-stop contract on
// the authenticated path: a signal racing the tunnel handshake keeps the exit-0
// class (the socket the signal tore down must not surface as a session error),
// while the cause is still named on stderr for an operator with the reconnect
// engine off.
func TestDialAuthSignalRacedHandshakeCleanExit(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)
	keyRing, err := auth.LoadKeyRing(clientsPath)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	sk := makeTestServerKey(t, t.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	addr := ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	accepted := make(chan struct{})
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = nc.Close() }()
		close(accepted)
		_, err = auth.ServerEstablish(ctx, nc, auth.ServerConfig{
			KeyRing:              keyRing,
			KeyRingV2:            keyRing.KeyRingV2(),
			Timeout:              5 * time.Second,
			ServerPrivateKeySeed: sk.seed,
		})
		if err != nil {
			return
		}
		// Stall inside the tunnel handshake: never answer the client.
		<-ctx.Done()
	}()
	loop := runner.NewReconnectLoop(ctx, &runner.ReconnectPolicy{}, "alice", io.Discard)
	var stderr bytes.Buffer
	done := make(chan runner.SessionOutcome, 1)
	go func() {
		done <- dialAuthSession(loop, nil, false, alice.seed, nil, nil, ctx, addr, nil,
			5*time.Second, "aesgcm", "tcp", "", 1400, 0, 0, "alice", 0, 5*time.Second,
			&conf.Tun{}, &conf.Lifecycle{}, "", nil, false, strings.NewReader(""), io.Discard, &stderr)
	}()
	<-accepted
	time.Sleep(300 * time.Millisecond) // let the client reach the stalled handshake
	cancel()
	select {
	case out := <-done:
		if !out.Signal {
			t.Errorf("a signal racing the handshake was not classified as a signal: %+v", out)
		}
		if out.Err != nil {
			t.Errorf("a signal-raced handshake must not surface the write errno as the exit error: %v", out.Err)
		}
		if !strings.Contains(stderr.String(), "last session error: ") {
			t.Errorf("signal-raced handshake printed no named cause line; log = %q", stderr.String())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("dialAuthSession did not end after cancellation during the handshake")
	}
}

// TestDialSignalRacedHandshakeLine pins the M5 record on the plain `dial`
// path: a signal racing a handshake failure prints the cause on stderr and
// still exits 0 (a signal is a clean local close; the cause must not vanish).
func TestDialSignalRacedHandshakeLine(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no tcp listen")
	}
	defer func() { _ = ln.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverSawConn := make(chan struct{})
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = nc.Close() }()
		close(serverSawConn)
		<-ctx.Done() // stall: never answer the client's handshake
	}()
	var stderr bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- dial(ctx, ln.Addr().String(), nil, 0, "plain", "tcp", 0, 0, 0, []byte("seed"), strings.NewReader(""), io.Discard, &stderr)
	}()
	<-serverSawConn
	time.Sleep(200 * time.Millisecond) // the client is now blocked in the handshake read
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("dial = %v, want nil (signal-raced handshake failure exits 0)", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("dial did not end after cancellation during the handshake")
	}
	if !strings.Contains(stderr.String(), "dial: stopped by signal; last session error: ") {
		t.Errorf("signal-raced handshake printed no named cause line; log = %q", stderr.String())
	}
}
