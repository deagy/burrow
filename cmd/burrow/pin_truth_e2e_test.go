package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
)

// These suites carry the disclosure promise end to end: a client that pins
// through the v2 pin file dials with the full bundle and the daemon reports
// pinned=true in its startup line and status document; a client that opts out
// through the client conf key dials without a pin and is honestly reported as
// pinned=false. The disclosure is the daemon's observation of the handshake
// (whether the client asked for the identity presentation to be omitted, which
// only a full-bundle pin does), never an enforcement.

// writePinFileBytes writes v2 pin-file bytes (0600) and returns the path.
func writePinFileBytes(t *testing.T, dir, name string, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write pin file: %v", err)
	}
	return p
}

// writeRawClientConf writes hand-rolled client conf bytes (0600) and returns
// the path. The shared up_test renderer hardcodes [Server].ServerKey, so
// pin-source variants write their own bytes.
func writeRawClientConf(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write client conf: %v", err)
	}
	return p
}

// waitForAliceRow polls the status document until a row for alice satisfies
// ok, dumping the last document on timeout.
func waitForAliceRow(t *testing.T, sock string, timeout time.Duration, ok func(row runner.StatusSession) bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for {
		body := dialStatusDocument(t, sock)
		snap := parseStatusDocument(t, body)
		last = string(body)
		for i := range snap.Sessions {
			if snap.Sessions[i].Client == "alice" && ok(snap.Sessions[i]) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no alice status row satisfying the condition within %v; last document:\n%s", timeout, last)
		}
	}
}

func TestUpConfPinFileDisclosesPinnedTrue(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
	sk := makeTestServerKey(t, dir)
	sock := statusSocketPath(t, "pintrue.sock")
	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock}, dstderr)

	// A v2 pin file holding the server's full 2,624-byte bundle under its
	// fingerprint — the shape the [Server] Pin key reads.
	bundle, err := auth.ExportClientBundle(sk.seed)
	if err != nil {
		t.Fatalf("export server bundle: %v", err)
	}
	pinPath := writePinFileBytes(t, dir, "server.pins",
		auth.IdentityFingerprint(bundle)+" "+hex.EncodeToString(bundle)+"\n")

	confPath := writeRawClientConf(t, dir, "pin-client.conf", fmt.Sprintf(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = %s\nClientID = alice\nIdentityFile = %s\nPin = %s\n",
		addr, alice.seedPath, pinPath))
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load pinned client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)

	waitFor(t, 5*time.Second, "the netinfo log line", func() bool {
		return strings.Contains(stderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})

	// The client verified its pinned identity before the handshake.
	if !strings.Contains(stderr.String(), "server identity=verified") {
		t.Errorf("client stderr lacks the verified identity line:\n%s", stderr.String())
	}

	// The daemon's startup line carries pinned=true for a full-bundle pin.
	waitFor(t, 5*time.Second, "the pinned startup line", func() bool {
		return strings.Contains(dstderr.String(), "state=active pinned=true")
	})

	// The status row carries the same truth plus the named fingerprints.
	aliceBundle, err := auth.ExportClientBundle(alice.seed)
	if err != nil {
		t.Fatalf("export client bundle: %v", err)
	}
	wantClientFP := auth.IdentityFingerprint(aliceBundle)
	waitForAliceRow(t, sock, 5*time.Second, func(row runner.StatusSession) bool {
		return row.Pinned
	})
	body := dialStatusDocument(t, sock)
	snap := parseStatusDocument(t, body)
	var row runner.StatusSession
	found := false
	for _, s := range snap.Sessions {
		if s.Client == "alice" {
			row, found = s, true
		}
	}
	if !found {
		t.Fatalf("no alice row in %s", body)
	}
	if !row.Pinned {
		t.Error("status row pinned = false, want true (the client pinned the full bundle)")
	}
	if row.Suite != "0x01" {
		t.Errorf("status row suite = %q, want \"0x01\"", row.Suite)
	}
	if row.SigAlg != "ml-dsa-87+ed25519" {
		t.Errorf("status row sig_alg = %q, want \"ml-dsa-87+ed25519\"", row.SigAlg)
	}
	if row.HandshakeBytes <= 0 {
		t.Errorf("status row handshake_bytes = %d, want a positive observed count", row.HandshakeBytes)
	}
	if row.ServerIdentityFingerprint != sk.fingerprint {
		t.Errorf("server_identity_fingerprint = %q, want %q", row.ServerIdentityFingerprint, sk.fingerprint)
	}
	if row.ClientIdentityFingerprint != wantClientFP {
		t.Errorf("client_identity_fingerprint = %q, want %q", row.ClientIdentityFingerprint, wantClientFP)
	}
	if row.KemFingerprint == "" {
		t.Error("kem_fingerprint is empty, want the ephemeral KEM fingerprint")
	}
	if row.KemFingerprint == row.ServerIdentityFingerprint || row.KemFingerprint == row.ClientIdentityFingerprint {
		t.Errorf("kem_fingerprint %q collides with an identity fingerprint", row.KemFingerprint)
	}

	cancel()
	if err := awaitDone(t, "pinned up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

func TestUpConfInsecureUnpinnedDialsAndDisclosesFalse(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
	sk := makeTestServerKey(t, dir)
	sock := statusSocketPath(t, "pinfalse.sock")
	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock}, dstderr)

	// No ServerKey, no Pin, no TrustedFingerprints — only the opt-out. The
	// dial must be admitted, not refused.
	confPath := writeRawClientConf(t, dir, "unpinned-client.conf", fmt.Sprintf(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = %s\nClientID = alice\nIdentityFile = %s\nInsecureUnpinned = true\n",
		addr, alice.seedPath))
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load unpinned client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)

	waitFor(t, 5*time.Second, "the netinfo log line", func() bool {
		return strings.Contains(stderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})
	if !strings.Contains(stderr.String(), "server identity=unpinned") {
		t.Errorf("client stderr lacks the unpinned identity line:\n%s", stderr.String())
	}

	waitFor(t, 5*time.Second, "the unpinned startup line", func() bool {
		return strings.Contains(dstderr.String(), "state=active pinned=false")
	})

	waitForAliceRow(t, sock, 5*time.Second, func(row runner.StatusSession) bool {
		return row.HandshakeBytes > 0
	})
	body := dialStatusDocument(t, sock)
	snap := parseStatusDocument(t, body)
	var row runner.StatusSession
	found := false
	for _, s := range snap.Sessions {
		if s.Client == "alice" {
			row, found = s, true
		}
	}
	if !found {
		t.Fatalf("no alice row in %s", body)
	}
	if row.Pinned {
		t.Error("status row pinned = true, want false (the dial carried no pin)")
	}
	// The fingerprints and suite still report honestly for an unpinned dial:
	// the daemon knows its own identity, the client's ring entry, and the
	// ephemeral key regardless of what the client verified.
	if row.ServerIdentityFingerprint != sk.fingerprint {
		t.Errorf("server_identity_fingerprint = %q, want %q", row.ServerIdentityFingerprint, sk.fingerprint)
	}
	if row.ClientIdentityFingerprint == "" {
		t.Error("client_identity_fingerprint is empty, want the ring bundle fingerprint")
	}
	if row.KemFingerprint == "" {
		t.Error("kem_fingerprint is empty, want the ephemeral KEM fingerprint")
	}
	if row.Suite != "0x01" || row.SigAlg != "ml-dsa-87+ed25519" || row.HandshakeBytes <= 0 {
		t.Errorf("unpinned row lost suite/sig_alg/handshake truth: %+v", row)
	}

	cancel()
	if err := awaitDone(t, "unpinned up client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}
