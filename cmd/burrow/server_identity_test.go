package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deagy/burrow/auth"
)

// server_identity_test.go is the Phase R (T-R03) test surface: the server
// identity key plumbing, the CLI/conf flags that carry it, and the exact
// startup and per-session log lines it produces. The shared helper
// makeTestServerKey mints a fresh server identity for a suite; phaseRAddr
// reserves loopback ports from the Phase R range.
//
// testServerKey holds one minted server identity: the raw seed file the daemon
// signs with, the raw public key file a client pins with, the parsed public
// key, and the SHA-384 fingerprint that must appear in the logs.
type testServerKey struct {
	seedPath    string // 32 raw seed bytes, the --server-key-file value
	pubPath     string // 32 raw public bytes, the --server-key / ServerKey value
	seed        []byte // the raw seed itself, for low-level ServerEstablish sites
	pub         []byte
	fingerprint string // hex SHA-384 of pub
}

// makeTestServerKey mints a fresh 32-byte Ed25519 server identity into dir,
// writes the seed (0600) and the raw public key (0644), and returns everything
// the test needs to serve with it or pin it. The fingerprint is the value the
// daemon and client logs must carry.
func makeTestServerKey(t *testing.T, dir string) testServerKey {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir server key dir: %v", err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("generate server seed: %v", err)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	pub := make([]byte, ed25519.PublicKeySize)
	copy(pub, privateKey.Public().(ed25519.PublicKey))

	seedPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(seedPath, seed, 0o600); err != nil {
		t.Fatalf("write server seed: %v", err)
	}
	pubPath := filepath.Join(dir, "server.pub")
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatalf("write server public key: %v", err)
	}
	return testServerKey{
		seedPath:    seedPath,
		pubPath:     pubPath,
		seed:        seed,
		pub:         pub,
		fingerprint: auth.IdentityFingerprint(pub),
	}
}

// phaseRAddr reserves a port from the Phase R identity range 20400-20499,
// following the phasePAddr / phaseQAddr allocation pattern.
var phaseRPort int32

func phaseRAddr(t *testing.T) string {
	t.Helper()
	for i := 0; i < 100; i++ {
		port := 20400 + int(atomic.AddInt32(&phaseRPort, 1)%100)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		ln.Close()
		time.Sleep(20 * time.Millisecond)
		return addr
	}
	t.Fatal("no free port in 20400-20499")
	return ""
}

// identityLineRe matches the exact single per-session server-identity line
// the client emits, with the state captured for the assertion.
var identityLineRe = regexp.MustCompile(`(?m)^server identity=(verified|unpinned) fingerprint=([0-9a-f]{96})$`)

// countIdentityLines returns how many server-identity lines are in log and the
// captured (state, fingerprint) of the first, failing the test if there is not
// exactly one. AC-R7: both dial paths log exactly one such line.
func countIdentityLines(t *testing.T, log string) (state, fingerprint string) {
	t.Helper()
	m := identityLineRe.FindAllStringSubmatch(log, -1)
	if len(m) != 1 {
		t.Fatalf("expected exactly one server-identity line, got %d in:\n%s", len(m), log)
	}
	return m[0][1], m[0][2]
}

// TestServeV2RequiresServerKey checks that --handshake v2 serve refuses to
// start without --server-key-file, and that the refusal happens before the
// listener binds: a connection to the address is refused, not accepted.
func TestServeV2RequiresServerKey(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	addr := phaseRAddr(t)

	stderr := &safeBuffer{}
	err := runContext(context.Background(), []string{
		"serve", "--daemon", "--handshake", "v2", "--addr", addr,
		"--client-key-file", clients,
	}, strings.NewReader(""), &safeBuffer{}, stderr)
	if err == nil || !strings.Contains(err.Error(), "--server-key-file") {
		t.Fatalf("err = %v, want it to name --server-key-file", err)
	}

	// The address must still be free: a connection attempt is refused because
	// the daemon never bound.
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		c, derr := net.Dial("tcp", addr)
		if derr == nil {
			_ = c.Close()
			t.Fatalf("connection to %s succeeded; the daemon bound before validating --server-key-file", addr)
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestServerKeyFlagRejectedUnderV1 checks the v1 rejection messages name the
// specific flag, for both the serve and dial side.
func TestServerKeyFlagRejectedUnderV1(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"serve server-key-file under v1",
			[]string{"serve", "--daemon", "--handshake", "v1", "--addr", "127.0.0.1:20450", "--seed", "abcd", "--server-key-file", "/nope.key"},
			"--server-key-file requires --handshake v2"},
		{"dial server-key under v1",
			[]string{"dial", "--handshake", "v1", "--addr", "127.0.0.1:20450", "--seed", "abcd", "--server-key", "/nope.pub"},
			"--server-key requires --handshake v2"},
	}
	for _, tc := range cases {
		err := runContext(ctx, tc.args, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to contain %q", tc.name, err, tc.want)
		}
	}
}

// TestServerIdentityStdioMode drives a full CLI stdio v2 session with a pinned
// client: the daemon logs its server-key fingerprint at startup, the client
// logs exactly one verified identity line with that fingerprint, and neither
// log leaks the seed.
func TestServerIdentityStdioMode(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	addr := phaseRAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dstderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, strings.NewReader("down-stream"), &safeBuffer{}, dstderr)
	// The daemon's startup fingerprint line names the configured server key.
	waitFor(t, 5*time.Second, "the daemon server-key line", func() bool {
		return strings.Contains(dstderr.String(), "daemon server-key fingerprint="+sk.fingerprint+"\n")
	})

	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(ctx, []string{"dial", "--handshake", "v2", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--server-key", sk.pubPath},
			strings.NewReader("up-stream"), io.Discard, cstderr)
	}()
	waitFor(t, 5*time.Second, "the client identity line", func() bool {
		return strings.Contains(cstderr.String(), "server identity=verified fingerprint="+sk.fingerprint+"\n")
	})

	// Exactly one identity line on the client.
	state, fp := countIdentityLines(t, cstderr.String())
	if state != "verified" || fp != sk.fingerprint {
		t.Errorf("client identity line = (%s, %s), want (verified, %s)", state, fp, sk.fingerprint)
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	<-cdone

	// No raw seed material in either log.
	assertNoSeedLeak(t, "daemon log", []byte(dstderr.String()), alice.seed)
	assertNoSeedLeak(t, "client log", []byte(cstderr.String()), alice.seed)
}

// TestServerIdentityUnpinned checks the flag-path dial with no --server-key
// logs exactly one unpinned identity line carrying the server's fingerprint.
func TestServerIdentityUnpinned(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	addr := phaseRAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dstderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, strings.NewReader(""), &safeBuffer{}, dstderr)
	waitFor(t, 5*time.Second, "the daemon server-key line", func() bool {
		return strings.Contains(dstderr.String(), "daemon server-key fingerprint="+sk.fingerprint+"\n")
	})

	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(ctx, []string{"dial", "--handshake", "v2", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath},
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
	<-cdone
}

// attackerV2Server accepts one v2 client and runs auth.ServerEstablish signed
// by seed, then holds the session open so a pinned client that rejects the
// proof fails at ClientEstablish (before the tunnel handshake).
func attackerV2Server(t *testing.T, ctx context.Context, addr, clientsPath string, seed []byte) {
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
		go func() {
			defer nc.Close()
			sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{
				KeyRing:              keyRing,
				Timeout:              5 * time.Second,
				ServerPrivateKeySeed: seed,
			})
			if err != nil {
				return
			}
			// Hold the session open; never write tunnel traffic, so a client
			// that accepts the proof would sit in its handshake, and one that
			// rejects it has already failed ClientEstablish.
			auth.Zeroize(sess)
			<-ctx.Done()
		}()
	}()
}

func TestServerIdentityPinnedRejectsAttacker(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	attacker := makeTestServerKey(t, filepath.Join(dir, "attacker"))
	victim := makeTestServerKey(t, filepath.Join(dir, "victim"))

	addr := phaseRAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attackerV2Server(t, ctx, addr, clients, attacker.seed)

	// The pinned client expects victim.pub, but the attacker signs with its own
	// key: ClientEstablish must fail with an identity mismatch.
	cstderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--handshake", "v2", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--server-key", victim.pubPath},
		strings.NewReader(""), io.Discard, cstderr)
	if err == nil {
		t.Fatalf("pinned client accepted an attacker proof")
	}
	if !strings.Contains(err.Error(), "server identity mismatch") {
		t.Fatalf("err = %v, want it to name a server identity mismatch", err)
	}
	// A rejected session never establishes, so it logs no identity line.
	if identityLineRe.MatchString(cstderr.String()) {
		t.Errorf("a rejected session must not log an identity line: %q", cstderr.String())
	}
}

func TestServerIdentityUnpinnedAcceptsAttacker(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	attacker := makeTestServerKey(t, filepath.Join(dir, "attacker"))

	addr := phaseRAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attackerV2Server(t, ctx, addr, clients, attacker.seed)

	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(ctx, []string{"dial", "--handshake", "v2", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath},
			strings.NewReader("never-read"), io.Discard, cstderr)
	}()
	waitFor(t, 5*time.Second, "the unpinned attacker identity line", func() bool {
		return strings.Contains(cstderr.String(), "server identity=unpinned fingerprint="+attacker.fingerprint+"\n")
	})
	state, fp := countIdentityLines(t, cstderr.String())
	if state != "unpinned" || fp != attacker.fingerprint {
		t.Errorf("client identity line = (%s, %s), want (unpinned, %s)", state, fp, attacker.fingerprint)
	}
	cancel()
	<-cdone
}

// TestServerIdentityNoKeyMaterial confirms neither the daemon startup line nor
// the client session line leaks the raw server seed (bytes or hex) or the
// client identity seed. The fingerprint is permitted; the seeds are not.
func TestServerIdentityNoKeyMaterial(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	addr := phaseRAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, strings.NewReader(""), &safeBuffer{}, dstderr)
	waitFor(t, 5*time.Second, "the daemon server-key line", func() bool {
		return strings.Contains(dstderr.String(), "daemon server-key fingerprint=")
	})
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(ctx, []string{"dial", "--handshake", "v2", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--server-key", sk.pubPath},
			strings.NewReader(""), io.Discard, cstderr)
	}()
	waitFor(t, 5*time.Second, "the verified identity line", func() bool {
		return strings.Contains(cstderr.String(), "server identity=verified fingerprint=")
	})

	assertNoSeedLeak(t, "daemon log", []byte(dstderr.String()), alice.seed)
	assertNoSeedLeak(t, "client log", []byte(cstderr.String()), alice.seed)
	assertNoSeedLeakBytes(t, "daemon log", []byte(dstderr.String()), sk.seed)
	assertNoSeedLeakBytes(t, "client log", []byte(cstderr.String()), sk.seed)

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	<-cdone
}

// TestConfServerIdentityKeys covers the conf keys T-R03 adds: [Server].ServerKey
// on the client shape and [Daemon].ServerKeyFile on the server shape, each
// required, and each captured onto the authFlags the flows read.
func TestConfServerIdentityKeys(t *testing.T) {
	t.Run("client parses and captures ServerKey", func(t *testing.T) {
		path := writeConf(t, "c.conf", "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = /k/alice.key\nServerKey = /k/server.pub\n[Interface]\nTun = burrow0\n")
		cc, err := LoadClientConf(path)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if cc.auth.serverKey != "/k/server.pub" {
			t.Errorf("serverKey = %q, want /k/server.pub", cc.auth.serverKey)
		}
	})
	t.Run("client requires ServerKey", func(t *testing.T) {
		path := writeConf(t, "c.conf", "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = /k/alice.key\n[Interface]\nTun = burrow0\n")
		_, err := LoadClientConf(path)
		if err == nil || !strings.Contains(err.Error(), "ServerKey is required") {
			t.Fatalf("err = %v, want ServerKey is required", err)
		}
	})
	t.Run("server parses and captures ServerKeyFile", func(t *testing.T) {
		path := writeConf(t, "s.conf", "[Daemon]\nListen = b:5000\nClientKeyFile = /k/clients.json\nServerKeyFile = /k/server.key\n[Interface]\nTun = burrow0\nAddress = 10.77.0.1/24\n")
		sc, err := LoadServerConf(path)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if sc.auth.serverKeyFile != "/k/server.key" {
			t.Errorf("serverKeyFile = %q, want /k/server.key", sc.auth.serverKeyFile)
		}
	})
	t.Run("server requires ServerKeyFile", func(t *testing.T) {
		path := writeConf(t, "s.conf", "[Daemon]\nListen = b:5000\nClientKeyFile = /k/clients.json\n[Interface]\nTun = burrow0\nAddress = 10.77.0.1/24\n")
		_, err := LoadServerConf(path)
		if err == nil || !strings.Contains(err.Error(), "ServerKeyFile is required") {
			t.Fatalf("err = %v, want ServerKeyFile is required", err)
		}
	})
}

// assertNoSeedLeakBytes is the raw-server-seed twin of assertNoSeedLeak: it
// scans for the server identity seed in raw and hex form (it is the secret the
// daemon signs proofs with and must never appear in a log).
func assertNoSeedLeakBytes(t *testing.T, name string, log, seed []byte) {
	t.Helper()
	if len(seed) == 0 {
		t.Fatal("the seed must not be empty")
	}
	if strings.Contains(string(log), string(seed)) {
		t.Errorf("%s contains the raw server seed bytes", name)
	}
	if strings.Contains(string(log), hex.EncodeToString(seed)) {
		t.Errorf("%s contains the hex encoded server seed", name)
	}
}
