//go:build unix

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// ai4_test.go holds the client pin-generation end-to-end suite: multi-entry
// pin files, SIGUSR1 reload mid-stream, the reloaded generation authorizing
// the next reconnect, legacy formats staying byte-compatible, and pin expiry
// never re-checked at rekey. Port base 23800 is reserved for this file only.

const ai4PortBase = 23800

// ai4Key is one freshly minted server identity: the private seed, the 32-byte
// public element, the full 2,624-byte identity bundle, and the two fingerprint
// families (bundle fingerprint for pin files, element fingerprint for the
// element-pin comparison).
type ai4Key struct {
	seed   []byte
	pub    []byte
	bundle []byte
	fp     string // bundle fingerprint (pin-file lines)
	elemFP string // element fingerprint (element-pin mismatch lines)
}

func ai4MintKey(t *testing.T) ai4Key {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("mint seed: %v", err)
	}
	bundle, err := auth.ExportClientBundle(seed)
	if err != nil {
		t.Fatalf("export bundle: %v", err)
	}
	pub := append([]byte(nil), bundle[len(bundle)-ed25519.PublicKeySize:]...)
	return ai4Key{
		seed:   seed,
		pub:    pub,
		bundle: bundle,
		fp:     auth.IdentityFingerprint(bundle),
		elemFP: auth.IdentityFingerprint(pub),
	}
}

// ai4WriteSeedFile writes the private seed (0600) and returns its path.
func ai4WriteSeedFile(t *testing.T, dir, name string, k ai4Key) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, k.seed, 0o600); err != nil {
		t.Fatalf("write seed file: %v", err)
	}
	return p
}

// ai4WriteElementFile writes the 32-byte public element (0600). The path may
// be rewritten mid-run: that is the reload's input.
func ai4WriteElementFile(t *testing.T, path string, k ai4Key) {
	t.Helper()
	if err := os.WriteFile(path, k.pub, 0o600); err != nil {
		t.Fatalf("write element file: %v", err)
	}
}

// ai4DrainFrames consumes the inbound framed payloads so the peer's own writes
// never block on a full send buffer (mirrors rekeyFatalPeer's drain).
func ai4DrainFrames(nc net.Conn) {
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
	}
}

// ai4ScriptedPeer serves one connection per key, in order: each completes the
// v4 handshake with that key's identity, then waits for its end command (or
// ctx cancellation) before closing the raw transport. The client reconnects
// after every close, so the scripted sequence proves what each NEXT session
// authorizes against.
func ai4ScriptedPeer(t *testing.T, ctx context.Context, addr, clientsPath string,
	keys []ai4Key, endCmds []chan struct{}) {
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
		for i, k := range keys {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{
				KeyRing: keyRing, KeyRingV2: keyRing.KeyRingV2(),
				Timeout: 5 * time.Second, ServerPrivateKeySeed: k.seed, Plane: "",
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
			go ai4DrainFrames(nc)
			select {
			case <-ctx.Done():
				_ = nc.Close()
				return
			case <-endCmds[i]:
				_ = nc.Close()
			}
		}
	}()
}

// TestAI4PinFileTwoEntriesVerifySecondAndReportThatFingerprint pins two valid
// identities — one wrong, one the server's — and asserts the handshake
// verifies the SECOND and reports exactly that fingerprint: the first entry
// is admitted but never presented, and its fingerprint never reaches the log.
func TestAI4PinFileTwoEntriesVerifySecondAndReportThatFingerprint(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, ai4PortBase)
	server := ai4MintKey(t)
	seedPath := ai4WriteSeedFile(t, dir, "server.seed", server)
	wrong := ai4MintKey(t)

	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients,
		[]string{"--server-key-file", seedPath}, dstderr)

	pinPath := writePinFileBytes(t, dir, "server.pins",
		wrong.fp+" "+hex.EncodeToString(wrong.bundle)+"\n"+
			server.fp+" "+hex.EncodeToString(server.bundle)+"\n")

	confPath := writeRawClientConf(t, dir, "ai4-client.conf", fmt.Sprintf(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = %s\nClientID = alice\nIdentityFile = %s\nPin = %s\n",
		addr, alice.seedPath, pinPath))
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)

	waitForLog(t, 5*time.Second, "the netinfo log line", stderr, func(s string) bool {
		return strings.Contains(s, "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})
	if !strings.Contains(stderr.String(), "server identity=verified") {
		t.Errorf("client stderr lacks the verified identity line:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), "fingerprint="+server.fp) {
		t.Errorf("identity line reports %q, want the second entry's fingerprint %q:\n%s",
			server.fp, server.fp, stderr.String())
	}
	if strings.Contains(stderr.String(), wrong.fp) {
		t.Errorf("identity line reports the first (wrong) entry's fingerprint %q:\n%s",
			wrong.fp, stderr.String())
	}

	cancel()
	if err := awaitDone(t, "AI4 two-entry pin client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestAI4ExpiredPinFileRefusedNamesIt loads a pin file whose every entry has
// aged out and asserts the refusal names both the expiry and the file: an
// expired set must stop the run, never admit it unpinned.
func TestAI4ExpiredPinFileRefusedNamesIt(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	server := ai4MintKey(t)
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	aged := time.Now().Add(-time.Hour).Format(time.RFC3339)
	pinPath := writePinFileBytes(t, dir, "aged.pins",
		server.fp+" "+hex.EncodeToString(server.bundle)+" not_after="+aged+"\n")

	confPath := writeRawClientConf(t, dir, "ai4-aged.conf", fmt.Sprintf(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = 127.0.0.1:1\nClientID = alice\nIdentityFile = %s\nPin = %s\n",
		alice.seedPath, pinPath))
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		// The conf parser may refuse the aged file outright; either way the
		// refusal must name the expiry and the path.
		if !strings.Contains(err.Error(), "expired") || !strings.Contains(err.Error(), pinPath) {
			t.Fatalf("conf load err = %v, want it to name the expiry and %s", err, pinPath)
		}
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done, _ := runUpClientAsync(ctx, cc, stderr, iface.NewRecorderRunner(io.Discard), &tunOpener{dev: openTunFake(t, "cli0")})
	err = awaitDone(t, "AI4 expired-pin client", done)
	if err == nil {
		t.Fatalf("expired pin file admitted: client exited nil, want a named refusal")
	}
	if !strings.Contains(err.Error(), "expired") || !strings.Contains(err.Error(), pinPath) {
		t.Fatalf("expired-pin err = %v, want it to name the expiry and %s", err, pinPath)
	}
}

// TestAI4Sigusr1ReloadMidStreamKeepsRecordsGapFree runs one stdio session
// against a peer that writes 200 numbered records, rewrites the element pin
// file mid-stream, fires SIGUSR1, and asserts every record 1..200 arrives:
// the reload swaps the generation while the session lives and the session
// keeps flowing on its captured generation. On a gap the test names the first
// missing sequence number.
func TestAI4Sigusr1ReloadMidStreamKeepsRecordsGapFree(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, ai4PortBase)
	first := ai4MintKey(t)
	pubPath := filepath.Join(dir, "server-key.pub")
	ai4WriteElementFile(t, pubPath, first)

	keyRing, err := auth.LoadKeyRing(clients)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	release := make(chan struct{})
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
			KeyRing: keyRing, KeyRingV2: keyRing.KeyRingV2(),
			Timeout: 5 * time.Second, ServerPrivateKeySeed: first.seed, Plane: "",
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
		go ai4DrainFrames(nc)
		for i := 1; i <= 100; i++ {
			if _, err := fmt.Fprintf(c, "record-%03d\n", i); err != nil {
				_ = nc.Close()
				return
			}
		}
		<-release
		for i := 101; i <= 200; i++ {
			if _, err := fmt.Fprintf(c, "record-%03d\n", i); err != nil {
				_ = nc.Close()
				return
			}
		}
		_ = nc.Close()
	}()

	stdout := &safeBuffer{}
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--server-key", pubPath},
			strings.NewReader("never-read"), stdout, cstderr)
	}()

	waitFor(t, 10*time.Second, "record-100 on stdout", func() bool {
		return strings.Contains(stdout.String(), "record-100\n")
	})

	// Mid-stream: rewrite the element file with a NEW identity and fire the
	// client reload signal. The live session must not notice; the reload log
	// is the only witness the swap happened.
	second := ai4MintKey(t)
	ai4WriteElementFile(t, pubPath, second)
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatalf("send SIGUSR1: %v", err)
	}
	waitForLog(t, 10*time.Second, "the pin reload log line", cstderr, func(line string) bool {
		return strings.Contains(line, "server pin reloaded")
	})

	close(release)
	waitFor(t, 10*time.Second, "record-200 on stdout", func() bool {
		return strings.Contains(stdout.String(), "record-200\n")
	})

	body := stdout.String()
	for i := 1; i <= 200; i++ {
		rec := fmt.Sprintf("record-%03d\n", i)
		if !strings.Contains(body, rec) {
			t.Fatalf("gap-free reload violated: first missing record = %d (session lost %d records before it); stdout:\n%s", i, i-1, body)
		}
	}

	select {
	case err := <-cdone:
		// The session ends when the peer closes the transport; the exit
		// classification is not what this test pins — the records are.
		_ = err
	case <-time.After(10 * time.Second):
		t.Fatalf("client did not exit after the peer closed the session")
	}
}

// TestAI4ReloadedGenerationAuthorizesNextReconnectAndRefusesUnlisted runs a
// reconnecting stdio dial against a scripted peer (seeds A, B, C per session).
// Session 1 verifies A; the element file is rewritten to B and SIGUSR1 fires;
// session 2 must verify B (the reloaded generation authorizes the NEXT
// reconnect); session 3 presents C, which no generation lists — the refusal
// is terminal and names the element mismatch.
func TestAI4ReloadedGenerationAuthorizesNextReconnectAndRefusesUnlisted(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, ai4PortBase)
	keyA, keyB, keyC := ai4MintKey(t), ai4MintKey(t), ai4MintKey(t)
	pubPath := filepath.Join(dir, "server-key.pub")
	ai4WriteElementFile(t, pubPath, keyA)

	endCmds := []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	ai4ScriptedPeer(t, ctx, addr, clients, []ai4Key{keyA, keyB, keyC}, endCmds)

	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath,
			"--server-key", pubPath, "--reconnect", "5"},
			strings.NewReader("never-read"), io.Discard, cstderr)
	}()

	waitForLog(t, 10*time.Second, "session 1's verified identity line", cstderr, func(line string) bool {
		return strings.Contains(line, "server identity=verified fingerprint="+keyA.fp)
	})

	// Reload mid-session-1: rewrite the element file to B and fire SIGUSR1.
	ai4WriteElementFile(t, pubPath, keyB)
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatalf("send SIGUSR1: %v", err)
	}
	waitForLog(t, 10*time.Second, "the pin reload log line", cstderr, func(line string) bool {
		return strings.Contains(line, "server pin reloaded")
	})

	// End session 1: the reconnect must authorize against the RELOADED
	// generation (B), not the session-start one (A).
	close(endCmds[0])
	waitForLog(t, 15*time.Second, "session 2's verified identity line", cstderr, func(line string) bool {
		return strings.Contains(line, "server identity=verified fingerprint="+keyB.fp)
	})

	// End session 2: session 3 presents C, which no generation lists. The
	// refusal is terminal and names the element mismatch.
	close(endCmds[1])
	want := "auth: server identity element mismatch: pinned " + keyB.elemFP + ", presented " + keyC.elemFP
	select {
	case err := <-cdone:
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("unlisted-key dial err = %v, want it to contain the byte-identical line %q", err, want)
		}
		if strings.Contains(cstderr.String(), "fingerprint="+keyC.fp) {
			t.Errorf("a refused session must not log an identity line for the unlisted key:\n%s", cstderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("client did not terminate on the unlisted key within 15s; stderr:\n%s", cstderr.String())
	}
}

// TestAI4LegacySingleEntryPinFileUnchanged keeps the legacy single-entry pin
// file byte-compatible: one fingerprint+bundle line loads exactly as before
// the generation holder existed — the handshake verifies and reports that
// fingerprint, and the session ends cleanly on cancel.
func TestAI4LegacySingleEntryPinFileUnchanged(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, ai4PortBase)
	server := ai4MintKey(t)
	seedPath := ai4WriteSeedFile(t, dir, "server.seed", server)

	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients,
		[]string{"--server-key-file", seedPath}, dstderr)

	pinPath := writePinFileBytes(t, dir, "legacy.pins",
		server.fp+" "+hex.EncodeToString(server.bundle)+"\n")

	confPath := writeRawClientConf(t, dir, "ai4-legacy.conf", fmt.Sprintf(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = %s\nClientID = alice\nIdentityFile = %s\nPin = %s\n",
		addr, alice.seedPath, pinPath))
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)

	waitForLog(t, 5*time.Second, "the netinfo log line", stderr, func(s string) bool {
		return strings.Contains(s, "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})
	if !strings.Contains(stderr.String(), "server identity=verified fingerprint="+server.fp) {
		t.Errorf("legacy single-entry pin did not verify and report %q:\n%s", server.fp, stderr.String())
	}

	cancel()
	if err := awaitDone(t, "AI4 legacy single-entry client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestAI4PinExpiryNotRecheckedAtRekey admits a pin file holding one entry
// that ages out one second after load and one entry that never expires, then
// lets the daemon's rekey-max policy ask the client to rekey once the session
// key is older than two seconds. The session must survive the rekey: expiry
// is judged at handshake time only, and the rekey gate never re-checks it. A
// session that dies on the aged entry fails this test (no rekey line lands,
// or the run ends in refusal).
func TestAI4PinExpiryNotRecheckedAtRekey(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, ai4PortBase)
	server := ai4MintKey(t)
	seedPath := ai4WriteSeedFile(t, dir, "server.seed", server)
	// A second identity in the file: one entry ages out at load+1s, the other
	// never expires. Both are valid at load, so the generation admits both.
	second := ai4MintKey(t)

	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients,
		[]string{"--server-key-file", seedPath, "--rekey-max", "2s"}, dstderr)

	aging := time.Now().Add(1 * time.Second).Format(time.RFC3339)
	pinPath := writePinFileBytes(t, dir, "aging.pins",
		server.fp+" "+hex.EncodeToString(server.bundle)+" not_after="+aging+"\n"+
			second.fp+" "+hex.EncodeToString(second.bundle)+"\n")

	confPath := writeRawClientConf(t, dir, "ai4-rekey.conf", fmt.Sprintf(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = %s\nClientID = alice\nIdentityFile = %s\nPin = %s\n",
		addr, alice.seedPath, pinPath))
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)

	waitForLog(t, 5*time.Second, "the verified identity line", stderr, func(s string) bool {
		return strings.Contains(s, "server identity=verified")
	})
	// The aged entry passes its not_after one second after load; the daemon's
	// rekey-max policy asks the client to rekey once the session key is older
	// than two seconds. If anything re-checked expiry at rekey, the session
	// would be dead by then and this line would never land.
	waitForLog(t, 20*time.Second, "the client rekey log line", stderr, func(line string) bool {
		return strings.Contains(line, "rekey epoch=")
	})
	if strings.Contains(stderr.String(), "expired") {
		t.Errorf("rekey re-checked pin expiry and refused the live session:\n%s", stderr.String())
	}

	cancel()
	if err := awaitDone(t, "AI4 aged-pin rekey client", done); err != nil {
		t.Fatalf("up client exit: %v", err)
	}
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}
