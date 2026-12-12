// The suite pairing matrix, end to end: the suite the client selects times
// the suite policy the daemon runs, through the real cobra stdio dial against
// the real daemon. The establishing cells read suite truth from the daemon's
// status document (sessions[].suite carries what the exchange actually
// observed — the journal's session line carries only the method name), and
// the refusal cells reuse the named-refusal accounting the refusal-pairing
// group pins: one state line, zero charged attempts. Underneath the matrix,
// a recording proxy in front of a live daemon pins the bytes that carry the
// choice: the hello's suite_flags byte and the server's echo.
package main

import (
	"context"
	"crypto/fips140"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
)

// suitePairingPortBase keeps this matrix's leases in their own range, the way
// every other group in this package keeps its own.
const suitePairingPortBase = 23500

// The two operator-policy refusal texts are taken from the emitters rather
// than written out (the refusal-pairing group's rule), so these pairings
// cannot drift from the shipped wire texts. The Policy names are the conf key
// names the emitter documents for the field.
func allowlistRefusalReason() string {
	return (&auth.ErrSuiteNotAllowed{Suite: 0x02, Policy: "allowlist"}).WireReason()
}

func minimumSecurityRefusalReason() string {
	return (&auth.ErrSuiteNotAllowed{Suite: 0x01, Policy: "minimum-security"}).WireReason()
}

// runSuiteDial runs one real cobra stdio dial with extra carrying the cell's
// suite arguments (--suite, --reconnect). The caller's stderr carries the log
// the assertions read; the stdin blocks forever, so an establishing session
// stays open until the context is cancelled — a terminal refusal returns on
// its own, as every refusal the client can name does.
func runSuiteDial(ctx context.Context, stderr io.Writer, addr, serverKeyPath string, id testIdentity, extra ...string) error {
	args := []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", id.id, "--identity-file", id.seedPath,
		"--server-key", serverKeyPath}
	args = append(args, extra...)
	return runContext(ctx, args, blockingReader{done: make(chan struct{})}, io.Discard, stderr)
}

// startSuiteDaemon boots the real authenticated daemon with the cell's suite
// posture in args, and waits for the serving line.
func startSuiteDaemon(t *testing.T, ctx context.Context, addr, clientsPath, seedPath string, args []string, stderr *safeBuffer) <-chan error {
	t.Helper()
	done := startAuthDaemon(t, ctx, addr, clientsPath,
		append([]string{"--server-key-file", seedPath}, args...), io.Discard, stderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving on "+addr)
	})
	return done
}

// waitForPairingExit bounds the post-cancel unwind of one background flow. A
// cancel-driven exit is the expected outcome — nil (clean shutdown) or a
// wrapped context.Canceled both close the flow correctly; anything else is a
// failure the test must see.
func waitForPairingExit(t *testing.T, label string, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("%s exited with %v after the cancel, want a clean cancel-driven exit", label, err)
		}
	case <-time.After(10 * time.Second):
		t.Errorf("%s did not exit within 10s of the cancel", label)
	}
}

// assertSuiteRefusalFree pins the client-side shape every named suite refusal
// must have: terminal (non-zero exit, no second connection), one named state
// line carrying the reason the server wrote, and zero charge — no attempt
// line, no exhaustion line, no generic rejected row. This is exactly the
// refusal-record accounting the refusal-pairing group pins, reached through
// the real daemon's admission layer rather than a scripted record.
func assertSuiteRefusalFree(t *testing.T, log string, err error, clientID, reason string) {
	t.Helper()
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want non-zero (a named suite refusal is terminal)\n%s", err, log)
	}
	if got := strings.Count(log, "client="+clientID+" state=refused-suite err="); got != 1 {
		t.Errorf("state=refused-suite lines = %d, want exactly 1:\n%s", got, log)
	}
	if !strings.Contains(log, reason) {
		t.Errorf("the log does not carry the reason the daemon wrote (%q):\n%s", reason, log)
	}
	if got := strings.Count(log, "reconnect attempt="); got != 0 {
		t.Errorf("attempt lines = %d, want 0 (a named refusal charges nothing):\n%s", got, log)
	}
	if strings.Contains(log, "reconnect exhausted") {
		t.Errorf("a named refusal ended on the exhaustion line, want the budget untouched:\n%s", log)
	}
	if strings.Contains(log, "state=rejected") {
		t.Errorf("a named refusal also read as rejected:\n%s", log)
	}
	checkReconnectLineGuard(t, log)
}

// TestSuitePairingMLKEMClientMeetsDefaultDaemon is matrix cell one: the
// default client against the default daemon — the posture every deployed pair
// runs today. The session establishes, and the daemon's own document records
// the suite it observed as 0x01.
func TestSuitePairingMLKEMClientMeetsDefaultDaemon(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, suitePairingPortBase)
	sock := statusSocketPath(t, "pairing-mlkem.sock")
	dstderr := &safeBuffer{}
	daemonDone := startSuiteDaemon(t, ctx, addr, clients, sk.seedPath,
		[]string{"--status-socket", sock}, dstderr)

	cstderr := &safeBuffer{}
	dialDone := make(chan error, 1)
	go func() {
		dialDone <- runSuiteDial(ctx, cstderr, addr, sk.pubPath, alice)
	}()
	waitFor(t, 10*time.Second, "the client identity line", func() bool {
		return strings.Contains(cstderr.String(), "server identity=verified")
	})

	// The suite truth is the daemon's row: the observed echo, recorded
	// verbatim from the exchange. The journal's session line names only the
	// KEM method, so the status document is where the suite is visible.
	waitForAliceRow(t, sock, 5*time.Second, func(row runner.StatusSession) bool {
		return row.Suite == "0x01" && row.State == "active"
	})

	// The suite 0x01 session carries no X25519 evidence anywhere in the
	// document: its exchange had no X25519 member at all, and absence — not
	// an empty value — is the report. A parsed struct cannot distinguish an
	// absent key from an empty one, so the check reads the raw document.
	if raw := string(dialStatusDocument(t, sock)); strings.Contains(raw, `"x25519_ephemeral"`) {
		t.Errorf("the 0x01 status document carries an x25519_ephemeral key, want it absent:\n%s", raw)
	}

	cancel()
	waitForPairingExit(t, "pairing dial", dialDone)
	waitForPairingExit(t, "pairing daemon", daemonDone)
}

// TestSuitePairingHybridClientMeetsAdmittingDaemon is matrix cell two: the
// --suite hybrid client against a daemon whose --allow-suite admits 0x02.
// The session establishes, and both directions agree on the record: the
// daemon's row reads 0x02, and a session that survived the echo check can
// only have run under the hybrid suite (the client kills any echo that is not
// its declared suite with its demanded bits intact).
// skipIfHybridInoperable keeps the 0x02 cells honest under a fips140-only
// build: crypto/ecdh refuses X25519 there, so the suite is not merely
// dispreferred, it is inoperable (contract §1), and every posture that
// carries it -- client declaration, daemon allowlist, daemon floor -- is
// refused before any byte of this cell could move. The refusal itself is
// pinned in both modes by the suite FIPS refusal tests; here the cell skips
// with its reason named rather than reporting a false failure.
func skipIfHybridInoperable(t *testing.T) {
	t.Helper()
	if fips140.Enforced() {
		t.Skip("suite 0x02 posture is not operable in fips140-only mode (contract §1)")
	}
}

func TestSuitePairingHybridClientMeetsAdmittingDaemon(t *testing.T) {
	skipIfHybridInoperable(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, suitePairingPortBase)
	sock := statusSocketPath(t, "pairing-hybrid.sock")
	dstderr := &safeBuffer{}
	daemonDone := startSuiteDaemon(t, ctx, addr, clients, sk.seedPath,
		[]string{"--status-socket", sock, "--allow-suite", "hybrid"}, dstderr)

	cstderr := &safeBuffer{}
	dialDone := make(chan error, 1)
	go func() {
		dialDone <- runSuiteDial(ctx, cstderr, addr, sk.pubPath, alice, "--suite", "hybrid")
	}()
	waitFor(t, 10*time.Second, "the client identity line", func() bool {
		return strings.Contains(cstderr.String(), "server identity=verified")
	})
	waitForAliceRow(t, sock, 5*time.Second, func(row runner.StatusSession) bool {
		return row.Suite == "0x02" && row.State == "active" &&
			row.Auth == "mlkem-1024+x25519" && row.X25519Ephemeral != ""
	})

	// The row's x25519_ephemeral carries the daemon's LOCAL contributed value
	// — the same convention kem_fingerprint follows by carrying this end's
	// ephemeral KEM public value. It must be its own evidence: present in the
	// raw document, and distinct from every other named fingerprint on the
	// row.
	raw := string(dialStatusDocument(t, sock))
	if !strings.Contains(raw, `"x25519_ephemeral"`) {
		t.Errorf("the 0x02 status document omits the x25519_ephemeral key:\n%s", raw)
	}
	snap := parseStatusDocument(t, []byte(raw))
	var row runner.StatusSession
	found := false
	for _, s := range snap.Sessions {
		if s.Client == "alice" && s.State == "active" {
			row = s
			found = true
		}
	}
	if !found {
		t.Fatalf("no active alice row in the final document:\n%s", raw)
	}
	for _, other := range []string{row.KemFingerprint, row.ServerIdentityFingerprint, row.ClientIdentityFingerprint} {
		if row.X25519Ephemeral == other {
			t.Errorf("x25519_ephemeral borrows another field's fingerprint (%s):\n%+v", other, row)
		}
	}

	cancel()
	waitForPairingExit(t, "pairing dial", dialDone)
	waitForPairingExit(t, "pairing daemon", daemonDone)
}

// TestSuitePairingHybridClientMeetsDefaultDaemonIsRefusedFree is matrix cell
// three: the client asks for the hybrid suite, the daemon's default posture
// does not admit it. The refusal is the operator allowlist's, named on the
// wire, terminal, and free — under a --reconnect budget the client stops at
// the first answer because a fresh session would be told the same thing.
func TestSuitePairingHybridClientMeetsDefaultDaemonIsRefusedFree(t *testing.T) {
	skipIfHybridInoperable(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, suitePairingPortBase)
	dstderr := &safeBuffer{}
	daemonDone := startSuiteDaemon(t, ctx, addr, clients, sk.seedPath, nil, dstderr)

	clog := &safeBuffer{}
	err := runSuiteDial(ctx, clog, addr, sk.pubPath, alice, "--suite", "hybrid", "--reconnect", "2")
	assertSuiteRefusalFree(t, clog.String(), err, alice.id, allowlistRefusalReason())

	cancel()
	waitForPairingExit(t, "pairing daemon", daemonDone)

	// The daemon side of the same event: the by-name suite refusal takes the
	// aggregated refusal path (a suite=0x02 line), not the per-connection
	// rejected line an unnamed failure gets. The aggregate lands at retirement
	// — the refusal queue drains and flushes its lines before the daemon
	// returns — so the check runs after the exit, never against a journal that
	// is still mid-run.
	if logged := dstderr.String(); !strings.Contains(logged, "suite=0x02 policy=allowlist refused") {
		t.Errorf("the daemon log lacks the aggregated suite=0x02 refusal line:\n%s", logged)
	}
	if strings.Contains(dstderr.String(), "state=rejected") {
		t.Errorf("the admitted-build refusal also logged a rejected line:\n%s", dstderr.String())
	}
}

// TestSuitePairingMLKEMClientMeetsMinimumSecurityFloorIsRefusedFree is matrix
// cell four: the default client against a daemon floored at hybrid. Suite
// 0x01 is always admitted by the capability layer — this refusal is purely
// operator policy, and the reason names the floor rather than the allowlist.
// The client-side accounting is the same zero-charge terminal shape. The
// daemon also admits 0x02 so its posture can start: a hybrid floor with an
// allowlist that admits no hybrid is the guaranteed-total-refusal posture the
// start-up cross-check refuses, and admitting the suite the floor demands does
// not move what this cell measures — the 0x01 client is still refused by the
// floor alone.
func TestSuitePairingMLKEMClientMeetsMinimumSecurityFloorIsRefusedFree(t *testing.T) {
	// The daemon fixture runs the hybrid floor, a posture a fips140-only
	// build refuses at start-up (the start-up refusal itself is pinned in
	// both modes by the suite FIPS refusal tests), so this cell's wire
	// behavior cannot be exercised there.
	if fips140.Enforced() {
		t.Skip("suite 0x02 posture is not operable in fips140-only mode (contract §1)")
	}
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, suitePairingPortBase)
	dstderr := &safeBuffer{}
	daemonDone := startSuiteDaemon(t, ctx, addr, clients, sk.seedPath,
		[]string{"--minimum-security", "hybrid", "--allow-suite", "hybrid"}, dstderr)

	clog := &safeBuffer{}
	err := runSuiteDial(ctx, clog, addr, sk.pubPath, alice, "--reconnect", "2")
	assertSuiteRefusalFree(t, clog.String(), err, alice.id, minimumSecurityRefusalReason())

	cancel()
	waitForPairingExit(t, "pairing daemon", daemonDone)

	// Same aggregated shape at retirement: the floor refusal names the suite
	// the operator policy refused, not a per-connection rejected line.
	if logged := dstderr.String(); !strings.Contains(logged, "suite=0x01 policy=minimum-security refused") {
		t.Errorf("the daemon log lacks the aggregated suite=0x01 refusal line:\n%s", logged)
	}
	if strings.Contains(dstderr.String(), "state=rejected") {
		t.Errorf("the floor refusal also logged a rejected line:\n%s", dstderr.String())
	}
}

// recordingProxy sits between the dial and a live daemon and records the
// first bytes of each direction. The recording streams rather than blocks:
// a refusing server writes its record and closes WITHOUT consuming the rest
// of the client's hello, so any fixture that stops reading to look at bytes
// would turn the daemon's close into a reset the peer never sees.
type recordingProxy struct {
	t       *testing.T
	backend string

	mu       sync.Mutex
	toServer []byte
	toClient []byte
}

// proxyRecordCap bounds the recording: the hello's suite byte is the third
// byte on the wire and the echo the first reply byte, so the first window
// into each direction answers every question this matrix asks.
const proxyRecordCap = 64

func newRecordingProxy(t *testing.T, ctx context.Context, backend string) (*recordingProxy, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	p := &recordingProxy{t: t, backend: backend}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go p.pair(nc)
		}
	}()
	return p, ln.Addr().String()
}

func (p *recordingProxy) pair(nc net.Conn) {
	up, err := net.Dial("tcp", p.backend)
	if err != nil {
		_ = nc.Close()
		return
	}
	var wg sync.WaitGroup
	pump := func(dst, src net.Conn, rec *[]byte) {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				p.mu.Lock()
				if room := proxyRecordCap - len(*rec); room > 0 {
					if n > room {
						*rec = append(*rec, buf[:room]...)
					} else {
						*rec = append(*rec, buf[:n]...)
					}
				}
				p.mu.Unlock()
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		_ = dst.Close()
	}
	wg.Add(2)
	go pump(up, nc, &p.toServer)
	go pump(nc, up, &p.toClient)
	wg.Wait()
	_ = nc.Close()
	_ = up.Close()
}

func (p *recordingProxy) recorded() (toServer, toClient []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]byte(nil), p.toServer...), append([]byte(nil), p.toClient...)
}

// TestSuitePairingWireBytesDeclareAndEchoTheSuite pins the bytes under the
// matrix. The v4 hello is version ‖ suite_flags ‖ …, so the suite the client
// declares is its second wire byte; the server's answer opens with the echo.
// The hybrid client's declared byte is 0x12 — suite 0x02 with the chaining
// demand the build always sets for hybrid (bit 4) — and an admitting daemon
// echoes it verbatim. The default client declares 0x01 and the admitting
// daemon echoes 0x01 back: a 0x01 client is never silently upgraded, because
// the server only ever answers the suite the client declared (no
// negotiation). The element pin these dials carry keeps the presentation bit
// (0x80) off the hello, so the recorded bytes are exact.
func TestSuitePairingWireBytesDeclareAndEchoTheSuite(t *testing.T) {
	// The recording daemon runs --allow-suite hybrid; a fips140-only build
	// refuses that posture at start-up, so no bytes flow to record.
	if fips140.Enforced() {
		t.Skip("suite 0x02 posture is not operable in fips140-only mode (contract §1)")
	}
	for _, tc := range []struct {
		name      string
		suiteArg  []string
		wantHello byte
		wantEcho  byte
	}{
		{"hybrid client declares 0x02 with the chaining demand", []string{"--suite", "hybrid"}, 0x12, 0x12},
		{"default client declares 0x01 and is never upgraded", nil, 0x01, 0x01},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeClientsFile(t, clients, alice)
			sk := makeTestServerKey(t, dir)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			daemonAddr := reserveAddr(t, suitePairingPortBase)
			dstderr := &safeBuffer{}
			daemonDone := startSuiteDaemon(t, ctx, daemonAddr, clients, sk.seedPath,
				[]string{"--allow-suite", "hybrid"}, dstderr)
			proxy, proxyAddr := newRecordingProxy(t, ctx, daemonAddr)

			cstderr := &safeBuffer{}
			dialDone := make(chan error, 1)
			go func() {
				dialDone <- runSuiteDial(ctx, cstderr, proxyAddr, sk.pubPath, alice, tc.suiteArg...)
			}()
			waitFor(t, 10*time.Second, "the daemon's first answer at the proxy", func() bool {
				_, toClient := proxy.recorded()
				return len(toClient) >= 1
			})

			toServer, toClient := proxy.recorded()
			if len(toServer) < 2 {
				t.Fatalf("the proxy saw %d client bytes, want at least the hello header", len(toServer))
			}
			if toServer[0] != 0x04 {
				t.Errorf("client wire opens with 0x%02x, want the v4 hello version byte 0x04", toServer[0])
			}
			if toServer[1] != tc.wantHello {
				t.Errorf("client suite_flags byte = 0x%02x, want 0x%02x", toServer[1], tc.wantHello)
			}
			if toClient[0] != tc.wantEcho {
				t.Errorf("daemon echo byte = 0x%02x, want 0x%02x", toClient[0], tc.wantEcho)
			}

			cancel()
			// The proxy dial's exit shape is whatever the teardown surfaces
			// first (the proxy closing the pair mid-handshake reads as a
			// server-side close); the cell's evidence is the recorded bytes,
			// already asserted. Bound the unwind without pinning its reason.
			select {
			case err := <-dialDone:
				_ = err
			case <-time.After(10 * time.Second):
				t.Errorf("proxy dial did not exit within 10s of the cancel")
			}
			waitForPairingExit(t, "proxy daemon", daemonDone)
		})
	}
}

// TestSuitePairingConfAdmittedHybridEstablishes rides the conf intake path:
// a [Daemon] conf naming AllowedSuites = hybrid admits a [Server] conf
// naming Suite = hybrid exactly as the flag posture does, proving both
// surfaces feed the same admission layer. The pairing is up client against up
// daemon because a conf daemon runs on the packet plane — a stdio dial is
// plane-refused before any suite decision — so the client side rides the same
// conf machinery the operator would run.
func TestSuitePairingConfAdmittedHybridEstablishes(t *testing.T) {
	skipIfHybridInoperable(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, suitePairingPortBase)
	sock := statusSocketPath(t, "pairing-conf.sock")
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath,
		"AllowedSuites = hybrid", "StatusSocket = "+sock)
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "srv0")}
	dstderr := &safeBuffer{}
	daemonDone := make(chan error, 1)
	go func() {
		daemonDone <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, dstderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	clientPath := writePairingSuiteClientConf(t, dir, addr, alice.seedPath, sk.pubPath)
	cc, err := conf.LoadClientConf(clientPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	cstderr := &safeBuffer{}
	clientDone, clientCancel := runUpClientAsync(ctx, cc, cstderr, iface.NewRecorderRunner(io.Discard),
		&tunOpener{dev: openTunFake(t, "cli0")})
	defer clientCancel()
	waitFor(t, 10*time.Second, "the client netinfo line", func() bool {
		return strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.2")
	})
	waitForAliceRow(t, sock, 5*time.Second, func(row runner.StatusSession) bool {
		return row.Suite == "0x02" && row.State == "active"
	})

	cancel()
	// The flows unwind on the cancel: a clean nil or a wrapped context.Canceled
	// is the expected outcome, anything else means the flow did not retire.
	if err := awaitDone(t, "conf pairing client", clientDone); err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("conf pairing client exited with %v after the cancel, want a clean cancel-driven exit", err)
	}
	if err := awaitDone(t, "conf pairing daemon", daemonDone); err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("conf pairing daemon exited with %v after the cancel, want a clean cancel-driven exit", err)
	}
}

// writePairingSuiteClientConf writes a minimal up client conf whose [Server]
// block names Suite = hybrid, and returns its path. The shared up-conf
// renderers only hook [Interface] and [Daemon] extras, so the [Server] line
// is hand-written here.
func writePairingSuiteClientConf(t *testing.T, dir, addr, identityFile, serverKeyPath string) string {
	t.Helper()
	path := filepath.Join(dir, "pairing-suite-client.conf")
	var b strings.Builder
	b.WriteString("[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n\n[Server]\n")
	b.WriteString("Endpoint = " + addr + "\n")
	b.WriteString("ClientID = alice\n")
	b.WriteString("IdentityFile = " + identityFile + "\n")
	b.WriteString("ServerKey = " + serverKeyPath + "\n")
	b.WriteString("Suite = hybrid\n")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
