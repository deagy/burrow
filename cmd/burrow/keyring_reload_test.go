//go:build unix

package main

// keyring_reload_test.go is the Phase T (T-T03) test surface: the SIGHUP
// key-ring reload (AC-T6 success, AC-T7 failure matrix and no-ring skip),
// reload concurrency (AC-T8), and the handler's daemon-only scope (AC-T9).
//
// Ports come from the Phase T range 20600-20699 (reserveAddr(t, phaseTBase)); every socket
// and ring file lives under t.TempDir(). Daemons here run in-process through
// runContext, so the daemon-mode watcher installs on this process: the tests
// swap daemonSignalWatcher for a fake to drive the wiring deterministically,
// and exactly one test (TestSIGHUPLiveProcessReload) raises a real SIGHUP at
// the test process through the installed default handler.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/auth"
	"github.com/deagy/burrow/daemon"
	"github.com/deagy/burrow/tunnel"
)

// fakeSignalWatcher stands in for daemonSignalWatcher so a test can drive the
// daemon-mode watcher (watch, fire, stop) without signalling the test process.
type fakeSignalWatcher struct {
	mu      sync.Mutex
	watched []chan<- os.Signal
	stopped []chan<- os.Signal
}

func (f *fakeSignalWatcher) Watch(c chan<- os.Signal, sig ...os.Signal) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range sig {
		if s != syscall.SIGHUP {
			panic(fmt.Sprintf("fakeSignalWatcher: daemon watcher subscribed to %v, want only SIGHUP", s))
		}
	}
	f.watched = append(f.watched, c)
}

func (f *fakeSignalWatcher) Stop(c chan<- os.Signal) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = append(f.stopped, c)
}

// fire delivers one SIGHUP to every channel the daemon watchers subscribed.
// The delivery is buffered, so it returns even while a reload is in flight;
// tests then waitFor the expected log line, which is the observation that the
// signal was actually processed.
func (f *fakeSignalWatcher) fire(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.watched) == 0 {
		t.Fatal("no daemon SIGHUP watcher is installed")
	}
	for _, c := range f.watched {
		c <- os.Signal(syscall.SIGHUP)
	}
}

// useFakeSignalWatcher swaps daemonSignalWatcher for a fake and restores it
// when the test ends. Package tests are sequential, so the swap is race-free.
func useFakeSignalWatcher(t *testing.T) *fakeSignalWatcher {
	t.Helper()
	f := &fakeSignalWatcher{}
	prev := daemonSignalWatcher
	daemonSignalWatcher = f
	t.Cleanup(func() { daemonSignalWatcher = prev })
	return f
}

// logHasLine reports whether log carries want as a complete line: the
// reload-line assertions are exact, not substring, so a shifted field or a
// missing trailing field cannot pass.
func logHasLine(log, want string) bool {
	for _, line := range strings.Split(log, "\n") {
		if line == want {
			return true
		}
	}
	return false
}

// TestKeyRingReloadSuccess pins AC-T6 on a real loopback v2 packet daemon:
// the ring is edited on disk to add bob (alice's entry identical), a SIGHUP
// through the daemon-mode wiring reloads it, the exact success line is
// logged, alice's live session survives with moving counters, bob then
// authenticates and connects on the new ring (its tun_ip comes from the new
// ring), and the status document's keyring block reports the new bytes.
func TestKeyRingReloadSuccess(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, phaseTBase)
	sock := statusSocketPath(t, "reload.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock}, dstderr)

	// alice connects on the original ring.
	ca, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	if _, err := decodeNetinfo(ca); err != nil {
		_ = ca.Close()
		t.Fatalf("alice netinfo: %v", err)
	}
	defer func() { _ = ca.Close() }()

	// The ring edit: add bob, keep alice's entry identical.
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	want := fmt.Sprintf("daemon keyring reloaded path=%s clients=2 sha256=%s", clients, newSHA)
	waitFor(t, 5*time.Second, "the exact reload line", func() bool {
		return logHasLine(dstderr.String(), want)
	})

	// The document reports the bytes that were accepted. Observation-gated
	// (L5-8, SPEC-X X7): the accepted ring and the re-tracked live session
	// land in the next snapshots at slightly different instants, so poll
	// until both halves show instead of reading one snapshot and hoping.
	var snap statusSnapshot
	waitFor(t, 10*time.Second, "the accepted ring and alice's still-active row in the document", func() bool {
		snap = parseStatusDocument(t, dialStatusDocument(t, sock))
		return snap.KeyRing != nil && snap.KeyRing.Path == clients && snap.KeyRing.Clients == 2 &&
			snap.KeyRing.SHA256 == newSHA &&
			len(snap.Sessions) == 1 && snap.Sessions[0].Client == "alice" && snap.Sessions[0].State == "active"
	})

	// The old-ring packet session keeps running after the swap and its
	// counters move: reload never drops a live session.
	srv.in <- ipv4Packet("10.77.0.2", "post-reload")
	waitFor(t, 5*time.Second, "alice's counter to move after the reload", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Sent != nil && *s.Sessions[0].Sent >= 1
	})

	// bob authenticates against the swapped ring and connects; the record's
	// tun_ip proves the lookup ran against the new ring.
	cb, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("dial bob after reload: %v", err)
	}
	defer func() { _ = cb.Close() }()
	rec, err := decodeNetinfo(cb)
	if err != nil {
		t.Fatalf("bob netinfo: %v", err)
	}
	if got := rec.tunIP.String(); got != "10.77.0.3" {
		t.Errorf("bob tun_ip = %s, want 10.77.0.3 from the reloaded ring", got)
	}
	waitFor(t, 5*time.Second, "two active sessions", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 2
	})

	// End the sessions first so the daemon drains promptly, then stop it.
	_ = ca.Close()
	_ = cb.Close()
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestKeyRingReloadDroppedClientEvicted pins the Phase V (ruling D-V4)
// behavior of removing a still-connected client from the ring: the SIGHUP
// reload evicts its session with the evicted close line and releases its
// claim. This replaces the SPEC-T risk-4 pin (dropped client kept its session
// until it ended on its own terms), which D-V4 dispositioned: ring removal is
// the operator's "cut this client off" gesture. A new dial from the dropped
// client is refused, and a client in the new ring still connects.
func TestKeyRingReloadDroppedClientEvicted(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, phaseTBase)
	sock := statusSocketPath(t, "drop.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	release := make(chan struct{})
	done := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
		blockingReader{done: release}, io.Discard, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	ca, err := dialModeConn(t, ctx, addr, alice, "")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = ca.Close() }()
	waitFor(t, 5*time.Second, "alice's session row", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Client == "alice"
	})
	aliceID := parseStatusDocument(t, dialStatusDocument(t, sock)).Sessions[0].ID

	// Reload with alice removed from the ring (bob only).
	writeClientsFile(t, clients, bob)
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	want := fmt.Sprintf("daemon keyring reloaded path=%s clients=1 sha256=%s", clients, newSHA)
	waitFor(t, 5*time.Second, "the reload line", func() bool {
		return logHasLine(dstderr.String(), want)
	})

	// The dropped client's session is EVICTED (D-V4): the daemon logs the
	// evicted close line for it and her status row is gone.
	//
	// Two sanctioned shapes, from X2/L3-9: the usual one, when the daemon
	// side of the tunnel handshake has completed and the eviction releases
	// the transport with the authenticated EOF Close (clean end, no err=
	// field); and the racing one, when the reload's dispatched close lands
	// while the handler is still parked in Handshake — the evictor then uses
	// the raw CloseTransport (the pinned X2/L3-9 choice, which is what wakes
	// the parked read), and the handler's ordinary handshake-failure close
	// line carries the sanctioned err= field before duration=. Under CPU
	// load the racing shape is what happens (measured 2026-11-19: 9/30 runs
	// under a full spinner load took it), so a pin that accepts only the
	// clean shape flakes on a correct daemon. Both shapes must name the
	// eviction: same state=evicted, same line-end reason.
	aliceEvicted := regexp.MustCompile(`(?m)^session=` + regexp.QuoteMeta(aliceID) +
		` client=alice policy=aesgcm auth=mlkem-1024 fingerprint=[0-9a-f]+ state=evicted rekeys=[0-9]+` +
		`(?: err=handshake: tunnel: handshake key confirmation failed: (?:read|write) tcp [0-9a-zA-Z.:\[\]%]+->[0-9a-zA-Z.:\[\]%]+: use of closed network connection)?` +
		` duration=[0-9]+s reason=key removed from ring$`)
	waitFor(t, 5*time.Second, "alice's evicted close line", func() bool {
		return aliceEvicted.MatchString(dstderr.String())
	})
	if n := len(aliceEvicted.FindAllString(dstderr.String(), -1)); n != 1 {
		t.Errorf("alice logged %d evicted close lines, want exactly 1:\n%s", n, dstderr.String())
	}
	waitFor(t, 5*time.Second, "alice's row to leave the status document", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 0
	})

	// New sessions do see the swap: alice is refused, bob connects.
	if _, err := dialModeConn(t, ctx, addr, alice, ""); err == nil {
		t.Error("a new alice dial succeeded after alice was dropped from the ring")
	}
	cb, err := dialModeConn(t, ctx, addr, bob, "")
	if err != nil {
		t.Fatalf("dial bob after reload: %v", err)
	}

	// End the sessions and release the daemon's stdin so it drains promptly.
	_ = ca.Close()
	_ = cb.Close()
	close(release)
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestKeyRingReloadFailureMatrix pins AC-T7: truncated JSON, a duplicate
// tun_ip, and a missing file each log the exact failure line, keep the old
// ring authenticating, keep the daemon alive and the reported hash unchanged;
// then a fixed file plus a reload succeeds.
func TestKeyRingReloadFailureMatrix(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	oldSHA := sha256HexFile(t, clients)

	addr := reserveAddr(t, phaseTBase)
	sock := statusSocketPath(t, "fail.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
		strings.NewReader(""), io.Discard, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// wantFailureLine renders the exact failure line the daemon must log for
	// bytes that auth.LoadKeyRing rejects: the reload reports the same text
	// the startup load would report for the same bytes.
	expectDir := t.TempDir()
	wantFailureLine := func(bad []byte) string {
		t.Helper()
		tmp := filepath.Join(expectDir, "expect.json")
		if err := os.WriteFile(tmp, bad, 0o600); err != nil {
			t.Fatalf("write expectation: %v", err)
		}
		_, err := auth.LoadKeyRing(tmp)
		if err == nil {
			t.Fatalf("auth.LoadKeyRing accepted the bytes meant to fail")
		}
		return fmt.Sprintf("daemon keyring reload failed path=%s: %v", clients, err)
	}

	// checkFailedReload: the failure line is logged, the hash is unchanged,
	// and alice still authenticates against the untouched ring.
	checkFailedReload := func(t *testing.T, want string) {
		t.Helper()
		fw.fire(t)
		waitFor(t, 5*time.Second, "the exact failure line", func() bool {
			return logHasLine(dstderr.String(), want)
		})
		snap := parseStatusDocument(t, dialStatusDocument(t, sock))
		if snap.KeyRing == nil || snap.KeyRing.SHA256 != oldSHA || snap.KeyRing.Clients != 1 {
			t.Errorf("after a failed reload keyring = %+v, want the old ring sha256=%s clients=1", snap.KeyRing, oldSHA)
		}
		c, err := dialModeConn(t, ctx, addr, alice, "")
		if err != nil {
			t.Fatalf("alice authentication after failed reload: %v", err)
		}
		_ = c.Close()
	}

	valid, err := os.ReadFile(clients)
	if err != nil {
		t.Fatalf("read ring: %v", err)
	}

	t.Run("truncated json", func(t *testing.T) {
		bad := valid[:len(valid)/2]
		if err := os.WriteFile(clients, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		checkFailedReload(t, wantFailureLine(bad))
	})

	t.Run("duplicate tun_ip", func(t *testing.T) {
		bad := []byte(`{"clients":[{"id":"alice","public_key":"` + alice.pubHex +
			`","tun_ip":"10.77.0.2"},{"id":"bob","public_key":"` + bob.pubHex +
			`","tun_ip":"10.77.0.2"}]}`)
		if err := os.WriteFile(clients, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		checkFailedReload(t, wantFailureLine(bad))
	})

	t.Run("missing file", func(t *testing.T) {
		if err := os.Remove(clients); err != nil {
			t.Fatal(err)
		}
		// Compute the expectation while the path really is missing: the
		// reload wraps its single read exactly as auth.LoadKeyRing wraps its
		// own, so the texts match.
		_, err := auth.LoadKeyRing(clients)
		if err == nil {
			t.Fatal("auth.LoadKeyRing accepted a missing file")
		}
		checkFailedReload(t, fmt.Sprintf("daemon keyring reload failed path=%s: %v", clients, err))
	})

	t.Run("fixed file reloads", func(t *testing.T) {
		writeClientsFile(t, clients, alice, bob)
		newSHA := sha256HexFile(t, clients)
		fw.fire(t)
		want := fmt.Sprintf("daemon keyring reloaded path=%s clients=2 sha256=%s", clients, newSHA)
		waitFor(t, 5*time.Second, "the success line after fixing the file", func() bool {
			return logHasLine(dstderr.String(), want)
		})
		snap := parseStatusDocument(t, dialStatusDocument(t, sock))
		if snap.KeyRing == nil || snap.KeyRing.SHA256 != newSHA || snap.KeyRing.Clients != 2 {
			t.Errorf("after the fixed reload keyring = %+v, want sha256=%s clients=2", snap.KeyRing, newSHA)
		}
		c, err := dialModeConn(t, ctx, addr, bob, "")
		if err != nil {
			t.Fatalf("bob authentication after the fixed reload: %v", err)
		}
		_ = c.Close()
	})

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestKeyRingReloadConcurrency pins AC-T8 under -race: one goroutine rewrites
// the ring file between two valid variants and reloads, three goroutines
// authenticate and drop sessions, and a poller reads the status document.
// Every sha256 ever reported in any document is one of the hashes of bytes
// actually written to disk, paired with the client count of that generation:
// no torn ring, no hash that never was on disk.
func TestKeyRingReloadConcurrency(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	sk := makeTestServerKey(t, dir)
	clients := filepath.Join(dir, "clients.json")

	// The two valid variants and their on-disk hashes.
	writeClientsFile(t, clients, alice)
	bytesA, err := os.ReadFile(clients)
	if err != nil {
		t.Fatal(err)
	}
	shaA := sha256HexFile(t, clients)
	other := filepath.Join(dir, "b.json")
	writeClientsFile(t, other, alice, bob)
	bytesB, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	shaB := sha256HexFile(t, other)

	ringA, err := auth.LoadKeyRing(clients)
	if err != nil {
		t.Fatalf("load initial ring: %v", err)
	}
	addr := reserveAddr(t, phaseTBase)
	sock := statusSocketPath(t, "conc.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logbuf := &safeBuffer{}
	runner := &daemonRunner{
		registry:      daemon.NewRegistry(0),
		conns:         make(map[string]io.Closer),
		policy:        "aesgcm",
		keyRing:       newKeyRingHolder(ringA, clients, shaA),
		serverKeySeed: sk.seed,
		authTimeout:   10 * time.Second,
		statusSocket:  sock,
		startedAt:     time.Now(),
		ctx:           ctx,
		stdin:         &lockedReader{r: strings.NewReader("")},
		stdout:        &lockedWriter{w: io.Discard},
		log:           &lockedWriter{w: logbuf},
	}
	statusShutdown, err := runner.startStatusSocket(statusMeta{
		listening: addr, fingerprint: sk.fingerprint, maxClients: 0,
	})
	if err != nil {
		t.Fatalf("start status socket: %v", err)
	}
	defer statusShutdown()
	go func() { _ = tunnel.ServeRawContext(ctx, "tcp", addr, runner.handlerAuth) }()

	var mu sync.Mutex
	written := map[string]int{shaA: 1, shaB: 2} // sha256 hex -> client count of that generation
	type observation struct {
		sha     string
		clients int
	}
	var observed []observation

	stop := make(chan struct{})

	// The reload loop: alternate valid variants, recording each hash that
	// lands on disk, and reload through the same entry point SIGHUP drives.
	var reloads sync.WaitGroup
	reloads.Add(1)
	go func() {
		defer reloads.Done()
		for i := 0; i < 40; i++ {
			content, wantClients := bytesB, 2
			if i%2 == 0 {
				content, wantClients = bytesA, 1
			}
			if err := os.WriteFile(clients, content, 0o600); err != nil {
				t.Errorf("write ring variant: %v", err)
				return
			}
			sum := sha256.Sum256(content)
			mu.Lock()
			written[hex.EncodeToString(sum[:])] = wantClients
			mu.Unlock()
			runner.reloadKeyRing()
		}
	}()

	// Sessions authenticate and drop against whichever generation is current.
	// alice is in both variants, so every exchange must succeed.
	var sessions sync.WaitGroup
	for i := 0; i < 3; i++ {
		sessions.Add(1)
		go func() {
			defer sessions.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
				if err != nil {
					// The serve loop may not have bound the listener yet;
					// retry like the dial helpers do. The loop is bounded by
					// stop, which the test closes once the reloads are done.
					if ctx.Err() != nil {
						return
					}
					time.Sleep(time.Millisecond)
					continue
				}
				if _, err := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
					ClientID: "alice", PrivateKeySeed: alice.seed, Timeout: 5 * time.Second,
				}); err != nil {
					t.Errorf("client establish while the ring swaps: %v", err)
					_ = nc.Close()
					return
				}
				_ = nc.Close()
			}
		}()
	}

	// The status poller records every keyring pair it ever observes.
	var polls sync.WaitGroup
	polls.Add(1)
	go func() {
		defer polls.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			body, err := tryStatusDocument(sock)
			if err != nil {
				time.Sleep(200 * time.Microsecond)
				continue
			}
			var snap statusSnapshot
			if err := json.Unmarshal(body, &snap); err != nil {
				t.Errorf("decode polled status document: %v", err)
				continue
			}
			if snap.KeyRing != nil {
				mu.Lock()
				observed = append(observed, observation{sha: snap.KeyRing.SHA256, clients: snap.KeyRing.Clients})
				mu.Unlock()
			}
		}
	}()

	reloads.Wait()
	time.Sleep(50 * time.Millisecond)
	close(stop)
	sessions.Wait()
	polls.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(observed) == 0 {
		t.Fatal("the status poller observed no keyring block")
	}
	distinct := map[string]bool{}
	for _, o := range observed {
		wantClients, ok := written[o.sha]
		if !ok {
			t.Fatalf("status reported sha256 %s, which was never written to disk", o.sha)
		}
		if o.clients != wantClients {
			t.Errorf("sha256 %s reported with clients=%d, want %d: torn ring", o.sha, o.clients, wantClients)
		}
		distinct[o.sha] = true
	}
	if len(distinct) < 2 {
		t.Errorf("the poller only ever saw %d keyring generation(s); the swap loop was expected to move it", len(distinct))
	}
}

// TestSIGHUPRegistrationSites pins AC-T9 by build-path inspection: the
// daemon-mode watcher is installed from exactly the two daemon paths, and
// the SIGHUP wiring token lives only in the holder file, so no non-daemon
// command can take SIGHUP off its default (terminate) disposition.
func TestSIGHUPRegistrationSites(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	funcRe := regexp.MustCompile(`^func (?:\([^)]*\) )?([A-Za-z0-9_]+)`)
	calls := map[string]int{}
	startups := map[string]int{}
	var sighupFiles []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		current := ""
		hasSIGHUP := false
		for _, line := range strings.Split(string(data), "\n") {
			if m := funcRe.FindStringSubmatch(line); m != nil {
				current = m[1]
			}
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if strings.HasPrefix(line, "func ") {
				// The definition line of a plain function matches its own
				// call token; only call sites count.
				continue
			}
			if strings.Contains(line, ".watchKeyRingReload(") {
				calls[name+":"+current]++
			}
			if strings.Contains(line, "startDaemonServices(") {
				startups[name+":"+current]++
			}
			if strings.Contains(line, "syscall.SIGHUP") {
				hasSIGHUP = true
			}
		}
		if hasSIGHUP {
			sighupFiles = append(sighupFiles, name)
		}
	}

	want := map[string]int{
		// U11: the watcher now installs in exactly ONE place — the shared
		// daemon-startup constructor — replacing the three verbatim call
		// sites the review flagged (H4). Deliberate change from the
		// pre-U11 pin of one site per daemon path; the daemon paths are
		// pinned to the constructor by the startDaemonServices map below.
		// The U11 main.go split moved the constructor to daemon_run.go;
		// this pin tracks the move.
		"daemon_run.go:startDaemonServices": 1,
	}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		gotLines := make([]string, 0, len(calls))
		for k, v := range calls {
			gotLines = append(gotLines, fmt.Sprintf("%s=%d", k, v))
		}
		t.Errorf("watchKeyRingReload install sites = [%s], want exactly the one shared daemon-startup constructor", strings.Join(gotLines, " "))
	}
	wantStartups := map[string]int{
		// The daemon paths route through the shared constructor (and nothing
		// else does): this is the AC-T9 guarantee that every daemon installs
		// the watcher and no non-daemon command does. The two serve-daemon
		// paths live in daemon_run.go after the U11 split; Phase V removed
		// the v1 serveDaemon, leaving the authenticated flag-path daemon and
		// the conf-path upServer.
		"daemon_run.go:serveDaemonAuth": 1,
		"up.go:upServer":                1,
	}
	if fmt.Sprint(startups) != fmt.Sprint(wantStartups) {
		gotLines := make([]string, 0, len(startups))
		for k, v := range startups {
			gotLines = append(gotLines, fmt.Sprintf("%s=%d", k, v))
		}
		t.Errorf("startDaemonServices call sites = [%s], want exactly the two daemon paths", strings.Join(gotLines, " "))
	}
	if len(sighupFiles) != 1 || sighupFiles[0] != "keyring_holder.go" {
		t.Errorf("syscall.SIGHUP appears in %v, want only keyring_holder.go", sighupFiles)
	}
}

// TestSIGHUPLiveProcessReload is the one test that raises a real SIGHUP at
// the test process through the installed default handler: it must reach the
// reload entry point, log the success line, and swap the holder. Cancellation
// then stops the watcher, which runs signal.Stop before the test ends.
func TestSIGHUPLiveProcessReload(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	ring, ringSHA, err := loadKeyRingHashed(clients)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}

	logbuf := &safeBuffer{}
	runner := &daemonRunner{
		policy:  "aesgcm",
		keyRing: newKeyRingHolder(ring, clients, ringSHA),
		log:     &lockedWriter{w: logbuf},
	}
	ctx, cancel := context.WithCancel(context.Background())
	// The real default watcher (not the fake): this is what a deployed daemon
	// installs. The cleanup cancels and waits for the loop to return, which
	// happens only after signal.Stop has uninstalled the handler.
	done := runner.watchKeyRingReloadWith(ctx, daemonSignalWatcher)
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the SIGHUP watcher did not stop after cancellation")
		}
	})

	// Edit the ring the way an operator does, then signal this process.
	writeClientsFile(t, clients, alice, bob)
	newSHA := sha256HexFile(t, clients)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("kill self with SIGHUP: %v", err)
	}
	want := fmt.Sprintf("daemon keyring reloaded path=%s clients=2 sha256=%s", clients, newSHA)
	waitFor(t, 10*time.Second, "the reload line from the real SIGHUP handler", func() bool {
		return logHasLine(logbuf.String(), want)
	})
	if _, _, sha := runner.keyRing.Snapshot(); sha != newSHA {
		t.Errorf("holder sha256 = %s, want the reloaded bytes %s", sha, newSHA)
	}
}
