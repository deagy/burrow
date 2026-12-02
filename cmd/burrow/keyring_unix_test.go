//go:build unix

package main

import (
	"bytes"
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

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/daemon"
	"github.com/deagy/burrow/pkg/tunnel"
)

// This section is the eviction proof:
// removing a client from the key ring and sending SIGHUP force-closes that
// client's live sessions through the daemon's conns seam, while sessions of
// retained clients keep running untouched (retained-session semantics unchanged).
//
// The pinned close-line shape is the existing stdio close line with
// state=evicted in the state field and the eviction reason appended at line
// end (` reason=key removed from ring`) — the line-end append idiom, so
// every close line of a session that was not evicted stays byte-identical.
// The eviction releases the transport with the authenticated EOF frame (not a
// raw transport death), so the evicted client observes a CLEAN tunnel end:
// the same exit class as any other peer-side EOF (exit 0 under the documented
// contract), never state=truncated. Contrast TestStdioDialExitClasses, where
// a raw transport death followed by a signal exits non-zero.
//
// Ports come from the 20900-20999 range.

// evictedCloseLine builds the pinned regexp for an evicted stdio close line:
// the duration-bearing close line with state=evicted and the line-end
// eviction reason.
func evictedCloseLine(id, client string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^session=` + regexp.QuoteMeta(id) +
		` client=` + regexp.QuoteMeta(client) +
		` policy=aesgcm auth=mlkem-1024 fingerprint=[0-9a-f]+ state=evicted rekeys=[0-9]+ duration=[0-9]+s reason=key removed from ring$`)
}

// closeLineFor matches any close line (duration-bearing) for the session id.
func closeLineFor(log, id string) bool {
	re := regexp.MustCompile(`(?m)^session=` + regexp.QuoteMeta(id) + ` .* duration=[0-9]+s`)
	return re.MatchString(log)
}

// onlyReloadAdded reports whether newLog is oldLog plus exactly the one
// pinned reload line and nothing else — the byte-identical-log half of
// failure-only semantics: a reload that removes nobody logs nothing new
// beyond the reload line itself.
func onlyReloadAdded(oldLog, newLog, reloadLine string) bool {
	if !strings.HasPrefix(newLog, oldLog) {
		return false
	}
	return newLog[len(oldLog):] == reloadLine+"\n"
}

// TestKeyRingReloadEvictsClientProcess is the eviction end-to-end scenario on the
// real stdio client path: a `dial` client connects, the ring drops it, the
// SIGHUP reload evicts the session (pinned close line in the daemon log, the
// status row gone), the daemon stays up and serves the retained client, and
// the evicted client observes a clean tunnel end — a subsequent signal stop
// exits 0 with no state line (the clean class of the documented contract, not the
// truncation class).
func TestKeyRingReloadEvictsClientProcess(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice, bob)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, handshakeStdioPortBase)
	sock := statusSocketPath(t, "evict-proc.sock")
	dstderr := &safeBuffer{}
	release := make(chan struct{})
	// The daemon stdin leads with a one-shot establishment probe and
	// then behaves exactly like the old blockingReader (open stdin until
	// `release`). See the gate at the SIGHUP below for why the probe must
	// reach the client before the ring reload fires.
	daemonStdinR := io.MultiReader(bytes.NewReader([]byte("conn-established\n")), blockingReader{done: release})
	daemonDone := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
		daemonStdinR, io.Discard, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// The evicted client runs the real stdio dial path with its own context
	// that the test only cancels AFTER the eviction has happened — the documented
	// shape "an end that already happened must survive the cancel".
	dialCtx, dialCancel := context.WithCancel(context.Background())
	defer dialCancel()
	cstderr := &safeBuffer{}
	cstdout := &safeBuffer{}
	clientDone := make(chan error, 1)
	go func() {
		clientDone <- runContext(dialCtx,
			[]string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned"},
			daemonStdin(dialCtx), cstdout, cstderr)
	}()
	waitFor(t, 5*time.Second, "the dial line", func() bool {
		return strings.Contains(cstderr.String(), "dialing "+addr+" [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n")
	})
	waitFor(t, 5*time.Second, "alice's session row", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Client == "alice"
	})
	aliceID := parseStatusDocument(t, dialStatusDocument(t, sock)).Sessions[0].ID

	// The establishment gate — SIGHUP may only fire once the tunnel is
	// OBSERVABLY established. The status row above is published at
	// registry.Add (daemon_run.go), which runs BEFORE the stdio branch's
	// tunnel handshake: runSession's first act is c.Handshake(). A reload
	// fired inside that window hands the eviction a half-open tunnel: the
	// dispatched force-close (evict.go) kills the transport mid-
	// handshake, the session retires with the handshake error in the middle
	// of its close line (`... rekeys=0 err=handshake: ... duration=0s
	// reason=key removed from ring`), and the pinned clean line below never
	// appears at ANY deadline — measured ~2/10 losses under `taskset -c 0,1`
	// `-race` at b820835 (every loss carried exactly that err= variant;
	// every pass logged reload→close within ~1 ms, so this was never CPU
	// starvation). The probe byte closes the window structurally, in both
	// directions: the daemon's forward pump starts only after its own
	// Handshake returns, and the client surfacing the byte means the
	// client's io.Copy — likewise started only after its Handshake — is
	// running. From here on, an eviction always meets a fully-established
	// session: the clean EOF-frame release and the pinned assertion below
	// are exactly what that state produces, and the 5 s windows measure
	// milliseconds.
	waitFor(t, 5*time.Second, "alice's established tunnel (the probe byte at the client's stdout)", func() bool {
		return strings.Contains(cstdout.String(), "conn-established\n")
	})

	// The operator removes alice from the ring and reloads.
	writeClientsFile(t, clients, bob)
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	reloadLine := fmt.Sprintf("daemon keyring reloaded path=%s clients=1 sha256=%s", clients, newSHA)
	waitFor(t, 5*time.Second, "the reload line", func() bool {
		return logHasLine(dstderr.String(), reloadLine)
	})

	// The eviction is visible in the daemon log as the pinned close line.
	evicted := evictedCloseLine(aliceID, "alice")
	waitFor(t, 5*time.Second, "alice's evicted close line", func() bool {
		return evicted.MatchString(dstderr.String())
	})
	waitFor(t, 5*time.Second, "alice's row to leave the status document", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 0
	})

	// The evicted client saw a CLEAN tunnel end: the signal stop afterwards
	// exits 0 and logs no state line (a truncation would have exited
	// non-zero with state=truncated instead — the documented classes).
	dialCancel()
	select {
	case err := <-clientDone:
		if err != nil {
			t.Fatalf("evicted dial exit = %v (code %d), want 0 (clean end class)\n%s", err, exitCode(err), cstderr.String())
		}
	case <-time.After(8 * time.Second):
		t.Fatalf("evicted dial never exited\n%s", cstderr.String())
	}
	if s := cstderr.String(); strings.Contains(s, "state=") {
		t.Errorf("the evicted client logged a state line (want clean class):\n%s", s)
	}

	// The daemon stayed up and still serves the retained client.
	select {
	case err := <-daemonDone:
		t.Fatalf("daemon exited on the eviction: %v\n%s", err, dstderr.String())
	default:
	}
	cb, err := dialModeConn(t, ctx, addr, bob, "")
	if err != nil {
		t.Fatalf("dial bob after the eviction: %v", err)
	}
	_ = cb.Close()

	close(release)
	cancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestPacketPlaneEvictionCloseLine is the end-to-end pin that the
// eviction seam serves the packet plane too: two packet clients
// connect, a key-ring reload drops alice, and her session retires on the
// pinned packet close line — the packet counters after plane=packets,
// state=evicted, and ` reason=key removed from ring` at line end, with no
// truncation/close/stream/spoofed fields behind it (the EOF-frame release is
// clean). Her status row leaves the document and she exits 0 with no state
// line (the documented clean class). Bob's packet session is untouched: his row
// stays active, he gets no close line, and his uplink still crosses the
// daemon after the reload. The fake TUN devices keep this root-free, like
// every other packet e2e in this package.
func TestPacketPlaneEvictionCloseLine(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	srv := newFakeTun("srv0")
	aliceTun, bobTun := newFakeTun("acli0"), newFakeTun("bcli0")
	installFakeTuns(t, srv, aliceTun, bobTun)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, handshakeStdioPortBase)
	sock := statusSocketPath(t, "evict-packets.sock")
	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, ctx, addr, clients, []string{"--status-socket", sock}, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// Two real packet-plane dials on fake TUNs. Their own contexts are only
	// cancelled after the eviction — the documented shape: an end that already
	// happened must survive the cancel.
	startPacketDial := func(id testIdentity, tunName string) (context.CancelFunc, <-chan error, *safeBuffer) {
		t.Helper()
		dialCtx, dialCancel := context.WithCancel(context.Background())
		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		// This eviction test asserts keyring reload/eviction accounting,
		// not server identity, so each --tun dial runs unpinned via opt-out.
		go func() {
			cdone <- runContext(dialCtx, []string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", id.id, "--identity-file", id.seedPath, "--tun", tunName, "--insecure-unpinned"},
				strings.NewReader("never-read"), io.Discard, cstderr)
		}()
		return dialCancel, cdone, cstderr
	}
	aliceCancel, aliceDone, aliceErr := startPacketDial(alice, "acli0")
	defer aliceCancel()
	waitFor(t, 5*time.Second, "alice's netinfo line", func() bool {
		return strings.Contains(aliceErr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})
	bobCancel, bobDone, bobErr := startPacketDial(bob, "bcli0")
	defer bobCancel()
	waitFor(t, 5*time.Second, "bob's netinfo line", func() bool {
		return strings.Contains(bobErr.String(), "netinfo client=bob ip=10.77.0.3 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})

	var aliceID, bobID string
	waitFor(t, 5*time.Second, "both packet session rows", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		aliceID, bobID = "", ""
		for _, row := range s.Sessions {
			if row.Plane != "packets" {
				return false
			}
			switch row.Client {
			case "alice":
				aliceID = row.ID
			case "bob":
				bobID = row.ID
			}
		}
		return aliceID != "" && bobID != ""
	})

	// Live traffic on the evicted session before the reload: the pinned
	// sent counter is then real evidence the packet plane carried data.
	// The destination is outside the ring: readPump routes inter-client
	// destinations straight to the peer's stream, and only unroutable or
	// own-address ones uplink to the server TUN.
	aliceTun.in <- ipv4PacketSrc("10.77.0.2", "8.8.8.8", "pre-reload")
	readPacketTimeout(t, srv.out, "alice's pre-reload uplink")

	// The operator removes alice from the ring and reloads.
	writeTunClients(t, clients, []testIdentity{bob}, []string{"10.77.0.3"})
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	reloadLine := fmt.Sprintf("daemon keyring reloaded path=%s clients=1 sha256=%s", clients, newSHA)
	waitFor(t, 5*time.Second, "the reload line", func() bool {
		return logHasLine(dstderr.String(), reloadLine)
	})

	// The pinned packet-plane eviction close line: counters between
	// plane=packets and state=evicted, the eviction reason at line end, and
	// nothing after it — an evicted packet session ends on the authenticated
	// EOF frame, so no truncation, close, stream or spoofed field appears.
	evicted := regexp.MustCompile(`(?m)^session=` + regexp.QuoteMeta(aliceID) +
		` client=alice plane=packets sent=[0-9]+ recv=[0-9]+ dropped=[0-9]+ state=evicted rekeys=[0-9]+ duration=[0-9]+s reason=key removed from ring$`)
	waitFor(t, 5*time.Second, "alice's evicted packet close line", func() bool {
		return evicted.MatchString(dstderr.String())
	})
	waitFor(t, 5*time.Second, "alice's row to leave the status document", func() bool {
		for _, row := range parseStatusDocument(t, dialStatusDocument(t, sock)).Sessions {
			if row.ID == aliceID {
				return false
			}
		}
		return true
	})

	// The evicted packet client saw a CLEAN tunnel end: the signal stop
	// afterwards exits 0 and logs no state line (a truncation would have
	// exited non-zero with state=truncated instead — the documented classes).
	aliceCancel()
	select {
	case err := <-aliceDone:
		if err != nil {
			t.Fatalf("evicted packet dial exit = %v (code %d), want 0 (clean end class)\n%s", err, exitCode(err), aliceErr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("evicted packet dial never exited\n%s", aliceErr.String())
	}
	if s := aliceErr.String(); strings.Contains(s, "state=") {
		t.Errorf("the evicted packet client logged a state line (want clean class):\n%s", s)
	}

	// Bob's packet session is untouched: his row stays active, he gets no
	// close line, and his uplink still crosses the daemon after the reload.
	snap := parseStatusDocument(t, dialStatusDocument(t, sock))
	if len(snap.Sessions) != 1 || snap.Sessions[0].ID != bobID ||
		snap.Sessions[0].Client != "bob" || snap.Sessions[0].Plane != "packets" ||
		snap.Sessions[0].State != "active" {
		t.Errorf("sessions after evicting alice = %+v, want only bob's active packet row %s", snap.Sessions, bobID)
	}
	if closeLineFor(dstderr.String(), bobID) {
		t.Errorf("the retained packet client got a close line:\n%s", dstderr.String())
	}
	bobTun.in <- ipv4PacketSrc("10.77.0.3", "8.8.8.8", "bob-still-works")
	readPacketTimeout(t, srv.out, "bob's post-reload uplink")

	select {
	case err := <-daemonDone:
		t.Fatalf("daemon exited on the eviction: %v\n%s", err, dstderr.String())
	default:
	}
	// The retained client's own signal stop is the ordinary clean-cancel
	// packet exit (the clean-cancel class): exit 0.
	bobCancel()
	select {
	case err := <-bobDone:
		if err != nil {
			t.Fatalf("retained packet dial exit = %v, want 0\n%s", err, bobErr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("retained packet dial never exited")
	}
	cancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestKeyRingReloadEvictsOnlyRemovedClient proves the eviction is surgical:
// two clients are connected, the ring drops one, and only that session dies.
// The retained client's session is never touched — its row stays active, it
// gets no close line, and it still carries traffic after the reload (the rule that a
// session keeps the ring generation it authenticated with).
func TestKeyRingReloadEvictsOnlyRemovedClient(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice, bob)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, handshakeStdioPortBase)
	sock := statusSocketPath(t, "evict-two.sock")
	dstdout, dstderr := &safeBuffer{}, &safeBuffer{}
	release := make(chan struct{})
	daemonDone := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
		blockingReader{done: release}, dstdout, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	ca, err := dialModeConn(t, ctx, addr, alice, "")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = ca.Close() }()
	cb, err := dialModeConn(t, ctx, addr, bob, "")
	if err != nil {
		t.Fatalf("dial bob: %v", err)
	}
	defer func() { _ = cb.Close() }()
	var aliceID, bobID string
	waitFor(t, 5*time.Second, "both session rows", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		if len(s.Sessions) != 2 {
			return false
		}
		aliceID, bobID = "", ""
		for _, row := range s.Sessions {
			switch row.Client {
			case "alice":
				aliceID = row.ID
			case "bob":
				bobID = row.ID
			}
		}
		return aliceID != "" && bobID != ""
	})

	// Drop alice only.
	writeClientsFile(t, clients, bob)
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	reloadLine := fmt.Sprintf("daemon keyring reloaded path=%s clients=1 sha256=%s", clients, newSHA)
	waitFor(t, 5*time.Second, "the reload line", func() bool {
		return logHasLine(dstderr.String(), reloadLine)
	})
	waitFor(t, 5*time.Second, "alice's evicted close line", func() bool {
		return evictedCloseLine(aliceID, "alice").MatchString(dstderr.String())
	})

	// Bob's session is untouched: still active in the document, no close
	// line of any kind, and it still carries traffic after the reload.
	snap := parseStatusDocument(t, dialStatusDocument(t, sock))
	if len(snap.Sessions) != 1 || snap.Sessions[0].ID != bobID ||
		snap.Sessions[0].Client != "bob" || snap.Sessions[0].State != "active" {
		t.Errorf("sessions after evicting alice = %+v, want only bob's active row %s", snap.Sessions, bobID)
	}
	if closeLineFor(dstderr.String(), bobID) {
		t.Errorf("the retained client's session got a close line:\n%s", dstderr.String())
	}
	if _, err := cb.Write([]byte("bob-still-works\n")); err != nil {
		t.Fatalf("write on bob's retained session after the reload: %v", err)
	}
	waitFor(t, 5*time.Second, "bob's post-reload bytes at the daemon stdout", func() bool {
		return strings.Contains(dstdout.String(), "bob-still-works")
	})

	// The alice-side conn observes the end (the daemon released the tunnel).
	if _, err := ca.Read(make([]byte, 1)); err == nil {
		t.Error("alice's conn still readable after eviction")
	}

	close(release)
	cancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestKeyRingReloadNoRemovalsLogsNothingNew pins the failure-only half of
// reload: a successful reload that removes nobody adds exactly the pinned
// reload line to the log and nothing else — no close lines, no evictions —
// and both live sessions keep running.
func TestKeyRingReloadNoRemovalsLogsNothingNew(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice, bob)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, handshakeStdioPortBase)
	sock := statusSocketPath(t, "evict-none.sock")
	dstdout, dstderr := &safeBuffer{}, &safeBuffer{}
	release := make(chan struct{})
	daemonDone := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
		blockingReader{done: release}, dstdout, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})
	ca, err := dialModeConn(t, ctx, addr, alice, "")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = ca.Close() }()
	cb, err := dialModeConn(t, ctx, addr, bob, "")
	if err != nil {
		t.Fatalf("dial bob: %v", err)
	}
	defer func() { _ = cb.Close() }()
	waitFor(t, 5*time.Second, "both session rows", func() bool {
		return len(parseStatusDocument(t, dialStatusDocument(t, sock)).Sessions) == 2
	})

	// Rewrite the same content (same ring, new bytes on disk) and reload.
	before := dstderr.String()
	writeClientsFile(t, clients, alice, bob)
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	reloadLine := fmt.Sprintf("daemon keyring reloaded path=%s clients=2 sha256=%s", clients, newSHA)
	waitFor(t, 5*time.Second, "the reload line", func() bool {
		return logHasLine(dstderr.String(), reloadLine)
	})
	// Let any spurious close line land, then require the delta to be exactly
	// the one reload line: byte-identical logs otherwise.
	time.Sleep(300 * time.Millisecond)
	if !onlyReloadAdded(before, dstderr.String(), reloadLine) {
		t.Errorf("log after a no-removal reload gained more than the reload line:\nbefore=%q\nafter=%q", before, dstderr.String())
	}

	// Both sessions are alive and carrying traffic.
	snap := parseStatusDocument(t, dialStatusDocument(t, sock))
	if len(snap.Sessions) != 2 {
		t.Fatalf("sessions after a no-removal reload = %+v, want both rows", snap.Sessions)
	}
	if _, err := cb.Write([]byte("alive-after-reload\n")); err != nil {
		t.Fatalf("write on bob after the reload: %v", err)
	}
	waitFor(t, 5*time.Second, "bob's post-reload bytes at the daemon stdout", func() bool {
		return strings.Contains(dstdout.String(), "alive-after-reload")
	})

	close(release)
	cancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// This section is the SIGHUP
// key-ring reload surface (success, the failure matrix and no-ring skip),
// reload concurrency, and the handler's daemon-only scope.
//
// Ports come from the 20600-20699 range (reserveAddr(t, statusControlPortBase)); every socket
// and ring file lives under t.TempDir(). Daemons here run in-process through
// runContext, so the daemon-mode watcher installs on this process: the tests
// swap daemonSignalWatcher for a fake to drive the wiring deterministically,
// and exactly one test (TestSIGHUPLiveProcessReload) raises a real SIGHUP at
// the test process through the installed default handler.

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

// TestKeyRingReloadSuccess pins the reload-success path on a real loopback v2 packet daemon:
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

	addr := reserveAddr(t, statusControlPortBase)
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

	// The document reports the bytes that were accepted. Observation-gated:
	// the accepted ring and the re-tracked live session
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

// TestKeyRingReloadDroppedClientEvicted pins the ruled
// behavior of removing a still-connected client from the ring: the SIGHUP
// reload evicts its session with the evicted close line and releases its
// claim. This replaces the earlier pin (dropped client kept its session
// until it ended on its own terms), which the ruling dispositioned: ring removal is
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

	addr := reserveAddr(t, statusControlPortBase)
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

	// The dropped client's session is EVICTED: the daemon logs the
	// evicted close line for it and her status row is gone.
	//
	// Two sanctioned shapes: the usual one, when the daemon
	// side of the tunnel handshake has completed and the eviction releases
	// the transport with the authenticated EOF Close (clean end, no err=
	// field); and the racing one, when the reload's dispatched close lands
	// while the handler is still parked in Handshake — the evictor then uses
	// the raw CloseTransport (the pinned choice, which is what wakes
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

// TestKeyRingReloadFailureMatrix pins the failure matrix: truncated JSON, a duplicate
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

	addr := reserveAddr(t, statusControlPortBase)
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

// TestKeyRingReloadConcurrency pins reload concurrency under -race: one goroutine rewrites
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
	addr := reserveAddr(t, statusControlPortBase)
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
	observedSet := map[string]bool{}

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
			sumHex := hex.EncodeToString(sum[:])
			mu.Lock()
			written[sumHex] = wantClients
			mu.Unlock()
			runner.reloadKeyRing()
			// Pace the swap loop to its observer: the point of the
			// loop is what the status poller sees mid-swap, so it
			// may not outrun the poller. On a contended runner an
			// unpaced loop completed all 40 generations before the
			// poller's first sample and left one generation to see.
			// Bounded, so a poller that never reports fails loudly
			// instead of hanging the test.
			deadline := time.Now().Add(5 * time.Second)
			for {
				mu.Lock()
				seen := observedSet[sumHex]
				mu.Unlock()
				if seen {
					break
				}
				if time.Now().After(deadline) {
					t.Errorf("the poller never reported the swapped-in generation %s", sumHex)
					return
				}
				time.Sleep(200 * time.Microsecond)
			}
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
				observedSet[snap.KeyRing.SHA256] = true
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

// TestSIGHUPRegistrationSites pins the daemon-only scope by build-path inspection: the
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
		// The watcher now installs in exactly ONE place — the shared
		// daemon-startup constructor — replacing the three verbatim call
		// sites the review flagged. Deliberate change from the
		// earlier pin of one site per daemon path; the daemon paths are
		// pinned to the constructor by the startDaemonServices map below.
		// The main.go split moved the constructor to daemon_run.go;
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
		// else does): this is the guarantee that every daemon installs
		// the watcher and no non-daemon command does. The two serve-daemon
		// paths live in daemon_run.go after the daemon split; the removal of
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
	// Ruling: SIGHUP has exactly three sanctioned uses —
	// the daemon reload (keyring_holder.go), the client cancel-set helper in
	// main.go (the only non-daemon file that names the signal), and nothing
	// else. Any other file taking SIGHUP off its default (terminate)
	// disposition is a scope bug: the daemon must keep SIGHUP=reload.
	if len(sighupFiles) != 2 ||
		(sighupFiles[0] != "keyring_holder.go" && sighupFiles[1] != "keyring_holder.go") ||
		(sighupFiles[0] != "main.go" && sighupFiles[1] != "main.go") {
		t.Errorf("syscall.SIGHUP appears in %v, want keyring_holder.go (daemon reload) and main.go (client cancel-set helper)", sighupFiles)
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

// Key-ring/load consistency pins:
//
//   - the ring parser is strict at the byte level: duplicate keys, keys that
//     differ from a canonical one only in case, and unknown keys are all
//     refused, so what a reviewer reads is what the daemon authenticates;
//   - startup and reload share ONE byte-based loader (loadKeyRingHashed), so
//     a reload no longer needs to write beside the ring: a read-only ring
//     directory — the ProtectSystem=strict reality — reloads instead of
//     failing every revocation;
//   - a reload re-runs startup's mode-specific validation: a packet-mode
//     ring whose entries lack tun_ip is refused on reload and the previously
//     accepted ring keeps serving.

// TestStrictRingParse pins the strict key grammar of ParseKeyRing.
// Before the strict parser, json.Unmarshal's leniency accepted every refusal below and let
// the last duplicate silently win, so the "extra" attacker key authenticated
// while the listed one was the one a reviewer saw.
func TestStrictRingParse(t *testing.T) {
	ok1 := `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}]}`
	cases := []struct {
		name    string
		doc     string
		wantErr string // substring; empty means the document must parse
		ids     int
	}{
		{"minimal valid", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}]}`, "", 1},
		{"empty clients", `{"clients":[]}`, "", 0},
		{"omitted clients", `{}`, "", 0},
		{"optional fields", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) +
			`","tun_ip":"10.77.0.2","tun6_ip":"fc00::2"}]}`, "", 1},
		{"duplicate top-level key", `{"clients":[],"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}]}`,
			`duplicate key "clients"`, 0},
		{"duplicate client key", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `","public_key":"` + strings.Repeat("bb", 32) + `"}]}`,
			`duplicate key "public_key"`, 0},
		{"duplicate id key", `{"clients":[{"id":"alice","id":"bob","public_key":"` + strings.Repeat("aa", 32) + `"}]}`,
			`duplicate key "id"`, 0},
		{"case variant Public_Key", `{"clients":[{"id":"alice","Public_Key":"` + strings.Repeat("aa", 32) + `"}]}`,
			`key "Public_Key" differs in case`, 0},
		{"case variant ID", `{"clients":[{"ID":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}]}`,
			`key "ID" differs in case`, 0},
		{"case variant Clients", `{"Clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}]}`,
			`key "Clients" differs in case`, 0},
		{"case variant tun_ip", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `","Tun_IP":"10.77.0.2"}]}`,
			`key "Tun_IP" differs in case`, 0},
		{"unknown top-level key", `{"clients":[],"admin":true}`, `unknown key "admin"`, 0},
		{"unknown client key", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `","role":"admin"}]}`,
			`unknown key "role"`, 0},
		{"unknown and case variant both refused", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `","tun-ip":"x"}]}`,
			`unknown key "tun-ip"`, 0},
		{"trailing garbage", ok1 + ` x`, `after top-level value`, 0},
		{"two top-level values", ok1 + ok1, `after top-level value`, 0},
		{"syntax error still refused", `{"clients":[`, "", 0}, // checked below for error
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ring, err := auth.ParseKeyRing([]byte(tc.doc))
			if tc.wantErr != "" || tc.name == "syntax error still refused" {
				if err == nil {
					t.Fatalf("ParseKeyRing accepted %s, want refusal (%s)", tc.doc, tc.wantErr)
				}
				if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %v, want substring %q", err, tc.wantErr)
				}
				if ring != nil {
					t.Errorf("refused document returned a ring: %+v", ring)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseKeyRing(%s): %v", tc.doc, err)
			}
			if got := len(ring.IDs()); got != tc.ids {
				t.Errorf("ring has %d clients, want %d", got, tc.ids)
			}
		})
	}
}

// TestStrictErrorsCarryRingPrefix pins the error prefix the daemon's reload
// failure line and the startup failure both carry, byte for byte on the part
// that names the ring: every strictness refusal arrives as
// "auth: parse key ring: ...".
func TestStrictErrorsCarryRingPrefix(t *testing.T) {
	for _, doc := range []string{
		`{"clients":[],"clients":[]}`,
		`{"Clients":[]}`,
		`{"clients":[],"x":1}`,
	} {
		_, err := auth.ParseKeyRing([]byte(doc))
		if err == nil {
			t.Fatalf("accepted %s", doc)
		}
		if !strings.HasPrefix(err.Error(), "auth: parse key ring: ") {
			t.Errorf("error %q lacks the established parse prefix", err)
		}
	}
}

// TestStartupAndReloadShareOneLoader pins the shared-loader rule at the function the daemon
// uses: a duplicate-key ring is refused identically by the startup loader
// (auth.LoadKeyRing), the shared byte loader (loadKeyRingHashed), and
// ParseKeyRing. The old reload path could not drift here because it wrote the
// bytes to a temp file; the shared loader cannot drift at all.
func TestStartupAndReloadShareOneLoader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	doc := `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}],"admin":true}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	_, ferr := auth.LoadKeyRing(path)
	_, _, lerr := loadKeyRingHashed(path)
	if ferr == nil || lerr == nil {
		t.Fatalf("startup refused=%v reload refused=%v, want both refused", ferr, lerr)
	}
	if !strings.Contains(ferr.Error(), `unknown key "admin"`) || !strings.Contains(lerr.Error(), `unknown key "admin"`) {
		t.Errorf("startup=%v reload=%v, want both to name the unknown key", ferr, lerr)
	}
	if ferr.Error() != lerr.Error() {
		t.Errorf("the two loaders word the same refusal differently:\n startup: %v\n reload: %v", ferr, lerr)
	}
}

// TestReloadReadOnlyRingDir is the read-only-ring-directory clause and
// the flip of the current world: with the ring's DIRECTORY read-only (a ring
// mounted under ProtectSystem=strict), SIGHUP reloads the ring and logs the
// exact success line with the sha256 of the accepted bytes. Under the old
// reload the validation temp file could not be created beside the ring, so
// every reload — every revocation — failed with a permission error while the
// daemon kept serving a stale ring forever.
func TestReloadReadOnlyRingDir(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	wantSHA := sha256HexFile(t, clients)
	sk := makeTestServerKey(t, dir)
	srvTun := newFakeTun("srv0")
	installFakeTuns(t, srvTun)

	addr := reserveAddr(t, confRingPortBase)
	sock := statusSocketPath(t, "ro-ring.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock}, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// Freeze the directory. The ring file itself keeps its mode; a directory
	// writer cannot even create a temp file any more, which is exactly the
	// condition that used to make every reload fail.
	ringDir := filepath.Dir(clients)
	if err := os.Chmod(ringDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ringDir, 0o755) })

	fw.fire(t)
	want := fmt.Sprintf("daemon keyring reloaded path=%s clients=1 sha256=%s", clients, wantSHA)
	waitFor(t, 5*time.Second, "the exact reload line from a read-only ring directory", func() bool {
		return logHasLine(dstderr.String(), want)
	})

	// The document reports the accepted bytes, and alice still connects:
	// the reload was real, the ring is live, the daemon is healthy.
	snap := parseStatusDocument(t, dialStatusDocument(t, sock))
	if snap.KeyRing == nil || snap.KeyRing.SHA256 != wantSHA || snap.KeyRing.Clients != 1 {
		t.Errorf("status keyring = %+v, want sha %s clients 1", snap.KeyRing, wantSHA[:12])
	}
	ca, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("alice dial after the read-only reload: %v", err)
	}
	_ = ca.Close()

	// A reload failure line would have spelled the regression; none may appear.
	if strings.Contains(dstderr.String(), "daemon keyring reload failed") {
		t.Errorf("the read-only ring reload logged a failure:\n%s", dstderr.String())
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestReloadPacketRingWithoutTunIPIsRefused is the --out reload
// clause: replacing the live ring with a packet-mode-invalid ring (an entry
// lost its tun_ip) is refused BEFORE the swap, logs the exact failure line,
// keeps the previously accepted ring in service (alice still authenticates on
// her old address, the reported hash is unchanged), and leaves the daemon
// alive; a subsequent valid reload succeeds. Under the old reload the
// invalid ring published and failed only per client later.
func TestReloadPacketRingWithoutTunIPIsRefused(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	oldSHA := sha256HexFile(t, clients)
	sk := makeTestServerKey(t, dir)
	srvTun := newFakeTun("srv0")
	installFakeTuns(t, srvTun)

	addr := reserveAddr(t, confRingPortBase)
	sock := statusSocketPath(t, "bad-ring.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock}, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// The bad edit: same file, alice present, but NO tun_ip — the identical
	// bytes the flag path refuses with "requires a tun_ip for every key ring
	// entry" at startup.
	writeClientsFile(t, clients, alice)
	fw.fire(t)
	wantFail := fmt.Sprintf("daemon keyring reload failed path=%s: burrow: reload requires a tun_ip for every key ring entry; %q has none",
		clients, "alice")
	waitFor(t, 5*time.Second, "the exact reload failure line", func() bool {
		return logHasLine(dstderr.String(), wantFail)
	})

	// The old ring stays in service: the document still reports the old
	// bytes, and alice authenticates exactly as before.
	snap := parseStatusDocument(t, dialStatusDocument(t, sock))
	if snap.KeyRing == nil || snap.KeyRing.SHA256 != oldSHA {
		t.Errorf("status keyring sha = %+v, want the unchanged %s", snap.KeyRing, oldSHA[:12])
	}
	ca, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("alice dial after the refused reload: %v", err)
	}
	_ = ca.Close()
	if _, err := dialModeConn(t, ctx, addr, bob, "packet"); err == nil {
		t.Error("bob authenticated on a ring the daemon refused")
	}

	// The operator fixes the file; the next reload lands.
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	wantOK := fmt.Sprintf("daemon keyring reloaded path=%s clients=2 sha256=%s", clients, newSHA)
	waitFor(t, 5*time.Second, "the recovery reload line", func() bool {
		return logHasLine(dstderr.String(), wantOK)
	})
	cb, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("bob dial after the recovery reload: %v", err)
	}
	_ = cb.Close()

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestEvidenceFileRefusesSymlink pins the symlink guard on the shared opener every
// evidence write goes through: a trailing symlink is refused (ELOOP turned
// into the refusal) instead of followed, and a non-regular target (here
// /dev/null) is refused after the open. Both the truncate open (seed-source)
// and the append open (daemon per-session records) share the guard; without
// it a symlink planted by a directory writer aimed a root daemon's appends —
// or a seed-source's O_TRUNC — at any file on the box.
func TestEvidenceFileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "watched.log")
	if err := os.WriteFile(target, []byte("do not touch me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "evidence.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if _, err := openEvidenceFile(link, false); err == nil || !strings.Contains(err.Error(), "is a symlink; refusing to follow it") {
		t.Errorf("truncate open of a symlinked evidence file = %v, want the symlink refusal", err)
	}
	if _, err := openEvidenceFile(link, true); err == nil || !strings.Contains(err.Error(), "is a symlink; refusing to follow it") {
		t.Errorf("append open of a symlinked evidence file = %v, want the symlink refusal", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "do not touch me\n" {
		t.Errorf("the symlink's referent changed through the refused opens: %q", got)
	}

	if _, err := openEvidenceFile("/dev/null", true); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("append open of /dev/null = %v, want the regular-file refusal", err)
	}

	// A plain regular file still opens in both modes.
	plain := filepath.Join(dir, "plain.json")
	for _, appendMode := range []bool{false, true} {
		f, err := openEvidenceFile(plain, appendMode)
		if err != nil {
			t.Fatalf("open plain file (append=%v): %v", appendMode, err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestEvidenceFileRefusesHardlink pins the aliased-file guard: a second name
// for the evidence inode means the write also writes content somebody else
// pointed at that inode, so both the truncate open (seed-source) and the
// append open (daemon records) refuse nlink > 1 — and, because truncation now
// rides the verified descriptor instead of the open, the refusal arrives with
// the bystander's bytes intact. Mutations named: deleting the nlink check
// makes both refusals red (the opens succeed); moving truncation back to
// O_TRUNC on the open makes the intact-target assertion red (the truncate
// lands before any check runs).
func TestEvidenceFileRefusesHardlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "witness.log")
	if err := os.WriteFile(target, []byte("do not truncate me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dir, "evidence.json")
	if err := os.Link(target, linked); err != nil {
		t.Fatal(err)
	}

	for _, appendMode := range []bool{false, true} {
		if _, err := openEvidenceFile(linked, appendMode); err == nil || !strings.Contains(err.Error(), "hard links; refusing to write through an aliased file") {
			t.Errorf("open of a hardlinked evidence file (append=%v) = %v, want the aliased-file refusal", appendMode, err)
		}
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "do not truncate me\n" {
		t.Errorf("the hardlink target changed through the refused opens: %q", got)
	}

	// The checks still truncate a plain single-link file, through the fd.
	plain := filepath.Join(dir, "plain.json")
	if err := os.WriteFile(plain, []byte("stale record"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openEvidenceFile(plain, false)
	if err != nil {
		t.Fatalf("open plain file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(plain); err != nil || len(raw) != 0 {
		t.Errorf("single-link truncate open left %q (err %v), want an empty file", raw, err)
	}
}

// TestEvidenceSymlinkE2E drives the refusal through the real seed-source
// command: the fetch succeeds, and the evidence write refuses the symlinked
// evidence path without truncating or appending through it.
func TestEvidenceSymlinkE2E(t *testing.T) {
	mock := newMockETSIServer(t, bytes.Repeat([]byte{0xA5}, 32), "1b4e28ba-2fa1-4d1d-883f-8b9f6b3a1f6c")
	dir := t.TempDir()
	target := filepath.Join(dir, "watched.log")
	if err := os.WriteFile(target, []byte("preexisting\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "evidence.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	var stderr safeBuffer
	err := runContext(context.Background(), []string{"seed-source",
		"--source", "qkd", "--kme-url", mock.URL, "--insecure-http",
		"--peer-sae", "enc-b", "--key-id", "1b4e28ba-2fa1-4d1d-883f-8b9f6b3a1f6c",
		"--out", filepath.Join(dir, "seed"), "--evidence-file", link,
	}, strings.NewReader(""), &safeBuffer{}, &stderr)
	if err == nil || !strings.Contains(err.Error(), "is a symlink; refusing to follow it") {
		t.Fatalf("seed-source with a symlinked evidence file = %v, want the symlink refusal", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "preexisting\n" {
		t.Errorf("the evidence symlink's referent was written through: %q", got)
	}
}

// TestOutCollidesWithKMEInputs pins the destinations-guard extension: a
// --out or --evidence-file naming a KME TLS input of the same run is refused
// before the KME is reached, exactly like the ML-KEM inputs already are.
func TestOutCollidesWithKMEInputs(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "kme-ca.pem")
	if err := os.WriteFile(ca, []byte("PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "seed")

	err := run([]string{"seed-source", "--source", "qkd",
		"--kme-url", "https://kme.invalid", "--peer-sae", "enc-b", "--kme-ca", ca,
		"--out", ca,
	}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "same file") || !strings.Contains(err.Error(), "--kme-ca") {
		t.Errorf("--out naming the --kme-ca file = %v, want a same-file refusal naming --kme-ca", err)
	}

	err = run([]string{"seed-source", "--source", "qkd",
		"--kme-url", "https://kme.invalid", "--peer-sae", "enc-b", "--kme-ca", ca,
		"--out", out, "--evidence-file", ca,
	}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "same file") {
		t.Errorf("--evidence-file naming the --kme-ca file = %v, want a same-file refusal", err)
	}

	// The collision guard runs before the CA is even read, and the dead
	// https KME is never contacted: the refusal text never mentions the
	// CA file's content.
	if strings.Contains(err.Error(), "read ca file") {
		t.Errorf("the collision refusal read the CA file first: %v", err)
	}
}

// TestKMESystemRootsTriState pins the three-state CA policy at the CLI:
// an https KME without --kme-ca is refused; --kme-system-roots opts into the
// operating system trust store; --kme-ca keeps pinning; the opt-in and the
// pin must not be combined.
func TestKMESystemRootsTriState(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "seed")
	base := []string{"seed-source", "--source", "qkd",
		"--kme-url", "https://127.0.0.1:1", "--peer-sae", "enc-b", "--out", out}

	err := run(append(append([]string{}, base...), "--timeout", "2s"),
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "requires CAFile to pin the KME certificate authority") {
		t.Errorf("https without --kme-ca = %v, want the CA pin refusal", err)
	}

	// With the explicit opt-in the CA gate opens: the failure is now whatever
	// the next gate or the KME endpoint itself says (here the mutual-TLS pair
	// requirement), never the CA pin refusal.
	err = run(append(append([]string{}, base...), "--kme-system-roots", "--timeout", "2s"),
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("https with --kme-system-roots reached a dead KME without an error")
	}
	if strings.Contains(err.Error(), "requires CAFile") {
		t.Errorf("--kme-system-roots did not open the CA gate: %v", err)
	}

	// A missing pinned CA file fails on the file, not on the trust decision.
	missing := filepath.Join(dir, "nope.pem")
	err = run(append(append([]string{}, base...), "--kme-ca", missing, "--timeout", "2s"),
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "read ca file") {
		t.Errorf("https with a missing --kme-ca file = %v, want the CA read failure", err)
	}

	// The opt-in and the pin together are a contradiction, not a precedence.
	err = run(append(append([]string{}, base...), "--kme-ca", missing, "--kme-system-roots"),
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "--kme-system-roots and --kme-ca must not be combined") {
		t.Errorf("combining the pin with the opt-in = %v, want the combination refusal", err)
	}
}

// TestNoFollowConstIsPortable keeps the build-tag seam honest: the unix
// constant is the real O_NOFOLLOW and the fallback is 0.
func TestNoFollowConstIsPortable(t *testing.T) {
	if oNoFollow != syscall.O_NOFOLLOW {
		t.Errorf("oNoFollow = %v, want syscall.O_NOFOLLOW on unix", oNoFollow)
	}
}

// TestUpServerReloadRefusesConflictingAssignment pins the same gate on the
// reload path: a SIGHUP that brings in a ring whose entry collides with the
// device's own address is refused, keeps the running ring in service (same
// reported hash, same authenticated client), and the corrected ring reloads
// normally afterwards — so the refusal is the conflict, not a stuck gate.
//
// Removing the reload call to the shared gate is the mutation this turns red
// on: the daemon would publish the generation and hand the colliding client an
// assignment that loops back to the device itself.
func TestUpServerReloadRefusesConflictingAssignment(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	fw := useFakeSignalWatcher(t)
	installFakeTuns(t, newFakeTun("srv0"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
	sock := statusSocketPath(t, "reload.sock")
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath, "StatusSocket = "+sock)
	sc, err := LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	op := &tunOpener{dev: newFakeTun("srv0")}
	dstderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- upServer(ctx, strings.NewReader(""), sc, io.Discard, dstderr, newRecorderRunner(io.Discard), op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})
	shaBefore := parseStatusDocument(t, dialStatusDocument(t, sock)).KeyRing.SHA256

	// A ring whose new entry is the daemon's own device address.
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.1"})
	fw.fire(t)
	waitFor(t, 5*time.Second, "the reload refusal", func() bool {
		for _, line := range strings.Split(dstderr.String(), "\n") {
			if strings.HasPrefix(line, "daemon keyring reload failed path="+clients) &&
				strings.Contains(line, "own device address") {
				return true
			}
		}
		return false
	})
	// The refused generation never published: the document still reports the
	// accepted bytes, and the client they pin still authenticates.
	snap := parseStatusDocument(t, dialStatusDocument(t, sock))
	if snap.KeyRing == nil || snap.KeyRing.SHA256 != shaBefore {
		t.Fatalf("status keyring after the refused reload = %+v, want hash %s", snap.KeyRing, shaBefore)
	}
	ca, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("alice dial after the refused reload: %v", err)
	}
	_ = ca.Close()

	// The corrected ring reloads: the gate refused the conflict, not reloads.
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	fw.fire(t)
	waitFor(t, 5*time.Second, "the corrected ring to be in service", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return s.KeyRing != nil && s.KeyRing.Clients == 2 && s.KeyRing.SHA256 != shaBefore
	})

	cancel()
	if err := awaitDone(t, "up server", done); err != nil {
		t.Fatalf("up server exit: %v", err)
	}
}
