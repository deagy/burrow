//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/testutil"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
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

// onlyReloadAdded reports whether newLog is oldLog plus exactly the pinned
// reload delta (one or more pinned lines, in order) and nothing else — the
// byte-identical-log half of failure-only semantics: a reload that removes
// nobody logs nothing new beyond the pinned reload lines themselves.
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
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock, "--stdio-multi"},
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
// reload lines to the log and nothing else — no close lines, no evictions —
// and both live sessions keep running. The daemon's reload now lands TWO
// pinned lines: the key-ring reload, then the signing-identity hot-swap line.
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
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock, "--stdio-multi"},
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
	// The reload also hot-swaps the signing identity, so a second pinned line
	// lands right after the key-ring one.
	serverKeyLine := fmt.Sprintf("daemon server-key reloaded path=%s fingerprint=%s sha256=%s",
		sk.seedPath, sk.fingerprint, sha256HexFile(t, sk.seedPath))
	waitFor(t, 5*time.Second, "the server-key reload line", func() bool {
		return logHasLine(dstderr.String(), serverKeyLine)
	})
	// Let any spurious close line land, then require the delta to be exactly
	// the two reload lines: byte-identical logs otherwise.
	time.Sleep(300 * time.Millisecond)
	if !onlyReloadAdded(before, dstderr.String(), reloadLine+"\n"+serverKeyLine) {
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
// swap runner.DaemonSignalWatcher for a fake to drive the wiring deterministically,
// and exactly one test (TestSIGHUPLiveProcessReload) raises a real SIGHUP at
// the test process through the installed default handler.

// fakeSignalWatcher stands in for runner.DaemonSignalWatcher so a test can drive the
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

// useFakeSignalWatcher swaps runner.DaemonSignalWatcher for a fake and restores it
// when the test ends. Package tests are sequential, so the swap is race-free.
func useFakeSignalWatcher(t *testing.T) *fakeSignalWatcher {
	t.Helper()
	f := &fakeSignalWatcher{}
	prev := runner.DaemonSignalWatcher
	runner.DaemonSignalWatcher = f
	t.Cleanup(func() { runner.DaemonSignalWatcher = prev })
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

// TestKeyRingReloadSuccess pins the reload-success path on a real loopback packet daemon:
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
	if _, err := runner.DecodeNetinfo(ca); err != nil {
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
	var snap runner.StatusSnapshot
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
	rec, err := runner.DecodeNetinfo(cb)
	if err != nil {
		t.Fatalf("bob netinfo: %v", err)
	}
	if got := rec.TunIP.String(); got != "10.77.0.3" {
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
// tun_ip, a missing file, and an oversize ring at the cap and at cap+2 each log the
// exact failure line, keep the old ring authenticating, keep the daemon alive and
// the reported hash unchanged; then a fixed file plus a reload succeeds.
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
		bad := []byte(`{"clients":[{"id":"alice","alg":"` + auth.RingV2Algorithm + `","public_key":"` +
			testutil.BundleHex(t, testutil.Identity{PubHex: alice.pubHex}) +
			`","tun_ip":"10.77.0.2"},{"id":"bob","alg":"` + auth.RingV2Algorithm + `","public_key":"` +
			testutil.BundleHex(t, testutil.Identity{PubHex: bob.pubHex}) +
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

	// The oversize arms: a ring at the cap and at cap+2 is refused by
	// the size gate rather than by the parser. The refusal is logged with the
	// path, observed byte count and cap spelled out and unwrapped; the old
	// generation stays live — the status document still reports the old sha and
	// client count, and alice still authenticates against the retained ring.
	padRing := func(n int) []byte {
		padded := append([]byte(nil), valid...)
		for len(padded) < n {
			padded = append(padded, ' ')
		}
		return padded
	}
	oversizeLine := func(observed int) string {
		return fmt.Sprintf("daemon keyring reload failed path=%s: %v", clients,
			&auth.ErrKeyRingOversize{Path: clients, Bytes: observed, Cap: auth.MaxKeyRingBytes})
	}

	t.Run("oversize at cap", func(t *testing.T) {
		if err := os.WriteFile(clients, padRing(auth.MaxKeyRingBytes), 0o600); err != nil {
			t.Fatal(err)
		}
		checkFailedReload(t, oversizeLine(auth.MaxKeyRingBytes))
	})

	t.Run("oversize at cap+2", func(t *testing.T) {
		if err := os.WriteFile(clients, padRing(auth.MaxKeyRingBytes+2), 0o600); err != nil {
			t.Fatal(err)
		}
		// The reload audit reads at most cap+1 bytes, so the refusal names the
		// cap+1 figure for a cap+2 file.
		checkFailedReload(t, oversizeLine(auth.MaxKeyRingBytes+1))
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

// TestFlagReloadRefusesOversizeRingAndRetainsGeneration pins the flag-path
// daemon's oversize reload refusal end to end: a ring rewritten past the
// cap is refused by the size gate rather than by the parser — the bytes are
// valid JSON padded with trailing whitespace, which encoding/json would accept,
// so only the cap can refuse them — and the refusal is logged unwrapped with
// the operator-visible figures (path, observed byte count, cap). The previous
// generation stays live: the status document still reports the old sha and the
// original client count, and a fresh client authentication still succeeds
// against the retained ring.
func TestFlagReloadRefusesOversizeRingAndRetainsGeneration(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	valid, err := os.ReadFile(clients)
	if err != nil {
		t.Fatalf("read ring: %v", err)
	}
	sk := makeTestServerKey(t, dir)
	oldSHA := sha256HexFile(t, clients)

	addr := reserveAddr(t, statusControlPortBase)
	sock := statusSocketPath(t, "oversize-retained.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
		strings.NewReader(""), io.Discard, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// The ring rewrite: the valid document padded with trailing whitespace to
	// exactly cap+1 bytes. The reload audit reads at most cap+1 bytes, so the
	// refusal names the cap+1 figure.
	oversize := append([]byte(nil), valid...)
	oversize = append(oversize, bytes.Repeat([]byte{' '}, auth.MaxKeyRingBytes+1-len(oversize))...)
	if err := os.WriteFile(clients, oversize, 0o600); err != nil {
		t.Fatalf("write oversize ring: %v", err)
	}
	want := fmt.Sprintf("daemon keyring reload failed path=%s: %v", clients,
		&auth.ErrKeyRingOversize{Path: clients, Bytes: auth.MaxKeyRingBytes + 1, Cap: auth.MaxKeyRingBytes})

	fw.fire(t)
	waitFor(t, 5*time.Second, "the exact oversize refusal line (unwrapped: path, byte count, cap)", func() bool {
		return logHasLine(dstderr.String(), want)
	})

	// The refused reload kept the previous generation: the document still
	// reports the old bytes and the original client count.
	snap := parseStatusDocument(t, dialStatusDocument(t, sock))
	if snap.KeyRing == nil || snap.KeyRing.SHA256 != oldSHA || snap.KeyRing.Clients != 1 {
		t.Errorf("after a refused oversize reload keyring = %+v, want the retained generation sha256=%s clients=1", snap.KeyRing, oldSHA)
	}

	// A fresh authentication against the retained generation still succeeds.
	c, err := dialModeConn(t, ctx, addr, alice, "")
	if err != nil {
		t.Fatalf("alice authentication after refused oversize reload: %v", err)
	}
	_ = c.Close()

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
	r := &runner.DaemonRunner{
		StdioMulti:    true,
		Registry:      daemon.NewRegistry(0),
		Conns:         make(map[string]io.Closer),
		Policy:        "aesgcm",
		KeyRing:       runner.NewKeyRingHolder(ringA, clients, shaA),
		ServerKeySeed: sk.seed,
		AuthTimeout:   10 * time.Second,
		StatusSocket:  sock,
		StartedAt:     time.Now(),
		Ctx:           ctx,
		Stdin:         runner.NewLockedReader(strings.NewReader("")),
		Stdout:        runner.NewLockedWriter(io.Discard),
		Log:           runner.NewLockedWriter(logbuf),
	}
	statusShutdown, err := r.StartStatusSocket(runner.StatusMeta{
		Listening: addr, Fingerprint: sk.fingerprint, MaxClients: 0,
	})
	if err != nil {
		t.Fatalf("start status socket: %v", err)
	}
	defer statusShutdown()
	go func() { _ = tunnel.ServeRawContext(ctx, "tcp", addr, r.HandlerAuth) }()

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
			r.ReloadKeyRing()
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
			var snap runner.StatusSnapshot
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
	// The daemon now lives in two packages: the shared constructor and the
	// reload watcher in internal/runner, the daemon paths in cmd/burrow.
	// Scan both, storing paths relative to this test's directory.
	// The net test dir is cmd/burrow; the moved package lives one level up.
	type pkgScan struct {
		readPath string
		prefix   string
	}
	type scanned struct{ display, readPath string }
	var names []scanned
	for _, d := range []pkgScan{
		{readPath: filepath.Join("..", "..", "internal", "runner"), prefix: "internal/runner"},
		{readPath: filepath.Join("..", "..", "internal", "iface"), prefix: "internal/iface"},
		{readPath: ".", prefix: "."},
	} {
		entries, err := os.ReadDir(d.readPath)
		if err != nil {
			t.Fatalf("read package dir %s: %v", d.readPath, err)
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			if d.prefix == "." {
				names = append(names, scanned{e.Name(), e.Name()})
			} else {
				names = append(names, scanned{filepath.Join(d.prefix, e.Name()), filepath.Join(d.readPath, e.Name())})
			}
		}
	}
	funcRe := regexp.MustCompile(`^func (?:\([^)]*\) )?([A-Za-z0-9_]+)`)
	calls := map[string]int{}
	startups := map[string]int{}
	var sighupFiles []string
	for _, name := range names {
		data, err := os.ReadFile(name.readPath)
		if err != nil {
			t.Fatalf("read %s: %v", name.display, err)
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
				calls[name.display+":"+current]++
			}
			if strings.Contains(line, "StartDaemonServices(") {
				startups[name.display+":"+current]++
			}
			if strings.Contains(line, "syscall.SIGHUP") {
				hasSIGHUP = true
			}
		}
		if hasSIGHUP {
			sighupFiles = append(sighupFiles, name.display)
		}
	}

	want := map[string]int{
		// The watcher now installs in exactly ONE place — the shared
		// daemon-startup constructor — replacing the three verbatim call
		// sites the review flagged. Deliberate change from the
		// earlier pin of one site per daemon path; the daemon paths are
		// pinned to the constructor by the runner.StartDaemonServices map below.
		// The lifecycle split moved the constructor to internal/runner/
		// daemon_lifecycle.go; this pin tracks the move.
		"internal/runner/daemon_lifecycle.go:StartDaemonServices": 1,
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
		// paths live in internal/runner/daemon_run.go (the flag path) and
		// cmd/burrow/up.go (the conf path).
		"internal/runner/daemon_run.go:ServeDaemonAuth": 1,
		"internal/iface/engine.go:UpServer":             1,
	}
	if fmt.Sprint(startups) != fmt.Sprint(wantStartups) {
		gotLines := make([]string, 0, len(startups))
		for k, v := range startups {
			gotLines = append(gotLines, fmt.Sprintf("%s=%d", k, v))
		}
		t.Errorf("runner.StartDaemonServices call sites = [%s], want exactly the two daemon paths", strings.Join(gotLines, " "))
	}
	// Ruling: SIGHUP has exactly three sanctioned uses —
	// the daemon reload (keyring_holder.go), the client cancel-set helper in
	// main.go (the only non-daemon file that names the signal), and nothing
	// else. Any other file taking SIGHUP off its default (terminate)
	// disposition is a scope bug: the daemon must keep SIGHUP=reload.
	if len(sighupFiles) != 2 ||
		(sighupFiles[0] != "internal/runner/keyring_holder.go" && sighupFiles[1] != "internal/runner/keyring_holder.go") ||
		(sighupFiles[0] != "main.go" && sighupFiles[1] != "main.go") {
		t.Errorf("syscall.SIGHUP appears in %v, want keyring_holder.go (daemon reload) and main.go (client cancel-set helper)", sighupFiles)
	}
}

// Key-ring/load consistency pins:
//
//   - the ring parser is strict at the byte level: duplicate keys, keys that
//     differ from a canonical one only in case, and unknown keys are all
//     refused, so what a reviewer reads is what the daemon authenticates;
//   - startup and reload share ONE byte-based loader (runner.LoadKeyRingHashed), so
//     a reload no longer needs to write beside the ring: a read-only ring
//     directory — the ProtectSystem=strict reality — reloads instead of
//     failing every revocation;
//   - a reload re-runs startup's mode-specific validation: a packet-mode
//     ring whose entries lack tun_ip is refused on reload and the previously
//     accepted ring keeps serving.

// TestStrictRingParse pins the strict key grammar of ParseKeyRing over the v2
// schema (contract §2), the only format this build loads.
// Before the strict parser, json.Unmarshal's leniency accepted every refusal below and let
// the last duplicate silently win, so the "extra" attacker key authenticated
// while the listed one was the one a reviewer saw.
func TestStrictRingParse(t *testing.T) {
	// Valid identity bundles in hex: a real ML-DSA-87 public half and a fixed
	// Ed25519 half, so every accepting case passes full entry validation.
	key := testutil.BundleHex(t, testutil.Identity{PubHex: strings.Repeat("aa", ed25519.SeedSize)})
	key2 := testutil.BundleHex(t, testutil.Identity{PubHex: strings.Repeat("bb", ed25519.SeedSize)})
	alg := `,"alg":"` + auth.RingV2Algorithm + `"`
	ok1 := `{"clients":[{"id":"alice"` + alg + `,"public_key":"` + key + `"}]}`
	cases := []struct {
		name    string
		doc     string
		wantErr string // substring; empty means the document must parse
		ids     int
	}{
		{"minimal valid", ok1, "", 1},
		{"empty clients", `{"clients":[]}`, "", 0},
		{"omitted clients", `{}`, "", 0},
		{"optional fields", `{"clients":[{"id":"alice"` + alg + `,"public_key":"` + key +
			`","tun_ip":"10.77.0.2","tun6_ip":"fc00::2"}]}`, "", 1},
		{"duplicate top-level key", `{"clients":[],"clients":[{"id":"alice"` + alg + `,"public_key":"` + key + `"}]}`,
			`duplicate key "clients"`, 0},
		{"duplicate client key", `{"clients":[{"id":"alice"` + alg + `,"public_key":"` + key + `","public_key":"` + key2 + `"}]}`,
			`duplicate key "public_key"`, 0},
		{"duplicate id key", `{"clients":[{"id":"alice","id":"bob"` + alg + `,"public_key":"` + key + `"}]}`,
			`duplicate key "id"`, 0},
		{"case variant Public_Key", `{"clients":[{"id":"alice","Public_Key":"` + key + alg + `"}]}`,
			`key "Public_Key" differs in case`, 0},
		{"case variant ID", `{"clients":[{"ID":"alice"` + alg + `,"public_key":"` + key + `"}]}`,
			`key "ID" differs in case`, 0},
		{"case variant Clients", `{"Clients":[{"id":"alice"` + alg + `,"public_key":"` + key + `"}]}`,
			`key "Clients" differs in case`, 0},
		{"case variant tun_ip", `{"clients":[{"id":"alice"` + alg + `,"public_key":"` + key + `","Tun_IP":"10.77.0.2"}]}`,
			`key "Tun_IP" differs in case`, 0},
		{"unknown top-level key", `{"clients":[],"admin":true}`, `unknown key "admin"`, 0},
		{"unknown client key", `{"clients":[{"id":"alice"` + alg + `,"public_key":"` + key + `","role":"admin"}]}`,
			`unknown key "role"`, 0},
		{"unknown and case variant both refused", `{"clients":[{"id":"alice"` + alg + `,"public_key":"` + key + `","tun-ip":"x"}]}`,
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
// (auth.LoadKeyRing), the shared byte loader (runner.LoadKeyRingHashed), and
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
	_, _, lerr := runner.LoadKeyRingHashed(path)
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
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	op := &tunOpener{dev: newFakeTun("srv0")}
	dstderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, dstderr, iface.NewRecorderRunner(io.Discard), op.open, false)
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

// parkedConn is a client that completed the auth exchange and stopped before
// the tunnel handshake: the daemon-side handler is parked in Handshake, the
// session is not yet admitted — exactly the window early registration closes.
type parkedConn struct {
	conn *tunnel.Conn
}

// establishParked dials, runs the real v4 client exchange, builds the tunnel
// Conn marked for the authenticated daemon session, and deliberately does NOT
// handshake.
func establishParked(t *testing.T, ctx context.Context, addr string, id testIdentity, mode string) *parkedConn {
	t.Helper()
	nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	sess, err := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
		ClientID: id.id, PrivateKeySeed: id.seed, Timeout: 10 * time.Second, Mode: mode,
	})
	if err != nil {
		_ = nc.Close()
		t.Fatalf("client establish as %s: %v", id.id, err)
	}
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, true)
	auth.Zeroize(sess)
	if err != nil {
		_ = nc.Close()
		t.Fatalf("new conn: %v", err)
	}
	c.SetHandshakeV4(true)
	return &parkedConn{conn: c}
}

// TestEvictPausedPreHandshakePacketSessions is the early-registration end-to-end proof:
// three connections authenticate and pause before the tunnel handshake, the
// ring then drops the client, and a SIGHUP evicts ALL THREE — which was
// impossible before the early registration, because the evictable registry only ever held
// admitted sessions. While parked they hold no registry slot
// (the status document shows no rows: registration for the packet plane
// happens after the handshake) and they hold no tun_ip claim; after the
// eviction the retained client still connects normally, proving the daemon
// and its slot budget survived the parked burst.
func TestEvictPausedPreHandshakePacketSessions(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, teardownRevocationPortBase)
	sock := statusSocketPath(t, "evict-parked.sock")
	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, ctx, addr, clients, []string{"--status-socket", sock}, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	parked := make([]*parkedConn, 3)
	for i := range parked {
		parked[i] = establishParked(t, ctx, addr, alice, "packet")
	}

	// Parked connections consume no registry slot: after letting the handlers
	// reach their handshake, the session table is still empty.
	time.Sleep(300 * time.Millisecond)
	if s := parseStatusDocument(t, dialStatusDocument(t, sock)); len(s.Sessions) != 0 {
		t.Fatalf("parked pre-handshake conns hold registry rows: %+v", s.Sessions)
	}

	// The operator removes alice; SIGHUP must catch every parked session.
	writeTunClients(t, clients, []testIdentity{bob}, []string{"10.77.0.3"})
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	reloadLine := "daemon keyring reloaded path=" + clients + " clients=1 sha256=" + newSHA
	waitFor(t, 5*time.Second, "the reload line", func() bool {
		return logHasLine(dstderr.String(), reloadLine)
	})

	// Resume happens implicitly: the eviction kills the parked handshake's
	// transport (CloseTransport — the handshake holds writeMu, so Close
	// would queue behind it), so each parked handler fails its handshake on
	// the spot and writes its close line without any client action.
	// Each parked session ends on the evicted line: the handshake failed
	// against the released transport and the rejection path named the
	// eviction (the sanctioned evicted variant of the packet rejection line).
	evicted := regexp.MustCompile(`(?m)^session=[0-9a-f]+ client=alice remote=\S+ plane=packets state=evicted err=handshake: .* reason=key removed from ring$`)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(evicted.FindAllString(dstderr.String(), -1)) != 3 {
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(evicted.FindAllString(dstderr.String(), -1)); n != 3 {
		t.Fatalf("got %d evicted lines, want 3; daemon log:\n%s", n, dstderr.String())
	}
	if s := parseStatusDocument(t, dialStatusDocument(t, sock)); len(s.Sessions) != 0 {
		t.Errorf("parked sessions ever registered: %+v", s.Sessions)
	}

	// The parked clients' side of the release: their handshake fails against
	// the dead transport and never becomes a session.
	for _, p := range parked {
		if err := p.conn.Handshake(); err == nil {
			t.Error("parked client handshake succeeded after the eviction, want failure")
		}
		_ = p.conn.Close()
	}

	// The retained client still connects, on a healthy daemon.
	cb, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("dial bob after the evictions: %v", err)
	}
	defer func() { _ = cb.Close() }()
	waitFor(t, 5*time.Second, "bob's session row", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Client == "bob"
	})

	select {
	case err := <-daemonDone:
		t.Fatalf("daemon exited on the evictions: %v\n%s", err, dstderr.String())
	default:
	}
	cancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestEvictKeyRotationReassignsTunIP is the key-rotation end-to-end proof:
// replacing alice's public_key under the SAME id evicts her
// live session with the sanctioned `reason=key rotated` close line (the
// removal line's shape, only the reason value differs), the rotated-out
// client exits clean, bob's retained session is untouched, and alice's
// tun_ip is immediately reassignable: a fresh session dialling on the NEW
// key gets 10.77.0.2 in the same daemon lifetime (before the rotation rule the thief's
// session kept both the tunnel and the address claim).
func TestEvictKeyRotationReassignsTunIP(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	aliceA := makeTestIdentity(t, dir, "alice")
	rotated := makeTestIdentity(t, dir, "alice-rotated")
	rotated.id = "alice" // same client id, different key — the stolen-device gesture
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{aliceA, bob}, []string{"10.77.0.2", "10.77.0.3"})
	srv := newFakeTun("srv0")
	aliceTun := newFakeTun("acli0")
	installFakeTuns(t, srv, aliceTun)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, teardownRevocationPortBase)
	sock := statusSocketPath(t, "evict-rotated.sock")
	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, ctx, addr, clients, []string{"--status-socket", sock}, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// alice dials for real on her old key; bob is the retained control.
	// Like the eviction test above, these dials run unpinned via
	// opt-out — this test asserts rotation eviction, not server identity.
	startDial := func(id testIdentity, tunName string) (context.CancelFunc, <-chan error, *safeBuffer) {
		dialCtx, dialCancel := context.WithCancel(context.Background())
		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		go func() {
			cdone <- runContext(dialCtx, []string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", id.id, "--identity-file", id.seedPath, "--tun", tunName, "--insecure-unpinned"},
				strings.NewReader("never-read"), io.Discard, cstderr)
		}()
		return dialCancel, cdone, cstderr
	}
	aliceCancel, aliceDone, aliceErr := startDial(aliceA, "acli0")
	defer aliceCancel()
	waitFor(t, 5*time.Second, "alice's netinfo line", func() bool {
		return strings.Contains(aliceErr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})
	cb, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("dial bob: %v", err)
	}
	defer func() { _ = cb.Close() }()
	var aliceID, bobID string
	waitFor(t, 5*time.Second, "both session rows", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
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

	// The operator rotates alice's key in place and reloads.
	writeTunClients(t, clients, []testIdentity{rotated, bob}, []string{"10.77.0.2", "10.77.0.3"})
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	reloadLine := "daemon keyring reloaded path=" + clients + " clients=2 sha256=" + newSHA
	waitFor(t, 5*time.Second, "the reload line", func() bool {
		return logHasLine(dstderr.String(), reloadLine)
	})

	// The rotated-out session ends on the pinned line shape with the new
	// reason value — the packet eviction pin with ONLY the reason
	// changed (the sanctioned rotation variant).
	rotatedLine := regexp.MustCompile(`(?m)^session=` + regexp.QuoteMeta(aliceID) +
		` client=alice plane=packets sent=[0-9]+ recv=[0-9]+ dropped=[0-9]+ state=evicted rekeys=[0-9]+ duration=[0-9]+s reason=key rotated$`)
	waitFor(t, 5*time.Second, "alice's rotated-key evicted close line", func() bool {
		return rotatedLine.MatchString(dstderr.String())
	})
	// Bob is retained unchanged: no close line, row still active.
	if closeLineFor(dstderr.String(), bobID) {
		t.Errorf("the retained client got a close line on a rotation reload:\n%s", dstderr.String())
	}
	if s := parseStatusDocument(t, dialStatusDocument(t, sock)); len(s.Sessions) != 1 || s.Sessions[0].ID != bobID {
		t.Errorf("sessions after the rotation = %v, want only bob's row", s.Sessions)
	}

	// The rotated-out client saw a clean tunnel end (the EOF-frame release).
	aliceCancel()
	select {
	case err := <-aliceDone:
		if err != nil {
			t.Fatalf("rotated-out dial exit = %v, want 0 (clean end class)\n%s", err, aliceErr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("rotated-out dial never exited\n%s", aliceErr.String())
	}

	// The evicted session released its tun_ip claim: a fresh session on the
	// NEW key is assigned the same address in this same daemon lifetime —
	// no duplicate-ip refusal.
	alice2Cancel, alice2Done, alice2Err := startDial(rotated, "acli0")
	defer alice2Cancel()
	waitFor(t, 5*time.Second, "the re-keyed alice's netinfo line reusing 10.77.0.2", func() bool {
		return strings.Contains(alice2Err.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})
	if strings.Contains(alice2Err.String(), "duplicate-ip") {
		t.Errorf("the re-keyed client was refused duplicate-ip:\n%s", alice2Err.String())
	}
	alice2Cancel()
	select {
	case err := <-alice2Done:
		if err != nil {
			t.Logf("alice2 client exited with %v after cancel (tolerated: the assertion is that it exited)", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("re-keyed dial never exited")
	}

	cancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestEvictAssignmentChangeReconnectsClient is the e2e for the assignment-change
// eviction rule: a live reconnecting client whose address moves in a renumber
// reload is evicted with the pinned close line, the close is raw (no authenticated
// EOF), and the client's next session is configured from the NEW record — not
// exited on the stale address. Rotation keeps the EOF-frame exit-0 contract
// (TestEvictKeyRotationReassignsTunIP pins that).
//
// Mutation: close an assignment-change eviction via the EOF-frame Close —
// the client sees the clean authenticated end, exits 0 instead of reconnecting
// (red: the client never logs the second netinfo line).
func TestEvictAssignmentChangeReconnectsClient(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv, cli)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, teardownRevocationPortBase)
	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, ctx, addr, clients, nil, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// The client dials for real on the old address with a reconnect budget.
	dialCtx, dialCancel := context.WithCancel(context.Background())
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(dialCtx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath,
			"--tun", "cli0", "--reconnect", "2", "--insecure-unpinned"},
			strings.NewReader("never-read"), io.Discard, cstderr)
	}()
	defer dialCancel()
	waitFor(t, 5*time.Second, "session 1's netinfo line", func() bool {
		return strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})

	// The operator renumbers alice and reloads.
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.5"})
	fw.fire(t)

	// The close line names the assignment change — the pinned evicted shape.
	var sessionID string
	waitFor(t, 5*time.Second, "the assignment-change evicted close line", func() bool {
		for _, line := range strings.Split(dstderr.String(), "\n") {
			if strings.Contains(line, "state=evicted") && strings.Contains(line, "reason=assignment changed") {
				sessionID = strings.TrimSuffix(strings.Split(line, " ")[0], "")
				sessionID = strings.TrimPrefix(sessionID, "session=")
				return true
			}
		}
		return false
	})
	// The client reconnects and session 2 is configured from the new record.
	// The wait is inlined (rather than waitFor) so a timeout carries both
	// buffers, and it fails FAST when the dial ends before redialing: an
	// exit here means the eviction reached the client as a clean EOF (the
	// exit-class race between the handler's Close and the dispatched raw
	// kill), which is a different defect from a stalled reconnect and is
	// only diagnosable from the daemon's close lines next to the client's.
	{
		deadline := time.Now().Add(10 * time.Second)
		for !strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.5 prefix=none mtu=1420 ip6=none prefix6=none\n") {
			select {
			case err := <-cdone:
				t.Fatalf("the assignment-evicted dial ended (exit %v) before redialing at the new address\n--- client stderr ---\n%s\n--- daemon stderr ---\n%s",
					err, cstderr.String(), dstderr.String())
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out after 10s waiting for session 2's netinfo line with the new address\n--- client stderr ---\n%s\n--- daemon stderr ---\n%s",
					cstderr.String(), dstderr.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !strings.Contains(cstderr.String(), "reconnect attempt=1/2 in=") {
		t.Errorf("the reconnecting client never logged the scheduled attempt:\n%s", cstderr.String())
	}

	dialCancel()
	select {
	case err := <-cdone:
		if err != nil {
			t.Logf("dial client exited with %v after cancel (tolerated: the assertion is that it exited)", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("client never exited; log:\n%s", cstderr.String())
	}
	cancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestEvictIdleTimeoutReconnectsClient is the health-timeout eviction proof end
// to end: a client with a reconnect budget, idle-evicted by the daemon's real
// --idle-timeout timer, redials, and its second session authenticates. The
// eviction retires the transport raw — no authenticated EOF frame — so the
// client observes truncation and reconnects instead of exiting 0 and dropping
// its kill-switch routes. A health timeout is not an instruction, so the
// evicted close line stays byte-identical: the raw retirement adds no
// dispatched close-err line, and the handler's own close reports no error.
//
// The observation gate is the precondition itself: session 1's netinfo line
// (client side) and its daemon active line (server side) must both surface
// before the eviction wait, so the eviction fires against a provably
// authenticated session rather than a dial still establishing.
//
// Mutation: retire the eviction with the graceful EOF-frame Close instead of
// the raw CloseTransport — the client sees the clean authenticated end and
// exits 0 before redialing (red: the fail-fast loop below fires with the dial
// ended, never logs the reconnect attempt).
func TestEvictIdleTimeoutReconnectsClient(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv, cli)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, afPortBase)
	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, ctx, addr, clients, []string{"--idle-timeout", "2s"}, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// The client dials for real with a reconnect budget. Packet mode forwards
	// no stdin: after the handshake the session sends nothing but its default
	// 30s keepalive, so the 2s idle timer is the eviction trigger.
	dialCtx, dialCancel := context.WithCancel(context.Background())
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(dialCtx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath,
			"--tun", "cli0", "--reconnect", "2", "--insecure-unpinned"},
			strings.NewReader("never-read"), io.Discard, cstderr)
	}()
	defer dialCancel()
	waitFor(t, 5*time.Second, "session 1's netinfo line", func() bool {
		return strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})
	waitFor(t, 5*time.Second, "session 1's daemon active line", func() bool {
		return strings.Contains(dstderr.String(), "state=active")
	})

	// The idle timer evicts session 1 raw: the close line names idle-timeout,
	// and the raw retirement leaves no dispatched close-err line anywhere.
	waitFor(t, 10*time.Second, "the idle-timeout evicted close line", func() bool {
		return strings.Contains(dstderr.String(), "state=idle-timeout")
	})
	if s := dstderr.String(); strings.Contains(s, "close-err") {
		t.Errorf("the raw retirement must not log a dispatched close-err line:\n%s", s)
	}

	// The client redials: session 2 authenticates and consumes a fresh record,
	// which is what the reconnect ok line reports. The wait is inlined (rather
	// than waitFor) so a timeout carries both buffers, and it fails FAST when
	// the dial ends before redialing: an exit here means the eviction reached
	// the client as a clean EOF it would exit 0 on, which is a different
	// defect from a stalled reconnect and is only diagnosable from the daemon's
	// close lines next to the client's.
	{
		deadline := time.Now().Add(15 * time.Second)
		for !strings.Contains(cstderr.String(), "reconnect ok attempt=1/2 session=") {
			select {
			case err := <-cdone:
				t.Fatalf("the idle-evicted dial ended (exit %v) before redialing\n--- client stderr ---\n%s\n--- daemon stderr ---\n%s",
					err, cstderr.String(), dstderr.String())
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out after 15s waiting for the reconnect ok line\n--- client stderr ---\n%s\n--- daemon stderr ---\n%s",
					cstderr.String(), dstderr.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !strings.Contains(cstderr.String(), "reconnect attempt=1/2 in=") {
		t.Errorf("the reconnecting client never logged the scheduled attempt:\n%s", cstderr.String())
	}

	// The second authenticated session observed on the daemon: a second active
	// line carrying a distinct session id.
	waitFor(t, 10*time.Second, "the second authenticated session", func() bool {
		seen := make(map[string]bool)
		for _, line := range strings.Split(dstderr.String(), "\n") {
			if strings.Contains(line, "state=active") {
				seen[strings.TrimPrefix(strings.Split(line, " ")[0], "session=")] = true
			}
		}
		return len(seen) >= 2
	})

	dialCancel()
	select {
	case err := <-cdone:
		if err != nil {
			t.Logf("dial client exited with %v after cancel (tolerated: the assertion is that it exited)", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("client never exited; log:\n%s", cstderr.String())
	}
	cancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestEvictAssignmentChangeReassignsTunIP is the assignment-change wiring
// witness: a real daemon, alice active on 10.77.0.2, the ring rewritten keeping
// alice's key but moving her address to 10.77.0.9, and a reload. The pinned
// close line carries reason=assignment changed, bob's retained session produces
// no close line, and a fresh session on alice's (unchanged) key takes the new
// address in the same daemon lifetime. Mutation: delete the production
// setAssignments call and the eviction pass judges no assignments — alice is
// retained instead of evicted, reddens here.
func TestEvictAssignmentChangeReassignsTunIP(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	srv := newFakeTun("srv0")
	aliceTun := newFakeTun("acli0")
	installFakeTuns(t, srv, aliceTun)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, teardownRevocationPortBase)
	sock := statusSocketPath(t, "evict-assigned.sock")
	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, ctx, addr, clients, []string{"--status-socket", sock}, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	startDial := func(id testIdentity, tunName string) (context.CancelFunc, <-chan error, *safeBuffer) {
		dialCtx, dialCancel := context.WithCancel(context.Background())
		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		go func() {
			cdone <- runContext(dialCtx, []string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", id.id, "--identity-file", id.seedPath, "--tun", tunName, "--insecure-unpinned"},
				strings.NewReader("never-read"), io.Discard, cstderr)
		}()
		return dialCancel, cdone, cstderr
	}
	aliceCancel, aliceDone, aliceErr := startDial(alice, "acli0")
	defer aliceCancel()
	waitFor(t, 5*time.Second, "alice's netinfo line", func() bool {
		return strings.Contains(aliceErr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})
	cb, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("dial bob: %v", err)
	}
	defer func() { _ = cb.Close() }()
	var aliceID, bobID string
	waitFor(t, 5*time.Second, "both session rows", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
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

	// The operator rewrites the ring keeping alice's key but moving her
	// address, and reloads.
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.9", "10.77.0.3"})
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	reloadLine := "daemon keyring reloaded path=" + clients + " clients=2 sha256=" + newSHA
	waitFor(t, 5*time.Second, "the reload line", func() bool {
		return logHasLine(dstderr.String(), reloadLine)
	})

	// Pinned close line with the assignment reason.
	assignedLine := regexp.MustCompile(`(?m)^session=` + regexp.QuoteMeta(aliceID) +
		` client=alice plane=packets sent=[0-9]+ recv=[0-9]+ dropped=[0-9]+ state=evicted rekeys=[0-9]+ duration=[0-9]+s reason=assignment changed$`)
	waitFor(t, 5*time.Second, "alice's assignment-evicted close line", func() bool {
		return assignedLine.MatchString(dstderr.String())
	})

	// Bob is retained unchanged: no close line, row still active.
	if closeLineFor(dstderr.String(), bobID) {
		t.Errorf("the retained client got a close line on an assignment-change reload:\n%s", dstderr.String())
	}
	if s := parseStatusDocument(t, dialStatusDocument(t, sock)); len(s.Sessions) != 1 || s.Sessions[0].ID != bobID {
		t.Errorf("sessions after the reload = %v, want only bob's row", s.Sessions)
	}

	// No cancel before the dial ends: the eviction's raw close must end this
	// session by itself. A cancel that arrives first lets a starved client
	// close its own transport before it ever observes the peer's death, and
	// an end naming only the local close classifies clean with exit 0 — what
	// a loaded race build caught here. The deferred cancel stays as the
	// failure-path cleanup.
	var aliceEndErr error
	select {
	case aliceEndErr = <-aliceDone:
	case <-time.After(10 * time.Second):
		aliceCancel()
		select {
		case aliceEndErr = <-aliceDone:
		case <-time.After(5 * time.Second):
			t.Fatalf("assignment-evicted dial never exited\n%s", aliceErr.String())
		}
	}
	// The raw close is a truncation, never a success exit: this dial
	// carries no reconnect budget, so the truncated session end is the
	// exit it reports. (An operator running with a budget reconnects at
	// the new address instead — pinned by the reconnect suites.)
	if aliceEndErr == nil || !strings.Contains(aliceEndErr.Error(), "state=truncated") {
		t.Fatalf("assignment-evicted dial exit = %v, want a truncated end (raw close class)\n%s", aliceEndErr, aliceErr.String())
	}

	// A fresh session on alice's unchanged key takes the new address in the
	// same daemon lifetime.
	alice2Cancel, alice2Done, alice2Err := startDial(alice, "acli0")
	defer alice2Cancel()
	waitFor(t, 5*time.Second, "the re-keyed alice's netinfo line reusing 10.77.0.9", func() bool {
		return strings.Contains(alice2Err.String(), "netinfo client=alice ip=10.77.0.9 prefix=none mtu=1420 ip6=none prefix6=none\n")
	})
	alice2Cancel()
	select {
	case err := <-alice2Done:
		if err != nil {
			t.Logf("alice2 client exited with %v after cancel (tolerated: the assertion is that it exited)", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("re-evicted dial never exited")
	}

	cancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestStdioHandlerCloseLineExactlyOnce pins the contract for a truncated
// stdio session: the pinned close line appears exactly once in the log, and
// the handler returns nil (the serve loop must not additionally relay a
// "raw session failed" line).
//
// Mutation: log the close line twice (or return err) → the session logs two
// close lines / the handler reports a failure → this test goes red.
func TestStdioHandlerCloseLineExactlyOnce(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logbuf := &safeBuffer{}
	r := &runner.DaemonRunner{
		Registry:      daemon.NewRegistry(0),
		Conns:         make(map[string]io.Closer),
		Policy:        "aesgcm",
		KeyRing:       runner.NewKeyRingHolder(mustLoadRing(t, clients), clients, sha256HexFile(t, clients)),
		ServerKeySeed: sk.seed,
		AuthTimeout:   5 * time.Second,
		Ctx:           ctx,
		Stdin:         runner.NewLockedReader(strings.NewReader("")),
		Stdout:        runner.NewLockedWriter(io.Discard),
		Log:           runner.NewLockedWriter(logbuf),
	}

	// An in-process peer that establishes auth (via a real client) and then
	// dies, so the session truncates mid-handshake.
	clientEnd, serverEnd := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- r.HandlerAuth(serverEnd) }()

	// Real client handshake: authenticate against the ring, then die.
	if _, err := auth.ClientEstablish(ctx, clientEnd, auth.ClientConfig{
		ClientID:       "alice",
		PrivateKeySeed: alice.seed,
		Timeout:        5 * time.Second,
	}); err != nil {
		_ = clientEnd.Close()
		t.Fatalf("client establish: %v", err)
	}
	// Client dies before the tunnel handshake → the daemon's Handshake fails.
	_ = clientEnd.Close()

	err := <-done
	// The handler reports its own close line and returns nil.
	if err != nil {
		t.Fatalf("HandlerAuth returned %v, want nil (the serve loop must not double-report)", err)
	}

	// Exactly one pinned close line — the duration-bearing line the per-session
	// contract pins (the admission "state=active" line is a different line and
	// carries no duration field).
	log := logbuf.String()
	closeLines := 0
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "duration=") {
			closeLines++
		}
	}
	if closeLines != 1 {
		t.Errorf("log has %d close lines, want exactly 1:\n%s", closeLines, log)
	}
	if !strings.Contains(log, "duration=") {
		t.Errorf("close line did not carry the duration field:\n%s", log)
	}
}

// mustLoadRing is a helper so the test reads as a whole.
func mustLoadRing(t *testing.T, path string) *auth.KeyRing {
	t.Helper()
	ring, err := auth.LoadKeyRing(path)
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	return ring
}

// TestSIGPIPEIgnoredExitOne pins the SIGPIPE class: a stdout pipe whose read
// end is gone must not kill the process — the write fails, the error is
// classified, and the exit is 1 with a named cause. Removing the ignored
// SIGPIPE in run() turns this test red: the child dies of the signal (exit -1,
// no error message, no exit 1), which is exactly the daemon-stranding failure
// the ignore exists to prevent.
func TestSIGPIPEIgnoredExitOne(t *testing.T) {
	bin := buildBurrowBinary(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, lifecyclePortBase)
	sockPath := filepath.Join(dir, "status.sock")

	// A plain serve --daemon: plain-TCP daemon, no device, no handshake with
	// the test's client — just enough for the status socket to appear.
	cmd := exec.Command(bin, "serve", "--daemon", "--addr", addr, "--net", "tcp",
		"--client-key-file", clients, "--server-key-file", sk.seedPath,
		"--status-socket", sockPath, "--max-clients", "1", "--shutdown-timeout", "1s")
	var daemonErr bytes.Buffer
	cmd.Stderr = &daemonErr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	waitFor(t, 10*time.Second, "the status socket", func() bool {
		_, err := os.Stat(sockPath)
		return err == nil
	})

	// The status child writes its document to a pipe with no reader. Closing
	// the read end before the write is the EPIPE the ignore protects.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	child := exec.Command(bin, "status", "--json", sockPath)
	child.Stdout = w
	var childErr bytes.Buffer
	child.Stderr = &childErr
	if err := child.Start(); err != nil {
		t.Fatalf("start status child: %v", err)
	}
	_ = r.Close() // no reader anywhere from here on
	err = child.Wait()
	_ = w.Close()

	if err == nil {
		t.Fatalf("status child exited 0 with a dead stdout pipe; it must exit nonzero")
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		if exitErr.ExitCode() != 1 {
			t.Fatalf("status child exit code = %d, want 1 (named error, not a signal death)", exitErr.ExitCode())
		}
	} else if !strings.Contains(err.Error(), "exit") {
		t.Fatalf("status child error = %v, want an exit failure", err)
	}
	if exit := child.ProcessState.ExitCode(); exit != 1 {
		t.Fatalf("status child ExitCode = %d, want 1 (a process that died of SIGPIPE would be -1)", exit)
	}
	if got := childErr.String(); !strings.Contains(got, "broken pipe") {
		t.Errorf("status child stderr = %q, want a broken pipe message", got)
	}
}

// TestClientUpSIGHUPExitsClean is the client-`up` SIGHUP contract on a real
// process: the child is established (its netinfo line proves the handshake
// completed), SIGHUP lands, and the process exits 0 — it does not die of the
// signal's default disposition, and the deferred teardown runs.
//
// Mutation: delete the withClientSIGHUP wrap in runUp (the client branch) and
// this child dies of SIGHUP (exit -1, no teardown), which the assertion reddens.
func TestClientUpSIGHUPExitsClean(t *testing.T) {
	srvName := "burrow-sig-s"
	cliName := "burrow-sig-c"
	// Root axis needs a real device; skip unless the suite asked for root.
	probe, err := runner.OpenTunDevice(srvName)
	if err != nil {
		skipOrFatalOnOpenFailure(t, "root probe tun.Open "+srvName, err)
	}
	_ = probe.Close()

	const (
		srvCIDR = "10.79.0.1/24"
		cliIP   = "10.79.0.2"
	)

	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{cliIP})
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, teardownRevocationPortBase)

	// Phase 1: the daemon runs in-process on the real device.
	dctx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	srvConf := writeRootServerConf(t, dir, srvName, addr, srvCIDR, clients, sk.seedPath)
	srvOut := &safeBuffer{}
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- iface.UpServer(dctx, strings.NewReader(""), mustLoadServer(t, srvConf), io.Discard, srvOut, iface.NewExecRunner(srvOut), runner.OpenTunDevice, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(srvOut.String(), "daemon serving on "+addr+" [tcp]")
	})

	// Phase 2: the client is a real subprocess on the real device.
	bin := buildBurrowBinary(t)
	cliConf := writeRootClientConf(t, dir, cliName, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0")

	cmd := exec.Command(bin, "up", cliConf)
	var out, errBuf safeBuffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start client: %v", err)
	}
	waitFor(t, 15*time.Second, "the client's device up line (established)", func() bool {
		return strings.Contains(errBuf.String(), `netconf cmd="ip link set `+cliName+` up`)
	})

	// SIGHUP lands after establishment; exit 0 and no signal death.
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGHUP); err != nil {
		t.Fatalf("kill client with SIGHUP: %v", err)
	}

	waitErr := make(chan error, 1)
	go func() { waitErr <- cmd.Wait() }()
	select {
	case err := <-waitErr:
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 0 {
				t.Fatalf("client exit = %v, want 0 (SIGHUP must be consumed, not take the default disposition)\nstderr:\n%s", err, errBuf.String())
			}
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("client did not exit after SIGHUP\nstderr:\n%s", errBuf.String())
	}

	// The retained daemon keeps serving; cancel and wait for it to exit.
	daemonCancel()
	if err := waitDaemonExit(t, srvDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestServerUpSIGHUPReloadsRingKeepsSessionAlive is the server-`up` SIGHUP
// contract on a real process: the child reloads its key ring (the pinned
// reload line is logged) and the live client session is NOT evicted — its
// row is still published and never gets a close line.
//
// Mutation: delete the SIGHUP reload watcher in the daemon path and the reload
// line never appears, reddening this test.
func TestServerUpSIGHUPReloadsRingKeepsSessionAlive(t *testing.T) {
	bin := buildBurrowBinary(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice, bob)
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, teardownRevocationPortBase)
	sock := statusSocketPath(t, "sig-reload.sock")

	cmd := exec.Command(bin, "serve", "--daemon", "--addr", addr, "--net", "tcp",
		"--client-key-file", clients, "--server-key-file", sk.seedPath,
		"--status-socket", sock, "--shutdown-timeout", "1s")
	var dstderr safeBuffer
	cmd.Stderr = &dstderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	waitFor(t, 10*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})
	// The subprocess daemon is alive and its listener may not be bound yet.
	if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("daemon process is not alive after serving line: %v", err)
	}

	// The listener is bound a beat after the serving line (the serve goroutine
	// starts from runner.RunDaemonLifecycle). Poll until it accepts, then start the
	// client.
	waitFor(t, 10*time.Second, "the daemon's listener", func() bool {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	})

	// The readiness probe is itself a stdio session to this daemon: the
	// single-stdio-session tenancy slot is taken at admission, before any
	// handshake bytes, and held until that session's handler retires. The
	// daemon's `raw session failed` line for the probe is written after the
	// release ran, so waiting for it is the observable release condition.
	// A client dialing inside the window is refused with
	// reason=stdio-single-session — the CI race schedule met exactly that
	// on the run this barrier closes.
	waitFor(t, 10*time.Second, "the readiness probe's retirement line", func() bool {
		return strings.Contains(dstderr.String(), "raw session failed")
	})

	// A live stdio client on the subprocess daemon (in-process dial, the
	// daemon is the real signal target).
	dialCtx, dialCancel := context.WithCancel(context.Background())
	defer dialCancel()
	cstdout := &safeBuffer{}
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(dialCtx,
			[]string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned"},
			daemonStdin(dialCtx), cstdout, cstderr)
	}()
	rc := func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Client == "alice"
	}
	ok := func() bool {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if rc() {
				return true
			}
			select {
			case err := <-cdone:
				t.Logf("client exited early: %v (stderr: %s)", err, cstderr.String())
				return false
			case <-time.After(10 * time.Millisecond):
			}
		}
		return false
	}()
	if !ok {
		t.Fatalf("alice's session row never appeared (client stderr: %s, stdout: %s, daemon stderr: %s)", cstderr.String(), cstdout.String(), dstderr.String())
	}

	// The reload: same ring bytes (same sha256), just the SIGHUP delivery.
	newSHA := sha256HexFile(t, clients)
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGHUP); err != nil {
		t.Fatalf("kill daemon with SIGHUP: %v", err)
	}
	reloadLine := fmt.Sprintf("daemon keyring reloaded path=%s clients=2 sha256=%s", clients, newSHA)
	waitFor(t, 5*time.Second, "the reload line", func() bool {
		return logHasLine(dstderr.String(), reloadLine)
	})

	// The live session is NOT evicted: the row stays published.
	if s := parseStatusDocument(t, dialStatusDocument(t, sock)); len(s.Sessions) != 1 || s.Sessions[0].Client != "alice" {
		t.Errorf("sessions after the reload = %v, want only alice's row", s.Sessions)
	}

	// The client is still alive: signal it cleanly and wait for its exit.
	dialCancel()
	select {
	case err := <-cdone:
		if err != nil {
			t.Logf("client exited with %v after the clean signal (tolerated: the assertion is that it exited)", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("client did not exit after the reload")
	}
}

// governance_binding_test.go pins the byte-bound governance: the audited fd
// bytes are exactly the bytes the loaders parse, so a swap of the path
// between audit and load cannot let a loader see unaudited content. The
// seam-swap tests replace the file at the audited path after the audit and
// assert the parsed result describes the audited generation, never the
// swapped one.
//
// Mutation evidence (each red run was performed in this branch):
//   TestAuditBytesMatchLoadedRing   — restore runner.LoadKeyRingHashed's os.ReadFile(path) → red
//   TestAuditBytesMatchServerSeed   — restore runner.LoadServerKeySeed's os.ReadFile(path) → red
//   TestAuditBytesMatchServerPin    — restore loadServerPublicKey's os.ReadFile(path) → red
//   TestAnchorFIFORefusedAtStartupAndReload — restore openAnchorFile's O_NONBLOCK → wedge/hang → red
//   TestDialRefusesLooseIdentityAsRoot     — delete the private-seed audit in dialAuth → red
//   TestPrivateSeedAuditModeTable, TestTrustAnchorAuditModeTable — restore per-class
//     refusal/warning arms in conf.AuditTrustAnchorsBytes/conf.AuditPrivateSeedsBytes → red

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum)
}

func TestAuditBytesMatchLoadedRing(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	ringPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, ringPath, alice)

	_, audited, refusal := conf.AuditTrustAnchorsBytes(true, ringPath)
	if refusal != nil {
		t.Fatalf("audit refusal: %v", refusal)
	}
	auditedBytes, ok := audited[ringPath]
	if !ok {
		t.Fatalf("audited bytes missing for %s", ringPath)
	}

	// Swap: replace the path with a different, still-valid ring AFTER the audit.
	bolt := makeTestIdentity(t, dir, "bolt")
	if err := os.Remove(ringPath); err != nil {
		t.Fatal(err)
	}
	writeClientsFile(t, ringPath, bolt)

	ring, sha, err := runner.LoadKeyRingHashedBytes(ringPath, auditedBytes)
	if err != nil {
		t.Fatalf("runner.LoadKeyRingHashedBytes: %v", err)
	}
	ids := ring.IDs()
	if len(ids) != 1 || ids[0] != "alice" {
		t.Errorf("loaded ring = %v, want the audited generation ([alice]); swap must not leak", ids)
	}
	if want := sha256Hex(auditedBytes); sha != want {
		t.Errorf("reported sha %q != audited-bytes sha %q (loader must hash the governed bytes)", sha, want)
	}
}

func TestAuditBytesMatchServerSeed(t *testing.T) {
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)

	_, audited, refusal := conf.AuditPrivateSeedsBytes(true, sk.seedPath)
	if refusal != nil {
		t.Fatalf("audit refusal: %v", refusal)
	}
	auditedSeed, ok := audited[sk.seedPath]
	if !ok {
		t.Fatalf("audited seed missing for %s", sk.seedPath)
	}

	// Swap: overwrite with a different seed AFTER the audit.
	other := makeTestServerKey(t, t.TempDir())
	otherSeed, err := os.ReadFile(other.seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sk.seedPath, otherSeed, 0o600); err != nil {
		t.Fatal(err)
	}

	seedOut, bundle, err := runner.LoadServerKeySeedBytes(sk.seedPath, auditedSeed)
	if err != nil {
		t.Fatalf("runner.LoadServerKeySeedBytes: %v", err)
	}
	if subtle.ConstantTimeCompare(seedOut, auditedSeed) != 1 {
		t.Errorf("loaded seed != audited seed (swap must not leak)")
	}
	if subtle.ConstantTimeCompare(seedOut, otherSeed) == 1 {
		t.Errorf("loaded seed is the swapped file's seed — loader reopened by path")
	}
	if len(bundle) != 2592+32 {
		t.Errorf("bundle length = %d", len(bundle))
	}
}

func TestAuditBytesMatchServerPin(t *testing.T) {
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)
	// makeTestServerKey writes the pin at 0644; reload governance tolerates it (warn).
	_, audited, refusal := conf.AuditTrustAnchorsBytes(true, sk.pubPath)
	if refusal != nil {
		t.Fatalf("audit refusal: %v", refusal)
	}
	auditedPin, ok := audited[sk.pubPath]
	if !ok {
		t.Fatalf("audited pin missing for %s", sk.pubPath)
	}
	// Swap to a different pin AFTER the audit.
	other := makeTestServerKey(t, t.TempDir())
	otherPub, err := os.ReadFile(other.pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sk.pubPath, otherPub, 0o600); err != nil {
		t.Fatal(err)
	}
	pin, err := iface.LoadServerPublicKeyBytes(sk.pubPath, auditedPin)
	if err != nil {
		t.Fatalf("iface.LoadServerPublicKeyBytes: %v", err)
	}
	if subtle.ConstantTimeCompare(pin, auditedPin) != 1 {
		t.Errorf("loaded pin != audited pin (swap must not leak)")
	}
	if subtle.ConstantTimeCompare(pin, otherPub) == 1 {
		t.Errorf("loaded pin is the swapped file's pin — loader reopened by path")
	}
}

func TestAnchorFIFORefusedAtStartupAndReload(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo-ring.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("startup refuses promptly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- runner.ServeDaemonAuth(ctx, "127.0.0.1:9", nil, "aesgcm", "tcp", 1420,
				time.Second, time.Second, fifo, "", time.Second,
				"", 4, time.Second, "", nil, "", nil, nil, strings.NewReader(""), io.Discard, &safeBuffer{}, false, false, nil, nil)
		}()
		select {
		case err := <-done:
			if err == nil || !errors.Is(err, conf.ErrAnchorNotRegular) {
				t.Fatalf("runner.ServeDaemonAuth = %v, want an conf.ErrAnchorNotRegular refusal", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("runner.ServeDaemonAuth wedged on a FIFO at the ring path")
		}
	})

	t.Run("reload refuses promptly (no reloadMu stall)", func(t *testing.T) {
		// Valid ring to start from, then swap it for a FIFO at reload time.
		dir2 := t.TempDir()
		alice := makeTestIdentity(t, dir2, "alice")
		ringPath := filepath.Join(dir2, "clients.json")
		writeClientsFile(t, ringPath, alice)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := handWiredRunner(t, ctx, ringPath)
		_, _, shaBefore := r.KeyRing.Snapshot()

		if err := os.Remove(ringPath); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(ringPath, 0o600); err != nil {
			t.Fatal(err)
		}

		done := make(chan struct{}, 1)
		go func() {
			r.ReloadKeyRing()
			done <- struct{}{}
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("reloadKeyRing wedged on a FIFO at the ring path")
		}
		_, _, shaAfter := r.KeyRing.Snapshot()
		if shaAfter != shaBefore {
			t.Errorf("a refused reload published a new ring: sha %s -> %s", shaBefore[:8], shaAfter[:8])
		}
	})
}

func TestDialRefusesLooseIdentityAsRoot(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	if err := os.Chmod(alice.seedPath, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(alice.seedPath, 0o600) })

	stderr := &safeBuffer{}
	err := dialAuth(context.Background(), "127.0.0.1:9", nil, 50*time.Millisecond,
		"aesgcm", "tcp", "", 1420, 50*time.Millisecond, 50*time.Millisecond,
		"alice", alice.seedPath, "", true, 0, time.Second, nil, nil, nil, 0,
		strings.NewReader(""), io.Discard, stderr)
	if err == nil || !strings.Contains(err.Error(), "readable by group or other; refusing to use it") {
		t.Fatalf("dialAuth = %v, want the private-seed refusal", err)
	}
}

// governance_callsites_test.go pins the trust-anchor audit WIRED AT POINTS OF
// USE: every flow that authenticates against a key — the flag-path daemon
// (ring + server seed), the conf-path up server (ring at load), the SIGHUP
// key-ring reload, the dial's pinned server key, and the up client's identity
// and pin — routes its anchor paths through the audit before trusting the
// bytes. The capture tests drive the seam (trustAnchorAudit): they prove each
// call site exists, passes the right paths, honors a refusal, and (reload)
// keeps the running ring in service when the refusal lands. The end-to-end
// root tests drive the real audit against real file modes; under
// BURROW_REQUIRE_ROOT=1 they must run, never skip.

// withAuditCapture installs a recording trustAnchorAudit for one test and
// restores the real one afterwards. When refusal is non-nil the fake refuses
// every audit (a synthetic governance refusal, same shape as the real one);
// otherwise audits pass silently. The returned slice pointer accumulates one
// entry per audited path, in call order.
func withAuditCapture(t *testing.T, refusal error) *[]string {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	old := conf.TrustAnchorAuditBytes
	conf.TrustAnchorAuditBytes = func(_ bool, paths ...string) ([]string, map[string][]byte, error) {
		mu.Lock()
		for _, p := range paths {
			if p != "" {
				calls = append(calls, p)
			}
		}
		mu.Unlock()
		if refusal != nil {
			return nil, nil, refusal
		}
		warns, audited, realRefusal := conf.AuditTrustAnchorsBytes(true, paths...)
		return warns, audited, realRefusal
	}
	t.Cleanup(func() { conf.TrustAnchorAuditBytes = old })
	return &calls
}

// withPrivateSeedCapture installs a recording privateSeedAudit for one test
// and restores the real one afterwards. Same shape as withAuditCapture.
func withPrivateSeedCapture(t *testing.T, refusal error) *[]string {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	old := conf.PrivateSeedAuditBytes
	conf.PrivateSeedAuditBytes = func(_ bool, paths ...string) ([]string, map[string][]byte, error) {
		mu.Lock()
		for _, p := range paths {
			if p != "" {
				calls = append(calls, p)
			}
		}
		mu.Unlock()
		if refusal != nil {
			return nil, nil, refusal
		}
		warns, audited, realRefusal := conf.AuditPrivateSeedsBytes(true, paths...)
		return warns, audited, realRefusal
	}
	t.Cleanup(func() { conf.PrivateSeedAuditBytes = old })
	return &calls
}

func TestServeDaemonAuditsRingAndServerKey(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	calls := withAuditCapture(t, nil)
	seedCalls := withPrivateSeedCapture(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, opsIdentityPortBase)
	stderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath},
		strings.NewReader(""), &safeBuffer{}, stderr)
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving")
	})
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	if strings.Join(*calls, ",") != clients {
		t.Errorf("audited paths = %v, want [%s]", *calls, clients)
	}
	if strings.Join(*seedCalls, ",") != sk.seedPath {
		t.Errorf("private-seed audited paths = %v, want [%s]", *seedCalls, sk.seedPath)
	}
}

func TestServeDaemonRefusesLooseAnchor(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	refusal := errors.New("burrow: trust anchor " + clients + ": mode 0666 owned by uid 0, writable outside root; refusing to authenticate against it")
	withAuditCapture(t, refusal)
	withPrivateSeedCapture(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, opsIdentityPortBase)
	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"serve", "--daemon", "--addr", addr,
		"--client-key-file", clients, "--server-key-file", sk.seedPath},
		strings.NewReader(""), &safeBuffer{}, stderr)
	if err == nil || !strings.Contains(err.Error(), "refusing to authenticate against it") {
		t.Fatalf("serve err = %v, want the governance refusal", err)
	}
	if strings.Contains(stderr.String(), "daemon serving") {
		t.Errorf("the daemon served despite the refusal:\n%s", stderr.String())
	}
}

func TestDialAuthAuditsPin(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)

	t.Run("pinned dial audits the pin", func(t *testing.T) {
		calls := withAuditCapture(t, nil)
		stderr := &safeBuffer{}
		addr := reserveAddr(t, opsIdentityPortBase)
		err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--server-key", sk.pubPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("err = %v, want the dead-socket failure", err)
		}
		if strings.Join(*calls, ",") != sk.pubPath {
			t.Errorf("audited paths = %v, want [%s]", *calls, sk.pubPath)
		}
	})

	t.Run("unpinned dial audits nothing it does not trust", func(t *testing.T) {
		calls := withAuditCapture(t, nil)
		stderr := &safeBuffer{}
		addr := reserveAddr(t, opsIdentityPortBase)
		_ = runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned"},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if len(*calls) != 0 {
			t.Errorf("an unpinned dial audited %v; it trusts no key file", *calls)
		}
	})

	t.Run("loose pin refuses before the socket", func(t *testing.T) {
		refusal := errors.New("burrow: trust anchor " + sk.pubPath + ": mode 0666 owned by uid 0, writable outside root; refusing to authenticate against it")
		calls := withAuditCapture(t, refusal)
		stderr := &safeBuffer{}
		addr := reserveAddr(t, opsIdentityPortBase)
		err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--server-key", sk.pubPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if err == nil || !strings.Contains(err.Error(), "refusing to authenticate against it") {
			t.Fatalf("err = %v, want the governance refusal", err)
		}
		if strings.Contains(err.Error(), "connection refused") {
			t.Errorf("the dial reached the socket despite the refusal: %v", err)
		}
		if len(*calls) != 1 {
			t.Errorf("audits = %v, want exactly the one pin", *calls)
		}
	})
}

func TestReloadKeyRingAuditsAndRefusalKeepsRing(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("reload audits the ring path", func(t *testing.T) {
		r := handWiredRunner(t, ctx, clients)
		calls := withAuditCapture(t, nil)
		r.ReloadKeyRing()
		if strings.Join(*calls, ",") != clients {
			t.Errorf("audited paths = %v, want [%s]", *calls, clients)
		}
	})

	t.Run("refusal keeps the running ring", func(t *testing.T) {
		r := handWiredRunner(t, ctx, clients)
		_, _, shaBefore := r.KeyRing.Snapshot()
		// Rewrite the ring WITHOUT bob: if the refusal were ignored, the
		// reload would publish the one-client ring and the log would say
		// reloaded clients=1.
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		t.Cleanup(func() {
			writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
		})
		calls := withAuditCapture(t, errors.New("burrow: trust anchor "+clients+": mode 0666 owned by uid 0, writable outside root; refusing to authenticate against it"))
		r.ReloadKeyRing()
		if len(*calls) != 1 || (*calls)[0] != clients {
			t.Errorf("audited paths = %v, want [%s]", *calls, clients)
		}
		_, _, shaAfter := r.KeyRing.Snapshot()
		if shaAfter != shaBefore {
			t.Errorf("the refused reload published a new ring: sha %s -> %s", shaBefore[:8], shaAfter[:8])
		}
		if ring, _, _ := r.KeyRing.Snapshot(); len(ring.IDs()) != 2 {
			t.Errorf("running ring has %d clients after the refusal, want the original 2", len(ring.IDs()))
		}
	})
}

func TestUpServerAuditsRingAtLoad(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	calls := withAuditCapture(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving")
	})
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("up server exit: %v", err)
	}
	// The ring is audited where iface.UpServer trusts its bytes; the server
	// identity seed is audited at conf load by conf.AuditConfSnapshot (pinned
	// against real modes by the root end-to-end).
	joined := strings.Join(*calls, ",")
	if !strings.Contains(joined, clients) {
		t.Errorf("audited paths = %v, want the ring %s", *calls, clients)
	}
}

// TestRootUpClientConfWarnsOnReadablePin runs the REAL conf-path audit: an up
// client whose pinned server key is group/other-readable gets the trust-anchor
// warning line before anything connects — the pin is a PUBLIC anchor, so it
// warns and never refuses, and carries no false secret-class line. Root axis
// only.
func TestRootUpClientConfWarnsOnReadablePin(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	if err := os.Chmod(sk.pubPath, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sk.pubPath, 0o600) })
	addr := reserveAddr(t, opsIdentityPortBase) // dead: the client fails after the audit
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address = 10.77.0.2")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	_ = runUp(ctx, strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, io.Discard, stderr)
	want := "burrow: trust anchor " + sk.pubPath + ": mode 0644 is looser than 0600"
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr lacks the readable-pin warning %q:\n%s", want, stderr.String())
	}
	if strings.Contains(stderr.String(), "secret "+sk.pubPath) {
		t.Errorf("the public pin got a secret-class line:\n%s", stderr.String())
	}
}

// TestRootDaemonAuditEndToEnd drives the REAL audit against real file modes:
// root-owned-but-world-writable anchors refuse the daemon, and an anchor only
// group-readable warns while the daemon serves. It runs only on the root axis
// (BURROW_REQUIRE_ROOT=1 makes it a failure, never a skip).
func TestRootDaemonAuditEndToEnd(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	t.Run("loose anchor refuses", func(t *testing.T) {
		if err := os.Chmod(clients, 0o666); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(clients, 0o600) })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		stderr := &safeBuffer{}
		err := runContext(ctx, []string{"serve", "--daemon", "--addr", addr,
			"--client-key-file", clients, "--server-key-file", sk.seedPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if err == nil || !strings.Contains(err.Error(), "writable outside root; refusing to authenticate against it") {
			t.Fatalf("serve err = %v, want the governance refusal", err)
		}
	})

	t.Run("readable-but-tight public anchor warns and serves", func(t *testing.T) {
		if err := os.Chmod(clients, 0o640); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(clients, 0o600) })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		stderr := &safeBuffer{}
		done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		warn := "trust anchor " + clients + ": mode 0640 is looser than 0600"
		warnDeadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(stderr.String(), warn) {
			if time.Now().After(warnDeadline) {
				t.Fatalf("no %q warning in daemon stderr:\n%s", warn, stderr.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !strings.Contains(stderr.String(), "daemon serving") {
			t.Errorf("the warning blocked serving:\n%s", stderr.String())
		}
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("readable-but-tight private seed refuses", func(t *testing.T) {
		// The server seed is a private anchor: group-readable is a refusal,
		// not a warning — the warn-only class is public anchors only.
		if err := os.Chmod(sk.seedPath, 0o640); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sk.seedPath, 0o600) })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		stderr := &safeBuffer{}
		err := runContext(ctx, []string{"serve", "--daemon", "--addr", addr,
			"--client-key-file", clients, "--server-key-file", sk.seedPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if err == nil || !strings.Contains(err.Error(), "private seed "+sk.seedPath) {
			t.Fatalf("serve err = %v, want the private-seed refusal", err)
		}
	})
}

// TestUpClientAuditsPinAndIdentity mirrors TestDialAuthAuditsPin for the
// conf-path up client: the pinned server key is audited as a public anchor
// and the client identity file as a private seed, both before anything dials.
func TestUpClientAuditsPinAndIdentity(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, opsIdentityPortBase) // dead: the client fails after the audit
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address = 10.77.0.2")

	calls := withAuditCapture(t, nil)
	seedCalls := withPrivateSeedCapture(t, nil)
	stderr := &safeBuffer{}
	_ = runUp(context.Background(), strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, io.Discard, stderr)
	if strings.Join(*calls, ",") != sk.pubPath {
		t.Errorf("audited paths = %v, want [%s]", *calls, sk.pubPath)
	}
	if strings.Join(*seedCalls, ",") != alice.seedPath {
		t.Errorf("private-seed audited paths = %v, want [%s]", *seedCalls, alice.seedPath)
	}
}

// TestUpServerAuditsServerKeyFile mirrors TestDialAuthAuditsPin for the
// conf-path up server: the server identity seed is audited as a private seed
// before anything binds.
func TestUpServerAuditsServerKeyFile(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)

	seedCalls := withPrivateSeedCapture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runUp(ctx, strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, io.Discard, stderr)
	}()
	// The audit runs before the TUN opens. Unprivileged the run then fails
	// at the device open; under root the device opens and the server keeps
	// serving, so the run is bounded by cancellation either way — the
	// audited paths are what this test pins.
	select {
	case err := <-done:
		if err != nil {
			t.Logf("run ended on its own with %v (expected unprivileged: the device open fails the run)", err)
		}
		// Ended on its own (unprivileged: the device open fails the run).
	case <-time.After(2 * time.Second):
		// Rooted: the device opened and the server keeps serving; bound
		// the run with cancellation.
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Logf("run exited with %v after cancel (tolerated: the audited paths above are the assertions)", err)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("the run did not exit after cancellation")
		}
	}
	if strings.Join(*seedCalls, ",") != sk.seedPath {
		t.Errorf("private-seed audited paths = %v, want [%s]", *seedCalls, sk.seedPath)
	}
}

// TestUpClientRefusesLoosePin is the root end-to-end proof: a root-run up
// client whose pinned server key is writable outside root is refused before
// anything dials.
func TestUpClientRefusesLoosePin(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	if err := os.Chmod(sk.pubPath, 0o666); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sk.pubPath, 0o600) })
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address = 10.77.0.2")

	stderr := &safeBuffer{}
	err := runUp(context.Background(), strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, io.Discard, stderr)
	if err == nil || !strings.Contains(err.Error(), "writable outside root; refusing to authenticate against it") {
		t.Fatalf("runUp err = %v, want the governance refusal", err)
	}
}

// TestUpServerRefusesLooseServerKeyFile is the root end-to-end proof: a
// root-run up server whose server identity seed is writable outside root is
// refused before anything binds.
func TestUpServerRefusesLooseServerKeyFile(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	if err := os.Chmod(sk.seedPath, 0o666); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sk.seedPath, 0o600) })
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)

	stderr := &safeBuffer{}
	err := runUp(context.Background(), strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, io.Discard, stderr)
	if err == nil || !strings.Contains(err.Error(), "writable outside root; refusing to use it") {
		t.Fatalf("runUp err = %v, want the private-seed refusal", err)
	}
}

// TestUpClientRefusesReadablePrivateSeed is the root end-to-end proof: a
// root-run up client whose identity file is group/other-readable is refused
// (the private-seed class, distinct from the public-anchor warn rule).
func TestUpClientRefusesReadablePrivateSeed(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	if err := os.Chmod(alice.seedPath, 0o640); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(alice.seedPath, 0o600) })
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address = 10.77.0.2")

	stderr := &safeBuffer{}
	err := runUp(context.Background(), strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, io.Discard, stderr)
	if err == nil || !strings.Contains(err.Error(), "readable by group or other; refusing to use it") {
		t.Fatalf("runUp err = %v, want the private-seed refusal", err)
	}
}

// TestUpServerRefusesReadablePrivateSeed is the root end-to-end proof: a
// root-run up server whose server identity seed is group/other-readable is
// refused.
func TestUpServerRefusesReadablePrivateSeed(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	if err := os.Chmod(sk.seedPath, 0o640); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sk.seedPath, 0o600) })
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)

	stderr := &safeBuffer{}
	err := runUp(context.Background(), strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, io.Discard, stderr)
	if err == nil || !strings.Contains(err.Error(), "readable by group or other; refusing to use it") {
		t.Fatalf("runUp err = %v, want the private-seed refusal", err)
	}
}

// TestEvidenceFIFODoesNotWedge pins the O_NONBLOCK fix: a FIFO at the
// evidence path cannot wedge the open — the open returns promptly and the
// regular-file check refuses it.
func TestEvidenceFIFODoesNotWedge(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "evidence.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := runner.OpenEvidenceFile(fifo, true)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Errorf("runner.OpenEvidenceFile on a FIFO returned nil; want a refusal")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("runner.OpenEvidenceFile wedged on a FIFO")
	}
}
