//go:build unix

package main

// keyring_evict_test.go is the Phase V Track 2 proof of ruling D-V4 (AC-V3):
// removing a client from the key ring and sending SIGHUP force-closes that
// client's live sessions through the daemon's conns seam, while sessions of
// retained clients keep running untouched (SPEC-T T5 semantics unchanged).
//
// The pinned close-line shape is the existing stdio close line with
// state=evicted in the state field and the eviction reason appended at line
// end (` reason=key removed from ring`) — the T7 line-end append idiom, so
// every close line of a session that was not evicted stays byte-identical.
// The eviction releases the transport with the authenticated EOF frame (not a
// raw transport death), so the evicted client observes a CLEAN tunnel end:
// the same exit class as any other peer-side EOF (exit 0 under the D-V3
// contract), never state=truncated. Contrast TestStdioDialExitClasses, where
// a raw transport death followed by a signal exits non-zero.
//
// Ports come from the Phase V range (20900-20999).

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// evictedCloseLine builds the pinned regexp for an evicted stdio close line:
// the AC-T10 duration-bearing close line with state=evicted and the line-end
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

// TestKeyRingReloadEvictsClientProcess is the D-V4 end-to-end scenario on the
// real stdio client path: a `dial` client connects, the ring drops it, the
// SIGHUP reload evicts the session (pinned close line in the daemon log, the
// status row gone), the daemon stays up and serves the retained client, and
// the evicted client observes a clean tunnel end — a subsequent signal stop
// exits 0 with no state line (the clean class of the D-V3 contract, not the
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
	addr := reserveAddr(t, phaseVBase)
	sock := statusSocketPath(t, "evict-proc.sock")
	dstderr := &safeBuffer{}
	release := make(chan struct{})
	// W11: the daemon stdin leads with a one-shot establishment probe and
	// then behaves exactly like the old blockingReader (open stdin until
	// `release`). See the gate at the SIGHUP below for why the probe must
	// reach the client before the ring reload fires.
	daemonStdinR := io.MultiReader(bytes.NewReader([]byte("w11-established\n")), blockingReader{done: release})
	daemonDone := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
		daemonStdinR, io.Discard, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// The evicted client runs the real stdio dial path with its own context
	// that the test only cancels AFTER the eviction has happened — the D-V3
	// shape "an end that already happened must survive the cancel".
	dialCtx, dialCancel := context.WithCancel(context.Background())
	defer dialCancel()
	cstderr := &safeBuffer{}
	cstdout := &safeBuffer{}
	clientDone := make(chan error, 1)
	go func() {
		clientDone <- runContext(dialCtx,
			[]string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath},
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

	// W11: the establishment gate — SIGHUP may only fire once the tunnel is
	// OBSERVABLY established. The status row above is published at
	// registry.Add (daemon_run.go), which runs BEFORE the stdio branch's
	// tunnel handshake: runSession's first act is c.Handshake(). A reload
	// fired inside that window hands the eviction a half-open tunnel: the
	// dispatched force-close (evict.go, W2c) kills the transport mid-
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
		return strings.Contains(cstdout.String(), "w11-established\n")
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
	// non-zero with state=truncated instead — the D-V3 classes).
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

// TestPacketPlaneEvictionCloseLine is the V8 end-to-end pin that the Phase V
// eviction seam (ruling D-V4) serves the packet plane too: two packet clients
// connect, a key-ring reload drops alice, and her session retires on the
// pinned packet close line — the packet counters after plane=packets,
// state=evicted, and ` reason=key removed from ring` at line end, with no
// truncation/close/stream/spoofed fields behind it (the EOF-frame release is
// clean). Her status row leaves the document and she exits 0 with no state
// line (the D-V3 clean class). Bob's packet session is untouched: his row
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
	addr := reserveAddr(t, phaseVBase)
	sock := statusSocketPath(t, "evict-packets.sock")
	dstderr := &safeBuffer{}
	daemonDone := startPacketDaemon(t, ctx, addr, clients, []string{"--status-socket", sock}, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// Two real packet-plane dials on fake TUNs. Their own contexts are only
	// cancelled after the eviction — the D-V3 shape: an end that already
	// happened must survive the cancel.
	startPacketDial := func(id testIdentity, tunName string) (context.CancelFunc, <-chan error, *safeBuffer) {
		t.Helper()
		dialCtx, dialCancel := context.WithCancel(context.Background())
		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		// D-W3: this eviction test asserts keyring reload/eviction accounting,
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
	// exited non-zero with state=truncated instead — the D-V3 classes).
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
	// packet exit (the V7(b) class): exit 0.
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
// gets no close line, and it still carries traffic after the reload (T5: a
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
	addr := reserveAddr(t, phaseVBase)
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
// AC-V3: a successful reload that removes nobody adds exactly the pinned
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
	addr := reserveAddr(t, phaseVBase)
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
