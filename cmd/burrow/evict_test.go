//go:build unix

package main

// evict_test.go is the eviction-mechanism proof surface:
//
//	early registration — a session that authenticated on the pre-reload ring is
//	      evictable from the moment auth passes (early registration + live-ring
//	      re-check): paused pre-handshake connections consume no registry
//	      slot, carry no tun_ip claim, and are ALL catchable; the re-check
//	      judges (removed / rotated / retained) against the live ring, and an
//	      eviction against a still-raw tracked conn closes the socket directly.
//	key rotation — replacing a retained id's public_key evicts the live session
//	      with the sanctioned line `reason=key rotated` and releases its tun_ip
//	      so a fresh session on the new key is assigned the same address in the
//	      same daemon lifetime; the removed-id line stays byte-identical (its
//	      pins live in keyring_unix_test.go) and retained-and-unchanged
//	      sessions are never touched.
//	dispatched force-closes — one victim parked on a stalled
//	      transport (the backpressure shape) neither delays the next victim's
//	      close nor parks reloadKeyRing, and the blocked close still lands.
//
// Ports come from the 21000-21099 range (reserveAddr(t, teardownRevocationPortBase)).

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// parkedConn is a client that completed the auth exchange and stopped before
// the tunnel handshake: the daemon-side handler is parked in Handshake, the
// session is not yet admitted — exactly the window early registration closes.
type parkedConn struct {
	conn *tunnel.Conn
}

// establishParked dials, runs the real v2 client exchange, builds the tunnel
// Conn, and deliberately does NOT handshake.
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
	case <-alice2Done:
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
	case <-cdone:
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
	case <-alice2Done:
	case <-time.After(10 * time.Second):
		t.Fatal("re-evicted dial never exited")
	}

	cancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}
