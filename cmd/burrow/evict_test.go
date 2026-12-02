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
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/daemon"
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

// blockingCloser is a tracked transport whose Close parks — the stalled-peer
// shape — until the test releases it.
type blockingCloser struct {
	release    chan struct{}
	closedOnce sync.Once
	closed     chan struct{} // signals Close was ENTERED (the dispatch ran)
	doneOnce   sync.Once
	done       chan struct{} // signals Close RETURNED
}

func (b *blockingCloser) Close() error {
	b.closedOnce.Do(func() { close(b.closed) })
	<-b.release
	b.doneOnce.Do(func() { close(b.done) })
	return nil
}

// fastCloser is a tracked transport that closes immediately and counts calls.
type fastCloser struct {
	mu     sync.Mutex
	closes int
}

func (f *fastCloser) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closes++
	return nil
}

func (f *fastCloser) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closes
}

// cancelFlag records that an eviction hook fired.
type cancelFlag struct {
	once  sync.Once
	fired chan struct{}
}

func (c *cancelFlag) cancel() { c.once.Do(func() { close(c.fired) }) }

func (c *cancelFlag) firedNow() bool {
	select {
	case <-c.fired:
		return true
	default:
		return false
	}
}

// handWiredRunner builds the hand-wired daemonRunner the white-box eviction
// tests drive directly (same shape as the reload-concurrency test).
func handWiredRunner(t *testing.T, ctx context.Context, ringPath string) *daemonRunner {
	t.Helper()
	ring, err := auth.LoadKeyRing(ringPath)
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	logbuf := &safeBuffer{}
	return &daemonRunner{
		registry:    daemon.NewRegistry(0),
		conns:       make(map[string]io.Closer),
		evictables:  make(map[string]*evictableSession),
		policy:      "aesgcm",
		keyRing:     newKeyRingHolder(ring, ringPath, sha256HexFile(t, ringPath)),
		authTimeout: 10 * time.Second,
		ctx:         ctx,
		stdin:       &lockedReader{r: strings.NewReader("")},
		stdout:      &lockedWriter{w: io.Discard},
		log:         &lockedWriter{w: logbuf},
	}
}

func identityPub(t *testing.T, id testIdentity) []byte {
	t.Helper()
	key, err := hex.DecodeString(id.pubHex)
	if err != nil {
		t.Fatalf("decode %s public key: %v", id.id, err)
	}
	return key
}

// TestEvictDispatchKeepsReloadPrompt is the dispatch proof: two victims of one
// reload — the first one's transport parks its Close (the stalled-peer shape) — plus a
// retained client. The evicted second victim's transport must still be closed
// promptly (<= ~1 s), reloadKeyRing must RETURN while the first victim is
// still parked (the SIGHUP watcher goes back to Wait; a second SIGHUP is
// processable), the retained client must never be touched, and the parked
// close must still land when the peer is released. Before the dispatch rule the pass ran
// forceCloseSession serially under reloadMu: victim two waited on victim one
// and the second reload blocked forever.
func TestEvictDispatchKeepsReloadPrompt(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice, bob)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := handWiredRunner(t, ctx, clients)

	// s1: alice's session on a parked transport; s2: alice's second session,
	// closing fast; s3: bob's retained, unchanged session.
	release := make(chan struct{})
	blocked := &blockingCloser{release: release, closed: make(chan struct{}), done: make(chan struct{})}
	r.track("s1", blocked)
	victim2 := &fastCloser{}
	r.track("s2", victim2)
	retained := &fastCloser{}
	r.track("s3", retained)
	f1, f2, f3 := &cancelFlag{fired: make(chan struct{})}, &cancelFlag{fired: make(chan struct{})}, &cancelFlag{fired: make(chan struct{})}
	r.trackEvictable("s1", "alice", identityPub(t, alice), f1.cancel)
	r.trackEvictable("s2", "alice", identityPub(t, alice), f2.cancel)
	r.trackEvictable("s3", "bob", identityPub(t, bob), f3.cancel)

	// The operator drops alice; bob stays byte-identical.
	writeClientsFile(t, clients, bob)

	start := time.Now()
	r.reloadKeyRing()
	if d := time.Since(start); d > time.Second {
		t.Errorf("reloadKeyRing took %v with a parked victim: the pass is not dispatched", d)
	}

	// Both victims: reason recorded, hooks cancelled, closes dispatched —
	// including the parked one, whose Close was ENTERED concurrently.
	if got := r.evictReason("s1"); got != "key removed from ring" {
		t.Errorf("s1 eviction reason = %q", got)
	}
	if got := r.evictReason("s2"); got != "key removed from ring" {
		t.Errorf("s2 eviction reason = %q", got)
	}
	if !f1.firedNow() || !f2.firedNow() {
		t.Error("eviction hooks were not cancelled")
	}
	waitFor(t, time.Second, "the parked victim's dispatched close to be entered", func() bool {
		select {
		case <-blocked.closed:
			return true
		default:
			return false
		}
	})
	// The second victim must not wait on the first: its close lands within
	// the same ~1 s window.
	deadline := time.Now().Add(time.Second)
	for victim2.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if victim2.count() == 0 {
		t.Error("second victim's transport was not closed within 1s of the first victim's parked close")
	}

	// The retained client is untouched: never closed, never cancelled, no
	// reason. (Byte-identical logging is pinned e2e by
	// TestKeyRingReloadNoRemovalsLogsNothingNew.)
	time.Sleep(200 * time.Millisecond)
	if retained.count() != 0 {
		t.Errorf("retained client's transport was closed %d times on a rotation-free reload", retained.count())
	}
	if f3.firedNow() {
		t.Error("retained client's eviction hook was cancelled")
	}
	if got := r.evictReason("s3"); got != "" {
		t.Errorf("retained client got an eviction reason: %q", got)
	}

	// A SECOND reload while the first victim is still parked returns
	// promptly — the watcher is back at Wait and a second SIGHUP is
	// processable — and the parked close has still not returned.
	start = time.Now()
	r.reloadKeyRing()
	if d := time.Since(start); d > time.Second {
		t.Errorf("second reloadKeyRing took %v behind a parked victim", d)
	}
	select {
	case <-blocked.done:
		t.Error("parked close returned before the peer was released")
	default:
	}

	// Release the stalled peer: the dispatched close lands on its own.
	close(release)
	waitFor(t, 5*time.Second, "the dispatched close to land after release", func() bool {
		select {
		case <-blocked.done:
			return true
		default:
			return false
		}
	})
}

// TestEvictRotationAndRecheckReasons is the white-box matrix over the
// eviction decision itself: under the new ring, a retained-unchanged session
// is untouched, a same-id rotated-key session evicts with reason=key rotated,
// a vanished id evicts with reason=key removed from ring, and the same three
// verdicts come back from the admission re-check. It also proves the
// raw-conn case of forceCloseSession: an evicted session whose tracked
// transport is still a raw net.Conn (mid-exchange or mid-handshake) has that
// socket closed directly, which is what wakes a parked handshake.
func TestEvictRotationAndRecheckReasons(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice") // retained unchanged
	carol := makeTestIdentity(t, dir, "carol") // same id, key rotated out
	dave := makeTestIdentity(t, dir, "dave")   // authenticated, id removed
	rotCarol := makeTestIdentity(t, dir, "carol-rotated")
	rotCarol.id = "carol"

	// The ring the sessions authenticated on, then the new ring: alice kept,
	// carol rotated, dave gone.
	v1 := filepath.Join(dir, "ring-v1.json")
	writeClientsFile(t, v1, alice, carol, dave)
	v2 := filepath.Join(dir, "ring-v2.json")
	writeClientsFile(t, v2, alice, rotCarol)
	newRing, err := auth.LoadKeyRing(v2)
	if err != nil {
		t.Fatalf("load ring v2: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The holder already presents the NEW generation: that is the state the
	// the admission re-check observes for a session authenticated on the old snapshot.
	r := handWiredRunner(t, ctx, v1)
	r.keyRing.replace(newRing, v2, sha256HexFile(t, v2))

	// Live sessions authenticated against the v1 generation.
	a, c, d := &cancelFlag{fired: make(chan struct{})}, &cancelFlag{fired: make(chan struct{})}, &cancelFlag{fired: make(chan struct{})}
	keptT, rotatedT := &fastCloser{}, &fastCloser{}
	// dave is still mid-handshake: the conns seam holds his RAW socket.
	davePeer, daveRaw := net.Pipe()
	defer func() { _ = davePeer.Close() }()
	r.track("sa", keptT)
	r.track("sc", rotatedT)
	r.track("sd", daveRaw)
	r.trackEvictable("sa", "alice", identityPub(t, alice), a.cancel)
	r.trackEvictable("sc", "carol", identityPub(t, carol), c.cancel)
	r.trackEvictable("sd", "dave", identityPub(t, dave), d.cancel)

	r.evictRemovedClients(newRing)

	// Verdicts recorded on the hooks.
	if got := r.evictReason("sa"); got != "" {
		t.Errorf("retained-unchanged session got reason %q, want untouched", got)
	}
	if got := r.evictReason("sc"); got != "key rotated" {
		t.Errorf("rotated session reason = %q, want %q", got, "key rotated")
	}
	if got := r.evictReason("sd"); got != "key removed from ring" {
		t.Errorf("removed session reason = %q, want %q", got, "key removed from ring")
	}
	// Actions: alice untouched; carol cancelled and closed; dave cancelled
	// and his RAW socket closed — his peer sees the socket death immediately.
	time.Sleep(100 * time.Millisecond)
	if keptT.count() != 0 || a.firedNow() {
		t.Errorf("retained session was acted on: closes=%d cancelled=%v", keptT.count(), a.firedNow())
	}
	if !c.firedNow() || rotatedT.count() == 0 {
		t.Errorf("rotated session not released: cancelled=%v closes=%d", c.firedNow(), rotatedT.count())
	}
	if !d.firedNow() {
		t.Error("removed session's hook was not cancelled")
	}
	_ = davePeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := davePeer.Read(make([]byte, 1)); err == nil {
		t.Errorf("evicted raw conn still open: read %d bytes, want a socket death", n)
	}

	// The same three verdicts from the admission re-check, on fresh hooks. The
	// retained one returns "" and acts on nothing.
	ra := &cancelFlag{fired: make(chan struct{})}
	rc := &cancelFlag{fired: make(chan struct{})}
	rd := &cancelFlag{fired: make(chan struct{})}
	keptT2, rotatedT2 := &fastCloser{}, &fastCloser{}
	r.track("ra", keptT2)
	r.track("rc", rotatedT2)
	r.trackEvictable("ra", "alice", identityPub(t, alice), ra.cancel)
	r.trackEvictable("rc", "carol", identityPub(t, carol), rc.cancel)
	r.trackEvictable("rd", "dave", identityPub(t, dave), rd.cancel)
	if got := r.recheckRingAfterRegister("ra", "alice", identityPub(t, alice)); got != "" {
		t.Errorf("recheck retained verdict = %q, want empty", got)
	}
	if got := r.recheckRingAfterRegister("rc", "carol", identityPub(t, carol)); got != "key rotated" {
		t.Errorf("recheck rotated verdict = %q, want %q", got, "key rotated")
	}
	if got := r.recheckRingAfterRegister("rd", "dave", identityPub(t, dave)); got != "key removed from ring" {
		t.Errorf("recheck removed verdict = %q, want %q", got, "key removed from ring")
	}
	waitFor(t, time.Second, "the re-check evictions to release their transports", func() bool {
		return rotatedT2.count() > 0
	})
	if keptT2.count() != 0 || ra.firedNow() {
		t.Errorf("re-checked retained session was acted on: closes=%d cancelled=%v", keptT2.count(), ra.firedNow())
	}
	if !rc.firedNow() || !rd.firedNow() {
		t.Error("re-check evictions did not cancel their hooks")
	}
}

// installReloadSwapHook wires the reload-window seam (keyring_holder.go) for
// one test and restores the previous value on cleanup. Tests that install it
// call reloadKeyRing directly from the test goroutine, so the hook variable
// itself has a single accessing goroutine.
func installReloadSwapHook(t *testing.T, hook func()) {
	t.Helper()
	prev := reloadSwapHook
	reloadSwapHook = hook
	t.Cleanup(func() { reloadSwapHook = prev })
}

// TestEvictReloadLateRegistrationEvicted is the reload-window proof on the
// stdio plane: a session that authenticated on the previous ring completes
// its registration exactly between the eviction scan and the holder swap.
// The registration must park on the registry lock until the swap and the
// generation bump have landed, so the session's own live-ring re-check
// judges it against the ring the daemon actually serves: a removed id
// evicts from the re-check, with the pinned reason=key removed from ring
// value, its cancel hook fires, and its transport is released. The mutation
// this test names is the unfenced reload order — releasing the registry lock
// before the swap: the session then registers while the swap is still in
// flight, snapshots the OLD ring with an unchanged generation, judges itself
// retained, and BOTH eviction passes skip it forever (a revoked stdio
// session that runs until it ends itself).
func TestEvictReloadLateRegistrationEvicted(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice") // removed by the reload
	bob := makeTestIdentity(t, dir, "bob")     // the retained control
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice, bob)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := handWiredRunner(t, ctx, clients)

	// The late session: its conns-seam transport is tracked from accept, so
	// the eviction's dispatched force-close reaches it the moment it
	// registers and is judged.
	lateCancel := &cancelFlag{fired: make(chan struct{})}
	lateConn := &fastCloser{}
	r.track("late", lateConn)

	verdict := make(chan string, 1) // the late session's re-check return value
	early := make(chan string, 1)   // ...if the hook itself already saw it
	installReloadSwapHook(t, func() {
		// Fire inside the scan→swap window: the session registers (or must
		// block trying) and re-checks exactly where the race used to land.
		go func() {
			r.trackEvictable("late", "alice", identityPub(t, alice), lateCancel.cancel)
			verdict <- r.recheckRingAfterRegister("late", "alice", identityPub(t, alice))
		}()
		select {
		case got := <-verdict:
			// The unfenced order: the session judged itself before the swap
			// ever landed — against the ring it is already revoked from.
			early <- got
		case <-time.After(250 * time.Millisecond):
			// The fenced order: the registration is parked until the swap
			// and the generation bump are done, so no verdict exists yet.
		}
	})

	// The operator drops alice; bob stays.
	writeClientsFile(t, clients, bob)
	r.reloadKeyRing()

	// Exactly one channel carries the verdict: whichever observed it first.
	var reason string
	select {
	case reason = <-verdict:
	case reason = <-early:
	case <-time.After(5 * time.Second):
		t.Fatal("the late-registering session never received its re-check verdict")
	}
	if reason != "key removed from ring" {
		t.Fatalf("late-session re-check verdict = %q, want the pinned reason; %q means it escaped both the eviction scan and the swap-fenced re-check", reason, reason)
	}
	if got := r.evictReason("late"); got != "key removed from ring" {
		t.Errorf("recorded close reason = %q, want the pinned eviction reason the close line names", got)
	}
	if !lateCancel.firedNow() {
		t.Error("the late session's cancel hook never fired")
	}
	waitFor(t, time.Second, "the late session's dispatched transport close", func() bool {
		return lateConn.count() > 0
	})
}

// TestEvictAssignmentChange is the assignment-change eviction proof: a retained client whose tun_ip
// moved in the new ring generation is evicted with the pinned reason
// "assignment changed", while a retained client with the same key and the
// same address is untouched. The captured addresses come from the ring
// snapshot the session used (setAssignments), not from the live ring.
func TestEvictAssignmentChange(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")

	v1 := filepath.Join(dir, "ring-v1.json")
	writeTunClients(t, v1, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	v2 := filepath.Join(dir, "ring-v2.json")
	// alice's address moved; bob's did not.
	writeTunClients(t, v2, []testIdentity{alice, bob}, []string{"10.77.0.5", "10.77.0.3"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := handWiredRunner(t, ctx, v1)

	a := &cancelFlag{fired: make(chan struct{})}
	b := &cancelFlag{fired: make(chan struct{})}
	r.trackEvictable("sa", "alice", identityPub(t, alice), a.cancel)
	r.trackEvictable("sb", "bob", identityPub(t, bob), b.cancel)
	// Capture the assignments the way openPacketSession does.
	r.evictMu.Lock()
	r.evictables["sa"].setAssignments(netip.MustParseAddr("10.77.0.2"), netip.Addr{})
	r.evictables["sb"].setAssignments(netip.MustParseAddr("10.77.0.3"), netip.Addr{})
	r.evictMu.Unlock()

	newRing, err := auth.LoadKeyRing(v2)
	if err != nil {
		t.Fatalf("load ring v2: %v", err)
	}
	r.evictRemovedClients(newRing)

	if got := r.evictReason("sa"); got != "assignment changed" {
		t.Errorf("moved session reason = %q, want %q", got, "assignment changed")
	}
	if got := r.evictReason("sb"); got != "" {
		t.Errorf("retained session reason = %q, want empty", got)
	}
	if !a.firedNow() {
		t.Error("moved session's hook was not cancelled")
	}
	if b.firedNow() {
		t.Error("retained session's hook was cancelled")
	}
}

// orderRecorder is a tracked transport that appends every close to a shared
// event log, so a test can pin the ORDER of an eviction's side effects.
type orderRecorder struct {
	mu     *sync.Mutex
	events *[]string
}

func (o *orderRecorder) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	*o.events = append(*o.events, "close")
	return nil
}

// TestEvictAssignmentClosesRawThenReleasesAddress pins the side-effect order
// inside forceCloseSession for an assignment-change eviction: the raw
// transport close happens FIRST (it is what produces the truncation the
// client's redial depends on — a Detach that wakes the handler's EOF first
// can hand the client a clean exit), and the activated session's Detach —
// its address-claim release — runs immediately after, in the same dispatcher
// goroutine, so the claim is reusable long before a woken redial can finish
// its handshake and register, and never waits on the handler goroutine's
// scheduling. Detach is wired only on the packet plane, so stdio sessions and
// every non-assignment reason keep their existing close paths unchanged.
//
// Mutation: move the detach back before the close — the order inverts (red,
// and the exit-class flake returns). Delete the detach — no "detach" event
// is recorded (red).
func TestEvictAssignmentClosesRawThenReleasesAddress(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	v1 := filepath.Join(dir, "ring-v1.json")
	writeTunClients(t, v1, []testIdentity{alice}, []string{"10.77.0.2"})
	v2 := filepath.Join(dir, "ring-v2.json")
	writeTunClients(t, v2, []testIdentity{alice}, []string{"10.77.0.5"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := handWiredRunner(t, ctx, v1)
	newRing, err := auth.LoadKeyRing(v2)
	if err != nil {
		t.Fatalf("load ring v2: %v", err)
	}

	var mu sync.Mutex
	var events []string
	r.track("sa", &orderRecorder{mu: &mu, events: &events})
	r.trackEvictable("sa", "alice", identityPub(t, alice), func() {})
	r.evictMu.Lock()
	e := r.evictables["sa"]
	e.setAssignments(netip.MustParseAddr("10.77.0.2"), netip.Addr{})
	e.setDetach(func() {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, "detach")
	})
	r.evictMu.Unlock()

	r.evictRemovedClients(newRing)

	waitFor(t, 5*time.Second, "the evicted session's release and close", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(events) >= 2
	})
	mu.Lock()
	got := strings.Join(events, ",")
	mu.Unlock()
	if got != "close,detach" {
		t.Errorf("assignment-eviction event order = %q, want %q", got, "close,detach")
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

// TestEvictReasonVocabulary pins the eviction reason vocabulary: the three
// sanctioned reasons, byte-frozen.
func TestEvictReasonVocabulary(t *testing.T) {
	want := []string{"key removed from ring", "key rotated", "assignment changed"}
	got := []string{evictCloseReason, evictCloseReasonRotated, evictCloseReasonAssignment}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("eviction reason vocabulary = %v, want %v", got, want)
	}
}

// TestRingEvictReasonTable pins the direct ringEvictReason ruling across the
// assignment axis: a moved v4 or v6 address evicts with the assignment reason,
// an unchanged session is retained, a vanished id evicts with the removal
// reason, a rotated key evicts with the rotation reason, and a zero-address
// stdio session is never judged on assignments. The production call sites that
// consume the reason (daemon_run.go setAssignments, the reload pass) are
// covered by the assignment-changed e2e test below; this table pins the ruling
// itself.
func TestRingEvictReasonTable(t *testing.T) {
	pub := testKey(t, 1)
	otherPub := testKey(t, 2)
	addr := netip.MustParseAddr("10.77.0.2")
	moved := netip.MustParseAddr("10.77.0.9")
	v6 := netip.MustParseAddr("fd00::2")
	v6Moved := netip.MustParseAddr("fd00::3")

	cases := []struct {
		name    string
		ring    *auth.KeyRing
		authKey []byte
		tunIP   netip.Addr
		tun6    netip.Addr
		want    string
	}{
		{"moved v4", ringOf(t, []auth.Entry{{ID: "alice", PublicKey: pub, TunIP: moved}}), pub, addr, netip.Addr{}, "assignment changed"},
		{"moved v6", ringOf(t, []auth.Entry{{ID: "alice", PublicKey: pub, TunIP: addr, Tun6IP: v6Moved}}), pub, addr, v6, "assignment changed"},
		{"unchanged", ringOf(t, []auth.Entry{{ID: "alice", PublicKey: pub, TunIP: addr, Tun6IP: v6}}), pub, addr, v6, ""},
		{"vanished id", ringOf(t, []auth.Entry{{ID: "bob", PublicKey: pub, TunIP: addr}}), pub, addr, netip.Addr{}, "key removed from ring"},
		{"rotated key", ringOf(t, []auth.Entry{{ID: "alice", PublicKey: otherPub, TunIP: addr}}), pub, addr, netip.Addr{}, "key rotated"},
		{"zero-address stdio session", ringOf(t, []auth.Entry{{ID: "alice", PublicKey: pub}}), pub, netip.Addr{}, netip.Addr{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ringEvictReason(tc.ring, "alice", tc.authKey, tc.tunIP, tc.tun6); got != tc.want {
				t.Errorf("ringEvictReason(%s) = %q, want %q", tc.name, got, tc.want)
			}
		})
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
