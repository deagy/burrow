//go:build unix

package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/internal/testutil"
	"github.com/deagy/burrow/pkg/auth"
)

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

// handWiredRunner builds the hand-wired DaemonRunner the white-box eviction
// tests drive directly (same shape as the reload-concurrency test).
func handWiredRunner(t *testing.T, ctx context.Context, ringPath string) *DaemonRunner {
	t.Helper()
	ring, err := auth.LoadKeyRing(ringPath)
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	logbuf := &safeBuffer{}
	return &DaemonRunner{
		Registry:    daemon.NewRegistry(0),
		Conns:       make(map[string]io.Closer),
		evictables:  make(map[string]*evictableSession),
		Policy:      "aesgcm",
		KeyRing:     NewKeyRingHolder(ring, ringPath, sha256HexFile(t, ringPath)),
		AuthTimeout: 10 * time.Second,
		Ctx:         ctx,
		Stdin:       NewLockedReader(strings.NewReader("")),
		Stdout:      NewLockedWriter(io.Discard),
		Log:         NewLockedWriter(logbuf),
	}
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
	r.trackEvictable("s1", "alice", identityBundle(t, alice), f1.cancel)
	r.trackEvictable("s2", "alice", identityBundle(t, alice), f2.cancel)
	r.trackEvictable("s3", "bob", identityBundle(t, bob), f3.cancel)

	// The operator drops alice; bob stays byte-identical.
	writeClientsFile(t, clients, bob)

	start := time.Now()
	// Goroutine baseline before the pass dispatches anything: the eviction
	// pass runs `go forceCloseSession` per victim, and every dispatch must
	// retire with its close. Checked at the end of the test, after the last
	// dispatched close lands — a dispatch that outlives its session is this
	// suite's leak class seen from the goroutine side.
	mark := testutil.Mark()
	r.ReloadKeyRing()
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
	r.ReloadKeyRing()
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
	// Every dispatched close has landed, so every dispatch goroutine is on
	// its way out. The settle gives it a bounded window and, when a dispatch
	// stays parked past the session it served, names the surplus with a full
	// stack dump.
	testutil.CheckSince(t, mark, 5*time.Second, 2)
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
	r.KeyRing.replace(newRing, v2, sha256HexFile(t, v2))

	// Live sessions authenticated against the v1 generation.
	a, c, d := &cancelFlag{fired: make(chan struct{})}, &cancelFlag{fired: make(chan struct{})}, &cancelFlag{fired: make(chan struct{})}
	keptT, rotatedT := &fastCloser{}, &fastCloser{}
	// dave is still mid-handshake: the conns seam holds his RAW socket.
	davePeer, daveRaw := net.Pipe()
	defer func() { _ = davePeer.Close() }()
	r.track("sa", keptT)
	r.track("sc", rotatedT)
	r.track("sd", daveRaw)
	r.trackEvictable("sa", "alice", identityBundle(t, alice), a.cancel)
	r.trackEvictable("sc", "carol", identityBundle(t, carol), c.cancel)
	r.trackEvictable("sd", "dave", identityBundle(t, dave), d.cancel)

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
	// Actions: carol cancelled and closed; dave cancelled and his RAW socket
	// closed — his peer sees the socket death immediately. The positive
	// verdicts are polled, not slept on: the eviction pass dispatches its
	// closes, so the wait is for dispatched work to land.
	waitFor(t, time.Second, "the rotated session's release", func() bool {
		return c.firedNow() && rotatedT.count() > 0
	})
	waitFor(t, time.Second, "the removed session's hook cancellation", func() bool {
		return d.firedNow()
	})
	// Quiescence window for the negative pin: a transport wrongly closed or a
	// hook wrongly cancelled during the pass lands inside it, so "alice
	// untouched" is a checked silence rather than an instant's luck.
	time.Sleep(100 * time.Millisecond)
	if keptT.count() != 0 || a.firedNow() {
		t.Errorf("retained session was acted on: closes=%d cancelled=%v", keptT.count(), a.firedNow())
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
	r.trackEvictable("ra", "alice", identityBundle(t, alice), ra.cancel)
	r.trackEvictable("rc", "carol", identityBundle(t, carol), rc.cancel)
	r.trackEvictable("rd", "dave", identityBundle(t, dave), rd.cancel)
	if got := r.RecheckRingAfterRegister("ra", "alice", identityBundle(t, alice)); got != "" {
		t.Errorf("recheck retained verdict = %q, want empty", got)
	}
	if got := r.RecheckRingAfterRegister("rc", "carol", identityBundle(t, carol)); got != "key rotated" {
		t.Errorf("recheck rotated verdict = %q, want %q", got, "key rotated")
	}
	if got := r.RecheckRingAfterRegister("rd", "dave", identityBundle(t, dave)); got != "key removed from ring" {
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
	prev := ReloadSwapHook
	ReloadSwapHook = hook
	t.Cleanup(func() { ReloadSwapHook = prev })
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
			r.trackEvictable("late", "alice", identityBundle(t, alice), lateCancel.cancel)
			verdict <- r.RecheckRingAfterRegister("late", "alice", identityBundle(t, alice))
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
	r.ReloadKeyRing()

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
	r.trackEvictable("sa", "alice", identityBundle(t, alice), a.cancel)
	r.trackEvictable("sb", "bob", identityBundle(t, bob), b.cancel)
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
	r.trackEvictable("sa", "alice", identityBundle(t, alice), func() {})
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
// reason, and a rotated identity — the FULL bundle differing on either the
// ML-DSA-87 or the Ed25519 half — evicts with the rotation reason. A
// zero-address stdio session is never judged on assignments. The production
// call sites that consume the reason (daemon_run.go setAssignments, the reload
// pass) are covered by the assignment-changed e2e test below; this table pins
// the ruling itself.
//
// The v3 rows pin the membership rule the multi-key ring requires: retention
// is membership of the authenticated bundle in the id's OWN key set — any
// listed key retains, so a session authenticated on either key of a rekey
// overlap survives the reload (the first-key-only comparison evicted it). A
// bundle that belongs to the ring only under a DIFFERENT id is a rotation,
// not a retention. Membership is presence, not validity: revoked and
// out-of-window keys that are still listed retain — their enforcement is the
// authentication and rekey seam's, never the eviction diff's.
func TestRingEvictReasonTable(t *testing.T) {
	pub := testKey(t, 1)
	otherPub := testKey(t, 2)
	addr := netip.MustParseAddr("10.77.0.2")
	moved := netip.MustParseAddr("10.77.0.9")
	v6 := netip.MustParseAddr("fd00::2")
	v6Moved := netip.MustParseAddr("fd00::3")

	cases := []struct {
		name       string
		ring       *auth.KeyRing
		authBundle []byte
		tunIP      netip.Addr
		tun6       netip.Addr
		want       string
	}{
		{"moved v4", ringOf(t, []auth.Entry{{ID: "alice", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, pub), TunIP: moved}}), testBundleOf(t, pub), addr, netip.Addr{}, "assignment changed"},
		{"moved v6", ringOf(t, []auth.Entry{{ID: "alice", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, pub), TunIP: addr, Tun6IP: v6Moved}}), testBundleOf(t, pub), addr, v6, "assignment changed"},
		{"unchanged", ringOf(t, []auth.Entry{{ID: "alice", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, pub), TunIP: addr, Tun6IP: v6}}), testBundleOf(t, pub), addr, v6, ""},
		{"vanished id", ringOf(t, []auth.Entry{{ID: "bob", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, pub), TunIP: addr}}), testBundleOf(t, pub), addr, netip.Addr{}, "key removed from ring"},
		{"rotated key", ringOf(t, []auth.Entry{{ID: "alice", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, otherPub), TunIP: addr}}), testBundleOf(t, pub), addr, netip.Addr{}, "key rotated"},
		{"rotated ML-DSA half only", ringOf(t, []auth.Entry{{ID: "alice", Alg: auth.RingV2Algorithm, PublicKey: testBundleWithMLDSA(t, pub, 0x77), TunIP: addr}}), testBundleOf(t, pub), addr, netip.Addr{}, "key rotated"},
		{"zero-address stdio session", ringOf(t, []auth.Entry{{ID: "alice", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, pub)}}), testBundleOf(t, pub), netip.Addr{}, netip.Addr{}, ""},
		{"v3 overlap, authenticated second key retained", v3RingOf(t, v3EntryJSON("alice", "", v3KeyJSON(t, testBundleOf(t, pub), ""), v3KeyJSON(t, testBundleOf(t, otherPub), ""))), testBundleOf(t, otherPub), netip.Addr{}, netip.Addr{}, ""},
		{"v3 overlap, authenticated first key retained", v3RingOf(t, v3EntryJSON("alice", "", v3KeyJSON(t, testBundleOf(t, pub), ""), v3KeyJSON(t, testBundleOf(t, otherPub), ""))), testBundleOf(t, pub), netip.Addr{}, netip.Addr{}, ""},
		{"v3 cross-id bundle is a rotation", v3RingOf(t, v3EntryJSON("alice", "", v3KeyJSON(t, testBundleOf(t, pub), "")), v3EntryJSON("bob", "", v3KeyJSON(t, testBundleOf(t, otherPub), ""))), testBundleOf(t, otherPub), netip.Addr{}, netip.Addr{}, "key rotated"},
		{"v3 revoked key still retains", v3RingOf(t, v3EntryJSON("alice", "", v3KeyJSON(t, testBundleOf(t, pub), `,"revoked":true`))), testBundleOf(t, pub), netip.Addr{}, netip.Addr{}, ""},
		{"v3 expired-window key still retains", v3RingOf(t, v3EntryJSON("alice", "", v3KeyJSON(t, testBundleOf(t, pub), `,"not_after":"2020-01-01T00:00:00Z"`))), testBundleOf(t, pub), netip.Addr{}, netip.Addr{}, ""},
		{"v3 not-yet-valid key still retains", v3RingOf(t, v3EntryJSON("alice", "", v3KeyJSON(t, testBundleOf(t, pub), `,"not_before":"2999-01-01T00:00:00Z"`))), testBundleOf(t, pub), netip.Addr{}, netip.Addr{}, ""},
		{"v3 retained key with moved v4", v3RingOf(t, v3EntryJSON("alice", `,"tun_ip":"10.77.0.9"`, v3KeyJSON(t, testBundleOf(t, pub), ""), v3KeyJSON(t, testBundleOf(t, otherPub), ""))), testBundleOf(t, otherPub), addr, netip.Addr{}, "assignment changed"},
		{"v3 vanished id", v3RingOf(t, v3EntryJSON("bob", "", v3KeyJSON(t, testBundleOf(t, pub), ""))), testBundleOf(t, pub), netip.Addr{}, netip.Addr{}, "key removed from ring"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ringEvictReason(tc.ring, "alice", tc.authBundle, tc.tunIP, tc.tun6); got != tc.want {
				t.Errorf("ringEvictReason(%s) = %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}

// testBundleWithMLDSA stitches the given Ed25519 key behind an ML-DSA-87
// public half derived from seed mlSeed: same shape as testBundleOf, but the
// caller picks the ML-DSA seed, so a fixture can rotate ONLY the ML-DSA half
// while the Ed25519 half stays byte-identical — the rotation a comparison on
// the Ed25519 component alone cannot see.
func testBundleWithMLDSA(t *testing.T, edPub ed25519.PublicKey, mlSeed byte) []byte {
	t.Helper()
	var s [32]byte
	s[0] = mlSeed
	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), s[:])
	if err != nil {
		t.Fatalf("derive ML-DSA test key: %v", err)
	}
	mlPub := mlPriv.Public().(*mldsa.PublicKey).Bytes()
	bundle := make([]byte, 0, auth.IdentityBundleSize)
	bundle = append(bundle, mlPub...)
	bundle = append(bundle, edPub...)
	return bundle
}

// v3KeyJSON renders one keys[] element carrying the full identity bundle as
// public_key; opts is appended raw so a fixture can pin the lifecycle fields
// (e.g. `,"revoked":true` or a window). The document form matches the ring's
// v3 schema exactly so these fixtures ride the real parser.
func v3KeyJSON(t *testing.T, bundle []byte, opts string) string {
	t.Helper()
	return fmt.Sprintf(`{"alg":%q,"public_key":%q%s}`, auth.RingV2Algorithm, hex.EncodeToString(bundle), opts)
}

// v3EntryJSON renders one v3 client entry; opts is appended raw for the
// entry-level fields (tun_ip, tun6_ip).
func v3EntryJSON(id, opts string, keys ...string) string {
	return fmt.Sprintf(`{"id":%q,"keys":[%s]%s}`, id, strings.Join(keys, ","), opts)
}

// v3RingOf parses the assembled v3 document through the production loader, so
// the membership tests exercise the same ring generation a reload installs.
func v3RingOf(t *testing.T, entries ...string) *auth.KeyRing {
	t.Helper()
	ring, err := auth.ParseKeyRing([]byte(`{"clients":[` + strings.Join(entries, ",") + `]}`))
	if err != nil {
		t.Fatalf("parse v3 ring: %v", err)
	}
	return ring
}

// TestEvictReloadPathRetainsOverlapKeys drives the reload decision path — the
// one a rotation actually runs (evictRemovedClients: decide, then dispatch) —
// across a v2→v3 transition. alice's session authenticated with her v2 key,
// which the v3 generation still lists, now revoked: presence retains it,
// because revocation is enforced at the authentication and rekey seam, not by
// the eviction diff. A second session authenticated with the overlap's OTHER
// key — the one the first-key-only comparison used to disconnect on reload —
// is retained too. bob is gone from the new generation and evicts with the
// removal reason, so the membership widening did not soften removal.
func TestEvictReloadPathRetainsOverlapKeys(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice, bob)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := handWiredRunner(t, ctx, clients)

	a, b, c := &cancelFlag{fired: make(chan struct{})}, &cancelFlag{fired: make(chan struct{})}, &cancelFlag{fired: make(chan struct{})}
	r.track("s1", &fastCloser{})
	r.track("s2", &fastCloser{})
	closer := &fastCloser{}
	r.track("s3", closer)
	r.trackEvictable("s1", "alice", identityBundle(t, alice), a.cancel)
	overlapKey := testBundleOf(t, testKey(t, 0x77))
	r.trackEvictable("s2", "alice", overlapKey, b.cancel)
	r.trackEvictable("s3", "bob", identityBundle(t, bob), c.cancel)

	newRing := v3RingOf(t,
		v3EntryJSON("alice", "",
			v3KeyJSON(t, identityBundle(t, alice), `,"revoked":true`),
			v3KeyJSON(t, overlapKey, "")),
	)
	r.evictRemovedClients(newRing)

	waitFor(t, 5*time.Second, "the removed id's release", c.firedNow)
	if a.firedNow() {
		t.Error("session on a revoked-but-listed key was evicted; membership retains presence")
	}
	if b.firedNow() {
		t.Error("session on the overlap's second key was evicted on reload; the authenticated bundle is listed")
	}
	if got := r.evictReason("s1"); got != "" {
		t.Errorf("retained session s1 reason = %q, want no reason", got)
	}
	if got := r.evictReason("s3"); got != evictCloseReason {
		t.Errorf("removed session s3 reason = %q, want %q", got, evictCloseReason)
	}
	waitFor(t, 5*time.Second, "the removed transport's dispatched close", func() bool {
		return closer.count() == 1
	})
}

// TestCaptureHookAssignmentsIsFinal is the mid-handshake capture proof for
// the AD12 finality rule: the assignments recorded on the eviction hook are
// the auth-time ring snapshot's, not a re-read of the live ring. handlerAuth
// captures right after registration; a reload landing during the handshake is
// judged against those captured addresses, so a session can never be admitted
// against a stale re-read and a retained legitimate holder is never refused on
// a stale comparison.
func TestCaptureHookAssignmentsIsFinal(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")

	v1 := filepath.Join(dir, "ring-v1.json")
	writeTunClients(t, v1, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	v2 := filepath.Join(dir, "ring-v2.json")
	// alice moved; bob did not.
	writeTunClients(t, v2, []testIdentity{alice, bob}, []string{"10.77.0.9", "10.77.0.3"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := handWiredRunner(t, ctx, v1)

	a := &cancelFlag{fired: make(chan struct{})}
	r.trackEvictable("sa", "alice", identityBundle(t, alice), a.cancel)
	// The capture handlerAuth performs: ring snapshot is the v1 the session
	// authenticated against, not the live holder (which after the reload
	// would read 10.77.0.9 and judge the session on the NEW address).
	ring, err := auth.LoadKeyRing(v1)
	if err != nil {
		t.Fatalf("load ring v1: %v", err)
	}
	r.captureHookAssignments("sa", "alice", ring)

	// A reload lands during the handshake window: alice's address moved.
	newRing, err := auth.LoadKeyRing(v2)
	if err != nil {
		t.Fatalf("load ring v2: %v", err)
	}
	r.evictRemovedClients(newRing)

	// The session is judged on the v1 address it authenticated with, so the
	// moved alice is evicted with the assignment reason — never judged against
	// the live 10.77.0.9, which would have been a stale comparison or an
	// undetected change.
	if got := r.evictReason("sa"); got != "assignment changed" {
		t.Errorf("mid-handshake reload reason = %q, want \"assignment changed\" (judged on the captured v1 address)", got)
	}
	if !a.firedNow() {
		t.Error("mid-handshake reload did not cancel the captured session's hook")
	}
	// The captured-assignment rule is the same one that gates admission
	// before Reserve: the gate reads evictReason(id), not the live ring.
	if got := r.evictReason("sa"); got == "" {
		t.Error("evictReason returned empty for a session judged evicted on its captured assignments")
	}
}

// TestCaptureHookAssignmentsUnchangedRetains is the other half: a retained
// client that authenticated the same address stays retained across the reload
// even when the capture is taken in the same auth-time window.
func TestCaptureHookAssignmentsUnchangedRetains(t *testing.T) {
	dir := t.TempDir()
	bob := makeTestIdentity(t, dir, "bob")
	v1 := filepath.Join(dir, "ring-v1.json")
	writeTunClients(t, v1, []testIdentity{bob}, []string{"10.77.0.3"})
	v2 := filepath.Join(dir, "ring-v2.json")
	writeTunClients(t, v2, []testIdentity{bob}, []string{"10.77.0.3"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := handWiredRunner(t, ctx, v1)

	b := &cancelFlag{fired: make(chan struct{})}
	r.trackEvictable("sb", "bob", identityBundle(t, bob), b.cancel)
	ring, err := auth.LoadKeyRing(v1)
	if err != nil {
		t.Fatalf("load ring v1: %v", err)
	}
	r.captureHookAssignments("sb", "bob", ring)

	newRing, err := auth.LoadKeyRing(v2)
	if err != nil {
		t.Fatalf("load ring v2: %v", err)
	}
	r.evictRemovedClients(newRing)

	if got := r.evictReason("sb"); got != "" {
		t.Errorf("retained session reason = %q, want empty", got)
	}
	if b.firedNow() {
		t.Error("retained session's hook was cancelled")
	}
}
