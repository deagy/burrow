//go:build unix

package main

// daemon_unix_test.go is the white-box proof surface for the daemon lifecycle:
// one termination owner. Every test here is observation-gated: it waits on the
// state it asserts (a channel, a polled condition), never on a bare sleep.
//
//	stdin hub — the daemon-owned stdin reader delivers to a LIVE subscriber and is
//	         cancellable per session: an ended forwarder returns on its context,
//	         never receives another session's bytes, and bytes sent before any
//	         session existed wait in the descriptor for the first one. The
//	         delivery scan re-bounds every probe to the live slice: a subscriber
//	         pruned mid-scan cannot push the round-robin index past the slice
//	         end and panic the unrecovered hub goroutine.
//	monitor join — the monitor join interrupts the transport ONLY when the monitor is
//	         actually parked, and never when it retires on its own.
//	late admission — a late admission can never land `active` after the drain
//	         transition: stopAccepting and the registry Add share one lock, so
//	         every admission that completes after stopAccepting returns is
//	         stamped draining.
//	handshake marker — the handshake-completion marker is set on completion and retired
//	         with the tracked transport, so the evictor's close choice and the
//	         transport it describes cannot diverge.
//	revoke before logging — no sink I/O between the revocation decision and its enforcement:
//	         with a blocked log writer the reload records every reason, swaps
//	         the ring, and dispatches the closes BEFORE the reload line is
//	         written; overload refusals deliver their line off the handler path
//	         through a bounded queue that drops instead of parking.
//	key clock — the key clock restarts only on a COMPLETED epoch, never on the
//	         mid-exchange LastKeyChange moves that used to refresh it.
//	overload pending — the overload line's pending= is the occupancy AT THE DECISION
//	         INSTANT, not a counter sampled after turnover.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/daemon"
)

// readWithin reads from r, failing the test if nothing arrives within d. The
// read runs on its own goroutine so a parked read fails the gate instead of
// hanging the test.
func readWithin(t *testing.T, r io.Reader, d time.Duration, what string) string {
	t.Helper()
	type res struct {
		s string
	}
	ch := make(chan res, 1)
	go func() {
		buf := make([]byte, 4096)
		n, err := r.Read(buf)
		if n == 0 && err != nil {
			ch <- res{fmt.Sprintf("err:%v", err)}
			return
		}
		ch <- res{string(buf[:n])}
	}()
	select {
	case got := <-ch:
		return got.s
	case <-time.After(d):
		t.Fatalf("timed out after %s waiting to read %s", d, what)
		return ""
	}
}

// TestStdinHubDeliversToLiveSubscriberOnly is the stdin-hub core: one daemon-owned
// reader, cancellable per-session delivery. Subscriber one receives its chunk;
// after its session context ends its Read returns the cancellation (the parked
// forwarder RETURNS, it does not hold the descriptor), it is detached, and the
// NEXT chunk goes to the next live subscriber — the dead session never steals
// the next session's bytes.
func TestStdinHubDeliversToLiveSubscriberOnly(t *testing.T) {
	pr, pw := io.Pipe()
	h := newStdinHub(pr)
	go h.run(context.Background())

	ctx1, cancel1 := context.WithCancel(context.Background())
	sub1, un1 := h.subscribe(ctx1)
	defer un1()
	if _, err := pw.Write([]byte("session-one")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	if got := readWithin(t, sub1, 2*time.Second, "subscriber one's own bytes"); got != "session-one" {
		t.Fatalf("subscriber one read %q, want its own bytes", got)
	}

	// The session ends: its reads must return with the cancellation, not park.
	cancel1()
	if got := readWithin(t, sub1, 2*time.Second, "the ended subscriber to return"); got != "err:context canceled" {
		t.Fatalf("ended subscriber read %q, want its cancellation to release the read", got)
	}
	un1()

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	sub2, un2 := h.subscribe(ctx2)
	defer un2()
	if _, err := pw.Write([]byte("session-two")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	if got := readWithin(t, sub2, 2*time.Second, "the next session's bytes"); got != "session-two" {
		t.Fatalf("subscriber two read %q, want the next session's own bytes", got)
	}
	_ = pw.Close()
}

// TestStdinHubParksUntilFirstSubscriber pins the semantics the shared
// descriptor had by construction: bytes that arrive before any session exists
// are NOT consumed and discarded by the daemon reader — they wait in the
// descriptor for the first session to claim them.
func TestStdinHubParksUntilFirstSubscriber(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer func() { _ = pr.Close() }()
	defer func() { _ = pw.Close() }()
	h := newStdinHub(pr)
	go h.run(context.Background())

	// Bytes land with NO subscriber attached. A real OS pipe buffers them, so
	// the write completing proves the hub has not read them: it is parked
	// before the Read, and nothing has been eaten.
	if _, err := pw.Write([]byte("before-any-session")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sub, un := h.subscribe(ctx)
	defer un()
	if got := readWithin(t, sub, 2*time.Second, "the bytes that arrived before any session"); got != "before-any-session" {
		t.Fatalf("first subscriber read %q, want the pre-session bytes", got)
	}
}

// TestStdinHubEOFReleasesParkedForwarders: stdin reaching its end ends every
// subscriber's stream, so a forwarder parked on idle stdin retires instead of
// retaining its slot forever.
func TestStdinHubEOFReleasesParkedForwarders(t *testing.T) {
	pr, pw := io.Pipe()
	h := newStdinHub(pr)
	go h.run(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sub, un := h.subscribe(ctx)
	defer un()
	_ = pw.Close() // stdin EOF
	if got := readWithin(t, sub, 2*time.Second, "the parked forwarder to see EOF"); got != "err:EOF" {
		t.Fatalf("subscriber read %q, want EOF", got)
	}
}

// deliverLiveSubs calls the hub's delivery scan directly, the way the hub
// goroutine calls it, and converts a panic into a named test failure instead of
// taking the whole test binary (and every other test's verdict) down with it —
// production runs this call on a goroutine with NO recover, where a panic is a
// dead daemon.
//
// Every assertion in TestStdinHubDeliverPrunesMidScanAndServesSurvivor pins
// exactly one production control: the scan re-bounds each probe to the live
// subscriber slice. Restore the stale bound — capture len(h.subs) once before
// the loop and index through that captured length — and every scenario below
// fails right here with "index out of range" (the removed bound is the only
// code between the mid-scan removal and the out-of-range read).
func deliverLiveSubs(t *testing.T, h *stdinHub, chunk []byte) {
	t.Helper()
	var panicked any
	func() {
		defer func() { panicked = recover() }()
		h.deliver(chunk)
	}()
	if panicked != nil {
		t.Fatalf("deliver panicked instead of bounding its scan to the live subscribers: %v", panicked)
	}
}

// TestStdinHubDeliverPrunesMidScanAndServesSurvivor pins the live bound of the
// delivery scan. A pruned dead subscriber shrinks the slice mid-scan, so every
// later probe must be re-bounded against the shrunken slice: with a length
// captured once before the loop, the next round-robin index after a removal
// reads past the end and the unrecovered hub goroutine takes the whole daemon
// — every live session with it. Each scenario is driven as a direct call into
// the scan with the victim's context already ended (the scan meets it dead on
// a probe, exactly as a session that died between the read and the delivery
// appears in production), so the trigger is exact, never a timing race.
// Detach funcs are deliberately not deferred: under the stale bound the scan
// has already panicked holding the hub lock, and a deferred detach would turn
// the named failure into a suite-wide timeout.
func TestStdinHubDeliverPrunesMidScanAndServesSurvivor(t *testing.T) {
	t.Run("dead subscriber at the scan head", func(t *testing.T) {
		h := newStdinHub(strings.NewReader("")) // the scan is called directly; the reader is not touched
		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		_, _ = h.subscribe(ctx1)
		sub2, _ := h.subscribe(ctx2)
		// Two subscribers are registered, and the first one's session ends:
		// the scan prunes it on its first probe and shrinks the slice under
		// its own loop.
		cancel1()
		deliverLiveSubs(t, h, []byte("for-the-survivor"))
		if got := readWithin(t, sub2, 2*time.Second, "the survivor's chunk"); got != "for-the-survivor" {
			t.Fatalf("survivor read %q, want the chunk (a pruned subscriber must not swallow it)", got)
		}
	})
	t.Run("dead subscriber behind the round-robin pointer", func(t *testing.T) {
		h := newStdinHub(strings.NewReader(""))
		ctxA, cancelA := context.WithCancel(context.Background())
		defer cancelA()
		ctxB, cancelB := context.WithCancel(context.Background())
		defer cancelB()
		subA, _ := h.subscribe(ctxA)
		_, _ = h.subscribe(ctxB)
		// Round the pointer honestly: a first delivery serves the head, so the
		// pointer now rests on the subscriber whose session ends next.
		deliverLiveSubs(t, h, []byte("round-one"))
		if got := readWithin(t, subA, 2*time.Second, "the first round's chunk"); got != "round-one" {
			t.Fatalf("first subscriber read %q, want the round-robin chunk", got)
		}
		cancelB()
		deliverLiveSubs(t, h, []byte("round-two"))
		if got := readWithin(t, subA, 2*time.Second, "the survivor's second chunk"); got != "round-two" {
			t.Fatalf("survivor read %q, want the chunk after the pointer passed the dead subscriber", got)
		}
	})
	t.Run("every subscriber dead drops the chunk", func(t *testing.T) {
		h := newStdinHub(strings.NewReader(""))
		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		sub1, _ := h.subscribe(ctx1)
		sub2, _ := h.subscribe(ctx2)
		cancel1()
		cancel2()
		// The scan walks the slice pruning every corpse and returns without a
		// panic and without an index into emptied territory.
		deliverLiveSubs(t, h, []byte("ownerless"))
		h.mu.Lock()
		remaining := len(h.subs)
		h.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("%d subscribers remain after the scan pruned every dead one", remaining)
		}
		// The chunk belongs to no session and is dropped, never queued onto a
		// dead subscriber's channel on the way out.
		for i, s := range []*stdinHubSub{sub1, sub2} {
			select {
			case c := <-s.ch:
				t.Fatalf("dead subscriber %d was handed chunk %q after its session ended", i+1, c)
			default:
			}
		}
	})
}

// TestMonitorStopInterruptsOnlyAParkedJoin is the monitor-join proof in both
// directions. A monitor parked past the join grace (the shape of a rekey-ask
// stuck on writeMu with no deadline) is released by the interrupt, and the
// join returns bounded; a monitor that has already retired never has its
// transport touched, so a normal session end keeps its graceful close.
func TestMonitorStopInterruptsOnlyAParkedJoin(t *testing.T) {
	t.Run("parked monitor is interrupted and joined", func(t *testing.T) {
		release := make(chan struct{})
		m := &sessionMonitor{cancel: func() {}, done: make(chan struct{})}
		go func() {
			<-release // stands in for a write parked on a stalled peer
			close(m.done)
		}()
		var calls atomic.Int32
		start := time.Now()
		done := make(chan struct{})
		go func() {
			m.stopWithInterrupt(func() error {
				calls.Add(1)
				close(release)
				return nil
			})
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("stopWithInterrupt never returned: the parked join was not interrupted")
		}
		if calls.Load() != 1 {
			t.Fatalf("interrupt calls = %d, want exactly 1", calls.Load())
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("stopWithInterrupt took %v, want the bounded join (grace %v + prompt release)", d, monitorJoinGrace)
		}
	})

	t.Run("retired monitor is joined without touching the transport", func(t *testing.T) {
		m := &sessionMonitor{cancel: func() {}, done: make(chan struct{})}
		close(m.done) // retired before the join is even attempted
		var calls atomic.Int32
		m.stopWithInterrupt(func() error {
			calls.Add(1)
			return nil
		})
		if calls.Load() != 0 {
			t.Fatalf("interrupt calls = %d, want 0: a retiring monitor must not have its transport closed", calls.Load())
		}
	})
}

// TestLateAdmissionNeverLandsActive is the late-admission half: the drain
// transition and the registry Add are serialised under the runner lock, so a
// session that wins the race to admit AFTER stopAccepting has returned is
// stamped draining at birth — the status document can never gain an `active`
// row behind the SetDraining sweep.
func TestLateAdmissionNeverLandsActive(t *testing.T) {
	r := &daemonRunner{
		registry: daemon.NewRegistry(0),
		conns:    make(map[string]io.Closer),
	}
	if err := r.admitSession(&daemon.Session{ID: "pre"}); err != nil {
		t.Fatalf("admit pre-shutdown session: %v", err)
	}
	if s, ok := r.registry.Get("pre"); !ok || s.State != daemon.StateActive {
		t.Fatalf("pre-shutdown admission state = %+v (found=%v), want active", s, ok)
	}

	// Concurrent admissions racing the transition (the shape the drain meets in
	// production): none of the admissions that COMPLETE after stopAccepting
	// returns may land active.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = r.admitSession(&daemon.Session{ID: fmt.Sprintf("race-%d-%d", i, j)})
			}
		}(i)
	}
	r.stopAccepting()
	for i := 0; i < 8; i++ {
		for j := 0; j < 25; j++ {
			if err := r.admitSession(&daemon.Session{ID: fmt.Sprintf("post-%d-%d", i, j)}); err != nil {
				t.Fatalf("admit post-shutdown session: %v", err)
			}
		}
	}
	wg.Wait()

	for i := 0; i < 8; i++ {
		for j := 0; j < 25; j++ {
			id := fmt.Sprintf("post-%d-%d", i, j)
			s, ok := r.registry.Get(id)
			if !ok {
				t.Fatalf("post-shutdown session %s never landed in the registry", id)
			}
			if s.State != daemon.StateDraining {
				t.Fatalf("late admission %s landed %s, want draining (no active row may appear after the drain transition)", id, s.State)
			}
		}
	}
}

// TestHandshakeMarkerRetiresWithTransport is the marker-bookkeeping half: the
// marker that decides the evictor's close choice exists only while the
// handshake it describes is live — set on completion, cleared with the tracked
// transport, so an evictor reading both under one lock can never choose the
// authenticated-EOF Close for a transport whose handshake never completed.
func TestHandshakeMarkerRetiresWithTransport(t *testing.T) {
	r := &daemonRunner{
		registry: daemon.NewRegistry(0),
		conns:    make(map[string]io.Closer),
	}
	if r.handshakeDone("s") {
		t.Fatal("an untracked id reports a completed handshake")
	}
	r.track("s", &signalCloser{closed: make(chan struct{})})
	if r.handshakeDone("s") {
		t.Fatal("a tracked transport reports a completed handshake before the handshake ran")
	}
	r.trackHandshake("s")
	if !r.handshakeDone("s") {
		t.Fatal("the marker did not record the completed handshake")
	}
	r.untrack("s")
	if r.handshakeDone("s") {
		t.Fatal("the handshake marker outlived the tracked transport it describes")
	}
}

// blockingLogWriter parks forever on its first Write: the blocked-stderr shape
// the revocation-ordering proof needs.
type blockingLogWriter struct {
	once    sync.Once
	entered chan struct{}
}

func (w *blockingLogWriter) Write(p []byte) (int, error) {
	w.once.Do(func() {
		close(w.entered)
		<-make(chan struct{}) // park forever
	})
	return len(p), nil
}

// TestReloadEnforcesRevocationBeforeTheLogWrite is the revoke-before-logging proof: with the
// log sink blocked, a reload must STILL record every eviction reason, publish
// the new ring, and dispatch the closes — all before the reload line touches
// the writer. At base the reload wrote the success line between the swap and
// the eviction pass, so a blocked stderr left the reasons unset and the victims
// live behind a published SHA; this test fails there at the entry assertions.
func TestReloadEnforcesRevocationBeforeTheLogWrite(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := dir + "/clients.json"
	writeClientsFile(t, clients, alice, bob)
	ring, err := auth.LoadKeyRing(clients)
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	sink := &observeWriter{entered: make(chan struct{})}
	r := &daemonRunner{
		registry:   daemon.NewRegistry(0),
		conns:      make(map[string]io.Closer),
		evictables: make(map[string]*evictableSession),
		policy:     "aesgcm",
		keyRing:    newKeyRingHolder(ring, clients, sha256HexFile(t, clients)),
	}
	// What the daemon state looks like at the instant the blocked sink is first
	// touched — i.e. at the reload's log write.
	var obsSHA string
	var obsReason string
	obsDone := make(chan struct{})
	sink.onEnter = func() {
		_, _, obsSHA = r.keyRing.Snapshot()
		obsReason = r.evictReason("alice-session")
		close(obsDone)
	}
	r.log = &lockedWriter{w: sink}

	cancelled := make(chan struct{})
	closedCh := make(chan struct{})
	r.track("alice-session", &signalCloser{closed: closedCh})
	r.trackEvictable("alice-session", "alice", identityPub(t, alice), func() { close(cancelled) })

	// The operator removes alice; bob stays.
	writeClientsFile(t, clients, bob)
	newSHA := sha256HexFile(t, clients)

	reloadDone := make(chan struct{})
	go func() {
		r.reloadKeyRing()
		close(reloadDone)
	}()

	select {
	case <-obsDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the reload never reached its log write")
	}
	if obsSHA != newSHA {
		t.Fatalf("ring SHA at the log-write instant = %q, want the new %q (the swap must precede the write)", obsSHA, newSHA)
	}
	if obsReason != "key removed from ring" {
		t.Fatalf("eviction reason at the log-write instant = %q, want it already recorded (the decision precedes the write)", obsReason)
	}
	// The enforcement is dispatched before the write too: the victim's cancel
	// ran inline in the dispatch and its close was handed off.
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("the eviction dispatch did not cancel the victim before the reload line was written")
	}
	waitFor(t, 2*time.Second, "the dispatched close to be entered", func() bool {
		select {
		case <-closedCh:
			return true
		default:
			return false
		}
	})
	// reloadKeyRing is now parked on the blocked write — by construction the
	// wedge can hold a log line, never a revocation.
}

// observeWriter signals onEnter the first time it is written to, then parks.
type observeWriter struct {
	once    sync.Once
	entered chan struct{}
	onEnter func()
}

func (w *observeWriter) Write(p []byte) (int, error) {
	w.once.Do(func() {
		if w.onEnter != nil {
			w.onEnter()
		}
		close(w.entered)
		<-make(chan struct{})
	})
	return len(p), nil
}

// signalCloser records that its Close was entered.
type signalCloser struct {
	closed chan struct{}
	once   sync.Once
}

func (c *signalCloser) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// TestOverloadRefusalLogsAreBoundedAndOffPath is the refusal half of that proof: with
// the sink blocked and the queue full, a refusal logs without parking the
// handler — the line is dropped, never queued unboundedly — and with a live
// drainer the lines still land verbatim.
func TestOverloadRefusalLogsAreBoundedAndOffPath(t *testing.T) {
	r := &daemonRunner{
		policy:    "aesgcm",
		admission: newHandshakeAdmission(1),
		log:       &lockedWriter{w: &blockingLogWriter{entered: make(chan struct{})}},
		refuseCh:  make(chan string, refusalLogQueue),
	}
	start := time.Now()
	for i := 0; i < 10*refusalLogQueue; i++ {
		r.logOverloaded(fmt.Sprintf("s%d", i), "127.0.0.1:1", refusalLogQueue)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("10x queue-full refusals took %v: the refusal path still blocks on the sink", d)
	}
	if got := len(r.refuseCh); got != refusalLogQueue {
		t.Fatalf("queue holds %d lines, want the bound %d (drop, never grow)", got, refusalLogQueue)
	}

	// With a live sink and a drainer, refusals delivered through the queue
	// arrive byte-identically.
	var buf safeBuffer
	live := &daemonRunner{
		policy:    "aesgcm",
		admission: newHandshakeAdmission(1),
		log:       &lockedWriter{w: &buf},
		refuseCh:  make(chan string, refusalLogQueue),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go drainRefusalLogs(ctx, live)
	live.logOverloaded("abc", "127.0.0.1:9", 64)
	waitFor(t, 2*time.Second, "the queued refusal line", func() bool {
		return strings.Contains(buf.String(), "session=abc remote=127.0.0.1:9 policy=aesgcm state=rejected overloaded=pre-auth handshake budget pending=64 limit=64\n")
	})
}

// TestOverloadPendingIsTheDecisionInstantOccupancy is the decision-instant proof: the
// refusal line's pending= is the semaphore occupancy recorded by the very
// decision that refused. Even after a slot is released between the decision and
// the write — the turnover that let the old late sample read below the limit —
// the line still names the full budget the daemon held when it refused.
func TestOverloadPendingIsTheDecisionInstantOccupancy(t *testing.T) {
	adm := newHandshakeAdmission(1) // limit = max(2, floor 64) = 64
	var releases []func()
	for i := 0; i < adm.limit; i++ {
		rel, ok := adm.acquire()
		if !ok {
			t.Fatalf("slot %d refused while filling to the limit", i)
		}
		releases = append(releases, rel)
	}
	rel, ok, pending := adm.acquireMeasured()
	if ok {
		t.Fatal("acquire succeeded past the limit")
	}
	if rel != nil {
		t.Fatal("a refused acquire returned a release func")
	}
	if pending != adm.limit {
		t.Fatalf("decision-instant pending = %d, want the limit %d", pending, adm.limit)
	}
	// Turnover: a slot frees BETWEEN the refusal decision and the log write.
	releases[0]()
	if held := adm.held.Load(); held == int64(adm.limit) {
		t.Fatal("test setup: the release did not free a slot")
	}
	var buf bytes.Buffer
	r := &daemonRunner{
		policy:    "aesgcm",
		admission: adm,
		log:       &lockedWriter{w: &buf},
	}
	r.logOverloaded("s", "127.0.0.1:1", pending)
	want := fmt.Sprintf("session=s remote=127.0.0.1:1 policy=aesgcm state=rejected overloaded=pre-auth handshake budget pending=%d limit=%d\n", adm.limit, adm.limit)
	if got := buf.String(); got != want {
		t.Fatalf("refusal line = %q, want the decision-instant occupancy %q", got, want)
	}
}

// TestKeyClockRestartsOnlyOnCompletedEpochs is the key-clock proof: the key clock
// counts from the last COMPLETED rotation (an epoch advance, published only at
// the exchange's commit point). An exchange that moves the Conn's
// LastKeyChange at its mid-exchange switch points but never commits — a failed
// or reservation-lost rekey — must not refresh the age, because that let a
// client whose rekeys never complete defer the ask and the 2x eviction forever.
func TestKeyClockRestartsOnlyOnCompletedEpochs(t *testing.T) {
	start := time.Now().Add(-3 * time.Hour)
	k := newKeyClock(0, start)
	now := start.Add(3 * time.Hour)

	if age := k.age(now); age != 3*time.Hour {
		t.Fatalf("age before any rotation = %v, want 3h from the session start", age)
	}
	// Repeated observations of the same epoch never reset the clock, no matter
	// what else moved on the Conn (the LastKeyChange half-exchange shape).
	for i := 0; i < 5; i++ {
		if k.observe(0, now.Add(time.Duration(i)*time.Second)) {
			t.Fatal("an unchanged epoch restarted the key clock")
		}
	}
	if age := k.age(now); age != 3*time.Hour {
		t.Fatalf("age after uncommitted rekey observations = %v, want the clock unchanged at 3h", age)
	}
	// A completed rotation (epoch advance) restarts it, once.
	if !k.observe(1, now) {
		t.Fatal("the epoch advance was not seen as a completed rotation")
	}
	if k.observe(1, now.Add(time.Hour)) {
		t.Fatal("the same committed epoch restarted the clock twice")
	}
	if age := k.age(now.Add(30 * time.Minute)); age != 30*time.Minute {
		t.Fatalf("age after a completed rotation = %v, want 30m", age)
	}
	// And the ask-answer path: only the advance reports true.
	if k.observe(1, now.Add(time.Hour)) {
		t.Fatal("observe must answer true only on the advancing observation")
	}
	if !k.observe(2, now.Add(2*time.Hour)) {
		t.Fatal("the second completed rotation was not seen")
	}
}
