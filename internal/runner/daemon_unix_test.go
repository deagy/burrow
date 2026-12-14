//go:build unix

package runner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tun"
	"github.com/deagy/burrow/pkg/tunnel"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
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

// TestStdinHubDetachDuringBlockedSendEndsDelivery is the send-on-closed
// regression for the delivery channel. The hub goroutine is the only sender on
// a subscriber's channel AND the only closer of it: teardown closes `gone`
// instead, because detach can land at the exact moment the hub is blocked in
// its send, and closing a channel under a blocked sender is a send-on-closed
// panic that kills the daemon (this call runs in production with NO recover —
// the deliverLiveSubs witness above). The scenario is the write-failure shape:
// the forwarder stopped reading, the hub parked on its full channel, the
// session's deferred unsub runs. It must end with the hub scan alive, the
// chunk dropped, the detached reader at EOF, and the subscriber pruned. The
// buffer is filled to capacity first, so the send is blocked deterministically,
// not luckily: a close under it panics every iteration, never half.
func TestStdinHubDetachDuringBlockedSendEndsDelivery(t *testing.T) {
	for i := 0; i < 20; i++ {
		h := newStdinHub(strings.NewReader("")) // deliver is called directly; the reader is not touched
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sub, detach := h.subscribe(ctx)
		for n := 0; n < cap(sub.ch); n++ {
			sub.ch <- []byte("held")
		}
		sent := make(chan any, 1)
		go func() {
			defer func() { sent <- recover() }()
			h.deliver([]byte("while-blocked"))
		}()
		detach()
		if panicked := <-sent; panicked != nil {
			t.Fatalf("iteration %d: detach during a blocked send panicked the hub: %v", i+1, panicked)
		}
		// Whatever the forwarder never read stays queued; past the queue the
		// detached reader must see EOF (the shape detach had before, kept).
		// A channel that closes underneath the drain is the bug itself: only
		// the hub closes, and the hub never ran here.
		var drained int
	drain:
		for {
			select {
			case _, ok := <-sub.ch:
				if !ok {
					t.Fatalf("iteration %d: the delivery channel was closed by teardown; only the hub closes it", i+1)
				}
				drained++
			default:
				break drain
			}
		}
		if drained != cap(sub.ch) {
			t.Fatalf("iteration %d: drained %d queued chunks, want the %d that were staged", i+1, drained, cap(sub.ch))
		}
		if got := readWithin(t, sub, 2*time.Second, "EOF after detach"); got != "err:EOF" {
			t.Fatalf("iteration %d: detached subscriber read %q, want EOF", i+1, got)
		}
		h.mu.Lock()
		remaining := len(h.subs)
		h.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("iteration %d: %d subscribers remain after the detach", i+1, remaining)
		}
	}
}

// TestStdinHubTeardownDuringFlowKeepsHubAlive drives the real hub loop over a
// live pipe while sessions tear down mid-stream: the drain/force-cancel shape
// where stdin keeps flowing while subscribers detach. Each round fills the new
// subscriber's buffer before the write, so whenever the delivery scan meets
// that subscriber the send parks on the full buffer — and the teardown lands
// while it is parked. The write runs on its own goroutine because the pipe is
// synchronous: a chunk the scan carries past a detached subscriber is the NEXT
// session's bytes (the hub's documented inherit-the-stream semantics), and the
// test must never gate its own teardown on the hub consuming an earlier write.
// The hub goroutine's panic is captured and failed on rather than allowed to
// end the test binary, because production has no recover on this goroutine.
func TestStdinHubTeardownDuringFlowKeepsHubAlive(t *testing.T) {
	for i := 0; i < 20; i++ {
		pr, pw := io.Pipe()
		h := newStdinHub(pr)
		hubCtx, hubCancel := context.WithCancel(context.Background())
		defer hubCancel()
		hubPanic := make(chan any, 1)
		go func() {
			defer func() { hubPanic <- recover() }()
			h.run(hubCtx)
		}()
		var writes []chan error
		for j := 0; j < 4; j++ {
			ctx, cancel := context.WithCancel(context.Background())
			sub, detach := h.subscribe(ctx)
			// Fill to capacity, tolerating a chunk the hub already carried
			// past the previous teardown (that chunk belongs to this
			// subscriber by the hub's inherit-the-stream semantics).
		fill:
			for {
				select {
				case sub.ch <- []byte("held"):
					if len(sub.ch) >= cap(sub.ch) {
						break fill
					}
				default:
					break fill
				}
			}
			written := make(chan error, 1)
			go func() {
				_, err := pw.Write([]byte("flow"))
				written <- err
			}()
			// Teardown lands while the hub may be parked on this subscriber's
			// full channel; the cancel afterwards is the forced teardown's own
			// release, in production order. Gone must release any parked send.
			detach()
			cancel()
			writes = append(writes, written)
		}
		// Bytes written while every subscriber was detached wait in the
		// descriptor — the hub never reads ahead of its subscribers — and the
		// next session claims them. A final live subscriber lets the hub
		// retire every pending write before stdin closes.
		dctx, dcancel := context.WithCancel(context.Background())
		defer dcancel()
		_, dunsub := h.subscribe(dctx)
		for j, w := range writes {
			select {
			case err := <-w:
				if err != nil {
					t.Fatalf("iteration %d.%d: write stdin: %v", i+1, j+1, err)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("iteration %d.%d: stdin write never reached the hub", i+1, j+1)
			}
		}
		dunsub()
		if err := pw.Close(); err != nil {
			t.Fatalf("iteration %d: close stdin: %v", i+1, err)
		}
		hubCancel()
		select {
		case panicked := <-hubPanic:
			if panicked != nil {
				t.Fatalf("iteration %d: the hub goroutine panicked mid-flow: %v", i+1, panicked)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d: the hub did not retire after stdin closed", i+1)
		}
	}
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
	r := &DaemonRunner{
		Registry: daemon.NewRegistry(0),
		Conns:    make(map[string]io.Closer),
	}
	if err := r.admitSession("pre", &daemon.Session{ID: "pre"}); err != nil {
		t.Fatalf("admit pre-shutdown session: %v", err)
	}
	if s, ok := r.Registry.Get("pre"); !ok || s.State != daemon.StateActive {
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
				_ = r.admitSession(fmt.Sprintf("race-%d-%d", i, j), &daemon.Session{ID: fmt.Sprintf("race-%d-%d", i, j)})
			}
		}(i)
	}
	r.stopAccepting()
	for i := 0; i < 8; i++ {
		for j := 0; j < 25; j++ {
			if err := r.admitSession(fmt.Sprintf("post-%d-%d", i, j), &daemon.Session{ID: fmt.Sprintf("post-%d-%d", i, j)}); err != nil {
				t.Fatalf("admit post-shutdown session: %v", err)
			}
		}
	}
	wg.Wait()

	for i := 0; i < 8; i++ {
		for j := 0; j < 25; j++ {
			id := fmt.Sprintf("post-%d-%d", i, j)
			s, ok := r.Registry.Get(id)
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
	r := &DaemonRunner{
		Registry: daemon.NewRegistry(0),
		Conns:    make(map[string]io.Closer),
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
	r := &DaemonRunner{
		Registry:   daemon.NewRegistry(0),
		Conns:      make(map[string]io.Closer),
		evictables: make(map[string]*evictableSession),
		Policy:     "aesgcm",
		KeyRing:    NewKeyRingHolder(ring, clients, sha256HexFile(t, clients)),
	}
	// What the daemon state looks like at the instant the blocked sink is first
	// touched — i.e. at the reload's log write.
	var obsSHA string
	var obsReason string
	obsDone := make(chan struct{})
	sink.onEnter = func() {
		_, _, obsSHA = r.KeyRing.Snapshot()
		obsReason = r.evictReason("alice-session")
		close(obsDone)
	}
	r.Log = NewLockedWriter(sink)

	cancelled := make(chan struct{})
	closedCh := make(chan struct{})
	r.track("alice-session", &signalCloser{closed: closedCh})
	r.trackEvictable("alice-session", "alice", identityPub(t, alice), func() { close(cancelled) })

	// The operator removes alice; bob stays.
	writeClientsFile(t, clients, bob)
	newSHA := sha256HexFile(t, clients)

	reloadDone := make(chan struct{})
	go func() {
		r.ReloadKeyRing()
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
	r := &DaemonRunner{
		Policy:    "aesgcm",
		Admission: NewHandshakeAdmission(1),
		Log:       NewLockedWriter(&blockingLogWriter{entered: make(chan struct{})}),
		refuseCh:  make(chan string, refusalLogQueue),
	}
	start := time.Now()
	for i := 0; i < 10*refusalLogQueue; i++ {
		r.logOverloaded(fmt.Sprintf("s%d", i), "127.0.0.1:1", refusalLogQueue, r.Admission.Limit(), "budget")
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
	live := &DaemonRunner{
		Policy:    "aesgcm",
		Admission: NewHandshakeAdmission(1),
		Log:       NewLockedWriter(&buf),
		refuseCh:  make(chan string, refusalLogQueue),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go drainRefusalLogs(ctx, live)
	live.logOverloaded("abc", "127.0.0.1:9", 64, 64, "")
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
	adm := NewHandshakeAdmission(1) // limit = max(2, floor 64) = 64
	var releases []func()
	for i := 0; i < adm.limit; i++ {
		rel, ok := adm.acquire(fmt.Sprintf("10.0.%d.%d:1", i/256, i%256))
		if !ok {
			t.Fatalf("slot %d refused while filling to the limit", i)
		}
		releases = append(releases, rel)
	}
	rel, ok, pending, _ := adm.acquireMeasured("192.0.2.1:1")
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
	r := &DaemonRunner{
		Policy:    "aesgcm",
		Admission: adm,
		Log:       NewLockedWriter(&buf),
	}
	r.logOverloaded("s", "127.0.0.1:1", pending, adm.Limit(), "budget")
	want := fmt.Sprintf("session=s remote=127.0.0.1:1 policy=aesgcm state=rejected overloaded=pre-auth handshake budget pending=%d limit=%d reason=budget\n", adm.limit, adm.limit)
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

// classify_matrix_test.go is the whole classification contract in one table:
// every family of way a session can end, the exact state= / reason= text it
// produces, and the exit class it earns. Each family is the one an operator
// actually sees from a different failure — this machine's device vanishing, the
// server's device vanishing, a peer torn mid-frame, a signal, the kernel giving
// up on a socket, burrow's own stdout dying — and before this table existed
// several of them shared a single word ("truncated") or, worse, reported
// nothing at all and exited 0.
//
// The rows are built from the chains the producers actually return, so a change
// in any producer's error shape (frame.go, conn.go, client.go, tun.go) shows up
// here as a wrong state or a wrong exit class rather than as a passing test.

// TestSessionEndClassificationMatrix is the end-class contract table: producer
// chain in, classified error + logged state line + reconnect reason + exit class
// out.
func TestSessionEndClassificationMatrix(t *testing.T) {
	// The chains, exactly as their producers build them:
	//   - the client forwarder wraps a local device end in ErrDeviceFailure;
	//   - the frame layer wraps a torn payload in ErrProtocol + ErrUnexpectedEOF,
	//     over the truncation the tunnel Conn recorded;
	//   - the tunnel Conn joins ErrTruncated with the errno that killed the
	//     socket, at the frame stage it died in;
	//   - the tun layer reports its own close carrying os.ErrClosed.
	tornPayload := fmt.Errorf("%w: payload: %w", packet.ErrProtocol,
		errors.Join(tunnel.ErrTruncated, io.ErrUnexpectedEOF))
	deviceEnd := fmt.Errorf("%w: %w", packet.ErrDeviceFailure, io.ErrUnexpectedEOF)
	deviceEOF := fmt.Errorf("%w: EOF", packet.ErrDeviceFailure)
	localInterrupt := fmt.Errorf("packet: tun read: %w", os.ErrClosed)
	stdioDeath := fmt.Errorf("%w: %w", errStdoutWrite, syscall.EPIPE)

	kernelAbort := func(errno error) error {
		return errors.Join(tunnel.ErrTruncated, errno,
			fmt.Errorf("partial header: 0 of 9 bytes consumed before the transport failed"))
	}

	for _, tc := range []struct {
		name    string
		ferr    error
		ctxErr  error
		wantErr bool   // non-nil classified error ⇒ non-zero exit
		state   string // exact standalone client state line, "" = none expected
		// wantText must all appear in the classified error: the specific cause,
		// so no family reads as a bare word.
		wantText []string
		// wantReason is the reconnect trigger table's verdict for this end.
		wantReason string
		wantRetry  bool
	}{
		{
			name: "local device EOF with the session live",
			ferr: deviceEOF, wantErr: true, state: "client=alice state=device-failure\n",
			wantText: []string{"state=device-failure: packet: local device failure"}, wantReason: "device-failure", wantRetry: true,
		},
		{
			name: "local device empty read with the session live",
			ferr: deviceEnd, wantErr: true, state: "client=alice state=device-failure\n",
			wantText: []string{"state=device-failure"}, wantReason: "device-failure", wantRetry: true,
		},
		{
			name: "payload torn mid-frame",
			ferr: tornPayload, wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "packet: protocol violation: payload:",
				"tunnel: stream truncated", "unexpected EOF"},
			wantReason: "truncated", wantRetry: true,
		},
		{
			name: "kernel gave up retransmitting (ETIMEDOUT)",
			ferr: kernelAbort(syscall.ETIMEDOUT), wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "connection timed out"}, wantReason: "truncated", wantRetry: true,
		},
		{
			name: "route to peer gone (EHOSTUNREACH)",
			ferr: kernelAbort(syscall.EHOSTUNREACH), wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "no route to host"}, wantReason: "truncated", wantRetry: true,
		},
		{
			name: "network unreachable (ENETUNREACH)",
			ferr: kernelAbort(syscall.ENETUNREACH), wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "network is unreachable"}, wantReason: "truncated", wantRetry: true,
		},
		{
			name: "socket reset (ECONNRESET)",
			ferr: kernelAbort(syscall.ECONNRESET), wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "connection reset by peer"}, wantReason: "truncated", wantRetry: true,
		},
		{
			name: "transport write to a gone reader (EPIPE)",
			ferr: kernelAbort(syscall.EPIPE), wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "broken pipe"}, wantReason: "truncated", wantRetry: true,
		},
		{
			name: "our own device close during a signal",
			ferr: localInterrupt, ctxErr: context.Canceled, wantErr: false,
			state: "", wantReason: "", wantRetry: false,
		},
		{
			name: "burrow's own stdout died",
			ferr: stdioDeath, wantErr: true, state: "",
			wantText: []string{"stdout write failed", "broken pipe"}, wantReason: "", wantRetry: false,
		},
		{
			name: "frame stream desynchronized here",
			ferr: fmt.Errorf("%w: length prefix: short header", packet.ErrProtocol), wantErr: true, state: "",
			wantText: []string{"packet: protocol violation"}, wantReason: "local-failure", wantRetry: true,
		},
		{
			name: "device write refused on this side",
			ferr: fmt.Errorf("packet: tun write: %w", syscall.ENOSPC), wantErr: true, state: "",
			wantText: []string{"packet: tun write: no space left on device"}, wantReason: "local-failure", wantRetry: true,
		},
		// EBADFD/ENODEV from the device read: the kernel removed the interface
		// under a running session. The producer chain (pumpTUNToStream) is
		// deviceFailure(errno); this row feeds that exact shape to the classifier
		// and asserts it surfaces as state=device-failure, not local-failure.
		// Mutation: drop the ErrDeviceFailure branch in clientSessionEnd →
		// these rows classify as local-failure (red). The producer half is the
		// rooted test below (TestRootedIPLinkDelUnderForwardClient).
		{
			name: "kernel removed the interface (EBADFD)",
			ferr: fmt.Errorf("%w: %w", packet.ErrDeviceFailure, syscall.EBADFD), wantErr: true, state: "client=alice state=device-failure\n",
			wantText: []string{"state=device-failure", "file descriptor in bad state"}, wantReason: "device-failure", wantRetry: true,
		},
		{
			name: "kernel removed the interface (ENODEV)",
			ferr: fmt.Errorf("%w: %w", packet.ErrDeviceFailure, syscall.ENODEV), wantErr: true, state: "client=alice state=device-failure\n",
			wantText: []string{"state=device-failure", "no such device"}, wantReason: "device-failure", wantRetry: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stderr := &safeBuffer{}
			end := ClientSessionEnd("alice", "", tc.ctxErr, tc.ferr, stderr)

			// 1. The exit class: nil ⇒ 0, non-nil ⇒ non-zero.
			if tc.wantErr && end == nil {
				t.Fatalf("classified end = nil, want non-zero: %v would exit 0", tc.ferr)
			}
			if !tc.wantErr && end != nil {
				t.Fatalf("classified end = %v, want nil (exit 0): the producer chain %v "+
					"is this process's own teardown", end, tc.ferr)
			}
			// 2. The state line, exact, or absent.
			if got := stderr.String(); got != tc.state {
				t.Errorf("state line = %q, want %q", got, tc.state)
			}
			// 3. The classified error names the specific cause.
			if tc.wantErr {
				for _, want := range tc.wantText {
					if !strings.Contains(end.Error(), want) {
						t.Errorf("classified end = %q, want it to name %q", end, want)
					}
				}
			}
			// 4. The reconnect trigger table's verdict on the same end.
			reason, retry := reconnectEnd(SessionOutcome{Err: end, Stage: StageSession})
			if reason != tc.wantReason || retry != tc.wantRetry {
				t.Errorf("reconnectEnd = (%q, %v), want (%q, %v)", reason, retry, tc.wantReason, tc.wantRetry)
			}
			if reason != "" && !isReconnectState(reason) {
				t.Errorf("reason %q is not in the pinned reconnect vocabulary", reason)
			}
		})
	}
}

// TestServerPlaneWriteDeathExitClass is the daemon half of the matrix: a shared
// server device that dies — on a read, or on any session's uplink write — stops
// the run with the pinned plane-stopped line naming the cause, once, and leaves
// the daemon a non-zero cause to exit with. An operator needs to tell "my server's
// interface went away" from "a client left", and a supervisor needs the non-zero.
func TestServerPlaneWriteDeathExitClass(t *testing.T) {
	for _, death := range []error{syscall.ENODEV, syscall.ENETDOWN, syscall.EIO} {
		t.Run(death.Error(), func(t *testing.T) {
			cancelled := make(chan struct{})
			logged := &safeBuffer{}
			pw := NewPlaneWatch(func() { close(cancelled) }, func(format string, args ...any) {
				_, _ = fmt.Fprintf(logged, format, args...)
			})
			pw.OnPlaneDeath(death)
			pw.OnPlaneDeath(death) // the same dead device seen from another session

			want := fmt.Sprintf("state=server-plane-stopped err=%v\n", death)
			if got := logged.String(); got != want {
				t.Errorf("plane-death log = %q, want exactly %q", got, want)
			}
			select {
			case <-cancelled:
			default:
				t.Fatal("plane death did not cancel the daemon context")
			}
			if err := pw.Err(); !errors.Is(err, death) {
				t.Errorf("daemon exit cause = %v, want %v (non-zero exit)", err, death)
			}
		})
	}
}

// TestRootedIPLinkDelUnderForwardClient is the rooted half of the EBADFD row:
// a real TUN device, a real ForwardClient pumping it, and the kernel removing
// the interface under the running session. The pump must classify the kernel's
// answer as ErrDeviceFailure — the same class the server side already
// recognizes — not as a local-failure or a clean end.
//
// Mutation: drop the EBADFD/ENODEV branch in pumpTUNToStream → the pump
// returns the raw errno, ForwardClient wraps it, and the error is NOT
// ErrDeviceFailure (it classifies as local-failure).
//
// Gated on root (CAP_NET_ADMIN): the tun.Open probe runs through
// skipOrFatalOnOpenFailure, which skips on EPERM/EACCES/ENOENT and fails when
// the process is root and the device was still refused.
func TestRootedIPLinkDelUnderForwardClient(t *testing.T) {
	probe, err := tun.Open("burrow-probe0")
	if err != nil {
		skipOrFatalOnOpenFailure(t, "root probe tun.Open burrow-probe0", err)
	}
	_ = probe.Close()

	dev, err := tun.Open("burrow-deld0")
	if err != nil {
		skipOrFatalOnOpenFailure(t, "tun.Open burrow-deld0", err)
	}
	defer func() { _ = dev.Close() }()
	// Bring the interface up and give it an address: a TUN device that is
	// down rejects writes with EINVAL, which would kill the downlink pump
	// before the kernel sees the link disappear underneath it.
	linkUp := exec.Command("ip", "link", "set", "burrow-deld0", "up")
	if out, err := linkUp.CombinedOutput(); err != nil {
		t.Fatalf("ip link set burrow-deld0 up: %v %s", err, out)
	}
	addrAdd := exec.Command("ip", "addr", "add", "10.254.99.1/24", "dev", "burrow-deld0")
	if out, err := addrAdd.CombinedOutput(); err != nil {
		t.Fatalf("ip addr add: %v %s", err, out)
	}

	r, w := net.Pipe()
	defer func() { _ = w.Close() }()
	st := packet.NewStream(r)

	// Stream downlink packets into the forwarder's stream pump while the link
	// is deleted: the read pump is not the only direction the kernel answers.
	streamStop := make(chan struct{})
	defer close(streamStop)
	go func() {
		pipe := packet.NewStream(w)
		// A valid 60-byte IPv4 packet (UDP to loopback): the kernel rejects
		// malformed packets on write, which would kill the downlink pump
		// before the kernel ever sees the link disappear underneath it.
		payload := make([]byte, 60)
		payload[0] = 0x45
		binary.BigEndian.PutUint16(payload[2:4], 60)
		payload[8] = 17
		copy(payload[12:16], net.ParseIP("10.254.99.1").To4())
		copy(payload[16:20], net.ParseIP("10.254.99.2").To4())
		for i := 0; i < 4; i++ {
			select {
			case <-streamStop:
				return
			case <-time.After(10 * time.Millisecond):
			}
			if err := pipe.WritePacket(payload); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- packet.ForwardClient(ctx, dev, st) }()

	// Delete the link under the running forwarder.
	// Delete the link under the running forwarder.
	cmd := exec.Command("ip", "link", "del", "burrow-deld0")
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("ip link del burrow-deld0: %v\n%s", err, errb.String())
	}

	select {
	case err := <-done:
		if !errors.Is(err, packet.ErrDeviceFailure) {
			t.Fatalf("ForwardClient error = %v, want ErrDeviceFailure: the kernel removed the interface under a running session", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ForwardClient did not return after ip link del")
	}
}

// resetSocketWriteChain builds the real producer chain for the send-side death
// row: a plain-policy Conn pair over a live TCP socket, the peer killed with
// SO_LINGER-0 (the kernel's RST), and the initiator's actual write on the dead
// socket. It returns the error the producer returned, so the row below classifies
// exactly what the session would carry.
//
// Mutation: drop the terminalTransportDeath/killTerminalWrite path in
// pkg/tunnel/conn.go (writeRawFrame and writeControlEOF) → the write returns a
// raw errno or a hand-built chain, not the truncation join (red).
func resetSocketWriteChain(t *testing.T) error {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		raw, err := ln.Accept()
		if err == nil {
			accepted <- raw
		}
	}()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peerRaw := <-accepted
	responder, err := tunnel.NewConnWithPolicy(peerRaw, tunnel.NewPolicy(), "plain", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	initiator, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "plain", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- responder.Handshake() }()
	if err := initiator.Handshake(); err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("responder handshake: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("responder handshake never completed")
	}
	// The peer dies abruptly: SO_LINGER on with a zero timeout sends RST.
	tcpRaw := peerRaw.(*net.TCPConn)
	rc, err := tcpRaw.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptLinger(int(fd), syscall.SOL_SOCKET, syscall.SO_LINGER,
			&syscall.Linger{Onoff: 1, Linger: 0})
	}); err != nil {
		t.Fatal(err)
	}
	if serr != nil {
		t.Fatal(serr)
	}
	_ = tcpRaw.Close()
	// Drive the initiator's write path until the dead socket answers. The write
	// may land after the RST is consumed; retrying in bounded fashion pins the
	// observed chain.
	var werr error
	for i := 0; i < 5; i++ {
		_, werr = initiator.Write([]byte("x"))
		if werr != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if werr == nil {
		t.Fatal("write to a dead reset socket never failed")
	}
	return werr
}

// TestWriteSideDeathMatrixRowsBuiltFromRealProducers pins the classification
// matrix's send-side rows against the chains a real Conn.Write/Conn.CloseWrite
// produce on a socket the kernel reset. The static table next door builds its
// rows by hand; these rows come from the socket, so a producer change that
// stops classifying a send-side death as truncation reddens here too.
func TestWriteSideDeathMatrixRowsBuiltFromRealProducers(t *testing.T) {
	// Mutation: remove the terminalTransportDeath path in pkg/tunnel/conn.go →
	// the producer returns a raw errno, the rows below classify as local-failure
	// or break on wantReason "truncated" (red).
	err := resetSocketWriteChain(t)
	if !errors.Is(err, tunnel.ErrTruncated) {
		t.Fatalf("send-side death = %v, want ErrTruncated (a real Conn.Write on a reset socket)", err)
	}
	stderr := &safeBuffer{}
	end := ClientSessionEnd("alice", "", nil, err, stderr)
	if got := stderr.String(); got != "client=alice state=truncated\n" {
		t.Errorf("state line = %q, want the truncation line", got)
	}
	// The exit-class verdict must match the read-side shape: truncated => retried.
	reason, retry := reconnectEnd(SessionOutcome{Err: end, Stage: StageSession})
	if reason != "truncated" || !retry {
		t.Errorf("reconnectEnd = (%q, %v), want (truncated, true)", reason, retry)
	}
}

// tunGateAction classifies a failed tun.Open: skip when the environment
// cannot host the device, fail when it should have been able to.
func tunGateAction(err error, root bool) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "skip"
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		if root {
			return "fail"
		}
		return "skip"
	default:
		return "fail"
	}
}

const rootAxisEnv = "BURROW_REQUIRE_ROOT"

// requireRootRequested reports whether the process was asked to fail closed
// on the root axis.
func requireRootRequested() bool { return os.Getenv(rootAxisEnv) == "1" }

// rootAxisAction is tunGateAction with the root-axis override applied.
func rootAxisAction(err error, root, requireRoot bool) string {
	if action := tunGateAction(err, root); action == "skip" && requireRoot {
		return "fail"
	} else {
		return action
	}
}

// skipOrFatalOnOpenFailure applies tunGateAction to a failed tun.Open.
func skipOrFatalOnOpenFailure(t *testing.T, what string, err error) {
	t.Helper()
	reason := fmt.Sprintf("%s: %v", what, err)
	switch rootAxisAction(err, os.Geteuid() == 0, requireRootRequested()) {
	case "skip":
		t.Skipf("TUN device unavailable here: %s", reason)
	case "fail":
		if requireRootRequested() {
			t.Fatalf("%s=1 but the root axis could not run: %s", rootAxisEnv, reason)
		}
		t.Fatalf("TUN device expected but unavailable: %s", reason)
	}
}

// TestAdmitSessionDeletesReservation is the L6 double-count proof: a session
// admitted after reserving its slot must not count twice against maxClients
// (once via the registry, once via the stale reservation). Before the fix the
// reservation survived the Add, so the legitimate next arrival at exactly
// maxClients was refused; after the fix the reservation is deleted inside the
// same critical section as the Add.
func TestAdmitSessionDeletesReservation(t *testing.T) {
	r := &DaemonRunner{
		Registry:   daemon.NewRegistry(2),
		Conns:      make(map[string]io.Closer),
		MaxClients: 2,
	}

	// Session A reserves its admission slot, then admits.
	if !r.reserveClientSlot("a") {
		t.Fatal("reserve A: refused at empty daemon")
	}
	if err := r.admitSession("a", &daemon.Session{ID: "a"}); err != nil {
		t.Fatalf("admit A: %v", err)
	}
	if len(r.reservations) != 0 {
		t.Fatalf("reservation survived admission: %v (double-count against maxClients)", r.reservations)
	}

	// Session B arrives at exactly maxClients=2: the registry (1) plus an
	// empty reservation set (0) must leave one slot, so B reserves and admits.
	if !r.reserveClientSlot("b") {
		t.Fatal("reserve B at exactly maxClients=2: refused (spurious double-count)")
	}
	if err := r.admitSession("b", &daemon.Session{ID: "b"}); err != nil {
		t.Fatalf("admit B: %v", err)
	}

	// Session C now arrives with both slots taken: correctly refused.
	if r.reserveClientSlot("c") {
		t.Fatal("reserve C at full daemon: must return false")
	}
}

// blockingReadTun is a TUN device whose every read parks until the device is
// closed: the server plane stays alive for the whole run, so the daemon's exit
// cause is whatever its own teardown produced rather than a plane death.
type blockingReadTun struct {
	name   string
	once   sync.Once
	closed chan struct{}
}

func (d *blockingReadTun) Name() string { return d.name }

func (d *blockingReadTun) Read([]byte) (int, error) {
	<-d.closed
	return 0, io.EOF
}

func (d *blockingReadTun) Write(p []byte) (int, error) { return len(p), nil }

func (d *blockingReadTun) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

// serveWithDownHook runs the flag-path packet daemon with the given --down-cmd
// through an orderly context-cancel shutdown and returns the device, the log,
// and the daemon's exit error. No client connects and the fake plane never
// dies, so the teardown is the only thing that can make the run non-clean.
func serveWithDownHook(t *testing.T, downCmd string) (dev *blockingReadTun, log string, err error) {
	t.Helper()
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	seedPath := filepath.Join(dir, "server.seed")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seedPath, priv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	dev = &blockingReadTun{name: "srv0", closed: make(chan struct{})}
	old := OpenTun
	OpenTun = func(string) (TunDevice, error) { return dev, nil }
	t.Cleanup(func() { OpenTun = old })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logged := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- ServeDaemonAuth(ctx, addr, nil, "aesgcm", "tcp", 1420,
			time.Second, time.Second, clients, seedPath, time.Second,
			"", 4, time.Second, "", nil, "", &conf.Tun{Name: "srv0", DownCmd: downCmd}, nil,
			strings.NewReader(""), io.Discard, logged, false, false, nil, nil)
	}()
	waitFor(t, 5*time.Second, "the daemon banner", func() bool {
		return strings.Contains(logged.String(), "daemon serving on "+addr)
	})
	cancel()
	select {
	case err := <-done:
		return dev, logged.String(), err
	case <-time.After(15 * time.Second):
		t.Fatalf("daemon did not return after cancel:\n%s", logged.String())
		return dev, logged.String(), nil
	}
}

// TestServeDaemonDownHookFailureExitsNonZero pins the serve plane's share of the
// down-hook ruling: a --down-cmd that fails on a daemon that otherwise shut down
// cleanly is a teardown that did not finish, so the process exits non-zero naming
// the hook. The shutdown itself is never delayed or blocked — the device still
// closes — and a working hook still exits clean.
//
// Mutation: restore the `_ = RunHook(...)` discard in daemon_run.go → the failing
// hook returns a nil exit error and the first assertion fails (green with the bug).
func TestServeDaemonDownHookFailureExitsNonZero(t *testing.T) {
	t.Run("failing hook on a clean shutdown exits non-zero", func(t *testing.T) {
		dev, log, err := serveWithDownHook(t, "/bin/false")
		if err == nil || !strings.Contains(err.Error(), "down hook") {
			t.Fatalf("daemon exit = %v, want a non-zero cause naming the down hook\nlog:\n%s", err, log)
		}
		if !strings.Contains(log, "hook=down tun=srv0 exit=1") {
			t.Errorf("log = %q, want the pinned hook line naming the failure", log)
		}
		select {
		case <-dev.closed:
		default:
			t.Error("the failing hook must not block the rest of the shutdown: the device is still open")
		}
	})
	t.Run("working hook on a clean shutdown exits 0", func(t *testing.T) {
		_, log, err := serveWithDownHook(t, "/bin/true")
		if err != nil {
			t.Fatalf("daemon exit = %v, want 0 for a clean shutdown with a working hook\nlog:\n%s", err, log)
		}
		if !strings.Contains(log, "hook=down tun=srv0 exit=0") {
			t.Errorf("log = %q, want the pinned hook line for the successful hook", log)
		}
	})
}
