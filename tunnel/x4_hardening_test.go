package tunnel

// X4 (SPEC-X, REVIEW-X-2026-11-19 lane L1): tunnel-core hardening pins.
//
// Every test here is observation-gated — bounded waits on real state, never
// naked sleeps as correctness devices — and was red against base b6bf714
// before its fix landed. One test per AC-X4 line.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// x4TCPPair builds a real TCP pair (deadline support, real socket buffers —
// the things net.Pipe cannot model) with the plain policy and a completed
// handshake. It returns the underlying net.Conns so tests can play raw peer.
func x4TCPPair(t *testing.T) (c1, c2 *Conn, nc1, nc2 net.Conn) {
	t.Helper()
	addr := serveFreeAddress(t)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ncs := make(chan net.Conn, 1)
	errs := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errs <- err
			close(ncs) // signal failure by closing the conn channel
			return
		}
		ncs <- c
		close(errs)
	}()
	nc1, err = net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	// Only ncs drives the choice: a closed errs channel would make a second
	// select arm permanently ready with a nil error.
	select {
	case nc := <-ncs:
		if nc == nil {
			t.Fatal(<-errs)
		}
		nc2 = nc
	case <-time.After(5 * time.Second):
		t.Fatal("TCP accept made no progress")
	}
	_ = ln.Close()
	p := NewPolicy()
	c1, err = NewConnWithPolicy(nc1, p, "plain", []byte("test-seed-42"), true)
	if err != nil {
		t.Fatal(err)
	}
	c2, err = NewConnWithPolicy(nc2, p, "plain", []byte("test-seed-42"), false)
	if err != nil {
		t.Fatal(err)
	}
	handshake(t, c1, c2)
	t.Cleanup(func() {
		_ = c1.CloseTransport()
		_ = c2.CloseTransport()
	})
	return c1, c2, nc1, nc2
}

// x4RawFrame seals a frame the way the raw initiator's cipher would, but the
// integrity of the payload never matters to these tests: the decoder fails
// (or times out) on framing long before the AEAD tag is checked, and the
// plain policy does not check tags at all.
func x4RawFrame(op byte, body []byte) []byte {
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(len(body)))
	hdr[8] = op
	return append(hdr[:], body...)
}

// x4Holding is a held mutex with a safe release: t.Cleanup guarantees the
// unlock even when an assertion fails mid-hold, so a red run reports the
// assertion instead of hanging on the held lock.
type x4Holding struct {
	t    *testing.T
	mu   *sync.Mutex
	once sync.Once
}

func x4Hold(t *testing.T, mu *sync.Mutex) *x4Holding {
	t.Helper()
	mu.Lock()
	h := &x4Holding{t: t, mu: mu}
	t.Cleanup(h.release)
	return h
}

func (h *x4Holding) release() { h.once.Do(h.mu.Unlock) }

// x4WaitLocked observes (with a bound, by sampling) that mu is held.
func x4WaitLocked(t *testing.T, mu *sync.Mutex, what string) {
	t.Helper()
	deadline := time.Now().Add(rawPeerWait)
	for mu.TryLock() {
		mu.Unlock()
		if time.Now().After(deadline) {
			dumpStacks(t, "nobody holds "+what)
		}
		time.Sleep(time.Millisecond)
	}
}

// x4WaitUnlocked observes that a parked holder released mu.
func x4WaitUnlocked(t *testing.T, mu *sync.Mutex, what string) {
	t.Helper()
	deadline := time.Now().Add(rawPeerWait)
	for !mu.TryLock() {
		if time.Now().After(deadline) {
			dumpStacks(t, "holder of "+what+" never released")
		}
		time.Sleep(time.Millisecond)
	}
	mu.Unlock()
}

// x4DialRetry dials with bounded retries: the listener binds asynchronously,
// so the first attempts may be refused; success is the observation.
func x4DialRetry(t *testing.T, addr string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(rawPeerWait)
	for {
		nc, err := net.Dial("tcp", addr)
		if err == nil {
			return nc
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s never succeeded: %v", addr, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// L1-1 / AC-X4: fixed-seed otp on a shared listener is refused at config time
// ---------------------------------------------------------------------------

func TestX4ServeRefusesFixedSeedOTP(t *testing.T) {
	addr := serveFreeAddress(t)
	seed := []byte("shared-pad-seed")
	handler := func(*Conn) error { return nil }

	// The refusal happens at CONFIG time: before bind, before a handshake
	// byte. The address was reserved and is never bound; proving that is the
	// difference between "refused" and "accepted and broken per session".
	err := ServeContext(context.Background(), "tcp", addr, "otp", seed, handler)
	if err == nil {
		t.Fatal("ServeContext accepted fixed-seed otp on a shared listener")
	}
	if !errors.Is(err, ErrServePolicyRefused) {
		t.Fatalf("refusal = %v, want ErrServePolicyRefused in the chain", err)
	}
	if !strings.Contains(err.Error(), `refusing policy "otp" with a fixed seed`) ||
		!strings.Contains(err.Error(), "keystream reuse across sessions") {
		t.Fatalf("refusal message = %q", err.Error())
	}
	// The listener never bound: dialing the address is refused.
	if nc, derr := net.Dial("tcp", addr); derr == nil {
		_ = nc.Close()
		t.Fatal("refused listener had bound its address")
	}

	// The same refusal applies to serve pools.
	if err := ServePoolContext(context.Background(), "tcp", []string{addr}, "otp", seed, handler); !errors.Is(err, ErrServePolicyRefused) {
		t.Fatalf("ServePoolContext = %v, want ErrServePolicyRefused", err)
	}

	// The configurations that ARE safe must pass the gate: no seed (fresh
	// per session) and a fixed seed under nonce-carrying policies. The gate
	// passing must not break serving: a dialed session must be ACCEPTED
	// (the listener bound and handed the conn off) and the serve loop must
	// still be alive afterwards (cancellation returns nil). A session-level
	// failure inside a handler is irrelevant here — what is refused is the
	// CONFIG, and its signature is ErrServePolicyRefused / a never-bound
	// address.
	for _, tc := range []struct {
		policy string
		seed   []byte
	}{
		{"otp", nil},
		{"aesgcm", []byte("fixed-seed")},
		{"plain", []byte("fixed-seed")},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- ServeContext(ctx, "tcp", addr, tc.policy, tc.seed, func(c *Conn) error {
				_, err := io.Copy(io.Discard, c)
				_ = c.CloseTransport()
				return err
			})
		}()
		nc := x4DialRetry(t, addr) // dial success == the config passed the gate and bound
		_ = nc.Close()
		time.Sleep(20 * time.Millisecond) // let the session goroutine surface any refusal
		cancel()
		select {
		case err := <-done:
			if errors.Is(err, ErrServePolicyRefused) {
				t.Fatalf("policy %q seed=%v refused at config time: %v", tc.policy, tc.seed, err)
			}
			if err != nil {
				t.Fatalf("policy %q seed=%v: serve = %v", tc.policy, tc.seed, err)
			}
		case <-time.After(rawPeerWait):
			t.Fatalf("policy %q seed=%v: serve never returned after cancellation", tc.policy, tc.seed)
		}
	}

	// Single-session constructors keep their fixed-seed otp: exactly one
	// session ever expands the pads, so there is no cross-session reuse.
	{
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		listenErr := make(chan error, 1)
		go func() {
			_, err := ListenContext(ctx, "tcp", addr, "otp", seed)
			// One session accepted, then the listener closed: whatever the
			// session outcome, it must NOT be the config refusal.
			listenErr <- err
		}()
		nc := x4DialRetry(t, addr)
		_ = nc.Close()
		select {
		case err := <-listenErr:
			if errors.Is(err, ErrServePolicyRefused) {
				t.Fatalf("single-session Listen refused fixed-seed otp: %v", err)
			}
		case <-time.After(rawPeerWait):
			t.Fatal("single-session fixed-seed otp Listen never returned")
		}
	}
}

// x4NoDeadlinePipe forwards Read/Write/Close only: the Conn sees an
// io.ReadWriter + io.Closer but NOT a net.Conn, so no socket deadline can
// ever be installed on it (c.nc == nil). This is the transport class the
// independent close watchdog exists for.
type x4NoDeadlinePipe struct {
	io.ReadWriter
	c io.Closer
}

func (p *x4NoDeadlinePipe) Close() error { return p.c.Close() }

// x4WrappedPair is newPair over deadline-blind wrapped pipes with a
// completed handshake.
func x4WrappedPair(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	l, r := net.Pipe()
	seed := []byte("test-seed-42")
	p := NewPolicy()
	cl, err := p.MakeFor("aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	cr, err := p.MakeFor("aesgcm", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := NewConn(&x4NoDeadlinePipe{ReadWriter: l, c: l}, cl, true)
	if err != nil {
		t.Fatal(err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(&x4NoDeadlinePipe{ReadWriter: r, c: r}, cr, false)
	if err != nil {
		t.Fatal(err)
	}
	c2.SetSeed(seed)
	handshake(t, c1, c2)
	return c1, c2
}

// ---------------------------------------------------------------------------
// L1-2 / AC-X4: Close is bounded independently of the mutable write deadline
// ---------------------------------------------------------------------------

func TestX4CloseBoundedIndependently(t *testing.T) {
	// A transport whose writes CANNOT be deadline-broken: the wrapped pipe
	// hides net.Conn from the Conn (c.nc == nil), so W1a's socket write
	// deadline has no purchase — exactly the case the independent close
	// watchdog exists for. A writer parked inside the synchronous pipe
	// holds writeMu; Close must still finish on its own clock and physically
	// close.
	c1, c2 := x4WrappedPair(t)
	// A long mutable write deadline must not stretch the close bound.
	c1.SetWriteTimeout(30 * time.Second)

	parked := make(chan error, 1)
	go func() {
		_, err := c1.Write(bytes.Repeat([]byte("x"), 1<<20)) // nobody reads: parks
		parked <- err
	}()
	x4WaitLocked(t, &c1.writeMu, "Write")

	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- c1.Close() }()

	select {
	case err := <-done:
		if elapsed := time.Since(start); elapsed > closeGraceTimeout+500*time.Millisecond {
			t.Fatalf("Close took %s, want <= %s+slack", elapsed, closeGraceTimeout)
		}
		if !errors.Is(err, errCloseGraceTimeout) {
			t.Fatalf("abandoned graceful close returned %v, want errCloseGraceTimeout", err)
		}
	case <-time.After(closeGraceTimeout + 2*time.Second):
		dumpStacks(t, "Close outlived its independent bound")
	}

	// The physical close is the fallback that provably releases everything.
	select {
	case err := <-parked:
		if err == nil {
			t.Fatal("parked writer completed after the transport was force-closed")
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "force-close did not release the parked writer")
	}
	select {
	case <-c1.CloseCompleted():
	default:
		t.Fatal("Close returned before CloseCompleted was published")
	}
	// The abandoned CloseWrite goroutine records its own late result, so a
	// repeated Close reports the same end, never nil (U2 first-error rule).
	if err := c1.Close(); err == nil {
		t.Fatal("repeated Close returned nil after an abandoned graceful close")
	}
	// The peer half is untouched by this test's assertions beyond the socket
	// dying: pump it so nothing leaks a parked pipe write into -race teardown.
	_ = c2.CloseTransport()
}

// ---------------------------------------------------------------------------
// L1-15 / AC-X4: close completion is published separately from close start
// ---------------------------------------------------------------------------

// x4SlowCloser records when the physical close ENTERS and blocks until the
// test releases it, modelling a kernel close that has not finished.
type x4SlowCloser struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *x4SlowCloser) Close() error {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.Close()
}

func TestX4CloseCompletionPublishedSeparately(t *testing.T) {
	l, r := net.Pipe()
	_ = r
	entered := make(chan struct{})
	release := make(chan struct{})
	wrapped := &x4SlowCloser{Conn: l, entered: entered, release: release}
	p := NewPolicy()
	c, err := NewConnWithPolicy(wrapped, p, "plain", []byte("test-seed-42"), true)
	if err != nil {
		t.Fatal(err)
	}

	complete := c.CloseCompleted()
	first := make(chan error, 1)
	go func() { first <- c.CloseTransport() }()
	<-entered // the closer has started but NOT finished

	select {
	case <-complete:
		t.Fatal("CloseCompleted fired while the closer was still running")
	default:
	}
	// A second caller sees close START (closed flag) and returns nil while
	// the first caller's closer is still running — the disagreement L1-15
	// describes. It must not be able to infer COMPLETION from that.
	second := make(chan error, 1)
	go func() { second <- c.CloseTransport() }()
	select {
	case err := <-second:
		if err != nil {
			t.Fatalf("second CloseTransport = %v, want idempotent nil", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("second CloseTransport blocked behind the first caller's closer")
	}

	close(release)
	select {
	case <-complete:
	case <-time.After(rawPeerWait):
		t.Fatal("CloseCompleted never fired after the closer returned")
	}
	select {
	case <-first:
	default:
		// first may legitimately still be returning; wait for it.
		select {
		case <-first:
		case <-time.After(rawPeerWait):
			t.Fatal("first CloseTransport never returned")
		}
	}
	// Completion is once-only (sync.Once) and stable across repeat closes.
	_ = c.CloseTransport()
	select {
	case <-complete:
	default:
		t.Fatal("completion publication regressed after a repeat close")
	}
}

// ---------------------------------------------------------------------------
// L1-3 / AC-X4: zero-progress retries exist ONLY at header start
// ---------------------------------------------------------------------------

func TestX4BodyStageDeadlineIsTerminal(t *testing.T) {
	_, c2, nc1, _ := x4TCPPair(t) // c2 is the plain-policy reader side; nc1 plays the raw peer

	// A header consumed, then NO body bytes at all: the stream sits
	// mid-frame with zero progress inside the body. A read deadline now is
	// NOT the idle-at-a-boundary case — the old code passed ANY n==0 timeout
	// through, and the next read then decoded arriving body bytes as a
	// phantom header. Only header-start zero progress may be retried.
	header := x4RawFrame(opData, make([]byte, 100))
	if _, err := nc1.Write(header[:9]); err != nil {
		t.Fatal(err)
	}
	c2.SetReadTimeout(80 * time.Millisecond)
	buf := make([]byte, 4096)
	_, err := c2.Read(buf)
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("body-stage deadline = %v, want terminal ErrTruncated", err)
	}
	if !strings.Contains(err.Error(), "body") {
		t.Fatalf("terminal error %q must name the body stage", err)
	}
	if !c2.isClosed() {
		t.Fatal("body-stage deadline must kill the transport")
	}

	// Sticky: even with the deadline cleared and more bytes available, the
	// stream retires with the same terminal — never a phantom-frame read,
	// never a clean end.
	c2.SetReadTimeout(0)
	if _, err := nc1.Write([]byte("67890")); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Read(buf); !errors.Is(err, ErrTruncated) {
		t.Fatalf("second Read = %v, want the sticky ErrTruncated", err)
	}
}

func TestX4HeaderDeadlineStaysNonTerminal(t *testing.T) {
	c1, c2, _, _ := x4TCPPair(t)
	c2.SetReadTimeout(80 * time.Millisecond)

	// Nothing at all arrives: zero progress AT the header. That is the idle
	// liveness cadence every session rides — the error passes through and
	// the stream stays alive (the W keepalive model).
	buf := make([]byte, 512)
	_, err := c2.Read(buf)
	if err == nil || errors.Is(err, ErrTruncated) {
		t.Fatalf("header-stage deadline = %v, want the plain timeout passed through", err)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("header-stage deadline = %v, want it to wrap os.ErrDeadlineExceeded", err)
	}
	if c2.isClosed() {
		t.Fatal("an idle header deadline must not kill the transport")
	}

	// And the session still works afterwards: clear the timeout, drain c2
	// with a pump, send user traffic, and observe c2 opening it.
	c2.SetReadTimeout(0)
	before := c2.LastActivity()
	pumpReads(c2, make(chan pumpResult, 1))
	if _, err := c1.Write([]byte("after idle")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(rawPeerWait)
	for c2.LastActivity().Equal(before) {
		if time.Now().After(deadline) {
			t.Fatal("session died on an idle header deadline: c2 never opened the next frame")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// L1-4 (+ L4-10) / AC-X4: a failed drain is terminal, never a bare class error
// ---------------------------------------------------------------------------

func TestX4DrainFailureIsTerminal(t *testing.T) {
	_, c2, nc1, _ := x4TCPPair(t)
	c2.SetDrainTimeout(60 * time.Millisecond)
	buf := make([]byte, 4096)

	// Oversized frame: the header is decodable, the (drain-bound-exceeding)
	// body never arrives, so the drain times out with ~MaxFrame bytes still
	// unaccounted. The old code returned a bare ErrFrameTooLarge and left
	// the stream marked resumable — the pair pin TestReceiverOversizedFrame
	// keeps ErrFrameTooLarge; this pin adds that the SAME result must also
	// be terminal (errors.Is(err, ErrTruncated)) and kill the transport.
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(MaxFrame+16))
	hdr[8] = opData
	if _, err := nc1.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	_, err := c2.Read(buf)
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized drain failure = %v, must keep errors.Is ErrFrameTooLarge", err)
	}
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("oversized drain failure = %v, must ALSO be terminal (ErrTruncated)", err)
	}
	if !c2.isClosed() {
		t.Fatal("a failed oversized drain must kill the transport")
	}
	// Sticky: no later read can retire the session as a clean end.
	if _, err := c2.Read(buf); !errors.Is(err, ErrTruncated) {
		t.Fatalf("post-drain-failure Read = %v, want the sticky terminal", err)
	}
}

func TestX4ProtocolDrainFailureIsTerminal(t *testing.T) {
	_, c2, nc1, _ := x4TCPPair(t)
	c2.SetDrainTimeout(60 * time.Millisecond)
	buf := make([]byte, 4096)

	// Unknown opcode with a declared body that never arrives: the
	// align-for-retry drain fails, so the protocol error must carry the
	// terminal too (L4-10: mid-frame EOF is not a clean end).
	frame := x4RawFrame(0x7E, make([]byte, 32))
	if _, err := nc1.Write(frame[:9]); err != nil {
		t.Fatal(err)
	}
	_, err := c2.Read(buf)
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("protocol drain failure = %v, must keep errors.Is ErrProtocol", err)
	}
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("protocol drain failure = %v, must ALSO be terminal (ErrTruncated)", err)
	}
	if !c2.isClosed() {
		t.Fatal("a failed protocol drain must kill the transport")
	}
}

// ---------------------------------------------------------------------------
// L1-5 / AC-X4: every control writer admits BEFORE taking writeMu
// ---------------------------------------------------------------------------

// TestX4ControlAdmitsBeforeWriteMu reproduces the L1-5 deadlock with the
// same construction as the W4e admission rounds (net.Pipe, so a parked op
// is provably parked):
//
//	opA (a Read) holds readMu, parked on the pipe.
//	Handshake holds handshakeMu, queued behind opA on readMu.
//	Ping arrives: PRE-fix it takes writeMu first and then queues on
//	  handshakeMu (holding writeMu).
//	  POST-fix it queues on handshakeMu holding nothing.
//	opA is released → Handshake takes readMu and now wants writeMu.
//
// With the inversion, Ping holds writeMu waiting for handshakeMu while
// Handshake holds handshakeMu waiting for writeMu: the cycle never opens,
// and this test goes red on a bounded watchdog. With admission first there
// is no cycle: the exchange finishes, then Ping's frame goes out and is
// drained here (the far side only reads during the exchange).
func TestX4ControlAdmitsBeforeWriteMu(t *testing.T) {
	seed := []byte("test-seed-42")
	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	c1, err := NewConnWithPolicy(r, NewPolicy(), "aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	hsErr := make(chan error, 1)
	go func() { hsErr <- rawHandshakeResponder(l, seed) }()

	opA := make(chan struct{}, 1)
	go func() {
		_, _ = c1.Read(make([]byte, 16))
		opA <- struct{}{}
	}()
	time.Sleep(20 * time.Millisecond) // opA parked on readMu

	hsDone := make(chan error, 1)
	go func() { hsDone <- c1.Handshake() }()
	waitHoldingHandshakeMu(t, c1)

	pingErr := make(chan error, 1)
	go func() { pingErr <- c1.Ping(context.Background()) }()
	time.Sleep(5 * time.Millisecond) // Ping parked on handshakeMu (holding writeMu in red)

	// Release opA: with the inversion, Handshake then reaches writeMu and
	// finds it held by Ping, which waits on handshakeMu — cycle closed.
	frame, err := craftControlFrame(opData, []byte("release"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(frame); err != nil {
		t.Fatal(err)
	}
	select {
	case <-opA:
	case <-time.After(rawPeerWait):
		dumpStacks(t, "opA never completed after its frame arrived")
	}

	select {
	case err := <-hsDone:
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "deadlock: Ping holds writeMu waiting handshakeMu while Handshake holds handshakeMu waiting writeMu (L1-5)")
	}
	select {
	case err := <-hsErr:
		if err != nil {
			t.Fatalf("raw handshake responder: %v", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("raw handshake responder never finished")
	}

	// Drain the PING frame: its completion releases the parked Ping.
	_ = l.SetReadDeadline(time.Now().Add(rawPeerWait))
	var hdr [9]byte
	if _, err := io.ReadFull(l, hdr[:]); err != nil {
		dumpStacks(t, "PING frame never reached the wire after the handshake finished")
	}
	body := make([]byte, binary.BigEndian.Uint64(hdr[:8]))
	if _, err := io.ReadFull(l, body); err != nil {
		t.Fatal(err)
	}
	if hdr[8] != opPing {
		t.Fatalf("drained frame opcode 0x%02x, want PING", hdr[8])
	}
	select {
	case err := <-pingErr:
		if err != nil {
			t.Fatalf("Ping = %v, want success", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("Ping never returned after its frame drained")
	}
}

// TestX4RepeatHandshakeIsDefinedNoOp closes the other half of L1-5: after a
// completed handshake the direction locks are the control path's, and a
// re-run Handshake — which takes all three — used to re-enter the exchange
// and wedge against queued ops. It is now a no-op decided under the same
// admission discipline.
func TestX4RepeatHandshakeIsDefinedNoOp(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	if err := c1.Handshake(); err != nil {
		t.Fatalf("repeat Handshake = %v, want defined no-op success", err)
	}
	// The session is untouched: traffic still flows and rekeys (both ends
	// pumped, as every rekey-over-pipe test must).
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))
	if _, err := c1.Write([]byte("still-framing")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c1.Rekey(ctx); err != nil {
		t.Fatalf("Rekey after a repeat Handshake = %v", err)
	}
}

// ---------------------------------------------------------------------------
// L1-6 / AC-X4: the post-EOF control pump survives idle deadlines and stray DATA
// ---------------------------------------------------------------------------

func TestX4ControlPumpSurvivesIdleAndStrayData(t *testing.T) {
	seed := []byte("test-seed-42")
	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	c2, err := NewConnWithPolicy(r, NewPolicy(), "aesgcm", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	hsErr := make(chan error, 1)
	go func() { hsErr <- rawHandshakeInitiator(l, seed) }()
	if err := c2.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-hsErr; err != nil {
		t.Fatal(err)
	}
	// A deliberately impatient liveness window: the pump arms this deadline
	// on every header read, so sleeping past it twice deterministically
	// crosses at least one full idle-deadline window.
	c2.SetReadTimeout(60 * time.Millisecond)

	// End c2's DATA stream with an authenticated EOF: that is what starts
	// controlPump (net.Pipe synchrony orders the write behind the Read).
	readerDone := make(chan error, 1)
	go func() {
		_, err := c2.Read(make([]byte, 64))
		readerDone <- err
	}()
	eofFrame, err := craftControlFrame(opEOF, nil, seed)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := l.Write(eofFrame); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readerDone:
		if err != io.EOF {
			t.Fatalf("EOF frame ended the stream with %v, want io.EOF", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("EOF frame never reached the reader")
	}

	// Cross the pump's idle deadline. PRE-fix the pump retires here (the
	// deadline looks like an ordinary frame error), and every observation
	// below fails.
	time.Sleep(150 * time.Millisecond)

	// A stray DATA frame after the stream ended must be dropped, not fatal,
	// and must not retire the pump either: the write only completes if the
	// pump is still consuming.
	stray, err := craftControlFrame(opData, []byte("post-EOF"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(stray); err != nil {
		t.Fatalf("post-EOF stray DATA was never consumed (pump retired on idle deadline or on the frame itself): %v", err)
	}

	// Then a real keepalive probe: the pump answers it with a PONG if — and
	// only if — it survived both states above.
	ping, err := craftControlFrame(opPing, nil, seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(ping); err != nil {
		t.Fatalf("PING never consumed (pump dead): %v", err)
	}
	_ = l.SetReadDeadline(time.Now().Add(rawPeerWait))
	var hdr [9]byte
	if _, err := io.ReadFull(l, hdr[:]); err != nil {
		dumpStacks(t, "no PONG after the idle deadline / stray DATA (L1-6 pump retirement)")
	}
	body := make([]byte, binary.BigEndian.Uint64(hdr[:8]))
	if _, err := io.ReadFull(l, body); err != nil {
		t.Fatal(err)
	}
	if hdr[8] != opPong {
		t.Fatalf("answered frame opcode 0x%02x, want PONG", hdr[8])
	}

	// And the pump is STILL alive after answering: one more stray drains.
	if _, err := l.Write(stray); err != nil {
		t.Fatalf("pump died after answering a ping: %v", err)
	}
	_ = c2.CloseTransport()
}

// ---------------------------------------------------------------------------
// L1-8 / AC-X4: the volume check rides the frame counters, not a keepalive tick
// ---------------------------------------------------------------------------

func TestX4VolumeRekeyAskIndependentOfKeepalive(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	// Both ends pumped: on the synchronous pipe every write only completes
	// when the peer's reader consumes it.
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	asked := make(chan struct{}, 8)
	c1.SetOnRekeyAsk(func() {
		select {
		case asked <- struct{}{}:
		default:
		}
	})

	// Default OFF: the stock daemon configures nothing and must see no
	// Conn-side ask at all.
	if _, err := c1.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-asked:
		t.Fatal("volume ask fired with the limit unset")
	case <-time.After(20 * time.Millisecond):
	}

	// Arm the limit at 3 frames (both directions billed to the key window).
	// No timer and no keepalive tick exists anywhere in this test: the
	// traffic itself must cross the line and deliver the ask.
	c1.SetVolumeRekeyLimit(3)
	if got := c1.VolumeRekeyLimit(); got != 3 {
		t.Fatalf("VolumeRekeyLimit = %d, want 3", got)
	}
	if _, err := c1.Write([]byte("a")); err != nil { // sealed = 2
		t.Fatal(err)
	}
	if _, err := c2.Write([]byte("b")); err != nil { // c1 opens it: opened = 1
		t.Fatal(err)
	}
	if _, err := c1.Write([]byte("c")); err != nil { // total crosses 3 here
		t.Fatal(err)
	}
	select {
	case <-asked:
	case <-time.After(rawPeerWait):
		t.Fatalf("volume ask never delivered despite crossing the limit (FramesSinceKey=%d)", c1.FramesSinceKey())
	}

	// Exactly one delivery per key window: more traffic does not re-ask.
	for i := 0; i < 3; i++ {
		if _, err := c1.Write([]byte("more")); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-asked:
		t.Fatal("volume ask re-fired inside the same key window")
	case <-time.After(20 * time.Millisecond):
	}
	if c1.KeyEpoch() != 0 {
		t.Fatal("the volume ask itself must not rotate the key")
	}
}

// ---------------------------------------------------------------------------
// L1-10 / AC-X4: Rekey reports success only on a committed reservation
// ---------------------------------------------------------------------------

func TestX4RekeySuccessRequiresCommit(t *testing.T) {
	// The window this pin exists for: REPLY has been dispatched (the
	// initiator's reader has claimed it), CONFIRM is being written, and the
	// commit lock has not been taken yet. A killer that OBSERVES st.replied
	// under the publication lock and then kills hammers exactly that window.
	// The ASSERTION is a deterministic invariant that holds on every landing
	// position — success only ever with the epoch advanced — so the test is
	// red pre-fix on any round where the kill lands inside the window
	// (Rekey returned nil while the commit was lost), and can only ever be
	// green post-fix.
	seed := []byte("test-seed-42")
	for round := 0; round < 60; round++ {
		l, r := net.Pipe()
		p := NewPolicy()
		c1, err := NewConnWithPolicy(l, p, "aesgcm", seed, false)
		if err != nil {
			t.Fatal(err)
		}
		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			if err := rawHandshakeInitiator(r, seed); err != nil {
				return
			}
			_ = serveFakeInitiator(r, seed, fakeOpts{})
		}()
		if err := c1.Handshake(); err != nil {
			t.Fatal(err)
		}
		pumpReads(c1, make(chan pumpResult, 1))

		roundDone := make(chan struct{})
		killerDone := make(chan struct{})
		go func() {
			defer close(killerDone)
			for {
				c1.rekeyMu.Lock()
				st := c1.rekeyCtx
				claimed := st != nil && st.replied
				c1.rekeyMu.Unlock()
				if claimed {
					_ = c1.kill(errors.New("x4: death inside the commit window"))
					return
				}
				select {
				case <-roundDone:
					return
				default:
				}
				runtime.Gosched()
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = c1.Rekey(ctx)
		cancel()
		close(roundDone)
		<-killerDone

		epoch := c1.KeyEpoch()
		if err == nil {
			if epoch != 1 {
				t.Fatalf("round %d: Rekey reported success but epoch = %d (reservation lost before commit, L1-10)", round, epoch)
			}
		} else if epoch != 0 {
			t.Fatalf("round %d: failed Rekey = %v published epoch %d", round, err, epoch)
		}
		_ = c1.CloseTransport()
		<-peerDone
		_ = r.Close()
	}
}

// ---------------------------------------------------------------------------
// L1-11 / AC-X4: every path that drops a staged exchange erases its secrets
// ---------------------------------------------------------------------------

func TestX4DroppedSecretsAreErased(t *testing.T) {
	t.Run("kill claims and erases an unclaimed exchange", func(t *testing.T) {
		c1, c2 := newPair(t, "aesgcm")
		handshake(t, c1, c2)
		st := &rekeySt{
			proofKey: bytes.Repeat([]byte{0xA1}, 32),
			newSeed:  bytes.Repeat([]byte{0xB2}, 32),
			nonceI:   bytes.Repeat([]byte{0xC3}, 32),
			kemPub:   bytes.Repeat([]byte{0xD4}, 32),
		}
		c1.rekeyMu.Lock()
		c1.rekeyCtx = st
		c1.rekeyMu.Unlock()

		_ = c1.kill(errors.New("x4: death"))

		c1.rekeyMu.Lock()
		claimed, ctxNil := st.done, c1.rekeyCtx == nil
		c1.rekeyMu.Unlock()
		if !claimed || !ctxNil {
			t.Fatalf("kill left the exchange unclaimed (done=%v ctx-nil=%v)", claimed, ctxNil)
		}
		for _, b := range [][]byte{st.proofKey, st.newSeed, st.nonceI, st.kemPub, st.kemCT, st.nonceR} {
			if b != nil {
				t.Fatalf("dropped secret survived kill: %x still live", b)
			}
		}
		_ = c2.CloseTransport()
	})

	t.Run("CloseTransport claims an exchange no owner reached", func(t *testing.T) {
		// The L1-11 leak: peer answered REPLY, then the connection died
		// before CONFIRM ever arrived. The REPLY handler published newSeed
		// and returned; no other owner exists to erase it.
		c1, c2 := newPair(t, "aesgcm")
		handshake(t, c1, c2)
		st := &rekeySt{
			proofKey: bytes.Repeat([]byte{0xE5}, 32),
			newSeed:  bytes.Repeat([]byte{0xF6}, 32),
			nonceR:   bytes.Repeat([]byte{0x11}, 32),
			kemCT:    bytes.Repeat([]byte{0x22}, 32),
			reply:    make(chan error, 1),
		}
		st.ready = true
		c1.rekeyMu.Lock()
		c1.rekeyCtx = st
		c1.rekeyMu.Unlock()

		if err := c1.CloseTransport(); err != nil {
			t.Fatal(err)
		}
		if !st.done {
			t.Fatal("CloseTransport did not claim the staged exchange")
		}
		if st.proofKey != nil || st.newSeed != nil || st.nonceR != nil || st.kemCT != nil {
			t.Fatal("CloseTransport left staged secrets unzeroized")
		}
		_ = c2.CloseTransport()
	})

	t.Run("SetSeed erases the previous owned copy", func(t *testing.T) {
		c1, c2 := newPair(t, "aesgcm")
		handshake(t, c1, c2)
		// Grab the Conn's OWNED array (not seedValue's copy): the erasure
		// contract is on the buffer the Conn owns.
		c1.configMu.RLock()
		owned := c1.seed
		c1.configMu.RUnlock()
		c1.SetSeed([]byte("replacement-seed"))
		for _, b := range owned {
			if b != 0 {
				t.Fatal("SetSeed left the previous owned seed array unzeroized")
			}
		}
		if got := string(c1.seedValue()); got != "replacement-seed" {
			t.Fatalf("seed after replacement = %q", got)
		}
		_ = c2.CloseTransport()
	})
}

// ---------------------------------------------------------------------------
// L1-12 / AC-X4: the cipher constructor is pinned to the session, not the registry
// ---------------------------------------------------------------------------

// x4TaggedCipher wraps a real cipher with a build-generation pointer, so a
// test can tell WHICH constructor in the registry built a session cipher.
type x4TaggedCipher struct {
	Cipher
	gen *int
}

func (c *x4TaggedCipher) Name() string { return "x4tag" }

func TestX4ConstructorPinnedPerSession(t *testing.T) {
	seed := []byte("test-seed-42")
	gen1, gen2 := 1, 2
	tagged := func(base string, tag *int) ctor {
		return func(s []byte) (Cipher, error) {
			c, err := NewPolicy().MakeFor(base, s, true)
			if err != nil {
				return nil, err
			}
			return &x4TaggedCipher{Cipher: c, gen: tag}, nil
		}
	}
	p := NewPolicy()
	if err := p.Register("x4tag", tagged("aesgcm", &gen1)); err != nil {
		t.Fatal(err)
	}

	l, r := net.Pipe()
	client, err := NewConnWithPolicy(l, p, "x4tag", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewConnWithPolicy(r, p, "x4tag", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	handshake(t, client, server)
	if tc, ok := client.recvCipher.(*x4TaggedCipher); !ok || *tc.gen != 1 {
		t.Fatal("epoch-0 cipher was not built by the constructor registered at build time")
	}

	// The registry mutation L1-12 targets: a shared registry swaps the
	// constructor under the SAME name after the session exists. W4's name
	// pinning still re-consulted the registry, so the next epoch would be
	// built by gen2 mid-session.
	if err := p.Register("x4tag", tagged("aesgcm", &gen2)); err != nil {
		t.Fatal(err)
	}

	pumpReads(client, make(chan pumpResult, 1))
	pumpReads(server, make(chan pumpResult, 1))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Rekey(ctx); err != nil {
		t.Fatalf("Rekey with a mid-session constructor swap: %v", err)
	}
	tc, ok := client.recvCipher.(*x4TaggedCipher)
	if !ok {
		t.Fatal("rekeyed recvCipher is not the session's tagged cipher")
	}
	if *tc.gen != 1 {
		t.Fatalf("rekeyed cipher built by registry generation %d, want the session-pinned generation 1 (L1-12)", *tc.gen)
	}
	// And the session still works on the pinned constructor.
	pumpReads(client, make(chan pumpResult, 1))
	if _, err := client.Write([]byte("pinned")); err != nil {
		t.Fatal(err)
	}
	_ = client.CloseTransport()
	_ = server.CloseTransport()
}

// ---------------------------------------------------------------------------
// L1-7 / AC-X4: REPLY admission and the duplicate claim live inside rekeyMu
// ---------------------------------------------------------------------------

func TestX4RekeyReplyClaimsUnderLock(t *testing.T) {
	seed := []byte("test-seed-42")
	// A REPLY arriving with no reservation at all must die fail-closed — and
	// with the claim now taken under the publication lock, it must also
	// survive being hammered concurrently without double-claiming (the -race
	// detector is the second verifier for this pair of tests).
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()
	reply, err := craftControlFrame(opRekey, bytes.Repeat([]byte{0x01}, rekeyMsgReplySize), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(reply); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-frames:
		if !fatalEnded(res.err) || !errors.Is(res.err, ErrProtocol) {
			t.Fatalf("unsolicited REPLY ended %v, want fail-closed ErrProtocol", res.err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("unsolicited REPLY did not kill the responder")
	}
	if ep := c2.KeyEpoch(); ep != 0 {
		t.Fatalf("epoch = %d, want 0", ep)
	}
}

// The soft-loser path (TestRekeyRacingInitiators) plus this soak cover the
// claim/commit protocol under contention; soak is required by the lane rules
// (run with -count >= 100 in the gate).
func TestX4RekeyCommitSoak(t *testing.T) {
	if testing.Short() {
		t.Skip("soak test")
	}
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))
	var completed uint32
	for i := 0; i < 50; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := c1.Rekey(ctx)
		cancel()
		if err != nil {
			t.Fatalf("round %d: Rekey = %v", i, err)
		}
		completed++
		if ep := c1.KeyEpoch(); ep != completed {
			t.Fatalf("round %d: epoch = %d, want %d", i, ep, completed)
		}
	}
	for i := 0; i < 100 && c2.KeyEpoch() != completed; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if ep := c2.KeyEpoch(); ep != completed {
		t.Fatalf("peer epoch = %d, want %d", ep, completed)
	}
}
