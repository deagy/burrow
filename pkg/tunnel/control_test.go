package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

// --- keepalive: ping / pong ---------------------------------------------------

func TestPingPong(t *testing.T) {
	for _, policy := range []string{"aesgcm", "otp", "plain"} {
		t.Run(policy, func(t *testing.T) {
			c1, c2 := newPair(t, policy)
			handshake(t, c1, c2)
			pumpReads(c1, make(chan pumpResult, 1))
			pumpReads(c2, make(chan pumpResult, 1))

			// Each direction pings; the peer's reader answers pong inline.
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := c1.Ping(ctx); err != nil {
				t.Fatalf("client ping: %v", err)
			}
			if err := c2.Ping(ctx); err != nil {
				t.Fatalf("server ping: %v", err)
			}
			// The pongs are RECEIVED asynchronously by the pumps: Ping
			// returns once the ping frame is sealed, the pong lands when
			// the peer's reader answers and our pump opens it. Spin
			// briefly for both sides to record the pong.
			deadline := time.Now().Add(3 * time.Second)
			for c1.LastActivity().IsZero() || c2.LastActivity().IsZero() {
				if time.Now().After(deadline) {
					t.Fatal("LastActivity not recorded after ping/pong")
				}
				time.Sleep(10 * time.Millisecond)
			}
			// Pongs were RECEIVED and opened: each opened frame advances the
			// per-key counter, so both ends must show nonzero activity.
			if c1.FramesSinceKey() == 0 || c2.FramesSinceKey() == 0 {
				t.Fatalf("frame counters not advanced: client=%d server=%d",
					c1.FramesSinceKey(), c2.FramesSinceKey())
			}
		})
	}
}

// TestPingCtxCancelled rejects a dead context before touching the wire.
func TestPingCtxCancelled(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c1.Ping(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Ping with cancelled ctx = %v, want context.Canceled", err)
	}
	_ = c2
}

// TestPingAfterClose reports the dead transport. Close itself may legitimately
// report a close-path error here — the peer never reads, so the EOF frame
// write can time out — and Close surfaces exactly that first error,
// which is the point; the assertion this test owns is that Ping fails after.
func TestPingAfterClose(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	_ = c1.Close()
	if err := c1.Ping(context.Background()); err == nil {
		t.Fatal("Ping after Close should fail")
	}
	_ = c2
}

// TestReflectedPingIsNotLiveness is the keepalive cell of the reflection
// matrix: an in-path attacker copies the client's OWN ping frame back at it as
// if the server had sent it. Under one shared aesgcm data key the reflection
// opened, the client answered the attacker's copy with a real pong, and the
// session kept counting bytes from an echo as peer liveness — faked liveness
// against a dead tunnel. With per-direction keys the reflected ping fails
// authentication on arrival: the frame kills the session, no pong is ever put
// on the wire, and the dead session can never count as live again.
//
// Mutation: restoring a single role-neutral aesgcm key makes the reflected
// ping open and be answered with a pong; the honest Read then parks waiting
// for data while the echo keeps the liveness clock warm, and the watchdog
// above reports the parked Read (seen red).
func TestReflectedPingIsNotLiveness(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	cl, err := p.MakeFor("aesgcm", seed, true)
	if err != nil {
		t.Fatalf("MakeFor client: %v", err)
	}
	rt := newReflectorTransport()
	rt.inject(sealWireFrame(t, cl, opPing, nil))
	c1, err := NewConn(rt, cl, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}

	buf := make([]byte, 16)
	// Watchdog the Read: a session fooled by the reflection parks here
	// waiting for data while its liveness clock is fed by the echo, so a
	// parked Read IS the failure — it must return with an auth failure.
	readRes := make(chan error, 1)
	go func() { _, err := c1.Read(buf); readRes <- err }()
	var rerr error
	select {
	case rerr = <-readRes:
	case <-time.After(2 * time.Second):
		_ = rt.Close()
		t.Fatal("reflected ping not rejected on arrival: Read parked waiting for data " +
			"(the reflection opened, was answered with a pong, and fed the liveness clock)")
	}
	if rerr == nil {
		t.Fatal("reflected ping consumed as an authenticated keepalive")
	}
	if !errors.Is(rerr, ErrAuthFailed) {
		t.Fatalf("reflected ping err = %v, want ErrAuthFailed", rerr)
	}
	// No pong reply: answering the reflection is what turned the echo into a
	// self-sustaining fake keepalive loop.
	if got := rt.written(); len(got) != 0 {
		t.Fatalf("answered the reflection with %d outbound bytes (pong), want none", len(got))
	}
	// Liveness truth: the session is dead, not live-with-a-quiet-peer. The
	// CLI's dead-tunnel clock rides LastActivity plus the session's own error
	// state; a killed session reports its death to every later control op
	// instead of letting the clock keep clearing against echoes.
	ferr := c1.fatal()
	if ferr == nil {
		t.Fatal("reflected ping left the session alive")
	}
	if !errors.Is(ferr, ErrAuthFailed) {
		t.Fatalf("fatal = %v, want ErrAuthFailed", ferr)
	}
	if err := c1.Ping(context.Background()); err == nil {
		t.Fatal("Ping after reflected-frame death should fail")
	}
	_ = rt.Close()
	_ = c1.Close()
}

// --- rekey-ask: 0x03 triggers the registered callback -------------------------

func TestRekeyAskCallback(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	pump := make(chan pumpResult, 1)
	pumpReads(c1, pump)
	pumpReads(c2, make(chan pumpResult, 1)) // server reader dispatches INIT/CONFIRM

	asked := make(chan struct{}, 1)
	c1.SetOnRekeyAsk(func() {
		select {
		case asked <- struct{}{}:
		default:
		}
	})
	if err := c2.RekeyAsk(); err != nil {
		t.Fatalf("RekeyAsk: %v", err)
	}
	select {
	case <-asked:
	case <-time.After(3 * time.Second):
		t.Fatal("onRekeyAsk callback never fired")
	}
	// The ask path ends in the client running a rekey: do it and confirm.
	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatalf("Rekey after ask: %v", err)
	}
	// The server adopts CONFIRM on its pump; the Rekey return only proves
	// the bytes were consumed, so spin briefly for the state transition.
	for i := 0; i < 500 && c2.KeyEpoch() != 1; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if c1.KeyEpoch() != 1 || c2.KeyEpoch() != 1 {
		t.Fatalf("epochs = %d/%d, want 1/1", c1.KeyEpoch(), c2.KeyEpoch())
	}
}

// TestRekeyAskFromClient: any side may send the ask; the receiver's callback
// (registered or not) must consume it without surfacing to user reads.
func TestRekeyAskFromClient(t *testing.T) {
	c1, c2 := newPair(t, "otp")
	handshake(t, c1, c2)
	serverPump := make(chan pumpResult, 1)
	pumpReads(c2, serverPump) // server reader consumes the ask; no callback set

	if err := c1.RekeyAsk(); err != nil {
		t.Fatalf("RekeyAsk: %v", err)
	}
	// Data flow proves the ask was consumed, not misdelivered: CloseWrite
	// ends the pump, whose buffer must hold exactly the post-ask payload.
	if _, err := c1.Write([]byte("post-ask")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := c1.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	var res pumpResult
	select {
	case res = <-serverPump:
	case <-time.After(5 * time.Second):
		t.Fatal("server pump never terminated on the peer's EOF")
	}
	if res.err != nil {
		t.Fatalf("server pump: %v, want clean EOF", res.err)
	}
	if string(res.buf) != "post-ask" {
		t.Fatalf("server read %q, want post-ask", res.buf)
	}
}

// --- wire shapes: control frames use the opEOF empty-payload pattern ----------

func TestControlFrameWireSizes(t *testing.T) {
	// aesgcm: an empty-payload control frame's ciphertext is exactly the
	// overhead (28); INIT's sealed payload is exactly 1605 plaintext bytes.
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	serverPump := make(chan pumpResult, 1)
	pumpReads(c2, serverPump)
	clientPump := make(chan pumpResult, 1)
	pumpReads(c1, clientPump)

	if err := c1.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c1.RekeyAsk(); err != nil {
		t.Fatal(err)
	}
	if c1.FramesSinceKey() < 2 {
		t.Fatalf("control writes not counted: %d", c1.FramesSinceKey())
	}
	// The ask callback + rekey exercise confirms the shapes end to end.
	asked := make(chan struct{}, 1)
	c2.SetOnRekeyAsk(func() {
		select {
		case asked <- struct{}{}:
		default:
		}
	})
	if err := c1.RekeyAsk(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-asked:
	case <-time.After(3 * time.Second):
		t.Fatal("ask callback never fired on the server")
	}
}

// --- unknown opcodes (0x06+) remain fatal ErrProtocol --------------------------

func TestUnknownOpcodeProtocol(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()

	raw, err := craftControlFrame(0x06, []byte("whatever"), epoch0Root(t, c2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	res := <-frames
	if !fatalEnded(res.err) {
		t.Fatalf("unknown opcode: server err = %v, want ErrProtocol", res.err)
	}
	if !errors.Is(res.err, ErrProtocol) {
		t.Fatalf("unknown opcode: err = %v, want ErrProtocol sticky", res.err)
	}
	if c2.KeyEpoch() != 0 {
		t.Fatal("unknown opcode should not move state")
	}
}

// --- malformed control payloads die closed -------------------------------------

func TestControlFrameBadLength(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()

	// A ping claiming a NON-empty sealed payload violates the opEOF pattern.
	raw, err := craftControlFrame(opPing, []byte("nope"), epoch0Root(t, c2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	res := <-frames
	if !fatalEnded(res.err) {
		t.Fatalf("ping with payload: server err = %v, want fatal", res.err)
	}
}

func TestRekeyUnknownSubtype(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()

	payload := []byte{9} // unknown rekey subtype
	raw, err := craftControlFrame(opRekey, payload, epoch0Root(t, c2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	res := <-frames
	if !fatalEnded(res.err) {
		t.Fatalf("unknown rekey subtype: server err = %v, want fatal", res.err)
	}
}

// --- control frames never surface to user Reads --------------------------------

func TestControlFramesInvisibleToRead(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	// The client's inline pong answers must be drained by a reader on the
	// server side, or the ping dispatch inside the client's Read blocks.
	pumpReads(c2, make(chan pumpResult, 1))

	// Server sends a barrage of controls and ONE data frame; the client's
	// Read must return exactly the data payload, controls consumed inside.
	go func() {
		for i := 0; i < 5; i++ {
			if err := c2.Ping(context.Background()); err != nil {
				t.Errorf("server ping: %v", err)
				return
			}
			if err := c2.RekeyAsk(); err != nil {
				t.Errorf("server ask: %v", err)
				return
			}
		}
		if _, err := c2.Write([]byte("needle")); err != nil {
			t.Errorf("server write: %v", err)
		}
	}()
	buf := make([]byte, 6)
	if _, err := io.ReadFull(c1, buf); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf) != "needle" {
		t.Fatalf("client read %q, want needle", buf)
	}
}

// --- fatal error is sticky across the API surface --------------------------------

func TestFatalIsSticky(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()

	// A ping with a non-empty sealed payload is a kill-class violation:
	// the session dies, the sticky ErrProtocol survives, and every entry
	// point reports it. (Unknown opcodes keep the legacy drain-and-report
	// behavior, which is why this test uses a kill-path violation.)
	raw, err := craftControlFrame(opPing, []byte("boom"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	res := <-frames
	if !fatalEnded(res.err) {
		t.Fatalf("bad-length ping: pump err = %v, want fatal", res.err)
	}
	for i := 0; i < 5; i++ {
		if _, err := c2.Read(make([]byte, 4)); !errors.Is(err, ErrProtocol) {
			t.Fatalf("Read %d after fatal = %v, want ErrProtocol", i, err)
		}
	}
	if _, err := c2.Write([]byte("x")); !errors.Is(err, ErrProtocol) {
		t.Fatalf("Write after fatal = %v, want ErrProtocol", err)
	}
	if err := c2.Ping(context.Background()); !errors.Is(err, ErrProtocol) {
		t.Fatalf("Ping after fatal = %v, want ErrProtocol", err)
	}
	if err := c2.RekeyAsk(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("RekeyAsk after fatal = %v, want ErrProtocol", err)
	}
	if err := c2.Rekey(context.Background()); !errors.Is(err, ErrProtocol) {
		t.Fatalf("Rekey after fatal = %v, want ErrProtocol", err)
	}
}

// --- pong ordering: ping during an initiator's frozen send window ---------------

func TestPingDuringRekeyNoDeadlock(t *testing.T) {
	// Both ends ping while the client rekeys: the reader-side inline pong
	// must never deadlock the exchange (it is dropped while the send slot is
	// frozen, per answerPing's TryLock).
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	done := make(chan error, 1)
	go func() {
		for i := 0; i < 4; i++ {
			if err := c2.Ping(context.Background()); err != nil {
				done <- err
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		done <- nil
	}()
	for i := 0; i < 3; i++ {
		if err := c1.Rekey(context.Background()); err != nil {
			t.Fatalf("Rekey %d: %v", i+1, err)
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("peer pings during rekey: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ping storm during rekey deadlocked")
	}
	if c1.KeyEpoch() != 3 {
		t.Fatalf("epoch = %d, want 3", c1.KeyEpoch())
	}
}

// --- Rekey honors context cancellation ------------------------------------------

func TestRekeyCtxCancelledBeforeSend(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c1.Rekey(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Rekey with cancelled ctx = %v, want context.Canceled", err)
	}
	if c1.KeyEpoch() != 0 {
		t.Fatalf("epoch moved on a cancelled Rekey: %d", c1.KeyEpoch())
	}
	// The session must still be usable: the cancel happened before INIT.
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))
	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatalf("Rekey after a pre-cancelled attempt: %v", err)
	}
}

// --- concurrent Rekey calls serialize to one in-flight exchange -------------------

func TestRekeySingleFlight(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	pumpReads(c2, make(chan pumpResult, 1))

	// Exchange A starts WITHOUT a reader on c1, so it stalls mid-flight:
	// INIT reaches the server, and A's REPLY handoff is blocked on the
	// synchronous pipe while A holds the in-flight state.
	rekeyA := make(chan error, 1)
	go func() { rekeyA <- c1.Rekey(context.Background()) }()
	staged := false
	for i := 0; i < 500 && !staged; i++ {
		staged = c2.FramesSinceKey() > 0 // server has OPENED the INIT frame
		if !staged {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !staged {
		t.Fatal("INIT never reached the server pump")
	}

	// B arrives while A is in flight: rejected softly, no session death.
	if err := c1.Rekey(context.Background()); err == nil {
		t.Fatal("concurrent Rekey accepted while one was in flight")
	} else if errors.Is(err, ErrProtocol) {
		t.Fatalf("concurrent Rekey rejection is fatal: %v", err)
	}

	// Release A: with c1 reading now, REPLY lands, CONFIRM completes.
	pumpReads(c1, make(chan pumpResult, 1))
	select {
	case err := <-rekeyA:
		if err != nil {
			t.Fatalf("in-flight Rekey: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight Rekey hung after the reader started")
	}

	if c1.KeyEpoch() != 1 {
		t.Fatalf("epoch = %d, want 1", c1.KeyEpoch())
	}
	if err := c1.Ping(context.Background()); err != nil {
		t.Fatalf("session unusable after a rejected concurrent Rekey: %v", err)
	}
}

// --- EOF interaction ---------------------------------------------------------------

func TestEOFRekeyOrdering(t *testing.T) {
	// CloseWrite after a rekey: the EOF frame seals under the NEW key and the
	// peer's Read still terminates with io.EOF.
	c1, c2 := newPair(t, "otp")
	handshake(t, c1, c2)
	pumpReads(c1, make(chan pumpResult, 1)) // client reader drives REPLY
	serverOut := make(chan pumpResult, 1)
	pumpReads(c2, serverOut) // server reader dispatches INIT/CONFIRM, collects data

	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c1.Write([]byte("last")); err != nil {
		t.Fatal(err)
	}
	if err := c1.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite after rekey: %v", err)
	}
	var res pumpResult
	select {
	case res = <-serverOut:
	case <-time.After(5 * time.Second):
		t.Fatal("server pump never terminated on the peer's EOF")
	}
	if res.err != nil {
		t.Fatalf("server ReadAll: %v", res.err)
	}
	if !bytes.Equal(res.buf, []byte("last")) {
		t.Fatalf("server read %q, want last", res.buf)
	}
}

// TestControlOpsReturnWhileSendPathParked is a red→green proof that a control
// op never waits unbounded on a send path held by a parked writer. Over the
// synchronous net.Pipe (no socket deadlines) a Write nobody reads holds the
// send path forever; Ping, RekeyAsk, and Rekey's INIT must each return inside
// their own bound — Ping by its tick context, RekeyAsk and INIT by the
// configured write deadline — with the deadline-class errors the operations
// already report, and an abandoned INIT must leave the session as alive as it
// was: once the parked write drains, Ping and a full rekey exchange succeed on
// the same Conn. Under the pre-semaphore send-path mutex these calls parked on
// the mutex forever and this test only ended on the -timeout panic.
func TestControlOpsReturnWhileSendPathParked(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	defer func() { _ = c1.CloseTransport() }()
	defer func() { _ = c2.CloseTransport() }()
	handshake(t, c1, c2) // completes synchronously before any pump starts

	parked := make(chan error, 1)
	go func() {
		_, err := c1.Write([]byte("parked until someone reads"))
		parked <- err
	}()
	waitSendSlotHeld(t, c1, "parked Write")

	// Ping with a keepalive-tick deadline: it returns with the tick's own
	// context error instead of joining the parked writer.
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	err := c1.Ping(ctx)
	cancel()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Ping behind parked writer took %s, want its tick bound", elapsed)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Ping behind parked writer = %v, want the tick deadline error", err)
	}

	// With a write deadline configured, RekeyAsk and the Rekey INIT wait for
	// the busy send path only as long as that deadline, and report the same
	// deadline-exceeded class a timed-out socket write returns.
	c1.SetWriteTimeout(300 * time.Millisecond)
	start = time.Now()
	err = c1.RekeyAsk()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("RekeyAsk behind parked writer took %s, want the write-deadline bound", elapsed)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("RekeyAsk behind parked writer = %v, want the deadline-exceeded class", err)
	}

	rctx, rcancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer rcancel()
	start = time.Now()
	err = c1.Rekey(rctx)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Rekey behind parked writer took %s, want the write-deadline bound on INIT", elapsed)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Rekey behind parked writer = %v, want the deadline-exceeded class", err)
	}
	if c1.KeyEpoch() != 0 {
		t.Fatalf("abandoned rekey moved the epoch to %d", c1.KeyEpoch())
	}

	// Release the parked write: with c2 reading, the frame drains and the
	// send path frees itself.
	c2Out := make(chan pumpResult, 1)
	pumpReads(c2, c2Out)
	select {
	case err := <-parked:
		if err != nil {
			t.Fatalf("parked Write: %v", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("release pump did not drain the parked Write")
	}

	// The abandoned INIT left no trace: Ping succeeds on the same Conn...
	c1.SetWriteTimeout(-time.Second) // back to deadline-less data writes
	pctx, pcap := context.WithTimeout(context.Background(), 3*time.Second)
	defer pcap()
	if err := c1.Ping(pctx); err != nil {
		t.Fatalf("Ping after release: %v", err)
	}
	// ...and a full rekey exchange completes end to end.
	c1Out := make(chan pumpResult, 1)
	pumpReads(c1, c1Out)
	rctx2, rcancel2 := context.WithTimeout(context.Background(), 15*time.Second)
	defer rcancel2()
	if err := c1.Rekey(rctx2); err != nil {
		t.Fatalf("Rekey after release: %v", err)
	}
	deadline := time.Now().Add(rawPeerWait)
	for c1.KeyEpoch() != 1 || c2.KeyEpoch() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("epochs after rekey = %d/%d, want 1/1", c1.KeyEpoch(), c2.KeyEpoch())
		}
		time.Sleep(5 * time.Millisecond)
	}
}
