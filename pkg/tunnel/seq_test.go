package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

// injectedFrameTransport is a ReadWriter the attacker controls: bytes the
// attacker holds are queued for the session's reads, and the session's
// writes are captured for the caller to inspect. Read parks while the queue
// is empty (like a real socket); Close ends the transport.
type injectedFrameTransport struct {
	mu      sync.Mutex
	inbound bytes.Buffer
	out     bytes.Buffer
	closed  bool
}

func (t *injectedFrameTransport) inject(p []byte) {
	t.mu.Lock()
	t.inbound.Write(p)
	t.mu.Unlock()
}

func (t *injectedFrameTransport) written() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.out.Bytes()...)
}

func (t *injectedFrameTransport) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return 0, io.ErrClosedPipe
	}
	t.out.Write(p)
	return len(p), nil
}

func (t *injectedFrameTransport) Read(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for t.inbound.Len() == 0 && !t.closed {
		t.mu.Unlock()
		time.Sleep(time.Millisecond)
		t.mu.Lock()
	}
	if t.inbound.Len() == 0 {
		return 0, io.EOF
	}
	return t.inbound.Read(p)
}

func (t *injectedFrameTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	return nil
}

// seqSealedFrame seals one frame as the attacker would build it: a fresh
// server-role (s2c) cipher, with the target sequence position bound into
// the AAD only — the wire bytes are header||ct with nothing else.
func seqSealedFrame(t *testing.T, seed []byte, op byte, pt []byte, seq uint64) []byte {
	t.Helper()
	sc, err := NewAESGCMWithRole(seed, false)
	if err != nil {
		t.Fatalf("NewAESGCMWithRole: %v", err)
	}
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(len(pt)+aeadOverhead))
	hdr[8] = op
	ct, err := sc.Encrypt(pt, seqAAD(hdr[:], seq))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return append(append([]byte(nil), hdr[:]...), ct...)
}

func mustServerRoleCipher(t *testing.T, seed []byte) Cipher {
	t.Helper()
	// A client-role cipher (c2s enc / s2c dec) matching the conn's direction:
	// the injected frames are server-direction (s2c) frames, which only a
	// client-role instance opens.
	sc, err := NewAESGCMWithRole(seed, true)
	if err != nil {
		t.Fatalf("NewAESGCMWithRole: %v", err)
	}
	return sc
}

// --- drop-tail attack: forwarded EOF becomes ErrTruncated ---

// TestDropTailBeforeEOF_ErrTruncated
// Mutation demonstrated red: deleting the eofPosition branch in
// readFrameOnce (demoting an EOF open failure to a plain kill, or treating
// EOF the way any other frame is treated) makes the attack surface io.EOF and
// the strict-EOF contract silently break — a forwarded EOF that never
// authenticated at a valid position must NOT read as a clean stream end.
func TestDropTailBeforeEOF_ErrTruncated(t *testing.T) {
	seed := []byte("drop-tail-seed")
	// The attack deletes every tail frame the peer would have seen: the receiver
	// never advanced past position 0, while the genuine EOF sits at position 3.
	genuineEOF := seqSealedFrame(t, seed, opEOF, nil, 3)

	rt := &injectedFrameTransport{}
	rt.inject(genuineEOF)
	c, err := NewConn(rt, mustServerRoleCipher(t, seed), true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	defer func() { _ = rt.Close() }()
	buf := make([]byte, 16)
	_, rerr := c.Read(buf)
	if rerr == nil {
		t.Fatal("drop-tail EOF was accepted as an authenticated stream end")
	}
	if errors.Is(rerr, io.EOF) {
		t.Fatal("drop-tail EOF reported io.EOF (exit-0 class); want ErrTruncated")
	}
	if !errors.Is(rerr, ErrTruncated) {
		t.Fatalf("drop-tail EOF err = %v, want ErrTruncated joined with the auth failure", rerr)
	}
	if _, err := c.Read(buf); !errors.Is(err, ErrTruncated) {
		t.Fatalf("second Read after drop-tail err = %v, want ErrTruncated", err)
	}
}

// --- same-direction replayed frame kills the session ---

// TestSameDirectionPingReplayKills
// Mutation demonstrated red: removing the seq binding (openSeq using the
// raw Decrypt AAD) makes the replay open at position 1 and the session stay
// alive, answering with a pong and refreshing liveness.
func TestSameDirectionPingReplayKills(t *testing.T) {
	seed := []byte("replay-seed-value")
	genuinePing := seqSealedFrame(t, seed, opPing, nil, 0)

	rt := &injectedFrameTransport{}
	rt.inject(genuinePing) // legitimate delivery at position 0
	c, err := NewConn(rt, mustServerRoleCipher(t, seed), true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	defer func() { _ = rt.Close() }()

	readRes := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 16)); readRes <- err }()

	// Wait until the pong is on the wire (the ping was dispatched and
	// answered), then replay the SAME bytes at position 1.
	waitPong := time.After(3 * time.Second)
	for len(rt.written()) == 0 {
		select {
		case rerr := <-readRes:
			t.Fatalf("first read returned %v (session must stay alive across one legitimate ping)", rerr)
		case <-waitPong:
			t.Fatal("legitimate ping was never answered (cannot validate the replay)")
		case <-time.After(50 * time.Millisecond):
		}
	}
	rt.inject(genuinePing)
	select {
	case rerr := <-readRes:
		if rerr == nil {
			t.Fatal("replayed ping opened cleanly")
		}
		if !errors.Is(rerr, ErrAuthFailed) {
			t.Fatalf("replayed ping err = %v, want ErrAuthFailed", rerr)
		}
		if c.fatal() == nil {
			t.Fatal("replay left the session alive")
		}
		if len(rt.written()) == 0 {
			t.Fatal("legitimate ping was never answered (cannot validate replay was not answered)")
		}
		return
	case <-time.After(4 * time.Second):
		t.Fatal("replayed ping was not rejected in time")
	}
}

// --- attacker swaps two data frames ---

// TestSwappedDataFramesKill
// Mutation demonstrated red: removing the seq binding (reverting openSeq to
// raw Decrypt) lets swapped-order frames open under the wrong positions and
// the session keeps flowing, delivering the attacker's reordering as
// authenticated data.
func TestSwappedDataFramesKill(t *testing.T) {
	seed := []byte("swap-seed-value")
	frame1 := seqSealedFrame(t, seed, opData, []byte("second"), 1)
	rt := &injectedFrameTransport{}
	rt.inject(frame1) // delivered at position 0, sealed at position 1
	c, err := NewConn(rt, mustServerRoleCipher(t, seed), true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	defer func() { _ = rt.Close() }()
	buf := make([]byte, 16)
	_, rerr := c.Read(buf)
	if rerr == nil {
		t.Fatal("swapped frame opened cleanly at the wrong position")
	}
	if !errors.Is(rerr, ErrAuthFailed) {
		t.Fatalf("swapped frame err = %v, want ErrAuthFailed", rerr)
	}
	if c.fatal() == nil {
		t.Fatal("swapped frame did not kill the session")
	}
}

// --- hard per-key seal cap fails closed ---

// TestSealCapKillsSession
// Mutation demonstrated red: deleting the chargeSeal call in Write (and
// in writeControl/EOF) lets frames keep sealing past the cap with no kill.
func TestSealCapKillsSession(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	c1.sealCap = 2
	if _, err := c1.Write([]byte("one")); err != nil {
		t.Fatalf("Write 1: %v", err)
	}
	if _, err := c1.Write([]byte("two")); err != nil {
		t.Fatalf("Write 2: %v", err)
	}
	if _, err := c1.Write([]byte("three")); err == nil {
		t.Fatal("third Write succeeded past the injected sealCap")
	} else if !errors.Is(err, ErrKeyExhausted) {
		t.Fatalf("Write past cap err = %v, want ErrKeyExhausted", err)
	}
	if ferr := c1.fatal(); ferr == nil {
		t.Fatal("seal cap did not kill the session")
	} else if !errors.Is(ferr, ErrKeyExhausted) {
		t.Fatalf("fatal = %v, want ErrKeyExhausted", ferr)
	}
}

// --- a failed write burns no sequence number ---

// TestFailedWriteBurnsNoSeq
// Mutation demonstrated red: committing the sequence before the full-write
// check in writeRawFrame (or ignoring the partial-write/n==0 rules) lets a
// failed write burn a position, so the retry seals at the wrong position and
// the peer rejects it.
func TestFailedWriteBurnsNoSeq(t *testing.T) {
	c1, _ := newPair(t, "aesgcm")
	fail := &failOnceTransport{fail: true, err: io.ErrClosedPipe}
	c1.raw = fail

	// A transport-terminal 0-byte death classifies fail-closed: the session
	// dies with Join(ErrTruncated, cause, "died on write") instead of
	// returning the raw socket error. The failure never commits, so the
	// send position stays 0 and no retry frame is ever sealed.
	if _, err := c1.Write([]byte("hello")); !errors.Is(err, ErrTruncated) {
		t.Fatalf("first Write = %v, want ErrTruncated (a terminal write death)", err)
	}
	if c1.sendSeq != 0 {
		t.Fatalf("sendSeq = %d after a failed write (must stay 0)", c1.sendSeq)
	}
	if _, err := c1.Write([]byte("hello")); !errors.Is(err, ErrTruncated) {
		t.Fatalf("retry Write = %v, want ErrTruncated (the session died on the first write)", err)
	}
	if c1.sendSeq != 0 {
		t.Fatalf("sendSeq = %d, want 0 (nothing committed, no retry)", c1.sendSeq)
	}
	if got := fail.buf.Len(); got != 0 {
		t.Fatalf("captured frame = %d bytes, want 0 (nothing committed)", got)
	}
}

// TestPostEOFSendDoesNotTruncateCleanSession pins the `!c.eofSeen.Load()`
// conjunct of the write-side terminal-death guards (conn.go:1365, 1371, 1491,
// 1508). Once the peer has sent an authenticated EOF frame, the session has
// ended CLEANLY: the read side already returned io.EOF with no ErrTruncated, and
// eofSeen is set. A later local send that then trips a transport death (here a
// 0-byte write to the peer's closed transport, io.ErrClosedPipe) must NOT be
// reclassified as a send-side death — killTerminalWrite records
// Join(ErrTruncated, cause, "died on write") — because that would retroactively
// turn a clean end into truncation. The eofSeen conjunct routes such a write to
// transportState instead, leaving fatal and streamEnd at the clean verdict.
//
// The witness is deterministic: only the peer closed the transport, so
// c.isClosed() is false, making the eofSeen conjunct (not the closed check) the
// sole guard against killTerminalWrite on this path; and the net.Pipe close
// forces the 0-byte branch (conn.go:1371).
//
// Mutation: deleting `&& !c.eofSeen.Load()` from the n==0 data-write guard
// (conn.go:1371) sends a post-EOF send failure through killTerminalWrite ->
// Write returns ErrTruncated and the clean session's fatal/streamEnd are stamped
// "died on write" -> TestPostEOFSendDoesNotTruncateCleanSession red. (The sibling
// conjuncts at 1365/1491/1508 guard the other post-EOF send shapes with the same
// clause.)
func TestPostEOFSendDoesNotTruncateCleanSession(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)

	// Peer signals a clean tunnel-layer EOF. net.Pipe is synchronous, so the
	// EOF-frame write blocks until c1 reads it: drive the read concurrently.
	readErr := make(chan error, 1)
	go func() {
		_, err := c1.Read(make([]byte, 16))
		readErr <- err
	}()
	if err := c2.CloseWrite(); err != nil {
		t.Fatalf("peer CloseWrite: %v", err)
	}
	err := <-readErr
	// A clean EOF is io.EOF, never ErrTruncated.
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Read after clean peer EOF = %v, want io.EOF", err)
	}
	if errors.Is(err, ErrTruncated) {
		t.Fatalf("clean EOF classified as ErrTruncated: %v", err)
	}
	if !c1.eofSeen.Load() {
		t.Fatal("eofSeen not set after the authenticated EOF frame")
	}

	// Now the peer drops the transport. c1 is NOT locally closed, so a send
	// failure from here trips the write-side terminal-death guard with eofSeen
	// already true.
	_ = c2.CloseTransport()

	if _, err := c1.Write([]byte("post-eof")); err != nil {
		if errors.Is(err, ErrTruncated) {
			t.Fatalf("post-EOF Write = %v, want the raw transport cause and NOT ErrTruncated "+
				"(a clean EOF-ended session must not be reclassified as a send-side death)", err)
		}
	}
	// The failed send must not have killed the session or stamped a truncation.
	if f := c1.fatal(); f != nil {
		t.Fatalf("post-EOF Write killed the clean session: fatal = %v", f)
	}
	if se := c1.streamEnd.Load(); se != nil && errors.Is(*se, ErrTruncated) {
		t.Fatalf("post-EOF Write recorded a truncation on a clean session: streamEnd = %v", *se)
	}
	// A later read still reports the clean end, not the write-side death.
	if _, err := c1.Read(make([]byte, 16)); errors.Is(err, ErrTruncated) {
		t.Fatalf("Read after a post-EOF send failure = %v, must stay the clean EOF verdict (no ErrTruncated)", err)
	}
}

// --- keepalive-0 client rekeys on volume ---

// TestKeepaliveZeroClientRekeysOnVolume
// Mutation demonstrated red: removing the SetVolumeRekeyLimit call from
// startClientLifecycle or the SetVolumeRekeyLimit hook in
// the production Conn makes the ask never fire with keepalive off.
func TestKeepaliveZeroClientRekeysOnVolume(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	c1.SetVolumeRekeyLimit(2) // ask fires when the window crosses the limit
	asked := make(chan struct{}, 2)
	c1.SetOnRekeyAsk(func() {
		select {
		case asked <- struct{}{}:
		default:
		}
	})
	for i := 0; i < 3; i++ {
		if _, err := c1.Write([]byte("frame")); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	select {
	case <-asked:
	case <-time.After(rawPeerWait):
		t.Fatal("keepalive-0 client saw no volume ask at the injected limit")
	}
	// The ask fires on volume alone — no keepalive tick is involved. The
	// CLI turns it into a rekey; the same exchange runs here over the same
	// pumped session. Poll for the epoch rather than wait on a completion
	// channel, so the call — like the CLI loop — never blocks on the reader.
	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	deadline := time.Now().Add(rawPeerWait)
	for c1.KeyEpoch() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("volume-triggered rekey did not advance the epoch")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// errDeadlineTimeout is the timeout class a full-window socket write returns.
var errDeadlineTimeout = errors.New("tunnel: i/o timeout")

// failOnceTransport fails the first Write (0 bytes, error), then succeeds.
type failOnceTransport struct {
	mu   sync.Mutex
	fail bool
	buf  bytes.Buffer
	err  error
}

func (t *failOnceTransport) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.fail {
		return 0, t.err
	}
	t.buf.Write(p)
	return len(p), nil
}

func (t *failOnceTransport) Read(p []byte) (int, error) {
	for {
		time.Sleep(time.Millisecond)
	}
}

func (t *failOnceTransport) Close() error {
	return nil
}

// --- send path does not stay sticky half-dead after a control
// write timeout (n==0 -> error, session intact) ---

// TestControlWriteTimeoutThenWindowReopens
// Mutation demonstrated red: keeping the write on the shared bufio.Writer
// (whose error is sticky), or killing the session on the n==0 timeout, makes
// the Ping after the window reopens report the stale error (or kill the
// session) instead of succeeding.
func TestControlWriteTimeoutThenWindowReopens(t *testing.T) {
	fake := &flakyControlTransport{remaining: 3}
	plain, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make plain: %v", err)
	}
	c, err := NewConn(fake, plain, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetWriteTimeout(50 * time.Millisecond)

	// The transport refuses its first three control writes with 0 bytes and
	// an i/o timeout — the same signature a full-window socket write reports.
	for i := 0; i < 3; i++ {
		if err := c.Ping(context.Background()); err == nil {
			t.Fatalf("Ping %d succeeded against the saturated transport", i)
		}
	}
	if c.fatal() != nil {
		t.Fatalf("control-write timeout killed the session (%v); the session must stay alive on a timed-out write (n==0 -> error, session intact)", c.fatal())
	}
	if c.isClosed() {
		t.Fatal("session closed on a control-write timeout")
	}

	// Window reopens: the transport accepts writes again. The next control
	// op must succeed or be a classified error — never a stale sticky state.
	fake.remaining = 0
	if err := c.Ping(context.Background()); err != nil {
		t.Fatalf("Ping after the window reopened returned %v (want success — never sticky half-death)", err)
	}
	// Writes after the window reopens must also work.
	if _, err := c.Write([]byte("alive")); err != nil {
		t.Fatalf("Write after the window reopened: %v", err)
	}
	if c.fatal() != nil {
		t.Fatalf("session died after the window reopened (%v)", c.fatal())
	}
}

// flakyControlTransport refuses the first remaining writes with 0 bytes and a
// timeout error (the signature a full-window socket write reports), then
// succeeds.
type flakyControlTransport struct {
	mu        sync.Mutex
	remaining int
}

func (t *flakyControlTransport) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.remaining > 0 {
		t.remaining--
		return 0, errDeadlineTimeout
	}
	return len(p), nil
}

func (t *flakyControlTransport) Read(p []byte) (int, error) {
	for {
		time.Sleep(time.Millisecond)
	}
}

func (t *flakyControlTransport) Close() error {
	return nil
}
