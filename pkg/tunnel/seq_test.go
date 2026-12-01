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
	out bytes.Buffer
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
// server-role (s2c) cipher advanced to the target sequence position via its
// sendSeq counter. The seq lives only in the AAD — the wire bytes are
// header||ct with nothing else.
func seqSealedFrame(t *testing.T, seed []byte, op byte, pt []byte, seq uint64) []byte {
	t.Helper()
	sc, err := NewAESGCMWithRole(seed, false)
	if err != nil {
		t.Fatalf("NewAESGCMWithRole: %v", err)
	}
	sc.(*aesGCMCipher).sendSeq = seq
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(len(pt)+aeadOverhead))
	hdr[8] = op
	ct, gotSeq := sc.(seqBinder).sealSeq(pt, hdr[:])
	if gotSeq != seq {
		t.Fatalf("sealSeq returned seq %d, want %d", gotSeq, seq)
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

// --- AC-AA-D1: drop-tail attack: forwarded EOF becomes ErrTruncated ---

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

// --- AC-AA-D1: same-direction replayed frame kills the session ---

// TestSameDirectionPingReplayKills
// Mutation demonstrated red: removing the seq binding (openSeq using the
// raw Decrypt AAD) makes the replay open at position 1 and the session stay
// alive, answering with a pong and refreshing liveness.
func TestSameDirectionPingReplayKills(t *testing.T) {
	seed := []byte("replay-seed")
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
	for {
		if len(rt.written()) > 0 {
			break
		}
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

// --- AC-AA-D1: attacker swaps two data frames ---

// TestSwappedDataFramesKill
// Mutation demonstrated red: removing the seq binding (reverting openSeq to
// raw Decrypt) lets swapped-order frames open under the wrong positions and
// the session keeps flowing, delivering the attacker's reordering as
// authenticated data.
func TestSwappedDataFramesKill(t *testing.T) {
	seed := []byte("swap-seed")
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

// --- AC-AA-D2: hard per-key seal cap fails closed ---

// TestSealCapKillsSession
// Mutation demonstrated red: deleting the checkSealBudget call in Write (and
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

// --- AC-AA-D2: a failed write burns no sequence number ---

// TestFailedWriteBurnsNoSeq
// Mutation demonstrated red: committing the sequence before the full-write
// check in writeRawFrame (or ignoring the partial-write/n==0 rules) lets a
// failed write burn a position, so the retry seals at the wrong position and
// the peer rejects it.
func TestFailedWriteBurnsNoSeq(t *testing.T) {
	c1, _ := newPair(t, "aesgcm")
	fail := &failOnceTransport{fail: true, err: io.ErrClosedPipe}
	c1.raw = fail

	if _, err := c1.Write([]byte("hello")); err == nil {
		t.Fatal("first Write must fail against the failing transport")
	}
	sc := c1.sendCipher.(*aesGCMCipher)
	if sc.sendSeq != 0 {
		t.Fatalf("sendSeq = %d after a failed write (must stay 0)", sc.sendSeq)
	}
	fail.fail = false
	if _, err := c1.Write([]byte("hello")); err != nil {
		t.Fatalf("retry Write: %v", err)
	}
	if sc.sendSeq != 1 {
		t.Fatalf("sendSeq = %d, want 1 after a successful retry", sc.sendSeq)
	}
	// The retry frame is well-formed and sealed at position 0. Decrypt it
	// with a fresh server-role instance at the same key window.
	frame := fail.buf.Bytes()
	if len(frame) < 9 {
		t.Fatalf("captured frame too short: %d bytes", len(frame))
	}
	hdr := frame[:9]
	length := binary.BigEndian.Uint64(hdr[:8])
	if int64(len(frame)-9) != int64(length) {
		t.Fatalf("frame length = %d, header says %d", len(frame)-9, length)
	}
	if hdr[8] != opData {
		t.Fatalf("frame opcode = 0x%02x, want opData", hdr[8])
	}
	scRecv, err := NewAESGCMWithRole([]byte("tunnel-suite-seed"), false)
	if err != nil {
		t.Fatalf("receiver cipher: %v", err)
	}
	got, err := scRecv.(seqBinder).openSeq(frame[9:], hdr)
	if err != nil {
		t.Fatalf("openSeq(retry frame): %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("openSeq(retry frame) = %q, want %q", got, "hello")
	}
}

// --- AC-AA-D3: keepalive-0 client rekeys on volume ---

// TestKeepaliveZeroClientRekeysOnVolume
// Mutation demonstrated red: removing the SetVolumeRekeyLimit call from
// startClientLifecycle (the R2-9 wiring) or the SetVolumeRekeyLimit hook in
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

// --- AC-AA-D2: send path does not stay sticky half-dead after a control
// write timeout (R2-1 rules: n==0 -> error, session intact) ---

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
		t.Fatalf("control-write timeout killed the session (%v); the session must stay alive on a timed-out write (R2-1)", c.fatal())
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
