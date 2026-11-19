package tunnel

// In-session rekey and keepalive (Phase P). Four control opcodes ride the
// existing frame codec: 0x02 rekey (sealed payload with a subtype byte),
// 0x03 rekey-ask, 0x04 ping, 0x05 pong (the latter three seal an empty
// plaintext exactly like the EOF frame, so the authenticated header plus the
// current key makes them unforgeable and OTP-keystream-symmetric).
//
// The rekey exchange is a fresh ML-KEM-1024 round trip sealed under the keys
// in force before the rekey; possession of the NEW keys is proven inside the
// sealed payload (HMAC-SHA384 proofs), so a corrupted ciphertext or a
// derivation mismatch fails closed at a known point instead of silently
// desynchronizing the stream. The cipher state is split (sendCipher /
// recvCipher) and every switch happens at a frame boundary, performed by the
// goroutine that owns that direction: the initiator takes writeMu for the
// INIT write, releases it across the REPLY wait (the peer answers from its
// reader, whose REPLY write needs writeMu too — holding it through the wait
// deadlocks the exchange on a synchronous transport), and re-acquires it for
// CONFIRM, switching send after CONFIRM; the responder writes REPLY
// and switches send inside its reader goroutine under writeMu; each side
// switches recv in its reader when it dispatches the peer's switch frame
// (initiator: REPLY; responder: CONFIRM). Wire order per direction is
// therefore [old frames][rekey frames][new frames] with no interleaving.
//
// Lock model (Phase W4e/W4h). The package enforces ONE order for every
// acquirer — handshakeMu → readMu → writeMu — and Read/Write/CloseWrite do
// their brief handshakeMu admission handoff strictly before taking their
// direction lock, so no data operation ever holds a direction lock while
// waiting for handshakeMu. The handoff is the handshakeAdmit helper in
// conn.go: acquire and release handshakeMu with nothing between, waiting out
// any in-flight admission change. The rekey write sites run the same handoff
// inside writeMu (the INIT/CONFIRM writes must be frame-atomic); that is safe
// against the handshake's own order because Rekey refuses to start before the
// handshake completed, so the only handshakeMu holder never contends for
// writeMu against an exchange. Epoch publication
// and the per-direction key-window reset ride the SAME rekeyMu critical
// section, reset first (W4h): an observer that acquires rekeyMu and sees the
// new KeyEpoch necessarily sees the fresh counters too. statsMu is a leaf —
// nothing takes another lock under it — so nesting it under rekeyMu cannot
// invert any order.
//
// One exchange is in flight per Conn, reserved under rekeyMu BEFORE the slow
// ML-KEM key generation (W4b), and its staged secrets — including the derived
// proof key — have exactly one owner: whoever marks the exchange done under
// rekeyMu zeroizes them, every other path leaves them alone.
//
// Any rekey failure (proof mismatch, stale epoch, out-of-order message,
// timeout, transport death) terminates the session cleanly: the Conn records
// a sticky fatal error and closes the transport. There is no soft abort.

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/deagy/burrow"
)

const (
	kem1024KeySize        = 1568 // ML-KEM-1024 encapsulation key
	kem1024CiphertextSize = 1568 // ML-KEM-1024 encapsulated ciphertext
	rekeySeedSize         = 32   // HKDF-SHA384 output for the new session seed
	rekeyNonceSize        = 32
	rekeyProofSize        = 32
	rekeyProofKeySize     = 32
	rekeyBinderSize       = 32

	// Rekey message subtypes, first byte of the sealed 0x02 payload.
	rekeySubInit    byte = 0
	rekeySubReply   byte = 1
	rekeySubConfirm byte = 2

	// Sealed plaintext sizes, pinned by TestRekeyMessageSizes:
	// INIT    subtype | epoch uint32 | kemPub 1568 | nonceI 32
	// REPLY   subtype | epoch uint32 | kemCT 1568 | nonceR 32 | proofR 32
	// CONFIRM subtype | newEpoch uint32 | proofI 32
	rekeyMsgInitSize    = 1 + 4 + kem1024KeySize + rekeyNonceSize
	rekeyMsgReplySize   = 1 + 4 + kem1024CiphertextSize + rekeyNonceSize + rekeyProofSize
	rekeyMsgConfirmSize = 1 + 4 + rekeyProofSize

	// rekeyInfo domain-separates the new-seed HKDF; the proof messages use
	// rekeyProofInfo, and the proof key derives via expand under
	// rekeyProofSeedInfo. These match SPEC-P.md "Protocol amendments".
	rekeyInfo         = "burrow:rekey:v1"
	rekeyProofInfo    = "burrow:rekey:v1:proof"
	rekeyProofSeedKey = "tunnel:rekey:proof"

	// rekeyRoleInitiator / rekeyRoleResponder distinguish the two proofs over
	// the same handshake transcript: the initiator computes proofI, the
	// responder proofR.
	rekeyRoleInitiator byte = 0x00
	rekeyRoleResponder byte = 0x01
)

// Rekey state machine states. Only one exchange is in flight per Conn, and
// only the client (initiator) starts one; the server expresses need with a
// 0x03 ask and the CLI drives Rekey from a single serialized goroutine.
const (
	rekeyStateIdle = iota
	rekeyStateInitSent
	rekeyStateAwaitConfirm
)

// rekeySt carries one in-flight exchange. The goroutine that starts the
// exchange (initiator: Rekey; responder: its reader on INIT) creates it and
// publishes it under rekeyMu; the reader goroutine fills or consumes it
// during dispatch. After the reply channel fires, the field writes to st are
// ordered before the channel receive, so the Rekey goroutine may read them.
type rekeySt struct {
	epoch       uint32 // epoch in force when INIT was sent
	isInitiator bool
	replied     bool // initiator: a REPLY was already dispatched

	// ready says the initiator's INIT material (dk, kemPub, nonceI) is
	// filled and safe for the reader to open a REPLY against. The state is
	// reserved before the (slow) key generation, so a peer that replies
	// early must not read the zero values.
	ready bool

	// done claims the staged secrets. Whoever sets it under rekeyMu owns
	// zeroizeRekeySt for this exchange; every other path leaves them alone.
	// The REPLY writer goroutine and the reader's CONFIRM dispatch are the
	// two claimants on the responder side (W4b/H12).
	done bool

	dk     *mlkem.DecapsulationKey1024 // initiator only
	kemPub []byte                      // initiator: own EK; responder: peer's
	nonceI []byte

	// Filled during dispatch: initiator at REPLY, responder at INIT.
	nonceR    []byte
	kemCT     []byte
	newSeed   []byte // initiator only: handed to the Rekey goroutine
	proofKey  []byte // responder only: kept for CONFIRM verification
	newCipher Cipher // responder only: adopted at CONFIRM dispatch

	reply chan error // initiator only, buffered size 1
}

// --- fatal / lifecycle plumbing shared with conn.go ---

// fatal returns the sticky session-death error, if any.
func (c *Conn) fatal() error {
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	return c.rekeyErr
}

// kill records a fail-closed session death (first error wins), resets the
// in-flight rekey state, and closes the transport so blocked readers and
// writers wake up. It returns err so dispatch sites can tail-return it.
func (c *Conn) kill(err error) error {
	c.rekeyMu.Lock()
	if c.rekeyErr == nil {
		c.rekeyErr = err
	}
	c.rekeyState = rekeyStateIdle
	c.rekeyCtx = nil
	c.rekeyMu.Unlock()
	_ = c.CloseTransport()
	return err
}

func (c *Conn) markUserTraffic() {
	c.rekeyMu.Lock()
	c.userTraffic = true
	c.rekeyMu.Unlock()
}

func (c *Conn) markHandshakeDone() {
	c.rekeyMu.Lock()
	c.handshakeDone = true
	c.rekeyMu.Unlock()
}

// markRecv records receipt of a frame of any opcode (liveness input for the
// CLI dead-tunnel/idle-timeout clocks). It is called before decryption so a
// frame that fails authentication still proves the peer was reachable.
func (c *Conn) markRecv() {
	c.statsMu.Lock()
	c.lastRecv = time.Now()
	c.statsMu.Unlock()
}

// countFrameSealed / countFrameOpened advance the per-key frame counter of the
// direction that touched the wire: seals count against the send window, opens
// against the receive window. Every frame counts, including control frames
// (conservative against the nonce birthday bound), and the nonce space is
// per-direction — each direction gets its own key on rekey — so a shared
// counter both over- and under-bills whichever direction it resets last (M6).
func (c *Conn) countFrameSealed() {
	c.statsMu.Lock()
	c.framesSealedSinceKey++
	c.statsMu.Unlock()
}

func (c *Conn) countFrameOpened() {
	c.statsMu.Lock()
	c.framesOpenedSinceKey++
	c.statsMu.Unlock()
}

// resetSendKeyStats / resetRecvKeyStats start a fresh key window for ONE
// direction, at that direction's own cipher switch point. The two directions
// switch at different instants during one exchange (and the two peers switch
// at different instants too), so a single reset at the end of the exchange
// wiped the counts of frames already sealed or opened under the new key (M6).
// lastKeyChange tracks the most recent switch of either direction.
func (c *Conn) resetSendKeyStats() {
	c.statsMu.Lock()
	c.framesSealedSinceKey = 0
	c.lastKeyChange = time.Now()
	c.statsMu.Unlock()
}

func (c *Conn) resetRecvKeyStats() {
	c.statsMu.Lock()
	c.framesOpenedSinceKey = 0
	c.lastKeyChange = time.Now()
	c.statsMu.Unlock()
}

// --- control frame writer (caller must hold writeMu) ---

// writeControl seals payload (nil for the empty-payload controls) with the
// current sendCipher and writes one frame. It must be called with writeMu
// held so control frames interleave with data frames only at frame
// boundaries, in the order their writers hold the lock.
func (c *Conn) writeControl(op byte, payload []byte) error {
	length := len(payload) + c.frameOverhead
	if length > c.maxFrame {
		return ErrFrameTooLarge
	}
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(length))
	hdr[8] = op
	ct, err := c.sendCipher.Encrypt(payload, hdr[:])
	if err != nil {
		return err
	}
	if len(ct) != length {
		return fmt.Errorf("%w: control frame ciphertext %d bytes, want %d", ErrCipherFraming, len(ct), length)
	}
	if _, err := c.rw.Write(hdr[:]); err != nil {
		return c.transportState(err)
	}
	if _, err := c.rw.Write(ct); err != nil {
		return c.transportState(err)
	}
	if err := c.rw.Flush(); err != nil {
		return c.transportState(err)
	}
	c.countFrameSealed()
	return nil
}

// writeControlAt writes one control frame (the caller holds writeMu), arming
// deadline on the transport when it is a net.Conn and deadline is non-zero,
// and always clearing it before returning. Callers whose context can cancel
// must bound the transport write too: a blocked Write cannot be interrupted
// by ctx alone, and an unbounded control write can park its goroutine past
// the whole exchange window on a stalled peer.
func (c *Conn) writeControlAt(deadline time.Time, op byte, payload []byte) error {
	if c.nc != nil && !deadline.IsZero() {
		_ = c.nc.SetWriteDeadline(deadline)
		err := c.writeControl(op, payload)
		_ = c.nc.SetWriteDeadline(time.Time{})
		return err
	}
	return c.writeControl(op, payload)
}

// ctxDeadline returns ctx's deadline, or the zero time when ctx has none.
func ctxDeadline(ctx context.Context) time.Time {
	d, _ := ctx.Deadline()
	return d
}

// makeSessionCipher rebuilds a session cipher for a new seed under the
// session's policy name and role. A Conn built by NewConnWithPolicy keeps its
// *Policy; the low-level NewConn falls back to the built-in policy registry
// (custom ciphers registered on a private Policy are then not re-derivable).
func (c *Conn) makeSessionCipher(seed []byte) (Cipher, error) {
	p := c.policy
	if p == nil {
		p = NewPolicy()
	}
	return p.MakeFor(c.policyName, seed, c.isClient)
}

// --- exported lifecycle surface (policy-free; the CLI owns all clocks) ---

// SetRekeyBinder sets the 32-byte rekey binder that pins rekey derivation to
// the session identity. It is valid once, before user traffic starts (see
// SPEC-P.md "Library API"): the daemon calls it right after the tunnel
// handshake with SHA-384("burrow:rekey:v1:binder" || ServerKeyFingerprint ||
// ClientID || Mode). An unset binder defaults to 32 zero bytes: both ends
// must agree, so the default is only safe when neither side sets one.
func (c *Conn) SetRekeyBinder(b []byte) error {
	if len(b) != rekeyBinderSize {
		return fmt.Errorf("tunnel: rekey binder must be %d bytes, got %d", rekeyBinderSize, len(b))
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	if c.rekeyBinderSet {
		return errors.New("tunnel: rekey binder already set")
	}
	if c.userTraffic {
		return errors.New("tunnel: rekey binder must be set before user traffic starts")
	}
	copy(c.rekeyBinder[:], b)
	c.rekeyBinderSet = true
	return nil
}

// SetOnRekeyAsk registers fn, invoked on the reader goroutine when a 0x03
// rekey-ask arrives. fn must not block: the CLI turns it into a non-blocking
// "rekey now" signal. Passing nil clears it.
func (c *Conn) SetOnRekeyAsk(fn func()) {
	c.rekeyMu.Lock()
	c.onRekeyAsk = fn
	c.rekeyMu.Unlock()
}

// RekeyAsk sends a 0x03 rekey-ask control frame (the server's way of
// expressing "rotate now"; the client remains the only initiator).
func (c *Conn) RekeyAsk() error {
	return c.sendEmptyControl(context.Background(), opRekeyAsk)
}

// Ping sends a 0x04 keepalive probe; the peer's reader answers pong inline.
// ctx bounds the write on a net.Conn via its deadline and is checked before
// sending; it cannot interrupt a blocking write on a plain io.ReadWriter.
func (c *Conn) Ping(ctx context.Context) error {
	return c.sendEmptyControl(ctx, opPing)
}

func (c *Conn) sendEmptyControl(ctx context.Context, op byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.fatal(); err != nil {
		return err
	}
	c.writeMu.Lock()
	c.handshakeAdmit()
	defer c.writeMu.Unlock()
	if err := c.fatal(); err != nil {
		return err
	}
	if c.isClosed() {
		return ErrTransportClosed
	}
	if d, ok := ctx.Deadline(); ok && c.nc != nil {
		_ = c.nc.SetWriteDeadline(d)
		defer func() { _ = c.nc.SetWriteDeadline(time.Time{}) }()
	}
	return c.writeControl(op, nil)
}

// KeyEpoch reports the current rekey epoch: 0 until the first completed
// rekey, incremented once per rekey.
func (c *Conn) KeyEpoch() uint32 {
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	return c.rekeyEpoch
}

// LastKeyChange reports when the session keys last rotated (zero time before
// the first completed rekey).
func (c *Conn) LastKeyChange() time.Time {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.lastKeyChange
}

// FramesSinceKey counts frames sealed AND opened under the current keys — the
// conservative view the CLI's volume policy rides: it forces a rekey past
// 1<<28 (against the ~2^32 random-96-bit nonce birthday bound of aesgcm), and
// a sum can only pass that limit after every single direction has, so the
// policy fires no later than the busiest direction requires. The per-direction
// windows are exposed separately below, because the nonce space itself is
// per-direction and only those counters attribute usage to the right key.
func (c *Conn) FramesSinceKey() uint64 {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.framesSealedSinceKey + c.framesOpenedSinceKey
}

// FramesSealedSinceKey counts frames this side sealed (encrypted and sent)
// under the key its send path currently uses; the window restarts the moment
// the send cipher switches, which during a rekey is before the exchange
// finishes.
func (c *Conn) FramesSealedSinceKey() uint64 {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.framesSealedSinceKey
}

// FramesOpenedSinceKey counts frames this side opened (received and decrypted)
// under the key its receive path currently uses; the window restarts when the
// receive cipher adopts the new key.
func (c *Conn) FramesOpenedSinceKey() uint64 {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.framesOpenedSinceKey
}

// LastActivity reports the last time any frame of any opcode was RECEIVED,
// the liveness input for the CLI's dead-tunnel and idle-timeout clocks.
func (c *Conn) LastActivity() time.Time {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.lastRecv
}

// --- initiator ---

// Rekey runs the full INIT -> REPLY -> CONFIRM exchange and rotates the
// session keys without reconnecting. It seals INIT under writeMu, releases
// the send path while waiting for REPLY (the peer's reader must stay free
// to write), then reacquires writeMu for CONFIRM, adopts the send switch,
// and returns once CONFIRM is written and both ciphers are staged; the
// receive switch already happened in the reader when it dispatched REPLY.
// Any failure is fatal to the session (fail closed), per SPEC-P.md. Only
// the CLI's serialized rekey goroutine calls this.
func (c *Conn) Rekey(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.fatal(); err != nil {
		return err
	}
	if c.isClosed() {
		return ErrTransportClosed
	}
	c.rekeyMu.Lock()
	if !c.handshakeDone {
		c.rekeyMu.Unlock()
		return errors.New("tunnel: rekey requires a completed handshake")
	}
	if c.rekeyState != rekeyStateIdle {
		c.rekeyMu.Unlock()
		return errors.New("tunnel: rekey already in progress")
	}
	// Reserve the exchange and its epoch in ONE critical section, before any
	// key generation (W4b/M7). Reading c.rekeyEpoch and reserving the state
	// were separate steps, so a concurrently completing exchange could
	// publish its new epoch in between and this call would still send INIT at
	// the stale one — which the peer answers with a protocol kill, turning a
	// benign local race into a dead session. The epoch this exchange adopts
	// on success is the epoch reserved here.
	epoch := c.rekeyEpoch
	st := &rekeySt{
		epoch:       epoch,
		isInitiator: true,
		reply:       make(chan error, 1),
	}
	c.rekeyState = rekeyStateInitSent
	c.rekeyCtx = st
	c.rekeyMu.Unlock()
	newEpoch := epoch + 1

	// abandon releases a reservation that failed locally — before a byte of
	// the exchange reached the wire — leaving the session alive and idle.
	abandon := func(err error) error {
		c.rekeyMu.Lock()
		if c.rekeyCtx == st && !st.done {
			st.done = true
			c.rekeyState = rekeyStateIdle
			c.rekeyCtx = nil
		}
		c.rekeyMu.Unlock()
		return err
	}

	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return abandon(fmt.Errorf("tunnel: rekey keygen: %w", err))
	}
	kemPub := dk.EncapsulationKey().Bytes()
	if len(kemPub) != kem1024KeySize {
		return abandon(fmt.Errorf("tunnel: rekey keygen produced %d-byte key, want %d", len(kemPub), kem1024KeySize))
	}
	nonceI := make([]byte, rekeyNonceSize)
	if _, err := rand.Read(nonceI); err != nil {
		return abandon(fmt.Errorf("tunnel: rekey nonce: %w", err))
	}
	// Publish the INIT material before the frame goes out. The reservation
	// above made the exchange visible to the reader before key generation
	// finished, so handleRekeyReply refuses to open a REPLY until ready says
	// these fields are real.
	c.rekeyMu.Lock()
	st.dk = dk
	st.kemPub = kemPub
	st.nonceI = nonceI
	st.ready = true
	c.rekeyMu.Unlock()

	c.writeMu.Lock()
	c.handshakeAdmit()

	initMsg := make([]byte, 0, rekeyMsgInitSize)
	initMsg = append(initMsg, rekeySubInit)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], epoch)
	initMsg = append(initMsg, eb[:]...)
	initMsg = append(initMsg, kemPub...)
	initMsg = append(initMsg, nonceI...)
	if err := c.writeControlAt(ctxDeadline(ctx), opRekey, initMsg); err != nil {
		c.writeMu.Unlock()
		return c.kill(fmt.Errorf("tunnel: rekey INIT write: %w", err))
	}
	c.writeMu.Unlock()

	// The reader goroutine opens, verifies, and dispatches REPLY: it derives
	// the new seed, builds and installs the new recvCipher, and hands the
	// derivation result back through st before signaling here. writeMu is
	// NOT held across this wait: the peer answers our INIT from its reader
	// goroutine, which hands its REPLY write to a one-shot writer that must
	// be able to take its own writeMu while ours waits — and on a
	// synchronous transport (or in a single-reader CLI process) a reader
	// that cannot write because a data writer holds the send path would
	// deadlock the exchange outright. Frames from other writers may
	// interleave between INIT and CONFIRM; both sides' cipher switches
	// happen under writeMu strictly at frame boundaries, and INIT and
	// REPLY/CONFIRM bridge the change (REPLY seals under the peer's old
	// key, CONFIRM is the initiator's last old-key frame), so interleaved
	// data always opens under the key the receiver still holds.
	select {
	case err := <-st.reply:
		if err != nil {
			return c.kill(err)
		}
	case <-ctx.Done():
		return c.kill(fmt.Errorf("tunnel: rekey timed out waiting for REPLY: %w", ctx.Err()))
	case <-c.transportDone:
		if ferr := c.fatal(); ferr != nil {
			return ferr
		}
		return c.kill(fmt.Errorf("tunnel: rekey: transport closed mid-exchange: %w", ErrTransportClosed))
	}

	// Reacquire the send path for CONFIRM and the send switch. If the
	// session died while we waited, report the sticky fatal error.
	c.writeMu.Lock()
	c.handshakeAdmit()
	defer c.writeMu.Unlock()
	if err := c.fatal(); err != nil {
		return err
	}
	if c.isClosed() {
		return ErrTransportClosed
	}

	proofKey, err := rekeyProofKey(st.newSeed)
	if err != nil {
		return c.kill(fmt.Errorf("tunnel: rekey proof key: %w", err))
	}
	proofI := rekeyProof(proofKey, rekeyRoleInitiator, newEpoch, st.nonceI, st.nonceR, st.kemPub, st.kemCT)
	sendNew, err := c.makeSessionCipher(st.newSeed)
	if err != nil {
		zeroize(proofKey)
		return c.kill(fmt.Errorf("tunnel: rekey cipher derivation: %w", err))
	}
	if sendNew.Overhead() != c.frameOverhead {
		zeroize(proofKey)
		return c.kill(fmt.Errorf("%w: rekey cipher overhead %d, want %d",
			ErrProtocol, sendNew.Overhead(), c.frameOverhead))
	}
	confirmMsg := make([]byte, 0, rekeyMsgConfirmSize)
	confirmMsg = append(confirmMsg, rekeySubConfirm)
	var neb [4]byte
	binary.BigEndian.PutUint32(neb[:], newEpoch)
	confirmMsg = append(confirmMsg, neb[:]...)
	confirmMsg = append(confirmMsg, proofI...)
	if err := c.writeControlAt(ctxDeadline(ctx), opRekey, confirmMsg); err != nil {
		zeroize(proofKey)
		return c.kill(fmt.Errorf("tunnel: rekey CONFIRM write: %w", err))
	}

	// Send switch point: CONFIRM was the last frame sealed under the old key;
	// everything from here on seals under the new one. The epoch publish is
	// guarded by the reservation still being ours: if the session was killed
	// while CONFIRM was in flight, the exchange is dead and nothing is
	// published on top of the kill.
	c.sendCipher = sendNew
	// The send window restarts with this switch, not at the end of the
	// exchange: frames sealed from here on are new-key frames and must be
	// billed to the new key (M6).
	c.resetSendKeyStats()
	c.rekeyMu.Lock()
	st.done = true
	if c.rekeyCtx == st {
		c.rekeyEpoch = newEpoch
		c.rekeyState = rekeyStateIdle
		c.rekeyCtx = nil
	}
	c.rekeyMu.Unlock()

	zeroize(st.newSeed, proofKey)
	st.newSeed = nil
	st.dk = nil
	return nil
}

// --- responder and initiator reader-side dispatch (conn.go's readFrame) ---

// handleRekeyPayload dispatches one opened 0x02 payload by subtype. It runs
// on the reader goroutine; nil means the frame was consumed (the reader
// should read the next frame), any error is a fail-closed session death.
func (c *Conn) handleRekeyPayload(pt []byte) error {
	if len(pt) == 0 {
		return c.kill(fmt.Errorf("%w: empty rekey payload", ErrProtocol))
	}
	switch pt[0] {
	case rekeySubInit:
		return c.handleRekeyInit(pt)
	case rekeySubReply:
		return c.handleRekeyReply(pt)
	case rekeySubConfirm:
		return c.handleRekeyConfirm(pt)
	default:
		return c.kill(fmt.Errorf("%w: unknown rekey subtype %d", ErrProtocol, pt[0]))
	}
}

// handleRekeyInit handles INIT on the responder: verify sequence and epoch,
// encapsulate to the initiator's fresh key, derive the new seed and cipher,
// then hand the REPLY write and sendCipher switch to a one-shot writer
// goroutine (the reader must never block on a transport write; see
// answerPing). The recv switch is deferred to CONFIRM dispatch.
func (c *Conn) handleRekeyInit(pt []byte) error {
	if len(pt) != rekeyMsgInitSize {
		return c.kill(fmt.Errorf("%w: rekey INIT payload %d bytes, want %d",
			ErrProtocol, len(pt), rekeyMsgInitSize))
	}
	epoch := binary.BigEndian.Uint32(pt[1:5])
	kemPub := pt[5 : 5+kem1024KeySize]
	nonceI := pt[5+kem1024KeySize : rekeyMsgInitSize]

	c.rekeyMu.Lock()
	state := c.rekeyState
	ctx := c.rekeyCtx
	binder := c.rekeyBinder
	epochWant := c.rekeyEpoch
	c.rekeyMu.Unlock()
	if state != rekeyStateIdle || ctx != nil {
		return c.kill(fmt.Errorf("%w: INIT with rekey state %d", ErrProtocol, state))
	}
	if epoch != epochWant {
		return c.kill(fmt.Errorf("%w: INIT epoch %d, want %d", ErrProtocol, epoch, epochWant))
	}

	ek, err := mlkem.NewEncapsulationKey1024(kemPub)
	if err != nil {
		return c.kill(fmt.Errorf("%w: rekey INIT kem key: %v", ErrProtocol, err))
	}
	sharedSecret, kemCT := ek.Encapsulate()
	if len(sharedSecret) != rekeySeedSize || len(kemCT) != kem1024CiphertextSize {
		return c.kill(fmt.Errorf("%w: rekey encapsulation sizes %d/%d",
			ErrProtocol, len(sharedSecret), len(kemCT)))
	}
	nonceR := make([]byte, rekeyNonceSize)
	if _, err := rand.Read(nonceR); err != nil {
		return c.kill(fmt.Errorf("tunnel: rekey nonce: %w", err))
	}
	newSeed, err := deriveRekeySeed(sharedSecret, nonceI, nonceR, epoch+1, binder)
	if err != nil {
		return c.kill(err)
	}
	// Build TWO fresh cipher objects from the same seed and role: one seals
	// REPLY (adopted as sendCipher now) and one will open CONFIRM and later
	// traffic (adopted as recvCipher at CONFIRM). The session's original
	// cipher object couples the OTP enc and dec streams in one instance, and
	// its dec position is already deep into the old keystream, so it cannot be
	// reused as the new recv cipher. With two fresh objects, each logical
	// direction's new keystream starts at position zero on both ends at the
	// same frame boundary: the pair's send-object enc and recv-object dec
	// positions advance in lockstep across the REPLY/CONFIRM control frames,
	// exactly mirroring how the single original object kept both ends aligned.
	sendNew, err := c.makeSessionCipher(newSeed)
	if err != nil {
		zeroize(sharedSecret, newSeed)
		return c.kill(fmt.Errorf("tunnel: rekey cipher derivation: %w", err))
	}
	recvNew, err := c.makeSessionCipher(newSeed)
	if err != nil {
		zeroize(sharedSecret, newSeed)
		return c.kill(fmt.Errorf("tunnel: rekey cipher derivation: %w", err))
	}
	if sendNew.Overhead() != c.frameOverhead || recvNew.Overhead() != c.frameOverhead {
		zeroize(sharedSecret, newSeed)
		return c.kill(fmt.Errorf("%w: rekey cipher overhead %d/%d, want %d",
			ErrProtocol, sendNew.Overhead(), recvNew.Overhead(), c.frameOverhead))
	}
	proofKey, err := rekeyProofKey(newSeed)
	if err != nil {
		zeroize(sharedSecret, newSeed)
		return c.kill(fmt.Errorf("tunnel: rekey proof key: %w", err))
	}
	proofR := rekeyProof(proofKey, rekeyRoleResponder, epoch+1, nonceI, nonceR, kemPub, kemCT)

	replyMsg := make([]byte, 0, rekeyMsgReplySize)
	replyMsg = append(replyMsg, rekeySubReply)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], epoch)
	replyMsg = append(replyMsg, eb[:]...)
	replyMsg = append(replyMsg, kemCT...)
	replyMsg = append(replyMsg, nonceR...)
	replyMsg = append(replyMsg, proofR...)

	st := &rekeySt{
		epoch:     epoch,
		kemPub:    append([]byte(nil), kemPub...),
		nonceI:    append([]byte(nil), nonceI...),
		nonceR:    nonceR,
		kemCT:     append([]byte(nil), kemCT...),
		proofKey:  proofKey,
		newCipher: recvNew,
	}

	// The REPLY write deliberately leaves the reader goroutine: a reader
	// that blocks on a transport write stops draining the peer, and the
	// peer's own inline control writes (a pong under a crossing ping, or its
	// REPLY under a simultaneous rekey) need this reader to keep flowing —
	// on a synchronous or buffer-full transport the two parked readers
	// deadlock the session outright. The one-shot writer below holds writeMu
	// across the frame write and the send switch, so every frame that wins
	// the send path before it seals under the old key and every frame after
	// it seals under the new one — exactly the bridge the synchronous write
	// guaranteed. Wire causality keeps the CONFIRM race out of the ordering:
	// the initiator cannot emit CONFIRM before this REPLY has fully arrived,
	// and CONFIRM is dispatched by this same reader goroutine, which reaches
	// the AwaitConfirm handoff below before it reads its next frame.
	// Publish the staged exchange BEFORE the REPLY writer is dispatched
	// (W4b/H12): the writer may put REPLY on the wire the instant it exists,
	// so the state machine must already own this exchange when the next
	// frame — including a speculative CONFIRM — is dispatched against it.
	// Publishing after the dispatch left a window where a live exchange was
	// invisible to CONFIRM, and the writer reached the staged proof key
	// before the reader had published it at all.
	c.rekeyMu.Lock()
	c.rekeyState = rekeyStateAwaitConfirm
	c.rekeyCtx = st
	c.rekeyMu.Unlock()

	// The REPLY write deliberately leaves the reader goroutine: a reader
	// that blocks on a transport write stops draining the peer, and the
	// peer's own inline control writes (a pong under a crossing ping, or its
	// REPLY under a simultaneous rekey) need this reader to keep flowing —
	// on a synchronous or buffer-full transport the two parked readers
	// deadlock the session outright. The one-shot writer below holds writeMu
	// across the frame write and the send switch, so every frame that wins
	// the send path before it seals under the old key and every frame after
	// it seals under the new one — exactly the bridge the synchronous write
	// guaranteed. Wire causality keeps the CONFIRM race out of the ordering:
	// the initiator cannot emit CONFIRM before this REPLY has fully arrived,
	// and CONFIRM is dispatched by this same reader goroutine, which reaches
	// the AwaitConfirm handoff above before it reads its next frame.
	go func() {
		c.writeMu.Lock()
		werr := c.writeControl(opRekey, replyMsg)
		if werr == nil {
			c.sendCipher = sendNew
			// The responder's send window starts at ITS switch, inside this
			// writeMu window, so every frame sealed after the REPLY is billed
			// to the new key while CONFIRM is still in flight (M6).
			c.resetSendKeyStats()
		}
		c.writeMu.Unlock()
		if werr == nil {
			return
		}
		// The REPLY never made it out. Claim the staged secrets the same way
		// the reader's CONFIRM dispatch does — under rekeyMu, once — and
		// then die. The writer never touches st.proofKey outside that
		// critical section, so the two owners of the exchange cannot race on
		// the proof key or zeroize it twice.
		c.rekeyMu.Lock()
		claim := c.rekeyCtx == st && !st.done
		if claim {
			st.done = true
			c.rekeyState = rekeyStateIdle
			c.rekeyCtx = nil
		}
		c.rekeyMu.Unlock()
		if claim {
			zeroizeRekeySt(st)
		}
		_ = c.kill(fmt.Errorf("tunnel: rekey REPLY write: %w", werr))
	}()

	// The seed's job is done once the cipher and proof key exist; keep the
	// proof key alive for CONFIRM and drop everything else now.
	zeroize(sharedSecret, newSeed)
	return nil
}

// handleRekeyReply handles REPLY on the initiator's reader: decapsulate with
// the ephemeral key held in the pending state, verify proofR under the NEW
// key, build and adopt the new recvCipher (this goroutine owns recvCipher),
// and hand the derivation material to the blocked Rekey call.
func (c *Conn) handleRekeyReply(pt []byte) error {
	if len(pt) != rekeyMsgReplySize {
		return c.kill(fmt.Errorf("%w: rekey REPLY payload %d bytes, want %d",
			ErrProtocol, len(pt), rekeyMsgReplySize))
	}
	c.rekeyMu.Lock()
	st := c.rekeyCtx
	state := c.rekeyState
	binder := c.rekeyBinder
	c.rekeyMu.Unlock()
	if state != rekeyStateInitSent || st == nil || !st.isInitiator {
		return c.kill(fmt.Errorf("%w: REPLY without a pending initiator", ErrProtocol))
	}
	if !st.ready {
		// The peer answered an INIT it cannot have received yet: the
		// initiator is still generating its ephemeral key, so the transcript
		// fields a REPLY is verified against do not exist.
		return c.kill(fmt.Errorf("%w: REPLY before INIT was sent", ErrProtocol))
	}
	if st.replied {
		return c.kill(fmt.Errorf("%w: duplicate REPLY for epoch %d", ErrProtocol, st.epoch))
	}
	st.replied = true
	epoch := binary.BigEndian.Uint32(pt[1:5])
	if epoch != st.epoch {
		return c.kill(fmt.Errorf("%w: REPLY epoch %d, want %d", ErrProtocol, epoch, st.epoch))
	}
	kemCT := pt[5 : 5+kem1024CiphertextSize]
	nonceR := pt[5+kem1024CiphertextSize : 5+kem1024CiphertextSize+rekeyNonceSize]
	proofR := pt[rekeyMsgReplySize-rekeyProofSize : rekeyMsgReplySize]

	sharedSecret, err := st.dk.Decapsulate(kemCT)
	if err != nil {
		return c.kill(fmt.Errorf("%w: rekey REPLY decapsulation: %v", ErrProtocol, err))
	}
	newSeed, err := deriveRekeySeed(sharedSecret, st.nonceI, nonceR, st.epoch+1, binder)
	if err != nil {
		zeroize(sharedSecret)
		return c.kill(err)
	}
	proofKey, err := rekeyProofKey(newSeed)
	if err != nil {
		zeroize(sharedSecret, newSeed)
		return c.kill(fmt.Errorf("tunnel: rekey proof key: %w", err))
	}
	want := rekeyProof(proofKey, rekeyRoleResponder, st.epoch+1, st.nonceI, nonceR, st.kemPub, kemCT)
	if !hmac.Equal(want, proofR) {
		zeroize(sharedSecret, newSeed, proofKey)
		return c.kill(fmt.Errorf("%w: rekey REPLY proof verification failed", ErrProtocol))
	}
	recvNew, err := c.makeSessionCipher(newSeed)
	if err != nil {
		zeroize(sharedSecret, newSeed, proofKey)
		return c.kill(fmt.Errorf("tunnel: rekey cipher derivation: %w", err))
	}
	if recvNew.Overhead() != c.frameOverhead {
		zeroize(sharedSecret, newSeed, proofKey)
		return c.kill(fmt.Errorf("%w: rekey cipher overhead %d, want %d",
			ErrProtocol, recvNew.Overhead(), c.frameOverhead))
	}
	// Recv switch point for the initiator: the peer switched send right
	// before its REPLY... after REPLY, frames arrive under the peer's new key.
	// The receive window restarts here so those frames are billed to the new
	// key even though the exchange is still finishing (M6).
	c.recvCipher = recvNew
	c.resetRecvKeyStats()
	zeroize(sharedSecret, proofKey)

	// Publish the material for the Rekey goroutine, then signal: the channel
	// send orders these writes before the receive.
	st.nonceR = append([]byte(nil), nonceR...)
	st.kemCT = append([]byte(nil), kemCT...)
	st.newSeed = newSeed
	select {
	case st.reply <- nil:
	default: // Rekey already gave up on ctx or transport death; session dies.
	}
	return nil
}

// handleRekeyConfirm handles CONFIRM on the responder's reader: verify
// proofI under the new key, adopt the staged cipher for receiving, and bump
// the epoch. This is the responder's final adopt point.
//
// The whole decision — claim, epoch check, proof verification, publish, and
// erase — runs inside one rekeyMu critical section (W4b/H12). The REPLY
// writer goroutine is the only other party that can reach the staged
// exchange, it claims through the same st.done flag, and neither path
// touches st.proofKey outside the lock, so the proof key is verified by
// exactly one owner and zeroized by that same owner exactly once.
func (c *Conn) handleRekeyConfirm(pt []byte) error {
	if len(pt) != rekeyMsgConfirmSize {
		return c.kill(fmt.Errorf("%w: rekey CONFIRM payload %d bytes, want %d",
			ErrProtocol, len(pt), rekeyMsgConfirmSize))
	}
	newEpoch := binary.BigEndian.Uint32(pt[1:5])
	proofI := pt[5:rekeyMsgConfirmSize]

	c.rekeyMu.Lock()
	st := c.rekeyCtx
	state := c.rekeyState
	if state != rekeyStateAwaitConfirm || st == nil || st.isInitiator || st.done {
		c.rekeyMu.Unlock()
		return c.kill(fmt.Errorf("%w: CONFIRM without a pending rekey", ErrProtocol))
	}
	// Claim the staged exchange before anything can race for it. Every
	// terminal path below erases what it owns.
	st.done = true
	c.rekeyState = rekeyStateIdle
	c.rekeyCtx = nil
	if newEpoch != st.epoch+1 {
		c.rekeyMu.Unlock()
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("%w: CONFIRM epoch %d, want %d", ErrProtocol, newEpoch, st.epoch+1))
	}
	want := rekeyProof(st.proofKey, rekeyRoleInitiator, newEpoch, st.nonceI, st.nonceR, st.kemPub, st.kemCT)
	if !hmac.Equal(want, proofI) {
		c.rekeyMu.Unlock()
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("%w: rekey CONFIRM proof verification failed", ErrProtocol))
	}
	// Recv switch point for the responder: every frame sent by the initiator
	// after its CONFIRM seals under the new key, and CONFIRM itself was the
	// initiator's last old-key frame, so adopting here is exact. The epoch
	// publish rides the same critical section as the claim, so a stale
	// exchange can never publish (W4b/M7). The receive window restarts with
	// this adoption: CONFIRM opened under the old key and is not billed to
	// the new one, while frames after it are (M6). The reset must precede
	// the publish INSIDE the rekeyMu section: an observer that acquires
	// rekeyMu and sees the new epoch (KeyEpoch, the CLI's rekey-urgency
	// polls, tests) then necessarily also sees the fresh window. Publishing
	// first and resetting after the unlock let exactly one frame window be
	// read while still billed to the old key (W4h: the gate caught the
	// CONFIRM-era old-key opens surviving the publish-vs-reset gap).
	// statsMu is a leaf — nothing takes rekeyMu under it — so nesting here
	// cannot invert any order.
	c.recvCipher = st.newCipher
	c.resetRecvKeyStats()
	c.rekeyEpoch = newEpoch
	c.rekeyMu.Unlock()
	zeroizeRekeySt(st)
	return nil
}

// --- derivation helpers ---

// deriveRekeySeed computes newSeed = HKDF-SHA384(ikm = kemSharedSecret,
// salt = nonceI||nonceR, info = "burrow:rekey:v1" || uint32BE(newEpoch) ||
// binder, 32) with the same stdlib crypto/hkdf construction auth.deriveSeed
// uses, under a distinct domain label.
func deriveRekeySeed(sharedSecret, nonceI, nonceR []byte, newEpoch uint32, binder [rekeyBinderSize]byte) ([]byte, error) {
	salt := make([]byte, 0, len(nonceI)+len(nonceR))
	salt = append(salt, nonceI...)
	salt = append(salt, nonceR...)
	info := make([]byte, 0, len(rekeyInfo)+4+rekeyBinderSize)
	info = append(info, rekeyInfo...)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], newEpoch)
	info = append(info, eb[:]...)
	info = append(info, binder[:]...)
	seed, err := hkdf.Key(sha512.New384, sharedSecret, salt, string(info), rekeySeedSize)
	if err != nil {
		return nil, fmt.Errorf("tunnel: rekey hkdf: %w", err)
	}
	if len(seed) != rekeySeedSize {
		return nil, fmt.Errorf("tunnel: rekey hkdf returned %d bytes, want %d", len(seed), rekeySeedSize)
	}
	return seed, nil
}

// rekeyProofKey derives the proof key from the new seed with the same
// HMAC-SHA256 expand construction as the tunnel handshake MAC key.
func rekeyProofKey(newSeed []byte) ([]byte, error) {
	key, err := expand.ExpandWithInfo(newSeed, []byte(rekeyProofSeedKey), rekeyProofKeySize)
	if err != nil {
		return nil, fmt.Errorf("tunnel: rekey proof key: %w", err)
	}
	return key, nil
}

// rekeyProof computes HMAC-SHA384(proofKey, "burrow:rekey:v1:proof" || role
// || newEpoch || nonceI || nonceR || kemPub || kemCT), truncated to 32 bytes.
// The role byte makes proofI and proofR distinct over the same transcript.
func rekeyProof(proofKey []byte, role byte, newEpoch uint32, nonceI, nonceR, kemPub, kemCT []byte) []byte {
	msg := make([]byte, 0, len(rekeyProofInfo)+1+4+2*rekeyNonceSize+2*kem1024KeySize)
	msg = append(msg, rekeyProofInfo...)
	msg = append(msg, role)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], newEpoch)
	msg = append(msg, eb[:]...)
	msg = append(msg, nonceI...)
	msg = append(msg, nonceR...)
	msg = append(msg, kemPub...)
	msg = append(msg, kemCT...)
	h := hmac.New(sha512.New384, proofKey)
	h.Write(msg)
	return h.Sum(nil)[:rekeyProofSize]
}

// zeroizeRekeySt clears the secret material an in-flight exchange holds.
func zeroizeRekeySt(st *rekeySt) {
	if st == nil {
		return
	}
	zeroize(st.proofKey, st.newSeed, st.nonceR, st.kemCT)
	st.proofKey, st.newSeed, st.nonceR, st.kemCT = nil, nil, nil, nil
	st.dk = nil
	st.newCipher = nil
}

// zeroize clears byte slices in place, mirroring auth.Zeroize discipline:
// the slices handed around the rekey exchange are ours to erase.
func zeroize(bufs ...[]byte) {
	for _, b := range bufs {
		for i := range b {
			b[i] = 0
		}
	}
}
