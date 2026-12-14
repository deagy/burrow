package tunnel

// In-session rekey and keepalive. Four control opcodes ride the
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
// goroutine that owns that direction: the initiator takes the send slot for
// the INIT write, releases it across the REPLY wait (the peer answers from
// its reader, whose REPLY write needs the send slot too — holding it through
// the wait deadlocks the exchange on a synchronous transport), and re-acquires
// it for CONFIRM, switching send after CONFIRM; the responder writes REPLY
// and switches send inside its reader goroutine under the send slot; each side
// switches recv in its reader when it dispatches the peer's switch frame
// (initiator: REPLY; responder: CONFIRM). Wire order per direction is
// therefore [old frames][rekey frames][new frames] with no interleaving.
//
// Lock model. The package enforces ONE order for every
// acquirer — handshakeMu → readMu → send slot — and Read/Write/CloseWrite do
// their brief handshakeMu admission handoff strictly before taking their
// direction lock, so no data operation ever holds a direction lock while
// waiting for handshakeMu. The handoff is the handshakeAdmit helper in
// conn.go: acquire and release handshakeMu with nothing between, waiting out
// any in-flight admission change. The rekey write sites run the same handoff
// strictly before taking the send slot (the INIT/CONFIRM writes must be
// frame-atomic); that is safe against the handshake's own order because Rekey
// refuses to start before the handshake completed, so the only handshakeMu
// holder never contends for the send slot against an exchange. Epoch publication
// and the per-direction key-window reset ride the SAME rekeyMu critical
// section, reset first: an observer that acquires rekeyMu and sees the
// new KeyEpoch necessarily sees the fresh counters too. statsMu is a leaf —
// nothing takes another lock under it — so nesting it under rekeyMu cannot
// invert any order.
//
// One exchange is in flight per Conn, reserved under rekeyMu BEFORE the slow
// ML-KEM key generation, and its staged secrets — including the derived
// proof key — have exactly one owner: whoever marks the exchange done under
// rekeyMu zeroizes them, every other path leaves them alone.
//
// Any rekey failure (proof mismatch, stale epoch, out-of-order message,
// timeout, transport death) terminates the session cleanly: the Conn records
// a sticky fatal error and closes the transport. There is no soft abort.

import (
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/deagy/burrow/internal/hybrid"
	"github.com/deagy/burrow/pkg/expand"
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

	// The key agreement registry (contract §1) as the data plane sees
	// it. The tunnel mirrors these identifiers the way it mirrors the
	// ML-KEM widths above: the suite byte belongs to the authentication
	// plane, the payload widths to the wire.
	rekeySuiteIDMask   byte = 0x0F
	rekeySuiteIDMLKEM  byte = 0x01
	rekeySuiteIDHybrid byte = 0x02

	// x25519KeySize is the width of the X25519 contribution suite 0x02
	// adds to the rekey initiate and reply payloads (contract §2, §5).
	// Suite 0x01 carries none of it.
	x25519KeySize = 32

	// Sealed plaintext sizes, pinned by TestRekeyMessageSizes:
	// INIT    subtype | epoch uint32 | kemPub 1568 | nonceI 32
	// REPLY   subtype | epoch uint32 | kemCT 1568 | nonceR 32 | proofR 32
	// CONFIRM subtype | newEpoch uint32 | proofI 32
	// These are the suite 0x01 widths; suite 0x02 inserts one 32-byte
	// X25519 value into INIT and REPLY (contract §5). One build rekeys
	// sessions of both suites at once, so live code takes widths from
	// rekeyInitPayloadSize / rekeyReplyPayloadSize, never from these.
	rekeyMsgInitSize    = 1 + 4 + kem1024KeySize + rekeyNonceSize
	rekeyMsgReplySize   = 1 + 4 + kem1024CiphertextSize + rekeyNonceSize + rekeyProofSize
	rekeyMsgConfirmSize = 1 + 4 + rekeyProofSize

	// rekeyInfo domain-separates the new-seed HKDF; the proof messages use
	// rekeyProofInfo, and the proof key derives via expand under
	// rekeyProofSeedInfo.
	rekeyInfo         = "burrow:rekey:v1"
	rekeyProofInfo    = "burrow:rekey:v1:proof"
	rekeyProofSeedKey = "tunnel:rekey:proof"

	// rekeyRoleInitiator / rekeyRoleResponder distinguish the two proofs over
	// the same handshake transcript: the initiator computes proofI, the
	// responder proofR.
	rekeyRoleInitiator byte = 0x00
	rekeyRoleResponder byte = 0x01
)

// rekeySuiteXWidth returns the width of the X25519 field a suite's rekey
// initiate and reply payloads carry (contract §5): suite 0x02 carries one
// 32-byte value in each, suite 0x01 carries neither. An unrecognised suite
// carries nothing here because the authentication plane refuses it before a
// session — and so a rekey — can exist; that refusal is the check.
func rekeySuiteXWidth(suiteFlags byte) int {
	if suiteFlags&rekeySuiteIDMask == rekeySuiteIDHybrid {
		return x25519KeySize
	}
	return 0
}

// rekeyInitPayloadSize returns the width of the rekey initiate payload for a
// suite: subtype | epoch | kemPub [ | xPub_I ] | nonceI (contract §5). The
// suite 0x01 width is rekeyMsgInitSize exactly.
func rekeyInitPayloadSize(suiteFlags byte) int {
	return rekeyMsgInitSize + rekeySuiteXWidth(suiteFlags)
}

// rekeyReplyPayloadSize returns the width of the rekey reply payload for a
// suite: subtype | epoch | kemCT [ | xPub_R ] | nonceR | proofR (contract
// §5). The suite 0x01 width is rekeyMsgReplySize exactly.
func rekeyReplyPayloadSize(suiteFlags byte) int {
	return rekeyMsgReplySize + rekeySuiteXWidth(suiteFlags)
}

// Rekey state machine states. Only one exchange is in flight per Conn; either
// side may initiate (the responder expresses need with a 0x03 ask and the CLI
// drives Rekey from a single serialized goroutine), and simultaneous initiation
// by both sides terminates the session.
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
	// two claimants on the responder side.
	done bool

	dk     *mlkem.DecapsulationKey1024 // initiator only
	kemPub []byte                      // initiator: own EK; responder: peer's
	nonceI []byte

	// x25519 material for the hybrid suite, nil on a 0x01 exchange. xPriv
	// is the initiator's ephemeral, generated with the KEM key pair and
	// kept until the REPLY decapsulates — an opaque key object, so it is
	// dropped, not byte-erased, exactly like dk. xPub is this side's public
	// value (initiator: xPub_I as sent; responder: xPub_R as sent) and
	// xPeerPub the one received; both are covered by the proofs, so each
	// side keeps its copy until the last proof check completes.
	xPriv    *ecdh.PrivateKey
	xPub     []byte
	xPeerPub []byte

	// Filled during dispatch: initiator at REPLY, responder at INIT.
	nonceR    []byte
	kemCT     []byte
	newSeed   []byte // initiator: handed to the Rekey goroutine; responder: retained for the chained-epoch commit at CONFIRM
	proofKey  []byte // responder only: kept for CONFIRM verification
	newCipher Cipher // responder only: adopted at CONFIRM dispatch
	// handoff marks the initiator-side moment the REPLY worker published
	// the derivation result into st: from there the staged seed belongs to
	// the Rekey goroutine — or, if it already gave up, to Rekey's release
	// path. Either way the killer must not erase it out from under them.
	handoff bool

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
//
// A session death drops the staged exchange with it:
// whoever's turn it was to zeroize the staged seed,
// proof key, and nonces may never come back once the session is dead, so kill
// claims the buffers under the publication lock whenever no other owner has.
// st.done is that claim: the CONFIRM dispatch and the REPLY writer set it when
// they run, and whoever sets it first owns the single erase.
func (c *Conn) kill(err error) error {
	c.rekeyMu.Lock()
	if c.rekeyErr == nil {
		c.rekeyErr = err
	}
	c.rekeyState = rekeyStateIdle
	claimed := c.rekeyCtx
	if claimed != nil && !claimed.done {
		claimed.done = true
	} else {
		claimed = nil // an owner exists; that owner erases
	}
	c.rekeyCtx = nil
	c.rekeyMu.Unlock()
	if claimed != nil {
		zeroizeRekeySt(claimed)
	}
	_ = c.CloseTransport()
	return err
}

// clearStagedSecrets is CloseTransport's share of the same claim protocol kill
// uses: the physical close is the session's one teardown point every death
// path routes through, and a staged exchange that no owner claimed (peer sent
// REPLY, then the connection closed before CONFIRM ever arrived) would
// otherwise outlive the session with its derived seed and proof key in heap
// memory.
//
// The teardown sweep covers the Conn's OWNED session seed too: it is the root
// every handshake key and data key derives from, the Conn copied it in
// SetSeed and owns that copy's lifetime, and after transport death no
// derivation can run again (the exchange is over and rekey dies with the
// session), so the copy is erased in place rather than outliving the session
// in heap memory.
func (c *Conn) clearStagedSecrets() {
	c.rekeyMu.Lock()
	st := c.rekeyCtx
	if st != nil && !st.done {
		st.done = true
		c.rekeyCtx = nil
		c.rekeyState = rekeyStateIdle
	} else {
		st = nil
	}
	// The chained epoch's seed is owned exactly like the session seed it
	// replaced: no derivation can run after transport death, so it is
	// erased here too rather than outliving the session in heap memory.
	chainSeed := c.rekeyChainSeed
	c.rekeyChainSeed = nil
	c.rekeyMu.Unlock()
	if st != nil {
		zeroizeRekeySt(st)
	}
	c.configMu.Lock()
	ownedSeed := c.seed
	c.seed = nil
	c.configMu.Unlock()
	// Cleared outside the lock for SetSeed's reason: seedValue hands out a
	// copy, so no caller can hold a reference into this array while it is
	// erased. The chained seed is handed out the same way (fresh copies at
	// derivation), so the same argument covers it.
	zeroize(ownedSeed, chainSeed)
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

// handshakeComplete reports whether the handshake published success. It is
// the only definition of "handshake over" — a repeat Handshake checks it
// (handshake.go) and Rekey refuses to start without it.
func (c *Conn) handshakeComplete() bool {
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	return c.handshakeDone
}

// markRecv records receipt of a frame of any opcode (liveness input for the
// CLI dead-tunnel/idle-timeout clocks). It is called before decryption so a
// frame that fails authentication still proves the peer was reachable.
func (c *Conn) markRecv() {
	c.statsMu.Lock()
	c.lastRecv = time.Now()
	c.statsMu.Unlock()
}

// countFrameOpened advances the receive-window frame counter. The nonce
// space is per-direction — each direction gets its own key on rekey — so a
// shared counter both over- and under-bills whichever direction it resets
// last. The increment runs the Conn's own volume-rekey check: the schedule for
// "this key has carried enough frames" rides the frame counters themselves, so
// it stays live no matter what the caller's keepalive cadence does. (The seal
// side charges through chargeSeal, which performs the same check, so every
// direction still fires the ask.)
func (c *Conn) countFrameOpened() {
	c.statsMu.Lock()
	c.framesOpenedSinceKey++
	crossed := c.volumeCrossedLocked()
	c.statsMu.Unlock()
	if crossed {
		c.deliverVolumeRekeyAsk()
	}
}

// SetVolumeRekeyLimit arms the Conn-side volume check:
// once FramesSinceKey — the summed view across both
// directions — passes frames, the Conn delivers the registered rekey-ask
// callback exactly once per key window, from whichever goroutine crossed the
// line. Delivery never holds statsMu or rekeyMu, but it CAN run while the
// crossing goroutine still owns its direction path: inside Write that is the
// send slot, inside Read or the control pump that is readMu. The callback
// therefore must not block and must not call back into the Conn's I/O paths —
// the same contract the 0x03 ask has always carried. This is the same signal a
// peer's 0x03 ask delivers, so a CLI that only ever rotated on asks or on its
// keepalive tick now also rotates on volume with keepalive switched off
// entirely. Zero (the default) keeps the check caller-side, exactly like
// before: the stock daemon configures nothing and behaves unchanged.
func (c *Conn) SetVolumeRekeyLimit(frames uint64) {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	c.volumeRekeyLimit = frames
	c.volumeAskDelivered = false
}

// VolumeRekeyLimit reports the configured Conn-side volume limit (0 = the
// check is caller-side).
func (c *Conn) VolumeRekeyLimit() uint64 {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.volumeRekeyLimit
}

// volumeCrossedLocked reports the crossing EDGE of the volume limit under
// statsMu: exactly one increment observes it, and volumeAskDelivered keeps it
// to one delivery per key window — the window resets re-arm it (the reset
// itself is what tells the Conn the due rekey happened or another key is in
// force).
func (c *Conn) volumeCrossedLocked() bool {
	if c.volumeRekeyLimit == 0 || c.volumeAskDelivered {
		return false
	}
	if c.framesSealedSinceKey+c.framesOpenedSinceKey <= c.volumeRekeyLimit {
		return false
	}
	c.volumeAskDelivered = true
	return true
}

// deliverVolumeRekeyAsk hands the volume due to the rekey-ask callback. It
// runs on the crossing goroutine holding neither statsMu nor rekeyMu, though
// that goroutine may still own its direction path (send slot inside a seal,
// readMu inside an open) — the same contract the 0x03 dispatch documents for
// SetOnRekeyAsk (the CLI turns it into a
// non-blocking "rekey now" signal; it must not block).
func (c *Conn) deliverVolumeRekeyAsk() {
	c.rekeyMu.Lock()
	fn := c.onRekeyAsk
	c.rekeyMu.Unlock()
	if fn != nil {
		fn()
	}
}

// resetSendKeyStats / resetRecvKeyStats start a fresh key window for ONE
// direction, at that direction's own cipher switch point. The two directions
// switch at different instants during one exchange (and the two peers switch
// at different instants too), so a single reset at the end of the exchange
// wiped the counts of frames already sealed or opened under the new key.
// lastKeyChange tracks the most recent switch of either direction.
func (c *Conn) resetSendKeyStats() {
	c.statsMu.Lock()
	c.framesSealedSinceKey = 0
	// Re-arm the volume ask with the window. The two directions switch
	// at different instants, so the summed counter can still sit past the
	// limit between the send reset and the receive reset: at worst one extra
	// ask is delivered, and an ask is an idempotent "rekey now" signal, not a
	// state change.
	c.volumeAskDelivered = false
	c.lastKeyChange = time.Now()
	c.statsMu.Unlock()
	// The implicit sequence numbers restart with the key, not with the
	// commit counters: they are the AAD's second half and both ends of the
	// pair restart at zero at the same frame boundary.
	c.sendSeq = 0
}

func (c *Conn) resetRecvKeyStats() {
	c.statsMu.Lock()
	c.framesOpenedSinceKey = 0
	c.volumeAskDelivered = false
	c.lastKeyChange = time.Now()
	c.statsMu.Unlock()
	c.recvSeq = 0
}

// --- control frame writer (caller must hold the send slot) ---

// writeControl seals payload (nil for the empty-payload controls) with the
// current sendCipher and writes one frame. It must be called with the send
// slot held so control frames interleave with data frames only at frame
// boundaries, in the order their writers own the send path.
func (c *Conn) writeControl(op byte, payload []byte) error {
	length := len(payload) + c.frameOverhead
	if length > c.maxFrame {
		return ErrFrameTooLarge
	}
	if err := c.chargeSeal(); err != nil {
		return err
	}
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(length))
	hdr[8] = op
	ct, commit, err := sealFrame(c, c.sendCipher, payload, hdr[:])
	if err != nil {
		return err
	}
	if len(ct) != length {
		return fmt.Errorf("%w: control frame ciphertext %d bytes, want %d", ErrCipherFraming, len(ct), length)
	}
	// One buffer straight to raw: never the shared bufio.Writer, whose
	// sticky error would doom the session after a single timeout.
	frame := make([]byte, 0, len(hdr)+len(ct))
	frame = append(frame, hdr[:]...)
	frame = append(frame, ct...)
	_, err = c.writeRawFrame(frame, commit)
	return err
}

// writeControlAt writes one control frame (the caller holds the send slot), arming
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

// controlWriteDeadline returns the socket write deadline for a control write:
// the EARLIEST applicable absolute deadline. The ctx deadline when it exists,
// and now plus the effective write bound from controlSendBounds whenever that
// bound is tighter — a configured write timeout must bound the socket write
// even when the exchange ctx allows a longer wait, or a stalled peer parks the
// write for the whole ctx window instead of the configured bound. Zero when
// neither applies (a transport without deadlines, or an unbounded write), so
// the write stays as long as the caller's ctx allows.
func (c *Conn) controlWriteDeadline(ctx context.Context, writeBound time.Duration) time.Time {
	var earliest time.Time
	if d := ctxDeadline(ctx); !d.IsZero() {
		earliest = d
	}
	if c.nc != nil && writeBound > 0 {
		if bound := time.Now().Add(writeBound); earliest.IsZero() || bound.Before(earliest) {
			earliest = bound
		}
	}
	return earliest
}

// ctxDeadline returns ctx's deadline, or the zero time when ctx has none.
func ctxDeadline(ctx context.Context) time.Time {
	d, _ := ctx.Deadline()
	return d
}

// makeSessionCipher rebuilds a session cipher for a new seed under the
// session's policy name and role. A Conn built by NewConnWithPolicy rebuilds
// through the constructor captured at construction,
// so a later Register under the same name cannot change
// what a live session rotates to. A low-level NewConn rebuilds only when the
// epoch-0 cipher was one of the package's own built-in policies (the identity
// captured at construction): rebuilding a caller-supplied cipher through its
// NAME would silently substitute the registry built-in for the caller's
// implementation, so that shape fails clearly instead — the same rule as the
// v3 data-key binding.
func (c *Conn) makeSessionCipher(seed []byte) (Cipher, error) {
	if c.roleCtor != nil {
		return c.roleCtor(seed, c.isClient)
	}
	if !c.epochBuiltIn {
		return nil, fmt.Errorf("tunnel: cannot rebuild caller-supplied cipher %q: the session has no rebuild path for it", c.policyName)
	}
	p := c.policy
	if p == nil {
		p = NewPolicy()
	}
	return p.MakeFor(c.policyName, seed, c.isClient)
}

// --- exported lifecycle surface (policy-free; the CLI owns all clocks) ---

// SetRekeyBinder sets the 32-byte rekey binder that pins rekey derivation to
// the session identity. It is valid once, before user traffic starts:
// the daemon calls it right after the tunnel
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

// SetOnRekeyAsk registers fn, invoked when a 0x03 rekey-ask arrives (reader
// goroutine) or when the Conn's own volume limit crosses (the sealing or
// opening goroutine that crossed; see SetVolumeRekeyLimit). fn must not block:
// the CLI turns it into a non-blocking "rekey now" signal. Passing nil clears
// it.
func (c *Conn) SetOnRekeyAsk(fn func()) {
	c.rekeyMu.Lock()
	c.onRekeyAsk = fn
	c.rekeyMu.Unlock()
}

// SetRekeyAuthorize registers fn, consulted by the RESPONDER at the top of
// every received rekey INIT (reader goroutine): the daemon uses it to
// re-judge the session's authenticated identity against its live policy at
// every rekey. A nil return admits the flight; a non-nil error refuses it —
// the flight never starts and the session dies through the normal kill path
// with that error, because the wire has no rekey-refusal frame (the peer
// observes the death on its own transport). fn must not block on I/O; it
// runs on the reader goroutine. Passing nil clears it. The initiator side is
// never consulted: enforcement belongs to the responder.
//
// This hook exists because the rekey flight carries NO identity signature:
// every rekey proof is keyed by the per-epoch seed derived inside the flight
// mixed with the session binder (handleRekeyInit's proof derivation and
// deriveRekeySeed), never by the daemon's long-lived signing key. An
// authorization check at the flight boundary is therefore the only identity
// judgement a rekey can carry.
func (c *Conn) SetRekeyAuthorize(fn func() error) {
	c.rekeyMu.Lock()
	c.rekeyAuthorize = fn
	c.rekeyMu.Unlock()
}

// RekeyAsk sends a 0x03 rekey-ask control frame (either side's way of
// expressing "rotate now").
func (c *Conn) RekeyAsk() error {
	return c.sendEmptyControl(context.Background(), opRekeyAsk)
}

// Ping sends a 0x04 keepalive probe; the peer's reader answers pong inline.
// ctx bounds the send — both the wait for the send path and the write on a
// net.Conn via its deadline — and is checked before sending; with no ctx
// deadline the write deadline applies, and with neither, defaultControlTimeout
// keeps the probe bounded so the caller's liveness check is always reachable.
// It cannot interrupt a blocking write on a plain io.ReadWriter.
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
	// Admission BEFORE the send slot, the single order
	// handshakeMu → readMu → send slot that Read, Write, and CloseWrite
	// already obey: Ping and RekeyAsk used to take the send path first and
	// only then wait for handshakeMu, while Handshake takes handshakeMu and
	// then the send slot — the classic inversion, and a permanent mutex cycle
	// a socket close cannot break. Taking the handoff first also means a
	// control op never holds the send slot while waiting behind a handshake.
	// The slot wait and the frame write carry the op's effective bound
	// (ctx deadline, configured write deadline, or defaultControlTimeout),
	// so a control op queued behind a parked writer returns inside its own
	// bound — the keepalive loop reaches its liveness check even when the
	// send path is stuck — and reports ctx's error or the same
	// deadline-exceeded class a timed-out socket write returns.
	c.handshakeAdmit()
	slotWait, bound := c.controlSendBounds(ctx)
	if !c.acquireSendSlot(ctx, slotWait) {
		if err := ctx.Err(); err != nil {
			return err
		}
		return sendPathBusy()
	}
	defer c.releaseSendSlot()
	if err := c.fatal(); err != nil {
		return err
	}
	if c.isClosed() {
		return ErrTransportClosed
	}
	return c.writeControlAt(c.controlWriteDeadline(ctx, bound), op, nil)
}

// KeyEpoch reports the current rekey epoch: 0 until the first completed
// rekey, incremented once per rekey.
func (c *Conn) KeyEpoch() uint32 {
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	return c.rekeyEpoch
}

// KeyState snapshots the key state that keys the CURRENTLY ACTIVE epoch: the
// epoch number and the chain seed of that epoch, taken under one rekeyMu hold
// so the pair is always consistent. Both commit points publish the epoch and
// the chain seed atomically in the same critical section, so no observer can
// ever read a torn epoch/seed pair — an observer that sees epoch N+1 also
// necessarily sees the seed of N+1.
//
// The returned seed is a CALLER-OWNED COPY, handed out the way seedValue
// hands out the session seed: fresh bytes the caller must zeroize after it
// has derived from them (the ESP SA keys are the consumer that owes the
// erasure). Conn keeps ownership of its own slot and erases it on transport
// death exactly as before.
//
// Production pins the sealed hybrid mode (suite 0x02) on both ends, under
// which the chain seed survives every commit and always keys the epoch in
// force. An empty seed with a nonzero epoch is reachable only pre-first-
// commit or on a mode without the chained seed — suite 0x01 never fills the
// slot — and callers must treat that as a named failure rather than fall
// back to any older material.
func (c *Conn) KeyState() (epoch uint32, seed []byte) {
	c.rekeyMu.Lock()
	epoch = c.rekeyEpoch
	if c.rekeyChainSeed != nil {
		seed = append([]byte(nil), c.rekeyChainSeed...)
	}
	c.rekeyMu.Unlock()
	return epoch, seed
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

// The two pre-send state rejects Rekey returns before anything reaches the
// wire. They are sentinels, not message text, because a caller must be able
// to tell "retry in place, the session is untouched" from "the session is
// dead" without string-matching: the CLI's rekey loop treats exactly these two
// as soft (the exchange simply belonged to someone else, or was attempted too
// early) and every other Rekey error as terminal. Their message text is a
// pinned contract — a consumer-side test locks each string byte-for-byte — so
// a reword is a deliberate, tested change, never an accident that silently
// flips a soft reject into a session death.
var (
	// ErrRekeyBeforeHandshake reports Rekey called on a Conn whose handshake
	// has not completed: there is no session key to rotate yet.
	ErrRekeyBeforeHandshake = errors.New("tunnel: rekey requires a completed handshake")

	// ErrRekeyInProgress reports Rekey called while another exchange on this
	// Conn holds the one rekey slot. The slot owner's exchange continues
	// untouched; this caller simply lost the race.
	ErrRekeyInProgress = errors.New("tunnel: rekey already in progress")
)

// Rekey runs the full INIT -> REPLY -> CONFIRM exchange and rotates the
// session keys without reconnecting. It seals INIT under the send slot, releases
// the send path while waiting for REPLY (the peer's reader must stay free
// to write), then reacquires the send slot for CONFIRM, adopts the send switch,
// and returns once CONFIRM is written and both ciphers are staged; the
// receive switch already happened in the reader when it dispatched REPLY.
// Any failure is fatal to the session (fail closed). Only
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
		return ErrRekeyBeforeHandshake
	}
	if c.rekeyState != rekeyStateIdle {
		c.rekeyMu.Unlock()
		return ErrRekeyInProgress
	}
	// Reserve the exchange and its epoch in ONE critical section, before any
	// key generation. Reading c.rekeyEpoch and reserving the state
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

	// release takes the erase ownership for a path where this goroutine is
	// leaving mid-exchange. It may erase only when the REPLY worker
	// cannot still be inside its derivation — never claimed (INIT material
	// only, or a killer already erased: zeroizeRekeySt is idempotent) or
	// done publishing (handoff, which hands the material to this goroutine
	// even when the wait already ended). A claimed-but-not-yet-published
	// worker keeps ownership and erases (or publishes) on its own.
	release := func() {
		c.rekeyMu.Lock()
		detached := c.rekeyCtx != st
		if c.rekeyCtx == st {
			c.rekeyCtx = nil
		}
		// The loser discards only its own locals. st is touched only by the
		// goroutine that actually claimed it (the REPLY worker's handoff, or
		// this goroutine's own claim); a killer or clearStagedSecrets that
		// detached the reservation owns the erase.
		mine := !detached && (!st.replied || st.handoff)
		if mine && !st.done {
			st.done = true
		}
		c.rekeyMu.Unlock()
		if mine {
			zeroizeRekeySt(st)
		}
	}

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
	// The hybrid suite contributes a fresh x25519 ephemeral to every rekey,
	// generated alongside the KEM pair and used for exactly this exchange.
	// The ML-KEM-only suite carries no curve contribution, so on 0x01
	// nothing is generated and no bytes join the wire or the proofs.
	suite := c.rekeySuite()
	var xPriv *ecdh.PrivateKey
	var xPub []byte
	if suite == rekeySuiteIDHybrid {
		xPriv, err = hybrid.GenerateKey()
		if err != nil {
			return abandon(fmt.Errorf("tunnel: rekey x25519 key generation: %w", err))
		}
		xPub = xPriv.PublicKey().Bytes()
	}
	// Publish the INIT material before the frame goes out. The reservation
	// above made the exchange visible to the reader before key generation
	// finished, so handleRekeyReply refuses to open a REPLY until ready says
	// these fields are real. The staged fields are COPIES: a concurrent
	// kill/CloseTransport may claim and zeroize st at any instant,
	// and it must never erase the very bytes this goroutine is still
	// building the INIT frame from or computing proofI over.
	c.rekeyMu.Lock()
	// Verify the reservation is still ours before publishing: a concurrent
	// killer or CloseTransport (clearStagedSecrets) may have claimed and
	// detached the exchange while keygen ran, so the staged fields must be
	// written only into a reservation this goroutine still owns. A loser
	// discards its own locals and leaves st — possibly already zeroized —
	// untouched.
	owned := c.rekeyCtx == st && !st.done
	if owned {
		st.dk = dk
		st.kemPub = append([]byte(nil), kemPub...)
		st.nonceI = append([]byte(nil), nonceI...)
		st.xPriv = xPriv
		st.xPub = append([]byte(nil), xPub...)
		st.ready = true
	}
	c.rekeyMu.Unlock()
	if !owned {
		zeroize(kemPub, nonceI, xPub)
		if ferr := c.fatal(); ferr != nil {
			return ferr
		}
		return errors.New("tunnel: rekey reservation lost during key generation")
	}

	// INIT is written under the single lock order: admission handoff first,
	// then the send slot (the rekey exchange holds the send slot across the
	// frame write only, never handshakeMu while waiting for it). The wait for
	// the slot carries the tighter of the exchange ctx and the session's
	// write deadline; a wait that runs out has put no byte of the exchange on
	// the wire, so the exchange is abandoned and the session stays alive.
	// Abandonment marks st done, so from this point the kill path considers
	// the exchange claimed: the erase of everything staged is OURS here,
	// exactly as it is on every post-claim failure below.
	abandonInit := func(err error) error {
		// Claim the exchange BEFORE erasing it. A concurrent kill or
		// CloseTransport may already hold the claim: only the claimer
		// zeroizes the staged material. Zeroize-without-claim would erase
		// the winner's committed reservation.
		c.rekeyMu.Lock()
		claimed := c.rekeyCtx == st && !st.done
		if claimed {
			st.done = true
			c.rekeyState = rekeyStateIdle
			c.rekeyCtx = nil
		}
		c.rekeyMu.Unlock()
		if !claimed {
			// The exchange was already claimed by a killer or the REPLY
			// path: discard only our own locals, untouched by the winner.
			zeroize(kemPub, nonceI, xPub)
			return err
		}
		// The field clears ride rekeyMu — the same lock every reader of a
		// staged exchange uses — so an observer can never catch a half
		// erased reservation; the local slices have no other reader at all.
		c.rekeyMu.Lock()
		zeroizeRekeySt(st)
		c.rekeyMu.Unlock()
		zeroize(kemPub, nonceI, xPub)
		return err
	}
	c.handshakeAdmit()
	initWait, initBound := c.controlSendBounds(ctx)
	if !c.acquireSendSlot(ctx, initWait) {
		if err := ctx.Err(); err != nil {
			return abandonInit(fmt.Errorf("tunnel: rekey INIT send path: %w", err))
		}
		return abandonInit(fmt.Errorf("tunnel: rekey INIT send path: %w", sendPathBusy()))
	}

	initMsg := make([]byte, 0, rekeyInitPayloadSize(suite))
	initMsg = append(initMsg, rekeySubInit)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], epoch)
	initMsg = append(initMsg, eb[:]...)
	initMsg = append(initMsg, kemPub...)
	initMsg = append(initMsg, xPub...)
	initMsg = append(initMsg, nonceI...)
	if err := c.writeControlAt(c.controlWriteDeadline(ctx, initBound), opRekey, initMsg); err != nil {
		c.releaseSendSlot()
		return c.kill(fmt.Errorf("tunnel: rekey INIT write: %w", err))
	}
	c.releaseSendSlot()

	// The reader goroutine opens, verifies, and dispatches REPLY: it derives
	// the new seed, builds and installs the new recvCipher, and hands the
	// derivation result back through st before signaling here. The send slot is
	// NOT held across this wait: the peer answers our INIT from its reader
	// goroutine, which hands its REPLY write to a one-shot writer that must
	// be able to take its own send slot while ours waits — and on a
	// synchronous transport (or in a single-reader CLI process) a reader
	// that cannot write because a data writer holds the send path would
	// deadlock the exchange outright. Frames from other writers may
	// interleave between INIT and CONFIRM; both sides' cipher switches
	// happen under the send slot strictly at frame boundaries, and INIT and
	// REPLY/CONFIRM bridge the change (REPLY seals under the peer's old
	// key, CONFIRM is the initiator's last old-key frame), so interleaved
	// data always opens under the key the receiver still holds.
	select {
	case err := <-st.reply:
		if err != nil {
			release()
			return c.kill(err)
		}
	case <-ctx.Done():
		release()
		return c.kill(fmt.Errorf("tunnel: rekey timed out waiting for REPLY: %w", ctx.Err()))
	case <-c.transportDone:
		release()
		if ferr := c.fatal(); ferr != nil {
			return ferr
		}
		return c.kill(fmt.Errorf("tunnel: rekey: transport closed mid-exchange: %w", ErrTransportClosed))
	}

	// Take ownership of the staged buffers the moment the REPLY lands:
	// from here until the commit below, this
	// goroutine reads st.newSeed/nonceI/nonceR/kemPub/kemCT, so whoever
	// erases must not be anyone else. st.done is the claim; if a concurrent
	// kill or CloseTransport already holds it, that path is zeroizing (or
	// has zeroized) the very bytes this exchange would read next, so the
	// exchange reports the loss without touching them.
	c.rekeyMu.Lock()
	// A delivered REPLY is itself the handoff: handleRekeyReply sets done
	// to take the erase ownership with its claim, so ownership of the
	// material follows the delivery, not the bare done flag.
	commitOwned := st.replied || !st.done
	if commitOwned {
		st.done = true
	}
	c.rekeyMu.Unlock()
	if !commitOwned {
		if ferr := c.fatal(); ferr != nil {
			return ferr
		}
		return errors.New("tunnel: rekey reservation lost before the epoch commit")
	}

	// Reacquire the send path for CONFIRM and the send switch. If the
	// session died while we waited, report the sticky fatal error. The wait
	// is bounded by the tighter of the exchange ctx and the session's write
	// deadline, like INIT.
	c.handshakeAdmit()
	confirmWait, confirmBound := c.controlSendBounds(ctx)
	if !c.acquireSendSlot(ctx, confirmWait) {
		// The REPLY was already adopted and this goroutine holds the claim
		// on the staged material: a send path that will not free inside the
		// exchange's bound leaves the send key unswitched mid-exchange, so
		// fail closed — erase the material, then kill, exactly like a failed
		// CONFIRM write.
		zeroize(kemPub, nonceI, xPub)
		zeroizeRekeySt(st)
		if err := ctx.Err(); err != nil {
			return c.kill(fmt.Errorf("tunnel: rekey CONFIRM send path: %w", err))
		}
		return c.kill(fmt.Errorf("tunnel: rekey CONFIRM send path: %w", sendPathBusy()))
	}
	defer c.releaseSendSlot()
	if err := c.fatal(); err != nil {
		// The claim taken above makes this goroutine the eraser: the kill
		// that published the fatal deliberately left the claimed exchange's
		// material alone, so erase it before leaving.
		zeroize(kemPub, nonceI, xPub)
		zeroizeRekeySt(st)
		return err
	}
	if c.isClosed() {
		zeroize(kemPub, nonceI, xPub)
		zeroizeRekeySt(st)
		return ErrTransportClosed
	}

	proofKey, err := rekeyProofKey(st.newSeed)
	if err != nil {
		// We hold the st.done claim, so kill will not erase: every secret
		// this goroutine staged — the st copies and its own working
		// kemPub/nonceI — is erased here.
		zeroize(proofKey, kemPub, nonceI, xPub)
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("tunnel: rekey proof key: %w", err))
	}
	proofI := rekeyProof(proofKey, rekeyRoleInitiator, newEpoch, nonceI, st.nonceR, kemPub, st.kemCT, xPub, st.xPeerPub)
	sendNew, err := c.makeSessionCipher(st.newSeed)
	if err != nil {
		zeroize(proofKey, kemPub, nonceI, xPub)
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("tunnel: rekey cipher derivation: %w", err))
	}
	if sendNew.Overhead() != c.frameOverhead {
		zeroize(proofKey, kemPub, nonceI, xPub)
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("%w: rekey cipher overhead %d, want %d",
			ErrProtocol, sendNew.Overhead(), c.frameOverhead))
	}
	confirmMsg := make([]byte, 0, rekeyMsgConfirmSize)
	confirmMsg = append(confirmMsg, rekeySubConfirm)
	var neb [4]byte
	binary.BigEndian.PutUint32(neb[:], newEpoch)
	confirmMsg = append(confirmMsg, neb[:]...)
	confirmMsg = append(confirmMsg, proofI...)
	if err := c.writeControlAt(c.controlWriteDeadline(ctx, confirmBound), opRekey, confirmMsg); err != nil {
		zeroize(proofKey, kemPub, nonceI, xPub)
		zeroizeRekeySt(st)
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
	// billed to the new key.
	c.resetSendKeyStats()
	c.rekeyMu.Lock()
	st.done = true
	published := c.rekeyCtx == st
	var oldChain []byte
	firstChain := false
	if published {
		c.rekeyEpoch = newEpoch
		c.rekeyState = rekeyStateIdle
		c.rekeyCtx = nil
		if suite == rekeySuiteIDHybrid {
			// The chain advances exactly when the epoch does: this
			// epoch's seed becomes the contribution the next one derives
			// with, and the seed it replaced is erased here, outside the
			// lock but after no derivation can still be reading it (each
			// derivation was handed its own copy).
			oldChain = c.rekeyChainSeed
			firstChain = oldChain == nil
			c.rekeyChainSeed = append([]byte(nil), st.newSeed...)
		}
	}
	c.rekeyMu.Unlock()

	// This goroutine owns the staged buffers from the REPLY claim onward, so
	// the erase is unconditional here (and on every failure path above):
	// kill/clearStagedSecrets deliberately leave a claimed exchange alone.
	zeroize(proofKey, kemPub, nonceI, xPub)
	zeroizeRekeySt(st)
	zeroize(oldChain)
	if firstChain {
		// The first chained adoption takes the chain over, so the epoch-0
		// chain root — the owned session seed — has served its last
		// derivation: every later one chains from adopted seeds. Retire it
		// with the same hand, so a hybrid session retains at most one live
		// epoch secret instead of the whole session's root alongside it.
		c.retireOwnedSeed()
	}
	if !published {
		// The reservation was NOT ours at the commit instant:
		// a concurrent kill (or another exchange) took
		// the epoch's ownership while CONFIRM was in flight, so this exchange
		// never advanced c.rekeyEpoch — reporting success here let the CLI log
		// rekeys= against a key that had not rotated. Commitment is a
		// condition of success: report the session's fatal error, or a plain
		// error when the loss left no fatal (the exchange simply does not
		// count).
		if ferr := c.fatal(); ferr != nil {
			return ferr
		}
		return errors.New("tunnel: rekey reservation lost before the epoch commit")
	}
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
	// Authorization seam: the responder re-checks the session's authenticated
	// identity BEFORE spending any rekey work. A refusal kills the session on
	// the spot (kill is sticky, so the reader retires exactly as it does for
	// any protocol kill) — there is no wire refusal for a refused rekey, and
	// no wire bytes are added for one. This is a judgement, not a timeout:
	// the rekey ask/reply timeouts stay transport timeouts and never decide
	// authorization.
	c.rekeyMu.Lock()
	authorize := c.rekeyAuthorize
	c.rekeyMu.Unlock()
	if authorize != nil {
		if err := authorize(); err != nil {
			return c.kill(err)
		}
	}
	suite := c.rekeySuite()
	if len(pt) != rekeyInitPayloadSize(suite) {
		return c.kill(fmt.Errorf("%w: rekey INIT payload %d bytes, want %d",
			ErrProtocol, len(pt), rekeyInitPayloadSize(suite)))
	}
	epoch := binary.BigEndian.Uint32(pt[1:5])
	kemPub := pt[5 : 5+kem1024KeySize]
	// The x25519 public key sits between the KEM key and the initiator
	// nonce for the hybrid suite; the width helper returns zero for 0x01,
	// where the slice is empty and every offset below lands where it did
	// before.
	xPubI := pt[5+kem1024KeySize : 5+kem1024KeySize+rekeySuiteXWidth(suite)]
	nonceI := pt[5+kem1024KeySize+rekeySuiteXWidth(suite) : rekeyInitPayloadSize(suite)]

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
		zeroize(sharedSecret)
		return c.kill(fmt.Errorf("%w: rekey encapsulation sizes %d/%d",
			ErrProtocol, len(sharedSecret), len(kemCT)))
	}
	nonceR := make([]byte, rekeyNonceSize)
	if _, err := rand.Read(nonceR); err != nil {
		zeroize(sharedSecret, nonceR)
		return c.kill(fmt.Errorf("tunnel: rekey nonce: %w", err))
	}
	// The hybrid suite contributes a fresh x25519 ephemeral to this one
	// rekey — the same rule the handshake follows, so a later compromise of
	// one epoch's secrets cannot replay the curve across epochs — and reads
	// the seed the chain continues from. Both refusals kill: a session that
	// cannot complete its own agreed suite has no floor to fall back to.
	var xPriv *ecdh.PrivateKey
	var xPubR, xSS, prevSeed []byte
	if suite == rekeySuiteIDHybrid {
		xPriv, err = hybrid.GenerateKey()
		if err != nil {
			zeroize(sharedSecret, nonceR)
			return c.kill(fmt.Errorf("tunnel: rekey x25519 key generation: %w", err))
		}
		xPubR = xPriv.PublicKey().Bytes()
		xSS, err = hybrid.SharedSecret(xPriv, xPubI, suite)
		if err != nil {
			zeroize(sharedSecret, nonceR)
			return c.kill(err)
		}
		prevSeed = c.rekeyPrevSeed()
	}
	newSeed, err := deriveRekeySeed(suite, sharedSecret, xSS, prevSeed, nonceI, nonceR, epoch+1, binder)
	// The derivation inputs have served their purpose either way. The x25519
	// secret and the chained seed are erased here even though the suite-0x02
	// seed lives on in st: they are inputs, and the window that needed them
	// closes at the HKDF call.
	zeroize(sharedSecret, xSS, prevSeed)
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
	proofR := rekeyProof(proofKey, rekeyRoleResponder, epoch+1, nonceI, nonceR, kemPub, kemCT, xPubI, xPubR)

	// xPubR travels between the ciphertext and the responder nonce for the
	// hybrid suite; for 0x01 xPubR is empty and the message is byte-forbyte
	// the shape the pre-hybrid build parses and sends.
	replyMsg := make([]byte, 0, rekeyReplyPayloadSize(suite))
	replyMsg = append(replyMsg, rekeySubReply)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], epoch)
	replyMsg = append(replyMsg, eb[:]...)
	replyMsg = append(replyMsg, kemCT...)
	replyMsg = append(replyMsg, xPubR...)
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
		xPub:      append([]byte(nil), xPubR...),
		xPeerPub:  append([]byte(nil), xPubI...),
	}
	if suite == rekeySuiteIDHybrid {
		// A chained epoch has one more use for the seed: when CONFIRM
		// commits this epoch, the chain advances to it. The staged copy
		// lives in st until that commit (or the exchange's death, which
		// erases it); suite 0x01 has no chain, and its seed is dropped
		// below exactly as before.
		st.newSeed = append([]byte(nil), newSeed...)
	}

	// The REPLY write deliberately leaves the reader goroutine: a reader
	// that blocks on a transport write stops draining the peer, and the
	// peer's own inline control writes (a pong under a crossing ping, or its
	// REPLY under a simultaneous rekey) need this reader to keep flowing —
	// on a synchronous or buffer-full transport the two parked readers
	// deadlock the session outright. The one-shot writer below holds the send
	// slot across the frame write and the cipher switch, so every frame that wins
	// the send path before it seals under the old key and every frame after
	// it seals under the new one — exactly the bridge the synchronous write
	// guaranteed. Wire causality keeps the CONFIRM race out of the ordering:
	// the initiator cannot emit CONFIRM before this REPLY has fully arrived,
	// and CONFIRM is dispatched by this same reader goroutine, which reaches
	// the AwaitConfirm handoff below before it reads its next frame.
	// Publish the staged exchange BEFORE the REPLY writer is dispatched:
	// the writer may put REPLY on the wire the instant it exists,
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
	// deadlock the session outright. The one-shot writer below holds the send
	// slot across the frame write and the cipher switch, so every frame that wins
	// the send path before it seals under the old key and every frame after
	// it seals under the new one — exactly the bridge the synchronous write
	// guaranteed. Wire causality keeps the CONFIRM race out of the ordering:
	// the initiator cannot emit CONFIRM before this REPLY has fully arrived,
	// and CONFIRM is dispatched by this same reader goroutine, which reaches
	// the AwaitConfirm handoff above before it reads its next frame.
	go func() {
		// The same single order as every other writer: hand off on
		// handshakeMu before taking the send slot. The wait for the slot and
		// the REPLY write itself apply the session's write deadline
		// (writeTimeoutValue): an unbounded REPLY write would park this
		// goroutine past the whole exchange window on a stalled peer, with
		// the send key switched but REPLY never on the wire. When no write
		// deadline is configured the wait stays deadline-less, exactly like a
		// data write, and the liveness-driven Close releases it.
		c.handshakeAdmit()
		replyWait := c.writeTimeoutValue()
		var werr error
		if !c.acquireSendSlot(context.Background(), replyWait) {
			werr = sendPathBusy()
		} else {
			var rd time.Time
			if c.nc != nil && replyWait > 0 {
				rd = time.Now().Add(replyWait)
			}
			werr = c.writeControlAt(rd, opRekey, replyMsg)
			if werr == nil {
				c.sendCipher = sendNew
				// The responder's send window starts at ITS switch, inside
				// this send-slot window, so every frame sealed after the
				// REPLY is billed to the new key while CONFIRM is still in
				// flight.
				c.resetSendKeyStats()
			}
			c.releaseSendSlot()
		}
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
	// proof key alive for CONFIRM and drop everything else now. A staged
	// chained-epoch copy in st is a separate array and survives this erase.
	zeroize(sharedSecret, newSeed, xPubR)
	return nil
}

// handleRekeyReply handles REPLY on the initiator's reader: decapsulate with
// the ephemeral key held in the pending state, verify proofR under the NEW
// key, build and adopt the new recvCipher (this goroutine owns recvCipher),
// and hand the derivation material to the blocked Rekey call.
func (c *Conn) handleRekeyReply(pt []byte) error {
	suite := c.rekeySuite()
	if len(pt) != rekeyReplyPayloadSize(suite) {
		return c.kill(fmt.Errorf("%w: rekey REPLY payload %d bytes, want %d",
			ErrProtocol, len(pt), rekeyReplyPayloadSize(suite)))
	}
	c.rekeyMu.Lock()
	st := c.rekeyCtx
	state := c.rekeyState
	binder := c.rekeyBinder
	// Readiness and the duplicate-REPLY claim are decided INSIDE the
	// publication lock. Rekey fills the INIT
	// material and flips ready under this lock; an early or speculative REPLY
	// used to snapshot st here and then test st.ready after unlocking, racing
	// the very write that makes the material safe to read — which is exactly
	// the material a REPLY is verified against.
	ready := st != nil && st.ready
	claim := ready && !st.replied
	if claim {
		st.replied = true
		// Taking REPLY also takes the erase ownership: the killer
		// skips a done exchange, so from this instant the staged material
		// can only be erased by this call (error paths below) or, once
		// published, by the Rekey goroutine this hands off to.
		st.done = true
	}
	// The derivation below reads the INIT material for as long as the
	// decapsulation and KDF take, and a concurrent kill/CloseTransport now
	// claims and ZEROIZES the staged buffers. Take the working copies
	// inside the same critical section as the CLAIM: whoever holds the claim
	// is the one path guaranteed not to erase, so a lost claim (which
	// immediately returns through kill below) reads nothing after unlock.
	var (
		dk     *mlkem.DecapsulationKey1024
		kemPub []byte
		nonceI []byte
		xPriv  *ecdh.PrivateKey
		xPub   []byte
	)
	if claim {
		dk = st.dk
		kemPub = append([]byte(nil), st.kemPub...)
		nonceI = append([]byte(nil), st.nonceI...)
		// The x25519 half follows the same claim rule as dk: the key
		// object is referenced (it is not byte-erasable), and the own
		// public value is copied for the proof check below.
		xPriv = st.xPriv
		xPub = append([]byte(nil), st.xPub...)
	}
	c.rekeyMu.Unlock()
	if state != rekeyStateInitSent || st == nil || !st.isInitiator {
		if claim {
			// We took the claim above, so kill will not erase: do it here.
			zeroizeRekeySt(st)
		}
		return c.kill(fmt.Errorf("%w: REPLY without a pending initiator", ErrProtocol))
	}
	if !ready {
		// The peer answered an INIT it cannot have received yet: the
		// initiator is still generating its ephemeral key, so the transcript
		// fields a REPLY is verified against do not exist.
		return c.kill(fmt.Errorf("%w: REPLY before INIT was sent", ErrProtocol))
	}
	if !claim {
		return c.kill(fmt.Errorf("%w: duplicate REPLY for epoch %d", ErrProtocol, st.epoch))
	}
	epoch := binary.BigEndian.Uint32(pt[1:5])
	if epoch != st.epoch {
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("%w: REPLY epoch %d, want %d", ErrProtocol, epoch, st.epoch))
	}
	kemCT := pt[5 : 5+kem1024CiphertextSize]
	// xPubR sits between the ciphertext and the responder's nonce; like the
	// INIT decode it is an empty slice on a 0x01 exchange, so the remaining
	// offsets land exactly where they did before the hybrid suite existed.
	xPubR := pt[5+kem1024CiphertextSize : 5+kem1024CiphertextSize+rekeySuiteXWidth(suite)]
	nonceR := pt[5+kem1024CiphertextSize+rekeySuiteXWidth(suite) : 5+kem1024CiphertextSize+rekeySuiteXWidth(suite)+rekeyNonceSize]
	proofR := pt[len(pt)-rekeyProofSize:]

	sharedSecret, err := dk.Decapsulate(kemCT)
	if err != nil {
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("%w: rekey REPLY decapsulation: %v", ErrProtocol, err))
	}
	// The hybrid REPLY carries the responder's x25519 contribution; the
	// peer-key refusal is a rekey failure like any other and kills the
	// session — the proof below would otherwise verify a transcript whose
	// second secret the peer controls.
	var xSS, prevSeed []byte
	if suite == rekeySuiteIDHybrid {
		xSS, err = hybrid.SharedSecret(xPriv, xPubR, suite)
		if err != nil {
			zeroize(sharedSecret)
			zeroizeRekeySt(st)
			return c.kill(err)
		}
		prevSeed = c.rekeyPrevSeed()
	}
	newSeed, err := deriveRekeySeed(suite, sharedSecret, xSS, prevSeed, nonceI, nonceR, st.epoch+1, binder)
	if err != nil {
		zeroize(sharedSecret, xSS, prevSeed)
		zeroizeRekeySt(st)
		return c.kill(err)
	}
	proofKey, err := rekeyProofKey(newSeed)
	if err != nil {
		zeroize(sharedSecret, xSS, prevSeed, newSeed)
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("tunnel: rekey proof key: %w", err))
	}
	want := rekeyProof(proofKey, rekeyRoleResponder, st.epoch+1, nonceI, nonceR, kemPub, kemCT, xPub, xPubR)
	if !hmac.Equal(want, proofR) {
		zeroize(sharedSecret, xSS, prevSeed, newSeed, proofKey)
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("%w: rekey REPLY proof verification failed", ErrProtocol))
	}
	recvNew, err := c.makeSessionCipher(newSeed)
	if err != nil {
		zeroize(sharedSecret, xSS, prevSeed, newSeed, proofKey)
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("tunnel: rekey cipher derivation: %w", err))
	}
	if recvNew.Overhead() != c.frameOverhead {
		zeroize(sharedSecret, xSS, prevSeed, newSeed, proofKey)
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("%w: rekey cipher overhead %d, want %d",
			ErrProtocol, recvNew.Overhead(), c.frameOverhead))
	}
	// Recv switch point for the initiator: the peer switched send right
	// before its REPLY... after REPLY, frames arrive under the peer's new key.
	// The receive window restarts here so those frames are billed to the new
	// key even though the exchange is still finishing.
	c.recvCipher = recvNew
	c.resetRecvKeyStats()
	// The derivation inputs have served their purpose either way; the
	// helper does not consume them, so this window erases them.
	zeroize(sharedSecret, proofKey, xSS, prevSeed, xPub)

	// Publish the material for the Rekey goroutine, then signal: the channel
	// send orders these writes before the receive. The publish itself runs
	// under the publication lock so a concurrent kill/CloseTransport erase
	// (clearStagedSecrets) can never observe or fight a half-published state.
	c.rekeyMu.Lock()
	if c.rekeyCtx == st {
		st.nonceR = append([]byte(nil), nonceR...)
		st.kemCT = append([]byte(nil), kemCT...)
		st.xPeerPub = append([]byte(nil), xPubR...)
		st.newSeed = newSeed
		st.handoff = true
		c.rekeyMu.Unlock()
	} else {
		// Rekey gave up (ctx expiry or transport death) and detached the
		// exchange before this publish: nobody will consume the staged
		// seed, so the worker erases it here instead.
		c.rekeyMu.Unlock()
		zeroize(sharedSecret, xSS, prevSeed, newSeed)
		zeroizeRekeySt(st)
	}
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
// erase — runs inside one rekeyMu critical section. The REPLY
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
	want := rekeyProof(st.proofKey, rekeyRoleInitiator, newEpoch, st.nonceI, st.nonceR, st.kemPub, st.kemCT, st.xPeerPub, st.xPub)
	if !hmac.Equal(want, proofI) {
		c.rekeyMu.Unlock()
		zeroizeRekeySt(st)
		return c.kill(fmt.Errorf("%w: rekey CONFIRM proof verification failed", ErrProtocol))
	}
	// Recv switch point for the responder: every frame sent by the initiator
	// after its CONFIRM seals under the new key, and CONFIRM itself was the
	// initiator's last old-key frame, so adopting here is exact. The epoch
	// publish rides the same critical section as the claim, so a stale
	// exchange can never publish. The receive window restarts with
	// this adoption: CONFIRM opened under the old key and is not billed to
	// the new one, while frames after it are. The reset must precede
	// the publish INSIDE the rekeyMu section: an observer that acquires
	// rekeyMu and sees the new epoch (KeyEpoch, the CLI's rekey-urgency
	// polls, tests) then necessarily also sees the fresh window. Publishing
	// first and resetting after the unlock let exactly one frame window be
	// read while still billed to the old key (the gate caught the
	// CONFIRM-era old-key opens surviving the publish-vs-reset gap).
	// statsMu is a leaf — nothing takes rekeyMu under it — so nesting here
	// cannot invert any order.
	c.recvCipher = st.newCipher
	c.resetRecvKeyStats()
	c.rekeyEpoch = newEpoch
	// Chained-epoch commit for the hybrid suite: st.newSeed is staged on
	// this side only by a hybrid INIT, so its presence is the suite's own
	// signature — no second lock round-trip to ask. The replaced chain value
	// is erased after the unlock, below, next to the staged-buffer erase.
	var oldChain []byte
	firstChain := false
	if st.newSeed != nil {
		firstChain = c.rekeyChainSeed == nil
		oldChain = c.rekeyChainSeed
		c.rekeyChainSeed = append([]byte(nil), st.newSeed...)
	}
	c.rekeyMu.Unlock()
	zeroizeRekeySt(st)
	zeroize(oldChain)
	if firstChain {
		// The first chained adoption takes the chain over, so the epoch-0
		// chain root — the owned session seed — has served its last
		// derivation: every later one chains from adopted seeds. Retire it
		// with the same hand as the initiator's adoption, so a hybrid
		// session retains at most one live epoch secret instead of the
		// whole session's root alongside it.
		c.retireOwnedSeed()
	}
	return nil
}

// --- derivation helpers ---

// deriveIKMTrap, when non-nil (tests only), receives the hybrid suite's IKM
// concatenation exactly as the derivation assembles it — the same backing
// array the deferred erase in the hybrid branch clears — so a test can hold
// it and observe the erasure rather than trust the call's word. Production
// never sets it.
var deriveIKMTrap func([]byte)

// deriveRekeySeed computes the next epoch's seed through the one shared
// derivation helper, under the rekey domain label, with
// salt = nonceI||nonceR and info = "burrow:rekey:v1" || uint32BE(newEpoch) ||
// binder. The IKM is suite-shaped:
//
//	0x01: kemSS
//	0x02: kemSS || xSS || prevSeed
//
// For the hybrid suite the approved contribution comes first and the previous
// epoch's seed last, so an epoch's damage stays confined to what feeds it:
// losing the x25519 half still leaves the ML-KEM half, and losing one epoch's
// seed still leaves the fresh KEM secret of the next. The 0x01 shape carries
// no chained contribution at all — neither the x25519 secret nor a previous
// seed — which is what keeps a session established by a build that predates
// chaining able to rekey with a build that has it. A 0x01 call that names any
// xSS or prevSeed bytes is a caller bug and is refused rather than silently
// dropped, and a 0x02 call missing either is refused the same way: the suite
// byte is the whole contract for the IKM's shape, so it is checked against it.
func deriveRekeySeed(suiteFlags byte, kemSS, xSS, prevSeed, nonceI, nonceR []byte, newEpoch uint32, binder [rekeyBinderSize]byte) ([]byte, error) {
	suite := suiteFlags & rekeySuiteIDMask
	var ikm []byte
	switch suite {
	case rekeySuiteIDMLKEM:
		if len(xSS) != 0 || len(prevSeed) != 0 {
			return nil, fmt.Errorf("tunnel: rekey derivation: x25519 secret is %d bytes and previous seed is %d bytes, suite 0x%02x carries neither",
				len(xSS), len(prevSeed), suite)
		}
		ikm = kemSS
	case rekeySuiteIDHybrid:
		if len(xSS) != x25519KeySize || len(prevSeed) != rekeySeedSize {
			return nil, fmt.Errorf("tunnel: rekey derivation: x25519 secret is %d bytes and previous seed is %d bytes, suite 0x%02x carries %d and %d",
				len(xSS), len(prevSeed), suite, x25519KeySize, rekeySeedSize)
		}
		ikm = make([]byte, 0, len(kemSS)+len(xSS)+len(prevSeed))
		ikm = append(ikm, kemSS...)
		ikm = append(ikm, xSS...)
		ikm = append(ikm, prevSeed...)
		// This concatenation is this call's own copy: the three contributions
		// it joins belong to the caller and stay the caller's to erase. The
		// joined secret is erased when the derivation returns so the combined
		// IKM does not outlive the call that needed it; the 0x01 branch
		// aliases the caller's slice and is deliberately left alone here.
		defer zeroize(ikm)
		if deriveIKMTrap != nil {
			deriveIKMTrap(ikm)
		}
	default:
		return nil, fmt.Errorf("tunnel: rekey derivation: suite 0x%02x is not a suite this build derives", suite)
	}
	salt := make([]byte, 0, len(nonceI)+len(nonceR))
	salt = append(salt, nonceI...)
	salt = append(salt, nonceR...)
	suffix := make([]byte, 4+rekeyBinderSize)
	binary.BigEndian.PutUint32(suffix, newEpoch)
	copy(suffix[4:], binder[:])
	seed, err := hybrid.Derive(ikm, salt, rekeyInfo, suffix)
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

// retireOwnedSeed swaps the Conn's owned session seed out under configMu and
// erases it outside the lock — SetSeed's discipline exactly: seedValue hands
// out copies, so no reader can hold a reference into the array while it is
// erased. Used where the seed's last consumer retires: the first chained
// adoption of a hybrid session takes the chain over and retires the epoch-0
// root alongside it (teardown retires the same value in clearStagedSecrets).
func (c *Conn) retireOwnedSeed() {
	c.configMu.Lock()
	ownedSeed := c.seed
	c.seed = nil
	c.configMu.Unlock()
	zeroize(ownedSeed)
}

// rekeyPrevSeed hands the chained derivation its seed_N: the adopted seed of
// the epoch in force once a chained epoch exists, and the session seed until
// then — epoch 0's material all derives from that seed, so starting the chain
// there costs no second retained copy. The wire-plane session seed is the
// derivation's fixed width, so the root always matches what the derivation
// demands of a chained contribution. Every handout is a fresh copy, so the
// adoption that replaces c.rekeyChainSeed can erase the value it replaced
// without racing a reader still deriving from the old one. The session-seed
// fallback is only reachable while the chain slot is empty: on a hybrid
// session pinned while the seed is alive, SetRekeySuite published the
// epoch-0 root into the slot at pin time (publishEpochZeroChainRoot), so the
// fallback is unreachable for that session and the root survives the
// SetSeed(nil) production runs after Handshake; on a hybrid session pinned
// with no seed held, or a 0x01 session, the slot stays empty and the first
// chained adoption retires the seed (retireOwnedSeed) in the same hand that
// fills the slot, so the fallback never reads a retired value; a 0x01
// session never fills the slot and keeps its seed until teardown.
func (c *Conn) rekeyPrevSeed() []byte {
	c.rekeyMu.Lock()
	prev := append([]byte(nil), c.rekeyChainSeed...)
	c.rekeyMu.Unlock()
	if len(prev) > 0 {
		return prev
	}
	return c.seedValue()
}

// rekeyProof computes HMAC-SHA384(proofKey, "burrow:rekey:v1:proof" || role
// || newEpoch || nonceI || nonceR || kemPub || kemCT [|| xPubI || xPubR]),
// truncated to 32 bytes. The role byte makes proofI and proofR distinct over
// the same transcript. The two x25519 public keys join the covered bytes for
// the hybrid suite only — they travel in the clear on INIT and REPLY, and
// binding them into both proofs is what stops a man-in-the-middle from
// swapping either key and forcing a known shared secret while every covered
// field still checks. A 0x01 caller passes nil for both, which contributes no
// bytes: the ML-KEM-only proof message is exactly what it was before the
// hybrid suite existed.
func rekeyProof(proofKey []byte, role byte, newEpoch uint32, nonceI, nonceR, kemPub, kemCT, xPubI, xPubR []byte) []byte {
	msg := make([]byte, 0, len(rekeyProofInfo)+1+4+2*rekeyNonceSize+2*kem1024KeySize+2*x25519KeySize)
	msg = append(msg, rekeyProofInfo...)
	msg = append(msg, role)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], newEpoch)
	msg = append(msg, eb[:]...)
	msg = append(msg, nonceI...)
	msg = append(msg, nonceR...)
	msg = append(msg, kemPub...)
	msg = append(msg, kemCT...)
	msg = append(msg, xPubI...)
	msg = append(msg, xPubR...)
	h := hmac.New(sha512.New384, proofKey)
	h.Write(msg)
	return h.Sum(nil)[:rekeyProofSize]
}

// zeroizeRekeySt clears the secret material an in-flight exchange holds:
// the derived seed, the proof key, both nonces,
// the encapsulation ciphertext, the initiator's decapsulation key, and its
// encapsulation key. kemPub and nonceI ride along because an abandoned or
// killed exchange may hold them published-but-unused, and the erase rule is
// "no dropped secret keeps its bytes", not "only erase what a full exchange
// reached."
func zeroizeRekeySt(st *rekeySt) {
	if st == nil {
		return
	}
	zeroize(st.proofKey, st.newSeed, st.nonceR, st.kemCT, st.kemPub, st.nonceI, st.xPub, st.xPeerPub)
	st.proofKey, st.newSeed, st.nonceR, st.kemCT = nil, nil, nil, nil
	st.kemPub, st.nonceI = nil, nil
	st.xPub, st.xPeerPub = nil, nil
	st.dk = nil
	st.xPriv = nil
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
