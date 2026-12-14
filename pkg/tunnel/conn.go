package tunnel

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/deagy/burrow/pkg/expand"
)

var (
	// ErrFrameTooLarge is returned by Read when a frame exceeds maxFrame.
	ErrFrameTooLarge = errors.New("tunnel: frame too large")
	// ErrHandshake is returned when key confirmation fails.
	ErrHandshake = errors.New("tunnel: handshake key confirmation failed")
	// ErrProtocol signals a malformed control frame (e.g. an EOF frame with data).
	ErrProtocol = errors.New("tunnel: protocol violation")
	// ErrCipherFraming is returned when a cipher's ciphertext length disagrees
	// with the framed header length, so the stream is never desynchronized.
	ErrCipherFraming = errors.New("tunnel: cipher framing mismatch")
	// ErrWriteAfterEOF is returned by Write after CloseWrite has emitted a
	// successful (or partial) EOF frame. The peer's sticky EOF would otherwise
	// discard the frame silently.
	ErrWriteAfterEOF = errors.New("tunnel: write after EOF")
	// ErrTransportClosed is returned by Read/Write/CloseWrite after
	// CloseTransport has closed the underlying connection.
	ErrTransportClosed = errors.New("tunnel: transport closed")
	// ErrTruncated is returned by Read when the underlying transport ended
	// (cleanly or torn) without the peer first sending an authenticated EOF
	// frame: the DATA stream stopped early and the tail is unverifiable.
	// io.EOF from Read therefore means "authenticated end of stream" only.
	ErrTruncated = errors.New("tunnel: stream truncated: transport ended without EOF frame")
	// ErrKeyExhausted is returned (and kills the session) when the current
	// key has already sealed its hard per-key budget of frames. The budget
	// exists so a session that never rekeys cannot run past the point where
	// the random-nonce collision risk and the per-key usage bound stop being
	// theoretical: sealing is fail-closed, no frame goes out over the cap.
	// The counter is per key window per direction and resets at the send
	// switch. Honest scope note: on the unbound static-seed path (no
	// rekey) every session on the seed shares one key, so this counter bounds
	// only one connection's slice of the key's life; the cross-session budget
	// there is the ~2^32 random-nonce birthday bound documented on the aesgcm
	// policy. A nonce-bound session (bindDataKeysV3) owns its own key pair,
	// so its counter IS the whole per-session budget.
	ErrKeyExhausted = errors.New("tunnel: key seal budget exhausted")
)

const (
	// MaxFrame is the maximum framed ciphertext length a Conn accepts (16 MiB).
	// It is exported so CLI callers can derive a per-frame plaintext cap from
	// MaxFrame minus the cipher's Overhead().
	MaxFrame = 16 << 20 // 16 MiB
	// maxFrame is kept as the internal alias so existing code/tests compile.
	maxFrame  = MaxFrame
	nonceSize = 32
	macSize   = sha256.Size
	nameField = 8 // fixed-width field for the policy name
)

// Frame opcodes live in the 9th header byte, outside the ciphertext, so the
// Cipher interface stays pure (a policy never decrypts a control payload).
const (
	opData     byte = 0x00 // length counts the ct bytes that follow
	opEOF      byte = 0x01 // control: stream end; length MUST be cipher.Overhead()
	opRekey    byte = 0x02 // control: rekey message; sealed payload carries a subtype byte
	opRekeyAsk byte = 0x03 // control: server asks the client to rekey; empty sealed payload
	opPing     byte = 0x04 // control: keepalive probe; empty sealed payload
	opPong     byte = 0x05 // control: keepalive response; empty sealed payload

	// Handshake status bytes: the client sends an authenticated status, the server
	// sends an authenticated final status, and the client sends an authenticated
	// ack so both ends agree when a handshake field is corrupted in transit.
	handshakeOK   byte = 0x00
	handshakeFail byte = 0x01
)

// closeWriteTimeout is the fallback bound on the EOF-frame half of the send
// path when no write deadline is configured: standalone CloseWrite uses it
// only while writeTimeout is unset, and Close's graceful half always uses it.
// It bounds both the wait for the send slot and the EOF-frame write itself.
const closeWriteTimeout = 200 * time.Millisecond

// closeGraceTimeout bounds the WHOLE graceful half of Close — the EOF-frame
// write and the wait for admission and the send slot — with an independent
// timer. The socket deadline only reaches writers on transports with deadline
// support: a writer holding the send slot can overwrite the socket write
// deadline with its own (possibly far longer) write timeout before this one
// lands, and a Handshake parked on a read ignores write deadlines entirely, so
// Close could otherwise wait on state it does not control even though the
// send-slot wait itself is selectable. When this timer fires, Close runs the
// physical close anyway: the socket close releases every parked writer,
// reader, and handshake, which is the guarantee Close exists to provide.
const closeGraceTimeout = 2 * time.Second

const (
	// defaultHandshakeTimeout bounds Handshake on a net.Conn so a stuck peer
	// cannot block the caller forever.
	defaultHandshakeTimeout = 10 * time.Second
	// defaultControlTimeout bounds a keepalive/rekey-ask control write when
	// the caller supplied neither a ctx deadline nor a write deadline — the
	// same reason Handshake has one. Without it, Ping with a session ctx that
	// has no deadline would wait forever behind a parked writer on a stalled
	// peer, and a CLI whose keepalive tick never returns never reaches its
	// liveness check at all. It stays well under any dead-timeout the
	// keepalive loop derives, so a dropped ping costs one keepalive round,
	// not the session.
	defaultControlTimeout = 10 * time.Second
	// defaultDrainTimeout bounds oversized/malformed body drains on a net.Conn.
	defaultDrainTimeout = 2 * time.Second
	// defaultSealCap is the hard per-key seal budget: 2^31 frames sealed
	// under one key in one direction, after which sealing fails closed with
	// ErrKeyExhausted and the session dies. It sits a full factor of two
	// under the ~2^32 random-nonce bound the aesgcm policy documents, so a
	// session that never rekeys dies naming its exhaustion instead of
	// silently trading collision risk for uptime.
	defaultSealCap = uint64(1) << 31
	// handshakeInfo domain-separates the handshake MAC key from the data keys.
	handshakeInfo = "tunnel:handshake:v1"
	// handshakeVersionV3 is the first byte of the one-shot stdio tunnel
	// handshake in BOTH directions: the client opens with it, and the server's
	// reply repeats it (the client refuses any other value). A one-shot stdio
	// session authenticates no identity, so it keeps the v3 hello (the
	// handshake that binds its data keys to this exchange's nonces); an
	// authenticated daemon session speaks handshakeVersionV4 instead. A pre-v3
	// (v2) hello instead begins with the first byte of the fixed-width policy
	// name field — no policy name starts with 0x03 — so the very first byte
	// declares the version and there is no negotiation. A server refuses any
	// hello whose byte is not the one its session kind speaks, naming the
	// observed version and the required one.
	//
	// The v3 wire is the pre-v3 field layout with exactly two changes,
	// mirroring the auth-side fix for the same exposure:
	//
	//   - The server's reply grows: [version][name][serverNonce][mac2V3].
	//     serverNonce is a fresh 32-byte server liveness nonce, and mac2V3 =
	//     HMAC(key3, mac1 || serverName || serverNonce) binds it. The client
	//     requires the nonce to be non-zero and different from its own.
	//   - The confirmation key derives under handshakeInfoV3, so a pre-v3 and
	//     a v3 handshake over the same seed never share a MAC key.
	//
	// The status/final/ack frames keep their pre-v3 constructors and bind the
	// server nonce transitively through mac2V3. On confirmation success BOTH
	// ends also re-key the data cipher to keys bound to this exchange's
	// nonces (owner ruling 2026-12-06, paladin M-1): the session's direction
	// keys/pads expand from HKDF-Extract(salt = clientNonce || serverNonce,
	// IKM = seed) instead of the raw seed (see dataKeySeedV3 /
	// bindDataKeysV3), so a frame recorded from another session on a STATIC
	// seed no longer opens here and static otp stops repeating its pads.
	// Replay of a whole captured handshake still dies at the MAC gate, and the
	// explicit nonce check gives the client a positive liveness witness. The
	// pre-handshake epoch-0 data cipher derivation stays seed-only and
	// byte-identical.
	handshakeVersionV3 = 0x03
	// handshakeVersionV4 is the hello and reply version byte of the tunnel
	// handshake for an AUTHENTICATED daemon session — one whose identity was
	// confirmed by the post-quantum v4 auth exchange. The field layout, the
	// confirmation key domain (handshakeInfoV3), and the nonce-bound data keys
	// are identical to v3: the byte declares which session kind the hello
	// belongs to, and a server admits only the byte its session kind speaks.
	handshakeVersionV4 = 0x04
	// handshakeInfoV3 domain-separates the handshake MAC key (v3 and v4
	// hellos, which share it) from the data keys.
	handshakeInfoV3 = "burrow:handshake:v3"
)

// Conn is an encrypted, framed connection over any io.ReadWriter.
type Conn struct {
	// handshakeMu serializes Handshake against data reads/writes. One order
	// rules every lock on this Conn: handshakeMu, then readMu, then the send
	// slot. Handshake takes all three in that order and holds the direction
	// locks across the exchange, so no frame can interleave with the
	// handshake's name/nonce/MAC fields. Read, Write, and CloseWrite acquire
	// handshakeMu only briefly and ALWAYS BEFORE their direction lock, so a
	// data operation never holds a direction lock while waiting for
	// handshakeMu — the inversion that used to sit here (direction first,
	// handshakeMu second) put a Read holding readMu against a Handshake
	// holding handshakeMu, and that cycle is a permanent deadlock. Because
	// the brief handoff never happens under a direction lock, every
	// handshakeMu wait stays bounded even when a send parks on a synchronous
	// transport.
	handshakeMu sync.Mutex
	// readMu guards Read/readFrame; sendSlot guards the send path. Splitting
	// them lets Read and Write on the same Conn proceed concurrently:
	// bufio.ReadWriter already gives its Reader and Writer independent
	// internal mutexes, so a Read blocking on the synchronous pipe does not
	// starve a concurrent Write.
	readMu           sync.Mutex
	sendSlot         chan struct{} // one-slot semaphore: token present while a sender holds the send path
	closeMu          sync.Mutex    // guards the physical-close state only
	configMu         sync.RWMutex  // guards seed and timeout configuration
	raw              io.ReadWriter
	rw               *bufio.ReadWriter
	cipherName       string // handshake identity, captured at construction; never changes across rekeys and no cipher object is retained for it
	sendCipher       Cipher // seals frames; read/mutated only by the goroutine holding the send slot
	recvCipher       Cipher // opens frames; read/mutated only by the reader goroutine under readMu
	maxFrame         int
	isClient         bool
	seed             []byte
	buf              []byte // decrypted bytes pending from the current frame
	closer           io.Closer
	handshakeTimeout time.Duration
	drainTimeout     time.Duration
	readTimeout      time.Duration
	writeTimeout     time.Duration

	// eofSeen is set by Read when the peer sent an EOF frame; it is sticky so a
	// repeated Read keeps returning io.EOF (per the io.Reader contract). Once
	// it is set, the control pump (see startControlPump) takes over frame
	// reads so keepalive and rekey keep working on a half-closed stream.
	//
	// It is published ATOMICALLY and with a strict invariant: the publishing
	// Read holds readMu with c.buf empty (Read only reaches readFrame once the
	// buffer is drained), and after the EOF frame nothing ever appends user
	// plaintext again — the pump DROPS post-EOF DATA instead. So a later Read
	// may answer io.EOF from this flag BEFORE taking readMu, which is what
	// keeps a second Read from waiting behind the pump's life-long readMu
	// hold. All writes still happen under readMu; the atomic is for lock-free
	// visibility, not for a second writer.
	eofSeen atomic.Bool
	// streamEnd is the sticky end error set when the transport ended without
	// an authenticated EOF frame (ErrTruncated, possibly joined with
	// io.ErrUnexpectedEOF so io.ReadFull callers keep their partial-read
	// classification). Read keeps returning it after the first sighting.
	// Published with a first-wins CAS so the classification of a racing
	// death and teardown is decided exactly once, and Read may repeat the
	// decision before taking readMu. The publish sites are the read path
	// (which only reaches them with c.buf empty), the post-EOF pump (which
	// drops every DATA frame, so c.buf stays empty), and the write path's
	// terminal death (killTerminalWrite), which can publish while c.buf
	// still holds authenticated plaintext — so Read delivers that buffered
	// tail before returning the sticky verdict, and no decision ever strands
	// buffered plaintext. The drain never delays teardown: it skips the
	// post-EOF pump, which holds readMu for its whole life, exactly there.
	streamEnd atomic.Pointer[error]
	// pumpStarted guards the once-only control pump (guarded by readMu, the
	// only lock held when it is checked and set).
	pumpStarted bool
	// closeSent makes CloseWrite idempotent (a double Close must not emit two
	// EOF frames or return io.ErrClosedPipe).
	closeSent bool
	// closeErr records the result of the EOF write once closeSent is set. A
	// partial write is fatal: retrying would duplicate the header, so CloseWrite
	// returns the stored error instead of re-emitting the frame.
	closeErr error
	// closed guards the physical close so a second Close() or CloseTransport()
	// is a no-op and returns nil even over real TCP (where net.Conn.Close()
	// returns a non-ErrClosedPipe error on a double close). It is guarded by
	// closeMu, not the send slot, so CloseTransport can unblock Handshake.
	closed bool
	// closeResult remembers the first error any Close() path produced,
	// guarded by closeMu, so repeated
	// Close calls report the same first end instead of a later no-op's nil.
	closeResult error
	// frameOverhead is the cipher's byte overhead (0 for plain/otp, 28 for
	// aesgcm), cached at NewConn from Cipher.Overhead() so a maxFrame-bounded
	// caller can derive the per-frame plaintext budget. It is immutable for the
	// session's life: a rekey that would change the overhead fails closed.
	frameOverhead int
	// nc, when set, is the underlying net.Conn, used to bound the EOF-write
	// deadline so Close can't hang on a full synchronous pipe.
	nc net.Conn

	// --- Lifecycle state (rekey + keepalive) ---

	// policy and policyName let rekey rebuild a session cipher via
	// Policy.MakeFor with the same role. policyName is the REGISTRY KEY the
	// session was built with, pinned at construction: a registered constructor
	// may return a cipher whose Name() differs from its key (the registry
	// allows aliases), and rekey that resolves through Name() would silently
	// swap the implementation mid-session. policy may be nil for a Conn
	// built with the low-level NewConn; rekey then falls back to NewPolicy()
	// (built-in policies only) with the epoch-0 cipher's own name.
	policy     *Policy
	policyName string

	// statsMu guards the frame/key counters below. They are touched by both
	// the reader goroutine (opens, lastRecv) and writers (seals), and are
	// counted PER DIRECTION: each direction switches to the new key at its own
	// moment during a rekey, so one shared counter would bill (or erase)
	// frames against the wrong key window.
	statsMu              sync.Mutex
	framesSealedSinceKey uint64
	framesOpenedSinceKey uint64
	lastRecv             time.Time
	lastKeyChange        time.Time
	// sendSeq / recvSeq are the implicit per-direction sequence numbers
	// bound into the GCM AAD (header||seqBE64). They live in the Conn, not
	// in the cipher: a cipher shared between two same-role Conns (the
	// documented "stateless" AES instance pattern) carries no per-session
	// position, so connection B starts where connection A left off. The send
	// path holds these under the send slot; the receive path under readMu.
	sendSeq uint64
	recvSeq uint64
	// sealCap is the hard per-key seal budget checked before every seal
	// (defaultSealCap unless a test injects a smaller one). Guarded by
	// statsMu like the counter it bounds.
	sealCap uint64

	// rekeyMu guards the rekey state machine and the exported lifecycle
	// accessors. It never serializes frame I/O; the cipher switch points
	// happen under the send slot (send) or in the reader goroutine (recv).
	rekeyMu        sync.Mutex
	rekeyState     int
	rekeyEpoch     uint32
	rekeyBinder    [rekeyProofKeySize]byte
	rekeyCtx       *rekeySt
	rekeyErr       error // sticky session-death error (rekey failure / protocol)
	rekeyBinderSet bool
	onRekeyAsk     func()
	// rekeyAuthorize is the responder-side authorization hook consulted at the
	// top of every received rekey INIT (see SetRekeyAuthorize). Guarded by
	// rekeyMu like every other field of the rekey state machine.
	rekeyAuthorize func() error

	// rekeyChainSeed holds the seed of the session's current chained epoch:
	// the value the NEXT rekey mixes into its derivation as the final IKM
	// contribution. On a hybrid session pinned while the session seed is
	// alive, SetRekeySuite publishes the epoch-0 chain root here at pin time
	// (publishEpochZeroChainRoot), so the root survives the SetSeed(nil)
	// that production runs right after Handshake; on a 0x01 session, or a
	// hybrid pin taken with no seed held, the slot stays nil until the
	// session's first chained adoption fills it — and the first adoption
	// replaces whatever the slot held (the published root, or nothing) and
	// erases the replaced value in the same hand, so at most one superseded
	// epoch secret is ever alive. Guarded by rekeyMu, like the state machine
	// whose adoption events replace it.
	rekeyChainSeed []byte

	// handshakeDone and userTraffic gate SetRekeyBinder and Rekey.
	handshakeDone bool
	userTraffic   bool

	// transportDone is closed by CloseTransport so a Rekey waiting on its
	// REPLY wakes when the transport dies instead of running out its ctx.
	transportDone chan struct{}

	// closeCompleted is closed by CloseTransport once the underlying closer
	// ran: it publishes close COMPLETION, separate from the closed flag,
	// which marks close START. A second Close
	// that returns before the first caller's closer finished still lets an
	// observer wait for the real end.
	closeCompleted    chan struct{}
	closeCompletedRun sync.Once

	// The Conn-side volume-rekey policy, guarded
	// by statsMu like the frame counters it reads. volumeRekeyLimit is the
	// FramesSinceKey number past which a rekey is due (0 disables the check);
	// the crossing edge is detected inside the frame counters themselves, so
	// the check is scheduled by the session's own traffic, independent of any
	// caller-side keepalive cadence, and volumeAskDelivered keeps it to one
	// delivery per key window (both counters reset at the next key switch).
	volumeRekeyLimit   uint64
	volumeAskDelivered bool

	// roleCtor is the session's resolved, role-bound cipher constructor
	// captured at construction. Rekey rebuilds
	// every new epoch through it, so replacing a constructor in the Policy
	// afterwards cannot change what a live session rotates to.
	roleCtor roleCtor

	// epochBuiltIn records whether the epoch-0 cipher the low-level NewConn
	// wrapped is one of the package's own built-in policies ("plain", "otp",
	// "aesgcm"). The identity is captured at construction and never changes:
	// later rekey swaps replace sendCipher/recvCipher with freshly built
	// ciphers, and the rebuild paths (bindDataKeysV3, makeSessionCipher)
	// decide from the epoch-0 shape the session was built from. Reading the
	// mutable sendCipher instead would race the rekey writers, which switch
	// it under the send slot from their own goroutines.
	epochBuiltIn bool

	// v3Nonces holds the two handshake nonces that bound this session's
	// epoch-0 data keys, recorded by bindDataKeysV3 and nil when the session
	// is not bound ("plain", or a custom cipher the policy cannot
	// rebuild). Both nonces travel on the wire in the clear, so this is public
	// session data, not key material: it carries no zeroization duty. It is
	// retained because the seed alone no longer determines a v3 session's key
	// pair, and an observer that must reproduce those bytes (today, the
	// package's own raw-peer tests) otherwise has nowhere to read them from.
	v3Nonces struct{ client, server []byte }

	// handshakeV4, when set, declares this Conn an authenticated daemon
	// session: as client it opens the tunnel handshake with 0x04, and as
	// server it admits ONLY a 0x04 hello, refusing every other byte with a
	// named error. The daemon sets it on both ends of sessions whose auth
	// exchange completed under the post-quantum v4 handshake, so a one-shot
	// stdio session (the default) can never silently join an authenticated
	// session's hello, and an authenticated session can never downgrade to
	// the one-shot hello. Guarded by configMu like the rest of the
	// pre-handshake configuration.
	handshakeV4 bool

	// rekeySuiteFlags is the suite byte this session's rekeys derive and
	// encode under: 0x01 (ML-KEM only) or 0x02 (ML-KEM + X25519 hybrid). A
	// rekey message's shape and derivation follow this value on both planes,
	// and each side refuses a rekey frame whose width does not match its own
	// suite, so a 0x01 session cannot silently absorb a 0x02 rekey frame and
	// vice versa. The default (zero) is 0x01: the suite a session runs under
	// is decided by handshake selection, and until that selection lands every
	// session rekeys as ML-KEM only. Guarded by configMu like the rest of the
	// pre-handshake configuration.
	rekeySuiteFlags byte
}

// Overhead reports the session cipher's per-frame byte overhead, cached when the
// Conn was built. It lets a caller validate an MTU-derived plaintext budget
// against MaxFrame after the cipher exists.
func (c *Conn) Overhead() int {
	return c.frameOverhead
}

// LocalAddr reports the local address of the underlying net.Conn. It returns
// nil when the Conn wraps a generic io.ReadWriter (e.g. net.Pipe or a file).
func (c *Conn) LocalAddr() net.Addr {
	if c.nc == nil {
		return nil
	}
	return c.nc.LocalAddr()
}

// RemoteAddr reports the peer address of the underlying net.Conn. It returns
// nil when the Conn wraps a generic io.ReadWriter.
func (c *Conn) RemoteAddr() net.Addr {
	if c.nc == nil {
		return nil
	}
	return c.nc.RemoteAddr()
}

// NewConn wraps rw with the given cipher. isClient selects the handshake role.
func NewConn(rw io.ReadWriter, cipher Cipher, isClient bool) (*Conn, error) {
	if rw == nil {
		return nil, errors.New("tunnel: ReadWriter must not be nil")
	}
	if cipher == nil {
		return nil, errors.New("tunnel: cipher must not be nil")
	}
	var closer io.Closer
	if c, ok := rw.(io.Closer); ok {
		closer = c
	}
	conn := &Conn{
		raw:              rw,
		rw:               bufio.NewReadWriter(bufio.NewReader(rw), bufio.NewWriter(rw)),
		sendCipher:       cipher,
		recvCipher:       cipher,
		cipherName:       cipher.Name(),
		policyName:       cipher.Name(),
		maxFrame:         maxFrame,
		isClient:         isClient,
		closer:           closer,
		handshakeTimeout: defaultHandshakeTimeout,
		drainTimeout:     defaultDrainTimeout,
		sealCap:          defaultSealCap,
		transportDone:    make(chan struct{}),
		closeCompleted:   make(chan struct{}),
		sendSlot:         make(chan struct{}, 1),
	}
	// Capture the underlying conn (if any) so CloseWrite can bound the EOF-write
	// deadline, and cache the cipher's overhead for the maxFrame→plaintext budget.
	if nc, ok := rw.(net.Conn); ok {
		conn.nc = nc
	}
	conn.frameOverhead = cipher.Overhead()
	// Capture the epoch-0 built-in identity at construction: the rebuild paths
	// decide from this immutable field instead of reading the mutable
	// sendCipher, which rekey writers switch under the send slot from their
	// own goroutines.
	conn.epochBuiltIn = builtInPolicyCipher(cipher)
	return conn, nil
}

// SetSeed sets the shared seed used to derive the handshake key. The seed is
// copied so a caller that later mutates the input slice does not race the
// handshake key derivation. Replacing a seed erases the previous owned copy:
// the Conn owns every copy it has ever made, so
// the teardown rule "no dropped secret keeps its bytes" applies to replacements
// too, not only to the session's end. SetSeed is configuration: it runs before
// Handshake, like every caller in the CLI and the test suite.
func (c *Conn) SetSeed(seed []byte) {
	c.configMu.Lock()
	old := c.seed
	if seed == nil {
		c.seed = nil
	} else {
		owned := make([]byte, len(seed))
		copy(owned, seed)
		c.seed = owned
	}
	c.configMu.Unlock()
	// The clear runs after the unlock: seedValue hands out a copy, so no
	// caller can hold a reference into this array while it is erased.
	zeroize(old)
}

// SetHandshakeTimeout sets the Handshake deadline for a net.Conn. A zero value
// disables the deadline.
func (c *Conn) SetHandshakeTimeout(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.configMu.Lock()
	c.handshakeTimeout = d
	c.configMu.Unlock()
}

// SetDrainTimeout sets the read deadline for oversized/malformed body drains on
// a net.Conn. A zero value disables the deadline.
func (c *Conn) SetDrainTimeout(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.configMu.Lock()
	c.drainTimeout = d
	c.configMu.Unlock()
}

// SetReadTimeout sets the per-frame header/body read deadline for a net.Conn.
// A zero value disables it, preserving idle full-duplex streams.
func (c *Conn) SetReadTimeout(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.configMu.Lock()
	c.readTimeout = d
	c.configMu.Unlock()
}

// SetWriteTimeout sets the per-frame data write deadline for a net.Conn.
// A non-positive value disables it.
func (c *Conn) SetWriteTimeout(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.configMu.Lock()
	c.writeTimeout = d
	c.configMu.Unlock()
}

// SetHandshakeV4 declares this Conn an authenticated daemon session for the
// tunnel handshake: as client it sends the v4 hello byte, as server it admits
// only the v4 hello and refuses every other version byte with a named error.
// The daemon sets it on a session only after the post-quantum v4 auth exchange
// completed, so a one-shot stdio session never speaks the v4 hello and an
// authenticated session never speaks the v3 one. Call it after construction
// and before Handshake.
func (c *Conn) SetHandshakeV4(v4 bool) {
	c.configMu.Lock()
	c.handshakeV4 = v4
	c.configMu.Unlock()
}

func (c *Conn) handshakeV4Value() bool {
	c.configMu.RLock()
	defer c.configMu.RUnlock()
	return c.handshakeV4
}

// SetRekeySuite declares the suite this session's rekeys run under: 0x01
// (ML-KEM only) or 0x02 (ML-KEM + X25519 hybrid). A 0x02 rekey carries one
// X25519 public key in each of the INIT and REPLY messages, mixes the x25519
// shared secret into every epoch derivation, and chains each epoch's
// derivation to the previous epoch's seed; a 0x01 session rekeys exactly as
// an ML-KEM-only session always has, with no chained contribution. The suite
// is fixed with the handshake configuration — call it after construction and
// before Handshake, like SetHandshakeV4 — because both planes must agree on
// the rekey message widths before the first rekey frame is read, and any
// suite other than these two is refused rather than defaulted.
//
// Pinning 0x02 while the session seed is alive also publishes the epoch-0
// chain root into the chain slot (publishEpochZeroChainRoot): production
// erases the owned seed right after Handshake, and the first chained
// derivation must still chain from the epoch-0 root, so the slot — not the
// soon-to-be-erased seed field — has to hold it from pin time on. A 0x01
// pin never chains and publishes nothing; a pin taken while the seed is
// already gone publishes nothing either, leaving the pre-fix behavior.
func (c *Conn) SetRekeySuite(suite byte) error {
	switch suite {
	case rekeySuiteIDMLKEM, rekeySuiteIDHybrid:
	default:
		return fmt.Errorf("tunnel: rekey suite 0x%02x is not a suite this build derives", suite)
	}
	c.configMu.Lock()
	c.rekeySuiteFlags = suite
	c.configMu.Unlock()
	if suite == rekeySuiteIDHybrid {
		c.publishEpochZeroChainRoot()
	}
	return nil
}

// publishEpochZeroChainRoot copies the epoch-0 chain root — the session seed
// currently owned in c.seed — into the chain slot when a hybrid suite is
// pinned while the seed is still alive. This is the pre-existing-bug fix for
// the 2026-12-11 epoch-0 chain-root design: production installs the session
// seed at construction, pins the suite here, and erases the seed with
// SetSeed(nil) right after Handshake, so the first chained derivation's
// seed_N contribution had to survive in the slot that outlives the seed
// field. The published value is a fresh copy the slot owns, so SetSeed(nil)
// and retireOwnedSeed erase the seed field without touching it, and the
// first adoption replaces the published root and erases it in the same hand
// exactly as an adopted epoch's seed is replaced. The read and the write take
// their locks sequentially, never nested: SetRekeySuite is configuration —
// it runs before Handshake, where no derivation can be in flight — and
// nesting configMu under rekeyMu would invert the lock order every other
// path holds. The slot is published only while it is empty, so a session
// that already adopted a chained epoch keeps its adopted seed.
func (c *Conn) publishEpochZeroChainRoot() {
	root := c.seedValue()
	if len(root) == 0 {
		return
	}
	c.rekeyMu.Lock()
	if len(c.rekeyChainSeed) == 0 {
		c.rekeyChainSeed = root
	} else {
		// The slot already holds an adopted epoch's seed: the unused root
		// copy is erased here rather than dropped, so no unused secret keeps
		// its bytes.
		zeroize(root)
	}
	c.rekeyMu.Unlock()
}

// rekeySuite reports the suite this session's rekeys run under. The zero
// value of the configuration field means "nobody chose a suite", which is the
// ML-KEM-only session; every reader and builder of rekey frames goes through
// this accessor so no code path guesses.
func (c *Conn) rekeySuite() byte {
	c.configMu.RLock()
	defer c.configMu.RUnlock()
	if c.rekeySuiteFlags == 0 {
		return rekeySuiteIDMLKEM
	}
	return c.rekeySuiteFlags
}

// RekeySuite reports the suite this session's rekeys derive under, resolved
// from the configuration the way every frame builder resolves it. The runner
// uses it to verify that a session which agreed on a suite actually pinned its
// tunnel to that suite: the choice is otherwise invisible outside this package
// until the first rekey frame is built.
func (c *Conn) RekeySuite() byte { return c.rekeySuite() }

// seedValue returns a copy of the session seed: every caller keeps the bytes
// for as long as it needs them, while SetSeed replacement may erase the owned
// array at any time afterwards.
func (c *Conn) seedValue() []byte {
	c.configMu.RLock()
	defer c.configMu.RUnlock()
	return append([]byte(nil), c.seed...)
}

func (c *Conn) handshakeTimeoutValue() time.Duration {
	c.configMu.RLock()
	d := c.handshakeTimeout
	c.configMu.RUnlock()
	return d
}

func (c *Conn) drainTimeoutValue() time.Duration {
	c.configMu.RLock()
	d := c.drainTimeout
	c.configMu.RUnlock()
	return d
}

func (c *Conn) readTimeoutValue() time.Duration {
	c.configMu.RLock()
	d := c.readTimeout
	c.configMu.RUnlock()
	return d
}

func (c *Conn) writeTimeoutValue() time.Duration {
	c.configMu.RLock()
	d := c.writeTimeout
	c.configMu.RUnlock()
	return d
}

// isClosed reports the physical-close state under closeMu so Read/Write do not
// race CloseTransport.
func (c *Conn) isClosed() bool {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	return c.closed
}

// transportState maps an underlying I/O error to the session's recorded fatal
// when one exists — a peer death or a seal-budget kill records the cause as
// the fatal, and every later Close/CloseWrite/close-path error must report
// that truth, not the local sentinel. ErrTransportClosed is reserved for a
// transport that was closed with no death recorded: this process's own local
// Close/CloseTransport. This makes CloseTransport races deterministic instead of
// leaking io.ErrClosedPipe or a reset error. A sticky EOF is handled separately
// by Read.
func (c *Conn) transportState(err error) error {
	if f := c.fatal(); f != nil {
		return f
	}
	if se := c.streamEnd.Load(); se != nil {
		return *se
	}
	if c.isClosed() {
		return ErrTransportClosed
	}
	return err
}

// frameStage names where inside a frame the decoder was working when a
// transport read failed: the 9-byte header (length + opcode) or the frame
// body. It is part of the terminal-death message so an operator can tell a
// peer that died between frames from one that died mid-payload.
const (
	frameStageHeader = "header"
	frameStageBody   = "body"
)

// terminalTransportDeath reports whether err means the transport itself died,
// as opposed to merely stalling: the peer's close without an EOF frame
// (io.EOF), a torn frame (io.ErrUnexpectedEOF), a reset socket
// (syscall.ECONNRESET — how a killed peer's connection actually dies, with no
// FIN and no EOF frame), a closed pipe, or a kernel-level abort of the socket —
// ETIMEDOUT (the stack gave up retransmitting: the peer host is gone, which is
// how a dead tunnel reads with no keepalive answer), EHOSTUNREACH and
// ENETUNREACH (the route out is gone), and EPIPE (a write to a socket whose
// reader is gone). Anything else — above all this process's own read deadline
// (os.ErrDeadlineExceeded, a distinct value from ETIMEDOUT, so the liveness
// timeout stays a stall) — says the stream is slow, not dead.
//
// These classes carry the cause into the recorded truncation, so the session's
// close line says which of them happened instead of a bare "truncated".
func terminalTransportDeath(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed)
}

// noteReadFailure turns a transport-read error into the session's terminal
// truth and returns the error the reader must surface. n/want are the bytes
// consumed and the bytes requested, so the frame stage survives.
//
// The unchanged rule: a transport end exactly at a frame boundary with no EOF
// frame is ErrTruncated; a torn mid-frame read is ErrTruncated joined with
// io.ErrUnexpectedEOF so io.ReadFull callers' partial-record classification
// stays intact. A peer death outside those two shapes (a reset, a closed
// pipe) is truncation too — it carries the cause alongside ErrTruncated, plus
// the frame stage, because "the daemon RST mid-body" and "the session ended
// cleanly" must never read the same. clientSessionEnd checks ErrTruncated
// before ErrTransportClosed, so recording the truncation here is what stops
// our own teardown from reclassifying a peer's violent death as exit 0.
//
// Two rules make the decoder honest:
//   - A read that consumed PART of a frame desynchronized the stream
//     forever, even when the error itself is a retryable deadline. That
//     failure is recorded in streamEnd (sticky, naming the stage), so a
//     later read repeats the decision instead of re-reading the leftover
//     bytes as a phantom header.
//   - A deadline that consumed NOTHING AT THE HEADER left the stream at a
//     frame boundary: the error passes through untouched and the next read
//     keeps waiting. This is the liveness timeout every idle session rides;
//     it must never become terminal. A deadline that consumed nothing of the
//     BODY is NOT that case: the 9-byte header is
//     already gone, so the stream sits mid-frame and the next read would
//     decode body bytes as the next header. Only header-stage zero progress
//     may be retried; there is no saved decoder state to resume from.
//
// A death that is terminal is also published: kill records it as the fatal
// error and closes the transport (transportDone), so a Rekey parked on
// REPLY, or an op queued behind a dead socket, fails now instead of burning
// its deadline. Errors produced by our own teardown stay ErrTransportClosed
// (that error is reserved for local ends, and exit 0 with it).
//
// Callers hold readMu, which is the ownership discipline for streamEnd.
func (c *Conn) noteReadFailure(err error, stage string, n, want int) error {
	// The authenticated EOF frame already ended the DATA stream cleanly, so
	// a late transport close after it (the half-closed side tearing down) is
	// expected teardown, not truncation. A zero-progress header read is the
	// same shape — the liveness cadence — and passes through untouched. A
	// torn or desynchronized read after the EOF frame (partial frame, body
	// deadline with progress, or a reset mid-frame) is NOT teardown: the
	// decoder is desynchronized and the caller must see the terminal, so
	// it falls through to the ordinary classification and kill.
	if c.eofSeen.Load() {
		if n == 0 && stage == frameStageHeader &&
			(!terminalTransportDeath(err) ||
				errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed)) {
			return err
		}
	}
	if !terminalTransportDeath(err) && n == 0 && stage == frameStageHeader {
		return err
	}
	if c.isClosed() {
		return ErrTransportClosed
	}
	var joined error
	switch {
	case errors.Is(err, io.EOF):
		joined = ErrTruncated
	case errors.Is(err, io.ErrUnexpectedEOF):
		joined = errors.Join(ErrTruncated, io.ErrUnexpectedEOF)
	default:
		if n == 0 && stage == frameStageHeader {
			joined = errors.Join(ErrTruncated, err, errors.New("died at a frame boundary"))
		} else {
			joined = errors.Join(ErrTruncated, err,
				fmt.Errorf("partial %s: %d of %d bytes consumed before the transport failed", stage, n, want))
		}
	}
	end := joined
	c.streamEnd.CompareAndSwap(nil, &end) // first-wins: the first classification is the verdict
	// kill returns the error it published (the same value the caller already
	// holds as joined); the return is informational, never a new failure.
	_ = c.kill(joined)
	return joined
}

// NewConnWithPolicy builds the session cipher from policy/name/seed and then
// constructs a Conn whose handshake seed is the same seed. This is the safe
// constructor: NewConn is low-level and requires the caller to build the cipher
// from the same seed used for the handshake.
func NewConnWithPolicy(rw io.ReadWriter, policy *Policy, name string, seed []byte, isClient bool) (*Conn, error) {
	if policy == nil {
		return nil, errors.New("tunnel: policy must not be nil")
	}
	cipher, err := policy.MakeFor(name, seed, isClient)
	if err != nil {
		return nil, err
	}
	c, err := NewConn(rw, cipher, isClient)
	if err != nil {
		return nil, err
	}
	c.policy = policy
	// Pin the REGISTRY KEY, not cipher.Name(): an alias registered under one
	// key may build a cipher that reports another name, and rekey must rebuild
	// through this exact key so the session keeps the constructor it started
	// with. The handshake identity stays the cipher's own Name().
	c.policyName = name
	// Capture the RESOLVED constructor too, not just the name:
	// the earlier name pinning still re-consulted the mutable
	// registry at every rekey, and Register may replace a constructor under an
	// existing name — a shared-registry update would otherwise change what a
	// live session rotates to, including swapping the direction pads between
	// the two rebuilds of one exchange. The resolution mirrors MakeFor exactly
	// (role constructor when one is registered, plain constructor otherwise),
	// and MakeFor above already proved it exists and builds.
	c.roleCtor, _ = policy.lookupFor(name, isClient)
	c.SetSeed(seed)
	return c, nil
}

// handshakeAdmit performs the admission handoff: it acquires and releases
// handshakeMu with nothing done in between. The empty critical section IS the
// handoff — it waits out any in-flight handshake state change so admission is
// decided before the caller takes its direction lock (single order:
// handshakeMu → readMu → send slot). Every acquirer of a direction lock in the
// package calls this BEFORE taking it: Read, Write, CloseWrite, the control
// writer sendEmptyControl, the rekey write sites, and the responder's REPLY
// writer. The last control-path exceptions are closed:
// Ping/RekeyAsk and the rekey writes once took the send path first and ran the handoff
// inside it, which inverts the order against a Handshake holding handshakeMu
// and waiting for the send slot — a mutex cycle a socket close cannot break.
func (c *Conn) handshakeAdmit() {
	c.handshakeMu.Lock()
	defer c.handshakeMu.Unlock()
}

// slotToken is the single value that circulates through sendSlot. The slot
// holds it while a sender owns the send path; releasing returns it.
var slotToken = struct{}{}

// acquireSendSlot takes the send slot — the last step of the Conn's single
// lock order (handshakeMu → readMu → send slot) — and reports whether the
// caller now owns the send path. Unlike the mutex it replaces, the wait is
// selectable: it ends when the slot frees, when ctx is done, or when wait
// elapses (wait <= 0 disables the time bound). Callers that own the slot must
// release it on every exit path. A caller that selects the slot at the same
// instant its ctx ends may own it with ctx already done; that is just an
// acquisition that raced cancellation, and the caller's socket deadline (if
// any) still bounds the write.
func (c *Conn) acquireSendSlot(ctx context.Context, wait time.Duration) bool {
	var timeout <-chan time.Time
	if wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case c.sendSlot <- slotToken:
		return true
	case <-ctx.Done():
		return false
	case <-timeout:
		return false
	}
}

// releaseSendSlot returns the slot token. Call only after a successful
// acquireSendSlot (or the non-blocking send in answerPing).
func (c *Conn) releaseSendSlot() { <-c.sendSlot }

// sendPathBusy classifies a send-path wait that ran out of its bound while
// another writer held the slot. It reports the same deadline-exceeded class a
// socket write returns when it expires against the write deadline, so callers
// (and the CLI's exit classification) already know this error: bounded means
// bounded, whichever side of the send path timed out.
func sendPathBusy() error {
	return fmt.Errorf("tunnel: send path still busy at deadline: %w", os.ErrDeadlineExceeded)
}

// controlSendBounds returns the timer bound for the send-slot acquire and the
// effective cap for the control write itself. When the caller's ctx deadline
// is the tightest constraint the acquire timer stays OFF (0) and ctx.Done()
// alone ends the wait: an equal ctx and timer would expire in the same
// instant and select would choose arbitrarily which deadline error to
// report. With no ctx deadline the configured write deadline governs, and
// with neither, defaultControlTimeout bounds the op so the caller's liveness
// check always becomes reachable.
func (c *Conn) controlSendBounds(ctx context.Context) (slotWait, writeBound time.Duration) {
	wt := c.writeTimeoutValue()
	if d, ok := ctx.Deadline(); ok {
		if until := time.Until(d); wt <= 0 || until <= wt {
			return 0, until
		}
		return wt, wt
	}
	if wt > 0 {
		return wt, wt
	}
	return defaultControlTimeout, defaultControlTimeout
}

// The sequence-bound AAD every frame carries through the Conn (both
// directions) is built by seqAAD — the frame header followed by the direction's
// sequence number, big-endian. The chosen contract: the sequence counter is
// the Conn's own; the AAD is passed to the cipher's public Encrypt/Decrypt as
// the aad argument, and any cipher that authenticates its aad gets full
// ordering without needing to advertise a private capability. Ciphers that
// ignore aad (plain, otp, third-party) are unaware of sequence binding by
// construction — no private seqBinder fallback, no silent header-only AAD:
// the aad travels the public parameter, and a cipher that cannot or will not
// authenticate it is visible at the handshake by its documented contract.
//
// padStager is implemented by stateful ciphers whose Encrypt advances a
// continuous pad (otp). The Conn snapshots the outgoing pad before a
// nonempty seal and rolls it back when the frame fails to reach the
// transport, so a zero-progress write leaves the pad exactly where the peer
// last saw it and a retry seals at the same position. Stateless ciphers
// (aesgcm, plain, third-party) do not implement it.
type padStager interface {
	padSnapshot() *expand.Keystream
	padRollback(snap *expand.Keystream)
}

// sealFrame seals pt under the frame header with the send cipher, binding the
// implicit Conn-owned sequence number in the AAD. The returned commit
// advances the Conn's send sequence and must be called exactly once, after
// the assembled frame has fully reached the socket.
func sealFrame(c *Conn, sc Cipher, pt, hdr []byte) (ct []byte, commit func(), err error) {
	seq := c.sendSeq
	ct, err = sc.Encrypt(pt, seqAAD(hdr, seq))
	if err != nil {
		return nil, nil, err
	}
	return ct, func() {
		if c.sendSeq == seq {
			c.sendSeq++
		}
	}, nil
}

// openFrame opens one frame body with the receive cipher, binding the AAD to
// the Conn's current receive sequence. A successful open advances the counter.
func openFrame(c *Conn, sc Cipher, ct, hdr []byte) ([]byte, error) {
	seq := c.recvSeq
	pt, err := sc.Decrypt(ct, seqAAD(hdr, seq))
	if err != nil {
		return nil, err
	}
	if c.recvSeq == seq {
		c.recvSeq++
	}
	return pt, nil
}

// chargeSeal is the fail-closed per-key seal cap, charged BEFORE the seal
// attempt: each invocation of Encrypt on the send path — data frame, control
// frame, EOF frame, failed or zero-progress write — consumes one unit of the
// current key's budget, independently of the sequence number and of
// frame-commit counters. Once the window is exhausted, no further seal is
// made and the session dies naming ErrKeyExhausted instead of running past
// the advertised per-key bound. Callers hold the send slot.
func (c *Conn) chargeSeal() error {
	c.statsMu.Lock()
	used, limit := c.framesSealedSinceKey, c.sealCap
	if limit != 0 && used >= limit {
		c.statsMu.Unlock()
		return c.kill(fmt.Errorf("%w: %d frames sealed under this key (cap %d)", ErrKeyExhausted, used, limit))
	}
	c.framesSealedSinceKey++
	crossed := c.volumeCrossedLocked()
	c.statsMu.Unlock()
	if crossed {
		c.deliverVolumeRekeyAsk()
	}
	return nil
}

// authDeath ends the session on an AEAD open failure. A frame that does not
// open at the expected sequence position under the current key means the
// stream is desynchronized beyond recovery, so the death is fail-closed (kill)
// and the frame is never skipped: there is no continue-after-auth-failure.
// An EOF frame that fails to open is additionally a truncation — the
// authenticated end of stream the strict-EOF contract reserves io.EOF for did
// NOT arrive at this position (the drop-tail attack: the attacker deletes the
// last data frames and forwards the genuine EOF, which then opens at a
// sequence position that is not its own). ErrTruncated rides with the auth
// failure and is published as the sticky stream end, so Read and every later
// read report the exit-1 truncation class instead of a clean io.EOF.
func (c *Conn) authDeath(err error, eofPosition bool) error {
	if !eofPosition {
		return c.kill(err)
	}
	joined := errors.Join(ErrTruncated, err)
	end := joined
	c.streamEnd.CompareAndSwap(nil, &end) // first-wins sticky classification
	return c.kill(joined)
}

// Read implements io.Reader: it returns the plaintext of the next data frame.
// Control frames (rekey, rekey-ask, ping, pong) are dispatched internally and
// never surface to the caller, so a Read either returns user bytes, io.EOF, or
// an error. io.EOF means the peer sent an authenticated EOF frame: a transport
// close without one is ErrTruncated (strict close semantics). Once the EOF
// frame was seen, a background pump keeps reading and dispatching control
// frames until the transport closes, so a half-closed session stays alive. A
// terminal death delivers any still-buffered authenticated plaintext before the
// sticky error, so no read strands bytes the peer already sent.
func (c *Conn) Read(p []byte) (int, error) {
	// Admission happens BEFORE the direction mutex, in the Conn's single lock
	// order (handshakeMu → readMu → send slot): a data op never holds a
	// direction lock while waiting for handshakeMu, so a handshake queued
	// behind an in-flight frame and a frame queued behind a handshake cannot
	// deadlock against each other. The exchange still holds both
	// direction locks end to end, so a frame that passes admission here can
	// only reach the wire after the handshake has released them — no frame
	// ever interleaves with the handshake's fields.
	c.handshakeAdmit()
	// End-of-stream fast path: the terminal classification and the sticky
	// EOF are both published atomically, so a repeated Read returns the
	// verdict WITHOUT waiting behind readMu — which the post-EOF control
	// pump holds for the whole life of the half-closed session. A recorded
	// terminal outranks the clean-end verdict: the stream died (torn or
	// desynchronized), and a caller must see that rather than a sticky io.EOF
	// on a socket that is not whole. Skipping markUserTraffic here is
	// deliberate: an end-of-stream poll is not traffic.
	if se := c.streamEnd.Load(); se != nil {
		// A terminal death published by the WRITE side (killTerminalWrite)
		// can leave authenticated plaintext buffered: the caller's last Read
		// may have consumed only part of a frame before the death. Deliver
		// that tail before the sticky verdict — the bytes are already
		// authenticated and paid for. The drain runs only when the read pump
		// never started: post-EOF the pump holds readMu for its whole life
		// and drops every DATA frame, so c.buf is empty there and blocking on
		// readMu would delay teardown for nothing. Pre-EOF no pump exists, so
		// the drain waits behind concurrent readers alone and never delays
		// teardown.
		if !c.eofSeen.Load() {
			c.readMu.Lock()
			if len(c.buf) > 0 {
				n := copy(p, c.buf)
				c.buf = c.buf[n:]
				c.readMu.Unlock()
				return n, nil
			}
			c.readMu.Unlock()
		}
		return 0, *se // sticky: the first classification is the last verdict
	}
	if c.eofSeen.Load() {
		return 0, io.EOF // sticky: repeated Reads keep returning EOF
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.markUserTraffic()
	if len(c.buf) == 0 {
		if c.eofSeen.Load() {
			return 0, io.EOF // sticky: repeated Reads keep returning EOF
		}
		if se := c.streamEnd.Load(); se != nil {
			return 0, *se // sticky: transport ended with no EOF frame
		}
		if err := c.fatal(); err != nil {
			return 0, err
		}
		if c.isClosed() {
			return 0, ErrTransportClosed
		}
		if _, err := c.readFrame(); err != nil {
			if c.eofSeen.Load() {
				// The DATA stream ends here, but the transport does not:
				// hand the frame reader to the control pump so pongs and
				// rekey frames keep being dispatched while the peer (or our
				// own writer) finishes the session. Without this, a
				// half-closed side stops answering pings and invents a
				// liveness timeout against a healthy peer.
				c.startControlPump()
				return 0, io.EOF
			}
			// A terminal transport death is already decided and sticky:
			// noteReadFailure classified it (a boundary end is
			// ErrTruncated, a torn frame joins io.ErrUnexpectedEOF), recorded
			// it in streamEnd, and published it to parked control ops, so
			// both this Read and the control pump return the same truth.
			// Anything still unclassified here is a live-session error: a
			// protocol kill's fatal, or a transport-state race.
			if se := c.streamEnd.Load(); se != nil {
				return 0, *se
			}
			if ferr := c.fatal(); ferr != nil {
				return 0, ferr
			}
			return 0, c.transportState(err)
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

// startControlPump launches, at most once, the goroutine that keeps reading
// and dispatching control frames after the peer's authenticated EOF frame
// ended the DATA stream. It runs only from Read after eofSeen was set, so the
// once-only guard needs no lock beyond readMu, which the caller holds.
func (c *Conn) startControlPump() {
	if c.pumpStarted {
		return
	}
	c.pumpStarted = true
	go c.controlPump()
}

// controlPump drains the transport for control frames after the DATA stream
// ended (only data reads end at EOF): it holds readMu for its whole life and
// reuses the exact dispatch Read uses — ping is answered through answerPing's
// TryLock hand-off, rekey frames run the state machine — so the pump itself
// never issues an unbounded blocking write from the read path. It stays alive
// through the states that do not mean the control channel is gone: a header
// read that timed out having consumed nothing (the idle liveness cadence every
// half-closed session rides — retiring the pump there would stop answering
// keepalives) and a DATA frame the peer sends after
// we declared the stream finished (dropped: the sticky io.EOF is the
// contract). An unrecorded framing violation (a forged or desynchronized frame
// reaching the pump) kills the session instead of exiting silently, so the
// fatal is recorded and Close reports non-nil; deaths already recorded by
// kill, drainFailure, authDeath, or noteReadFailure keep their first-wins
// classification and exit through the default branch. It exits when the
// transport actually closes; the close itself is published by whoever killed
// the session (or by the host's Close), never by the pump — a peer closing the
// socket after its EOF frame is the normal end of a half-closed session and
// must not turn the host's own Close into a transport-death close (a pinned
// packet-plane close line covers exactly this); after the pump exits a caller's
// Read resumes under readMu and keeps returning the sticky terminal status.
func (c *Conn) controlPump() {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		_, err := c.readFrameOnce()
		switch {
		case errors.Is(err, errControlConsumed):
			continue
		case err == nil:
			// DATA after the DATA stream ended: drop it and keep the control
			// channel alive for the frames that follow it.
			c.buf = nil
			continue
		case c.streamEnd.Load() == nil && !c.isClosed() && errors.Is(err, os.ErrDeadlineExceeded):
			// A header deadline, consumed nothing, nothing terminal recorded:
			// a timer, not an error. Retry the read.
			continue
		case c.fatal() == nil && c.streamEnd.Load() == nil && !c.isClosed() &&
			(errors.Is(err, ErrProtocol) || errors.Is(err, ErrFrameTooLarge)):
			// An unrecorded framing violation reached the pump: the frame
			// contract broke (unknown opcode, malformed EOF or control frame,
			// oversized length) and nothing terminal has been recorded yet.
			// The stream is forged or desynchronized, so kill the session:
			// the fatal is recorded and Close reports it, instead of the pump
			// exiting silently behind a sticky io.EOF. Deaths that were
			// already recorded (drain failures, protocol kills, auth death,
			// transport deaths) fall through to the default branch and keep
			// their first-wins classification.
			_ = c.kill(err)
			return
		default:
			// Death ends the pump silently, exactly as before: a client that
			// sent its EOF frame and then closed the socket is the NORMAL
			// end of a post-EOF pump, and closing the transport from here
			// would flip the host's own Close() to ErrTransportClosed and
			// append an err= field the pinned packet-plane close line does
			// not allow. Violent deaths still die through kill, which owns
			// the publish.
			return
		}
	}
}

// readFrame reads and dispatches frames until one yields user-visible state:
// decrypted user bytes in c.buf, a stream EOF, or an error. Control frames
// (opRekey, opRekeyAsk, opPing, opPong) are consumed and dispatched internally,
// so they never surface to the caller's Read.
func (c *Conn) readFrame() (int, error) {
	for {
		n, err := c.readFrameOnce()
		if errors.Is(err, errControlConsumed) {
			continue
		}
		return n, err
	}
}

// errControlConsumed is an internal sentinel returned by readFrameOnce when a
// control frame was fully consumed and dispatched without error.
var errControlConsumed = errors.New("tunnel: control frame consumed")

// readFrameOnce reads one 9-byte header (8-byte big-endian length + 1 opcode),
// then the frame body. A DATA frame (opData) carries len(ct) ciphertext bytes;
// the control frames opEOF/opRekeyAsk/opPing/opPong have an authenticated
// empty-plaintext payload (length = frameOverhead) except opRekey, whose sealed
// payload carries a subtype byte and message fields. The length counts only
// the bytes after the opcode, so it still means len(ct) and the
// ErrFrameTooLarge drain at the bottom stays correct.
func (c *Conn) readFrameOnce() (int, error) {
	readTimeout := c.readTimeoutValue()
	if c.nc != nil && readTimeout > 0 {
		_ = c.nc.SetReadDeadline(time.Now().Add(readTimeout))
		defer func() { _ = c.nc.SetReadDeadline(time.Time{}) }()
	}
	var hdr [9]byte
	if n, err := io.ReadFull(c.rw, hdr[:]); err != nil {
		return 0, c.noteReadFailure(err, frameStageHeader, n, len(hdr))
	}
	length := binary.BigEndian.Uint64(hdr[:8])
	op := hdr[8]
	// Check the length before allocating so a peer can't force a huge
	// allocation with a malicious 64-bit length field (framing DoS).
	if length > uint64(c.maxFrame) {
		// Drain the oversized payload so the peer's Write/Flush can complete
		// instead of blocking forever on the synchronous pipe. The drain is
		// counted with int64, so lengths above math.MaxInt64 are not fully
		// drained: the caller must close and retry on a fresh stream.
		if err := c.drainOversized(length); err != nil {
			return 0, c.drainFailure(ErrFrameTooLarge, err)
		}
		return 0, ErrFrameTooLarge
	}
	// readBody reads the declared body and records receipt for liveness
	// (lastRecv) before decryption, so a frame that fails authentication still
	// proves the peer was reachable.
	readBody := func() ([]byte, error) {
		if c.nc != nil && readTimeout > 0 {
			_ = c.nc.SetReadDeadline(time.Now().Add(readTimeout))
		}
		ct := make([]byte, length)
		if n, err := io.ReadFull(c.rw, ct); err != nil {
			return nil, c.noteReadFailure(err, frameStageBody, n, len(ct))
		}
		c.markRecv()
		return ct, nil
	}
	switch op {
	case opEOF:
		if length != uint64(c.frameOverhead) {
			// Drain the declared body before returning ErrProtocol so a retried
			// read starts at the next frame boundary. length <= maxFrame here.
			// A FAILED drain means that boundary never arrived: drainFailure
			// keeps the protocol error at the front of the chain and records
			// the stream terminal so no later read can retire the session as a
			// clean end.
			if err := c.drainBody(length); err != nil {
				return 0, c.drainFailure(ErrProtocol, err)
			}
			return 0, fmt.Errorf("%w: EOF frame length %d, want %d", ErrProtocol, length, c.frameOverhead)
		}
		ct, err := readBody()
		if err != nil {
			return 0, err
		}
		pt, err := openFrame(c, c.recvCipher, ct, hdr[:])
		if err != nil {
			// An EOF frame that does not open at this sequence position is a
			// truncation, not a skippable frame: the authenticated stream end
			// never arrived here (see authDeath).
			return 0, c.authDeath(err, true)
		}
		c.countFrameOpened()
		if len(pt) != 0 {
			return 0, fmt.Errorf("%w: EOF frame carried %d plaintext bytes", ErrProtocol, len(pt))
		}
		// Publishing EOF is the atomic sticky decision (see the field
		// invariant): this call only ever runs with c.buf empty, and the
		// pump drops all post-EOF DATA, so no buffered plaintext can be
		// stranded behind the verdict a lock-free Read takes from it.
		c.eofSeen.Store(true)
		return 0, io.EOF
	case opData:
		ct, err := readBody()
		if err != nil {
			return 0, err
		}
		pt, err := openFrame(c, c.recvCipher, ct, hdr[:])
		if err != nil {
			// A DATA frame that fails to open (tampered body, wrong sequence
			// position, replay) kills the session: skipping it would silently
			// corrupt the byte stream the next frames continue.
			return 0, c.authDeath(err, false)
		}
		c.countFrameOpened()
		c.buf = pt
		return len(pt), nil
	case opRekey:
		ct, err := readBody()
		if err != nil {
			return 0, err
		}
		pt, err := openFrame(c, c.recvCipher, ct, hdr[:])
		if err != nil {
			// A rekey frame that does not open under the current key is a
			// protocol failure the peer cannot recover from either: die.
			return 0, c.kill(err)
		}
		c.countFrameOpened()
		if err := c.handleRekeyPayload(pt); err != nil {
			return 0, err
		}
		return 0, errControlConsumed
	case opRekeyAsk, opPing, opPong:
		if length != uint64(c.frameOverhead) {
			if err := c.drainBody(length); err != nil {
				return 0, c.drainFailure(ErrProtocol, err)
			}
			return 0, c.kill(fmt.Errorf("%w: control frame 0x%02x length %d, want %d", ErrProtocol, op, length, c.frameOverhead))
		}
		ct, err := readBody()
		if err != nil {
			return 0, err
		}
		pt, err := openFrame(c, c.recvCipher, ct, hdr[:])
		if err != nil {
			return 0, c.kill(err)
		}
		c.countFrameOpened()
		if len(pt) != 0 {
			return 0, c.kill(fmt.Errorf("%w: control frame 0x%02x carried %d plaintext bytes", ErrProtocol, op, len(pt)))
		}
		switch op {
		case opPing:
			c.answerPing()
		case opRekeyAsk:
			c.rekeyMu.Lock()
			fn := c.onRekeyAsk
			c.rekeyMu.Unlock()
			if fn != nil {
				fn()
			}
		}
		return 0, errControlConsumed
	default:
		// Drain the declared body so an ErrProtocol retry remains aligned.
		if err := c.drainBody(length); err != nil {
			return 0, c.drainFailure(ErrProtocol, err)
		}
		return 0, fmt.Errorf("%w: unknown opcode 0x%02x", ErrProtocol, op)
	}
}

// answerPing schedules a pong for a received ping WITHOUT parking the reader:
// the write runs on a one-shot goroutine that takes the send slot only when it
// is immediately available (non-blocking send). A reader that blocks on a
// transport write stops draining the peer, and on a synchronous (or
// buffer-full) transport that parks the exchange outright: the peer's own
// inline control writer — its REPLY mid-rekey, or its pong under a crossing
// ping storm — is waiting for THIS reader to read — that cross-write deadlock
// is real.
// During the initiator's own rekey exchange the send path is briefly frozen
// and the pong is dropped instead; a dropped pong costs at most one keepalive
// round, and the CLI dead-tunnel detection has slack for it. The pong write
// itself is bounded by the configured write deadline (defaultControlTimeout
// when unset) so a parked pong can neither wedge forever nor hold the send
// slot past its bound.
func (c *Conn) answerPing() {
	go func() {
		select {
		case c.sendSlot <- slotToken:
		default:
			return
		}
		defer c.releaseSendSlot()
		bound := c.writeTimeoutValue()
		if bound <= 0 {
			bound = defaultControlTimeout
		}
		var deadline time.Time
		if c.nc != nil {
			deadline = time.Now().Add(bound)
		}
		_ = c.writeControlAt(deadline, opPong, nil)
	}()
}

// Write implements io.Writer: it encrypts p and writes one frame.
func (c *Conn) Write(p []byte) (int, error) {
	// Same single lock order as Read: handshakeMu first (brief handoff), then
	// the send slot. A writer queued behind a long send therefore never holds
	// handshakeMu while waiting for the send slot, which is what used to
	// deadlock it against an in-flight Handshake. The slot wait carries the
	// configured write deadline — unbounded when writeTimeout is 0, the same
	// deadline-less semantics the socket write itself has — and a wait that
	// runs out returns the same deadline-exceeded class the socket write
	// would have reported.
	writeTimeout := c.writeTimeoutValue()
	c.handshakeAdmit()
	if !c.acquireSendSlot(context.Background(), writeTimeout) {
		return 0, sendPathBusy()
	}
	defer c.releaseSendSlot()
	c.markUserTraffic()
	if err := c.fatal(); err != nil {
		return 0, err
	}
	if c.isClosed() {
		return 0, ErrTransportClosed
	}
	if c.closeSent {
		return 0, ErrWriteAfterEOF
	}
	// The header plus the Conn-owned sequence number is the AAD for every
	// cipher that authenticates it (aesgcm); plain/otp ignore it. Reject a
	// cipher whose ciphertext length disagrees before writing, rather than
	// desynchronizing the receiver.
	if err := c.chargeSeal(); err != nil {
		return 0, err
	}
	hdrLen := len(p) + c.frameOverhead
	if hdrLen > c.maxFrame {
		return 0, ErrFrameTooLarge
	}
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(hdrLen))
	hdr[8] = opData
	// Stage the stateful outgoing pad across the seal: nothing is committed
	// (the pad is restored, the sequence position is held by the commit
	// closure) until the full frame reaches the transport, so a zero-progress
	// retry re-seals at exactly the position the peer still expects. This is
	// the documented choice for a stateful cipher with a continuous pad —
	// a terminal-on-zero-progress rule would forgo the retry the AES path
	// keeps; staging keeps the stream honest and the retry meaningful.
	var padSnap *expand.Keystream
	if len(p) > 0 {
		if stager, ok := c.sendCipher.(padStager); ok {
			padSnap = stager.padSnapshot()
		}
	}
	// The snapshot is staging state: once this write attempt is over —
	// committed, rolled back, or abandoned on a seal error — nothing reads
	// the captured pad position again, so its copies of the stream's seed,
	// chaining state, and pending pad block must not outlive the attempt in
	// heap memory. Release is nil-safe and idempotent, and the rollback path
	// releases first: Restore copies OUT of the snapshot, so erasing it
	// after the restore costs nothing.
	defer padSnap.Release()
	ct, commit, err := sealFrame(c, c.sendCipher, p, hdr[:])
	if err != nil {
		return 0, err
	}
	if len(ct) != hdrLen {
		return 0, fmt.Errorf("%w: ciphertext %d bytes, want %d", ErrCipherFraming, len(ct), hdrLen)
	}
	if c.nc != nil && writeTimeout > 0 {
		_ = c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
		defer func() { _ = c.nc.SetWriteDeadline(time.Time{}) }()
	}
	frame := make([]byte, 0, len(hdr)+len(ct))
	frame = append(frame, hdr[:]...)
	frame = append(frame, ct...)
	n, werr := c.writeRawFrame(frame, commit)
	if werr != nil {
		// Zero progress, nonempty payload: the retry must re-seal at the same
		// pad position — roll the staged pad back and return the retryable
		// error. A full frame with an accompanying writer error reports the
		// whole payload as accepted (the stream is at the frame boundary).
		if n == 0 && padSnap != nil {
			if stager, ok := c.sendCipher.(padStager); ok {
				stager.padRollback(padSnap)
			}
		}
		if n == len(frame) {
			return len(p), werr
		}
		return 0, werr
	}
	return len(p), nil
}

// killTerminalWrite classifies a transport death observed on the send side the
// way the read side does: the session dies fail-closed with
// errors.Join(ErrTruncated, cause, "died on write"), recorded sticky in
// streamEnd so later reads and CloseWrite classify the same. Killing here —
// not just returning an error — is what wakes a parked reader/rekey and makes
// the session's death sticky, exactly like a read-side death.
func (c *Conn) killTerminalWrite(werr error) error {
	joined := errors.Join(ErrTruncated, werr, errors.New("died on write"))
	end := joined
	c.streamEnd.CompareAndSwap(nil, &end)
	return c.kill(joined)
}

// writeRawFrame writes one assembled frame (header || ciphertext) straight to
// the raw transport — never the shared bufio.Writer, whose error is sticky: a
// single socket timeout used to poison every later Write/Flush/Ping/Rekey for
// the life of the Conn while the session stayed "alive" with a dead send
// direction (and the eventual Close could no longer emit the EOF frame, so the
// peer classified the session truncated). The rules are the read side's
// honesty applied to the send path:
//
//   - n == len(frame): the frame is fully on the wire. commit() consumes the
//     sequence number and any accompanying writer error is reported with the
//     session intact (the full frame is accepted and counted; only the
//     returned error rides along).
//   - 0 < n < len(frame): the stream is desynchronized forever — the frame
//     cannot be re-sent without duplicating its header — so the session dies
//     classified, naming the partial write with n/len.
//   - n == 0: nothing was emitted, so nothing is committed: the error (a
//     timeout, a full send queue) returns with the session intact and the
//     write retryable at the same sequence position.
//
// Returns the bytes emitted alongside the error so the caller can distinguish
// a fully accepted frame (with a writer error) from an incomplete one.
// Callers hold the send slot; the deadline (if any) is already armed.
func (c *Conn) writeRawFrame(frame []byte, commit func()) (int, error) {
	n, werr := c.raw.Write(frame)
	if n == len(frame) {
		commit()
		if werr != nil {
			return n, c.transportState(werr)
		}
		return n, nil
	}
	if n > 0 {
		if werr == nil {
			werr = io.ErrShortWrite
		}
		if terminalTransportDeath(werr) && !c.isClosed() && !c.eofSeen.Load() {
			return n, c.killTerminalWrite(werr)
		}
		return n, c.kill(fmt.Errorf("tunnel: partial %d/%d frame write: %w", n, len(frame), werr))
	}
	if werr != nil {
		if terminalTransportDeath(werr) && !c.isClosed() && !c.eofSeen.Load() {
			return n, c.killTerminalWrite(werr)
		}
		return n, c.transportState(werr)
	}
	return n, fmt.Errorf("tunnel: %w: frame wrote 0/%d bytes", io.ErrShortWrite, len(frame))
}

// CloseWrite signals end-of-stream to the peer (tunnel-layer EOF) without
// closing the transport, so this side can keep reading. It is idempotent.
// Standalone CloseWrite follows data-write deadline semantics: the
// configured write deadline bounds both the wait for the send slot and the
// EOF-frame write. With no deadline configured the wait and the write are
// unbounded, exactly like a data Write. closeWriteTimeout is the bound of
// Close's graceful half only — never of a standalone CloseWrite.
func (c *Conn) CloseWrite() error {
	return c.closeWriteWithin(c.writeTimeoutValue())
}

// closeWriteWithin is CloseWrite with the bound passed in, so Close's
// graceful half keeps its own tighter 200 ms while a standalone CloseWrite
// honors the session's write deadline.
func (c *Conn) closeWriteWithin(bound time.Duration) error {
	// Handshake admission before the send slot, as in Read and Write
	// (single order handshakeMu → send slot). A queue behind a parked
	// writer is bounded by bound: the wait either ends with ownership of
	// the send path or with the same deadline-exceeded class the EOF write
	// itself would return.
	c.handshakeAdmit()
	if !c.acquireSendSlot(context.Background(), bound) {
		return sendPathBusy()
	}
	defer c.releaseSendSlot()
	if c.closeSent {
		// The first EOF-write outcome is sticky and outranks the physical
		// close: a short-write cause survives the kill even though the
		// transport is already dead.
		return c.closeErr
	}
	if c.isClosed() {
		// A kill that closed the transport after storing a fatal (peer
		// truncation, seal cap) reports that cause: the local-close
		// sentinel is only ever locally produced.
		if f := c.fatal(); f != nil {
			return f
		}
		if se := c.streamEnd.Load(); se != nil {
			return *se
		}
		return ErrTransportClosed
	}
	if err := c.writeControlEOF(bound); err != nil {
		if errors.Is(err, io.ErrShortWrite) {
			// A torn EOF write kills the session, but CloseWrite keeps the
			// first short-write cause visible rather than reclassifying it as
			// a local transport close.
			return err
		}
		return c.transportState(err)
	}
	c.closeSent = true
	c.closeErr = nil
	return nil
}

// writeControlEOF writes the authenticated EOF frame: a 9-byte header (length =
// cipher.Overhead(), op = opEOF) followed by the ciphertext of empty plaintext.
// For plain/otp the overhead is 0, so the frame is the existing 9-byte
// [0][0x01]; for aesgcm it is 28 bytes and the header is authenticated as AAD.
// When the underlying conn is a net.Conn, the write is bounded by bound — the
// caller's effective write deadline (the session's writeTimeout for a
// standalone CloseWrite, closeWriteTimeout inside Close's graceful half) — so
// a Close with a vanished reader can't hang on a full synchronous pipe and a
// user-configured deadline is honored instead of a hard-coded one.
func (c *Conn) writeControlEOF(bound time.Duration) error {
	length := c.frameOverhead
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(length))
	hdr[8] = opEOF

	if err := c.chargeSeal(); err != nil {
		return err
	}
	ct, commit, err := sealFrame(c, c.sendCipher, nil, hdr[:])
	if err != nil {
		return err
	}
	if len(ct) != length {
		return fmt.Errorf("%w: EOF ciphertext %d bytes, want %d", ErrCipherFraming, len(ct), length)
	}

	if c.nc != nil && bound > 0 {
		_ = c.nc.SetWriteDeadline(time.Now().Add(bound))
	}
	// Clear the deadline on every exit path so a later Write isn't stuck under
	// it (CloseWrite doesn't close, so it can outlive the EOF frame).
	if c.nc != nil {
		defer func() { _ = c.nc.SetWriteDeadline(time.Time{}) }()
	}

	// Build the whole frame (header + ciphertext) and write it in one call,
	// straight to raw: the data/control send path no longer buffers either, so
	// there are no pending buffered bytes to drain and no sticky buffered
	// error to inherit. For plain/otp the ciphertext is empty, so this is just
	// the 9-byte header.
	frame := make([]byte, 0, len(hdr)+len(ct))
	frame = append(frame, hdr[:]...)
	frame = append(frame, ct...)

	n, werr := c.raw.Write(frame)
	if n == len(frame) {
		// The full frame was emitted (even if the writer also reported an
		// error), so the stream is at the frame boundary and retrying would
		// duplicate it; the sequence position is consumed with it.
		commit()
		c.closeSent = true
		c.closeErr = werr
		return werr
	}
	if n > 0 {
		if werr != nil && terminalTransportDeath(werr) && !c.isClosed() && !c.eofSeen.Load() {
			joined := c.killTerminalWrite(werr)
			c.closeSent = true
			c.closeErr = joined
			return joined
		}
		// A torn EOF write leaves the peer mid-record: the stream is
		// desynchronized forever, exactly like a partial DATA/control write,
		// so the session dies classified — the first short-write cause is
		// kept sticky for CloseWrite, while the next control op already sees
		// the fatal.
		c.closeSent = true
		c.closeErr = fmt.Errorf("%w: EOF frame short write (%d/%d): %v", io.ErrShortWrite, n, len(frame), werr)
		_ = c.kill(c.closeErr)
		return c.closeErr
	}
	if werr != nil {
		if terminalTransportDeath(werr) && !c.isClosed() && !c.eofSeen.Load() {
			joined := c.killTerminalWrite(werr)
			c.closeSent = true
			c.closeErr = joined
			return joined
		}
		// Zero bytes emitted; a retry is safe and does not duplicate a header.
		return werr
	}
	if len(frame) == 0 {
		c.closeSent = true
		c.closeErr = nil
		return nil
	}
	// No bytes emitted and no writer error: report a short write but leave
	// closeSent false so CloseWrite can retry the EOF frame.
	c.closeErr = fmt.Errorf("%w: EOF frame short write (0/%d)", io.ErrShortWrite, len(frame))
	return c.closeErr
}

// ErrCloseGraceTimeout reports that the graceful half of Close (the EOF frame
// and the wait for admission and the send slot) outlived closeGraceTimeout, so
// Close ran the physical close anyway. It is returned ONLY when the graceful
// half is abandoned; a Close that completes normally never sees it. It is
// exported because abandoning the graceful half is an outcome a caller must be
// able to branch on (the transport died carrying an unflushed EOF frame):
// Close's contract promises the first close-path error, and a caller across
// the package boundary cannot errors.Is an unexported sentinel, so keeping it
// private would make the promise uncitable. The message text is unchanged from
// when the sentinel was private.
var ErrCloseGraceTimeout = errors.New("tunnel: graceful close timed out; transport physically closed")

// Close sends a best-effort EOF frame, then closes the underlying connection.
// It returns the FIRST close-path error it sees: a classified CloseWrite error
// outranks a plain transport-close error, and the first Close's error is
// remembered so a second Close reports the same end instead of nil. It stays
// idempotent: the physical close is guarded by closeMu so a second Close does
// not double-close the transport even over real TCP, where net.Conn.Close()
// yields a non-ErrClosedPipe error on a double close.
//
// The graceful half is bounded by an independent watchdog.
// The socket write deadline, armed here before the send-slot wait, still does
// the fast work of releasing a writer parked on the socket so the slot frees
// within the bound — but the send slot's wait is itself selectable with
// closeWriteTimeout, so Close no longer waits on state it does not control;
// what remains for the watchdog is the transport with no deadline support at
// all (net.Pipe) and a Handshake parked on a read, which ignores write
// deadlines entirely. gracefulClose therefore waits at most closeGraceTimeout
// and then proceeds to CloseTransport regardless: the physical close is the
// fallback that provably releases every parked writer, reader, and handshake.
func (c *Conn) Close() error {
	// Bound the whole close attempt. The send-slot wait inside CloseWrite is
	// already capped at closeWriteTimeout, and the default --write-timeout 0
	// can leave a data Write parked on a deadline-less socket write holding
	// the slot; installing the write deadline on the socket BEFORE the wait
	// releases that parked writer the moment it expires, so the EOF frame can
	// still be written best-effort within the same bound. Once CloseWrite
	// returns — EOF written, or failed on the deadline — Close falls through
	// to CloseTransport, so the socket always dies and the peer sees
	// EOF/reset. First-error classification is unchanged (a deadline-induced
	// EOF-write failure still classifies through transportState exactly like
	// today's writeControlEOF failures). It is a no-op when there is no
	// net.Conn (net.Pipe has no deadline) — the same limitation the EOF-frame
	// bound already has; a net.Pipe Close still relies on CloseTransport and
	// the closeGraceTimeout watchdog.
	if c.nc != nil {
		_ = c.nc.SetWriteDeadline(time.Now().Add(closeWriteTimeout))
	}
	err := c.gracefulClose()
	if terr := c.CloseTransport(); err == nil {
		// The CloseWrite classification wins: the caller cares first whether
		// the peer was told the stream ended, then whether the socket died.
		err = terr
	}
	c.closeMu.Lock()
	if c.closeResult == nil {
		c.closeResult = err
	}
	first := c.closeResult
	c.closeMu.Unlock()
	return first
}

// gracefulClose runs the EOF-frame half of Close on a detached goroutine and
// waits closeGraceTimeout for it. The goroutine is never abandoned silently:
// it records its result as the first close error even if Close stopped
// listening (so a repeated Close still reports the same end), and the
// physical close Close proceeds to releases the parked write the goroutine is
// waiting on. CloseWrite's closeSent/closeErr discipline keeps the EOF frame
// exactly-once across the abandoned and the completed path alike.
func (c *Conn) gracefulClose() error {
	done := make(chan error, 1)
	go func() {
		err := c.closeWriteWithin(closeWriteTimeout)
		c.closeMu.Lock()
		if c.closeResult == nil {
			c.closeResult = err
		}
		c.closeMu.Unlock()
		select {
		case done <- err:
		default:
		}
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(closeGraceTimeout):
		// The attempt is abandoned: publish its outcome NOW, before Close
		// proceeds to CloseTransport. That physical close is exactly what
		// releases the parked CloseWrite, so recording here (rather than
		// letting Close's own write race it) makes the abandoned outcome
		// deterministic: the goroutine's late classification can never win
		// the first-wins slot, and every later Close repeats the same end.
		c.closeMu.Lock()
		if c.closeResult == nil {
			c.closeResult = ErrCloseGraceTimeout
		}
		c.closeMu.Unlock()
		return ErrCloseGraceTimeout
	}
}

// CloseCompleted returns a channel that is closed once the transport's
// physical close COMPLETED — the underlying closer returned.
// The closed flag and CloseTransport's return report
// close START: a concurrent second Close returns nil while the first caller's
// closer is still running, so an observer that needs the socket provably dead
// waits on this channel instead of inferring completion from the flag.
func (c *Conn) CloseCompleted() <-chan struct{} { return c.closeCompleted }

// CloseTransport closes the underlying connection without writing an EOF frame
// and without taking handshakeMu, so it can unblock a Handshake stuck reading or
// writing. It is idempotent; callers that want a clean tunnel EOF should use
// Close() instead. Completion is published separately from the start it
// reports (CloseCompleted), and the close doubles as the session's single
// synchronized teardown point for staged rekey secrets: every kill
// path routes through here, and an exchange whose turn it was to erase its
// staged seed and proof key may never come back once the transport is dead.
func (c *Conn) CloseTransport() error {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return nil
	}
	c.closed = true
	closer := c.closer
	c.closeMu.Unlock()
	c.clearStagedSecrets()
	close(c.transportDone)
	if closer == nil {
		c.closeCompletedRun.Do(func() { close(c.closeCompleted) })
		return nil
	}
	err := closer.Close()
	c.closeCompletedRun.Do(func() { close(c.closeCompleted) })
	if err != nil && !errors.Is(err, io.ErrClosedPipe) {
		// The physical close's own error is remembered too: a caller that
		// only had CloseTransport's return value (no graceful half) must
		// still see the real errno in a later Close, not a nil.
		c.closeMu.Lock()
		if c.closeResult == nil {
			c.closeResult = err
		}
		c.closeMu.Unlock()
		return err
	}
	return nil
}

// Forward copies from src to dst. Run it twice for a full-duplex tunnel:
// Forward(conn, stdin) and Forward(conn, stdout).
func Forward(dst io.Writer, src io.Reader) (int64, error) {
	if dst == nil {
		return 0, errors.New("tunnel: dst writer must not be nil")
	}
	if src == nil {
		return 0, errors.New("tunnel: src reader must not be nil")
	}
	return io.Copy(dst, src)
}

// drainOversized consumes an oversized frame body so the sender's Write can
// complete on a synchronous pipe. int64 cannot count lengths above MaxInt64,
// so those are not drained at all: that is an INCOMPLETE drain, reported as an
// error so the caller records the stream terminal instead of decoding the
// untouched body as the next header. On a net.Conn
// the drain is bounded by drainTimeout so a hostile header cannot block forever;
// a timeout leaves the stream desynchronized and the caller must close and
// retry — the same terminal truth the error now carries.
func (c *Conn) drainOversized(length uint64) error {
	if length > math.MaxInt64 {
		return fmt.Errorf("tunnel: oversized length %d exceeds the drainable maximum %d (frame body left on the stream)",
			length, int64(math.MaxInt64))
	}
	return c.boundedDrain(int64(length))
}

// drainBody consumes exactly length bytes of a control frame body. readFrame
// calls it only after the oversized branch, so length <= maxFrame and int64 is
// safe. Draining keeps a retried read aligned after ErrProtocol.
func (c *Conn) drainBody(length uint64) error {
	if length == 0 {
		return nil
	}
	return c.boundedDrain(int64(length))
}

// boundedDrain reads and discards n bytes, applying the configured read
// deadline when the underlying connection is a net.Conn. Generic io.ReadWriter
// values have no deadline, so those drains remain caller-bounded.
func (c *Conn) boundedDrain(n int64) error {
	drainTimeout := c.drainTimeoutValue()
	if c.nc != nil && drainTimeout > 0 {
		_ = c.nc.SetReadDeadline(time.Now().Add(drainTimeout))
		defer func() { _ = c.nc.SetReadDeadline(time.Time{}) }()
	}
	if _, err := io.CopyN(io.Discard, c.rw, n); err != nil {
		return fmt.Errorf("tunnel: drain %d bytes: %w", n, err)
	}
	return nil
}

// drainFailure turns a failed body drain into the stream's terminal truth.
// The framing error the caller
// already has (ErrProtocol / ErrFrameTooLarge) stays at the FRONT of the chain
// so errors.Is keeps working, the drain cause follows, and ErrTruncated rides
// along: undrained or partially drained bytes mean the next read would decode
// payload as a frame header, so the stream can never resume and no downstream
// consumer may retire the session as a clean end — an io.EOF inside a torn
// frame is a mid-packet EOF, not an authenticated end of stream. The terminal
// is recorded sticky in streamEnd and published through kill, exactly like a
// terminal transport death; callers hold readMu.
func (c *Conn) drainFailure(classErr, drainErr error) error {
	terminal := errors.Join(classErr, drainErr, ErrTruncated)
	end := terminal
	c.streamEnd.CompareAndSwap(nil, &end) // first-wins sticky classification
	// kill publishes the fatal and closes the transport (which wakes parked
	// control ops); it returns the same classification this call reports.
	_ = c.kill(terminal)
	return terminal
}
