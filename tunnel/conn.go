package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/deagy/burrow"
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

// closeWriteTimeout bounds the EOF-frame write so Close can't hang on a full
// synchronous pipe (net.Pipe has no half-close). It only applies when the
// underlying conn is a net.Conn.
const closeWriteTimeout = 200 * time.Millisecond

const (
	// defaultHandshakeTimeout bounds Handshake on a net.Conn so a stuck peer
	// cannot block the caller forever.
	defaultHandshakeTimeout = 10 * time.Second
	// defaultDrainTimeout bounds oversized/malformed body drains on a net.Conn.
	defaultDrainTimeout = 2 * time.Second
	// handshakeInfo domain-separates the handshake MAC key from the data keys.
	handshakeInfo = "tunnel:handshake:v1"
)

// Conn is an encrypted, framed connection over any io.ReadWriter.
type Conn struct {
	// handshakeMu serializes Handshake against data reads/writes. One order
	// rules every lock on this Conn: handshakeMu, then readMu, then writeMu.
	// Handshake takes all three in that order and holds the direction mutexes
	// across the exchange, so no frame can interleave with the handshake's
	// name/nonce/MAC fields. Read, Write, and CloseWrite acquire handshakeMu
	// only briefly and ALWAYS BEFORE their direction mutex, so a data
	// operation never holds a direction mutex while waiting for handshakeMu —
	// the inversion that used to sit here (direction first, handshakeMu
	// second) put a Read holding readMu against a Handshake holding
	// handshakeMu, and that cycle is a permanent deadlock (W4e/H9). Because
	// the brief handoff never happens under a direction lock, every
	// handshakeMu wait stays bounded even when a send parks on a synchronous
	// transport.
	handshakeMu sync.Mutex
	// readMu guards Read/readFrame; writeMu guards Write/Close. Splitting them
	// lets Read and Write on the same Conn proceed concurrently: bufio.ReadWriter
	// already gives its Reader and Writer independent internal mutexes, so a Read
	// blocking on the synchronous pipe does not starve a concurrent Write.
	readMu           sync.Mutex
	writeMu          sync.Mutex
	closeMu          sync.Mutex   // guards the physical-close state only
	configMu         sync.RWMutex // guards seed and timeout configuration
	raw              io.ReadWriter
	rw               *bufio.ReadWriter
	cipherName       string // handshake identity, captured at construction; never changes across rekeys and no cipher object is retained for it
	sendCipher       Cipher // seals frames; read/mutated only by the goroutine holding writeMu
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
	eofSeen bool
	// streamEnd is the sticky end error set when the transport ended without
	// an authenticated EOF frame (ErrTruncated, possibly joined with
	// io.ErrUnexpectedEOF so io.ReadFull callers keep their partial-read
	// classification). Read keeps returning it after the first sighting.
	streamEnd error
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
	// closeMu, not writeMu, so CloseTransport can unblock Handshake.
	closed bool
	// closeResult remembers the first error any Close() path produced
	// (U2: close errors stop vanishing), guarded by closeMu, so repeated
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

	// --- Phase P lifecycle state (rekey + keepalive) ---

	// policy and policyName let rekey rebuild a session cipher via
	// Policy.MakeFor with the same role. policyName is the REGISTRY KEY the
	// session was built with, pinned at construction: a registered constructor
	// may return a cipher whose Name() differs from its key (the registry
	// allows aliases), and rekey that resolves through Name() would silently
	// swap the implementation mid-session (M8). policy may be nil for a Conn
	// built with the low-level NewConn; rekey then falls back to NewPolicy()
	// (built-in policies only) with the epoch-0 cipher's own name.
	policy     *Policy
	policyName string

	// statsMu guards the frame/key counters below. They are touched by both
	// the reader goroutine (opens, lastRecv) and writers (seals), and are
	// counted PER DIRECTION: each direction switches to the new key at its own
	// moment during a rekey, so one shared counter would bill (or erase)
	// frames against the wrong key window (M6).
	statsMu              sync.Mutex
	framesSealedSinceKey uint64
	framesOpenedSinceKey uint64
	lastRecv             time.Time
	lastKeyChange        time.Time

	// rekeyMu guards the rekey state machine and the exported lifecycle
	// accessors. It never serializes frame I/O; the cipher switch points
	// happen under writeMu (send) or in the reader goroutine (recv).
	rekeyMu        sync.Mutex
	rekeyState     int
	rekeyEpoch     uint32
	rekeyBinder    [rekeyProofKeySize]byte
	rekeyCtx       *rekeySt
	rekeyErr       error // sticky session-death error (rekey failure / protocol)
	rekeyBinderSet bool
	onRekeyAsk     func()

	// handshakeDone and userTraffic gate SetRekeyBinder and Rekey.
	handshakeDone bool
	userTraffic   bool

	// transportDone is closed by CloseTransport so a Rekey waiting on its
	// REPLY wakes when the transport dies instead of running out its ctx.
	transportDone chan struct{}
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
		transportDone:    make(chan struct{}),
	}
	// Capture the underlying conn (if any) so CloseWrite can bound the EOF-write
	// deadline, and cache the cipher's overhead for the maxFrame→plaintext budget.
	if nc, ok := rw.(net.Conn); ok {
		conn.nc = nc
	}
	conn.frameOverhead = cipher.Overhead()
	return conn, nil
}

// SetSeed sets the shared seed used to derive the handshake key. The seed is
// copied so a caller that later mutates the input slice does not race the
// handshake key derivation.
func (c *Conn) SetSeed(seed []byte) {
	c.configMu.Lock()
	c.seed = append([]byte(nil), seed...)
	c.configMu.Unlock()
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

func (c *Conn) seedValue() []byte {
	c.configMu.RLock()
	seed := c.seed
	c.configMu.RUnlock()
	return seed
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

// transportState maps an underlying I/O error to ErrTransportClosed when the
// transport was force-closed concurrently. This makes CloseTransport races
// deterministic instead of leaking io.ErrClosedPipe or a reset error. A sticky
// EOF is handled separately by Read.
func (c *Conn) transportState(err error) error {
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
// FIN and no EOF frame), or a closed pipe. Anything else — above all a read
// deadline — says the stream is slow, not dead.
func terminalTransportDeath(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed)
}

// noteReadFailure turns a transport-read error into the session's terminal
// truth and returns the error the reader must surface. n/want are the bytes
// consumed and the bytes requested, so the frame stage survives.
//
// D2/D3 (unchanged): a transport end exactly at a frame boundary with no EOF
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
//   - A deadline that consumed NOTHING left the stream at a frame boundary:
//     the error passes through untouched and the next read keeps waiting.
//     This is the liveness timeout every idle session rides; it must never
//     become terminal.
//
// A death that is terminal is also published: kill records it as the fatal
// error and closes the transport (transportDone), so a Rekey parked on
// REPLY, or an op queued behind a dead socket, fails now instead of burning
// its deadline. Errors produced by our own teardown stay ErrTransportClosed
// (V7 reserves that for local ends, and exit 0 with it).
//
// Callers hold readMu, which is the ownership discipline for streamEnd.
func (c *Conn) noteReadFailure(err error, stage string, n, want int) error {
	// The authenticated EOF frame already ended this stream cleanly (D2:
	// truncation is a transport end WITHOUT the EOF frame), so a transport
	// death AFTER it is expected teardown, not truncation: record nothing and
	// publish nothing. This is also what keeps the daemon's own end-of-session
	// Close on its pre-classification path — kill() here would make our own
	// teardown report ErrTransportClosed as the session's close error, and the
	// pinned close lines (AC-T10) would grow an err= field they never had.
	if c.eofSeen {
		return err
	}
	if !terminalTransportDeath(err) && n == 0 {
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
		if n == 0 {
			joined = errors.Join(ErrTruncated, err, errors.New("died at a frame boundary"))
		} else {
			joined = errors.Join(ErrTruncated, err,
				fmt.Errorf("partial %s: %d of %d bytes consumed before the transport failed", stage, n, want))
		}
	}
	if c.streamEnd == nil {
		c.streamEnd = joined
	}
	c.kill(joined)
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
	// with (M8). The handshake identity stays the cipher's own Name().
	c.policyName = name
	c.SetSeed(seed)
	return c, nil
}

// Read implements io.Reader: it returns the plaintext of the next data frame.
// Control frames (rekey, rekey-ask, ping, pong) are dispatched internally and
// never surface to the caller, so a Read either returns user bytes, io.EOF, or
// an error. io.EOF means the peer sent an authenticated EOF frame: a transport
// close without one is ErrTruncated (D2 strict close semantics). Once the EOF
// frame was seen, a background pump keeps reading and dispatching control
// frames until the transport closes, so a half-closed session stays alive.
func (c *Conn) Read(p []byte) (int, error) {
	// Admission happens BEFORE the direction mutex, in the Conn's single lock
	// order (handshakeMu → readMu → writeMu): a data op never holds a
	// direction lock while waiting for handshakeMu, so a handshake queued
	// behind an in-flight frame and a frame queued behind a handshake cannot
	// deadlock against each other (W4e/H9). The exchange still holds both
	// direction locks end to end, so a frame that passes admission here can
	// only reach the wire after the handshake has released them — no frame
	// ever interleaves with the handshake's fields.
	c.handshakeMu.Lock()
	c.handshakeMu.Unlock()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.markUserTraffic()
	if len(c.buf) == 0 {
		if c.eofSeen {
			return 0, io.EOF // sticky: repeated Reads keep returning EOF
		}
		if c.streamEnd != nil {
			return 0, c.streamEnd // sticky: transport ended with no EOF frame
		}
		if err := c.fatal(); err != nil {
			return 0, err
		}
		if c.isClosed() {
			return 0, ErrTransportClosed
		}
		if _, err := c.readFrame(); err != nil {
			if c.eofSeen {
				// The DATA stream ends here, but the transport does not:
				// hand the frame reader to the control pump so pongs and
				// rekey frames keep being dispatched while the peer (or our
				// own writer) finishes the session (H1: without this, a
				// half-closed side stops answering pings and invents a
				// liveness timeout against a healthy peer).
				c.startControlPump()
				return 0, io.EOF
			}
			// A terminal transport death is already decided and sticky:
			// noteReadFailure classified it (D2/D3: a boundary end is
			// ErrTruncated, a torn frame joins io.ErrUnexpectedEOF), recorded
			// it in streamEnd, and published it to parked control ops, so
			// both this Read and the control pump return the same truth.
			// Anything still unclassified here is a live-session error: a
			// protocol kill's fatal, or a transport-state race.
			if c.streamEnd != nil {
				return 0, c.streamEnd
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
// never issues an unbounded blocking write from the read path. It exits when
// the transport closes (the peer's final close, or our own Close/
// CloseTransport), when a second EOF frame arrives, when the peer sends data
// we already declared finished (it is dropped: the sticky io.EOF is the
// contract), or on any frame error; after that a caller's Read resumes under
// readMu and keeps returning the sticky terminal status.
func (c *Conn) controlPump() {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		_, err := c.readFrameOnce()
		if errors.Is(err, errControlConsumed) {
			continue
		}
		return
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
			return 0, errors.Join(ErrFrameTooLarge, err)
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
			if err := c.drainBody(length); err != nil {
				return 0, errors.Join(ErrProtocol, err)
			}
			return 0, fmt.Errorf("%w: EOF frame length %d, want %d", ErrProtocol, length, c.frameOverhead)
		}
		ct, err := readBody()
		if err != nil {
			return 0, err
		}
		pt, err := c.recvCipher.Decrypt(ct, hdr[:])
		if err != nil {
			return 0, err
		}
		c.countFrameOpened()
		if len(pt) != 0 {
			return 0, fmt.Errorf("%w: EOF frame carried %d plaintext bytes", ErrProtocol, len(pt))
		}
		c.eofSeen = true
		return 0, io.EOF
	case opData:
		ct, err := readBody()
		if err != nil {
			return 0, err
		}
		pt, err := c.recvCipher.Decrypt(ct, hdr[:])
		if err != nil {
			return 0, err
		}
		c.countFrameOpened()
		c.buf = pt
		return len(pt), nil
	case opRekey:
		ct, err := readBody()
		if err != nil {
			return 0, err
		}
		pt, err := c.recvCipher.Decrypt(ct, hdr[:])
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
				return 0, errors.Join(ErrProtocol, err)
			}
			return 0, c.kill(fmt.Errorf("%w: control frame 0x%02x length %d, want %d", ErrProtocol, op, length, c.frameOverhead))
		}
		ct, err := readBody()
		if err != nil {
			return 0, err
		}
		pt, err := c.recvCipher.Decrypt(ct, hdr[:])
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
			return 0, errors.Join(ErrProtocol, err)
		}
		return 0, fmt.Errorf("%w: unknown opcode 0x%02x", ErrProtocol, op)
	}
}

// answerPing schedules a pong for a received ping WITHOUT parking the reader:
// the write runs on a one-shot goroutine that takes writeMu only when it is
// immediately available (TryLock). A reader that blocks on a transport write
// stops draining the peer, and on a synchronous (or buffer-full) transport
// that parks the exchange outright: the peer's own inline control writer —
// its REPLY mid-rekey, or its pong under a crossing ping storm — is waiting
// for THIS reader to read (Phase P found exactly this cross-write deadlock).
// During the initiator's own rekey exchange the send path is briefly frozen
// and the pong is dropped instead; a dropped pong costs at most one keepalive
// round, and the CLI dead-tunnel detection has slack for it.
func (c *Conn) answerPing() {
	go func() {
		if !c.writeMu.TryLock() {
			return
		}
		defer c.writeMu.Unlock()
		_ = c.writeControl(opPong, nil)
	}()
}

// Write implements io.Writer: it encrypts p and writes one frame.
func (c *Conn) Write(p []byte) (int, error) {
	// Same single lock order as Read: handshakeMu first (brief handoff), then
	// writeMu. A writer queued behind a long send therefore never holds
	// handshakeMu while waiting for writeMu, which is what used to deadlock it
	// against an in-flight Handshake (W4e/H9).
	c.handshakeMu.Lock()
	c.handshakeMu.Unlock()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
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
	// The header is the GCM AAD for aesgcm: its length field is the actual
	// ciphertext length, len(p) + the cached frameOverhead. plain/otp report 0
	// overhead, so this is uniform across policies. Reject a cipher whose
	// ciphertext length disagrees before writing, rather than desynchronizing
	// the receiver.
	hdrLen := len(p) + c.frameOverhead
	if hdrLen > c.maxFrame {
		return 0, ErrFrameTooLarge
	}
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(hdrLen))
	hdr[8] = opData
	ct, err := c.sendCipher.Encrypt(p, hdr[:])
	if err != nil {
		return 0, err
	}
	if len(ct) != hdrLen {
		return 0, fmt.Errorf("%w: ciphertext %d bytes, want %d", ErrCipherFraming, len(ct), hdrLen)
	}
	writeTimeout := c.writeTimeoutValue()
	if c.nc != nil && writeTimeout > 0 {
		_ = c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
		defer func() { _ = c.nc.SetWriteDeadline(time.Time{}) }()
	}
	if _, err := c.rw.Write(hdr[:]); err != nil {
		return 0, c.transportState(err)
	}
	if _, err := c.rw.Write(ct); err != nil {
		return 0, c.transportState(err)
	}
	if err := c.rw.Flush(); err != nil {
		return 0, c.transportState(err)
	}
	c.countFrameSealed()
	return len(p), nil
}

// CloseWrite signals end-of-stream to the peer (tunnel-layer EOF) without
// closing the transport, so this side can keep reading. It is idempotent.
func (c *Conn) CloseWrite() error {
	// Handshake admission before the direction lock, as in Read and Write
	// (single order handshakeMu → writeMu).
	c.handshakeMu.Lock()
	c.handshakeMu.Unlock()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.isClosed() {
		if c.closeSent && c.closeErr == nil {
			return nil
		}
		return ErrTransportClosed
	}
	if c.closeSent {
		return c.closeErr
	}
	if err := c.writeControlEOF(); err != nil {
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
// When the underlying conn is a net.Conn, the write is bounded by
// closeWriteTimeout so a Close with a vanished reader can't hang on a full
// synchronous pipe.
func (c *Conn) writeControlEOF() error {
	length := c.frameOverhead
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(length))
	hdr[8] = opEOF

	ct, err := c.sendCipher.Encrypt(nil, hdr[:])
	if err != nil {
		return err
	}
	if len(ct) != length {
		return fmt.Errorf("%w: EOF ciphertext %d bytes, want %d", ErrCipherFraming, len(ct), length)
	}

	if c.nc != nil {
		_ = c.nc.SetWriteDeadline(time.Now().Add(closeWriteTimeout))
	}
	// Clear the deadline on every exit path so a later Write isn't stuck under
	// it (CloseWrite doesn't close, so it can outlive the EOF frame).
	if c.nc != nil {
		defer func() { _ = c.nc.SetWriteDeadline(time.Time{}) }()
	}

	// Flush any pending data frame before the EOF frame. writeControlEOF writes
	// to raw (not the shared bufio.Writer) to avoid a sticky buffered error, so
	// pending bytes must be drained first to keep EOF after data. The deadline
	// is set before the flush so a synchronous pipe with no reader is bounded.
	if err := c.rw.Flush(); err != nil {
		// The buffered writer's error is sticky, so retrying CloseWrite would hit
		// the same failure without emitting a frame. Mark the EOF attempt as
		// fatal and return the stored error; the caller must CloseTransport and
		// reconnect.
		c.closeSent = true
		c.closeErr = err
		return err
	}

	// Build the whole frame (header + ciphertext) and write it in one call.
	// For plain/otp the ciphertext is empty, so this is just the 9-byte header.
	frame := make([]byte, 0, len(hdr)+len(ct))
	frame = append(frame, hdr[:]...)
	frame = append(frame, ct...)

	n, werr := c.raw.Write(frame)
	if n > 0 {
		// The EOF frame consumed a nonce under the live key, so it belongs to
		// the current key window (M6: the EOF path used to bypass the seal
		// counter entirely). It is counted here — the only place the frame is
		// emitted — and CloseWrite's closeSent guard means the frame, and its
		// count, exist exactly once per session.
		c.countFrameSealed()
	}
	if n == len(frame) {
		// The full frame was emitted (even if the writer also reported an error),
		// so the stream is at the frame boundary and retrying would duplicate it.
		c.closeSent = true
		c.closeErr = werr
		return werr
	}
	if n > 0 {
		c.closeSent = true
		c.closeErr = fmt.Errorf("%w: EOF frame short write (%d/%d): %v", io.ErrShortWrite, n, len(frame), werr)
		return c.closeErr
	}
	if werr != nil {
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

// Close sends a best-effort EOF frame, then closes the underlying connection.
// It returns the FIRST close-path error it sees: a classified CloseWrite error
// outranks a plain transport-close error, and the first Close's error is
// remembered so a second Close reports the same end instead of nil. It stays
// idempotent: the physical close is guarded by closeMu so a second Close does
// not double-close the transport even over real TCP, where net.Conn.Close()
// yields a non-ErrClosedPipe error on a double close.
func (c *Conn) Close() error {
	// W1a (SPEC-W, B1/D-W1): bound the ENTIRE close attempt, including the wait
	// to acquire writeMu. CloseWrite takes writeMu before any deadline exists,
	// and the default --write-timeout 0 leaves a data Write parked on a
	// deadline-less socket write, so CloseWrite — and therefore Close, and
	// therefore a daemon's key eviction — could block forever on one stalled
	// peer. Installing the write deadline on the socket BEFORE we wait on
	// writeMu bounds the queue-wait too: the deadline lives on the socket, not
	// the lock, so an in-flight writer parked on the transport is released the
	// moment it expires and CloseWrite can then run. Once it returns — EOF
	// written, or failed on the deadline — Close falls through to CloseTransport,
	// so the socket always dies and the peer sees EOF/reset. The existing
	// closeWriteTimeout only reached the EOF-frame write; this lifts the same
	// bound up to the queue-wait. First-error classification is unchanged (a
	// deadline-induced EOF-write failure still classifies through transportState
	// exactly like today's writeControlEOF failures). It is a no-op when there is
	// no net.Conn (net.Pipe has no deadline) — the same limitation the EOF-frame
	// bound already has; a net.Pipe Close still relies on CloseTransport.
	if c.nc != nil {
		_ = c.nc.SetWriteDeadline(time.Now().Add(closeWriteTimeout))
	}
	err := c.CloseWrite() // best-effort EOF; takes writeMu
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

// CloseTransport closes the underlying connection without writing an EOF frame
// and without taking handshakeMu, so it can unblock a Handshake stuck reading or
// writing. It is idempotent; callers that want a clean tunnel EOF should use
// Close() instead.
func (c *Conn) CloseTransport() error {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return nil
	}
	c.closed = true
	closer := c.closer
	c.closeMu.Unlock()
	close(c.transportDone)
	if closer == nil {
		return nil
	}
	if err := closer.Close(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		return err
	}
	return nil
}

// Handshake performs mutual key confirmation with a symmetric fixed-width name
// exchange. The client (isClient) sends [name][nonce][mac1]; the server replies
// with its own [name][mac2 = HMAC(key, mac1 || serverName)]. The client then
// sends an authenticated status, the server sends an authenticated final status,
// and the client sends an authenticated ack. Both ends prove they can derive the
// shared keystream from the seed and compare the advertised name to the cipher
// actually installed, returning ErrHandshake on a policy mismatch.
func (c *Conn) Handshake() error {
	// Serialize the exchange against Read/Write/CloseWrite. Both direction
	// mutexes are held while the handshake reads and writes, so a concurrent
	// frame cannot interleave with the name/nonce/MAC fields.
	c.handshakeMu.Lock()
	defer c.handshakeMu.Unlock()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	// Bound the exchange on a net.Conn so a stuck peer cannot block forever.
	// Clear both deadlines on exit so later data traffic is not stuck under
	// them; CloseTransport closes the raw conn and unblocks a stuck Handshake.
	handshakeTimeout := c.handshakeTimeoutValue()
	if c.nc != nil && handshakeTimeout > 0 {
		deadline := time.Now().Add(handshakeTimeout)
		_ = c.nc.SetReadDeadline(deadline)
		_ = c.nc.SetWriteDeadline(deadline)
		defer func() {
			_ = c.nc.SetReadDeadline(time.Time{})
			_ = c.nc.SetWriteDeadline(time.Time{})
		}()
	}

	key, err := c.handshakeKey()
	if err != nil {
		return err
	}
	if c.isClient {
		if err := writeName(c.rw, c.cipherName); err != nil {
			return err
		}
		nonce := make([]byte, nonceSize)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		if _, err := c.rw.Write(nonce); err != nil {
			return err
		}
		mac1 := hmacSHA256(key, macInput(c.cipherName, nonce))
		if _, err := c.rw.Write(mac1); err != nil {
			return err
		}
		if err := c.rw.Flush(); err != nil {
			return err
		}
		// Read BOTH server fields before checking, so a policy mismatch still
		// consumes the server's name/mac2 frame and leaves the stream aligned.
		serverName, err := readName(c.rw)
		if err != nil {
			return c.clientHandshakeFieldsFailure(key, mac1)
		}
		var mac2 [macSize]byte
		if _, err := io.ReadFull(c.rw, mac2[:]); err != nil {
			return c.clientHandshakeFieldsFailure(key, mac1)
		}
		clientOK := hmac.Equal(mac2[:], hmacSHA256(key, mac2Input(mac1, serverName))) &&
			serverName == c.cipherName
		status := handshakeOK
		if !clientOK {
			status = handshakeFail
		}
		statusMAC := handshakeStatusMAC(key, status, c.cipherName, serverName, mac1, mac2[:])
		if _, err := c.rw.Write([]byte{status}); err != nil {
			return err
		}
		if _, err := c.rw.Write(statusMAC); err != nil {
			return err
		}
		if err := c.rw.Flush(); err != nil {
			return err
		}
		var final [1]byte
		if _, err := io.ReadFull(c.rw, final[:]); err != nil {
			return c.clientHandshakeFinalFailure(key, mac1, status, statusMAC, mac2[:], serverName)
		}
		var finalMAC [macSize]byte
		if _, err := io.ReadFull(c.rw, finalMAC[:]); err != nil {
			return c.clientHandshakeFinalFailure(key, mac1, status, statusMAC, mac2[:], serverName)
		}
		expectedFinalMAC := handshakeFinalMAC(key, final[0], status, statusMAC, mac1, mac2[:],
			c.cipherName, serverName)
		finalOK := clientOK && final[0] == handshakeOK &&
			hmac.Equal(finalMAC[:], expectedFinalMAC)
		ack := handshakeOK
		if !finalOK {
			ack = handshakeFail
		}
		ackMAC := handshakeAckMAC(key, ack, finalMAC[:], statusMAC, mac1, mac2[:],
			c.cipherName, serverName)
		if _, err := c.rw.Write([]byte{ack}); err != nil {
			return err
		}
		if _, err := c.rw.Write(ackMAC); err != nil {
			return err
		}
		if err := c.rw.Flush(); err != nil {
			return err
		}
		if !finalOK {
			return ErrHandshake
		}
		c.markHandshakeDone()
		return nil
	}

	name, err := readName(c.rw)
	if err != nil {
		return c.serverHandshakeFailure(key, err)
	}
	var nonce [nonceSize]byte
	if _, err := io.ReadFull(c.rw, nonce[:]); err != nil {
		return c.serverHandshakeFailure(key, err)
	}
	var mac1 [macSize]byte
	if _, err := io.ReadFull(c.rw, mac1[:]); err != nil {
		return c.serverHandshakeFailure(key, err)
	}
	// Write the server's policy name and mac2 BEFORE checking the client: the
	// client is blocked reading them, so both ends can report ErrHandshake.
	mac2 := hmacSHA256(key, mac2Input(mac1[:], c.cipherName))
	if err := writeName(c.rw, c.cipherName); err != nil {
		return err
	}
	if _, err := c.rw.Write(mac2); err != nil {
		return err
	}
	if err := c.rw.Flush(); err != nil {
		return err
	}
	// Read the client's authenticated status before the server's own check.
	var clientStatus [1]byte
	if _, err := io.ReadFull(c.rw, clientStatus[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	var clientStatusMAC [macSize]byte
	if _, err := io.ReadFull(c.rw, clientStatusMAC[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	serverOK := hmac.Equal(hmacSHA256(key, macInput(name, nonce[:])), mac1[:]) &&
		name == c.cipherName
	statusOK := hmac.Equal(clientStatusMAC[:], handshakeStatusMAC(key, clientStatus[0],
		name, c.cipherName, mac1[:], mac2))
	finalOK := serverOK && clientStatus[0] == handshakeOK && statusOK
	final := handshakeOK
	if !finalOK {
		final = handshakeFail
	}
	finalMAC := handshakeFinalMAC(key, final, clientStatus[0], clientStatusMAC[:],
		mac1[:], mac2, name, c.cipherName)
	if _, err := c.rw.Write([]byte{final}); err != nil {
		return err
	}
	if _, err := c.rw.Write(finalMAC); err != nil {
		return err
	}
	if err := c.rw.Flush(); err != nil {
		return err
	}
	// The client's authenticated ack makes a corrupted final status fail on both
	// ends: the server waits for the ack instead of returning on its own view.
	var ack [1]byte
	if _, err := io.ReadFull(c.rw, ack[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	var ackMAC [macSize]byte
	if _, err := io.ReadFull(c.rw, ackMAC[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	ackOK := ack[0] == handshakeOK &&
		hmac.Equal(ackMAC[:], handshakeAckMAC(key, ack[0], finalMAC,
			clientStatusMAC[:], mac1[:], mac2, name, c.cipherName))
	if !finalOK || !ackOK {
		return ErrHandshake
	}
	c.markHandshakeDone()
	return nil
}

// clientHandshakeFieldsFailure writes a failure status and status MAC when the
// client cannot read the server's name/mac2 fields, then reads the final frame
// and sends a failure ack so the server is not left waiting on a status write.
func (c *Conn) clientHandshakeFieldsFailure(key, mac1 []byte) error {
	status := handshakeFail
	statusMAC := handshakeStatusMAC(key, status, c.cipherName, "", mac1, nil)
	if _, err := c.rw.Write([]byte{status}); err != nil {
		return err
	}
	if _, err := c.rw.Write(statusMAC); err != nil {
		return err
	}
	if err := c.rw.Flush(); err != nil {
		return err
	}
	var final [1]byte
	if _, err := io.ReadFull(c.rw, final[:]); err != nil {
		return ErrHandshake
	}
	var finalMAC [macSize]byte
	if _, err := io.ReadFull(c.rw, finalMAC[:]); err != nil {
		return ErrHandshake
	}
	ack := handshakeFail
	ackMAC := handshakeAckMAC(key, ack, finalMAC[:], statusMAC, mac1, nil,
		c.cipherName, "")
	if _, err := c.rw.Write([]byte{ack}); err != nil {
		return err
	}
	if _, err := c.rw.Write(ackMAC); err != nil {
		return err
	}
	if err := c.rw.Flush(); err != nil {
		return err
	}
	return ErrHandshake
}

// clientHandshakeFinalFailure writes a failure ack when the final status/MAC is
// missing or unreadable, so the server can finish its ack read.
func (c *Conn) clientHandshakeFinalFailure(key, mac1 []byte, status byte, statusMAC, mac2 []byte,
	serverName string) error {
	ack := handshakeFail
	ackMAC := handshakeAckMAC(key, ack, nil, statusMAC, mac1, mac2,
		c.cipherName, serverName)
	if _, err := c.rw.Write([]byte{ack}); err != nil {
		return err
	}
	if _, err := c.rw.Write(ackMAC); err != nil {
		return err
	}
	if err := c.rw.Flush(); err != nil {
		return err
	}
	return ErrHandshake
}

// serverHandshakeFailure writes the server's fixed-width name and a best-effort
// mac2, then reads the client's status/final/ack sequence so a corrupted or
// truncated client handshake does not leave the peer blocked on a generic
// io.ReadWriter. The returned error is ErrHandshake wrapped with the read cause.
func (c *Conn) serverHandshakeFailure(key []byte, cause error) error {
	serverName := c.cipherName
	mac2 := hmacSHA256(key, mac2Input(nil, serverName))
	if err := writeName(c.rw, serverName); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	if _, err := c.rw.Write(mac2); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	if err := c.rw.Flush(); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	var clientStatus [1]byte
	if _, err := io.ReadFull(c.rw, clientStatus[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	var clientStatusMAC [macSize]byte
	if _, err := io.ReadFull(c.rw, clientStatusMAC[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	final := handshakeFail
	finalMAC := handshakeFinalMAC(key, final, clientStatus[0], clientStatusMAC[:],
		nil, mac2, "", serverName)
	if _, err := c.rw.Write([]byte{final}); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	if _, err := c.rw.Write(finalMAC); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	if err := c.rw.Flush(); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	var ack [1]byte
	if _, err := io.ReadFull(c.rw, ack[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	var ackMAC [macSize]byte
	if _, err := io.ReadFull(c.rw, ackMAC[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	return fmt.Errorf("%w: %v", ErrHandshake, cause)
}

// ListenContext accepts one connection on addr over network, applies policyName
// and seed, and returns a server-side Conn (isClient = false). Cancellation
// closes the listener so a blocked Accept returns promptly.
func ListenContext(ctx context.Context, network, addr, policyName string, seed []byte) (*Conn, error) {
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	defer ln.Close()

	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()

	nc, err := acceptOnce(ln)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("tunnel: listen cancelled: %w", ctx.Err())
		}
		return nil, err
	}
	return newConnFromNet(nc, policyName, seed, false)
}

// Listen accepts one connection on addr over the "tcp" network, applies
// policyName and seed, and returns a server-side Conn (isClient = false).
func Listen(addr, policyName string, seed []byte) (*Conn, error) {
	return ListenContext(context.Background(), "tcp", addr, policyName, seed)
}

// ListenUnix accepts one connection on addr over the "unix" network, applies
// policyName and seed, and returns a server-side Conn (isClient = false).
func ListenUnix(addr, policyName string, seed []byte) (*Conn, error) {
	return ListenContext(context.Background(), "unix", addr, policyName, seed)
}

// DialContext connects to addr over network, applies policyName and seed, and
// returns a client-side Conn (isClient = true). Dial cancellation is handled by
// net.Dialer.DialContext.
func DialContext(ctx context.Context, network, addr, policyName string, seed []byte) (*Conn, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("tunnel: dial: %w", err)
	}
	return newConnFromNet(nc, policyName, seed, true)
}

// Dial connects to addr over the "tcp" network, applies policyName and seed,
// and returns a client-side Conn (isClient = true).
func Dial(addr, policyName string, seed []byte) (*Conn, error) {
	return DialContext(context.Background(), "tcp", addr, policyName, seed)
}

// DialUnix connects to addr over the "unix" network, applies policyName and
// seed, and returns a client-side Conn (isClient = true).
func DialUnix(addr, policyName string, seed []byte) (*Conn, error) {
	return DialContext(context.Background(), "unix", addr, policyName, seed)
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

func newConnFromNet(nc net.Conn, policyName string, seed []byte, isClient bool) (*Conn, error) {
	// Build the cipher and handshake seed from the same seed via one constructor.
	c, err := NewConnWithPolicy(nc, NewPolicy(), policyName, seed, isClient)
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return c, nil
}

func acceptOnce(ln net.Listener) (net.Conn, error) {
	for {
		nc, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		return nc, nil
	}
}

// drainOversized consumes an oversized frame body so the sender's Write can
// complete on a synchronous pipe. int64 cannot count lengths above MaxInt64,
// so those are left undrained and the caller must close and retry. On a
// net.Conn the drain is bounded by drainTimeout so a hostile header cannot
// block forever; a timeout leaves the stream desynchronized and the caller
// must close and retry.
func (c *Conn) drainOversized(length uint64) error {
	if length > math.MaxInt64 {
		return nil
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

// handshakeKey derives the key-confirmation key. plain ignores the seed
// entirely, so it always uses a fixed 32-byte zero MAC key (empty or non-empty
// seed); otp and aesgcm require a non-empty seed and use a domain-separated
// derivation so the MAC key is independent of the OTP pads and AES key.
func (c *Conn) handshakeKey() ([]byte, error) {
	if c.cipherName == "plain" {
		return make([]byte, macSize), nil
	}
	seed := c.seedValue()
	if len(seed) == 0 {
		return nil, fmt.Errorf("tunnel: handshake needs a seed for policy %q", c.cipherName)
	}
	return expand.ExpandWithInfo(seed, []byte(handshakeInfo), macSize)
}

func hmacSHA256(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)
}

// macInput binds the advertised policy name into the key-confirmation MAC so an
// on-path attacker cannot downgrade the policy by rewriting the name: it would
// change mac1, which the peer derives with the seed-derived key to forge.
func macInput(name string, nonce []byte) []byte {
	return append([]byte(name), nonce...)
}

// mac2Input binds the server's policy name to the client's mac1, so the client
// authenticates the server's advertised policy as well as its key knowledge.
func mac2Input(mac1 []byte, name string) []byte {
	out := make([]byte, 0, len(mac1)+len(name))
	out = append(out, mac1...)
	return append(out, name...)
}

// nameFieldBytes pads a policy name into the fixed-width handshake field. The
// fixed width removes the length-prefix decode path, so a corrupted name byte is
// a name mismatch rather than a malformed-length error that can deadlock a peer.
func nameFieldBytes(name string) []byte {
	b := make([]byte, nameField)
	copy(b, name)
	return b
}

func writeName(w io.Writer, name string) error {
	if len(name) > nameField {
		return errors.New("tunnel: policy name too long")
	}
	if _, err := w.Write(nameFieldBytes(name)); err != nil {
		return err
	}
	return nil
}

func readName(r io.Reader) (string, error) {
	var b [nameField]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", err
	}
	return string(bytes.TrimRight(b[:], "\x00")), nil
}

// handshakeStatusMAC binds the client's verification status to the key
// confirmation fields, so a flipped status byte is detectable by the server.
func handshakeStatusMAC(key []byte, status byte, clientName, serverName string, mac1, mac2 []byte) []byte {
	msg := make([]byte, 0, 1+len(mac1)+len(mac2)+2*nameField)
	msg = append(msg, status)
	msg = append(msg, mac1...)
	msg = append(msg, mac2...)
	msg = append(msg, nameFieldBytes(clientName)...)
	msg = append(msg, nameFieldBytes(serverName)...)
	return hmacSHA256(key, msg)
}

// handshakeFinalMAC binds the server's final status to the client status, the
// client status MAC, and the key-confirmation fields, so a flipped final byte or
// a corrupted client status is detectable by the client.
func handshakeFinalMAC(key []byte, final byte, clientStatus byte, clientStatusMAC,
	mac1, mac2 []byte, clientName, serverName string) []byte {
	msg := make([]byte, 0, 2+len(clientStatusMAC)+len(mac1)+len(mac2)+2*nameField)
	msg = append(msg, final)
	msg = append(msg, clientStatus)
	msg = append(msg, clientStatusMAC...)
	msg = append(msg, mac1...)
	msg = append(msg, mac2...)
	msg = append(msg, nameFieldBytes(clientName)...)
	msg = append(msg, nameFieldBytes(serverName)...)
	return hmacSHA256(key, msg)
}

// handshakeAckMAC binds the client's acknowledgment to the final status MAC and
// the status/MAC fields, so the server can require the client's authenticated
// view before declaring success.
func handshakeAckMAC(key []byte, ack byte, finalMAC, clientStatusMAC, mac1, mac2 []byte,
	clientName, serverName string) []byte {
	msg := make([]byte, 0, 1+len(finalMAC)+len(clientStatusMAC)+len(mac1)+len(mac2)+2*nameField)
	msg = append(msg, ack)
	msg = append(msg, finalMAC...)
	msg = append(msg, clientStatusMAC...)
	msg = append(msg, mac1...)
	msg = append(msg, mac2...)
	msg = append(msg, nameFieldBytes(clientName)...)
	msg = append(msg, nameFieldBytes(serverName)...)
	return hmacSHA256(key, msg)
}
