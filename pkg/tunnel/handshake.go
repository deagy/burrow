package tunnel

// Handshake encoding/decoding: the key-confirmation exchange and its wire
// helpers. Split out of conn.go unchanged (a layout split; behavior-neutral
// moves). The lock-order rules that gate Handshake against frame I/O stay
// documented on the Conn in conn.go.

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/deagy/burrow/pkg/expand"
)

// Handshake performs mutual key confirmation with a symmetric fixed-width name
// exchange. Two hello bytes are spoken, chosen by session kind and never
// negotiated: an authenticated daemon session — one whose identity was
// confirmed by the post-quantum v4 auth exchange — runs the v4 handshake
// (SetHandshakeV4), whose client hello and server reply begin with 0x04; a
// one-shot stdio session, which authenticates no identity, keeps the v3
// handshake (hello and reply begin with 0x03). Both versions share one field
// layout: the client sends [version][name][nonce][mac1]; the server replies
// [version][name][serverNonce][mac2V3 = HMAC(key3, mac1 || serverName ||
// serverNonce)] and the client requires the nonce to be fresh (non-zero and
// different from its own). The client then sends an authenticated status, the
// server sends an authenticated final status, and the client sends an
// authenticated ack. Both ends prove they can derive the shared keystream from
// the seed and compare the advertised name to the cipher actually installed,
// returning ErrHandshake on a policy mismatch, a stale nonce, or any failed
// confirmation MAC. A server refuses a hello whose version byte is not the one
// its session kind speaks — an error naming the observed byte and the required
// version — before any key confirmation runs; pre-v3 (v2) hellos, which carry
// no version byte at all, are refused the same way.
func (c *Conn) Handshake() error {
	// Serialize the exchange against Read/Write/CloseWrite. Both direction
	// locks and the send slot are held while the handshake reads and writes,
	// so a concurrent frame cannot interleave with the name/nonce/MAC fields.
	// The slot wait is plain ownership here (no deadline): the exchange's own
	// I/O is bounded by the handshake timeout, as it was under the mutex.
	// A repeat Handshake on a session whose handshake already completed is a
	// DEFINED no-op. The keys exist; running the
	// exchange a second time would put another name/nonce/MAC sequence on a
	// stream the peer is already framing (and on a synchronous transport it
	// parks the caller on writes nobody reads), while the locks it takes make
	// "handshake again" a way to wedge a Conn against queued control ops.
	// The decision is made BEFORE any lock is taken: a no-op call must not
	// park on the send slot or hold handshakeMu while it does, because every
	// writer queues on both. Once markHandshakeDone published success, the
	// exchange is over. Re-calling BEFORE a completed handshake (a retry after
	// a failure) still runs the full exchange.
	if c.handshakeComplete() {
		return nil
	}
	c.handshakeMu.Lock()
	defer c.handshakeMu.Unlock()
	// Re-check under the lock: a concurrent exchange may have completed
	// between the no-op probe and this lock (or the session may have been
	// torn down), in which case the exchange is still over.
	if c.handshakeComplete() {
		return nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.sendSlot <- slotToken
	defer c.releaseSendSlot()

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

	v4 := c.handshakeV4Value()

	if c.isClient {
		return c.withHandshakeKey(func(key []byte) error {
			return c.handshakeClient(key, v4)
		})
	}

	// The server learns the version from the first byte BEFORE deriving any
	// key: the version byte declares the session kind the hello belongs to,
	// so nothing on the stream can be interpreted until it is known.
	var first [1]byte
	if _, err := io.ReadFull(c.rw, first[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	var want byte = handshakeVersionV3
	if v4 {
		want = handshakeVersionV4
	}
	if first[0] == want {
		return c.withHandshakeKey(func(key []byte) error {
			return c.handshakeServer(key, want)
		})
	}
	return c.withHandshakeKey(func(key []byte) error {
		return c.serverHandshakeVersionRefusal(key, first[0], want)
	})
}

// withHandshakeKey owns the key-confirmation key's lifetime for one
// confirmation exchange: it derives the session's key, runs the flow with it,
// and erases the derived buffer in place when the flow returns — the session
// seed lives on, but the HMAC key derived from it (under the handshakeInfoV3
// label, shared by the v3 and v4 flows, which differ only in the version byte)
// has no life after its exchange. run must not retain key past its return:
// every flow here consumes the key synchronously.
func (c *Conn) withHandshakeKey(run func(key []byte) error) error {
	key, err := c.handshakeKeyVersion()
	if err != nil {
		return err
	}
	defer zeroize(key)
	return run(key)
}

// handshakeClient runs the client key-confirmation exchange for the session
// kind this Conn speaks: [0x03][name][nonce][mac1] out for a one-shot stdio
// session, [0x04][name][nonce][mac1] for an authenticated daemon session
// (SetHandshakeV4). The field layout behind the version byte is identical:
// [version][name][serverNonce][mac2V3] comes back, the server's reply carries
// a fresh liveness nonce, and the client requires it to be non-zero, different
// from its own nonce, and bound into mac2V3, so a reply copied off the wire
// (the whole-session replay the pre-v3 docs called a missing control) fails
// the gate instead of looking alive. The client also requires the reply's
// version byte to echo its own. On success the session's data keys are
// re-derived bound to the two nonces this exchange just proved fresh
// (bindDataKeysV3), so the exchange buys more than liveness.
func (c *Conn) handshakeClient(key []byte, v4 bool) error {
	versionByte := byte(handshakeVersionV3)
	if v4 {
		versionByte = handshakeVersionV4
	}
	if _, err := c.rw.Write([]byte{versionByte}); err != nil {
		return err
	}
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
	// Read the server's WHOLE reply in one pass, so a policy mismatch or a
	// replayed nonce still consumes the server's whole reply and leaves the
	// stream aligned for the failure chain. One pass is also what gives a
	// dead reply its evidence: when the read dies short, everything that
	// arrived is in this buffer, and the tunnel plane's frozen cleartext
	// refusal reason can be matched against it — a peer that was told why
	// the hello died never has to guess whether the stream broke or the
	// server spoke. The wire is unchanged: the same 144 bytes, read whole
	// before any check, exactly as the four field reads consumed them.
	reply := make([]byte, 1+nameField+nonceSize+macSize)
	n, rerr := io.ReadFull(c.rw, reply)
	if refusal := helloRefusalFromRead(n, reply, rerr); refusal != nil {
		return refusal
	}
	if rerr != nil {
		return c.clientHandshakeFieldsFailure(key, mac1)
	}
	serverVersion := reply[0]
	serverName := string(bytes.TrimRight(reply[1:1+nameField], "\x00"))
	serverNonce := make([]byte, nonceSize)
	copy(serverNonce, reply[1+nameField:1+nameField+nonceSize])
	mac2 := [macSize]byte{}
	copy(mac2[:], reply[1+nameField+nonceSize:])
	clientOK := serverVersion == versionByte &&
		serverName == c.cipherName &&
		!isZeroNonce(serverNonce) && !bytes.Equal(serverNonce, nonce) &&
		hmac.Equal(mac2[:], hmacSHA256(key, mac2InputV3(mac1, serverName, serverNonce)))
	if err := c.clientFinalize(key, mac1, mac2[:], serverName, clientOK); err != nil {
		return err
	}
	// Confirmation succeeded: both nonces are this session's fresh values, so
	// swap the data cipher to the nonce-bound keys (owner ruling 2026-12-06).
	// Still under the handshake's direction locks, before any frame has been
	// sealed or opened, so the swap is invisible on the wire.
	return c.bindDataKeysV3(nonce, serverNonce)
}

// clientFinalize runs the authenticated status/final/ack chain shared by both
// hello versions: it declares the client's own view (status), verifies the
// server's authenticated final view, and answers with an authenticated ack so
// a corrupted final fails on both ends. mac2 is the server's confirmation MAC
// as read (mac2V3); the chain binds it without re-deriving it.
func (c *Conn) clientFinalize(key, mac1, mac2 []byte, serverName string, clientOK bool) error {
	status := handshakeOK
	if !clientOK {
		status = handshakeFail
	}
	statusMAC := handshakeStatusMAC(key, status, c.cipherName, serverName, mac1, mac2)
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
		return c.clientHandshakeFinalFailure(key, mac1, status, statusMAC, mac2, serverName)
	}
	var finalMAC [macSize]byte
	if _, err := io.ReadFull(c.rw, finalMAC[:]); err != nil {
		return c.clientHandshakeFinalFailure(key, mac1, status, statusMAC, mac2, serverName)
	}
	expectedFinalMAC := handshakeFinalMAC(key, final[0], status, statusMAC, mac1, mac2,
		c.cipherName, serverName)
	finalOK := clientOK && final[0] == handshakeOK &&
		hmac.Equal(finalMAC[:], expectedFinalMAC)
	ack := handshakeOK
	if !finalOK {
		ack = handshakeFail
	}
	ackMAC := handshakeAckMAC(key, ack, finalMAC[:], statusMAC, mac1, mac2,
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

// handshakeServer runs the server key-confirmation flow for a hello already
// identified by its version byte. It mirrors the client's layout with the two
// confirmation changes: the reply repeats the version byte and carries a fresh
// liveness nonce bound into mac2V3. On success it re-keys the data cipher to
// the same nonce-bound keys the client derived (bindDataKeysV3).
func (c *Conn) handshakeServer(key []byte, version byte) error {
	name, err := readName(c.rw)
	if err != nil {
		return c.serverHandshakeFailure(key, err, version)
	}
	var nonce [nonceSize]byte
	if _, err := io.ReadFull(c.rw, nonce[:]); err != nil {
		return c.serverHandshakeFailure(key, err, version)
	}
	var mac1 [macSize]byte
	if _, err := io.ReadFull(c.rw, mac1[:]); err != nil {
		return c.serverHandshakeFailure(key, err, version)
	}
	// Fresh server liveness nonce, written BEFORE mac1 is checked (same
	// no-parking rule): the client is blocked reading the reply.
	serverNonce := make([]byte, nonceSize)
	if _, err := rand.Read(serverNonce); err != nil {
		return err
	}
	mac2 := hmacSHA256(key, mac2InputV3(mac1[:], c.cipherName, serverNonce))
	if _, err := c.rw.Write([]byte{version}); err != nil {
		return err
	}
	if err := writeName(c.rw, c.cipherName); err != nil {
		return err
	}
	if _, err := c.rw.Write(serverNonce); err != nil {
		return err
	}
	if _, err := c.rw.Write(mac2); err != nil {
		return err
	}
	if err := c.rw.Flush(); err != nil {
		return err
	}
	if err := c.serverFinalize(key, name, nonce[:], mac1[:], mac2); err != nil {
		return err
	}
	// Confirmation succeeded under these exact nonces: swap the data cipher to
	// the nonce-bound keys, mirroring the client's own swap (owner ruling
	// 2026-12-06). Same ownership argument as handshakeClient.
	return c.bindDataKeysV3(nonce[:], serverNonce)
}

// serverFinalize runs the server half of the authenticated chain shared by
// both hello versions: read the client's authenticated status, verify
// everything the server can see (mac1 over the advertised name and client
// nonce, the name, the status MAC), answer with an authenticated final status,
// and require an authenticated ack so a corrupted final fails on both ends.
// mac2 is the confirmation MAC the server already wrote (mac2V3).
func (c *Conn) serverFinalize(key []byte, name string, clientNonce, mac1, mac2 []byte) error {
	// Read the client's authenticated status before the server's own check.
	var clientStatus [1]byte
	if _, err := io.ReadFull(c.rw, clientStatus[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	var clientStatusMAC [macSize]byte
	if _, err := io.ReadFull(c.rw, clientStatusMAC[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	serverOK := hmac.Equal(hmacSHA256(key, macInput(name, clientNonce)), mac1) &&
		name == c.cipherName
	statusOK := hmac.Equal(clientStatusMAC[:], handshakeStatusMAC(key, clientStatus[0],
		name, c.cipherName, mac1, mac2))
	finalOK := serverOK && clientStatus[0] == handshakeOK && statusOK
	final := handshakeOK
	if !finalOK {
		final = handshakeFail
	}
	finalMAC := handshakeFinalMAC(key, final, clientStatus[0], clientStatusMAC[:],
		mac1, mac2, name, c.cipherName)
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
			clientStatusMAC[:], mac1, mac2, name, c.cipherName))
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

// serverHandshakeFailure writes the server's versioned reply shape
// ([version][name][serverNonce][mac2V3] over an absent mac1) and then completes
// the status/final/ack reads so a corrupted or truncated client handshake
// cannot leave the peer parked on a generic io.ReadWriter. The version byte is
// the one this server's session kind speaks, so even a peer being refused sees
// the reply framing its own hello expects. The returned error is ErrHandshake
// wrapped with the read cause.
func (c *Conn) serverHandshakeFailure(key []byte, cause error, version byte) error {
	serverName := c.cipherName
	serverNonce := make([]byte, nonceSize)
	if _, err := rand.Read(serverNonce); err != nil {
		return errors.Join(fmt.Errorf("%w: %v", ErrHandshake, cause), err)
	}
	mac2 := hmacSHA256(key, mac2InputV3(nil, serverName, serverNonce))
	if _, err := c.rw.Write([]byte{version}); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	if err := writeName(c.rw, serverName); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	if _, err := c.rw.Write(serverNonce); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	if _, err := c.rw.Write(mac2); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
	}
	if err := c.rw.Flush(); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, cause)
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

// tunnelRefusalVersionText is the tunnel plane's own cleartext refusal
// reason, written to the wire before the transport dies when an
// authenticated (v4) daemon session refuses a pre-v4 tunnel hello. The wire
// contract fixes the auth plane's cleartext reasons but never this plane's
// text, so the tunnel plane owns its wording: this literal is frozen byte
// for byte by testdata/goldens/tunnel-protocol-v4-refusal.txt, and the
// golden-link test binds the emitter to it. It stays inside the contract's
// 32-byte cleartext cap (compile-time bound below), is printable ASCII, and
// names the plane so an operator sees which stage refused the peer.
const tunnelRefusalVersionText = "burrow: need tunnel protocol v4"

// refusalReasonMax is the 32-byte cleartext refusal cap the contract binds
// the auth plane to; the tunnel plane holds its own reason to the same cap.
// The array assertion fails the build if the literal ever outgrows it.
const refusalReasonMax = 32

var _ [refusalReasonMax - len(tunnelRefusalVersionText)]struct{}

// ErrHelloRefusal marks a tunnel hello the peer refused with a cleartext
// reason this side read in full: the peer said why, in bytes this build can
// read. A bare close, a partial write, or any other stream death never
// carries it, so a refusal and a network failure stay distinguishable at the
// caller through errors.Is and never merge into one shape.
var ErrHelloRefusal = errors.New("burrow: tunnel hello refused by peer")

// helloRefusalFromRead classifies a short server-reply read: the frozen
// cleartext refusal reason received complete means the server refused this
// hello and explained itself, and the returned error names that reason and
// carries both ErrHandshake (every handshake death still is one) and
// ErrHelloRefusal (this particular death was an explained refusal). Every
// other short read — empty, partial, garbage — returns nil so the caller
// keeps its ordinary failure path: the network-failure shape stays
// refusal-free by construction.
func helloRefusalFromRead(n int, buf []byte, err error) error {
	if err == nil || n < len(tunnelRefusalVersionText) {
		return nil
	}
	if !bytes.Equal(buf[:len(tunnelRefusalVersionText)], []byte(tunnelRefusalVersionText)) {
		return nil
	}
	return fmt.Errorf("%w: peer refused the hello: %q: %w",
		ErrHandshake, tunnelRefusalVersionText, ErrHelloRefusal)
}

// serverHandshakeVersionRefusal refuses a hello that does not begin with the
// version byte this server's session kind speaks (0x04 for an authenticated
// daemon session, 0x03 for a one-shot stdio session). The refusal error names
// the observed byte and the required version, so an operator hitting it with a
// peer from the wrong generation sees the exact remedy.
//
// A pre-v4 hello (observed byte below 0x04) at a v4 session is refused on the
// wire, not only in the local error: the server first drains the rest of the
// peer's hello, then writes the tunnel plane's frozen cleartext reason, then
// closes the transport raw. The drain runs BEFORE the write and takes the
// whole remaining hello (a version-carrying hello is 144 bytes and the server
// already consumed the version byte): emptying the read queue is what lets
// the close send a FIN instead of an RST, so the reason the peer has not read
// yet survives to be read. No failure dance follows — the peer has its answer
// in bytes it can read, and a versioned reply after the reason would only
// muddy the stream the peer reads.
//
// Every other mismatch keeps the failure dance (versioned reply out,
// status/final/ack through) so a peer mid-hello terminates on its own
// ErrHandshake instead of parking on the reply it is owed: a v3 one-shot
// server refusing a newer hello speaks v3, so cleartext claiming v4 would be
// dishonest, and a non-burrow byte at any server gets the generic shape. The
// dance's transport error is secondary — the session dies on the refusal
// either way — so the named refusal is what the caller receives. A pre-v3 (v2)
// hello carries no version byte: the refused
// byte is the first byte of the peer's fixed-width name field, and a real v2
// peer is mid-hello, blocked writing the rest, so the server drains the
// remaining 79 hello bytes before the dance can rendezvous instead of
// deadlocking against a peer that is writing, not reading. A peer that sends
// nothing at all only costs the handshake deadline — the session dies on the
// refusal either way.
func (c *Conn) serverHandshakeVersionRefusal(key []byte, version byte, want byte) error {
	refusal := fmt.Errorf("%w: handshake version 0x%02x is not v%d: upgrade the peer to v%d",
		ErrHandshake, version, want, want)
	if want == handshakeVersionV4 && version < handshakeVersionV4 {
		// Drain the whole remaining hello first (this hello carried its
		// version byte, so the rest is the full name+nonce+mac, one byte
		// more than the v2-shaped drain the dance path uses), then put the
		// reason on the wire, then die raw. A failed write means the peer is
		// already gone: the close and the named refusal still stand.
		_, _ = io.CopyN(io.Discard, c.rw, int64(nameField+nonceSize+macSize))
		if _, err := c.rw.Write([]byte(tunnelRefusalVersionText)); err == nil {
			_ = c.rw.Flush()
		}
		_ = c.CloseTransport()
		return refusal
	}
	_, _ = io.CopyN(io.Discard, c.rw, int64(nameField-1+nonceSize+macSize))
	_ = c.serverHandshakeFailure(key, refusal, want)
	return refusal
}

// handshakeKeyVersion derives the key-confirmation key. plain ignores the seed
// entirely, so it always uses a fixed 32-byte zero MAC key (empty or non-empty
// seed); otp and aesgcm require a non-empty seed and use a domain-separated
// derivation so the MAC key is independent of the OTP pads and AES key — and
// independent of the data keys. The v3 and v4 flows share this one derivation:
// they differ only in the version byte, never in the key domain (contract: the
// session's data keys are unchanged from v3). It derives from the copy
// seedValue hands out and erases that copy on the way out, on every path; the
// key it returns is a separate buffer the caller owns (see withHandshakeKey).
func (c *Conn) handshakeKeyVersion() ([]byte, error) {
	if c.cipherName == "plain" {
		return make([]byte, macSize), nil
	}
	seed := c.seedValue()
	// seedValue hands out a copy, so this call owns it and no one else can
	// erase it: the derived key below is a fresh buffer, and this is the only
	// path that can put the copy's bytes back at zero. Without it the copy
	// survives to the end of the goroutine's frame — including the seed-less
	// policy error below and the derivation's own failure — outliving the
	// SetSeed(nil) that clears the Conn's owned copy.
	defer zeroize(seed)
	if len(seed) == 0 {
		return nil, fmt.Errorf("tunnel: handshake needs a seed for policy %q", c.cipherName)
	}
	return expand.ExpandWithInfo(seed, []byte(handshakeInfoV3), macSize)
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

// mac2InputV3 is the v3 twin: it additionally binds the server's fresh
// liveness nonce, so the client's confirmation of the server is valid only for
// THIS handshake. The nonce flows into the status/final/ack chain through
// mac2V3 itself — those constructors take the server confirmation MAC
// unchanged — so v3 keeps the pinned v2 chain layout while every later frame
// commits to the nonce too.
func mac2InputV3(mac1 []byte, name string, serverNonce []byte) []byte {
	out := make([]byte, 0, len(mac1)+len(name)+len(serverNonce))
	out = append(out, mac1...)
	out = append(out, name...)
	return append(out, serverNonce...)
}

// isZeroNonce reports the all-zero server nonce, the field a non-implementing
// or replaying peer leaves unset. A real server nonce is 32 random bytes; the
// all-zero value is refused so a missing nonce never passes as fresh.
func isZeroNonce(nonce []byte) bool {
	for _, b := range nonce {
		if b != 0 {
			return false
		}
	}
	return true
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
