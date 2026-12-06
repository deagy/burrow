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
// exchange. The current protocol (v3) prefixes both directions with the
// version byte 0x03 and adds a server liveness nonce to the server's reply:
// the client sends [0x03][name][nonce][mac1]; the server replies with
// [0x03][name][serverNonce][mac2V3 = HMAC(key3, mac1 || serverName ||
// serverNonce)] and the client requires the nonce to be fresh (non-zero and
// different from its own). The client then sends an authenticated status, the
// server sends an authenticated final status, and the client sends an
// authenticated ack. Both ends prove they can derive the shared keystream from
// the seed and compare the advertised name to the cipher actually installed,
// returning ErrHandshake on a policy mismatch, a stale nonce, or any failed
// confirmation MAC. The server runs the byte-identical pre-v3 (v2) flow only
// for a session the operator admitted through the LegacyV2 migration switch
// (SetLegacyV2Handshake); a v2 hello meets a v3-only server is refused with an
// error naming the version and that key.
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

	legacy := c.legacyV2Value()

	if c.isClient {
		v3 := !legacy
		return c.withHandshakeKey(v3, func(key []byte) error {
			if v3 {
				return c.handshakeClientV3(key)
			}
			return c.handshakeClientV2(key)
		})
	}

	// The server learns the version from the first byte BEFORE deriving any
	// key: v2 and v3 confirm under different keys, so nothing on the stream
	// can be interpreted until the version is known.
	var first [1]byte
	if _, err := io.ReadFull(c.rw, first[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrHandshake, err)
	}
	if first[0] == handshakeVersionV3 {
		return c.withHandshakeKey(true, func(key []byte) error {
			return c.handshakeServerV3(key)
		})
	}
	return c.withHandshakeKey(false, func(key []byte) error {
		if !legacy {
			return c.serverHandshakeVersionRefusal(key, first[0])
		}
		// Legacy v2 hello (the operator enabled the migration switch): the
		// byte already consumed is the first byte of the fixed-width name
		// field. Complete the field and run the unchanged v2 server flow.
		var nameBuf [nameField]byte
		nameBuf[0] = first[0]
		if _, err := io.ReadFull(c.rw, nameBuf[1:]); err != nil {
			return c.serverHandshakeFailure(key, err)
		}
		return c.handshakeServerV2(key, string(bytes.TrimRight(nameBuf[:], "\x00")))
	})
}

// withHandshakeKey owns the key-confirmation key's lifetime for one
// confirmation exchange: it derives the version's key, runs the flow with it,
// and erases the derived buffer in place when the flow returns — the session
// seed lives on, but the HMAC key derived from it (under the v2 or v3 label)
// has no life after its exchange. run must not retain key past its return:
// every flow here consumes the key synchronously.
func (c *Conn) withHandshakeKey(v3 bool, run func(key []byte) error) error {
	key, err := c.handshakeKeyVersion(v3)
	if err != nil {
		return err
	}
	defer zeroize(key)
	return run(key)
}

// handshakeClientV2 runs the pre-v3 client key-confirmation exchange: send
// [name][nonce][mac1], read [name][mac2], then the authenticated
// status/final/ack chain. This is the migration path (LegacyV2); the current
// protocol is handshakeClientV3.
func (c *Conn) handshakeClientV2(key []byte) error {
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
	return c.clientFinalize(key, mac1, mac2[:], serverName, clientOK)
}

// handshakeClientV3 runs the current client key-confirmation exchange:
// [0x03][name][nonce][mac1] out, [0x03][name][serverNonce][mac2V3] back. The
// server's reply carries a fresh liveness nonce; the client requires it to be
// non-zero, different from its own nonce, and bound into mac2V3, so a reply
// copied off the wire (the whole-session replay the v2 docs called a missing
// control) fails the gate instead of looking alive. On success the session's
// data keys are re-derived bound to the two nonces this exchange just proved
// fresh (bindDataKeysV3), so the exchange buys more than liveness.
func (c *Conn) handshakeClientV3(key []byte) error {
	if _, err := c.rw.Write([]byte{handshakeVersionV3}); err != nil {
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
	// Read ALL FOUR server fields before checking, so a policy mismatch or a
	// replayed nonce still consumes the server's whole reply and leaves the
	// stream aligned for the failure chain.
	var serverVersion [1]byte
	if _, err := io.ReadFull(c.rw, serverVersion[:]); err != nil {
		return c.clientHandshakeFieldsFailure(key, mac1)
	}
	serverName, err := readName(c.rw)
	if err != nil {
		return c.clientHandshakeFieldsFailure(key, mac1)
	}
	serverNonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(c.rw, serverNonce); err != nil {
		return c.clientHandshakeFieldsFailure(key, mac1)
	}
	var mac2 [macSize]byte
	if _, err := io.ReadFull(c.rw, mac2[:]); err != nil {
		return c.clientHandshakeFieldsFailure(key, mac1)
	}
	clientOK := serverVersion[0] == handshakeVersionV3 &&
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
// client versions: it declares the client's own view (status), verifies the
// server's authenticated final view, and answers with an authenticated ack so
// a corrupted final fails on both ends. mac2 is the server's confirmation MAC
// as read (v2 mac2 or v3 mac2V3); the chain binds it without re-deriving it.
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

// handshakeServerV2 runs the pre-v3 server key-confirmation flow for a hello
// already identified as v2: name is the reconstructed fixed-width name field.
// The wire and MAC layout are byte-identical to the historical server flow.
func (c *Conn) handshakeServerV2(key []byte, name string) error {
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
	return c.serverFinalize(key, name, nonce[:], mac1[:], mac2)
}

// handshakeServerV3 runs the current server key-confirmation flow for a hello
// already identified as v3. It mirrors handshakeServerV2 with the two v3
// changes: the reply repeats the version byte and carries a fresh liveness
// nonce bound into mac2V3. On success it re-keys the data cipher to the same
// nonce-bound keys the client derived (bindDataKeysV3).
func (c *Conn) handshakeServerV3(key []byte) error {
	name, err := readName(c.rw)
	if err != nil {
		return c.serverHandshakeFailureV3(key, err)
	}
	var nonce [nonceSize]byte
	if _, err := io.ReadFull(c.rw, nonce[:]); err != nil {
		return c.serverHandshakeFailureV3(key, err)
	}
	var mac1 [macSize]byte
	if _, err := io.ReadFull(c.rw, mac1[:]); err != nil {
		return c.serverHandshakeFailureV3(key, err)
	}
	// Fresh server liveness nonce, written BEFORE mac1 is checked (same
	// no-parking rule as v2): the client is blocked reading the reply.
	serverNonce := make([]byte, nonceSize)
	if _, err := rand.Read(serverNonce); err != nil {
		return err
	}
	mac2 := hmacSHA256(key, mac2InputV3(mac1[:], c.cipherName, serverNonce))
	if _, err := c.rw.Write([]byte{handshakeVersionV3}); err != nil {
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
	// 2026-12-06). Same ownership argument as handshakeClientV3.
	return c.bindDataKeysV3(nonce[:], serverNonce)
}

// serverFinalize runs the server half shared by both versions: read the
// client's authenticated status, verify everything the server can see
// (mac1 over the advertised name and client nonce, the name, the status MAC),
// answer with an authenticated final status, and require an authenticated ack
// so a corrupted final fails on both ends. mac2 is the confirmation MAC the
// server already wrote (v2 mac2 or v3 mac2V3).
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

// serverHandshakeFailureV3 is the v3 twin of serverHandshakeFailure: it answers
// with the v3 reply shape ([version][name][serverNonce][mac2V3] over an
// absent mac1) and then completes the status/final/ack reads so a corrupted or
// truncated v3 client handshake cannot leave the peer parked on a generic
// io.ReadWriter. The returned error is ErrHandshake wrapped with the read cause.
func (c *Conn) serverHandshakeFailureV3(key []byte, cause error) error {
	serverName := c.cipherName
	serverNonce := make([]byte, nonceSize)
	if _, err := rand.Read(serverNonce); err != nil {
		return errors.Join(fmt.Errorf("%w: %v", ErrHandshake, cause), err)
	}
	mac2 := hmacSHA256(key, mac2InputV3(nil, serverName, serverNonce))
	if _, err := c.rw.Write([]byte{handshakeVersionV3}); err != nil {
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

// serverHandshakeVersionRefusal refuses a hello that does not begin with the
// v3 version byte while the migration switch is off. The refusal line names
// the observed version and the LegacyV2 key so an operator hitting it with an
// old peer sees the exact remedy. Before returning it, the server runs the v2
// failure dance (name/mac2 out, status/final/ack through) so the v2 client it
// is refusing terminates on its own ErrHandshake instead of parking on the
// name/mac2 reply it is owed; the dance's transport error is secondary — the
// session dies on the refusal either way — so the named refusal is what the
// caller receives.
func (c *Conn) serverHandshakeVersionRefusal(key []byte, version byte) error {
	refusal := fmt.Errorf("%w: handshake version 0x%02x is not v3: upgrade the peer to v3, or set LegacyV2 = true on this server to admit v2 handshakes during migration",
		ErrHandshake, version)
	// The v2 hello carries no version byte: the refused byte is the first
	// byte of the peer's fixed-width name field, and a real v2 client is
	// mid-hello, blocked writing the rest. Drain the remaining 79 hello
	// bytes so the failure dance below can rendezvous instead of
	// deadlocking against a peer that is writing, not reading. A peer that
	// sends nothing at all only costs the handshake deadline — the session
	// dies on the refusal either way.
	_, _ = io.CopyN(io.Discard, c.rw, int64(nameField-1+nonceSize+macSize))
	_ = c.serverHandshakeFailure(key, refusal)
	return refusal
}

// handshakeKeyVersion derives the key-confirmation key. plain ignores the seed
// entirely, so it always uses a fixed 32-byte zero MAC key (empty or non-empty
// seed); otp and aesgcm require a non-empty seed and use a domain-separated
// derivation so the MAC key is independent of the OTP pads and AES key — and,
// across v2 and v3, independent per protocol version, so one seed cannot
// confirm keys under both versions with the same key. It derives from the copy
// seedValue hands out and erases that copy on the way out, on every path; the
// key it returns is a separate buffer the caller owns (see withHandshakeKey).
func (c *Conn) handshakeKeyVersion(v3 bool) ([]byte, error) {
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
	info := handshakeInfo
	if v3 {
		info = handshakeInfoV3
	}
	return expand.ExpandWithInfo(seed, []byte(info), macSize)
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
