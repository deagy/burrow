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
// exchange. The client (isClient) sends [name][nonce][mac1]; the server replies
// with its own [name][mac2 = HMAC(key, mac1 || serverName)]. The client then
// sends an authenticated status, the server sends an authenticated final status,
// and the client sends an authenticated ack. Both ends prove they can derive the
// shared keystream from the seed and compare the advertised name to the cipher
// actually installed, returning ErrHandshake on a policy mismatch.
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
