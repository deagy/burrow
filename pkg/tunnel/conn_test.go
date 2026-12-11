package tunnel

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/expand"
)

func newPair(t *testing.T, policy string) (*Conn, *Conn) {
	t.Helper()
	l, r := net.Pipe()
	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	// One role-aware Cipher per side: otp's pads and aesgcm's data keys are
	// direction-specific, so the client must use the c2s enc / s2c dec streams
	// and the server the opposite. plain is the only role-neutral policy.
	cipherL, err := p.MakeFor(policy, seed, true)
	if err != nil {
		t.Fatalf("Make client: %v", err)
	}
	cipherR, err := p.MakeFor(policy, seed, false)
	if err != nil {
		t.Fatalf("Make server: %v", err)
	}
	c1, err := NewConn(l, cipherL, true)
	if err != nil {
		t.Fatalf("NewConn client: %v", err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(r, cipherR, false)
	if err != nil {
		t.Fatalf("NewConn server: %v", err)
	}
	c2.SetSeed(seed)
	return c1, c2
}

func handshake(t *testing.T, c1, c2 *Conn) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- c1.Handshake() }()
	if err := c2.Handshake(); err != nil {
		// c2 failed first and this branch is already fatal; c1's outcome is
		// irrelevant collateral — drain so the goroutine finishes cleanly.
		if peerErr := <-done; peerErr != nil {
			t.Logf("c1 handshake also failed: %v (this branch is already fatal)", peerErr)
		}
		t.Fatalf("handshake: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("handshake (client): %v", err)
	}
}

func TestPlainCipher(t *testing.T) {
	c, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	pt := []byte("no-op encryption")
	ct, err := c.Encrypt(pt, nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := c.Decrypt(ct, nil)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("plain round trip: got %q want %q", got, pt)
	}
	if c.Name() != "plain" {
		t.Fatalf("name = %q, want plain", c.Name())
	}
}

func TestOTPCipher(t *testing.T) {
	p := NewPolicy()
	// Encrypt and Decrypt are direction-specific: a client cipher encrypts the
	// c2s pad and decrypts the s2c pad, so its own ciphertext is decrypted by
	// the opposite role.
	client, err := p.MakeFor("otp", []byte("shared-secret-key"), true)
	if err != nil {
		t.Fatalf("MakeFor client: %v", err)
	}
	server, err := p.MakeFor("otp", []byte("shared-secret-key"), false)
	if err != nil {
		t.Fatalf("MakeFor server: %v", err)
	}

	pt := []byte("attack at dawn")
	ct1, err := client.Encrypt(pt, nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(ct1, pt) {
		t.Fatalf("otp should change the bytes")
	}
	// The tunnel cipher's pad is continuous: repeating the same plaintext must
	// advance to a different pad, not restart at offset 0.
	ct2, err := client.Encrypt(pt, nil)
	if err != nil {
		t.Fatalf("Encrypt (second): %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatalf("otp repeated plaintext produced identical ciphertext")
	}
	// The server's Decrypt advances the c2s pad, so each client ciphertext
	// decrypts in order.
	got1, err := server.Decrypt(ct1, nil)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got1, pt) {
		t.Fatalf("otp round trip 1: got %q want %q", got1, pt)
	}
	got2, err := server.Decrypt(ct2, nil)
	if err != nil {
		t.Fatalf("Decrypt (second): %v", err)
	}
	if !bytes.Equal(got2, pt) {
		t.Fatalf("otp round trip 2: got %q want %q", got2, pt)
	}
	if client.Name() != "otp" {
		t.Fatalf("name = %q, want otp", client.Name())
	}
	if client.Overhead() != 0 {
		t.Fatalf("otp Overhead = %d, want 0", client.Overhead())
	}
}

func TestOTPFrameUniqueness(t *testing.T) {
	l, r := net.Pipe()
	cipher, err := NewPolicy().Make("otp", []byte("tunnel-unit-seed"))
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(l, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	pt := []byte("duplicate plaintext")

	done := make(chan error, 1)
	go func() {
		_, e1 := c.Write(pt)
		_, e2 := c.Write(pt)
		done <- errors.Join(e1, e2)
	}()

	var frames [][]byte
	for i := 0; i < 2; i++ {
		var hdr [9]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			t.Fatalf("read header %d: %v", i, err)
		}
		if hdr[8] != opData {
			t.Fatalf("frame %d opcode = 0x%02x, want 0x%02x", i, hdr[8], opData)
		}
		length := binary.BigEndian.Uint64(hdr[:8])
		ct := make([]byte, length)
		if _, err := io.ReadFull(r, ct); err != nil {
			t.Fatalf("read ct %d: %v", i, err)
		}
		frames = append(frames, ct)
	}
	if err := <-done; err != nil {
		t.Fatalf("write: %v", err)
	}
	if bytes.Equal(frames[0], frames[1]) {
		t.Fatalf("two identical plaintext frames produced identical ciphertext")
	}
	if bytes.Equal(frames[0], pt) {
		t.Fatalf("otp frame equals plaintext")
	}
}

func TestOTPStreamRoundTrip(t *testing.T) {
	c1, c2 := newPair(t, "otp")
	handshake(t, c1, c2)

	frames := [][]byte{
		[]byte("first frame"),
		[]byte("second frame"),
		[]byte("third frame"),
	}
	done := make(chan error, 1)
	go func() {
		var errs []error
		for _, f := range frames {
			if _, err := c1.Write(f); err != nil {
				errs = append(errs, err)
			}
		}
		errs = append(errs, c1.Close())
		done <- errors.Join(errs...)
	}()

	for i, f := range frames {
		buf := make([]byte, len(f))
		if _, err := io.ReadFull(c2, buf); err != nil {
			t.Fatalf("read frame %d: %v", i, err)
		}
		if !bytes.Equal(buf, f) {
			t.Fatalf("frame %d mismatch: got %q want %q", i, buf, f)
		}
	}
	if _, err := c2.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected io.EOF after frames, got %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("write/close: %v", err)
	}
}

func TestPolicyMake(t *testing.T) {
	p := NewPolicy()
	if _, err := p.Make("otp", []byte("tunnel-unit-seed")); err != nil {
		t.Fatalf("otp Make: %v", err)
	}
	if _, err := p.Make("plain", nil); err != nil {
		t.Fatalf("plain Make: %v", err)
	}
	if _, err := p.Make("aesgcm", []byte("tunnel-unit-seed")); err != nil {
		t.Fatalf("aesgcm Make: %v", err)
	}
	if _, err := p.Make("nope", []byte("tunnel-unit-seed")); err == nil {
		t.Fatalf("expected error for unknown policy")
	}
	if _, err := p.Make("otp", nil); err == nil {
		t.Fatalf("expected error for empty otp seed")
	}
	if _, err := p.Make("aesgcm", nil); err == nil {
		t.Fatalf("expected error for empty aesgcm seed")
	}
	names := p.Names()
	if len(names) != 3 || names[0] != "aesgcm" || names[1] != "otp" || names[2] != "plain" {
		t.Fatalf("Names = %v, want [aesgcm otp plain]", names)
	}
}

func TestConnRoundTrip(t *testing.T) {
	for _, policy := range []string{"plain", "otp", "aesgcm"} {
		c1, c2 := newPair(t, policy)
		handshake(t, c1, c2)

		pt := []byte("the quick brown fox jumps over the lazy dog")

		// net.Pipe.Write blocks until the peer reads, so run the write
		// concurrently with the read to avoid a single-goroutine deadlock.
		writeDone := make(chan error, 1)
		go func() {
			_, err := c1.Write(pt)
			writeDone <- err
		}()

		buf := make([]byte, len(pt))
		n, err := io.ReadFull(c2, buf)
		if err != nil {
			t.Fatalf("%s Read: %v", policy, err)
		}
		if err := <-writeDone; err != nil {
			t.Fatalf("%s Write: %v", policy, err)
		}
		if !bytes.Equal(buf[:n], pt) {
			t.Fatalf("%s round trip: got %q want %q", policy, buf[:n], pt)
		}
	}
}

// TestConnHandshake asserts a successful handshake for every built-in policy
// with matching seeds. (TestConnHandshakeFail covers the mismatched-seed path.)
func TestConnHandshake(t *testing.T) {
	for _, policy := range []string{"plain", "otp", "aesgcm"} {
		t.Run(policy, func(t *testing.T) {
			c1, c2 := newPair(t, policy)
			handshake(t, c1, c2)
		})
	}
}

func TestConnHandshakeFail(t *testing.T) {
	l, r := net.Pipe()
	seed := []byte("shared-secret-key")
	p := NewPolicy()
	cipher, err := p.Make("otp", seed)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c1, err := NewConn(l, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(r, cipher, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c2.SetSeed([]byte("wrong-secret-key"))

	done := make(chan error, 2)
	go func() { done <- c1.Handshake() }()
	done <- c2.Handshake()

	// Both ends must report ErrHandshake: the server flushes mac2 before its
	// mac1 check, so the client never blocks reading it.
	if err := <-done; !errors.Is(err, ErrHandshake) {
		t.Fatalf("server handshake = %v, want ErrHandshake", err)
	}
	if err := <-done; !errors.Is(err, ErrHandshake) {
		t.Fatalf("client handshake = %v, want ErrHandshake", err)
	}
}

func TestForward(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	handshake(t, c1, c2)

	payload := []byte("forwarded through the tunnel")
	go func() {
		_, _ = io.Copy(c1, bytes.NewReader(payload))
		_ = c1.Close()
	}()

	buf := make([]byte, len(payload))
	n, err := io.ReadFull(c2, buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("forward: got %q want %q", buf[:n], payload)
	}
}

// TestWriteTooLarge verifies the sender rejects a frame larger than MaxFrame
// before emitting any bytes.
func TestWriteTooLarge(t *testing.T) {
	var buf bytes.Buffer
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(&buf, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	large := make([]byte, maxFrame+1)
	if _, err := c.Write(large); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("Write = %v, want ErrFrameTooLarge", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("sender wrote %d bytes despite ErrFrameTooLarge", buf.Len())
	}
}

// TestReceiverOversizedFrame verifies a malicious oversized header is still
// rejected by the receiver, with the drain bounded by drainTimeout.
func TestReceiverOversizedFrame(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(r, cipher, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetDrainTimeout(50 * time.Millisecond)

	length := uint64(maxFrame) + 1
	writeDone := make(chan error, 1)
	go func() {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], length)
		hdr[8] = opData
		writeDone <- writeAll(l, hdr[:])
	}()

	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("Read = %v, want ErrFrameTooLarge", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("oversized drain took %s, want bounded", elapsed)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("raw header write: %v", err)
	}
}

// TestConnConcurrentReadWrite exercises the Conn mutexes under concurrency. It
// runs concurrent Writes and concurrent Reads on a single Conn each; those paths
// serialize on the send slot and readMu respectively and must not race under -race.
// The two directions are tested separately so the synchronous net.Pipe can't
// deadlock the single direction mutex (a Read blocking on the pipe while holding
// readMu would starve another Read).
func TestConnConcurrentReadWrite(t *testing.T) {
	c1w, c2w := newPair(t, "plain")
	handshake(t, c1w, c2w)
	pt := []byte("concurrent tunnel traffic")

	// --- concurrent Writers on one Conn, drained by the peer ---
	writeDone := make(chan error, 4)
	for i := 0; i < 3; i++ {
		go func() { _, err := c1w.Write(pt); writeDone <- err }()
	}
	go func() {
		buf := make([]byte, len(pt))
		for i := 0; i < 3; i++ {
			if _, err := io.ReadFull(c2w, buf); err != nil {
				writeDone <- err
				return
			}
			if !bytes.Equal(buf, pt) {
				writeDone <- errors.New("write mismatch")
				return
			}
		}
		writeDone <- nil
	}()
	for i := 0; i < 4; i++ {
		if err := <-writeDone; err != nil {
			t.Fatalf("concurrent write: %v", err)
		}
	}

	// --- concurrent Readers on one Conn, fed by the peer ---
	c1r, c2r := newPair(t, "plain")
	handshake(t, c1r, c2r)
	readDone := make(chan error, 4)
	go func() {
		for i := 0; i < 3; i++ {
			if _, err := c2r.Write(pt); err != nil {
				readDone <- err
				return
			}
		}
		readDone <- nil
	}()
	for i := 0; i < 3; i++ {
		go func() {
			buf := make([]byte, len(pt))
			n, err := io.ReadFull(c1r, buf)
			if err != nil {
				readDone <- err
				return
			}
			if !bytes.Equal(buf[:n], pt) {
				readDone <- errors.New("read mismatch")
				return
			}
			readDone <- nil
		}()
	}
	for i := 0; i < 4; i++ {
		if err := <-readDone; err != nil {
			t.Fatalf("concurrent read: %v", err)
		}
	}
}

// TestConnConcurrentReadWriteFullDuplex verifies Read and Write on the SAME Conn
// proceed concurrently without deadlocking now that they guard separate mutexes.
// c1 writes pt and reads the echo at the same time; c2 bridges the two
// directions.
func TestConnConcurrentReadWriteFullDuplex(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	handshake(t, c1, c2)

	pt := []byte("concurrent tunnel traffic")
	done := make(chan error, 3)

	// c1 writes pt (uses the send slot).
	go func() { _, err := c1.Write(pt); done <- err }()

	// c1 reads the echo concurrently (uses readMu).
	go func() {
		buf := make([]byte, len(pt))
		_, err := io.ReadFull(c1, buf)
		if err != nil {
			done <- err
			return
		}
		if !bytes.Equal(buf, pt) {
			done <- errors.New("echo mismatch")
			return
		}
		done <- nil
	}()

	// c2 echoes: reads pt from c1, writes it back.
	go func() {
		buf := make([]byte, len(pt))
		if _, err := io.ReadFull(c2, buf); err != nil {
			done <- err
			return
		}
		_, err := c2.Write(buf)
		done <- err
	}()

	for i := 0; i < 3; i++ {
		if err := <-done; err != nil {
			t.Fatalf("full-duplex concurrent rw: %v", err)
		}
	}
}

func TestWriteEmpty(t *testing.T) {
	c1, c2 := newPair(t, "otp")
	handshake(t, c1, c2)

	// net.Pipe.Write blocks until the peer reads, so run the empty write
	// concurrently with the read.
	writeDone := make(chan error, 1)
	go func() { _, e := c1.Write(nil); writeDone <- e }()

	// Read exactly one frame into a 1-byte buffer: Conn.Read drives
	// readFrame, which consumes the zero-length frame's 8-byte length
	// prefix. io.ReadFull with a 0-length buffer returns immediately without
	// reading, so it would never drain the length and Write would block.
	if _, err := c2.Read(make([]byte, 1)); err != nil {
		t.Fatalf("Read empty frame: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("Write(nil): %v", err)
	}
}

// TestAEADRoundTrip verifies an aesgcm frame round-trips through the tunnel.
func TestAEADRoundTrip(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)

	pt := []byte("authenticated payload")
	writeDone := make(chan error, 1)
	go func() { _, err := c1.Write(pt); writeDone <- err }()

	buf := make([]byte, len(pt))
	if _, err := io.ReadFull(c2, buf); err != nil {
		t.Fatalf("aesgcm Read: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("aesgcm Write: %v", err)
	}
	if !bytes.Equal(buf, pt) {
		t.Fatalf("aesgcm round trip: got %q want %q", buf, pt)
	}
}

// TestAEADOverhead verifies ciphertext is nonce+tag (28 bytes) longer than the
// plaintext, is non-deterministic, and round-trips.
func TestAEADOverhead(t *testing.T) {
	p := NewPolicy()
	c, err := p.Make("aesgcm", []byte("tunnel-unit-seed"))
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	// The cipher seals with the outgoing-direction key and opens with the
	// incoming-direction key, so the opener for a client-sealed frame is a
	// server-role instance on the same seed.
	rx, err := p.MakeFor("aesgcm", []byte("tunnel-unit-seed"), false)
	if err != nil {
		t.Fatalf("MakeFor server: %v", err)
	}
	pt := []byte("hello world")
	ct1, err := c.Encrypt(pt, nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	ct2, err := c.Encrypt(pt, nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatalf("aesgcm Encrypt not randomised across calls")
	}
	if len(ct1) != len(pt)+aeadOverhead {
		t.Fatalf("ct len = %d, want %d", len(ct1), len(pt)+aeadOverhead)
	}
	empty, err := c.Encrypt(nil, nil)
	if err != nil {
		t.Fatalf("Encrypt(nil): %v", err)
	}
	if len(empty) != aeadOverhead {
		t.Fatalf("empty Encrypt len = %d, want %d", len(empty), aeadOverhead)
	}
	got, err := rx.Decrypt(ct1, nil)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("aesgcm round trip: got %q want %q", got, pt)
	}
	if c.Overhead() != aeadOverhead {
		t.Fatalf("Overhead = %d, want %d", c.Overhead(), aeadOverhead)
	}
}

// aesgcmLegacyCipher rebuilds the pre-FIPS aesgcm construction — cipher.NewGCM
// with the caller supplying the 12-byte IV, frame written as nonce || Seal
// output — under the given key-derivation label, so the tests here can hold
// both sides of the wire-crossing guarantee on live frames instead of trusting
// opaque fixture bytes alone. In FIPS 140-only mode cipher.NewGCM refuses to be
// constructed, which is exactly the defect the production path no longer has;
// callers of this helper skip under that mode.
func aesgcmLegacyCipher(t *testing.T, seed, info []byte) cipher.AEAD {
	t.Helper()
	key, err := expand.ExpandWithInfo(seed, info, aeadKeySize)
	if err != nil {
		t.Fatalf("legacy aesgcm key expand: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("legacy aesgcm block: %v", err)
	}
	aed, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("legacy aesgcm NewGCM: %v", err)
	}
	return aed
}

// sealAESGCMLegacy seals pt under aad with the old construction and an
// explicit nonce under the given derivation label, writing nonce || ctext ||
// tag exactly as the old production Encrypt did.
func sealAESGCMLegacy(t *testing.T, seed, info, nonce, pt, aad []byte) []byte {
	t.Helper()
	aed := aesgcmLegacyCipher(t, seed, info)
	buf := make([]byte, 0, aeadNonceSize+len(pt)+aeadTagSize)
	buf = append(buf, nonce...)
	return aed.Seal(buf, nonce, pt, aad)
}

// openAESGCMLegacy decrypts a production frame using only the old
// construction under the given derivation label: it splits the leading nonce
// and trailing tag itself.
func openAESGCMLegacy(t *testing.T, seed, info, frame, aad []byte) ([]byte, error) {
	t.Helper()
	if len(frame) < aeadOverhead {
		return nil, fmt.Errorf("frame too short: %d bytes", len(frame))
	}
	aed := aesgcmLegacyCipher(t, seed, info)
	return aed.Open(nil, frame[:aeadNonceSize], frame[aeadNonceSize:], aad)
}

// TestAEADWireLayout locks the aesgcm frame structure that both constructions
// share: ciphertext is exactly nonce || ct || tag — len == len(pt)+28 — with a
// fresh random nonce in the leading 12 bytes of every frame, decryptable
// end-to-end, and aad still authenticated. Because the production AEAD
// generates the nonce internally, the byte-level lock is the fixed golden
// vector (TestAEADLegacyGCMGoldenVector); this test locks everything the
// randomness does not touch.
//
// Mutation: reverting the production constructor to cipher.NewGCM makes this
// package fail under GODEBUG=fips140=only (make fips) — NewGCM is refused in
// that mode; that is the named mutation for the whole aesgcm layout suite.
func TestAEADWireLayout(t *testing.T) {
	p := NewPolicy()
	c, err := p.Make("aesgcm", []byte("wire-layout-seed"))
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	// Receiver-side opener for the c2s frames sealed above.
	rx, err := p.MakeFor("aesgcm", []byte("wire-layout-seed"), false)
	if err != nil {
		t.Fatalf("MakeFor server: %v", err)
	}
	pt := []byte("wire layout under test")
	aad := []byte{0, 0, 0, 0, 0, 0, 0, byte(len(pt)), opData}
	f1, err := c.Encrypt(pt, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	f2, err := c.Encrypt(pt, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if len(f1) != len(pt)+aeadOverhead {
		t.Fatalf("frame len = %d, want %d", len(f1), len(pt)+aeadOverhead)
	}
	if bytes.Equal(f1[:aeadNonceSize], f2[:aeadNonceSize]) {
		t.Fatalf("leading 12 bytes identical across seals: %x", f1[:aeadNonceSize])
	}
	for i, f := range [][]byte{f1, f2} {
		got, err := rx.Decrypt(f, aad)
		if err != nil {
			t.Fatalf("Decrypt(frame %d): %v", i, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("Decrypt(frame %d) = %q, want %q", i, got, pt)
		}
	}
	if _, err := rx.Decrypt(f1, []byte("different aad")); err == nil {
		t.Fatalf("Decrypt with wrong aad succeeded; aad is not authenticated")
	}
}

// TestAEADLegacyGCMGoldenVector locks the exact wire bytes against a frame
// produced by the old cipher.NewGCM construction over this fixed seed, nonce,
// plaintext, and aad, keyed under the c2s derivation label — the key the
// client seals its outgoing direction with and the server opens it with. The
// constant is generated, not hand-written, but once fixed any layout change —
// nonce/tag order, tag length, key derivation — makes Decrypt reject or misopen
// it. The opposite-direction key must reject the same frame: the payload
// direction is part of the key, not just of the header. It runs under FIPS
// 140-only mode too, where it proves an old build's frame still opens and the
// direction split still holds.
func TestAEADLegacyGCMGoldenVector(t *testing.T) {
	seed := []byte("cross-compat-seed-32b")
	pt := []byte("authenticated payload")
	aad := []byte{0, 0, 0, 0, 0, 0, 0, byte(len(pt)), opData}
	const goldenHex = "000102030405060708090a0b" +
		"cb5984f91d447c0bbd44597e0a6d927805e3027f480263ce5d0d97b7aba6aa7bd4eb5d1606"
	golden, err := hex.DecodeString(goldenHex)
	if err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	if len(golden) != len(pt)+aeadOverhead {
		t.Fatalf("golden len = %d, want %d", len(golden), len(pt)+aeadOverhead)
	}
	// The c2s stream ends at the server: a server-role instance holds the
	// matching receive key.
	server, err := NewPolicy().MakeFor("aesgcm", seed, false)
	if err != nil {
		t.Fatalf("MakeFor server: %v", err)
	}
	got, err := server.Decrypt(golden, aad)
	if err != nil {
		t.Fatalf("Decrypt(golden): %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("Decrypt(golden) = %q, want %q", got, pt)
	}
	if _, err := server.Decrypt(golden, []byte("different aad")); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("Decrypt(golden, wrong aad) = %v, want ErrAuthFailed", err)
	}
	// The opposite-direction key must not open a c2s-keyed frame either:
	// this is the direction lock at the byte level.
	client, err := NewPolicy().MakeFor("aesgcm", seed, true)
	if err != nil {
		t.Fatalf("MakeFor client: %v", err)
	}
	if _, err := client.Decrypt(golden, aad); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("client Decrypt(golden) = %v, want ErrAuthFailed", err)
	}
	// The production path (sealSeq/openSeq, the AAD it now seals with) must
	// fail closed on the legacy frame: it was sealed without the implicit
	// sequence number in the AAD, so a strict receiver must not open it. The
	// same receiver opens a frame sealed by the production path at position 0.
	t.Run("production path opens production frame and rejects legacy", func(t *testing.T) {
		sc, err := NewPolicy().MakeFor("aesgcm", seed, true)
		if err != nil {
			t.Fatalf("MakeFor client: %v", err)
		}
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], uint64(len(pt)+aeadOverhead))
		hdr[8] = opData
		ct, err := sc.Encrypt(pt, seqAAD(hdr[:], 0))
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		if len(ct) != len(pt)+aeadOverhead {
			t.Fatalf("production ct = %d bytes, want %d", len(ct), len(pt)+aeadOverhead)
		}
		// The production frame opens under the receiver side (the server-role
		// instance holds the matching receive key for the client's c2s seal).
		rx, err := NewPolicy().MakeFor("aesgcm", seed, false)
		if err != nil {
			t.Fatalf("MakeFor server: %v", err)
		}
		got, err := rx.Decrypt(ct, seqAAD(hdr[:], 0))
		if err != nil {
			t.Fatalf("Decrypt(production frame) = %v, want nil", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("Decrypt(production frame) = %q, want %q", got, pt)
		}
		if _, err := rx.Decrypt(golden, seqAAD(aad, 0)); err == nil {
			t.Fatal("Decrypt(legacy golden frame) opened cleanly — the legacy frame must not open under the sequence-bound AAD")
		}
	})
}

// TestAEADLegacyGCMCrossCompatibility proves both directions of the crossing
// on live frames, under each direction's own key: a ciphertext sealed by the
// old explicit-nonce construction opens under production Decrypt, and a
// ciphertext sealed by production Encrypt opens under the old construction. It
// also pins that the in-test legacy path reproduces the golden bytes for BOTH
// directions, so the two locks cannot drift apart, and that the two goldens
// differ — the same seed seals different bytes per direction. The old
// construction is unavailable in FIPS 140-only mode — that is the point of the
// production change — so the live crossing skips there and the golden vector
// test carries the layout proof.
func TestAEADLegacyGCMCrossCompatibility(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("old explicit-nonce construction is refused in fips 140-only mode; golden vector covers the layout there")
	}
	seed := []byte("cross-compat-seed-32b")
	pt := []byte("authenticated payload")
	aad := []byte{0, 0, 0, 0, 0, 0, 0, byte(len(pt)), opData}
	nonce := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	const c2sGoldenHex = "000102030405060708090a0b" +
		"cb5984f91d447c0bbd44597e0a6d927805e3027f480263ce5d0d97b7aba6aa7bd4eb5d1606"
	const s2cGoldenHex = "000102030405060708090a0b" +
		"5b0a7ffcfc769baf53a3cef6ad3e1575b18feb03d9d0259fb2950a6b0bd7b04cc5b14962aa"

	// The in-test legacy path must be byte-identical to the golden constants,
	// one per direction label, and the two must differ.
	oldC2S := sealAESGCMLegacy(t, seed, []byte(aeadC2SInfo), nonce, pt, aad)
	if hex.EncodeToString(oldC2S) != c2sGoldenHex {
		t.Fatalf("legacy c2s seal = %x, want golden %s", oldC2S, c2sGoldenHex)
	}
	oldS2C := sealAESGCMLegacy(t, seed, []byte(aeadS2CInfo), nonce, pt, aad)
	if hex.EncodeToString(oldS2C) != s2cGoldenHex {
		t.Fatalf("legacy s2c seal = %x, want golden %s", oldS2C, s2cGoldenHex)
	}
	if bytes.Equal(oldC2S, oldS2C) {
		t.Fatalf("c2s and s2c frames identical: directions share one key")
	}

	client, err := NewPolicy().MakeFor("aesgcm", seed, true)
	if err != nil {
		t.Fatalf("MakeFor client: %v", err)
	}
	server, err := NewPolicy().MakeFor("aesgcm", seed, false)
	if err != nil {
		t.Fatalf("MakeFor server: %v", err)
	}

	// old c2s seal -> server-role production open: the server is the receiver
	// of the c2s stream, so its incoming-direction key is c2s.
	got, err := server.Decrypt(oldC2S, aad)
	if err != nil {
		t.Fatalf("Decrypt(old c2s seal): %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("Decrypt(old c2s seal) = %q, want %q", got, pt)
	}

	// production seal -> old open, under the matching direction key.
	newFrame, err := client.Encrypt(pt, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got2, err := openAESGCMLegacy(t, seed, []byte(aeadC2SInfo), newFrame, aad)
	if err != nil {
		t.Fatalf("legacy Open(new c2s seal): %v", err)
	}
	if !bytes.Equal(got2, pt) {
		t.Fatalf("legacy Open(new c2s seal) = %q, want %q", got2, pt)
	}
	oldFrame, err := server.Encrypt(pt, aad)
	if err != nil {
		t.Fatalf("server Encrypt: %v", err)
	}
	got3, err := openAESGCMLegacy(t, seed, []byte(aeadS2CInfo), oldFrame, aad)
	if err != nil {
		t.Fatalf("legacy Open(new s2c seal): %v", err)
	}
	if !bytes.Equal(got3, pt) {
		t.Fatalf("legacy Open(new s2c seal) = %q, want %q", got3, pt)
	}

	// A production frame's leading nonce must still be a valid explicit IV
	// for the old construction: corrupting it must fail authentication there.
	tamper := bytes.Clone(newFrame)
	tamper[0] ^= 0xFF
	if _, err := openAESGCMLegacy(t, seed, []byte(aeadC2SInfo), tamper, aad); err == nil {
		t.Fatalf("legacy Open accepted a frame with a corrupted nonce prefix")
	}
}

// TestAEADEOF verifies CloseWrite emits a length-28 authenticated EOF frame
// under aesgcm, and that the peer receives io.EOF after data.
func TestAEADEOF(t *testing.T) {
	// Raw frame shape: length = overhead, op = opEOF, ct decrypts to empty
	// under the receiving side's (server-role) key.
	var buf bytes.Buffer
	cl, err := NewPolicy().Make("aesgcm", []byte("tunnel-unit-seed"))
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	rx, err := NewPolicy().MakeFor("aesgcm", []byte("tunnel-unit-seed"), false)
	if err != nil {
		t.Fatalf("MakeFor server: %v", err)
	}
	c, err := NewConn(&buf, cl, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	if err := c.writeControlEOF(closeWriteTimeout); err != nil {
		t.Fatalf("writeControlEOF: %v", err)
	}
	raw := buf.Bytes()
	if len(raw) != 9+aeadOverhead {
		t.Fatalf("EOF frame length = %d, want %d", len(raw), 9+aeadOverhead)
	}
	length := binary.BigEndian.Uint64(raw[:8])
	if length != uint64(aeadOverhead) {
		t.Fatalf("EOF length field = %d, want %d", length, aeadOverhead)
	}
	if raw[8] != opEOF {
		t.Fatalf("EOF opcode = 0x%02x, want 0x%02x", raw[8], opEOF)
	}
	pt, err := rx.Decrypt(raw[9:], seqAAD(raw[:9], 0))
	if err != nil {
		t.Fatalf("EOF decrypt: %v", err)
	}
	if len(pt) != 0 {
		t.Fatalf("EOF plaintext = %d bytes, want 0", len(pt))
	}

	// Full pair: data then authenticated EOF.
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	payload := []byte("data before authenticated eof")
	done := make(chan error, 1)
	go func() {
		_, werr := c1.Write(payload)
		cerr := c1.Close()
		done <- errors.Join(werr, cerr)
	}()
	b := make([]byte, len(payload))
	if _, err := io.ReadFull(c2, b); err != nil {
		t.Fatalf("read data: %v", err)
	}
	if !bytes.Equal(b, payload) {
		t.Fatalf("data mismatch: %q", b)
	}
	if _, err := c2.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected io.EOF after data, got %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("write/close: %v", err)
	}
}

// TestForgedEOF verifies a bare [0, opEOF] frame is rejected under aesgcm and
// still accepted as EOF under plain.
func TestForgedEOF(t *testing.T) {
	forged := func(length uint64) []byte {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], length)
		hdr[8] = opEOF
		return hdr[:]
	}

	// aesgcm: length must be 28, so a bare [0, opEOF] is a protocol violation.
	var buf bytes.Buffer
	cipher, err := NewPolicy().Make("aesgcm", []byte("tunnel-unit-seed"))
	if err != nil {
		t.Fatalf("Make aesgcm: %v", err)
	}
	c, err := NewConn(&buf, cipher, false)
	if err != nil {
		t.Fatalf("NewConn aesgcm: %v", err)
	}
	if _, err := buf.Write(forged(0)); err != nil {
		t.Fatalf("buffer write: %v", err)
	}
	if _, err := c.readFrame(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("forged aesgcm EOF = %v, want ErrProtocol", err)
	}

	// aesgcm: length 28 but an unauthenticated body fails auth.
	var bufAuth bytes.Buffer
	cipherAuth, err := NewPolicy().Make("aesgcm", []byte("tunnel-unit-seed"))
	if err != nil {
		t.Fatalf("Make aesgcm auth: %v", err)
	}
	cAuth, err := NewConn(&bufAuth, cipherAuth, false)
	if err != nil {
		t.Fatalf("NewConn aesgcm auth: %v", err)
	}
	if _, err := bufAuth.Write(forged(uint64(aeadOverhead))); err != nil {
		t.Fatalf("buffer write header: %v", err)
	}
	if _, err := bufAuth.Write(make([]byte, aeadOverhead)); err != nil {
		t.Fatalf("buffer write body: %v", err)
	}
	if _, err := cAuth.readFrame(); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("forged aesgcm EOF body = %v, want ErrAuthFailed", err)
	}

	// plain: overhead 0, so the same 9-byte frame is the legitimate EOF.
	var bufPlain bytes.Buffer
	plain, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make plain: %v", err)
	}
	cPlain, err := NewConn(&bufPlain, plain, false)
	if err != nil {
		t.Fatalf("NewConn plain: %v", err)
	}
	if _, err := bufPlain.Write(forged(0)); err != nil {
		t.Fatalf("buffer write: %v", err)
	}
	if _, err := cPlain.readFrame(); err != io.EOF {
		t.Fatalf("plain EOF = %v, want io.EOF", err)
	}
}

// TestFrameLengthMatchesCT verifies the header length equals the actual
// ciphertext length for an expanding cipher.
func TestFrameLengthMatchesCT(t *testing.T) {
	var buf bytes.Buffer
	cipher, err := NewPolicy().Make("aesgcm", []byte("tunnel-unit-seed"))
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(&buf, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	pt := []byte("framed payload")
	if _, err := c.Write(pt); err != nil {
		t.Fatalf("Write: %v", err)
	}
	raw := buf.Bytes()
	if len(raw) < 9 {
		t.Fatalf("frame too short: %d bytes", len(raw))
	}
	length := binary.BigEndian.Uint64(raw[:8])
	ct := raw[9:]
	if length != uint64(len(ct)) {
		t.Fatalf("header length = %d, actual ct = %d", length, len(ct))
	}
	if length != uint64(len(pt)+aeadOverhead) {
		t.Fatalf("header length = %d, want %d", length, len(pt)+aeadOverhead)
	}
}

// extraByteCipher claims zero overhead but returns one extra byte, so Write
// must reject the frame instead of desynchronizing the receiver.
type extraByteCipher struct{}

func (c *extraByteCipher) Name() string  { return "extra" }
func (c *extraByteCipher) Overhead() int { return 0 }
func (c *extraByteCipher) Encrypt(pt, aad []byte) ([]byte, error) {
	out := make([]byte, len(pt)+1)
	copy(out, pt)
	return out, nil
}
func (c *extraByteCipher) Decrypt(ct, aad []byte) ([]byte, error) {
	if len(ct) == 0 {
		return nil, nil
	}
	return ct[:len(ct)-1], nil
}

// TestCustomCipherFraming verifies Write rejects a cipher whose ciphertext
// length disagrees with len(pt)+Overhead() before writing anything.
func TestCustomCipherFraming(t *testing.T) {
	var buf bytes.Buffer
	c, err := NewConn(&buf, &extraByteCipher{}, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	if _, err := c.Write([]byte("hello")); !errors.Is(err, ErrCipherFraming) {
		t.Fatalf("Write = %v, want ErrCipherFraming", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("wrote %d bytes despite framing error", buf.Len())
	}
}

// TestAEADOpcodeAuth verifies the 9-byte frame header is the GCM AAD: flipping
// the opcode byte (or any header byte) changes the authenticated header, so
// Decrypt fails auth rather than returning garbled plaintext.
func TestAEADOpcodeAuth(t *testing.T) {
	p := NewPolicy()
	c, err := p.Make("aesgcm", []byte("tunnel-unit-seed"))
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	// Open on the receiving side's key: a wrong-direction open would fail for
	// the wrong reason and vacuate the AAD checks below.
	rx, err := p.MakeFor("aesgcm", []byte("tunnel-unit-seed"), false)
	if err != nil {
		t.Fatalf("MakeFor server: %v", err)
	}
	pt := []byte("hello tunnel")
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(len(pt)+aeadOverhead))
	hdr[8] = opData
	ct, err := c.Encrypt(pt, hdr[:])
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	// Sanity: the original header decrypts cleanly.
	if _, err := rx.Decrypt(ct, hdr[:]); err != nil {
		t.Fatalf("Decrypt with original header: %v", err)
	}
	// Flip the opcode byte: the header is the AAD, so the tag no longer matches.
	hdr[8] = opEOF
	if _, err := rx.Decrypt(ct, hdr[:]); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("opcode flip: err = %v, want ErrAuthFailed", err)
	}
	// Any header byte change fails auth, not just the opcode.
	hdr[8] = opData
	hdr[0] ^= 0xFF
	if _, err := rx.Decrypt(ct, hdr[:]); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("length flip: err = %v, want ErrAuthFailed", err)
	}
}

// TestAEADKeyDomainSeparation verifies the per-direction AES keys differ from
// each other and from the handshake MAC key, which is derived with the
// tunnel:handshake:v1 domain.
func TestAEADKeyDomainSeparation(t *testing.T) {
	seed := []byte("tunnel-unit-seed")
	macKey, err := expand.ExpandWithInfo(seed, []byte(handshakeInfo), 32)
	if err != nil {
		t.Fatalf("mac key: %v", err)
	}
	c2sKey, err := expand.ExpandWithInfo(seed, []byte(aeadC2SInfo), 32)
	if err != nil {
		t.Fatalf("c2s key: %v", err)
	}
	s2cKey, err := expand.ExpandWithInfo(seed, []byte(aeadS2CInfo), 32)
	if err != nil {
		t.Fatalf("s2c key: %v", err)
	}
	if bytes.Equal(c2sKey, s2cKey) {
		t.Fatalf("c2s and s2c keys are identical for the same seed")
	}
	if bytes.Equal(macKey, c2sKey) || bytes.Equal(macKey, s2cKey) {
		t.Fatalf("aesgcm key not domain-separated from handshake MAC key")
	}
	// The old unseparated derivation must differ from all of them.
	naive, err := expand.Expand(seed, 32)
	if err != nil {
		t.Fatalf("naive key: %v", err)
	}
	if bytes.Equal(naive, macKey) || bytes.Equal(naive, c2sKey) || bytes.Equal(naive, s2cKey) {
		t.Fatalf("unseparated expand key equals a domain-separated key")
	}
	// The same distinctness must hold where it matters — through the policy:
	// a frame sealed in one direction fails to open in the other, in both
	// directions, for the same seed.
	p := NewPolicy()
	client, err := p.MakeFor("aesgcm", seed, true)
	if err != nil {
		t.Fatalf("MakeFor client: %v", err)
	}
	server, err := p.MakeFor("aesgcm", seed, false)
	if err != nil {
		t.Fatalf("MakeFor server: %v", err)
	}
	var aad [9]byte
	aad[8] = opData
	fromClient, err := client.Encrypt([]byte("direction probe"), aad[:])
	if err != nil {
		t.Fatalf("client Encrypt: %v", err)
	}
	if _, err := client.Decrypt(fromClient, aad[:]); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("client opened its own direction's frame: %v", err)
	}
	if _, err := server.Decrypt(fromClient, aad[:]); err != nil {
		t.Fatalf("server Decrypt(client frame): %v", err)
	}
	fromServer, err := server.Encrypt([]byte("direction probe"), aad[:])
	if err != nil {
		t.Fatalf("server Encrypt: %v", err)
	}
	if _, err := client.Decrypt(fromServer, aad[:]); err != nil {
		t.Fatalf("client Decrypt(server frame): %v", err)
	}
	if _, err := server.Decrypt(fromServer, aad[:]); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("server opened its own direction's frame: %v", err)
	}
}

// reflectorTransport models an on-path attacker with full stream visibility:
// everything the session writes is captured, and the attacker can inject any
// bytes it has ever observed back into what the session reads. It mirrors the
// reflection scenario without the client's own bytes ever reaching a genuine
// peer, so a session-level read of an injected frame is exactly a frame
// arriving from the peer direction.
type reflectorTransport struct {
	mu      sync.Mutex
	cond    *sync.Cond
	rmu     sync.Mutex   // serializes at most one concurrent reader
	writes  bytes.Buffer // everything the session wrote (attacker's copy)
	inbound bytes.Buffer // bytes the session will read
	closed  bool
}

func newReflectorTransport() *reflectorTransport {
	rt := &reflectorTransport{}
	rt.cond = sync.NewCond(&rt.mu)
	return rt
}

// inject queues bytes for the session's next reads.
func (rt *reflectorTransport) inject(p []byte) {
	rt.mu.Lock()
	rt.inbound.Write(p)
	rt.cond.Broadcast()
	rt.mu.Unlock()
}

// written returns everything the session has written so far.
func (rt *reflectorTransport) written() []byte {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return append([]byte(nil), rt.writes.Bytes()...)
}

func (rt *reflectorTransport) Write(p []byte) (int, error) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.closed {
		return 0, io.ErrClosedPipe
	}
	rt.writes.Write(p)
	return len(p), nil
}

func (rt *reflectorTransport) Read(p []byte) (int, error) {
	rt.rmu.Lock()
	defer rt.rmu.Unlock()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for rt.inbound.Len() == 0 && !rt.closed {
		rt.cond.Wait()
	}
	if rt.inbound.Len() == 0 {
		return 0, io.EOF
	}
	return rt.inbound.Read(p)
}

func (rt *reflectorTransport) Close() error {
	rt.mu.Lock()
	rt.closed = true
	rt.cond.Broadcast()
	rt.mu.Unlock()
	return nil
}

// TestAEADReflectedFramesRejected is the reflection matrix: an in-path
// attacker copies the client's OWN EOF and DATA frames back at it, as if they
// had arrived from the server direction. Under one shared data key these
// frames authenticated — a reflected EOF ended the stream "cleanly" (the
// strict-EOF rule silently satisfied by the attacker's own copy, the honest
// exit code lost) and a reflected DATA frame read back as peer payload. With
// per-direction keys every reflected frame fails authentication: Read keeps
// returning a non-nil error instead of io.EOF or reflected plaintext.
//
// Mutation: restoring a single role-neutral aesgcm key makes the reflected
// frames open — the EOF sub-test ends with a clean io.EOF and the DATA
// sub-test decodes the attacker's replayed payload, failing both (seen red).
func TestAEADReflectedFramesRejected(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()

	t.Run("reflected EOF", func(t *testing.T) {
		cl, err := p.MakeFor("aesgcm", seed, true)
		if err != nil {
			t.Fatalf("MakeFor client: %v", err)
		}
		rt := newReflectorTransport()
		rt.inject(reflectFrameEOF(t, cl))
		c, err := NewConn(rt, cl, true)
		if err != nil {
			t.Fatalf("NewConn: %v", err)
		}
		_, err = c.Read(make([]byte, 16))
		if err == nil {
			t.Fatal("reflected EOF read cleanly")
		}
		if err == io.EOF {
			t.Fatal("reflected EOF accepted as an authenticated stream end (exit-0 class)")
		}
		if !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("reflected EOF err = %v, want ErrAuthFailed", err)
		}
		// Strict-EOF consequence: io.EOF is reserved for an AUTHENTICATED EOF
		// frame, so the reflection can never present the session a clean Done.
		// The read ends in a non-nil authentication error — the exit-1 class —
		// with eofSeen still unset: an unclean end the host must report.
		// Close the transport first: the graceful half of Close drains
		// for the peer's EOF, and this modelled attacker never sends one.
		_ = rt.Close()
		_ = c.Close()
	})

	t.Run("reflected DATA", func(t *testing.T) {
		cl, err := p.MakeFor("aesgcm", seed, true)
		if err != nil {
			t.Fatalf("MakeFor client: %v", err)
		}
		rt := newReflectorTransport()
		rt.inject(reflectFrameData(t, cl, []byte("echo of my own write")))
		c, err := NewConn(rt, cl, true)
		if err != nil {
			t.Fatalf("NewConn: %v", err)
		}
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err == nil {
			t.Fatalf("reflected DATA opened as peer payload: %q", buf[:n])
		}
		if !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("reflected DATA err = %v, want ErrAuthFailed", err)
		}
		if n != 0 {
			t.Fatalf("reflected DATA leaked %d plaintext bytes", n)
		}
		// Close the transport first: the graceful half of Close drains
		// for the peer's EOF, and this modelled attacker never sends one.
		_ = rt.Close()
		_ = c.Close()
	})
}

// reflectFrameEOF builds the exact 9+28-byte EOF frame a client-role session
// puts on the wire for CloseWrite: authenticated empty plaintext under the
// outgoing (c2s) direction key.
func reflectFrameEOF(t *testing.T, cl Cipher) []byte {
	t.Helper()
	return sealWireFrame(t, cl, opEOF, nil)
}

// reflectFrameData builds the exact frame a client-role session writes for
// pt on the DATA path.
func reflectFrameData(t *testing.T, cl Cipher, pt []byte) []byte {
	t.Helper()
	return sealWireFrame(t, cl, opData, pt)
}

func sealWireFrame(t *testing.T, cl Cipher, op byte, pt []byte) []byte {
	t.Helper()
	// Exactly what Conn puts on the wire: the 9-byte header (ciphertext
	// length = len(pt)+overhead, opcode) as the AEAD additional data, then
	// the ciphertext sealed under the instance's outgoing-direction key.
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], uint64(len(pt)+aeadOverhead))
	hdr[8] = op
	ct, err := cl.Encrypt(pt, hdr[:])
	if err != nil {
		t.Fatalf("seal wire frame: %v", err)
	}
	return append(append([]byte(nil), hdr[:]...), ct...)
}

// TestAEADBidiInteropRoundTripsAcrossRekey proves a real client<->server pair
// still works in BOTH directions after the per-direction key derivation, and
// again after a rekey: each side's writes open only under the peer's matching
// incoming-direction key, and a rekey rotates BOTH of a side's keys to the new
// epoch's pair, so traffic keeps flowing on both streams. Under a wrong
// mapping (both sides sealing one direction, or only one key rotating) the
// round trips stop arriving.
func TestAEADBidiInteropRoundTripsAcrossRekey(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)

	// Rekey needs live readers on both sides: the client's dispatches REPLY,
	// the server's dispatches INIT and CONFIRM. The helper returns when the
	// exchange's control frames are done, leaving both streams at a frame
	// boundary for the explicit round trips below.
	c2done := make(chan error, 1)
	// The server dispatches exactly the two exchange frames it receives:
	// INIT (which produces the REPLY) and CONFIRM (which adopts the keys).
	go readControlFrames(t, c2, 2, c2done)
	c1done := make(chan error, 1)
	// The client reader consumes exactly the REPLY; the REPLY dispatch runs
	// inside readFrame, so one frame is the whole inbound half.
	go readControlFrames(t, c1, 1, c1done)
	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	if err := <-c1done; err != nil {
		t.Fatalf("client control reader: %v", err)
	}
	if err := <-c2done; err != nil {
		t.Fatalf("server control reader: %v", err)
	}
	if c1.KeyEpoch() != 1 {
		t.Fatalf("client epoch = %d, want 1", c1.KeyEpoch())
	}
	if c2.KeyEpoch() != 1 {
		t.Fatalf("server epoch = %d, want 1", c2.KeyEpoch())
	}

	// Both directions after the rekey, byte-exact, twice over: the adopted
	// epoch must be reusable, not one-shot. net.Pipe is synchronous, so each
	// leg writes from a goroutine while the peer reads.
	for _, round := range []string{"first", "second"} {
		want1 := "post-rekey client to server " + round
		w1 := make(chan error, 1)
		go func() { _, err := c1.Write([]byte(want1)); w1 <- err }()
		buf := make([]byte, len(want1))
		if _, err := io.ReadFull(c2, buf); err != nil {
			t.Fatalf("%s server Read: %v", round, err)
		}
		if err := <-w1; err != nil {
			t.Fatalf("%s client Write: %v", round, err)
		}
		if string(buf) != want1 {
			t.Fatalf("%s: server received %q, want %q", round, buf, want1)
		}
		want2 := "post-rekey server to client " + round
		w2 := make(chan error, 1)
		go func() { _, err := c2.Write([]byte(want2)); w2 <- err }()
		buf = make([]byte, len(want2))
		if _, err := io.ReadFull(c1, buf); err != nil {
			t.Fatalf("%s client Read: %v", round, err)
		}
		if err := <-w2; err != nil {
			t.Fatalf("%s server Write: %v", round, err)
		}
		if string(buf) != want2 {
			t.Fatalf("%s: client received %q, want %q", round, buf, want2)
		}
	}
	_ = c1.Close()
	_ = c2.Close()
}

// readControlFrames reads and dispatches exactly n frames on c, requiring each
// to be a control frame (the rekey exchange carries no user data), then
// reports the first error. readFrame is unsuitable here because it parks until
// user data or a stream end; readFrameOnce returns after each control frame.
func readControlFrames(t *testing.T, c *Conn, n int, done chan<- error) {
	t.Helper()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for i := 0; i < n; i++ {
		_, err := c.readFrameOnce()
		if err != nil && !errors.Is(err, errControlConsumed) {
			done <- err
			return
		}
	}
	done <- nil
}

// TestAEADShortFrame verifies short frames error instead of panicking (GCM.Open
// panics on a nonce shorter than 12 bytes).
func TestAEADShortFrame(t *testing.T) {
	for _, length := range []uint64{0, 1, 11, 15, 27} {
		l, r := net.Pipe()
		cipherL, err := NewPolicy().Make("aesgcm", []byte("tunnel-unit-seed"))
		if err != nil {
			t.Fatalf("Make: %v", err)
		}
		cipherR, err := NewPolicy().Make("aesgcm", []byte("tunnel-unit-seed"))
		if err != nil {
			t.Fatalf("Make: %v", err)
		}
		c1, err := NewConn(l, cipherL, true)
		if err != nil {
			t.Fatalf("NewConn: %v", err)
		}
		_ = c1 // raw frame written directly on the pipe below
		c2, err := NewConn(r, cipherR, false)
		if err != nil {
			t.Fatalf("NewConn: %v", err)
		}
		// Hand-write a DATA frame with `length` ciphertext bytes. Write
		// concurrently with the read: net.Pipe.Write blocks until the peer
		// reads, so a sequential write-then-read would deadlock.
		writeDone := make(chan error, 1)
		go func() {
			var hdr [9]byte
			binary.BigEndian.PutUint64(hdr[:8], length)
			hdr[8] = opData
			err1 := writeAll(l, hdr[:])
			if length > 0 {
				ct := make([]byte, length)
				rand.Read(ct)
				err1 = errors.Join(err1, writeAll(l, ct))
			}
			writeDone <- err1
		}()

		buf := make([]byte, 1)
		_, err = c2.Read(buf)
		if werr := <-writeDone; werr != nil {
			t.Fatalf("raw write: %v", werr)
		}
		if !errors.Is(err, ErrFrameTooShort) {
			t.Fatalf("length %d: read = %v, want ErrFrameTooShort", length, err)
		}
	}
}

// writeAll writes p and returns the first error, if any.
func writeAll(l net.Conn, p []byte) error {
	for len(p) > 0 {
		n, err := l.Write(p)
		if err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

// TestAEADTamper verifies a flipped ciphertext byte is rejected with
// ErrAuthFailed and never decodes to the plaintext.
func TestAEADTamper(t *testing.T) {
	l, r := net.Pipe()
	cipherL, err := NewPolicy().Make("aesgcm", []byte("tunnel-unit-seed"))
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	cipherR, err := NewPolicy().Make("aesgcm", []byte("tunnel-unit-seed"))
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c1, err := NewConn(l, cipherL, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c2, err := NewConn(r, cipherR, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	pt := []byte("authenticated payload")
	done := make(chan error, 1)
	go func() { _, err := c1.Write(pt); done <- err }()

	var hdr [9]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatalf("read header: %v", err)
	}
	length := binary.BigEndian.Uint64(hdr[:8])
	ct := make([]byte, length)
	if _, err := io.ReadFull(r, ct); err != nil {
		t.Fatalf("read ct: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("write: %v", err)
	}
	ct[len(ct)-1] ^= 0xFF // flip a byte in the tag region

	// Feed the tampered frame back to c2 by writing to l, concurrently with
	// c2's read (net.Pipe.Write blocks until the peer reads).
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- errors.Join(writeAll(l, hdr[:]), writeAll(l, ct))
	}()

	buf := make([]byte, len(pt))
	_, err = io.ReadFull(c2, buf)
	if err == nil {
		t.Fatalf("expected auth error, read succeeded")
	}
	if werr := <-writeDone; werr != nil {
		t.Fatalf("rewrite: %v", werr)
	}
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("tamper read = %v, want ErrAuthFailed", err)
	}
}

// TestEOFDistinctFromEmpty verifies an EOF frame is distinguishable from an
// empty DATA frame.
func TestEOFDistinctFromEmpty(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	handshake(t, c1, c2)

	done := make(chan error, 2)
	go func() {
		_, werr := c1.Write(nil) // empty DATA frame
		cerr := c1.CloseWrite()  // EOF frame
		done <- errors.Join(werr, cerr)
	}()

	// First read: empty DATA frame -> (0, nil).
	if n, err := c2.Read(make([]byte, 1)); err != nil || n != 0 {
		t.Fatalf("empty frame read = (%d, %v), want (0, nil)", n, err)
	}
	// Second read: EOF (this also unblocks CloseWrite on c1).
	if _, err := c2.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected io.EOF, got %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("write+CloseWrite: %v", err)
	}
}

// TestHalfClose verifies CloseWrite ends the read side but leaves it open to
// read, even over net.Pipe (which has no CloseWrite).
func TestHalfClose(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	handshake(t, c1, c2)

	// c1 signals EOF (blocks until c2 reads it).
	go func() { _ = c1.CloseWrite() }()

	if _, err := c2.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("c2 expected EOF, got %v", err)
	}

	// c2 writes a frame; c1 (still open) must read it.
	writeDone := make(chan error, 1)
	go func() { _, err := c2.Write([]byte("after eof")); writeDone <- err }()

	buf := make([]byte, 9)
	if _, err := c1.Read(buf); err != nil {
		t.Fatalf("c1.Read after half-close: %v", err)
	}
	if !bytes.Equal(buf, []byte("after eof")) {
		t.Fatalf("half-close data mismatch: %q", buf)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("c2.Write: %v", err)
	}
}

// TestCloseIdempotent verifies Close is idempotent and best-effort.
func TestCloseIdempotent(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	handshake(t, c1, c2)
	// Drain c2 so the EOF-frame write in Close doesn't block on the pipe.
	go func() {
		buf := make([]byte, 1)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()
	if err := c1.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := c1.Close(); err != nil {
		t.Fatalf("second Close (want nil): %v", err)
	}
}

// TestFrameOverheadCached verifies Conn caches the cipher overhead at NewConn.
func TestFrameOverheadCached(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	if c1.frameOverhead != aeadOverhead || c2.frameOverhead != aeadOverhead {
		t.Fatalf("aesgcm frameOverhead = %d/%d, want %d", c1.frameOverhead, c2.frameOverhead, aeadOverhead)
	}
	p1, p2 := newPair(t, "plain")
	if p1.frameOverhead != 0 || p2.frameOverhead != 0 {
		t.Fatalf("plain frameOverhead = %d/%d, want 0", p1.frameOverhead, p2.frameOverhead)
	}
	o1, o2 := newPair(t, "otp")
	if o1.frameOverhead != 0 || o2.frameOverhead != 0 {
		t.Fatalf("otp frameOverhead = %d/%d, want 0", o1.frameOverhead, o2.frameOverhead)
	}
}

// wireRecorder captures exactly the bytes the Conn it wraps puts on the
// transport while armed. Recording is armed only AFTER the handshake, so the
// captured bytes are precisely the session's C2S data frames — what an
// on-path attacker would splice into a later session. It is not a net.Conn,
// so the wrapped Conn keeps deadline-free (net.Pipe) behavior, but it does
// expose Close so Conn.CloseTransport reaches the real pipe end.
type wireRecorder struct {
	net.Conn
	armed bool
	rec   bytes.Buffer
}

func (w *wireRecorder) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	if w.armed {
		w.rec.Write(p[:n])
	}
	return n, err
}

// recordSessionFrames runs one full session (handshake + client→server
// payloads) on seed and returns the exact C2S data-frame bytes the client put
// on the wire. The server side verifies the plaintext while draining, so the
// recording can only come from a working session.
func recordSessionFrames(t *testing.T, policy string, seed []byte, payloads ...[]byte) []byte {
	t.Helper()
	l, r := net.Pipe()
	rec := &wireRecorder{Conn: l}
	p := NewPolicy()
	cl, err := p.MakeFor(policy, seed, true)
	if err != nil {
		t.Fatalf("MakeFor client: %v", err)
	}
	srv, err := p.MakeFor(policy, seed, false)
	if err != nil {
		t.Fatalf("MakeFor server: %v", err)
	}
	c1, err := NewConn(rec, cl, true)
	if err != nil {
		t.Fatalf("NewConn client: %v", err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(r, srv, false)
	if err != nil {
		t.Fatalf("NewConn server: %v", err)
	}
	c2.SetSeed(seed)
	handshake(t, c1, c2)
	rec.armed = true
	want := make([]byte, 0, 1024)
	for _, pl := range payloads {
		want = append(want, pl...)
	}
	sink := make(chan []byte, 1)
	go func() {
		got := make([]byte, 0, 1024)
		buf := make([]byte, 512)
		for {
			n, err := c2.Read(buf)
			if n > 0 {
				got = append(got, buf[:n]...)
			}
			if err != nil {
				sink <- got
				return
			}
		}
	}()
	for _, pl := range payloads {
		if _, err := c1.Write(pl); err != nil {
			t.Fatalf("session A Write: %v", err)
		}
	}
	rec.armed = false
	_ = c1.CloseTransport() // ends the sink with whatever the server verified
	got := <-sink
	_ = c2.CloseTransport()
	if !bytes.Equal(got, want) {
		t.Fatalf("session A server saw %q, want %q", got, want)
	}
	return append([]byte(nil), rec.rec.Bytes()...)
}

// newHandshakedConn builds one side of a fresh handshake-complete session on
// seed over the given transport end.
func newHandshakedConn(t *testing.T, rw io.ReadWriter, policy string, seed []byte,
	isClient bool) *Conn {
	t.Helper()
	cipher, err := NewPolicy().MakeFor(policy, seed, isClient)
	if err != nil {
		t.Fatalf("MakeFor: %v", err)
	}
	c, err := NewConn(rw, cipher, isClient)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetSeed(seed)
	return c
}

// TestAEADCrossSessionReplay pins the cross-session splice posture on a STATIC
// seed — the same seed file used for two consecutive sessions, no rekey — at
// Conn level with real handshakes.
//
// The handshake-bound data keys (HKDF-Extract(salt = clientNonce ||
// serverNonce, seed) + per-direction expand, owner ruling 2026-12-06 closing
// paladin M-1) mean a frame recorded from session A must FAIL authentication
// in a fresh session B on the same seed: B's Read hits authDeath
// (ErrAuthFailed, session killed). Sessions that never run the handshake —
// ciphers built directly on a seed — keep the seed-only keys and the splice
// posture; the third subtest pins that byte-compat witness.
//
// Mutation: removing the bindDataKeysV3 call from the handshake flows
// (session keys back to seed-only) turns the first subtest green-when-it-must-
// be-red (the splice is accepted again); reverting the derivation to
// Expand(seed, info) turns TestV3DataKeyDerivationGoldens red; dropping or
// reordering the salt in the extract turns the same goldens red.
func TestAEADCrossSessionReplay(t *testing.T) {
	seed := []byte("tunnel-unit-seed")
	payloads := [][]byte{[]byte("session A frame 0"), []byte("session A frame 1")}

	t.Run("handshake-bound sessions reject frames recorded on the same static seed", func(t *testing.T) {
		frames := recordSessionFrames(t, "aesgcm", seed, payloads...)
		if len(frames) == 0 {
			t.Fatal("no C2S frames recorded")
		}
		lB, rB := net.Pipe()
		cB1 := newHandshakedConn(t, lB, "aesgcm", seed, true)
		cB2 := newHandshakedConn(t, rB, "aesgcm", seed, false)
		handshake(t, cB1, cB2)
		// The splice: A's frames enter B's server read path in place of B's
		// own client traffic (the attacker drops the live frames).
		go func() { _, _ = lB.Write(frames) }()
		_, err := cB2.Read(make([]byte, 512))
		if !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("session B Read(injected) = %v, want ErrAuthFailed", err)
		}
		if f := cB2.fatal(); !errors.Is(f, ErrAuthFailed) {
			t.Fatalf("session B fatal = %v, want the authDeath kill", f)
		}
		_ = cB1.CloseTransport()
		_ = cB2.CloseTransport()
	})

	t.Run("static constructors stay seed-only", func(t *testing.T) {
		// The cipher-level byte-compat witness: without any handshake, a frame
		// encrypted under one aesgcm instance still decrypts under a fresh
		// opposite-role instance on the same seed. The nonce binding lives in
		// the handshake's cipher swap, so sessions built directly on a seed
		// keep this behavior byte-identically.
		pt := []byte("session A payload")
		cA, err := NewPolicy().Make("aesgcm", seed)
		if err != nil {
			t.Fatalf("Make: %v", err)
		}
		ct, err := cA.Encrypt(pt, nil)
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		cB, err := NewPolicy().MakeFor("aesgcm", seed, false)
		if err != nil {
			t.Fatalf("MakeFor: %v", err)
		}
		got, err := cB.Decrypt(ct, nil)
		if err != nil {
			t.Fatalf("Decrypt on fresh instance: %v", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("cross-session decrypt = %q, want %q", got, pt)
		}
	})
}

// TestOTPCrossSessionPadDivergence pins the otp half of owner ruling
// 2026-12-06 (paladin M-1): with two sessions on one static seed, the v3
// handshake's nonce-bound pads no longer repeat across sessions — the
// seed-as-two-time-pad reuse is gone. otp has no integrity, so the splice
// cannot authDeath; the witness is that the spliced ciphertext opens to
// DIFFERENT plaintext in the new session (different pad), while the same
// session still round-trips (asserted inside recordSessionFrames).
//
// Mutation: dropping the salt (or the whole bindDataKeysV3 swap) makes both
// sessions expand seed-only pads again, and the divergence assertion goes red.
func TestOTPCrossSessionPadDivergence(t *testing.T) {
	seed := []byte("tunnel-unit-seed")
	payload := bytes.Repeat([]byte("A"), 32)
	frames := recordSessionFrames(t, "otp", seed, payload)
	lB, rB := net.Pipe()
	cB1 := newHandshakedConn(t, lB, "otp", seed, true)
	cB2 := newHandshakedConn(t, rB, "otp", seed, false)
	handshake(t, cB1, cB2)
	go func() { _, _ = lB.Write(frames) }()
	got := make([]byte, 0, len(payload))
	buf := make([]byte, 512)
	for len(got) < len(payload) {
		n, err := cB2.Read(buf)
		if err != nil {
			t.Fatalf("spliced otp Read = %v", err)
		}
		got = append(got, buf[:n]...)
	}
	if bytes.Equal(got[:len(payload)], payload) {
		t.Fatal("otp pads repeated across v3 sessions on the same static seed: two-time-pad is back")
	}
	_ = cB1.CloseTransport()
	_ = cB2.CloseTransport()
}

// TestCloseIdempotentTCP verifies Close() returns nil on a second call over a
// real TCP conn, where net.Conn.Close() yields a non-ErrClosedPipe error on a
// double close (net.Pipe's Close() returns nil, hiding the bug).
func TestCloseIdempotentTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no tcp listen")
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer func() { _ = c.Close() }()
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		// This listener was created by this test on 127.0.0.1:0, so
		// a dial failure is a real signal (listener-address regression, fd
		// exhaustion), not an environment limitation — it must retire the
		// test no more than a failed assertion would. Only the net.Listen
		// failure above stays a skip.
		t.Fatalf("dial to own listener: %v", err)
	}
	defer func() { _ = client.Close() }()

	plain, _ := NewPolicy().Make("plain", nil)
	c, _ := NewConn(client, plain, true)
	if err := c.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close over TCP = %v, want nil", err)
	}
}

// TestMaxFrameBoundary pins the aesgcm framing behavior: maxFrame bounds ct
// (not pt), so maxFrame-overhead bytes of plaintext pass and one more byte is
// rejected by the sender before any bytes are written.
func TestMaxFrameBoundary(t *testing.T) {
	t.Run("passes at maxFrame-overhead", func(t *testing.T) {
		c1, c2 := newPair(t, "aesgcm")
		handshake(t, c1, c2)
		pt := make([]byte, maxFrame-aeadOverhead)
		done := make(chan error, 1)
		go func() { _, err := c1.Write(pt); done <- err }()
		drain(t, c2, len(pt))
		if err := <-done; err != nil {
			t.Fatalf("sender Write = %v, want nil", err)
		}
	})

	t.Run("sender errors at maxFrame-overhead-plus-one", func(t *testing.T) {
		c1, c2 := newPair(t, "aesgcm")
		handshake(t, c1, c2)
		pt := make([]byte, maxFrame-aeadOverhead+1)
		if _, err := c1.Write(pt); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("sender Write = %v, want ErrFrameTooLarge", err)
		}
		_ = c2 // no frame emitted, so the peer has nothing to read
	})
}

// drain reads exactly want plaintext bytes from c, tolerating a trailing EOF.
func drain(t *testing.T, c *Conn, want int) {
	t.Helper()
	buf := make([]byte, 65536)
	got := 0
	for got < want {
		n, err := c.Read(buf)
		if err != nil && err != io.EOF {
			t.Fatalf("drain Read: %v", err)
		}
		got += n
		if n == 0 {
			break
		}
	}
	if got != want {
		t.Fatalf("drained %d bytes, want %d", got, want)
	}
}

// TestReadName covers the fixed-width name field: names shorter than 8 bytes
// are zero-padded and trailing padding is trimmed; a short stream is an error.
func TestReadName(t *testing.T) {
	cases := []struct {
		field   []byte
		want    string
		wantErr bool
	}{
		{nameFieldBytes("plain"), "plain", false},
		{nameFieldBytes("aesgcm!!"), "aesgcm!!", false},
		{nameFieldBytes(""), "", false},
		{[]byte("abc"), "", true}, // fewer than 8 bytes
	}
	for _, tc := range cases {
		got, err := readName(bytes.NewReader(tc.field))
		if tc.wantErr {
			if err == nil {
				t.Fatalf("readName(%q) = %q, want error", tc.field, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("readName(%q): %v", tc.field, err)
		}
		if got != tc.want {
			t.Fatalf("readName(%q) = %q, want %q", tc.field, got, tc.want)
		}
	}
}

// TestOversizedLengths feeds headers with lengths that must not overflow int64
// or trigger a length-sized allocation. A body-less buffer makes the drain
// finite for the lengths that are drained, and exposes the MaxInt64 cutoff.
func TestOversizedLengths(t *testing.T) {
	lengths := []uint64{
		uint64(maxFrame) + 1,
		1 << 40,
		1 << 63,
		^uint64(0),
	}
	for _, length := range lengths {
		buf := new(bytes.Buffer)
		cipher, err := NewPolicy().Make("plain", nil)
		if err != nil {
			t.Fatalf("Make: %v", err)
		}
		c, err := NewConn(buf, cipher, false)
		if err != nil {
			t.Fatalf("NewConn: %v", err)
		}
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], length)
		hdr[8] = opData
		if _, err := buf.Write(hdr[:]); err != nil {
			t.Fatalf("buffer write: %v", err)
		}
		if _, err := c.readFrame(); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("length %d: readFrame = %v, want ErrFrameTooLarge", length, err)
		}
	}
}

// TestPlainHandshakeNoSeed verifies plain ignores the seed and accepts an empty
// one, unlike otp/aesgcm.
func TestPlainHandshakeNoSeed(t *testing.T) {
	l, r := net.Pipe()
	p := NewPolicy()
	cipherL, err := p.Make("plain", nil)
	if err != nil {
		t.Fatalf("Make client: %v", err)
	}
	cipherR, err := p.Make("plain", nil)
	if err != nil {
		t.Fatalf("Make server: %v", err)
	}
	c1, err := NewConn(l, cipherL, true)
	if err != nil {
		t.Fatalf("NewConn client: %v", err)
	}
	c1.SetSeed(nil)
	c2, err := NewConn(r, cipherR, false)
	if err != nil {
		t.Fatalf("NewConn server: %v", err)
	}
	c2.SetSeed(nil)
	handshake(t, c1, c2)
}

// TestConnHandshakePolicyMismatch verifies a policy mismatch is reported by
// both ends, and the client reads the server's name+mac2 before failing.
func TestConnHandshakePolicyMismatch(t *testing.T) {
	l, r := net.Pipe()
	seed := []byte("same-seed-value")
	p := NewPolicy()
	clientCipher, err := p.Make("aesgcm", seed)
	if err != nil {
		t.Fatalf("Make client: %v", err)
	}
	serverCipher, err := p.Make("plain", seed)
	if err != nil {
		t.Fatalf("Make server: %v", err)
	}
	c1, err := NewConn(l, clientCipher, true)
	if err != nil {
		t.Fatalf("NewConn client: %v", err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(r, serverCipher, false)
	if err != nil {
		t.Fatalf("NewConn server: %v", err)
	}
	c2.SetSeed(seed)

	clientDone := make(chan error, 1)
	go func() { clientDone <- c1.Handshake() }()
	serverErr := c2.Handshake()
	if !errors.Is(serverErr, ErrHandshake) {
		t.Fatalf("server handshake = %v, want ErrHandshake", serverErr)
	}
	if err := <-clientDone; !errors.Is(err, ErrHandshake) {
		t.Fatalf("client handshake = %v, want ErrHandshake", err)
	}
}

// TestNewConnWithPolicy verifies the safe constructor builds the cipher and the
// handshake seed from the same seed, caches the cipher overhead, and rejects a
// nil policy.
func TestNewConnWithPolicy(t *testing.T) {
	seed := []byte("policy-seed-value")
	p := NewPolicy()
	c, err := NewConnWithPolicy(new(bytes.Buffer), p, "aesgcm", seed, true)
	if err != nil {
		t.Fatalf("NewConnWithPolicy: %v", err)
	}
	if c.cipherName != "aesgcm" {
		t.Fatalf("cipher name = %q, want aesgcm", c.cipherName)
	}
	if c.policyName != "aesgcm" {
		t.Fatalf("pinned registry key = %q, want aesgcm", c.policyName)
	}
	if c.frameOverhead != aeadOverhead {
		t.Fatalf("cached overhead = %d, want %d", c.frameOverhead, aeadOverhead)
	}
	if !bytes.Equal(c.seed, seed) {
		t.Fatalf("handshake seed = %q, want %q", c.seed, seed)
	}
	// The cipher must be derived from the same seed: a fresh peer-role cipher
	// with that seed decrypts what this Conn's session cipher encrypts. At
	// construction the session cipher is the epoch-0 receive cipher; the Conn
	// keeps no separate epoch-0 reference.
	ct, err := c.recvCipher.Encrypt([]byte("seed-coupling"), nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	fresh, err := p.MakeFor("aesgcm", seed, false)
	if err != nil {
		t.Fatalf("MakeFor fresh: %v", err)
	}
	pt, err := fresh.Decrypt(ct, nil)
	if err != nil {
		t.Fatalf("Decrypt fresh: %v", err)
	}
	if string(pt) != "seed-coupling" {
		t.Fatalf("fresh cipher decrypted %q, want %q", pt, "seed-coupling")
	}

	if _, err := NewConnWithPolicy(new(bytes.Buffer), nil, "plain", nil, true); err == nil {
		t.Fatalf("nil policy accepted")
	}
}

// TestRegisterLongName pins the 8-byte handshake name field: 9 bytes is
// rejected, 8 bytes is accepted.
func TestRegisterLongName(t *testing.T) {
	p := NewPolicy()
	if err := p.Register("", NewPlain); err == nil {
		t.Fatalf("empty policy name accepted")
	}
	if err := p.Register("123456789", NewPlain); err == nil {
		t.Fatalf("9-byte policy name accepted")
	}
	if err := p.Register("12345678", NewPlain); err != nil {
		t.Fatalf("8-byte policy name rejected: %v", err)
	}
	if _, err := p.Make("12345678", nil); err != nil {
		t.Fatalf("8-byte policy not usable: %v", err)
	}
}

// waitHandshakeLock waits until m is held (by Handshake) or the deadline
// passes, so data can start after the handshake gate is actually engaged.
func waitHandshakeLock(m *sync.Mutex) {
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !m.TryLock() {
			return
		}
		m.Unlock()
		time.Sleep(time.Millisecond)
	}
}

// TestHandshakeConcurrent starts a handshake and then data traffic on a pair.
// The handshake gate serializes the data ops, so no frame interleaves with the
// handshake fields; the payload still round-trips under -race.
func TestHandshakeConcurrent(t *testing.T) {
	seed := []byte("concurrent-handshake-seed")
	l, r := net.Pipe()
	p := NewPolicy()
	c1, err := NewConnWithPolicy(l, p, "aesgcm", seed, true)
	if err != nil {
		t.Fatalf("NewConnWithPolicy client: %v", err)
	}
	c2, err := NewConnWithPolicy(r, p, "aesgcm", seed, false)
	if err != nil {
		t.Fatalf("NewConnWithPolicy server: %v", err)
	}

	h1 := make(chan error, 1)
	h2 := make(chan error, 1)
	go func() { h1 <- c1.Handshake() }()
	go func() { h2 <- c2.Handshake() }()

	waitHandshakeLock(&c1.handshakeMu)
	waitHandshakeLock(&c2.handshakeMu)

	pt := []byte("concurrent payload")
	writeDone := make(chan error, 1)
	go func() {
		_, err := c1.Write(pt)
		writeDone <- err
	}()

	buf := make([]byte, len(pt))
	if _, err := io.ReadFull(c2, buf); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if !bytes.Equal(buf, pt) {
		t.Fatalf("payload = %q, want %q", buf, pt)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := <-h1; err != nil {
		t.Fatalf("handshake client: %v", err)
	}
	if err := <-h2; err != nil {
		t.Fatalf("handshake server: %v", err)
	}
}

// appendFrame appends a frame header and body to buf.
func appendFrame(buf *bytes.Buffer, length uint64, op byte, body []byte) {
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], length)
	hdr[8] = op
	buf.Write(hdr[:])
	buf.Write(body)
}

// TestMalformedEOF verifies a length-mismatched EOF frame drains its body before
// ErrProtocol, so the next DATA frame is still read at the right boundary.
func TestMalformedEOF(t *testing.T) {
	buf := new(bytes.Buffer)
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(buf, cipher, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}

	// plain EOF overhead is 0; length 3 is malformed and carries a body.
	appendFrame(buf, 3, opEOF, []byte("abc"))
	appendFrame(buf, 5, opData, []byte("hello"))

	if _, err := c.readFrame(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("malformed EOF: %v, want ErrProtocol", err)
	}
	n, err := c.readFrame()
	if err != nil {
		t.Fatalf("following DATA frame: %v", err)
	}
	if n != 5 || !bytes.Equal(c.buf, []byte("hello")) {
		t.Fatalf("following DATA payload = %q (%d bytes), want %q", c.buf, n, "hello")
	}
}

// TestUnknownOpcodeDrain verifies an unknown opcode drains its declared body
// before ErrProtocol, so the next DATA frame is still read at the right boundary.
func TestUnknownOpcodeDrain(t *testing.T) {
	buf := new(bytes.Buffer)
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(buf, cipher, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}

	appendFrame(buf, 4, 0x06, []byte("wxyz"))
	appendFrame(buf, 5, opData, []byte("hello"))

	if _, err := c.readFrame(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("unknown opcode: %v, want ErrProtocol", err)
	}
	n, err := c.readFrame()
	if err != nil {
		t.Fatalf("following DATA frame: %v", err)
	}
	if n != 5 || !bytes.Equal(c.buf, []byte("hello")) {
		t.Fatalf("following DATA payload = %q (%d bytes), want %q", c.buf, n, "hello")
	}
}

// failFirstRW injects one write error and then succeeds. It simulates a
// timed-out EOF write without poisoning the underlying writer.
type failFirstRW struct {
	rw     io.ReadWriter
	failed bool
	err    error
}

func (f *failFirstRW) Read(p []byte) (int, error) { return f.rw.Read(p) }
func (f *failFirstRW) Write(p []byte) (int, error) {
	if !f.failed {
		f.failed = true
		return 0, f.err
	}
	return f.rw.Write(p)
}

// TestOTPDirectionSeparation verifies the two OTP directions use independent
// pads: the same plaintext encrypted by client and server differs, and each
// side decrypts the other's ciphertext.
func TestOTPDirectionSeparation(t *testing.T) {
	seed := []byte("direction-seed")
	p := NewPolicy()
	client, err := p.MakeFor("otp", seed, true)
	if err != nil {
		t.Fatalf("MakeFor client: %v", err)
	}
	server, err := p.MakeFor("otp", seed, false)
	if err != nil {
		t.Fatalf("MakeFor server: %v", err)
	}

	pt := []byte("same plaintext")
	ctC, err := client.Encrypt(pt, nil)
	if err != nil {
		t.Fatalf("client Encrypt: %v", err)
	}
	ctS, err := server.Encrypt(pt, nil)
	if err != nil {
		t.Fatalf("server Encrypt: %v", err)
	}
	if bytes.Equal(ctC, ctS) {
		t.Fatalf("client and server pads produced identical ciphertext")
	}

	// The server's outgoing ciphertext uses the s2c pad, which the client's
	// Decrypt consumes.
	got, err := client.Decrypt(ctS, nil)
	if err != nil {
		t.Fatalf("client Decrypt server ciphertext: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("client Decrypt = %q, want %q", got, pt)
	}

	// And the client's outgoing ciphertext uses the c2s pad, which the server's
	// Decrypt consumes.
	got, err = server.Decrypt(ctC, nil)
	if err != nil {
		t.Fatalf("server Decrypt client ciphertext: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("server Decrypt = %q, want %q", got, pt)
	}
}

// TestOTPHandshakeKeySeparation verifies the handshake MAC key is distinct from
// both OTP direction pads and from the unseparated expand derivation.
func TestOTPHandshakeKeySeparation(t *testing.T) {
	seed := []byte("key-seed-material")
	macKey, err := expand.ExpandWithInfo(seed, []byte(handshakeInfo), macSize)
	if err != nil {
		t.Fatalf("handshake key: %v", err)
	}
	c2s, err := expand.ExpandWithInfo(seed, []byte(otpC2SInfo), macSize)
	if err != nil {
		t.Fatalf("c2s pad: %v", err)
	}
	s2c, err := expand.ExpandWithInfo(seed, []byte(otpS2CInfo), macSize)
	if err != nil {
		t.Fatalf("s2c pad: %v", err)
	}
	naive, err := expand.Expand(seed, macSize)
	if err != nil {
		t.Fatalf("naive key: %v", err)
	}
	if bytes.Equal(macKey, c2s) || bytes.Equal(macKey, s2c) || bytes.Equal(c2s, s2c) {
		t.Fatalf("handshake key or OTP pads are not domain-separated")
	}
	if bytes.Equal(macKey, naive) || bytes.Equal(c2s, naive) || bytes.Equal(s2c, naive) {
		t.Fatalf("a domain-separated key equals the unseparated expand key")
	}
}

// TestPlainHandshakeDifferentSeeds verifies plain always uses the fixed zero MAC
// key, so two peers with different non-empty seeds still handshake.
func TestPlainHandshakeDifferentSeeds(t *testing.T) {
	l, r := net.Pipe()
	p := NewPolicy()
	c1, err := NewConnWithPolicy(l, p, "plain", []byte("unit-seed-alpha"), true)
	if err != nil {
		t.Fatalf("NewConnWithPolicy client: %v", err)
	}
	c2, err := NewConnWithPolicy(r, p, "plain", []byte("unit-seed-beta"), false)
	if err != nil {
		t.Fatalf("NewConnWithPolicy server: %v", err)
	}
	handshake(t, c1, c2)
}

// TestHandshakeTimeout verifies a stuck peer is bounded on a net.Conn.
func TestHandshakeTimeout(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(l, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetSeed(nil)
	c.SetHandshakeTimeout(50 * time.Millisecond)

	start := time.Now()
	if err := c.Handshake(); err == nil {
		t.Fatalf("Handshake succeeded with no peer")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Handshake took %s, want bounded", elapsed)
	}
}

// TestCloseTransportUnblocksHandshake verifies force-close unblocks a stuck
// Handshake without waiting on handshakeMu.
func TestCloseTransportUnblocksHandshake(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(l, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetSeed(nil)
	c.SetHandshakeTimeout(5 * time.Second)

	done := make(chan error, 1)
	go func() { done <- c.Handshake() }()
	time.Sleep(20 * time.Millisecond)

	start := time.Now()
	if err := c.CloseTransport(); err != nil {
		t.Fatalf("CloseTransport: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("Handshake returned nil after CloseTransport")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("CloseTransport unblock took %s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Handshake still blocked after CloseTransport")
	}
}

// TestEOFWriteTimeoutDoesNotPoisonWriter verifies a failed EOF write does not
// leave the buffered writer poisoned, so a later data Write succeeds.
func TestEOFWriteTimeoutDoesNotPoisonWriter(t *testing.T) {
	buf := new(bytes.Buffer)
	flaky := &failFirstRW{rw: buf, err: errors.New("injected EOF write timeout")}
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(flaky, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetSeed(nil)

	if err := c.CloseWrite(); err == nil {
		t.Fatalf("CloseWrite = nil, want injected error")
	}
	if _, err := c.Write([]byte("after-eof")); err != nil {
		t.Fatalf("data Write after failed EOF: %v", err)
	}
	raw := buf.Bytes()
	if len(raw) < 9 {
		t.Fatalf("no data frame written: %d bytes", len(raw))
	}
	if raw[8] != opData {
		t.Fatalf("opcode = 0x%02x, want opData", raw[8])
	}
	if binary.BigEndian.Uint64(raw[:8]) != 9 {
		t.Fatalf("data frame length = %d, want 9", binary.BigEndian.Uint64(raw[:8]))
	}
	if string(raw[9:]) != "after-eof" {
		t.Fatalf("data body = %q", raw[9:])
	}
}

// TestCloseWriteRetry verifies closeSent is set only after a successful EOF
// write, so a second CloseWrite retries and emits exactly one EOF frame.
func TestCloseWriteRetry(t *testing.T) {
	buf := new(bytes.Buffer)
	flaky := &failFirstRW{rw: buf, err: errors.New("injected EOF write timeout")}
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(flaky, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetSeed(nil)

	if err := c.CloseWrite(); err == nil {
		t.Fatalf("first CloseWrite = nil, want error")
	}
	if buf.Len() != 0 {
		t.Fatalf("first CloseWrite wrote %d bytes", buf.Len())
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("second CloseWrite: %v", err)
	}
	raw := buf.Bytes()
	if len(raw) != 9 {
		t.Fatalf("EOF frame length = %d, want 9", len(raw))
	}
	if raw[8] != opEOF {
		t.Fatalf("opcode = 0x%02x, want opEOF", raw[8])
	}
	if binary.BigEndian.Uint64(raw[:8]) != 0 {
		t.Fatalf("EOF length field = %d, want 0", binary.BigEndian.Uint64(raw[:8]))
	}
}

// TestOversizedDrainDeadline verifies a hostile huge length cannot block a
// drain forever on a net.Conn.
func TestOversizedDrainDeadline(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(r, cipher, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetDrainTimeout(50 * time.Millisecond)

	length := uint64(1 << 40)
	writeDone := make(chan error, 1)
	go func() {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], length)
		hdr[8] = opData
		writeDone <- writeAll(l, hdr[:])
	}()

	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("Read = %v, want ErrFrameTooLarge", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("oversized drain took %s, want bounded", elapsed)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("raw header write: %v", err)
	}
}

// TestEOFAfterDataAllPolicies verifies Close() delivers io.EOF after data for
// every built-in policy.
func TestEOFAfterDataAllPolicies(t *testing.T) {
	for _, policy := range []string{"plain", "otp", "aesgcm"} {
		t.Run(policy, func(t *testing.T) {
			c1, c2 := newPair(t, policy)
			handshake(t, c1, c2)

			pt := []byte("data before close")
			done := make(chan error, 1)
			go func() {
				_, werr := c1.Write(pt)
				cerr := c1.Close()
				done <- errors.Join(werr, cerr)
			}()

			buf := make([]byte, len(pt))
			if _, err := io.ReadFull(c2, buf); err != nil {
				t.Fatalf("read data: %v", err)
			}
			if !bytes.Equal(buf, pt) {
				t.Fatalf("data mismatch: %q", buf)
			}
			if _, err := c2.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("expected io.EOF after data, got %v", err)
			}
			if err := <-done; err != nil {
				t.Fatalf("write/close: %v", err)
			}
		})
	}
}

// TestEOFDistinctFromEmptyAllPolicies verifies an EOF frame is distinguishable
// from an empty DATA frame for every built-in policy.
func TestEOFDistinctFromEmptyAllPolicies(t *testing.T) {
	for _, policy := range []string{"plain", "otp", "aesgcm"} {
		t.Run(policy, func(t *testing.T) {
			c1, c2 := newPair(t, policy)
			handshake(t, c1, c2)

			done := make(chan error, 1)
			go func() {
				_, werr := c1.Write(nil)
				cerr := c1.CloseWrite()
				done <- errors.Join(werr, cerr)
			}()

			if n, err := c2.Read(make([]byte, 1)); err != nil || n != 0 {
				t.Fatalf("empty frame read = (%d, %v), want (0, nil)", n, err)
			}
			if _, err := c2.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("expected io.EOF, got %v", err)
			}
			if err := <-done; err != nil {
				t.Fatalf("write/close: %v", err)
			}
		})
	}
}

// statefulExtraCipher claims zero overhead but returns one extra byte and
// advances a counter on every Encrypt.
type statefulExtraCipher struct{ encCalls int }

func (c *statefulExtraCipher) Name() string  { return "stateful-extra" }
func (c *statefulExtraCipher) Overhead() int { return 0 }
func (c *statefulExtraCipher) Encrypt(pt, aad []byte) ([]byte, error) {
	c.encCalls++
	out := make([]byte, len(pt)+1)
	copy(out, pt)
	return out, nil
}
func (c *statefulExtraCipher) Decrypt(ct, aad []byte) ([]byte, error) {
	if len(ct) == 0 {
		return nil, nil
	}
	return ct[:len(ct)-1], nil
}

// TestCustomCipherFramingStateful verifies a stateful custom cipher advances
// before the framing error but still emits no bytes.
func TestCustomCipherFramingStateful(t *testing.T) {
	var buf bytes.Buffer
	cipher := &statefulExtraCipher{}
	c, err := NewConn(&buf, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	if _, err := c.Write([]byte("hello")); !errors.Is(err, ErrCipherFraming) {
		t.Fatalf("Write = %v, want ErrCipherFraming", err)
	}
	if cipher.encCalls != 1 {
		t.Fatalf("Encrypt calls = %d, want 1", cipher.encCalls)
	}
	if buf.Len() != 0 {
		t.Fatalf("wrote %d bytes despite framing error", buf.Len())
	}
}

// TestWriteAfterCloseWrite verifies Write rejects a frame after a successful
// CloseWrite, so the peer's sticky EOF does not silently discard data.
func TestWriteAfterCloseWrite(t *testing.T) {
	for _, policy := range []string{"plain", "otp", "aesgcm"} {
		t.Run(policy, func(t *testing.T) {
			c1, c2 := newPair(t, policy)
			handshake(t, c1, c2)

			closed := make(chan error, 1)
			go func() { closed <- c1.CloseWrite() }()
			if _, err := c2.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("peer Read after CloseWrite = %v, want io.EOF", err)
			}
			if err := <-closed; err != nil {
				t.Fatalf("CloseWrite: %v", err)
			}
			n, err := c1.Write([]byte("late"))
			if !errors.Is(err, ErrWriteAfterEOF) {
				t.Fatalf("Write after CloseWrite = %v, want ErrWriteAfterEOF", err)
			}
			if n != 0 {
				t.Fatalf("Write reported %d bytes, want 0", n)
			}
		})
	}
}

// shortOnceRW writes only limit bytes of its first Write and reports a short
// count, then writes normally.
type shortOnceRW struct {
	rw    io.ReadWriter
	limit int
	done  bool
}

func (s *shortOnceRW) Read(p []byte) (int, error) { return s.rw.Read(p) }
func (s *shortOnceRW) Write(p []byte) (int, error) {
	if s.done {
		return s.rw.Write(p)
	}
	s.done = true
	n := s.limit
	if n > len(p) {
		n = len(p)
	}
	if n > 0 {
		_, _ = s.rw.Write(p[:n])
	}
	return n, nil
}

// TestEOFAtomicShortWrite verifies a short EOF write is reported as fatal and a
// retry returns the stored error instead of duplicating the header.
func TestEOFAtomicShortWrite(t *testing.T) {
	var buf bytes.Buffer
	raw := &shortOnceRW{rw: &buf, limit: 4}
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(raw, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}

	if err := c.CloseWrite(); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("CloseWrite = %v, want io.ErrShortWrite", err)
	}
	if buf.Len() != 4 {
		t.Fatalf("partial EOF frame wrote %d bytes, want 4", buf.Len())
	}
	if err := c.CloseWrite(); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("retry CloseWrite = %v, want stored short-write error", err)
	}
	if buf.Len() != 4 {
		t.Fatalf("retry wrote %d more bytes, want 0", buf.Len()-4)
	}
}

// TestCloseWriteRetryAfterZeroWrite verifies a zero-byte EOF write failure is
// retryable and emits exactly one frame on success.
func TestCloseWriteRetryAfterZeroWrite(t *testing.T) {
	buf := new(bytes.Buffer)
	flaky := &failFirstRW{rw: buf, err: errors.New("injected EOF write failure")}
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(flaky, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}

	if err := c.CloseWrite(); err == nil {
		t.Fatalf("first CloseWrite = nil, want error")
	}
	if buf.Len() != 0 {
		t.Fatalf("first CloseWrite wrote %d bytes, want 0", buf.Len())
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("second CloseWrite: %v", err)
	}
	if buf.Len() != 9 {
		t.Fatalf("EOF frame length = %d, want 9", buf.Len())
	}
	if buf.Bytes()[8] != opEOF {
		t.Fatalf("opcode = 0x%02x, want opEOF", buf.Bytes()[8])
	}
}

// TestEOFFlushesPendingData verifies writeControlEOF flushes pending buffered
// data before writing the EOF frame directly to raw.
func TestEOFFlushesPendingData(t *testing.T) {
	// Data writes no longer buffer in the shared bufio.Writer, so no data can
	// be pending at EOF time; the EOF frame is the only thing emitted and the
	// stream ends exactly when it reaches the raw transport.
	var buf bytes.Buffer
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(&buf, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	raw := buf.Bytes()
	if len(raw) != 9 {
		t.Fatalf("raw length = %d, want 9 (plain EOF frame, no body)", len(raw))
	}
	if binary.BigEndian.Uint64(raw[:8]) != 0 {
		t.Fatalf("EOF length = %d, want 0", binary.BigEndian.Uint64(raw[:8]))
	}
	if raw[8] != opEOF {
		t.Fatalf("opcode = 0x%02x, want opEOF", raw[8])
	}
}

// TestClosedTransportWrite verifies Write on a CloseTransport-ed Conn returns
// ErrTransportClosed rather than writing to a closed raw connection.
func TestClosedTransportWrite(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	handshake(t, c1, c2)
	if err := c1.CloseTransport(); err != nil {
		t.Fatalf("CloseTransport: %v", err)
	}
	if n, err := c1.Write([]byte("late")); !errors.Is(err, ErrTransportClosed) {
		t.Fatalf("Write = (%d, %v), want ErrTransportClosed", n, err)
	}
}

// TestClosedTransportRead verifies Read on a CloseTransport-ed Conn returns
// ErrTransportClosed unless the sticky EOF state is already set.
func TestClosedTransportRead(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	handshake(t, c1, c2)
	if err := c1.CloseTransport(); err != nil {
		t.Fatalf("CloseTransport: %v", err)
	}
	if _, err := c1.Read(make([]byte, 1)); !errors.Is(err, ErrTransportClosed) {
		t.Fatalf("Read = %v, want ErrTransportClosed", err)
	}
}

// TestClosedTransportCloseWrite verifies CloseWrite on a forced-closed
// transport returns ErrTransportClosed.
func TestClosedTransportCloseWrite(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	handshake(t, c1, c2)
	if err := c1.CloseTransport(); err != nil {
		t.Fatalf("CloseTransport: %v", err)
	}
	if err := c1.CloseWrite(); !errors.Is(err, ErrTransportClosed) {
		t.Fatalf("CloseWrite = %v, want ErrTransportClosed", err)
	}
}

// TestListenContextCancel verifies a cancelled ListenContext closes the
// listener and returns the cancellation error.
func TestListenContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	_, err := ListenContext(ctx, "tcp", "127.0.0.1:0", "plain", nil)
	if err == nil {
		t.Fatalf("ListenContext = nil error, want cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ListenContext = %v, want context.Canceled", err)
	}
}

// TestDialContextCancel verifies a cancelled DialContext returns the
// cancellation error instead of blocking.
func TestDialContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := DialContext(ctx, "tcp", "127.0.0.1:1", "plain", nil)
	if err == nil {
		t.Fatalf("DialContext = nil error, want cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DialContext = %v, want context.Canceled", err)
	}
}

// TestConstructorClosesConn verifies newConnFromNet closes the connection when
// cipher construction fails.
func TestConstructorClosesConn(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = r.Close() }()

	if _, err := newConnFromNet(l, "bogus", nil, true); err == nil {
		t.Fatalf("newConnFromNet = nil error, want unknown-policy error")
	}
	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("peer Read = %v, want io.EOF after constructor close", err)
	}
}

// TestDialConstructorCloses verifies DialContext closes the dialed connection
// when policy construction fails.
func TestDialConstructorCloses(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	peerErr := make(chan error, 1)
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			peerErr <- err
			return
		}
		defer func() { _ = nc.Close() }()
		if _, err := nc.Read(make([]byte, 1)); err != io.EOF {
			peerErr <- err
			return
		}
		peerErr <- nil
	}()

	if _, err := DialContext(context.Background(), "tcp", ln.Addr().String(), "bogus", nil); err == nil {
		t.Fatalf("DialContext = nil error, want unknown-policy error")
	}
	if err := <-peerErr; err != nil {
		t.Fatalf("peer Read: %v, want io.EOF", err)
	}
}

// TestPolicyMakeForCustomRole verifies MakeFor uses a custom role-aware
// constructor for "otp" while Make keeps the one-argument registration.
func TestPolicyMakeForCustomRole(t *testing.T) {
	p := NewPolicy()
	if err := p.RegisterRole("otp", func(seed []byte, isClient bool) (Cipher, error) {
		return NewPlain(seed)
	}); err != nil {
		t.Fatalf("RegisterRole: %v", err)
	}

	c, err := p.MakeFor("otp", []byte("tunnel-unit-seed"), true)
	if err != nil {
		t.Fatalf("MakeFor: %v", err)
	}
	if c.Name() != "plain" {
		t.Fatalf("MakeFor custom otp name = %q, want plain", c.Name())
	}

	c2, err := p.Make("otp", []byte("tunnel-unit-seed"))
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	if c2.Name() != "otp" {
		t.Fatalf("Make otp name = %q, want otp", c2.Name())
	}
}

// changingOverheadCipher reports a different overhead after construction, to
// prove Conn uses its cached frameOverhead.
type changingOverheadCipher struct{ overhead int }

func (c *changingOverheadCipher) Name() string                           { return "changing-overhead" }
func (c *changingOverheadCipher) Encrypt(pt, aad []byte) ([]byte, error) { return pt, nil }
func (c *changingOverheadCipher) Decrypt(ct, aad []byte) ([]byte, error) { return ct, nil }
func (c *changingOverheadCipher) Overhead() int                          { return c.overhead }

// TestOverheadCacheConsistent verifies Write uses the cached frameOverhead,
// matching readFrame, even if the cipher's Overhead() changes later.
func TestOverheadCacheConsistent(t *testing.T) {
	var buf bytes.Buffer
	cipher := &changingOverheadCipher{}
	c, err := NewConn(&buf, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	cipher.overhead = 5

	if _, err := c.Write([]byte("abc")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	raw := buf.Bytes()
	if len(raw) != 12 {
		t.Fatalf("frame length = %d, want 12", len(raw))
	}
	if binary.BigEndian.Uint64(raw[:8]) != 3 {
		t.Fatalf("header length = %d, want 3", binary.BigEndian.Uint64(raw[:8]))
	}
}

// TestFrameReadTimeout verifies a header-only stall is bounded by SetReadTimeout.
func TestFrameReadTimeout(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(r, cipher, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetReadTimeout(50 * time.Millisecond)

	go func() {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], 3)
		hdr[8] = opData
		_ = writeAll(l, hdr[:])
	}()

	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatalf("Read = nil, want a timeout error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Read timeout took %s, want bounded", elapsed)
	}
}

// TestFrameWriteTimeout verifies a peer that does not read is bounded by
// SetWriteTimeout.
func TestFrameWriteTimeout(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(l, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetWriteTimeout(50 * time.Millisecond)

	start := time.Now()
	if _, err := c.Write([]byte("abc")); err == nil {
		t.Fatalf("Write = nil, want a timeout error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Write timeout took %s, want bounded", elapsed)
	}
}

// TestProtocolDrainErrorJoins verifies a malformed EOF frame whose body drain
// fails still satisfies errors.Is(err, ErrProtocol).
func TestProtocolDrainErrorJoins(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(r, cipher, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetDrainTimeout(50 * time.Millisecond)

	go func() {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], 5)
		hdr[8] = opEOF
		_ = writeAll(l, hdr[:])
	}()

	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("Read = %v, want ErrProtocol", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("drain took %s, want bounded", elapsed)
	}
}

// TestUnknownOpcodeDrainError verifies an unknown opcode whose body drain fails
// still satisfies errors.Is(err, ErrProtocol).
func TestUnknownOpcodeDrainError(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(r, cipher, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetDrainTimeout(50 * time.Millisecond)

	go func() {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], 3)
		hdr[8] = 0x06
		_ = writeAll(l, hdr[:])
	}()

	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("Read = %v, want ErrProtocol", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("drain took %s, want bounded", elapsed)
	}
}

// TestCloseTransportRaceWrite verifies a concurrent CloseTransport turns a raw
// write error into ErrTransportClosed rather than leaking io.ErrClosedPipe.
func TestCloseTransportRaceWrite(t *testing.T) {
	for i := 0; i < 50; i++ {
		c1, c2 := newPair(t, "plain")
		handshake(t, c1, c2)

		closed := make(chan struct{})
		go func() {
			_ = c1.CloseTransport()
			close(closed)
		}()
		_, err := c1.Write([]byte("race-write"))
		<-closed
		if err != nil && !errors.Is(err, ErrTransportClosed) {
			t.Fatalf("Write race = %v, want ErrTransportClosed or nil", err)
		}
		_ = c2.Close()
	}
}

// TestCloseTransportRaceRead verifies a concurrent CloseTransport turns a raw
// read error into ErrTransportClosed.
func TestCloseTransportRaceRead(t *testing.T) {
	for i := 0; i < 50; i++ {
		c1, c2 := newPair(t, "plain")
		handshake(t, c1, c2)

		writeDone := make(chan struct{})
		go func() {
			_, _ = c2.Write([]byte("race-read"))
			close(writeDone)
		}()
		closed := make(chan struct{})
		go func() {
			_ = c1.CloseTransport()
			close(closed)
		}()
		_, err := c1.Read(make([]byte, 16))
		<-closed
		<-writeDone
		if err != nil && !errors.Is(err, ErrTransportClosed) {
			t.Fatalf("Read race = %v, want ErrTransportClosed or nil", err)
		}
		_ = c2.Close()
	}
}

// TestCloseTransportRaceCloseWrite verifies a concurrent CloseTransport turns a
// raw EOF-write error into ErrTransportClosed.
func TestCloseTransportRaceCloseWrite(t *testing.T) {
	for i := 0; i < 50; i++ {
		c1, c2 := newPair(t, "plain")
		handshake(t, c1, c2)

		closed := make(chan struct{})
		go func() {
			_ = c1.CloseTransport()
			close(closed)
		}()
		err := c1.CloseWrite()
		<-closed
		if err != nil && !errors.Is(err, ErrTransportClosed) {
			t.Fatalf("CloseWrite race = %v, want ErrTransportClosed or nil", err)
		}
		_ = c2.Close()
	}
}

// TestClosedTransportStickyEOF verifies Read keeps returning io.EOF after the
// sticky EOF state is set, even after CloseTransport.
func TestClosedTransportStickyEOF(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	handshake(t, c1, c2)

	closed := make(chan error, 1)
	go func() { closed <- c1.CloseWrite() }()
	if _, err := c2.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("peer Read after CloseWrite = %v, want io.EOF", err)
	}
	if err := <-closed; err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if err := c2.CloseTransport(); err != nil {
		t.Fatalf("CloseTransport: %v", err)
	}
	if _, err := c2.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("sticky Read after CloseTransport = %v, want io.EOF", err)
	}
}

// TestDeadlineClearedAfterFrame verifies the read deadline is cleared after a
// successful frame. A raw read on the underlying conn after a wait succeeds
// only if the previous frame's deadline was removed.
func TestDeadlineClearedAfterFrame(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(r, cipher, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetReadTimeout(50 * time.Millisecond)

	go func() {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], 3)
		hdr[8] = opData
		_ = writeAll(l, append(hdr[:], []byte("abc")...))
	}()

	if _, err := c.Read(make([]byte, 3)); err != nil {
		t.Fatalf("first Read: %v", err)
	}

	// Wait past the first frame's deadline, then read a raw byte directly.
	time.Sleep(100 * time.Millisecond)
	readDone := make(chan error, 1)
	go func() {
		_, err := c.nc.Read(make([]byte, 1))
		readDone <- err
	}()
	go func() { _ = writeAll(l, []byte("x")) }()

	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("raw Read after frame = %v, want a cleared deadline", err)
		}
	case <-time.After(time.Second):
		t.Fatalf("raw Read after frame did not complete")
	}
}

// TestWriteDeadlineClearedAfterFrame verifies the write deadline is cleared
// after a successful frame. A raw write on the underlying conn after a wait
// succeeds only if the previous frame's deadline was removed.
func TestWriteDeadlineClearedAfterFrame(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(l, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetWriteTimeout(50 * time.Millisecond)

	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(r, make([]byte, 12))
		readDone <- err
	}()
	if _, err := c.Write([]byte("abc")); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	if err := <-readDone; err != nil {
		t.Fatalf("peer read: %v", err)
	}

	// Wait past the first frame's deadline, then write a raw byte directly.
	time.Sleep(100 * time.Millisecond)
	peerRead := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(r, make([]byte, 1))
		peerRead <- err
	}()
	writeDone := make(chan error, 1)
	go func() {
		_, err := c.nc.Write([]byte("x"))
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("raw Write after frame = %v, want a cleared deadline", err)
		}
	case <-time.After(time.Second):
		t.Fatalf("raw Write after frame did not complete")
	}
	if err := <-peerRead; err != nil {
		t.Fatalf("peer raw read: %v", err)
	}
}

// TestNegativeTimeoutDisables verifies negative timeout setters disable the
// deadline instead of setting a deadline in the past.
func TestNegativeTimeoutDisables(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(r, cipher, false)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c.SetReadTimeout(-time.Second)

	go func() {
		var hdr [9]byte
		binary.BigEndian.PutUint64(hdr[:8], 3)
		hdr[8] = opData
		_ = writeAll(l, append(hdr[:], []byte("abc")...))
	}()
	if _, err := c.Read(make([]byte, 3)); err != nil {
		t.Fatalf("Read with negative timeout = %v, want success", err)
	}

	l2, r2 := net.Pipe()
	defer func() { _ = l2.Close() }()
	defer func() { _ = r2.Close() }()
	c2, err := NewConn(l2, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	c2.SetWriteTimeout(-time.Second)
	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(r2, make([]byte, 12))
		readDone <- err
	}()
	if _, err := c2.Write([]byte("abc")); err != nil {
		t.Fatalf("Write with negative timeout = %v, want success", err)
	}
	if err := <-readDone; err != nil {
		t.Fatalf("peer read: %v", err)
	}
}

// TestPolicyNamesIncludesRoleOnly verifies Names() includes role-only policies
// and dedupes built-in names registered in both maps.
func TestPolicyNamesIncludesRoleOnly(t *testing.T) {
	p := NewPolicy()
	if err := p.RegisterRole("role", func(seed []byte, isClient bool) (Cipher, error) {
		return NewPlain(seed)
	}); err != nil {
		t.Fatalf("RegisterRole: %v", err)
	}
	names := p.Names()
	seen := map[string]int{}
	for _, name := range names {
		seen[name]++
	}
	if seen["role"] != 1 {
		t.Fatalf("Names() = %v, want role included once", names)
	}
	if seen["otp"] != 1 {
		t.Fatalf("Names() = %v, want otp deduped", names)
	}
}

// zeroNilOnceRW returns 0,nil on its first Write, then behaves normally.
type zeroNilOnceRW struct {
	rw    io.ReadWriter
	first bool
}

func (z *zeroNilOnceRW) Read(p []byte) (int, error) { return z.rw.Read(p) }
func (z *zeroNilOnceRW) Write(p []byte) (int, error) {
	if !z.first {
		z.first = true
		return 0, nil
	}
	return z.rw.Write(p)
}

// TestEOFZeroNilWriteRetry verifies a zero-byte, error-free EOF write is
// reported as a short write but remains retryable.
func TestEOFZeroNilWriteRetry(t *testing.T) {
	buf := new(bytes.Buffer)
	raw := &zeroNilOnceRW{rw: buf}
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(raw, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}

	if err := c.CloseWrite(); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("first CloseWrite = %v, want io.ErrShortWrite", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("first CloseWrite wrote %d bytes, want 0", buf.Len())
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("second CloseWrite: %v", err)
	}
	if buf.Len() != 9 {
		t.Fatalf("EOF frame length = %d, want 9", buf.Len())
	}
}

// fullFrameErrorRW writes the whole frame and reports an error.
type fullFrameErrorRW struct {
	rw    io.ReadWriter
	err   error
	first bool
}

func (f *fullFrameErrorRW) Read(p []byte) (int, error) { return f.rw.Read(p) }
func (f *fullFrameErrorRW) Write(p []byte) (int, error) {
	if !f.first {
		f.first = true
		n, _ := f.rw.Write(p)
		return n, f.err
	}
	return f.rw.Write(p)
}

// TestEOFFullWriteWithError verifies a full-frame EOF write stores the writer
// error and a retry returns it without duplicating the frame.
func TestEOFFullWriteWithError(t *testing.T) {
	wantErr := errors.New("writer reported error after full frame")
	buf := new(bytes.Buffer)
	raw := &fullFrameErrorRW{rw: buf, err: wantErr}
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(raw, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}

	if err := c.CloseWrite(); !errors.Is(err, wantErr) {
		t.Fatalf("first CloseWrite = %v, want %v", err, wantErr)
	}
	if buf.Len() != 9 {
		t.Fatalf("EOF frame length = %d, want 9", buf.Len())
	}
	if err := c.CloseWrite(); !errors.Is(err, wantErr) {
		t.Fatalf("retry CloseWrite = %v, want stored error %v", err, wantErr)
	}
	if buf.Len() != 9 {
		t.Fatalf("retry wrote %d more bytes, want 0", buf.Len()-9)
	}
}

// corruptingRW flips one byte at a cumulative write offset, simulating an
// in-transit handshake field corruption.
type corruptingRW struct {
	rw        io.ReadWriter
	offset    int
	at        int
	corrupted bool
}

func (c *corruptingRW) Read(p []byte) (int, error) { return c.rw.Read(p) }

func (c *corruptingRW) Write(p []byte) (int, error) {
	// io.Writer must not modify p (SA1023): flip the byte on a copy.
	q := append([]byte(nil), p...)
	if !c.corrupted && c.offset <= c.at && c.at < c.offset+len(q) {
		q[c.at-c.offset] ^= 0xff
		c.corrupted = true
	}
	c.offset += len(q)
	return c.rw.Write(q)
}

// TestConnHandshakeCorruptedClientField verifies a corrupted client name makes
// both ends return ErrHandshake instead of the client accepting while the server
// fails.
func TestConnHandshakeCorruptedClientField(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	cipherL, err := p.MakeFor("plain", seed, true)
	if err != nil {
		t.Fatalf("Make client: %v", err)
	}
	cipherR, err := p.MakeFor("plain", seed, false)
	if err != nil {
		t.Fatalf("Make server: %v", err)
	}

	// Offset 3 is inside the client's fixed-width policy name field.
	cw := &corruptingRW{rw: l, at: 3}
	c1, err := NewConn(cw, cipherL, true)
	if err != nil {
		t.Fatalf("NewConn client: %v", err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(r, cipherR, false)
	if err != nil {
		t.Fatalf("NewConn server: %v", err)
	}
	c2.SetSeed(seed)

	done := make(chan error, 2)
	go func() { done <- c1.Handshake() }()
	done <- c2.Handshake()

	for i := 0; i < 2; i++ {
		if err := <-done; !errors.Is(err, ErrHandshake) {
			t.Fatalf("handshake side %d = %v, want ErrHandshake", i, err)
		}
	}
}

// TestConnHandshakeCorruptedServerField verifies a corrupted server name makes
// both ends return ErrHandshake.
func TestConnHandshakeCorruptedServerField(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	cipherL, err := p.MakeFor("plain", seed, true)
	if err != nil {
		t.Fatalf("Make client: %v", err)
	}
	cipherR, err := p.MakeFor("plain", seed, false)
	if err != nil {
		t.Fatalf("Make server: %v", err)
	}

	// Offset 3 is inside the server's fixed-width policy name field.
	cw := &corruptingRW{rw: r, at: 3}
	c1, err := NewConn(l, cipherL, true)
	if err != nil {
		t.Fatalf("NewConn client: %v", err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(cw, cipherR, false)
	if err != nil {
		t.Fatalf("NewConn server: %v", err)
	}
	c2.SetSeed(seed)

	done := make(chan error, 2)
	go func() { done <- c1.Handshake() }()
	done <- c2.Handshake()

	for i := 0; i < 2; i++ {
		if err := <-done; !errors.Is(err, ErrHandshake) {
			t.Fatalf("handshake side %d = %v, want ErrHandshake", i, err)
		}
	}
}

// TestConnHandshakeCorruptedClientStatus verifies a flipped client status byte
// is detected by its status MAC, so both ends return ErrHandshake.
func TestConnHandshakeCorruptedClientStatus(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	cipherL, err := p.MakeFor("plain", seed, true)
	if err != nil {
		t.Fatalf("Make client: %v", err)
	}
	cipherR, err := p.MakeFor("plain", seed, false)
	if err != nil {
		t.Fatalf("Make server: %v", err)
	}

	// Offset 72 is the client's status byte; the fixed-width name is 0-7,
	// nonce 8-39, mac1 40-71, status 72, status MAC 73-104.
	cw := &corruptingRW{rw: l, at: 72}
	c1, err := NewConn(cw, cipherL, true)
	if err != nil {
		t.Fatalf("NewConn client: %v", err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(r, cipherR, false)
	if err != nil {
		t.Fatalf("NewConn server: %v", err)
	}
	c2.SetSeed(seed)

	done := make(chan error, 2)
	go func() { done <- c1.Handshake() }()
	done <- c2.Handshake()

	for i := 0; i < 2; i++ {
		if err := <-done; !errors.Is(err, ErrHandshake) {
			t.Fatalf("handshake side %d = %v, want ErrHandshake", i, err)
		}
	}
}

// TestConnHandshakeCorruptedFinalStatus verifies a flipped final status byte is
// detected by the client's final MAC and acknowledged, so both ends fail.
func TestConnHandshakeCorruptedFinalStatus(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	cipherL, err := p.MakeFor("plain", seed, true)
	if err != nil {
		t.Fatalf("Make client: %v", err)
	}
	cipherR, err := p.MakeFor("plain", seed, false)
	if err != nil {
		t.Fatalf("Make server: %v", err)
	}

	// Offset 40 is the server's final status byte; the fixed-width name is 0-7,
	// mac2 8-39, final status 40, final MAC 41-72.
	cw := &corruptingRW{rw: r, at: 40}
	c1, err := NewConn(l, cipherL, true)
	if err != nil {
		t.Fatalf("NewConn client: %v", err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(cw, cipherR, false)
	if err != nil {
		t.Fatalf("NewConn server: %v", err)
	}
	c2.SetSeed(seed)

	done := make(chan error, 2)
	go func() { done <- c1.Handshake() }()
	done <- c2.Handshake()

	for i := 0; i < 2; i++ {
		if err := <-done; !errors.Is(err, ErrHandshake) {
			t.Fatalf("handshake side %d = %v, want ErrHandshake", i, err)
		}
	}
}

// TestConnHandshakeCorruptedNameNoDeadlock verifies a corrupted fixed-width
// policy name makes both ends fail promptly instead of leaving a generic
// io.ReadWriter peer blocked forever.
func TestConnHandshakeCorruptedNameNoDeadlock(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	seed := []byte("tunnel-suite-seed")
	p := NewPolicy()
	cipherL, err := p.MakeFor("plain", seed, true)
	if err != nil {
		t.Fatalf("Make client: %v", err)
	}
	cipherR, err := p.MakeFor("plain", seed, false)
	if err != nil {
		t.Fatalf("Make server: %v", err)
	}

	// Offset 3 is inside the client's fixed-width name field. The wrapper is not
	// a net.Conn, so no handshake deadline applies.
	cw := &corruptingRW{rw: l, at: 3}
	c1, err := NewConn(cw, cipherL, true)
	if err != nil {
		t.Fatalf("NewConn client: %v", err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(r, cipherR, false)
	if err != nil {
		t.Fatalf("NewConn server: %v", err)
	}
	c2.SetSeed(seed)

	clientDone := make(chan error, 1)
	go func() { clientDone <- c1.Handshake() }()
	serverErr := c2.Handshake()
	if !errors.Is(serverErr, ErrHandshake) {
		t.Fatalf("server handshake = %v, want ErrHandshake", serverErr)
	}
	select {
	case clientErr := <-clientDone:
		if !errors.Is(clientErr, ErrHandshake) {
			t.Fatalf("client handshake = %v, want ErrHandshake", clientErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("client remained blocked after a corrupted name")
	}
}

// TestForwardNilInputs verifies Forward rejects nil inputs instead of panicking.
func TestForwardNilInputs(t *testing.T) {
	if _, err := Forward(nil, bytes.NewReader([]byte("x"))); err == nil {
		t.Fatalf("Forward(nil, src) = nil error, want an error")
	}
	if _, err := Forward(io.Discard, nil); err == nil {
		t.Fatalf("Forward(dst, nil) = nil error, want an error")
	}
}

// TestClosedTransportPendingBuffer verifies already-decrypted bytes are returned
// before ErrTransportClosed.
func TestClosedTransportPendingBuffer(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()
	handshake(t, c1, c2)

	payload := []byte("0123456789")
	writeDone := make(chan error, 1)
	go func() {
		_, err := c1.Write(payload)
		writeDone <- err
	}()

	first := make([]byte, 4)
	n, err := c2.Read(first)
	if err != nil || n != 4 {
		t.Fatalf("first Read: n=%d err=%v, want n=4 err=nil", n, err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := c2.CloseTransport(); err != nil {
		t.Fatalf("CloseTransport: %v", err)
	}

	rest := make([]byte, 6)
	n, err = c2.Read(rest)
	if err != nil {
		t.Fatalf("pending Read: %v", err)
	}
	if n != 6 || string(rest[:n]) != "456789" {
		t.Fatalf("pending Read = %q (%d bytes), want %q", rest[:n], n, "456789")
	}
}

// TestNewConnNilRW verifies NewConn rejects a nil ReadWriter instead of panicking
// on the first Write.
func TestNewConnNilRW(t *testing.T) {
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	if _, err := NewConn(nil, cipher, true); err == nil {
		t.Fatalf("NewConn(nil) = nil error, want error")
	}
}

// TestCloseTransportGenericRW verifies a generic io.ReadWriter is marked closed
// but not physically closed, and subsequent writes return ErrTransportClosed.
func TestCloseTransportGenericRW(t *testing.T) {
	var buf bytes.Buffer
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(&buf, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	if err := c.CloseTransport(); err != nil {
		t.Fatalf("CloseTransport: %v", err)
	}
	if _, err := c.Write([]byte("x")); !errors.Is(err, ErrTransportClosed) {
		t.Fatalf("Write after CloseTransport = %v, want ErrTransportClosed", err)
	}
}

// TestSetReadTimeoutRace runs a setter concurrently with frame reads; -race
// must report no data race.
func TestSetReadTimeoutRace(t *testing.T) {
	c1, c2 := newPair(t, "plain")
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()
	handshake(t, c1, c2)

	writeDone := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			if _, err := c2.Write([]byte("x")); err != nil {
				close(writeDone)
				return
			}
		}
		close(writeDone)
	}()

	setDone := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			c1.SetReadTimeout(time.Duration(i%2) * 100 * time.Millisecond)
		}
		close(setDone)
	}()

	for i := 0; i < 50; i++ {
		if _, err := c1.Read(make([]byte, 1)); err != nil {
			t.Fatalf("Read %d: %v", i, err)
		}
	}
	<-writeDone
	<-setDone
}

// TestSetWriteTimeoutRace runs a setter concurrently with writes; -race must
// report no data race.
func TestSetWriteTimeoutRace(t *testing.T) {
	var buf bytes.Buffer
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(&buf, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}

	setDone := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			c.SetWriteTimeout(time.Duration(i%2) * 100 * time.Millisecond)
		}
		close(setDone)
	}()

	for i := 0; i < 50; i++ {
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	<-setDone
}

// TestSetSeedRace runs SetSeed concurrently with Handshake; -race must report
// no data race.
func TestSetSeedRace(t *testing.T) {
	c1, c2 := newPair(t, "otp")
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()
	seed := []byte("tunnel-suite-seed")

	setDone := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ {
			c1.SetSeed(seed)
		}
		close(setDone)
	}()

	done := make(chan error, 1)
	go func() { done <- c1.Handshake() }()
	if err := c2.Handshake(); err != nil {
		t.Fatalf("server Handshake: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("client Handshake: %v", err)
	}
	<-setDone
}

// failingRW returns an error on every Write.
type failingRW struct{ err error }

func (f failingRW) Read(p []byte) (int, error)  { return 0, io.EOF }
func (f failingRW) Write(p []byte) (int, error) { return 0, f.err }

// TestCloseWriteFlushFailure verifies a raw EOF-frame write failure leaves
// the EOF attempt unconsumed, so the CloseWrite retry actually re-attempts
// the frame (never a replay of a half-written header) and reports the same
// error both times.
func TestCloseWriteFlushFailure(t *testing.T) {
	wantErr := errors.New("flush failed")
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(failingRW{err: wantErr}, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	if err := c.CloseWrite(); !errors.Is(err, wantErr) {
		t.Fatalf("first CloseWrite = %v, want %v", err, wantErr)
	}
	if c.closeSent {
		t.Fatalf("closeSent = true after an EOF write that emitted nothing, want false")
	}
	if err := c.CloseWrite(); !errors.Is(err, wantErr) {
		t.Fatalf("retry CloseWrite = %v, want the same error %v", err, wantErr)
	}
}

// TestReadTransportCloseWithoutEOFFrameIsTruncated pins the strict close
// semantics: a transport that ends without the peer's authenticated EOF frame
// ends the stream with ErrTruncated — never io.EOF — and every later Read
// keeps returning it (sticky).
func TestReadTransportCloseWithoutEOFFrameIsTruncated(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	// net.Pipe writes block until the peer consumes, so the writer runs
	// concurrently with the reader like every other pair test here.
	wdone := make(chan error, 1)
	go func() {
		_, werr := c1.Write([]byte("hi"))
		wdone <- werr
	}()
	if _, err := c2.Read(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	if err := <-wdone; err != nil {
		t.Fatal(err)
	}
	if err := c1.CloseTransport(); err != nil {
		t.Fatal(err)
	}
	// net.Pipe surfaces the peer close to c2 as a stream end; with no EOF
	// frame seen that observation is truncation.
	_, err := c2.Read(make([]byte, 8))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("Read after raw transport close = %v, want ErrTruncated", err)
	}
	if errors.Is(err, io.EOF) {
		t.Fatalf("truncated Read also matches io.EOF: %v", err)
	}
	if _, err := c2.Read(make([]byte, 8)); !errors.Is(err, ErrTruncated) {
		t.Fatalf("sticky Read = %v, want ErrTruncated", err)
	}
}

// TestReadPartialFrameAtTransportCloseIsTruncated verifies a torn mid-frame
// transport end is also truncation, joined with io.ErrUnexpectedEOF so
// io.ReadFull-style callers keep their partial-record classification.
func TestReadPartialFrameAtTransportCloseIsTruncated(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	// A partial 9-byte frame header on the raw transport, then close: no EOF
	// frame was ever emitted. net.Pipe writes block until consumed, so the
	// torn write and the close run alongside the read they end.
	wdone := make(chan error, 1)
	go func() {
		_, werr := c1.raw.Write([]byte{0, 0, 0, 0, 0, 0, 0, 1})
		cerr := c1.CloseTransport()
		wdone <- errors.Join(werr, cerr)
	}()
	_, err := c2.Read(make([]byte, 8))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("Read on torn frame = %v, want ErrTruncated", err)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("torn-frame truncation lost io.ErrUnexpectedEOF: %v", err)
	}
	if err := <-wdone; err != nil {
		t.Fatalf("torn write: %v", err)
	}
}

// TestReadDeliversBufferedTailBeforeStickyVerdict pins the buffered-tail
// delivery in Read's end-of-stream fast path: a terminal death published by
// the WRITE side (killTerminalWrite) can leave authenticated plaintext
// buffered — the caller's last Read consumed only part of a frame — and the
// next Read must deliver that tail before the sticky verdict, so no read
// strands bytes the peer already sent and authenticated. The drain skips the
// post-EOF pump (which holds readMu for its whole life and drops every DATA
// frame, so c.buf is empty there), so it never delays teardown.
//
// Mutation demonstrated red: removing the pre-EOF drain from the fast path
// (returning the sticky verdict without consulting c.buf, the pre-fix shape)
// strands the buffered tail: the tail Read below returns ErrTruncated with 0
// bytes and this test goes red on the byte count.
func TestReadDeliversBufferedTailBeforeStickyVerdict(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	defer func() { _ = c1.CloseTransport(); _ = c2.CloseTransport() }()
	handshake(t, c1, c2)

	// The peer sends one 100-byte frame; c1 consumes only the first 10 bytes,
	// so 90 authenticated bytes stay buffered in c1. net.Pipe is synchronous:
	// the write runs concurrently with the read that consumes it.
	payload := bytes.Repeat([]byte("T"), 100)
	wdone := make(chan error, 1)
	go func() {
		_, werr := c2.Write(payload)
		wdone <- werr
	}()
	n, err := c1.Read(make([]byte, 10))
	if err != nil {
		t.Fatalf("first Read: %v", err)
	}
	if n != 10 {
		t.Fatalf("first Read delivered %d bytes, want 10", n)
	}
	if err := <-wdone; err != nil {
		t.Fatalf("peer write: %v", err)
	}

	// The peer drops the transport WITHOUT an EOF frame. c1's next send fails
	// on the dead pipe (0 bytes, io.ErrClosedPipe — a terminal transport
	// death) and killTerminalWrite publishes the terminal sticky, while c1.buf
	// still holds the authenticated tail.
	_ = c2.CloseTransport()
	if _, werr := c1.Write([]byte("x")); werr == nil {
		t.Fatal("Write on the peer-closed transport returned nil")
	}

	// The buffered tail is delivered BEFORE the sticky verdict.
	n, err = c1.Read(make([]byte, 128))
	if err != nil {
		t.Fatalf("tail Read = %v, want the buffered plaintext with no error", err)
	}
	if n != 90 {
		t.Fatalf("tail Read delivered %d bytes, want the 90-byte authenticated remainder", n)
	}
	if _, err := c1.Read(make([]byte, 128)); !errors.Is(err, ErrTruncated) {
		t.Fatalf("Read after the tail = %v, want ErrTruncated", err)
	}
}

// TestControlPumpAnswersPingAfterEOFFrame proves the half-closed stream keeps
// dispatching control frames: after the authenticated EOF frame ended the
// DATA stream and the user Read stopped, a ping is still received (refreshing
// liveness) and answered with a pong on the wire.
func TestControlPumpAnswersPingAfterEOFFrame(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	// net.Pipe is synchronous: the EOF-frame write needs c2's Read to drain
	// it, so the half-close runs concurrently.
	cwdone := make(chan error, 1)
	go func() { cwdone <- c1.CloseWrite() }()
	if _, err := c2.Read(make([]byte, 8)); err != io.EOF {
		t.Fatalf("Read after EOF frame = %v, want io.EOF", err)
	}
	if err := <-cwdone; err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	before := c2.LastActivity()

	// The pump owns the frame reader now: a ping must land (marking receipt)
	// and be answered without any user Read on c2.
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer pingCancel()
	if err := c1.Ping(pingCtx); err != nil {
		t.Fatalf("ping on half-closed stream: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !c2.LastActivity().After(before) {
		if time.Now().After(deadline) {
			t.Fatal("half-closed Conn never received the ping (control pump dead?)")
		}
		time.Sleep(time.Millisecond)
	}

	// The answer is a sealed pong frame on the wire: header length equals the
	// cipher overhead and the opcode byte is opPong.
	nc, ok := c1.raw.(net.Conn)
	if !ok {
		t.Fatalf("raw is %T, want net.Conn", c1.raw)
	}
	if err := nc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 9+c2.frameOverhead)
	if _, err := io.ReadFull(nc, frame); err != nil {
		t.Fatalf("read pong frame: %v", err)
	}
	if got := int(binary.BigEndian.Uint64(frame[:8])); got != c2.frameOverhead {
		t.Fatalf("pong frame length = %d, want %d", got, c2.frameOverhead)
	}
	if frame[8] != opPong {
		t.Fatalf("post-EOF answer opcode = 0x%02x, want opPong 0x%02x", frame[8], opPong)
	}
}

// TestPostEOFPumpKillsUnrecordedFramingError pins the pump's kill branch for
// framing violations no death site recorded: after the authenticated EOF frame
// ended the DATA stream, a forged frame reaching the control pump (here an
// unknown opcode) breaks the frame contract, and the pump must kill the
// session — recording the fatal and making Close report it — instead of
// exiting silently behind the sticky io.EOF. The death sites that already
// recorded a terminal (drain failures, protocol kills, auth death, transport
// deaths) keep their first-wins classification and are untouched by this
// branch; this witness pins the unrecorded shape only.
//
// Mutation demonstrated red: deleting the kill branch (letting the pump exit
// silently on any error, the pre-fix shape) leaves the session alive behind
// the sticky io.EOF: fatal stays nil, the poll below times out, and Close
// reports a clean end instead of the protocol violation.
func TestPostEOFPumpKillsUnrecordedFramingError(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	defer func() { _ = c1.CloseTransport(); _ = c2.CloseTransport() }()
	handshake(t, c1, c2)

	// The peer signals a clean tunnel-layer EOF; c1's Read returns io.EOF and
	// hands the frame reader to the control pump. net.Pipe is synchronous, so
	// the EOF-frame write runs concurrently with the read that consumes it.
	cwdone := make(chan error, 1)
	go func() { cwdone <- c2.CloseWrite() }()
	if _, err := c1.Read(make([]byte, 8)); err != io.EOF {
		t.Fatalf("Read after EOF frame = %v, want io.EOF", err)
	}
	if err := <-cwdone; err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	// The pump now owns c1's frame reader. The peer forges a frame no death
	// site records: an unknown opcode (0xFF) with a zero-length body, so the
	// body drain succeeds and the unknown-opcode ErrProtocol stays unrecorded
	// — no drainFailure, no kill, no streamEnd at the read site.
	var forged [9]byte
	binary.BigEndian.PutUint64(forged[:8], 0)
	forged[8] = 0xFF
	if _, werr := c2.raw.Write(forged[:]); werr != nil {
		t.Fatalf("inject forged frame: %v", werr)
	}

	// The pump must record the violation as the session's fatal instead of
	// exiting silently behind the sticky io.EOF.
	deadline := time.Now().Add(2 * time.Second)
	for c1.fatal() == nil {
		if time.Now().After(deadline) {
			t.Fatal("post-EOF pump exited silently on an unrecorded framing error: fatal never recorded")
		}
		time.Sleep(time.Millisecond)
	}
	if f := c1.fatal(); !errors.Is(f, ErrProtocol) {
		t.Fatalf("post-EOF framing kill = %v, want ErrProtocol", f)
	}
	// The recorded death outranks the clean end: Close reports it.
	if err := c1.Close(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("Close after the post-EOF framing kill = %v, want ErrProtocol", err)
	}
}

// closeTrap is a transport whose frame writes and physical close can each be
// made to fail independently, so Close()'s first-error classification is
// observable without racing a real socket.
type closeTrap struct {
	writesLeft int // successful Write calls before writes start failing
	writeErr   error
	closeErr   error
	writes     int
	closes     int
}

func (ct *closeTrap) Read(p []byte) (int, error) { return 0, io.EOF }

func (ct *closeTrap) Write(p []byte) (int, error) {
	ct.writes++
	if ct.writes > ct.writesLeft {
		return 0, ct.writeErr
	}
	return len(p), nil
}

func (ct *closeTrap) Close() error {
	ct.closes++
	return ct.closeErr
}

func newTrapConn(t *testing.T, trap *closeTrap) *Conn {
	t.Helper()
	cipher, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := NewConn(trap, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	return c
}

// TestCloseReturnsFirstClosePathError pins that Close reports the first
// close-path error, the classified CloseWrite error outranks a plain
// transport-close error, and a second Close reports the same first end.
func TestCloseReturnsFirstClosePathError(t *testing.T) {
	writeErr := errors.New("eof frame write failed")
	closeErr := errors.New("socket close failed")

	t.Run("closewrite failure surfaces", func(t *testing.T) {
		trap := &closeTrap{writesLeft: 0, writeErr: writeErr}
		c := newTrapConn(t, trap)
		if err := c.Close(); !errors.Is(err, writeErr) {
			t.Fatalf("Close = %v, want %v", err, writeErr)
		}
		if err := c.Close(); !errors.Is(err, writeErr) {
			t.Fatalf("second Close = %v, want remembered %v", err, writeErr)
		}
		if trap.closes != 1 {
			t.Fatalf("transport closed %d times, want 1", trap.closes)
		}
	})

	t.Run("transport close failure surfaces when closewrite succeeds", func(t *testing.T) {
		trap := &closeTrap{writesLeft: 1 << 20, closeErr: closeErr}
		c := newTrapConn(t, trap)
		if err := c.Close(); !errors.Is(err, closeErr) {
			t.Fatalf("Close = %v, want %v", err, closeErr)
		}
		if err := c.Close(); !errors.Is(err, closeErr) {
			t.Fatalf("second Close = %v, want remembered %v", err, closeErr)
		}
	})

	t.Run("closewrite classification wins over transport error", func(t *testing.T) {
		trap := &closeTrap{writesLeft: 0, writeErr: writeErr, closeErr: closeErr}
		c := newTrapConn(t, trap)
		err := c.Close()
		if !errors.Is(err, writeErr) {
			t.Fatalf("Close = %v, want the CloseWrite error %v", err, writeErr)
		}
		if errors.Is(err, closeErr) {
			t.Fatalf("Close leaked the transport error into a classified CloseWrite end: %v", err)
		}
	})

	t.Run("clean double close stays nil", func(t *testing.T) {
		trap := &closeTrap{writesLeft: 1 << 20}
		c := newTrapConn(t, trap)
		if err := c.Close(); err != nil {
			t.Fatalf("first Close = %v, want nil", err)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("second Close = %v, want nil", err)
		}
		if trap.closes != 1 {
			t.Fatalf("transport closed %d times, want 1", trap.closes)
		}
	})
}

// TestSecondReadAfterEOFDoesNotBlock pins the io.Reader contract against the
// post-EOF lock hold: after the peer's EOF frame, the control pump reads (and
// therefore holds readMu) for the whole life of the half-closed session, while
// the contract promises every later Read repeats io.EOF. The end decision is
// published atomically and checked BEFORE readMu is taken, so a second Read
// returns the sticky verdict immediately. Reverting that check to a
// post-lock-look at eofSeen hangs this test at its bound with the pump named
// in the stack dump.
func TestSecondReadAfterEOFDoesNotBlock(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	defer func() { _ = c1.CloseTransport() }()
	defer func() { _ = c2.CloseTransport() }()
	handshake(t, c1, c2)

	// A bare EOF control frame — NOT CloseWrite — ends the stream: the
	// transport stays fully open, so the control pump starts and parks on
	// the transport read holding readMu for good (a CloseWrite would also
	// half-close the pipe, wake the pump with a transport EOF, and free the
	// lock, letting a mutated post-lock-only check squeak through). The
	// write is concurrent because the synchronous pipe hands the frame to
	// the first Read below.
	frameErr := make(chan error, 1)
	go func() { frameErr <- c2.sendEmptyControl(context.Background(), opEOF) }()
	if _, err := c1.Read(make([]byte, 16)); err != io.EOF {
		t.Fatalf("first Read after EOF = %v, want io.EOF", err)
	}
	if err := <-frameErr; err != nil {
		t.Fatalf("peer EOF frame: %v", err)
	}
	// Prove the pump owns readMu: on the synchronous pipe a DATA frame can
	// only complete once the pump — parked in readFrameOnce, holding readMu
	// — consumes it (post-EOF DATA is dropped by the pump, not buffered).
	// Without this witness the second Read could win the lock before the
	// pump ever starts and mask the very hang this test exists to catch.
	consumed := make(chan error, 1)
	go func() {
		_, err := c2.Write([]byte("post-EOF"))
		consumed <- err
	}()
	select {
	case err := <-consumed:
		if err != nil {
			t.Fatalf("post-EOF DATA write: %v", err)
		}
	case <-time.After(2 * time.Second):
		dumpStacks(t, "control pump never entered readFrameOnce to consume the witness frame")
	}
	// The control pump is now parked on the transport holding readMu.
	done := make(chan error, 1)
	go func() {
		_, err := c1.Read(make([]byte, 16))
		done <- err
	}()
	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatalf("second Read after EOF = %v, want sticky io.EOF", err)
		}
	case <-time.After(2 * time.Second):
		dumpStacks(t, "second Read after EOF blocked behind the control pump's readMu hold")
	}
}

// failingReadWriter is an io.ReadWriter + io.Closer whose Close returns
// an injected error, modelling a kernel close that reports something other
// than nil.
type failingReadWriter struct {
	closeErr error
}

func (f *failingReadWriter) Read(p []byte) (int, error)  { return 0, io.EOF }
func (f *failingReadWriter) Write(p []byte) (int, error) { return 0, f.closeErr }
func (f *failingReadWriter) Close() error                { return f.closeErr }

// TestCloseTransportRecordsCloseError pins the M6 fix: a physical close
// whose own error is not ErrClosedPipe is remembered in closeResult, so a
// caller that only ever had CloseTransport's return value (no graceful
// half) still sees the real errno in a later Close, never a nil.
func TestCloseTransportRecordsCloseError(t *testing.T) {
	injected := errors.New("injected close error")
	rw := &failingReadWriter{closeErr: injected}
	p := NewPolicy()
	c, err := NewConnWithPolicy(rw, p, "plain", []byte("tunnel-suite-seed"), true)
	if err != nil {
		t.Fatalf("NewConnWithPolicy: %v", err)
	}
	if err := c.CloseTransport(); !errors.Is(err, injected) {
		t.Fatalf("CloseTransport = %v, want %v", err, injected)
	}
	if err := c.Close(); !errors.Is(err, injected) {
		t.Fatalf("Close after CloseTransport = %v, want %v (the recorded physical-close error, not nil)", err, injected)
	}
}

// TestHandshakeVersionMatrix pins the tunnel hello version policy end to end,
// mirroring the auth intake matrix: each session kind speaks exactly one hello
// byte, chosen by SetHandshakeV4 and never negotiated — an authenticated daemon
// session sends 0x04 and requires 0x04 back; a one-shot stdio session sends
// 0x03 and requires 0x03. A server refuses a hello whose version byte is not
// the one its session kind speaks, with an error naming the observed hello byte
// and the required version, and the refused client terminates on its own
// ErrHandshake instead of parking; accepted pairs carry data afterwards.
func TestHandshakeVersionMatrix(t *testing.T) {
	cases := []struct {
		name     string
		clientV4 bool
		serverV4 bool
		wantOK   bool
	}{
		{"v3 client, one-shot server", false, false, true},
		{"v4 client, daemon server", true, true, true},
		{"v4 client, one-shot server", true, false, false},
		{"v3 client, daemon server", false, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c1, c2 := newPair(t, "otp")
			if c.clientV4 {
				c1.SetHandshakeV4(true)
			}
			if c.serverV4 {
				c2.SetHandshakeV4(true)
			}
			clientDone := make(chan error, 1)
			serverDone := make(chan error, 1)
			go func() { clientDone <- c1.Handshake() }()
			go func() { serverDone <- c2.Handshake() }()
			clientErr := <-clientDone
			serverErr := <-serverDone
			if !c.wantOK {
				if serverErr == nil || clientErr == nil {
					t.Fatalf("refusal expected: client=%v server=%v", clientErr, serverErr)
				}
				// The server-side refusal is the operator-facing line: it
				// must name the observed hello byte and the version this
				// server's session kind requires — no migration key exists
				// any more, so the remedy is upgrading the peer.
				var want byte = handshakeVersionV3
				if c.serverV4 {
					want = handshakeVersionV4
				}
				observed := "0x03"
				if c.clientV4 {
					observed = "0x04"
				}
				if !strings.Contains(serverErr.Error(), observed) ||
					!strings.Contains(serverErr.Error(), fmt.Sprintf("is not v%d", want)) {
					t.Errorf("server refusal = %q, must name the observed hello byte %s and the required v%d",
						serverErr, observed, want)
				}
				if !strings.Contains(serverErr.Error(), "upgrade the peer") {
					t.Errorf("server refusal = %q, must state the remedy", serverErr)
				}
				if !errors.Is(serverErr, ErrHandshake) {
					t.Errorf("server refusal must wrap ErrHandshake, got %v", serverErr)
				}
				// The refused client terminates on its own ErrHandshake
				// rather than parking on the reply it is owed.
				if !errors.Is(clientErr, ErrHandshake) {
					t.Errorf("refused client = %v, want ErrHandshake", clientErr)
				}
				// The refusal reaches the peer in readable bytes only in
				// the direction that owns the cleartext reason: a pre-v4
				// hello at a v4 session is explained on the wire and
				// classifies as ErrHelloRefusal; a newer hello at a v3
				// one-shot server keeps the generic dance shape and never
				// claims a refusal reason. The shapes never merge.
				if got, want := errors.Is(clientErr, ErrHelloRefusal), !c.clientV4 && c.serverV4; got != want {
					t.Errorf("client refusal classification = %v, want %v (clientV4=%v serverV4=%v)",
						got, want, c.clientV4, c.serverV4)
				}
				return
			}
			if clientErr != nil || serverErr != nil {
				t.Fatalf("accepted handshake failed: client=%v server=%v", clientErr, serverErr)
			}
			// Data flows on every accepted combination.
			payload := []byte("matrix")
			readErr := make(chan error, 1)
			go func() {
				buf := make([]byte, len(payload))
				if _, err := io.ReadFull(c2, buf); err != nil {
					readErr <- err
					return
				}
				if !bytes.Equal(buf, payload) {
					readErr <- fmt.Errorf("payload = %q, want %q", buf, payload)
					return
				}
				readErr <- nil
			}()
			if _, err := c1.Write(payload); err != nil {
				t.Fatalf("data write after handshake: %v", err)
			}
			if err := <-readErr; err != nil {
				t.Fatalf("data read after handshake: %v", err)
			}
		})
	}
}

// TestHandshakeVersionBytesOnWire pins the hello bytes at the wire level, not
// just in the error texts: the authenticated daemon pair (SetHandshakeV4 on
// both ends) puts 0x04 as the first byte of the client hello AND of the server
// reply, while the one-shot default pair still speaks 0x03 in both directions.
// The version byte declares the session kind and is never negotiated, so both
// directions must carry it from the wire itself.
func TestHandshakeVersionBytesOnWire(t *testing.T) {
	for _, tc := range []struct {
		name string
		v4   bool
		want byte
	}{
		{"one-shot pair speaks v3 hello", false, handshakeVersionV3},
		{"daemon pair speaks v4 hello", true, handshakeVersionV4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, r := net.Pipe()
			clRec := &wireRecorder{Conn: l}
			srvRec := &wireRecorder{Conn: r}
			seed := []byte("tunnel-suite-seed")
			p := NewPolicy()
			clCipher, err := p.MakeFor("aesgcm", seed, true)
			if err != nil {
				t.Fatalf("MakeFor client: %v", err)
			}
			srvCipher, err := p.MakeFor("aesgcm", seed, false)
			if err != nil {
				t.Fatalf("MakeFor server: %v", err)
			}
			c1, err := NewConn(clRec, clCipher, true)
			if err != nil {
				t.Fatalf("NewConn client: %v", err)
			}
			c1.SetSeed(seed)
			c1.SetHandshakeV4(tc.v4)
			c2, err := NewConn(srvRec, srvCipher, false)
			if err != nil {
				t.Fatalf("NewConn server: %v", err)
			}
			c2.SetSeed(seed)
			c2.SetHandshakeV4(tc.v4)
			// Record from the first byte of the exchange.
			clRec.armed = true
			srvRec.armed = true
			clientDone := make(chan error, 1)
			serverDone := make(chan error, 1)
			go func() { clientDone <- c1.Handshake() }()
			go func() { serverDone <- c2.Handshake() }()
			if err := <-clientDone; err != nil {
				t.Fatalf("client Handshake: %v", err)
			}
			if err := <-serverDone; err != nil {
				t.Fatalf("server Handshake: %v", err)
			}
			if clRec.rec.Len() == 0 || clRec.rec.Bytes()[0] != tc.want {
				t.Errorf("client hello first byte = %v, want 0x%02x", clRec.rec.Bytes(), tc.want)
			}
			if srvRec.rec.Len() == 0 || srvRec.rec.Bytes()[0] != tc.want {
				t.Errorf("server reply first byte = %v, want 0x%02x", srvRec.rec.Bytes(), tc.want)
			}
			_ = c1.CloseTransport()
			_ = c2.CloseTransport()
		})
	}
}

// v3ScriptServer answers a v3 client hello with a scripted server nonce and
// an otherwise fully valid reply (correct mac2V3 over the scripted nonce,
// correct final MAC over whatever status the client actually sent). It
// exists to pin the liveness control: the ONLY anomaly on the wire is the
// server nonce, so a client that accepts the reply accepted a stale nonce.
// serverNonce == nil means "echo the client's own nonce back".
func v3ScriptServer(rw io.ReadWriter, seed, serverNonce []byte) error {
	key, err := expand.ExpandWithInfo(seed, []byte(handshakeInfoV3), macSize)
	if err != nil {
		return err
	}
	var v [1]byte
	if _, err := io.ReadFull(rw, v[:]); err != nil {
		return err
	}
	if v[0] != handshakeVersionV3 {
		return fmt.Errorf("script: client hello version 0x%02x is not v3", v[0])
	}
	name, err := readName(rw)
	if err != nil {
		return err
	}
	var clientNonce [nonceSize]byte
	if _, err := io.ReadFull(rw, clientNonce[:]); err != nil {
		return err
	}
	var mac1 [macSize]byte
	if _, err := io.ReadFull(rw, mac1[:]); err != nil {
		return err
	}
	if serverNonce == nil {
		serverNonce = clientNonce[:]
	}
	mac2 := hmacSHA256(key, mac2InputV3(mac1[:], name, serverNonce))
	if _, err := rw.Write([]byte{handshakeVersionV3}); err != nil {
		return err
	}
	if err := writeName(rw, name); err != nil {
		return err
	}
	if _, err := rw.Write(serverNonce); err != nil {
		return err
	}
	if _, err := rw.Write(mac2); err != nil {
		return err
	}
	if err := flushWriter(rw); err != nil {
		return err
	}
	var status [1]byte
	if _, err := io.ReadFull(rw, status[:]); err != nil {
		return err
	}
	var statusMAC [macSize]byte
	if _, err := io.ReadFull(rw, statusMAC[:]); err != nil {
		return err
	}
	final := handshakeOK
	finalMAC := handshakeFinalMAC(key, final, status[0], statusMAC[:], mac1[:], mac2, name, name)
	if _, err := rw.Write([]byte{final}); err != nil {
		return err
	}
	if _, err := rw.Write(finalMAC); err != nil {
		return err
	}
	if err := flushWriter(rw); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := io.ReadFull(rw, ack[:]); err != nil {
		return err
	}
	var ackMAC [macSize]byte
	if _, err := io.ReadFull(rw, ackMAC[:]); err != nil {
		return err
	}
	return nil
}

func flushWriter(rw io.ReadWriter) error {
	if hf, ok := rw.(interface{ Flush() error }); ok {
		return hf.Flush()
	}
	return nil
}

// TestHandshakeV3ServerNonceLiveness pins the v3 replay control: the client
// refuses a server reply whose liveness nonce is all-zero or its own nonce
// echoed back — the two shapes a replayed or stalled handshake carries —
// even when every other field of the reply (including mac2V3 over the stale
// nonce) is perfectly valid. The refusal is ErrHandshake on both shapes.
//
// Mutation demonstrated red: dropping the !isZeroNonce(serverNonce) and
// !bytes.Equal(serverNonce, nonce) conjuncts from handshakeClient turns
// both subtests red: the client would accept a replayed confirmation.
func TestHandshakeV3ServerNonceLiveness(t *testing.T) {
	seed := []byte("tunnel-suite-seed")
	// newClientSideConn wires a v3 client Conn onto one fresh pipe end and
	// returns the raw other end for the script.
	newClientSideConn := func(t *testing.T) (*Conn, io.ReadWriter) {
		t.Helper()
		l, r := net.Pipe()
		t.Cleanup(func() { _ = l.Close() })
		t.Cleanup(func() { _ = r.Close() })
		cipher, err := NewPolicy().MakeFor("otp", seed, true)
		if err != nil {
			t.Fatalf("MakeFor: %v", err)
		}
		c, err := NewConn(l, cipher, true)
		if err != nil {
			t.Fatalf("NewConn: %v", err)
		}
		c.SetSeed(seed)
		return c, r
	}
	t.Run("zero server nonce refused", func(t *testing.T) {
		c1, raw := newClientSideConn(t)
		errOut := make(chan error, 1)
		go func() { errOut <- v3ScriptServer(raw, seed, make([]byte, nonceSize)) }()
		if err := c1.Handshake(); !errors.Is(err, ErrHandshake) {
			t.Fatalf("client handshake = %v, want ErrHandshake on all-zero server nonce", err)
		}
		if err := <-errOut; err != nil {
			t.Fatalf("script: %v", err)
		}
	})
	t.Run("echoed client nonce refused", func(t *testing.T) {
		c1, raw := newClientSideConn(t)
		errOut := make(chan error, 1)
		go func() { errOut <- v3ScriptServer(raw, seed, nil) }()
		if err := c1.Handshake(); !errors.Is(err, ErrHandshake) {
			t.Fatalf("client handshake = %v, want ErrHandshake on echoed client nonce", err)
		}
		if err := <-errOut; err != nil {
			t.Fatalf("script: %v", err)
		}
	})
}
