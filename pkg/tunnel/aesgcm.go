package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/deagy/burrow/pkg/expand"
)

const (
	aeadNonceSize = 12 // cipher.AEAD.NonceSize() for GCM
	aeadKeySize   = 32
	aeadTagSize   = 16 // GCM authentication tag size
	// aeadC2SInfo domain-separates the initiator->responder AEAD key from the
	// handshake MAC key (expand.ExpandWithInfo(seed, "tunnel:handshake:v1", 32),
	// conn.go handshakeInfo/macSize) and from the reverse-direction key. A
	// single role-neutral key let an on-path attacker hand a side its OWN frame
	// back: it opened under the shared key, so a reflected EOF frame was
	// accepted as an authenticated stream end and a reflected ping kept the
	// liveness clock warm. Separate per-direction keys make reflection fail
	// authentication outright. The labels mirror the otp policy's direction
	// labels exactly.
	aeadC2SInfo = "tunnel:aesgcm:c2s"
	// aeadS2CInfo domain-separates the responder->initiator AEAD key.
	aeadS2CInfo = "tunnel:aesgcm:s2c"
)

// aeadOverhead = nonce (12) + tag (16) = 28, the exact overhead the
// random-nonce AEAD reports from its own Overhead method (Go 1.27 stdlib).
var aeadOverhead = aeadNonceSize + aeadTagSize

var (
	// ErrAuthFailed is returned by Decrypt when the AEAD tag does not verify.
	ErrAuthFailed = errors.New("tunnel: aesgcm authentication failed")
	// ErrFrameTooShort is returned when ct is too small to hold nonce+tag.
	ErrFrameTooShort = errors.New("tunnel: aesgcm ciphertext too short")
)

// aesGCMCipher is the "aesgcm" policy: AES-256-GCM with a random per-frame
// nonce generated inside the AEAD (cipher.NewGCMWithRandomNonce). The nonce is
// still written at the frame front, so the wire format — nonce || ct || tag —
// is byte-identical to the explicit-nonce construction this policy used before,
// but sealing no longer passes a caller-chosen IV, which FIPS 140-only mode
// forbids for GCM. The data keys are per-direction (aeadC2SInfo/aeadS2CInfo):
// Encrypt seals under the instance's outgoing-direction key and Decrypt opens
// under the incoming-direction key, exactly like the otp policy's pads, so a
// frame an on-path attacker reflects back at its own sender fails
// authentication instead of replaying as authenticated traffic. The AEAD itself
// is stateless (its nonce source is goroutine-safe), so unlike otp one instance
// may still back both ends of a Conn pair; each Conn owns its own instance with
// its own role. plain is the only role-neutral policy.
//
// Beyond the direction key, every frame the Conn puts through this policy
// (sealSeq/openSeq, not the raw Encrypt/Decrypt pair) also authenticates an
// implicit per-direction sequence number: the AAD is the 9-byte frame header
// followed by the direction's uint64 counter big-endian (hdr || seqBE64). The
// counter is NOT sent on the wire — frame bytes are unchanged — and lives in
// the instance, so a fresh instance (every rekey epoch builds one) restarts at
// zero on both ends at the same frame boundary. A dropped, reordered, or
// same-direction-replayed frame therefore opens at the wrong position and
// fails authentication: the attacker who deletes the tail data frames and
// forwards the genuine EOF can no longer present an authenticated stream end,
// because the EOF opens at a sequence position that is not its own. The
// counters are driven by the Conn's ownership discipline: sendSeq advances
// only after a frame has fully reached the socket (a failed write burns no
// sequence number), recvSeq only after a successful open.
//
// Honest bound for the legacy static-seed path: the counters order and
// de-duplicate frames WITHIN one key window of one connection. On a seed that
// never rekeys, every session derives the same key pair, so frames from
// another session on the same seed still splice in wherever their sequence
// position happens to coincide — the per-connection counter cannot see other
// sessions' usage, and the real per-key budget there is the random-nonce
// birthday bound (~2^32 frames per key across ALL sessions on the seed).
// Rekey is what turns the per-epoch counter into the operative budget.
type aesGCMCipher struct {
	enc cipher.AEAD // seals this side's outgoing frames
	dec cipher.AEAD // opens the peer's incoming frames

	// sendSeq counts frames sealed AND committed under enc. Touched only by
	// the goroutine holding the send slot (seal, write, commit are one
	// critical section), so it needs no lock.
	sendSeq uint64
	// recvSeq counts frames successfully opened under dec. Touched only by
	// the reader goroutine (or the post-EOF pump, which owns readMu).
	recvSeq uint64
}

// seqAAD builds the sequence-bound additional authenticated data: the frame
// header followed by the direction's sequence number, big-endian. It is the
// ONLY AAD the Conn's seal/open path uses for this policy; the seq never
// appears in the frame itself.
func seqAAD(hdr []byte, seq uint64) []byte {
	aad := make([]byte, 0, len(hdr)+8)
	aad = append(aad, hdr...)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	return append(aad, s[:]...)
}

// sealSeq seals pt under hdr||seqBE64 with the instance's NEXT send sequence
// number, without consuming it: the Conn commits only once the frame has
// fully reached the socket, so a write that fails with zero bytes emitted
// leaves the sequence untouched and the retry seals at the same position.
func (c *aesGCMCipher) sealSeq(pt, hdr []byte) ([]byte, uint64) {
	seq := c.sendSeq
	buf := make([]byte, 0, aeadOverhead+len(pt))
	return c.enc.Seal(buf, nil, pt, seqAAD(hdr, seq)), seq
}

// commitSeq advances the send sequence after the frame sealed at seq reached
// the socket. The send slot serializes writers, so seq is always the pending
// one; the equality guard keeps a mis-ordered commit from skipping a position.
func (c *aesGCMCipher) commitSeq(seq uint64) {
	if seq == c.sendSeq {
		c.sendSeq++
	}
}

// openSeq opens ct under hdr||seqBE64 at the instance's next receive sequence
// and advances the counter only on success: a frame that fails authentication
// never moves the window (the session dies on it anyway — see Conn.authDeath).
func (c *aesGCMCipher) openSeq(ct, hdr []byte) ([]byte, error) {
	if len(ct) < aeadOverhead {
		return nil, fmt.Errorf("%w: %d bytes, want >= %d", ErrFrameTooShort, len(ct), aeadOverhead)
	}
	pt, err := c.dec.Open(nil, nil, ct, seqAAD(hdr, c.recvSeq))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	c.recvSeq++
	return pt, nil
}


// NewAESGCM constructs the aesgcm policy with the client role, sealing the c2s
// direction and opening the s2c direction.
func NewAESGCM(seed []byte) (Cipher, error) {
	return NewAESGCMWithRole(seed, true)
}

// NewAESGCMWithRole constructs the aesgcm policy for one side of a pair. The
// client's Encrypt uses the c2s key and Decrypt the s2c key; the server's
// Encrypt uses the s2c key and Decrypt the c2s key. Both sides derive the same
// key pair from the same seed, so a frame travels only in the direction its
// key was derived for.
//
// Each key is a pure function of the seed, so every session on a seed shares
// the same key pair — a frame captured in one session still replays (decrypts
// cleanly) in another session on the same seed, within its own direction and
// at a matching sequence position. This is not forward secrecy (the keys never
// depend on a per-connection value); per-frame randomness is inside ct, so the
// only nonce-reuse bound is ~2^32 frames/key (~64 PiB at 16 MiB frames). A
// per-connection rekey is a deliberate design decision; each rekey builds a
// fresh instance, so the implicit sequence counters restart at zero together
// on both ends at the exchange's frame boundary.
func NewAESGCMWithRole(seed []byte, isClient bool) (Cipher, error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("tunnel: aesgcm seed must not be empty")
	}
	encInfo := aeadC2SInfo
	decInfo := aeadS2CInfo
	if !isClient {
		encInfo = aeadS2CInfo
		decInfo = aeadC2SInfo
	}
	enc, err := newAeadFromInfo(seed, encInfo)
	if err != nil {
		return nil, err
	}
	dec, err := newAeadFromInfo(seed, decInfo)
	if err != nil {
		return nil, err
	}
	return &aesGCMCipher{enc: enc, dec: dec}, nil
}

// newAeadFromInfo derives one direction's AES-256 key from the seed under the
// given domain label and builds the random-nonce AEAD around it.
func newAeadFromInfo(seed []byte, info string) (cipher.AEAD, error) {
	key, err := expand.ExpandWithInfo(seed, []byte(info), aeadKeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	// NewGCMWithRandomNonce, not NewGCM: FIPS 140-only mode rejects GCM with a
	// caller-supplied IV outright ("use of GCM with arbitrary IVs is not
	// allowed in FIPS 140-only mode"), and under fips140=on every explicit-IV
	// Seal would be a non-approved service. This constructor generates the
	// nonce internally and prepends it, keeping the wire format unchanged.
	return cipher.NewGCMWithRandomNonce(block)
}

func (c *aesGCMCipher) Name() string { return "aesgcm" }

// Encrypt emits nonce || ctext || tag, sealing pt under aad with the outgoing
// direction's key. The AEAD draws the random nonce itself and prepends it to
// the seal output, so the nonce stays at the front for Decrypt to recover and
// aad (the 9-byte frame header) is authenticated. The nonce argument must be
// nil for this AEAD.
func (c *aesGCMCipher) Encrypt(pt, aad []byte) ([]byte, error) {
	buf := make([]byte, 0, aeadOverhead+len(pt))
	return c.enc.Seal(buf, nil, pt, aad), nil
}

// Decrypt recovers the nonce (first aeadNonceSize bytes) and tag (last 16)
// from ct, returning the plaintext; the nil nonce argument tells the AEAD to
// take the nonce from the ciphertext front. The length guard prevents
// cipher.AEAD.Open from rejecting (or panicking over) a frame that cannot hold
// nonce+tag. The aad (frame header) is authenticated, so flipping the opcode
// byte fails Open, and the incoming-direction key means a frame sealed in the
// other direction — including one reflected back at its own sender — fails Open
// too.
func (c *aesGCMCipher) Decrypt(ct, aad []byte) ([]byte, error) {
	if len(ct) < aeadOverhead {
		return nil, fmt.Errorf("%w: %d bytes, want >= %d", ErrFrameTooShort, len(ct), aeadOverhead)
	}
	pt, err := c.dec.Open(nil, nil, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	return pt, nil
}

// Overhead reports how many bytes Encrypt adds beyond the plaintext (nonce+tag).
// Conn caches this so a maxFrame-bounded caller can derive the plaintext budget.
func (c *aesGCMCipher) Overhead() int { return aeadOverhead }
