package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"

	"github.com/deagy/burrow/pkg/expand"
)

const (
	aeadNonceSize = 12 // cipher.AEAD.NonceSize() for GCM
	aeadKeySize   = 32
	aeadTagSize   = 16 // GCM authentication tag size
	// aeadInfo domain-separates the AEAD key from the handshake MAC key, which
	// is derived as expand.ExpandWithInfo(seed, "tunnel:handshake:v1", 32)
	// (conn.go handshakeInfo/macSize). Without this a naive aesgcm key would be
	// byte-identical to the MAC key.
	aeadInfo = "tunnel:aesgcm:v1"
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
// forbids for GCM. It is stateless (the AEAD's nonce source is goroutine-safe),
// so a single instance can back both ends of a Conn pair. Unlike otp, aesgcm
// does not need role-aware pads; plain and aesgcm are role-neutral, while otp
// is direction-specific.
type aesGCMCipher struct{ aed cipher.AEAD }

// NewAESGCM builds an AES-256-GCM cipher from a non-empty seed.
//
// The AES key is a pure function of the seed, so every session on a seed shares
// one key — a frame captured in one session replays (decrypts cleanly) in
// another session on the same seed. This is not forward secrecy (the key never
// depends on a per-connection value); per-frame randomness is inside ct, so the
// only nonce-reuse bound is ~2^32 frames/key (~64 PiB at 16 MiB frames). A
// per-connection rekey is a deliberate design decision.
func NewAESGCM(seed []byte) (Cipher, error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("tunnel: aesgcm seed must not be empty")
	}
	key, err := expand.ExpandWithInfo(seed, []byte(aeadInfo), aeadKeySize)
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
	aed, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &aesGCMCipher{aed: aed}, nil
}

func (c *aesGCMCipher) Name() string { return "aesgcm" }

// Encrypt emits nonce || ctext || tag, sealing pt under aad. The AEAD draws
// the random nonce itself and prepends it to the seal output, so the nonce
// stays at the front for Decrypt to recover and aad (the 9-byte frame header)
// is authenticated. The nonce argument must be nil for this AEAD.
func (c *aesGCMCipher) Encrypt(pt, aad []byte) ([]byte, error) {
	buf := make([]byte, 0, aeadOverhead+len(pt))
	return c.aed.Seal(buf, nil, pt, aad), nil
}

// Decrypt recovers the nonce (first aeadNonceSize bytes) and tag (last 16)
// from ct, returning the plaintext; the nil nonce argument tells the AEAD to
// take the nonce from the ciphertext front. The length guard prevents
// cipher.AEAD.Open from rejecting (or panicking over) a frame that cannot hold
// nonce+tag. The aad (frame header) is authenticated, so flipping the opcode
// byte fails Open.
func (c *aesGCMCipher) Decrypt(ct, aad []byte) ([]byte, error) {
	if len(ct) < aeadOverhead {
		return nil, fmt.Errorf("%w: %d bytes, want >= %d", ErrFrameTooShort, len(ct), aeadOverhead)
	}
	pt, err := c.aed.Open(nil, nil, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	return pt, nil
}

// Overhead reports how many bytes Encrypt adds beyond the plaintext (nonce+tag).
// Conn caches this so a maxFrame-bounded caller can derive the plaintext budget.
func (c *aesGCMCipher) Overhead() int { return aeadOverhead }
