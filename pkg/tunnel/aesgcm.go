package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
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

// aeadOverhead = nonce (12) + tag (16) = 28, verified against the Go 1.27 stdlib.
var aeadOverhead = aeadNonceSize + aeadTagSize

var (
	// ErrAuthFailed is returned by Decrypt when the AEAD tag does not verify.
	ErrAuthFailed = errors.New("tunnel: aesgcm authentication failed")
	// ErrFrameTooShort is returned when ct is too small to hold nonce+tag.
	ErrFrameTooShort = errors.New("tunnel: aesgcm ciphertext too short")
)

// aesGCMCipher is the "aesgcm" policy: AES-256-GCM with a random per-frame
// nonce. It is stateless (rand.Read is goroutine-safe), so a single instance can
// back both ends of a Conn pair. Unlike otp, aesgcm does not need role-aware
// pads; plain and aesgcm are role-neutral, while otp is direction-specific.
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
	aed, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &aesGCMCipher{aed: aed}, nil
}

func (c *aesGCMCipher) Name() string { return "aesgcm" }

// Encrypt emits nonce || ctext || tag, sealing pt under aad. Seal appends the
// ciphertext+tag to the nonce prefix, so the nonce stays at the front for
// Decrypt to recover, and aad (the 9-byte frame header) is authenticated.
func (c *aesGCMCipher) Encrypt(pt, aad []byte) ([]byte, error) {
	n := make([]byte, aeadNonceSize)
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	buf := make([]byte, 0, aeadNonceSize+len(pt)+c.aed.Overhead())
	buf = append(buf, n...)
	return c.aed.Seal(buf, n, pt, aad), nil
}

// Decrypt recovers the nonce (first aeadNonceSize bytes) and tag (last 16),
// returning the plaintext. The length guard prevents cipher.AEAD.Open from
// panicking on a short frame (GCM.Open panics when len(ct) < NonceSize). The
// aad (frame header) is authenticated, so flipping the opcode byte fails Open.
func (c *aesGCMCipher) Decrypt(ct, aad []byte) ([]byte, error) {
	if len(ct) < aeadOverhead {
		return nil, fmt.Errorf("%w: %d bytes, want >= %d", ErrFrameTooShort, len(ct), aeadOverhead)
	}
	pt, err := c.aed.Open(nil, ct[:aeadNonceSize], ct[aeadNonceSize:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	return pt, nil
}

// Overhead reports how many bytes Encrypt adds beyond the plaintext (nonce+tag).
// Conn caches this so a maxFrame-bounded caller can derive the plaintext budget.
func (c *aesGCMCipher) Overhead() int { return aeadOverhead }
