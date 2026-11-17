// Package auth implements the Burrow v2 identity and session-seed exchange.
//
// The exchange authenticates the client with an Ed25519 challenge-response
// signature and derives a fresh 32-byte session seed from an ephemeral
// ML-KEM-1024 keypair. The server generates and discards its KEM keypair per
// session, so two sessions never share a seed.
//
// Every field is fixed-width and read/written directly on the stream, which
// keeps the stream aligned for the tunnel handshake that follows.
//
// The package is stdlib-only.
package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	// Protocol version byte for v2 session establishment.
	versionV2 = 0x02

	// Mode bytes selecting the v2 data plane in the hello.
	modeStdio  = 0x00
	modePacket = 0x01

	// Fixed protocol field sizes.
	kemPublicKeySize  = 1568 // ML-KEM-1024 encapsulation key
	kemCiphertextSize = 1568 // ML-KEM-1024 ciphertext
	challengeSize     = 32
	signatureSize     = ed25519.SignatureSize // 64
	seedSize          = 32
	minClientIDLen    = 1
	maxClientIDLen    = 64

	// Domain-separation labels.
	authInfo    = "burrow:auth:v2"
	sessionInfo = "burrow:session:v2"

	// Method names the auth and seed exchange used by a session.
	methodMLKEM1024 = "mlkem-1024"
)

var (
	// ErrProtocol signals a malformed version or client ID length.
	ErrProtocol = errors.New("auth: protocol violation")
	// ErrIdentity signals an unknown client ID or a failed Ed25519 signature.
	ErrIdentity = errors.New("auth: identity verification failed")
	// ErrKey signals ML-KEM generation, parsing, decapsulation, or HKDF failure.
	ErrKey = errors.New("auth: key material error")
	// ErrConfig signals a nil or invalid caller-supplied configuration.
	ErrConfig = errors.New("auth: invalid configuration")
)

// Session is the result of a successful auth exchange.
//
// Seed is 32 bytes and is owned by the caller: copy it into the tunnel cipher,
// then call Zeroize. The session never carries server key material.
type Session struct {
	ClientID             string
	Seed                 []byte // 32 bytes
	Method               string // "mlkem-1024"
	ServerKeyFingerprint string // SHA-384 hex of the ephemeral server public key
	Mode                 string // "stdio" or "packet"
}

// ClientConfig configures the client side of the exchange.
type ClientConfig struct {
	ClientID       string
	PrivateKeySeed []byte // 32 bytes, Ed25519 private seed
	Mode           string // "stdio" or "packet" (empty = stdio)
	Timeout        time.Duration
}

// ServerConfig configures the server side of the exchange.
type ServerConfig struct {
	KeyRing *KeyRing
	Plane   string // "stdio" or "packet" (empty = stdio)
	Timeout time.Duration
}

// ClientEstablish performs the client side of the v2 exchange.
//
// It fails closed: a nil stream, invalid client ID, invalid private seed, or
// any KEM/I/O failure returns an error and no usable session.
func ClientEstablish(ctx context.Context, rw io.ReadWriter, cfg ClientConfig) (*Session, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: context must not be nil", ErrConfig)
	}
	if rw == nil {
		return nil, fmt.Errorf("%w: stream must not be nil", ErrConfig)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("auth: context: %w", err)
	}
	if !validClientID(cfg.ClientID) {
		return nil, fmt.Errorf("%w: client ID must be 1..64 bytes", ErrConfig)
	}
	if len(cfg.PrivateKeySeed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: private key seed must be %d bytes", ErrConfig, ed25519.SeedSize)
	}

	clearDeadline := applyDeadline(rw, cfg.Timeout)
	defer clearDeadline()

	// Step 1: version, idLen, clientID, mode.
	if err := writeAll(rw, []byte{versionV2, byte(len(cfg.ClientID))}); err != nil {
		return nil, fmt.Errorf("auth: write header: %w", err)
	}
	if err := writeAll(rw, []byte(cfg.ClientID)); err != nil {
		return nil, fmt.Errorf("auth: write client ID: %w", err)
	}
	modeByte := wireMode(cfg.Mode)
	mode, _ := decodeMode(modeByte)
	if err := writeAll(rw, []byte{modeByte}); err != nil {
		return nil, fmt.Errorf("auth: write mode: %w", err)
	}

	// Step 2: read the ephemeral server public key and the challenge.
	kemPublicKey := make([]byte, kemPublicKeySize)
	if _, err := io.ReadFull(rw, kemPublicKey); err != nil {
		return nil, fmt.Errorf("auth: read server public key: %w", err)
	}
	challenge := make([]byte, challengeSize)
	if _, err := io.ReadFull(rw, challenge); err != nil {
		return nil, fmt.Errorf("auth: read challenge: %w", err)
	}

	// Step 3: encapsulate to the server's ephemeral key.
	if len(kemPublicKey) != kemPublicKeySize {
		return nil, fmt.Errorf("%w: server public key must be %d bytes", ErrKey, kemPublicKeySize)
	}
	ek, err := mlkem.NewEncapsulationKey1024(kemPublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: parse server public key: %v", ErrKey, err)
	}
	sharedSecret, kemCiphertext := ek.Encapsulate()
	if len(sharedSecret) != seedSize {
		return nil, fmt.Errorf("%w: shared secret must be %d bytes", ErrKey, seedSize)
	}
	if len(kemCiphertext) != kemCiphertextSize {
		return nil, fmt.Errorf("%w: ciphertext must be %d bytes", ErrKey, kemCiphertextSize)
	}

	// Step 4: sign the transcript with the client's Ed25519 private key.
	privateKey := ed25519.NewKeyFromSeed(cfg.PrivateKeySeed)
	signature := ed25519.Sign(privateKey, transcript(modeByte, challenge, cfg.ClientID, kemPublicKey, kemCiphertext))
	if len(signature) != signatureSize {
		return nil, fmt.Errorf("%w: signature must be %d bytes", ErrKey, signatureSize)
	}

	// Step 5: send ciphertext and signature.
	if err := writeAll(rw, kemCiphertext); err != nil {
		return nil, fmt.Errorf("auth: write ciphertext: %w", err)
	}
	if err := writeAll(rw, signature); err != nil {
		return nil, fmt.Errorf("auth: write signature: %w", err)
	}

	// Step 6: derive the same session seed as the server.
	seed, err := deriveSeed(sharedSecret)
	if err != nil {
		return nil, err
	}

	return &Session{
		ClientID:             cfg.ClientID,
		Seed:                 seed,
		Method:               methodMLKEM1024,
		ServerKeyFingerprint: fingerprint(kemPublicKey),
		Mode:                 mode,
	}, nil
}

// ServerEstablish performs the server side of the v2 exchange.
//
// It consumes the client's ciphertext and signature fields before checking
// identity, so a rejected client does not leave the stream misaligned for a
// later tunnel handshake.
func ServerEstablish(ctx context.Context, rw io.ReadWriter, cfg ServerConfig) (*Session, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: context must not be nil", ErrConfig)
	}
	if rw == nil {
		return nil, fmt.Errorf("%w: stream must not be nil", ErrConfig)
	}
	if cfg.KeyRing == nil {
		return nil, fmt.Errorf("%w: key ring must not be nil", ErrConfig)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("auth: context: %w", err)
	}

	clearDeadline := applyDeadline(rw, cfg.Timeout)
	defer clearDeadline()

	// Step 1: read version, idLen, clientID.
	var header [2]byte
	if _, err := io.ReadFull(rw, header[:]); err != nil {
		return nil, fmt.Errorf("auth: read header: %w", err)
	}
	if header[0] != versionV2 {
		return nil, fmt.Errorf("%w: version 0x%02x, want 0x%02x", ErrProtocol, header[0], versionV2)
	}
	idLen := int(header[1])
	if idLen < minClientIDLen || idLen > maxClientIDLen {
		return nil, fmt.Errorf("%w: client ID length %d, want 1..64", ErrProtocol, idLen)
	}
	clientID := make([]byte, idLen)
	if _, err := io.ReadFull(rw, clientID); err != nil {
		return nil, fmt.Errorf("auth: read client ID: %w", err)
	}

	// Step 1b: read the plane mode byte.
	var modeByte [1]byte
	if _, err := io.ReadFull(rw, modeByte[:]); err != nil {
		return nil, fmt.Errorf("auth: read mode: %w", err)
	}
	mode, ok := decodeMode(modeByte[0])
	if !ok {
		return nil, fmt.Errorf("%w: unknown mode byte 0x%02x", ErrProtocol, modeByte[0])
	}

	// Step 2: generate an ephemeral ML-KEM keypair and send the public key plus
	// a fresh random challenge.
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("%w: generate ephemeral key: %v", ErrKey, err)
	}
	kemPublicKey := dk.EncapsulationKey().Bytes()
	if len(kemPublicKey) != kemPublicKeySize {
		return nil, fmt.Errorf("%w: server public key must be %d bytes", ErrKey, kemPublicKeySize)
	}
	challenge := make([]byte, challengeSize)
	if _, err := rand.Read(challenge); err != nil {
		return nil, fmt.Errorf("%w: generate challenge: %v", ErrKey, err)
	}
	if err := writeAll(rw, kemPublicKey); err != nil {
		return nil, fmt.Errorf("auth: write server public key: %w", err)
	}
	if err := writeAll(rw, challenge); err != nil {
		return nil, fmt.Errorf("auth: write challenge: %w", err)
	}

	// Step 3: read ciphertext and signature. Consume both before identity checks.
	kemCiphertext := make([]byte, kemCiphertextSize)
	if _, err := io.ReadFull(rw, kemCiphertext); err != nil {
		return nil, fmt.Errorf("auth: read ciphertext: %w", err)
	}
	signature := make([]byte, signatureSize)
	if _, err := io.ReadFull(rw, signature); err != nil {
		return nil, fmt.Errorf("auth: read signature: %w", err)
	}

	// Step 4: look up the pinned client public key.
	publicKey, ok := cfg.KeyRing.Lookup(string(clientID))
	if !ok {
		return nil, fmt.Errorf("%w: unknown client ID %q", ErrIdentity, string(clientID))
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: client public key must be %d bytes", ErrKey, ed25519.PublicKeySize)
	}

	// Step 5: verify the signature over the transcript.
	if !ed25519.Verify(publicKey, transcript(modeByte[0], challenge, string(clientID), kemPublicKey, kemCiphertext), signature) {
		return nil, fmt.Errorf("%w: signature verification failed", ErrIdentity)
	}

	// Step 5b: enforce the server plane. Defaults to "stdio" when empty.
	// Checked after signature verification so an unknown key cannot probe it.
	plane := cfg.Plane
	if plane == "" {
		plane = "stdio"
	}
	if plane != mode {
		return nil, fmt.Errorf("%w: server plane %q, client mode %q", ErrProtocol, plane, mode)
	}

	// Step 6: decapsulate and derive the seed.
	sharedSecret, err := dk.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: decapsulate: %v", ErrKey, err)
	}
	if len(sharedSecret) != seedSize {
		return nil, fmt.Errorf("%w: shared secret must be %d bytes", ErrKey, seedSize)
	}
	seed, err := deriveSeed(sharedSecret)
	if err != nil {
		return nil, err
	}

	return &Session{
		ClientID:             string(clientID),
		Seed:                 seed,
		Method:               methodMLKEM1024,
		ServerKeyFingerprint: fingerprint(kemPublicKey),
		Mode:                 mode,
	}, nil
}

// Zeroize clears the session seed and sets it to nil. It is safe on nil and
// idempotent.
func Zeroize(s *Session) {
	if s == nil {
		return
	}
	for i := range s.Seed {
		s.Seed[i] = 0
	}
	s.Seed = nil
}

func transcript(mode byte, challenge []byte, clientID string, kemPublicKey, kemCiphertext []byte) []byte {
	msg := make([]byte, 0, len(authInfo)+1+len(challenge)+len(clientID)+len(kemPublicKey)+len(kemCiphertext))
	msg = append(msg, authInfo...)
	msg = append(msg, mode)
	msg = append(msg, challenge...)
	msg = append(msg, clientID...)
	msg = append(msg, kemPublicKey...)
	msg = append(msg, kemCiphertext...)
	return msg
}

func deriveSeed(sharedSecret []byte) ([]byte, error) {
	seed, err := hkdf.Key(sha512.New384, sharedSecret, nil, sessionInfo, seedSize)
	if err != nil {
		return nil, fmt.Errorf("%w: hkdf: %v", ErrKey, err)
	}
	return seed, nil
}

func fingerprint(publicKey []byte) string {
	sum := sha512.Sum384(publicKey)
	return hex.EncodeToString(sum[:])
}

func validClientID(id string) bool {
	n := len(id)
	return n >= minClientIDLen && n <= maxClientIDLen
}

// wireMode maps a plane string to its v2 hello mode byte: "packet" -> 0x01,
// anything else (including the empty default) -> 0x00 (stdio).
func wireMode(plane string) byte {
	if plane == "packet" {
		return modePacket
	}
	return modeStdio
}

// decodeMode maps a v2 hello mode byte to its plane string. The bool is false
// for any byte outside {modeStdio, modePacket}.
func decodeMode(b byte) (string, bool) {
	switch b {
	case modeStdio:
		return "stdio", true
	case modePacket:
		return "packet", true
	default:
		return "", false
	}
}

// applyDeadline bounds the exchange on a net.Conn. It returns a function that
// clears the deadline, so later tunnel traffic is not stuck under it.
func applyDeadline(rw io.ReadWriter, timeout time.Duration) func() {
	if timeout <= 0 {
		return func() {}
	}
	nc, ok := rw.(net.Conn)
	if !ok {
		return func() {}
	}
	_ = nc.SetDeadline(time.Now().Add(timeout))
	return func() { _ = nc.SetDeadline(time.Time{}) }
}

// writeAll writes all of b, retrying short writes so fixed-width fields are
// never silently truncated.
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
