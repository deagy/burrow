// Package auth implements the Burrow v4 (post-quantum, suite 0x01) and v3
// identity and session-seed exchanges, with the legacy v2 exchange reachable
// only behind the server's AllowLegacyV2 migration switch. The v4 flights,
// transcript, and derivation live in auth_v4.go against the byte contract in
// PRDs/pq-wire-contract-2026-12-09.md; the server admits version byte 0x04
// alongside 0x03, and the client half runs v4 only behind the unexported
// v4Client test knob while production clients keep speaking v3.
//
// The exchange authenticates the client with an Ed25519 challenge-response
// signature and derives a fresh 32-byte session seed from an ephemeral
// ML-KEM-1024 keypair. The server generates and discards its KEM keypair per
// session, so two sessions never share a seed.
//
// The server proves its identity in turn: after verifying the client it sends
// a 96-byte proof (long-lived Ed25519 public key plus a signature over the
// full transcript hash under a server-specific domain tag). A client
// configured with a pinned server public key refuses any session whose proof
// does not carry that exact key with a valid signature. In v3 the client's
// own signature is additionally bound to a transcript hash that includes the
// server identity element, so a client's proof-of-possession cannot be
// carried onto a different server identity — the exposure that made v2
// unknown-key-share susceptible.
//
// Every field is fixed-width and read/written directly on the stream, which
// keeps the stream aligned for the tunnel handshake that follows.
//
// The package is stdlib-only.
package auth

import (
	"bytes"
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
	// Protocol version byte for v3 session establishment. The first byte of
	// the client hello declares the version; there is no negotiation.
	//
	// The v3 wire is the v2 field layout with exactly two changes:
	//
	//   - Step 2 grows: the server appends its long-lived Ed25519 identity
	//     public key after the challenge, fixed-width and in this order:
	//     kemPublicKey[1568] || challenge[32] || serverIdentityPublicKey[32].
	//   - Step 4 changes what the client signs. The v2 signature covered the
	//     concatenation burrow:auth:v2 || mode || challenge || clientID ||
	//     kemPublicKey || kemCiphertext — no server identity at all, which
	//     left the client's proof-of-possession valid at ANY server (an
	//     unknown-key-share exposure). The v3 signature covers the SHA-384
	//     digest of burrow:auth:v3:transcript || mode || challenge ||
	//     clientID || kemPublicKey || kemCiphertext ||
	//     serverIdentityPublicKey — a transcript hash that includes the
	//     server identity element the client was presented on this
	//     connection. The 96-byte proof keeps its layout (identity public key
	//     || 64-byte signature over the server-tagged v3 transcript hash),
	//     and the client additionally requires the proof's key to equal the
	//     element it signed for, so the identity a client bound is exactly
	//     the identity the server proved.
	//
	// The server identity proof signature also moves to the SHA-384 digest of
	// its server-tagged v3 transcript (same field order plus the identity
	// element, tag burrow:auth:v3:server), and the session seed derives under
	// the info label burrow:session:v3, so v2 and v3 sessions can never share
	// a handshake key or seed from the same shared secret.
	versionV3 = 0x03

	// Protocol version byte for v2 session establishment. v2 remains on the
	// wire only behind the server-side AllowLegacyV2 migration switch (the
	// LegacyV2 conf key); its byte layout is unchanged and stays golden-pinned.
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

	// Server identity proof fields: the presented Ed25519 public key followed
	// by its signature, written as one 96-byte step after client verification.
	serverPublicKeySize = ed25519.PublicKeySize               // 32
	identityProofSize   = serverPublicKeySize + signatureSize // 96

	// Domain-separation labels.
	authInfo       = "burrow:auth:v2"
	serverAuthInfo = "burrow:auth:v2:server"
	sessionInfo    = "burrow:session:v2"

	// v3 domain-separation labels. Every v3 signature covers the SHA-384
	// digest of a transcript tagged with one of the first two; the session
	// seed derives under the third, so a shared secret never yields the same
	// seed under both versions.
	authInfoV3       = "burrow:auth:v3:transcript"
	serverAuthInfoV3 = "burrow:auth:v3:server"
	sessionInfoV3    = "burrow:session:v3"

	// Method names the auth and seed exchange used by a session.
	methodMLKEM1024 = "mlkem-1024"
)

var (
	// ErrProtocol signals a malformed version or client ID length.
	ErrProtocol = errors.New("auth: protocol violation")
	// ErrIdentity signals an unknown client ID or a failed Ed25519 signature.
	ErrIdentity = errors.New("auth: identity verification failed")
	// ErrServerIdentity signals a failed server identity proof: missing,
	// truncated, mismatched with the pinned key, or carrying a bad signature.
	// It stays distinct from ErrIdentity, which remains the client-side
	// rejection sentinel.
	ErrServerIdentity = errors.New("auth: server identity verification failed")
	// ErrProofRefused marks the refusal shape: the server closed the
	// connection before writing any proof bytes at all. It is joined into the
	// same proofError as ErrServerIdentity so errors.Is finds both.
	ErrProofRefused = errors.New("auth: server closed before identity proof")
	// ErrProofTruncated marks the truncated shape: partial proof bytes, then
	// the transport went. Joined into the same proofError as ErrServerIdentity.
	ErrProofTruncated = errors.New("auth: server identity proof truncated")
	// ErrKey signals ML-KEM generation, parsing, decapsulation, or HKDF failure.
	ErrKey = errors.New("auth: key material error")
	// ErrConfig signals a nil or invalid caller-supplied configuration.
	ErrConfig = errors.New("auth: invalid configuration")
)

// proofError reports a server identity proof failure with the exact message
// the protocol specifies while wrapping ErrServerIdentity for errors.Is.
type proofError struct {
	msg       string
	sentinels []error
}

func (e proofError) Error() string { return e.msg }

// Unwrap ties every proof failure to the ErrServerIdentity sentinel, plus any
// additional sentinels the specific failure joins (e.g. ErrProofRefused).
func (e proofError) Unwrap() []error {
	if len(e.sentinels) == 0 {
		return []error{ErrServerIdentity}
	}
	return append([]error{ErrServerIdentity}, e.sentinels...)
}

func proofErrorf(format string, args ...any) error {
	return proofError{msg: fmt.Sprintf(format, args...)}
}

// proofErrorfWith joins extra sentinels into the proof error alongside
// ErrServerIdentity, so errors.Is finds each of them.
func proofErrorfWith(sentinels []error, format string, args ...any) error {
	return proofError{msg: fmt.Sprintf(format, args...), sentinels: sentinels}
}

// Session is the result of a successful auth exchange.
//
// Seed is 32 bytes and is owned by the caller: copy it into the tunnel cipher,
// then call Zeroize. The session never carries server key material beyond the
// identity fingerprint.
type Session struct {
	ClientID                  string
	Seed                      []byte // 32 bytes
	Method                    string // "mlkem-1024"
	ServerKeyFingerprint      string // SHA-384 hex of the ephemeral server public key
	Mode                      string // "stdio" or "packet"
	ServerIdentityFingerprint string // SHA-384 hex of the presented server identity public key
	ServerIdentityVerified    bool   // client side: pinned key matched and signature verified
	// Version is the exchange version the session completed under: 3 for the
	// current protocol, 2 for a session admitted through the legacy
	// migration path. Operators log it; a 2 on a server that did not opt into
	// the migration switch is a bug, and the migration switch's own
	// per-connection line names it.
	Version int
}

// ClientConfig configures the client side of the exchange.
type ClientConfig struct {
	ClientID       string
	PrivateKeySeed []byte // 32 bytes: Ed25519 private seed (v2/v3); identity master seed split per contract §2 (v4)
	// ServerPublicKey is the v3 pin: a 32-byte pinned server identity
	// public key (nil = unpinned). A v4 client pins the full bundle
	// (v4ServerBundle) and must leave this empty.
	ServerPublicKey []byte
	Mode            string // "stdio" or "packet" (empty = stdio)
	Timeout         time.Duration

	// legacyV2Client drives the client half as a pre-v3 (v2) client: version
	// byte 0x02, the v2 step-2 layout, and the v2 unhashed transcript
	// signature. It is exercised only by same-package tests that pin the v2
	// wire from the client side while deployments migrate to v3; every
	// production client speaks v3.
	legacyV2Client bool

	// v4Client drives the client half as a v4 (post-quantum, suite 0x01)
	// client: version byte 0x04, the contract §3 four-flight exchange, and
	// BOTH identity keys signing the contract §4 transcript, with
	// PrivateKeySeed treated as the contract §2 identity master seed. It is
	// exercised only by same-package tests that pin the v4 wire while
	// deployments migrate; every production client speaks v3.
	v4Client bool

	// v4ServerBundle is the v4 pin: the client's full pinned 2,624-byte
	// server identity bundle (nil = unpinned, which always runs presented
	// mode). The bundle — never its fingerprint — is the verification key
	// (contract §2).
	v4ServerBundle []byte
}

// ServerConfig configures the server side of the exchange.
type ServerConfig struct {
	KeyRing *KeyRing
	// KeyRingV2 holds the v4 client identities: the v2-schema ring whose
	// entries carry each client's full 2,624-byte identity bundle
	// (contract §2). Only the v4 flight path consults it; nil means every
	// v4 client is an unknown ID, refused with the same observable close a
	// bad signature gets.
	KeyRingV2            *KeyRingV2
	Plane                string // "stdio" or "packet" (empty = stdio)
	ServerPrivateKeySeed []byte // 32 bytes, Ed25519 seed of the server identity key (required)
	Timeout              time.Duration

	// AllowLegacyV2 admits v2 clients alongside v3 clients (the migration
	// path the operator enables with the LegacyV2 conf key). Default false: a
	// v2 hello is refused with an error naming the version and the upgrade
	// path, fail-closed. When true, a v2 session completes over the unchanged
	// v2 wire — and the caller is responsible for surfacing that a session
	// ran at Version 2 (the daemon logs it per connection; the switch itself
	// warns at startup). There is no negotiation: the first byte declares the
	// version, and a v3 client always runs v3 whether or not this is set.
	AllowLegacyV2 bool
}

// ClientEstablish performs the client side of the v2 exchange.
//
// It fails closed: a nil stream, invalid client ID, invalid private seed,
// invalid pin, any KEM/I/O failure, or a failed server identity proof returns
// an error and no usable session.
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
	if len(cfg.ServerPublicKey) != 0 && len(cfg.ServerPublicKey) != serverPublicKeySize {
		return nil, fmt.Errorf("%w: server public key must be %d bytes", ErrConfig, serverPublicKeySize)
	}
	if cfg.v4Client {
		if len(cfg.ServerPublicKey) != 0 {
			return nil, fmt.Errorf("%w: v4 clients pin the full server bundle (v4ServerBundle), not ServerPublicKey", ErrConfig)
		}
		if len(cfg.v4ServerBundle) != 0 && len(cfg.v4ServerBundle) != bundleSize {
			return nil, fmt.Errorf("%w: v4 server bundle must be %d bytes", ErrConfig, bundleSize)
		}
	}

	clearDeadline := applyDeadline(rw, cfg.Timeout)
	defer clearDeadline()

	modeByte := wireMode(cfg.Mode)
	mode, _ := decodeMode(modeByte)
	if cfg.v4Client {
		return clientEstablishV4(rw, cfg, modeByte, mode)
	}

	v3 := !cfg.legacyV2Client
	versionByte := byte(versionV3)
	if !v3 {
		versionByte = versionV2
	}

	// Step 1: version, idLen, clientID, mode.
	if err := writeAll(rw, []byte{versionByte, byte(len(cfg.ClientID))}); err != nil {
		return nil, fmt.Errorf("auth: write header: %w", err)
	}
	if err := writeAll(rw, []byte(cfg.ClientID)); err != nil {
		return nil, fmt.Errorf("auth: write client ID: %w", err)
	}
	if err := writeAll(rw, []byte{modeByte}); err != nil {
		return nil, fmt.Errorf("auth: write mode: %w", err)
	}

	// Step 2: read the ephemeral server public key and the challenge. In v3
	// the server also presents its long-lived identity element here, fixed
	// width, after the challenge: the client binds it into its signature so
	// the signature cannot be replayed onto a different server identity.
	kemPublicKey := make([]byte, kemPublicKeySize)
	if _, err := io.ReadFull(rw, kemPublicKey); err != nil {
		return nil, fmt.Errorf("auth: read server public key: %w", err)
	}
	challenge := make([]byte, challengeSize)
	if _, err := io.ReadFull(rw, challenge); err != nil {
		return nil, fmt.Errorf("auth: read challenge: %w", err)
	}
	var presentedIdentity []byte
	if v3 {
		presentedIdentity = make([]byte, serverPublicKeySize)
		if _, err := io.ReadFull(rw, presentedIdentity); err != nil {
			return nil, fmt.Errorf("auth: read server identity element: %w", err)
		}
		// The element is the identity the client is about to sign for. In
		// pinned mode a mismatch here is decisive, and refusing before the
		// signature (rather than after the proof) keeps a wrong server from
		// ever receiving a bound signature. Validate first: the identity
		// element accepts R=identity, S=0 for ANY message.
		if err := ValidatePublicKey(ed25519.PublicKey(presentedIdentity)); err != nil {
			return nil, proofErrorf("auth: presented server identity element rejected: %v", err)
		}
		if len(cfg.ServerPublicKey) > 0 && !bytes.Equal(presentedIdentity, cfg.ServerPublicKey) {
			return nil, proofErrorf("auth: server identity mismatch: pinned %s, presented %s",
				IdentityFingerprint(cfg.ServerPublicKey), IdentityFingerprint(presentedIdentity))
		}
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
	// From here this defer owns the secret, not just the derivation: the
	// length checks, the writes, and the whole identity-proof block below
	// return on paths that used to leave the encapsulated secret live in a
	// buffer nobody erased. deriveSeedWithInfo still consumes it on the way to
	// a session (its erase is in place and idempotent), so the deferred sweep
	// is a no-op there and the only erase everywhere else.
	defer zeroizeKey(sharedSecret)
	if len(sharedSecret) != seedSize {
		return nil, fmt.Errorf("%w: shared secret must be %d bytes", ErrKey, seedSize)
	}
	if len(kemCiphertext) != kemCiphertextSize {
		return nil, fmt.Errorf("%w: ciphertext must be %d bytes", ErrKey, kemCiphertextSize)
	}
	observeSharedSecret(sharedSecret)

	// Step 4: sign the transcript with the client's Ed25519 private key. The
	// v2 signature message is the unhashed v2 transcript; the v3 signature
	// message is the transcript hash that includes the server identity
	// element presented in step 2 — the unknown-key-share fix described on
	// the versionV3 constant.
	privateKey := ed25519.NewKeyFromSeed(cfg.PrivateKeySeed)
	var signatureMsg []byte
	if v3 {
		signatureMsg = transcriptHashV3(modeByte, challenge, cfg.ClientID, kemPublicKey, kemCiphertext, presentedIdentity)
	} else {
		signatureMsg = transcript(modeByte, challenge, cfg.ClientID, kemPublicKey, kemCiphertext)
	}
	signature := ed25519.Sign(privateKey, signatureMsg)
	zeroizeKey(privateKey)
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

	// Step 6: read and verify the server identity proof before any session
	// state exists. A rejected proof means no Session and no tunnel handshake.
	proof := make([]byte, identityProofSize)
	n, err := io.ReadFull(rw, proof)
	switch {
	case errors.Is(err, io.EOF):
		return nil, proofErrorfWith([]error{ErrProofRefused}, "auth: server closed before identity proof")
	case err != nil:
		return nil, proofErrorfWith([]error{ErrProofTruncated}, "auth: server identity proof truncated (got %d of %d bytes)", n, identityProofSize)
	}
	serverPublicKey := proof[:serverPublicKeySize]
	serverSignature := proof[serverPublicKeySize:]

	// The presented key is the one intake an on-path attacker controls
	// outright, and unpinned mode verifies against exactly this key. The
	// identity element accepts R=identity, S=0 for ANY message, so it is
	// refused before anything is verified against it.
	if err := ValidatePublicKey(ed25519.PublicKey(serverPublicKey)); err != nil {
		return nil, proofErrorf("auth: presented server identity key rejected: %v", err)
	}

	// v3 additionally requires the proof key to be the exact element the
	// client bound its signature to in step 2: the identity the client signed
	// for is the identity the server proved. A proof under any other key is
	// refused even if its own signature is self-consistent.
	if v3 && !bytes.Equal(serverPublicKey, presentedIdentity) {
		return nil, proofErrorf("auth: server identity proof key %s differs from the presented element %s",
			IdentityFingerprint(serverPublicKey), IdentityFingerprint(presentedIdentity))
	}

	// Pinned mode compares keys before signatures: a different key with a
	// valid signature is still a mismatch. Unpinned mode falls through to
	// self-consistency verification against the presented key.
	serverIdentityVerified := false
	if len(cfg.ServerPublicKey) > 0 {
		if !bytes.Equal(serverPublicKey, cfg.ServerPublicKey) {
			return nil, proofErrorf("auth: server identity mismatch: pinned %s, presented %s",
				IdentityFingerprint(cfg.ServerPublicKey), IdentityFingerprint(serverPublicKey))
		}
		serverIdentityVerified = true
	}
	var serverSignatureMsg []byte
	if v3 {
		serverSignatureMsg = serverTranscriptHashV3(modeByte, challenge, cfg.ClientID, kemPublicKey, kemCiphertext, presentedIdentity)
	} else {
		serverSignatureMsg = serverTranscript(modeByte, challenge, cfg.ClientID, kemPublicKey, kemCiphertext)
	}
	if !ed25519.Verify(ed25519.PublicKey(serverPublicKey), serverSignatureMsg, serverSignature) {
		return nil, proofErrorf("auth: server identity signature invalid")
	}

	// Step 7: derive the same session seed as the server.
	seed, err := deriveSeedWithInfo(sharedSecret, versionSeedInfo(v3))
	if err != nil {
		return nil, err
	}

	version := 2
	if v3 {
		version = 3
	}
	return &Session{
		ClientID:                  cfg.ClientID,
		Seed:                      seed,
		Method:                    methodMLKEM1024,
		ServerKeyFingerprint:      fingerprint(kemPublicKey),
		Mode:                      mode,
		ServerIdentityFingerprint: IdentityFingerprint(serverPublicKey),
		ServerIdentityVerified:    serverIdentityVerified,
		Version:                   version,
	}, nil
}

// ServerEstablish performs the server side of the v2 exchange.
//
// It consumes the client's ciphertext and signature fields before checking
// identity, so a rejected client does not leave the stream misaligned for a
// later tunnel handshake. The 96-byte server identity proof is written only
// after the client's signature verifies; a rejected client sees the
// connection close with zero proof bytes on the stream.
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
	if len(cfg.ServerPrivateKeySeed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: server private key seed must be %d bytes", ErrConfig, ed25519.SeedSize)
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
	// The first byte declares the version; there is no negotiation. v4 is the
	// current protocol and runs its own four-flight path. v3 is the protocol
	// production clients still speak. v2 is admitted only when the caller
	// enabled the migration switch (the operator's LegacyV2 conf key), and
	// the refusal line names the version, the fix, and the key.
	v3 := false
	switch header[0] {
	case versionV3:
		v3 = true
	case versionV2:
		if !cfg.AllowLegacyV2 {
			return nil, fmt.Errorf("%w: version 0x%02x is legacy v2: upgrade the client to v3, or set LegacyV2 = true on this server to admit v2 during migration", ErrProtocol, header[0])
		}
	case versionV4:
		// The header's second byte is the v4 suite-flag byte; the four-flight
		// path continues from there.
		return serverEstablishV4(rw, cfg, header[1])
	default:
		return nil, fmt.Errorf("%w: version 0x%02x, want 0x%02x", ErrProtocol, header[0], versionV3)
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
	// a fresh random challenge. In v3 the server also presents its long-lived
	// identity element after the challenge, so the client can bind its
	// signature to this exact server identity.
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
	// The identity keypair is derived once here: v3 needs the public element
	// for step 2, and both versions use the same key for the proof signature.
	serverPrivateKey := ed25519.NewKeyFromSeed(cfg.ServerPrivateKeySeed)
	// The key is this function's to erase from the moment it exists. The
	// explicit erase after signing below stays (it puts the bytes back at zero
	// as soon as the last use passes); this defer is what covers the paths
	// that never reach the signing at all — every write, read, lookup, and
	// verification failure between here and there used to return with a live
	// copy of the daemon's identity key on the heap. Double erase is safe:
	// zeroizeKey is in place and idempotent.
	defer zeroizeKey(serverPrivateKey)
	observeServerIdentityKey(serverPrivateKey)
	serverIdentityPublicKey := serverPrivateKey.Public().(ed25519.PublicKey)
	if err := writeAll(rw, kemPublicKey); err != nil {
		return nil, fmt.Errorf("auth: write server public key: %w", err)
	}
	if err := writeAll(rw, challenge); err != nil {
		return nil, fmt.Errorf("auth: write challenge: %w", err)
	}
	if v3 {
		if err := writeAll(rw, serverIdentityPublicKey); err != nil {
			return nil, fmt.Errorf("auth: write server identity element: %w", err)
		}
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

	// Step 5: verify the signature over the transcript. A v3 client signed
	// the transcript hash including the identity element THIS server
	// presented, so a signature relayed from a session with a different
	// server identity fails here — the server-side half of the
	// unknown-key-share closure.
	var clientSignatureMsg []byte
	if v3 {
		clientSignatureMsg = transcriptHashV3(modeByte[0], challenge, string(clientID), kemPublicKey, kemCiphertext, serverIdentityPublicKey)
	} else {
		clientSignatureMsg = transcript(modeByte[0], challenge, string(clientID), kemPublicKey, kemCiphertext)
	}
	if !ed25519.Verify(publicKey, clientSignatureMsg, signature) {
		return nil, fmt.Errorf("%w: signature verification failed", ErrIdentity)
	}

	// Step 5a: prove the server's identity to the client. Written only after
	// client verification passes: 32-byte identity public key plus a 64-byte
	// signature over the server-domain-tagged transcript.
	serverSignatureMsg := serverTranscript(modeByte[0], challenge, string(clientID), kemPublicKey, kemCiphertext)
	if v3 {
		serverSignatureMsg = serverTranscriptHashV3(modeByte[0], challenge, string(clientID), kemPublicKey, kemCiphertext, serverIdentityPublicKey)
	}
	serverSignature := ed25519.Sign(serverPrivateKey, serverSignatureMsg)
	zeroizeKey(serverPrivateKey)
	proof := make([]byte, 0, identityProofSize)
	proof = append(proof, serverIdentityPublicKey...)
	proof = append(proof, serverSignature...)
	if err := writeAll(rw, proof); err != nil {
		return nil, fmt.Errorf("auth: write server identity proof: %w", err)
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

	// Step 6: decapsulate and derive the seed. The decapsulated secret is the
	// server-side twin of the client's encapsulation secret, and
	// deriveSeedWithInfo below consumes it — the length checks that stand
	// between here and the derivation reject exactly the sizes that cannot
	// carry a session secret, so the derivation is the secret's last use on
	// every path that holds one.
	sharedSecret, err := dk.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: decapsulate: %v", ErrKey, err)
	}
	if len(sharedSecret) != seedSize {
		return nil, fmt.Errorf("%w: shared secret must be %d bytes", ErrKey, seedSize)
	}
	observeSharedSecret(sharedSecret)
	seed, err := deriveSeedWithInfo(sharedSecret, versionSeedInfo(v3))
	if err != nil {
		return nil, err
	}

	version := 2
	if v3 {
		version = 3
	}
	return &Session{
		ClientID:             string(clientID),
		Seed:                 seed,
		Method:               methodMLKEM1024,
		ServerKeyFingerprint: fingerprint(kemPublicKey),
		Mode:                 mode,
		Version:              version,
		// The server has no pin to compare against; it reports its own
		// identity fingerprint for logging. Verification is a client-side
		// notion only.
		ServerIdentityFingerprint: IdentityFingerprint(serverIdentityPublicKey),
		ServerIdentityVerified:    false,
	}, nil
}

// zeroizeKey clears an Ed25519 private key (including every derived byte) in
// place. The signing keys are transient derived copies of the caller's seed,
// never returned, and each exchange role holds a deferred call of this over its
// derived key, so they are erased before returning on the success path and on
// every failure path alike — the seed's own lifetime is owned by its caller,
// not by the exchange. The erase is in place and idempotent, so a role may also
// erase eagerly at the key's last use and keep the defer behind it.
func zeroizeKey(k []byte) {
	for i := range k {
		k[i] = 0
	}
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

// observeSharedSecret, when a test has installed sharedSecretTrap, hands it the
// established role's freshly created ML-KEM shared secret so the test can keep
// the slice header (and a private copy proving the bytes were live) and check,
// after the exchange, that the secret was erased in place while its copy did
// not change — the same aliasing pin the rekey staged-secret tests use,
// applied to the handshake's own KEM secret. Outside tests the trap is nil and
// this costs one nil check per establish.
var sharedSecretTrap func(secret []byte)

func observeSharedSecret(secret []byte) {
	if sharedSecretTrap != nil {
		sharedSecretTrap(secret)
	}
}

// serverIdentityKeyTrap, when a test has installed it, hands it the server
// role's freshly derived Ed25519 identity private key so the test can keep the
// slice header (and a private copy proving the bytes were live) and check,
// after the exchange returns — including a rejected exchange that never signed
// anything — that the derived key was erased in place. Outside tests the trap
// is nil and this costs one nil check per establish.
var serverIdentityKeyTrap func(key []byte)

func observeServerIdentityKey(key []byte) {
	if serverIdentityKeyTrap != nil {
		serverIdentityKeyTrap(key)
	}
}

// IdentityFingerprint returns the out-of-band fingerprint for an Ed25519
// identity public key: the SHA-384 of the raw 32-byte key, hex encoded. It is
// the same convention identity-keygen prints for client identity keys.
func IdentityFingerprint(publicKey []byte) string {
	return fingerprint(publicKey)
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

// serverTranscript is the server identity proof's signature message: the same
// field order as transcript with the server domain tag, so neither signature
// can stand in for the other.
func serverTranscript(mode byte, challenge []byte, clientID string, kemPublicKey, kemCiphertext []byte) []byte {
	msg := make([]byte, 0, len(serverAuthInfo)+1+len(challenge)+len(clientID)+len(kemPublicKey)+len(kemCiphertext))
	msg = append(msg, serverAuthInfo...)
	msg = append(msg, mode)
	msg = append(msg, challenge...)
	msg = append(msg, clientID...)
	msg = append(msg, kemPublicKey...)
	msg = append(msg, kemCiphertext...)
	return msg
}

// transcriptMessageV3 is the byte image the v3 transcript hash digests: the v2
// field order with the server identity element appended and the v3 client tag
// prepended. The element is fixed-width (32 bytes, read from the stream before
// any signing), so concatenation stays unambiguous without a length prefix —
// the same fixed-width discipline as every other field on this wire.
func transcriptMessageV3(mode byte, challenge []byte, clientID string, kemPublicKey, kemCiphertext, serverIdentityPublicKey []byte) []byte {
	msg := make([]byte, 0, len(authInfoV3)+1+len(challenge)+len(clientID)+len(kemPublicKey)+len(kemCiphertext)+len(serverIdentityPublicKey))
	msg = append(msg, authInfoV3...)
	msg = append(msg, mode)
	msg = append(msg, challenge...)
	msg = append(msg, clientID...)
	msg = append(msg, kemPublicKey...)
	msg = append(msg, kemCiphertext...)
	msg = append(msg, serverIdentityPublicKey...)
	return msg
}

// transcriptHashV3 is the v3 client signature message: the SHA-384 digest of
// transcriptMessageV3. Because the digest covers the server identity element,
// the client's proof-of-possession is valid ONLY in a session with that
// identity — the v2 unknown-key-share exposure (a signature good at any
// server) is closed by construction.
func transcriptHashV3(mode byte, challenge []byte, clientID string, kemPublicKey, kemCiphertext, serverIdentityPublicKey []byte) []byte {
	sum := sha512.Sum384(transcriptMessageV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey))
	return sum[:]
}

// serverTranscriptMessageV3 is the v3 server proof signature image: the same
// field order as transcriptMessageV3 under the server domain tag, so the two
// v3 signatures still cannot stand in for each other.
func serverTranscriptMessageV3(mode byte, challenge []byte, clientID string, kemPublicKey, kemCiphertext, serverIdentityPublicKey []byte) []byte {
	msg := make([]byte, 0, len(serverAuthInfoV3)+1+len(challenge)+len(clientID)+len(kemPublicKey)+len(kemCiphertext)+len(serverIdentityPublicKey))
	msg = append(msg, serverAuthInfoV3...)
	msg = append(msg, mode)
	msg = append(msg, challenge...)
	msg = append(msg, clientID...)
	msg = append(msg, kemPublicKey...)
	msg = append(msg, kemCiphertext...)
	msg = append(msg, serverIdentityPublicKey...)
	return msg
}

// serverTranscriptHashV3 is the v3 server proof signature message: the SHA-384
// digest of serverTranscriptMessageV3. The identity element here is the
// server's own; the client has already required the proof key to equal the
// element it signed for, so both sides derive the same image.
func serverTranscriptHashV3(mode byte, challenge []byte, clientID string, kemPublicKey, kemCiphertext, serverIdentityPublicKey []byte) []byte {
	sum := sha512.Sum384(serverTranscriptMessageV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey))
	return sum[:]
}

// versionSeedInfo maps the exchange version to its session-seed HKDF info
// label, so the same shared secret derives different seeds under v2 and v3.
func versionSeedInfo(v3 bool) string {
	if v3 {
		return sessionInfoV3
	}
	return sessionInfo
}

// deriveSeedWithInfo derives the session seed from the ML-KEM shared secret
// under the version's HKDF info label. It CONSUMES sharedSecret: the secret's
// only purpose is this derivation, so it is erased in place here, on both the
// success and the failure path, before returning. The erase is in place (the
// bytes the caller's slice header names) and idempotent, so a caller that
// also holds its own erase for another window is safe.
func deriveSeedWithInfo(sharedSecret []byte, info string) ([]byte, error) {
	seed, err := hkdf.Key(sha512.New384, sharedSecret, nil, info, seedSize)
	zeroizeKey(sharedSecret)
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
