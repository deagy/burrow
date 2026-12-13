// Package auth implements the Burrow v4 (post-quantum, suite 0x01) identity
// and session-seed exchange against the byte contract in
// PRDs/pq-wire-contract-2026-12-09.md. The flights, transcript, and derivation
// live in auth_v4.go; the wire codec in wire_v4.go is the same material the
// golden-pinned KATs digest.
//
// The client authenticates with its ML-DSA-87 & Ed25519 identity keys signing
// the contract §4 transcript, and the server proves its identity in turn with
// its own signature pair over the same transcript under the server domain tag,
// binding the full 2,624-byte identity bundle into the signed transcript. A
// client configured with a pin — full bundles (ServerBundlePins), 32-byte
// Ed25519 elements (ServerPublicKey) or identity fingerprints
// (TrustedFingerprintPins) — refuses any session whose presented identity does
// not match it. The session seed derives under the v4
// label from an ephemeral ML-KEM-1024 shared secret; the server generates and
// discards its KEM keypair per session, so two sessions never share a seed.
//
// The server admits version byte 0x04 and nothing else: a pre-v4 peer is
// refused with a named error before any key work, writing the contract §8
// cleartext refusal text on the stream first, and suite 0x02 is refused by
// name — in a fips140-only build the refusal also names the mode. The retired
// v2/v3 wire codecs remain as golden-pinned KAT material only; no flight path
// parses or emits them.
//
// Every field is fixed-width and read/written directly on the stream, which
// keeps the stream aligned for the tunnel handshake that follows.
//
// The package is stdlib-only. The one HKDF call the handshake makes, and the
// x25519 guard the hybrid suite uses, live in internal/hybrid so rekey derives
// through the same helper and refuses through the same table; this package keeps
// the erasure contract and the error vocabulary of its own call sites.
package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/deagy/burrow/internal/hybrid"
)

const (
	// Protocol version byte of the retired v3 session establishment. The v3
	// wire is no longer admitted on either plane — a pre-v4 peer is refused by
	// name (contract §8) — but the constant stays so the golden-pinned KAT
	// transcripts and the refusal matrix can name it.
	versionV3 = 0x03

	// Mode bytes selecting the data plane in the hello.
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
	// methodMLKEM1024X25519 is the method label for suite 0x02 sessions,
	// where the X25519 shared secret joined the ML-KEM secret in the
	// session-seed derivation (contract §5): the name reports both inputs.
	methodMLKEM1024X25519 = "mlkem-1024+x25519"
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
	ClientID             string
	Seed                 []byte // 32 bytes
	Method               string // "mlkem-1024" (suite 0x01) or "mlkem-1024+x25519" (suite 0x02)
	ServerKeyFingerprint string // SHA-384 hex of the ephemeral server public key
	Mode                 string // "stdio" or "packet"
	// ServerIdentityFingerprint is the SHA-384 hex of the presented server
	// identity BUNDLE (contract §2) — the bundle-fingerprint family, the same
	// family identity-keygen and the daemon startup line print. It is NOT the
	// element fingerprint: the 32-byte Ed25519 half is a different family and
	// the two are never the same value for the same identity.
	ServerIdentityFingerprint string
	ServerIdentityVerified    bool // client side: pinned key matched and signature verified
	// ClientIdentityFingerprint is the SHA-384 hex of the client's identity
	// bundle (contract §2): the server reads the bundle from its ring, the
	// client derives its own. It labels WHO CONNECTED; the server identity
	// fingerprint labels WHICH SERVER THE CLIENT BONDED TO; the ephemeral KEM
	// fingerprint (ServerKeyFingerprint) labels the PER-SYSTEM key. The three
	// are never the same value and every consumer must name the one it shows.
	ClientIdentityFingerprint string
	// X25519Ephemeral is the SHA-384 hex fingerprint of THIS peer's local
	// X25519 public value — the value it contributed to the signed transcript
	// (contract §4). It is evidence, not secret material: a public value's
	// fingerprint, kept so the session record can prove which hybrid member
	// this peer brought. Empty for suite 0x01, whose exchange carries no
	// X25519 member at all; the JSON tag omits the key there so the 0x01
	// session JSON field set is unchanged.
	X25519Ephemeral string `json:"X25519Ephemeral,omitempty"`
	// Suite is the cipher-suite identifier the exchange completed under,
	// rendered "0xNN" from the suite byte both peers carried ("0x01" =
	// ML-KEM-1024 with the hybrid signature pair).
	Suite string
	// SigAlg is the signature algorithm pair the suite fixes:
	// "ml-dsa-87+ed25519".
	SigAlg string
	// Pinned reports pin possession. Client side: the client held any pin
	// (element, full-bundle, or fingerprint). Server side: what the daemon can
	// actually observe — the client asserted the presentation-omission bit, so
	// it holds a full-bundle pin; a client whose pin is only an element or a
	// fingerprint cannot be observed as pinned here because its server's
	// bundle still travels. Disclosure, not enforcement: the server never
	// learns whether the client verified anything.
	Pinned bool
	// HandshakeBytes counts every byte that crossed the stream during the
	// exchange, both directions, including the version byte — the same
	// arithmetic the contract's size table describes (an omitted presentation
	// saves the bundle twice over).
	HandshakeBytes int
	// Version is the exchange version the session completed under. v4 is the
	// only admitted protocol, so every completed session carries 4; operators
	// log it.
	Version int
}

// ClientConfig configures the client side of the exchange.
type ClientConfig struct {
	ClientID       string
	PrivateKeySeed []byte // 32 bytes: identity master seed, split per contract §2
	// ServerPublicKey is the optional element pin: the 32-byte Ed25519
	// public key half of the server identity bundle (bundle[2592:2624]).
	// The client requires the presented bundle's Ed25519 half to equal it.
	// Mutually exclusive with ServerBundlePins and TrustedFingerprintPins;
	// nil = unpinned (the presented bundle is verified for self-consistency
	// only).
	ServerPublicKey []byte
	Mode            string // "stdio" or "packet" (empty = stdio)
	Timeout         time.Duration

	// ServerBundlePins is the full-bundle pin list: each entry is a pinned
	// 2,624-byte server identity bundle (contract §2). The bundle — never its
	// fingerprint — is the verification key. A client holding EXACTLY ONE pin
	// asks the server to omit its presentation (suite-flags bit 7) and binds
	// SHA-384 of that pin; a client holding several pins keeps the
	// presentation ON and accepts a presented bundle equal to ANY entry —
	// the multi-entry rotation case. The element pin never asks for omission,
	// because the bundle must travel for the element to be checked against it.
	ServerBundlePins [][]byte

	// TrustedFingerprintPins is the fingerprint-only pin list: 96-char
	// lowercase SHA-384 hex fingerprints. Presentation stays ON (a fingerprint
	// cannot bind an omitted bundle); the presented bundle is accepted when
	// its IdentityFingerprint equals ANY listed fingerprint. Mutually
	// exclusive with ServerPublicKey and ServerBundlePins.
	TrustedFingerprintPins []string

	// Suite is the suite this client declares on its hello: 0 selects the
	// default 0x01 (ML-KEM-1024, byte-identical to the AG path); 0x02 selects
	// the hybrid ML-KEM + X25519 suite. There is no negotiation — the server
	// either echoes the declared suite or refuses by name, and this client
	// never retries at a lower suite. A fips140-only build configured for
	// 0x02 is refused locally, before the first byte leaves (the X25519 half
	// is not an approved algorithm there); any other value fails config
	// validation naming the value.
	Suite byte

	// QKD asks for a QKD-sourced session key: the client sets the QKD demand
	// bit (suite_flags bit 6, contract §3.6) on its hello, carries the
	// qkd_key_id on flight 3 under its own signature, and both bits ride in
	// the signed transcript. A server that does not serve QKD refuses the
	// demand by name; this client never retries without the bit.
	QKD bool

	// QKDKeyID is the canonical UUID key ID this client carries on flight 3.
	// It names a key that exists at the server's key management entity: the
	// server fetches the material by this ID after verifying this client's
	// signature (fetch-after-verification, contract §3.6). It is optional:
	// when unset the client mints a fresh random ID locally and holds no key
	// material — the negotiation grammar alone. When set it must come with
	// QKDKey (the pair is validated before any byte leaves).
	QKDKeyID string

	// QKDKey is the 32-byte key material mixed into the session seed LAST
	// (contract §5), under the label "burrow:session:v4:qkd", exactly when
	// the server's echo carries the QKD demand bit. Both sides hold it: the
	// client from its configured source, the server by fetching it from its
	// key management entity under the ID the client signed. It is optional;
	// when set it must come with QKDKeyID, and a shorter material is refused
	// before any byte leaves, a longer one is HKDF-normalized at derivation.
	QKDKey []byte
}

// ServerConfig configures the server side of the exchange.
type ServerConfig struct {
	KeyRing *KeyRing
	// KeyRingV2 holds the v4 client identities: the v2-schema ring whose
	// entries carry each client's full 2,624-byte identity bundle
	// (contract §2). The flight path consults it; nil means every
	// client is an unknown ID, refused with the same observable close a
	// bad signature gets.
	KeyRingV2            *KeyRingV2
	Plane                string // "stdio" or "packet" (empty = stdio)
	ServerPrivateKeySeed []byte // 32 bytes, identity master seed split per contract §2 (required)
	Timeout              time.Duration

	// AllowedSuites extends the suites this server admits beyond suite 0x01,
	// which is admitted always (an allowlist can never lock out the mandatory
	// suite). nil or empty admits 0x01 alone — the posture of a build that
	// does not advertise the hybrid suite, which behaves as AG. Entries
	// outside the registered suite ids fail config validation naming the
	// value; admission of an unlisted suite is a terminal refusal the client
	// sees as a contract §8 record, never a downgrade.
	AllowedSuites []byte

	// MinimumSecurity is the security floor every admitted session must meet:
	// "" or "ml-kem" accepts any admitted suite, "hybrid" admits only suite
	// 0x02. An out-of-set value fails config validation naming the value; a
	// suite below the floor is a terminal refusal naming the policy.
	MinimumSecurity string

	// QKD is whether this server serves QKD-sourced session keys. A hello
	// demanding the QKD bit (suite_flags bit 6, contract §3.6) against a server
	// with this off is refused by name with a contract §8 record — the demand
	// is refused, never silently cleared. When on, the bit is echoed exactly as
	// demanded and both bits ride in the signed transcript.
	QKD bool

	// QKDFetch fetches the key material for a demanded QKD session from the
	// server's key management entity, by the key ID the client carried on
	// flight 3 under its own signature. It runs AFTER the client signature
	// verifies and BEFORE the server's flight 4 is written: a fetch failure
	// refuses the session with a named contract §8 record and no flight 4, so
	// a client that forges an ID but cannot sign costs zero KME requests.
	// When nil, a QKD demand that is echoed still negotiates without fetched
	// material — the negotiation grammar alone. The hook must return exactly
	// seedSize bytes; anything else is a named refusal.
	QKDFetch func(ctx context.Context, keyID string) ([]byte, error)
}

// ClientEstablish performs the client side of the v4 exchange on the suite
// named by cfg.Suite (default 0x01; 0x02 selects the hybrid suite). The suite
// is declared, not negotiated: the client refuses locally, before any byte
// leaves, when its build cannot operate the configured suite.
//
// It fails closed: a nil stream, invalid client ID, invalid private seed,
// contradictory pins, an out-of-set suite, any KEM/I/O failure, or a failed
// server identity proof returns an error and no usable session.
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
	if len(cfg.ServerPublicKey) != 0 && (len(cfg.ServerBundlePins) != 0 || len(cfg.TrustedFingerprintPins) != 0) {
		return nil, fmt.Errorf("%w: ServerPublicKey (element pin), ServerBundlePins (full-bundle pins) and TrustedFingerprintPins (fingerprint pins) are mutually exclusive", ErrConfig)
	}
	if len(cfg.ServerBundlePins) != 0 && len(cfg.TrustedFingerprintPins) != 0 {
		return nil, fmt.Errorf("%w: ServerPublicKey (element pin), ServerBundlePins (full-bundle pins) and TrustedFingerprintPins (fingerprint pins) are mutually exclusive", ErrConfig)
	}
	for i, pin := range cfg.ServerBundlePins {
		if len(pin) != bundleSize {
			return nil, fmt.Errorf("%w: server bundle pin %d must be %d bytes", ErrConfig, i+1, bundleSize)
		}
	}
	for i, fp := range cfg.TrustedFingerprintPins {
		if !validIdentityFingerprint(fp) {
			return nil, fmt.Errorf("%w: trusted fingerprint pin %d must be %d lowercase hex characters", ErrConfig, i+1, identityFingerprintHexLen)
		}
	}
	if cfg.Suite != 0 && cfg.Suite != suiteIDMLKEM1024 && cfg.Suite != suiteIDHybrid {
		return nil, fmt.Errorf("%w: client suite 0x%02x is not a registered suite (want 0x%02x or 0x%02x)", ErrConfig, cfg.Suite, suiteIDMLKEM1024, suiteIDHybrid)
	}
	if cfg.Suite == suiteIDHybrid && fipsOnlyMode() {
		// Typed refusal before any byte is written: a fips140-only build
		// cannot operate the hybrid suite, so the dial is not even attempted
		// and there is no fallback (contract §1).
		return nil, &ErrSuiteFIPS{Suite: cfg.Suite}
	}
	if cfg.QKD && (cfg.QKDKeyID != "" || cfg.QKDKey != nil) {
		// A configured key rides as a pair: the ID names the real key at the
		// server's key management entity, the material is what both sides
		// mix. Half a pair is a config error; a full pair is validated here
		// so the refusal names the cause before any byte leaves.
		if cfg.QKDKeyID == "" || cfg.QKDKey == nil {
			return nil, fmt.Errorf("%w: QKD key ID and key material must be set together", ErrConfig)
		}
		if err := validateCanonicalQKDKeyID([]byte(cfg.QKDKeyID)); err != nil {
			return nil, fmt.Errorf("%w: QKD key ID: %v", ErrConfig, err)
		}
		if len(cfg.QKDKey) != seedSize {
			return nil, fmt.Errorf("%w: QKD key material must be %d bytes, got %d", ErrConfig, seedSize, len(cfg.QKDKey))
		}
	} else if !cfg.QKD && (cfg.QKDKeyID != "" || cfg.QKDKey != nil) {
		return nil, fmt.Errorf("%w: QKD key ID or key material set without the QKD demand", ErrConfig)
	}

	clearDeadline := applyDeadline(rw, cfg.Timeout)
	defer clearDeadline()

	modeByte := wireMode(cfg.Mode)
	mode, _ := decodeMode(modeByte)
	counted := &countingReadWriter{rw: rw}
	sess, err := clientEstablishV4(counted, cfg, modeByte, mode)
	if sess != nil {
		sess.HandshakeBytes = counted.total()
	}
	return sess, err
}

// ServerEstablish performs the server side of the v4 exchange. Admission is
// layered and fail-closed: version, then build capability (a fips140-only
// build refuses suite 0x02 by naming the mode), then the operator's suite
// allowlist and minimum-security floor (cfg.AllowedSuites,
// cfg.MinimumSecurity). Every understood refusal writes the contract §8
// refusal record on the stream before the close, so the client sees it.
//
// The server admits version byte 0x04 and nothing else. A pre-v4 peer is
// refused before any key work: the rest of its hello is drained off the stream
// first so the caller's close sends a FIN instead of an RST, then the contract
// §8 cleartext refusal text goes on the stream (a pre-v4 peer reading its own
// expected fields back sees a short write, exactly the shape a refusal takes),
// then the caller closes. The returned error is the typed *ErrProtocolVersion
// so the daemon can name the observed version in its refusal accounting;
// errors.Is(err, ErrProtocol) still holds.
//
// It consumes the client's signature flight whole before checking identity, so
// a rejected client does not leave the stream misaligned; a rejected client
// sees the connection close with zero flight-4 bytes on the stream.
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
	for _, allowed := range cfg.AllowedSuites {
		if allowed != suiteIDMLKEM1024 && allowed != suiteIDHybrid {
			return nil, fmt.Errorf("%w: allowed suite 0x%02x is not a registered suite (want 0x%02x or 0x%02x)", ErrConfig, allowed, suiteIDMLKEM1024, suiteIDHybrid)
		}
	}
	if cfg.MinimumSecurity != "" && cfg.MinimumSecurity != securityLevelMLKEM && cfg.MinimumSecurity != securityLevelHybrid {
		return nil, fmt.Errorf("%w: minimum security %q is not one of ml-kem|hybrid", ErrConfig, cfg.MinimumSecurity)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("auth: context: %w", err)
	}

	clearDeadline := applyDeadline(rw, cfg.Timeout)
	defer clearDeadline()

	counted := &countingReadWriter{rw: rw}

	// Step 1: read version, suite flags. The first byte declares the version;
	// there is no negotiation, and 0x04 is the only version admitted.
	var header [2]byte
	if _, err := io.ReadFull(counted, header[:]); err != nil {
		return nil, fmt.Errorf("auth: read header: %w", err)
	}
	if header[0] != versionV4 {
		// Drain the refused hello's remainder off the stream FIRST. A pre-v4
		// flight 1 is version, idLen, client ID, mode, and this server has
		// already consumed the version byte and the length byte as its two
		// header bytes, so the remainder is idLen + 1 bytes (client ID + mode
		// byte). Cap the drain at the contract's widest client ID plus the mode
		// byte so a lying length byte cannot make it unbounded. Emptying the
		// read queue is what lets the caller's close send a FIN instead of an
		// RST, so the refusal written next — which the peer has not read yet —
		// survives to be read (the same rule the tunnel plane's version refusal
		// follows). A short read is not an error: the peer is gone, or the
		// hello window has expired, and the refusal stands either way. The
		// refusal decision itself was made on the two header bytes; the drain
		// runs after it, so the intake priced for the decision stays 2 bytes.
		idLen := int(header[1])
		if idLen > maxClientIDLen {
			idLen = maxClientIDLen
		}
		_, _ = io.CopyN(io.Discard, rw, int64(idLen+1))
		_, _ = rw.Write([]byte(protocolVersionRefusalText))
		return nil, &ErrProtocolVersion{Version: header[0]}
	}
	// The header's second byte is the v4 suite-flag byte; the four-flight
	// path continues from there. The caller's context rides into the exchange
	// so a QKD fetch (ServerConfig.QKDFetch) runs under the same cancellation
	// and deadline as the rest of the handshake.
	sess, err := serverEstablishV4(ctx, counted, cfg, header[1])
	if sess != nil {
		sess.HandshakeBytes = counted.total()
	}
	return sess, err
}

// countingReadWriter tallies every byte that crosses the stream, both
// directions. The handshake's byte count is the exchange's observable size —
// the same arithmetic the contract's size table describes — so each peer's
// Session carries the identical total. A single goroutine drives each end, so
// the tally needs no lock.
type countingReadWriter struct {
	rw io.ReadWriter
	n  int
}

func (c *countingReadWriter) Read(p []byte) (int, error) {
	n, err := c.rw.Read(p)
	c.n += n
	return n, err
}

func (c *countingReadWriter) Write(p []byte) (int, error) {
	n, err := c.rw.Write(p)
	c.n += n
	return n, err
}

func (c *countingReadWriter) total() int { return c.n }

// protocolVersionRefusalText is the wire-visible refusal a v4 server writes to
// a pre-v4 peer before closing: the contract §8 shipped text, pinned byte for
// byte by its golden and asserted ≤32 ASCII bytes.
const protocolVersionRefusalText = "burrow: need protocol v4"

// ErrProtocolVersion reports a hello whose version byte is not the admitted
// v4 (0x04). Error carries the exact contract §8 refusal text — the same bytes
// written on the stream — and Unwrap ties it to ErrProtocol; the observed
// version is kept as a field so the daemon's refusal accounting can name it.
type ErrProtocolVersion struct {
	Version byte
}

func (e *ErrProtocolVersion) Error() string { return protocolVersionRefusalText }

func (e *ErrProtocolVersion) Unwrap() error { return ErrProtocol }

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

// IdentityFingerprint returns the SHA-384 of the bytes it is handed, hex
// encoded. Which fingerprint FAMILY that is is decided by the width the caller
// passes, and every consumer must name the family it shows (contract §2):
//
//   - the BUNDLE fingerprint — SHA-384 over the full 2,624-byte identity
//     bundle. This is the convention identity-keygen and server-keygen print
//     and the daemon's startup line reports; a TrustedFingerprintPins entry is
//     one of these.
//   - the ELEMENT fingerprint — SHA-384 over the raw 32-byte Ed25519 element.
//     This is the family the element-pin mismatch line names on the wire,
//     where both values are element fingerprints.
//
// The two families are never the same value for the same identity.
func IdentityFingerprint(publicKey []byte) string {
	return fingerprint(publicKey)
}

// IdentitySelectorSize is the byte width of an identity key selector: the
// first 8 raw bytes of the BUNDLE-family SHA-384 digest. A selector is an
// operator-facing label for telling two keys of one ID apart; it never
// appears on the wire, in the transcript, or in any flight.
const IdentitySelectorSize = 8

// IdentitySelector returns the selector of the identity bundle it is handed:
// the first IdentitySelectorSize raw bytes of SHA-384 over the packed bundle
// bytes. It is the raw-byte prefix of the same digest IdentityFingerprint
// renders as hex, so selector and fingerprint of one bundle always agree on
// the family; a selector is never derived from a hex or base64 rendering of
// the key, and comparing selectors compares raw bytes. The distinction
// matters at the truncation boundary: the first 8 characters of the hex
// fingerprint are only the first 4 bytes of the selector.
func IdentitySelector(publicKey []byte) []byte {
	sum := sha512.Sum384(publicKey)
	out := make([]byte, IdentitySelectorSize)
	copy(out, sum[:IdentitySelectorSize])
	return out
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
// also holds its own erase for another window is safe. The expansion itself is
// internal/hybrid's shared helper, called with a nil salt and an empty suffix
// so the info string stays exactly the label; the helper erases nothing, which
// keeps this window's guarantee in this window.
func deriveSeedWithInfo(sharedSecret []byte, info string) ([]byte, error) {
	seed, err := hybrid.Derive(sharedSecret, nil, info, nil)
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

// wireMode maps a plane string to its v4 hello mode byte: "packet" -> 0x01,
// anything else (including the empty default) -> 0x00 (stdio).
func wireMode(plane string) byte {
	if plane == "packet" {
		return modePacket
	}
	return modeStdio
}

// decodeMode maps a v4 hello mode byte to its plane string. The bool is false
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
