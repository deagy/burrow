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
// Beyond the direction key, every frame the Conn puts through this policy also
// authenticates an implicit per-direction sequence number: the AAD is the
// 9-byte frame header followed by the direction's uint64 counter big-endian
// (hdr || seqBE64). The counter is NOT sent on the wire — frame bytes are
// unchanged — and lives in the Conn, not in the cipher instance: a cipher
// shared between same-role Conns (the documented "stateless AES" pattern)
// carries no per-session position, so connection A and connection B start
// where each Conn's own counters place them and cannot leak position.
// A dropped, reordered, or same-direction-replayed frame opens at the wrong
// position and fails authentication: the attacker who deletes the tail data
// frames and forwards the genuine EOF can no longer present an authenticated
// stream end, because the EOF opens at a sequence position that is not its own.
// The counters are driven by the Conn's ownership discipline: the send side
// advances (via commit) only after a frame has fully reached the socket (a
// failed write burns no sequence number), the receive side only after a
// successful open.
//
// Honest bound for the unbound static-seed path: the counters order and
// de-duplicate frames WITHIN one key window of one connection. On a seed that
// never rekeys, every session built directly on the same seed derives the same
// key pair, so frames from another session on the same seed still splice in
// wherever their sequence position happens to coincide — the per-connection
// counter cannot see other sessions' usage, and the real per-key budget there
// is the random-nonce birthday bound (~2^32 frames per key across ALL sessions
// on the seed).
// Rekey is what turns the per-epoch counter into the operative budget. A v3
// handshake closes the cross-session splice by construction: at handshake
// completion the Conn swaps in the nonce-bound key pair (see dataKeySeedV3 /
// bindDataKeysV3), so a frame recorded from another session on the same static
// seed fails authentication outright instead of splicing in.
type aesGCMCipher struct {
	enc cipher.AEAD // seals this side's outgoing frames
	dec cipher.AEAD // opens the peer's incoming frames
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
// Each key is a pure function of the seed, so every SESSION built directly on
// a seed shares the same key pair — a frame captured in one session still
// replays (decrypts cleanly) in another session on the same seed, within its
// own direction and at a matching sequence position. This is the posture of
// sessions built directly on a seed (static and test callers);
// a tunnel handshake that completes replaces the Conn's session cipher
// with the nonce-bound pair from NewAESGCMV3 (see bindDataKeysV3), which
// removes exactly this cross-session identity on a static seed. This is not
// forward secrecy (the keys never depend on a per-connection value);
// per-frame randomness is inside ct, so the only nonce-reuse bound is ~2^32
// frames/key (~64 PiB at 16 MiB frames). A per-connection rekey is a
// deliberate design decision; each rekey builds a fresh instance, so the
// implicit sequence counters restart at zero together on both ends at the
// exchange's frame boundary.
func NewAESGCMWithRole(seed []byte, isClient bool) (Cipher, error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("tunnel: aesgcm seed must not be empty")
	}
	return newAESGCMFromSeed(seed, isClient)
}

// NewAESGCMV3 constructs the aesgcm policy for one side of a session whose
// tunnel handshake completed at v3, bound to that handshake's nonces. The
// direction keys expand from HKDF-Extract(salt = clientNonce || serverNonce,
// IKM = seed) under the same per-direction infos, so every v3 session on a
// static seed gets a unique key pair and frames recorded from another session
// on that seed fail authentication instead of splicing in (owner ruling
// 2026-12-06, paladin M-1). Role semantics match NewAESGCMWithRole; the seed
// and nonce requirements match the handshake's (non-empty seed, two
// nonceSize-byte nonces in client-first order). Conn calls the same derivation
// through bindDataKeysV3; this constructor is the explicit form for callers
// that hold the nonces.
func NewAESGCMV3(seed []byte, isClient bool, clientNonce, serverNonce []byte) (Cipher, error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("tunnel: aesgcm seed must not be empty")
	}
	if err := checkV3Nonces(clientNonce, serverNonce); err != nil {
		return nil, err
	}
	root, err := dataKeySeedV3(seed, clientNonce, serverNonce)
	if err != nil {
		return nil, fmt.Errorf("tunnel: aesgcm v3 data-key extract: %w", err)
	}
	defer zeroize(root)
	return newAESGCMFromSeed(root, isClient)
}

// newAESGCMFromSeed builds the per-direction AEADs from whatever root the
// caller's derivation produced: the raw seed for v2/static callers, the
// nonce-salted extract for v3. The root is expanded, never erased here,
// because its owner holds the erase duty (the v3 path zeroes its extract
// locally; v2 hands the caller's seed slice back untouched).
func newAESGCMFromSeed(seed []byte, isClient bool) (Cipher, error) {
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
// given domain label and builds the random-nonce AEAD around it. The derived
// key is consumed by newAeadFromKey, which erases it once the key schedule has
// copied it — the per-direction label stays the derivation's business, the
// erase is the constructor's.
func newAeadFromInfo(seed []byte, info string) (cipher.AEAD, error) {
	key, err := expand.ExpandWithInfo(seed, []byte(info), aeadKeySize)
	if err != nil {
		return nil, err
	}
	return newAeadFromKey(key)
}

// newAeadFromKey builds the random-nonce AEAD around key and CONSUMES key:
// aes.NewCipher copies the key into its own schedule, so the input buffer is
// the last live copy this package holds and is erased in place before
// returning, on both the success and the failure path. The erase being in
// place is what makes it real: a caller that keeps the slice header it passed
// in observes the bytes go zero through that same header, while the returned
// AEAD keeps sealing and opening — the key schedule's copy, not this buffer,
// backs every later frame.
func newAeadFromKey(key []byte) (cipher.AEAD, error) {
	defer zeroize(key)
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
