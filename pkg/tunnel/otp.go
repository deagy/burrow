package tunnel

import (
	"fmt"

	"github.com/deagy/burrow/pkg/expand"
	"github.com/deagy/burrow/pkg/otp"
)

const (
	// otpC2SInfo domain-separates the client->server pad from every other
	// derivation of the same seed.
	otpC2SInfo = "tunnel:otp:c2s"
	// otpS2CInfo domain-separates the server->client pad.
	otpS2CInfo = "tunnel:otp:s2c"
)

// otpCipher is the OTP keystream policy. It holds one continuous otp.Stream for
// each direction: Encrypt advances the outgoing pad, Decrypt advances the
// incoming pad. Conn's writeMu/readMu already serialize each direction, so the
// streams are safe. Its ciphertext is the same length as its plaintext.
type otpCipher struct {
	enc *otp.Stream
	dec *otp.Stream
}

// NewOTP constructs the OTP policy with the client role, using the c2s pad for
// Encrypt and the s2c pad for Decrypt.
func NewOTP(seed []byte) (Cipher, error) {
	return NewOTPWithRole(seed, true)
}

// NewOTPWithRole constructs the OTP policy for one side of a pair. The client's
// Encrypt uses the c2s pad and Decrypt uses the s2c pad; the server's Encrypt
// uses the s2c pad and Decrypt uses the c2s pad. Each instance owns its own
// streams, so one instance backs exactly one Conn; do not share it across both
// ends of a pair.
//
// Because the pads are a pure function of the seed, sessions built directly on
// one seed (v2/LegacyV2, static callers) reuse the SAME pads across sessions —
// the seed-as-two-time-pad posture this constructor documents. A tunnel
// handshake completing at v3 replaces the Conn's cipher with NewOTPV3's
// nonce-bound pads, so each session's pads are unique even on a static seed.
func NewOTPWithRole(seed []byte, isClient bool) (Cipher, error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("tunnel: otp seed must not be empty")
	}
	return newOTPFromSeed(seed, isClient)
}

// NewOTPV3 constructs the OTP policy for one side of a session whose tunnel
// handshake completed at v3, with pads expanded from
// HKDF-Extract(salt = clientNonce || serverNonce, IKM = seed) under the same
// per-direction infos. On a static seed the pads no longer repeat across
// sessions, which removes the two-time-pad reuse paladin M-1 named. Role
// semantics match NewOTPWithRole. Conn calls the same derivation through
// bindDataKeysV3; this constructor is the explicit form for callers that hold
// the nonces.
func NewOTPV3(seed []byte, isClient bool, clientNonce, serverNonce []byte) (Cipher, error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("tunnel: otp seed must not be empty")
	}
	if err := checkV3Nonces(clientNonce, serverNonce); err != nil {
		return nil, err
	}
	root, err := dataKeySeedV3(seed, clientNonce, serverNonce)
	if err != nil {
		return nil, fmt.Errorf("tunnel: otp v3 data-key extract: %w", err)
	}
	defer zeroize(root)
	return newOTPFromSeed(root, isClient)
}

// newOTPFromSeed builds the two directional pad streams from whatever root the
// caller's derivation produced (raw seed for v2/static, the nonce-salted
// extract for v3). The root is expanded, never erased here; its owner holds
// the erase duty.
func newOTPFromSeed(seed []byte, isClient bool) (Cipher, error) {
	encInfo := otpC2SInfo
	decInfo := otpS2CInfo
	if !isClient {
		encInfo = otpS2CInfo
		decInfo = otpC2SInfo
	}
	enc, err := otp.NewStreamWithInfo(seed, []byte(encInfo))
	if err != nil {
		return nil, err
	}
	dec, err := otp.NewStreamWithInfo(seed, []byte(decInfo))
	if err != nil {
		return nil, err
	}
	return &otpCipher{enc: enc, dec: dec}, nil
}

func (c *otpCipher) Name() string { return "otp" }

// padSnapshot captures the outgoing pad's position. A Conn snapshots the pad
// before a nonempty seal and rolls it back when the frame fails to reach the
// transport, so a zero-progress write leaves the pad exactly where the peer
// last saw it and a retry seals at the same position.
func (c *otpCipher) padSnapshot() *expand.Keystream {
	if c == nil || c.enc == nil {
		return nil
	}
	return c.enc.Snapshot()
}

// padRollback restores the outgoing pad to a prior snapshot and consumes the
// snapshot: Restore copies out of it, the rollback is that snapshot's last
// read, and the write path never stages the same attempt twice, so its copies
// of the stream's seed, chaining state, and pending pad block are erased in
// place here rather than surviving the rollback until the collector runs.
func (c *otpCipher) padRollback(snap *expand.Keystream) {
	if c == nil || c.enc == nil || snap == nil {
		return
	}
	c.enc.Restore(snap)
	snap.Release()
}

func (c *otpCipher) Overhead() int { return 0 }

func (c *otpCipher) Encrypt(pt, aad []byte) ([]byte, error) {
	return c.enc.Transform(pt), nil
}

func (c *otpCipher) Decrypt(ct, aad []byte) ([]byte, error) {
	return c.dec.Transform(ct), nil
}
