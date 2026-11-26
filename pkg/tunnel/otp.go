package tunnel

import (
	"fmt"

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
func NewOTPWithRole(seed []byte, isClient bool) (Cipher, error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("tunnel: otp seed must not be empty")
	}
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

func (c *otpCipher) Overhead() int { return 0 }

func (c *otpCipher) Encrypt(pt, aad []byte) ([]byte, error) {
	return c.enc.Transform(pt), nil
}

func (c *otpCipher) Decrypt(ct, aad []byte) ([]byte, error) {
	return c.dec.Transform(ct), nil
}
