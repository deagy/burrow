// Package otp applies a one-time-pad (OTP) transform to a byte slice, deriving
// the pad from the expand library. Encryption and decryption are the same
// operation: each byte is XORed with Expand(seed, len(data)), so applying the
// transform twice restores the original bytes.
//
// The pad is a deterministic keystream (HKDF-style HMAC-SHA256), so a fixed
// seed acts as a reusable one-time pad. For perfect secrecy the seed itself
// must be as long as the data and used only once; with a short reused seed the
// transform is a deterministic stream cipher, which is exactly what expand is
// for.
package otp

import (
	"errors"
	"fmt"

	"github.com/deagy/burrow/pkg/expand"
)

// Transform XORs data with the keystream Expand(seed, len(data)) and returns a
// new slice; the inputs are left unchanged. It panics if seed is empty, since
// expand requires a non-empty seed.
func Transform(seed, data []byte) []byte {
	out, err := SafeTransform(seed, data)
	if err != nil {
		panic("otp: " + err.Error())
	}
	return out
}

// SafeTransform is the error-returning variant of Transform. It returns an
// error instead of panicking when seed is empty or expand fails, so callers who
// want to handle the failure locally can.
func SafeTransform(seed, data []byte) ([]byte, error) {
	if len(seed) == 0 {
		return nil, errors.New("otp: seed must not be empty")
	}

	pad, err := expand.Expand(seed, len(data))
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	return xorPad(out, data, pad), nil
}

// xorPad writes data XOR pad into out and CONSUMES pad: the pad bytes are
// keystream material, and once the XOR is done this call's reference is the
// last one to the pad's live bytes, so the consumed region is erased in place
// before returning. out and data are left as they are. The erase is in place
// on the buffer the caller passed as pad — a test that hands in its own slice
// observes it go zero through its own header while out keeps the transform
// result.
func xorPad(out, data, pad []byte) []byte {
	for i := range data {
		out[i] = data[i] ^ pad[i]
	}
	for i := range pad {
		pad[i] = 0
	}
	return out
}

// Stream applies a continuous OTP pad: each Transform consumes the next bytes
// of one expand.Keystream, so successive calls do not restart the pad at offset
// 0. The tunnel's otp policy holds one Stream per direction; the package-level
// Transform, Encrypt, and Decrypt remain stateless one-shot transforms.
type Stream struct {
	ks *expand.Keystream
}

// NewStream returns a continuous OTP stream from a non-empty seed.
func NewStream(seed []byte) (*Stream, error) {
	return NewStreamWithInfo(seed, nil)
}

// NewStreamWithInfo returns a continuous OTP stream from a non-empty seed with
// info as domain separation. Different info values produce independent pads for
// the same seed, so callers can keep directions apart without changing the seed.
func NewStreamWithInfo(seed, info []byte) (*Stream, error) {
	ks, err := expand.NewKeystreamWithInfo(seed, info)
	if err != nil {
		return nil, fmt.Errorf("otp: %w", err)
	}
	return &Stream{ks: ks}, nil
}

// ErrZeroStream means a Stream was used without being created by NewStream: the
// zero value holds no keystream, so it has no seed behind it at all. It is the
// same mistake expand.ErrZeroKeystream names one layer down, named here so the
// message points at otp rather than at expand.
var ErrZeroStream = errors.New("otp: zero-value Stream: create it with NewStream")

// Transform XORs data with the next len(data) keystream bytes and advances the
// pad. It panics if the keystream fails; the seed is validated at construction,
// so the only way to reach a failure is a Stream that was never constructed.
//
// A Stream built by hand — var s otp.Stream — is that mistake, and it is
// refused by name rather than reported as a keystream error from a stream the
// caller can see is empty.
// Snapshot captures the stream's position into an independent copy.
func (s *Stream) Snapshot() *expand.Keystream {
	if s == nil || s.ks == nil {
		return nil
	}
	return s.ks.Snapshot()
}

// Restore rewinds the stream to a prior Snapshot.
func (s *Stream) Restore(snap *expand.Keystream) {
	if s == nil || s.ks == nil || snap == nil {
		return
	}
	s.ks.Restore(snap)
}

func (s *Stream) Transform(data []byte) []byte {
	if s == nil || s.ks == nil {
		panic(ErrZeroStream.Error())
	}
	// Next hands out a fresh copy of the pad bytes it consumed, so this
	// call owns them outright: xorPad erases the consumed region on the way
	// out, leaving the stream's own pending tail untouched.
	pad, err := s.ks.Next(len(data))
	if err != nil {
		panic("otp: " + err.Error())
	}
	out := make([]byte, len(data))
	return xorPad(out, data, pad)
}

// Encrypt returns plaintext XOR Expand(seed, len(plaintext)): a ciphertext of
// the same length. It is the OTP transform.
func Encrypt(seed, plaintext []byte) []byte {
	return Transform(seed, plaintext)
}

// Decrypt returns ciphertext XOR Expand(seed, len(ciphertext)): the original
// bytes. OTP is self-inverse, so Decrypt is identical to Encrypt.
func Decrypt(seed, ciphertext []byte) []byte {
	return Transform(seed, ciphertext)
}
