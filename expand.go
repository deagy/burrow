// Package expand deterministically expands a seed into a fixed or arbitrary
// length of pseudo-random bytes.
//
// The output is a pure function of the seed (and optional info) and the
// requested length: the same inputs always produce the same bytes, on any
// machine or Go version. The construction is a HKDF-style HMAC-SHA256
// keystream (RFC 5869, the "expand" step generalized to a counter mode), so
// the output is a cryptographically secure pseudo-random byte stream when the
// seed carries enough entropy.
package expand

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
)

// BlockSize is the number of bytes produced per keystream block.
const BlockSize = sha256.Size

// Keystream is a stateful, continuous expand keystream. It emits the same
// blocks the package-level Expand functions emit, but keeps the unread tail of
// the current block and advances the counter across calls, so successive Next
// calls form one continuous pad rather than restarting at offset 0.
//
// Expand, ExpandWithInfo, and ExpandInto each construct a fresh Keystream, so
// their outputs remain deterministic and byte-identical to the previous
// contract.
type Keystream struct {
	seed    []byte
	info    []byte
	prev    []byte
	counter uint64
	pending []byte
	buf     [8]byte
}

// NewKeystream returns a continuous keystream derived from seed. A non-empty
// seed is required.
func NewKeystream(seed []byte) (*Keystream, error) {
	return NewKeystreamWithInfo(seed, nil)
}

// NewKeystreamWithInfo returns a continuous keystream derived from seed with
// info as domain separation. A non-empty seed is required. The info is folded
// into every block, so the same seed yields independent streams for different
// purposes (e.g. tunnel handshake MAC vs. per-direction OTP pads).
func NewKeystreamWithInfo(seed, info []byte) (*Keystream, error) {
	return newKeystream(seed, info)
}

func newKeystream(seed, info []byte) (*Keystream, error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("expand: seed must not be empty")
	}
	// Copy both slices so a caller that later mutates its seed/info does not
	// change the stream's derived bytes.
	return &Keystream{
		seed: append([]byte(nil), seed...),
		info: append([]byte(nil), info...),
		prev: make([]byte, 0, BlockSize+8),
	}, nil
}

// nextBlock produces the next BlockSize bytes with the same HMAC-SHA256
// construction as expand: HMAC(seed, prev || info || counter).
func (k *Keystream) nextBlock() []byte {
	mac := hmac.New(sha256.New, k.seed)
	mac.Write(k.prev)
	if len(k.info) > 0 {
		mac.Write(k.info)
	}
	binary.BigEndian.PutUint64(k.buf[:], k.counter)
	mac.Write(k.buf[:])
	k.counter++

	sum := mac.Sum(nil)
	k.prev = sum
	return sum
}

// Next returns the next n bytes of the keystream and advances it. A negative n
// is an error; n == 0 returns a non-nil empty slice. Bytes generated but not
// consumed are kept for the next call, so the stream is continuous.
func (k *Keystream) Next(n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("expand: length must be non-negative, got %d", n)
	}
	out := make([]byte, 0, n)
	for len(out) < n {
		if len(k.pending) == 0 {
			k.pending = k.nextBlock()
		}
		take := n - len(out)
		if take > len(k.pending) {
			take = len(k.pending)
		}
		out = append(out, k.pending[:take]...)
		k.pending = k.pending[take:]
	}
	return out, nil
}

// expand is the shared implementation. info is optional domain separation.
func expand(seed, info []byte, length int) ([]byte, error) {
	ks, err := newKeystream(seed, info)
	if err != nil {
		return nil, err
	}
	return ks.Next(length)
}

// Expand returns length bytes deterministically derived from seed. The output
// is a pure function of (seed, length): identical inputs always yield identical
// bytes. A negative length is an error; length 0 returns a non-nil empty slice.
func Expand(seed []byte, length int) ([]byte, error) {
	return expand(seed, nil, length)
}

// ExpandWithInfo returns length bytes derived from seed, with info as domain
// separation: the same seed yields different output for different info, so a
// single seed can derive independent keys for different purposes.
func ExpandWithInfo(seed, info []byte, length int) ([]byte, error) {
	return expand(seed, info, length)
}

// ExpandString is a convenience wrapper returning string(Expand(seed, length)).
func ExpandString(seed []byte, length int) (string, error) {
	b, err := expand(seed, nil, length)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ExpandInto derives length bytes from seed and writes them to w in BlockSize
// chunks, so deriving, say, 1 GiB never requires one 1 GiB allocation — memory
// stays O(BlockSize). It is the streaming counterpart to Expand: the bytes it
// writes are identical to Expand(seed, length). It returns the first write
// error, if any; length must be non-negative and seed non-empty (same checks as
// Expand). The write is not authenticated — callers that need integrity wrap the
// writer or follow with a checksum.
func ExpandInto(w io.Writer, seed []byte, length int) error {
	if w == nil {
		return fmt.Errorf("expand: writer must not be nil")
	}
	if length < 0 {
		return fmt.Errorf("expand: length must be non-negative, got %d", length)
	}
	ks, err := NewKeystream(seed)
	if err != nil {
		return err
	}
	remaining := length
	for remaining > 0 {
		take := remaining
		if take > BlockSize {
			take = BlockSize
		}
		chunk, err := ks.Next(take)
		if err != nil {
			return err
		}
		n, err := w.Write(chunk)
		if err != nil {
			return err
		}
		if n != len(chunk) {
			return fmt.Errorf("%w: expand short write (%d/%d)", io.ErrShortWrite, n, len(chunk))
		}
		remaining -= take
	}
	return nil
}
