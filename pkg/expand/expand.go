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
	"crypto/fips140"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ErrZeroKeystream means a Keystream was used without being created by
// NewKeystream: the zero value carries no seed, so it would otherwise expand an
// empty HMAC key into a stream that has nothing to do with any seed the caller
// holds.
var ErrZeroKeystream = errors.New("expand: zero-value Keystream: create it with NewKeystream")

// ErrShortSeed means the seed is too short to be used as an HMAC key under the
// FIPS 140 policy this process is running in. Outside FIPS 140-only mode no
// seed length is rejected, because the published golden vectors — and every
// existing caller — expand seeds as short as four bytes.
var ErrShortSeed = errors.New("expand: seed is too short for FIPS 140-only mode")

// fipsOnlyMode reports whether the process runs in FIPS 140-only mode, the one
// mode in which crypto/hmac refuses a short key by panicking. It is a variable
// so a test can drive the guard: the mode itself is fixed by GODEBUG before
// main() and cannot be switched from inside a test.
var fipsOnlyMode = fips140.Enforced

// hmacKeyAcceptable reports whether crypto/hmac will take the seed as a key
// under the policy in force. It is a variable for the same reason fipsOnlyMode
// is: the answer depends on the process-wide mode.
var hmacKeyAcceptable = hmacKeyUsable

// hmacKeyUsable asks crypto/hmac the exact question the keystream will ask it
// on the first block, and converts the panic FIPS 140-only mode raises into an
// error. Asking rather than comparing against a length constant means the guard
// cannot drift from the module's own rule; the rule (a 112-bit minimum HMAC key
// as of Go 1.27) is what makes a 13-byte seed fatal and a 14-byte one fine.
func hmacKeyUsable(seed []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	m := hmac.New(sha256.New, seed)
	m.Write(seed)
	_ = m.Sum(nil)
	return nil
}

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
	if err := checkSeed(seed); err != nil {
		return nil, err
	}
	// Copy both slices so a caller that later mutates its seed/info does not
	// change the stream's derived bytes.
	return &Keystream{
		seed: append([]byte(nil), seed...),
		info: append([]byte(nil), info...),
		prev: make([]byte, 0, BlockSize+8),
	}, nil
}

// checkSeed rejects a seed that crypto/hmac would refuse to use as a key, and
// only does so under FIPS 140-only mode.
//
// The mechanism matters as much as the rule. Outside FIPS 140-only mode
// crypto/hmac accepts a key of any length, so a length floor of its own would
// break the published golden vectors and every caller that expands a short
// seed. Inside FIPS 140-only mode the same call panics instead of returning an
// error, and it panics at the first block — long after construction, usually
// somewhere with no way to report the failure. So the guard asks the module
// itself, at construction, by running one HMAC and converting the panic: the
// caller gets a named error at the point where the seed was handed over, and
// the package never hard-codes a threshold it could drift from.
func checkSeed(seed []byte) error {
	if !fipsOnlyMode() {
		return nil
	}
	if err := hmacKeyAcceptable(seed); err != nil {
		return fmt.Errorf("%w: %d bytes: %v", ErrShortSeed, len(seed), err)
	}
	return nil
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
//
// A keystream that was not created by NewKeystream — the zero value, or a nil
// receiver — reports ErrZeroKeystream instead of generating a stream from an
// empty key, which is what FIPS 140-only mode would then panic over.
func (k *Keystream) Next(n int) ([]byte, error) {
	if k == nil || len(k.seed) == 0 {
		return nil, ErrZeroKeystream
	}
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

// Snapshot captures the keystream's position — counter, pending block tail,
// and block chaining state — into an independent copy. The returned snapshot
// is stable to Restore: it holds its own bytes, never aliases the live
// stream. It is meant for the zero-progress-write staging rule: a caller
// snapshots before sealing, rolls back on a zero-progress transport failure,
// and commits by discarding the snapshot on full progress, so a failed write
// can never advance the pad past bytes the peer never saw.
func (k *Keystream) Snapshot() *Keystream {
	if k == nil {
		return nil
	}
	cp := &Keystream{
		counter: k.counter,
		buf:     k.buf,
		seed:    append([]byte(nil), k.seed...),
		info:    append([]byte(nil), k.info...),
	}
	if k.prev != nil {
		cp.prev = append([]byte(nil), k.prev...)
	}
	if k.pending != nil {
		cp.pending = append([]byte(nil), k.pending...)
	}
	return cp
}

// Release consumes a snapshot: it erases the captured seed, chaining state,
// and pending pad block IN PLACE and drops the references, so a snapshot's
// pad bytes do not outlive the staging attempt that created it. It is nil-safe
// and idempotent, and it is meant for snapshots only: a live stream erased
// here cannot keep generating, which is exactly what a spent snapshot is. A
// Restore from a released snapshot finds nothing to copy — the stream lands on
// the zero position rather than a half-restored one.
func (k *Keystream) Release() {
	if k == nil {
		return
	}
	for _, b := range [][]byte{k.seed, k.info, k.prev, k.pending} {
		for i := range b {
			b[i] = 0
		}
	}
	// nil drops, not empty ones: Restore copies field-by-field, and an
	// empty-but-non-nil seed would demote a live stream past NewKeystream's
	// zero-value check into ErrZeroKeystream instead of the honest zero state.
	k.seed, k.info, k.prev, k.pending = nil, nil, nil, nil
	k.counter = 0
}

// Released reports whether Release has consumed this snapshot: its captured
// seed is gone, so a Restore from it is the documented no-op. A stream born
// from NewKeystream always reports false until released.
func (k *Keystream) Released() bool { return k != nil && k.seed == nil }

// Restore rewinds the keystream to the position a Snapshot captured.
func (k *Keystream) Restore(s *Keystream) {
	if k == nil || s == nil {
		return
	}
	// A released snapshot carries no seed — the only way a snapshot loses
	// one — and restoring "from nothing" must not rewrite the live stream
	// into a state it never held: the no-op leaves the stream running where
	// it stands, which is never worse than a fabricated position.
	if s.seed == nil {
		return
	}
	k.counter = s.counter
	k.buf = s.buf
	k.seed = cloneOrEmpty(s.seed)
	k.info = cloneOrEmpty(s.info)
	k.prev = cloneOrEmpty(s.prev)
	k.pending = cloneOrEmpty(s.pending)
}

// cloneOrEmpty copies a keystream field, returning the nil that means
// "carries no value" for both the nil and empty inputs, so Restore can never
// demote the receiving stream's seed from nil to an empty non-nil slice (the
// zero-value guard would then fire on a stream that is not a zero value).
func cloneOrEmpty(src []byte) []byte {
	if len(src) == 0 {
		return nil
	}
	return append([]byte(nil), src...)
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
