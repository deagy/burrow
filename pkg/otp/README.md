# otp

A one-time-pad (OTP) transform for byte slices. Each byte is XORed with a pad
derived from the [`expand`](../../README.md) library, so a fixed seed produces a
deterministic pad.

## API

```go
import "github.com/deagy/burrow/pkg/otp"

// One-shot transforms. Each derives a fresh pad from (seed, len(data)).
func Transform(seed, data []byte) []byte
func SafeTransform(seed, data []byte) ([]byte, error)
func Encrypt(seed, plaintext []byte) []byte
func Decrypt(seed, ciphertext []byte) []byte

// Continuous stream. One keystream advances across calls, so successive
// Transform calls consume different pad bytes instead of restarting at 0.
func NewStream(seed []byte) (*Stream, error)
func NewStreamWithInfo(seed, info []byte) (*Stream, error)
func (s *Stream) Transform(data []byte) []byte
func (s *Stream) Snapshot() *expand.Keystream     // captures the stream's position
func (s *Stream) Restore(snap *expand.Keystream)  // rewinds to a prior Snapshot

// A zero-value Stream holds no keystream; Transform panics with it.
var ErrZeroStream = errors.New("otp: zero-value Stream: create it with NewStream")
```

All transforms return a new slice and leave their inputs unchanged. `Transform`,
`Encrypt`, and `Decrypt` panic on an empty seed because `expand` requires a
non-empty seed; `SafeTransform` returns the error instead. The stream constructors
also return an error:

- `NewStream(nil)` → error
- `NewStreamWithInfo(nil, info)` → error
- `NewStreamWithInfo(seed, info)` → streams a pad derived from `(seed, info)`, so
  separate `info` domains produce independent pads

`Stream.Transform` panics if the stream was never constructed: a zero-value `Stream`
(`var s otp.Stream`) holds no keystream and panics with `ErrZeroStream`, which names the
mistake rather than reporting a keystream error from a stream the caller can see is empty.
The seed is validated at construction, so past a constructed stream the keystream failure
path is unreachable. `Snapshot`/`Restore` capture and rewind the stream's position; the
tunnel's write path uses them to stage a stateful pad across a seal and roll it back when
a frame fails to reach the wire.

## Algorithm

```
pad = expand.Expand(seed, len(data))            // one-shot
pad = keystream.Next(len(data))                 // continuous Stream
out[i] = data[i] XOR pad[i]                     for each byte i
```

`expand.Expand` returns `length` bytes that are a pure function of
`(seed, length)`, so the one-shot pad is deterministic. XOR is its own inverse:

```
(plaintext XOR pad) XOR pad == plaintext
```

which is why `Encrypt` and `Decrypt` are the same operation.

## Usage

```go
seed := []byte("shared-secret")
plaintext := []byte("attack at dawn")

ciphertext := otp.Encrypt(seed, plaintext)
restored := otp.Decrypt(seed, ciphertext)
// restored == plaintext

// Continuous stream, e.g. two frames in one direction.
s, err := otp.NewStream(seed)
if err != nil {
	panic(err)
}
frame1 := s.Transform([]byte("first"))
frame2 := s.Transform([]byte("second"))
```

For perfect secrecy the seed must be as long as the message and used only once.
With a short reused seed the transform is a deterministic stream cipher — which
is exactly what `expand` is designed to provide.

## Determinism

The same `seed`, `info`, and `data` always yield the same output, on any machine
or Go version, because the pad is a pure function of `(seed, info, length)`.
Different seeds (or `info` domains) yield different pads, and
`Encrypt(Encrypt(x)) == x` for a one-shot transform.

## Build & test

```
go vet ./...
go test -race ./...
```
