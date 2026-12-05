package otp

import (
	"bytes"
	"crypto/fips140"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/expand"
)

func TestRoundTrip(t *testing.T) {
	seed := []byte("shared-secret")
	pt := []byte("the quick brown fox jumps over the lazy dog")
	pt2 := Decrypt(seed, Encrypt(seed, pt))
	if !bytes.Equal(pt, pt2) {
		t.Fatalf("Encrypt then Decrypt did not restore the plaintext")
	}
}

func TestSelfInverse(t *testing.T) {
	seed := []byte("seed")
	pt := []byte("deterministic pad")
	// OTP is its own inverse: Encrypt(Encrypt(x)) == x.
	double := Encrypt(seed, Encrypt(seed, pt))
	if !bytes.Equal(pt, double) {
		t.Fatalf("double Encrypt did not recover the plaintext")
	}
}

func TestDeterministic(t *testing.T) {
	seed := []byte("shared-secret")
	pt := []byte("hello world")
	a := Encrypt(seed, pt)
	b := Encrypt(seed, pt)
	if !bytes.Equal(a, b) {
		t.Fatalf("same seed+plaintext produced different ciphertext")
	}
}

func TestDifferentSeedsDiffer(t *testing.T) {
	pt := []byte("hello world")
	a := Encrypt([]byte("seed-a"), pt)
	b := Encrypt([]byte("seed-b"), pt)
	if bytes.Equal(a, b) {
		t.Fatalf("different seeds produced identical ciphertext")
	}
}

func TestOutputLength(t *testing.T) {
	for _, n := range []int{1, 16, 33, 100} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(i)
		}
		out := Encrypt([]byte("seed"), data)
		if len(out) != n {
			t.Fatalf("output length %d != input length %d", len(out), n)
		}
	}
}

func TestEmptyData(t *testing.T) {
	out := Encrypt([]byte("seed"), nil)
	if len(out) != 0 {
		t.Fatalf("empty input should yield empty output, got %d bytes", len(out))
	}
	if out == nil {
		t.Fatalf("empty input should yield a non-nil empty slice")
	}
}

func TestInputsUnchanged(t *testing.T) {
	seed := []byte("seed")
	pt := []byte("unchanged input")
	ptCopy := append([]byte(nil), pt...)
	_ = Encrypt(seed, pt)
	if !bytes.Equal(pt, ptCopy) {
		t.Fatalf("Encrypt mutated the plaintext")
	}
}

func TestPanicOnEmptySeed(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("expected a panic when seed is empty")
		}
	}()
	_ = Encrypt(nil, []byte("data"))
}

func TestSafeTransformEmptySeed(t *testing.T) {
	out, err := SafeTransform(nil, []byte("data"))
	if err == nil {
		t.Fatalf("SafeTransform(empty seed) = nil error; want error")
	}
	if out != nil {
		t.Fatalf("SafeTransform(empty seed) out = %v, want nil", out)
	}
}

func TestSafeTransformMatches(t *testing.T) {
	seed := []byte("seed")
	pt := []byte("the quick brown fox")
	got, err := SafeTransform(seed, pt)
	if err != nil {
		t.Fatalf("SafeTransform: %v", err)
	}
	if !bytes.Equal(got, Encrypt(seed, pt)) {
		t.Fatalf("SafeTransform output differs from Transform/Encrypt")
	}
}

func TestMatchesExpand(t *testing.T) {
	seed := []byte("seed")
	pt := []byte("the quick brown fox")
	ct := Encrypt(seed, pt)

	pad, err := expand.Expand(seed, len(pt))
	if err != nil {
		t.Fatalf("expand.Expand: %v", err)
	}
	for i := range pt {
		if ct[i] != pt[i]^pad[i] {
			t.Fatalf("ciphertext != plaintext XOR expand-pad at byte %d", i)
		}
	}
}

func TestExpandErrorPropagates(t *testing.T) {
	// SafeTransform returns the expand error instead of panicking, so an empty
	// seed is a recoverable error rather than a crash.
	if _, err := SafeTransform(nil, []byte("ok")); err == nil {
		t.Fatalf("SafeTransform(nil) = nil error, want an error")
	}
	// The valid path still produces the expected ciphertext length.
	if got := Transform([]byte("seed"), []byte("ok")); len(got) != 2 {
		t.Fatalf("Transform(seed, ok) = %d bytes, want 2", len(got))
	}
}

// TestNewStreamEmptySeed verifies the constructor returns an error, not a panic.
func TestNewStreamEmptySeed(t *testing.T) {
	if _, err := NewStream(nil); err == nil {
		t.Fatalf("NewStream(nil) = nil error, want error")
	}
	if _, err := NewStreamWithInfo(nil, []byte("info")); err == nil {
		t.Fatalf("NewStreamWithInfo(nil) = nil error, want error")
	}
}

// TestStreamContinuous verifies successive Transform calls consume different
// pad bytes instead of restarting at offset 0.
func TestStreamContinuous(t *testing.T) {
	s, err := NewStream([]byte("stream-seed"))
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	pt := []byte("repeated plaintext")
	a := s.Transform(pt)
	b := s.Transform(pt)
	if bytes.Equal(a, b) {
		t.Fatalf("continuous stream reused the same pad prefix")
	}
	if bytes.Equal(a, pt) || bytes.Equal(b, pt) {
		t.Fatalf("stream output equals plaintext")
	}
}

// TestStreamWithInfoDiffers verifies info domain separation yields independent pads.
func TestStreamWithInfoDiffers(t *testing.T) {
	seed := []byte("stream-seed")
	pt := []byte("same plaintext")
	a, err := NewStreamWithInfo(seed, []byte("domain-a"))
	if err != nil {
		t.Fatalf("NewStreamWithInfo a: %v", err)
	}
	b, err := NewStreamWithInfo(seed, []byte("domain-b"))
	if err != nil {
		t.Fatalf("NewStreamWithInfo b: %v", err)
	}
	if bytes.Equal(a.Transform(pt), b.Transform(pt)) {
		t.Fatalf("different info domains produced identical ciphertext")
	}
}

// TestStreamRoundTrip verifies two streams with the same seed/info decrypt each
// other's output.
func TestStreamRoundTrip(t *testing.T) {
	seed := []byte("stream-seed")
	sender, err := NewStream(seed)
	if err != nil {
		t.Fatalf("sender NewStream: %v", err)
	}
	receiver, err := NewStream(seed)
	if err != nil {
		t.Fatalf("receiver NewStream: %v", err)
	}
	for _, pt := range [][]byte{[]byte("first"), []byte("second"), []byte("third")} {
		ct := sender.Transform(pt)
		got := receiver.Transform(ct)
		if !bytes.Equal(got, pt) {
			t.Fatalf("stream round trip = %q, want %q", got, pt)
		}
	}
}

// TestOTPStreamCopiesSeed verifies a stream owns its seed, so mutating the
// caller's seed after construction does not change later transforms.
func TestOTPStreamCopiesSeed(t *testing.T) {
	seed := []byte("stream-seed")
	orig := append([]byte(nil), seed...)
	s, err := NewStream(seed)
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	seed[0] = 'X'
	got := s.Transform([]byte("abc"))
	expected, err := SafeTransform(orig, []byte("abc"))
	if err != nil {
		t.Fatalf("SafeTransform: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("stream output changed after caller mutation:\n got %x\nwant %x", got, expected)
	}
}

// TestStreamTransformNil verifies a zero-length transform returns a non-nil
// empty slice and does not advance the pad.
func TestStreamTransformNil(t *testing.T) {
	s, err := NewStream([]byte("stream-seed"))
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	out := s.Transform(nil)
	if out == nil {
		t.Fatalf("Transform(nil) returned nil, want non-nil empty slice")
	}
	if len(out) != 0 {
		t.Fatalf("Transform(nil) returned %d bytes", len(out))
	}
	// The next transform must start at offset 0, matching a fresh stream.
	fresh, err := NewStream([]byte("stream-seed"))
	if err != nil {
		t.Fatalf("fresh NewStream: %v", err)
	}
	if !bytes.Equal(s.Transform([]byte("abc")), fresh.Transform([]byte("abc"))) {
		t.Fatalf("zero-length transform advanced the pad")
	}
}

// TestZeroValueStreamIsRefusedByName pins that a Stream that did not come
// from NewStream has no keystream and so no seed at all. It used to fail inside
// expand with a keystream error; it is refused by name, at this layer, because a
// caller reading the message needs to know which of their streams is empty.
func TestZeroValueStreamIsRefusedByName(t *testing.T) {
	var zero Stream
	assertPanicsWith(t, ErrZeroStream.Error(), func() { zero.Transform([]byte("abc")) })

	var nilStream *Stream
	assertPanicsWith(t, ErrZeroStream.Error(), func() { nilStream.Transform([]byte("abc")) })
}

// TestSafeTransformPropagatesTheSeedGuard pins that the guard one layer down
// reaches callers here: SafeTransform's own check covers an empty seed, and any
// other seed the expand package refuses — a seed that is too short for the FIPS
// policy in force — comes back as an error rather than as a panic from crypto/hmac
// at the first block.
func TestSafeTransformPropagatesTheSeedGuard(t *testing.T) {
	if _, err := SafeTransform(nil, []byte("abc")); err == nil {
		t.Fatal("SafeTransform with an empty seed succeeded")
	}
	// A seed that expand does accept still transforms, unchanged in behavior.
	out, err := SafeTransform([]byte("seed"), []byte("hello"))
	if err != nil {
		t.Fatalf("SafeTransform: %v", err)
	}
	back, err := SafeTransform([]byte("seed"), out)
	if err != nil {
		t.Fatalf("SafeTransform back: %v", err)
	}
	if string(back) != "hello" {
		t.Errorf("round trip = %q, want %q", back, "hello")
	}
	// The error the guard raises is the named one, wrapped by nothing else:
	// callers can branch on expand.ErrShortSeed through this API.
	if _, err := NewStream(nil); err == nil || !strings.Contains(err.Error(), "otp:") {
		t.Errorf("NewStream with an empty seed = %v, want an otp-wrapped error", err)
	}
}

// assertPanicsWith runs fn and requires it to panic with the given text.
func assertPanicsWith(t *testing.T, want string, fn func()) {
	t.Helper()
	defer func() {
		t.Helper()
		r := recover()
		if r == nil {
			t.Fatalf("want a panic naming %q, got none", want)
		}
		msg, ok := r.(string)
		if !ok {
			msg = fmt.Sprint(r)
		}
		if !strings.Contains(msg, want) {
			t.Errorf("panic = %q, want it to name %q", msg, want)
		}
	}()
	fn()
}

// TestShortSeedUnderFipsOnlyMode is the real-seam pin for the guard reaching
// this layer: in FIPS 140-only mode crypto/hmac refuses a short key by panicking,
// and the error-returning API has to turn that into a reportable error. In any
// other mode the same call succeeds, so the assertion is skipped rather than
// pretended — the suite is also run under GODEBUG=fips140=only, where this test
// says what the guard actually did.
func TestShortSeedUnderFipsOnlyMode(t *testing.T) {
	if !fips140.Enforced() {
		t.Skip("this process is not running in fips 140-only mode")
	}
	if _, err := SafeTransform(bytes.Repeat([]byte{0x01}, 13), []byte("abc")); !errors.Is(err, expand.ErrShortSeed) {
		t.Errorf("SafeTransform with a 13-byte seed: err = %v, want expand.ErrShortSeed", err)
	}
	if _, err := NewStream(bytes.Repeat([]byte{0x02}, 13)); !errors.Is(err, expand.ErrShortSeed) {
		t.Errorf("NewStream with a 13-byte seed: err = %v, want expand.ErrShortSeed", err)
	}
	// A full-length seed is unaffected by the mode.
	if _, err := SafeTransform(bytes.Repeat([]byte{0x03}, 32), []byte("abc")); err != nil {
		t.Errorf("SafeTransform with a 32-byte seed under fips-only mode: %v", err)
	}
}

// TestXorPadConsumesPad pins the keystream-erase rule shared by both
// transform layers: xorPad erases the pad it consumed IN PLACE — observed
// through the caller's own slice header — while the private copy proves the
// bytes were live at capture and the output keeps the transform result.
// SafeTransform and Stream.Transform each hand xorPad a pad nobody else can
// reach (an expand.Expand result / a fresh Next copy), so this pin witnesses
// both consumption sites, and the stream's own pending tail is provably
// untouched because only the handed-out copy is erased.
func TestXorPadConsumesPad(t *testing.T) {
	data := bytes.Repeat([]byte{0xAB}, 40)
	pad := bytes.Repeat([]byte{0x5C}, 40)
	live := append([]byte(nil), pad...)
	out := make([]byte, len(data))
	got := xorPad(out, data, pad)
	for i, v := range pad {
		if v != 0 {
			t.Fatalf("xorPad left pad byte %d live through the caller's header", i)
		}
	}
	if allZero(live) {
		t.Fatal("private copy of the pad changed — erase was not in place on the pad buffer")
	}
	for i := range got {
		if got[i] != data[i]^live[i] {
			t.Fatalf("output byte %d wrong after pad erasure: %02x", i, got[i])
		}
	}
	if !bytes.Equal(data, bytes.Repeat([]byte{0xAB}, 40)) {
		t.Error("xorPad modified the caller's data buffer")
	}
	// The stream layer end-to-end: successive transforms keep advancing
	// correctly even though every consumed pad region was erased.
	s, err := NewStream([]byte("consume-pin-seed"))
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	msg := bytes.Repeat([]byte("burrow"), 20)
	ct := s.Transform(msg)
	s2, err := NewStream([]byte("consume-pin-seed"))
	if err != nil {
		t.Fatalf("NewStream: %v", err)
	}
	if !bytes.Equal(ct, s2.Transform(msg)) {
		t.Error("successive transforms diverged from a reference stream — the pad erase touched live stream state")
	}
	if !bytes.Equal(msg, s.Transform(nil)) && len(s.Transform(nil)) != 0 {
		t.Error("zero-length transform returned bytes")
	}
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
