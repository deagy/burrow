package otp

import (
	"bytes"
	"testing"

	"github.com/deagy/burrow"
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
