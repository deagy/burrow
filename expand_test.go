package expand

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"testing"
)

func TestDeterministic(t *testing.T) {
	seed := []byte("correct horse battery staple")
	a, err := Expand(seed, 100)
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	b, err := Expand(seed, 100)
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("Expand(seed,100) not deterministic across calls")
	}
}

func TestGolden(t *testing.T) {
	got, err := Expand([]byte("seed"), 32)
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	want := "07d111e857fcf9f835fb3d65161e2d310f540e641e6081ebb8e8513f3ec8e5f0"
	if gotHex := hexEncode(got); gotHex != want {
		t.Fatalf("golden vector mismatch:\n got %s\nwant %s", gotHex, want)
	}

	s, err := ExpandString([]byte("seed"), 16)
	if err != nil {
		t.Fatalf("ExpandString: %v", err)
	}
	if gotHex := hexEncode([]byte(s)); gotHex != "07d111e857fcf9f835fb3d65161e2d31" {
		t.Fatalf("ExpandString golden mismatch: %s", gotHex)
	}

	enc, err := ExpandWithInfo([]byte("seed"), []byte("encryption"), 32)
	if err != nil {
		t.Fatalf("ExpandWithInfo: %v", err)
	}
	if gotHex := hexEncode(enc); gotHex != "a89e37683c5890228c26786a67112d061f017b2dc1d2483c26eafabafcebd126" {
		t.Fatalf("ExpandWithInfo golden mismatch: %s", gotHex)
	}
}

func TestLengthZero(t *testing.T) {
	got, err := Expand([]byte("seed"), 0)
	if err != nil {
		t.Fatalf("Expand len 0: %v", err)
	}
	if got == nil {
		t.Fatalf("Expand len 0 returned nil; want non-nil empty slice")
	}
	if len(got) != 0 {
		t.Fatalf("Expand len 0 = %d bytes; want 0", len(got))
	}
}

func TestLengthExact(t *testing.T) {
	for _, n := range []int{1, 32, 33, 64, 100, 1000} {
		got, err := Expand([]byte("seed"), n)
		if err != nil {
			t.Fatalf("Expand(%d): %v", n, err)
		}
		if len(got) != n {
			t.Fatalf("Expand(%d) = %d bytes; want %d", n, len(got), n)
		}
	}
}

// TestExpandInto verifies the streaming writer emits the same bytes as Expand,
// for sizes spanning several blocks, and that it reports the same errors.
func TestExpandInto(t *testing.T) {
	seed := []byte("correct horse staple")
	for _, length := range []int{
		0, 1, 32, 33, 64, 100,
		BlockSize, BlockSize + 1, 3*BlockSize + 7,
	} {
		want, err := Expand(seed, length)
		if err != nil {
			t.Fatalf("Expand: %v", err)
		}
		var buf bytes.Buffer
		if err := ExpandInto(&buf, seed, length); err != nil {
			t.Fatalf("ExpandInto: %v", err)
		}
		if !bytes.Equal(buf.Bytes(), want) {
			t.Fatalf("ExpandInto mismatch for length %d", length)
		}
	}
}

// TestExpandIntoErrors checks the streaming writer validates its inputs.
func TestExpandIntoErrors(t *testing.T) {
	var buf bytes.Buffer
	if err := ExpandInto(&buf, nil, 10); err == nil {
		t.Fatalf("empty seed: want error")
	}
	if err := ExpandInto(&buf, []byte("seed"), -1); err == nil {
		t.Fatalf("negative length: want error")
	}
}

// TestExpandIntoWriterError verifies a failing writer short-circuits ExpandInto.
func TestExpandIntoWriterError(t *testing.T) {
	want := errors.New("boom")
	if err := ExpandInto(failWriter{err: want}, []byte("seed"), BlockSize*2); err == nil {
		t.Fatalf("ExpandInto: want writer error, got nil")
	}
}

type failWriter struct{ err error }

func (w failWriter) Write([]byte) (int, error) { return 0, w.err }

// shortWriter reports a successful write that delivered one byte fewer than the
// input, which ExpandInto must treat as a short write.
type shortWriter struct{}

func (w shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestExpandIntoShortWrite(t *testing.T) {
	if err := ExpandInto(shortWriter{}, []byte("seed"), 1); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("ExpandInto = %v, want io.ErrShortWrite", err)
	}
}

func TestExpandIntoNilWriter(t *testing.T) {
	if err := ExpandInto(nil, []byte("seed"), 1); err == nil {
		t.Fatalf("ExpandInto(nil) = nil, want error")
	}
}

func TestDifferentSeedsDiffer(t *testing.T) {
	a, _ := Expand([]byte("seed-a"), 32)
	b, _ := Expand([]byte("seed-b"), 32)
	if bytes.Equal(a, b) {
		t.Fatalf("different seeds produced identical output")
	}
}

func TestExpandString(t *testing.T) {
	s, err := ExpandString([]byte("seed"), 40)
	if err != nil {
		t.Fatalf("ExpandString: %v", err)
	}
	if len(s) != 40 {
		t.Fatalf("ExpandString = %d bytes; want 40", len(s))
	}
	if s != string(s) { // trivial type check
		t.Fatalf("ExpandString did not return a string")
	}
}

func TestInfoSeparation(t *testing.T) {
	a, _ := ExpandWithInfo([]byte("seed"), []byte("encryption"), 32)
	b, _ := ExpandWithInfo([]byte("seed"), []byte("auth"), 32)
	if bytes.Equal(a, b) {
		t.Fatalf("different info produced identical output")
	}
	c, _ := ExpandWithInfo([]byte("seed"), []byte("encryption"), 32)
	if !bytes.Equal(a, c) {
		t.Fatalf("same info not stable across calls")
	}
	// info-separation must not equal the un-infoed output.
	d, _ := Expand([]byte("seed"), 32)
	if bytes.Equal(a, d) {
		t.Fatalf("ExpandWithInfo output collided with Expand output")
	}
}

func TestErrors(t *testing.T) {
	if _, err := Expand([]byte("seed"), -1); err == nil {
		t.Errorf("negative length should error")
	}
	if _, err := Expand([]byte{}, 10); err == nil {
		t.Errorf("empty seed should error")
	}
	if _, err := ExpandString([]byte{}, 10); err == nil {
		t.Errorf("ExpandString empty seed should error")
	}
}

func TestStressUniform(t *testing.T) {
	// A 256-seed sweep: each single-byte seed must yield distinct first bytes,
	// and the same seed must be stable.
	for i := 0; i < 256; i++ {
		seed := []byte{byte(i)}
		a, _ := Expand(seed, 8)
		b, _ := Expand(seed, 8)
		if !bytes.Equal(a, b) {
			t.Fatalf("seed %d not stable", i)
		}
	}
	// Distinct single-byte seeds produce distinct 8-byte outputs.
	seen := map[[8]byte]bool{}
	for i := 0; i < 256; i++ {
		got, _ := Expand([]byte{byte(i)}, 8)
		var key [8]byte
		copy(key[:], got)
		if seen[key] {
			t.Fatalf("seed %d collides with a previous seed", i)
		}
		seen[key] = true
	}
}

// TestKeystreamCopiesSeed verifies the keystream owns its seed and info slices,
// so a caller mutating them after construction does not change later output.
func TestKeystreamCopiesSeed(t *testing.T) {
	seed := []byte("seed")
	info := []byte("info")
	origSeed := append([]byte(nil), seed...)
	origInfo := append([]byte(nil), info...)

	ks, err := NewKeystreamWithInfo(seed, info)
	if err != nil {
		t.Fatalf("NewKeystreamWithInfo: %v", err)
	}
	seed[0] = 'X'
	info[0] = 'Y'

	got, err := ks.Next(32)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	expected, err := ExpandWithInfo(origSeed, origInfo, 32)
	if err != nil {
		t.Fatalf("ExpandWithInfo: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("keystream output changed after caller mutation:\n got %x\nwant %x", got, expected)
	}
}

// ExampleExpand demonstrates deterministic expansion: the same seed and
// length always produce the same bytes.
func ExampleExpand() {
	b, err := Expand([]byte("seed"), 32)
	if err != nil {
		return
	}
	fmt.Println(hex.EncodeToString(b))
	// Output: 07d111e857fcf9f835fb3d65161e2d310f540e641e6081ebb8e8513f3ec8e5f0
}

func hexEncode(b []byte) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexDigits[c>>4]
		out[i*2+1] = hexDigits[c&0x0f]
	}
	return string(out)
}
