package expand

import (
	"bytes"
	"crypto/fips140"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// fipsTestSeed is a seed long enough to be a valid HMAC key under FIPS 140-only
// mode (the module's 112-bit minimum), so the behavioral tests below run in both
// modes and actually exercise the production keystream under fips140=only rather
// than being skipped. The published golden vectors are defined for the historical
// 4-byte "seed" and are skipped under fips-only mode, where the production guard
// (checkSeed) correctly refuses that seed.
const fipsTestSeed = "burrow-expand-fips-test-seed"

// skipIfFIPSOnly skips a test whose fixture is a seed too short to be a valid
// HMAC key under FIPS 140-only mode. The production guard refuses such a seed by
// design, so these fixtures assert non-fips behavior only; running them under
// fips140=only would test the guard's refusal, not the expansion they pin.
func skipIfFIPSOnly(t *testing.T, why string) {
	t.Helper()
	if fips140.Enforced() {
		t.Skip("short-seed fixture, invalid under FIPS 140-only mode: " + why)
	}
}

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
	skipIfFIPSOnly(t, "golden vectors are defined for the 4-byte \"seed\"")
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
	got, err := Expand([]byte(fipsTestSeed), 0)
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
		got, err := Expand([]byte(fipsTestSeed), n)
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
	if err := ExpandInto(failWriter{err: want}, []byte(fipsTestSeed), BlockSize*2); err == nil {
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
	if err := ExpandInto(shortWriter{}, []byte(fipsTestSeed), 1); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("ExpandInto = %v, want io.ErrShortWrite", err)
	}
}

func TestExpandIntoNilWriter(t *testing.T) {
	if err := ExpandInto(nil, []byte("seed"), 1); err == nil {
		t.Fatalf("ExpandInto(nil) = nil, want error")
	}
}

func TestDifferentSeedsDiffer(t *testing.T) {
	a, _ := Expand([]byte("burrow-expand-fips-test-seed-a"), 32)
	b, _ := Expand([]byte("burrow-expand-fips-test-seed-b"), 32)
	if bytes.Equal(a, b) {
		t.Fatalf("different seeds produced identical output")
	}
}

func TestExpandString(t *testing.T) {
	s, err := ExpandString([]byte(fipsTestSeed), 40)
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
	a, _ := ExpandWithInfo([]byte(fipsTestSeed), []byte("encryption"), 32)
	b, _ := ExpandWithInfo([]byte(fipsTestSeed), []byte("auth"), 32)
	if bytes.Equal(a, b) {
		t.Fatalf("different info produced identical output")
	}
	c, _ := ExpandWithInfo([]byte(fipsTestSeed), []byte("encryption"), 32)
	if !bytes.Equal(a, c) {
		t.Fatalf("same info not stable across calls")
	}
	// info-separation must not equal the un-infoed output.
	d, _ := Expand([]byte(fipsTestSeed), 32)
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
	skipIfFIPSOnly(t, "single-byte seeds are below the FIPS HMAC key floor")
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
	seed := []byte(fipsTestSeed)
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
	b, err := Expand([]byte(fipsTestSeed), 32)
	if err != nil {
		return
	}
	fmt.Println(hex.EncodeToString(b))
	// Output: bce15ac2ec22140439da0b6cb0941a4fee7583a1fc563fcbc3a164f0a7cbc423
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

// TestZeroValueKeystreamIsRefused pins the uninitialized-stream guard:
// a Keystream that did not come from NewKeystream carries no seed, and before
// the guard it expanded an empty HMAC key into a stream unrelated to any seed
// the caller holds — and, under FIPS 140-only mode, panicked on the first block.
func TestZeroValueKeystreamIsRefused(t *testing.T) {
	var zero Keystream
	if _, err := zero.Next(16); !errors.Is(err, ErrZeroKeystream) {
		t.Errorf("zero-value Next error = %v, want ErrZeroKeystream", err)
	}
	var nilStream *Keystream
	if _, err := nilStream.Next(16); !errors.Is(err, ErrZeroKeystream) {
		t.Errorf("nil receiver Next error = %v, want ErrZeroKeystream", err)
	}
	// A keystream that was created does expand.
	live, err := NewKeystream([]byte(fipsTestSeed))
	if err != nil {
		t.Fatalf("NewKeystream: %v", err)
	}
	if _, err := live.Next(16); err != nil {
		t.Errorf("Next on a created keystream: %v", err)
	}
	// The one-shot entry points refuse an empty seed too, so no path here
	// produces a keyless stream.
	if _, err := Expand(nil, 16); err == nil {
		t.Error("Expand(nil seed) succeeded")
	}
}

// TestShortSeedIsRejectedOnlyWhereItIsFatal pins the FIPS guard: the same seed
// is acceptable outside FIPS 140-only mode, where the published golden vectors
// expand seeds this short, and refused inside it, where crypto/hmac would panic
// at the first block instead of reporting anything.
func TestShortSeedIsRejectedOnlyWhereItIsFatal(t *testing.T) {
	short := bytes.Repeat([]byte{0x01}, 13)
	comfortable := bytes.Repeat([]byte{0x02}, 32)

	// Outside FIPS 140-only mode, nothing about the existing behavior changes:
	// the real seams, untouched. Under real fips140=only the same short seed is
	// refused by the production guard, so this "outside" assertion only holds
	// when the process is not in fips-only mode.
	if !fips140.Enforced() {
		if _, err := NewKeystream(short); err != nil {
			t.Errorf("a 13-byte seed outside fips-only mode: %v", err)
		}
	}

	withFIPSOnly(t, fipsHMACRule(14), func() {
		if _, err := NewKeystream(short); !errors.Is(err, ErrShortSeed) {
			t.Errorf("a 13-byte seed under fips-only mode: err = %v, want ErrShortSeed", err)
		}
		if _, err := Expand(short, 16); !errors.Is(err, ErrShortSeed) {
			t.Errorf("Expand with a 13-byte seed under fips-only mode: err = %v, want ErrShortSeed", err)
		}
		if _, err := NewKeystream(comfortable); err != nil {
			t.Errorf("a 32-byte seed under fips-only mode: %v", err)
		}
		// The error names the length it rejected, which is what an operator
		// needs in order to find the seed source that is too small.
		if _, err := NewKeystream(short); err != nil && !strings.Contains(err.Error(), "13 bytes") {
			t.Errorf("err = %v, want it to name the rejected length", err)
		}
	})
}

// TestTheHMACModuleIsTheAuthorityOnTheThreshold pins the mechanism, not just the
// rule: the guard asks crypto/hmac whether the key works and never compares
// against a length this package picked, so moving the module's rule moves the
// guard with it instead of leaving a stale constant behind.
func TestTheHMACModuleIsTheAuthorityOnTheThreshold(t *testing.T) {
	rule := fipsHMACRule(20)
	withFIPSOnly(t, rule, func() {
		for _, n := range []int{19, 20, 21} {
			_, err := NewKeystream(bytes.Repeat([]byte{0x03}, n))
			if n < 20 && !errors.Is(err, ErrShortSeed) {
				t.Errorf("a %d-byte seed: err = %v, want ErrShortSeed", n, err)
			}
			if n >= 20 && err != nil {
				t.Errorf("a %d-byte seed: %v", n, err)
			}
		}
		// Move the module's rule and the guard follows; nothing here is written
		// against a fixed number of bytes.
		hmacKeyAcceptable = fipsHMACRule(8)
		if _, err := NewKeystream(bytes.Repeat([]byte{0x04}, 13)); err != nil {
			t.Errorf("after the rule moved to 8 bytes, a 13-byte seed: %v", err)
		}
		if _, err := NewKeystream(bytes.Repeat([]byte{0x04}, 7)); !errors.Is(err, ErrShortSeed) {
			t.Errorf("a 7-byte seed after the rule moved: err = %v, want ErrShortSeed", err)
		}
	})
}

// fipsHMACRule is a stand-in for what crypto/hmac does under FIPS 140-only mode:
// a key below minimum is refused, here by returning an error rather than by
// panicking, which is what the real module does and what hmacKeyUsable turns
// into an error.
func fipsHMACRule(minimum int) func([]byte) error {
	return func(seed []byte) error {
		if len(seed) < minimum {
			return fmt.Errorf("crypto/hmac: length of key is less than %d bytes", minimum)
		}
		return nil
	}
}

// withFIPSOnly drives the guard's two seams — the mode and the module's answer —
// and restores both. The real mode is fixed by GODEBUG before main() and cannot
// be switched from inside a test, so the package is also run under
// GODEBUG=fips140=only, where the real seams are the ones under test.
func withFIPSOnly(t *testing.T, probe func([]byte) error, run func()) {
	t.Helper()
	mode, current := fipsOnlyMode, hmacKeyAcceptable
	t.Cleanup(func() { fipsOnlyMode, hmacKeyAcceptable = mode, current })

	fipsOnlyMode = func() bool { return true }
	hmacKeyAcceptable = probe
	run()
}

// TestHmacKeyUsableMatchesTheRealModule checks the probe itself against the
// module it stands in for, in whatever mode this process is running: whatever
// hmac does with the key, the probe reports it as an error or as nil, and never
// lets the panic out.
func TestHmacKeyUsableMatchesTheRealModule(t *testing.T) {
	// A panic escaping the probe would fail the test, which is the point.
	if err := hmacKeyUsable(bytes.Repeat([]byte{0x05}, 32)); err != nil {
		t.Errorf("a 32-byte key: %v", err)
	}
	err := hmacKeyUsable([]byte{0x06})
	if fips140.Enforced() && err == nil {
		t.Error("fips 140-only mode is enforced and the probe accepted a 1-byte key")
	}
	if !fips140.Enforced() && err != nil {
		t.Errorf("outside fips-only mode the probe rejected a 1-byte key: %v", err)
	}
}

// Grid reused across the determinism assertions below.
var (
	determinismSeeds = [][]byte{
		[]byte("burrow-expand-fips-test-seed"),
		[]byte("burrow-expand-fips-test-seed-a"),
		[]byte("burrow-expand-fips-test-seed-b"),
		[]byte("multi-byte-seed-0123456789abcdef"),
	}
	determinismInfos = []string{"", "encryption", "auth"}
	determinismLens  = []int{0, 1, 31, 32, 33, 64, 100, 257}
)

// TestDeterminismGoldenVectors re-asserts the two canonical golden vectors so the
// cross-version determinism contract is explicit: for the given seed (and info)
// the output must be exactly these bytes on any machine or Go version.
func TestDeterminismGoldenVectors(t *testing.T) {
	skipIfFIPSOnly(t, "golden vectors are defined for the 4-byte \"seed\"")
	got, err := Expand([]byte("seed"), 32)
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	want := "07d111e857fcf9f835fb3d65161e2d310f540e641e6081ebb8e8513f3ec8e5f0"
	if hex.EncodeToString(got) != want {
		t.Fatalf("golden Expand vector:\n got %s\nwant %s", hex.EncodeToString(got), want)
	}

	gotInfo, err := ExpandWithInfo([]byte("seed"), []byte("encryption"), 32)
	if err != nil {
		t.Fatalf("ExpandWithInfo: %v", err)
	}
	wantInfo := "a89e37683c5890228c26786a67112d061f017b2dc1d2483c26eafabafcebd126"
	if hex.EncodeToString(gotInfo) != wantInfo {
		t.Fatalf("golden ExpandWithInfo vector:\n got %s\nwant %s", hex.EncodeToString(gotInfo), wantInfo)
	}
}

// TestDeterminismMultiBlockGolden pins THREE blocks (96 bytes), closing the
// gap that the two goldens above are single-block: the counter-mode
// chaining across block boundaries — the part every multi-32-byte consumer
// (tunnel handshake MAC via "tunnel:handshake:v1", record keys via
// "tunnel:aesgcm:v1") actually depends on — was pinned by no golden. The
// prefix clause additionally pins that block N+1 chains off the counter and
// not off anything length-dependent: the 96-byte stream must begin with the
// 32-byte stream for the same inputs.
func TestDeterminismMultiBlockGolden(t *testing.T) {
	seed := []byte("github.com/deagy/burrow")

	got, err := Expand(seed, 96)
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	const want96 = "ef5d8328fbe87334e3357d23b1eb3bdeb880732fc3753182c74f972335691782" +
		"b2030902893ca1727b3d8d377e3a3d74645330c01729dd7312b24b6a37d0685c" +
		"2520bc2dfc8f1b1bb83ca00a67ec6cf9552083c385c0429a69a2e7139238edae"
	if hex.EncodeToString(got) != want96 {
		t.Fatalf("golden 96-byte Expand:\n got %s\nwant %s", hex.EncodeToString(got), want96)
	}
	short, err := Expand(seed, 32)
	if err != nil {
		t.Fatalf("Expand(32): %v", err)
	}
	if !bytes.Equal(got[:32], short) {
		t.Fatalf("96-byte stream does not begin with the 32-byte stream: %x vs %x", got[:32], short)
	}

	gotInfo, err := ExpandWithInfo(seed, []byte("tunnel:handshake:v1"), 96)
	if err != nil {
		t.Fatalf("ExpandWithInfo: %v", err)
	}
	const wantInfo96 = "1f590ff70684be9a53bd19a8d711ebe202e5141f10a7393db6e9f0c5fa498d73" +
		"a49c2d35fc65415e228c26eeea8d9f6606bb5a6b5145972aa23d2c9bbb4d9d03" +
		"a44eaec9d862486bd17d1bd1097fe9b168ecc41806cda8b1c55b18fe44efce73"
	if hex.EncodeToString(gotInfo) != wantInfo96 {
		t.Fatalf("golden 96-byte ExpandWithInfo(tunnel:handshake:v1):\n got %s\nwant %s", hex.EncodeToString(gotInfo), wantInfo96)
	}
	shortInfo, err := ExpandWithInfo(seed, []byte("tunnel:handshake:v1"), 32)
	if err != nil {
		t.Fatalf("ExpandWithInfo(32): %v", err)
	}
	if !bytes.Equal(gotInfo[:32], shortInfo) {
		t.Fatalf("96-byte info stream does not begin with the 32-byte info stream")
	}
}

// TestExpandPureFunction asserts that Expand(seed, length) and
// ExpandWithInfo(seed, info, length) are each stable across two calls over the
// full (seed, info, length) grid — the same inputs always yield the same bytes.
func TestDeterminismPureFunction(t *testing.T) {
	for _, seed := range determinismSeeds {
		for _, length := range determinismLens {
			a, err := Expand(seed, length)
			if err != nil {
				t.Fatalf("Expand(%q, %d): %v", seed, length, err)
			}
			b, err := Expand(seed, length)
			if err != nil {
				t.Fatalf("Expand(%q, %d) second call: %v", seed, length, err)
			}
			if !bytes.Equal(a, b) {
				t.Fatalf("Expand(%q, %d) not stable across calls", seed, length)
			}
		}
	}

	for _, seed := range determinismSeeds {
		for _, info := range determinismInfos {
			for _, length := range determinismLens {
				a, err := ExpandWithInfo(seed, []byte(info), length)
				if err != nil {
					t.Fatalf("ExpandWithInfo(%q, %q, %d): %v", seed, info, length, err)
				}
				b, err := ExpandWithInfo(seed, []byte(info), length)
				if err != nil {
					t.Fatalf("ExpandWithInfo(%q, %q, %d) second call: %v", seed, info, length, err)
				}
				if !bytes.Equal(a, b) {
					t.Fatalf("ExpandWithInfo(%q, %q, %d) not stable across calls", seed, info, length)
				}
			}
		}
	}
}

// TestExpandDomainSeparation asserts that the optional info field separates
// domains: Expand(seed, len) differs from ExpandWithInfo(seed, "x", len) for
// len >= 1, and two different infos differ from each other.
func TestDeterminismDomainSeparation(t *testing.T) {
	lengths := []int{1, 32, 64, 100, 257} // len >= 1

	for _, seed := range determinismSeeds {
		for _, length := range lengths {
			a, err := Expand(seed, length)
			if err != nil {
				t.Fatalf("Expand(%q, %d): %v", seed, length, err)
			}
			b, err := ExpandWithInfo(seed, []byte("x"), length)
			if err != nil {
				t.Fatalf("ExpandWithInfo(%q, x, %d): %v", seed, length, err)
			}
			if bytes.Equal(a, b) {
				t.Fatalf("Expand and ExpandWithInfo(seed, x, %d) collided for seed %q", length, seed)
			}
		}
	}

	for _, seed := range determinismSeeds {
		for _, length := range lengths {
			a, err := ExpandWithInfo(seed, []byte("encryption"), length)
			if err != nil {
				t.Fatalf("ExpandWithInfo encryption: %v", err)
			}
			b, err := ExpandWithInfo(seed, []byte("auth"), length)
			if err != nil {
				t.Fatalf("ExpandWithInfo auth: %v", err)
			}
			if bytes.Equal(a, b) {
				t.Fatalf("infos 'encryption' and 'auth' collided for seed %q, length %d", seed, length)
			}
		}
	}
}

// TestExpandLengthExact asserts the output length matches the request exactly
// for both Expand and ExpandWithInfo across the full grid.
func TestDeterminismLengthExact(t *testing.T) {
	for _, seed := range determinismSeeds {
		for _, length := range determinismLens {
			got, err := Expand(seed, length)
			if err != nil {
				t.Fatalf("Expand(%q, %d): %v", seed, length, err)
			}
			if len(got) != length {
				t.Fatalf("Expand(%q, %d) = %d bytes; want %d", seed, length, len(got), length)
			}
		}
	}

	for _, seed := range determinismSeeds {
		for _, info := range determinismInfos {
			for _, length := range determinismLens {
				got, err := ExpandWithInfo(seed, []byte(info), length)
				if err != nil {
					t.Fatalf("ExpandWithInfo(%q, %q, %d): %v", seed, info, length, err)
				}
				if len(got) != length {
					t.Fatalf("ExpandWithInfo(%q, %q, %d) = %d bytes; want %d", seed, info, length, len(got), length)
				}
			}
		}
	}
}
