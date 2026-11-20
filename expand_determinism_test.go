package expand

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Grid reused across the determinism assertions below.
var (
	determinismSeeds = [][]byte{
		[]byte("seed"),
		[]byte("seed-a"),
		[]byte("seed-b"),
		[]byte("multi-byte-seed-0123456789abcdef"),
	}
	determinismInfos = []string{"", "encryption", "auth"}
	determinismLens  = []int{0, 1, 31, 32, 33, 64, 100, 257}
)

// TestGoldenVectors re-asserts the two canonical golden vectors so the
// cross-version determinism contract is explicit: for the given seed (and info)
// the output must be exactly these bytes on any machine or Go version.
func TestDeterminismGoldenVectors(t *testing.T) {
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
// X7/L5-5 gap that the two goldens above are single-block: the counter-mode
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
