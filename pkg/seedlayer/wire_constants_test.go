package seedlayer

import (
	"encoding/hex"
	"testing"
)

// TestSeedInfoDerivedSeedGolden pins the exact 32-byte seed derived from a
// fixed 48-byte material through the seedInfo HKDF label, so a label bump
// (burrow:seed-layer:v1→v2), a hash swap, or a length change turns the pin red
// even when both local sides change the derivation together.
//
// Mutation demonstrated red: bumping seedInfo alone turns this pin red
// against HEAD.
func TestSeedInfoDerivedSeedGolden(t *testing.T) {
	material := make([]byte, 48)
	for i := 0; i < 48; i++ {
		material[i] = byte(0x40 + i)
	}
	seed, err := NormalizeSeed(material, HashSHA384)
	if err != nil {
		t.Fatalf("NormalizeSeed: %v", err)
	}
	if len(seed) != SeedLen {
		t.Fatalf("seed len = %d, want %d", len(seed), SeedLen)
	}
	if got := hex.EncodeToString(seed); got != "9ed0384aa30b80f9f0e96a9c11794f952b9276450b74f8e57b44a39a0be4a357" {
		t.Fatalf("seed = %s, want the golden: 9ed0384aa30b80f9f0e96a9c11794f952b9276450b74f8e57b44a39a0be4a357", got)
	}
}
