// Known-answer tests for the ESP SA key derivation. The derivation is pinned
// against fixture files under testdata/goldens/, each fixture pinned again by
// the SHA-256 of its bytes on disk, so a fixture re-blessed to match broken
// derivation output fails by name before the byte comparison can be satisfied
// by rewriting the fixture.
//
// The fixtures derive from deterministic inputs only — no rand, no time: the
// epoch seed is a rising byte pattern (the fixture convention the derivation
// tests share), treated as opaque width, which is the property under test.
// The epoch and SPI are fixed literals, and the fixture SPIs for the
// sensitivity rows are distinct random-shaped values, since the SPI is what
// makes every SA's salt unique.

package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/deagy/burrow/internal/xfrm"
)

// espKeyGoldenUpdate, when set to "1", writes the fixtures instead of checking
// them. Generation is deliberately opt-in: a run that silently re-blesses a
// fixture is the failure this file exists to catch, and the digest test below
// is what makes a re-bless visible.
var espKeyGoldenUpdate = os.Getenv("BURROW_ESP_KEY_GOLDEN_UPDATE") == "1"

// espKeyGoldenDir is the golden location the auth package's fixtures live in.
var espKeyGoldenDir = filepath.Join("testdata", "goldens")

// espGoldenEpochSeed is the fixed 32-byte epoch seed the fixtures derive from:
// rising bytes, the width every epoch seed has.
func espGoldenEpochSeed() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(0x5A + i)
	}
	return b
}

// espGoldenEpoch and espGoldenSPI are the fixed epoch and SPI the fixtures
// derive at: the first rekeyed epoch and one random-shaped 32-bit SPI.
const (
	espGoldenEpoch = uint32(1)
	espGoldenSPI   = uint32(0xABCD1234)
)

// espGoldenSA derives one fixture value. The seed is copied because a fixture
// must not hand the same slice to two derivations, whatever the derivation's
// erase discipline turns out to be.
func espGoldenSA(t *testing.T, dir xfrm.Direction, epoch, spi uint32) xfrm.SAMaterial {
	t.Helper()
	seed := append([]byte(nil), espGoldenEpochSeed()...)
	sa, err := DeriveESPSAKey(seed, epoch, spi, dir)
	if err != nil {
		t.Fatalf("DeriveESPSAKey(dir=%d epoch=%d spi=0x%08x): %v", dir, epoch, spi, err)
	}
	if len(sa.KeyMaterial) != espSAKeyMaterialSize {
		t.Fatalf("ESP SA key material is %d octets, want %d", len(sa.KeyMaterial), espSAKeyMaterialSize)
	}
	return sa
}

// checkOrWriteESPGolden compares one derived value against its fixture, or
// writes the fixture when generation was explicitly requested.
func checkOrWriteESPGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	want := hex.EncodeToString(got) + "\n"
	path := filepath.Join(espKeyGoldenDir, name)
	if espKeyGoldenUpdate {
		if err := os.WriteFile(path, []byte(want), 0o600); err != nil {
			t.Fatalf("write golden %s: %v", name, err)
		}
		t.Logf("golden %s written: %s", name, want)
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden %s missing or unreadable: %v", name, err)
	}
	if string(raw) != want {
		t.Errorf("ESP golden %s moved: derived %s, fixture holds %s — the derivation moved bytes this fixture pins",
			name, want, hex.EncodeToString(raw[:len(raw)-1]))
	}
}

// espKeyGoldenFiles is the full expected fixture set. Names carry the
// quantity, the direction, and the epoch so a moved fixture names itself in a
// failure; the SPI is fixed inside the fixture set.
var espKeyGoldenFiles = []string{
	"esp-key-c2s-e1.hex",
	"esp-key-s2c-e1.hex",
}

// espKeyGoldenDigests pins every fixture by the SHA-256 of its exact bytes on
// disk, measured from the committed files. A fixture that is regenerated,
// edited, or re-blessed to match broken derivation output moves its digest and
// fails by name before the byte comparison can be satisfied by the rewrite.
var espKeyGoldenDigests = map[string]string{
	"esp-key-c2s-e1.hex": "91385b89a238db29127e251f8ff02983c28eae82c53917e680c0cb5ec205339b",
	"esp-key-s2c-e1.hex": "10a9d5eb60d81aa2942def8c600790c2c8d7577fa1c49a988cd4f5013fad0fa6",
}

// TestESPSAKeyGoldens pins the SA key material at both directions for the
// fixed seed, epoch, and SPI. Every value comes from the production
// derivation, so the fixtures move only if the derivation moves. The width,
// the slice order (key first, salt last), and the ruled replay window are
// asserted here too: a fixture of the wrong shape would be pinned happily by
// the digest test alone.
func TestESPSAKeyGoldens(t *testing.T) {
	c2s := espGoldenSA(t, xfrm.DirectionC2S, espGoldenEpoch, espGoldenSPI)
	s2c := espGoldenSA(t, xfrm.DirectionS2C, espGoldenEpoch, espGoldenSPI)

	for name, sa := range map[string]xfrm.SAMaterial{
		"c2s": c2s,
		"s2c": s2c,
	} {
		if len(sa.KeyMaterial) != espSAKeyMaterialSize {
			t.Fatalf("%s key material is %d octets, want %d", name, len(sa.KeyMaterial), espSAKeyMaterialSize)
		}
		if sa.SPI != espGoldenSPI {
			t.Errorf("%s SA SPI = 0x%08x, want 0x%08x", name, sa.SPI, espGoldenSPI)
		}
		if sa.ReplayWindow != xfrm.DefaultReplayWindow {
			t.Errorf("%s SA replay window = %d, want %d", name, sa.ReplayWindow, xfrm.DefaultReplayWindow)
		}
		checkOrWriteESPGolden(t, fmt.Sprintf("esp-key-%s-e%d.hex", name, espGoldenEpoch), sa.KeyMaterial)
	}

	if c2s.Direction != xfrm.DirectionC2S || s2c.Direction != xfrm.DirectionS2C {
		t.Errorf("directions = %d/%d, want c2s/s2c", c2s.Direction, s2c.Direction)
	}
	// The ownership selectors and lifetimes are the installer's to fill; the
	// derivation leaves them zero.
	if c2s.ReqID != 0 || c2s.Mark != 0 || c2s.SoftLifetimeSeconds != 0 || c2s.HardLifetimeSeconds != 0 {
		t.Error("derivation must leave the installer fields zero")
	}
}

// TestESPSAKeyGoldenDigests pins each fixture file by the SHA-256 of its bytes
// on disk, so a rewritten fixture fails by name even when it happens to match
// whatever the derivation now produces.
func TestESPSAKeyGoldenDigests(t *testing.T) {
	for _, name := range espKeyGoldenFiles {
		want, ok := espKeyGoldenDigests[name]
		if !ok {
			t.Fatalf("no digest pinned for golden %s", name)
		}
		raw, err := os.ReadFile(filepath.Join(espKeyGoldenDir, name))
		if err != nil {
			t.Fatalf("read golden %s: %v", name, err)
		}
		got := fmt.Sprintf("%x", sha256.Sum256(raw))
		if got != want {
			t.Errorf("golden %s digest = %s, want %s — the fixture moved or was re-blessed", name, got, want)
		}
	}
}

// TestESPSAKeyDomainSeparation is the mutation witness the derivation exists
// for: the same seed, epoch, and SPI under the two labels must derive
// different key material. A derivation without domain separation hands one
// direction's key to the other, and a reflected SA's traffic opens under it.
func TestESPSAKeyDomainSeparation(t *testing.T) {
	c2s := espGoldenSA(t, xfrm.DirectionC2S, espGoldenEpoch, espGoldenSPI)
	s2c := espGoldenSA(t, xfrm.DirectionS2C, espGoldenEpoch, espGoldenSPI)
	if hex.EncodeToString(c2s.KeyMaterial) == hex.EncodeToString(s2c.KeyMaterial) {
		t.Fatal("c2s and s2c derive identical key material; the directions do not separate")
	}
}

// TestESPSAKeySPISensitivity asserts the SPI rides in the derivation: a
// different SPI derives different key material, key and salt alike.
func TestESPSAKeySPISensitivity(t *testing.T) {
	base := espGoldenSA(t, xfrm.DirectionC2S, espGoldenEpoch, espGoldenSPI)
	other := espGoldenSA(t, xfrm.DirectionC2S, espGoldenEpoch, espGoldenSPI+1)
	if hex.EncodeToString(base.KeyMaterial) == hex.EncodeToString(other.KeyMaterial) {
		t.Fatal("two SPIs derive identical key material; the SPI does not ride in the derivation")
	}
	if hex.EncodeToString(base.KeyMaterial[32:36]) == hex.EncodeToString(other.KeyMaterial[32:36]) {
		t.Fatal("two SPIs share the 4-octet salt; the salt is not unique per SA")
	}
}

// TestESPSAKeyEpochSensitivity asserts the epoch rides in the derivation: the
// same seed at two epochs derives different key material, so a later epoch's
// SA never repeats an earlier epoch's key.
func TestESPSAKeyEpochSensitivity(t *testing.T) {
	e1 := espGoldenSA(t, xfrm.DirectionC2S, espGoldenEpoch, espGoldenSPI)
	e2 := espGoldenSA(t, xfrm.DirectionC2S, espGoldenEpoch+1, espGoldenSPI)
	if hex.EncodeToString(e1.KeyMaterial) == hex.EncodeToString(e2.KeyMaterial) {
		t.Fatal("two epochs derive identical key material; the epoch does not ride in the derivation")
	}
}

// TestESPSAKeySaltUniquePerSA is the salt-uniqueness witness: two SAs of one
// session take different random SPIs, and their 4-octet salts must never
// coincide — a shared salt would let one SA's state be replayed against
// another's. Every pair across the fixture SPI set must differ.
func TestESPSAKeySaltUniquePerSA(t *testing.T) {
	spis := []uint32{0x00000001, 0xABCD1234, 0x5EFEED01, 0xFFFFFFFF, 0x01020304, 0xDEADBEEF}
	salts := make(map[string]string, len(spis))
	for _, spi := range spis {
		sa := espGoldenSA(t, xfrm.DirectionC2S, espGoldenEpoch, spi)
		salt := hex.EncodeToString(sa.KeyMaterial[32:36])
		if prev, dup := salts[salt]; dup {
			t.Fatalf("SPIs 0x%08x and 0x%08x share the salt %s; salts must be unique per SA", spi, prev, salt)
		}
		salts[salt] = fmt.Sprintf("0x%08x", spi)
	}
}

// TestESPSAKeyRefusesBadInputs pins the refusal boundaries: a seed of any
// width other than the epoch seed's is refused, and so is a direction outside
// the two — neither may silently derive under a wrong shape.
func TestESPSAKeyRefusesBadInputs(t *testing.T) {
	seed := append([]byte(nil), espGoldenEpochSeed()...)
	if _, err := DeriveESPSAKey(seed[:31], espGoldenEpoch, espGoldenSPI, xfrm.DirectionC2S); err == nil {
		t.Error("a 31-byte epoch seed must be refused")
	}
	if _, err := DeriveESPSAKey(append([]byte(nil), seed...), espGoldenEpoch, espGoldenSPI, xfrm.Direction(0)); err == nil {
		t.Error("direction 0 must be refused")
	}
	if _, err := DeriveESPSAKey(append([]byte(nil), seed...), espGoldenEpoch, espGoldenSPI, xfrm.Direction(3)); err == nil {
		t.Error("direction 3 must be refused")
	}
}
