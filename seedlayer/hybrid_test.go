package seedlayer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestHybridSeed pins the hybrid combination: 32 bytes out, SHA-384 by
// default, SHA-512 on request, and the provenance of both halves preserved.
func TestHybridSeed(t *testing.T) {
	qkd := &Seed{
		Bytes:       bytes.Repeat([]byte{0x41}, SeedLen),
		KeyID:       "qkd-key-1",
		KeySourceID: "sae-1",
		Method:      MethodQKD,
	}
	pqc := &Seed{
		Bytes:       bytes.Repeat([]byte{0x42}, SeedLen),
		Fingerprint: "fingerprint-1",
		Method:      MethodPQC,
	}

	derived := make(map[string][]byte)
	for _, hash := range []string{"", HashSHA384, HashSHA512} {
		seed, err := HybridSeed(context.Background(), HybridConfig{Hash: hash}, qkd, pqc)
		if err != nil {
			t.Fatalf("HybridSeed(%q): %v", hash, err)
		}
		if seed == nil {
			t.Fatalf("HybridSeed(%q) returned no seed", hash)
		}
		if len(seed.Bytes) != SeedLen {
			t.Errorf("HybridSeed(%q) seed length = %d, want %d", hash, len(seed.Bytes), SeedLen)
		}
		if seed.Method != MethodHybrid {
			t.Errorf("HybridSeed(%q) method = %q, want %q", hash, seed.Method, MethodHybrid)
		}
		if seed.KeyID != "qkd-key-1" {
			t.Errorf("HybridSeed(%q) key id = %q, want %q", hash, seed.KeyID, "qkd-key-1")
		}
		if seed.KeySourceID != "sae-1" {
			t.Errorf("HybridSeed(%q) key source id = %q, want %q", hash, seed.KeySourceID, "sae-1")
		}
		if seed.Fingerprint != "fingerprint-1" {
			t.Errorf("HybridSeed(%q) fingerprint = %q, want %q", hash, seed.Fingerprint, "fingerprint-1")
		}
		derived[hash] = seed.Bytes
	}

	if bytes.Equal(derived[HashSHA384], derived[HashSHA512]) {
		t.Error("sha384 and sha512 must not derive the same seed")
	}
	if !bytes.Equal(derived[""], derived[HashSHA384]) {
		t.Error("the default hash must be sha384")
	}
	if bytes.Equal(derived[HashSHA384], qkd.Bytes) || bytes.Equal(derived[HashSHA384], pqc.Bytes) {
		t.Error("the hybrid seed must not be one of its halves")
	}
}

// TestHybridMissingHalf pins that the hybrid path fails closed when either
// half is missing: there is no silent downgrade to a single source.
func TestHybridMissingHalf(t *testing.T) {
	qkd := &Seed{Bytes: bytes.Repeat([]byte{0x51}, SeedLen), KeyID: "qkd-key-2"}
	pqc := &Seed{Bytes: bytes.Repeat([]byte{0x52}, SeedLen)}
	cfg := HybridConfig{}

	if _, err := HybridSeed(context.Background(), cfg, nil, pqc); err == nil {
		t.Fatal("expected an error when the qkd half is missing")
	}
	if _, err := HybridSeed(context.Background(), cfg, qkd, nil); err == nil {
		t.Fatal("expected an error when the pqc half is missing")
	}
	if _, err := HybridSeed(context.Background(), cfg, nil, nil); err == nil {
		t.Fatal("expected an error when both halves are missing")
	}
}

// TestHybridConsumedHalf pins that a consumed half cannot be reused.
func TestHybridConsumedHalf(t *testing.T) {
	qkd := &Seed{Bytes: bytes.Repeat([]byte{0x61}, SeedLen), KeyID: "qkd-key-3"}
	pqc := &Seed{Bytes: bytes.Repeat([]byte{0x62}, SeedLen)}
	cfg := HybridConfig{}

	Zeroize(qkd)
	if _, err := HybridSeed(context.Background(), cfg, qkd, pqc); err == nil {
		t.Fatal("expected an error for a consumed qkd half")
	}

	Zeroize(pqc)
	if _, err := HybridSeed(context.Background(), cfg, qkd, pqc); err == nil {
		t.Fatal("expected an error for a consumed pqc half")
	}
}

// TestHybridHalvesMustMatchTheirPosition is the W5d pin for the provenance
// claim: a hybrid record names both sources, so the halves have to be the seeds
// their positions say they are. Halves swapped round, the same QKD seed passed
// twice, or a seed from anywhere else all fail rather than produce a record
// claiming a contribution that is not there.
func TestHybridHalvesMustMatchTheirPosition(t *testing.T) {
	qkd := func() *Seed {
		return &Seed{Bytes: bytes.Repeat([]byte{0x71}, SeedLen), KeyID: "qkd-pos", Method: MethodQKD}
	}
	pqc := func() *Seed {
		return &Seed{Bytes: bytes.Repeat([]byte{0x72}, SeedLen), KeyID: "pqc-pos", Fingerprint: "fp", Method: MethodPQC}
	}

	cases := []struct {
		name string
		qkd  *Seed
		pqc  *Seed
	}{
		{name: "swapped round", qkd: pqc(), pqc: qkd()},
		{name: "the same qkd seed twice", qkd: qkd(), pqc: qkd()},
		{name: "a qkd half from another source", qkd: &Seed{Bytes: bytes.Repeat([]byte{0x73}, SeedLen), Method: "random"}, pqc: pqc()},
		{name: "a pqc half already hybrid", qkd: qkd(), pqc: &Seed{Bytes: bytes.Repeat([]byte{0x74}, SeedLen), Method: MethodHybrid}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := HybridSeed(context.Background(), HybridConfig{}, tc.qkd, tc.pqc)
			if !errors.Is(err, ErrHybridMethod) {
				t.Fatalf("err = %v, want ErrHybridMethod", err)
			}
			// The message has to say which half is wrong, or the operator has
			// two candidates and no way to tell them apart.
			if !strings.Contains(err.Error(), "qkd") && !strings.Contains(err.Error(), "pqc") {
				t.Errorf("err = %v, want it to name the offending half", err)
			}
		})
	}

	// The correct pairing still works, and keeps the provenance of both halves.
	seed, err := HybridSeed(context.Background(), HybridConfig{}, qkd(), pqc())
	if err != nil {
		t.Fatalf("HybridSeed with correctly positioned halves: %v", err)
	}
	if seed.Method != MethodHybrid {
		t.Errorf("method = %q, want %q", seed.Method, MethodHybrid)
	}
	if seed.KeyID != "qkd-pos" || seed.Fingerprint != "fp" {
		t.Errorf("provenance = %q/%q, want the qkd key id and the pqc fingerprint", seed.KeyID, seed.Fingerprint)
	}
}

// TestHybridHalvesMustBeExactlySeedLen pins the length rule: every producer in
// this package normalizes to exactly SeedLen bytes, so a half of any other
// length means a normalization step was skipped, and it is refused rather than
// silently truncated or padded into the KDF.
func TestHybridHalvesMustBeExactlySeedLen(t *testing.T) {
	for _, n := range []int{0, SeedLen - 1, SeedLen + 1, 2 * SeedLen} {
		qkd := &Seed{Bytes: bytes.Repeat([]byte{0x81}, n), Method: MethodQKD}
		pqc := &Seed{Bytes: bytes.Repeat([]byte{0x82}, SeedLen), Method: MethodPQC}
		_, err := HybridSeed(context.Background(), HybridConfig{}, qkd, pqc)
		if !errors.Is(err, ErrHybridLength) {
			t.Errorf("a %d-byte qkd half: err = %v, want ErrHybridLength", n, err)
		}
		if err != nil && !strings.Contains(err.Error(), fmt.Sprint(n)) {
			t.Errorf("err = %v, want it to name the rejected length", err)
		}
	}
}

// TestHybridRefusesBeforeDeriving pins that a rejected half costs no work and no
// state: a consumed half stays unconsumed, so the caller can still zeroize or
// reuse what it owns after a failed combination.
func TestHybridRefusesBeforeDeriving(t *testing.T) {
	qkd := &Seed{Bytes: bytes.Repeat([]byte{0x91}, SeedLen), Method: MethodQKD}
	pqc := &Seed{Bytes: bytes.Repeat([]byte{0x92}, SeedLen), Method: "wrong"}
	want := append([]byte(nil), qkd.Bytes...)

	if _, err := HybridSeed(context.Background(), HybridConfig{}, qkd, pqc); !errors.Is(err, ErrHybridMethod) {
		t.Fatalf("err = %v, want ErrHybridMethod", err)
	}
	if qkd.Consumed || pqc.Consumed {
		t.Error("a failed combination consumed a half")
	}
	if !bytes.Equal(qkd.Bytes, want) {
		t.Error("a failed combination disturbed the caller's seed material")
	}
}
