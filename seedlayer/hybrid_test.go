package seedlayer

import (
	"bytes"
	"context"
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
