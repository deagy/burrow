package main

// u9_test.go covers the command-layer U9 intakes: a pinned server public key
// file holding any encoding of a small-order point (identity element, the
// all-zero/order-4 point, the order-2 and order-8 points, canonical or
// non-canonical) is refused at load, because ed25519.Verify accepts forged
// signatures under those keys (see auth.ValidatePublicKey).

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadServerPublicKeyRejectsDegenerate(t *testing.T) {
	dir := t.TempDir()
	write := func(name, hexKey string) string {
		t.Helper()
		raw, err := hex.DecodeString(hexKey)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cases := []struct {
		name    string
		hexKey  string
		wantErr string
	}{
		{"identity element",
			"0100000000000000000000000000000000000000000000000000000000000000",
			"identity element"},
		{"identity sign bit",
			"0100000000000000000000000000000000000000000000000000000000000080",
			"identity element"},
		{"identity unreduced p+1",
			"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"identity element"},
		{"identity unreduced p+1 sign",
			"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"identity element"},
		{"all zero",
			"0000000000000000000000000000000000000000000000000000000000000000",
			"all-zero"},
		{"all zero sign bit",
			"0000000000000000000000000000000000000000000000000000000000000080",
			"all-zero"},
		{"all zero unreduced p",
			"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"order 4"},
		{"all zero unreduced p sign",
			"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"order 4"},
		{"order 2 unreduced p-1",
			"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"order 2"},
		{"order 2 unreduced p-1 sign",
			"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"order 2"},
		{"order 8 (canonical small-order point)",
			"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
			"order 8"},
		{"order 8 second y",
			"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
			"order 8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadServerPublicKey(write(tc.name, tc.hexKey))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("loadServerPublicKey error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
	// A real key still loads unchanged.
	_, pub, err := loadServerKeySeed(write("server.seed",
		"1111111111111111111111111111111111111111111111111111111111111111"))
	if err != nil {
		t.Fatalf("loadServerKeySeed: %v", err)
	}
	pinned, err := loadServerPublicKey(write("server.pub", hex.EncodeToString(pub)))
	if err != nil {
		t.Fatalf("loadServerPublicKey: %v", err)
	}
	if !bytes.Equal(pinned, pub) {
		t.Fatalf("pinned key = %x, want %x", pinned, pub)
	}
}
