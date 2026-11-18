package main

// u9_test.go covers the command-layer U9 intakes: a pinned server public key
// file holding the identity element or the all-zero encoding is refused at
// load, because ed25519.Verify accepts forged signatures under those keys
// (see auth.ValidatePublicKey).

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
		{"all zero",
			"0000000000000000000000000000000000000000000000000000000000000000",
			"all-zero"},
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
