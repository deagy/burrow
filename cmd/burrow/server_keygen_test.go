package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestServerKeygen checks the server key files: a 32-byte 0600 seed, a raw
// 32-byte 0644 public key at the default <out>.pub path, a fingerprint-only log
// line, and the --force overwrite guard.
func TestServerKeygen(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "server.key")
	publicPath := seedPath + ".pub"

	stderr := &safeBuffer{}
	err := runContext(context.Background(), []string{"server-keygen", "--out", seedPath},
		strings.NewReader(""), &safeBuffer{}, stderr)
	if err != nil {
		t.Fatalf("server-keygen: %v", err)
	}

	// The default public-key path is <out>.pub.
	if _, err := os.Stat(publicPath); err != nil {
		t.Fatalf("default public key path: %v", err)
	}

	seed := readSeedFile(t, seedPath)
	if len(seed) != ed25519.SeedSize {
		t.Fatalf("server key seed is %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	assertMode(t, seedPath, 0o600)

	publicKey := readSeedFile(t, publicPath)
	if len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("public key is %d raw bytes, want %d", len(publicKey), ed25519.PublicKeySize)
	}
	assertMode(t, publicPath, 0o644)

	wantPublic := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if string(publicKey) != string(wantPublic) {
		t.Errorf("public key does not match the seed: got %x, want %x", publicKey, wantPublic)
	}

	wantFingerprint := sum384Hex(publicKey)
	logged := stderr.String()
	m := regexp.MustCompile(`(?m)^server-key fingerprint=([0-9a-f]{96})\n$`).FindStringSubmatch(logged)
	if m == nil {
		t.Fatalf("the log misses the fingerprint line: %q", logged)
	}
	if m[1] != wantFingerprint {
		t.Errorf("logged fingerprint = %s, want %s", m[1], wantFingerprint)
	}
	assertNoSeedLeak(t, "server-keygen log", stderr.Bytes(), seed)

	// Without --force an existing key pair is refused, and nothing changes.
	beforeSeed := append([]byte(nil), seed...)
	beforePublic := append([]byte(nil), publicKey...)
	err = runContext(context.Background(), []string{"server-keygen", "--out", seedPath},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("server-keygen overwrote an existing key without --force")
	}
	if !strings.Contains(err.Error(), "force") {
		t.Errorf("overwrite error does not mention --force: %v", err)
	}
	if got := readSeedFile(t, seedPath); string(got) != string(beforeSeed) {
		t.Errorf("the seed changed on the refused run: got %x, want %x", got, beforeSeed)
	}
	if got := readSeedFile(t, publicPath); string(got) != string(beforePublic) {
		t.Errorf("the public key changed on the refused run: got %x, want %x", got, beforePublic)
	}

	// With --force the same invocation rewrites both files.
	err = runContext(context.Background(), []string{"server-keygen", "--out", seedPath, "--force"},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err != nil {
		t.Fatalf("server-keygen --force: %v", err)
	}
	seed = readSeedFile(t, seedPath)
	if string(seed) == string(beforeSeed) {
		t.Error("server-keygen --force did not replace the seed")
	}
	assertMode(t, seedPath, 0o600)
	publicKey = readSeedFile(t, publicPath)
	assertMode(t, publicPath, 0o644)
	wantPublic = ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if string(publicKey) != string(wantPublic) {
		t.Errorf("rewritten public key does not match the seed: got %x, want %x", publicKey, wantPublic)
	}

	// An explicit --public-key-file is honoured instead of <out>.pub.
	explicitPublic := filepath.Join(dir, "pinned.pub")
	err = runContext(context.Background(), []string{
		"server-keygen", "--out", filepath.Join(dir, "other.key"), "--public-key-file", explicitPublic,
	}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err != nil {
		t.Fatalf("server-keygen --public-key-file: %v", err)
	}
	assertMode(t, explicitPublic, 0o644)
	if _, err := os.Stat(filepath.Join(dir, "other.key.pub")); !os.IsNotExist(err) {
		t.Errorf("the default path was written next to --public-key-file: %v", err)
	}
}

// TestServerKeyLoad round-trips what server-keygen wrote through the loaders
// and checks the size and missing-file rejections.
func TestServerKeyLoad(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "server.key")
	publicPath := seedPath + ".pub"

	err := runContext(context.Background(), []string{"server-keygen", "--out", seedPath},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err != nil {
		t.Fatalf("server-keygen: %v", err)
	}

	onDiskSeed := readSeedFile(t, seedPath)
	onDiskPublic := readSeedFile(t, publicPath)

	seed, pub, err := loadServerKeySeed(seedPath)
	if err != nil {
		t.Fatalf("loadServerKeySeed: %v", err)
	}
	if string(seed) != string(onDiskSeed) {
		t.Errorf("loaded seed = %x, want %x", seed, onDiskSeed)
	}
	if string(pub) != string(onDiskPublic) {
		t.Errorf("loaded public key = %x, want %x", pub, onDiskPublic)
	}

	loadedPublic, err := loadServerPublicKey(publicPath)
	if err != nil {
		t.Fatalf("loadServerPublicKey: %v", err)
	}
	if string(loadedPublic) != string(onDiskPublic) {
		t.Errorf("loaded pinned public key = %x, want %x", loadedPublic, onDiskPublic)
	}

	for _, size := range []int{31, 33} {
		badSeed := filepath.Join(dir, "bad-seed.key")
		badPublic := filepath.Join(dir, "bad-public.pub")
		if err := os.WriteFile(badSeed, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(badPublic, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
		want := "expected 32 bytes, got " + itoa(size)

		if _, _, err := loadServerKeySeed(badSeed); err == nil {
			t.Errorf("loadServerKeySeed accepted a %d-byte file", size)
		} else {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("loadServerKeySeed error = %v, want %q", err, want)
			}
			if !strings.Contains(err.Error(), badSeed) {
				t.Errorf("loadServerKeySeed error does not name the path: %v", err)
			}
		}
		if _, err := loadServerPublicKey(badPublic); err == nil {
			t.Errorf("loadServerPublicKey accepted a %d-byte file", size)
		} else {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("loadServerPublicKey error = %v, want %q", err, want)
			}
			if !strings.Contains(err.Error(), badPublic) {
				t.Errorf("loadServerPublicKey error does not name the path: %v", err)
			}
		}
	}

	missingSeed := filepath.Join(dir, "gone.key")
	if _, _, err := loadServerKeySeed(missingSeed); err == nil {
		t.Error("loadServerKeySeed accepted a missing file")
	} else if !strings.Contains(err.Error(), missingSeed) {
		t.Errorf("loadServerKeySeed missing-file error does not name the path: %v", err)
	}

	missingPublic := filepath.Join(dir, "gone.pub")
	if _, err := loadServerPublicKey(missingPublic); err == nil {
		t.Error("loadServerPublicKey accepted a missing file")
	} else if !strings.Contains(err.Error(), missingPublic) {
		t.Errorf("loadServerPublicKey missing-file error does not name the path: %v", err)
	}
}

// sum384Hex returns the SHA-384 digest of publicKey as lowercase hex, the same
// fingerprint identity-keygen and server-keygen print.
func sum384Hex(publicKey []byte) string {
	sum := sha512.Sum384(publicKey)
	return hex.EncodeToString(sum[:])
}
