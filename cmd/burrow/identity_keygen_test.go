package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// identity_keygen_test.go pins the --force overwrite guard identity-keygen
// gained from server-keygen: a rerun without --force is refused and leaves the
// existing identity byte-identical, the refusal names both the existing path and
// the existing identity's fingerprint, and --force replaces the files.

func TestIdentityKeygenForceGuard(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "alice.key")
	publicPath := filepath.Join(dir, "alice.pub")

	stderr := &safeBuffer{}
	if err := runContext(context.Background(), []string{
		"identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", publicPath,
	}, strings.NewReader(""), &safeBuffer{}, stderr); err != nil {
		t.Fatalf("identity-keygen: %v", err)
	}

	firstSeed := readSeedFile(t, seedPath)
	firstPub := readSeedFile(t, publicPath)
	assertMode(t, seedPath, 0o600)
	assertMode(t, publicPath, 0o644)

	// The fingerprint the existing identity prints, derived from its on-disk
	// seed: the guard's refusal must name this value.
	wantFP := sum384Hex(ed25519.NewKeyFromSeed(firstSeed).Public().(ed25519.PublicKey))

	// A rerun without --force is refused and changes nothing.
	err := runContext(context.Background(), []string{
		"identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", publicPath,
	}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("identity-keygen overwrote an existing identity without --force")
	}
	msg := err.Error()
	if !strings.Contains(msg, "force") {
		t.Errorf("refusal does not mention --force: %v", err)
	}
	if !strings.Contains(msg, seedPath) {
		t.Errorf("refusal does not name the existing path %q: %v", seedPath, err)
	}
	if !strings.Contains(msg, wantFP) {
		t.Errorf("refusal does not name the existing fingerprint %s: %v", wantFP, err)
	}
	if got := readSeedFile(t, seedPath); string(got) != string(firstSeed) {
		t.Errorf("the seed changed on the refused run: got %x, want %x", got, firstSeed)
	}
	if got := readSeedFile(t, publicPath); string(got) != string(firstPub) {
		t.Errorf("the public key changed on the refused run: got %x, want %x", got, firstPub)
	}

	// With --force the same invocation rewrites both files at the right modes.
	if err := runContext(context.Background(), []string{
		"identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", publicPath, "--force",
	}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{}); err != nil {
		t.Fatalf("identity-keygen --force: %v", err)
	}
	newSeed := readSeedFile(t, seedPath)
	if string(newSeed) == string(firstSeed) {
		t.Error("identity-keygen --force did not replace the seed")
	}
	assertMode(t, seedPath, 0o600)
	newPub := readSeedFile(t, publicPath)
	if string(newPub) == string(firstPub) {
		t.Error("identity-keygen --force did not replace the public key")
	}
	assertMode(t, publicPath, 0o644)
	wantHex := hex.EncodeToString(ed25519.NewKeyFromSeed(newSeed).Public().(ed25519.PublicKey))
	if string(newPub) != wantHex {
		t.Errorf("the rewritten public key = %q, want the hex of the seed's public key %q", newPub, wantHex)
	}
}

// TestIdentityKeygenGuardNamesPublicPath pins that when only the public target
// exists the guard still refuses and names that path (no private seed is
// present to derive a fingerprint from, so the generic refusal is correct).
func TestIdentityKeygenGuardNamesPublicPath(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "alice.key")
	publicPath := filepath.Join(dir, "alice.pub")
	if err := os.WriteFile(publicPath, []byte("deadbeef"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := runContext(context.Background(), []string{
		"identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", publicPath,
	}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), publicPath) {
		t.Fatalf("err = %v, want it to name the existing public path %q", err, publicPath)
	}
	// The private seed must not have been created by the refused run.
	if _, statErr := os.Stat(seedPath); !os.IsNotExist(statErr) {
		t.Errorf("the refused run created a private seed: %v", statErr)
	}
}
