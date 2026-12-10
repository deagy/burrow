package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/hex"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/testutil"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/seedlayer"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestServerKeygen checks the server key files: a 32-byte 0600 master seed, the
// derived v4 identity element as 32 raw 0644 bytes at the default <out>.pub
// path, a bundle-fingerprint-only log line, and the --force overwrite guard.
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

	// The .pub file carries the Ed25519 element of the bundle the daemon
	// will present: the last 32 bytes of auth.ExportClientBundle(seed).
	bundle, err := auth.ExportClientBundle(seed)
	if err != nil {
		t.Fatalf("derive bundle: %v", err)
	}
	wantPublic := bundle[len(bundle)-ed25519.PublicKeySize:]
	if string(publicKey) != string(wantPublic) {
		t.Errorf("public key does not match the seed: got %x, want %x", publicKey, wantPublic)
	}

	wantFingerprint := sum384Hex(bundle)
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
	bundle, err = auth.ExportClientBundle(seed)
	if err != nil {
		t.Fatalf("derive rewritten bundle: %v", err)
	}
	wantPublic = bundle[len(bundle)-ed25519.PublicKeySize:]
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

	seed, bundle, err := runner.LoadServerKeySeed(seedPath)
	if err != nil {
		t.Fatalf("runner.LoadServerKeySeed: %v", err)
	}
	if string(seed) != string(onDiskSeed) {
		t.Errorf("loaded seed = %x, want %x", seed, onDiskSeed)
	}
	if string(bundle[len(bundle)-len(onDiskPublic):]) != string(onDiskPublic) {
		t.Errorf("loaded bundle element = %x, want %x", bundle[len(bundle)-len(onDiskPublic):], onDiskPublic)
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

		if _, _, err := runner.LoadServerKeySeed(badSeed); err == nil {
			t.Errorf("runner.LoadServerKeySeed accepted a %d-byte file", size)
		} else {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("runner.LoadServerKeySeed error = %v, want %q", err, want)
			}
			if !strings.Contains(err.Error(), badSeed) {
				t.Errorf("runner.LoadServerKeySeed error does not name the path: %v", err)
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
	if _, _, err := runner.LoadServerKeySeed(missingSeed); err == nil {
		t.Error("runner.LoadServerKeySeed accepted a missing file")
	} else if !strings.Contains(err.Error(), missingSeed) {
		t.Errorf("runner.LoadServerKeySeed missing-file error does not name the path: %v", err)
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

// keygen_test.go pins the --force overwrite guard identity-keygen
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
	// master seed: the guard's refusal must name this value — the SHA-384 of
	// the published v4 identity bundle.
	bundle, err := auth.ExportClientBundle(firstSeed)
	if err != nil {
		t.Fatalf("derive identity bundle: %v", err)
	}
	wantFP := sum384Hex(bundle)

	// A rerun without --force is refused and changes nothing.
	err = runContext(context.Background(), []string{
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
	forceBundle, err := auth.ExportClientBundle(newSeed)
	if err != nil {
		t.Fatalf("derive identity bundle: %v", err)
	}
	wantHex := hex.EncodeToString(forceBundle)
	if string(newPub) != wantHex {
		t.Errorf("the rewritten public key = %q, want the hex of the identity bundle (%d bytes) %q…", newPub, len(forceBundle), wantHex[:64])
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

// keygen_test.go pins the destination-collision fix:
// a keygen or seed-source run whose destinations collide is refused
// before anything is generated, fetched, or published, and plain keygen no
// longer replaces an existing ML-KEM keypair without --force. Every refusal is
// checked for both halves of the contract: the retained bytes of what was
// almost clobbered, and the exit status.

// dirEntries returns the sorted names of the entries in dir, so a test can
// assert a refused run created nothing at all.
func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// refuseOK checks the shape of a collision or overwrite refusal: an error, the
// exit status the CLI exits with, and a message naming the offending paths.
func refuseOK(t *testing.T, err error, wantSubstrings ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("run was accepted, want refusal (%s)", strings.Join(wantSubstrings, ", "))
	}
	if got := exitCode(err); got != 1 {
		t.Errorf("exit code for refusal = %d, want 1 (%v)", got, err)
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not mention %q", err, want)
		}
	}
}

// TestServerKeygenRefusesCollidingDestinations pins the collision rule for server-keygen: the
// private seed and the public key must be two different files, even under
// --force, or the public write replaces the seed it just published and the
// daemon later reads 32 public bytes as its private seed.
func TestServerKeygenRefusesCollidingDestinations(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "server.key")
	publicPath := seedPath + ".pub"

	if err := run([]string{"server-keygen", "--out", seedPath},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{}); err != nil {
		t.Fatalf("setup server-keygen: %v", err)
	}
	beforeSeed := append([]byte(nil), readSeedFile(t, seedPath)...)
	beforePublic := append([]byte(nil), readSeedFile(t, publicPath)...)
	_, oldPub, err := runner.LoadServerKeySeed(seedPath)
	if err != nil {
		t.Fatalf("runner.LoadServerKeySeed after setup: %v", err)
	}

	t.Run("explicit --public-key-file equal to --out under --force", func(t *testing.T) {
		// This is the exact clobber: --force skips the overwrite guard, so
		// without the collision guard server.key ends up holding the public key.
		err := run([]string{"server-keygen", "--out", seedPath, "--public-key-file", seedPath, "--force"},
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		refuseOK(t, err, "--out", "--public-key-file", "same file")
		if got := readSeedFile(t, seedPath); !bytes.Equal(got, beforeSeed) {
			t.Errorf("the private seed changed: got %x, want %x", got, beforeSeed)
		}
		if got := readSeedFile(t, publicPath); !bytes.Equal(got, beforePublic) {
			t.Errorf("the public key changed: got %x, want %x", got, beforePublic)
		}
		// The regression this fixes: server.key readable as public bytes at
		// 0644, which runner.LoadServerKeySeed accepts as a private seed.
		assertMode(t, seedPath, 0o600)
		if len(readSeedFile(t, seedPath)) != ed25519.SeedSize {
			t.Fatalf("private seed is no longer %d bytes", ed25519.SeedSize)
		}
		_, pub, err := runner.LoadServerKeySeed(seedPath)
		if err != nil {
			t.Fatalf("the refused run broke the daemon's seed file: %v", err)
		}
		if !bytes.Equal(pub, oldPub) {
			t.Errorf("seed now derives %x, want %x", pub, oldPub)
		}
	})

	t.Run("default <out>.pub target aliased to --out by a symlink", func(t *testing.T) {
		linkDir := t.TempDir()
		linkSeed := filepath.Join(linkDir, "server.key")
		if err := os.WriteFile(linkSeed, beforeSeed, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(linkSeed, linkSeed+".pub"); err != nil {
			t.Fatal(err)
		}
		// Two different cleaned paths, one inode: the Clean check alone misses
		// it, os.SameFile catches it.
		err := run([]string{"server-keygen", "--out", linkSeed, "--force"},
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		refuseOK(t, err, "--out", "<out>.pub", "same file")
		if got := readSeedFile(t, linkSeed); !bytes.Equal(got, beforeSeed) {
			t.Errorf("the seed behind the alias changed: got %x, want %x", got, beforeSeed)
		}
	})

	t.Run("spelling-equivalent paths", func(t *testing.T) {
		err := run([]string{"server-keygen", "--out", seedPath,
			"--public-key-file", dir + "/./server.key"},
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		refuseOK(t, err, "same file")
	})

	t.Run("fresh collision writes nothing at all", func(t *testing.T) {
		fresh := t.TempDir()
		target := filepath.Join(fresh, "server.key")
		err := run([]string{"server-keygen", "--out", target, "--public-key-file", target},
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		refuseOK(t, err, "same file")
		if names := dirEntries(t, fresh); len(names) != 0 {
			t.Errorf("the refused run wrote %v, want nothing", names)
		}
	})

	t.Run("distinct destinations still work", func(t *testing.T) {
		err := run([]string{"server-keygen", "--out", filepath.Join(dir, "other.key")},
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err != nil {
			t.Fatalf("server-keygen on distinct paths: %v", err)
		}
	})

	// --force rotation over two genuinely different files still rotates, which
	// is what the guard must not break.
	if err := run([]string{"server-keygen", "--out", seedPath, "--force"},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{}); err != nil {
		t.Fatalf("server-keygen --force rotation: %v", err)
	}
	if got := readSeedFile(t, seedPath); bytes.Equal(got, beforeSeed) {
		t.Error("--force rotation did not replace the seed")
	}
	assertMode(t, seedPath, 0o600)
}

// TestIdentityKeygenRefusesCollidingDestinations pins the collision rule for identity-keygen,
// whose private seed and hex public key are both required flags.
func TestIdentityKeygenRefusesCollidingDestinations(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "alice.key")
	publicPath := filepath.Join(dir, "alice.pub")

	runIdentity := func(args ...string) error {
		return run(append([]string{"identity-keygen", "--id", "alice"}, args...),
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	}
	if err := runIdentity("--out", seedPath, "--public-key-file", publicPath); err != nil {
		t.Fatalf("setup identity-keygen: %v", err)
	}
	beforeSeed := append([]byte(nil), readSeedFile(t, seedPath)...)
	beforePublic := append([]byte(nil), readSeedFile(t, publicPath)...)

	cases := []struct {
		name string
		args []string
	}{
		{"key equal to pub, no force", []string{"--out", seedPath, "--public-key-file", seedPath}},
		{"key equal to pub, with force", []string{"--out", seedPath, "--public-key-file", seedPath, "--force"}},
		{"spelling-equivalent paths", []string{"--out", seedPath,
			"--public-key-file", dir + "/./alice.key", "--force"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := runIdentity(tc.args...)
			refuseOK(t, err, "--out", "--public-key-file", "same file")
			if got := readSeedFile(t, seedPath); !bytes.Equal(got, beforeSeed) {
				t.Errorf("the private seed changed: got %x, want %x", got, beforeSeed)
			}
			if got := readSeedFile(t, publicPath); !bytes.Equal(got, beforePublic) {
				t.Errorf("the public key changed: got %x, want %x", got, beforePublic)
			}
			assertMode(t, seedPath, 0o600)
		})
	}

	t.Run("pub aliased to the key by a symlink", func(t *testing.T) {
		linkDir := t.TempDir()
		linkSeed := filepath.Join(linkDir, "alice.key")
		if err := os.WriteFile(linkSeed, beforeSeed, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(linkSeed, filepath.Join(linkDir, "alice.pub")); err != nil {
			t.Fatal(err)
		}
		err := runIdentity("--out", linkSeed,
			"--public-key-file", filepath.Join(linkDir, "alice.pub"), "--force")
		refuseOK(t, err, "same file")
		if got := readSeedFile(t, linkSeed); !bytes.Equal(got, beforeSeed) {
			t.Errorf("the seed behind the alias changed: got %x, want %x", got, beforeSeed)
		}
	})

	t.Run("fresh collision writes nothing at all", func(t *testing.T) {
		fresh := t.TempDir()
		target := filepath.Join(fresh, "bob.key")
		err := runIdentity("--out", target, "--public-key-file", target)
		refuseOK(t, err, "same file")
		if names := dirEntries(t, fresh); len(names) != 0 {
			t.Errorf("the refused run wrote %v, want nothing", names)
		}
	})

	t.Run("distinct destinations still rotate under --force", func(t *testing.T) {
		if err := runIdentity("--out", seedPath, "--public-key-file", publicPath, "--force"); err != nil {
			t.Fatalf("identity-keygen --force rotation: %v", err)
		}
		if got := readSeedFile(t, seedPath); bytes.Equal(got, beforeSeed) {
			t.Error("--force rotation did not replace the seed")
		}
	})
}

// TestKeygenForceGuardAndCollisions pins the force guard for plain keygen: a rerun no
// longer replaces an existing ML-KEM keypair behind the operator's back, and
// two destinations naming one file are refused before the keypair is generated.
func TestKeygenForceGuardAndCollisions(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")

	runKeygenRun := func(args ...string) error {
		return run(append([]string{"keygen"}, args...), strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	}
	if err := runKeygenRun("--private-key-file", private, "--public-key-file", public); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	beforePrivate := append([]byte(nil), mustReadFile(t, private)...)
	beforePublic := append([]byte(nil), mustReadFile(t, public)...)

	t.Run("rerun without --force keeps the keypair", func(t *testing.T) {
		err := runKeygenRun("--private-key-file", private, "--public-key-file", public)
		// The silent replace this refuses is what breaks every pinned peer:
		// the public key changes under a fingerprint pin.
		refuseOK(t, err, "already exists", "force")
		if got := mustReadFile(t, private); !bytes.Equal(got, beforePrivate) {
			t.Error("the private key changed on the refused rerun")
		}
		if got := mustReadFile(t, public); !bytes.Equal(got, beforePublic) {
			t.Error("the public key changed on the refused rerun")
		}
		assertMode(t, private, 0o600)
		assertMode(t, public, 0o644)
	})

	t.Run("rerun with --force replaces the keypair", func(t *testing.T) {
		err := runKeygenRun("--private-key-file", private, "--public-key-file", public, "--force")
		if err != nil {
			t.Fatalf("keygen --force: %v", err)
		}
		if got := mustReadFile(t, private); bytes.Equal(got, beforePrivate) {
			t.Error("keygen --force did not replace the private key")
		}
		assertMode(t, private, 0o600)
		assertMode(t, public, 0o644)
	})

	t.Run("colliding destinations refuse before any write", func(t *testing.T) {
		cases := []struct {
			name  string
			args  []string
			force bool
		}{
			{"private equal to public", nil, false},
			{"private equal to public, with force", nil, true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fresh := t.TempDir()
				target := filepath.Join(fresh, "one.keypair")
				args := []string{"--private-key-file", target, "--public-key-file", target}
				if tc.force {
					args = append(args, "--force")
				}
				err := runKeygenRun(args...)
				refuseOK(t, err, "--private-key-file", "--public-key-file", "same file")
				if names := dirEntries(t, fresh); len(names) != 0 {
					t.Errorf("the refused run wrote %v, want nothing", names)
				}
			})
		}

		t.Run("spelling-equivalent paths", func(t *testing.T) {
			fresh := t.TempDir()
			target := filepath.Join(fresh, "one.keypair")
			err := runKeygenRun("--private-key-file", target,
				"--public-key-file", fresh+"/./one.keypair")
			refuseOK(t, err, "same file")
			if names := dirEntries(t, fresh); len(names) != 0 {
				t.Errorf("the refused run wrote %v, want nothing", names)
			}
		})

		t.Run("public aliased to the private key by a symlink", func(t *testing.T) {
			linkDir := t.TempDir()
			linkPrivate := filepath.Join(linkDir, "server.private")
			linkPublic := filepath.Join(linkDir, "server.public")
			if err := os.WriteFile(linkPrivate, beforePrivate, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(linkPrivate, linkPublic); err != nil {
				t.Fatal(err)
			}
			err := runKeygenRun("--private-key-file", linkPrivate, "--public-key-file", linkPublic, "--force")
			refuseOK(t, err, "same file")
			if got := mustReadFile(t, linkPrivate); !bytes.Equal(got, beforePrivate) {
				t.Errorf("the private key behind the alias changed: got %x, want %x", got, beforePrivate)
			}
		})
	})

	// The --force flag is documented in help, in the same shape as the other
	// keygens, so an operator can find the escape hatch.
	var help bytes.Buffer
	if err := run([]string{"keygen", "--help"}, strings.NewReader(""), &safeBuffer{}, &help); err == nil {
		t.Fatalf("keygen --help = %v, want flag.ErrHelp", err)
	}
	if !strings.Contains(help.String(), "--force") {
		t.Errorf("keygen help missing --force:\n%s", help.String())
	}
}

// TestSeedSourceRefusesCollidingDestinations pins the collision rule for seed-source:
// --out and --evidence-file may not name a file the same run reads or writes,
// and the refusal happens before the fetch, so it also proves the KME is not
// reached and no file is truncated.
func TestSeedSourceRefusesCollidingDestinations(t *testing.T) {
	// A syntactically valid 96-hex-char (SHA-384) pin; the guard fires long
	// before the pin is ever compared.
	fingerprint := strings.Repeat("ab", 48)
	// An unroutable loopback endpoint: reaching the KME at all would mean the
	// guard ran too late, and the failure is immediate rather than a timeout.
	const deadKME = "http://127.0.0.1:1"

	cases := []struct {
		name    string
		args    []string
		wantSub []string
	}{
		{
			name:    "qkd: --out equal to --evidence-file",
			args:    []string{"--source", "qkd", "--kme-url", deadKME, "--peer-sae", "enc-b", "--out", "SEED", "--evidence-file", "SEED"},
			wantSub: []string{"--out", "--evidence-file", "same file"},
		},
		{
			name:    "qkd: spelling-equivalent --out and --evidence-file",
			args:    []string{"--source", "qkd", "--kme-url", deadKME, "--peer-sae", "enc-b", "--out", "SEED", "--evidence-file", "SEED_DOTTED"},
			wantSub: []string{"same file"},
		},
		{
			name:    "pqc client: --out equal to --ciphertext-file it writes",
			args:    []string{"--source", "pqc", "--role", "client", "--public-key-file", "PUB", "--fingerprint", fingerprint, "--out", "CT", "--ciphertext-file", "CT"},
			wantSub: []string{"--out", "--ciphertext-file", "same file"},
		},
		{
			name:    "pqc client: --out equal to --public-key-file it reads",
			args:    []string{"--source", "pqc", "--role", "client", "--public-key-file", "SEED", "--fingerprint", fingerprint, "--ciphertext-file", "CT", "--out", "SEED"},
			wantSub: []string{"--out", "--public-key-file", "same file"},
		},
		{
			name:    "pqc server: --out equal to --private-key-file it reads",
			args:    []string{"--source", "pqc", "--role", "server", "--private-key-file", "SEED", "--ciphertext-file", "CT", "--out", "SEED"},
			wantSub: []string{"--out", "--private-key-file", "same file"},
		},
		{
			name:    "pqc server: --out equal to --ciphertext-file it reads",
			args:    []string{"--source", "pqc", "--role", "server", "--private-key-file", "PRIV", "--ciphertext-file", "SEED", "--out", "SEED"},
			wantSub: []string{"--out", "--ciphertext-file", "same file"},
		},
		{
			name: "hybrid server: --evidence-file equal to --private-key-file it reads",
			args: []string{"--source", "hybrid", "--kme-url", deadKME, "--peer-sae", "enc-b", "--role", "server",
				"--private-key-file", "PRIV", "--ciphertext-file", "CT", "--out", "SEED", "--evidence-file", "PRIV"},
			wantSub: []string{"--evidence-file", "--private-key-file", "same file"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			// The placeholder names below resolve inside the temp dir, so the
			// collision is real on disk while the case table stays readable.
			// SEED_DOTTED is the same file spelled through ".", which only the
			// filepath.Clean comparison catches.
			resolve := func(arg string) string {
				switch arg {
				case "SEED":
					return filepath.Join(dir, "seed")
				case "SEED_DOTTED":
					// Built by concatenation: filepath.Join would clean the "."
					// away and turn this back into the plain SEED spelling.
					return dir + "/./seed"
				case "CT":
					return filepath.Join(dir, "client.ct")
				case "PRIV":
					return filepath.Join(dir, "server.private")
				case "PUB":
					return filepath.Join(dir, "server.public")
				}
				return arg
			}
			args := append([]string{"seed-source", "--timeout", "1s"}, tc.args...)
			for i, arg := range args {
				args[i] = resolve(arg)
			}
			// The inputs deliberately do not exist: a guard that ran after the
			// fetch would report a missing-file or KME error instead.
			err := run(args, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
			refuseOK(t, err, tc.wantSub...)
			if names := dirEntries(t, dir); len(names) != 0 {
				t.Errorf("the refused run wrote %v, want nothing", names)
			}
		})
	}

	t.Run("a flag the role never reads is not a collision", func(t *testing.T) {
		// The pqc server role never opens --public-key-file, so pointing it at
		// --out must not refuse; the run fails later, on the missing private
		// key, which is the pre-existing behavior.
		dir := t.TempDir()
		out := filepath.Join(dir, "seed")
		err := run([]string{"seed-source", "--source", "pqc", "--role", "server",
			"--private-key-file", filepath.Join(dir, "server.private"),
			"--ciphertext-file", filepath.Join(dir, "client.ct"),
			"--public-key-file", out, "--out", out,
		}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil {
			t.Fatal("seed-source accepted a missing private key")
		}
		if strings.Contains(err.Error(), "same file") {
			t.Errorf("the unread --public-key-file was treated as a destination: %v", err)
		}
	})

	t.Run("--evidence-file aliased to --out by a symlink", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "seed")
		evidence := filepath.Join(dir, "evidence.json")
		seedBytes := bytes.Repeat([]byte{0x11}, 32)
		if err := os.WriteFile(out, seedBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(out, evidence); err != nil {
			t.Fatal(err)
		}
		err := run([]string{"seed-source", "--source", "qkd", "--kme-url", deadKME,
			"--peer-sae", "enc-b", "--out", out, "--evidence-file", evidence, "--timeout", "1s"},
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		refuseOK(t, err, "same file")
		// The evidence write is open(O_TRUNC): without the guard the seed file
		// behind the alias would be truncated before the fetch even happened.
		if got := mustReadFile(t, out); !bytes.Equal(got, seedBytes) {
			t.Errorf("the seed behind the evidence alias changed: got %x, want %x", got, seedBytes)
		}
	})

	t.Run("distinct destinations still derive and publish", func(t *testing.T) {
		mock := newMockETSIServer(t, bytes.Repeat([]byte{0xA5}, 32), "1b4e28ba-2fa1-4d1d-883f-8b9f6b3a1f6c")
		dir := t.TempDir()
		out := filepath.Join(dir, "seed")
		evidence := filepath.Join(dir, "evidence.json")
		var stderr bytes.Buffer
		err := runContext(context.Background(), []string{"seed-source",
			"--source", "qkd", "--kme-url", mock.URL, "--insecure-http",
			"--sae", "enc-a", "--peer-sae", "enc-b", "--out", out, "--evidence-file", evidence,
		}, strings.NewReader(""), &safeBuffer{}, &stderr)
		if err != nil {
			t.Fatalf("seed-source on distinct paths: %v", err)
		}
		if got := readSeedFile(t, out); len(got) != 32 {
			t.Fatalf("seed length = %d, want 32", len(got))
		}
		assertMode(t, out, 0o600)
		if rec := readEvidence(t, evidence); rec.Source != "qkd" {
			t.Errorf("evidence source = %q, want qkd", rec.Source)
		}
	})
}

// TestRefuseCollidingDestinations pins the shared guard's own semantics:
// clean-path equality, inode equality through a symlink, empty paths ignored,
// and distinct files accepted.
func TestRefuseCollidingDestinations(t *testing.T) {
	dir := t.TempDir()
	one := filepath.Join(dir, "one")
	two := filepath.Join(dir, "two")
	if err := os.WriteFile(one, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(two, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(one, link); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")

	cases := []struct {
		name    string
		a, b    string
		collide bool
	}{
		{"identical path", one, one, true},
		{"clean-equivalent path", one, dir + "/./one", true},
		{"symlink alias", one, link, true},
		{"distinct existing files", one, two, false},
		{"one side missing", one, missing, false},
		{"both missing", missing, filepath.Join(dir, "also-missing"), false},
		{"empty destination is not a destination", one, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := refuseCollidingDestinations(
				destination{label: "--a", path: tc.a},
				destination{label: "--b", path: tc.b},
			)
			switch {
			case tc.collide && err == nil:
				t.Errorf("accepted %q and %q, want refusal", tc.a, tc.b)
			case !tc.collide && err != nil:
				t.Errorf("refused %q and %q: %v", tc.a, tc.b, err)
			}
		})
	}
}

// mustReadFile reads a file or fails the test.
func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

// Keypair staging pins: the
// server-keygen and identity-keygen paths publish two files in sequence.
// Each publish is atomic, but a failure of the SECOND publish used to leave
// the first file already replaced — a keypair no peer pins and no operator
// chose. The staged pair now goes back exactly as it was: prior bytes
// restored when the run replaced a file, the new file removed when the run
// created it.
//
// The fault injection is a non-empty DIRECTORY at the second publish's
// target: the atomic publish cannot link or rename over it (EEXIST /
// ENOTEMPTY even for root), and everything before it succeeds. Permission
// bits cannot be the fault here — these tests also run under root, where
// 0555 directories are still writable.

// blockPublishTarget makes path an un-replaceable target: a non-empty directory
// at the path, so the run can neither link nor rename the final file into
// place. Returns the path of the occupant file inside, used to prove the
// refused run left the blocked target itself untouched.
func blockPublishTarget(t *testing.T, path string) string {
	t.Helper()
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	occupant := filepath.Join(path, "occupant")
	if err := os.WriteFile(occupant, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return occupant
}

// runPQCKeygen drives the library keygen directly (the cmd wrapper only adds
// flag parsing around this one call). Force is set because the callers pin the
// REPLACE/rollback paths: replacing an existing target requires force since the
// publish link-refuses without it.
func runPQCKeygen(priv, pub string) (string, string, error) {
	return seedlayer.PQCKeygen(seedlayer.PQCConfig{
		PrivateKeyFile: priv,
		PublicKeyFile:  pub,
		Force:          true,
	})
}

func TestServerKeygenRollsBackPairOnPublicFailure(t *testing.T) {
	t.Run("existing pair is restored", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "server.key")
		pub := filepath.Join(dir, "server.pub")
		if err := os.WriteFile(out, []byte("OLD-SEED"), 0o600); err != nil {
			t.Fatal(err)
		}
		// The public target exists (old content) and then is replaced by the
		// blocking directory: --force is what lets the run attempt the
		// publish at all.
		if err := os.WriteFile(pub, []byte("OLD-PUB"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(pub); err != nil {
			t.Fatal(err)
		}
		occupant := blockPublishTarget(t, pub)

		err := run([]string{"server-keygen", "--out", out, "--public-key-file", pub, "--force"},
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil || !strings.Contains(err.Error(), "write public key") {
			t.Fatalf("server-keygen with a failing public publish = %v, want the write failure", err)
		}
		if got := mustReadFile(t, out); !bytes.Equal(got, []byte("OLD-SEED")) {
			t.Errorf("the private seed was left replaced: %q, want OLD-SEED", got)
		}
		if _, err := os.Stat(occupant); err != nil {
			t.Errorf("the refused run disturbed the blocked public target: %v", err)
		}
	})

	t.Run("a created seed is removed", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "server.key")
		pub := filepath.Join(dir, "server.pub")
		blockPublishTarget(t, pub)

		err := run([]string{"server-keygen", "--out", out, "--public-key-file", pub, "--force"},
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil || !strings.Contains(err.Error(), "write public key") {
			t.Fatalf("server-keygen with a failing public publish = %v, want the write failure", err)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("the refused run left a new private seed behind: %v", err)
		}
	})
}

func TestIdentityKeygenRollsBackPairOnPublicFailure(t *testing.T) {
	t.Run("existing pair is restored", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "alice.key")
		pub := filepath.Join(dir, "alice.pub")
		if err := os.WriteFile(out, []byte("OLD-SEED"), 0o600); err != nil {
			t.Fatal(err)
		}
		occupant := blockPublishTarget(t, pub)

		err := run([]string{"identity-keygen", "--id", "alice", "--out", out,
			"--public-key-file", pub, "--force"},
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil || !strings.Contains(err.Error(), "write public key") {
			t.Fatalf("identity-keygen with a failing public publish = %v, want the write failure", err)
		}
		if got := mustReadFile(t, out); !bytes.Equal(got, []byte("OLD-SEED")) {
			t.Errorf("the identity seed was left replaced: %q, want OLD-SEED", got)
		}
		if _, err := os.Stat(occupant); err != nil {
			t.Errorf("the refused run disturbed the blocked public target: %v", err)
		}
	})

	t.Run("a created seed is removed", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "alice.key")
		pub := filepath.Join(dir, "alice.pub")
		blockPublishTarget(t, pub)

		err := run([]string{"identity-keygen", "--id", "alice", "--out", out,
			"--public-key-file", pub, "--force"},
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil || !strings.Contains(err.Error(), "write public key") {
			t.Fatalf("identity-keygen with a failing public publish = %v, want the write failure", err)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("the refused run left a new identity seed behind: %v", err)
		}
	})
}

// TestPQCKeygenRollsBackPublicOnPrivateFailure covers the third keygen
// (seedlayer.PQCKeygen, publish order public-then-private), which had the
// window mirrored: only a CREATED public file was removed, so a replaced
// pair could end up with this run's new public key beside the old private
// key. Both branches are pinned: restore of the captured prior content, and
// removal when this run created the file.
func TestPQCKeygenRollsBackPublicOnPrivateFailure(t *testing.T) {
	t.Run("existing public is restored", func(t *testing.T) {
		dir := t.TempDir()
		priv := filepath.Join(dir, "server.private")
		pub := filepath.Join(dir, "server.public")
		if err := os.WriteFile(pub, []byte("OLD-PUBLIC"), 0o644); err != nil {
			t.Fatal(err)
		}
		blockPublishTarget(t, priv)

		_, _, err := runPQCKeygen(priv, pub)
		if err == nil || !strings.Contains(err.Error(), "write private key") {
			t.Fatalf("PQCKeygen with a failing private publish = %v, want the write failure", err)
		}
		if got := mustReadFile(t, pub); !bytes.Equal(got, []byte("OLD-PUBLIC")) {
			t.Errorf("the public key was left replaced: %q, want OLD-PUBLIC", got)
		}
	})

	t.Run("a created public is removed", func(t *testing.T) {
		dir := t.TempDir()
		priv := filepath.Join(dir, "server.private")
		pub := filepath.Join(dir, "server.public")
		blockPublishTarget(t, priv)

		_, _, err := runPQCKeygen(priv, pub)
		if err == nil || !strings.Contains(err.Error(), "write private key") {
			t.Fatalf("PQCKeygen with a failing private publish = %v, want the write failure", err)
		}
		if _, err := os.Stat(pub); !os.IsNotExist(err) {
			t.Errorf("the run left its own new public key beside a failed private key: %v", err)
		}
	})
}

// pubkey_test.go is the independent derivation behind the small-order fix to
// auth.ValidatePublicKey: the small-order blocklist is verified against the
// curve itself using math/big only (affine group law over the Edwards curve),
// not against remembered constants. It also pins the end-to-end consequence:
// a key-ring entry holding a non-canonical identity encoding (01…80) is
// refused at ring parse, where the pre-fix exact-match list let it through.

var (
	// xfixP is the field prime 2^255 - 19.
	xfixP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// xfixL is the base-point order l = 2^252 + 27742317777372353535851937790883648493.
	xfixL, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	// xfixD is the curve parameter d = -121665/121666 mod p.
	xfixD = func() *big.Int {
		num := new(big.Int).Neg(big.NewInt(121665))
		den := new(big.Int).ModInverse(big.NewInt(121666), xfixP)
		return new(big.Int).Mod(new(big.Int).Mul(num, den), xfixP)
	}()
)

// xfixPt is an affine point of -x^2 + y^2 = 1 + d x^2 y^2. The identity is
// (0, 1); negation is (x, y) -> (-x, y).
type xfixPt struct{ x, y *big.Int }

func xfixIdentity() xfixPt { return xfixPt{big.NewInt(0), big.NewInt(1)} }

func xfixIsIdentity(P xfixPt) bool {
	return P.x.Sign() == 0 && P.y.Cmp(big.NewInt(1)) == 0
}

func xfixMod(v *big.Int) *big.Int { return new(big.Int).Mod(v, xfixP) }

// xfixAdd is the complete twisted-Edwards addition law for a = -1: the
// denominators never vanish on this curve, so affine + affine stays affine.
func xfixAdd(P, Q xfixPt) xfixPt {
	x1, y1, x2, y2 := P.x, P.y, Q.x, Q.y
	u := xfixMod(new(big.Int).Add(new(big.Int).Mul(x1, y2), new(big.Int).Mul(y1, x2)))
	v := xfixMod(new(big.Int).Add(new(big.Int).Mul(y1, y2), new(big.Int).Mul(x1, x2)))
	dxxyy := xfixMod(new(big.Int).Mul(new(big.Int).Mul(new(big.Int).Mul(xfixD, x1), x2),
		new(big.Int).Mul(y1, y2)))
	d1 := xfixMod(new(big.Int).Add(big.NewInt(1), dxxyy))
	d2 := xfixMod(new(big.Int).Sub(big.NewInt(1), dxxyy))
	x3 := xfixMod(new(big.Int).Mul(u, new(big.Int).ModInverse(d1, xfixP)))
	y3 := xfixMod(new(big.Int).Mul(v, new(big.Int).ModInverse(d2, xfixP)))
	return xfixPt{x3, y3}
}

func xfixMul(P xfixPt, k *big.Int) xfixPt {
	R := xfixIdentity()
	Q := P
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			R = xfixAdd(R, Q)
		}
		Q = xfixAdd(Q, Q)
	}
	return R
}

// xfixSqrt returns a square root of a mod p (p = 5 mod 8), or nil.
func xfixSqrt(a *big.Int) *big.Int {
	if a.Sign() == 0 {
		return big.NewInt(0)
	}
	e := new(big.Int).Add(xfixP, big.NewInt(3))
	x := new(big.Int).Exp(a, e.Rsh(e, 3), xfixP)
	if new(big.Int).Exp(x, big.NewInt(2), xfixP).Cmp(a) != 0 {
		i := new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(xfixP, big.NewInt(1)), 2), xfixP)
		x = xfixMod(new(big.Int).Mul(x, i))
		if new(big.Int).Exp(x, big.NewInt(2), xfixP).Cmp(a) != 0 {
			return nil
		}
	}
	return x
}

// xfixDecode reduces a public-key encoding the way Go's verifier does: the
// little-endian y with the sign bit of byte 31 masked off is reduced mod p,
// and x is recovered from x^2 = (y^2 - 1) / (d y^2 + 1). The sign choice is
// irrelevant to point order (it selects x vs -x), so it is ignored here.
func xfixDecode(b []byte) (xfixPt, bool) {
	y := xfixMod(xfixMaskedY(b))
	y2 := new(big.Int).Exp(y, big.NewInt(2), xfixP)
	num := xfixMod(new(big.Int).Sub(y2, big.NewInt(1)))
	den := xfixMod(new(big.Int).Add(new(big.Int).Mul(xfixD, y2), big.NewInt(1)))
	x2 := xfixMod(new(big.Int).Mul(num, new(big.Int).ModInverse(den, xfixP)))
	x := xfixSqrt(x2)
	if x == nil {
		return xfixPt{}, false
	}
	if b[31]&0x80 == 0 {
		x = xfixMod(new(big.Int).Neg(x))
	}
	return xfixPt{x, y}, true
}

// xfixMaskedY returns the little-endian integer of b with the sign bit of
// byte 31 masked off — the value ValidatePublicKey compares.
func xfixMaskedY(b []byte) *big.Int {
	y := new(big.Int)
	for i := 31; i >= 0; i-- {
		bi := b[i]
		if i == 31 {
			bi &= 0x7f
		}
		y.Lsh(y, 8)
		y.Or(y, big.NewInt(int64(bi)))
	}
	return y
}

// xfixEncode encodes y (a canonical field element) with the given sign bit.
func xfixEncode(y *big.Int, sign bool) []byte {
	out := make([]byte, 32)
	raw := y.Bytes() // big-endian
	for i := 0; i < len(raw) && i < 32; i++ {
		out[i] = raw[len(raw)-1-i]
	}
	if sign {
		out[31] |= 0x80
	}
	return out
}

// xfixSmallOrder returns the order of P if it divides 8, else 0.
func xfixSmallOrder(P xfixPt) int {
	Q := P
	for order := 1; order <= 8; order++ {
		if xfixIsIdentity(Q) {
			return order
		}
		Q = xfixAdd(Q, P)
	}
	return 0
}

// xfixTestKeyHex returns a deterministic pseudo-random 32-byte encoding for
// iteration i, with the sign bit cleared.
func xfixTestKeyHex(i int) []byte {
	b := make([]byte, 32)
	acc := uint64(i) + 0x9E3779B97F4A7C15
	for j := range b {
		acc ^= acc << 13
		acc ^= acc >> 7
		acc ^= acc << 17
		acc += 0xA0761D6478BD642F
		b[j] = byte(acc >> ((j % 8) * 7))
	}
	b[31] &= 0x7f
	return b
}

// TestSmallOrderBlocklistDerivation derives the affine 8-torsion of the
// Ed25519 curve from the curve equation alone (multiples [l]Q of pseudo-
// random points land uniformly in the cofactor subgroup) and checks the
// production blocklist against it in both directions: nothing small-order
// slips through ValidatePublicKey, nothing it rejects is a full-order point,
// and the derived masked-y set is exactly the seven encodings auth/pubkey.go
// blocks.
func TestSmallOrderBlocklistDerivation(t *testing.T) {
	// Enumerate the non-identity 8-torsion. [l]Q has order dividing 8 for
	// every curve point Q, and is uniform over the 8-torsion for uniform Q,
	// so a few dozen decodable seeds collect all elements.
	seen := map[string]xfixPt{} // keyed by x|y
	maxY := new(big.Int).Lsh(big.NewInt(1), 255)
	for i := 0; len(seen) < 7 && i < 4096; i++ {
		Q, ok := xfixDecode(xfixTestKeyHex(i))
		if !ok {
			continue
		}
		T := xfixMul(Q, xfixL)
		if xfixIsIdentity(T) {
			continue
		}
		if ord := xfixSmallOrder(T); ord == 0 {
			t.Fatalf("[l]Q of seed %d has order > 8 (group-law bug in the test helper)", i)
		}
		seen[T.x.String()+"|"+T.y.String()] = T
	}
	if len(seen) != 7 {
		t.Fatalf("enumerated %d non-identity small-order points, want 7 (the affine 8-torsion)", len(seen))
	}

	// Derived masked-y blocklist: each torsion point's y, plus y + p when
	// that fits in the 255-bit masked range (the unreduced aliases Go's
	// verifier accepts, e.g. p and p+1). The identity itself never appears
	// as a non-identity hit above (it is y = 1), so it is added explicitly.
	derived := map[string]*big.Int{}
	addDerived := func(y *big.Int) {
		derived[y.String()] = new(big.Int).Set(y)
		alias := new(big.Int).Add(y, xfixP)
		if alias.Cmp(maxY) < 0 {
			derived[alias.String()] = alias
		}
	}
	for _, P := range seen {
		addDerived(P.y)
	}
	addDerived(big.NewInt(1))

	// The expected seven encodings, spelled out as masked hex so a change
	// to auth/pubkey.go has to be justified against this list too.
	want := map[string]string{
		"0000000000000000000000000000000000000000000000000000000000000000": "y=0 order 4",
		"0100000000000000000000000000000000000000000000000000000000000000": "identity",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05": "order 8",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a": "order 8",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": "y=p-1 order 2",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": "y=p order 4",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": "y=p+1 identity",
	}
	got := make(map[string]string, len(derived))
	for _, y := range derived {
		got[hex.EncodeToString(xfixEncode(y, false))] = ""
	}
	if len(got) != len(want) {
		t.Fatalf("derived %d masked small-order encodings, want %d: %v", len(got), len(want), keysOf(got))
	}
	for h, what := range want {
		if _, ok := got[h]; !ok {
			t.Errorf("derived set is missing %s (%s)", h, what)
		}
	}

	// Direction 1: every blocked masked encoding decodes to a small-order
	// point, with the sign bit on and off, and ValidatePublicKey rejects it.
	for h := range want {
		raw, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		for _, sign := range []bool{false, true} {
			enc := xfixEncode(xfixMaskedY(raw), sign)
			P, ok := xfixDecode(enc)
			if !ok {
				t.Fatalf("%s sign=%v does not decode to a curve point", h, sign)
			}
			if ord := xfixSmallOrder(P); ord == 0 {
				t.Errorf("%s sign=%v decodes to a point of order > 8 (blocked a real key)", h, sign)
			}
			if err := auth.ValidatePublicKey(ed25519.PublicKey(enc)); err == nil {
				t.Errorf("ValidatePublicKey accepted %s sign=%v (order <= 8)", h, sign)
			}
		}
	}

	// Direction 2 (completeness): every encoding of every enumerated
	// small-order point is rejected.
	for _, P := range seen {
		for _, sign := range []bool{false, true} {
			if err := auth.ValidatePublicKey(xfixEncode(P.y, sign)); err == nil {
				t.Errorf("ValidatePublicKey accepted an encoding of the small-order point y=%d sign=%v", P.y, sign)
			}
		}
	}

	// Direction 3: real keys and unreduced full-order encodings pass, and
	// have order > 8 under the group law.
	for i := 0; i < 32; i++ {
		seed := []byte{byte(i)}
		seed = append(seed, make([]byte, ed25519.SeedSize-1)...)
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if err := auth.ValidatePublicKey(pub); err != nil {
			t.Fatalf("ValidatePublicKey rejected a real key (seed byte %d): %v", i, err)
		}
		P, ok := xfixDecode(pub)
		if !ok {
			t.Fatalf("real key %x does not decode", pub)
		}
		if xfixSmallOrder(P) != 0 {
			t.Errorf("real key (seed byte %d) has order <= 8", i)
		}
	}

	// Unreduced encodings of FULL-order points (y = p + k, k in 2..18, the
	// only unreduced values the masked 255-bit range can hold) are valid
	// keys and stay accepted: the fix blocks small-order points, not
	// non-canonical form. At least one such y must be a curve coordinate.
	found := 0
	for k := 2; k <= 18; k++ {
		y := new(big.Int).Add(xfixP, big.NewInt(int64(k)))
		// xfixDecode reduces, so decode the canonical residue directly.
		if _, ok := xfixDecode(xfixEncode(new(big.Int).Mod(y, xfixP), false)); !ok {
			continue
		}
		found++
		for _, sign := range []bool{false, true} {
			if err := auth.ValidatePublicKey(xfixEncode(y, sign)); err != nil {
				t.Errorf("ValidatePublicKey rejected the unreduced full-order encoding y=p+%d sign=%v: %v", k, sign, err)
			}
		}
	}
	if found == 0 {
		t.Fatal("no unreduced full-order test vector exists (helper bug?)")
	}

	// The two constants the original brief quoted for "the order-8 y values" are
	// wrong — they are valid FULL-order y values (the real ones are the two
	// derived above, which match libsodium's ge_frombytes reject list). Pin
	// that the fix does not block them.
	for _, s := range []string{
		"10452884421344533972914102040628052854673248546397281212899476936732016733727",
		"27073865442901195449622327604994819222878089469391154445544125667990629849288",
	} {
		y, _ := new(big.Int).SetString(s, 10)
		P, ok := xfixDecode(xfixEncode(y, false))
		if ok && xfixSmallOrder(P) != 0 {
			t.Errorf("brief constant %s unexpectedly IS small-order", s)
		}
		if err := auth.ValidatePublicKey(xfixEncode(y, false)); err != nil {
			t.Errorf("ValidatePublicKey rejected the brief constant %s (it is not small-order): %v", s, err)
		}
	}
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestIdentityKeygenPublishesV4BundleRoundTrip is the end-to-end pin for the
// published identity: the .pub file is exactly the hex of the v4 bundle derived
// from the seed the command just wrote (contract §2), and a one-entry ring
// built around that hex loads through the real loader with both admission halves
// usable — the Ed25519 component verifies a signature from the seed's derived
// Ed25519 key (the v4 binder half) and the full bundle is what the v4 seam
// hands out.
func TestIdentityKeygenPublishesV4BundleRoundTrip(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "alice.key")
	publicPath := filepath.Join(dir, "alice.pub")

	stderr := &safeBuffer{}
	if err := runContext(context.Background(), []string{
		"identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", publicPath,
	}, strings.NewReader(""), &safeBuffer{}, stderr); err != nil {
		t.Fatalf("identity-keygen: %v", err)
	}
	masterSeed := readSeedFile(t, seedPath)
	if len(masterSeed) != ed25519.SeedSize {
		t.Fatalf("master seed is %d bytes, want %d", len(masterSeed), ed25519.SeedSize)
	}
	pubHex := string(readSeedFile(t, publicPath))

	bundle, err := auth.ExportClientBundle(masterSeed)
	if err != nil {
		t.Fatalf("derive identity bundle: %v", err)
	}
	if want := hex.EncodeToString(bundle); pubHex != want {
		t.Errorf("published .pub = %q…, want the derived bundle hex %q…", pubHex[:64], want[:64])
	}
	if len(pubHex) != 2*auth.IdentityBundleSize {
		t.Errorf("published .pub is %d hex chars, want %d", len(pubHex), 2*auth.IdentityBundleSize)
	}
	if fp := "fingerprint=" + sum384Hex(bundle); !strings.Contains(stderr.String(), fp) {
		t.Errorf("stderr misses the bundle fingerprint: %q", stderr.String())
	}

	// The published hex is a loadable v2 ring entry, both halves admitted.
	ringPath := filepath.Join(dir, "clients.json")
	doc := `{"clients":[{"id":"alice","alg":"` + auth.RingV2Algorithm + `","public_key":"` + pubHex + `"}]}`
	if err := os.WriteFile(ringPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	ring, err := auth.LoadKeyRing(ringPath)
	if err != nil {
		t.Fatalf("LoadKeyRing on the published entry: %v", err)
	}
	edHalf, ok := ring.Lookup("alice")
	if !ok {
		t.Fatal("published identity vanished from the ring")
	}
	if want := bundle[auth.IdentityBundleSize-ed25519.PublicKeySize:]; !bytes.Equal(edHalf, want) {
		t.Error("the ring's Ed25519 component is not the bundle's Ed25519 half")
	}
	// The v4 binder's Ed25519 half: the derived Ed25519 key signs, the ring's
	// component verifies. The derivation mirrors contract §2's identity split
	// (the same label and hash the auth package uses); the split constants are
	// unexported, so the test reproduces them rather than widening the surface.
	edSeed, err := hkdf.Key(sha512.New384, masterSeed, nil, "burrow:identity:v4:ed25519", ed25519.SeedSize)
	if err != nil {
		t.Fatalf("derive Ed25519 identity seed: %v", err)
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(edSeed), []byte("binder transcript"))
	if !ed25519.Verify(edHalf, []byte("binder transcript"), sig) {
		t.Error("the ring's Ed25519 component does not verify the derived key's signature")
	}
	v2 := ring.KeyRingV2()
	full, ok := v2.Bundle("alice")
	if !ok || !bytes.Equal(full, bundle) {
		t.Error("the v4 seam does not hand out the full published bundle")
	}
}

// TestKeyRingRefusesNonCanonicalSmallOrder is the end-to-end consequence of
// the fix: a clients.json entry carrying the identity point in a form the
// old exact-match list missed (01…80, or unreduced p+1) — and an order-8
// point — is refused at ring parse, naming the client. Before the fix these
// parsed cleanly and the holder could complete an authenticated handshake
// with no secret at all.
func TestKeyRingRefusesNonCanonicalSmallOrder(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		hexKey  string
		wantErr string
	}{
		{"identity sign bit", "0100000000000000000000000000000000000000000000000000000000000080", "identity element"},
		{"identity unreduced", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "identity element"},
		{"zero unreduced", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "order 4"},
		{"order 2", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "order 2"},
		{"order 8", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "order 8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, "clients-"+tc.name+".json")
			body := `{"clients":[{"id":"alice","alg":"` + auth.RingV2Algorithm + `","public_key":"` +
				testutil.BundleHex(t, testutil.Identity{PubHex: tc.hexKey}) + `","tun_ip":"10.77.0.2"}]}`
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := auth.LoadKeyRing(path)
			if err == nil {
				t.Fatalf("LoadKeyRing accepted %s (%s): the forgery steals alice's tun_ip", tc.hexKey, tc.name)
			}
			if !strings.Contains(err.Error(), "alice") {
				t.Errorf("error does not name the client: %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
	// A healthy ring still parses.
	path := filepath.Join(dir, "clients-ok.json")
	body := `{"clients":[{"id":"alice","alg":"` + auth.RingV2Algorithm + `","public_key":"` +
		testutil.BundleHex(t, testutil.Identity{PubHex: hex.EncodeToString(
			ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x77}, ed25519.SeedSize)).Public().(ed25519.PublicKey))}) + `","tun_ip":"10.77.0.2"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.LoadKeyRing(path); err != nil {
		t.Fatalf("LoadKeyRing rejected a healthy ring: %v", err)
	}
}

// Covers the command-layer small-order intakes: a pinned server public key
// file holding any encoding of a small-order point (identity element, the
// all-zero/order-4 point, the order-2 and order-8 points, canonical or
// non-canonical) is refused at load, because ed25519.Verify accepts forged
// signatures under those keys (see auth.ValidatePublicKey).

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
	// A real key still loads unchanged: the .pub file carries the 32-byte
	// Ed25519 element (the bundle tail), exactly as server-keygen writes it.
	_, bundle, err := runner.LoadServerKeySeed(write("server.seed",
		"1111111111111111111111111111111111111111111111111111111111111111"))
	if err != nil {
		t.Fatalf("runner.LoadServerKeySeed: %v", err)
	}
	pub := bundle[len(bundle)-ed25519.PublicKeySize:]
	pinned, err := loadServerPublicKey(write("server.pub", hex.EncodeToString(pub)))
	if err != nil {
		t.Fatalf("loadServerPublicKey: %v", err)
	}
	if !bytes.Equal(pinned, pub) {
		t.Fatalf("pinned key = %x, want %x", pinned, pub)
	}
}
