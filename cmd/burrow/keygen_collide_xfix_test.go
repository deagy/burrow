package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// keygen_collide_xfix_test.go pins the REVIEW-X now-bucket fix for L3-2 and
// L2-7: a keygen or seed-source run whose destinations collide is refused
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

// TestServerKeygenRefusesCollidingDestinations pins L3-2 for server-keygen: the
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
	_, oldPub, err := loadServerKeySeed(seedPath)
	if err != nil {
		t.Fatalf("loadServerKeySeed after setup: %v", err)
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
		// 0644, which loadServerKeySeed accepts as a private seed.
		assertMode(t, seedPath, 0o600)
		if len(readSeedFile(t, seedPath)) != ed25519.SeedSize {
			t.Fatalf("private seed is no longer %d bytes", ed25519.SeedSize)
		}
		_, pub, err := loadServerKeySeed(seedPath)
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

// TestIdentityKeygenRefusesCollidingDestinations pins L3-2 for identity-keygen,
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

// TestKeygenForceGuardAndCollisions pins L2-7 for plain keygen: a rerun no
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

// TestSeedSourceRefusesCollidingDestinations pins L3-2/L2-7 for seed-source:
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
