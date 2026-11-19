package main

// X6 keypair staging pins (SPEC-X X6, review residual L3-2 window): the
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

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deagy/burrow/seedlayer"
)

// x6BlockPublish makes path an un-replaceable target: a non-empty directory
// at the path, so the run can neither link nor rename the final file into
// place. Returns the path of the occupant file inside, used to prove the
// refused run left the blocked target itself untouched.
func x6BlockPublish(t *testing.T, path string) string {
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

// x6PQCKeygen drives the library keygen directly (the cmd wrapper only adds
// flag parsing around this one call).
func x6PQCKeygen(priv, pub string) (string, string, error) {
	return seedlayer.PQCKeygen(seedlayer.PQCConfig{
		PrivateKeyFile: priv,
		PublicKeyFile:  pub,
	})
}

func TestX6ServerKeygenRollsBackPairOnPublicFailure(t *testing.T) {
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
		occupant := x6BlockPublish(t, pub)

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
		x6BlockPublish(t, pub)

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

func TestX6IdentityKeygenRollsBackPairOnPublicFailure(t *testing.T) {
	t.Run("existing pair is restored", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "alice.key")
		pub := filepath.Join(dir, "alice.pub")
		if err := os.WriteFile(out, []byte("OLD-SEED"), 0o600); err != nil {
			t.Fatal(err)
		}
		occupant := x6BlockPublish(t, pub)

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
		x6BlockPublish(t, pub)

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

// TestX6PQCKeygenRollsBackPublicOnPrivateFailure covers the third keygen
// (seedlayer.PQCKeygen, publish order public-then-private), which had the
// window mirrored: only a CREATED public file was removed, so a replaced
// pair could end up with this run's new public key beside the old private
// key. Both branches are pinned: restore of the captured prior content, and
// removal when this run created the file.
func TestX6PQCKeygenRollsBackPublicOnPrivateFailure(t *testing.T) {
	t.Run("existing public is restored", func(t *testing.T) {
		dir := t.TempDir()
		priv := filepath.Join(dir, "server.private")
		pub := filepath.Join(dir, "server.public")
		if err := os.WriteFile(pub, []byte("OLD-PUBLIC"), 0o644); err != nil {
			t.Fatal(err)
		}
		x6BlockPublish(t, priv)

		_, _, err := x6PQCKeygen(priv, pub)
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
		x6BlockPublish(t, priv)

		_, _, err := x6PQCKeygen(priv, pub)
		if err == nil || !strings.Contains(err.Error(), "write private key") {
			t.Fatalf("PQCKeygen with a failing private publish = %v, want the write failure", err)
		}
		if _, err := os.Stat(pub); !os.IsNotExist(err) {
			t.Errorf("the run left its own new public key beside a failed private key: %v", err)
		}
	})
}
