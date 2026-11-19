package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
)

// ops_w6_test.go is the Phase W6c pin (SPEC-W.md AC-W6, review M12/M13/M14):
// the status socket never clobbers a non-socket file, and the key ring the
// daemon reports the hash of is exactly the bytes it validated.

// TestW6cStatusSocketRefusesNonSocket pins the new refusal: a regular file at
// the configured status path is left untouched and the bind fails with the named
// sentinel, while a stale SOCKET from a dead listener is still replaced.
func TestW6cStatusSocketRefusesNonSocket(t *testing.T) {
	t.Run("regular file refused and preserved", func(t *testing.T) {
		sock := statusSocketPath(t, "ring-file.sock")
		if err := os.WriteFile(sock, []byte("do not delete me"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := serveStatusSocket(context.Background(), sock, cannedStatusSnapshot, nil)
		if !errors.Is(err, ErrStatusSocketNotSocket) {
			t.Fatalf("err = %v, want errors.Is(..., ErrStatusSocketNotSocket)", err)
		}
		b, rerr := os.ReadFile(sock)
		if rerr != nil || string(b) != "do not delete me" {
			t.Errorf("regular file at the status path was not preserved: content=%q err=%v", b, rerr)
		}
	})

	t.Run("stale socket still replaced", func(t *testing.T) {
		sock := statusSocketPath(t, "ring-sock.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		_ = ln.Close() // leaves a stale socket file with nothing accepting
		shutdown, err := serveStatusSocket(context.Background(), sock, cannedStatusSnapshot, nil)
		if err != nil {
			t.Fatalf("bind over a stale socket must still succeed: %v", err)
		}
		shutdown()
	})
}

// TestW6cRingHashMatchesLoadedBytes pins that loadKeyRingHashed reports the
// sha256 of the exact bytes it parsed (single read), and that the read/parse
// error texts match what auth.LoadKeyRing reports so a missing or malformed ring
// reads the same as before W6c.
func TestW6cRingHashMatchesLoadedBytes(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := dir + "/clients.json"
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})

	raw, err := os.ReadFile(clients)
	if err != nil {
		t.Fatal(err)
	}
	wantSHA := sha256.Sum256(raw)

	ring, sha, err := loadKeyRingHashed(clients)
	if err != nil {
		t.Fatalf("loadKeyRingHashed: %v", err)
	}
	if sha != hex.EncodeToString(wantSHA[:]) {
		t.Errorf("hash = %s, want sha256 of the loaded bytes %s", sha, hex.EncodeToString(wantSHA[:]))
	}
	got := ring.IDs()
	if len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Errorf("ring ids = %v, want [alice bob]", got)
	}

	t.Run("missing ring reports the auth read error", func(t *testing.T) {
		_, _, err := loadKeyRingHashed(dir + "/absent.json")
		if err == nil || !strings.Contains(err.Error(), "auth: read key ring") {
			t.Errorf("err = %v, want it to wrap auth: read key ring", err)
		}
	})

	t.Run("malformed ring reports the auth parse error", func(t *testing.T) {
		bad := dir + "/bad.json"
		if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := loadKeyRingHashed(bad)
		if err == nil || !strings.Contains(err.Error(), "auth: parse key ring") {
			t.Errorf("err = %v, want it to wrap auth: parse key ring", err)
		}
	})
}

// TestW6cReloadNeedsNoTempDir is the W6c reload-safety pin (X6-migrated).
// W6c made the validation temp file live beside the ring instead of $TMPDIR;
// X6/L2-4 deleted the temp file entirely — reload now parses the bytes it
// hashed, through the same loadKeyRingHashed the startup path uses — so the
// W6c property holds by construction: no temp file exists anywhere, TMPDIR
// cannot matter, and nothing can be left beside the ring. The assertion is
// unchanged (reload succeeds with TMPDIR pointed at a nonexistent dir and the
// ring directory stays free of burrow-keyring-* artifacts); what changed is
// that it now holds because the loader writes nothing at all. The companion
// read-only-ring-directory case is TestX6ReloadReadOnlyRingDir in
// keyring_x6_test.go, which the old temp-file design could not pass.
func TestW6cReloadNeedsNoTempDir(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := dir + "/clients.json"
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	raw, err := os.ReadFile(clients)
	if err != nil {
		t.Fatal(err)
	}
	wantSHA := sha256.Sum256(raw)

	t.Setenv("TMPDIR", "/nonexistent")

	ring, sha, err := loadKeyRingHashed(clients)
	if err != nil {
		t.Fatalf("reload load with TMPDIR=/nonexistent: %v (reload must not depend on any temp dir)", err)
	}
	if sha != hex.EncodeToString(wantSHA[:]) {
		t.Errorf("reload hash = %s, want %s", sha, hex.EncodeToString(wantSHA[:]))
	}
	if got := ring.IDs(); len(got) != 1 || got[0] != "alice" {
		t.Errorf("reload ring ids = %v, want [alice]", got)
	}

	// The ring directory sees no loader artifact of any generation.
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "burrow-keyring-") {
			t.Errorf("temp file %q left behind in the ring directory", e.Name())
		}
	}
}
