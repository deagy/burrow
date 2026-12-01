//go:build unix

package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// governance_binding_test.go pins the byte-bound governance: the audited fd
// bytes are exactly the bytes the loaders parse, so a swap of the path
// between audit and load cannot let a loader see unaudited content. The
// seam-swap tests replace the file at the audited path after the audit and
// assert the parsed result describes the audited generation, never the
// swapped one.
//
// Mutation evidence (each red run was performed in this branch):
//   TestAuditBytesMatchLoadedRing   — restore loadKeyRingHashed's os.ReadFile(path) → red
//   TestAuditBytesMatchServerSeed   — restore loadServerKeySeed's os.ReadFile(path) → red
//   TestAuditBytesMatchServerPin    — restore loadServerPublicKey's os.ReadFile(path) → red
//   TestAnchorFIFORefusedAtStartupAndReload — restore openAnchorFile's O_NONBLOCK → wedge/hang → red
//   TestDialRefusesLooseIdentityAsRoot     — delete the private-seed audit in dialAuth → red
//   TestPrivateSeedAuditModeTable, TestTrustAnchorAuditModeTable — restore per-class
//     refusal/warning arms in auditTrustAnchorsBytes/auditPrivateSeedsBytes → red

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum)
}

func TestAuditBytesMatchLoadedRing(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	ringPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, ringPath, alice)

	_, refusal, audited := auditTrustAnchorsBytes(true, ringPath)
	if refusal != nil {
		t.Fatalf("audit refusal: %v", refusal)
	}
	auditedBytes, ok := audited[ringPath]
	if !ok {
		t.Fatalf("audited bytes missing for %s", ringPath)
	}

	// Swap: replace the path with a different, still-valid ring AFTER the audit.
	bolt := makeTestIdentity(t, dir, "bolt")
	if err := os.Remove(ringPath); err != nil {
		t.Fatal(err)
	}
	writeClientsFile(t, ringPath, bolt)

	ring, sha, err := loadKeyRingHashedBytes(ringPath, auditedBytes)
	if err != nil {
		t.Fatalf("loadKeyRingHashedBytes: %v", err)
	}
	ids := ring.IDs()
	if len(ids) != 1 || ids[0] != "alice" {
		t.Errorf("loaded ring = %v, want the audited generation ([alice]); swap must not leak", ids)
	}
	if want := sha256Hex(auditedBytes); sha != want {
		t.Errorf("reported sha %q != audited-bytes sha %q (loader must hash the governed bytes)", sha, want)
	}
}

func TestAuditBytesMatchServerSeed(t *testing.T) {
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)

	_, refusal, audited := auditPrivateSeedsBytes(true, sk.seedPath)
	if refusal != nil {
		t.Fatalf("audit refusal: %v", refusal)
	}
	auditedSeed, ok := audited[sk.seedPath]
	if !ok {
		t.Fatalf("audited seed missing for %s", sk.seedPath)
	}

	// Swap: overwrite with a different seed AFTER the audit.
	other := makeTestServerKey(t, t.TempDir())
	otherSeed, err := os.ReadFile(other.seedPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sk.seedPath, otherSeed, 0o600); err != nil {
		t.Fatal(err)
	}

	seedOut, pub, err := loadServerKeySeedBytes(sk.seedPath, auditedSeed)
	if err != nil {
		t.Fatalf("loadServerKeySeedBytes: %v", err)
	}
	if subtle.ConstantTimeCompare(seedOut, auditedSeed) != 1 {
		t.Errorf("loaded seed != audited seed (swap must not leak)")
	}
	if subtle.ConstantTimeCompare(seedOut, otherSeed) == 1 {
		t.Errorf("loaded seed is the swapped file's seed — loader reopened by path")
	}
	if len(pub) != 32 {
		t.Errorf("derived pub length = %d", len(pub))
	}
}

func TestAuditBytesMatchServerPin(t *testing.T) {
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)
	// makeTestServerKey writes the pin at 0644; reload governance tolerates it (warn).
	_, refusal, audited := auditTrustAnchorsBytes(true, sk.pubPath)
	if refusal != nil {
		t.Fatalf("audit refusal: %v", refusal)
	}
	auditedPin, ok := audited[sk.pubPath]
	if !ok {
		t.Fatalf("audited pin missing for %s", sk.pubPath)
	}
	// Swap to a different pin AFTER the audit.
	other := makeTestServerKey(t, t.TempDir())
	otherPub, err := os.ReadFile(other.pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sk.pubPath, otherPub, 0o600); err != nil {
		t.Fatal(err)
	}
	pin, err := loadServerPublicKeyBytes(sk.pubPath, auditedPin)
	if err != nil {
		t.Fatalf("loadServerPublicKeyBytes: %v", err)
	}
	if subtle.ConstantTimeCompare(pin, auditedPin) != 1 {
		t.Errorf("loaded pin != audited pin (swap must not leak)")
	}
	if subtle.ConstantTimeCompare(pin, otherPub) == 1 {
		t.Errorf("loaded pin is the swapped file's pin — loader reopened by path")
	}
}

func TestAnchorFIFORefusedAtStartupAndReload(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo-ring.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("startup refuses promptly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- serveDaemonAuth(ctx, "127.0.0.1:9", nil, "aesgcm", "tcp", 1420,
				time.Second, time.Second, fifo, "", time.Second,
				"", 4, time.Second, "", nil, nil, strings.NewReader(""), io.Discard, &safeBuffer{})
		}()
		select {
		case err := <-done:
			if err == nil || !errors.Is(err, ErrAnchorNotRegular) {
				t.Fatalf("serveDaemonAuth = %v, want an ErrAnchorNotRegular refusal", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("serveDaemonAuth wedged on a FIFO at the ring path")
		}
	})

	t.Run("reload refuses promptly (no reloadMu stall)", func(t *testing.T) {
		// Valid ring to start from, then swap it for a FIFO at reload time.
		dir2 := t.TempDir()
		alice := makeTestIdentity(t, dir2, "alice")
		ringPath := filepath.Join(dir2, "clients.json")
		writeClientsFile(t, ringPath, alice)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := handWiredRunner(t, ctx, ringPath)
		_, _, shaBefore := r.keyRing.Snapshot()

		if err := os.Remove(ringPath); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(ringPath, 0o600); err != nil {
			t.Fatal(err)
		}

		done := make(chan struct{}, 1)
		go func() {
			r.reloadKeyRing()
			done <- struct{}{}
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("reloadKeyRing wedged on a FIFO at the ring path")
		}
		_, _, shaAfter := r.keyRing.Snapshot()
		if shaAfter != shaBefore {
			t.Errorf("a refused reload published a new ring: sha %s -> %s", shaBefore[:8], shaAfter[:8])
		}
	})
}

func TestDialRefusesLooseIdentityAsRoot(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	if err := os.Chmod(alice.seedPath, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(alice.seedPath, 0o600) })

	stderr := &safeBuffer{}
	err := dialAuth(context.Background(), "127.0.0.1:9", nil, 50*time.Millisecond,
		"aesgcm", "tcp", 1420, 50*time.Millisecond, 50*time.Millisecond,
		"alice", alice.seedPath, "", true, time.Second, nil, nil, 0,
		strings.NewReader(""), io.Discard, stderr)
	if err == nil || !strings.Contains(err.Error(), "readable by group or other; refusing to use it") {
		t.Fatalf("dialAuth = %v, want the private-seed refusal", err)
	}
}

func TestPrivateSeedAuditModeTable(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		mode os.FileMode
		want bool
	}{
		{0o600, false},
		{0o640, true},
		{0o604, true},
		{0o620, true},
		{0o666, true},
	}
	for _, tc := range cases {
		path := filepath.Join(dir, fmt.Sprintf("seed-%04o", tc.mode))
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		t.Run(fmt.Sprintf("%04o", tc.mode), func(t *testing.T) {
			_, refusal := auditPrivateSeeds(true, path)
			if tc.want && refusal == nil {
				t.Fatalf("auditPrivateSeeds(%s, %04o) returned nil refusal, want refuse", path, tc.mode)
			}
			if !tc.want && refusal != nil {
				t.Fatalf("auditPrivateSeeds(%s, %04o) = %v, want accept", path, tc.mode, refusal)
			}
			if tc.want {
				if !errors.Is(refusal, ErrAnchorGovernance) {
					t.Errorf("refusal %v does not wrap ErrAnchorGovernance", refusal)
				}
				if !strings.Contains(refusal.Error(), path) || !strings.Contains(refusal.Error(), "mode") {
					t.Errorf("refusal %q does not name path+mode", refusal)
				}
			}
		})
	}
}

func TestTrustAnchorAuditModeTable(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		mode os.FileMode
		want bool // true = warn-class (no refusal)
	}{
		{0o600, true},  // silent
		{0o644, true},  // other-read -> warn
		{0o640, true},  // group-read -> warn
		{0o620, false}, // group-write -> refuse
		{0o660, false}, // group-write -> refuse
		{0o666, false}, // group+other writable -> refuse
	}
	for _, tc := range cases {
		path := filepath.Join(dir, fmt.Sprintf("pin-%04o", tc.mode))
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		t.Run(fmt.Sprintf("%04o", tc.mode), func(t *testing.T) {
			warns, refusal := auditTrustAnchors(true, path)
			if tc.want && refusal != nil {
				t.Fatalf("auditTrustAnchors(%s, %04o) = %v, want warn-class (no refusal)", path, tc.mode, refusal)
			}
			if !tc.want && refusal == nil {
				t.Fatalf("auditTrustAnchors(%s, %04o) returned nil refusal, want refuse", path, tc.mode)
			}
			if tc.want && tc.mode != 0o600 {
				if len(warns) == 0 {
					t.Fatalf("auditTrustAnchors(%s, %04o) returned no warnings, want a warn-class line", path, tc.mode)
				}
				if !strings.Contains(warns[0], path) {
					t.Errorf("warning %q does not name the path", warns[0])
				}
			}
		})
	}
}
