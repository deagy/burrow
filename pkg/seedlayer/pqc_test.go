package seedlayer

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPQCKeygen pins keygen: both files are written with the expected modes
// and the returned fingerprint is the SHA-384 hex of the public key bytes.
func TestPQCKeygen(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "mlkem-1024.private")
	public := filepath.Join(dir, "mlkem-1024.public")

	publicFile, fingerprint, err := PQCKeygen(PQCConfig{
		PrivateKeyFile: private,
		PublicKeyFile:  public,
	})
	if err != nil {
		t.Fatalf("PQCKeygen: %v", err)
	}
	if publicFile != public {
		t.Errorf("public key file = %q, want %q", publicFile, public)
	}
	if len(fingerprint) != 2*sha512.Size384 {
		t.Fatalf("fingerprint length = %d, want %d", len(fingerprint), 2*sha512.Size384)
	}
	if _, err := hex.DecodeString(fingerprint); err != nil {
		t.Fatalf("fingerprint %q is not hex: %v", fingerprint, err)
	}

	publicBytes, err := os.ReadFile(public)
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	sum := sha512.Sum384(publicBytes)
	if want := hex.EncodeToString(sum[:]); fingerprint != want {
		t.Fatalf("fingerprint = %q, want the sha-384 hex of the public key bytes %q", fingerprint, want)
	}

	privateBytes, err := os.ReadFile(private)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	if bytes.Equal(privateBytes, publicBytes) {
		t.Fatal("the private key must differ from the public key")
	}

	if st, err := os.Stat(private); err != nil {
		t.Fatalf("stat private key: %v", err)
	} else if st.Mode().Perm() != 0o600 {
		t.Errorf("private key mode = %v, want 0600", st.Mode().Perm())
	}
	if st, err := os.Stat(public); err != nil {
		t.Fatalf("stat public key: %v", err)
	} else if st.Mode().Perm() != 0o644 {
		t.Errorf("public key mode = %v, want 0644", st.Mode().Perm())
	}
}

// TestPQCSeedRoundTrip pins the exchange: the client encapsulates, the server
// decapsulates, and both sides derive the same 32-byte seed.
func TestPQCSeedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")
	ciphertext := filepath.Join(dir, "client.ciphertext")

	_, fingerprint, err := PQCKeygen(PQCConfig{
		PrivateKeyFile: private,
		PublicKeyFile:  public,
	})
	if err != nil {
		t.Fatalf("PQCKeygen: %v", err)
	}

	client, err := PQCSeed(context.Background(), PQCConfig{
		Role:           RoleClient,
		PublicKeyFile:  public,
		CiphertextFile: ciphertext,
		Fingerprint:    fingerprint,
		KEM:            KEMMLKEM1024,
	})
	if err != nil {
		t.Fatalf("PQCSeed(client): %v", err)
	}
	if client == nil {
		t.Fatal("PQCSeed(client) returned no seed")
	}
	if client.Method != MethodPQC {
		t.Errorf("client method = %q, want %q", client.Method, MethodPQC)
	}
	if client.Fingerprint != fingerprint {
		t.Errorf("client fingerprint = %q, want %q", client.Fingerprint, fingerprint)
	}
	if len(client.Bytes) != SeedLen {
		t.Errorf("client seed length = %d, want %d", len(client.Bytes), SeedLen)
	}

	server, err := PQCSeed(context.Background(), PQCConfig{
		Role:           RoleServer,
		PrivateKeyFile: private,
		CiphertextFile: ciphertext,
	})
	if err != nil {
		t.Fatalf("PQCSeed(server): %v", err)
	}
	if server.Method != MethodPQC {
		t.Errorf("server method = %q, want %q", server.Method, MethodPQC)
	}
	if server.Fingerprint != fingerprint {
		t.Errorf("server fingerprint = %q, want %q", server.Fingerprint, fingerprint)
	}
	if len(server.Bytes) != SeedLen {
		t.Errorf("server seed length = %d, want %d", len(server.Bytes), SeedLen)
	}
	if !bytes.Equal(client.Bytes, server.Bytes) {
		t.Fatal("the client and the server must derive the same seed")
	}

	if st, err := os.Stat(ciphertext); err != nil {
		t.Fatalf("stat ciphertext: %v", err)
	} else if st.Mode().Perm() != 0o600 {
		t.Errorf("ciphertext mode = %v, want 0600", st.Mode().Perm())
	}
}

// TestPQCFingerprintMismatch pins that a client with the wrong pinned
// fingerprint fails before it encapsulates.
func TestPQCFingerprintMismatch(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")
	ciphertext := filepath.Join(dir, "client.ciphertext")

	_, fingerprint, err := PQCKeygen(PQCConfig{
		PrivateKeyFile: private,
		PublicKeyFile:  public,
	})
	if err != nil {
		t.Fatalf("PQCKeygen: %v", err)
	}
	wrong := strings.Repeat("ab", sha512.Size384)
	if wrong == fingerprint {
		t.Fatal("the wrong fingerprint must differ from the real one")
	}

	seed, err := PQCSeed(context.Background(), PQCConfig{
		Role:           RoleClient,
		PublicKeyFile:  public,
		CiphertextFile: ciphertext,
		Fingerprint:    wrong,
	})
	if err == nil {
		t.Fatal("expected an error for a fingerprint mismatch")
	}
	if !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("unexpected error: %v", err)
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
	if _, statErr := os.Stat(ciphertext); !os.IsNotExist(statErr) {
		t.Fatal("a fingerprint mismatch must be rejected before the ciphertext is written")
	}
}

// TestPQCMissingFingerprint pins that the client refuses to encapsulate
// without a pinned fingerprint: the fingerprint is the only trust anchor.
func TestPQCMissingFingerprint(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")
	ciphertext := filepath.Join(dir, "client.ciphertext")

	if _, _, err := PQCKeygen(PQCConfig{
		PrivateKeyFile: private,
		PublicKeyFile:  public,
	}); err != nil {
		t.Fatalf("PQCKeygen: %v", err)
	}

	if _, err := PQCSeed(context.Background(), PQCConfig{
		Role:           RoleClient,
		PublicKeyFile:  public,
		CiphertextFile: ciphertext,
	}); err == nil {
		t.Fatal("expected an error when no fingerprint is pinned")
	}
	if _, statErr := os.Stat(ciphertext); !os.IsNotExist(statErr) {
		t.Fatal("no ciphertext may be written without a pinned fingerprint")
	}
}

// TestPQCUnsupportedConfig pins the fail-closed paths for an unknown role and
// an unsupported KEM.
func TestPQCUnsupportedConfig(t *testing.T) {
	if _, err := PQCSeed(context.Background(), PQCConfig{Role: "broker"}); err == nil {
		t.Fatal("expected an error for an unsupported role")
	}
	if _, err := PQCSeed(context.Background(), PQCConfig{Role: RoleClient, KEM: "ML-KEM-768"}); err == nil {
		t.Fatal("expected an error for an unsupported KEM")
	}
}

// TestPQCKeygenArtifactSizes pins the exact on-disk artifact lengths that the
// bounded readers later rely on: the private key is the 64-byte d||z seed and
// the public key is the full ML-KEM-1024 encapsulation key.
func TestPQCKeygenArtifactSizes(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "k.private")
	public := filepath.Join(dir, "k.public")
	if _, _, err := PQCKeygen(PQCConfig{PrivateKeyFile: private, PublicKeyFile: public}); err != nil {
		t.Fatalf("PQCKeygen: %v", err)
	}
	priv, err := os.ReadFile(private)
	if err != nil {
		t.Fatal(err)
	}
	if len(priv) != mlkem.SeedSize {
		t.Errorf("private key = %d bytes, want %d", len(priv), mlkem.SeedSize)
	}
	pub, err := os.ReadFile(public)
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != mlkem.EncapsulationKeySize1024 {
		t.Errorf("public key = %d bytes, want %d", len(pub), mlkem.EncapsulationKeySize1024)
	}
}

// TestPQCKeygenRefusesSamePath pins that --private-key == --public-key is
// refused up front and the existing file at that path is left byte-identical,
// never overwritten with public bytes.
func TestPQCKeygenRefusesSamePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aliased")
	sentinel := []byte("do not destroy me")
	if err := os.WriteFile(path, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := PQCKeygen(PQCConfig{PrivateKeyFile: path, PublicKeyFile: path})
	if err == nil {
		t.Fatal("PQCKeygen accepted --private-key == --public-key")
	}
	if !strings.Contains(err.Error(), "must differ") {
		t.Errorf("aliasing error does not name the problem: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Errorf("the aliased file changed: got %q, want %q", got, sentinel)
	}
}

// TestPQCKeygenRefusesSameInode pins that two different paths resolving to the
// same inode (a hardlink, the cheap same-file check) are refused before any
// write.
func TestPQCKeygenRefusesSameInode(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	sentinel := []byte("shared inode")
	if err := os.WriteFile(a, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(a, b); err != nil {
		t.Fatalf("hardlink: %v", err)
	}

	_, _, err := PQCKeygen(PQCConfig{PrivateKeyFile: a, PublicKeyFile: b})
	if err == nil {
		t.Fatal("PQCKeygen accepted two paths to the same inode")
	}
	if !strings.Contains(err.Error(), "same file") {
		t.Errorf("same-inode error does not name the problem: %v", err)
	}
	got, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Errorf("the aliased inode changed: got %q, want %q", got, sentinel)
	}
}

// TestPQCKeygenFailingPublicKeepsPrivate pins that when the public target cannot
// be published the private key is left untouched (the public file is written
// first, so the private seed is never even opened).
func TestPQCKeygenFailingPublicKeepsPrivate(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	sentinel := []byte("the real private seed")
	if err := os.WriteFile(private, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	// The public target sits in a directory that does not exist, so its publish
	// fails.
	public := filepath.Join(dir, "missing", "server.public")

	_, _, err := PQCKeygen(PQCConfig{PrivateKeyFile: private, PublicKeyFile: public})
	if err == nil {
		t.Fatal("PQCKeygen accepted an unwritable public target")
	}
	if !strings.Contains(err.Error(), "public key") {
		t.Errorf("error does not name the public-key write: %v", err)
	}
	got, rerr := os.ReadFile(private)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !bytes.Equal(got, sentinel) {
		t.Errorf("the private key changed after a failed public write: got %q, want %q", got, sentinel)
	}
}

// TestPQCKeygenRollbackOnPrivateFailure pins that when the private write fails
// after a public file this invocation created is already on disk, that public
// file is rolled back so no half-written keypair is left behind.
func TestPQCKeygenRollbackOnPrivateFailure(t *testing.T) {
	dir := t.TempDir()
	public := filepath.Join(dir, "server.public") // writable, does not pre-exist
	private := filepath.Join(dir, "missing", "server.private")

	_, _, err := PQCKeygen(PQCConfig{PrivateKeyFile: private, PublicKeyFile: public})
	if err == nil {
		t.Fatal("PQCKeygen accepted an unwritable private target")
	}
	if !strings.Contains(err.Error(), "private key") {
		t.Errorf("error does not name the private-key write: %v", err)
	}
	if _, statErr := os.Stat(public); !os.IsNotExist(statErr) {
		t.Errorf("the public file created by the failed run was not rolled back: %v", statErr)
	}
}

// TestPQCKeygenRefusesExistingWithoutForce pins that --force semantics reach
// the publish itself: with Force unset, an existing target is refused
// atomically at the link (wrapping fs.ErrExist and naming the path), both
// files keep their bytes, and the same run with Force set replaces them.
// The CLI pre-checks the paths, but the refusal must live in the publish so a
// file created between the check and the publish is still refused. Mutations
// named: passing literal true instead of cfg.Force to the two key publishes
// turns the refusal assertions red; forcing only the public write leaves the
// private-refusal subtest red.
func TestPQCKeygenRefusesExistingWithoutForce(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")
	_, _, err := PQCKeygen(PQCConfig{PrivateKeyFile: private, PublicKeyFile: public})
	if err != nil {
		t.Fatalf("first PQCKeygen: %v", err)
	}
	beforePrivate, err := os.ReadFile(private)
	if err != nil {
		t.Fatal(err)
	}
	beforePublic, err := os.ReadFile(public)
	if err != nil {
		t.Fatal(err)
	}

	// Rerun without Force: refused at the publish, nothing moves.
	_, _, err = PQCKeygen(PQCConfig{PrivateKeyFile: private, PublicKeyFile: public})
	if err == nil {
		t.Fatal("PQCKeygen replaced an existing keypair without Force")
	}
	if !errors.Is(err, fs.ErrExist) {
		t.Errorf("refusal does not wrap fs.ErrExist: %v", err)
	}
	if !strings.Contains(err.Error(), public) {
		t.Errorf("refusal does not name the existing public target %q: %v", public, err)
	}
	if got, err := os.ReadFile(private); err != nil || !bytes.Equal(got, beforePrivate) {
		t.Errorf("the refused rerun changed the private key: %v", err)
	}
	if got, err := os.ReadFile(public); err != nil || !bytes.Equal(got, beforePublic) {
		t.Errorf("the refused rerun changed the public key: %v", err)
	}

	// Only the private target exists: the public publishes fresh, then the
	// private publish refuses and the fresh public file is rolled back.
	privateOnly := filepath.Join(dir, "solo.private")
	publicOnly := filepath.Join(dir, "solo.public")
	if err := os.WriteFile(privateOnly, []byte("old private"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = PQCKeygen(PQCConfig{PrivateKeyFile: privateOnly, PublicKeyFile: publicOnly})
	if err == nil || !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), privateOnly) {
		t.Fatalf("private-target refusal = %v, want fs.ErrExist naming %q", err, privateOnly)
	}
	if _, err := os.Stat(publicOnly); !os.IsNotExist(err) {
		t.Errorf("the rolled-back run left a fresh public file behind: %v", err)
	}
	if got, err := os.ReadFile(privateOnly); err != nil || string(got) != "old private" {
		t.Errorf("the refused rerun changed the private target: %q (err %v)", got, err)
	}

	// Force replaces both.
	if _, _, err := PQCKeygen(PQCConfig{PrivateKeyFile: private, PublicKeyFile: public, Force: true}); err != nil {
		t.Fatalf("forced PQCKeygen: %v", err)
	}
	if got, err := os.ReadFile(public); err != nil || bytes.Equal(got, beforePublic) {
		t.Errorf("the forced rerun did not replace the public key: %v", err)
	}
	if got, err := os.ReadFile(private); err != nil || bytes.Equal(got, beforePrivate) {
		t.Errorf("the forced rerun did not replace the private key: %v", err)
	}
}

// TestPQCOversizedArtifactsFailFast pins that an oversized PQC
// artifact is rejected with a named "oversized" error without loading the whole
// file, so a 10 MiB impostor for a 1568-byte artifact fails well inside a short
// deadline. The same bounded reader rejects too-small artifacts with an exact
// size message.
func TestPQCOversizedArtifactsFailFast(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")
	_, fingerprint, err := PQCKeygen(PQCConfig{PrivateKeyFile: private, PublicKeyFile: public})
	if err != nil {
		t.Fatalf("PQCKeygen: %v", err)
	}
	huge := make([]byte, 10<<20) // 10 MiB

	// Oversized ciphertext on the server path.
	ctHuge := filepath.Join(dir, "ct.huge")
	if err := os.WriteFile(ctHuge, huge, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	_, err = PQCSeed(ctx, PQCConfig{Role: RoleServer, PrivateKeyFile: private, CiphertextFile: ctHuge})
	if elapsed := time.Since(start); err == nil || !strings.Contains(err.Error(), "oversized") {
		t.Fatalf("oversized ciphertext: err = %v, want an oversized error", err)
	} else if elapsed >= time.Second {
		t.Fatalf("oversized ciphertext did not fail fast (took %s)", elapsed)
	}
	if ctx.Err() != nil {
		t.Fatalf("the bounded read should finish inside the deadline: %v", ctx.Err())
	}

	// Oversized private key on the server path.
	privHuge := filepath.Join(dir, "priv.huge")
	if err := os.WriteFile(privHuge, huge, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PQCSeed(ctx, PQCConfig{Role: RoleServer, PrivateKeyFile: privHuge, CiphertextFile: ctHuge}); err == nil || !strings.Contains(err.Error(), "oversized") {
		t.Fatalf("oversized private key: err = %v, want an oversized error", err)
	}

	// Oversized public key on the client path (rejected before the fingerprint
	// check and before any encapsulation).
	pubHuge := filepath.Join(dir, "pub.huge")
	if err := os.WriteFile(pubHuge, huge, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PQCSeed(ctx, PQCConfig{Role: RoleClient, PublicKeyFile: pubHuge, CiphertextFile: ctHuge, Fingerprint: fingerprint}); err == nil || !strings.Contains(err.Error(), "oversized") {
		t.Fatalf("oversized public key: err = %v, want an oversized error", err)
	}

	// A too-small ciphertext is rejected with the exact-size message, not the
	// oversized one.
	ctTiny := filepath.Join(dir, "ct.tiny")
	if err := os.WriteFile(ctTiny, make([]byte, 10), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = PQCSeed(ctx, PQCConfig{Role: RoleServer, PrivateKeyFile: private, CiphertextFile: ctTiny})
	if err == nil || strings.Contains(err.Error(), "oversized") || !strings.Contains(err.Error(), "expected 1568 bytes") {
		t.Fatalf("too-small ciphertext: err = %v, want an exact-size error", err)
	}
}

// TestPQCExactSizeRoundTripStillGreen is the regression guard: the
// exact-size artifacts keygen and the client produce still load and
// round-trip through the bounded readers.
func TestPQCExactSizeRoundTripStillGreen(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")
	ct := filepath.Join(dir, "client.ct")
	_, fingerprint, err := PQCKeygen(PQCConfig{PrivateKeyFile: private, PublicKeyFile: public})
	if err != nil {
		t.Fatal(err)
	}
	client, err := PQCSeed(context.Background(), PQCConfig{Role: RoleClient, PublicKeyFile: public, CiphertextFile: ct, Fingerprint: fingerprint})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	server, err := PQCSeed(context.Background(), PQCConfig{Role: RoleServer, PrivateKeyFile: private, CiphertextFile: ct})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	if !bytes.Equal(client.Bytes, server.Bytes) {
		t.Fatal("client and server derived different seeds")
	}
}
