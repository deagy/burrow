package seedlayer

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
