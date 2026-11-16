package seedlayer

import (
	"context"
	"crypto/mlkem"
	"fmt"
	"os"
	"strings"
)

// KEMMLKEM1024 is the only supported key encapsulation mechanism.
const KEMMLKEM1024 = "ML-KEM-1024"

// Roles for the PQC seed source.
const (
	// RoleServer holds the decapsulation key and decapsulates the
	// ciphertext written by the client.
	RoleServer = "server"
	// RoleClient holds the public key and encapsulates to the server.
	RoleClient = "client"
)

// PQCKeygen generates an ML-KEM-1024 keypair and writes it to disk.
//
// The private key (the 64-byte "d || z" seed) is written to
// cfg.PrivateKeyFile with mode 0600; the public key is written to
// cfg.PublicKeyFile with mode 0644. It returns the public key file path and
// the SHA-384 hex fingerprint of the public key bytes, which is the value the
// client pins out of band.
//
// The private key is never logged.
func PQCKeygen(cfg PQCConfig) (string, string, error) {
	if cfg.PrivateKeyFile == "" {
		return "", "", fmt.Errorf("seedlayer: pqc keygen requires a private key file")
	}
	if cfg.PublicKeyFile == "" {
		return "", "", fmt.Errorf("seedlayer: pqc keygen requires a public key file")
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return "", "", fmt.Errorf("seedlayer: pqc keygen: %w", err)
	}
	private := dk.Bytes()
	public := dk.EncapsulationKey().Bytes()
	if err := writeFileMode(cfg.PrivateKeyFile, private, 0o600); err != nil {
		return "", "", fmt.Errorf("seedlayer: pqc keygen write private key: %w", err)
	}
	if err := writeFileMode(cfg.PublicKeyFile, public, 0o644); err != nil {
		return "", "", fmt.Errorf("seedlayer: pqc keygen write public key: %w", err)
	}
	return cfg.PublicKeyFile, Fingerprint(public), nil
}

// PQCSeed derives a seed from an ML-KEM-1024 exchange.
//
// The client role loads the public key, verifies the pinned fingerprint,
// encapsulates to the server, and writes the ciphertext to
// cfg.CiphertextFile with mode 0600. The server role loads the private key,
// reads the ciphertext, and decapsulates it. Both sides end up with the same
// shared secret, which is normalized to a 32-byte seed.
//
// The source fails closed: an unknown role, an unsupported KEM, a missing
// fingerprint, a fingerprint mismatch, and any file error all return an error
// and no seed. Key material is never logged.
func PQCSeed(ctx context.Context, cfg PQCConfig) (*Seed, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("seedlayer: pqc: %w", err)
	}
	if cfg.KEM != "" && !strings.EqualFold(cfg.KEM, KEMMLKEM1024) {
		return nil, fmt.Errorf("seedlayer: unsupported KEM %q, only %s is supported", cfg.KEM, KEMMLKEM1024)
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Role)) {
	case RoleServer:
		return pqcServerSeed(ctx, cfg)
	case RoleClient:
		return pqcClientSeed(ctx, cfg)
	case "":
		return nil, fmt.Errorf("seedlayer: pqc role must be %q or %q", RoleServer, RoleClient)
	default:
		return nil, fmt.Errorf("seedlayer: unsupported pqc role %q", cfg.Role)
	}
}

// pqcClientSeed encapsulates to the server and returns the shared seed.
func pqcClientSeed(ctx context.Context, cfg PQCConfig) (*Seed, error) {
	if cfg.PublicKeyFile == "" {
		return nil, fmt.Errorf("seedlayer: pqc client requires a public key file")
	}
	if cfg.CiphertextFile == "" {
		return nil, fmt.Errorf("seedlayer: pqc client requires a ciphertext file")
	}
	if cfg.Fingerprint == "" {
		return nil, fmt.Errorf("seedlayer: pqc client requires a pinned public key fingerprint")
	}
	public, err := os.ReadFile(cfg.PublicKeyFile)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc read public key: %w", err)
	}
	fingerprint := Fingerprint(public)
	if !strings.EqualFold(cfg.Fingerprint, fingerprint) {
		return nil, fmt.Errorf("seedlayer: pqc public key fingerprint mismatch: have %s, want %s", fingerprint, cfg.Fingerprint)
	}
	ek, err := mlkem.NewEncapsulationKey1024(public)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc parse public key: %w", err)
	}
	shared, ciphertext := ek.Encapsulate()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("seedlayer: pqc: %w", err)
	}
	if err := writeFileMode(cfg.CiphertextFile, ciphertext, 0o600); err != nil {
		return nil, fmt.Errorf("seedlayer: pqc write ciphertext: %w", err)
	}
	seedBytes, err := NormalizeSeed(shared, HashSHA384)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc shared secret: %w", err)
	}
	return &Seed{
		Bytes:       seedBytes,
		Method:      MethodPQC,
		Fingerprint: fingerprint,
	}, nil
}

// pqcServerSeed decapsulates the client's ciphertext and returns the shared
// seed.
func pqcServerSeed(ctx context.Context, cfg PQCConfig) (*Seed, error) {
	if cfg.PrivateKeyFile == "" {
		return nil, fmt.Errorf("seedlayer: pqc server requires a private key file")
	}
	if cfg.CiphertextFile == "" {
		return nil, fmt.Errorf("seedlayer: pqc server requires a ciphertext file")
	}
	private, err := os.ReadFile(cfg.PrivateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc read private key: %w", err)
	}
	dk, err := mlkem.NewDecapsulationKey1024(private)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc parse private key: %w", err)
	}
	fingerprint := Fingerprint(dk.EncapsulationKey().Bytes())
	if cfg.Fingerprint != "" && !strings.EqualFold(cfg.Fingerprint, fingerprint) {
		return nil, fmt.Errorf("seedlayer: pqc public key fingerprint mismatch: have %s, want %s", fingerprint, cfg.Fingerprint)
	}
	ciphertext, err := os.ReadFile(cfg.CiphertextFile)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc read ciphertext: %w", err)
	}
	shared, err := dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc decapsulate: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("seedlayer: pqc: %w", err)
	}
	seedBytes, err := NormalizeSeed(shared, HashSHA384)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc shared secret: %w", err)
	}
	return &Seed{
		Bytes:       seedBytes,
		Method:      MethodPQC,
		Fingerprint: fingerprint,
	}, nil
}

// writeFileMode writes data to path with the given mode.
//
// The mode is enforced explicitly: os.OpenFile does not change the
// permissions of a file that already exists.
func writeFileMode(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}
