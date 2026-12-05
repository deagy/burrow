package seedlayer

import (
	"context"
	"crypto/mlkem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/deagy/burrow/internal/secretfile"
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
// Both files are published atomically with their final mode (see
// secretfile.Write), and the call refuses aliased targets: --private-key and
// --public-key must name two different files. Without that guard, writing the
// public key over the private key (the same file, or a symlink or hardlink to
// the same inode) silently replaced the private seed with public bytes while
// still reporting success. Existing targets are refused unless cfg.Force is
// set, refused AT THE PUBLISH (link onto an existing path fails atomically),
// not by a check that races a later create. The public file is written first
// so that a failure to publish it leaves the private key untouched; a failure
// on the private write rolls the public file back — removing it when this
// invocation created it, republishing its captured prior content otherwise.
//
// The private key is never logged.
func PQCKeygen(cfg PQCConfig) (string, string, error) {
	if cfg.PrivateKeyFile == "" {
		return "", "", fmt.Errorf("seedlayer: pqc keygen requires a private key file")
	}
	if cfg.PublicKeyFile == "" {
		return "", "", fmt.Errorf("seedlayer: pqc keygen requires a public key file")
	}
	if cfg.PrivateKeyFile == cfg.PublicKeyFile {
		return "", "", fmt.Errorf("seedlayer: pqc keygen: the private and public key files must differ (both %q)", cfg.PrivateKeyFile)
	}
	if same, err := sameExistingFile(cfg.PrivateKeyFile, cfg.PublicKeyFile); err != nil {
		return "", "", fmt.Errorf("seedlayer: pqc keygen: %w", err)
	} else if same {
		return "", "", fmt.Errorf("seedlayer: pqc keygen: the private and public key files are the same file (%q and %q)",
			cfg.PrivateKeyFile, cfg.PublicKeyFile)
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return "", "", fmt.Errorf("seedlayer: pqc keygen: %w", err)
	}
	private := dk.Bytes()
	public := dk.EncapsulationKey().Bytes()
	// Both are this call's own serialized scratch buffers and are dropped once
	// written: private is the 64-byte ML-KEM seed, public is the encapsulation
	// key handed to secretfile.Write. They are cleared on every path (success and
	// each write failure) so neither outlives the call. The deferred clear
	// runs after the return value is computed, which is safe because Fingerprint
	// has already rendered public to a string by then.
	defer clear(private)
	defer clear(public)

	// Public first: a failure here leaves the private seed exactly as it was.
	// The public file's content is captured before the
	// first publish so a private-publish failure restores the keypair peers
	// actually hold, instead of leaving this run's new public key beside the
	// old private key.
	oldPublic, hadPublic, err := readFileIfPresent(cfg.PublicKeyFile)
	if err != nil {
		return "", "", fmt.Errorf("seedlayer: pqc keygen: %w", err)
	}
	if err := secretfile.Write(cfg.PublicKeyFile, public, 0o644, cfg.Force); err != nil {
		return "", "", fmt.Errorf("seedlayer: pqc keygen write public key: %w", err)
	}
	// Private second: if this invocation just created the public file and the
	// private write fails, remove it so no half-written keypair survives; if
	// it replaced one, republish the captured bytes instead.
	if err := secretfile.Write(cfg.PrivateKeyFile, private, 0o600, cfg.Force); err != nil {
		if !hadPublic {
			_ = os.Remove(cfg.PublicKeyFile)
		} else if rerr := secretfile.Write(cfg.PublicKeyFile, oldPublic, 0o644, true); rerr != nil {
			return "", "", errors.Join(err, fmt.Errorf("seedlayer: pqc keygen restore public key: %w", rerr))
		}
		return "", "", fmt.Errorf("seedlayer: pqc keygen write private key: %w", err)
	}
	return cfg.PublicKeyFile, Fingerprint(public), nil
}

// sameExistingFile reports whether a and b both exist and resolve to the same
// file (the same inode), so an aliased keygen target is caught even when the two
// flags use different paths to it. A path that does not exist yet is never
// "same" as another.
func sameExistingFile(a, b string) (bool, error) {
	sa, err := os.Stat(a)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	sb, err := os.Stat(b)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return os.SameFile(sa, sb), nil
}

// readFileIfPresent returns path's content and whether it exists, telling a
// genuine "not there" apart from a stat/read failure the caller must not
// guess about (keygen staging relies on this: a capture error refuses the run before any
// publish; only ErrNotExist means there is nothing to roll back to).
func readFileIfPresent(path string) ([]byte, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return b, true, nil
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
	public, err := readPQCFile(cfg.PublicKeyFile, mlkem.EncapsulationKeySize1024)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc read public key: %w", err)
	}
	// public is this call's own buffer (readPQCFile hands ownership over); it is
	// cleared at return, after Encapsulate has consumed the encapsulation key.
	defer clear(public)
	fingerprint := Fingerprint(public)
	if !strings.EqualFold(cfg.Fingerprint, fingerprint) {
		return nil, fmt.Errorf("seedlayer: pqc public key fingerprint mismatch: have %s, want %s", fingerprint, cfg.Fingerprint)
	}
	ek, err := mlkem.NewEncapsulationKey1024(public)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc parse public key: %w", err)
	}
	shared, ciphertext := ek.Encapsulate()
	// Both are this call's own buffers: shared is the 32-byte ML-KEM shared secret,
	// ciphertext is handed to secretfile.Write. They are cleared on every path,
	// including the ctx/write/normalize failures below. NormalizeSeed
	// returns a fresh HKDF output, so clearing shared cannot disturb the seed.
	defer clear(shared)
	defer clear(ciphertext)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("seedlayer: pqc: %w", err)
	}
	if err := secretfile.Write(cfg.CiphertextFile, ciphertext, 0o600, true); err != nil {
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
	private, err := readPQCFile(cfg.PrivateKeyFile, mlkem.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc read private key: %w", err)
	}
	// private is this call's own copy of the 64-byte ML-KEM seed (readPQCFile
	// transfers ownership); cleared at return, after Decapsulate has consumed it.
	defer clear(private)
	dk, err := mlkem.NewDecapsulationKey1024(private)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc parse private key: %w", err)
	}
	fingerprint := Fingerprint(dk.EncapsulationKey().Bytes())
	if cfg.Fingerprint != "" && !strings.EqualFold(cfg.Fingerprint, fingerprint) {
		return nil, fmt.Errorf("seedlayer: pqc public key fingerprint mismatch: have %s, want %s", fingerprint, cfg.Fingerprint)
	}
	ciphertext, err := readPQCFile(cfg.CiphertextFile, mlkem.CiphertextSize1024)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc read ciphertext: %w", err)
	}
	// ciphertext is this call's own buffer (readPQCFile transfers ownership);
	// cleared at return, after Decapsulate has consumed it.
	defer clear(ciphertext)
	shared, err := dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: pqc decapsulate: %w", err)
	}
	// shared is the 32-byte ML-KEM shared secret and this call's own buffer;
	// cleared on every path. NormalizeSeed returns a fresh HKDF output, so
	// clearing shared cannot disturb the derived seed.
	defer clear(shared)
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

// readPQCFile reads a fixed-size PQC artifact (a 64-byte private seed, a
// 1568-byte encapsulation key, or a 1568-byte ciphertext) with the read bounded
// to size+1 bytes, so a wrong or oversized file is rejected without being loaded
// into memory. An oversized artifact (e.g. a 10 MiB file where a 1568-byte
// ciphertext is expected) fails fast with an "oversized" error rather than
// exhausting memory, and the call completes inside a short context deadline
// because at most size+1 bytes are ever read.
//
// The artifact is expected to be a regular file: a directory makes os.Open fail,
// and a non-regular file (a device or FIFO) yields the wrong size and is
// rejected. Errors are returned unprefixed; the caller names the operation.
func readPQCFile(path string, size int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, size+1))
	if err != nil {
		// data may hold bytes read before the failure (a private seed for the
		// private-key path); it is dropped without being returned, so it is
		// cleared rather than left for the garbage collector.
		clear(data)
		return nil, err
	}
	if int64(len(data)) > size {
		clear(data)
		return nil, fmt.Errorf("%s is oversized: want exactly %d bytes", path, size)
	}
	if int64(len(data)) != size {
		clear(data)
		return nil, fmt.Errorf("%s: expected %d bytes, got %d", path, size, len(data))
	}
	return data, nil
}
