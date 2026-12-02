package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/spf13/cobra"
)

// serverKeygenOptions holds the server-keygen flags.
type serverKeygenOptions struct {
	out           string
	publicKeyFile string
	force         bool
}

const serverKeygenLong = `server-keygen generates the Ed25519 server identity for the v2 handshake.

The private seed is written with mode 0600 and is exactly 32 bytes. The public
key is written as 32 raw bytes with mode 0644, by default alongside the seed as
<out>.pub; the operator pins that public key on the client with --server-key (or
[Server].ServerKey). The SHA-384 fingerprint is printed to stderr. The seed
itself is never printed.

Existing files are refused unless --force is given; both targets are checked
before anything is written, so a refused overwrite leaves no half-written key.

The command is offline: it opens no network connection.

Examples:
  burrow server-keygen --out /etc/burrow/server.key
  burrow server-keygen --out /etc/burrow/server.key --public-key-file /etc/burrow/server.pub --force
`

// newServerKeygenCommand builds the server-keygen subcommand.
func newServerKeygenCommand(stderr io.Writer) *cobra.Command {
	opts := &serverKeygenOptions{}

	cmd := &cobra.Command{
		Use:   "server-keygen",
		Short: "Generate the Ed25519 server identity",
		Long:  serverKeygenLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runServerKeygen(opts, stderr)
		},
	}

	fl := cmd.Flags()
	fl.StringVar(&opts.out, "out", "", "path of the 32-byte Ed25519 private seed to write (required; mode 0600)")
	fl.StringVar(&opts.publicKeyFile, "public-key-file", "", "path of the raw 32-byte public key to write (default: <out>.pub; mode 0644)")
	fl.BoolVar(&opts.force, "force", false, "overwrite existing key files")

	_ = cmd.MarkFlagRequired("out")

	return cmd
}

// publicPath resolves the public-key target, defaulting to <out>.pub.
func (o *serverKeygenOptions) publicPath() string {
	if o.publicKeyFile != "" {
		return o.publicKeyFile
	}
	return o.out + ".pub"
}

// runServerKeygen validates the flags and writes the server key files.
//
// The overwrite guard runs before any file is touched, so a refusal never
// leaves one new file next to one old file behind.
func runServerKeygen(opts *serverKeygenOptions, stderr io.Writer) error {
	if opts.out == "" {
		return fmt.Errorf("burrow: --out is required")
	}
	publicPath := opts.publicPath()

	// The seed and the public key must land in two different files. Left
	// unchecked, --force let the public write replace the seed that was just
	// published, so server.key ended up holding 32 public bytes at 0644 that
	// the daemon then accepted as its private seed. The check runs before the
	// key is generated, so a refusal writes nothing.
	publicLabel := "--public-key-file"
	if opts.publicKeyFile == "" {
		publicLabel = "the default <out>.pub target"
	}
	if err := refuseCollidingDestinations(
		destination{label: "--out", path: opts.out},
		destination{label: publicLabel, path: publicPath},
	); err != nil {
		return err
	}

	// Lstat, not Stat: an existing symlink target is refused too, and the
	// refusal never follows the link (the atomic publish uses os.Link, which
	// likewise refuses without dereferencing).
	if !opts.force {
		for _, path := range []string{opts.out, publicPath} {
			if _, err := os.Lstat(path); err == nil {
				return fmt.Errorf("burrow: %s already exists; pass --force to overwrite", path)
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("burrow: check %s: %w", path, err)
			}
		}
	}

	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("burrow: generate server key seed: %w", err)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	// A degenerate generated key (astronomically unlikely, but intake
	// policy is intake policy) never leaves the generator.
	if err := auth.ValidatePublicKey(publicKey); err != nil {
		return fmt.Errorf("burrow: generated server key: %w", err)
	}
	fingerprint := auth.IdentityFingerprint(publicKey)

	// The writes are atomic and mode-safe: the seed lands at 0600 with no
	// write-then-chmod window, and an existing target is replaced only under
	// --force (the preflight above is the friendly refusal; the helper's
	// refuse-if-exists closes the check-to-write race).
	//
	// The private target is staged first so a failure on
	// the second publish cannot leave the new seed beside the stale public
	// key — restore() puts the pair back before the error is returned.
	staged, err := stageFile(opts.out, 0o600)
	if err != nil {
		return err
	}
	if err := writeSecretFile(opts.out, seed, opts.force); err != nil {
		return fmt.Errorf("burrow: write private seed: %w", err)
	}
	if err := writePublishedFile(publicPath, publicKey, 0o644, opts.force); err != nil {
		return staged.restore(fmt.Errorf("burrow: write public key: %w", err))
	}

	// The log names the fingerprint. It never names the seed.
	_, _ = fmt.Fprintf(stderr, "server-key fingerprint=%s\n", fingerprint)
	return nil
}

// loadServerKeySeed reads the daemon's server identity seed: a file holding
// exactly the 32 raw Ed25519 seed bytes written by server-keygen. It returns
// the seed and the public key derived from it, so callers never need the
// private key itself. The strictness mirrors how --identity-file is read
// today: an exact-size check, no mode rule on read.
func loadServerKeySeed(path string) (seed []byte, pub []byte, err error) {
	seed, err = os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("server key file %s: %w", path, err)
	}
	return loadServerKeySeedBytes(path, seed)
}

// loadServerKeySeedBytes derives the public key from exactly the audited seed
// bytes the daemon read, so the fingerprint it logs describes the bytes it
// will actually authenticate with.
func loadServerKeySeedBytes(path string, seed []byte) (seedOut []byte, pub []byte, err error) {
	if len(seed) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("server key file %s: expected %d bytes, got %d", path, ed25519.SeedSize, len(seed))
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	pub = make([]byte, ed25519.PublicKeySize)
	copy(pub, privateKey.Public().(ed25519.PublicKey))
	zeroizePrivateKey(privateKey)
	// The derived identity is what the world pins and verifies; a seed
	// that derives a degenerate key is refused here, before any session.
	if err := auth.ValidatePublicKey(ed25519.PublicKey(pub)); err != nil {
		return nil, nil, fmt.Errorf("server key file %s: %w", path, err)
	}
	return seed, pub, nil
}

// loadServerPublicKey reads the client's pinned server public key: a file
// holding exactly the 32 raw Ed25519 public key bytes written by
// server-keygen. Public keys are not secret, so there is no mode rule.
func loadServerPublicKey(path string) ([]byte, error) {
	pub, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("server public key file %s: %w", path, err)
	}
	return loadServerPublicKeyBytes(path, pub)
}

// loadServerPublicKeyBytes validates exactly the audited pinned bytes and
// returns them, so the pin consumed names the bytes governed.
func loadServerPublicKeyBytes(path string, pub []byte) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("server public key file %s: expected %d bytes, got %d", path, ed25519.PublicKeySize, len(pub))
	}
	// The pinned server key is the client's trust anchor; the identity
	// element under it accepts any signature, so a pinned degenerate key is
	// refused at load.
	if err := auth.ValidatePublicKey(ed25519.PublicKey(pub)); err != nil {
		return nil, fmt.Errorf("server public key file %s: %w", path, err)
	}
	return pub, nil
}
