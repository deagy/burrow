package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"github.com/deagy/burrow/auth"
	"github.com/spf13/cobra"
)

// identityKeygenOptions holds the identity-keygen flags.
type identityKeygenOptions struct {
	id            string
	out           string
	publicKeyFile string
}

const identityKeygenLong = `identity-keygen generates an Ed25519 client identity for the v2 handshake.

The private seed is written with mode 0600 and is exactly 32 bytes. The public
key is written as 64 hex characters with mode 0644; the operator adds that hex
to the server's clients.json key ring. The SHA-384 fingerprint is printed to
stderr. The seed itself is never printed.

The command is offline: it opens no network connection.

Examples:
  burrow identity-keygen --id alice --out alice.key --public-key-file alice.pub
`

// newIdentityKeygenCommand builds the identity-keygen subcommand.
func newIdentityKeygenCommand(stderr io.Writer) *cobra.Command {
	opts := &identityKeygenOptions{}

	cmd := &cobra.Command{
		Use:   "identity-keygen",
		Short: "Generate an Ed25519 client identity",
		Long:  identityKeygenLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runIdentityKeygen(opts, stderr)
		},
	}

	fl := cmd.Flags()
	fl.StringVar(&opts.id, "id", "", "client identity (1..64 bytes; required)")
	fl.StringVar(&opts.out, "out", "", "path of the 32-byte Ed25519 private seed to write (required; mode 0600)")
	fl.StringVar(&opts.publicKeyFile, "public-key-file", "", "path of the public key hex to write (required; mode 0644)")

	_ = cmd.MarkFlagRequired("id")
	_ = cmd.MarkFlagRequired("out")
	_ = cmd.MarkFlagRequired("public-key-file")

	return cmd
}

// runIdentityKeygen validates the flags and writes the identity files.
//
// The flags are validated before any file is touched, so a mistyped invocation
// never leaves a half-written identity behind.
func runIdentityKeygen(opts *identityKeygenOptions, stderr io.Writer) error {
	if err := opts.validate(); err != nil {
		return err
	}

	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("burrow: generate identity seed: %w", err)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	// U9: never mint a degenerate identity (identity element / all-zero).
	if err := auth.ValidatePublicKey(publicKey); err != nil {
		return fmt.Errorf("burrow: generated identity key: %w", err)
	}
	fingerprint := auth.IdentityFingerprint(publicKey)

	if err := os.WriteFile(opts.out, seed, 0o600); err != nil {
		return fmt.Errorf("burrow: write private seed: %w", err)
	}
	if err := os.Chmod(opts.out, 0o600); err != nil {
		return fmt.Errorf("burrow: set private seed mode: %w", err)
	}

	publicHex := []byte(hex.EncodeToString(publicKey))
	if err := os.WriteFile(opts.publicKeyFile, publicHex, 0o644); err != nil {
		return fmt.Errorf("burrow: write public key: %w", err)
	}
	if err := os.Chmod(opts.publicKeyFile, 0o644); err != nil {
		return fmt.Errorf("burrow: set public key mode: %w", err)
	}

	// The log names the id and the fingerprint. It never names the seed.
	fmt.Fprintf(stderr, "id=%s fingerprint=%s\n", opts.id, fingerprint)
	return nil
}

// validate checks the flags before any file is written.
func (o *identityKeygenOptions) validate() error {
	if len(o.id) < 1 || len(o.id) > 64 {
		return fmt.Errorf("burrow: --id must be 1..64 bytes, got %d", len(o.id))
	}
	if o.out == "" {
		return fmt.Errorf("burrow: --out is required")
	}
	if o.publicKeyFile == "" {
		return fmt.Errorf("burrow: --public-key-file is required")
	}
	return nil
}
