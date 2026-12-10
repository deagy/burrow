package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/deagy/burrow/internal/secretfile"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/spf13/cobra"
)

// identityKeygenOptions holds the identity-keygen flags.
type identityKeygenOptions struct {
	id            string
	out           string
	publicKeyFile string
	force         bool
}

const identityKeygenLong = `identity-keygen generates a client identity for the v2 handshake.

The master seed is written with mode 0600 and is exactly 32 bytes. The public
file carries the v2 identity bundle — the ML-DSA-87 public key followed by the
Ed25519 public key, 2,624 bytes in hex — with mode 0644; that hex is exactly
the public_key value of a clients.json key ring entry (contract §2), the only
ring format this build loads. The SHA-384 fingerprint of the identity bundle is
printed to stderr. The seed itself is never printed.

Existing files are refused unless --force is given; both targets are checked
before anything is written, so a refused overwrite leaves no half-written
identity and names the existing identity's fingerprint.

The command is offline: it opens no network connection.

Examples:
  burrow identity-keygen --id alice --out alice.key --public-key-file alice.pub
  burrow identity-keygen --id alice --out alice.key --public-key-file alice.pub --force
`

// newIdentityKeygenCommand builds the identity-keygen subcommand.
func newIdentityKeygenCommand(stderr io.Writer) *cobra.Command {
	opts := &identityKeygenOptions{}

	cmd := &cobra.Command{
		Use:   "identity-keygen",
		Short: "Generate a client identity for the v2 handshake",
		Long:  identityKeygenLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runIdentityKeygen(opts, stderr)
		},
	}

	fl := cmd.Flags()
	fl.StringVar(&opts.id, "id", "", "client identity (1..64 bytes; required)")
	fl.StringVar(&opts.out, "out", "", "path of the 32-byte identity master seed to write (required; mode 0600)")
	fl.StringVar(&opts.publicKeyFile, "public-key-file", "", "path of the identity bundle hex to write (required; mode 0644)")
	fl.BoolVar(&opts.force, "force", false, "overwrite existing identity files")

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
	// The seed and the public key must land in two different files, so
	// --force cannot replace the seed it just published with public bytes. The
	// check runs before the seed is generated, so a refusal writes nothing.
	if err := refuseCollidingDestinations(
		destination{label: "--out", path: opts.out},
		destination{label: "--public-key-file", path: opts.publicKeyFile},
	); err != nil {
		return err
	}
	// The overwrite guard runs before any file is touched, so a refused
	// overwrite leaves no half-written identity. It mirrors server-keygen and
	// additionally names the existing identity's fingerprint.
	if !opts.force {
		if err := identityOverwriteGuard(opts.out, opts.publicKeyFile); err != nil {
			return err
		}
	}

	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("burrow: generate identity seed: %w", err)
	}
	// The published identity is the v2 bundle, derived from the master seed
	// exactly as the v4 exchange derives it: the .pub hex is the public_key
	// value of a v2 ring entry, byte for byte.
	bundle, err := auth.ExportClientBundle(seed)
	if err != nil {
		return err
	}
	// Never mint a degenerate identity (identity element / all-zero): the
	// Ed25519 component is what version-3 admission verifies against.
	if err := auth.ValidatePublicKey(bundle[auth.IdentityBundleSize-ed25519.PublicKeySize:]); err != nil {
		return fmt.Errorf("burrow: generated identity key: %w", err)
	}
	fingerprint := auth.IdentityFingerprint(bundle)

	// The writes are atomic and mode-safe: the seed lands at 0600 with no
	// write-then-chmod window, and an existing target is replaced only under
	// --force (the guard above is the friendly refusal; the helper's
	// refuse-if-exists closes the check-to-write race).
	//
	// The private target is staged first so a failure on
	// the second publish cannot leave the new seed beside the stale public
	// hex — restore() puts the pair back before the error is returned.
	staged, err := stageFile(opts.out, 0o600)
	if err != nil {
		return err
	}
	if err := secretfile.WriteSecret(opts.out, seed, opts.force); err != nil {
		return fmt.Errorf("burrow: write private seed: %w", err)
	}

	publicHex := []byte(hex.EncodeToString(bundle))
	if err := secretfile.Write(opts.publicKeyFile, publicHex, 0o644, opts.force); err != nil {
		return staged.restore(fmt.Errorf("burrow: write public key: %w", err))
	}

	// The log names the id and the fingerprint. It never names the seed.
	_, _ = fmt.Fprintf(stderr, "id=%s fingerprint=%s\n", opts.id, fingerprint)
	return nil
}

// identityOverwriteGuard refuses to overwrite an existing target without
// --force. It names the existing path, and when the existing private seed is
// readable it names the fingerprint of the identity that would be destroyed, so
// an operator who reruns keygen by habit can see which pinned identity is at
// stake before reaching for --force.
func identityOverwriteGuard(privatePath, publicPath string) error {
	for _, path := range []string{privatePath, publicPath} {
		_, err := os.Lstat(path)
		if err == nil {
			if path == privatePath {
				if fp, ok := existingIdentityFingerprint(path); ok {
					return fmt.Errorf("burrow: %s already holds identity fingerprint=%s; pass --force to overwrite", path, fp)
				}
			}
			return fmt.Errorf("burrow: %s already exists; pass --force to overwrite", path)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("burrow: check %s: %w", path, err)
		}
	}
	return nil
}

// existingIdentityFingerprint derives the SHA-384 fingerprint of the identity
// whose 32-byte master seed sits at path: the fingerprint of the published v2
// bundle, the same value identity-keygen prints. It returns ok=false when the
// file is not a readable 32-byte seed, so a guard refusal falls back to naming
// the path alone rather than reporting a bogus fingerprint.
func existingIdentityFingerprint(path string) (string, bool) {
	seed, err := os.ReadFile(path)
	if err != nil || len(seed) != ed25519.SeedSize {
		return "", false
	}
	bundle, err := auth.ExportClientBundle(seed)
	if err != nil {
		return "", false
	}
	return auth.IdentityFingerprint(bundle), true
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
