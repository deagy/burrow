package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/secretfile"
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

	// rotateFlags carries --rotate/--validity, identical in meaning to
	// identity-keygen's pair.
	rotateFlags
}

const serverKeygenLong = `server-keygen generates the Ed25519 server identity for the v4 handshake.

The private master seed is written with mode 0600 and is exactly 32 bytes. The
v4 public bundle (ML-DSA-87 pubkey || Ed25519 element, derived from the seed)
is what the daemon presents and what clients verify; the .pub file holds the
bundle's 32-byte Ed25519 element with mode 0644, by default alongside the seed
as <out>.pub. The operator pins that element on the client with --server-key
(or [Server].ServerKey). The SHA-384 fingerprint of the whole bundle is printed
to stderr — the same value the daemon logs and the client verifies. The seed
itself is never printed.

Existing files are refused unless --force is given; both targets are checked
before anything is written, so a refused overwrite leaves no half-written key.

The command is offline: it opens no network connection.

--rotate regenerates the server identity in place: the new seed and public
element are published to the same destinations and each previous file is kept
as <path>.bak first. The backup runs before anything is written, so a
rotation that cannot back up destroys nothing. --rotate replaces --force (the
two together are refused); a plain run without --rotate still refuses an
existing destination. After the reload, clients add the new fingerprint to
their pin files and reload with SIGUSR1 — no end restarts.

--validity records the window the new identity is meant to live in (a Go
duration; 8760h is one year). The command is offline and writes no ring
entry, so it prints the resulting not_after=<RFC3339> timestamp for the
operator to carry into whatever validity record the deployment keeps.

Examples:
  burrow server-keygen --out /etc/burrow/server.key
  burrow server-keygen --out /etc/burrow/server.key --public-key-file /etc/burrow/server.pub --force
  burrow server-keygen --out /etc/burrow/server.key --rotate --validity 8760h
`

// newServerKeygenCommand builds the server-keygen subcommand.
func newServerKeygenCommand(stderr io.Writer) *cobra.Command {
	opts := &serverKeygenOptions{}

	cmd := &cobra.Command{
		Use:   "server-keygen",
		Short: "Generate the Ed25519 server identity",
		Long:  serverKeygenLong,
		Args:  cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			opts.validityGiven = cmd.Flags().Changed("validity")
			return opts.validateConflicts(opts.force, false)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return runServerKeygen(opts, stderr)
		},
	}

	fl := cmd.Flags()
	fl.StringVar(&opts.out, "out", "", "path of the 32-byte Ed25519 private seed to write (required; mode 0600)")
	fl.StringVar(&opts.publicKeyFile, "public-key-file", "", "path of the 32-byte server identity element to write (default: <out>.pub; mode 0644)")
	fl.BoolVar(&opts.force, "force", false, "overwrite existing key files")
	opts.register(fl)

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
	if err := opts.validateConflicts(opts.force, false); err != nil {
		return err
	}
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
	// --rotate is the sanctioned in-place path (see identity-keygen): the
	// pair is backed up to <path>.bak before any write, and the
	// refuse-if-exists guard is skipped. A plain run without --rotate still
	// refuses exactly as before.
	if opts.rotate {
		if err := backupForRotate(opts.out, publicPath); err != nil {
			return err
		}
	}
	if !opts.force && !opts.rotate {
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
	// The bundle is the identity the daemon will present; the .pub file is
	// the element a client pins (the element pin compares against the same
	// last 32 bytes of the presented bundle).
	bundle, err := auth.ExportClientBundle(seed)
	if err != nil {
		return fmt.Errorf("burrow: derive server identity: %w", err)
	}
	publicKey := bundle[len(bundle)-ed25519.PublicKeySize:]
	// A degenerate derived element (astronomically unlikely, but intake
	// policy is intake policy) never leaves the generator.
	if err := auth.ValidatePublicKey(ed25519.PublicKey(publicKey)); err != nil {
		return fmt.Errorf("burrow: generated server key: %w", err)
	}
	fingerprint := auth.IdentityFingerprint(bundle)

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
	// Rotation implies overwrite: it is replacing the pair it just backed up.
	publishForce := opts.force || opts.rotate
	if err := secretfile.WriteSecret(opts.out, seed, publishForce); err != nil {
		return fmt.Errorf("burrow: write private seed: %w", err)
	}
	if err := secretfile.Write(publicPath, publicKey, 0o644, publishForce); err != nil {
		return staged.restore(fmt.Errorf("burrow: write public key: %w", err))
	}

	// The operator summary precedes the fingerprint line: the shipped golden
	// anchors that line as the last output (`^server-key fingerprint=...\n$`),
	// so the additive line goes above it, never below.
	printKeygenOperatorLine(stderr, bundle, opts.validity, opts.validityGiven)
	// The log names the fingerprint. It never names the seed.
	_, _ = fmt.Fprintf(stderr, "server-key fingerprint=%s\n", fingerprint)
	return nil
}

// loadServerPublicKey reads the client's pinned server identity element: a
// file holding exactly the 32 raw Ed25519 element bytes written by
// server-keygen (the last 32 bytes of the bundle the server presents). Public
// material is not secret, so there is no mode rule.
func loadServerPublicKey(path string) ([]byte, error) {
	pub, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("server public key file %s: %w", path, err)
	}
	return iface.LoadServerPublicKeyBytes(path, pub)
}
