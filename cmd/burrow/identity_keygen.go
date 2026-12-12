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

	// rotateFlags carries --rotate/--validity: the sanctioned in-place
	// regeneration path and the window the operator records for the new key.
	rotateFlags

	// Retirement is a different action on the same identity surface, so it rides
	// this command's flags instead of opening a parallel command with a second
	// copy of the id and ring rules. When set it replaces generation: no seed is
	// written, the ring is edited instead.
	retire        bool
	retireOptions retireOptions
}

const identityKeygenLong = `identity-keygen generates a client identity for the v4 handshake.

The master seed is written with mode 0600 and is exactly 32 bytes. The public
file carries the v4 identity bundle — the ML-DSA-87 public key followed by the
Ed25519 public key, 2,624 bytes in hex — with mode 0644; that hex is exactly
the public_key value of a clients.json key ring entry (contract §2), the only
ring format this build loads. The SHA-384 fingerprint of the identity bundle is
printed to stderr. The seed itself is never printed.

Existing files are refused unless --force is given; both targets are checked
before anything is written, so a refused overwrite leaves no half-written
identity and names the existing identity's fingerprint.

Generation is offline: it opens no network connection. --retire is the
exception: it reads the daemon's control socket to count sessions first.

With --retire the command takes one key out of a running daemon's ring instead
of generating anything. It answers the compromise question — a key you no longer
trust while sessions are still using it — and it is not part of the routine
rotation runbook, where the old key simply ages out on its own validity window.
It reads the daemon's status socket and prints how many sessions the id holds
BEFORE it edits the ring file, so the count of sessions about to close is on
screen before anything can close them. Those sessions close on the next reload in
the reconnectable class ("key rotated"): the client re-authenticates on the id's
remaining key. Retirement never uses the terminal revocation close, because the
identity it leaves behind is still allowed to come back. The id must keep at
least one key, and --fingerprint is the whole 2,624-byte bundle in hex.

--rotate regenerates the identity in place: the new seed and public bundle
are published to the same destinations and each previous file is kept as
<path>.bak first. The backup is taken before anything is written, so a
rotation that cannot back up destroys nothing. --rotate replaces --force (the
two together are refused); a plain run without --rotate still refuses an
existing destination. This is the step the rotation runbook runs — no end
restarts.

--validity records the window the new key is meant to live in (a Go
duration; 8760h is one year). Generation is offline and writes no ring entry,
so the command prints the exact resulting not_after=<RFC3339> timestamp on
its result line for the operator to copy into the ring entry when adding the
key; the daemon's validity judge enforces what the ring says.

Examples:
  burrow identity-keygen --id alice --out alice.key --public-key-file alice.pub
  burrow identity-keygen --id alice --out alice.key --public-key-file alice.pub --force
  burrow identity-keygen --id alice --out alice.key --public-key-file alice.pub --rotate --validity 8760h
  burrow identity-keygen --retire --id alice --fingerprint <bundle-hex> \
      --clients-file /etc/burrow/clients.json --status-socket /run/burrow/burrow.sock
`

// newIdentityKeygenCommand builds the identity-keygen subcommand.
func newIdentityKeygenCommand(stderr io.Writer) *cobra.Command {
	opts := &identityKeygenOptions{}

	cmd := &cobra.Command{
		Use:   "identity-keygen",
		Short: "Generate a client identity for the v4 handshake, or retire one of its keys",
		Long:  identityKeygenLong,
		Args:  cobra.NoArgs,
	}

	fl := cmd.Flags()
	fl.StringVar(&opts.id, "id", "", "client identity (1..64 bytes; required)")
	fl.StringVar(&opts.out, "out", "", "path of the 32-byte identity master seed to write (required; mode 0600)")
	fl.StringVar(&opts.publicKeyFile, "public-key-file", "", "path of the identity bundle hex to write (required; mode 0644)")
	fl.BoolVar(&opts.force, "force", false, "overwrite existing identity files")
	opts.register(fl)
	fl.BoolVar(&opts.retire, "retire", false, "retire one key of an id from a running daemon's ring instead of generating an identity")
	fl.StringVar(&opts.retireOptions.fingerprint, "fingerprint", "", "with --retire: the retired key's identity bundle in hex (required)")
	fl.StringVar(&opts.retireOptions.clientsFile, "clients-file", "", "with --retire: ring document to edit (required)")
	fl.StringVar(&opts.retireOptions.statusSocket, "status-socket", "", "with --retire: the daemon's control socket, read to count live sessions first (required)")

	_ = cmd.MarkFlagRequired("id")
	// Generation needs a seed path and a public path; retirement writes neither,
	// so the two become required only when --retire is absent. PreRunE runs
	// before cobra checks the required flags, which is what lets the same command
	// carry both actions without asking a retiring operator for a seed file.
	_ = cmd.MarkFlagRequired("out")
	_ = cmd.MarkFlagRequired("public-key-file")
	cmd.PreRunE = func(cmd *cobra.Command, args []string) error {
		opts.validityGiven = cmd.Flags().Changed("validity")
		if err := opts.validateConflicts(opts.force, opts.retire); err != nil {
			return err
		}
		if !opts.retire {
			return nil
		}
		for _, name := range []string{"out", "public-key-file"} {
			if flag := cmd.Flags().Lookup(name); flag != nil {
				flag.Annotations[cobra.BashCompOneRequiredFlag] = []string{"false"}
			}
		}
		return nil
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if opts.retire {
			opts.retireOptions.id = opts.id
			return runRetire(cmd.Context(), &opts.retireOptions, cmd.OutOrStdout())
		}
		return runIdentityKeygen(opts, stderr)
	}

	return cmd
}

// runIdentityKeygen validates the generation flags and writes the identity
// files. The --retire path never reaches it; see runRetire.
//
// The flags are validated before any file is touched, so a mistyped invocation
// never leaves a half-written identity behind.
func runIdentityKeygen(opts *identityKeygenOptions, stderr io.Writer) error {
	if err := opts.validateConflicts(opts.force, opts.retire); err != nil {
		return err
	}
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
	// --rotate is the sanctioned in-place path: the previous material goes
	// to <path>.bak first (a backup that cannot be taken refuses here,
	// before any destination is written), and the refuse-if-exists guard is
	// skipped because replacing the existing pair is the whole point. A
	// plain re-run without --rotate still refuses exactly as before.
	if opts.rotate {
		if err := backupForRotate(opts.out, opts.publicKeyFile); err != nil {
			return err
		}
	}
	if !opts.force && !opts.rotate {
		if err := identityOverwriteGuard(opts.out, opts.publicKeyFile); err != nil {
			return err
		}
	}

	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("burrow: generate identity seed: %w", err)
	}
	// The published identity is the v4 bundle, derived from the master seed
	// exactly as the v4 exchange derives it: the .pub hex is the public_key
	// value of a v2-schema ring entry, byte for byte.
	bundle, err := auth.ExportClientBundle(seed)
	if err != nil {
		return err
	}
	// Never mint a degenerate identity (identity element / all-zero): the
	// Ed25519 component is what the v4 binder signs with.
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
	// Rotation implies overwrite: it is replacing the pair it just backed up.
	publishForce := opts.force || opts.rotate
	if err := secretfile.WriteSecret(opts.out, seed, publishForce); err != nil {
		return fmt.Errorf("burrow: write private seed: %w", err)
	}

	publicHex := []byte(hex.EncodeToString(bundle))
	if err := secretfile.Write(opts.publicKeyFile, publicHex, 0o644, publishForce); err != nil {
		return staged.restore(fmt.Errorf("burrow: write public key: %w", err))
	}

	// The log names the id and the fingerprint. It never names the seed.
	_, _ = fmt.Fprintf(stderr, "id=%s fingerprint=%s\n", opts.id, fingerprint)
	// The operator result line carries the rotation fields the runbook and
	// the CLI-surface gate read: the bundle fingerprint (sha384: form), the
	// selector, and not_after when --validity was given.
	printKeygenOperatorLine(stderr, bundle, opts.validity, opts.validityGiven)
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
// whose 32-byte master seed sits at path: the fingerprint of the published v4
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
