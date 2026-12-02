package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/deagy/burrow/pkg/seedlayer"
)

// keygenOptions holds the keygen flags.
type keygenOptions struct {
	privateKeyFile string
	publicKeyFile  string
	kem            string
	force          bool
}

const keygenLong = `keygen generates an ML-KEM-1024 keypair for the pqc seed source.

The private key is written with mode 0600 and the public key with mode 0644.
The SHA-384 fingerprint of the public key is printed to stderr; it is the
value the peer pins out of band with "burrow seed-source --fingerprint". The
key material itself is never printed.

Existing files are refused unless --force is given, so a rerun cannot silently
replace a keypair every pinned peer depends on. The private and public targets
must name two different files, and every target is checked before the keypair is
generated, so a refused run leaves the existing keypair untouched.

The command is offline: it opens no network connection.

Examples:
  burrow keygen --private-key-file server.private --public-key-file server.public
  burrow keygen --private-key-file server.private --public-key-file server.public --force
`

// newKeygenCommand builds the keygen subcommand.
func newKeygenCommand(stderr io.Writer) *cobra.Command {
	opts := &keygenOptions{}

	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate an ML-KEM-1024 keypair",
		Long:  keygenLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runKeygen(opts, stderr)
		},
	}

	fl := cmd.Flags()
	fl.StringVar(&opts.privateKeyFile, "private-key-file", "", "path of the private key file to write (required; written with mode 0600)")
	fl.StringVar(&opts.publicKeyFile, "public-key-file", "", "path of the public key file to write (required; written with mode 0644)")
	fl.StringVar(&opts.kem, "kem", seedlayer.KEMMLKEM1024, "key encapsulation mechanism: only ML-KEM-1024 is supported")
	fl.BoolVar(&opts.force, "force", false, "overwrite existing key files")

	// The two flags the command cannot run without.
	_ = cmd.MarkFlagRequired("private-key-file")
	_ = cmd.MarkFlagRequired("public-key-file")

	return cmd
}

// runKeygen validates the flags and writes the keypair.
//
// The flags are validated before the first file is touched, so a mistyped
// invocation never leaves a half-written key behind. The overwrite guard and
// the destination-collision guard also run before
// generation: a refused run replaces nothing and writes nothing.
func runKeygen(opts *keygenOptions, stderr io.Writer) error {
	if err := opts.validate(); err != nil {
		return err
	}
	if err := refuseCollidingDestinations(
		destination{label: "--private-key-file", path: opts.privateKeyFile},
		destination{label: "--public-key-file", path: opts.publicKeyFile},
	); err != nil {
		return err
	}
	if !opts.force {
		if err := keypairOverwriteGuard(opts.privateKeyFile, opts.publicKeyFile); err != nil {
			return err
		}
	}
	publicPath, fingerprint, err := seedlayer.PQCKeygen(seedlayer.PQCConfig{
		PrivateKeyFile: opts.privateKeyFile,
		PublicKeyFile:  opts.publicKeyFile,
		KEM:            opts.kem,
		// The overwrite guard above pre-checks the paths; Force carries the
		// decision down to the publish primitive itself, so a file created
		// between the guard and the publish is still refused atomically
		// (link-refuse) instead of silently replaced.
		Force: opts.force,
	})
	if err != nil {
		return err
	}
	// The log names the public key file and its fingerprint. It never names
	// the key material.
	_, _ = fmt.Fprintf(stderr, "public_key=%s fingerprint=%s\n", publicPath, fingerprint)
	return nil
}

// keypairOverwriteGuard refuses to overwrite an existing keypair target
// without --force, in the same style as the server-keygen and identity-keygen
// guards: Lstat (symlinks refused, never followed), refusal names the path and
// points at --force.
func keypairOverwriteGuard(privatePath, publicPath string) error {
	for _, path := range []string{privatePath, publicPath} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("burrow: %s already exists; pass --force to overwrite", path)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("burrow: check %s: %w", path, err)
		}
	}
	return nil
}

// destination names one file a command writes, together with the flag that
// produced it, for the collision guard below.
type destination struct {
	label string
	path  string
}

// refuseCollidingDestinations refuses a write plan in which two destinations
// name the same file: the same cleaned path, or, when both
// exist, the same inode (a symlink or hardlink alias). Empty paths are not
// destinations. The check must run before anything is generated, fetched, or
// published, so a refusal never leaves a half-written key or a clobbered seed.
func refuseCollidingDestinations(destinations ...destination) error {
	for i := range destinations {
		if destinations[i].path == "" {
			continue
		}
		for j := i + 1; j < len(destinations); j++ {
			if destinations[j].path == "" {
				continue
			}
			same, err := sameDestination(destinations[i].path, destinations[j].path)
			if err != nil {
				return fmt.Errorf("burrow: check %s: %w", destinations[j].path, err)
			}
			if same {
				return fmt.Errorf("burrow: %s and %s name the same file (%q and %q); the destinations must differ",
					destinations[i].label, destinations[j].label, destinations[i].path, destinations[j].path)
			}
		}
	}
	return nil
}

// sameDestination reports whether a and b name one and the same file: the same
// cleaned path, or, when both exist, the same inode, which also catches a
// symlink or hardlink alias of the other destination. A path that does not
// exist yet can never be "the same" as another. The stat errors other than
// "not exists" are returned so the caller refuses on them instead of guessing.
func sameDestination(a, b string) (bool, error) {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true, nil
	}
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

// validate checks the flags before any file is written.
func (o *keygenOptions) validate() error {
	if o.privateKeyFile == "" {
		return fmt.Errorf("burrow: --private-key-file is required")
	}
	if o.publicKeyFile == "" {
		return fmt.Errorf("burrow: --public-key-file is required")
	}
	if o.kem != "" && !strings.EqualFold(o.kem, seedlayer.KEMMLKEM1024) {
		return fmt.Errorf("burrow: --kem %q: only %s is supported", o.kem, seedlayer.KEMMLKEM1024)
	}
	return nil
}

// zeroizePrivateKey clears a transient derived Ed25519 private key in place.
// The derived key is a copy of the seed's bytes; the loader never returns
// it, so a zeroed copy is the only surviving residue.
func zeroizePrivateKey(k []byte) {
	for i := range k {
		k[i] = 0
	}
}
