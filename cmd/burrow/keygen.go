package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/deagy/burrow/seedlayer"
)

// keygenOptions holds the keygen flags.
type keygenOptions struct {
	privateKeyFile string
	publicKeyFile  string
	kem            string
}

const keygenLong = `keygen generates an ML-KEM-1024 keypair for the pqc seed source.

The private key is written with mode 0600 and the public key with mode 0644.
The SHA-384 fingerprint of the public key is printed to stderr; it is the
value the peer pins out of band with "burrow seed-source --fingerprint". The
key material itself is never printed.

The command is offline: it opens no network connection.

Examples:
  burrow keygen --private-key-file server.private --public-key-file server.public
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

	// The two flags the command cannot run without.
	_ = cmd.MarkFlagRequired("private-key-file")
	_ = cmd.MarkFlagRequired("public-key-file")

	return cmd
}

// runKeygen validates the flags and writes the keypair.
//
// The flags are validated before the first file is touched, so a mistyped
// invocation never leaves a half-written key behind.
func runKeygen(opts *keygenOptions, stderr io.Writer) error {
	if err := opts.validate(); err != nil {
		return err
	}
	publicPath, fingerprint, err := seedlayer.PQCKeygen(seedlayer.PQCConfig{
		PrivateKeyFile: opts.privateKeyFile,
		PublicKeyFile:  opts.publicKeyFile,
		KEM:            opts.kem,
	})
	if err != nil {
		return err
	}
	// The log names the public key file and its fingerprint. It never names
	// the key material.
	_, _ = fmt.Fprintf(stderr, "public_key=%s fingerprint=%s\n", publicPath, fingerprint)
	return nil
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
