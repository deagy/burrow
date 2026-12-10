package main

// export_bundle.go is the `burrow export` subcommand: the offline per-holder
// export of one client's public bundle from its own master seed. The seed is
// secret material and never leaves the holder's host: only the public bundle
// is printed or written, the printed text never echoes the seed, and the seed
// bytes are zeroed in place once the derivation is done. The command is
// offline: it needs no daemon, no conf file, and no network.
import (
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/secretfile"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/spf13/cobra"
)

const exportBundleLong = `export derives one client's public bundle from its own master seed.

The seed is read from --seed-file, a 32-byte file governed the way the identity
file the dial path reads is governed: it must be a regular file the caller can
read, its directory must not be writable outside its owner, and when the process
runs with root's privileges its mode must be neither writable nor readable
outside the owner. Any of those failing refuses the export outright, naming the
path, and nothing is written. Note the shape of that governance: a private seed
that is too exposed is refused, never warned about, so a seed file that passes
produces no output on stderr at all. The derivation is pure: the bundle is the
client's public material -- 2,624 bytes, printed as 5,248 hex characters on
stdout. The seed itself is never printed, and it is zeroed in place after the
derivation.

With --out (shorthand -o) the bundle hex is also written to a file (mode
0644; an existing target is refused unless --force). The command is offline:
no daemon, no conf file, no network.

Examples:
  burrow export --seed-file master.key
  burrow export --seed-file master.key --out bundle.hex
`

// newExportCommand builds `burrow export`.
func newExportCommand(stdout, stderr io.Writer) *cobra.Command {
	var seedFile string
	var outFile string
	var force bool
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export a client's public bundle from its master seed",
		Long:  exportBundleLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runExportBundle(seedFile, outFile, force, stdout, stderr)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&seedFile, "seed-file", "", "path to the 32-byte client master seed (required)")
	fl.StringVarP(&outFile, "out", "o", "", "also write the bundle hex to this file (mode 0644)")
	fl.BoolVar(&force, "force", false, "overwrite an existing --out target")
	_ = cmd.MarkFlagRequired("seed-file")
	return cmd
}

// runExportBundle reads the master seed through the private-seed audit the
// daemon's run path and the dial path use for their private seeds — the same
// rendering call those callers use — derives the public bundle, prints it as
// hex, and zeroes the seed in place. The seed bytes never reach the output:
// mutation — print or echo the seed anywhere in the output — turns the
// seed-absence assertions red.
func runExportBundle(seedFile, outFile string, force bool, stdout, stderr io.Writer) error {
	// The seed is private material, so it is read through the run-form
	// private-seed audit: a loose mode refuses on the privileged axis, a
	// missing file is named by the caller below, and the warning list is
	// rendered rather than dropped so the rendering matches the other two
	// private-seed callers. That list is empty for this audit class by
	// design — an over-exposed private seed is a refusal, not an advisory —
	// so nothing here should read as a warning path that carries traffic.
	// The seam is pinned with a synthetic warning (the command's own test),
	// because a production run of this command never reaches that write.
	audited, refusal := conf.AuditPrivateSeedsForRunBytes(stderr, seedFile)
	if refusal != nil {
		return refusal
	}
	seed, ok := audited[seedFile]
	// The seed is private material, so it is wiped on every exit path: the
	// secret bytes must not outlive the command's need for them, including
	// the refusal paths below that return before the derivation runs.
	defer func() {
		for i := range seed {
			seed[i] = 0
		}
	}()
	if !ok {
		return fmt.Errorf("read seed-file %s: %w", seedFile, fs.ErrNotExist)
	}
	if len(seed) != 32 {
		return fmt.Errorf("burrow: --seed-file must hold exactly 32 bytes, got %d", len(seed))
	}
	bundle, err := auth.ExportClientBundle(seed)
	if err != nil {
		return fmt.Errorf("burrow: export client bundle: %w", err)
	}
	bundleHex := hex.EncodeToString(bundle)
	if outFile != "" {
		if err := secretfile.Write(outFile, []byte(bundleHex), 0o644, force); err != nil {
			return fmt.Errorf("burrow: write bundle file: %w", err)
		}
	}
	_, err = fmt.Fprintln(stdout, bundleHex)
	return err
}
