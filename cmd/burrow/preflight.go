package main

// preflight.go is the `burrow preflight` subcommand: it checks a client key
// ring — a bounded size-capped read, the document's JSON shape and schema,
// and the key decoding the shape's own parser performs — and reports the
// ring's clients without loading it into the daemon. The daemon's audited
// open of the ring file and its keyring installation are not exercised
// here. It is a read-only command: it opens the ring file and nothing else
// — it never writes, renames, or creates a pidfile or a socket.
import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/spf13/cobra"
)

const preflightLong = `preflight validates a client key ring before a daemon loads it.

The command checks three things: the ring is read under the byte ceiling, the
document is classified by shape (v1, v2, or malformed), and the shape's own
parser validates the schema and decodes the keys on the bytes just read — the
file is never read twice. The daemon's load path adds an audited open of the
ring file and installs the parsed ring into the running keyring holder; those
steps are not exercised here, so what preflight reports is the ring's shape
and clients, not the daemon's admission verdict.

A v1 document is refused with the load path's refusal text: the client it
names, the expected algorithm, and the expected bundle size. Only an empty v1
document (no entry to name) loads, as an empty ring. A v2 document is the
only ring format this build's daemon loads: preflight parses it and reports
its IDs. A malformed document is reported with the parser's refusal, never
panicked on. A ring at or over the byte ceiling is refused by name with the
byte count and the cap, and never truncated.

Preflight writes nothing: it opens the ring file and nothing else.

Examples:
  burrow preflight clients.json
`

// newPreflightCommand builds `burrow preflight <ring-path>`.
func newPreflightCommand(stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "preflight <ring-path>",
		Short: "Validate a client key ring's shape, schema, and keys",
		Long:  preflightLong,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPreflight(args[0], stdout)
		},
	}
	return cmd
}

// runPreflight reads the ring through the bounded read, classifies it, and
// reports what the shape's own parser sees on the bytes just read. The
// oversize refusal is returned verbatim: its message already carries the
// command prefix and the named figures, so wrapping it would double the
// prefix and bury the byte count and the cap. Mutation: wrap the refusal in
// another prefix or swallow it, and the pinned refusal line goes red.
func runPreflight(path string, stdout io.Writer) error {
	raw, err := auth.ReadKeyRingBounded(path)
	if err != nil {
		var oversize *auth.ErrKeyRingOversize
		if errors.As(err, &oversize) {
			// The bounded read's refusal already names path, byte count and
			// cap; it is returned exactly once, unwrapped.
			return err
		}
		return fmt.Errorf("burrow: read key ring %s: %w", path, err)
	}
	shape := auth.ClassifyKeyRing(raw)
	if _, err := fmt.Fprintf(stdout, "burrow preflight: %s: %d bytes read, shape %s\n", path, len(raw), shape); err != nil {
		return err
	}
	switch shape {
	case auth.RingShapeV1:
		// A v1 document is refused at load: report the load path's refusal
		// on the bytes just read — it names the client, the expected
		// algorithm, and the expected bundle size. Only an empty v1
		// document (no entry to name) loads, as an empty ring.
		if _, err := auth.ParseKeyRing(raw); err != nil {
			return fmt.Errorf("burrow: preflight %s: %w", path, err)
		}
		_, err := fmt.Fprintf(stdout, "burrow preflight: %s: v1 document loads as an empty ring\n", path)
		return err
	case auth.RingShapeV2, auth.RingShapeV3:
		// The v2/v3 schemas are the ring formats this build loads: parse
		// with the daemon's own loader and report the clients it admits,
		// naming the detected shape exactly as the classifier sees it.
		ring, err := auth.ParseKeyRing(raw)
		if err != nil {
			return fmt.Errorf("burrow: preflight %s: %w", path, err)
		}
		ids := ring.IDs()
		_, err = fmt.Fprintf(stdout, "burrow preflight: %s: %s ring parses: %d clients, ids: %s\n",
			path, shape, len(ids), strings.Join(ids, ", "))
		return err
	default:
		// Malformed: report the parser's refusal rather than panicking. The
		// parser is the daemon's parser, so its refusal text is the one the
		// operator would see at load.
		if _, err := auth.ParseKeyRing(raw); err != nil {
			return fmt.Errorf("burrow: preflight %s: malformed ring: %w", path, err)
		}
		return fmt.Errorf("burrow: preflight %s: malformed ring", path)
	}
}
