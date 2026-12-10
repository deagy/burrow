package main

// preflight.go is the `burrow preflight` subcommand: it validates a client
// key ring through the same bounded read and the same parsers the daemon's
// load path uses, and reports the shape of the document without loading it.
// It is a read-only command: it opens the ring file and nothing else — it
// never writes, renames, or creates a pidfile or a socket.
import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/spf13/cobra"
)

const preflightLong = `preflight validates a client key ring before a daemon loads it.

The command runs the same bounded read and the same parsers the daemon's load
path uses: the ring is read under the byte ceiling, classified by shape (v1,
v2, or malformed), and the shape's own parser runs on the bytes just read —
the file is never read twice — so what preflight reports is exactly what the
daemon would see.

A v1 document reports the entry count and the client IDs. A v2 document is
parsed and its IDs reported, but this build's daemon admits v1 rings only.
A malformed document is reported with the parser's refusal, never panicked
on. A ring at or over the byte ceiling is refused by name with the byte count
and the cap, and never truncated.

Preflight writes nothing: it opens the ring file and nothing else.

Examples:
  burrow preflight clients.json
`

// newPreflightCommand builds `burrow preflight <ring-path>`.
func newPreflightCommand(stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "preflight <ring-path>",
		Short: "Validate a client key ring the way the daemon will load it",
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
		// The daemon's v1 loader runs on the bytes just read; the file is
		// not opened again.
		ring, err := auth.ParseKeyRing(raw)
		if err != nil {
			return fmt.Errorf("burrow: preflight %s: %w", path, err)
		}
		ids := ring.IDs()
		_, err = fmt.Fprintf(stdout, "burrow preflight: %s: v1 ring loads: %d clients, ids: %s\n",
			path, len(ids), strings.Join(ids, ", "))
		return err
	case auth.RingShapeV2:
		// A v2 document is validated here so an operator can check a
		// post-activation ring today; the daemon's load path still refuses
		// it, and the report says so plainly.
		ring, err := auth.ParseKeyRingV2(raw)
		if err != nil {
			return fmt.Errorf("burrow: preflight %s: %w", path, err)
		}
		ids := ring.IDs()
		_, err = fmt.Fprintf(stdout, "burrow preflight: %s: v2 ring parses: %d clients, ids: %s; this build's daemon admits v1 rings only\n",
			path, len(ids), strings.Join(ids, ", "))
		return err
	default:
		// Malformed: report the parser's refusal rather than panicking. The
		// v1 parser is the daemon's parser, so its refusal text is the one
		// the operator would see at load.
		if _, err := auth.ParseKeyRing(raw); err != nil {
			return fmt.Errorf("burrow: preflight %s: malformed ring: %w", path, err)
		}
		return fmt.Errorf("burrow: preflight %s: malformed ring", path)
	}
}
