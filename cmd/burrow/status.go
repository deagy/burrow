package main

// status.go is the `burrow status` client: the one-shot socket reader and the
// table/JSON renderer. The daemon's status control socket (bind, probe,
// flock, serve, snapshot join) lives in internal/runner.
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/runner"
	"io"
	"net"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

// newStatusCommand builds `burrow status <socket-path> [--json]`.
func newStatusCommand(ctx context.Context, stdout, stderr io.Writer) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status <socket-path>",
		Short: "Ask a running daemon who is connected and how the traffic is going",
		Long: `status reads one status document from a daemon's control socket.

The daemon exposes its control socket with serve --daemon --status-socket PATH
(or the server conf's [Daemon].StatusSocket). Every connection to that socket
receives exactly one JSON document and EOF, so status is a read: it never asks
the daemon to change anything.

By default the document is rendered as a table of the daemon's sessions. With
--json the bytes the daemon sent are written to stdout verbatim, which is the
form to pipe into jq.

Status is unauthenticated apart from the socket's 0600 mode: anything that can
open the socket sees client ids, remote addresses, and counters.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			body, err := readStatusDocument(ctx, args[0])
			if err != nil {
				return err
			}
			if asJSON {
				_, err := stdout.Write(body)
				return err
			}
			var snap runner.StatusSnapshot
			if err := json.Unmarshal(body, &snap); err != nil {
				return fmt.Errorf("status: daemon sent an unreadable document: %w", err)
			}
			// The table mode renders only the current schema version. A
			// document whose version is anything else is refused with the same
			// unreadable-document wording: --json passes the bytes through
			// verbatim for scripts, but the table cannot render a schema it
			// does not pin. Mutation: drop this check and the
			// table renders an unknown-version document as if it were current.
			if snap.Version != runner.StatusVersion {
				return fmt.Errorf("status: daemon sent an unreadable document: version %d (expected %d)", snap.Version, runner.StatusVersion)
			}
			return renderStatus(stdout, snap)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the daemon's JSON document verbatim")
	return cmd
}

// dash renders an absent optional string as "-" so a table row never shows an
// empty field a reader must guess about.
func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// readStatusDocument dials the socket and reads the response to EOF, capped so
// a daemon that never closes cannot grow the client without bound.
//
// Cancellation is bound to the socket for the whole operation. The
// dial already honored ctx; the read did not, so a daemon that accepted and
// then stayed silent blocked `burrow status` forever (the 4-MiB cap bounds
// bytes, not time) and SIGINT could not interrupt it. runner.InterruptOnContext fails
// the blocked read the moment the command's context ends.
func readStatusDocument(ctx context.Context, path string) ([]byte, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("status: cannot reach daemon at %q: %w", path, err)
	}
	defer func() { _ = conn.Close() }()

	stop := runner.InterruptOnContext(ctx, conn)
	defer stop()

	body, err := readDocumentFrom(conn, path)
	if err != nil {
		return nil, err
	}
	return body, nil
}

// readDocumentFrom reads the response document off the connection. A read
// that breaks mid-document is a short read against the daemon's socket, not a
// reachability failure: the connect already succeeded, and saying so is
// what keeps a wedged or truncated daemon from being misdiagnosed.
func readDocumentFrom(r io.Reader, path string) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, runner.StatusResponseMax+1))
	if err != nil {
		return nil, fmt.Errorf("status: short read from %s: %w", path, err)
	}
	if len(body) > runner.StatusResponseMax {
		return nil, errors.New("status: daemon response too large")
	}
	// An empty body — or a body that does not end with a newline — is not a
	// status document. Refusing here keeps both modes failing closed: --json
	// would otherwise write the bytes verbatim and exit 0 over silence.
	if len(body) == 0 {
		return nil, errors.New("status: daemon sent an empty document")
	}
	if body[len(body)-1] != '\n' {
		return nil, errors.New("status: daemon sent an incomplete document (no trailing newline)")
	}
	return body, nil
}

// renderStatus writes the pinned human-readable form: a summary line, the
// keyring line, then the session table aligned by text/tabwriter. Rows without
// a client id print "-" in CLIENT, and stdio rows print "-" counters.
func renderStatus(w io.Writer, snap runner.StatusSnapshot) error {
	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "burrow daemon %s handshake=%s policy=%s clients=%d/%d uptime=%s fingerprint=%s\n",
		snap.Listening, snap.Handshake, snap.Policy, snap.Clients, snap.MaxClients,
		time.Duration(snap.UptimeSeconds)*time.Second, snap.Fingerprint)
	if snap.KeyRing != nil {
		_, _ = fmt.Fprintf(tw, "keyring: %s (%d clients, sha256 %s)\n",
			snap.KeyRing.Path, snap.KeyRing.Clients, snap.KeyRing.SHA256)
	} else {
		_, _ = fmt.Fprint(tw, "keyring: none\n")
	}
	// The daemon-scope identity line: the enforcement mode in force, the
	// clock every identity verdict is decided against, the furthest instant
	// that clock has ever handed out, how many times it stepped backward past
	// its tolerance, the expiry-warning window, and how many keys sit inside
	// it. All seven are daemon facts: they are printed with zero live
	// sessions. A clock the daemon has never consulted renders as "-".
	expiryWarn := "-"
	if snap.ExpiryWarnSeconds > 0 {
		expiryWarn = (time.Duration(snap.ExpiryWarnSeconds) * time.Second).String()
	}
	keyringBytes := "-"
	if snap.KeyRing != nil {
		keyringBytes = strconv.Itoa(snap.KeyRing.Bytes)
	}
	_, _ = fmt.Fprintf(tw, "identity: enforce=%s clock=%s max_seen_clock=%s backward_steps=%d expiry_warn=%s expiring_soon=%d keyring_bytes=%s\n",
		snap.RevocationEnforce, dash(snap.DaemonClock), dash(snap.MaxSeenClock),
		snap.ClockBackwardSteps, expiryWarn, snap.ExpiringSoon, keyringBytes)
	if snap.KeyRingLoadError != "" {
		_, _ = fmt.Fprintf(tw, "keyring load error: %s\n", snap.KeyRingLoadError)
	}
	// The QKD posture line: daemon-scope facts of the QKD posture itself,
	// printed with zero live sessions. Absent entirely when the posture is
	// off, so an off daemon's table keeps its exact previous form. An absent
	// key ID (nothing consumed yet) renders as "-".
	if snap.QKDChannel != "" {
		keyID := dash(snap.QKDKeyID)
		failures := int64(0)
		if snap.QKDFailures != nil {
			failures = *snap.QKDFailures
		}
		_, _ = fmt.Fprintf(tw, "qkd: channel=%s key_id=%s failures=%d\n",
			snap.QKDChannel, keyID, failures)
	}
	// The ESP posture line: daemon-scope counters of the kernel ESP data
	// plane (the owner's ruling of 2026-12-13), printed with zero live
	// sessions. Absent entirely while the posture is off, so a userspace
	// daemon's table keeps its exact previous form.
	if snap.ESPRefusals != nil && snap.ESPInstallFailures != nil {
		_, _ = fmt.Fprintf(tw, "esp: refusals=%d install_failures=%d\n",
			*snap.ESPRefusals, *snap.ESPInstallFailures)
	}
	_, _ = fmt.Fprint(tw, "CLIENT\tID\tPLANE\tSTATE\tREMOTE\tAGE\tREKEYS\tSENT\tRECV\tDROPPED\n")
	for _, s := range snap.Sessions {
		client := s.Client
		if client == "" {
			client = "-"
		}
		sent, recv, dropped := "-", "-", "-"
		if s.Sent != nil {
			sent = strconv.FormatInt(*s.Sent, 10)
		}
		if s.Recv != nil {
			recv = strconv.FormatInt(*s.Recv, 10)
		}
		if s.Dropped != nil {
			dropped = strconv.FormatInt(*s.Dropped, 10)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
			client, s.ID, s.Plane, s.State, s.Remote,
			time.Duration(s.AgeSeconds)*time.Second, s.Rekeys, sent, recv, dropped)
	}
	return tw.Flush()
}
