package main

// status.go is the daemon's operability surface: the daemon's Unix status
// control socket, the status document it answers with, and the `burrow status`
// client that renders it.
//
// The protocol is one-shot and request-free: the daemon binds a Unix stream
// socket, every connection receives exactly one newline-terminated JSON
// document, then EOF. Nothing on the socket mutates the daemon, so a status
// client cannot disturb a running session; the write deadline and the silent
// drop of a failed write keep a stalled or curious reader from becoming a
// daemon event.
//
// The document joins the frozen daemon.Registry (identity, state, timing) with
// the cmd-local live-session tracker (plane, packet counters, rekey epoch),
// which is why the join and the tracker live here rather than in daemon.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
)

const (
	// statusVersion is the status document schema version.
	statusVersion = 1
	// statusSocketPathMax is Linux's sun_path limit: a Unix socket address
	// longer than this cannot be bound, and the raw syscall message is not
	// something an operator should have to decode.
	statusSocketPathMax = 108
	// statusWriteDeadline bounds one status response write.
	statusWriteDeadline = 5 * time.Second
	// statusResponseMax caps what `burrow status` reads from a socket: a
	// daemon that never closes must not pin the client's memory.
	statusResponseMax = 4 << 20
)

// statusKeyRing is the key-ring block of the status document: the path the
// daemon loaded from, how many clients it holds, and the sha256 hex of the
// exact bytes it accepted. It is null in the document when no ring is
// configured.
type statusKeyRing struct {
	Path    string `json:"path"`
	Clients int    `json:"clients"`
	SHA256  string `json:"sha256"`
}

// statusSession is one session row. sent/recv/dropped are pointers so a stdio
// row omits the keys entirely: an stdio session has no packet counters, and
// omitting beats zero-filling.
type statusSession struct {
	ID         string `json:"id"`
	Client     string `json:"client"`
	Remote     string `json:"remote"`
	Plane      string `json:"plane"`
	Policy     string `json:"policy"`
	State      string `json:"state"`
	Auth       string `json:"auth"`
	StartedAt  string `json:"startedAt"`
	AgeSeconds int64  `json:"ageSeconds"`
	Rekeys     int    `json:"rekeys"`
	Sent       *int64 `json:"sent,omitempty"`
	Recv       *int64 `json:"recv,omitempty"`
	Dropped    *int64 `json:"dropped,omitempty"`
}

// statusSnapshot is the version 1 status document. The field order here is the
// wire order encoding/json emits, so it is part of the pinned contract.
type statusSnapshot struct {
	Version       int             `json:"version"`
	Fingerprint   string          `json:"fingerprint"`
	Listening     string          `json:"listening"`
	Handshake     string          `json:"handshake"`
	Policy        string          `json:"policy"`
	MaxClients    int             `json:"maxClients"`
	Clients       int             `json:"clients"`
	StartedAt     string          `json:"startedAt"`
	UptimeSeconds int64           `json:"uptimeSeconds"`
	KeyRing       *statusKeyRing  `json:"keyring"`
	Sessions      []statusSession `json:"sessions"`
}

// statusMeta carries the daemon-level facts the status document reports
// verbatim. They are decided when the daemon starts (what it listens on, which
// handshake it speaks, its server-key fingerprint, its client cap) and passed
// into the snapshot builder, so the daemonRunner itself keeps no duplicates of
// them.
type statusMeta struct {
	// listening is the listen address as the daemon logged it at serve time:
	// the single --addr, or the port pool joined the same way the serving log
	// line joins it.
	listening string
	// fingerprint is the server identity fingerprint, "" when the daemon has
	// no identity key.
	fingerprint string
	maxClients  int
}

// liveSession is one entry of the cmd-local live-session tracker: the per-plane
// data the registry does not carry. stats and epoch are nil for a session with
// no packet plane (epoch is also nil when a plane has no rekey counter to
// report).
type liveSession struct {
	id    string
	plane string
	stats func() packet.Stats
	epoch func() int
}

// trackSession registers a live session's plane and its counter accessors
// alongside the existing track/untrack lifecycle. The accessor closures are
// captured from locals by the caller, so reading them at snapshot time cannot
// race with the session goroutine that owns them.
func (r *daemonRunner) trackSession(id, plane string, stats func() packet.Stats, epoch func() int) {
	r.liveMu.Lock()
	defer r.liveMu.Unlock()
	if r.live == nil {
		r.live = make(map[string]liveSession)
	}
	r.live[id] = liveSession{id: id, plane: plane, stats: stats, epoch: epoch}
}

// untrackSession forgets a finished session. It runs in the same exit paths
// that untrack the connection and remove the registry entry.
func (r *daemonRunner) untrackSession(id string) {
	r.liveMu.Lock()
	defer r.liveMu.Unlock()
	delete(r.live, id)
}

// buildStatusSnapshot joins the registry with the live-session tracker. Only
// sessions the tracker knows about are listed, and each one reads its identity,
// state and timing from the registry, so a draining session is visible during
// the drain window and a session that has already left is gone from the next
// document. Rows are ordered by startedAt ascending, tie-broken by id.
func (r *daemonRunner) buildStatusSnapshot(meta statusMeta) statusSnapshot {
	now := time.Now()
	snap := statusSnapshot{
		Version:     statusVersion,
		Fingerprint: meta.fingerprint,
		Listening:   meta.listening,
		// Every daemon is an authenticated one now; the field stays in
		// the document (schema version 1, same field set) as a constant so
		// consumers keep parsing it.
		Handshake:     "v2",
		Policy:        r.policy,
		MaxClients:    meta.maxClients,
		Clients:       r.registry.Count(),
		StartedAt:     r.startedAt.UTC().Format(time.RFC3339),
		UptimeSeconds: int64(now.Sub(r.startedAt).Seconds()),
	}
	// The keyring block reads the holder's current unit: path, client count,
	// and hash always come from the same accepted generation, and the block
	// is null for a daemon with no ring.
	if ring, ringPath, ringSHA := r.keyRing.Snapshot(); ring != nil {
		snap.KeyRing = &statusKeyRing{
			Path:    ringPath,
			Clients: len(ring.IDs()),
			SHA256:  ringSHA,
		}
	}

	r.liveMu.Lock()
	entries := make([]liveSession, 0, len(r.live))
	for _, e := range r.live {
		entries = append(entries, e)
	}
	r.liveMu.Unlock()

	type timedRow struct {
		row   statusSession
		start time.Time
	}
	rows := make([]timedRow, 0, len(entries))
	for _, e := range entries {
		sess, ok := r.registry.Get(e.id)
		if !ok {
			// Registered by the tracker but not (or no longer) in the
			// registry: not a session an operator can act on yet.
			continue
		}
		row := statusSession{
			ID:         sess.ID,
			Client:     sess.ClientID,
			Remote:     sess.RemoteAddr,
			Plane:      e.plane,
			Policy:     sess.Policy,
			State:      string(sess.State),
			Auth:       sess.AuthMethod,
			StartedAt:  sess.StartedAt.UTC().Format(time.RFC3339),
			AgeSeconds: int64(now.Sub(sess.StartedAt).Seconds()),
		}
		if e.epoch != nil {
			row.Rekeys = e.epoch()
		}
		if e.stats != nil {
			st := e.stats()
			sent, recv, dropped := st.Sent, st.Recv, st.Dropped
			row.Sent, row.Recv, row.Dropped = &sent, &recv, &dropped
		}
		rows = append(rows, timedRow{row: row, start: sess.StartedAt})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].start.Equal(rows[j].start) {
			return rows[i].start.Before(rows[j].start)
		}
		return rows[i].row.ID < rows[j].row.ID
	})
	snap.Sessions = make([]statusSession, 0, len(rows))
	for _, tr := range rows {
		snap.Sessions = append(snap.Sessions, tr.row)
	}
	return snap
}

// loadKeyRingHashed loads the client key ring at path and reports the sha256
// hex of the raw bytes it loaded, so the status document and the startup log can
// name the exact bytes the daemon is running. This is
// a SINGLE read: the bytes are read once, hashed, and the SAME buffer is parsed
// through auth.ParseKeyRing, so the reported hash can never describe bytes other
// than the ring the daemon validated (a concurrent editor between a read-for-
// parse and a read-for-hash used to make that possible). The read failure is
// wrapped exactly as auth.LoadKeyRing wraps its own, so a missing or unreadable
// file reads the same here as on reload.
func loadKeyRingHashed(path string) (*auth.KeyRing, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("auth: read key ring: %w", err)
	}
	return loadKeyRingHashedBytes(path, raw)
}

// loadKeyRingHashedBytes parses exactly the audited bytes and reports the
// sha256 hex of those same bytes — the load the daemon consumes after
// trustAnchorAudit, so the reported hash can never describe bytes other than
// the ring the daemon validated.
func loadKeyRingHashedBytes(path string, raw []byte) (*auth.KeyRing, string, error) {
	ring, err := auth.ParseKeyRing(raw)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return ring, hex.EncodeToString(sum[:]), nil
}

// startStatusSocket binds the daemon's status socket when one is configured and
// starts serving it. It runs before the listener serves, so the socket exists
// exactly when sessions can exist, and a bind failure fails daemon startup. The
// returned shutdown function closes the listener and removes the socket file,
// and returns once that is done; it is safe to call more than once.
//
// The socket runs on its own context rather than the daemon's: the daemon
// context is cancelled the moment shutdown begins, and an operator has to be
// able to ask who is still draining throughout the drain window. The daemon
// calls the returned shutdown when its serve loop returns, after the drain, so
// the socket lives exactly as long as the daemon process does.
func (r *daemonRunner) startStatusSocket(meta statusMeta) (func(), error) {
	if r.statusSocket == "" {
		return func() {}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	shutdown, err := serveStatusSocket(ctx, r.statusSocket, func() statusSnapshot {
		return r.buildStatusSnapshot(meta)
	}, r.logf)
	if err != nil {
		cancel()
		return nil, err
	}
	return func() {
		shutdown()
		cancel()
	}, nil
}

// ErrStatusSocketNotSocket is returned when the configured status-socket path
// exists but is not a Unix socket. serveStatusSocket only ever removes a
// stale SOCKET a dead daemon left behind, because it knows how to recreate one;
// a regular file, directory, or any other object at that path is not its to
// delete, so it refuses and names it and the operator clears the path.
var ErrStatusSocketNotSocket = errors.New("status socket path exists and is not a socket")

// errUnprovableIdentity names a file-identity comparison that cannot be
// proven on this platform — the status-socket ownership check fails closed
// on it instead of silently treating every path as foreign.
var errUnprovableIdentity = errors.New("file identity unprovable on this platform")

// serveStatusSocket binds path and answers every connection with one status
// document. The path is checked against sun_path before it is touched, an
// existing path is probed by dialing (a live listener means another daemon owns
// the socket and startup fails; a stale socket file is removed; any other
// existing object is refused rather than deleted), and the bound socket is
// chmod'ed to 0600. On ctx cancellation, or when the returned shutdown function
// runs, the listener is closed and the file removed.
//
// Ownership: every removal of the path is ownership-aware and
// serialized. Socket inodes cannot be open(2)ed (ENXIO), so ownership is
// tokened by an flock on a root-owned 0600 lock file adjacent to the socket
// path: serveStatusSocket opens the lock file and holds the flock for its
// whole life. A startup that finds the lock held refuses with a distinct
// error instead of deleting a socket another owner is mid-lifecycle over,
// and a shutdown removes the path only while the path still names its own
// socket. A live daemon's socket therefore survives a concurrent, overlapping
// start or stop, even when the dial probe failed to see the listener.
func serveStatusSocket(ctx context.Context, path string, snapshot func() statusSnapshot, logf func(string, ...any)) (func(), error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}

	if len(path) > statusSocketPathMax {
		return nil, fmt.Errorf("status socket path %q too long (%d bytes, max %d)", path, len(path), statusSocketPathMax)
	}
	// Stale-file rule: dial before touching. A successful dial is a live daemon,
	// and taking its socket would silently split status traffic. A failed dial
	// over an existing path is either a stale socket (ours to remove) or some
	// other object (not ours to remove).
	stale := false
	if c, err := net.Dial("unix", path); err == nil {
		_ = c.Close()
		return nil, fmt.Errorf("status socket %q already in use", path)
	} else if info, lerr := os.Lstat(path); lerr == nil {
		if info.Mode().Type()&fs.ModeSocket == 0 {
			// Not a socket: the dial could not have reached a daemon, and this
			// is not a file serveStatusSocket created, so leave it alone.
			return nil, fmt.Errorf("%w: %s", ErrStatusSocketNotSocket, path)
		}
		// Only "nobody is listening" (ECONNREFUSED) makes a socket file stale:
		// another dial error — EACCES, resource pressure — can
		// come from a LIVE daemon we merely failed to reach, and removing its
		// socket would silently split status traffic.
		if !isConnectionRefused(err) {
			return nil, fmt.Errorf("status socket %q: %w", path, err)
		}
		stale = true
	}

	// Claim ownership BEFORE the path is touched. The flock is atomic:
	// exactly one startup at a time can hold it, and it is held from here to
	// the end of cleanup, so no other burrow owner can bind, unbind, or
	// reclaim this path while we do.
	lock, lerr := acquireStatusLock(path)
	if lerr != nil {
		return nil, lerr
	}
	if stale {
		// A stale socket file from a daemon that is no longer listening — and
		// no owner holds the lock, so this file is truly orphaned.
		if err := os.Remove(path); err != nil {
			if cerr := lock.Close(); cerr != nil {
				logf("status socket %q: lock close: %v", path, cerr)
			}
			return nil, fmt.Errorf("status socket %q: %w", path, err)
		}
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		if cerr := lock.Close(); cerr != nil {
			logf("status socket %q: lock close: %v", path, cerr)
		}
		return nil, fmt.Errorf("status socket %q: %w", path, err)
	}
	// The default-mode window between bind and chmod is a known risk;
	// the mode is what an operator observes and tests assert.
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		if rerr := os.Remove(path); rerr != nil {
			logf("status socket %q: remove path: %v", path, rerr)
		}
		if cerr := lock.Close(); cerr != nil {
			logf("status socket %q: lock close: %v", path, cerr)
		}
		return nil, fmt.Errorf("status socket %q: %w", path, err)
	}
	// Go's own unlink-on-close is turned off: the single ownership-aware
	// cleanup at shutdown is the only thing that ever removes this path.
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	// owner is the identity of the socket this serve bound. The lock makes
	// it impossible for another burrow owner to rebind the path meanwhile,
	// so a lstat now captures exactly our inode for the cleanup compare.
	owner, oerr := os.Lstat(path)
	if oerr != nil {
		_ = ln.Close()
		if rerr := os.Remove(path); rerr != nil {
			logf("status socket %q: remove path: %v", path, rerr)
		}
		if cerr := lock.Close(); cerr != nil {
			logf("status socket %q: lock close: %v", path, cerr)
		}
		return nil, fmt.Errorf("status socket %q: %w", path, oerr)
	}

	stop := make(chan struct{})
	loopDone := make(chan struct{})
	watcherDone := make(chan struct{})

	// The watcher owns closing the listener, so both shutdown paths (ctx done
	// and the explicit shutdown) take one code path and the accept loop always
	// unblocks on a closed listener.
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
		case <-stop:
		}
		_ = ln.Close()
	}()

	go func() {
		defer close(loopDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				break
			}
			go writeStatus(conn, snapshot)
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() { close(stop) })
		<-loopDone
		<-watcherDone
		// The one ownership-aware cleanup: remove the path only
		// while it still names THIS socket. Anything already replaced by
		// someone outside this protocol is left alone.
		if err := removeSocketPathIfOurs(path, owner, logf); err != nil {
			logf("status socket %q: remove path: %v", path, err)
		}
		if err := lock.Close(); err != nil { // releases ownership for the next claimant
			logf("status socket %q: lock close: %v", path, err)
		}
	}, nil
}

// statusLockPath is the lock file adjacent to the socket path: the same
// directory, the socket's name plus a ".lock" suffix. The lock file is
// root-owned 0600 and is never removed by the daemon — it is a stable
// identity the flock rides on, not a socket.
func statusLockPath(path string) string {
	return path + ".lock"
}

// acquireStatusLock opens the lock file adjacent to path with O_NOFOLLOW,
// fchmod's it 0600, and flock's it LOCK_EX|LOCK_NB. The returned file is held
// for the daemon's whole life; closing it releases the lock. A held lock
// refuses with the pinned "held by another status-socket owner" error.
func acquireStatusLock(path string) (*os.File, error) {
	lockPath := statusLockPath(path)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|oNoFollow, 0o600)
	if err != nil {
		return nil, fmt.Errorf("status socket %q: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("status socket %q: %w", path, err)
	}
	if err := tryFlockExclusive(f); err != nil {
		_ = f.Close()
		if errors.Is(err, errFlockHeld) {
			return nil, fmt.Errorf("status socket %q is held by another status-socket owner: %w", path, err)
		}
		return nil, fmt.Errorf("status socket %q: %w", path, err)
	}
	return f, nil
}

// removeSocketPathIfOurs removes path only when it still names the same
// object owner was captured for (same st_dev/st_ino). Anything else —
// already gone, already replaced — is left alone.
func removeSocketPathIfOurs(path string, owner os.FileInfo, logf func(string, ...any)) error {
	cur, err := os.Lstat(path)
	if err != nil {
		return nil // already gone: the ownership-aware cleanup does nothing
	}
	// Identity compare (st_dev/st_ino) is platform metadata: statowner_unix
	// proves it; statowner_other can never prove it and leaves the path.
	same, err := sameFileIdentity(cur, owner)
	if err != nil {
		logf("status socket %q: %v; leaving path alone\n", path, err)
		return nil
	}
	if same {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

// writeStatus answers one status connection: exactly one newline-terminated
// JSON document, then close. A failed write is not an error anyone can act on,
// so it is dropped.
func writeStatus(conn net.Conn, snapshot func() statusSnapshot) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(statusWriteDeadline))
	enc := json.NewEncoder(conn)
	_ = enc.Encode(snapshot())
}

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
			var snap statusSnapshot
			if err := json.Unmarshal(body, &snap); err != nil {
				return fmt.Errorf("status: daemon sent an unreadable document: %w", err)
			}
			// The table mode renders only the version 1 schema. A document
			// whose version is anything else is refused with the same
			// unreadable-document wording: --json passes the bytes through
			// verbatim for scripts, but the table cannot render a schema it
			// does not pin. Mutation: drop this check and the
			// table renders a v2 doc as if it were v1.
			if snap.Version != statusVersion {
				return fmt.Errorf("status: daemon sent an unreadable document: version %d (expected %d)", snap.Version, statusVersion)
			}
			return renderStatus(stdout, snap)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the daemon's JSON document verbatim")
	return cmd
}

// readStatusDocument dials the socket and reads the response to EOF, capped so
// a daemon that never closes cannot grow the client without bound.
//
// Cancellation is bound to the socket for the whole operation. The
// dial already honored ctx; the read did not, so a daemon that accepted and
// then stayed silent blocked `burrow status` forever (the 4-MiB cap bounds
// bytes, not time) and SIGINT could not interrupt it. interruptOnContext fails
// the blocked read the moment the command's context ends.
func readStatusDocument(ctx context.Context, path string) ([]byte, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("status: cannot reach daemon at %q: %w", path, err)
	}
	defer func() { _ = conn.Close() }()

	stop := interruptOnContext(ctx, conn)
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
	body, err := io.ReadAll(io.LimitReader(r, statusResponseMax+1))
	if err != nil {
		return nil, fmt.Errorf("status: short read from %s: %w", path, err)
	}
	if len(body) > statusResponseMax {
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
func renderStatus(w io.Writer, snap statusSnapshot) error {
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
