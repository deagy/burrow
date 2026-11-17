// Command burrow is a small point-to-point stream tunnel. It forwards bytes
// between stdio and an encrypted tunnel connection. Run one side as
// `burrow serve` and the other as `burrow dial` with the same policy and seed.
//
// The command is a Cobra tree with four subcommands:
//
//	burrow serve        run the listening side of the tunnel
//	burrow dial         run the connecting side of the tunnel
//	burrow seed-source  derive a tunnel seed from a QKD key, an ML-KEM-1024
//	                    exchange, or a hybrid of both
//	burrow keygen       generate an ML-KEM-1024 keypair for the seed-source
//	                    pqc source
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/deagy/burrow/daemon"
	"github.com/deagy/burrow/tunnel"
)

func main() {
	err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "burrow:", err)
	}
	os.Exit(exitCode(err))
}

// exitCode maps flag.ErrHelp (a normal --help request) to success and every
// other error to a nonzero exit.
func exitCode(err error) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return 1
}

// completion waits for the stdin forwarder but gives cancellation precedence:
// if the context is cancelled, the CLI returns nil even when forwardDone is
// already closed and the forwarder has an error.
func completion(ctx context.Context, forwardDone <-chan struct{}, forwardErr *error, copyErr error) error {
	if ctx.Err() != nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return nil
	case <-forwardDone:
		if ctx.Err() != nil {
			return nil
		}
		if *forwardErr != nil {
			return *forwardErr
		}
		return copyErr
	}
}

// resolveSeed derives the shared seed from the most specific source, in order:
// --seed-file (raw bytes) > SEED_ENV (raw bytes) > --seed (hex). Reading from a
// file or env avoids exposing the seed in the process table the way hex argv
// does, while --seed hex is retained for backward compatibility.
func resolveSeed(seedHex, seedFilePath string) ([]byte, error) {
	if seedFilePath != "" {
		b, err := os.ReadFile(seedFilePath)
		if err != nil {
			return nil, fmt.Errorf("read seed-file: %w", err)
		}
		return b, nil
	}
	if env := os.Getenv("SEED_ENV"); env != "" {
		return []byte(env), nil
	}
	if seedHex != "" {
		b, err := hex.DecodeString(seedHex)
		if err != nil {
			return nil, fmt.Errorf("hex seed: %w", err)
		}
		return b, nil
	}
	return nil, nil
}

// tunnelFlags holds the flags every subcommand shares. They are registered as
// persistent flags on the root command, so serve, dial, seed-source, and
// keygen all accept them.
type tunnelFlags struct {
	policy       string
	seedHex      string
	seedFile     string
	mtu          int
	net          string
	readTimeout  time.Duration
	writeTimeout time.Duration
	dialTimeout  time.Duration
	evidenceFile string
}

// endpointFlags holds the flags that say where a tunnel side listens or
// connects.
type endpointFlags struct {
	addr  string
	ports string
	host  string
}

// daemonFlags holds the serve flags that only apply to daemon mode. Without
// --daemon the serve command stays one-shot, so these flags are inert.
type daemonFlags struct {
	daemon          bool
	maxClients      int
	shutdownTimeout time.Duration
}

const rootLong = `burrow forwards bytes between stdio and an encrypted point-to-point tunnel.

Two sides run burrow: "serve" listens, "dial" connects. Both sides need the
same policy and the same seed, supplied with --seed (hex), --seed-file (raw
bytes), or the SEED_ENV environment variable. A side listens on a single
address with --addr, or on a pool of TCP ports with --ports and --host; the
pool is a TCP transport feature and --addr and --ports are mutually exclusive.

The seed can also come from "seed-source", which derives it from QKD key
material, an ML-KEM-1024 shared secret, or a hybrid of both, writes the seed
file with mode 0600, and records the provenance in an evidence file. The seed
itself is never logged. "keygen" generates the ML-KEM-1024 keypair that the
PQC half of the seed source needs.

Examples:
  burrow serve --addr 127.0.0.1:9000 --policy aesgcm --seed-file seed.bin
  burrow dial --addr 127.0.0.1:9000 --policy aesgcm --seed-file seed.bin
  burrow serve --ports 4000,4001,4002 --host 127.0.0.1 --policy otp --seed-file seed.bin
  burrow serve --daemon --addr 127.0.0.1:9000 --max-clients 32 --shutdown-timeout 30s --policy aesgcm --seed-file seed.bin
  burrow seed-source --source hybrid --out seed.bin --evidence-file evidence.json
  burrow keygen --private-key-file server.private --public-key-file server.public
`

// newRootCommand builds the Cobra command tree.
//
// The help and usage text goes to stderr: stdout carries the tunnel payload
// and nothing else. That keeps the pre-Cobra contract, where `burrow serve
// --help` wrote to stderr.
func newRootCommand(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	shared := &tunnelFlags{}

	root := &cobra.Command{
		Use:   "burrow",
		Short: "Point-to-point encrypted stream tunnel",
		Long:  rootLong,
		Args:  cobra.NoArgs,
		// The command returns the error and lets the caller decide how to
		// report it: main prints it once, and the test wrapper inspects it.
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return fmt.Errorf("usage: burrow <serve|dial|seed-source|keygen> " +
				"(--addr ADDR | --ports P1,P2,... --host HOST) --policy " +
				"[--seed HEX | --seed-file PATH | SEED_ENV] [--mtu N] [--net tcp|unix] " +
				"[--read-timeout D] [--write-timeout D] [--dial-timeout D]")
		},
	}
	root.SetOut(stderr)
	root.SetErr(stderr)
	// The default completion command would add a fifth subcommand to the
	// tree; the documented structure is serve, dial, seed-source, and keygen.
	root.CompletionOptions.DisableDefaultCmd = true

	fl := root.PersistentFlags()
	fl.StringVar(&shared.policy, "policy", "otp", "encryption policy: plain, otp, or aesgcm")
	fl.StringVar(&shared.seedHex, "seed", "", "hex-encoded shared seed (legacy; prefer --seed-file or SEED_ENV)")
	fl.StringVar(&shared.seedFile, "seed-file", "", "path to a file holding the raw shared seed (overrides --seed)")
	fl.IntVar(&shared.mtu, "mtu", 0, "per-frame plaintext cap in bytes (0 = no explicit cap; io.Copy chunking)")
	fl.StringVar(&shared.net, "net", "tcp", "transport: tcp or unix")
	fl.DurationVar(&shared.readTimeout, "read-timeout", 0, "per-frame read deadline (0 = disabled)")
	fl.DurationVar(&shared.writeTimeout, "write-timeout", 0, "per-frame write deadline (0 = disabled)")
	fl.DurationVar(&shared.dialTimeout, "dial-timeout", 10*time.Second, "overall timeout for pool dial attempts (0 = caller context only)")
	fl.StringVar(&shared.evidenceFile, "evidence-file", "", "path of the JSON provenance record written by seed-source")

	root.AddCommand(
		newServeCommand(ctx, shared, stdin, stdout, stderr),
		newDialCommand(ctx, shared, stdin, stdout, stderr),
		newSeedSourceCommand(ctx, shared, stderr),
		newKeygenCommand(stderr),
	)
	return root
}

// newServeCommand builds the listening side of the tunnel.
func newServeCommand(ctx context.Context, shared *tunnelFlags, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	ep := &endpointFlags{}
	df := &daemonFlags{}
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Listen for a tunnel connection",
		Long: `serve listens for one tunnel connection and forwards it to stdio.

The listening side takes either a single address (--addr) or a TCP port pool
(--ports, with --host). The two are mutually exclusive, and a port pool
requires --net tcp. The peer dials the same address with "burrow dial".

With --daemon the command keeps its listeners open and serves many clients at
once instead of handling a single connection and exiting. Every accepted
connection becomes a session with its own id, and the session lifecycle is
logged to stderr. --max-clients caps the number of concurrent sessions (0 means
unlimited), and --shutdown-timeout bounds how long the daemon waits for the
active sessions to drain before it force-closes them.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTunnel(ctx, "serve", shared, ep, df, stdin, stdout, stderr)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&ep.addr, "addr", "", "single address to listen on; mutually exclusive with --ports")
	fl.StringVar(&ep.ports, "ports", "", "comma-separated TCP port pool, e.g. 4000,4001,4002 (mutually exclusive with --addr)")
	fl.StringVar(&ep.host, "host", "127.0.0.1", "host for the port pool")
	fl.BoolVar(&df.daemon, "daemon", false, "run as a long-running daemon that serves many concurrent sessions")
	fl.IntVar(&df.maxClients, "max-clients", 64, "maximum concurrent sessions in daemon mode (0 = unlimited)")
	fl.DurationVar(&df.shutdownTimeout, "shutdown-timeout", 10*time.Second, "how long the daemon waits for the active sessions to drain before it force-closes them")
	return cmd
}

// newDialCommand builds the connecting side of the tunnel.
func newDialCommand(ctx context.Context, shared *tunnelFlags, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	ep := &endpointFlags{}
	cmd := &cobra.Command{
		Use:   "dial",
		Short: "Connect to a tunnel and forward stdio",
		Long: `dial connects to one tunnel connection and forwards it to stdio.

The connecting side takes either a single address (--addr) or a TCP port pool
(--ports, with --host). The two are mutually exclusive, and a port pool
requires --net tcp. The pool attempt is bounded by --dial-timeout; the session
itself is not, so the timeout cannot tear down a live tunnel.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTunnel(ctx, "dial", shared, ep, nil, stdin, stdout, stderr)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&ep.addr, "addr", "", "single address to dial; mutually exclusive with --ports")
	fl.StringVar(&ep.ports, "ports", "", "comma-separated TCP port pool, e.g. 4000,4001,4002 (mutually exclusive with --addr)")
	fl.StringVar(&ep.host, "host", "127.0.0.1", "host for the port pool")
	return cmd
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return runContext(ctx, args, stdin, stdout, stderr)
}

// runContext builds the Cobra tree and executes it with args.
//
// The wrapper is the seam the tests use: every command is reachable through
// it, and the error it returns is the error the command produced.
func runContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if args == nil {
		args = []string{}
	}
	root := newRootCommand(ctx, stdin, stdout, stderr)
	root.SetArgs(args)

	cmd, err := root.ExecuteC()
	if err != nil {
		return err
	}
	// Cobra answers --help by printing the help text and returning no
	// error. The pre-Cobra CLI returned flag.ErrHelp for the same case, and
	// exitCode maps it to a successful exit, so the contract is preserved.
	if cmd != nil {
		if help, helpErr := cmd.Flags().GetBool("help"); helpErr == nil && help {
			return flag.ErrHelp
		}
	}
	return nil
}

// runTunnel validates the shared and endpoint flags and runs one side of the
// tunnel.
//
// The validation order is part of the contract: the seed and the policy are
// checked before the address, so a missing seed is reported as a missing seed
// rather than as a missing address.
//
// df carries the daemon-only serve flags. It is nil for the dial side, and
// the daemon path is taken only when df.Daemon is set: without --daemon the
// serve command stays one-shot.
func runTunnel(ctx context.Context, mode string, shared *tunnelFlags, ep *endpointFlags, df *daemonFlags, stdin io.Reader, stdout, stderr io.Writer) error {
	seed, err := resolveSeed(shared.seedHex, shared.seedFile)
	if err != nil {
		return err
	}
	if (shared.policy == "otp" || shared.policy == "aesgcm") && len(seed) == 0 {
		return fmt.Errorf("burrow: seed required for %q policy (use --seed, --seed-file, or SEED_ENV)", shared.policy)
	}

	if shared.readTimeout < 0 || shared.writeTimeout < 0 || shared.dialTimeout < 0 {
		return fmt.Errorf("burrow: timeouts must be non-negative, got read=%s write=%s dial=%s",
			shared.readTimeout, shared.writeTimeout, shared.dialTimeout)
	}

	if df != nil {
		if df.maxClients < 0 {
			return fmt.Errorf("burrow: --max-clients must be non-negative, got %d", df.maxClients)
		}
		if df.shutdownTimeout < 0 {
			return fmt.Errorf("burrow: --shutdown-timeout must be non-negative, got %s", df.shutdownTimeout)
		}
	}

	// A port pool is a TCP transport feature and is mutually exclusive with
	// the single --addr path. Unix transports use socket paths, not ports.
	var pool []string
	if ep.ports != "" {
		if ep.addr != "" {
			return fmt.Errorf("burrow: --addr and --ports are mutually exclusive")
		}
		if shared.net != "tcp" {
			return fmt.Errorf("burrow: port pool requires --net tcp, got %q", shared.net)
		}
		p, err := tunnel.ParsePortPool(ep.host, ep.ports)
		if err != nil {
			return err
		}
		pool = p
	} else if ep.addr == "" {
		return fmt.Errorf("burrow: --addr or --ports is required")
	}
	// Build the cipher for the role this side will use, so --mtu validation
	// accounts for the policy's actual framing overhead.
	isClient := mode == "dial"
	cipher, err := tunnel.NewPolicy().MakeFor(shared.policy, seed, isClient)
	if err != nil {
		return err
	}
	if shared.mtu < 0 {
		return fmt.Errorf("burrow: --mtu must be non-negative, got %d", shared.mtu)
	}
	maxMTU := tunnel.MaxFrame - cipher.Overhead()
	if shared.mtu > maxMTU {
		return fmt.Errorf("burrow: --mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
			shared.mtu, maxMTU, shared.policy, tunnel.MaxFrame, cipher.Overhead())
	}

	switch mode {
	case "serve":
		if df != nil && df.daemon {
			return serveDaemon(ctx, ep.addr, pool, shared.policy, shared.net, shared.mtu,
				shared.readTimeout, shared.writeTimeout, seed, df.maxClients, df.shutdownTimeout,
				stdin, stdout, stderr)
		}
		return serve(ctx, ep.addr, pool, shared.policy, shared.net, shared.mtu, shared.readTimeout, shared.writeTimeout, seed, stdin, stdout, stderr)
	case "dial":
		return dial(ctx, ep.addr, pool, shared.dialTimeout, shared.policy, shared.net, shared.mtu, shared.readTimeout, shared.writeTimeout, seed, stdin, stdout, stderr)
	default:
		return fmt.Errorf("burrow: unknown mode %q (want serve or dial)", mode)
	}
}

func serve(ctx context.Context, addr string, pool []string, policy, net string, mtu int, readTimeout, writeTimeout time.Duration, seed []byte, stdin io.Reader, stdout, stderr io.Writer) error {
	var (
		c   *tunnel.Conn
		err error
	)
	if len(pool) > 0 {
		c, err = tunnel.ListenPoolContext(ctx, "tcp", pool, policy, seed)
	} else {
		switch net {
		case "tcp", "unix":
			c, err = tunnel.ListenContext(ctx, net, addr, policy, seed)
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", net)
		}
	}
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetReadTimeout(readTimeout)
	c.SetWriteTimeout(writeTimeout)

	// Start the cancellation path before Handshake so a signal can force-close
	// the transport and unblock a stuck handshake. CloseTransport is used
	// instead of Close because it does not wait on handshakeMu.
	go func() {
		<-ctx.Done()
		_ = c.CloseTransport()
	}()

	if len(pool) > 0 {
		fmt.Fprintf(stderr, "serving pool %s [tcp] policy=%s\n", strings.Join(pool, ","), policy)
		if la := c.LocalAddr(); la != nil {
			fmt.Fprintf(stderr, "accepted on %s\n", la)
		}
	} else {
		fmt.Fprintf(stderr, "serving on %s [%s] policy=%s\n", addr, net, policy)
	}
	if err := c.Handshake(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("handshake: %w", err)
	}

	// stdin -> burrow: framed in <= mtu-byte chunks when mtu > 0, half-closing
	// once stdin is drained so the peer's reader sees EOF promptly.
	var forwardErr error
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		_, ferr := tunnel.ForwardChunked(c, stdin, mtu)
		forwardErr = ferr
		if cerr := c.CloseWrite(); cerr != nil {
			if forwardErr == nil {
				forwardErr = cerr
			} else {
				forwardErr = errors.Join(forwardErr, cerr)
			}
		}
	}()

	// On signal/ctx cancellation, force-close the transport so io.Copy returns
	// promptly. The cancellation goroutine is already running and may have
	// closed the transport before this point.
	_, copyErr := io.Copy(stdout, c)
	// Wait for the forwarder to finish flushing every frame before the deferred
	// Close runs: io.Copy returns as soon as we read the peer's EOF, which for
	// an empty peer happens almost immediately, so a plain defer c.Close() can
	// truncate in-flight writes and drop frames. A blocked local stdin must not
	// keep the process alive after cancellation.
	return completion(ctx, forwardDone, &forwardErr, copyErr)
}

// --- daemon mode: burrow serve --daemon ---

const (
	// forceCloseGrace bounds how long the daemon waits for the force-closed
	// sessions to unwind before it returns anyway.
	forceCloseGrace = 2 * time.Second
	// serveReturnWait bounds how long the daemon waits for the serve loop to
	// report that it stopped accepting.
	serveReturnWait = 5 * time.Second
	// drainPoll is the interval between two drain observations.
	drainPoll = 5 * time.Millisecond
)

// errDaemonStopping is returned by a session handler that is refused because
// the daemon is already draining.
var errDaemonStopping = errors.New("burrow: daemon is shutting down")

// lockedReader serializes the reads of a shared source. Every daemon session
// forwards the same stdin, so the reads must not race.
type lockedReader struct {
	mu sync.Mutex
	r  io.Reader
}

func (l *lockedReader) Read(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.r.Read(p)
}

// lockedWriter serializes the writes of a shared sink. Every daemon session
// writes to the same stdout and stderr, so the writes must not race.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// daemonRunner holds the state of one daemon process: the session registry,
// the live connections, and the sinks the sessions share.
type daemonRunner struct {
	registry *daemon.Registry

	mu       sync.Mutex
	conns    map[string]*tunnel.Conn
	inflight int
	stopping bool

	policy       string
	mtu          int
	readTimeout  time.Duration
	writeTimeout time.Duration

	ctx    context.Context
	stdin  *lockedReader
	stdout *lockedWriter
	log    *lockedWriter
}

// serveDaemon runs the long-lived daemon mode of serve: it keeps the listeners
// open, serves every accepted connection in its own session, and drains the
// active sessions when the context is cancelled.
func serveDaemon(ctx context.Context, addr string, pool []string, policy, netName string, mtu int,
	readTimeout, writeTimeout time.Duration, seed []byte, maxClients int, shutdownTimeout time.Duration,
	stdin io.Reader, stdout, stderr io.Writer) error {
	if len(pool) == 0 {
		switch netName {
		case "tcp", "unix":
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", netName)
		}
	}

	runner := &daemonRunner{
		registry:     daemon.NewRegistry(maxClients),
		conns:        make(map[string]*tunnel.Conn),
		policy:       policy,
		mtu:          mtu,
		readTimeout:  readTimeout,
		writeTimeout: writeTimeout,
		ctx:          ctx,
		stdin:        &lockedReader{r: stdin},
		stdout:       &lockedWriter{w: stdout},
		log:          &lockedWriter{w: stderr},
	}

	if len(pool) > 0 {
		runner.logf("daemon serving pool %s [tcp] policy=%s max_clients=%d\n",
			strings.Join(pool, ","), policy, maxClients)
	} else {
		runner.logf("daemon serving on %s [%s] policy=%s max_clients=%d\n",
			addr, netName, policy, maxClients)
	}

	// The serve loop owns the listeners and returns when the context is
	// cancelled. The daemon watches it in the background so the shutdown
	// sequence (stop accepting, drain, force-close) runs on this goroutine.
	serveErrCh := make(chan error, 1)
	go func() {
		var err error
		if len(pool) > 0 {
			err = tunnel.ServePoolContext(ctx, "tcp", pool, policy, seed, runner.handler)
		} else {
			err = tunnel.ServeContext(ctx, netName, addr, policy, seed, runner.handler)
		}
		serveErrCh <- err
	}()

	var serveErr error
	served := false
	select {
	case serveErr = <-serveErrCh:
		served = true
	case <-ctx.Done():
	}

	// Stop accepting new sessions: a connection that arrives after the
	// shutdown started is refused instead of opening a session that would
	// never be drained. The active sessions are not cut short here: a client
	// that is still talking gets the whole shutdown window to finish.
	runner.stopAccepting()
	if ctx.Err() != nil {
		// The shutdown path: mark the sessions draining and wait for them.
		runner.registry.SetDraining()
		runner.logf("state=draining\n")
		runner.drain(shutdownTimeout)
	}

	if !served {
		select {
		case serveErr = <-serveErrCh:
		case <-time.After(serveReturnWait):
		}
	}
	if serveErr != nil && ctx.Err() == nil {
		return serveErr
	}
	return nil
}

// handler runs one daemon session: it registers the session, forwards stdio
// for the connection, and unregisters the session when it ends.
//
// A handler error is returned to the serve loop, which logs it and keeps
// serving: one broken session must not stop the daemon.
func (r *daemonRunner) handler(c *tunnel.Conn) error {
	if !r.begin() {
		// The daemon is already draining: refuse the connection instead of
		// starting a session that would never be drained.
		_ = c.Close()
		return errDaemonStopping
	}
	defer r.end()

	id := newDaemonSessionID()
	remote := ""
	if ra := c.RemoteAddr(); ra != nil {
		remote = ra.String()
	}
	session := &daemon.Session{
		ID:         id,
		RemoteAddr: remote,
		Policy:     r.policy,
		StartedAt:  time.Now(),
		LastActive: time.Now(),
		State:      daemon.StateActive,
	}
	if err := r.registry.Add(session); err != nil {
		// The client cap is reached: fail closed and drop the connection.
		r.logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.policy, err)
		_ = c.Close()
		return err
	}
	r.track(id, c)
	r.logf("session=%s remote=%s policy=%s state=active\n", id, remote, r.policy)

	err := r.runSession(c)
	r.untrack(id)
	r.registry.Remove(id)
	if err != nil {
		r.logf("session=%s state=stopped err=%v\n", id, err)
	} else {
		r.logf("session=%s state=stopped\n", id)
	}
	return err
}

// runSession runs the per-connection logic of the one-shot serve path:
// handshake, forward stdio in both directions, then close.
func (r *daemonRunner) runSession(c *tunnel.Conn) error {
	c.SetReadTimeout(r.readTimeout)
	c.SetWriteTimeout(r.writeTimeout)

	if err := c.Handshake(); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}

	// stdin -> burrow: framed in <= mtu-byte chunks when mtu > 0, half-closing
	// once stdin is drained so the peer's reader sees EOF promptly.
	var forwardErr error
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		_, ferr := tunnel.ForwardChunked(c, r.stdin, r.mtu)
		forwardErr = ferr
		if cerr := c.CloseWrite(); cerr != nil {
			if forwardErr == nil {
				forwardErr = cerr
			} else {
				forwardErr = errors.Join(forwardErr, cerr)
			}
		}
	}()

	// The peer -> stdout direction runs until the peer closes its side.
	_, copyErr := io.Copy(r.stdout, c)
	return completion(r.ctx, forwardDone, &forwardErr, copyErr)
}

// logf writes one structured log line to the daemon log.
func (r *daemonRunner) logf(format string, args ...any) {
	fmt.Fprintf(r.log, format, args...)
}

// begin registers a session goroutine. It reports false once the daemon is
// draining, which is how a connection that arrives after the shutdown started
// is refused.
func (r *daemonRunner) begin() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return false
	}
	r.inflight++
	return true
}

// end unregisters a session goroutine.
func (r *daemonRunner) end() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inflight > 0 {
		r.inflight--
	}
}

// inflightCount returns the number of running session goroutines.
func (r *daemonRunner) inflightCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inflight
}

// track records the connection of a session so it can be force-closed.
func (r *daemonRunner) track(id string, c *tunnel.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns[id] = c
}

// untrack forgets the connection of a finished session.
func (r *daemonRunner) untrack(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, id)
}

// stopAccepting marks the daemon as draining so a connection that arrives
// after the shutdown started is refused instead of starting a new session.
func (r *daemonRunner) stopAccepting() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopping = true
}

// drain waits for the active sessions to finish, up to timeout. When the
// timeout expires the remaining sessions are force-closed.
func (r *daemonRunner) drain(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	// Two consecutive empty observations are needed: a session goroutine that
	// the serve loop spawned but that has not started yet would otherwise be
	// missed by a single empty reading.
	empty := 0
	for {
		if r.inflightCount() == 0 && r.registry.Count() == 0 {
			empty++
			if empty >= 2 {
				return
			}
		} else {
			empty = 0
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(drainPoll)
	}

	// The timeout expired: cut the remaining sessions short.
	r.forceCloseAll()
	grace := time.Now().Add(forceCloseGrace)
	for r.inflightCount() > 0 && time.Now().Before(grace) {
		time.Sleep(drainPoll)
	}
}

// forceCloseAll closes the transport of every live session.
func (r *daemonRunner) forceCloseAll() {
	r.mu.Lock()
	conns := make([]*tunnel.Conn, 0, len(r.conns))
	for _, c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()
	for _, c := range conns {
		_ = c.CloseTransport()
	}
}

// newDaemonSessionID returns a unique id for a daemon session. It reuses the
// seed-source session id: 16 random bytes from the crypto/rand source, hex
// encoded, carrying no key material.
func newDaemonSessionID() string {
	return newSessionID()
}

func dial(ctx context.Context, addr string, pool []string, dialTimeout time.Duration, policy, net string, mtu int, readTimeout, writeTimeout time.Duration, seed []byte, stdin io.Reader, stdout, stderr io.Writer) error {
	var (
		c   *tunnel.Conn
		err error
	)
	if len(pool) > 0 {
		// Bound the pool attempt only; the session itself keeps the caller's
		// context, so --dial-timeout cannot tear down the tunnel mid-stream.
		dctx := ctx
		var cancel context.CancelFunc
		if dialTimeout > 0 {
			dctx, cancel = context.WithTimeout(ctx, dialTimeout)
			defer cancel()
		}
		c, err = tunnel.DialPoolContext(dctx, "tcp", pool, policy, seed)
	} else {
		switch net {
		case "tcp", "unix":
			c, err = tunnel.DialContext(ctx, net, addr, policy, seed)
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", net)
		}
	}
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetReadTimeout(readTimeout)
	c.SetWriteTimeout(writeTimeout)

	// Start the cancellation path before Handshake so a signal can force-close
	// the transport and unblock a stuck handshake.
	go func() {
		<-ctx.Done()
		_ = c.CloseTransport()
	}()

	if len(pool) > 0 {
		selected := ""
		if ra := c.RemoteAddr(); ra != nil {
			selected = ra.String()
		}
		fmt.Fprintf(stderr, "dialing pool %s [tcp] selected %s policy=%s\n",
			strings.Join(pool, ","), selected, policy)
	} else {
		fmt.Fprintf(stderr, "dialing %s [%s] policy=%s\n", addr, net, policy)
	}
	if err := c.Handshake(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("handshake: %w", err)
	}

	// stdin -> burrow: framed in <= mtu-byte chunks when mtu > 0, half-closing
	// once stdin is drained so the peer's reader sees EOF promptly.
	var forwardErr error
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		_, ferr := tunnel.ForwardChunked(c, stdin, mtu)
		forwardErr = ferr
		if cerr := c.CloseWrite(); cerr != nil {
			if forwardErr == nil {
				forwardErr = cerr
			} else {
				forwardErr = errors.Join(forwardErr, cerr)
			}
		}
	}()

	// On signal/ctx cancellation, force-close the transport so io.Copy returns
	// promptly. The cancellation goroutine is already running and may have
	// closed the transport before this point.
	_, copyErr := io.Copy(stdout, c)
	// Wait for the forwarder to finish flushing every frame before the deferred
	// Close runs: io.Copy returns as soon as we read the peer's EOF, which for
	// an empty peer happens almost immediately, so a plain defer c.Close() can
	// truncate in-flight writes and drop frames. A blocked local stdin must not
	// keep the process alive after cancellation.
	return completion(ctx, forwardDone, &forwardErr, copyErr)
}
