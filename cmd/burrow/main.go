// Command burrow is a small point-to-point stream tunnel. It forwards bytes
// between stdio and an encrypted tunnel connection. Run one side as
// `burrow serve` and the other as `burrow dial` with the same policy and seed.
//
// The command is a Cobra tree with nine subcommands:
//
//	burrow serve          run the listening side of the tunnel
//	burrow dial           run the connecting side of the tunnel
//	burrow up             bring up a VPN from a conf file (interface + daemon/client)
//	burrow down           tear down the interface a conf file brought up
//	burrow status         read the status document from a daemon control socket
//	burrow seed-source    derive a tunnel seed from a QKD key, an ML-KEM-1024
//	                      exchange, or a hybrid of both
//	burrow keygen         generate an ML-KEM-1024 keypair for the seed-source
//	                      pqc source
//	burrow identity-keygen generate an Ed25519 client identity for v2 auth
//	burrow server-keygen  generate an Ed25519 server identity keypair for v2 auth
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
	"syscall"
	"time"

	"github.com/spf13/cobra"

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

// truncatedField returns the line-end `state=truncated` field (T7 append idiom:
// fields append at end of line) for a session whose end error is a tunnel
// truncation (transport ended without an authenticated EOF frame), and "" for
// every other end so existing close lines stay byte-identical.
func truncatedField(err error) string {
	if errors.Is(err, tunnel.ErrTruncated) {
		return " state=truncated"
	}
	return ""
}

// closeErrField returns the line-end ` err=%v` field (T7 append idiom) for a
// non-nil Conn.Close error, so close-path failures stop vanishing; a clean
// close keeps every close line byte-identical.
func closeErrField(err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprintf(" err=%v", err)
}

// streamErrField returns the line-end ` stream_err=%v` field (T7 append idiom)
// naming why a packet session's stream died, for the ends no other field
// already carries. A clean EOF and the transport-level ends (closed transport,
// truncation, reported by state=truncated) keep every close line
// byte-identical; a protocol error or any other stream failure names itself so
// a session that died of a bad stream retires with its real reason (U6).
func streamErrField(err error) string {
	if err == nil || errors.Is(err, io.EOF) ||
		errors.Is(err, tunnel.ErrTransportClosed) || errors.Is(err, tunnel.ErrTruncated) {
		return ""
	}
	return fmt.Sprintf(" stream_err=%v", err)
}

// spoofedField returns the line-end ` spoofed=%d` field (T7 append idiom) for
// a packet session that dropped at least one source-address-violating uplink
// (U8); a session with no spoofed packets keeps every close line
// byte-identical.
func spoofedField(n int64) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" spoofed=%d", n)
}

// closeLogged closes the session Conn and reports a non-nil close error on
// stderr: the client paths have no structured close lines, so a failing
// Close() (half-closed or not) surfaces as one dedicated stderr line only
// when it actually fails (U2).
func closeLogged(c *tunnel.Conn, stderr io.Writer) {
	if err := c.Close(); err != nil {
		fmt.Fprintf(stderr, "burrow: session close: err=%v\n", err)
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

	// handshake selects the session-establishment protocol. v1 is the legacy
	// seed-knowledge protocol; v2 authenticates the client and derives a fresh
	// per-session seed.
	handshake string
	// experimental allows the weaker otp/plain policies under v2.
	experimental bool
	// authTimeout bounds the v2 identity/KEM exchange.
	authTimeout time.Duration
	// policySet records whether --policy was explicitly given, which decides
	// whether v2 defaults to aesgcm or honors an explicit downgrade.
	policySet bool
	// mtuSet records whether --mtu was explicitly given (packet mode defaults
	// an unset --mtu to 1420 but rejects an explicit 0).
	mtuSet bool
}

// authFlags holds the v2 identity flags. It is passed to runTunnel only by the
// subcommand that owns the flag: serve owns --client-key-file, dial owns
// --client-id and --identity-file.
type authFlags struct {
	clientKeyFile string
	clientID      string
	identityFile  string
	// serverKeyFile is the daemon's server identity seed path (--server-key-file,
	// required with --handshake v2 serve).
	serverKeyFile string
	// serverKey is the dial side's pinned server identity public key path
	// (--server-key, optional on the flag path).
	serverKey string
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
	// statusSocket is the path of the Unix status control socket ("" = no
	// socket). It is a daemon-mode flag: without --daemon the serve command
	// refuses it rather than accepting an inert flag.
	statusSocket string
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

With --handshake v2 the peer authenticates the client with an Ed25519 identity
and derives a fresh per-session seed from an ML-KEM-1024 exchange. v2 serving is
daemon-only and requires --client-key-file; v2 dialing requires --client-id and
--identity-file. v2 defaults to the aesgcm policy, and otp/plain need
--experimental. A legacy seed (--seed, --seed-file, or SEED_ENV) is rejected
under v2 because the session seed comes from the exchange.

Examples:
  burrow serve --addr 127.0.0.1:9000 --policy aesgcm --seed-file seed.bin
  burrow dial --addr 127.0.0.1:9000 --policy aesgcm --seed-file seed.bin
  burrow serve --ports 4000,4001,4002 --host 127.0.0.1 --policy otp --seed-file seed.bin
  burrow serve --daemon --addr 127.0.0.1:9000 --max-clients 32 --shutdown-timeout 30s --policy aesgcm --seed-file seed.bin
  burrow serve --daemon --handshake v2 --addr 127.0.0.1:9000 --client-key-file clients.json
  burrow serve --daemon --handshake v2 --addr 127.0.0.1:9000 --client-key-file clients.json --status-socket /run/burrow.sock
  burrow status /run/burrow.sock
  burrow dial --handshake v2 --addr 127.0.0.1:9000 --client-id alice --identity-file alice.key
  burrow seed-source --source hybrid --out seed.bin --evidence-file evidence.json
  burrow keygen --private-key-file server.private --public-key-file server.public
  burrow identity-keygen --id alice --out alice.key --public-key-file alice.pub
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
			return fmt.Errorf("usage: burrow <serve|dial|up|down|status|seed-source|keygen|identity-keygen|server-keygen> " +
				"(--addr ADDR | --ports P1,P2,... --host HOST) --policy " +
				"[--seed HEX | --seed-file PATH | SEED_ENV] [--mtu N] [--net tcp|unix] " +
				"[--read-timeout D] [--write-timeout D] [--dial-timeout D] " +
				"[--handshake v1|v2] [--experimental] [--auth-timeout D]")
		},
	}
	root.SetOut(stderr)
	root.SetErr(stderr)
	// The default completion command would add a tenth subcommand to the
	// tree; the documented structure is the nine commands named in the
	// usage line above.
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
	fl.StringVar(&shared.evidenceFile, "evidence-file", "", "path of the JSON provenance record written by seed-source or appended per v2 daemon session")
	fl.StringVar(&shared.handshake, "handshake", "v1", "session establishment: v1 (legacy seed knowledge) or v2 (Ed25519 identity + ML-KEM-1024 session seed)")
	fl.BoolVar(&shared.experimental, "experimental", false, "allow the otp/plain policies under --handshake v2")
	fl.DurationVar(&shared.authTimeout, "auth-timeout", 10*time.Second, "timeout bounding the v2 identity/KEM exchange (0 = disabled)")

	root.AddCommand(
		newServeCommand(ctx, shared, stdin, stdout, stderr),
		newDialCommand(ctx, shared, stdin, stdout, stderr),
		newUpCommand(ctx, stdin, stdout, stderr),
		newDownCommand(stderr),
		newStatusCommand(ctx, stdout, stderr),
		newSeedSourceCommand(ctx, shared, stderr),
		newKeygenCommand(stderr),
		newIdentityKeygenCommand(stderr),
		newServerKeygenCommand(stderr),
	)
	return root
}

// newServeCommand builds the listening side of the tunnel.
func newServeCommand(ctx context.Context, shared *tunnelFlags, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	ep := &endpointFlags{}
	df := &daemonFlags{}
	af := &authFlags{}
	tf := &tunFlags{queue: 256}
	lf := &lifecycleFlags{}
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
active sessions to drain before it force-closes them.

With --handshake v2 the daemon authenticates every client against the pinned key
ring in --client-key-file and derives a fresh per-session seed from an ML-KEM-1024
exchange. v2 serving is daemon-only, so --daemon and --client-key-file are both
required. Legacy seed flags are rejected under v2.

--status-socket binds a Unix control socket that answers "burrow status": every
connection to it receives one JSON status document and EOF. It requires --daemon.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			shared.policySet = cmd.Root().PersistentFlags().Changed("policy")
			shared.mtuSet = cmd.Root().PersistentFlags().Changed("mtu")
			tf.queueSet = cmd.Flags().Changed("tun-queue")
			lf.rekeyMaxSet = cmd.Flags().Changed("rekey-max")
			lf.idleSet = cmd.Flags().Changed("idle-timeout")
			return runTunnel(ctx, "serve", shared, ep, df, af, tf, lf, stdin, stdout, stderr)
		},
	}
	fl := cmd.Flags()
	fl.DurationVar(&lf.rekeyMax, "rekey-max", defaultRekeyMax, "ask the client to rekey once the session key is older than this; evict at twice the age (0 = no policy; --daemon --handshake v2)")
	fl.DurationVar(&lf.idleTimeout, "idle-timeout", 0, "evict a v2 daemon session with no received frame for longer than this (0 = off)")
	fl.StringVar(&ep.addr, "addr", "", "single address to listen on; mutually exclusive with --ports")
	fl.StringVar(&ep.ports, "ports", "", "comma-separated TCP port pool, e.g. 4000,4001,4002 (mutually exclusive with --addr)")
	fl.StringVar(&ep.host, "host", "127.0.0.1", "host for the port pool")
	fl.BoolVar(&df.daemon, "daemon", false, "run as a long-running daemon that serves many concurrent sessions")
	fl.IntVar(&df.maxClients, "max-clients", 64, "maximum concurrent sessions in daemon mode (0 = unlimited)")
	fl.DurationVar(&df.shutdownTimeout, "shutdown-timeout", 10*time.Second, "how long the daemon waits for the active sessions to drain before it force-closes them")
	fl.StringVar(&df.statusSocket, "status-socket", "", "path of the Unix control socket that answers burrow status (requires --daemon)")
	fl.StringVar(&af.clientKeyFile, "client-key-file", "", "path to clients.json key ring (required for --handshake v2)")
	fl.StringVar(&af.serverKeyFile, "server-key-file", "", "path to the 32-byte Ed25519 server identity seed for --handshake v2 (required)")
	fl.StringVar(&tf.name, "tun", "", "enable the packet plane on a TUN device with this name (--handshake v2 daemon)")
	fl.IntVar(&tf.queue, "tun-queue", 256, "per-client packet queue length for --tun (16..4096)")
	fl.StringVar(&tf.upCmd, "up-cmd", "", "shell command run after the TUN opens and before traffic (needs --tun)")
	fl.StringVar(&tf.downCmd, "down-cmd", "", "shell command run before the TUN closes (needs --tun)")
	return cmd
}

// newDialCommand builds the connecting side of the tunnel.
func newDialCommand(ctx context.Context, shared *tunnelFlags, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	ep := &endpointFlags{}
	af := &authFlags{}
	tf := &tunFlags{queue: 256}
	lf := &lifecycleFlags{}
	cmd := &cobra.Command{
		Use:   "dial",
		Short: "Connect to a tunnel and forward stdio",
		Long: `dial connects to one tunnel connection and forwards it to stdio.

The connecting side takes either a single address (--addr) or a TCP port pool
(--ports, with --host). The two are mutually exclusive, and a port pool
requires --net tcp. The pool attempt is bounded by --dial-timeout; the session
itself is not, so the timeout cannot tear down a live tunnel.

With --handshake v2 the dial side runs the authenticated session exchange before
the tunnel handshake. --client-id names the identity and --identity-file holds a
32-byte Ed25519 private seed; both are required. Legacy seed flags are rejected
under v2.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			shared.policySet = cmd.Root().PersistentFlags().Changed("policy")
			shared.mtuSet = cmd.Root().PersistentFlags().Changed("mtu")
			lf.rekeySet = cmd.Flags().Changed("rekey")
			lf.keepaliveSet = cmd.Flags().Changed("keepalive")
			lf.deadSet = cmd.Flags().Changed("dead-timeout")
			return runTunnel(ctx, "dial", shared, ep, nil, af, tf, lf, stdin, stdout, stderr)
		},
	}
	fl := cmd.Flags()
	fl.DurationVar(&lf.rekey, "rekey", defaultRekey, "client rekey interval; 0 rotates only on a server ask (--handshake v2)")
	fl.DurationVar(&lf.keepalive, "keepalive", defaultKeepalive, "keepalive ping interval; 0 disables pings and the derived dead-timeout (--handshake v2)")
	fl.DurationVar(&lf.deadTimeout, "dead-timeout", 0, "close the session when no frame arrives within this; 0 derives 3x --keepalive, must exceed it when set (--handshake v2)")
	fl.StringVar(&ep.addr, "addr", "", "single address to dial; mutually exclusive with --ports")
	fl.StringVar(&ep.ports, "ports", "", "comma-separated TCP port pool, e.g. 4000,4001,4002 (mutually exclusive with --addr)")
	fl.StringVar(&ep.host, "host", "127.0.0.1", "host for the port pool")
	fl.StringVar(&af.clientID, "client-id", "", "client identity for --handshake v2 (1..64 bytes; required)")
	fl.StringVar(&af.identityFile, "identity-file", "", "path to a 32-byte Ed25519 private seed for --handshake v2 (required)")
	fl.StringVar(&af.serverKey, "server-key", "", "path to the pinned server identity public key for --handshake v2 (optional; without it the session logs the fingerprint unpinned)")
	fl.StringVar(&tf.name, "tun", "", "client TUN device name; enables the packet plane (--handshake v2)")
	fl.StringVar(&tf.upCmd, "up-cmd", "", "shell command run after the TUN opens and before traffic (needs --tun)")
	fl.StringVar(&tf.downCmd, "down-cmd", "", "shell command run before the TUN closes (needs --tun)")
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
func runTunnel(ctx context.Context, mode string, shared *tunnelFlags, ep *endpointFlags, df *daemonFlags, af *authFlags, tf *tunFlags, lf *lifecycleFlags, stdin io.Reader, stdout, stderr io.Writer) error {
	if tf == nil {
		tf = &tunFlags{queue: 256}
	}
	if lf == nil {
		lf = &lifecycleFlags{}
	}
	if shared.handshake != "v1" && shared.handshake != "v2" {
		return fmt.Errorf("burrow: --handshake %q (want v1 or v2)", shared.handshake)
	}
	if shared.authTimeout < 0 {
		return fmt.Errorf("burrow: --auth-timeout must be non-negative, got %s", shared.authTimeout)
	}
	if af == nil {
		af = &authFlags{}
	}
	if err := validateTun(mode, shared.handshake, tf, df != nil && df.daemon, af.clientKeyFile); err != nil {
		return err
	}
	if tf.name != "" {
		if shared.mtuSet && shared.mtu == 0 {
			return fmt.Errorf("burrow: --mtu must be positive with --tun, got 0")
		}
		if shared.mtu == 0 {
			shared.mtu = defaultPacketMTU
		}
	}

	// v1 is seed-knowledge only. An auth flag would be silently ignored by a
	// legacy peer, so supplying one is an error rather than a no-op.
	if shared.handshake == "v1" &&
		(af.clientKeyFile != "" || af.clientID != "" || af.identityFile != "") {
		return fmt.Errorf("burrow: auth flags (--client-key-file, --client-id, --identity-file) require --handshake v2")
	}
	// The Phase R server-identity flags are v2-only too, but they get their own
	// message naming the flag, as the spec's CLI contract requires.
	if shared.handshake == "v1" && af.serverKeyFile != "" {
		return fmt.Errorf("burrow: --server-key-file requires --handshake v2")
	}
	if shared.handshake == "v1" && af.serverKey != "" {
		return fmt.Errorf("burrow: --server-key requires --handshake v2")
	}

	// Phase P lifecycle flags follow the same rule and the same position:
	// every check here runs before any network I/O.
	if err := validateLifecycle(mode, shared.handshake, lf); err != nil {
		return err
	}

	var seed []byte
	if shared.handshake == "v2" {
		// The session seed comes from the ML-KEM exchange, so a legacy seed
		// must not be mixed in.
		if shared.seedHex != "" {
			return fmt.Errorf("burrow: --seed is not allowed with --handshake v2")
		}
		if shared.seedFile != "" {
			return fmt.Errorf("burrow: --seed-file is not allowed with --handshake v2")
		}
		if os.Getenv("SEED_ENV") != "" {
			return fmt.Errorf("burrow: SEED_ENV is not allowed with --handshake v2")
		}
	} else {
		var err error
		seed, err = resolveSeed(shared.seedHex, shared.seedFile)
		if err != nil {
			return err
		}
		if (shared.policy == "otp" || shared.policy == "aesgcm") && len(seed) == 0 {
			return fmt.Errorf("burrow: seed required for %q policy (use --seed, --seed-file, or SEED_ENV)", shared.policy)
		}
	}

	// v2 defaults to aesgcm when --policy was not set. An explicit otp/plain
	// downgrade needs the experimental opt-in.
	policy := shared.policy
	if shared.handshake == "v2" {
		if !shared.policySet {
			policy = "aesgcm"
		}
		if (policy == "otp" || policy == "plain") && !shared.experimental {
			return fmt.Errorf("burrow: --handshake v2 policy %q requires --experimental", policy)
		}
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
		// The status socket answers a long-lived process; a one-shot serve has
		// nothing to report, so the flag is refused rather than accepted inert.
		if df.statusSocket != "" && !df.daemon {
			return fmt.Errorf("burrow: --status-socket requires --daemon")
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

	// v2 is daemon-only on the serve side and always needs the key ring; the
	// dial side always needs an identity.
	if shared.handshake == "v2" {
		if mode == "serve" {
			if df == nil || !df.daemon {
				return fmt.Errorf("burrow: --handshake v2 serve requires --daemon")
			}
			if af.clientKeyFile == "" {
				return fmt.Errorf("burrow: --handshake v2 serve requires --client-key-file")
			}
			if af.serverKeyFile == "" {
				return fmt.Errorf("burrow: --handshake v2 serve requires --server-key-file")
			}
		}
		if mode == "dial" {
			if af.clientID == "" {
				return fmt.Errorf("burrow: --handshake v2 dial requires --client-id")
			}
			if af.identityFile == "" {
				return fmt.Errorf("burrow: --handshake v2 dial requires --identity-file")
			}
		}
	}

	if shared.mtu < 0 {
		return fmt.Errorf("burrow: --mtu must be non-negative, got %d", shared.mtu)
	}

	if shared.handshake == "v1" {
		// Build the cipher for the role this side will use, so --mtu validation
		// accounts for the policy's actual framing overhead.
		isClient := mode == "dial"
		cipher, err := tunnel.NewPolicy().MakeFor(shared.policy, seed, isClient)
		if err != nil {
			return err
		}
		maxMTU := tunnel.MaxFrame - cipher.Overhead()
		if shared.mtu > maxMTU {
			return fmt.Errorf("burrow: --mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
				shared.mtu, maxMTU, shared.policy, tunnel.MaxFrame, cipher.Overhead())
		}
	}
	// v2 cannot build the cipher before the session seed exists; the per-session
	// handler validates --mtu against Conn.Overhead() after the exchange.

	switch mode {
	case "serve":
		if df != nil && df.daemon {
			if shared.handshake == "v2" {
				return serveDaemonAuth(ctx, ep.addr, pool, policy, shared.net, shared.mtu,
					shared.readTimeout, shared.writeTimeout, af.clientKeyFile, af.serverKeyFile, shared.authTimeout,
					shared.evidenceFile, df.maxClients, df.shutdownTimeout, df.statusSocket, tf, lf, stdin, stdout, stderr)
			}
			return serveDaemon(ctx, ep.addr, pool, shared.policy, shared.net, shared.mtu,
				shared.readTimeout, shared.writeTimeout, seed, df.maxClients, df.shutdownTimeout, df.statusSocket,
				stdin, stdout, stderr)
		}
		return serve(ctx, ep.addr, pool, shared.policy, shared.net, shared.mtu, shared.readTimeout, shared.writeTimeout, seed, stdin, stdout, stderr)
	case "dial":
		if shared.handshake == "v2" {
			return dialAuth(ctx, ep.addr, pool, shared.dialTimeout, policy, shared.net, shared.mtu,
				shared.readTimeout, shared.writeTimeout, af.clientID, af.identityFile, af.serverKey,
				shared.authTimeout, tf, lf, stdin, stdout, stderr)
		}
		return dial(ctx, ep.addr, pool, shared.dialTimeout, shared.policy, shared.net, shared.mtu, shared.readTimeout, shared.writeTimeout, seed, stdin, stdout, stderr)
	default:
		return fmt.Errorf("burrow: unknown mode %q (want serve or dial)", mode)
	}
}
