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
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/deagy/burrow/auth"
	"github.com/deagy/burrow/daemon"
	"github.com/deagy/burrow/packet"
	"github.com/deagy/burrow/seedlayer"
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
	defer closeLogged(c, stderr)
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

// planeWatch turns a server TUN plane death into an orderly-looking shutdown
// with a dishonest exit code fixed (U5, ruling D4). It is the wiring between
// packet.Server's OnPlaneDeath hook and the daemon loop: the first non-teardown
// TUN read error logs the plane-stopped line once, records the cause, and
// cancels the daemon's own context so the pinned drain sequence still runs;
// the daemon then returns the cause and exits non-zero with it. A death that
// arrives after the first is ignored — the first cause is the truth.
//
// A nil *planeWatch is usable (every method is a no-op) so a daemon without a
// packet plane needs no special case.
type planeWatch struct {
	mu     sync.Mutex
	cause  error
	cancel context.CancelFunc
	logf   func(format string, args ...any)
}

func newPlaneWatch(cancel context.CancelFunc, logf func(format string, args ...any)) *planeWatch {
	return &planeWatch{cancel: cancel, logf: logf}
}

// onPlaneDeath matches packet.ServerOptions.OnPlaneDeath. packet.Server only
// reports an error that is not its own Close, so anything reaching here is a
// real plane failure.
func (p *planeWatch) onPlaneDeath(err error) {
	if p == nil || err == nil {
		return
	}
	p.mu.Lock()
	first := p.cause == nil
	if first {
		p.cause = err
	}
	p.mu.Unlock()
	if !first {
		return
	}
	p.logf("state=server-plane-stopped err=%v\n", err)
	p.cancel()
}

// err returns the recorded plane-death cause, or nil when the plane died
// healthy (or was never watched).
func (p *planeWatch) err() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cause
}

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

	mu sync.Mutex
	// conns tracks the closable transport of every session. v1 sessions track a
	// *tunnel.Conn; v2 sessions track the raw net.Conn during auth and replace it
	// with the session Conn once auth succeeds. The interface lets the drain path
	// force-close a connection blocked in the v2 auth exchange.
	conns    map[string]io.Closer
	inflight int
	stopping bool

	policy       string
	mtu          int
	readTimeout  time.Duration
	writeTimeout time.Duration

	// v2 daemon state: the pinned key-ring holder (Phase T: ring, path, and
	// accepted-bytes hash as one swap unit, see keyring_holder.go), the
	// auth-exchange timeout, and the optional per-session evidence file.
	// Every read of the ring goes through the holder's Snapshot, so a reload
	// cannot split a session between two rings.
	keyRing *keyRingHolder
	// serverKeySeed is the 32-byte Ed25519 seed of the daemon's server identity
	// key, loaded once at startup and used to sign every session's identity
	// proof. It is secret and never logged (only its fingerprint is).
	serverKeySeed []byte
	authTimeout   time.Duration
	evidenceFile  string
	// lf carries the v2 lifecycle policy (--rekey-max, --idle-timeout).
	// Every v2 session monitor reads it; v1 sessions never see it.
	lf *lifecycleFlags
	// prefix is the interface prefix the session's network-info record
	// carries: the conf path's [Interface].Address prefix on a `up`-started
	// daemon, and 0 (no guidance) on the flag path, which does not own the
	// device network.
	prefix int
	// tun6 reports whether the daemon's IPv6 device is enabled: true only when
	// the conf path's server [Interface].Address6 was set. When true, each
	// session's record carries the client's ring-assigned tun6_ip (and the
	// record's prefix6), and the packet server routes both families; a ring
	// entry without tun6_ip still produces a v6-off record (dual-stack is
	// opt-in per client). The flag path never sets it, so its records say
	// "v6 off" exactly as before Phase S.
	tun6 bool
	// prefix6 is the v6 interface prefix carried in a v6-bearing record: the
	// conf [Interface].Address6 prefix on a `up`-started daemon, 0 on the flag
	// path. It is written only for a session whose ring entry has tun6_ip (a
	// record with a zero tun6_ip must carry prefix6 0 to stay valid).
	prefix6 int
	// evidenceMu serializes concurrent session appends so records never interleave.
	evidenceMu sync.Mutex

	// --- Phase T operability state ---

	// statusSocket is the path of the status control socket ("" = disabled).
	// The socket is bound before the listener serves and removed on shutdown.
	statusSocket string
	// startedAt is the daemon start instant; the status document reports it and
	// derives uptime from it.
	startedAt time.Time
	// The key ring's path and accepted-bytes hash that the status document
	// reports live on the keyRing holder: the holder is the one unit that a
	// SIGHUP reload swaps (ring, path, and hash together, keyring_holder.go).
	//
	// reloadMu serialises reloads so back-to-back SIGHUPs cannot interleave
	// their read/swap of the holder.
	reloadMu sync.Mutex
	// liveMu guards the cmd-local live-session tracker: the per-session plane
	// and counter accessors the frozen registry does not carry.
	liveMu sync.Mutex
	live   map[string]liveSession

	// packetSrv is non-nil in packet mode (--tun); sessions then use the packet
	// data plane instead of stdio.
	packetSrv *packet.Server

	ctx    context.Context
	stdin  *lockedReader
	stdout *lockedWriter
	log    *lockedWriter
}

// requireRingTunIPs is the pre-bind tun_ip completeness check shared by the
// two v2 daemon paths (U11): packet mode cannot route a client without an
// assigned tun_ip, so every key-ring entry must carry one before anything
// binds or mutates. what names the mode in the error ("--tun" on the flag
// path, "up" on the conf path), keeping both messages byte-identical to
// their pre-U11 text.
func requireRingTunIPs(keyRing *auth.KeyRing, what string) error {
	for _, id := range keyRing.IDs() {
		if _, ok := keyRing.TunIP(id); !ok {
			return fmt.Errorf("burrow: %s requires a tun_ip for every key ring entry; %q has none", what, id)
		}
	}
	return nil
}

// startDaemonServices is the shared daemon-startup constructor every daemon
// entry point calls between building the runner and announcing the serving
// banner (U11; the review called the pre-U11 state a verbatim triplication).
// It runs exactly the three steps that were identical at all three sites:
//
//   - the daemon-mode-only SIGHUP key-ring watcher (SPEC-T AC-T9): this is
//     the one install site, and non-daemon commands never reach it and keep
//     Go's default SIGHUP disposition. It stops when ctx is cancelled.
//   - the one startup warning when --idle-timeout sits below the window a
//     default client keeps alive with: pings at the default 30s interval
//     refresh LastActivity every 30s, so any idle-timeout under 3x that
//     margin can evict a client that is only following the defaults. A v1
//     daemon has no lifecycle policy and passes a nil lf.
//   - the status socket bind (SPEC-T CLI contract): the socket exists exactly
//     when sessions can exist, and a bind failure is a startup failure. The
//     shutdown closure is returned so each caller keeps its own defer
//     ordering relative to its other teardown defers.
//
// meta is the mode-specific status metadata: a v1 daemon has no identity key
// and no key ring, so its document reports an empty fingerprint and a null
// keyring; the v2 paths carry the server key fingerprint.
func startDaemonServices(ctx context.Context, runner *daemonRunner, lf *lifecycleFlags, meta statusMeta) (func(), error) {
	runner.watchKeyRingReload(ctx)
	if lf != nil && lf.idleSet && lf.idleTimeout > 0 && lf.idleTimeout < 3*defaultClientKeepalive {
		runner.logf("warning: --idle-timeout=%s is below 3x the default client --keepalive (30s); a default-rate keepalive client can be evicted as idle\n",
			lf.idleTimeout)
	}
	statusShutdown, err := runner.startStatusSocket(meta)
	if err != nil {
		return nil, err
	}
	return statusShutdown, nil
}

// runDaemonLifecycle owns the serve-loop and drain half of every daemon's
// life, verbatim (U11): spawn the serve loop, wait for it or for ctx
// cancellation, stop accepting, mark the registry draining and log the
// pinned drain line, drain within shutdownTimeout, wait bounded for the serve
// loop to return, then assemble the terminal error. Everything mode-specific
// stays with the caller: which serve loop runs (v1 seed handlers, v2 raw
// auth handlers), the packet plane and its watcher, the status socket, and
// each path's own deferred teardown ordering.
//
// serve is the blocking serve loop, run on the goroutine this function
// spawns; it must return when ctx is cancelled.
//
// planeCause is the optional terminal-cause hook (U5, ruling D4): a daemon
// with a packet plane passes its planeWatch err so a dead server plane
// outranks the swallowed serve error, because the plane death is what brought
// the daemon down even though the cancellation made the shutdown look
// orderly. The v1 path has no plane and passes nil.
func runDaemonLifecycle(ctx context.Context, runner *daemonRunner, shutdownTimeout time.Duration, serve func() error, planeCause func() error) error {
	// The serve loop owns the listeners and returns when the context is
	// cancelled. The daemon watches it in the background so the shutdown
	// sequence (stop accepting, drain, force-close) runs on this goroutine.
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- serve()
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
		runner.logDraining()
		runner.drain(shutdownTimeout)
	}

	if !served {
		select {
		case serveErr = <-serveErrCh:
		case <-time.After(serveReturnWait):
		}
	}
	if planeCause != nil {
		if pe := planeCause(); pe != nil {
			return fmt.Errorf("server TUN plane stopped: %w", pe)
		}
	}
	if serveErr != nil && ctx.Err() == nil {
		return serveErr
	}
	return nil
}

// serveDaemon runs the long-lived daemon mode of serve: it keeps the listeners
// open, serves every accepted connection in its own session, and drains the
// active sessions when the context is cancelled.
func serveDaemon(ctx context.Context, addr string, pool []string, policy, netName string, mtu int,
	readTimeout, writeTimeout time.Duration, seed []byte, maxClients int, shutdownTimeout time.Duration,
	statusSocket string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(pool) == 0 {
		switch netName {
		case "tcp", "unix":
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", netName)
		}
	}

	runner := &daemonRunner{
		registry:     daemon.NewRegistry(maxClients),
		conns:        make(map[string]io.Closer),
		policy:       policy,
		mtu:          mtu,
		readTimeout:  readTimeout,
		writeTimeout: writeTimeout,
		// A v1 daemon has no key ring: the holder carries a nil ring, the
		// status document reports a null keyring, and a SIGHUP reload logs
		// the skipped line.
		keyRing:      newKeyRingHolder(nil, "", ""),
		statusSocket: statusSocket,
		startedAt:    time.Now(),
		ctx:          ctx,
		stdin:        &lockedReader{r: stdin},
		stdout:       &lockedWriter{w: stdout},
		log:          &lockedWriter{w: stderr},
	}

	// The shared daemon-startup constructor installs the SIGHUP watcher,
	// emits the idle-timeout warning (no policy on v1, so silent), and binds
	// the status socket before the listener serves, so the socket exists
	// exactly when sessions can exist and a bind failure fails startup rather
	// than announcing a daemon the operator cannot query.
	listening := addr
	if len(pool) > 0 {
		listening = strings.Join(pool, ",")
	}
	statusShutdown, err := startDaemonServices(ctx, runner, nil, statusMeta{
		listening:  listening,
		handshake:  "v1",
		maxClients: maxClients,
	})
	if err != nil {
		return err
	}
	defer statusShutdown()

	if len(pool) > 0 {
		runner.logf("daemon serving pool %s [tcp] policy=%s max_clients=%d\n",
			strings.Join(pool, ","), policy, maxClients)
	} else {
		runner.logf("daemon serving on %s [%s] policy=%s max_clients=%d\n",
			addr, netName, policy, maxClients)
	}

	serve := func() error {
		if len(pool) > 0 {
			return tunnel.ServePoolContext(ctx, "tcp", pool, policy, seed, runner.handler)
		}
		return tunnel.ServeContext(ctx, netName, addr, policy, seed, runner.handler)
	}
	return runDaemonLifecycle(ctx, runner, shutdownTimeout, serve, nil)
}

// serveDaemonAuth runs the v2 authenticated daemon: it loads the pinned key
// ring, accepts raw connections, authenticates each one, then wraps the
// authenticated stream in the tunnel Conn and serves it like a daemon session.
func serveDaemonAuth(ctx context.Context, addr string, pool []string, policy, netName string, mtu int,
	readTimeout, writeTimeout time.Duration, clientKeyFile, serverKeyFile string, authTimeout time.Duration,
	evidenceFile string, maxClients int, shutdownTimeout time.Duration, statusSocket string, tf *tunFlags, lf *lifecycleFlags, stdin io.Reader, stdout, stderr io.Writer) error {
	// The daemon owns a cancellation of its own (U5): a server plane death
	// cancels this context so the normal drain sequence runs, while signals
	// cancel the parent and take the same path.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	keyRing, ringSHA, err := loadKeyRingHashed(clientKeyFile)
	if err != nil {
		return err
	}
	// Load the server identity seed before anything binds: a missing or
	// malformed key is a startup failure, never a half-bound listener. The
	// fingerprint is identity, not secret, so it is logged once here.
	serverKeySeed, serverPub, err := loadServerKeySeed(serverKeyFile)
	if err != nil {
		return err
	}
	serverKeyFingerprint := auth.IdentityFingerprint(serverPub)
	fmt.Fprintf(stderr, "daemon server-key fingerprint=%s\n", serverKeyFingerprint)
	packetMode := tf != nil && tf.name != ""
	if packetMode {
		// Step 1: every client needs a tun_ip, checked before anything binds.
		if err := requireRingTunIPs(keyRing, "--tun"); err != nil {
			return err
		}
	}
	if len(pool) == 0 {
		switch netName {
		case "tcp", "unix":
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", netName)
		}
	}

	runner := &daemonRunner{
		registry:      daemon.NewRegistry(maxClients),
		conns:         make(map[string]io.Closer),
		policy:        policy,
		mtu:           mtu,
		readTimeout:   readTimeout,
		writeTimeout:  writeTimeout,
		keyRing:       newKeyRingHolder(keyRing, clientKeyFile, ringSHA),
		serverKeySeed: serverKeySeed,
		authTimeout:   authTimeout,
		evidenceFile:  evidenceFile,
		lf:            lf,
		statusSocket:  statusSocket,
		startedAt:     time.Now(),
		ctx:           ctx,
		stdin:         &lockedReader{r: stdin},
		stdout:        &lockedWriter{w: stdout},
		log:           &lockedWriter{w: stderr},
	}

	// pw records a server TUN plane death (U5, ruling D4). Non-packet modes
	// have no plane and leave it nil.
	var pw *planeWatch
	if packetMode {
		// Steps 2-4: open the device, run --up-cmd, build the packet server.
		dev, err := openTunDevice(tf.name)
		if err != nil {
			return err
		}
		if tf.upCmd != "" {
			if err := runHook(runner.log, "up", tf.upCmd, dev.Name()); err != nil {
				if cerr := dev.Close(); cerr != nil { // U7: log, never drop
					runner.logf("tun close: err=%v\n", cerr)
				}
				return err
			}
		}
		pw = newPlaneWatch(cancel, runner.logf)
		runner.packetSrv = packet.NewServer(dev, packet.ServerOptions{
			QueueSize:    tf.queue,
			OnPlaneDeath: pw.onPlaneDeath,
			OnSpoofed: func(clientID, src, assigned string) {
				runner.logf("spoofed source dropped: client=%s src=%s assigned=%s\n", clientID, src, assigned)
			},
		})
		// Step 9 tail: after the sessions drain, run --down-cmd, then close
		// the server, which closes the TUN. A down-hook failure is logged and
		// never blocks shutdown.
		defer func() {
			if tf.downCmd != "" {
				_ = runHook(runner.log, "down", tf.downCmd, dev.Name())
			}
			if cerr := runner.packetSrv.Close(); cerr != nil { // U7: the plane's close errors surface here
				runner.logf("packet server close: err=%v\n", cerr)
			}
		}()
	}

	listening := addr
	if len(pool) > 0 {
		listening = strings.Join(pool, ",")
	}
	// The shared daemon-startup constructor installs the SIGHUP key-ring
	// watcher (reloads from clientKeyFile, swaps the holder unit on success,
	// keeps the running ring on any failure, stops when ctx is cancelled),
	// emits the idle-timeout startup warning, and binds the status socket
	// before the listener serves (SPEC-T CLI contract).
	statusShutdown, err := startDaemonServices(ctx, runner, lf, statusMeta{
		listening:   listening,
		handshake:   "v2",
		fingerprint: serverKeyFingerprint,
		maxClients:  maxClients,
	})
	if err != nil {
		return err
	}
	defer statusShutdown()

	if len(pool) > 0 {
		runner.logf("daemon serving pool %s [tcp] policy=%s max_clients=%d handshake=v2\n",
			strings.Join(pool, ","), policy, maxClients)
	} else {
		runner.logf("daemon serving on %s [%s] policy=%s max_clients=%d handshake=v2\n",
			addr, netName, policy, maxClients)
	}

	serve := func() error {
		if len(pool) > 0 {
			return tunnel.ServeRawPoolContext(ctx, "tcp", pool, runner.handlerAuth)
		}
		return tunnel.ServeRawContext(ctx, netName, addr, runner.handlerAuth)
	}
	// Ruling D4: pw.err is the terminal-cause hook, so a dead server plane
	// still returns its cause after the orderly-looking drain.
	return runDaemonLifecycle(ctx, runner, shutdownTimeout, serve, pw.err)
}

// handlerAuth runs one v2 session on a raw connection. The raw connection is
// tracked before auth so a drain can force-close a connection blocked in the
// exchange; after auth the tracked closer is replaced by the session Conn.
func (r *daemonRunner) handlerAuth(nc net.Conn) error {
	if !r.begin() {
		_ = nc.Close()
		return errDaemonStopping
	}
	defer r.end()

	// started anchors the close line's duration: the handler lifetime, hand-
	// shake and auth exchange included, as SPEC-T decision T7 defines it.
	started := time.Now()

	id := newDaemonSessionID()
	remote := ""
	if ra := nc.RemoteAddr(); ra != nil {
		remote = ra.String()
	}
	r.track(id, nc)

	plane := ""
	if r.packetSrv != nil {
		plane = "packet"
	}
	// One key-ring snapshot for this session's whole life: the auth exchange
	// and the tun_ip/tun6_ip lookups in openPacketSession below read the same
	// generation, so a reload landing mid-session cannot split the session
	// between two rings, and the session keeps running against the ring it
	// authenticated with (SPEC-T decision T5).
	ring, _, _ := r.keyRing.Snapshot()
	sess, err := auth.ServerEstablish(r.ctx, nc, auth.ServerConfig{
		KeyRing:              ring,
		Timeout:              r.authTimeout,
		Plane:                plane,
		ServerPrivateKeySeed: r.serverKeySeed,
	})
	if err != nil {
		r.untrack(id)
		r.logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.policy, err)
		return err
	}

	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), r.policy, sess.Seed, false)
	// Copy the seed into the cipher before zeroizing the auth session.
	auth.Zeroize(sess)
	if err != nil {
		r.untrack(id)
		r.logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.policy, err)
		return err
	}

	maxMTU := tunnel.MaxFrame - c.Overhead()
	if r.packetSrv != nil {
		maxMTU -= 2 // the packet codec's 2-byte length prefix
	}
	if r.mtu > maxMTU {
		err := fmt.Errorf("burrow: --mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
			r.mtu, maxMTU, r.policy, tunnel.MaxFrame, c.Overhead())
		err = errors.Join(err, c.Close()) // U2: a failed close is logged, not dropped
		r.untrack(id)
		r.logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.policy, err)
		return err
	}

	var ss *packet.ServerSession
	var ew *endRW
	// Both ends compose the same rekey binder from the authenticated session
	// identity: pinned server key fingerprint, client id, and plane mode. The
	// binder is key material and is never logged. It is set on the Conn after
	// the handshake, inside openPacketSession and runSession.
	binder := composeRekeyBinder(sess.ServerKeyFingerprint, sess.ClientID, sess.Mode)
	if r.packetSrv != nil {
		ss, ew, err = r.openPacketSession(c, id, remote, sess.ClientID, binder, ring)
		if err != nil {
			return err
		}
	}

	session := &daemon.Session{
		ID:         id,
		RemoteAddr: remote,
		Policy:     r.policy,
		ClientID:   sess.ClientID,
		AuthMethod: "mlkem-1024",
		StartedAt:  time.Now(),
		LastActive: time.Now(),
		State:      daemon.StateActive,
	}
	if err := r.registry.Add(session); err != nil {
		if ss != nil {
			ss.Detach()
		}
		err = errors.Join(err, c.Close()) // U2: a failed close is logged, not dropped
		r.untrack(id)
		r.logf("session=%s client=%s remote=%s policy=%s auth=mlkem-1024 fingerprint=%s state=rejected err=%v\n",
			id, sess.ClientID, remote, r.policy, sess.ServerKeyFingerprint, err)
		return err
	}

	// Record the admitted v2 session. The record carries provenance only and
	// never the derived seed.
	if err := r.appendSessionEvidence(seedlayer.Record{
		Source:            "session",
		Method:            "mlkem-1024",
		SessionID:         id,
		ClientID:          sess.ClientID,
		KeyFingerprint:    sess.ServerKeyFingerprint,
		Consumed:          true,
		FallbackUsed:      false,
		ComplianceProfile: complianceProfile(r.policy),
		Timestamp:         time.Now().UTC(),
	}); err != nil {
		r.registry.Remove(id)
		if ss != nil {
			ss.Detach()
		}
		// Fold the Close outcome into the logged error (U2): a clean close
		// changes nothing; a failed one stops vanishing.
		err = errors.Join(err, c.Close())
		r.untrack(id)
		r.logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=stopped err=%v\n",
			id, sess.ClientID, r.policy, sess.ServerKeyFingerprint, err)
		return err
	}

	// The tracked raw connection is now owned by the session Conn.
	r.track(id, c)
	// The status tracker pairs this id with its plane and live counters: a
	// packet session reports sent/recv/dropped and the rekey epoch, a stdio
	// session reports neither (its rows omit the counters). The accessor
	// closures capture these locals, not the loop state.
	if ss != nil {
		r.trackSession(id, "packets", ss.Stats, func() int { return int(c.KeyEpoch()) })
	} else {
		r.trackSession(id, "stdio", nil, nil)
	}
	r.logf("session=%s client=%s remote=%s policy=%s auth=mlkem-1024 fingerprint=%s state=active\n",
		id, sess.ClientID, remote, r.policy, sess.ServerKeyFingerprint)

	// The lifecycle monitor runs for v2 daemon sessions only, and only when a
	// policy is configured. It owns a session-scoped context: an eviction
	// cancels it and closes the Conn, and the close line carries the eviction
	// state. It joins at session end like the other per-session goroutines;
	// a plain v1 session never starts one.
	sctx, cancelSession := context.WithCancel(r.ctx)
	defer cancelSession()
	var mon *sessionMonitor
	if r.lf != nil && (r.lf.rekeyMax > 0 || r.lf.idleTimeout > 0) {
		mon = startSessionMonitor(sctx, cancelSession, r.logf, c, id, sess.ClientID, r.lf)
	}

	if ss != nil {
		// Step 8: block until the stream ends, the packet session dies with
		// its own reason (a dead stream closes ss.Done, U6), ctx is cancelled,
		// drain force-closes the Conn, or the monitor evicts the session; then
		// detach and log the counters.
		select {
		case <-ew.done:
		case <-ss.Done():
		case <-sctx.Done():
		}
		state := "stopped"
		if mon != nil {
			mon.stop()
			if s := mon.stopReason(); s != "" {
				state = s
			}
		}
		ss.Detach()
		// The session-end Close reports the FIRST close-path error (U2),
		// including one remembered from an earlier eviction or drain Close,
		// so a close failure can no longer vanish; it appends at line end.
		cerr := c.Close()
		st := ss.Stats()
		r.untrackSession(id)
		r.untrack(id)
		r.registry.Remove(id)
		r.logf("session=%s client=%s plane=packets sent=%d recv=%d dropped=%d state=%s rekeys=%d duration=%ds%s%s%s%s\n",
			id, sess.ClientID, st.Sent, st.Recv, st.Dropped, state, c.KeyEpoch(), int64(time.Since(started).Seconds()), truncatedField(ew.ReadErr()), closeErrField(cerr), streamErrField(ss.Err()), spoofedField(st.Spoofed))
		return nil
	}

	err = r.runSession(c, true, binder, sctx)
	state := "stopped"
	if mon != nil {
		mon.stop()
		if s := mon.stopReason(); s != "" {
			state = s
		}
	}
	r.untrackSession(id)
	r.untrack(id)
	r.registry.Remove(id)
	if err != nil {
		r.logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=%s rekeys=%d err=%v duration=%ds%s\n",
			id, sess.ClientID, r.policy, sess.ServerKeyFingerprint, state, c.KeyEpoch(), err, int64(time.Since(started).Seconds()), truncatedField(err))
	} else {
		r.logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=%s rekeys=%d duration=%ds\n",
			id, sess.ClientID, r.policy, sess.ServerKeyFingerprint, state, c.KeyEpoch(), int64(time.Since(started).Seconds()))
	}
	return err
}

// openPacketSession runs the tunnel handshake of a packet session and claims
// the client's tun_ip. A duplicate IP is rejected before the --max-clients
// slot is taken, so a rejected session never consumes a slot. A non-nil
// binder is the v2 rekey binder, set right after the handshake and before
// any user traffic. The ring is the session's key-ring snapshot, threaded in
// from handlerAuth so the tun_ip/tun6_ip lookups read the same generation
// the session authenticated against, not whatever the holder holds now.
func (r *daemonRunner) openPacketSession(c *tunnel.Conn, id, remote, clientID string, binder []byte, ring *auth.KeyRing) (*packet.ServerSession, *endRW, error) {
	fail := func(err error, extra string) (*packet.ServerSession, *endRW, error) {
		err = errors.Join(err, c.Close()) // U2: a failed close is logged, not dropped
		r.untrack(id)
		r.logf("session=%s client=%s remote=%s plane=packets state=rejected%s err=%v\n", id, clientID, remote, extra, err)
		return nil, nil, err
	}
	tunIP, ok := ring.TunIP(clientID)
	if !ok {
		return fail(fmt.Errorf("burrow: client %q has no tun_ip", clientID), "")
	}
	// Track the Conn now so a drain can force-close it during the handshake.
	r.track(id, c)
	c.SetReadTimeout(r.readTimeout)
	c.SetWriteTimeout(r.writeTimeout)
	if err := c.Handshake(); err != nil {
		return fail(fmt.Errorf("handshake: %w", err), "")
	}
	c.SetSeed(nil)
	if binder != nil {
		if err := c.SetRekeyBinder(binder); err != nil {
			return fail(fmt.Errorf("rekey binder: %w", err), "")
		}
	}

	// The network-info record is the server's first downlink write: the
	// client's assigned tun_ip, the interface prefix, and the effective MTU.
	// It is one sealed data frame, written before Register starts the session
	// pumps so no downlink packet can precede it. A flag-path server (no conf
	// Address) sends prefix = 0 (no subnet guidance); a `up`-started daemon
	// sends the prefix of its conf [Interface].Address. IPv6 is opt-in per
	// client: the record carries the client's ring tun6_ip (and the daemon's
	// conf prefix6) only when the daemon's v6 device is enabled AND this
	// client's ring entry pinned a tun6_ip — otherwise the record stays v6-off
	// (zero tun6_ip forces prefix6 to 0 so the record is valid). A write
	// failure ends the session, since it precedes any recoverable state.
	var tun6 netip.Addr
	var prefix6 int
	if r.tun6 {
		if a, ok := ring.Tun6IP(clientID); ok {
			tun6 = a
			prefix6 = r.prefix6
		}
	}
	if err := writeNetinfoRecord(c, tunIP, tun6, r.prefix, prefix6, r.mtu); err != nil {
		return fail(fmt.Errorf("netinfo record: %w", err), "")
	}

	ew := newEndRW(c)
	stream := packet.NewStream(ew)
	stream.SetMTU(r.mtu)
	ss, err := r.packetSrv.Register(clientID, tunIP, tun6, stream)
	if err != nil {
		if errors.Is(err, packet.ErrDuplicate) {
			return fail(err, " reason=duplicate-ip")
		}
		return fail(err, "")
	}
	return ss, ew, nil
}

// handler runs one daemon session: it registers the session, forwards stdio
// for the connection, and unregisters the session when it ends.
//
// A handler error is returned to the serve loop, which logs it and keeps
// serving: one broken session must not stop the daemon.
func (r *daemonRunner) handler(c *tunnel.Conn) error {
	if !r.begin() {
		// The daemon is already draining: refuse the connection instead of
		// starting a session that would never be drained. U2: a failed
		// refusal close rides the returned (logged) error; a clean close
		// keeps the error text byte-identical.
		return errors.Join(errDaemonStopping, c.Close())
	}
	defer r.end()

	// started anchors the close line's duration (SPEC-T decision T7).
	started := time.Now()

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
		// The Close outcome rides the logged error (U2).
		err = errors.Join(err, c.Close())
		r.logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.policy, err)
		return err
	}
	r.track(id, c)
	// A v1 daemon session is an stdio session with no packet counters; its
	// client id and auth method stay empty in the registry, which is what the
	// status document reports for legacy sessions.
	r.trackSession(id, "stdio", nil, nil)
	r.logf("session=%s remote=%s policy=%s state=active\n", id, remote, r.policy)

	err := r.runSession(c, false, nil, r.ctx)
	r.untrackSession(id)
	r.untrack(id)
	r.registry.Remove(id)
	if err != nil {
		r.logf("session=%s state=stopped err=%v duration=%ds%s\n", id, err, int64(time.Since(started).Seconds()), truncatedField(err))
	} else {
		r.logf("session=%s state=stopped duration=%ds\n", id, int64(time.Since(started).Seconds()))
	}
	return err
}

// runSession runs the per-connection logic of the serve path: handshake,
// forward stdio in both directions, then close. A non-nil binder is the v2
// rekey binder, set right after the handshake and before any user traffic;
// the v1 path passes nil and keeps its pre-Phase-P behavior exactly. sctx is
// the context that bounds the session: v1 and plain v2 sessions run on the
// daemon context, while a policy-monitored v2 session gets a session-scoped
// cancel so an eviction can end the session promptly.
func (r *daemonRunner) runSession(c *tunnel.Conn, clearSeed bool, binder []byte, sctx context.Context) error {
	c.SetReadTimeout(r.readTimeout)
	c.SetWriteTimeout(r.writeTimeout)

	if err := c.Handshake(); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	// A v2 Conn holds a copy of the session seed only for the handshake. Clear
	// it once the handshake has derived its MAC key; the cipher key remains.
	if clearSeed {
		c.SetSeed(nil)
	}
	if binder != nil {
		if err := c.SetRekeyBinder(binder); err != nil {
			return fmt.Errorf("rekey binder: %w", err)
		}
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
	return completion(sctx, forwardDone, &forwardErr, copyErr)
}

// logf writes one structured log line to the daemon log.
func (r *daemonRunner) logf(format string, args ...any) {
	fmt.Fprintf(r.log, format, args...)
}

// appendSessionEvidence appends one provenance record to the evidence file.
// The append mode keeps records from prior sessions, and the mutex serializes
// concurrent writes so records never interleave. The record carries no seed.
func (r *daemonRunner) appendSessionEvidence(rec seedlayer.Record) error {
	if r.evidenceFile == "" {
		return nil
	}
	r.evidenceMu.Lock()
	defer r.evidenceMu.Unlock()

	f, err := os.OpenFile(r.evidenceFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("burrow: open evidence file: %w", err)
	}
	if err := seedlayer.WriteRecord(f, rec); err != nil {
		_ = f.Close()
		return fmt.Errorf("burrow: write evidence file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("burrow: write evidence file: %w", err)
	}
	return nil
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

// track records the closable transport of a session so it can be force-closed.
func (r *daemonRunner) track(id string, c io.Closer) {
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

// logDraining writes the pinned drain-started line. A daemon with a packet
// plane appends the server-wide packet totals at line end (T7 idiom: pinned
// fields never move, new fields only ever append), so shutdown reports what
// the shared TUN demux did over the daemon's whole life; a daemon without a
// packet plane keeps the line byte-identical (U6).
func (r *daemonRunner) logDraining() {
	if r.packetSrv != nil {
		st := r.packetSrv.Stats()
		r.logf("state=draining packets_recv=%d packets_sent=%d packets_dropped=%d\n",
			st.Recv, st.Sent, st.Dropped)
		return
	}
	r.logf("state=draining\n")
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

	// The timeout expired: cut the remaining sessions short, loudly (U7). The
	// leftover count names what is being interrupted, and a short bounded
	// grace after the force-close gives the session goroutines time to write
	// their close lines before the daemon exits, so they are not silently
	// dropped.
	r.logf("drain: timeout with %d active session(s); force-closing\n", r.registry.Count())
	r.forceCloseAll()
	grace := time.Now().Add(forceCloseGrace)
	for r.inflightCount() > 0 && time.Now().Before(grace) {
		time.Sleep(drainPoll)
	}
	if still := r.inflightCount(); still > 0 {
		r.logf("drain: %d session(s) still closing after grace; their close lines may not appear\n", still)
	}
}

// forceCloseAll closes the transport of every live session. A tunnel Conn is
// closed with CloseTransport so it does not wait on handshakeMu; a raw net.Conn
// (a v2 connection still blocked in auth) is closed directly.
func (r *daemonRunner) forceCloseAll() {
	r.mu.Lock()
	conns := make([]io.Closer, 0, len(r.conns))
	for _, c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()
	for _, c := range conns {
		if tc, ok := c.(*tunnel.Conn); ok {
			_ = tc.CloseTransport()
		} else {
			_ = c.Close()
		}
	}
}

// newDaemonSessionID returns a unique id for a daemon session. It reuses the
// seed-source session id: 16 random bytes from the crypto/rand source, hex
// encoded, carrying no key material.
func newDaemonSessionID() string {
	return newSessionID()
}

// clientIdentityLog writes the single per-session server-identity line that
// both v2 client paths emit after the server proof verifies (before the tunnel
// handshake). The form is pinned exactly: verified when a configured pin
// matched, unpinned when no pin was configured. Only the fingerprint appears;
// no raw key or seed material is ever logged.
func clientIdentityLog(w io.Writer, sess *auth.Session) {
	state := "unpinned"
	if sess.ServerIdentityVerified {
		state = "verified"
	}
	fmt.Fprintf(w, "server identity=%s fingerprint=%s\n", state, sess.ServerIdentityFingerprint)
}

// formatNetinfoLine renders the shared client-side network-info log line for a
// decoded record, used identically by the flag-path dial and the conf-path up
// client:
//
//	netinfo client=<id> ip=<a> prefix=<n|none> mtu=<n> ip6=<a|none> prefix6=<n|none>
//
// The two v4 fields are unchanged from Phase Q; the v6 fields were added by
// Phase S and render "none" for a zero assignment / zero prefix, exactly like
// the prefix field already does for absent subnet guidance.
func formatNetinfoLine(clientID string, rec netinfoRecord) string {
	prefix := "none"
	if rec.prefix > 0 {
		prefix = strconv.Itoa(rec.prefix)
	}
	ip6 := "none"
	if rec.tun6.IsValid() {
		ip6 = rec.tun6.String()
	}
	prefix6 := "none"
	if rec.prefix6 > 0 {
		prefix6 = strconv.Itoa(rec.prefix6)
	}
	return fmt.Sprintf("netinfo client=%s ip=%s prefix=%s mtu=%d ip6=%s prefix6=%s\n",
		clientID, rec.tunIP.String(), prefix, rec.mtu, ip6, prefix6)
}

// dialAuth runs the v2 connecting side: raw dial, Ed25519/ML-KEM auth exchange,
// then the existing tunnel handshake and stdio forwarding over the derived seed.
func dialAuth(ctx context.Context, addr string, pool []string, dialTimeout time.Duration, policy, netName string, mtu int,
	readTimeout, writeTimeout time.Duration, clientID, identityFile, serverKeyFile string, authTimeout time.Duration, tf *tunFlags,
	lf *lifecycleFlags, stdin io.Reader, stdout, stderr io.Writer) error {
	packetMode := tf != nil && tf.name != ""
	identitySeed, err := os.ReadFile(identityFile)
	if err != nil {
		return fmt.Errorf("read identity-file: %w", err)
	}
	if len(identitySeed) != ed25519.SeedSize {
		return fmt.Errorf("burrow: --identity-file must hold exactly %d bytes, got %d", ed25519.SeedSize, len(identitySeed))
	}
	// U9: the client's own identity, derived from this seed, is the key the
	// server verifies against the ring. A degenerate identity (identity
	// element / all-zero) accepts forged signatures, so it is refused here at
	// load, before any session, rather than trusted at verify time.
	if err := auth.ValidatePublicKey(ed25519.NewKeyFromSeed(identitySeed).Public().(ed25519.PublicKey)); err != nil {
		return fmt.Errorf("burrow: --identity-file %s: %w", identityFile, err)
	}
	// The pinned server public key is optional on the flag path. It is loaded
	// before the socket opens so a malformed pin fails like a malformed identity.
	var serverPublicKey []byte
	if serverKeyFile != "" {
		serverPublicKey, err = loadServerPublicKey(serverKeyFile)
		if err != nil {
			return err
		}
	}

	var nc net.Conn
	if len(pool) > 0 {
		// Bound the pool attempt only; the session itself keeps the caller's
		// context, so --dial-timeout cannot tear down the tunnel mid-stream.
		dctx := ctx
		var cancel context.CancelFunc
		if dialTimeout > 0 {
			dctx, cancel = context.WithTimeout(ctx, dialTimeout)
			defer cancel()
		}
		nc, err = tunnel.DialRawPoolContext(dctx, "tcp", pool, dialTimeout)
	} else {
		switch netName {
		case "tcp", "unix":
			nc, err = tunnel.DialRawContext(ctx, netName, addr, dialTimeout)
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", netName)
		}
	}
	if err != nil {
		return err
	}

	sess, err := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
		ClientID:        clientID,
		PrivateKeySeed:  identitySeed,
		Timeout:         authTimeout,
		Mode:            map[bool]string{true: "packet", false: ""}[packetMode],
		ServerPublicKey: serverPublicKey,
	})
	if err != nil {
		_ = nc.Close()
		return fmt.Errorf("auth: %w", err)
	}
	// One session line, exactly, on every v2 client path: the proof was
	// verified before the tunnel handshake. The fingerprint is identity; no raw
	// key or seed is ever logged.
	clientIdentityLog(stderr, sess)

	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), policy, sess.Seed, true)
	auth.Zeroize(sess)
	if err != nil {
		_ = nc.Close()
		return err
	}
	defer closeLogged(c, stderr)
	c.SetReadTimeout(readTimeout)
	c.SetWriteTimeout(writeTimeout)

	maxMTU := tunnel.MaxFrame - c.Overhead()
	if packetMode {
		maxMTU -= 2 // the packet codec's 2-byte length prefix
	}
	if mtu > maxMTU {
		return fmt.Errorf("burrow: --mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
			mtu, maxMTU, policy, tunnel.MaxFrame, c.Overhead())
	}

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
		fmt.Fprintf(stderr, "dialing pool %s [tcp] selected %s policy=%s auth=mlkem-1024 client=%s\n",
			strings.Join(pool, ","), selected, policy, clientID)
	} else {
		fmt.Fprintf(stderr, "dialing %s [%s] policy=%s auth=mlkem-1024 client=%s\n", addr, netName, policy, clientID)
	}
	if err := c.Handshake(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("handshake: %w", err)
	}
	c.SetSeed(nil)

	// The client composes the same rekey binder as the daemon from the auth
	// session fields, and sets it before any user traffic. The client
	// lifecycle goroutine (pings, timer/ask/frame rekeys, dead timeout) then
	// owns every tunnel control call for this session. A policy-driven death
	// cancels the session context and closes the Conn, releasing a forwarder
	// that is blocked on a still-open local stdin.
	if err := c.SetRekeyBinder(composeRekeyBinder(sess.ServerKeyFingerprint, sess.ClientID, sess.Mode)); err != nil {
		return fmt.Errorf("rekey binder: %w", err)
	}
	// The server writes the network-info record as its first downlink frame.
	// Read it before the lifecycle monitor and the packet forwarder start so
	// the packet stream sees only framed packets. A decode error ends the dial.
	if packetMode {
		rec, err := decodeNetinfo(c)
		if err != nil {
			return err
		}
		fmt.Fprint(stderr, formatNetinfoLine(clientID, rec))
	}
	sctx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	lc := &clientLifecycle{}
	if lf != nil {
		lc = startClientLifecycle(sctx, cancelSession, c, lf, sess.ClientID, stderr)
	}
	defer lc.Stop()

	if packetMode {
		return runPacketClient(sctx, c, mtu, tf, stderr, sess.ClientID, lc)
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

	_, copyErr := io.Copy(stdout, c)
	return completion(sctx, forwardDone, &forwardErr, copyErr)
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
	defer closeLogged(c, stderr)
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

// runPacketClient is the client packet plane: open the TUN, run --up-cmd, move
// packets until the session ends, run --down-cmd, then close both ends. It
// never touches stdin or stdout. The lifecycle carries the U3 end
// classification (lifecycle reason vs truncation vs clean).
func runPacketClient(ctx context.Context, c *tunnel.Conn, mtu int, tf *tunFlags, stderr io.Writer, clientID string, lc *clientLifecycle) error {
	dev, err := openTunDevice(tf.name)
	if err != nil {
		return err
	}
	if tf.upCmd != "" {
		if err := runHook(stderr, "up", tf.upCmd, dev.Name()); err != nil {
			if cerr := dev.Close(); cerr != nil { // U7: log, never drop
				fmt.Fprintf(stderr, "burrow: tun close: err=%v\n", cerr)
			}
			return err
		}
	}
	st := packet.NewStream(c)
	st.SetMTU(mtu)
	ferr := packet.ForwardClient(ctx, dev, st)
	if tf.downCmd != "" {
		_ = runHook(stderr, "down", tf.downCmd, dev.Name())
	}
	if cerr := dev.Close(); cerr != nil { // U7: log, never drop (idempotent re-close after ForwardClient)
		fmt.Fprintf(stderr, "burrow: tun close: err=%v\n", cerr)
	}
	closeLogged(c, stderr)
	return clientSessionEnd(clientID, lc.Reason(), ctx.Err(), ferr, stderr)
}
