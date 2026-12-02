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
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/deagy/burrow/pkg/tunnel"
)

// version and commit are the build identity, stamped at link time:
//
//	go build -trimpath -ldflags "-X main.version=<v> -X main.commit=<sha>"
//
// `make build` and `make dist` pass both from git. An unstamped build (a bare
// go build, or go test) keeps these zero values and reports version=dev with
// no commit: a build that cannot name its source says so.
var (
	version = "dev"
	commit  = ""
)

// versionString renders the build identity for `burrow --version`. The commit
// half is omitted when the build did not record one.
func versionString() string {
	if commit == "" {
		return version
	}
	return version + " (commit " + commit + ")"
}

// buildStampSuffix renders the same identity for the END of the daemon
// startup lines. The line-end position is the contract: every prefix of the
// pinned startup line stays byte-identical, so anything that matches the
// documented prefix keeps matching, and the stamp is pure append.
func buildStampSuffix() string {
	if commit == "" {
		return " version=" + version
	}
	return " version=" + version + " commit=" + commit
}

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

// completion waits for the stdin -> burrow forwarder to flush, then classifies
// how the session ended. A cancellation no longer erases an end that already happened:
// the shared classifier (clientSessionEnd) decides all three classes, so
// truncation and lifecycle reasons surface on every plane, while a plain
// signal-stop with healthy planes still returns nil and keeps its pinned exit-0
// behavior.
//
// reasonFn is the caller's lifecycle end reason, and it is read HERE, at the
// terminal decision. Passing it as a thunk is what makes the read late:
// evaluated as a call argument it captured only what the lifecycle had
// recorded before the wait began, so a session whose peer half-closed first and
// then died of a liveness or rekey failure — stdin still open, no signal —
// logged state=liveness-timeout and exited 0. Every lifecycle records its
// reason before it cancels, so a reason read after the wait wakes is always the
// reason the wake was about. A caller with no lifecycle passes nil.
//
// The forwarder publishes its error just before closing forwardDone, so
// *forwardErr is only readable once that channel is closed. A finished
// forwarder is therefore preferred over the cancel signal at every decision
// point: at entry, so the choice is deterministic instead of letting
// select pick at random; while we wait; and when both are ready on the same
// wake, because a forwarder that published a failure did end the session for a
// reason and the copy side alone cannot tell that story truthfully. When
// cancellation is all there is to observe, the goroutine still owns its error
// and only the copy side can be reported: a truncation there (the peer's
// transport died with no authenticated EOF frame) or a recorded lifecycle
// reason still exits non-zero, and the local teardown a signal itself causes
// stays class 3 (nil).
func completion(ctx context.Context, forwardDone <-chan struct{}, forwardErr *error, copyErr error,
	clientID string, reasonFn func() string, stderr io.Writer) error {
	classify := func(withForwarder bool) error {
		reason := ""
		if reasonFn != nil {
			reason = reasonFn()
		}
		// The full end observation: the forwarder's published outcome beside
		// the copy side's. errors.Join is how a session states that its parts
		// are independent things that happened, and the classifier judges each
		// part on its own, so a failure either direction published on its own
		// decides the exit even when a signal cancelled the session too.
		ferr := copyErr
		if withForwarder {
			ferr = errors.Join(*forwardErr, copyErr)
		}
		return clientSessionEnd(clientID, reason, ctx.Err(), ferr, stderr)
	}
	select {
	case <-forwardDone:
		return classify(true)
	default:
	}
	select {
	case <-forwardDone:
		return classify(true)
	case <-ctx.Done():
		// A forwarder that finished alongside the cancellation is still the
		// truer witness: its error is the end it published, the copy
		// side only shows what the cancel interrupted.
		select {
		case <-forwardDone:
			return classify(true)
		default:
			return classify(false)
		}
	}
}

// truncatedField returns the line-end `state=truncated` field (the append idiom:
// fields append at end of line) for a session whose end error is a tunnel
// truncation (transport ended without an authenticated EOF frame), and "" for
// every other end so existing close lines stay byte-identical.
func truncatedField(err error) string {
	if errors.Is(err, tunnel.ErrTruncated) {
		return " state=truncated"
	}
	return ""
}

// closeErrField returns the line-end ` err=%v` field (the append idiom) for a
// non-nil Conn.Close error, so close-path failures stop vanishing; a clean
// close keeps every close line byte-identical. The locally produced
// transport-closed sentinel is filtered like the other transport-level ends:
// when the daemon itself killed the transport (a raw eviction close, a drain)
// a later Close reporting the local sentinel names nothing the line does not
// already state, and the pinned close-line shapes stay byte-identical.
func closeErrField(err error) string {
	if err == nil || errors.Is(err, tunnel.ErrTransportClosed) {
		return ""
	}
	return fmt.Sprintf(" err=%v", err)
}

// streamErrField returns the line-end ` stream_err=%v` field (the append idiom)
// naming why a packet session's stream died, for the ends no other field
// already carries. A clean EOF and the transport-level ends (closed transport,
// truncation, reported by state=truncated) keep every close line
// byte-identical; a protocol error or any other stream failure names itself so
// a session that died of a bad stream retires with its real reason.
func streamErrField(err error) string {
	if err == nil || errors.Is(err, io.EOF) ||
		errors.Is(err, tunnel.ErrTransportClosed) || errors.Is(err, tunnel.ErrTruncated) {
		return ""
	}
	return fmt.Sprintf(" stream_err=%v", err)
}

// spoofedField returns the line-end ` spoofed=%d` field (the append idiom) for
// a packet session that dropped at least one source-address-violating uplink;
// a session with no spoofed packets keeps every close line
// byte-identical.
func spoofedField(n int64) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" spoofed=%d", n)
}

// evictField returns the line-end ` reason=%s` field (the append idiom) naming
// why the daemon evicted a session — a client-id removed from the key ring at
// SIGHUP reload. An evicted session's close line also
// carries state=evicted in the existing state field; every close line of a
// session that was not evicted stays byte-identical.
func evictField(reason string) string {
	if reason == "" {
		return ""
	}
	return " reason=" + reason
}

// closeLogged closes the session Conn and reports a non-nil close error on
// stderr: the client paths have no structured close lines, so a failing
// Close() (half-closed or not) surfaces as one dedicated stderr line only
// when it actually fails.
func closeLogged(c *tunnel.Conn, stderr io.Writer) {
	if err := c.Close(); err != nil {
		_, _ = fmt.Fprintf(stderr, "burrow: session close: err=%v\n", err)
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

	// experimental allows the weaker otp/plain policies with authenticated
	// sessions (a daemon, or a dial carrying an identity).
	experimental bool
	// authTimeout bounds the authenticated session's identity/KEM exchange.
	authTimeout time.Duration
	// policySet records whether --policy was explicitly given, which decides
	// whether v2 defaults to aesgcm or honors an explicit downgrade.
	policySet bool
	// mtuSet records whether --mtu was explicitly given (packet mode defaults
	// an unset --mtu to 1420 but rejects an explicit 0).
	mtuSet bool
	// reconnect is the bounded-reconnect budget: how many consecutive
	// failed attempts an authenticated client may make before it exits 1
	// (0 = off, today's terminal-session behavior). reconnectSet records
	// whether --reconnect was given at all, which is what the
	// authenticated-session rule and the flag-vs-conf reconciliation need: the
	// value 0 is both the default and a meaningful explicit "off".
	reconnect    int
	reconnectSet bool
}

// authFlags holds the authenticated-session identity flags. It is passed to
// runTunnel only by the subcommand that owns the flag: serve owns
// --client-key-file, dial owns --client-id and --identity-file.
type authFlags struct {
	clientKeyFile string
	clientID      string
	identityFile  string
	// serverKeyFile is the daemon's server identity seed path (--server-key-file,
	// required with --daemon).
	serverKeyFile string
	// serverKey is the dial side's pinned server identity public key path
	// (--server-key, required for an authenticated dial unless
	// --insecure-unpinned is set).
	serverKey string
	// insecureUnpinned opts an authenticated dial out of the pin requirement
	// (--insecure-unpinned). Without it, an authenticated dial without
	// --server-key is refused; with it the dial runs unpinned exactly as it did
	// before the pin was required.
	insecureUnpinned bool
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

With --daemon, serve authenticates every client with an Ed25519 identity and
derives a fresh per-session seed from an ML-KEM-1024 exchange. A daemon requires
--client-key-file and --server-key-file; a dial that authenticates passes
--client-id and --identity-file, and must pin the server identity with
--server-key (or say --insecure-unpinned to accept an unauthenticated identity).
Sessions default to the aesgcm policy, and otp/plain need --experimental. A
legacy seed (--seed, --seed-file, or SEED_ENV) is rejected with authenticated
sessions because the session seed comes from the exchange. Without --daemon,
serve and dial stay one-shot stdio tunnels built from the shared legacy seed;
their default policy is aesgcm, and an explicit otp warns that the seed file is
single-use per pad.

Examples:
  burrow serve --addr 127.0.0.1:9000 --policy aesgcm --seed-file seed.bin
  burrow dial --addr 127.0.0.1:9000 --policy aesgcm --seed-file seed.bin
  burrow serve --ports 4000,4001,4002 --host 127.0.0.1 --policy otp --seed-file seed.bin
  burrow serve --daemon --addr 127.0.0.1:9000 --max-clients 32 --shutdown-timeout 30s --client-key-file clients.json --server-key-file server.key
  burrow serve --daemon --addr 127.0.0.1:9000 --client-key-file clients.json --server-key-file server.key --status-socket /run/burrow.sock
  burrow status /run/burrow.sock
  burrow dial --addr 127.0.0.1:9000 --client-id alice --identity-file alice.key --server-key server.pub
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
		// --version is handled in RunE and short-circuits argument checking,
		// matching the prior cobra-managed behavior where the version flag is
		// honored before args are validated.
		Args: func(cmd *cobra.Command, args []string) error {
			if v, _ := cmd.Flags().GetBool("version"); v {
				return nil
			}
			return cobra.NoArgs(cmd, args)
		},
		// The command returns the error and lets the caller decide how to
		// report it: main prints it once, and the test wrapper inspects it.
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// --version prints to stdout, never stderr: SECURITY.md asks
			// reporters for this output, and a redirect must capture it.
			if v, _ := cmd.Flags().GetBool("version"); v {
				_, err := fmt.Fprintf(stdout, "burrow version %s\n", versionString())
				return err
			}
			return fmt.Errorf("usage: burrow <serve|dial|up|down|status|seed-source|keygen|identity-keygen|server-keygen> " +
				"(--addr ADDR | --ports P1,P2,... --host HOST) --policy " +
				"[--seed HEX | --seed-file PATH | SEED_ENV] [--mtu N] [--net tcp|unix] " +
				"[--read-timeout D] [--write-timeout D] [--dial-timeout D] " +
				"[--experimental] [--auth-timeout D]")
		},
	}
	// The root persistent flags are registered below; --version is a local
	// root flag (not persistent) so subcommands keep rejecting it as unknown.
	root.Flags().Bool("version", false, "version for burrow")
	root.SetOut(stderr)
	root.SetErr(stderr)
	// The default completion command would add a tenth subcommand to the
	// tree; the documented structure is the nine commands named in the
	// usage line above.
	root.CompletionOptions.DisableDefaultCmd = true

	fl := root.PersistentFlags()
	fl.StringVar(&shared.policy, "policy", "aesgcm", "encryption policy: plain, otp, or aesgcm")
	fl.StringVar(&shared.seedHex, "seed", "", "hex-encoded shared seed (legacy; prefer --seed-file or SEED_ENV)")
	fl.StringVar(&shared.seedFile, "seed-file", "", "path to a file holding the raw shared seed (overrides --seed)")
	fl.IntVar(&shared.mtu, "mtu", 0, "per-frame plaintext cap in bytes (0 = no explicit cap; io.Copy chunking)")
	fl.StringVar(&shared.net, "net", "tcp", "transport: tcp or unix")
	fl.DurationVar(&shared.readTimeout, "read-timeout", 0, "per-frame read deadline (0 = disabled)")
	fl.DurationVar(&shared.writeTimeout, "write-timeout", 0, "per-frame write deadline (0 = disabled)")
	fl.DurationVar(&shared.dialTimeout, "dial-timeout", 10*time.Second, "overall timeout for pool dial attempts (0 = caller context only)")
	fl.StringVar(&shared.evidenceFile, "evidence-file", "", "path of the JSON provenance record written by seed-source or appended per daemon session")
	fl.BoolVar(&shared.experimental, "experimental", false, "allow the otp/plain policies with authenticated sessions")
	fl.DurationVar(&shared.authTimeout, "auth-timeout", 10*time.Second, "timeout bounding the identity/KEM exchange (0 = disabled)")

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

	// The conf-driven and non-tunnel commands must not silently accept the
	// root persistent tunnel flags: up/down read a conf file, status reads a
	// socket, and the keygens write a key file — none of them honor --policy,
	// --seed, --mtu, or the rest, so a handed flag would be silently ignored
	// and misleading. Reject them instead. serve/dial/seed-source keep their
	// flags (they actually use them).
	for _, c := range root.Commands() {
		switch c.Name() {
		case "up", "down":
			name := c.Name()
			c.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
				return rejectRootPersistentFlags(cmd, name, true)
			}
		case "status", "identity-keygen", "server-keygen", "keygen":
			name := c.Name()
			c.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
				return rejectRootPersistentFlags(cmd, name, false)
			}
		}
	}
	return root
}

// rootPersistentFlagNames are the root persistent tunnel flags, in registration
// order. They are registered on the root command, so every subcommand accepts
// them; on up, down, status and the keygens they are inert.
var rootPersistentFlagNames = []string{
	"policy", "seed", "seed-file", "mtu", "net", "read-timeout", "write-timeout",
	"dial-timeout", "evidence-file", "experimental", "auth-timeout",
}

// rootPersistentFlagConf maps a root persistent flag to the conf key that
// carries the same setting on the conf-driven commands (up/down). Flags with
// no conf equivalent map to "".
var rootPersistentFlagConf = map[string]string{
	"policy":        "[Server].Policy or [Daemon].Policy",
	"mtu":           "[Interface].MTU",
	"write-timeout": "[Tunnel].WriteTimeout",
}

// rejectRootPersistentFlags refuses a command that was handed a root persistent
// flag it silently ignores. The error names each offending flag and, for the
// conf-driven commands (up/down), the conf key that replaces it. For status and
// the keygens the flags have no conf equivalent and are simply not used.
// Mutation: remove the gate wiring above and this never fires.
func rejectRootPersistentFlags(cmd *cobra.Command, name string, confDriven bool) error {
	var set []string
	for _, flag := range rootPersistentFlagNames {
		if cmd.Flags().Changed(flag) {
			set = append(set, flag)
		}
	}
	if len(set) == 0 {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "burrow: %s does not honor the global tunnel flag(s)", name)
	for i, flag := range set {
		if i > 0 {
			b.WriteString(", ")
		}
		if confDriven {
			if confKey, ok := rootPersistentFlagConf[flag]; ok && confKey != "" {
				fmt.Fprintf(&b, " --%s (set %s in the conf file)", flag, confKey)
			} else {
				fmt.Fprintf(&b, " --%s (no conf equivalent)", flag)
			}
		} else {
			fmt.Fprintf(&b, " --%s", flag)
		}
	}
	if confDriven {
		b.WriteString("; set them in the conf file instead")
	} else {
		b.WriteString("; this command takes no tunnel configuration")
	}
	return errors.New(b.String())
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
once instead of handling a single connection and exiting. A daemon authenticates
every client against the pinned key ring in --client-key-file and derives a
fresh per-session seed from an ML-KEM-1024 exchange, so --client-key-file and
--server-key-file are both required. Legacy seed flags are rejected with
--daemon. Every accepted connection becomes a session with its own id, and the
session lifecycle is logged to stderr. --max-clients caps the number of
concurrent sessions (0 means unlimited), and --shutdown-timeout bounds how long
the daemon waits for the active sessions to drain before it force-closes them.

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
	fl.DurationVar(&lf.rekeyMax, "rekey-max", defaultRekeyMax, "ask the client to rekey once the session key is older than this; evict at twice the age (0 = no policy; --daemon)")
	fl.DurationVar(&lf.idleTimeout, "idle-timeout", 0, "evict a daemon session with no received frame for longer than this (0 = off)")
	fl.StringVar(&ep.addr, "addr", "", "single address to listen on; mutually exclusive with --ports")
	fl.StringVar(&ep.ports, "ports", "", "comma-separated TCP port pool, e.g. 4000,4001,4002 (mutually exclusive with --addr)")
	fl.StringVar(&ep.host, "host", "127.0.0.1", "host for the port pool")
	fl.BoolVar(&df.daemon, "daemon", false, "run as a long-running daemon that serves many concurrent sessions")
	fl.IntVar(&df.maxClients, "max-clients", 64, "maximum concurrent sessions in daemon mode (0 = unlimited)")
	fl.DurationVar(&df.shutdownTimeout, "shutdown-timeout", 10*time.Second, "how long the daemon waits for the active sessions to drain before it force-closes them")
	fl.StringVar(&df.statusSocket, "status-socket", "", "path of the Unix control socket that answers burrow status (requires --daemon)")
	fl.StringVar(&af.clientKeyFile, "client-key-file", "", "path to clients.json key ring (required with --daemon)")
	fl.StringVar(&af.serverKeyFile, "server-key-file", "", "path to the 32-byte Ed25519 server identity seed for --daemon (required)")
	fl.StringVar(&tf.name, "tun", "", "enable the packet plane on a TUN device with this name (--daemon)")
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

An authenticated dial runs the identity exchange before the tunnel handshake.
--client-id names the identity and --identity-file holds a 32-byte Ed25519
private seed; giving either makes the dial authenticated and requires both.
An authenticated dial also pins the server identity: --server-key names the
pinned public key, and a dial without it is refused unless --insecure-unpinned
declares the path trusted. Within one process the first session's server
identity fingerprint is the pin for every later attempt, so a reconnect that
presents a different server ends the client instead of tunnelling onto a
different machine. Legacy seed flags are rejected with an authenticated dial.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			shared.policySet = cmd.Root().PersistentFlags().Changed("policy")
			shared.mtuSet = cmd.Root().PersistentFlags().Changed("mtu")
			lf.rekeySet = cmd.Flags().Changed("rekey")
			lf.keepaliveSet = cmd.Flags().Changed("keepalive")
			lf.deadSet = cmd.Flags().Changed("dead-timeout")
			shared.reconnectSet = cmd.Flags().Changed("reconnect")
			// SIGHUP joins the cancel set only for the client TUN path: the
			// flag-path dial holds a device and applies no routes, so its
			// teardown is the device itself plus its hooks.
			runCtx := ctx
			if tf.name != "" {
				var stop context.CancelFunc
				runCtx, stop = withClientSIGHUP(ctx)
				defer stop()
			}
			return runTunnel(runCtx, "dial", shared, ep, nil, af, tf, lf, stdin, stdout, stderr)
		},
	}
	fl := cmd.Flags()
	fl.DurationVar(&lf.rekey, "rekey", defaultRekey, "client rekey interval; 0 rotates only on a server ask (authenticated dial)")
	fl.DurationVar(&lf.keepalive, "keepalive", defaultKeepalive, "keepalive ping interval; 0 disables pings and the derived dead-timeout (authenticated dial)")
	fl.DurationVar(&lf.deadTimeout, "dead-timeout", 0, "close the session when no frame arrives within this; 0 derives 3x --keepalive, must exceed it when set (authenticated dial)")
	fl.IntVar(&shared.reconnect, "reconnect", 0, "after a failure end, establish up to N fresh sessions with 1s..30s jittered backoff; 0 ends the process on the first failure (authenticated dial)")
	fl.StringVar(&ep.addr, "addr", "", "single address to dial; mutually exclusive with --ports")
	fl.StringVar(&ep.ports, "ports", "", "comma-separated TCP port pool, e.g. 4000,4001,4002 (mutually exclusive with --addr)")
	fl.StringVar(&ep.host, "host", "127.0.0.1", "host for the port pool")
	fl.StringVar(&af.clientID, "client-id", "", "client identity for an authenticated dial (1..64 bytes; requires --identity-file)")
	fl.StringVar(&af.identityFile, "identity-file", "", "path to a 32-byte Ed25519 private seed for an authenticated dial (requires --client-id)")
	fl.StringVar(&af.serverKey, "server-key", "", "path to the pinned server identity public key (required for an authenticated dial unless --insecure-unpinned; without a pin the session logs the fingerprint unpinned)")
	fl.BoolVar(&af.insecureUnpinned, "insecure-unpinned", false, "allow an authenticated dial without --server-key, trusting an unauthenticated server identity on the path")
	fl.StringVar(&tf.name, "tun", "", "client TUN device name; enables the packet plane (authenticated dial)")
	fl.StringVar(&tf.upCmd, "up-cmd", "", "shell command run after the TUN opens and before traffic (needs --tun)")
	fl.StringVar(&tf.downCmd, "down-cmd", "", "shell command run before the TUN closes (needs --tun)")
	return cmd
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	// Ignore SIGPIPE process-wide, once: a dead stdout/stderr pipe must
	// surface as an EPIPE error the exit classifier can name the broken-pipe row in the reconnect table in USAGE.md ("terminal, exit 1 naming which end died"),
	// not as a process kill that strands the non-TUN routes mid-teardown
	// The error returns instead of terminating; every exit path is
	// unchanged.
	signal.Ignore(syscall.SIGPIPE)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return runContext(ctx, args, stdin, stdout, stderr)
}

// withClientSIGHUP returns a context cancelled by SIGHUP in addition to the
// parent's cancellation. It is the client-TUN cancel set: a dropped
// terminal or SSH session must run the same drain-and-teardown a SIGINT does,
// instead of taking Go's default SIGHUP disposition and dying without defers
// — which strands the non-TUN routes the client applied. Daemon-mode callers
// must NOT wrap with it: there, SIGHUP is the key-ring reload — see the
// daemon-mode-only wiring in keyring_holder.go.
func withClientSIGHUP(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, syscall.SIGHUP)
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
	if shared.authTimeout < 0 {
		return fmt.Errorf("burrow: --auth-timeout must be non-negative, got %s", shared.authTimeout)
	}
	if af == nil {
		af = &authFlags{}
	}
	// The --handshake flag is gone: the authenticated
	// session is the only daemon handshake, and a dial is authenticated when
	// it carries identity flags. A stdio tunnel built from the legacy shared
	// seed stays available on the one-shot serve and dial paths.
	auth := (df != nil && df.daemon) || af.clientKeyFile != "" || af.clientID != "" || af.identityFile != ""
	if err := validateTun(mode, tf, df != nil && df.daemon, af.clientKeyFile, auth); err != nil {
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

	// The auth flags belong to a daemon on the serve side and to an
	// authenticated dial on the client side; a one-shot serve refuses them
	// instead of accepting an inert flag.
	if mode == "serve" && (df == nil || !df.daemon) &&
		(af.clientKeyFile != "" || af.clientID != "" || af.identityFile != "") {
		return fmt.Errorf("burrow: auth flags (--client-key-file, --client-id, --identity-file) require --daemon")
	}
	// The server-identity flags keep their own message naming the
	// flag, as the CLI contract requires.
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"--server-key-file", af.serverKeyFile != ""},
		{"--server-key", af.serverKey != ""},
	} {
		if !f.set {
			continue
		}
		if mode == "serve" {
			if df == nil || !df.daemon {
				return fmt.Errorf("burrow: %s requires --daemon", f.name)
			}
		} else if !auth {
			return fmt.Errorf("burrow: %s requires --client-id and --identity-file", f.name)
		}
	}

	// The lifecycle flags follow the same rule and the same position:
	// every check here runs before any network I/O.
	if err := validateLifecycle(mode, auth, lf); err != nil {
		return err
	}
	// The bounded-reconnect budget is validated in the same place and
	// with the same fail-closed stance — 0..1000, and only ever on a client that
	// runs authenticated sessions. The serve branch is a backstop: --reconnect is
	// registered on the client commands only, so the serve CLI refuses it earlier
	// as an unknown flag, and the conf path refuses [Tunnel] Reconnect on a
	// [Daemon] conf.
	if err := (reconnectFlag{budget: shared.reconnect, set: shared.reconnectSet}).validate(mode, auth); err != nil {
		return err
	}

	// The policy set must hold before anything opens: a value outside
	// plain|otp|aesgcm is a hard error, never a silent downgrade. The same
	// check runs at conf load (checkPolicyValid) so the conf path fails at
	// load time, before the flow opens anything; the flag path needs this
	// guard because flags bypass conf loading entirely.
	if !validPolicyName(shared.policy) {
		return fmt.Errorf("burrow: --policy %q is not one of plain|otp|aesgcm", shared.policy)
	}

	var seed []byte
	if auth {
		// The session seed comes from the ML-KEM exchange, so a legacy seed
		// must not be mixed in.
		if shared.seedHex != "" {
			return fmt.Errorf("burrow: --seed is not allowed with authenticated sessions")
		}
		if shared.seedFile != "" {
			return fmt.Errorf("burrow: --seed-file is not allowed with authenticated sessions")
		}
		if os.Getenv("SEED_ENV") != "" {
			return fmt.Errorf("burrow: SEED_ENV is not allowed with authenticated sessions")
		}
	} else {
		var err error
		seed, err = resolveSeed(shared.seedHex, shared.seedFile)
		if err != nil {
			return err
		}
		if shared.seedHex != "" {
			// A hex seed rode in on the command line, where every local user
			// can read it from the process table. Accepted for compatibility,
			// but never silently.
			_, _ = fmt.Fprint(stderr, "warning: --seed passes the seed in the process command line, where other local users can read it; prefer --seed-file or SEED_ENV\n")
		}
		if shared.policy == "otp" || shared.policy == "aesgcm" {
			if len(seed) == 0 {
				return fmt.Errorf("burrow: seed required for %q policy (use --seed, --seed-file, or SEED_ENV)", shared.policy)
			}
			// A recorded handshake (nonce + MAC / AEAD tag) lets an offline
			// attacker confirm each seed guess without interacting, and the
			// recovered legacy seed decrypts every past and future session on
			// this path. A short operator-supplied seed is therefore brute-
			// forceable after the fact; the floor is the full 32-byte key
			// strength, which every non-legacy source (seed-source, the ML-KEM
			// exchange) already delivers.
			if len(seed) < 32 {
				return fmt.Errorf("burrow: seed too short for %q policy (got %d bytes, need at least 32; derive a full-strength seed with \"burrow seed-source\")",
					shared.policy, len(seed))
			}
		}
		if shared.policySet && shared.policy == "otp" {
			// A static seed with otp replays the SAME keystream pad on every run
			// against that seed. The pad is one-time, so the seed file is
			// single-use per pad: two sessions on one pad are two-time-pad on the
			// same key material. The one-shot default moved to aesgcm for exactly
			// this reason, so an explicit otp says out loud what it costs.
			_, _ = fmt.Fprint(stderr, "warning: policy \"otp\" reuses the same keystream pad on every run against this seed; the seed file is single-use per pad: derive a fresh seed for each session (\"burrow seed-source\")\n")
		}
	}

	// Authenticated sessions default to aesgcm when --policy was not set. An
	// explicit otp/plain downgrade needs the experimental opt-in.
	policy := shared.policy
	if auth {
		if !shared.policySet {
			policy = "aesgcm"
		}
		if (policy == "otp" || policy == "plain") && !shared.experimental {
			return fmt.Errorf("burrow: policy %q requires --experimental with authenticated sessions", policy)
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
		// A daemon must keep its pre-auth bound. --auth-timeout 0 is
		// legal on a one-shot stdio serve/dial (it means "no idle bound") but
		// leaves an accept flood unbounded in daemon mode, so it is refused by
		// name here; serveDaemonAuth repeats the refusal as a conf-path
		// backstop with identical text.
		if df.daemon && shared.authTimeout == 0 {
			return errors.New(authTimeoutZeroDaemonMsg)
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

	// Authenticated serving is daemon-only and always needs the key ring and
	// the server identity; an authenticated dial always needs its identity.
	if mode == "serve" && df != nil && df.daemon {
		if af.clientKeyFile == "" {
			return fmt.Errorf("burrow: serve --daemon requires --client-key-file")
		}
		if af.serverKeyFile == "" {
			return fmt.Errorf("burrow: serve --daemon requires --server-key-file")
		}
	}
	if mode == "dial" && auth {
		if af.clientID == "" {
			return fmt.Errorf("burrow: authenticated dial requires --client-id")
		}
		if af.identityFile == "" {
			return fmt.Errorf("burrow: authenticated dial requires --identity-file")
		}
	}

	if shared.mtu < 0 {
		return fmt.Errorf("burrow: --mtu must be non-negative, got %d", shared.mtu)
	}

	if !auth {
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
	// An authenticated session cannot build the cipher before the session seed
	// exists; the per-session handler validates --mtu against Conn.Overhead()
	// after the exchange.

	switch mode {
	case "serve":
		if df != nil && df.daemon {
			return serveDaemonAuth(ctx, ep.addr, pool, policy, shared.net, shared.mtu,
				shared.readTimeout, shared.writeTimeout, af.clientKeyFile, af.serverKeyFile, shared.authTimeout,
				shared.evidenceFile, df.maxClients, df.shutdownTimeout, df.statusSocket, tf, lf, stdin, stdout, stderr)
		}
		return serve(ctx, ep.addr, pool, shared.policy, shared.net, shared.mtu, shared.readTimeout, shared.writeTimeout, seed, stdin, stdout, stderr)
	case "dial":
		if auth {
			return dialAuth(ctx, ep.addr, pool, shared.dialTimeout, policy, shared.net, shared.mtu,
				shared.readTimeout, shared.writeTimeout, af.clientID, af.identityFile, af.serverKey, af.insecureUnpinned,
				shared.authTimeout, tf, lf, shared.reconnect, stdin, stdout, stderr)
		}
		return dial(ctx, ep.addr, pool, shared.dialTimeout, shared.policy, shared.net, shared.mtu, shared.readTimeout, shared.writeTimeout, seed, stdin, stdout, stderr)
	default:
		return fmt.Errorf("burrow: unknown mode %q (want serve or dial)", mode)
	}
}
