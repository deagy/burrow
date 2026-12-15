// Command burrow is a small point-to-point stream tunnel. It forwards bytes
// between stdio and an encrypted tunnel connection. Run one side as
// `burrow serve` and the other as `burrow dial` with the same policy and seed.
//
// The command is a Cobra tree with eleven subcommands:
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
//	burrow identity-keygen generate an Ed25519 client identity for v4 auth
//	burrow server-keygen  generate an Ed25519 server identity keypair for v4 auth
//	burrow preflight      validate a client key ring's shape, schema, and keys
//	burrow export         export a client's public bundle from its master seed
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/plat"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/deagy/burrow/internal/runner"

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

func main() {
	// Push the link-time build identity to the runner once, before anything
	// can reach the daemon startup lines: the stamp is process-once state, so
	// it belongs to the process entry point, not to run(). (run() is called
	// concurrently by tests; a push there is an unsynchronized global write
	// under -race.)
	runner.SetBuildIdentity(version, commit)
	err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "burrow:", err)
	}
	os.Exit(exitCode(err))
}

// exitTerminalRefusal is the exit code of a client the server refused as a
// revoked identity: the refusal record it read named that reason, so no retry
// can change the answer. The shipped unit lists this code in
// RestartPreventExitStatus so a supervisor cannot restart a refused client back
// into a fail-open. It is a distinct code, not a reuse of 1, because the two
// mean opposite things to a supervisor: 1 is "fell over, try again", this is
// "turning up again changes nothing".
const exitTerminalRefusal = 2

// exitCode maps flag.ErrHelp (a normal --help request) to success, a refusal
// this build treats as final for the identity to exitTerminalRefusal, and every
// other error to a nonzero exit.
func exitCode(err error) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if runner.IsTerminalRefusal(err) {
		return exitTerminalRefusal
	}
	// The offline check exit classes (check.go): each names a different
	// supervisor answer, so they are distinct codes, never folded into 1.
	var expired *CheckExpiredError
	if errors.As(err, &expired) {
		return exitCheckExpired
	}
	var expiring *CheckExpiringError
	if errors.As(err, &expiring) {
		return exitCheckExpiring
	}
	var reload *CheckReloadError
	if errors.As(err, &reload) {
		return exitCheckReload
	}
	return 1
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
single-use per pad; every handshake re-keys its pad from the handshake nonces,
so sessions against one seed get distinct pads.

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
	shared := &conf.Tunnel{}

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
			return fmt.Errorf("usage: burrow <serve|dial|up|down|status|seed-source|keygen|identity-keygen|server-keygen|preflight|check|export> " +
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
	// Cobra's default completion command would add a subcommand beyond the
	// documented tree; the documented structure is the eleven commands named
	// in the usage line above.
	root.CompletionOptions.DisableDefaultCmd = true

	fl := root.PersistentFlags()
	fl.StringVar(&shared.Policy, "policy", "aesgcm", "encryption policy: plain, otp, or aesgcm")
	fl.StringVar(&shared.SeedHex, "seed", "", "hex-encoded shared seed (legacy; prefer --seed-file or SEED_ENV)")
	fl.StringVar(&shared.SeedFile, "seed-file", "", "path to a file holding the raw shared seed (overrides --seed)")
	fl.IntVar(&shared.Mtu, "mtu", 0, "per-frame plaintext cap in bytes (0 = no explicit cap; io.Copy chunking)")
	fl.IntVar(&shared.ESPOuterMTU, "esp-outer-mtu", 0, "override the outer path MTU the ESP budget is computed from (ESP data plane; 0 = live route lookup at session open)")
	fl.StringVar(&shared.Net, "net", "tcp", "transport: tcp or unix")
	fl.DurationVar(&shared.ReadTimeout, "read-timeout", 0, "per-frame read deadline (0 = disabled)")
	fl.DurationVar(&shared.WriteTimeout, "write-timeout", 0, "per-frame write deadline (0 = disabled)")
	fl.DurationVar(&shared.DialTimeout, "dial-timeout", 10*time.Second, "overall timeout for pool dial attempts (0 = caller context only)")
	fl.StringVar(&shared.EvidenceFile, "evidence-file", "", "path of the JSON provenance record written by seed-source or appended per daemon session")
	fl.BoolVar(&shared.Experimental, "experimental", false, "allow the otp/plain policies with authenticated sessions")
	fl.DurationVar(&shared.AuthTimeout, "auth-timeout", 10*time.Second, "timeout bounding the identity/KEM exchange after the ~2s hello window (0 = disabled after the hello)")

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
		newPreflightCommand(stdout),
		newCheckCommand(stdout),
		newExportCommand(stdout, stderr),
	)

	// The conf-driven and non-tunnel commands must not silently accept the
	// root persistent tunnel flags: up/down read a conf file, status reads a
	// socket, preflight reads a key ring, export derives a bundle from a seed
	// file, and the keygens write a key file — none of them honor --policy,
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
		case "status", "identity-keygen", "server-keygen", "keygen", "preflight", "check", "export":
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
	"policy", "seed", "seed-file", "mtu", "esp-outer-mtu", "net", "read-timeout", "write-timeout",
	"dial-timeout", "evidence-file", "experimental", "auth-timeout",
}

// rootPersistentFlagConf maps a root persistent flag to the conf key that
// carries the same setting on the conf-driven commands (up/down). Flags with
// no conf equivalent map to "".
var rootPersistentFlagConf = map[string]string{
	"policy":        "[Server].Policy or [Daemon].Policy",
	"mtu":           "[Interface].MTU",
	"esp-outer-mtu": "[Tunnel].esp_outer_mtu",
	"write-timeout": "[Tunnel].WriteTimeout",
}

// rejectRootPersistentFlags refuses a command that was handed a root persistent
// flag it silently ignores. The error names each offending flag and, for the
// conf-driven commands (up/down), the conf key that replaces it. For status and
// the keygens the flags have no conf equivalent and are simply not used. A flag
// the command defines itself is not silently ignored — it is the command's own
// input (export's --seed-file is its seed file, not the root tunnel seed flag)
// — so only a handed flag with no local definition is refused. Mutation: remove
// the gate wiring above and this never fires.
func rejectRootPersistentFlags(cmd *cobra.Command, name string, confDriven bool) error {
	var set []string
	for _, flag := range rootPersistentFlagNames {
		if cmd.Flags().Changed(flag) && cmd.LocalFlags().Lookup(flag) == nil {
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
func newServeCommand(ctx context.Context, shared *conf.Tunnel, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	ep := &conf.Endpoint{}
	df := &conf.Daemon{}
	var stdioMulti bool
	af := &conf.Auth{}
	tf := &conf.Tun{Queue: 256}
	lf := &conf.Lifecycle{}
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
connection to it receives one JSON status document and EOF. It requires --daemon.

--qkd-api fetches the session key from the named KME endpoint by key ID;
--qkd-channel names a key channel instead of a KME endpoint. Both are
listening-side sources for an authenticated daemon session (the connecting
side mints its key from a file instead, with dial --qkd-file), they are
mutually exclusive, and QKD mode defaults off.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			shared.PolicySet = cmd.Root().PersistentFlags().Changed("policy")
			shared.MtuSet = cmd.Root().PersistentFlags().Changed("mtu")
			shared.ESPOuterMTUSet = cmd.Root().PersistentFlags().Changed("esp-outer-mtu")
			shared.AuthTimeoutSet = cmd.Root().PersistentFlags().Changed("auth-timeout")
			tf.QueueSet = cmd.Flags().Changed("tun-queue")
			lf.RekeyMaxSet = cmd.Flags().Changed("rekey-max")
			lf.IdleSet = cmd.Flags().Changed("idle-timeout")
			// The listening-side QKD flags name the fetch route. Both at
			// once is refused as mutually exclusive: one conf source names
			// one route, and the conf parser enforces the same coherence.
			if cmd.Flags().Changed("qkd-api") && cmd.Flags().Changed("qkd-channel") {
				return fmt.Errorf("burrow: --qkd-api and --qkd-channel are mutually exclusive")
			}
			if cmd.Flags().Changed("qkd-api") {
				shared.QKD.Source = conf.QKDSourceAPI
				shared.QKD.SourceSet = true
			}
			if cmd.Flags().Changed("qkd-channel") {
				shared.QKD.Source = conf.QKDSourceChannel
				shared.QKD.SourceSet = true
			}
			return runTunnel(ctx, "serve", shared, ep, df, af, tf, lf, stdin, stdout, stderr, stdioMulti)
		},
	}
	fl := cmd.Flags()
	fl.DurationVar(&lf.RekeyMax, "rekey-max", conf.DefaultRekeyMax, "ask the client to rekey once the session key is older than this; evict at twice the age (0 = no policy; --daemon)")
	fl.DurationVar(&lf.IdleTimeout, "idle-timeout", 0, "evict a daemon session with no received frame for longer than this (0 = off)")
	fl.StringVar(&ep.Addr, "addr", "", "single address to listen on; mutually exclusive with --ports")
	fl.StringVar(&ep.Ports, "ports", "", "comma-separated TCP port pool, e.g. 4000,4001,4002 (mutually exclusive with --addr)")
	fl.StringVar(&ep.Host, "host", "127.0.0.1", "host for the port pool")
	fl.BoolVar(&df.Daemon, "daemon", false, "run as a long-running daemon that serves many concurrent sessions")
	fl.IntVar(&df.MaxClients, "max-clients", 64, "maximum concurrent sessions in daemon mode (0 = unlimited)")
	fl.DurationVar(&df.ShutdownTimeout, "shutdown-timeout", 10*time.Second, "how long the daemon waits for the active sessions to drain before it force-closes them")
	fl.StringVar(&df.StatusSocket, "status-socket", "", "path of the Unix control socket that answers burrow status (requires --daemon)")
	fl.BoolVar(&df.ClientToClient, "client-to-client", false, "forward client-to-client packets straight to the peer's queue instead of writing them to the server TUN (requires --daemon)")
	fl.BoolVar(&stdioMulti, "stdio-multi", false, "allow more than one concurrent stdio session; the default refuses the second with a stated reason (requires --daemon)")
	fl.StringVar(&af.ClientKeyFile, "client-key-file", "", "path to clients.json key ring (required with --daemon)")
	fl.StringVar(&af.ServerKeyFile, "server-key-file", "", "path to the 32-byte Ed25519 server identity seed for --daemon (required)")
	fl.StringVar(&tf.Name, "tun", "", "enable the packet plane on a TUN device with this name (--daemon)")
	fl.IntVar(&tf.Queue, "tun-queue", 256, "per-client packet queue length for --tun (16..4096)")
	fl.StringVar(&tf.UpCmd, "up-cmd", "", "shell command run after the TUN opens and before traffic (needs --tun)")
	fl.StringVar(&tf.DownCmd, "down-cmd", "", "shell command run before the TUN closes (needs --tun)")
	fl.StringArrayVar(&af.AllowedSuites, "allow-suite", nil, "admit an extra key-agreement suite for daemon sessions (repeatable; ml-kem|hybrid; requires --daemon)")
	fl.StringVar(&af.MinimumSecurity, "minimum-security", "", "refuse daemon sessions whose agreed suite is below this (ml-kem|hybrid; requires --daemon)")
	fl.StringVar(&shared.QKD.API, "qkd-api", "", "fetch the session key from this KME endpoint by key ID (authenticated daemon sessions; mutually exclusive with --qkd-channel)")
	fl.StringVar(&shared.QKD.Channel, "qkd-channel", "", "use this key channel instead of a KME endpoint (authenticated daemon sessions; mutually exclusive with --qkd-api)")
	return cmd
}

// newDialCommand builds the connecting side of the tunnel.
func newDialCommand(ctx context.Context, shared *conf.Tunnel, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	ep := &conf.Endpoint{}
	af := &conf.Auth{}
	tf := &conf.Tun{Queue: 256}
	lf := &conf.Lifecycle{}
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
different machine. Legacy seed flags are rejected with an authenticated dial.

--qkd-file mints the session key from that key-material file and carries the
key ID in the authenticated exchange; the listening side fetches by key ID
instead (serve --qkd-api or --qkd-channel). QKD mode defaults off.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			shared.PolicySet = cmd.Root().PersistentFlags().Changed("policy")
			shared.MtuSet = cmd.Root().PersistentFlags().Changed("mtu")
			shared.ESPOuterMTUSet = cmd.Root().PersistentFlags().Changed("esp-outer-mtu")
			shared.AuthTimeoutSet = cmd.Root().PersistentFlags().Changed("auth-timeout")
			lf.RekeySet = cmd.Flags().Changed("rekey")
			lf.KeepaliveSet = cmd.Flags().Changed("keepalive")
			lf.DeadSet = cmd.Flags().Changed("dead-timeout")
			shared.ReconnectSet = cmd.Flags().Changed("reconnect")
			// The connecting-side QKD flag names the mint route: with it the
			// dial mints its session key from the named file. The mode stays
			// off when the flag is absent, the ruled default.
			if cmd.Flags().Changed("qkd-file") {
				shared.QKD.Source = conf.QKDSourceFile
				shared.QKD.FileSet = true
				shared.QKD.SourceSet = true
			}
			// SIGHUP joins the cancel set only for the client TUN path: the
			// flag-path dial holds a device and applies no routes, so its
			// teardown is the device itself plus its hooks.
			runCtx := ctx
			if tf.Name != "" {
				var stop context.CancelFunc
				runCtx, stop = withClientSIGHUP(ctx)
				defer stop()
			}
			return runTunnel(runCtx, "dial", shared, ep, nil, af, tf, lf, stdin, stdout, stderr, false)
		},
	}
	fl := cmd.Flags()
	fl.DurationVar(&lf.Rekey, "rekey", conf.DefaultRekey, "client rekey interval; 0 rotates only on a server ask (authenticated dial)")
	fl.DurationVar(&lf.Keepalive, "keepalive", conf.DefaultKeepalive, "keepalive ping interval; 0 disables pings and the derived dead-timeout (authenticated dial)")
	fl.DurationVar(&lf.DeadTimeout, "dead-timeout", 0, "close the session when no frame arrives within this; 0 derives 3x --keepalive, must exceed it when set (authenticated dial)")
	fl.IntVar(&shared.Reconnect, "reconnect", 0, "after a failure end, establish up to N fresh sessions with 1s..30s jittered backoff; 0 ends the process on the first failure (authenticated dial)")
	fl.StringVar(&ep.Addr, "addr", "", "single address to dial; mutually exclusive with --ports")
	fl.StringVar(&ep.Ports, "ports", "", "comma-separated TCP port pool, e.g. 4000,4001,4002 (mutually exclusive with --addr)")
	fl.StringVar(&ep.Host, "host", "127.0.0.1", "host for the port pool")
	fl.StringVar(&af.ClientID, "client-id", "", "client identity for an authenticated dial (1..64 bytes; requires --identity-file)")
	fl.StringVar(&af.IdentityFile, "identity-file", "", "path to a 32-byte Ed25519 private seed for an authenticated dial (requires --client-id)")
	fl.StringVar(&af.ServerKey, "server-key", "", "path to the pinned server identity public key (required for an authenticated dial unless --insecure-unpinned; without a pin the session logs the fingerprint unpinned)")
	fl.BoolVar(&af.InsecureUnpinned, "insecure-unpinned", false, "allow an authenticated dial without --server-key, trusting an unauthenticated server identity on the path")
	fl.StringVar(&tf.Name, "tun", "", "client TUN device name; enables the packet plane (authenticated dial)")
	fl.StringVar(&tf.UpCmd, "up-cmd", "", "shell command run after the TUN opens and before traffic (needs --tun)")
	fl.StringVar(&tf.DownCmd, "down-cmd", "", "shell command run before the TUN closes (needs --tun)")
	fl.StringVar(&af.Suite, "suite", "", "key-agreement suite for an authenticated dial (ml-kem default, hybrid)")
	fl.StringVar(&shared.QKD.File, "qkd-file", "", "mint the session key from this key-material file for an authenticated dial (the listening side fetches by key ID instead; QKD mode defaults off)")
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

// installCoreDumpPosture is the startup core-dump suppression every
// secret-holding command runs before it touches keys or sockets: the daemon,
// both dial paths, and the up client each call it exactly once, and each
// prints the one outcome line naming both controls. Suppression is
// best-effort — a kernel that refuses the posture leaves the process running
// and says so on this line, and nothing else ever logs it.
func installCoreDumpPosture(stderr io.Writer) {
	_, _ = fmt.Fprintln(stderr, plat.SuppressCoreDump().LogLine())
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
func runTunnel(ctx context.Context, mode string, shared *conf.Tunnel, ep *conf.Endpoint, df *conf.Daemon, af *conf.Auth, tf *conf.Tun, lf *conf.Lifecycle, stdin io.Reader, stdout, stderr io.Writer, stdioMulti bool) error {
	if tf == nil {
		tf = &conf.Tun{Queue: 256}
	}
	if lf == nil {
		lf = &conf.Lifecycle{}
	}
	if shared.AuthTimeout < 0 {
		return fmt.Errorf("burrow: --auth-timeout must be non-negative, got %s", shared.AuthTimeout)
	}
	if af == nil {
		af = &conf.Auth{}
	}
	// The --handshake flag is gone: the authenticated
	// session is the only daemon handshake, and a dial is authenticated when
	// it carries identity flags. A stdio tunnel built from the legacy shared
	// seed stays available on the one-shot serve and dial paths.
	auth := (df != nil && df.Daemon) || af.ClientKeyFile != "" || af.ClientID != "" || af.IdentityFile != ""
	if err := runner.ValidateTun(mode, tf, df != nil && df.Daemon, af.ClientKeyFile, auth); err != nil {
		return err
	}
	if tf.Name != "" {
		if shared.MtuSet && shared.Mtu == 0 {
			return fmt.Errorf("burrow: --mtu must be positive with --tun, got 0")
		}
		if shared.Mtu == 0 {
			shared.Mtu = conf.DefaultPacketMTU
		}
	}

	// The auth flags belong to a daemon on the serve side and to an
	// authenticated dial on the client side; a one-shot serve refuses them
	// instead of accepting an inert flag.
	if mode == "serve" && (df == nil || !df.Daemon) &&
		(af.ClientKeyFile != "" || af.ClientID != "" || af.IdentityFile != "") {
		return fmt.Errorf("burrow: auth flags (--client-key-file, --client-id, --identity-file) require --daemon")
	}
	// The server-identity flags keep their own message naming the
	// flag, as the CLI contract requires.
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"--server-key-file", af.ServerKeyFile != ""},
		{"--server-key", af.ServerKey != ""},
	} {
		if !f.set {
			continue
		}
		if mode == "serve" {
			if df == nil || !df.Daemon {
				return fmt.Errorf("burrow: %s requires --daemon", f.name)
			}
		} else if !auth {
			return fmt.Errorf("burrow: %s requires --client-id and --identity-file", f.name)
		}
	}

	// The lifecycle flags follow the same rule and the same position:
	// every check here runs before any network I/O.
	if err := conf.ValidateLifecycle(mode, auth, lf); err != nil {
		return err
	}
	// The bounded-reconnect budget is validated in the same place and
	// with the same fail-closed stance — 0..1000, and only ever on a client that
	// runs authenticated sessions. The serve branch is a backstop: --reconnect is
	// registered on the client commands only, so the serve CLI refuses it earlier
	// as an unknown flag, and the conf path refuses [Tunnel] Reconnect on a
	// [Daemon] conf.
	if err := (runner.ReconnectFlag{Budget: shared.Reconnect, Set: shared.ReconnectSet}).Validate(mode, auth); err != nil {
		return err
	}
	// The QKD posture is validated in the same place and with the same
	// fail-closed stance: the mode is refused on the wrong side, a credential
	// is refused without its source, and a listening-side source is refused
	// without --daemon (a one-shot serve has no peer to fetch a key for). The
	// conf path enforces the same coherence at load time; this guard covers
	// the flag path, which bypasses conf loading entirely.
	if err := validateQKDFlags(mode, &shared.QKD, auth, df != nil && df.Daemon); err != nil {
		return err
	}

	// The policy set must hold before anything opens: a value outside
	// plain|otp|aesgcm is a hard error, never a silent downgrade. The same
	// check runs at conf load (checkPolicyValid) so the conf path fails at
	// load time, before the flow opens anything; the flag path needs this
	// guard because flags bypass conf loading entirely.
	if !conf.ValidPolicyName(shared.Policy) {
		return fmt.Errorf("burrow: --policy %q is not one of plain|otp|aesgcm", shared.Policy)
	}

	// The suite vocabulary is checked here for the same reason the policy
	// vocabulary is: flags bypass conf loading, so the words ml-kem|hybrid
	// are enforced on both paths — the conf parser at load time, this guard
	// before anything opens. The mapped wire identities feed the session
	// establishment and the FIPS gate below.
	if err := validateSuiteFlags(af.Suite, af.AllowedSuites, af.MinimumSecurity); err != nil {
		return err
	}
	// --suite names a suite for an authenticated exchange only: an
	// unauthenticated dial has no key-agreement phase to select it for, so
	// the flag is refused rather than accepted inert.
	if af.Suite != "" && !auth {
		return errors.New("burrow: --suite requires an authenticated session")
	}
	suiteID, allowedSuites, err := suiteFlagIDs(af.Suite, af.AllowedSuites)
	if err != nil {
		return err
	}

	var seed []byte
	if auth {
		// The session seed comes from the ML-KEM exchange, so a legacy seed
		// must not be mixed in.
		if shared.SeedHex != "" {
			return fmt.Errorf("burrow: --seed is not allowed with authenticated sessions")
		}
		if shared.SeedFile != "" {
			return fmt.Errorf("burrow: --seed-file is not allowed with authenticated sessions")
		}
		if os.Getenv("SEED_ENV") != "" {
			return fmt.Errorf("burrow: SEED_ENV is not allowed with authenticated sessions")
		}
	} else {
		var err error
		seed, err = resolveSeed(shared.SeedHex, shared.SeedFile)
		if err != nil {
			return err
		}
		if shared.SeedHex != "" {
			// A hex seed rode in on the command line, where every local user
			// can read it from the process table. Accepted for compatibility,
			// but never silently.
			_, _ = fmt.Fprint(stderr, "warning: --seed passes the seed in the process command line, where other local users can read it; prefer --seed-file or SEED_ENV\n")
		}
		if shared.Policy == "otp" || shared.Policy == "aesgcm" {
			if len(seed) == 0 {
				return fmt.Errorf("burrow: seed required for %q policy (use --seed, --seed-file, or SEED_ENV)", shared.Policy)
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
					shared.Policy, len(seed))
			}
		}
		if shared.PolicySet && shared.Policy == "otp" {
			// A static seed with otp replays the SAME keystream pad on every run
			// against that seed. The pad is one-time, so the seed file is
			// single-use per pad: two sessions on one pad are two-time-pad on the
			// same key material. The one-shot default moved to aesgcm for exactly
			// this reason, so an explicit otp says out loud what it costs.
			//
			// The cost is now historical. Since the v3 data-key binding (see
			// pkg/tunnel/datakey_v3.go), every handshake this build performs —
			// the v4 daemon session and the one-shot stdio hello alike —
			// expands its pads from a root salted with both handshake nonces,
			// so the pads differ per session even when the seed never changes.
			// The warning stays because the seed file is still single-use
			// material and an operator choosing otp should know the rule the
			// policy is named for.
			_, _ = fmt.Fprint(stderr, "warning: policy \"otp\" reuses the same keystream pad on every run against this seed; the seed file is single-use per pad: derive a fresh seed for each session (\"burrow seed-source\"); every handshake in this build re-keys its pad from the handshake nonces, so sessions against one seed get distinct pads\n")
		}
	}

	// Authenticated sessions default to aesgcm when --policy was not set. An
	// explicit otp/plain downgrade needs the experimental opt-in.
	policy := shared.Policy
	if auth {
		if !shared.PolicySet {
			policy = "aesgcm"
		}
		if (policy == "otp" || policy == "plain") && !shared.Experimental {
			return fmt.Errorf("burrow: policy %q requires --experimental with authenticated sessions", policy)
		}
	}

	if shared.ReadTimeout < 0 || shared.WriteTimeout < 0 || shared.DialTimeout < 0 {
		return fmt.Errorf("burrow: timeouts must be non-negative, got read=%s write=%s dial=%s",
			shared.ReadTimeout, shared.WriteTimeout, shared.DialTimeout)
	}

	if df != nil {
		if df.MaxClients < 0 {
			return fmt.Errorf("burrow: --max-clients must be non-negative, got %d", df.MaxClients)
		}
		if df.ShutdownTimeout < 0 {
			return fmt.Errorf("burrow: --shutdown-timeout must be non-negative, got %s", df.ShutdownTimeout)
		}
		// The status socket answers a long-lived process; a one-shot serve has
		// nothing to report, so the flag is refused rather than accepted inert.
		if df.StatusSocket != "" && !df.Daemon {
			return fmt.Errorf("burrow: --status-socket requires --daemon")
		}
		// Client-to-client only matters between two admitted peers; a one-shot
		// serve has no peer to reach, so the flag is refused rather than
		// accepted inert, like the status socket.
		if df.ClientToClient && !df.Daemon {
			return fmt.Errorf("burrow: --client-to-client requires --daemon")
		}
		// Stdio-multi is a daemon-mode tenancy knob: a one-shot serve has
		// exactly one session by construction, so the flag is refused rather
		// than accepted inert.
		if stdioMulti && !df.Daemon {
			return fmt.Errorf("burrow: --stdio-multi requires --daemon")
		}
		// Suite policy is a daemon-side posture: a one-shot serve has no
		// peer to admit or floor, so the flags are refused rather than
		// accepted inert, like the status socket and client-to-client.
		if (len(af.AllowedSuites) > 0 || af.MinimumSecurity != "") && !df.Daemon {
			return fmt.Errorf("burrow: --allow-suite and --minimum-security require --daemon")
		}
		// A daemon must keep its pre-auth bound. --auth-timeout 0 is
		// legal on a one-shot stdio serve/dial (it means "no idle bound") but
		// leaves an accept flood unbounded in daemon mode, so it is refused by
		// name here; runner.ServeDaemonAuth repeats the refusal as a conf-path
		// backstop with identical text.
		if df.Daemon && shared.AuthTimeout == 0 {
			return errors.New(runner.AuthTimeoutZeroDaemonMsg)
		}
	}

	// A port pool is a TCP transport feature and is mutually exclusive with
	// the single --addr path. Unix transports use socket paths, not ports.
	var pool []string
	if ep.Ports != "" {
		if ep.Addr != "" {
			return fmt.Errorf("burrow: --addr and --ports are mutually exclusive")
		}
		if shared.Net != "tcp" {
			return fmt.Errorf("burrow: port pool requires --net tcp, got %q", shared.Net)
		}
		p, err := tunnel.ParsePortPool(ep.Host, ep.Ports)
		if err != nil {
			return err
		}
		pool = p
	} else if ep.Addr == "" {
		return fmt.Errorf("burrow: --addr or --ports is required")
	}

	// Authenticated serving is daemon-only and always needs the key ring and
	// the server identity; an authenticated dial always needs its identity.
	if mode == "serve" && df != nil && df.Daemon {
		if af.ClientKeyFile == "" {
			return fmt.Errorf("burrow: serve --daemon requires --client-key-file")
		}
		if af.ServerKeyFile == "" {
			return fmt.Errorf("burrow: serve --daemon requires --server-key-file")
		}
	}
	if mode == "dial" && auth {
		if af.ClientID == "" {
			return fmt.Errorf("burrow: authenticated dial requires --client-id")
		}
		if af.IdentityFile == "" {
			return fmt.Errorf("burrow: authenticated dial requires --identity-file")
		}
	}

	if shared.Mtu < 0 {
		return fmt.Errorf("burrow: --mtu must be non-negative, got %d", shared.Mtu)
	}

	if !auth {
		// Build the cipher for the role this side will use, so --mtu validation
		// accounts for the policy's actual framing overhead.
		isClient := mode == "dial"
		cipher, err := tunnel.NewPolicy().MakeFor(shared.Policy, seed, isClient)
		if err != nil {
			return err
		}
		maxMTU := tunnel.MaxFrame - cipher.Overhead()
		if shared.Mtu > maxMTU {
			return fmt.Errorf("burrow: --mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
				shared.Mtu, maxMTU, shared.Policy, tunnel.MaxFrame, cipher.Overhead())
		}
	}
	// An authenticated session cannot build the cipher before the session seed
	// exists; the per-session handler validates --mtu against Conn.Overhead()
	// after the exchange.

	// A FIPS-only build cannot run the hybrid suite at all, so a
	// configuration that selects it (dial --suite), admits it (--allow-suite),
	// or demands it (--minimum-security) is refused here at start-up naming
	// the suite and the mode — before any socket opens — rather than
	// surprising the first connection with a refusal. A FIPS-only build with
	// no hybrid configuration keeps its 0x01 posture and starts normally.
	if err := refuseHybridUnderFIPS(hybridConfigured(suiteID, allowedSuites, af.MinimumSecurity)); err != nil {
		return err
	}

	// The core-dump posture is installed after validation (a refused flag
	// combination is a usage answer, not a started process) and before any
	// secret is read or socket opened: from here on this process holds
	// session material, and the one outcome line names both controls.
	installCoreDumpPosture(stderr)

	switch mode {
	case "serve":
		if df != nil && df.Daemon {
			// The floor and the allowlist are independently valid settings
			// that can still combine into a daemon that refuses every
			// connection: a hybrid floor with an allowlist that does not
			// admit 0x02 rejects 0x01 on the floor and 0x02 on the list. The
			// cross-check runs here, on the role that enforces both, so the
			// impossible posture is a start-up answer instead of a live
			// daemon that admits no one.
			if err := refuseHybridFloorWithoutHybrid(af.MinimumSecurity, allowedSuites); err != nil {
				return err
			}
			// The daemon's QKD posture reconciles before any socket opens: an
			// api source hands the runner its KME adapter, fetch bounds, and
			// consumed-ID backing file; any other listening-side source is
			// refused by name at start-up.
			qkdOpts, err := buildQKDServerOptions(&shared.QKD, df.StatusSocket, shared.EvidenceFile, af.ServerKeyFile)
			if err != nil {
				return err
			}
			// DataPlane=esp makes the daemon probe the kernel's XFRM plane
			// once at start-up, before any socket opens: a kernel without the
			// plane is refused by name here rather than at the first session
			// (owner's ruling of 2026-12-13). Any other data plane leaves the
			// daemon on the userspace path with no probe.
			var espOpts *runner.ESPDaemonOptions
			if shared.DataPlane == conf.DataPlaneESP {
				// The configured esp_outer_mtu override reaches the daemon's
				// per-session ESP budget rule (owner's ruling of 2026-12-15);
				// unset leaves each session's budget to the live outer route
				// lookup to its outer peer.
				espOpts = &runner.ESPDaemonOptions{
					ESPOuterMTU:    shared.ESPOuterMTU,
					ESPOuterMTUSet: shared.ESPOuterMTUSet,
				}
			}
			return runner.ServeDaemonAuth(ctx, ep.Addr, pool, policy, shared.Net, shared.Mtu,
				shared.ReadTimeout, shared.WriteTimeout, af.ClientKeyFile, af.ServerKeyFile, shared.AuthTimeout,
				shared.EvidenceFile, df.MaxClients, df.ShutdownTimeout, df.StatusSocket, allowedSuites, af.MinimumSecurity, tf, lf, stdin, stdout, stderr, df.ClientToClient, stdioMulti, qkdOpts, espOpts)
		}
		return serve(ctx, ep.Addr, pool, shared.Policy, shared.Net, shared.Mtu, shared.ReadTimeout, shared.WriteTimeout, seed, stdin, stdout, stderr)
	case "dial":
		if auth {
			return dialAuth(ctx, ep.Addr, pool, shared.DialTimeout, policy, shared.Net, shared.DataPlane, shared.Mtu,
				shared.ReadTimeout, shared.WriteTimeout, af.ClientID, af.IdentityFile, af.ServerKey, af.InsecureUnpinned, suiteID,
				shared.AuthTimeout, tf, lf, &shared.QKD, shared.Reconnect, stdin, stdout, stderr)
		}
		return dial(ctx, ep.Addr, pool, shared.DialTimeout, shared.Policy, shared.Net, shared.Mtu, shared.ReadTimeout, shared.WriteTimeout, seed, stdin, stdout, stderr)
	default:
		return fmt.Errorf("burrow: unknown mode %q (want serve or dial)", mode)
	}
}
