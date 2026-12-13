package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/runner"
	"github.com/spf13/cobra"
)

// up.go is the wg-quick-style CLI: `burrow up CONF` and `burrow down
// CONF`. The mode comes from the conf section present ([Server] client,
// [Daemon] server), never from argv. The flows take seams instead of touching
// the world directly: the runner (production iface.ExecRunner, test recorder, dry-run
// printer), the device-open function, and the egress resolver for the
// default-route guard. Every applied command is logged by the runner and undone
// in LIFO order, either through the deferred teardown at session end or on an
// apply failure; teardown errors are logged and never fatal, an apply failure
// exits non-zero. The engine lives in internal/iface; this file keeps the
// cobra shell, conf-mode dispatch, and the orchestration bodies.

// confModeClient and confModeServer name the two conf shapes.
const (
	confModeClient = iface.ConfModeClient
	confModeServer = iface.ConfModeServer
)

// newUpCommand builds `burrow up [--dry-run] [--reconnect N] CONF`.
func newUpCommand(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	var dryRun bool
	var reconnect int
	var clientToClient bool
	var suite string
	var allowSuites []string
	var minimumSecurity string
	var qkdFile, qkdAPI, qkdChannel string
	cmd := &cobra.Command{
		Use:   "up CONF",
		Short: "Bring up a burrow VPN from a conf file",
		Long: `up reads a wg-quick-flavored conf file and brings up one burrow VPN in the
foreground. The mode comes from the conf: an [Server] section makes this side a
packet-plane client (dial, authenticate, read the assignment record, configure
the device, forward packets); a [Daemon] section makes it the authenticated
daemon (configure the device, then serve sessions exactly like serve --daemon).

The conf path is the only path that runs ip commands; the serve/dial flag path
never touches network state. Every applied command is logged and undone in
reverse order when a later step fails or when the session ends, and
SIGINT/SIGTERM trigger the same drain and teardown.

--dry-run performs the client handshake against the daemon (consuming one
session slot) and prints the exact command sequence with resolved values to
stdout; for a server conf it prints the device commands from the conf values
without binding. It opens no device, runs no command, runs no hook, and
changes nothing.

The QKD flags reconcile with the conf's [Tunnel] QKD keys on an equal-or-fatal
rule: a flag alone adopts its mode, the conf alone keeps its mode, and when
both are set they must agree — a disagreement is fatal rather than silently
won by either side. --qkd-file is a connecting-side key ([Server] conf);
--qkd-api and --qkd-channel are listening-side keys ([Daemon] conf) and are
mutually exclusive.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUp(ctx, stdin, args[0], dryRun,
				runner.ReconnectFlag{Budget: reconnect, Set: cmd.Flags().Changed("reconnect")},
				runner.ClientToClientFlag{Value: clientToClient, Set: cmd.Flags().Changed("client-to-client")},
				runner.SuiteFlag{
					Suite:       suite,
					SuiteSet:    cmd.Flags().Changed("suite"),
					AllowSuites: allowSuites,
					AllowSet:    cmd.Flags().Changed("allow-suite"),
					MinSecurity: minimumSecurity,
					MinSecSet:   cmd.Flags().Changed("minimum-security"),
				},
				cmd.Root().PersistentFlags().Changed("auth-timeout"),
				qkdFlagOptions{
					file:       qkdFile,
					fileSet:    cmd.Flags().Changed("qkd-file"),
					api:        qkdAPI,
					apiSet:     cmd.Flags().Changed("qkd-api"),
					channel:    qkdChannel,
					channelSet: cmd.Flags().Changed("qkd-channel"),
				},
				stdout, stderr)
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the resolved command sequence without opening a device or running any command")
	cmd.Flags().IntVar(&reconnect, "reconnect", 0, "after a failure end, establish up to N fresh sessions with 1s..30s jittered backoff; 0 ends the process on the first failure (client conf)")
	cmd.Flags().BoolVar(&clientToClient, "client-to-client", false, "forward client-to-client packets straight to the peer's queue instead of writing them to the server TUN ([Daemon] conf)")
	cmd.Flags().StringVar(&suite, "suite", "", "key-agreement suite for client sessions (ml-kem default, hybrid; [Server] conf)")
	cmd.Flags().StringArrayVar(&allowSuites, "allow-suite", nil, "admit an extra key-agreement suite for daemon sessions (repeatable; ml-kem|hybrid; [Daemon] conf)")
	cmd.Flags().StringVar(&minimumSecurity, "minimum-security", "", "refuse daemon sessions whose agreed suite is below this (ml-kem|hybrid; [Daemon] conf)")
	cmd.Flags().StringVar(&qkdFile, "qkd-file", "", "mint the session key from this key-material file for client sessions ([Server] conf); reconciled with [Tunnel] QKDFile on an equal-or-fatal rule")
	cmd.Flags().StringVar(&qkdAPI, "qkd-api", "", "fetch the session key from this KME endpoint by key ID for daemon sessions ([Daemon] conf); reconciled with [Tunnel] QKDAPI on an equal-or-fatal rule")
	cmd.Flags().StringVar(&qkdChannel, "qkd-channel", "", "use this key channel instead of a KME endpoint for daemon sessions ([Daemon] conf); reconciled with [Tunnel] QKDChannel on an equal-or-fatal rule; mutually exclusive with --qkd-api")
	return cmd
}

// newDownCommand builds `burrow down CONF`.
func newDownCommand(stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "down CONF",
		Short: "Tear down the interface of a burrow conf",
		Long: `down reads the conf file and runs ip link set <tun> down (where <tun> is the
conf's [Interface].Tun), then deletes the non-TUN routes the conf's up can
install: the per-session endpoint pin and the retained gap exception and
blackhole halves at the gap metric. It is idempotent by construction: a
missing interface (burrow owns the TUN fd, and closing it destroyed the device
with its addresses and routes when the process ended) or an absent route logs
a notice and still exits 0. A teardown command that fails for any other reason
(no permission, no ip on PATH, a rejected or timed-out command) is named on
stderr, adds the line "down: incomplete teardown", and exits non-zero: the
routes it could not delete are still in the table. down runs no other commands
and never contacts the daemon.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDown(args[0], stderr, iface.NewExecRunner(stderr))
		},
	}
}

// confModeOf decides which loader to run by scanning the section headers, so
// a mode-specific loader error never masks the real section problem. A file
// parse failure is returned as-is: it is fatal either way. Two or neither
// mode section is fatal per the conf contract.
func confModeOf(path string) (string, error) {
	sections, err := conf.ParseINI(path)
	if err != nil {
		return "", err
	}
	return confModeFromSections(path, sections)
}

// confModeFromSections decides which loader applies from already-lexed
// sections. The up path drives it from the fd-bound snapshot
// so mode detection, validation, and the governance audit all act on one
// read; the rules are identical to confModeOf's.
func confModeFromSections(path string, sections []*conf.IniSection) (string, error) {
	hasServer, hasDaemon := false, false
	for _, s := range sections {
		switch strings.ToLower(s.Name) {
		case "server":
			hasServer = true
		case "daemon":
			hasDaemon = true
		}
	}
	switch {
	case hasServer && hasDaemon:
		return "", fmt.Errorf("conf: %s: exactly one of [Server] or [Daemon] is required", path)
	case hasServer:
		return confModeClient, nil
	case hasDaemon:
		return confModeServer, nil
	default:
		return "", fmt.Errorf("conf: %s: exactly one of [Server] or [Daemon] is required", path)
	}
}

// runUp parses the conf, decides the mode, and runs the matching flow with
// the production seams: iface.ExecRunner on stderr (a dry-run prints to stdout),
// the real device opener, and the production egress resolver.
func runUp(ctx context.Context, stdin io.Reader, path string, dryRun bool, rc runner.ReconnectFlag, ctcf runner.ClientToClientFlag, sf runner.SuiteFlag, authTimeoutSet bool, qkd qkdFlagOptions, stdout, stderr io.Writer) error {
	// The up client ends up holding the full client session (identity seed,
	// derived tunnel keys), so it takes the same startup posture the daemon
	// and dial take, before the conf — and through it the identity files —
	// is opened. A dry run resolves no secrets and needs no posture: it
	// neither reads key files nor starts a session.
	if !dryRun {
		installCoreDumpPosture(stderr)
	}
	var run iface.NetconfRunner = iface.NewExecRunner(stderr)
	if dryRun {
		run = iface.NewDryRunRunner(stdout)
	}
	// Open the conf ONCE and drive mode detection, validation,
	// and the governance audit from that single open descriptor, so the
	// bytes that get parsed (and whose hooks may run as root) are exactly the
	// bytes the ownership check saw.
	snap, err := conf.OpenConfSnapshot(path)
	if err != nil {
		return err
	}
	mode, err := confModeFromSections(path, snap.Sections)
	if err != nil {
		return err
	}
	switch mode {
	case confModeClient:
		if ctcf.Set {
			return fmt.Errorf("burrow: --client-to-client requires a [Daemon] conf")
		}
		// The daemon-side suite policy has no meaning for a client role:
		// this side dials, it does not admit or floor, so the flags are
		// refused rather than accepted inert, like --client-to-client above.
		if sf.AllowSet || sf.MinSecSet {
			return fmt.Errorf("burrow: --allow-suite and --minimum-security require a [Daemon] conf")
		}
		// The listening-side QKD sources have no meaning for a client role:
		// this side mints its key from a file, so the flags are refused
		// rather than accepted inert, like --client-to-client above.
		if qkd.apiSet || qkd.channelSet {
			return fmt.Errorf("burrow: --qkd-api and --qkd-channel require a [Daemon] conf")
		}
		if err := validateSuiteFlags(sf.Suite, nil, ""); err != nil {
			return err
		}
		cc, err := conf.ClientConfFromSections(path, snap.Sections)
		if err != nil {
			return err
		}
		// An explicit --auth-timeout on the up command is honored as the
		// flag path treats it (0 = disabled); the conf path itself has no
		// auth-timeout key and coerces an unset zero to the flag default.
		cc.Shared.AuthTimeoutSet = authTimeoutSet
		// Reconcile --reconnect with [Tunnel] Reconnect (flag-only,
		// conf-only, or equal; a disagreement is fatal) before anything dials.
		if err := rc.ResolveUp(path, cc.Shared); err != nil {
			return err
		}
		// Reconcile --suite with [Server] Suite on the same rule, then map
		// the effective value to its wire identity for the FIPS gate below.
		if err := sf.ResolveClient(path, cc.Auth); err != nil {
			return err
		}
		// Reconcile --qkd-file with [Tunnel] QKDSource/QKDFile on the same
		// equal-or-fatal rule, then validate the effective posture before
		// anything dials. The up client role is authenticated by construction.
		if err := resolveUpClientQKD(path, &cc.Shared.QKD, qkd.file, qkd.fileSet); err != nil {
			return err
		}
		if err := validateQKDFlags("dial", &cc.Shared.QKD, true, false); err != nil {
			return err
		}
		suiteID, err := conf.SuiteID(cc.Auth.Suite)
		if err != nil {
			return err
		}
		// A FIPS-only build cannot run the hybrid suite, so a client that
		// selected it is refused at start-up naming suite and mode — the
		// same answer the dial flag path gives, from the same check.
		if err := refuseHybridUnderFIPS(hybridConfigured(suiteID, nil, "")); err != nil {
			return err
		}
		// A root-run conf with hooks that is writable outside root
		// is refused; a loose conf or a group/other-readable identity is
		// warned about. Skipped on dry-run, where no hook runs as root. The
		// verdict comes from the snapshot's fstat: metadata that the
		// open descriptor cannot provide REFUSES instead of passing.
		if !dryRun {
			warns, refusal := conf.ConfGovernanceAudit(snap.Gov, snap.GovErr, os.Geteuid() == 0,
				cc.Tun.UpCmd != "" || cc.Tun.DownCmd != "",
				[]string{cc.Auth.IdentityFile})
			if refusal != nil {
				return refusal
			}
			lw := runner.NewLockedWriter(stderr)
			for _, w := range warns {
				_, _ = fmt.Fprintln(lw, w)
			}
			// Trust-anchor audit at the point of use: the pinned server
			// identity is a public anchor (writable outside root refuses,
			// loose read warns) and the client identity file is a private
			// seed (group/other-readable refuses). Both run before anything
			// dials. The audit covers whichever pin source the conf set: the
			// legacy ServerKey path or the v2 pin file at Pin. With
			// InsecureUnpinned and no pin source there is no anchor to audit.
			var anchorPaths []string
			if cc.Auth.ServerKey != "" {
				anchorPaths = append(anchorPaths, cc.Auth.ServerKey)
			}
			if cc.Auth.Pin != "" {
				anchorPaths = append(anchorPaths, cc.Auth.Pin)
			}
			if warns, refusal := conf.TrustAnchorAudit(os.Geteuid() == 0, anchorPaths...); refusal != nil {
				return refusal
			} else {
				for _, w := range warns {
					_, _ = fmt.Fprintln(lw, w)
				}
			}
			if _, refusal := conf.PrivateSeedAudit(os.Geteuid() == 0, cc.Auth.IdentityFile); refusal != nil {
				return refusal
			}
		}
		// SIGHUP joins the client cancel set: a dropped terminal or
		// SSH session must drain and tear down like a SIGINT, not take Go's
		// default disposition and strand the non-TUN routes. The daemon
		// ([Daemon] conf) keeps SIGHUP=reload and is not wrapped.
		ctx, stop := withClientSIGHUP(ctx)
		defer stop()
		return iface.UpClient(ctx, cc, stdout, stderr, run, runner.OpenTunDevice, nil, dryRun)
	case confModeServer:
		// --reconnect is a client flag. An up run on a [Daemon] conf
		// takes the listening role, which never reconnects, so the flag is
		// refused here (and [Tunnel] Reconnect inside that conf is refused by
		// the parser).
		if err := rc.Validate("serve", true); err != nil {
			return err
		}
		// --suite names a suite for an exchange this role initiates; a
		// [Daemon] conf serves sessions and admits suites instead, so the
		// client-side flag is refused here, like --reconnect above.
		if sf.SuiteSet {
			return fmt.Errorf("burrow: --suite requires a client role (dial with auth, or up with a [Server] conf)")
		}
		// The connecting-side QKD source has no meaning for a daemon role:
		// this side fetches the key by ID, so the flag is refused here, like
		// --suite above (and [Tunnel] QKDSource = file inside a [Daemon] conf
		// is refused by the parser).
		if qkd.fileSet {
			return fmt.Errorf("burrow: --qkd-file requires a [Server] conf")
		}
		if err := validateSuiteFlags("", sf.AllowSuites, sf.MinSecurity); err != nil {
			return err
		}
		sc, err := conf.ServerConfFromSections(path, snap.Sections)
		if err != nil {
			return err
		}
		sc.Shared.AuthTimeoutSet = authTimeoutSet
		if err := ctcf.ResolveDaemon(path, sc.Daemon); err != nil {
			return err
		}
		// Merge the daemon-side flags into the [Daemon] policy: --allow-suite
		// is a union with the conf list, --minimum-security follows the
		// equal-or-fail rule. The FIPS gate then reads the merged posture:
		// a FIPS-only daemon configured to admit or demand the hybrid suite
		// is refused at start-up naming suite and mode, exactly as the
		// serve flag path refuses it.
		if err := sf.ResolveDaemon(path, sc.Auth); err != nil {
			return err
		}
		// Reconcile --qkd-api/--qkd-channel with [Tunnel] QKDSource/QKDAPI/
		// QKDChannel on the same equal-or-fatal rule, then validate the
		// effective QKD posture before the daemon binds. The up server role is
		// daemon-authenticated by construction.
		if err := resolveUpServerQKD(path, &sc.Shared.QKD, qkd.api, qkd.channel, qkd.apiSet, qkd.channelSet); err != nil {
			return err
		}
		if err := validateQKDFlags("serve", &sc.Shared.QKD, true, true); err != nil {
			return err
		}
		allowedSuites, err := conf.AllowedSuiteIDs(sc.Auth.AllowedSuites)
		if err != nil {
			return err
		}
		if err := refuseHybridUnderFIPS(hybridConfigured(0, allowedSuites, sc.Auth.MinimumSecurity)); err != nil {
			return err
		}
		// The floor and the allowlist are independently valid settings that
		// can still combine into a server that refuses every connection: a
		// hybrid floor with an allowlist that does not admit 0x02 rejects 0x01
		// on the floor and 0x02 on the list. The cross-check runs here, where
		// the conf and flag policies are fully merged, so the impossible
		// posture is a start-up answer instead of a live server that admits
		// no one.
		if err := refuseHybridFloorWithoutHybrid(sc.Auth.MinimumSecurity, allowedSuites); err != nil {
			return err
		}
		if !dryRun {
			warns, refusal := conf.ConfGovernanceAudit(snap.Gov, snap.GovErr, os.Geteuid() == 0,
				sc.Tun.UpCmd != "" || sc.Tun.DownCmd != "",
				[]string{sc.Auth.ServerKeyFile})
			if refusal != nil {
				return refusal
			}
			lw := runner.NewLockedWriter(stderr)
			for _, w := range warns {
				_, _ = fmt.Fprintln(lw, w)
			}
			// Trust-anchor audit at the point of use: the server identity
			// seed is a private seed (group/other-readable refuses).
			if _, refusal := conf.PrivateSeedAudit(os.Geteuid() == 0, sc.Auth.ServerKeyFile); refusal != nil {
				return refusal
			}
		}
		return iface.UpServer(ctx, stdin, sc, stdout, stderr, run, runner.OpenTunDevice, dryRun)
	default:
		return fmt.Errorf("conf: %s: unknown conf mode %q", path, mode)
	}
}

// runDown tears down the interface of a burrow conf: it runs ip link set
// <tun> down, then deletes the non-TUN routes the conf's up can install. A
// teardown whose every failure is of the gone-object class (the interface is
// absent, a route is not in the table) is a COMPLETE teardown and exits 0:
// down is what a unit's ExecStopPost runs after a kill -9, and a teardown that
// exited non-zero on an already-clean host would teach the supervisor to
// ignore it. Any other failure — EPERM without CAP_NET_ADMIN, an `ip` missing
// from PATH, a netlink rejection, a command timeout — means work the operator
// still has to do: the halves are still in the table and the host is still
// losing traffic. Those are collected and reported: one summary line names the
// teardown as incomplete and the command exits non-zero, carrying every real
// cause, so a script wrapping down can branch.
func runDown(path string, stderr io.Writer, run iface.NetconfRunner) error {
	mode, err := confModeOf(path)
	if err != nil {
		return err
	}
	// Teardown must never refuse the conf, but a writable-outside-root conf
	// is exactly what `up` refused; surface the same warning here so the
	// operator sees the same looseness on the teardown path. A metadata
	// failure is silent: `down` cannot use a stat to decide what to delete,
	// and a refusal would strand teardown.
	if os.Geteuid() == 0 {
		if f, ferr := conf.InspectGovernanceFile(path); ferr == nil && f.Loose {
			_, _ = fmt.Fprintf(stderr, "burrow: conf %s: mode %04o owned by uid %d, writable outside root\n", f.Path, f.Mode, f.Owner)
		}
	}
	tunName, err := iface.DownTunName(path, mode)
	if err != nil {
		return err
	}
	// realErr joins every non-benign teardown failure. The absent-object
	// classes are not in it: they are the state the teardown was reaching for.
	var realErr error
	if err := run.Apply([]string{"ip", "link", "set", tunName, "down"}); err != nil {
		if iface.LinkNotPresent(err) {
			_, _ = fmt.Fprintf(stderr, "down: interface %s not present\n", tunName)
		} else {
			_, _ = fmt.Fprintf(stderr, "down: ip link set %s down failed: %v\n", tunName, err)
			realErr = errors.Join(realErr, fmt.Errorf("down: ip link set %s down: %w", tunName, err))
		}
	}
	// The routes outside the device go last: they are the ones a process death
	// strands, and the link-down above never touches them. A [Daemon] conf
	// installs no non-TUN route, so the server path stays one command.
	if mode != confModeClient {
		return downResult(stderr, realErr)
	}
	// The route teardown is two phases in order: the gap blackholes FIRST —
	// after a hard kill they can block the endpoint resolution, so the deletes
	// that unblock it precede the resolution itself — then the endpoint pins,
	// resolved now (blackholes gone) and deleted per the address the resolver
	// answers.
	applyRouteDeletes := func(cmds [][]string) {
		for _, c := range cmds {
			if err := run.Apply(c); err != nil {
				if iface.RouteNotPresent(err) {
					continue
				}
				_, _ = fmt.Fprintf(stderr, "down: %s failed: %v\n", iface.ShlexJoin(c), err)
				realErr = errors.Join(realErr, fmt.Errorf("down: %s: %w", iface.ShlexJoin(c), err))
			}
		}
	}
	cmds, note := iface.DownBlackholeRoutes(path)
	if note != "" {
		_, _ = fmt.Fprintf(stderr, "down: %s\n", note)
	}
	applyRouteDeletes(cmds)
	cmds, note = iface.DownEndpointPins(path)
	if note != "" {
		_, _ = fmt.Fprintf(stderr, "down: %s\n", note)
	}
	applyRouteDeletes(cmds)
	return downResult(stderr, realErr)
}

// downResult closes out a teardown: a run with no real failure is complete and
// exits 0, and anything else names the incomplete teardown on one summary line
// (the per-command lines above stay byte-identical) and returns the joined
// causes so the exit status says the host is not clean.
func downResult(stderr io.Writer, realErr error) error {
	if realErr == nil {
		return nil
	}
	_, _ = fmt.Fprintln(stderr, "down: incomplete teardown")
	return realErr
}
