package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/deagy/burrow/auth"
	"github.com/deagy/burrow/daemon"
	"github.com/deagy/burrow/packet"
	"github.com/deagy/burrow/tunnel"
	"github.com/spf13/cobra"
)

// up.go is the Phase Q wg-quick-style CLI: `burrow up CONF` and `burrow down
// CONF`. The mode comes from the conf section present ([Server] client,
// [Daemon] server), never from argv. The client flow authenticates against
// the daemon, reads the network-info record from the session, and applies the
// resolved device configuration through a netconfRunner; the server flow
// applies the conf's [Interface] state and then runs the same authenticated
// daemon serve loop the flag path runs, carrying the conf Address prefix into
// every session's record.
//
// The flows take seams instead of touching the world directly: the runner
// (production execRunner, test recorder, dry-run printer), the device-open
// function, and the egress resolver for the default-route guard. Every
// applied command is logged by the runner and undone in LIFO order, either
// through the deferred teardown at session end or on an apply failure;
// teardown errors are logged and never fatal, an apply failure exits
// non-zero.

// confModeClient and confModeServer name the two conf shapes.
const (
	confModeClient = "client"
	confModeServer = "server"
)

// defaultRouteCIDR is the AllowedIPs entry that emits `ip route add default`.
// It also triggers the default-route guard (endpoint /32 via the pre-session
// egress, then default dev tun); since W6b the guard fires for any route set that
// would carry the endpoint into the tunnel, not only for this literal.
const defaultRouteCIDR = "0.0.0.0/0"

// defaultRoute6CIDR is the AllowedIPs6 entry that emits `ip -6 route add
// default`, and (like its v4 twin) one of the route sets that trigger the v6
// guard: when the endpoint is an IPv6 literal, pin the endpoint /128 via the
// pre-session v6 egress before the default.
const defaultRoute6CIDR = "::/0"

// dryRunEgressPlaceholder stands in for the egress interface in dry-run
// output, where no command runs and the real egress is therefore unknown.
const dryRunEgressPlaceholder = "<egress>"

// The conf format has no key for the auth-exchange and pool-dial timeouts, so
// the conf path applies the same defaults the flags carry: unset (zero) means
// the flag default, not "disabled".
const (
	upAuthTimeout = 10 * time.Second // mirrors --auth-timeout (main.go)
	upDialTimeout = 10 * time.Second // mirrors --dial-timeout (main.go)
)

// newUpCommand builds `burrow up [--dry-run] [--reconnect N] CONF`.
func newUpCommand(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	var dryRun bool
	var reconnect int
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
changes nothing.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUp(ctx, stdin, args[0], dryRun,
				reconnectFlag{budget: reconnect, set: cmd.Flags().Changed("reconnect")},
				stdout, stderr)
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the resolved command sequence without opening a device or running any command")
	cmd.Flags().IntVar(&reconnect, "reconnect", 0, "after a failure end, establish up to N fresh sessions with 1s..30s jittered backoff; 0 ends the process on the first failure (client conf)")
	return cmd
}

// newDownCommand builds `burrow down CONF`.
func newDownCommand(stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "down CONF",
		Short: "Tear down the interface of a burrow conf",
		Long: `down reads the conf file and runs exactly one command: ip link set <tun> down,
where <tun> is the conf's [Interface].Tun. It is idempotent by construction: a
missing interface (burrow owns the TUN fd, and closing it destroyed the device
with its addresses and routes when the process ended) logs a notice and still
exits 0. down runs no other commands and never contacts the daemon.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDown(args[0], stderr, newExecRunner(stderr))
		},
	}
}

// confModeOf decides which loader to run by scanning the section headers, so
// a mode-specific loader error never masks the real section problem. A file
// parse failure is returned as-is: it is fatal either way. Two or neither
// mode section is fatal per the conf contract.
func confModeOf(path string) (string, error) {
	sections, err := parseINI(path)
	if err != nil {
		return "", err
	}
	return confModeFromSections(path, sections)
}

// confModeFromSections decides which loader applies from already-lexed
// sections. The up path drives it from the fd-bound snapshot (REVIEW-X L3-1)
// so mode detection, validation, and the governance audit all act on one
// read; the rules are identical to confModeOf's.
func confModeFromSections(path string, sections []*iniSection) (string, error) {
	hasServer, hasDaemon := false, false
	for _, s := range sections {
		switch strings.ToLower(s.name) {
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
// the production seams: execRunner on stderr (a dry-run prints to stdout
// instead), the real TUN opener, and the real egress lookup.
//
// rc is the --reconnect flag observation (SPEC-Y Y1). On a client conf it is
// reconciled with [Tunnel] Reconnect into the conf's shared flags before the
// flow starts; on a server conf the flag is refused, because the listening side
// never reconnects.
func runUp(ctx context.Context, stdin io.Reader, path string, dryRun bool, rc reconnectFlag, stdout, stderr io.Writer) error {
	var run netconfRunner = newExecRunner(stderr)
	if dryRun {
		run = newDryRunRunner(stdout)
	}
	// REVIEW-X L3-1: open the conf ONCE and drive mode detection, validation,
	// and the D-W4 governance audit from that single open descriptor, so the
	// bytes that get parsed (and whose hooks may run as root) are exactly the
	// bytes the ownership check saw.
	snap, err := openConfSnapshot(path)
	if err != nil {
		return err
	}
	mode, err := confModeFromSections(path, snap.sections)
	if err != nil {
		return err
	}
	switch mode {
	case confModeClient:
		cc, err := clientConfFromSections(path, snap.sections)
		if err != nil {
			return err
		}
		// SPEC-Y Y1: reconcile --reconnect with [Tunnel] Reconnect (flag-only,
		// conf-only, or equal; a disagreement is fatal) before anything dials.
		if err := rc.resolveUp(path, cc.shared); err != nil {
			return err
		}
		// W6e (D-W4): a root-run conf with hooks that is writable outside root
		// is refused; a loose conf or a group/other-readable identity is
		// warned about. Skipped on dry-run, where no hook runs as root. The
		// verdict comes from the snapshot's fstat (L3-1): metadata that the
		// open descriptor cannot provide REFUSES instead of passing.
		if !dryRun {
			warns, refusal := auditConfSnapshot(snap.gov, snap.govOK, os.Geteuid() == 0,
				cc.tun.upCmd != "" || cc.tun.downCmd != "",
				[]string{cc.auth.identityFile})
			if refusal != nil {
				return refusal
			}
			lw := &lockedWriter{w: stderr}
			for _, w := range warns {
				_, _ = fmt.Fprintln(lw, w)
			}
		}
		return upClient(ctx, cc, stdout, stderr, run, openTunDevice, nil, dryRun)
	case confModeServer:
		// SPEC-Y Y1: --reconnect is a client flag. An up run on a [Daemon] conf
		// takes the listening role, which never reconnects, so the flag is
		// refused here (and [Tunnel] Reconnect inside that conf is refused by
		// the parser).
		if err := rc.validate("serve", true); err != nil {
			return err
		}
		sc, err := serverConfFromSections(path, snap.sections)
		if err != nil {
			return err
		}
		if !dryRun {
			warns, refusal := auditConfSnapshot(snap.gov, snap.govOK, os.Geteuid() == 0,
				sc.tun.upCmd != "" || sc.tun.downCmd != "",
				[]string{sc.auth.serverKeyFile})
			if refusal != nil {
				return refusal
			}
			lw := &lockedWriter{w: stderr}
			for _, w := range warns {
				_, _ = fmt.Fprintln(lw, w)
			}
		}
		return upServer(ctx, stdin, sc, stdout, stderr, run, openTunDevice, dryRun)
	default:
		return fmt.Errorf("conf: %s: unknown conf mode %q", path, mode)
	}
}

// undoTeardown unwinds the undo stack during deferred teardown and reports an
// incomplete result (U7): undo commands that fail for a real reason print a
// named line to stderr, and when the main flow itself succeeded, the failure
// becomes the exit reason, so `up` exits non-zero instead of pretending a
// half-undone interface is fine. When retErr already carries a cause, that cause
// wins the exit status and the undo failure is reported as a line only.
//
// Failures in the gone-device class (undoFailureBenign) are excluded from both
// halves of that rule: they neither print nor change the exit status, because
// the interface they name — and with it its routes and addresses — is already
// gone. A teardown whose every failure is of that class is a complete teardown.
// The benign count is only named on the line when real failures are also being
// reported, so a run with none stays byte-identical to the U7 format.
func undoTeardown(stderr io.Writer, walk *undoStack, retErr *error) {
	failed, benign := walk.Undo()
	if failed == 0 {
		return
	}
	line := fmt.Sprintf("up: undo incomplete: %d of %d commands failed", failed, walk.Len())
	if benign > 0 {
		line += fmt.Sprintf(" (%d already gone)", benign)
	}
	_, _ = fmt.Fprintf(stderr, "%s\n", line)
	if *retErr == nil {
		*retErr = errors.New(line)
	}
}

// runDown parses either conf shape, requires [Interface].Tun, and runs the
// single idempotent teardown command through the runner. A failure naming a
// missing device logs the not-present notice; any other ip failure says so
// explicitly (U7). The exit status is 0 in every case, per the down contract.
func runDown(path string, stderr io.Writer, run netconfRunner) error {
	mode, err := confModeOf(path)
	if err != nil {
		return err
	}
	tunName, err := downTunName(path, mode)
	if err != nil {
		return err
	}
	if err := run.apply([]string{"ip", "link", "set", tunName, "down"}); err != nil {
		if linkNotPresent(err) {
			_, _ = fmt.Fprintf(stderr, "down: interface %s not present\n", tunName)
		} else {
			_, _ = fmt.Fprintf(stderr, "down: ip link set %s down failed: %v\n", tunName, err)
		}
	}
	return nil
}

// linkNotPresent reports whether an `ip link set` failure is the kernel
// saying the device does not exist, as opposed to the command itself failing
// (permissions, netlink error). iproute2 prints `Cannot find device "x"` for
// `ip link set`, and "does not exist"/"No such device" shapes appear from
// neighbouring invocations; anything else is a real failure. The undo walk
// reuses the same marker set for its gone-device class (undoFailureBenign).
func linkNotPresent(err error) bool {
	msg := err.Error()
	for _, marker := range []string{`Cannot find device`, "does not exist", "No such device"} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// undoFailureBenign is the teardown-after-detach rule (U7 follow-up): an undo
// command that fails because the interface it names is already gone does not
// count against the teardown.
//
// The client TUN is deleted by tun.Device.Close, which sends RTM_DELLINK, and
// ForwardClient closes the device as soon as either pump ends — including on a
// normal remote close. So by the time the deferred undo walk runs, every
// `ip route del` and `ip addr del` on that interface answers with the
// device-not-present class: the routes and addresses were removed with the
// link, which is exactly the state teardown was trying to reach. Reporting that
// as an incomplete teardown blamed a clean session end, and `up` exited
// non-zero on its own success.
//
// The rule keys on the kernel's own words, not on why the session ended: a
// device the kernel says is gone is the goal state whether the teardown follows
// a remote close, a signal, or an apply failure. Any other failure — EPERM, a
// missing ip binary, a rejected argument, a route that is simply not there —
// is a real failure and still counts.
func undoFailureBenign(err error) bool {
	return linkNotPresent(err)
}

// downTunName loads the conf in its detected mode and returns [Interface].Tun.
func downTunName(path, mode string) (string, error) {
	if mode == confModeClient {
		cc, err := LoadClientConf(path)
		if err != nil {
			return "", err
		}
		return cc.tun.name, nil
	}
	sc, err := LoadServerConf(path)
	if err != nil {
		return "", err
	}
	return sc.tun.name, nil
}

// warnPolicyDowngrade prints the startup warning for an explicit otp/plain
// conf policy. The conf format has no --experimental key: the warning is the
// documented opt-in (SPEC-Q.md policy tables).
func warnPolicyDowngrade(policy string, explicit bool, w io.Writer) {
	if explicit && (policy == "otp" || policy == "plain") {
		_, _ = fmt.Fprintf(w, "warning: conf policy %q is a downgrade from the default aesgcm; it authenticates nothing on its own\n", policy)
	}
}

// egressRoute is the pre-session path to the endpoint: the interface the
// kernel selects and, for an off-link target, the next hop that route names
// (empty when the target is on-link). The guard's pin must reproduce both
// (X3, L3-11): `ip route add <ep>/32 dev <dev>` alone is wrong for an
// off-link endpoint — the kernel installs the /32 as on-link, ARPs for the
// endpoint on the egress device, and the transport loses its gateway.
type egressRoute struct {
	dev string
	via string
}

// parseEgressRoute extracts the egress device and next hop from `ip -o route
// get` output: the tokens following "dev" and (when present) "via" on the
// first line that has a dev field. Minimal by design (SPEC-Q.md risk 2): an
// output without a usable dev field is an error, and the up flow aborts
// before any mutation.
func parseEgressRoute(out string) (egressRoute, error) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		r := egressRoute{}
		for i, f := range fields {
			switch f {
			case "dev":
				if i+1 < len(fields) {
					r.dev = fields[i+1]
				}
			case "via":
				if i+1 < len(fields) {
					r.via = fields[i+1]
				}
			}
		}
		if r.dev != "" {
			return r, nil
		}
	}
	return egressRoute{}, errors.New("no dev <iface> field in route get output")
}

// defaultEgress is the production egress resolver: it runs
// `ip -o route get <host>` directly (the runner's apply does not expose
// command output) and parses the egress device and next hop out of it. The
// route-get command itself is applied and logged through the runner by the
// flows, so the operator sees one netconf line for the probe.
func defaultEgress(ctx context.Context, host string) (egressRoute, error) {
	var r egressRoute
	path, err := exec.LookPath("ip")
	if err != nil {
		return r, errors.New(`up: egress lookup: "ip" not found on PATH`)
	}
	cctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	c := exec.CommandContext(cctx, path, "-o", "route", "get", host)
	c.Env = os.Environ()
	var out combinedBuffer
	c.Stdout = &out
	c.Stderr = &out
	if err := c.Run(); err != nil {
		return r, fmt.Errorf("up: egress lookup for %s failed: ip route get: %w", host, err)
	}
	r, perr := parseEgressRoute(string(out.bytes()))
	if perr != nil {
		return egressRoute{}, fmt.Errorf("up: egress lookup for %s: %w", host, perr)
	}
	return r, nil
}

// endpointFamilies classifies the host part of an endpoint for the route guard:
// ep4 is set when it is an IPv4 literal (an IPv4-mapped literal is unmapped
// first), ep6 when it is a true IPv6 literal. A DNS name yields neither, and
// that is exactly the case containment cannot resolve — the guard then falls
// back to the literal default route, as it always did.
func endpointFamilies(host string) (ep4, ep6 netip.Addr) {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, netip.Addr{}
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	if a.Is4() {
		return a, netip.Addr{}
	}
	return netip.Addr{}, a
}

// routeSetCarries reports whether any prefix in the set contains addr. This is
// the test that catches a split default: 0.0.0.0/1 plus 128.0.0.0/1 covers every
// IPv4 address without ever naming 0.0.0.0/0, so a route set built from it drags
// the endpoint into the tunnel just like a real default does. An invalid addr (a
// DNS endpoint) carries nothing.
func routeSetCarries(routes []netip.Prefix, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	for _, p := range routes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// netcmd is one planned apply command with its undo partner. The flows build
// the full plan once; dry-run prints it and the live paths apply it, so the
// preview can never drift from what would actually run.
type netcmd struct {
	apply []string
	undo  []string
}

// applyPlan applies the plan through the runner in order, pushing each undo
// after its command succeeds (a nil undo registers nothing). The first
// failure returns an error naming the failed command; the caller's deferred
// teardown unwinds what was applied.
//
// The link-up command deliberately carries a nil undo: the spec's teardown
// order is the route dels (LIFO), then addr del, then ip link set down last
// (SPEC-Q.md step 9, the wg-quick delete idiom), so the link-down command is
// run by the teardown itself, after the undo walk, not inside it.
func applyPlan(run netconfRunner, undo *undoStack, plan []netcmd) error {
	for _, c := range plan {
		if err := run.apply(c.apply); err != nil {
			return fmt.Errorf("up: %s: %w", shlexJoin(c.apply), err)
		}
		if undo != nil && c.undo != nil {
			undo.Push(c.undo)
		}
	}
	return nil
}

// linkDown is the final teardown command, run after the undo walk in both
// flows and logged through the runner; its failure is logged and ignored.
func linkDown(run netconfRunner, name string) {
	_ = run.apply([]string{"ip", "link", "set", name, "down"})
}

// printDryRunPlan prints the plan as up[dry-run] lines on stdout, one per
// planned command, in the order the live path would apply them.
func printDryRunPlan(w io.Writer, plan []netcmd) {
	for _, c := range plan {
		_, _ = fmt.Fprintf(w, "up[dry-run]: %s\n", shlexJoin(c.apply))
	}
}

// egressResolver looks up the pre-session egress route (device plus, for an
// off-link target, next hop) for the default-route guard. A resolver error is
// fatal before the device opens: applying a default-route guard without
// knowing the egress would lock the operator out.
type egressResolver func(ctx context.Context, host string) (egressRoute, error)

// upClient runs the conf-path client flow. The seams let the tests pin the
// applied-command sequence without root: run is the netconf runner, openDev
// the device opener, and resolveEgress the egress lookup (nil selects the
// production lookup). dryRun opens no device, runs no command beyond the
// handshake against the daemon, runs no hook, and mutates nothing.
//
// SPEC-Y: the [Tunnel] Reconnect budget (--reconnect through the reconciled
// flags) drives the loop below. With it off — the default — the loop runs
// exactly one session and returns its error unchanged, byte-identically to
// every pre-Phase-Y run (AC-Y1). With it on, a session the §Y2 trigger table
// calls reconnectable is torn down (per-session LIFO undo), re-dialled, and
// fully re-established from the NEW session's own network-info record (§Y5):
// addresses, MTU, routes, and the endpoint guard of each attempt come from
// that attempt's assignment, never one kept from the previous session.
func upClient(ctx context.Context, cc *clientConf, stdout, stderr io.Writer,
	run netconfRunner, openDev func(string) (tunDevice, error),
	resolveEgress egressResolver, dryRun bool) error {

	warnPolicyDowngrade(cc.shared.policy, cc.explicitPolicy, stderr)
	rp := newReconnectPolicy(cc.shared.reconnect, stderr)
	loop := newReconnectLoop(ctx, rp, cc.auth.clientID, stderr)
	ep := cc.endpoint
	var pool []string
	if ep.ports != "" {
		p, err := tunnel.ParsePortPool(ep.host, ep.ports)
		if err != nil {
			return err
		}
		pool = p
	} else if ep.addr == "" {
		return fmt.Errorf("burrow: up requires an Endpoint or a Ports pool")
	}

	// The identity file is read before the socket opens: a missing or
	// malformed identity is a parse-stage failure (step 1 of the contract).
	identitySeed, err := os.ReadFile(cc.auth.identityFile)
	if err != nil {
		return fmt.Errorf("read identity-file: %w", err)
	}
	if len(identitySeed) != ed25519.SeedSize {
		return fmt.Errorf("burrow: --identity-file must hold exactly %d bytes, got %d", ed25519.SeedSize, len(identitySeed))
	}
	// U9: refuse a degenerate client identity (identity element / all-zero)
	// at load: its key would accept forged signatures.
	if err := auth.ValidatePublicKey(ed25519.NewKeyFromSeed(identitySeed).Public().(ed25519.PublicKey)); err != nil {
		return fmt.Errorf("burrow: identity-file %s: %w", cc.auth.identityFile, err)
	}
	// The conf path always pins the server identity: [Server].ServerKey is a
	// required key, so this pin is always present and every session is verified.
	serverPublicKey, err := loadServerPublicKey(cc.auth.serverKey)
	if err != nil {
		return err
	}

	if resolveEgress == nil {
		resolveEgress = defaultEgress
	}

	for {
		out := upClientSession(loop, ctx, cc, ep, pool, identitySeed, serverPublicKey,
			run, openDev, resolveEgress, dryRun, stdout, stderr)
		retErr, retry := loop.afterSession(out)
		if !retry {
			return retErr
		}
		// The loop already logged the scheduled attempt and waited out its
		// ctx-bounded delay; this iteration runs the full fresh session.
	}
}

// upClientSession runs exactly one conf-path client session — dial, auth,
// tunnel handshake, network-info record, device plan, lifecycle, packet
// plane — and reports how it ended in the terms the reconnect trigger table
// reads. Every log line, applied command, and error is what the same code
// produced before Phase Y; the sessionOutcome records the stage as the steps
// run, so no pinned message is re-worded. The deferred per-session teardown is
// the pre-Phase-Y one-shot teardown (down hook, LIFO undo walk, link down,
// device close) scoped to the session that registered it, which is also the
// §Y5 requirement: the undo completes before the loop re-dials.
func upClientSession(loop *reconnectLoop, ctx context.Context, cc *clientConf, ep *endpointFlags,
	pool []string, identitySeed, serverPublicKey []byte, run netconfRunner,
	openDev func(string) (tunDevice, error), resolveEgress egressResolver,
	dryRun bool, stdout, stderr io.Writer) (out sessionOutcome) {
	// An operator signal outranks every other end observation (SPEC-Y G3):
	// this path's process context is cancelled only by SIGINT/SIGTERM.
	defer func() { out.signal = ctx.Err() != nil }()

	// Step 2: dial and run the v2 handshake with plane=packet. The session
	// keeps the caller's context; only a pool attempt is bounded by the dial
	// timeout, exactly like the flag path.
	out.stage = stageDial
	nc, err := dialUpConn(ctx, cc.shared.net, ep.addr, cc.shared.dialTimeout, pool)
	if err != nil {
		out.err = err
		return out
	}
	// The conf format carries no auth-timeout key, so an unset (zero) value
	// takes the flag default rather than "disabled", matching the flags.
	authTimeout := cc.shared.authTimeout
	if authTimeout == 0 {
		authTimeout = upAuthTimeout
	}
	out.stage = stageAuth
	sess, err := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
		ClientID:        cc.auth.clientID,
		PrivateKeySeed:  identitySeed,
		Timeout:         authTimeout,
		Mode:            "packet",
		ServerPublicKey: serverPublicKey,
	})
	if err != nil {
		_ = nc.Close()
		out.err = fmt.Errorf("auth: %w", err)
		return out
	}
	// The conf path always pins, so this reports verified; the same exact line
	// form is shared with the flag path (one line per session, fingerprint only).
	clientIdentityLog(stderr, sess)
	out.stage = stageDial
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), cc.shared.policy, sess.Seed, true)
	auth.Zeroize(sess)
	if err != nil {
		_ = nc.Close()
		out.err = err
		return out
	}
	// The session's own close, in the position the pre-Phase-Y function-level
	// defer held: after the pumps and classification, once per session.
	defer closeLogged(c, stderr)
	c.SetReadTimeout(cc.shared.readTimeout)
	c.SetWriteTimeout(cc.shared.writeTimeout)

	// Start the cancellation path before Handshake so a signal can
	// force-close the transport and unblock a stuck handshake.
	go func() {
		<-ctx.Done()
		_ = c.CloseTransport()
	}()

	if len(pool) > 0 {
		selected := ""
		if ra := c.RemoteAddr(); ra != nil {
			selected = ra.String()
		}
		_, _ = fmt.Fprintf(stderr, "dialing pool %s [tcp] selected %s policy=%s auth=mlkem-1024 client=%s\n",
			strings.Join(pool, ","), selected, cc.shared.policy, cc.auth.clientID)
	} else {
		_, _ = fmt.Fprintf(stderr, "dialing %s [%s] policy=%s auth=mlkem-1024 client=%s\n",
			ep.addr, cc.shared.net, cc.shared.policy, cc.auth.clientID)
	}
	if err := c.Handshake(); err != nil {
		if ctx.Err() != nil {
			return out // a signal during the handshake is a clean local close
		}
		out.err = fmt.Errorf("handshake: %w", err)
		return out
	}
	c.SetSeed(nil)
	if err := c.SetRekeyBinder(composeRekeyBinder(sess.ServerKeyFingerprint, sess.ClientID, sess.Mode)); err != nil {
		out.stage = stageLocal
		out.err = fmt.Errorf("rekey binder: %w", err)
		return out
	}

	// Step 3: read and validate the network-info record, then resolve the
	// device configuration from it. Reconnect: every session configures itself
	// from the record its own server just wrote (§Y5).
	out.stage = stageRecord
	rec, err := decodeNetinfo(c)
	if err != nil {
		out.err = err
		return out
	}
	out.stage = stageLocal
	prefixStr := "none"
	if rec.prefix > 0 {
		prefixStr = strconv.Itoa(rec.prefix)
	}
	_, _ = fmt.Fprint(stderr, formatNetinfoLine(cc.auth.clientID, rec))

	assigned := rec.tunIP
	if cc.addressSet && cc.address.Compare(assigned) != 0 {
		out.err = fmt.Errorf("address mismatch: conf %s, server assigned %s", cc.address, assigned)
		return out
	}
	// The v6 mismatch rules, evaluated before any command runs (this is above
	// the egress probe and the apply plan). conf Address6 set but the record
	// carries no v6 assignment fails closed (no silent v6-off); a set-but-
	// different assignment uses the same message shape as v4. A record that
	// carries v6 while the conf is silent applies v6 anyway (server knows best).
	if cc.address6Set {
		if !rec.tun6.IsValid() {
			out.err = fmt.Errorf("up: conf sets Address6 but server assigned no IPv6")
			return out
		}
		if cc.address6.Compare(rec.tun6) != 0 {
			out.err = fmt.Errorf("address mismatch: conf %s, server assigned %s", cc.address6, rec.tun6)
			return out
		}
	}
	mtu := rec.mtu
	maxMTU := tunnel.MaxFrame - c.Overhead() - 2 // the packet codec's 2-byte length prefix
	if mtu > maxMTU {
		out.err = fmt.Errorf("burrow: assigned mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
			mtu, maxMTU, cc.shared.policy, tunnel.MaxFrame, c.Overhead())
		return out
	}
	routes := cc.allowedIPs
	if routes == nil {
		bits := 32
		if rec.prefix > 0 {
			bits = rec.prefix
		}
		// W6b (review H17): PrefixFrom keeps the host bits it is handed, so the
		// fallback derived from the assigned address used to be emitted as
		// 10.77.0.2/24, which `ip route add` refuses ("Invalid prefix for given
		// prefix length") and the undo and log strings named a prefix the kernel
		// never accepted. Masked, it is the network the assigned address actually
		// belongs to — the prefix the daemon's [Interface].Address names, which
		// is what this fallback means.
		routes = []netip.Prefix{netip.PrefixFrom(assigned, bits).Masked()}
	}
	routeStrs := make([]string, 0, len(routes))
	needsDefault := false
	for _, p := range routes {
		routeStrs = append(routeStrs, p.String())
		if p.String() == defaultRouteCIDR {
			needsDefault = true
		}
	}

	// The endpoint address the default-route guard pins a /32 for. X3
	// (L3-11): the address the session socket ACTUALLY carries —
	// c.RemoteAddr() — not the conf string: a port pool dials a selected
	// port and a DNS endpoint resolves, and the /32 must name the address
	// the kernel routes the transport to, in the family the socket really
	// uses. Without a host:port remote address (a unix-domain transport) the
	// historic conf-string rule applies unchanged.
	endpoint := ep.addr
	if endpoint == "" {
		endpoint = pool[0]
	}
	endpointIP := ""
	var herr error
	if ra := c.RemoteAddr(); ra != nil {
		if h, _, perr := net.SplitHostPort(ra.String()); perr == nil {
			endpointIP = h
		}
	}
	if endpointIP == "" {
		endpointIP, _, herr = net.SplitHostPort(endpoint)
	}
	// W6b: the route guard fires whenever a route this client is about to
	// install would carry the endpoint into the tunnel — not only for the
	// literal 0.0.0.0/0. A split default (0.0.0.0/1 plus 128.0.0.0/1, the
	// wg-quick idiom for "everything except the LAN") covers every IPv4 address
	// while never naming 0.0.0.0/0, so a literal-only check let the tunnel
	// route its own uplink into itself. A DNS endpoint has no address to test
	// containment against, so there the literal default stays the only trigger
	// (unchanged behaviour, and unchanged refusal of a non host:port endpoint).
	ep4, ep6 := endpointFamilies(endpointIP)
	needsGuard := needsDefault || routeSetCarries(routes, ep4)
	if needsGuard && herr != nil {
		out.err = fmt.Errorf("up: endpoint %q is not host:port", endpoint)
		return out
	}

	// Device name: the conf name in dry-run (no device opens), the opened
	// device's name in the live path.
	name := cc.tun.name

	// Step 4: resolve the pre-session egress before the device opens, for every
	// route set that needs the endpoint pinned. The probe goes through the
	// runner so it is logged (and printed in dry-run); the value comes from the
	// resolver, which is never called in dry-run: no command runs there, so the
	// placeholder stands in.
	var egress egressRoute
	if needsGuard {
		host := endpointIP
		if err := run.apply([]string{"ip", "-o", "route", "get", host}); err != nil {
			out.err = fmt.Errorf("up: egress lookup for %s failed: %w", host, err)
			return out
		}
		if dryRun {
			egress = egressRoute{dev: dryRunEgressPlaceholder}
		} else {
			var rerr error
			egress, rerr = resolveEgress(ctx, host)
			if rerr != nil {
				out.err = rerr
				return out
			}
		}
	}

	// Build the apply plan (step 6): address, link, each AllowedIPs route in
	// conf order with the endpoint /32 inserted ahead of the first route that
	// would carry the endpoint with it, then for the default route the endpoint
	// /32 via the pre-session egress and finally default dev tun.
	plan := []netcmd{
		{
			apply: []string{"ip", "addr", "add", assigned.String() + "/32", "dev", name},
			undo:  []string{"ip", "addr", "del", assigned.String() + "/32", "dev", name},
		},
		{apply: []string{"ip", "link", "set", name, "up", "mtu", strconv.Itoa(mtu)}},
	}
	pinEndpoint := func(dst []netcmd) []netcmd {
		// X3 (L3-11): reproduce the kernel's next hop when the endpoint is
		// off-link; without the via the /32 lands as on-link and the
		// transport loses its route out of the tunnel.
		apply := []string{"ip", "route", "add", endpointIP + "/32"}
		undo := []string{"ip", "route", "del", endpointIP + "/32"}
		if egress.via != "" {
			apply = append(apply, "via", egress.via)
			undo = append(undo, "via", egress.via)
		}
		apply = append(apply, "dev", egress.dev)
		undo = append(undo, "dev", egress.dev)
		return append(dst, netcmd{apply: apply, undo: undo})
	}
	pinned := false
	for _, p := range routes {
		if p.String() == defaultRouteCIDR {
			continue // emitted last, as `default`
		}
		// The pin must exist before the route that swallows the endpoint does,
		// or the endpoint's own traffic is already inside the tunnel (W6b).
		if needsGuard && !pinned && p.Contains(ep4) {
			plan = pinEndpoint(plan)
			pinned = true
		}
		plan = append(plan, netcmd{
			apply: []string{"ip", "route", "add", p.String(), "dev", name},
			undo:  []string{"ip", "route", "del", p.String(), "dev", name},
		})
	}
	if needsDefault {
		if needsGuard && !pinned {
			plan = pinEndpoint(plan)
		}
		plan = append(plan, netcmd{
			apply: []string{"ip", "route", "add", "default", "dev", name},
			undo:  []string{"ip", "route", "del", "default", "dev", name},
		})
	}

	// Phase S steps 4-5: the IPv6 block, appended after the v4 plan and run
	// only when the record carries a v6 assignment. The client address is a
	// point-to-point /128 (the network is routed, not on-link), mirroring the
	// v4 /32. routes6 is AllowedIPs6, or — when unset — the assigned address at
	// the server's prefix6 (or /128 when prefix6 == 0), mirroring the v4
	// fallback. A v6 default route (::/0 in routes6) is guarded like v4 only
	// when the endpoint is an IPv6 literal (pin the endpoint /128 via the
	// pre-session v6 egress before the default); a v4 or name endpoint applies
	// the v6 default unguarded (the v4 guard already keeps that path out of the
	// tunnel — a documented limitation, not silent breakage).
	if rec.tun6.IsValid() {
		routes6 := cc.allowedIPs6
		if routes6 == nil {
			bits6 := 128
			if rec.prefix6 > 0 {
				bits6 = rec.prefix6
			}
			// W6b, v6 mirror of the v4 fallback: masked, so the emitted prefix
			// is the network the assignment belongs to and not the host address
			// with a prefix length glued onto it.
			routes6 = []netip.Prefix{netip.PrefixFrom(rec.tun6, bits6).Masked()}
		}
		tun6CIDR := rec.tun6.String() + "/128"
		plan = append(plan, netcmd{
			apply: []string{"ip", "-6", "addr", "add", tun6CIDR, "dev", name},
			undo:  []string{"ip", "-6", "addr", "del", tun6CIDR, "dev", name},
		})
		needsDefault6 := false
		for _, p := range routes6 {
			if p.String() == defaultRoute6CIDR {
				needsDefault6 = true
				break
			}
		}
		// W6b, v6 mirror of the v4 guard: pin the endpoint /128 whenever a v6
		// route would carry a v6 endpoint into the tunnel (::/0 included). A v4
		// or name endpoint keeps today's behaviour — the v6 default applies
		// unguarded, the documented limitation, because the v4 guard already
		// keeps that path out of the tunnel.
		needsGuard6 := ep6.IsValid() && (needsDefault6 || routeSetCarries(routes6, ep6))
		pinEndpoint6 := func(dst []netcmd) ([]netcmd, error) {
			// The probe is logged through the runner (and printed in dry-run);
			// keeping it a plan step holds it just ahead of the pinned /128. The
			// egress value itself comes from the resolver, never called in
			// dry-run, where the placeholder stands in.
			dst = append(dst, netcmd{
				apply: []string{"ip", "-6", "-o", "route", "get", endpointIP},
			})
			egress6 := egressRoute{dev: dryRunEgressPlaceholder}
			if !dryRun {
				var rerr error
				egress6, rerr = resolveEgress(ctx, endpointIP)
				if rerr != nil {
					return nil, rerr
				}
			}
			apply := []string{"ip", "-6", "route", "add", endpointIP + "/128"}
			undo := []string{"ip", "-6", "route", "del", endpointIP + "/128"}
			if egress6.via != "" {
				apply = append(apply, "via", egress6.via)
				undo = append(undo, "via", egress6.via)
			}
			apply = append(apply, "dev", egress6.dev)
			undo = append(undo, "dev", egress6.dev)
			return append(dst, netcmd{apply: apply, undo: undo}), nil
		}
		pinned6 := false
		for _, p := range routes6 {
			if p.String() == defaultRoute6CIDR {
				continue // emitted last, as the v6 default
			}
			if needsGuard6 && !pinned6 && p.Contains(ep6) {
				next, perr := pinEndpoint6(plan)
				if perr != nil {
					out.err = perr
					return out
				}
				plan = next
				pinned6 = true
			}
			plan = append(plan, netcmd{
				apply: []string{"ip", "-6", "route", "add", p.String(), "dev", name},
				undo:  []string{"ip", "-6", "route", "del", p.String(), "dev", name},
			})
		}
		if needsDefault6 {
			if needsGuard6 && !pinned6 {
				next, perr := pinEndpoint6(plan)
				if perr != nil {
					out.err = perr
					return out
				}
				plan = next
			}
			plan = append(plan, netcmd{
				apply: []string{"ip", "-6", "route", "add", "default", "dev", name},
				undo:  []string{"ip", "-6", "route", "del", "default", "dev", name},
			})
		}
	}

	if dryRun {
		summary := fmt.Sprintf("up[dry-run]: tun=%s address=%s/32 mtu=%d prefix=%s routes=%s",
			name, assigned, mtu, prefixStr, strings.Join(routeStrs, ","))
		if rec.tun6.IsValid() {
			prefix6 := "none"
			if rec.prefix6 > 0 {
				prefix6 = strconv.Itoa(rec.prefix6)
			}
			summary += fmt.Sprintf(" ip6=%s prefix6=%s", rec.tun6.String(), prefix6)
		}
		_, _ = fmt.Fprintln(stdout, summary)
		printDryRunPlan(stdout, plan)
		return out // clean: dry-run ends 0 with its pinned lines unchanged
	}

	// Step 5: open the device, then register the per-session LIFO teardown
	// (step 9) before anything can fail: DownCmd first, then the undo walk
	// (route del per added route in reverse, addr del), then ip link set
	// down last, then device close. Teardown errors are logged by the
	// runner and the hook logger and never fatal. The DownCmd hook runs only
	// when the UpCmd phase was reached and succeeded, matching the Phase O
	// semantics. Reconnect: this teardown is also the §Y5 rollback — the dead
	// session's undo walk completes here, before the loop's next dial, and
	// the next session reopens the device and reconfigures it from its own
	// fresh record.
	dev, err := openDev(cc.tun.name)
	if err != nil {
		out.err = err
		return out
	}
	name = dev.Name()
	// setupDone records that the up/setup phase was reached AND completed:
	// the plan applied and, when configured, --up-cmd succeeded. --down-cmd
	// is the counterpart of that phase and runs only after it (X3, L3-16):
	// a setup that failed partway (say the first ip command) never reached
	// the phase, and running the down hook for it tore down state the
	// operator's script had never brought up.
	setupDone := false
	undoWalk := newUndoStack(run)
	var lc *clientLifecycle
	var cancelSession context.CancelFunc
	defer func() {
		// The same order the pre-Phase-Y defers held at return: lifecycle
		// stop, session cancel, down hook, undo walk, link down, device close.
		if lc != nil {
			lc.Stop()
		}
		if cancelSession != nil {
			cancelSession()
		}
		if cc.tun.downCmd != "" && setupDone {
			// X3 (L4-9): the link still exists here — the forwarder only
			// stopped packet I/O — so the hook sees the live interface, and
			// the undo walk below deletes real routes rather than the ghost
			// of an interface closed at pump end.
			_ = runHook(stderr, "down", cc.tun.downCmd, name)
		}
		before := out.err
		undoTeardown(stderr, undoWalk, &out.err)
		if before == nil && out.err != nil {
			// A teardown that could not finish is a local, operator-visible
			// failure: never retried, exactly as a one-shot up treated it.
			out.stage = stageLocal
		}
		linkDown(run, name)
		if cerr := dev.Close(); cerr != nil { // U7: a dropped close error surfaces
			_, _ = fmt.Fprintf(stderr, "up: tun close: err=%v\n", cerr)
		}
	}()

	if err := applyPlan(run, undoWalk, plan); err != nil {
		out.err = err
		return out
	}

	// Step 7: the UpCmd hook after the device state is applied and before
	// traffic; a failure unwinds through the deferred teardown.
	if cc.tun.upCmd != "" {
		if err := runHook(stderr, "up", cc.tun.upCmd, name); err != nil {
			out.err = err
			return out
		}
	}
	setupDone = true

	// Step 8: the Phase P client lifecycle and the packet forwarder, to
	// session end. The lifecycle's recorded reason classifies the exit (U3):
	// a rekey failure or liveness timeout ends non-zero naming the reason,
	// truncation ends non-zero with state=truncated, and a clean end — or a
	// user cancel whose transport teardown races the forwarder — ends 0.
	sctx, cancel := context.WithCancel(ctx)
	cancelSession = cancel
	lc = startClientLifecycle(sctx, cancelSession, c, cc.life, cc.auth.clientID, stderr)

	// The session is active the moment its device is configured from THIS
	// session's record and its plane is about to run: the pinned reconnect ok
	// line reports the addresses of this record, never ones kept from a
	// previous session (§Y5).
	loop.active(rec)
	out.stage = stageSession
	st := packet.NewStream(c)
	st.SetMTU(mtu)
	// X3 (L4-9): the forwarder's close stops packet I/O but keeps the link
	// (ioStopCloser), so the session teardown can run --down-cmd and the
	// route/address undo against a live interface before the device close
	// destroys it.
	ferr := packet.ForwardClient(sctx, ioStopCloser{dev}, st)
	out.err = clientSessionEnd(cc.auth.clientID, lc.Reason(), sctx.Err(), ferr, stderr)
	out.reason = lc.Reason()
	return out
}

// dialUpConn dials the conf's endpoint or port pool with the same raw-dial
// semantics as the flag path: the pool attempt is bounded by the dial
// timeout, the session itself keeps the caller's context. A zero timeout
// takes the flag default.
func dialUpConn(ctx context.Context, netName, addr string, dialTimeout time.Duration, pool []string) (net.Conn, error) {
	if dialTimeout == 0 {
		dialTimeout = upDialTimeout
	}
	if len(pool) > 0 {
		dctx := ctx
		var cancel context.CancelFunc
		if dialTimeout > 0 {
			dctx, cancel = context.WithTimeout(ctx, dialTimeout)
			defer cancel()
		}
		return tunnel.DialRawPoolContext(dctx, "tcp", pool, dialTimeout)
	}
	return tunnel.DialRawContext(ctx, netName, addr, dialTimeout)
}

// upServer runs the conf-path server flow: apply the conf's [Interface]
// state to the device, then serve the authenticated daemon loop identical to
// the flag path, with the conf Address prefix carried into every session's
// network-info record. dryRun prints the device commands from the conf
// values without binding a listener or opening a device.
func upServer(ctx context.Context, stdin io.Reader, sc *serverConf, stdout, stderr io.Writer,
	run netconfRunner, openDev func(string) (tunDevice, error), dryRun bool) (retErr error) {

	warnPolicyDowngrade(sc.shared.policy, sc.explicitPolicy, stderr)
	ep := sc.endpoint
	var pool []string
	if ep.ports != "" {
		p, err := tunnel.ParsePortPool(ep.host, ep.ports)
		if err != nil {
			return err
		}
		pool = p
	} else if ep.addr == "" {
		return fmt.Errorf("burrow: up requires a Listen address or a Ports pool")
	}

	// The key ring loads before any bind or mutation: a missing or
	// unreadable file must not leave a configured device behind. The hash is of
	// the raw bytes that were accepted, which is what the status document
	// reports (SPEC-T decision T6).
	keyRing, ringSHA, err := loadKeyRingHashed(sc.auth.clientKeyFile)
	if err != nil {
		return err
	}
	if err := requireRingTunIPs(keyRing, "up"); err != nil {
		return err
	}

	// The server identity seed loads before any bind or mutation, like the key
	// ring: a missing or malformed [Daemon].ServerKeyFile must not leave a
	// configured device behind. The fingerprint is identity, not secret, so it
	// is logged once here; the seed itself never appears.
	serverKeySeed, serverPub, err := loadServerKeySeed(sc.auth.serverKeyFile)
	if err != nil {
		return err
	}
	serverKeyFingerprint := auth.IdentityFingerprint(serverPub)
	_, _ = fmt.Fprintf(stderr, "daemon server-key fingerprint=%s\n", serverKeyFingerprint)

	addrStr := sc.address.String()
	// addr6Str is the v6 device CIDR the server applies ("" when Address6 is
	// absent, leaving the v4-only plan byte-identical to pre-Phase-S). prefix6
	// is its prefix length, carried into every v6-bearing session record.
	addr6Str := ""
	prefix6 := 0
	if sc.address6Set {
		addr6Str = sc.address6.String()
		prefix6 = sc.address6.Bits()
	}
	if dryRun {
		_, _ = fmt.Fprintf(stdout, "up[dry-run]: tun=%s address=%s mtu=%d\n", sc.tun.name, addrStr, sc.mtu)
		printDryRunPlan(stdout, serverPlan(sc.tun.name, addrStr, addr6Str, sc.mtu))
		return nil
	}

	// The server owns a cancellation of its own (U5): a server plane death
	// cancels this context so the pinned drain sequence still runs, while
	// signals cancel the parent and take the same path.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	dev, err := openDev(sc.tun.name)
	if err != nil {
		return err
	}
	name := dev.Name()
	// setupDone records that the [Interface] state applied and, when
	// configured, --up-cmd succeeded; --down-cmd is its counterpart and runs
	// only after it (X3, L3-16).
	setupDone := false
	var packetSrv *packet.Server
	undoWalk := newUndoStack(run)
	// Deferred LIFO teardown: DownCmd first, then the undo walk (addr del,
	// link down; the server applies no routes), then the packet server,
	// which closes the device. Teardown errors are logged and never fatal.
	defer func() {
		if sc.tun.downCmd != "" && setupDone {
			_ = runHook(stderr, "down", sc.tun.downCmd, name)
		}
		undoTeardown(stderr, undoWalk, &retErr)
		linkDown(run, name)
		if packetSrv != nil {
			if cerr := packetSrv.Close(); cerr != nil { // U7: no silent teardown errors
				_, _ = fmt.Fprintf(stderr, "up: packet server close: err=%v\n", cerr)
			}
		} else if cerr := dev.Close(); cerr != nil {
			_, _ = fmt.Fprintf(stderr, "up: tun close: err=%v\n", cerr)
		}
	}()

	if err := applyPlan(run, undoWalk, serverPlan(name, addrStr, addr6Str, sc.mtu)); err != nil {
		return err
	}
	if sc.tun.upCmd != "" {
		if err := runHook(stderr, "up", sc.tun.upCmd, name); err != nil {
			return err
		}
	}
	setupDone = true

	// dlog is the single serialized stderr writer for the whole daemon, plane
	// watcher included: one lock for every daemon line.
	dlog := &lockedWriter{w: stderr}
	// pw records a server TUN plane death (U5, ruling D4): the daemon exits
	// non-zero with the cause after the normal drain.
	pw := newPlaneWatch(cancel, func(format string, args ...any) {
		_, _ = fmt.Fprintf(dlog, format, args...)
	})
	packetSrv = packet.NewServer(dev, packet.ServerOptions{
		QueueSize:    sc.tun.queue,
		OnPlaneDeath: pw.onPlaneDeath,
		OnSpoofed: func(clientID, src, assigned string) {
			_, _ = fmt.Fprintf(dlog, "spoofed source dropped: client=%s src=%s assigned=%s\n", clientID, src, assigned)
		},
	})

	authTimeout := sc.shared.authTimeout
	if authTimeout == 0 {
		authTimeout = upAuthTimeout
	}
	runner := &daemonRunner{
		registry:      daemon.NewRegistry(sc.daemon.maxClients),
		conns:         make(map[string]io.Closer),
		policy:        sc.shared.policy,
		mtu:           sc.mtu,
		readTimeout:   sc.shared.readTimeout,
		writeTimeout:  sc.shared.writeTimeout,
		keyRing:       newKeyRingHolder(keyRing, sc.auth.clientKeyFile, ringSHA),
		serverKeySeed: serverKeySeed,
		authTimeout:   authTimeout,
		admission:     newHandshakeAdmission(sc.daemon.maxClients),
		evidenceFile:  sc.shared.evidenceFile,
		lf:            sc.life,
		prefix:        sc.address.Bits(),
		tun6:          sc.address6Set,
		prefix6:       prefix6,
		packetSrv:     packetSrv,
		statusSocket:  sc.daemon.statusSocket,
		startedAt:     time.Now(),
		ctx:           ctx,
		stdin:         &lockedReader{r: stdin},
		stdout:        &lockedWriter{w: stdout},
		log:           dlog,
	}

	// The shared daemon-startup constructor installs the daemon-mode-only
	// SIGHUP watcher (the conf-path counterpart of the flag path's: reloads
	// from [Daemon].ClientKeyFile and stops when the caller's ctx is
	// cancelled), emits the same idle-timeout startup warning as the flag
	// path, and binds the status socket before the listener serves, exactly
	// as the flag path does: [Daemon].StatusSocket is the conf-path equivalent
	// of --status-socket, and an unset key leaves the daemon with no socket.
	listening := ep.addr
	if len(pool) > 0 {
		listening = strings.Join(pool, ",")
	}
	statusShutdown, err := startDaemonServices(ctx, runner, sc.life, statusMeta{
		listening:   listening,
		fingerprint: serverKeyFingerprint,
		maxClients:  sc.daemon.maxClients,
	})
	if err != nil {
		return err
	}
	defer statusShutdown()

	if len(pool) > 0 {
		runner.logf("daemon serving pool %s [tcp] policy=%s max_clients=%d handshake=v2\n",
			strings.Join(pool, ","), sc.shared.policy, sc.daemon.maxClients)
	} else {
		runner.logf("daemon serving on %s [%s] policy=%s max_clients=%d handshake=v2\n",
			ep.addr, sc.shared.net, sc.shared.policy, sc.daemon.maxClients)
	}

	// The serve loop, drain, and shutdown-timeout handling are the shared
	// daemon lifecycle, so SIGINT/SIGTERM (the caller's context) take the
	// same drain -> teardown path as the flag-path daemon. pw.err keeps
	// ruling D4's precedence: a dead server plane ends the daemon non-zero
	// with its cause.
	serve := func() error {
		if len(pool) > 0 {
			return tunnel.ServeRawPoolContext(ctx, "tcp", pool, runner.handlerAuth)
		}
		return tunnel.ServeRawContext(ctx, sc.shared.net, ep.addr, runner.handlerAuth)
	}
	return runDaemonLifecycle(ctx, runner, sc.daemon.shutdownTimeout, serve, pw.err)
}

// serverPlan is the server's device apply plan: the conf Address CIDR on the
// device (the conf carries the prefix), then the optional v6 Address6 CIDR right
// after it (same step-position rule as v4: before link-up and bind), then the
// link up with the conf MTU. The link-up undo is nil for the same reason as the
// client plan: teardown runs ip link set down last, after the undo walk. addr6
// is empty when the conf set no Address6, leaving the v4-only plan unchanged.
func serverPlan(name, addrStr, addr6 string, mtu int) []netcmd {
	plan := []netcmd{
		{
			apply: []string{"ip", "addr", "add", addrStr, "dev", name},
			undo:  []string{"ip", "addr", "del", addrStr, "dev", name},
		},
	}
	if addr6 != "" {
		plan = append(plan, netcmd{
			apply: []string{"ip", "addr", "add", addr6, "dev", name},
			undo:  []string{"ip", "addr", "del", addr6, "dev", name},
		})
	}
	plan = append(plan,
		netcmd{apply: []string{"ip", "link", "set", name, "up", "mtu", strconv.Itoa(mtu)}},
	)
	return plan
}
