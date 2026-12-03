package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/daemon"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
	"github.com/spf13/cobra"
)

// up.go is the wg-quick-style CLI: `burrow up CONF` and `burrow down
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

// defaultRouteCIDR is the AllowedIPs entry that requests the default route,
// emitted as the two /1 halves below. It also triggers the default-route guard
// (endpoint /32 via the pre-session egress, then the halves); the guard fires
// for any route set that would carry the endpoint into the tunnel, not only
// for this literal.
const defaultRouteCIDR = "0.0.0.0/0"

// defaultRoute6CIDR is the AllowedIPs6 entry that requests the IPv6 default
// (emitted as the two v6 /1 halves), and (like its v4 twin) one of the route
// sets that trigger the v6 guard: when the endpoint is an IPv6 literal, pin
// the endpoint /128 via the pre-session v6 egress before the halves.
const defaultRoute6CIDR = "::/0"

// The default route installs as two /1 halves instead of a literal default.
// `ip route add default` fails EEXIST against a static metric-0 default that
// is already on the machine, and `ip -6 route add default` lands at metric
// 1024 and loses selection to any pre-existing lower-metric v6 default — in
// both cases the tunnel silently carries nothing. A /1 half beats every
// narrower-than-default prefix on prefix length alone and never collides
// with an existing default: the two halves partition the whole space.
const (
	defaultHalf4Low  = "0.0.0.0/1"
	defaultHalf4High = "128.0.0.0/1"
	defaultHalf6Low  = "::/1"
	defaultHalf6High = "8000::/1"
)

// Selection probes: one address inside each emitted /1 half. The tunnel is
// confirmed to carry the default only when `ip route get` names the tunnel
// device for every probe. An operator route more specific than a half that
// covers one of these addresses makes the check fail honestly (a reported
// unconfirmed selection), never silently pass.
const (
	selectionProbe4Low  = "1.1.1.1"
	selectionProbe4High = "200.0.0.1"
	selectionProbe6Low  = "2001:db8::1"
	selectionProbe6High = "fc00::1"
)

// gapDenyMetric keeps the loop-retained deny coverage from colliding with the
// per-session route over the same prefix: same prefix at the same metric is
// EEXIST, at different metrics they coexist. The session route (metric 0)
// wins while the session is up; the deny is the only match once the gap
// removes it, and the endpoint exception (a /32 or /128, so longer than every
// deny prefix) beats the deny on prefix length regardless of metric.
const gapDenyMetric = "9100"

var (
	// Selection confirmation is polled for this window before the session
	// gives up: route installation is synchronous, so the window only absorbs
	// transient rtnl contention, and a lost selection fails closed.
	selectionVerifyDeadline = 3 * time.Second
	selectionVerifyInterval = 200 * time.Millisecond
)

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
				reconnectFlag{Budget: reconnect, Set: cmd.Flags().Changed("reconnect")},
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
		Long: `down reads the conf file and runs ip link set <tun> down (where <tun> is the
conf's [Interface].Tun), then deletes the non-TUN routes the conf's up can
install: the per-session endpoint pin and the retained gap exception and
blackhole halves at the gap metric. It is idempotent by construction: a
missing interface (burrow owns the TUN fd, and closing it destroyed the device
with its addresses and routes when the process ended) or an absent route logs
a notice and still exits 0. down runs no other commands and never contacts
the daemon.`,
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
// sections. The up path drives it from the fd-bound snapshot
// so mode detection, validation, and the governance audit all act on one
// read; the rules are identical to confModeOf's.
func confModeFromSections(path string, sections []*iniSection) (string, error) {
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
// the production seams: execRunner on stderr (a dry-run prints to stdout
// instead), the real TUN opener, and the real egress lookup.
//
// rc is the --reconnect flag observation. On a client conf it is
// reconciled with [Tunnel] Reconnect into the conf's shared flags before the
// flow starts; on a server conf the flag is refused, because the listening side
// never reconnects.
func runUp(ctx context.Context, stdin io.Reader, path string, dryRun bool, rc reconnectFlag, stdout, stderr io.Writer) error {
	var run netconfRunner = newExecRunner(stderr)
	if dryRun {
		run = newDryRunRunner(stdout)
	}
	// Open the conf ONCE and drive mode detection, validation,
	// and the governance audit from that single open descriptor, so the
	// bytes that get parsed (and whose hooks may run as root) are exactly the
	// bytes the ownership check saw.
	snap, err := openConfSnapshot(path)
	if err != nil {
		return err
	}
	mode, err := confModeFromSections(path, snap.Sections)
	if err != nil {
		return err
	}
	switch mode {
	case confModeClient:
		cc, err := clientConfFromSections(path, snap.Sections)
		if err != nil {
			return err
		}
		// Reconcile --reconnect with [Tunnel] Reconnect (flag-only,
		// conf-only, or equal; a disagreement is fatal) before anything dials.
		if err := rc.ResolveUp(path, cc.Shared); err != nil {
			return err
		}
		// A root-run conf with hooks that is writable outside root
		// is refused; a loose conf or a group/other-readable identity is
		// warned about. Skipped on dry-run, where no hook runs as root. The
		// verdict comes from the snapshot's fstat: metadata that the
		// open descriptor cannot provide REFUSES instead of passing.
		if !dryRun {
			warns, refusal := auditConfSnapshot(snap.Gov, snap.GovErr, os.Geteuid() == 0,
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
			// key is a public anchor (writable outside root refuses, loose
			// read warns) and the client identity file is a private seed
			// (group/other-readable refuses). Both run before anything dials.
			if warns, refusal := conf.TrustAnchorAudit(os.Geteuid() == 0, cc.Auth.ServerKey); refusal != nil {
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
		return upClient(ctx, cc, stdout, stderr, run, openTunDevice, nil, dryRun)
	case confModeServer:
		// --reconnect is a client flag. An up run on a [Daemon] conf
		// takes the listening role, which never reconnects, so the flag is
		// refused here (and [Tunnel] Reconnect inside that conf is refused by
		// the parser).
		if err := rc.Validate("serve", true); err != nil {
			return err
		}
		sc, err := serverConfFromSections(path, snap.Sections)
		if err != nil {
			return err
		}
		if !dryRun {
			warns, refusal := auditConfSnapshot(snap.Gov, snap.GovErr, os.Geteuid() == 0,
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
		return upServer(ctx, stdin, sc, stdout, stderr, run, openTunDevice, dryRun)
	default:
		return fmt.Errorf("conf: %s: unknown conf mode %q", path, mode)
	}
}

// undoTeardown unwinds the undo stack during deferred teardown and reports an
// incomplete result: undo commands that fail for a real reason print a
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
// reported, so a run with none stays byte-identical to the established format.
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
// idempotent teardown through the runner: the link down, then the deletions of
// every non-TUN route the conf can make `up` own (see downClientRoutes). A
// failure naming a missing device logs the not-present notice; any other ip
// failure says so explicitly. The exit status is 0 in every case, per the down
// contract: down is what a unit's ExecStopPost runs after a kill -9, and a
// teardown that exits non-zero on an already-clean host teaches the supervisor
// to ignore it.
func runDown(path string, stderr io.Writer, run netconfRunner) error {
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
		if f, ferr := inspectGovernanceFile(path); ferr == nil && f.Loose {
			_, _ = fmt.Fprintf(stderr, "burrow: conf %s: mode %04o owned by uid %d, writable outside root\n", f.Path, f.Mode, f.Owner)
		}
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
	// The routes outside the device go last: they are the ones a process death
	// strands, and the link-down above never touches them. A [Daemon] conf
	// installs no non-TUN route, so the server path stays one command.
	if mode != confModeClient {
		return nil
	}
	cmds, note := downClientRoutes(path)
	if note != "" {
		_, _ = fmt.Fprintf(stderr, "down: %s\n", note)
	}
	for _, c := range cmds {
		if err := run.apply(c); err != nil {
			if routeNotPresent(err) {
				continue
			}
			_, _ = fmt.Fprintf(stderr, "down: %s failed: %v\n", shlexJoin(c), err)
		}
	}
	return nil
}

// downEndpointResolveTimeout bounds the DNS lookup `down` runs to name a DNS
// endpoint's pinned legs. It is short on purpose: down is a teardown path, and
// an unanswering resolver is exactly the state a stranded blackhole leaves
// behind, so a hung down is worse than an incomplete one.
const downEndpointResolveTimeout = 5 * time.Second

// downClientRoutes derives from the conf alone every route `up` can install
// OUTSIDE the TUN device: the per-session endpoint pin (metric 0, on the
// physical egress), the retained gap exception for the endpoint at the gap
// metric, and the retained gap blackhole halves for the conf's protected
// prefixes. None of them lives on the TUN, so none of them dies with it: a
// SIGKILL, the OOM killer, or a panic strands them, and every later `up` then
// failed its first route apply with EEXIST while the host stayed blackholed.
// Deleting them here is what makes `down` the documented kill -9 recovery.
//
// The deletions deliberately carry no `via`/`dev`: down cannot know the egress
// the pin was installed through, and the kernel matches a route delete on
// prefix and priority alone, so the bare form removes whatever shape `up`
// wrote. The pin delete carries no metric either — priority 0 is the kernel's
// wildcard — which is why it goes FIRST, ahead of the explicit-metric exception
// delete: the wildcard removes the lowest-priority match (the metric-0 pin),
// and the metric-9100 delete then takes the exception. Reversing the two would
// let the wildcard delete the exception and leave the pin behind.
//
// A DNS endpoint is resolved to name the legs `up` pinned (every leg the deny
// set would swallow, the same set the gap guard pins); a resolution failure is
// returned as note and costs only the endpoint routes — the prefix denies are
// conf-derived and still get deleted.
func downClientRoutes(path string) (cmds [][]string, note string) {
	cc, err := LoadClientConf(path)
	if err != nil {
		return nil, fmt.Sprintf("route cleanup skipped, conf unreadable: %v", err)
	}
	// The same endpoint-name derivation upClient hands the retained coverage,
	// with the port stripped before anything resolves it (the host:port form is
	// not a resolvable name).
	host := cc.Endpoint.Host
	if host == "" {
		host = cc.Endpoint.Addr
	}
	if h, _, perr := net.SplitHostPort(host); perr == nil {
		host = h
	}
	if host != "" {
		addrs, aerr := downEndpointAddrs(host)
		if aerr != nil {
			note = fmt.Sprintf("endpoint %q unresolved: %v; endpoint routes not cleared", host, aerr)
		}
		for _, a := range addrs {
			pin := []string{"ip", "route", "del", a.String() + "/32"}
			if a.Is6() {
				pin = []string{"ip", "-6", "route", "del", a.String() + "/128"}
			}
			cmds = append(cmds, pin)
			cmds = append(cmds, append(append([]string{}, pin...), "metric", gapDenyMetric))
		}
	}
	for _, p := range expandGapCoverage(cc.AllowedIPs, cc.AllowedIPs6) {
		deny := []string{"ip", "route", "del", "blackhole", p.String(), "metric", gapDenyMetric}
		if p.Addr().Is6() {
			deny = []string{"ip", "-6", "route", "del", "blackhole", p.String(), "metric", gapDenyMetric}
		}
		cmds = append(cmds, deny)
	}
	return cmds, note
}

// downEndpointAddrs names the addresses the conf's endpoint pins were installed
// for: the literal itself when the conf holds an address, every leg the
// resolver returns otherwise.
func downEndpointAddrs(host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), downEndpointResolveTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip.IP); ok {
			out = append(out, a.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, errors.New("resolved to no address")
	}
	return out, nil
}

// routeNotPresent is the down-cleanup benign class: the kernel saying no route
// matched the delete (ESRCH, "No such process") or the device a route named
// being gone already (the linkNotPresent class — the routes died with the
// interface, which is the goal state). Both mean the host is already where down
// wanted it, and the normal case — a clean `up` exit that undid its own routes,
// then `down` — hits it on every command. Every other failure (EPERM, a
// rejected argument, a missing ip binary) names work the operator still owes
// and is printed.
//
// This is deliberately WIDER than undoFailureBenign, which keeps "No such
// process" a real failure: an undo walk that finds its own route already gone
// lost something it installed, while down is a reconciliation of a table it
// never owned in this process.
func routeNotPresent(err error) bool {
	return linkNotPresent(err) || strings.Contains(err.Error(), "No such process")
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

// undoFailureBenign is the teardown-after-detach rule: an undo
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
		return cc.Tun.Name, nil
	}
	sc, err := LoadServerConf(path)
	if err != nil {
		return "", err
	}
	return sc.Tun.Name, nil
}

// warnPolicyDowngrade prints the startup warning for an explicit otp/plain
// conf policy. The conf format has no --experimental key: the warning is the
// documented opt-in (see the policy tables in the conf documentation).
func warnPolicyDowngrade(policy string, explicit bool, w io.Writer) {
	if explicit && (policy == "otp" || policy == "plain") {
		_, _ = fmt.Fprintf(w, "warning: conf policy %q is a downgrade from the default aesgcm; it authenticates nothing on its own\n", policy)
	}
}

// egressRoute is the pre-session path to the endpoint: the interface the
// kernel selects and, for an off-link target, the next hop that route names
// (empty when the target is on-link). The guard's pin must reproduce both
// The guard's pin must reproduce both:
// `ip route add <ep>/32 dev <dev>` alone is wrong for an
// off-link endpoint — the kernel installs the /32 as on-link, ARPs for the
// endpoint on the egress device, and the transport loses its gateway.
type egressRoute struct {
	dev   string
	via   string
	table string
	// policyVia is the next hop a policy-table selection names, retained
	// separately from via (which the main-table pin drops) so the endpoint
	// can be pinned in the owning table itself — the kernel only validates
	// a gateway against the table the route is added to, so the gateway the
	// main table cannot carry is usable in the table the selection came from.
	policyVia string
}

// parseEgressRoute extracts the egress device and next hop from `ip -o route
// get` output: the tokens following "dev" and (when present) "via" on the
// first line that has a dev field. Minimal by design: an
// output without a usable dev field is an error, and the up flow aborts
// before any mutation.
func parseEgressRoute(out string) (egressRoute, error) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		r := egressRoute{}
		table := ""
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
			case "table":
				if i+1 < len(fields) {
					table = fields[i+1]
				}
			}
		}
		// A selection served by a policy table names a next hop the guard
		// cannot copy into the main table: the kernel validates the gateway
		// against the table the route is added to and rejects the pin with
		// "Nexthop has invalid gateway". The device is still the egress the
		// lookup chose, so keep it and drop the unusable gateway — but keep
		// the gateway separately: the endpoint can be pinned in the owning
		// table itself, where the gateway is valid.
		if table != "" && table != "main" {
			r.policyVia = r.via
			r.via = ""
		}
		r.table = table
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

// policyTableWarnOut is where the one-per-(host, table) policy-table drop
// warning goes; tests substitute a buffer. Production keeps it on stderr.
var policyTableWarnOut io.Writer = os.Stderr
var policyTableWarned = map[string]bool{}

// warnPolicyTableDrop emits the operator-visible warning for a next hop that
// was dropped because the endpoint route is served by a policy table the
// guard cannot copy into the main table. The kernel genuinely rejects a
// foreign next hop: the drop itself is kept, only the visibility is new.
func warnPolicyTableDrop(host string, r egressRoute) {
	if r.table == "" || r.table == "main" || r.dev == "" {
		return
	}
	key := fmt.Sprintf("%s|%s", host, r.table)
	if policyTableWarned[key] {
		return
	}
	policyTableWarned[key] = true
	bits := "/32"
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		bits = "/128"
	}
	_, _ = fmt.Fprintf(policyTableWarnOut,
		"up: endpoint route served from table %s: pinning %s%s on-link through %s (gateway not copyable)\n",
		r.table, host, bits, r.dev)
}

// policyTablePinCmd builds the separate route that pins the endpoint inside
// the policy table its pre-session lookup selected. The main-table pin cannot
// carry the foreign gateway (the kernel rejects it with "Nexthop has invalid
// gateway"), so the endpoint goes in the owning table itself, where the
// gateway is valid: the next redial resolves through it. The delete is
// shape-independent of the live route (bare prefix + table, priority 0), so
// the undo is safe to record once.
func policyTablePinCmd(host, dev, via, table string) (apply, undo []string) {
	hostIs6 := strings.Contains(host, ":")
	bits := "/32"
	if hostIs6 {
		bits = "/128"
	}
	prefix := host + bits
	apply = []string{"ip"}
	if hostIs6 {
		apply = append(apply, "-6")
	}
	apply = append(apply, "route", "replace", prefix)
	if via != "" {
		apply = append(apply, "via", via)
	}
	apply = append(apply, "dev", dev, "table", table)
	undo = []string{"ip"}
	if hostIs6 {
		undo = append(undo, "-6")
	}
	undo = append(undo, "route", "del", prefix, "table", table)
	return apply, undo
}

// installPolicyTablePin installs the endpoint pin inside the policy table the
// pre-session lookup selected, so the endpoint resolution — and the redial
// that follows — goes through the table's own next hop instead of the dropped
// on-link shape. On success the standard LIFO undo is pushed (the delete runs
// through the same walk as every other route) and one installed line is
// emitted, keeping the operator signal without touching the pinned warning.
// On any failure the caller falls back to the on-link pin and the warning.
func installPolicyTablePin(run netconfRunner, undo *undoStack, host string, r egressRoute, stderr io.Writer) bool {
	if r.table == "" || r.table == "main" || r.dev == "" || r.policyVia == "" {
		return false
	}
	apply, undoCmd := policyTablePinCmd(host, r.dev, r.policyVia, r.table)
	if err := run.apply(apply); err != nil {
		// The refuse/failure case: keep the fallback's visibility.
		warnPolicyTableDrop(host, r)
		return false
	}
	if undo != nil {
		undo.Push(undoCmd)
	}
	bits := "/32"
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		bits = "/128"
	}
	_, _ = fmt.Fprintf(stderr,
		"up: endpoint route served from table %s: pinned %s%s via %s dev %s\n",
		r.table, host, bits, r.policyVia, r.dev)
	return true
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
// The link-up command deliberately carries a nil undo: the teardown
// order is the route dels (LIFO), then addr del, then ip link set down last
// (the wg-quick delete idiom), so the link-down command is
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
// flows and logged through the runner. It only clears the admin state of the
// name — destruction of the interface goes through the device's own
// descriptor-derived identity at close (deleteLink by ifindex), never a
// by-name `ip link del` that could kill a renamed or recreated interface
// wearing the old name. Its error is returned so the client flow can fold a
// clean-session teardown failure into the exit status; the server flow keeps
// the logged-and-ignored contract.
func linkDown(run netconfRunner, name string) error {
	return run.apply([]string{"ip", "link", "set", name, "down"})
}

var (
	// An exclusive TUN open (IFF_TUN_EXCL) answers EBUSY while the name is
	// still held by the previous session's destroy — the kernel releases the
	// name after RTM_DELLINK's netlink cleanup completes. Under reconnect the
	// re-open absorbs that lag within this window; a genuine conflict (a
	// foreign device holding the name) exhausts the window and is reported
	// unchanged. Without a reconnect budget the single-attempt behavior is
	// historical and stays byte-identical.
	deviceReopenDeadline = 3 * time.Second
	deviceReopenInterval = 100 * time.Millisecond
)

// openDevice opens the tunnel device. retryBusy bounds EBUSY retries (the
// previous session's destroy draining) to the reconnect path only.
func openDevice(ctx context.Context, openDev func(string) (tunDevice, error), name string, retryBusy bool) (tunDevice, error) {
	dev, err := openDev(name)
	if err == nil || !retryBusy || !errors.Is(err, syscall.EBUSY) {
		return dev, err
	}
	deadline := time.Now().Add(deviceReopenDeadline)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(deviceReopenInterval):
		}
		dev, retryErr := openDev(name)
		if retryErr == nil || !errors.Is(retryErr, syscall.EBUSY) {
			return dev, retryErr
		}
		err = retryErr
	}
	return nil, err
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

// verifyDefaultSelection confirms after the plan applied that the tunnel
// actually won the default: `ip route get` must name the tunnel device for one
// probe address in each emitted /1 half. A selection the kernel did not make
// (a metric war the halves were supposed to end, a device that came back
// differently than the plan named) is reported honestly — the caller aborts
// the session, tears everything back down, and exits non-zero rather than
// leaving the operator on a half-applied tunnel that silently carries nothing.
func verifyDefaultSelection(ctx context.Context, resolve egressResolver, dev string, want4, want6 bool) error {
	probes := make([]string, 0, 4)
	if want4 {
		probes = append(probes, selectionProbe4Low, selectionProbe4High)
	}
	if want6 {
		probes = append(probes, selectionProbe6Low, selectionProbe6High)
	}
	deadline := time.Now().Add(selectionVerifyDeadline)
	last := "no probe ran"
	for {
		// An operator cancel mid-check is the same end it wins anywhere
		// else in the session: the check is abandoned, the deferred teardown
		// runs, and the signal — not a selection failure — decides the exit.
		if ctx.Err() != nil {
			return nil
		}
		ok := true
		for _, p := range probes {
			r, err := resolve(ctx, p)
			if err != nil {
				ok, last = false, fmt.Sprintf("ip route get %s: %v", p, err)
				break
			}
			if r.dev != dev {
				ok, last = false, fmt.Sprintf("ip route get %s selected dev %s, want %s", p, r.dev, dev)
				break
			}
		}
		if ok {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("up: default-route selection not confirmed: %s", last)
		}
		select {
		case <-ctx.Done():
		case <-time.After(selectionVerifyInterval):
		}
	}
}

// gapGuard retains deny-route coverage of the protected prefixes for the WHOLE
// reconnect loop, outside the per-session LIFO undo. When a session ends, its
// device and every route on it go with it, and until the next session's routes
// land the physical default would carry traffic in the clear — the gap this
// coverage exists to close. Each protected prefix gets a blackhole route at
// gapDenyMetric (a defaults request expands to the two /1 halves), plus an
// exception host route for the transport endpoint so the redial itself stays
// reachable. The coverage is installed once, before the first dial, survives
// every per-session teardown untouched, and is undone only when the loop
// truly ends. blackhole (not prohibit) is deliberate: it silently drops
// locally generated traffic — the semantics a dead tunnel path has — while
// prohibit answers every lookup with an ICMP administratively-prohibited.
type gapGuard struct {
	run     netconfRunner
	resolve egressResolver
	lookup  func(context.Context, string) ([]net.IPAddr, error)
	// show runs a read-only iproute2 command and returns its stdout. It is the
	// kernel-truth seam the pre-redial re-pin reads: the runner's apply exposes
	// no output, and inside the gap `ip route get` is answered by the guard's
	// own blackhole, so the tables have to be read directly.
	show   func(context.Context, []string) (string, error)
	stack  *undoStack
	dryRun bool

	covered []netip.Prefix // deny coverage installed so far, halves expanded
	denied  map[string]bool
	// pinned records the endpoint exceptions this guard has installed an undo
	// entry for, and pinnedAddrs is the same set in install order for the
	// pre-redial walk. The map is NOT the reachability answer — the kernel is
	// (exceptionHeld): an uplink change flushes the exception and the route
	// bookkeeping of a process that never noticed would keep claiming it.
	pinnedAddrs []netip.Addr
	pinned      map[string]bool
	// lastGood is the address the most recent session's socket actually
	// carried (or, before any session, the address install resolved): the one
	// address the exception set definitely covers. The gap dials it instead of
	// re-resolving, because the gap's own deny swallows the resolver.
	lastGood netip.Addr
	// stderr is the operator-facing writer the adoption/replacement lines go
	// to; nil keeps install silent.
	stderr io.Writer
	// warn emits the gap guard's operator-visible lines; nil-safe, defaults
	// to stderr in the production guard so tests inject a buffer.
	warn func(format string, args ...any)
}

func newGapGuard(run netconfRunner, resolve egressResolver, dryRun bool) *gapGuard {
	g := &gapGuard{
		run:     run,
		resolve: resolve,
		lookup:  net.DefaultResolver.LookupIPAddr,
		show:    defaultRouteShow,
		stack:   newUndoStack(run),
		dryRun:  dryRun,
		denied:  map[string]bool{},
		pinned:  map[string]bool{},
		warn: func(format string, args ...any) {
			_, _ = fmt.Fprintf(os.Stderr, format, args...)
		},
	}
	// The retained walk's commands are all gap-coverage route dels (exception
	// and blackhole halves): a missing route is the achieved state, so the
	// walk treats ESRCH as benign (C1).
	g.stack.SetMissingRouteTolerant()
	return g
}

// SetStderr names the writer the adoption/replacement lines go to.
func (g *gapGuard) SetStderr(w io.Writer) {
	g.stderr = w
}

// logGapLine writes one gap-coverage diagnostic line to the configured writer.
func (g *gapGuard) logGapLine(format string, args ...any) {
	if g.stderr == nil {
		return
	}
	_, _ = fmt.Fprintf(g.stderr, format+"\n", args...)
}

// gapHalves expands a default-route request into the two /1 halves; every
// other prefix is its own coverage.
func gapHalves(p netip.Prefix) []netip.Prefix {
	switch p.String() {
	case defaultRouteCIDR:
		return []netip.Prefix{
			netip.MustParsePrefix(defaultHalf4Low),
			netip.MustParsePrefix(defaultHalf4High),
		}
	case defaultRoute6CIDR:
		return []netip.Prefix{
			netip.MustParsePrefix(defaultHalf6Low),
			netip.MustParsePrefix(defaultHalf6High),
		}
	}
	return []netip.Prefix{p}
}

// expandGapCoverage maps the protected-prefix sets to deduplicated deny
// coverage prefixes.
func expandGapCoverage(sets ...[]netip.Prefix) []netip.Prefix {
	seen := map[string]bool{}
	var out []netip.Prefix
	for _, set := range sets {
		for _, p := range set {
			for _, h := range gapHalves(p) {
				if seen[h.String()] {
					continue
				}
				seen[h.String()] = true
				out = append(out, h)
			}
		}
	}
	return out
}

// gapDenyCmd is one retained deny entry: the prefix blackholed at the gap
// metric, undone by the exact same command form.
func gapDenyCmd(p netip.Prefix) netcmd {
	args := []string{"ip"}
	if p.Addr().Is6() {
		args = append(args, "-6")
	}
	add := append(append([]string{}, args...), "route", "replace", "blackhole", p.String(), "metric", gapDenyMetric)
	del := append(append([]string{}, args...), "route", "del", "blackhole", p.String(), "metric", gapDenyMetric)
	return netcmd{apply: add, undo: del}
}

// endpointAddrs returns the addresses the transport endpoint resolves to: the
// literal itself, or, for a DNS name under coverage, every address the
// resolver returns — the probe and dial would pick any of them, so every one
// that the deny set covers must stay reachable. Resolution failure under
// coverage fails closed: an endpoint the deny would swallow and that cannot
// even be looked up cannot redial. Dry-run performs no DNS and pins literals
// only.
func (g *gapGuard) endpointAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	if host == "" {
		return nil, nil
	}
	// The conf names the endpoint host:port; the routes care about the host
	// alone. A bare address parses directly, otherwise strip the port and
	// try the host part — that is what the probe and the dial will use.
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	if a, err := netip.ParseAddr(name); err == nil {
		// An IPv4-mapped literal is an IPv4 endpoint wearing v6 syntax:
		// unmapped, its exception is the v4 /32 the deny set's v4 halves
		// actually swallow, never a v6 prefix that covers a slice of v6
		// space the deny never touched.
		return []netip.Addr{a.Unmap()}, nil
	}
	if g.dryRun {
		return nil, nil
	}
	// The resolver takes the host alone: LookupIPAddr("vpn.example.com:443")
	// answers "no such host" for every DNS endpoint, so passing the conf's
	// host:port form made a hostname Endpoint plus any gap coverage refuse to
	// start at all. The error text keeps naming the original endpoint form,
	// which is what the operator wrote in the conf.
	ips, err := g.lookup(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("up: gap coverage: resolve endpoint %q: %w", host, err)
	}
	var out []netip.Addr
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip.IP); ok {
			out = append(out, a.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("up: gap coverage: endpoint %q resolved to no address", host)
	}
	return out, nil
}

// endpointException builds the gap exception route for addr through egress: a
// host route at the gap metric carrying the kernel's next hop when the endpoint
// is off-link (without the via the /32 lands as on-link and the transport loses
// its gateway). The apply is always replace-form: a stale exception from a
// hard-killed predecessor holds the (prefix, metric) slot, where add dies on
// EEXIST.
//
// The undo is deliberately the bare form — prefix and priority only, no
// via/dev: the kernel matches a route delete on prefix and priority alone,
// whatever shape the route carries, and the re-pin may replace the route with
// a different gateway or device before teardown. The invariant is that the
// retained walk's undo entry is therefore always shape-independent of the
// live exception (install-time, re-pinned, or adopted), which is what makes
// the bare form safe to record once and unconditionally replay.
func endpointException(addr netip.Addr, egress egressRoute) (apply, undo []string) {
	bits := "/32"
	apply = []string{"ip", "route", "replace", addr.String() + bits}
	undo = []string{"ip", "route", "del", addr.String() + bits, "metric", gapDenyMetric}
	if addr.Is6() {
		bits = "/128"
		apply = []string{"ip", "-6", "route", "replace", addr.String() + bits}
		undo = []string{"ip", "-6", "route", "del", addr.String() + bits, "metric", gapDenyMetric}
	}
	if egress.via != "" {
		apply = append(apply, "via", egress.via)
	}
	apply = append(apply, "dev", egress.dev, "metric", gapDenyMetric)
	return apply, undo
}

// pinEndpoint reproduces the endpoint's pre-session path as an exception host
// route at the gap metric. The probe goes through the runner (logged, printed
// in dry-run) exactly like the per-session guard's; the egress value comes
// from the resolver, which dry-run never calls. The metric distinguishes it
// from the session's own endpoint /32 so the two coexist, and its host prefix
// beats every deny prefix, so the endpoint stays reachable through the gap.
func (g *gapGuard) pinEndpoint(ctx context.Context, addr netip.Addr) error {
	probe := []string{"ip", "-o", "route", "get", addr.String()}
	if addr.Is6() {
		probe = []string{"ip", "-6", "-o", "route", "get", addr.String()}
	}
	if err := g.run.apply(probe); err != nil {
		return fmt.Errorf("up: gap coverage: egress lookup for %s failed: %w", addr, err)
	}
	egress := egressRoute{dev: dryRunEgressPlaceholder}
	if !g.dryRun {
		var rerr error
		egress, rerr = g.resolve(ctx, addr.String())
		if rerr != nil {
			return rerr
		}
	}
	// replace, never add: after a hard kill the predecessor process's
	// exception can still hold the (prefix, metric) slot, where a fresh add
	// dies on EEXIST. Re-pinning an address this guard already owns pushes no
	// second undo entry because the kernel holds one route per
	// (prefix, metric) and the first entry's delete still removes it.
	undo := g.stack
	if g.pinned[addr.String()] {
		undo = nil
	}
	add, del := endpointException(addr, egress)
	return applyPlan(g.run, undo, []netcmd{{apply: add, undo: del}})
}

// defaultRouteShow is the production kernel-read seam: it runs a read-only
// iproute2 command and returns its output. Unlike the flows' mutating commands
// it is not logged through the runner — it changes nothing.
func defaultRouteShow(ctx context.Context, argv []string) (string, error) {
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return "", errors.New(`up: "ip" not found on PATH`)
	}
	cctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	c := exec.CommandContext(cctx, path, argv[1:]...)
	c.Env = os.Environ()
	var out combinedBuffer
	c.Stdout = &out
	c.Stderr = &out
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("%s: %w", shlexJoin(argv), err)
	}
	return string(out.bytes()), nil
}

// parseMainDefault extracts the physical egress (next hop and device) from the
// main table's default-route line: `ip -o route show table main default`.
// Inside the gap this is the only way to ask the question — `ip route get` is
// answered by the guard's own metric-9100 blackhole, which is exactly what
// makes the endpoint look unreachable.
func parseMainDefault(out string) (egressRoute, error) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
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
	return egressRoute{}, errors.New("no default route with a dev field in table main")
}

// wantEgress reads the main table's default and returns the egress the
// exception must point at for addr — the same question repinEndpoints asks,
// so install and re-pin validate a pre-existing exception against exactly the
// same answer. A dry-run or an unreadable table is not an error here: the
// caller falls back to the in-memory record.
func (g *gapGuard) wantEgress(ctx context.Context, a netip.Addr) (egressRoute, error) {
	if g.dryRun || g.show == nil {
		return egressRoute{}, errors.New("dry-run or no kernel read")
	}
	argv := []string{"ip", "-o", "route", "show", "table", "main", "default"}
	if a.Is6() {
		argv = []string{"ip", "-6", "-o", "route", "show", "table", "main", "default"}
	}
	out, err := g.show(ctx, argv)
	if err != nil {
		return egressRoute{}, fmt.Errorf("up: gap coverage: main-table default lookup: %w", err)
	}
	want, err := parseMainDefault(out)
	if err != nil {
		return egressRoute{}, fmt.Errorf("up: gap coverage: %w", err)
	}
	return want, nil
}

// kernelException reads the kernel's gap exception for addr: whether a host
// route at the gap metric exists and the egress it points at. The exact-prefix
// filter keeps a covering supernet out of the answer.
func (g *gapGuard) kernelException(ctx context.Context, addr netip.Addr) (egressRoute, bool, error) {
	argv := []string{"ip", "-o", "route", "show", "exact", addr.String() + "/32"}
	if addr.Is6() {
		argv = []string{"ip", "-6", "-o", "route", "show", "exact", addr.String() + "/128"}
	}
	out, err := g.show(ctx, argv)
	if err != nil {
		return egressRoute{}, false, err
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		r := egressRoute{}
		metric := ""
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
			case "metric":
				if i+1 < len(fields) {
					metric = fields[i+1]
				}
			}
		}
		if metric == gapDenyMetric && r.dev != "" {
			return r, true, nil
		}
	}
	return egressRoute{}, false, nil
}

// exceptionHeld is the kernel's answer to "does this endpoint still have its
// gap exception". The kernel is the authority, not the process's own book: a
// DHCP change or a link bounce flushes every route through the old egress and
// leaves the in-memory record claiming a route that no longer exists. Where no
// kernel read is possible (dry-run, no iproute2, a read that failed) the
// record stands in, which is the pre-existing behaviour.
func (g *gapGuard) exceptionHeld(ctx context.Context, addr netip.Addr) bool {
	if g.dryRun || g.show == nil {
		return g.pinned[addr.String()]
	}
	_, held, err := g.kernelException(ctx, addr)
	if err != nil {
		return g.pinned[addr.String()]
	}
	return held
}

// repinEndpoints re-derives the endpoint exceptions from kernel truth before a
// redial. An uplink change (roaming, a renewed lease, a link bounce) makes the
// kernel flush every route through the old egress — the metric-9100 exception
// included, while the device-less blackhole halves survive — so without this
// walk each redial is swallowed by the guard's own blackhole for the whole
// reconnect budget. The egress is read from the main table's default (a route
// get would return the blackhole) and the exception is replaced when it is
// missing or points at a stale egress.
func (g *gapGuard) repinEndpoints(ctx context.Context) error {
	if g == nil || g.dryRun || len(g.pinnedAddrs) == 0 || g.show == nil {
		return nil
	}
	var errs []error
	for _, a := range g.pinnedAddrs {
		want, err := g.wantEgress(ctx, a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		have, held, kerr := g.kernelException(ctx, a)
		if kerr != nil {
			errs = append(errs, fmt.Errorf("up: gap coverage: exception lookup for %s: %w", a, kerr))
			continue
		}
		if held && have == want {
			continue // the kernel already holds exactly the exception the redial needs
		}
		apply, _ := endpointException(a, want)
		if err := g.run.apply(apply); err != nil {
			errs = append(errs, fmt.Errorf("up: %s: %w", shlexJoin(apply), err))
			continue
		}
		g.pinned[a.String()] = true
	}
	return errors.Join(errs...)
}

// warnf emits one gap-guard warning through the guard's writer.
func (g *gapGuard) warnf(format string, args ...any) {
	if g == nil || g.warn == nil {
		return
	}
	g.warn(format, args...)
}

// dialAddr is the address one attempt should dial: the conf endpoint while no
// gap coverage exists or nothing is known good, otherwise the last-known-good
// address carrying the conf's port. During the gap the deny halves swallow the
// resolver's own query, so a fresh resolution fails the attempt for a reason
// the coverage itself created; the last-known-good address is by construction
// the one the exception set keeps reachable.
func (g *gapGuard) dialAddr(addr string) string {
	if g == nil || !g.lastGood.IsValid() {
		return addr
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return net.JoinHostPort(g.lastGood.String(), port)
}

// dialPoolAddr is the pool-dial counterpart of dialAddr: every member's host
// is rewritten to the last-known-good address with its port preserved. A pool
// member that is not a host:port pair is left untouched.
func (g *gapGuard) dialPoolAddr(pool []string) []string {
	if g == nil || !g.lastGood.IsValid() || len(pool) == 0 {
		return pool
	}
	out := make([]string, len(pool))
	for i, m := range pool {
		_, port, err := net.SplitHostPort(m)
		if err != nil {
			out[i] = m
			continue
		}
		out[i] = net.JoinHostPort(g.lastGood.String(), port)
	}
	return out
}

// dialCompanion is the one line naming the address the dial attempt actually
// carries when it differs from the conf endpoint. It is additive — the
// pinned dialing line is unchanged.
func (g *gapGuard) dialCompanion(epAddr string, pool []string) string {
	if len(pool) > 0 {
		rw := g.dialPoolAddr(pool)
		if slices.Equal(rw, pool) {
			return ""
		}
		return fmt.Sprintf("up: gap coverage: dialing last-known-good %s for endpoint %s",
			strings.Join(rw, ","), strings.Join(pool, ","))
	}
	d := g.dialAddr(epAddr)
	if d == epAddr {
		return ""
	}
	return fmt.Sprintf("up: gap coverage: dialing last-known-good %s for endpoint %s", d, epAddr)
}

// installGapCoverage installs the endpoint exceptions first, then the deny
// entries no earlier call installed, so no moment exists in which the deny
// covers the endpoint before its exception is in place. addrs is filtered to
// the addresses the union of installed and requested coverage would swallow.
func (g *gapGuard) installGapCoverage(ctx context.Context, requested []netip.Prefix, addrs []netip.Addr) error {
	if len(requested) == 0 {
		return nil
	}
	carrying := append(append([]netip.Prefix{}, g.covered...), requested...)
	// Deduplicate: the resolved set and the socket-carried address often carry
	// the same host (a literal conf, or the address install just resolved),
	// and each would otherwise pin and probe twice.
	seen := map[string]bool{}
	for _, a := range addrs {
		if seen[a.String()] {
			continue
		}
		seen[a.String()] = true
		// The kernel answers whether the exception exists, not the process's
		// own record: a redial after an uplink change must re-pin an address
		// this guard installed hours ago and the kernel has since flushed.
		if !routeSetCarries(carrying, a) {
			continue
		}
		// A pre-existing exception (a hard-killed predecessor, or a stale
		// route flushed in place) is not adopted on existence alone: it is
		// validated against the current egress — the same question the re-pin
		// asks — and only then adopted. Adopting a stale route, with no undo
		// entry for it, leaves the first dial on a dead uplink and strands the
		// route after a clean exit.
		want, wantErr := g.wantEgress(ctx, a)
		if wantErr == nil {
			have, held, kerr := g.kernelException(ctx, a)
			if kerr == nil && held && have == want && !g.pinned[a.String()] {
				// Adopt: the route is already exactly what this egress needs,
				// but the process will rely on it — push its undo.
				g.logGapLine("up: gap coverage: adopting pre-existing exception for %s via %s dev %s", a.String(), have.via, have.dev)
				_, del := endpointException(a, have)
				g.stack.Push(del)
				g.pinned[a.String()] = true
				g.pinnedAddrs = append(g.pinnedAddrs, a)
				if !g.lastGood.IsValid() {
					g.lastGood = a
				}
				continue
			}
			if kerr == nil && held && !g.pinned[a.String()] {
				// The exception exists but is stale: replace it.
				apply, _ := endpointException(a, want)
				if err := g.run.apply(apply); err != nil {
					return fmt.Errorf("up: %s: %w", shlexJoin(apply), err)
				}
				g.logGapLine("up: gap coverage: replacing stale exception for %s (was via %s dev %s)", a.String(), have.via, have.dev)
				_, del := endpointException(a, want)
				g.stack.Push(del)
				g.pinned[a.String()] = true
				g.pinnedAddrs = append(g.pinnedAddrs, a)
				if !g.lastGood.IsValid() {
					g.lastGood = a
				}
				continue
			}
		}
		if g.exceptionHeld(ctx, a) {
			// No kernel answer to compare (dry-run, no iproute2, an unreadable
			// main table): the in-memory record stands, as before.
			continue
		}
		if err := g.pinEndpoint(ctx, a); err != nil {
			return err
		}
		if !g.pinned[a.String()] {
			g.pinnedAddrs = append(g.pinnedAddrs, a)
		}
		g.pinned[a.String()] = true
		// The address install resolved and just exception-pinned is the one the
		// gap can dial without asking a resolver the gap itself blackholed.
		if !g.lastGood.IsValid() {
			g.lastGood = a
		}
	}
	var cmds []netcmd
	var added []netip.Prefix
	for _, p := range requested {
		if g.denied[p.String()] {
			continue
		}
		cmds = append(cmds, gapDenyCmd(p))
		added = append(added, p)
	}
	if err := applyPlan(g.run, g.stack, cmds); err != nil {
		return err
	}
	for _, p := range added {
		g.denied[p.String()] = true
	}
	g.covered = append(g.covered, added...)
	return nil
}

// install puts the conf's IPv4 protected prefixes under coverage before the
// first dial, pinning every covered endpoint address the deny would otherwise
// swallow. IPv6 is deliberately absent here: a v6 policy the record never
// delivers is a refused configuration (the session checks it before any
// command runs), so the only runs that can legitimately hold v6 deny coverage
// are ones whose record actually delivered a v6 assignment — and that
// coverage arrives with the session's own routes through ensureSession.
// Keying the retained v6 deny on delivery rather than on the request keeps
// the gap guard and the session validation stating the same family rule.
func (g *gapGuard) install(ctx context.Context, allowed4 []netip.Prefix, endpointHost string) error {
	requested := expandGapCoverage(allowed4)
	if len(requested) == 0 {
		return nil
	}
	addrs, err := g.endpointAddrs(ctx, endpointHost)
	if err != nil {
		return err
	}
	return g.installGapCoverage(ctx, requested, addrs)
}

// ensureSession widens coverage to the route set one session actually applied
// — the fallback prefixes a conf with no AllowedIPs derives from the server's
// record, and the IPv6 denies that follow the record's IPv6 delivery — and
// pins the endpoint's resolved legs that the widened coverage would swallow:
// every address the endpoint host resolves to (a dual-stack name gets its v4
// AND its v6 leg pinned, each in its own family), plus the address this
// session's socket actually carried, which covers a DNS endpoint whose
// resolution changed between sessions. Already installed coverage and pins
// are skipped, so the common path adds no commands. A resolver failure here
// degrades to the socket-carried address alone rather than ending a healthy
// session: previously pinned legs stay pinned, and the redial's own dial
// resolution is the authority that fails if DNS is truly down.
// The failure mode is deliberately a warning at the call site, not a terminal
// end: the session continues, and the next attempt re-runs the widen — the
// coverage is monotonic (installed denies are kept, pinned addresses stay
// pinned), so retrying cannot double-install.
func (g *gapGuard) ensureSession(ctx context.Context, routes4, routes6 []netip.Prefix, endpointIP, endpointHost string) error {
	requested := expandGapCoverage(routes4, routes6)
	if len(requested) == 0 {
		return nil
	}
	addrs, err := g.endpointAddrs(ctx, endpointHost)
	if err != nil {
		g.warnf("up: gap coverage: endpoint %q unresolved (%v): pinning the session's socket address only\n", endpointHost, err)
		addrs = nil
	}
	if a, err := netip.ParseAddr(endpointIP); err == nil {
		a = a.Unmap()
		// Unmapped, so a v4-mapped socket address is pinned as the v4 /32
		// the v4 coverage carries, exactly like the session's own guard.
		addrs = append(addrs, a)
		// The address this session actually dialled is the last-known-good one
		// the gap dials from: it is the one the exception set definitely holds.
		g.lastGood = a
	} else if endpointIP != "" {
		g.warnf("up: gap coverage: session socket address %q unparseable (%v): pinning endpoint resolution only\n", endpointIP, err)
	}
	return g.installGapCoverage(ctx, requested, addrs)
}

// upClient runs the conf-path client flow. The seams let the tests pin the
// applied-command sequence without root: run is the netconf runner, openDev
// the device opener, and resolveEgress the egress lookup (nil selects the
// production lookup). dryRun opens no device, runs no command beyond the
// handshake against the daemon, runs no hook, and mutates nothing.
//
// The [Tunnel] Reconnect budget (--reconnect through the reconciled
// flags) drives the loop below. With it off — the default — the loop runs
// exactly one session and returns its error unchanged, byte-identically to
// every run without the feature. With it on, a session the
// trigger table calls reconnectable is torn down (per-session LIFO undo), re-dialled, and
// fully re-established from the NEW session's own network-info record:
// addresses, MTU, routes, and the endpoint guard of each attempt come from
// that attempt's assignment, never one kept from the previous session.
func upClient(ctx context.Context, cc *clientConf, stdout, stderr io.Writer,
	run netconfRunner, openDev func(string) (tunDevice, error),
	resolveEgress egressResolver, dryRun bool) (retErr error) {

	warnPolicyDowngrade(cc.Shared.Policy, cc.ExplicitPolicy, stderr)
	rp := newReconnectPolicy(cc.Shared.Reconnect, stderr)
	loop := newReconnectLoop(ctx, rp, cc.Auth.ClientID, stderr)
	ep := cc.Endpoint
	var pool []string
	if ep.Ports != "" {
		p, err := tunnel.ParsePortPool(ep.Host, ep.Ports)
		if err != nil {
			return err
		}
		pool = p
	} else if ep.Addr == "" {
		return fmt.Errorf("burrow: up requires an Endpoint or a Ports pool")
	}

	// The identity file is read before the socket opens: a missing or
	// malformed identity is a parse-stage failure (step 1 of the contract).
	// The private-seed audit runs on the same file right here (the caller's
	// audit and this one both happen before anything dials) so the bytes the
	// loader parses are exactly the bytes the governance verdict saw.
	_, audited, refusal := conf.PrivateSeedAuditBytes(os.Geteuid() == 0, cc.Auth.IdentityFile)
	if refusal != nil {
		return refusal
	}
	identitySeed, ok := audited[cc.Auth.IdentityFile]
	if !ok {
		return fmt.Errorf("read identity-file: %w", fs.ErrNotExist)
	}
	if len(identitySeed) != ed25519.SeedSize {
		return fmt.Errorf("burrow: --identity-file must hold exactly %d bytes, got %d", ed25519.SeedSize, len(identitySeed))
	}
	// Refuse a degenerate client identity (identity element / all-zero)
	// at load: its key would accept forged signatures.
	if err := auth.ValidatePublicKey(ed25519.NewKeyFromSeed(identitySeed).Public().(ed25519.PublicKey)); err != nil {
		return fmt.Errorf("burrow: identity-file %s: %w", cc.Auth.IdentityFile, err)
	}
	// The conf path always pins the server identity: [Server].ServerKey is a
	// required key, so this pin is always present and every session is verified.
	_, auditedPin, refusal := conf.TrustAnchorAuditBytes(os.Geteuid() == 0, cc.Auth.ServerKey)
	if refusal != nil {
		return refusal
	}
	pinBytes, ok := auditedPin[cc.Auth.ServerKey]
	if !ok {
		return fmt.Errorf("server public key file %s: %w", cc.Auth.ServerKey, fs.ErrNotExist)
	}
	serverPublicKey, err := loadServerPublicKeyBytes(cc.Auth.ServerKey, pinBytes)
	if err != nil {
		return err
	}

	if resolveEgress == nil {
		resolveEgress = defaultEgress
	}

	// While a reconnect budget is enabled, deny coverage for the protected
	// prefixes is retained for the WHOLE loop, outside every per-session
	// teardown: a session end deletes the device and every route on it, and
	// until the next session's routes land the physical default would carry
	// traffic in the clear. The coverage is installed before the first dial
	// (so the pre-first-session window is covered too), survives each session
	// undo untouched, and is removed only when the loop truly ends. One-shot
	// runs keep their historical command list untouched.
	var gap *gapGuard
	if rp.Enabled() {
		gap = newGapGuard(run, resolveEgress, dryRun)
		gap.SetStderr(stderr)
		defer func() {
			if failed, _ := gap.stack.Undo(); failed > 0 {
				_, _ = fmt.Fprintf(stderr, "up: gap coverage undo incomplete: %d command(s) failed\n", failed)
				if retErr == nil {
					retErr = fmt.Errorf("up: gap coverage undo incomplete: %d command(s) failed", failed)
				}
			}
		}()
		endpointName := ep.Host
		if endpointName == "" {
			endpointName = ep.Addr
		}
		if err := gap.install(ctx, cc.AllowedIPs, endpointName); err != nil {
			return err
		}
	}

	attempt := 0
	for {
		// Before every redial (never the first session): re-derive the
		// endpoint exception from the kernel and replace it when missing or
		// stale. An uplink change flushes the route and the in-memory record
		// would keep claiming it — every redial would then be swallowed by
		// the gap's own blackhole until the budget ran out. A re-pin failure
		// is logged and does not stop the dial: the dial itself is the honest
		// failure signal and the attempt carries it.
		if attempt > 0 && gap != nil {
			if err := gap.repinEndpoints(ctx); err != nil {
				_, _ = fmt.Fprintf(stderr, "up: gap coverage: redial re-pin: %v\n", err)
			}
		}
		out := upClientSession(loop, ctx, cc, ep, pool, identitySeed, serverPublicKey,
			run, openDev, resolveEgress, gap, dryRun, stdout, stderr)
		attempt++
		endErr, retry := loop.AfterSession(out)
		if !retry {
			return endErr
		}
		// The loop already logged the scheduled attempt and waited out its
		// ctx-bounded delay; this iteration runs the full fresh session.
	}
}

// upClientSession runs exactly one conf-path client session — dial, auth,
// tunnel handshake, network-info record, device plan, lifecycle, packet
// plane — and reports how it ended in the terms the reconnect trigger table
// reads. Every log line, applied command, and error is what the same code
// produced before the reconnect loop existed; the sessionOutcome records the stage as the steps
// run, so no pinned message is re-worded. The deferred per-session teardown is
// the one-shot teardown (down hook, LIFO undo walk, link down,
// device close) scoped to the session that registered it, which is also the
// rebuild requirement: the undo completes before the loop re-dials.
func upClientSession(loop *reconnectLoop, ctx context.Context, cc *clientConf, ep *endpointFlags,
	pool []string, identitySeed, serverPublicKey []byte, run netconfRunner,
	openDev func(string) (tunDevice, error), resolveEgress egressResolver,
	gap *gapGuard, dryRun bool, stdout, stderr io.Writer) (out sessionOutcome) {
	// An operator signal outranks every other end observation:
	// this path's process context is cancelled only by SIGINT/SIGTERM.
	defer func() { out.Signal = ctx.Err() != nil }()

	// Step 2: dial and run the v2 handshake with plane=packet. The session
	// keeps the caller's context; only a pool attempt is bounded by the dial
	// timeout, exactly like the flag path. The conf's endpoint string is
	// replaced by the last-known-good address while the gap coverage is
	// retained: during the gap the retained deny swallows the resolver's own
	// query, and these are the one addresses the guard's exceptions keep
	// reachable.
	out.Stage = stageDial
	if line := gap.dialCompanion(ep.Addr, pool); line != "" {
		_, _ = fmt.Fprintln(stderr, line)
	}
	nc, err := dialUpConn(ctx, cc.Shared.Net, gap.dialAddr(ep.Addr), cc.Shared.DialTimeout, gap.dialPoolAddr(pool))
	if err != nil {
		out.Err = err
		return out
	}
	// The conf format carries no auth-timeout key, so an unset (zero) value
	// takes the flag default rather than "disabled", matching the flags.
	authTimeout := cc.Shared.AuthTimeout
	if authTimeout == 0 {
		authTimeout = upAuthTimeout
	}
	out.Stage = stageAuth
	sess, err := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
		ClientID:        cc.Auth.ClientID,
		PrivateKeySeed:  identitySeed,
		Timeout:         authTimeout,
		Mode:            "packet",
		ServerPublicKey: serverPublicKey,
	})
	if err != nil {
		_ = nc.Close()
		out.Err = fmt.Errorf("auth: %w", err)
		return out
	}
	// The conf path always pins, so this reports verified; the same exact line
	// form is shared with the flag path (one line per session, fingerprint only).
	clientIdentityLog(stderr, sess)
	out.Stage = stageDial
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), cc.Shared.Policy, sess.Seed, true)
	auth.Zeroize(sess)
	if err != nil {
		_ = nc.Close()
		out.Err = err
		return out
	}
	// The session's own close, in the position the pre-reconnect function-level
	// defer held: after the pumps and classification, once per session.
	defer closeLogged(c, stderr)
	c.SetReadTimeout(cc.Shared.ReadTimeout)
	c.SetWriteTimeout(cc.Shared.WriteTimeout)

	// Start the cancellation path before Handshake so a signal can
	// force-close the transport and unblock a stuck handshake. stop is deferred
	// with this session's own teardown so the watcher ends with the session:
	// a reconnect loop's process context is not cancelled between attempts, so
	// a watcher that only watches ctx leaks one goroutine per attempt.
	stopCancel := closeTransportOnContext(ctx, c)
	defer stopCancel()

	if len(pool) > 0 {
		selected := ""
		if ra := c.RemoteAddr(); ra != nil {
			selected = ra.String()
		}
		_, _ = fmt.Fprintf(stderr, "dialing pool %s [tcp] selected %s policy=%s auth=mlkem-1024 client=%s\n",
			strings.Join(pool, ","), selected, cc.Shared.Policy, cc.Auth.ClientID)
	} else {
		_, _ = fmt.Fprintf(stderr, "dialing %s [%s] policy=%s auth=mlkem-1024 client=%s\n",
			ep.Addr, cc.Shared.Net, cc.Shared.Policy, cc.Auth.ClientID)
	}
	if err := c.Handshake(); err != nil {
		if ctx.Err() != nil {
			return out // a signal during the handshake is a clean local close
		}
		out.Err = fmt.Errorf("handshake: %w", err)
		return out
	}
	c.SetSeed(nil)
	if err := c.SetRekeyBinder(composeRekeyBinder(sess.ServerKeyFingerprint, sess.ClientID, sess.Mode)); err != nil {
		out.Stage = stageLocal
		out.Err = fmt.Errorf("rekey binder: %w", err)
		return out
	}

	// Step 3: read and validate the network-info record, then resolve the
	// device configuration from it. Reconnect: every session configures itself
	// from the record its own server just wrote.
	out.Stage = stageRecord
	rec, err := decodeNetinfo(c)
	if err != nil {
		out.Err = err
		return out
	}
	out.Stage = stageLocal
	prefixStr := "none"
	if rec.Prefix > 0 {
		prefixStr = strconv.Itoa(rec.Prefix)
	}
	_, _ = fmt.Fprint(stderr, formatNetinfoLine(cc.Auth.ClientID, rec))

	assigned := rec.TunIP
	if cc.AddressSet && cc.Address.Compare(assigned) != 0 {
		out.Err = fmt.Errorf("address mismatch: conf %s, server assigned %s", cc.Address, assigned)
		return out
	}
	// The v6 mismatch rules, evaluated before any command runs (this is above
	// the egress probe and the apply plan). conf Address6 set but the record
	// carries no v6 assignment fails closed (no silent v6-off); a set-but-
	// different assignment uses the same message shape as v4. A record that
	// carries v6 while the conf is silent applies v6 anyway (server knows best).
	if cc.Address6Set {
		if !rec.Tun6.IsValid() {
			out.Err = fmt.Errorf("up: conf sets Address6 but server assigned no IPv6")
			return out
		}
		if cc.Address6.Compare(rec.Tun6) != 0 {
			out.Err = fmt.Errorf("address mismatch: conf %s, server assigned %s", cc.Address6, rec.Tun6)
			return out
		}
	}
	// An explicit AllowedIPs6 is a v6 policy promise, and the whole v6 block
	// — those routes included — runs only when the record carries an IPv6
	// assignment. The same record with no v6 would therefore apply none of the
	// promised routes in silence and leave every v6 flow on the physical
	// default in cleartext. Fail closed on the same pre-command boundary as
	// Address6: nothing has run yet here, so the refusal mutates nothing.
	if cc.AllowedIPs6 != nil && !rec.Tun6.IsValid() {
		out.Err = fmt.Errorf("up: conf sets AllowedIPs6 but server assigned no IPv6")
		return out
	}
	mtu := rec.Mtu
	maxMTU := tunnel.MaxFrame - c.Overhead() - 2 // the packet codec's 2-byte length prefix
	if mtu > maxMTU {
		out.Err = fmt.Errorf("burrow: assigned mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
			mtu, maxMTU, cc.Shared.Policy, tunnel.MaxFrame, c.Overhead())
		return out
	}
	// The record's MTU is the MTU this client is about to put on its own
	// device, so the floors the server applies to its device apply here too,
	// and they land before the first command runs: an IPv6 assignment on a
	// device whose MTU is under the IPv6 minimum loses that address in the
	// kernel (the client would report a v6 address it does not have), and an
	// MTU under the IPv4 link minimum is not a link MTU at all. Refusing here
	// means the client exits non-zero with the cause instead of quietly coming
	// up with half the assignment applied.
	if err := validateDeviceMTU(rec.Mtu, rec.Tun6.IsValid()); err != nil {
		out.Err = fmt.Errorf("up: server-assigned device MTU is unusable: %w", err)
		return out
	}
	routes := cc.AllowedIPs
	if routes == nil {
		bits := 32
		if rec.Prefix > 0 {
			bits = rec.Prefix
		}
		// PrefixFrom keeps the host bits it is handed, so the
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

	// The endpoint address the default-route guard pins a /32 for:
	// the address the session socket ACTUALLY carries —
	// c.RemoteAddr() — not the conf string: a port pool dials a selected
	// port and a DNS endpoint resolves, and the /32 must name the address
	// the kernel routes the transport to, in the family the socket really
	// uses. Without a host:port remote address (a unix-domain transport) the
	// historic conf-string rule applies unchanged.
	endpoint := ep.Addr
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
	// The route guard fires whenever a route this client is about to
	// install would carry the endpoint into the tunnel — not only for the
	// literal 0.0.0.0/0. A split default (0.0.0.0/1 plus 128.0.0.0/1, the
	// wg-quick idiom for "everything except the LAN") covers every IPv4 address
	// while never naming 0.0.0.0/0, so a literal-only check let the tunnel
	// route its own uplink into itself. The guard is then emitted per address
	// family from the parsed socket address: the v4 guard fires exactly when
	// the endpoint HAS an IPv4 the v4 routes would carry, so a v6 endpoint
	// under a v4 default ships no v4 pin at all — an IPv6 address formatted
	// "/32" is a v6 network route the kernel happily installs through the
	// physical egress, a slice of v6 space (possibly the whole assignment)
	// bypassing the tunnel and outranking its default. A DNS endpoint has no
	// literal to test containment against, so there the literal default stays
	// the only trigger and the conf host is resolved as the kernel resolves
	// it (unchanged behaviour, and unchanged refusal of a non host:port
	// endpoint).
	ep4, ep6 := endpointFamilies(endpointIP)
	literalEndpoint := ep4.IsValid() || ep6.IsValid()
	needsGuard := (ep4.IsValid() && (needsDefault || routeSetCarries(routes, ep4))) ||
		(!literalEndpoint && needsDefault)
	if needsGuard && herr != nil {
		out.Err = fmt.Errorf("up: endpoint %q is not host:port", endpoint)
		return out
	}
	// guard4 is the address the v4 guard probes and pins: the parsed,
	// unmapped IPv4 when the endpoint is an IP literal (an IPv4-mapped v6
	// literal is an IPv4 endpoint wearing v6 syntax and must be formatted
	// as v4), and the conf host only where no address exists to parse.
	guard4 := endpointIP
	if ep4.IsValid() {
		guard4 = ep4.String()
	}

	// Device name: the conf name in dry-run (no device opens), the opened
	// device's name in the live path.
	name := cc.Tun.Name

	// Step 4: resolve the pre-session egress before the device opens, for every
	// route set that needs the endpoint pinned. The probe goes through the
	// runner so it is logged (and printed in dry-run); the value comes from the
	// resolver, which is never called in dry-run: no command runs there, so the
	// placeholder stands in.
	var egress egressRoute
	if needsGuard {
		host := guard4
		if err := run.apply([]string{"ip", "-o", "route", "get", host}); err != nil {
			out.Err = fmt.Errorf("up: egress lookup for %s failed: %w", host, err)
			return out
		}
		if dryRun {
			egress = egressRoute{dev: dryRunEgressPlaceholder}
		} else {
			var rerr error
			egress, rerr = resolveEgress(ctx, host)
			if rerr != nil {
				out.Err = rerr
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
		// Reproduce the kernel's next hop when the endpoint is
		// off-link; without the via the /32 lands as on-link and the
		// transport loses its route out of the tunnel.
		apply := []string{"ip", "route", "replace", guard4 + "/32"}
		undo := []string{"ip", "route", "del", guard4 + "/32"}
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
		// or the endpoint's own traffic is already inside the tunnel.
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
		for _, half := range []string{defaultHalf4Low, defaultHalf4High} {
			plan = append(plan, netcmd{
				apply: []string{"ip", "route", "add", half, "dev", name},
				undo:  []string{"ip", "route", "del", half, "dev", name},
			})
		}
	}

	// The IPv6 block, appended after the v4 plan and run
	// only when the record carries a v6 assignment. The client address is a
	// point-to-point /128 (the network is routed, not on-link), mirroring the
	// v4 /32. routes6 is AllowedIPs6, or — when unset — the assigned address at
	// the server's prefix6 (or /128 when prefix6 == 0), mirroring the v4
	// fallback. A v6 default route (::/0 in routes6) is guarded like v4 only
	// when the endpoint is an IPv6 literal (pin the endpoint /128 via the
	// pre-session v6 egress before the default); a v4 or name endpoint applies
	// the v6 default unguarded (the v4 guard already keeps that path out of the
	// tunnel — a documented limitation, not silent breakage).
	needsDefault6 := false
	var sessionRoutes6 []netip.Prefix
	if rec.Tun6.IsValid() {
		routes6 := cc.AllowedIPs6
		if routes6 == nil {
			bits6 := 128
			if rec.Prefix6 > 0 {
				bits6 = rec.Prefix6
			}
			// v6 mirror of the v4 fallback: masked, so the emitted prefix
			// is the network the assignment belongs to and not the host address
			// with a prefix length glued onto it.
			routes6 = []netip.Prefix{netip.PrefixFrom(rec.Tun6, bits6).Masked()}
		}
		tun6CIDR := rec.Tun6.String() + "/128"
		plan = append(plan, netcmd{
			apply: []string{"ip", "-6", "addr", "add", tun6CIDR, "dev", name},
			undo:  []string{"ip", "-6", "addr", "del", tun6CIDR, "dev", name},
		})
		sessionRoutes6 = routes6
		for _, p := range routes6 {
			if p.String() == defaultRoute6CIDR {
				needsDefault6 = true
				break
			}
		}
		// v6 mirror of the v4 guard: pin the endpoint /128 whenever a v6
		// route would carry a v6 endpoint into the tunnel (::/0 included). A v4
		// or name endpoint keeps today's behaviour — the v6 default applies
		// unguarded, the documented limitation, because the v4 guard already
		// keeps that path out of the tunnel.
		needsGuard6 := ep6.IsValid() && (needsDefault6 || routeSetCarries(routes6, ep6))
		pinEndpoint6 := func(dst []netcmd) ([]netcmd, error) {
			// The probe is logged through the runner (and printed in dry-run);
			// keeping it a plan step holds it just ahead of the pinned /128. The
			// egress value itself comes from the resolver, never called in
			// dry-run, where the placeholder stands in. The pin is formatted
			// from the parsed, unmapped IPv6 — the same rule the v4 guard
			// follows — so the command line is canonical whatever syntax the
			// conf used.
			guard6 := ep6.String()
			dst = append(dst, netcmd{
				apply: []string{"ip", "-6", "-o", "route", "get", guard6},
			})
			egress6 := egressRoute{dev: dryRunEgressPlaceholder}
			if !dryRun {
				var rerr error
				egress6, rerr = resolveEgress(ctx, guard6)
				if rerr != nil {
					return nil, rerr
				}
			}
			apply := []string{"ip", "-6", "route", "replace", guard6 + "/128"}
			undo := []string{"ip", "-6", "route", "del", guard6 + "/128"}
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
					out.Err = perr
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
					out.Err = perr
					return out
				}
				plan = next
			}
			for _, half := range []string{defaultHalf6Low, defaultHalf6High} {
				plan = append(plan, netcmd{
					apply: []string{"ip", "-6", "route", "add", half, "dev", name},
					undo:  []string{"ip", "-6", "route", "del", half, "dev", name},
				})
			}
		}
	}

	// The endpoint host the retained coverage resolves and pins (the same
	// derivation the pre-dial install uses).
	endpointHost := ep.Host
	if endpointHost == "" {
		endpointHost = ep.Addr
	}

	if dryRun {
		summary := fmt.Sprintf("up[dry-run]: tun=%s address=%s/32 mtu=%d prefix=%s routes=%s",
			name, assigned, mtu, prefixStr, strings.Join(routeStrs, ","))
		if rec.Tun6.IsValid() {
			prefix6 := "none"
			if rec.Prefix6 > 0 {
				prefix6 = strconv.Itoa(rec.Prefix6)
			}
			summary += fmt.Sprintf(" ip6=%s prefix6=%s", rec.Tun6.String(), prefix6)
		}
		_, _ = fmt.Fprintln(stdout, summary)
		printDryRunPlan(stdout, plan)
		// The preview completes the picture the live path will retain: the
		// coverage this session's record-driven routes widen. IPv6 denies
		// appear here precisely because this session's record delivered
		// IPv6 — the same rule that put them off the pre-dial install.
		if gap != nil {
			if gerr := gap.ensureSession(ctx, routes, sessionRoutes6, endpointIP, endpointHost); gerr != nil {
				// A mid-session widen failure is a degradation, not a death:
				// one named warning, the session continues, and the next attempt
				// retries the widen (coverage is monotonic).
				_, _ = fmt.Fprintf(stderr, "up: gap coverage: session widen: %v\n", gerr)
			}
		}
		return out // clean: dry-run ends 0 with its pinned lines unchanged
	}

	// Step 5: open the device, then register the per-session LIFO teardown
	// (step 9) before anything can fail: DownCmd first, then the undo walk
	// (route del per added route in reverse, addr del), then ip link set
	// down last, then device close. Teardown errors are logged by the
	// runner and the hook logger and never fatal. The DownCmd hook runs only
	// when the UpCmd phase was reached and succeeded, matching the
	// single-session semantics. Reconnect: this teardown is also the
	// rollback — the dead
	// session's undo walk completes here, before the loop's next dial, and
	// the next session reopens the device and reconfigures it from its own
	// fresh record.
	dev, err := openDevice(ctx, openDev, cc.Tun.Name, gap != nil)
	if err != nil {
		out.Err = err
		return out
	}
	name = dev.Name()
	// setupDone records that the up/setup phase was reached AND completed:
	// the plan applied and, when configured, --up-cmd succeeded. --down-cmd
	// is the counterpart of that phase and runs only after it:
	// a setup that failed partway (say the first ip command) never reached
	// the phase, and running the down hook for it tore down state the
	// operator's script had never brought up.
	setupDone := false
	undoWalk := newUndoStack(run)
	// The endpoint pin is a route on the physical egress: if an uplink change
	// (or an external down) flushes it before teardown, ESRCH on its delete is
	// the achieved state, not a failure. Only the physical-egress pin is
	// exempt — live-TUN addr/route ops and link ops still count.
	if needsGuard {
		undoWalk.SetPhysicalEgress(egress.dev)
	}
	// The endpoint pin's next hop is dropped by the policy table's local/
	// connected shape: install the same pin inside the table that served the
	// lookup, so the endpoint resolution — and the next redial — goes
	// through it. A failure degrades to the on-link pin and the warning.
	if needsGuard && !dryRun && egress.table != "" && egress.table != "main" {
		_ = installPolicyTablePin(run, undoWalk, guard4, egress, stderr)
	}
	var lc *clientLifecycle
	var cancelSession context.CancelFunc
	defer func() {
		// The same order the pre-reconnect defers held at return: lifecycle
		// stop, session cancel, down hook, undo walk, link down, device close.
		if lc != nil {
			lc.Stop()
		}
		if cancelSession != nil {
			cancelSession()
		}
		if cc.Tun.DownCmd != "" && setupDone {
			// The link still exists here — the forwarder only
			// stopped packet I/O — so the hook sees the live interface, and
			// the undo walk below deletes real routes rather than the ghost
			// of an interface closed at pump end.
			_ = runHook(stderr, "down", cc.Tun.DownCmd, name)
		}
		before := out.Err
		undoTeardown(stderr, undoWalk, &out.Err)
		if before == nil && out.Err != nil {
			// A teardown that could not finish is a local, operator-visible
			// failure: never retried, exactly as a one-shot up treated it.
			out.Stage = stageLocal
		}
		// Teardown failures are logged, and when the session itself ended
		// cleanly they reach the exit status as the session's cause — a
		// successful session whose teardown could not finish must not exit
		// 0 silently. A session that already failed keeps its own cause:
		// the last cause is the session's failure, not the cleanup's.
		if err := linkDown(run, name); err != nil {
			_, _ = fmt.Fprintf(stderr, "up: link down: err=%v\n", err)
			// The interface is already gone — the same class the undo walk
			// treats as benign (the device deletes the link at close) — so
			// the link-down answer is neither a failure nor a cause. Any
			// other link-down error on a clean session must reach the exit.
			if !linkNotPresent(err) && out.Err == nil {
				out.Err = fmt.Errorf("up: link down: %w", err)
				out.Stage = stageLocal
			}
		}
		if cerr := dev.Close(); cerr != nil { // a dropped close error surfaces
			_, _ = fmt.Fprintf(stderr, "up: tun close: err=%v\n", cerr)
			if out.Err == nil {
				out.Err = fmt.Errorf("up: tun close: %w", cerr)
				out.Stage = stageLocal
			}
		}
	}()

	if err := applyPlan(run, undoWalk, plan); err != nil {
		out.Err = err
		return out
	}

	// The halves beat a pre-existing default on prefix length in theory; the
	// probe confirms it in fact. A lost selection is a half-applied tunnel
	// that silently carries nothing, so it aborts the session through the same
	// deferred teardown — nothing is left applied, and the run ends non-zero.
	if needsDefault || needsDefault6 {
		if verr := verifyDefaultSelection(ctx, resolveEgress, name, needsDefault, needsDefault6); verr != nil {
			out.Err = verr
			return out
		}
	}

	// Retained deny coverage widens to what THIS session actually routed (the
	// fallback prefixes a conf without AllowedIPs derives from the record) and
	// re-pins the address this session's socket carries, so the gap after this
	// session is covered even when conf-level coverage was empty or the DNS
	// endpoint resolved elsewhere.
	if gap != nil {
		if gerr := gap.ensureSession(ctx, routes, sessionRoutes6, endpointIP, endpointHost); gerr != nil {
			// A mid-session widen failure is a degradation, not a death:
			// one named warning, the session continues, and the next attempt
			// retries the widen (coverage is monotonic).
			_, _ = fmt.Fprintf(stderr, "up: gap coverage: session widen: %v\n", gerr)
		}
	}

	// Step 7: the UpCmd hook after the device state is applied and before
	// traffic; a failure unwinds through the deferred teardown.
	if cc.Tun.UpCmd != "" {
		if err := runHook(stderr, "up", cc.Tun.UpCmd, name); err != nil {
			out.Err = err
			return out
		}
	}
	setupDone = true

	// Step 8: the client lifecycle and the packet forwarder, to
	// session end. The lifecycle's recorded reason classifies the exit:
	// a rekey failure or liveness timeout ends non-zero naming the reason,
	// truncation ends non-zero with state=truncated, and a clean end — or a
	// user cancel whose transport teardown races the forwarder — ends 0.
	sctx, cancel := context.WithCancel(ctx)
	cancelSession = cancel
	lc = startClientLifecycle(sctx, cancelSession, c, cc.Life, cc.Auth.ClientID, stderr)

	// The session is active the moment its device is configured from THIS
	// session's record and its plane is about to run: the pinned reconnect ok
	// line reports the addresses of this record, never ones kept from a
	// previous session.
	loop.Active(rec)
	out.Stage = stageSession
	st := packet.NewStream(c)
	st.SetMTU(mtu)
	// The forwarder's close stops packet I/O but keeps the link
	// (ioStopCloser), so the session teardown can run --down-cmd and the
	// route/address undo against a live interface before the device close
	// destroys it.
	ferr := packet.ForwardClient(sctx, ioStopCloser{TunDevice: dev}, st)
	out.Err = clientSessionEnd(cc.Auth.ClientID, lc.Reason(), sctx.Err(), ferr, stderr)
	out.Reason = lc.Reason()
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

	warnPolicyDowngrade(sc.Shared.Policy, sc.ExplicitPolicy, stderr)
	ep := sc.Endpoint
	var pool []string
	if ep.Ports != "" {
		p, err := tunnel.ParsePortPool(ep.Host, ep.Ports)
		if err != nil {
			return err
		}
		pool = p
	} else if ep.Addr == "" {
		return fmt.Errorf("burrow: up requires a Listen address or a Ports pool")
	}

	// The key ring loads before any bind or mutation: a missing or
	// unreadable file must not leave a configured device behind. The hash is of
	// the raw bytes that were accepted, which is what the status document
	// reports. Governance runs at this point of use: the conf-load audit
	// covered the conf file and the server identity seed; the ring the daemon
	// authenticates clients against is audited here, where its bytes are
	// trusted.
	warns, audited, refusal := conf.TrustAnchorAuditBytes(os.Geteuid() == 0, sc.Auth.ClientKeyFile)
	if refusal != nil {
		return refusal
	}
	lw := runner.NewLockedWriter(stderr)
	for _, w := range warns {
		_, _ = fmt.Fprintln(lw, w)
	}
	ringBytes, ok := audited[sc.Auth.ClientKeyFile]
	if !ok {
		return fmt.Errorf("auth: read key ring: %w", fs.ErrNotExist)
	}
	keyRing, ringSHA, err := loadKeyRingHashedBytes(sc.Auth.ClientKeyFile, ringBytes)
	if err != nil {
		return err
	}
	if err := requireRingTunIPs(keyRing, "up"); err != nil {
		return err
	}
	// The same pre-device gate the flag-path daemon and every key-ring reload
	// runs, before the dry-run preview and before the device is opened: the
	// device MTU must be usable with the families the device configures, and
	// every client's pinned assignment must be deliverable through a device
	// that owns the conf [Interface].Address and [Interface].Address6 hosts.
	// A daemon that started anyway would advertise an MTU the kernel refuses
	// (or an IPv6 address it silently loses) and hand one client a record whose
	// address is the device's own.
	if err := checkAssignments(keyRing, sc.Mtu, sc.Address6Set, sc.Address.Addr(), sc.Address6.Addr()); err != nil {
		return err
	}

	// The server identity seed loads before any bind or mutation, like the key
	// ring: a missing or malformed [Daemon].ServerKeyFile must not leave a
	// configured device behind. The fingerprint is identity, not secret, so it
	// is logged once here; the seed itself never appears.
	_, auditedSeed, refusal := conf.PrivateSeedAuditBytes(os.Geteuid() == 0, sc.Auth.ServerKeyFile)
	if refusal != nil {
		return refusal
	}
	seedBytes, ok := auditedSeed[sc.Auth.ServerKeyFile]
	if !ok {
		return fmt.Errorf("server key file %s: %w", sc.Auth.ServerKeyFile, fs.ErrNotExist)
	}
	serverKeySeed, serverPub, err := loadServerKeySeedBytes(sc.Auth.ServerKeyFile, seedBytes)
	if err != nil {
		return err
	}
	serverKeyFingerprint := auth.IdentityFingerprint(serverPub)
	_, _ = fmt.Fprintf(stderr, "daemon server-key fingerprint=%s\n", serverKeyFingerprint)

	addrStr := sc.Address.String()
	// addr6Str is the v6 device CIDR the server applies ("" when Address6 is
	// absent, leaving the v4-only plan byte-identical to the pre-v6 plan). prefix6
	// is its prefix length, carried into every v6-bearing session record.
	addr6Str := ""
	prefix6 := 0
	if sc.Address6Set {
		addr6Str = sc.Address6.String()
		prefix6 = sc.Address6.Bits()
	}
	if dryRun {
		_, _ = fmt.Fprintf(stdout, "up[dry-run]: tun=%s address=%s mtu=%d\n", sc.Tun.Name, addrStr, sc.Mtu)
		printDryRunPlan(stdout, serverPlan(sc.Tun.Name, addrStr, addr6Str, sc.Mtu))
		return nil
	}

	// The server owns a cancellation of its own: a server plane death
	// cancels this context so the pinned drain sequence still runs, while
	// signals cancel the parent and take the same path.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	dev, err := openDev(sc.Tun.Name)
	if err != nil {
		return err
	}
	name := dev.Name()
	// setupDone records that the [Interface] state applied and, when
	// configured, --up-cmd succeeded; --down-cmd is its counterpart and runs
	// only after it.
	setupDone := false
	var packetSrv *packet.Server
	undoWalk := newUndoStack(run)
	// Deferred LIFO teardown: DownCmd first, then the undo walk (addr del,
	// link down; the server applies no routes), then the packet server,
	// which closes the device. Teardown errors are logged and never fatal.
	defer func() {
		if sc.Tun.DownCmd != "" && setupDone {
			_ = runHook(stderr, "down", sc.Tun.DownCmd, name)
		}
		undoTeardown(stderr, undoWalk, &retErr)
		_ = linkDown(run, name)
		if packetSrv != nil {
			if cerr := packetSrv.Close(); cerr != nil { // no silent teardown errors
				_, _ = fmt.Fprintf(stderr, "up: packet server close: err=%v\n", cerr)
			}
		} else if cerr := dev.Close(); cerr != nil {
			_, _ = fmt.Fprintf(stderr, "up: tun close: err=%v\n", cerr)
		}
	}()

	if err := applyPlan(run, undoWalk, serverPlan(name, addrStr, addr6Str, sc.Mtu)); err != nil {
		return err
	}
	if sc.Tun.UpCmd != "" {
		if err := runHook(stderr, "up", sc.Tun.UpCmd, name); err != nil {
			return err
		}
	}
	setupDone = true

	// dlog is the single serialized stderr writer for the whole daemon, plane
	// watcher included: one lock for every daemon line.
	dlog := runner.NewLockedWriter(stderr)
	// pw records a server TUN plane death: the daemon exits
	// non-zero with the cause after the normal drain.
	pw := runner.NewPlaneWatch(cancel, func(format string, args ...any) {
		_, _ = fmt.Fprintf(dlog, format, args...)
	})
	packetSrv = packet.NewServer(dev, packet.ServerOptions{
		QueueSize:    sc.Tun.Queue,
		OnPlaneDeath: pw.OnPlaneDeath,
		OnSpoofed: func(clientID, src, assigned string) {
			_, _ = fmt.Fprintf(dlog, "spoofed source dropped: client=%s src=%s assigned=%s\n", clientID, src, assigned)
		},
	})

	authTimeout := sc.Shared.AuthTimeout
	if authTimeout == 0 {
		authTimeout = upAuthTimeout
	}
	dr := &runner.DaemonRunner{
		Registry:      daemon.NewRegistry(sc.Daemon.MaxClients),
		MaxClients:    sc.Daemon.MaxClients,
		DeviceAddr:    sc.Address.Addr(),
		DeviceAddr6:   sc.Address6.Addr(),
		Conns:         make(map[string]io.Closer),
		Policy:        sc.Shared.Policy,
		Mtu:           sc.Mtu,
		ReadTimeout:   sc.Shared.ReadTimeout,
		WriteTimeout:  sc.Shared.WriteTimeout,
		KeyRing:       runner.NewKeyRingHolder(keyRing, sc.Auth.ClientKeyFile, ringSHA),
		ServerKeySeed: serverKeySeed,
		AuthTimeout:   authTimeout,
		Admission:     runner.NewHandshakeAdmission(sc.Daemon.MaxClients),
		EvidenceFile:  sc.Shared.EvidenceFile,
		Lf:            sc.Life,
		Prefix:        sc.Address.Bits(),
		Tun6:          sc.Address6Set,
		Prefix6:       prefix6,
		PacketSrv:     packetSrv,
		StatusSocket:  sc.Daemon.StatusSocket,
		StartedAt:     time.Now(),
		Ctx:           ctx,
		Stdin:         runner.NewLockedReader(stdin),
		Stdout:        runner.NewLockedWriter(stdout),
		Log:           dlog,
	}

	// The shared daemon-startup constructor installs the daemon-mode-only
	// SIGHUP watcher (the conf-path counterpart of the flag path's: reloads
	// from [Daemon].ClientKeyFile and stops when the caller's ctx is
	// cancelled), emits the same idle-timeout startup warning as the flag
	// path, and binds the status socket before the listener serves, exactly
	// as the flag path does: [Daemon].StatusSocket is the conf-path equivalent
	// of --status-socket, and an unset key leaves the daemon with no socket.
	listening := ep.Addr
	if len(pool) > 0 {
		listening = strings.Join(pool, ",")
	}
	statusShutdown, err := runner.StartDaemonServices(ctx, dr, sc.Life, runner.StatusMeta{
		Listening:   listening,
		Fingerprint: serverKeyFingerprint,
		MaxClients:  sc.Daemon.MaxClients,
	})
	if err != nil {
		return err
	}
	defer statusShutdown()

	if len(pool) > 0 {
		dr.Logf("daemon serving pool %s [tcp] policy=%s max_clients=%d handshake=v2%s\n",
			strings.Join(pool, ","), sc.Shared.Policy, sc.Daemon.MaxClients, buildStampSuffix())
	} else {
		dr.Logf("daemon serving on %s [%s] policy=%s max_clients=%d handshake=v2%s\n",
			ep.Addr, sc.Shared.Net, sc.Shared.Policy, sc.Daemon.MaxClients, buildStampSuffix())
	}

	// The serve loop, drain, and shutdown-timeout handling are the shared
	// daemon lifecycle, so SIGINT/SIGTERM (the caller's context) take the
	// same drain -> teardown path as the flag-path daemon. pw.err keeps
	// its precedence: a dead server plane ends the daemon non-zero
	// with its cause.
	serve := func() error {
		if len(pool) > 0 {
			return tunnel.ServeRawPoolContext(ctx, "tcp", pool, dr.HandlerAuth)
		}
		return tunnel.ServeRawContext(ctx, sc.Shared.Net, ep.Addr, dr.HandlerAuth)
	}
	return runner.RunDaemonLifecycle(ctx, dr, sc.Daemon.ShutdownTimeout, serve, pw.Err)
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
