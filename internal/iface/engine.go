package iface

// engine.go holds the engine core: the conf-mode up/down entry points and
// their teardown. The route-plan machinery lives in netplan.go, the
// default-route guard subsystem in gapguard.go, and the client-side up flow
// in upclient.go.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
)

// Conf-mode literals; the conf shape is decided by the presence of [Server]
// vs [Daemon] in the conf, never by argv.
const (
	ConfModeClient = "client"
	ConfModeServer = "server"
)

// The conf format has no key for the auth-exchange and pool-dial timeouts, so
// the conf path applies the same defaults the flags carry: unset (zero) means
// the flag default, not "disabled".
const (
	upAuthTimeout = 10 * time.Second // mirrors --auth-timeout (main.go)
	upDialTimeout = 10 * time.Second // mirrors --dial-timeout (main.go)
)

// UndoTeardown unwinds the undo stack during deferred teardown and reports an
// incomplete result: undo commands that fail for a real reason print a
// named line to stderr, and when the main flow itself succeeded, the failure
// becomes the exit reason, so `up` exits non-zero instead of pretending a
// half-undone interface is fine. When retErr already carries a cause, that cause
// wins the exit status and the undo failure is reported as a line only.
//
// Failures in the gone-device class (UndoFailureBenign) are excluded from both
// halves of that rule: they neither print nor change the exit status, because
// the interface they name — and with it its routes and addresses — is already
// gone. A teardown whose every failure is of that class is a complete teardown.
// The benign count is only named on the line when real failures are also being
// reported, so a run with none stays byte-identical to the established format.
func UndoTeardown(stderr io.Writer, walk *undoStack, retErr *error) {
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

const downEndpointResolveTimeout = 5 * time.Second

// DownClientRoutes derives from the conf alone every route `up` can install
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
// A DNS endpoint is resolved to name the legs `up` can pin: the pre-dial
// install pins every leg the deny set would swallow, and a live session then
// narrows that set to the address its socket carried, so the resolved legs are
// a superset of what any one run leaves behind — and an absent leg is exactly
// the benign class `down` already tolerates. A resolution failure is returned
// as note and costs only the endpoint routes; the prefix denies are
// conf-derived and still get deleted.
func DownClientRoutes(path string) (cmds [][]string, note string) {
	cc, err := conf.LoadClientConf(path)
	if err != nil {
		return nil, fmt.Sprintf("route cleanup skipped, conf unreadable: %v", err)
	}
	// The same endpoint-name derivation UpClient hands the retained coverage,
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
		// The installs in `up` are gated by the route guard; the deletes must
		// be emitted under the same predicate or `down` removes routes the
		// same run never installed (M2). The conf is the only input available
		// here — the same derivation the install uses, minus the
		// session-socket-resolved endpoint. A conf with no explicit
		// AllowedIPs cannot be re-derived (the fallback prefix depends on the
		// record's pushed prefix), so the predicate is computed on the
		// explicit sets only.
		ep4, ep6 := endpointFamilies(host)
		literalEndpoint := ep4.IsValid() || ep6.IsValid()
		needsDefault := false
		for _, p := range cc.AllowedIPs {
			if p.String() == defaultRouteCIDR {
				needsDefault = true
				break
			}
		}
		needsGuard := (ep4.IsValid() && (needsDefault || routeSetCarries(cc.AllowedIPs, ep4))) ||
			(!literalEndpoint && needsDefault)
		needsDefault6 := false
		for _, p := range cc.AllowedIPs6 {
			if p.String() == defaultRoute6CIDR {
				needsDefault6 = true
				break
			}
		}
		needsGuard6 := ep6.IsValid() && (needsDefault6 || routeSetCarries(cc.AllowedIPs6, ep6))

		addrs, aerr := downEndpointAddrs(host)
		if aerr != nil {
			note = fmt.Sprintf("endpoint %q unresolved: %v; endpoint routes not cleared", host, aerr)
		}
		for _, a := range addrs {
			if a.Is6() {
				if !needsGuard6 {
					continue
				}
				pin := []string{"ip", "-6", "route", "del", a.String() + "/128"}
				cmds = append(cmds, pin)
				cmds = append(cmds, append(append([]string{}, pin...), "metric", GapDenyMetric))
				continue
			}
			if !needsGuard {
				continue
			}
			pin := []string{"ip", "route", "del", a.String() + "/32"}
			cmds = append(cmds, pin)
			cmds = append(cmds, append(append([]string{}, pin...), "metric", GapDenyMetric))
		}
	}
	for _, p := range expandGapCoverage(cc.AllowedIPs, cc.AllowedIPs6) {
		deny := []string{"ip", "route", "del", "blackhole", p.String(), "metric", GapDenyMetric}
		if p.Addr().Is6() {
			deny = []string{"ip", "-6", "route", "del", "blackhole", p.String(), "metric", GapDenyMetric}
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

// RouteNotPresent is the down-cleanup benign class: the kernel saying no route
// matched the delete (ESRCH, "No such process") or the device a route named
// being gone already (the LinkNotPresent class — the routes died with the
// interface, which is the goal state). Both mean the host is already where down
// wanted it, and the normal case — a clean `up` exit that undid its own routes,
// then `down` — hits it on every command. Every other failure (EPERM, a
// rejected argument, a missing ip binary) names work the operator still owes
// and is printed.
//
// This is deliberately WIDER than UndoFailureBenign, which keeps "No such
// process" a real failure: an undo walk that finds its own route already gone
// lost something it installed, while down is a reconciliation of a table it
// never owned in this process.
func RouteNotPresent(err error) bool {
	return LinkNotPresent(err) || strings.Contains(err.Error(), "No such process")
}

// LinkNotPresent reports whether an `ip link set` failure is the kernel
// saying the device does not exist, as opposed to the command itself failing
// (permissions, netlink error). iproute2 prints `Cannot find device "x"` for
// `ip link set`, and "does not exist"/"No such device" shapes appear from
// neighbouring invocations; anything else is a real failure. The undo walk
// reuses the same marker set for its gone-device class (UndoFailureBenign).
func LinkNotPresent(err error) bool {
	msg := err.Error()
	for _, marker := range []string{`Cannot find device`, "does not exist", "No such device"} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// UndoFailureBenign is the teardown-after-detach rule: an undo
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
func UndoFailureBenign(err error) bool {
	return LinkNotPresent(err)
}

// DownTunName loads the conf in its detected mode and returns [Interface].Tun.
func DownTunName(path, mode string) (string, error) {
	if mode == ConfModeClient {
		cc, err := conf.LoadClientConf(path)
		if err != nil {
			return "", err
		}
		return cc.Tun.Name, nil
	}
	sc, err := conf.LoadServerConf(path)
	if err != nil {
		return "", err
	}
	return sc.Tun.Name, nil
}

// requireConfPolicyRegistered refuses an explicit otp/plain conf policy
// unless the conf opted in with Experimental = true — the same fail-closed
// gate the flag path's --experimental carries. The refusal names the file,
// the offending value, and the fix. The flag path is untouched.
func requireConfPolicyRegistered(confPath, policy string, explicit, experimental bool) error {
	if !explicit || (policy != "otp" && policy != "plain") {
		return nil
	}
	if experimental {
		return nil
	}
	return fmt.Errorf("burrow: up: policy %q requires experimental = true; set experimental=true in %s to run policy=%s", policy, confPath, policy)
}

// UpServer runs the conf-path server flow: apply the conf's [Interface]
// state to the device, then serve the authenticated daemon loop identical to
// the flag path, with the conf Address prefix carried into every session's
// network-info record. dryRun prints the device commands from the conf
// values without binding a listener or opening a device.
func UpServer(ctx context.Context, stdin io.Reader, sc *conf.Server, stdout, stderr io.Writer,
	run NetconfRunner, openDev func(string) (runner.TunDevice, error), dryRun bool) (retErr error) {

	if err := requireConfPolicyRegistered(sc.Path, sc.Shared.Policy, sc.ExplicitPolicy, sc.Shared.Experimental); err != nil {
		return err
	}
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
	keyRing, ringSHA, err := runner.LoadKeyRingHashedBytes(sc.Auth.ClientKeyFile, ringBytes)
	if err != nil {
		return err
	}
	if err := runner.RequireRingTunIPs(keyRing, "up"); err != nil {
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
	if err := runner.CheckAssignments(keyRing, sc.Mtu, sc.Address6Set, sc.Address.Addr(), sc.Address6.Addr()); err != nil {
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
	serverKeySeed, serverPub, err := runner.LoadServerKeySeedBytes(sc.Auth.ServerKeyFile, seedBytes)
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
	undoWalk := NewUndoStack(run)
	// Deferred LIFO teardown: DownCmd first, then the undo walk (addr del,
	// link down; the server applies no routes), then the packet server,
	// which closes the device. Teardown failures are logged and, on an
	// otherwise-clean run, promoted into the exit status — the client
	// plane's rule (see upclient.go's deferred teardown): a successful run
	// whose teardown could not finish must not exit 0 silently.
	defer func() {
		if sc.Tun.DownCmd != "" && setupDone {
			// The hook's own pinned line names a failure; on an otherwise-
			// clean run the failure reaches the exit like every other
			// teardown step here, instead of being discarded.
			if err := runner.RunHook(stderr, "down", sc.Tun.DownCmd, name); err != nil && retErr == nil {
				retErr = fmt.Errorf("up: down hook: %w", err)
			}
		}
		UndoTeardown(stderr, undoWalk, &retErr)
		if lerr := linkDown(run, name); lerr != nil {
			_, _ = fmt.Fprintf(stderr, "up: link down: err=%v\n", lerr)
			// The interface being gone is the goal state the teardown was
			// reaching for — the same benign class the undo walk exempts —
			// so it is neither a failure nor a cause. Any other link-down
			// error on an otherwise-clean run must reach the exit.
			if !LinkNotPresent(lerr) && retErr == nil {
				retErr = fmt.Errorf("up: link down: %w", lerr)
			}
		}
		if packetSrv != nil {
			if cerr := packetSrv.Close(); cerr != nil { // no silent teardown errors
				_, _ = fmt.Fprintf(stderr, "up: packet server close: err=%v\n", cerr)
				if retErr == nil {
					retErr = fmt.Errorf("up: packet server close: %w", cerr)
				}
			}
		} else if cerr := dev.Close(); cerr != nil {
			_, _ = fmt.Fprintf(stderr, "up: tun close: err=%v\n", cerr)
			if retErr == nil {
				retErr = fmt.Errorf("up: tun close: %w", cerr)
			}
		}
	}()

	if err := applyPlan(run, undoWalk, serverPlan(name, addrStr, addr6Str, sc.Mtu)); err != nil {
		return err
	}
	if sc.Tun.UpCmd != "" {
		if err := runner.RunHook(stderr, "up", sc.Tun.UpCmd, name); err != nil {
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
		ClientToClient: sc.Daemon.ClientToClient,
	})

	authTimeout := sc.Shared.AuthTimeout
	if authTimeout == 0 && !sc.Shared.AuthTimeoutSet {
		_, _ = fmt.Fprintln(dlog, "auth-timeout unset; defaulting to 10s (the flag path treats --auth-timeout 0 as disabled)")
		authTimeout = upAuthTimeout
		sc.Shared.AuthTimeout = upAuthTimeout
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
		LegacyV2:      sc.Daemon.LegacyV2,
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

	// The banner is emitted by the OnListening hook, after the listener is
	// actually bound: a bind failure must not print a line that claims the
	// daemon is serving.
	serve := func() error {
		banner := func(_ string) {
			if len(pool) > 0 {
				dr.Logf("daemon serving pool %s [tcp] policy=%s max_clients=%d handshake=v2%s\n",
					strings.Join(pool, ","), sc.Shared.Policy, sc.Daemon.MaxClients, runner.BuildStampSuffix())
			} else {
				dr.Logf("daemon serving on %s [%s] policy=%s max_clients=%d handshake=v2%s\n",
					ep.Addr, sc.Shared.Net, sc.Shared.Policy, sc.Daemon.MaxClients, runner.BuildStampSuffix())
			}
		}
		if len(pool) > 0 {
			return tunnel.ServeRawPoolContext(ctx, "tcp", pool, dr.HandlerAuth, banner)
		}
		return tunnel.ServeRawContext(ctx, sc.Shared.Net, ep.Addr, dr.HandlerAuth, banner)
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
