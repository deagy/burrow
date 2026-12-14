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

// downEndpointLookup is the resolver seam for the down endpoint phase: the
// production value is the system resolver, and the variable lets the unit pins
// answer a hostname without DNS. It mirrors the gap guard's lookup field — the
// same resolver question, asked by the teardown half instead of the install
// half.
var downEndpointLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// DownBlackholeRoutes derives from the conf alone the gap-blackhole deletes for
// the conf's protected prefixes: conf-derived only — no DNS, no kernel read —
// and teardown applies them FIRST. After a hard kill the blackholes can block
// the endpoint resolution (the resolver's own server sits inside the denied
// space), so the deletes that unblock resolution precede the resolution
// itself. None of them lives on the TUN, so none of them dies with it: a
// SIGKILL, the OOM killer, or a panic strands them, and every later `up` then
// failed its first route apply with EEXIST while the host stayed blackholed.
// Deleting them here is what makes `down` the documented kill -9 recovery.
func DownBlackholeRoutes(path string) (cmds [][]string, note string) {
	cc, err := conf.LoadClientConf(path)
	if err != nil {
		return nil, fmt.Sprintf("route cleanup skipped, conf unreadable: %v", err)
	}
	for _, p := range expandGapCoverage(cc.AllowedIPs, cc.AllowedIPs6) {
		deny := []string{"ip", "route", "del", "blackhole", p.String(), "metric", GapDenyMetric}
		if p.Addr().Is6() {
			deny = []string{"ip", "-6", "route", "del", "blackhole", p.String(), "metric", GapDenyMetric}
		}
		cmds = append(cmds, deny)
	}
	return cmds, ""
}

// DownEndpointPins derives the endpoint-pin deletes `up` can install OUTSIDE
// the TUN device: the per-session endpoint pin (metric 0, on the physical
// egress) and the retained gap exception for the endpoint at the gap metric.
// The caller applies the blackhole deletes FIRST (DownBlackholeRoutes), then
// calls this phase: the endpoint hostname is resolved HERE — after the
// blackholes are gone — because a hard kill can leave the resolver inside the
// denied space.
//
// The containment predicate is evaluated per RESOLVED address, never on the
// bare hostname: `up` pins the address its socket actually carried, and a
// split default (0.0.0.0/1 plus 128.0.0.0/1) covers every address without
// ever naming 0.0.0.0/0, so a literal-only check let `up` pin and `down` leave
// the endpoint /32 behind (M3). Each resolved address gets the same test the
// install used — the family's literal default or a route set that carries the
// address — and an address the predicate refuses loses no route, because the
// guard never installed one there.
//
// Within one address the bare delete goes FIRST, ahead of the explicit-metric
// exception delete: the kernel matches a bare delete on prefix and priority
// alone and removes the lowest-priority match (the metric-0 pin), and the
// metric-9100 delete then takes the exception. Reversing the two would let the
// wildcard delete the exception and leave the pin behind.
//
// The bare delete carries an ownership gate: it names no type, device, or next
// hop, so it reaches whatever line sits at the lowest metric — and a foreign
// operator route at another metric must survive, the same ownership rule the
// in-process undo walk applies to the standalone teardown. Metric 9100 is
// Burrow's gap coverage and metric 0 is Burrow's replacement slot (or a
// foreign same-shape twin the kernel cannot tell apart — the documented
// indistinguishability); every other metric is foreign and the bare delete is
// withheld from it. The exception delete needs no gate: metric 9100 is
// Burrow's exclusive marker.
//
// A DNS endpoint is resolved to name the legs `up` can pin: the pre-dial
// install pins every leg the deny set would swallow, and a live session then
// narrows that set to the address its socket carried, so the resolved legs are
// a superset of what any one run leaves behind — and an absent leg is exactly
// the benign class `down` already tolerates. For a DNS name the kernel is also
// read for the installed addresses: the metric-9100 marker lines name them, so
// a post-kill DNS rotation cannot strand the exception at the address the name
// used to resolve to. Marker-driven deletes are ownership-gated by the marker
// itself and carry no predicate. A literal endpoint cannot rotate, so no kernel
// read happens for it. A rotation away from a literal-default endpoint can
// leave a metric-0 pin at the stale address: no marker names a metric-0 line,
// and a bare delete there could reach a foreign route, so the stale pin stays
// documented rather than deleted.
//
// A resolution failure costs the fresh pins and falls back to the owned-route
// markers: the note names the failure and the markers still get deleted, never
// a silent skip.
func DownEndpointPins(path string) (cmds [][]string, note string) {
	cc, err := conf.LoadClientConf(path)
	if err != nil {
		// The blackhole phase already reported the unreadable conf; this phase
		// stays silent so the note prints exactly once.
		return nil, ""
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
	if host == "" {
		return nil, ""
	}
	// The conf is the only input available here for the predicate's default
	// halves — the same derivation the install uses, minus the
	// session-socket-resolved endpoint. A conf with no explicit AllowedIPs
	// cannot be re-derived (the fallback prefix depends on the record's pushed
	// prefix), so the predicate is computed on the explicit sets only.
	needsDefault := false
	for _, p := range cc.AllowedIPs {
		if p.String() == defaultRouteCIDR {
			needsDefault = true
			break
		}
	}
	needsDefault6 := false
	for _, p := range cc.AllowedIPs6 {
		if p.String() == defaultRoute6CIDR {
			needsDefault6 = true
			break
		}
	}

	addrs, aerr := downEndpointAddrs(host)
	markers := downMarkerEndpointAddrs(context.Background(), host)
	if aerr != nil {
		note = fmt.Sprintf("endpoint %q unresolved: %v; endpoint pins not re-derived, owned-route markers deleted instead", host, aerr)
		for _, a := range markers {
			cmds = append(cmds, endpointPinDelete(a, false))
		}
		return cmds, note
	}
	seen := map[string]bool{}
	for _, a := range addrs {
		// The per-address predicate mirrors the install: the v4 guard fires on
		// the v4 literal default or a v4 route set carrying the resolved
		// address; the v6 guard on its own mirror (no bare-name fallback — the
		// install's v6 guard has none either).
		guard := needsDefault || routeSetCarries(cc.AllowedIPs, a)
		if a.Is6() {
			guard = needsDefault6 || routeSetCarries(cc.AllowedIPs6, a)
		}
		if !guard {
			continue
		}
		seen[a.String()] = true
		// The bare delete carries the ownership gate; the exception delete is
		// Burrow's marker and always goes.
		if downBareDelOwned(context.Background(), a) {
			cmds = append(cmds, endpointPinDelete(a, true))
		}
		cmds = append(cmds, endpointPinDelete(a, false))
	}
	// The markers the fresh resolution did not cover: installed addresses a
	// rotation moved away from. The marker is the ownership proof — no
	// predicate here.
	for _, a := range markers {
		if seen[a.String()] {
			continue
		}
		cmds = append(cmds, endpointPinDelete(a, false))
	}
	return cmds, note
}

// endpointPinDelete builds one endpoint-address delete: the bare form (no
// metric — the kernel's wildcard priority, so it removes the metric-0 pin
// first) or the exception form at the gap metric. A v6 address takes the -6
// family and the /128 host prefix.
func endpointPinDelete(a netip.Addr, bare bool) []string {
	del := []string{"ip"}
	bits := "/32"
	if a.Is6() {
		del = append(del, "-6")
		bits = "/128"
	}
	del = append(del, "route", "del", a.String()+bits)
	if !bare {
		del = append(del, "metric", GapDenyMetric)
	}
	return del
}

// downMarkerEndpointAddrs reads the kernel's main tables for the endpoint
// addresses Burrow's own routes name: a literal endpoint cannot rotate, so
// only the DNS-name form reaches the kernel, and the metric-9100 lines (the
// exclusive Burrow marker) name the installed exception addresses — including
// the stale ones a post-kill DNS rotation moved away from. An unreadable read
// contributes nothing: the fresh resolution still covers the current address.
func downMarkerEndpointAddrs(ctx context.Context, host string) []netip.Addr {
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	var out []netip.Addr
	seen := map[string]bool{}
	for _, v6 := range []bool{false, true} {
		argv := []string{"ip", "-o", "route", "show", "table", "main"}
		if v6 {
			argv = []string{"ip", "-6", "-o", "route", "show", "table", "main"}
		}
		outStr, err := defaultRouteShow(ctx, argv)
		if err != nil {
			continue
		}
		for _, a := range downMarkerAddrs(outStr, v6) {
			if !seen[a.String()] {
				seen[a.String()] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// downMarkerAddrs extracts the endpoint addresses named by Burrow-owned route
// markers in `ip -o route show table main` output: host routes at the gap
// metric. The kernel renders a host route bare (no /32 — the host length is
// the address's own), so both the bare-address and the addr/bits forms count;
// a prefix at any other length is deny or transport coverage, never an endpoint
// marker. Type routes (blackhole/unreachable/prohibit) name a type in field 0
// and are deny coverage; `default` names the whole space. This parser is
// separate from parseMainRoutes on purpose: that parser answers the
// longest-prefix-match question and skips bare host-route lines, which are
// exactly the lines the markers print.
func downMarkerAddrs(out string, v6 bool) []netip.Addr {
	hostBits := 32
	if v6 {
		hostBits = 128
	}
	var addrs []netip.Addr
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "blackhole" || fields[0] == "unreachable" || fields[0] == "prohibit" || fields[0] == "default" {
			continue
		}
		metric := -1
		for i, f := range fields {
			if f == "metric" && i+1 < len(fields) {
				if m, err := strconv.Atoi(fields[i+1]); err == nil {
					metric = m
				}
			}
		}
		if metric != gapDenyMetricValue {
			continue
		}
		var a netip.Addr
		if p, err := netip.ParsePrefix(fields[0]); err == nil {
			if p.Bits() == hostBits {
				a = p.Addr()
			}
		} else if addr, err := netip.ParseAddr(fields[0]); err == nil {
			a = addr
		}
		if !a.IsValid() || a.Is6() != v6 {
			continue
		}
		addrs = append(addrs, a)
	}
	return addrs
}

// downBareDelOwned reports whether the bare endpoint delete at addr would reach
// a Burrow-owned line, mirroring the ownership rule's teardown gate for the
// standalone down: the kernel matches a bare delete on prefix and priority
// alone — no type, device, or next hop named — and removes the lowest metric's
// line, type routes included. Metric 9100 is Burrow's gap coverage and metric
// 0 is Burrow's replacement slot (or a foreign same-shape twin the kernel
// cannot tell apart — the documented indistinguishability); every other metric
// is a foreign route the delete must leave alone, and the bare delete is
// withheld from it. With no matching line the delete answers ESRCH — the
// benign absent class — and goes; an unreadable read falls through to the
// historic delete (best effort: the alternative is stranding Burrow's own pin
// whenever the read fails).
func downBareDelOwned(ctx context.Context, addr netip.Addr) bool {
	dest := addr.String() + "/32"
	argv := []string{"ip", "-o", "route", "show", "exact", dest}
	if addr.Is6() {
		dest = addr.String() + "/128"
		argv = []string{"ip", "-6", "-o", "route", "show", "exact", dest}
	}
	out, err := defaultRouteShow(ctx, argv)
	if err != nil {
		return true
	}
	lowest := -1
	for _, r := range parseExactRoutes(out, dest) {
		if lowest < 0 || r.metric < lowest {
			lowest = r.metric
		}
	}
	if lowest < 0 {
		return true
	}
	return lowest == 0 || lowest == gapDenyMetricValue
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
	ips, err := downEndpointLookup(ctx, host)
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
		// The audit skips a path it could not read, so an absent verdict
		// means the audited read failed (or, for a synthetic verdict, simply
		// skipped). Report the audited read's OWN failure — wrapped, naming
		// the path — instead of synthesising fs.ErrNotExist, which would tell
		// the operator "file does not exist" for a permission or I/O error.
		// When no failure was recorded (a synthetic
		// verdict that skipped without reading), fall back to fs.ErrNotExist,
		// keeping the fail-closed posture.
		cause := conf.AuditReadFailure(sc.Auth.ClientKeyFile)
		if cause == nil {
			cause = fs.ErrNotExist
		}
		return fmt.Errorf("auth: read key ring: %w", cause)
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
		// Same propagation as the ring above: report the audited read's own
		// failure (wrapped, naming the path) instead of synthesising
		// fs.ErrNotExist, falling back to it only when no failure was
		// recorded.
		cause := conf.AuditReadFailure(sc.Auth.ServerKeyFile)
		if cause == nil {
			cause = fs.ErrNotExist
		}
		return fmt.Errorf("server key file %s: %w", sc.Auth.ServerKeyFile, cause)
	}
	serverKeySeed, serverBundle, err := runner.LoadServerKeySeedBytes(sc.Auth.ServerKeyFile, seedBytes)
	if err != nil {
		return err
	}
	serverKeyFingerprint := auth.IdentityFingerprint(serverBundle)
	_, _ = fmt.Fprintf(stderr, "daemon server-key fingerprint=%s\n", serverKeyFingerprint)
	// The signing identity lives behind a generation holder from the first
	// byte it serves (runner.identity_holder.go): a SIGHUP swap is atomic
	// against every reader, and a live session's authenticated identity is
	// fixed at its handshake no matter what the holder becomes afterwards.
	serverIdentity := runner.NewServerIdentityHolder(serverKeySeed, serverBundle, sc.Auth.ServerKeyFile, seedBytes)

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
	// Map the conf suite names to wire bytes at the point of use. Load-time
	// validation already refused out-of-set entries, so this is a defensive
	// last step; a failure here means the conf and this mapping disagree,
	// which is a start-up refusal, not a per-session surprise.
	allowedSuites, err := conf.AllowedSuiteIDs(sc.Auth.AllowedSuites)
	if err != nil {
		return err
	}
	dr := &runner.DaemonRunner{
		Registry:    daemon.NewRegistry(sc.Daemon.MaxClients),
		MaxClients:  sc.Daemon.MaxClients,
		DeviceAddr:  sc.Address.Addr(),
		DeviceAddr6: sc.Address6.Addr(),
		Conns:       make(map[string]io.Closer),
		Policy:      sc.Shared.Policy,
		Mtu:         sc.Mtu,
		// The conf suite posture, mapped to wire bytes at the point of use:
		// AllowedSuites names were validated at load, so this mapping is a
		// defensive last step, not a second validation site.
		AllowedSuites:   allowedSuites,
		MinimumSecurity: sc.Auth.MinimumSecurity,
		ReadTimeout:     sc.Shared.ReadTimeout,
		WriteTimeout:    sc.Shared.WriteTimeout,
		KeyRing:         runner.NewKeyRingHolder(keyRing, sc.Auth.ClientKeyFile, ringSHA),
		ServerKeySeed:   serverKeySeed,
		// The signing identity behind the same one-generation holder as the
		// flag path: SIGHUP rotates ring and signer atomically per reload,
		// and the status fingerprint follows the live holder
		// (runner.identity_holder.go).
		ServerIdentity: serverIdentity,
		ServerKeyFile:  sc.Auth.ServerKeyFile,
		AuthTimeout:    authTimeout,
		Admission:      runner.NewHandshakeAdmission(sc.Daemon.MaxClients),
		EvidenceFile:   sc.Shared.EvidenceFile,
		Lf:             sc.Life,
		Prefix:         sc.Address.Bits(),
		Tun6:           sc.Address6Set,
		Prefix6:        prefix6,
		PacketSrv:      packetSrv,
		StatusSocket:   sc.Daemon.StatusSocket,
		// Identity-lifecycle posture from the conf: the moment a dropped
		// identity is acted on for live sessions, and the window ahead of a
		// key's refusal inside which the daemon warns. Both were validated at
		// load time by internal/conf; unset reads as the daemon's own
		// defaults (load, 30 days).
		RevocationEnforce: sc.Daemon.RevocationEnforce,
		ExpiryWarn:        sc.Daemon.ExpiryWarn,
		StartedAt:         time.Now(),
		Ctx:               ctx,
		Stdin:             runner.NewLockedReader(stdin),
		Stdout:            runner.NewLockedWriter(stdout),
		Log:               dlog,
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
	// The ESP data-plane pass-through (owner's ruling of 2026-12-13): when
	// [Tunnel] DataPlane is "esp", the daemon probes the kernel once before
	// anything binds, refuses by name when the kernel cannot carry the plane,
	// and starts its ESP instance from the primary listening address — the
	// same fail-closed startup the flag path runs. The conf path carries the
	// interface address, so per-session ESP exchanges have their inner pair.
	if sc.Shared.DataPlane == conf.DataPlaneESP {
		if err := runner.ESPStartupGate(dlog); err != nil {
			return err
		}
		dr.ESPMode = true
		first := ep.Addr
		if len(pool) > 0 {
			first = pool[0]
		}
		if err := dr.StartESP(ctx, first); err != nil {
			return err
		}
		defer dr.StopESP()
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
				dr.Logf("daemon serving pool %s [tcp] policy=%s max_clients=%d handshake=v4%s\n",
					strings.Join(pool, ","), sc.Shared.Policy, sc.Daemon.MaxClients, runner.BuildStampSuffix())
			} else {
				dr.Logf("daemon serving on %s [%s] policy=%s max_clients=%d handshake=v4%s\n",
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
