package iface

// gapguard.go holds the default-route guard: the subsystem that keeps the
// endpoint reachable (and the tunnel's prefixes blackholed) across the whole
// reconnect gap — retained deny coverage, endpoint pins re-derived from
// kernel truth, and the family-aware coverage the up flow installs per session.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// GapDenyMetric keeps the loop-retained deny coverage from colliding with the
// per-session route over the same prefix: same prefix at the same metric is
// EEXIST, at different metrics they coexist. The session route (metric 0)
// wins while the session is up; the deny is the only match once the gap
// removes it, and the endpoint exception (a /32 or /128, so longer than every
// deny prefix) beats the deny on prefix length regardless of metric.
const GapDenyMetric = "9100"

// gapDenyMetricValue is GapDenyMetric's numeric form: the main-table parser
// reads metrics as numbers so the LPM tie-break can order them.
const gapDenyMetricValue = 9100

// egressResolver looks up the pre-session egress route (device plus, for an
// off-link target, next hop) for the default-route guard. A resolver error is
// fatal before the device opens: applying a default-route guard without
// knowing the egress would lock the operator out.
type egressResolver func(ctx context.Context, host string) (EgressRoute, error)

// verifyDefaultSelection confirms after the plan applied that the tunnel
// actually won the default: `ip route get` must name the tunnel device for one
// probe address in each emitted /1 half. A selection the kernel did not make
// (a metric war the halves were supposed to end, a device that came back
// differently than the plan named) is reported honestly — the caller aborts
// the session, tears everything back down, and exits non-zero rather than
// leaving the operator on a half-applied tunnel that silently carries nothing.
func VerifyDefaultSelection(ctx context.Context, resolve egressResolver, dev string, want4, want6 bool) error {
	probes := make([]string, 0, 4)
	if want4 {
		probes = append(probes, SelectionProbe4Low, SelectionProbe4High)
	}
	if want6 {
		probes = append(probes, SelectionProbe6Low, selectionProbe6High)
	}
	deadline := time.Now().Add(SelectionVerifyDeadline)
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
			if r.Dev != dev {
				ok, last = false, fmt.Sprintf("ip route get %s selected dev %s, want %s", p, r.Dev, dev)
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
		case <-time.After(SelectionVerifyInterval):
		}
	}
}

// gapGuard retains deny-route coverage of the protected prefixes for the WHOLE
// reconnect loop, outside the per-session LIFO undo. When a session ends, its
// device and every route on it go with it, and until the next session's routes
// land the physical default would carry traffic in the clear — the gap this
// coverage exists to close. Each protected prefix gets a blackhole route at
// GapDenyMetric (a defaults request expands to the two /1 halves), plus an
// exception host route for the transport endpoint so the redial itself stays
// reachable. The coverage is installed once, before the first dial, survives
// every per-session teardown untouched, and is undone only when the loop
// truly ends. blackhole (not prohibit) is deliberate: it silently drops
// locally generated traffic — the semantics a dead tunnel path has — while
// prohibit answers every lookup with an ICMP administratively-prohibited.
type gapGuard struct {
	run     NetconfRunner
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
	// carried (or, before any session, the address install resolved), and
	// after a pre-dial re-resolution the first address the fresh lookup
	// answered: the one address the exception set definitely covers. The gap
	// dials it instead of resolving at dial time, because the gap's own deny
	// swallows the resolver.
	lastGood netip.Addr
	// stderr is the operator-facing writer the adoption/replacement lines go
	// to; nil keeps install silent.
	stderr io.Writer
	// warn emits the gap guard's operator-visible lines; nil-safe, defaults
	// to stderr in the production guard so tests inject a buffer.
	warn func(format string, args ...any)
}

func newGapGuard(run NetconfRunner, resolve egressResolver, dryRun bool) *gapGuard {
	g := &gapGuard{
		run:     run,
		resolve: resolve,
		lookup:  net.DefaultResolver.LookupIPAddr,
		show:    defaultRouteShow,
		stack:   NewUndoStack(run),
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
	add := append(append([]string{}, args...), "route", "replace", "blackhole", p.String(), "metric", GapDenyMetric)
	del := append(append([]string{}, args...), "route", "del", "blackhole", p.String(), "metric", GapDenyMetric)
	return netcmd{apply: add, undo: del}
}

// endpointAddrs returns the addresses the transport endpoint resolves to: the
// literal itself, or, for a DNS name under coverage, every address the
// resolver returns — the probe and dial would pick any of them, so every one
// that the deny set covers must stay reachable. Resolution failure under
// coverage fails closed: an endpoint the deny would swallow and that cannot
// even be looked up cannot redial. Dry-run performs no DNS and pins literals
// only.
//
// This fan-out is the PRE-DIAL candidate set, the only set that can be
// derived before a socket exists. It is not what a live session keeps: once a
// session authenticates, ensureSession narrows the retained exception set to
// the one address that socket actually carried and prunes the legs the session
// never used.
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
// via/Dev: the kernel matches a route delete on prefix and priority alone,
// whatever shape the route carries, and the re-pin may replace the route with
// a different gateway or device before teardown. The invariant is that the
// retained walk's undo entry is therefore always shape-independent of the
// live exception (install-time, re-pinned, or adopted), which is what makes
// the bare form safe to record once and unconditionally replay.
func endpointException(addr netip.Addr, egress EgressRoute) (apply, undo []string) {
	bits := "/32"
	apply = []string{"ip", "route", "replace", addr.String() + bits}
	undo = []string{"ip", "route", "del", addr.String() + bits, "metric", GapDenyMetric}
	if addr.Is6() {
		bits = "/128"
		apply = []string{"ip", "-6", "route", "replace", addr.String() + bits}
		undo = []string{"ip", "-6", "route", "del", addr.String() + bits, "metric", GapDenyMetric}
	}
	if egress.Via != "" {
		apply = append(apply, "via", egress.Via)
	}
	apply = append(apply, "dev", egress.Dev, "metric", GapDenyMetric)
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
	if err := g.run.Apply(probe); err != nil {
		return fmt.Errorf("up: gap coverage: egress lookup for %s failed: %w", addr, err)
	}
	egress := EgressRoute{Dev: dryRunEgressPlaceholder}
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
// it is not logged through the runner — it changes nothing. It is a variable
// so the endpoint-pin ownership rule's reads can be pinned in tests without a
// kernel.
var defaultRouteShow = func(ctx context.Context, argv []string) (string, error) {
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
		return "", fmt.Errorf("%s: %w", ShlexJoin(argv), err)
	}
	return string(out.bytes()), nil
}

// mainRoute is one parsed line of `ip -o route show table main`: the route's
// prefix (a literal CIDR, or `default` expanded to the family's whole space),
// its next hop and device, and its metric (the kernel omits the field at
// metric 0, so an absent field parses as 0).
type mainRoute struct {
	prefix netip.Prefix
	via    string
	dev    string
	metric int
}

// parseMainRoutes parses the output of `ip -o route show table main` (the v6
// mirror with `-6`) into its route lines. A line whose first field is a route
// type (blackhole, unreachable, prohibit) carries its prefix as the second
// field; every other line carries the prefix first. Lines the parser cannot
// make sense of are skipped.
func parseMainRoutes(out string, v6 bool) []mainRoute {
	whole := defaultRouteCIDR
	if v6 {
		whole = defaultRoute6CIDR
	}
	var routes []mainRoute
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		r := mainRoute{}
		prefixTok := fields[0]
		if prefixTok == "blackhole" || prefixTok == "unreachable" || prefixTok == "prohibit" {
			if len(fields) < 2 {
				continue
			}
			prefixTok = fields[1]
		}
		if prefixTok == "default" {
			prefixTok = whole
		}
		prefix, err := netip.ParsePrefix(prefixTok)
		if err != nil {
			continue
		}
		r.prefix = prefix
		for i, f := range fields {
			switch f {
			case "via":
				if i+1 < len(fields) {
					r.via = fields[i+1]
				}
			case "dev":
				if i+1 < len(fields) {
					r.dev = fields[i+1]
				}
			case "metric":
				if i+1 < len(fields) {
					if m, err := strconv.Atoi(fields[i+1]); err == nil {
						r.metric = m
					}
				}
			}
		}
		routes = append(routes, r)
	}
	return routes
}

// lpmWinner returns the main-table egress the exception must point at for addr:
// the longest-prefix route covering it, with the winner's next hop and device
// kept verbatim. Burrow-owned routes are excluded from the candidates — every
// route the gap guard itself installs (the deny halves and the endpoint
// exceptions) carries the gap metric, and consulting them would let the guard's
// own coverage answer the question about its own coverage. Ties on prefix
// length break on the lowest metric, then on kernel order. A route without a
// device cannot carry traffic and never wins.
func lpmWinner(routes []mainRoute, addr netip.Addr) (EgressRoute, bool) {
	best := EgressRoute{}
	bestLen, bestMetric := -1, 0
	found := false
	for _, r := range routes {
		if r.metric == gapDenyMetricValue || r.dev == "" || !r.prefix.Contains(addr) {
			continue
		}
		if !found || r.prefix.Bits() > bestLen || (r.prefix.Bits() == bestLen && r.metric < bestMetric) {
			best, bestLen, bestMetric, found = EgressRoute{Dev: r.dev, Via: r.via}, r.prefix.Bits(), r.metric, true
		}
	}
	return best, found
}

// wantEgress reads the main table and returns the egress the exception must
// point at for addr — the longest-prefix match over the table's routes, minus
// the guard's own metric-9100 routes, so a static operator route or a second
// NIC answers the question instead of the default. This is the same question
// repinEndpoints asks, so install and re-pin validate a pre-existing exception
// against exactly the same answer. A dry-run or an unreadable table is not an
// error here: the caller falls back to the in-memory record.
func (g *gapGuard) wantEgress(ctx context.Context, a netip.Addr) (EgressRoute, error) {
	if g.dryRun || g.show == nil {
		return EgressRoute{}, errors.New("dry-run or no kernel read")
	}
	argv := []string{"ip", "-o", "route", "show", "table", "main"}
	if a.Is6() {
		argv = []string{"ip", "-6", "-o", "route", "show", "table", "main"}
	}
	out, err := g.show(ctx, argv)
	if err != nil {
		return EgressRoute{}, fmt.Errorf("up: gap coverage: main-table lookup: %w", err)
	}
	want, ok := lpmWinner(parseMainRoutes(out, a.Is6()), a)
	if !ok {
		return EgressRoute{}, fmt.Errorf("up: gap coverage: no main-table route covers %s", a)
	}
	g.warnPolicyRuleAmbiguity(ctx, a)
	return want, nil
}

// policyRuleWarned dedupes the policy-rule ambiguity warning per endpoint
// address, the one-per-key shape the policy-table drop warning follows.
var policyRuleWarned = map[string]bool{}

// warnPolicyRuleAmbiguity warns — once per address — when a policy rule ahead
// of main could route addr through a table the main-table derivation never
// sees: the re-pin's answer is then the main table's best guess, not the
// kernel's lookup, and the operator should know the exception may follow the
// wrong path. The standard local/main/default trio never warns: the local rule
// falls through for a remote endpoint, and main and default are consulted at
// or after the priorities the derivation assumes. The rule list is a
// best-effort read: an unreadable one warns nothing.
func (g *gapGuard) warnPolicyRuleAmbiguity(ctx context.Context, a netip.Addr) {
	if g.show == nil || policyRuleWarned[a.String()] {
		return
	}
	out, err := g.show(ctx, []string{"ip", "-o", "rule", "show"})
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasSuffix(fields[0], ":") {
			continue
		}
		prio, perr := strconv.Atoi(strings.TrimSuffix(fields[0], ":"))
		if perr != nil || prio >= 32766 {
			continue // main (and default) are consulted after these priorities
		}
		table := ""
		for i, f := range fields {
			if f == "lookup" && i+1 < len(fields) {
				table = fields[i+1]
			}
		}
		if table == "" || table == "main" || table == "local" {
			continue
		}
		policyRuleWarned[a.String()] = true
		g.warnf("up: gap coverage: policy rules may change the route answer for %s: the re-pin derives the exception from the main table only\n", a.String())
		return
	}
}

// kernelException reads the kernel's gap exception for addr: whether a host
// route at the gap metric exists and the egress it points at. The exact-prefix
// filter keeps a covering supernet out of the answer.
func (g *gapGuard) kernelException(ctx context.Context, addr netip.Addr) (EgressRoute, bool, error) {
	argv := []string{"ip", "-o", "route", "show", "exact", addr.String() + "/32"}
	if addr.Is6() {
		argv = []string{"ip", "-6", "-o", "route", "show", "exact", addr.String() + "/128"}
	}
	out, err := g.show(ctx, argv)
	if err != nil {
		return EgressRoute{}, false, err
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		r := EgressRoute{}
		metric := ""
		for i, f := range fields {
			switch f {
			case "dev":
				if i+1 < len(fields) {
					r.Dev = fields[i+1]
				}
			case "via":
				if i+1 < len(fields) {
					r.Via = fields[i+1]
				}
			case "metric":
				if i+1 < len(fields) {
					metric = fields[i+1]
				}
			}
		}
		if metric == GapDenyMetric && r.Dev != "" {
			return r, true, nil
		}
	}
	return EgressRoute{}, false, nil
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
		if err := g.run.Apply(apply); err != nil {
			errs = append(errs, fmt.Errorf("up: %s: %w", ShlexJoin(apply), err))
			continue
		}
		g.pinned[a.String()] = true
	}
	return errors.Join(errs...)
}

// reresolveEndpoint re-resolves a hostname endpoint before a redial so the
// retained exception set follows the endpoint's current addresses: a DNS
// rotation moves the server, and the cached last-known-good would keep every
// redial on the old address for the whole reconnect budget. Resolution is
// attempted through the guard's lookup seam — the deny halves blackhole the
// resolver's own query only when they cover the resolver's path, and a failed
// lookup is not fatal here: the cached last-known-good stands in, exactly the
// dial the gap has always made (the dial companion line names it). Every fresh
// address the installed coverage swallows gets its exception derived from the
// main-table truth and installed BEFORE the dial returns — the same gap-safe
// derivation repinEndpoints uses, never the pre-dial probe-and-resolve path
// whose `ip route get` the guard's own blackhole answers. Literal endpoints and
// dry-run need no resolution and change nothing.
func (g *gapGuard) reresolveEndpoint(ctx context.Context, host string) error {
	if g == nil || g.dryRun || host == "" || g.show == nil {
		return nil
	}
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	if _, err := netip.ParseAddr(name); err == nil {
		// A literal endpoint is already the address the dial carries.
		return nil
	}
	addrs, err := g.endpointAddrs(ctx, host)
	if err != nil || len(addrs) == 0 {
		// The resolver is unreachable under coverage (or answers nothing):
		// the cached address stands in and the attempt proceeds as before.
		return nil
	}
	var errs []error
	for _, a := range addrs {
		if !routeSetCarries(g.covered, a) {
			// Outside the installed coverage the address is not swallowed by
			// the deny, so it needs no exception to stay reachable.
			continue
		}
		want, werr := g.wantEgress(ctx, a)
		if werr != nil {
			errs = append(errs, werr)
			continue
		}
		have, held, kerr := g.kernelException(ctx, a)
		if kerr != nil {
			errs = append(errs, fmt.Errorf("up: gap coverage: exception lookup for %s: %w", a, kerr))
			continue
		}
		if held && have == want {
			// The kernel already holds exactly the exception this address
			// needs. An address this guard has no undo entry for yet (a
			// predecessor's route, or a leg the pre-dial install pinned) is
			// adopted so the retained walk still owns it at loop end.
			if !g.pinned[a.String()] {
				_, del := endpointException(a, have)
				g.stack.Push(del)
				g.pinned[a.String()] = true
				g.pinnedAddrs = append(g.pinnedAddrs, a)
				g.logGapLine("up: gap coverage: adopting pre-existing exception for %s via %s dev %s", a.String(), have.Via, have.Dev)
			}
			continue
		}
		apply, _ := endpointException(a, want)
		if err := g.run.Apply(apply); err != nil {
			errs = append(errs, fmt.Errorf("up: %s: %w", ShlexJoin(apply), err))
			continue
		}
		if held {
			g.logGapLine("up: gap coverage: replacing stale exception for %s (was via %s dev %s)", a.String(), have.Via, have.Dev)
		}
		if !g.pinned[a.String()] {
			_, del := endpointException(a, want)
			g.stack.Push(del)
			g.pinned[a.String()] = true
			g.pinnedAddrs = append(g.pinnedAddrs, a)
		}
	}
	// The dial target follows the fresh resolution: the first leg the resolver
	// answers is the one the exception set now carries and the dial dials
	// (dialAddr rewrites the endpoint to lastGood).
	g.lastGood = addrs[0]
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
// resolver's own query, so the dial itself never resolves; the last-known-good
// address is by construction the one the exception set keeps reachable, and the
// pre-dial re-resolution seam (reresolveEndpoint) refreshes it before the dial.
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
				g.logGapLine("up: gap coverage: adopting pre-existing exception for %s via %s dev %s", a.String(), have.Via, have.Dev)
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
				if err := g.run.Apply(apply); err != nil {
					return fmt.Errorf("up: %s: %w", ShlexJoin(apply), err)
				}
				g.logGapLine("up: gap coverage: replacing stale exception for %s (was via %s dev %s)", a.String(), have.Via, have.Dev)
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
// pins the ONE endpoint address that matters once a session is up: the address
// this session's authenticated socket actually carried. The gap dials that
// address (lastGood), so it is the only leg the retained exception set has to
// keep reachable; the endpoint's other resolved legs are candidates the pre-dial
// install could not narrow any further, and ensureSession PRUNES the ones no
// session put a socket on (pruneStalePins). A dual-stack endpoint therefore
// holds both families only when its sessions actually used both: each session
// pins its own socket address, each in its own family, and an already-pinned
// current address adds no command. The resolver is never consulted HERE — the
// socket address is carried by the session, not looked up — while the
// reconnect loop's pre-dial seam re-resolves a hostname endpoint before every
// redial and falls back to the cached address when the lookup fails
// (reresolveEndpoint). Already installed coverage and pins are
// skipped, so the common path adds no commands.
// The widen failure is deliberately a warning at the call site, not a terminal
// end: the session continues, and the next attempt re-runs the widen — the
// coverage is monotonic (installed denies are kept, pinned addresses stay
// pinned), so retrying cannot double-install. The prune is best-effort by the
// same rule: a failed delete is named and never ends a healthy session.
func (g *gapGuard) ensureSession(ctx context.Context, routes4, routes6 []netip.Prefix, endpointIP string) error {
	requested := expandGapCoverage(routes4, routes6)
	if len(requested) == 0 {
		return nil
	}
	var addrs []netip.Addr
	var socket netip.Addr
	if a, err := netip.ParseAddr(endpointIP); err == nil {
		a = a.Unmap()
		// Unmapped, so a v4-mapped socket address is pinned as the v4 /32
		// the v4 coverage carries, exactly like the session's own guard.
		addrs = append(addrs, a)
		// The address this session actually dialled is the last-known-good one
		// the gap dials from: it is the one the exception set definitely holds.
		g.lastGood = a
		socket = a
	} else if endpointIP != "" {
		g.warnf("up: gap coverage: session socket address %q unparseable (%v): no session pin installed\n", endpointIP, err)
	}
	if err := g.installGapCoverage(ctx, requested, addrs); err != nil {
		return err
	}
	g.pruneStalePins(socket)
	return nil
}

// pruneStalePins removes the endpoint exceptions this guard holds for every
// address other than keep — the pre-dial fan-out's legs the sessions never put
// a socket on, and a previous session's socket address after a redial landed on
// another one. Without it the exception set only ever grows: every resolution
// leg and every failover adds a /32 the redial (which dials lastGood) never
// uses, and none of them leaves until the loop ends. The delete is the bare
// undo form (prefix and gap metric, no via/dev), applied through the runner so
// it is logged like every other command. It is best-effort: a failure names
// itself on one gap line and the address stays in the bookkeeping, so the
// retained undo walk keeps owning a route the kernel still holds.
func (g *gapGuard) pruneStalePins(keep netip.Addr) {
	if g == nil || !keep.IsValid() {
		return
	}
	kept := g.pinnedAddrs[:0]
	for _, a := range g.pinnedAddrs {
		if a == keep {
			kept = append(kept, a)
			continue
		}
		_, del := endpointException(a, EgressRoute{})
		if err := g.run.Apply(del); err != nil {
			g.logGapLine("up: gap coverage: stale exception for %s not removed: %v", a.String(), err)
			kept = append(kept, a)
			continue
		}
		delete(g.pinned, a.String())
	}
	g.pinnedAddrs = kept
}
