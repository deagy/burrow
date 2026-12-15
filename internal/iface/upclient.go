package iface

// upclient.go holds the client side of the up flow: the UpClient entry point,
// the reconnecting client session loop (one session per loop attempt, driven
// phase by phase through upSession), and the endpoint dial helpers the session
// drives.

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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/plat"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
)

// UpClient runs the conf-path client flow. The seams let the tests pin the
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
func UpClient(ctx context.Context, cc *conf.Client, stdout, stderr io.Writer,
	run NetconfRunner, openDev func(string) (runner.TunDevice, error),
	resolveEgress egressResolver, dryRun bool) (retErr error) {

	if err := requireConfPolicyRegistered(cc.Path, cc.Shared.Policy, cc.ExplicitPolicy, cc.Shared.Experimental); err != nil {
		return err
	}
	rp := runner.NewReconnectPolicy(cc.Shared.Reconnect, stderr)
	loop := runner.NewReconnectLoop(ctx, rp, cc.Auth.ClientID, stderr)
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
	// Resolve the server identity pin from the conf's single pin source (the
	// conf parser refuses more than one) into ONE audited generation held by a
	// ServerKeyPinHolder: the legacy ServerKey element pin, the v2 pin file at
	// Pin, or the inline TrustedFingerprints. With [Server] InsecureUnpinned
	// set no pin is loaded and the session runs unpinned. Every pin source read
	// goes through the trust-anchor audit so the bytes the parser sees are
	// exactly the bytes the governance verdict checked.
	//
	// Pin expiry is judged at handshake time only: entries are judged once when
	// the generation loads, and a live session keeps flowing through rekey on
	// its captured generation — the rekey gate never re-checks pin expiry.
	// SIGUSR1 reloads the generation (audited before the bytes are trusted);
	// the reload swaps what the NEXT handshake authorizes against and leaves
	// any live session untouched.
	var pinHolder *ServerKeyPinHolder
	var err error
	switch {
	case cc.Auth.ServerKey != "":
		_, auditedPin, refusal := conf.TrustAnchorAuditBytes(os.Geteuid() == 0, cc.Auth.ServerKey)
		if refusal != nil {
			return refusal
		}
		pinBytes, ok := auditedPin[cc.Auth.ServerKey]
		if !ok {
			return fmt.Errorf("server public key file %s: %w", cc.Auth.ServerKey, fs.ErrNotExist)
		}
		pinHolder, err = NewServerKeyPinHolderElement(stderr, cc.Auth.ServerKey, pinBytes)
		if err != nil {
			return err
		}
	case cc.Auth.Pin != "":
		_, auditedPin, refusal := conf.TrustAnchorAuditBytes(os.Geteuid() == 0, cc.Auth.Pin)
		if refusal != nil {
			return refusal
		}
		pinData, ok := auditedPin[cc.Auth.Pin]
		if !ok {
			return fmt.Errorf("server pin file %s: %w", cc.Auth.Pin, fs.ErrNotExist)
		}
		pinHolder, err = NewServerKeyPinHolderPinFile(stderr, cc.Auth.Pin, pinData)
		if err != nil {
			return err
		}
	case len(cc.Auth.TrustedFingerprints) > 0:
		pinHolder = NewServerKeyPinHolderFingerprints(cc.Auth.TrustedFingerprints)
	}

	// SIGUSR1 is the client reload signal (the systemd unit's ExecReload): it
	// re-reads the pin source under governance and swaps the generation as one
	// unit. The refusal path keeps the previous generation and logs why; the
	// success path logs one line naming the path, sha256, and old/new
	// fingerprints. SIGHUP keeps its full-teardown meaning — this handler is
	// installed only on the client/up path and changes no other signal's
	// disposition. Off unix the signal does not exist, so the watch reports it
	// and this client says so once instead of waiting for a signal that can
	// never arrive: the generation loaded at start stays in force until a
	// restart.
	if pinHolder.Reloadable() {
		reloadCh := make(chan os.Signal, 1)
		stopReload, watched := plat.WatchIdentityReload(reloadCh)
		defer func() {
			stopReload()
			close(reloadCh)
		}()
		if watched {
			go func() {
				for range reloadCh {
					// Reload logs its own failure or success; the previous
					// generation stays in force on refusal.
					_ = pinHolder.Reload()
				}
			}()
		} else {
			_, _ = fmt.Fprintln(stderr, "burrow: identity reload signal unavailable on this platform; restart to load a changed pin")
		}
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
	// The conf names the endpoint host:port; the gap's install and its
	// pre-dial re-resolution both care about the host alone.
	endpointName := ep.Host
	if endpointName == "" {
		endpointName = ep.Addr
	}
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
		if err := gap.install(ctx, cc.AllowedIPs, endpointName); err != nil {
			return err
		}
	}

	attempt := 0
	for {
		// Before every redial (never the first session): re-resolve the
		// hostname endpoint so the exception set follows a DNS rotation —
		// the fresh exception is installed before the dial dials the newly
		// resolved address, and a failed lookup falls back to the cached
		// last-known-good — then re-derive the endpoint exception from the
		// kernel and replace it when missing or stale. An uplink change
		// flushes the route and the in-memory record would keep claiming it
		// — every redial would then be swallowed by the gap's own blackhole
		// until the budget ran out. A re-resolution or re-pin failure is
		// logged and does not stop the dial: the dial itself is the honest
		// failure signal and the attempt carries it.
		if attempt > 0 && gap != nil {
			if err := gap.reresolveEndpoint(ctx, endpointName); err != nil {
				_, _ = fmt.Fprintf(stderr, "up: gap coverage: endpoint re-resolution: %v\n", err)
			}
			if err := gap.repinEndpoints(ctx); err != nil {
				_, _ = fmt.Fprintf(stderr, "up: gap coverage: redial re-pin: %v\n", err)
			}
		}
		// Every attempt authorizes against the CURRENT generation: a SIGUSR1
		// reload swaps what the next handshake verifies against, while the
		// live session keeps its captured generation untouched.
		gen := pinHolder.Snapshot()
		out := upClientSession(loop, ctx, cc, ep, pool, identitySeed, gen,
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

// upSession carries one conf-path client session across its phase functions.
// upClientSession drives every phase in order — auth-timeout coercion, dial +
// auth + handshake (through the shared establish seam, session_establish.go),
// the network-info record, the device plan, the device open and apply, the up
// hook, and the packet pump — and defers s.teardown once the device exists.
// Fields fill phase by phase; out accumulates the session end exactly the way
// the single inline function recorded it, so the trigger table reads the same
// outcome. The decomposition moves code along the phase comments the inline
// body already carried; no line, command, exit classification, or defer order
// changed.
type upSession struct {
	loop         *runner.ReconnectLoop
	ctx          context.Context
	cc           *conf.Client
	ep           *conf.Endpoint
	pool         []string
	identitySeed []byte
	// pinGen is the pin generation this session captured at its start: the
	// handshake verifies against it and nothing in the session or rekey path
	// re-judges it. A reload swaps the holder's generation, never this one.
	pinGen    ServerKeyPinGeneration
	serverKey []byte
	// serverBundlePins holds the live full-bundle pins from [Server] Pin;
	// trustedFingerprintPins holds the inline [Server] TrustedFingerprints.
	// Both are nil when no pin source is set (InsecureUnpinned).
	serverBundlePins       [][]byte
	trustedFingerprintPins []string

	// espSeed is the epoch seed this session captured at its establish seam
	// for the ESP client handoff, and espPlane is the installed client kernel
	// plane. Both stay unset unless the conf declares DataPlane = esp.
	espSeed  []byte
	espPlane *runner.ESPClientPlane

	run           NetconfRunner
	openDev       func(string) (runner.TunDevice, error)
	resolveEgress egressResolver
	gap           *gapGuard
	dryRun        bool
	stdout        io.Writer
	stderr        io.Writer

	// out is the session end the reconnect trigger table reads. The outer
	// deferred copy in upClientSession reads it back last, after teardown has
	// had its say, mirroring the named return the inline body carried.
	out runner.SessionOutcome

	// Teardown state, filled by the device phase and read by s.teardown at
	// session end: the opened device, its real name, the LIFO undo stack,
	// whether the up/setup phase completed (the down hook's gate), and the
	// pump's lifecycle plus its session cancel.
	dev           runner.TunDevice
	name          string
	undoWalk      *undoStack
	setupDone     bool
	lc            *runner.ClientLifecycle
	cancelSession context.CancelFunc

	// pinOwnerships is the endpoint-pin state the teardown's ownership rule
	// reads: one entry per family whose session pin was installed, carrying
	// the undo argv, the replacement's shape, and the saved prior state's
	// restore argv. Filled by the plan phase, consumed by teardown.
	pinOwnerships []endpointPinOwnership
}

// endpointPinOwnership is one family's endpoint-pin state for the teardown
// ownership rule: the undo argv the walk would run to remove the replacement,
// the replacement's shape (next hop and device) the kernel route must still
// carry for Burrow to own it, and the restore argv that re-adds the prior
// state the replace destroyed (nil when nothing was saved). dest is the pin's
// prefix, exactly as the commands name it.
type endpointPinOwnership struct {
	dest     string
	v6       bool
	via      string
	dev      string
	undo     []string
	priorTyp string   // the destroyed prior state's route type ("" = none saved)
	restore  []string // argv re-adding the prior state (nil = none owed)
}

// showArgv is the read-only kernel query the ownership rule runs against the
// pin's prefix: the exact-route lines at it, in the pin's family.
func (o endpointPinOwnership) showArgv() []string {
	argv := []string{"ip"}
	if o.v6 {
		argv = append(argv, "-6")
	}
	return append(argv, "-o", "route", "show", "exact", o.dest)
}

// exactRouteLine is one parsed line of `ip [-6] -o route show exact <prefix>`:
// a route type (blackhole, unreachable, prohibit — typ set, the prefix is the
// second field), or a normal route carrying its next hop, device, and metric
// (the kernel omits the metric field at metric 0). prefix is the line's own
// prefix, parsed so the caller can check it against the queried destination.
type exactRouteLine struct {
	prefix netip.Prefix
	typ    string
	via    string
	dev    string
	metric int
}

// parseExactRoutes parses exact-route output into its lines. Lines the parser
// cannot make sense of are skipped. Two kernel facts gate which lines count as
// answers to `route show exact <dest>`: the output prints ONLY routes at the
// queried prefix (a line at any other prefix is not an answer to this query —
// and a `route get` answer, which the shimmed test harness conflates with it,
// can name a different prefix), and route-table output never carries the
// route-get-only fields src/uid/cache (a line carrying any of them is a
// lookup answer, not a route-table line). dest is the queried prefix in
// canonical form; an unparseable dest gates nothing but still skips the
// route-get-field lines.
func parseExactRoutes(out string, dest string) []exactRouteLine {
	var destPrefix netip.Prefix
	if p, err := netip.ParsePrefix(dest); err == nil {
		destPrefix = p
	}
	var lines []exactRouteLine
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		// Route-get-only fields: route-table output never prints them, so a
		// line carrying one is a lookup answer, not a route-table line.
		if hasRouteGetField(fields) {
			continue
		}
		r := exactRouteLine{}
		prefixTok := fields[0]
		if prefixTok == "blackhole" || prefixTok == "unreachable" || prefixTok == "prohibit" {
			if len(fields) < 2 {
				continue
			}
			r.typ = prefixTok
			prefixTok = fields[1]
		}
		// The kernel prints the prefix bare (no /len) in exact-route output:
		// a prefix parses as a prefix, a bare address parses as an address
		// whose host-length prefix is the line's route.
		linePrefix, ok := parseRoutePrefix(prefixTok)
		if !ok {
			continue
		}
		r.prefix = linePrefix
		// Only lines at the queried prefix answer the exact query.
		if destPrefix.IsValid() && linePrefix != destPrefix {
			continue
		}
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
		lines = append(lines, r)
	}
	return lines
}

// hasRouteGetField reports whether the line's fields carry a route-get-only
// field: `ip route show` output never prints src, uid, or cache, so a line
// carrying any of them is a route-get lookup answer, not a route-table line.
// The src/uid checks are pair-aware — route-get prints `src <addr>` and
// `uid <n>` — so a device merely named "src" (printed as `dev src`) does not
// trip the gate.
func hasRouteGetField(fields []string) bool {
	for i, f := range fields {
		switch f {
		case "cache":
			return true
		case "src":
			if i+1 < len(fields) {
				if _, err := netip.ParseAddr(fields[i+1]); err == nil {
					return true
				}
			}
		case "uid":
			if i+1 < len(fields) {
				if _, err := strconv.Atoi(fields[i+1]); err == nil {
					return true
				}
			}
		}
	}
	return false
}

// parseRoutePrefix parses a route line's prefix token: the kernel prints the
// prefix bare (no /len) in exact-route output, so a prefix parses as a prefix
// and a bare address parses as the host-length prefix of that address.
func parseRoutePrefix(tok string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(tok); err == nil {
		return p, true
	}
	if a, err := netip.ParseAddr(tok); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// operatorRouteSuitable reports whether exact-route output already holds a
// route that reaches the endpoint and that Burrow may leave in place: a normal
// route (not a type route — a blackhole carries nothing), with a device (an
// egress that can carry traffic), and not Burrow's own gap coverage at the gap
// metric. A suitable operator route — or a predecessor's leftover pin, which
// the kernel cannot tell apart from one — makes the endpoint reachable without
// Burrow's pin, so the plan leaves it alone and registers no undo for it.
func operatorRouteSuitable(out string, dest string) bool {
	for _, r := range parseExactRoutes(out, dest) {
		if r.typ == "" && r.dev != "" && r.metric != gapDenyMetricValue {
			return true
		}
	}
	return false
}

// priorStateRestore scans exact-route output for the prior state a metric-0
// replace destroys: a metric-0 type route at the prefix (a blackhole the
// operator put there — the metric-0 replace overwrote it; routes at any other
// metric coexist with the pin and are never destroyed, and a normal prior
// route is suitable and never replaced at all). It returns the prior route's
// type and the argv that re-adds it (the prefix in the pin's canonical form —
// the kernel prints type routes bare), or ("", nil) when nothing was
// destroyed.
func priorStateRestore(out string, v6 bool, dest string) (string, []string) {
	for _, r := range parseExactRoutes(out, dest) {
		if r.typ != "" && r.metric == 0 {
			argv := []string{"ip"}
			if v6 {
				argv = append(argv, "-6")
			}
			return r.typ, append(argv, "route", "add", r.typ, dest)
		}
	}
	return "", nil
}

// priorTypeHeld reports whether exact-route output still holds a metric-0
// route of the given type: the saved prior state intact — the replace never
// destroyed it, or it came back — so no restore is owed.
func priorTypeHeld(out string, typ string, dest string) bool {
	for _, r := range parseExactRoutes(out, dest) {
		if r.typ == typ && r.metric == 0 {
			return true
		}
	}
	return false
}

// recordPinOwnership builds the ownership record for an installed pin: the
// undo argv, the replacement's shape, and — when the plan-time read saw a
// metric-0 type route the replace destroyed — the prior state's type and its
// restore argv. An unreadable plan-time read records the undo and shape only;
// the teardown rule re-reads the kernel either way.
func (s *upSession) recordPinOwnership(dest string, v6 bool, via, dev string, undo []string, prior string, probed bool) endpointPinOwnership {
	o := endpointPinOwnership{dest: dest, v6: v6, via: via, dev: dev, undo: undo}
	if probed {
		if typ, restore := priorStateRestore(prior, v6, dest); typ != "" {
			o.priorTyp = typ
			o.restore = restore
		}
	}
	return o
}

// undoWouldDeleteForeign reports whether the pin's undo argv, run against the
// kernel's current exact-route lines, would delete a route Burrow does not
// own. The kernel matches a delete on the fields it names and ignores the
// metric it does not, deleting the FIRST matching line: the pin's undo names
// the prefix and (for an off-link replacement) the next hop and device, so a
// blackhole (a type route) never matches it, a via-named undo matches only an
// exact-shape line, and an on-link undo matches any line on the device.
// Burrow owns its gap coverage (metric 9100 — an early delete is the same
// teardown outcome) and its metric-0 replacement (the exact shape it
// installed — a same-shape foreign route is indistinguishable in the kernel,
// a documented limitation, and a foreign twin at another metric the undo
// reaches first); every other matching line is foreign, and when it is the
// first match the undo must not run.
func undoWouldDeleteForeign(out string, o endpointPinOwnership) bool {
	for _, r := range parseExactRoutes(out, o.dest) {
		if r.typ != "" {
			continue // a delete naming no type never matches a type route
		}
		if r.dev != o.dev {
			continue
		}
		if o.via != "" && r.via != o.via {
			continue // the undo names the via: only an exact-shape line matches
		}
		// First matching line decides.
		if r.metric == gapDenyMetricValue {
			return false // Burrow's gap coverage, deleted early is the same outcome
		}
		if r.metric != 0 {
			return true // a foreign route at another metric the undo would reach
		}
		if r.via == o.via {
			return false // Burrow's replacement (or an indistinguishable twin)
		}
		return true // an on-link undo reached a foreign via-shaped metric-0 line
	}
	return false // nothing matches: the delete is ESRCH-benign
}

// dropUndoCmd removes the first recorded undo command equal to argv from the
// walk, reporting whether it was found. The ownership rule needs it: a pin
// whose replacement has been taken over by a foreign route must not run its
// delete. It reaches into the stack's records directly because the stack's own
// file is outside this lane's scope.
func dropUndoCmd(walk *undoStack, argv []string) bool {
	walk.mu.Lock()
	defer walk.mu.Unlock()
	for i, c := range walk.cmds {
		if slices.Equal(c, argv) {
			walk.cmds = slices.Delete(walk.cmds, i, i+1)
			return true
		}
	}
	return false
}

// upPlan is the resolved device plan the plan phase hands the device phase:
// the validated record fields, the route sets, the endpoint-guard inputs, the
// probed egress routes, and the apply/undo command list.
type upPlan struct {
	// name is the conf's device name: the plan is built and the dry-run
	// summary printed with it; the live path re-reads the opened device's
	// name for teardown (the inline name variable).
	name      string
	assigned  netip.Addr
	mtu       int
	routes    []netip.Prefix
	routeStrs []string
	// routes6 is the session's v6 route set (nil when the record carries no
	// v6 assignment), mirrored into the retained gap coverage.
	routes6 []netip.Prefix
	// endpointIP/guard4/ep6/needsGuard are the endpoint-guard inputs: the
	// address the session socket carries, the v4 pin's address, the endpoint's
	// v6 family when it has one, and whether a route would carry the endpoint
	// into the tunnel.
	endpointIP string
	guard4     string
	ep6        netip.Addr
	needsGuard bool
	// needsDefault/needsDefault6 record an emitted default in each family
	// (the split-half routes and the selection probe).
	needsDefault  bool
	needsDefault6 bool
	// egress/egress6 are the pre-session egress routes probed before the
	// device opened, one per family, feeding the endpoint pins' via/dev.
	egress  EgressRoute
	egress6 EgressRoute
	cmds    []netcmd
}

// upClientSession runs exactly one conf-path client session — dial, auth,
// tunnel handshake, network-info record, device plan, lifecycle, packet
// plane — and reports how it ended in the terms the reconnect trigger table
// reads. Every log line, applied command, and error is what the same code
// produced before the reconnect loop existed; the runner.SessionOutcome records the stage as the steps
// run, so no pinned message is re-worded. The deferred per-session teardown is
// the one-shot teardown (down hook, LIFO undo walk, link down,
// device close) scoped to the session that registered it, which is also the
// rebuild requirement: the undo completes before the loop re-dials.
func upClientSession(loop *runner.ReconnectLoop, ctx context.Context, cc *conf.Client, ep *conf.Endpoint,
	pool []string, identitySeed []byte, pinGen ServerKeyPinGeneration, run NetconfRunner,
	openDev func(string) (runner.TunDevice, error), resolveEgress egressResolver,
	gap *gapGuard, dryRun bool, stdout, stderr io.Writer) (out runner.SessionOutcome) {
	s := &upSession{
		loop: loop, ctx: ctx, cc: cc, ep: ep, pool: pool,
		identitySeed: identitySeed, pinGen: pinGen,
		run: run, openDev: openDev, resolveEgress: resolveEgress,
		gap: gap, dryRun: dryRun, stdout: stdout, stderr: stderr,
	}
	// Only the pin field of the generation's own kind reaches the establish
	// spec: auth refuses element, bundle, and fingerprint pins as mutually
	// exclusive, and a bundle generation also carries its kept fingerprints
	// for logging — passing those alongside the bundles would trip the
	// refusal before any byte is written.
	switch pinGen.Kind {
	case PinKindElement:
		s.serverKey = pinGen.Element
	case PinKindBundle:
		s.serverBundlePins = pinGen.Bundles
	case PinKindFingerprint:
		s.trustedFingerprintPins = pinGen.Fingerprints
	}
	// An operator signal outranks every other end observation:
	// this path's process context is cancelled only by SIGINT/SIGTERM. The
	// session end is read back from s.out last — after the deferred teardown
	// has amended it — exactly where the inline named return was set.
	defer func() {
		out = s.out
		out.Signal = ctx.Err() != nil
	}()

	// The conf format carries no auth-timeout key, so an unset (zero) value
	// takes the flag default rather than "disabled", matching the flags. The
	// rewrite is logged once and the coerced value replaces the conf field,
	// so later session attempts stop re-deriving it. It is done before the
	// dial: the notice must land regardless of whether the session gets to
	// the handshake.
	authTimeout := s.coerceAuthTimeout()

	// Step 2: dial and run the v4 handshake with plane=packet through the
	// shared establish seam (dial, auth, identity log, tunnel handshake, rekey
	// binder — session_establish.go). The conf path passes no SeenFingerprint:
	// it pins and verifies every attempt through the required
	// [Server].ServerKey, so the flag path's cross-session pin has nothing
	// extra to enforce here (the asymmetry is intentional).
	c, stopCancel, ok := s.establish(authTimeout)
	if !ok {
		return out
	}
	defer CloseLogged(c, stderr) // the session's own close: after pumps and classification, once per session
	defer stopCancel()           // the cancellation watcher ends with the session that owns the transport

	// Step 3: read and validate the network-info record, then resolve the
	// device configuration from it. Reconnect: every session configures itself
	// from the record its own server just wrote.
	rec, ok := s.readRecord(c)
	if !ok {
		return out
	}
	// The ESP data-plane phase: when the client's conf declares DataPlane =
	// esp, the daemon's inner-address record is REQUIRED — it rides the same
	// establishment flush right after netinfo — and the handoff installs the
	// client's kernel plane before the device phase runs. Record absence or
	// invalidity is a named failure with zero kernel objects; a handoff
	// failure is named by the handoff itself (owner's ruling of 2026-12-13).
	// The cleanup defer covers every exit path below. Dry-run mutates nothing,
	// so the kernel plane is never installed there.
	if s.cc.Shared.DataPlane == conf.DataPlaneESP && !s.dryRun {
		plane, herr := s.espHandoff(c, rec)
		if herr != nil {
			s.out.Err = herr
			return out
		}
		defer func() { _ = plane.Cleanup() }()
		s.espPlane = plane
	}
	p, ok := s.buildPlan(c, rec)
	if !ok {
		return out
	}
	if dryRun {
		s.dryRunPreview(rec, p)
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
	dev, err := OpenDevice(ctx, openDev, cc.Tun.Name, gap != nil)
	if err != nil {
		s.out.Err = err
		return out
	}
	s.dev = dev
	s.name = dev.Name()
	// setupDone records that the up/setup phase was reached AND completed:
	// the plan applied and, when configured, --up-cmd succeeded. --down-cmd
	// is the counterpart of that phase and runs only after it:
	// a setup that failed partway (say the first ip command) never reached
	// the phase, and running the down hook for it tore down state the
	// operator's script had never brought up.
	s.undoWalk = NewUndoStack(run)
	// The endpoint pin is a route on the physical egress: if an uplink change
	// (or an external down) flushes it before teardown, ESRCH on its delete is
	// the achieved state, not a failure. Only the physical-egress pin is
	// exempt — live-TUN addr/route ops and link ops still count.
	if p.needsGuard {
		s.undoWalk.SetPhysicalEgress(p.egress.Dev)
	}
	// The endpoint pin's next hop is dropped by the policy table's local/
	// connected shape: install the same pin inside the table that served the
	// lookup, so the endpoint resolution — and the next redial — goes
	// through it. A failure degrades to the on-link pin and the warning.
	if p.needsGuard && p.egress.Table != "" && p.egress.Table != "main" {
		_ = installPolicyTablePin(run, s.undoWalk, p.guard4, p.egress, stderr)
	}
	// The v6 mirror of the v4 fix (H2): a policy-table v6 egress resolves the
	// endpoint on-link without the in-table pin, and the on-link /128 then
	// falls into the tunnel's own default — self-consumption black-hole with
	// a clean exit=0. Install the pin inside the owning table with the gateway
	// when the lookup came from one, else warn. The main-table v6 path keeps
	// today's exact commands.
	installV6EndpointPolicyTablePin(run, s.undoWalk, p.ep6.String(), p.egress6, stderr)
	// The teardown defers registered here run before the outcome read-back
	// above and after the session close and cancellation watcher registered
	// earlier — the same LIFO order the inline defers held.
	defer s.teardown()

	if err := applyPlan(run, s.undoWalk, p.cmds); err != nil {
		s.out.Err = err
		return out
	}

	// The halves beat a pre-existing default on prefix length in theory; the
	// probe confirms it in fact. A lost selection is a half-applied tunnel
	// that silently carries nothing, so it aborts the session through the same
	// deferred teardown — nothing is left applied, and the run ends non-zero.
	if p.needsDefault || p.needsDefault6 {
		if verr := VerifyDefaultSelection(ctx, resolveEgress, s.name, p.needsDefault, p.needsDefault6); verr != nil {
			s.out.Err = verr
			return out
		}
	}

	// Retained deny coverage widens to what THIS session actually routed (the
	// fallback prefixes a conf without AllowedIPs derives from the record) and
	// re-pins the address this session's socket carries, so the gap after this
	// session is covered even when conf-level coverage was empty or the DNS
	// endpoint resolved elsewhere.
	if gap != nil {
		if gerr := gap.ensureSession(ctx, p.routes, p.routes6, p.endpointIP); gerr != nil {
			// A mid-session widen failure is a degradation, not a death:
			// one named warning, the session continues, and the next attempt
			// retries the widen (coverage is monotonic).
			_, _ = fmt.Fprintf(stderr, "up: gap coverage: session widen: %v\n", gerr)
		}
	}

	// Step 7: the UpCmd hook after the device state is applied and before
	// traffic; a failure unwinds through the deferred teardown.
	if cc.Tun.UpCmd != "" {
		if err := runner.RunHook(stderr, "up", cc.Tun.UpCmd, s.name); err != nil {
			s.out.Err = err
			return out
		}
	}
	s.setupDone = true

	// Step 8: the client lifecycle and the packet forwarder, to
	// session end. The lifecycle's recorded reason classifies the exit:
	// a rekey failure or liveness timeout ends non-zero naming the reason,
	// truncation ends non-zero with state=truncated, and a clean end — or a
	// user cancel whose transport teardown races the forwarder — ends 0.
	s.runPump(c, rec, p.mtu)
	return out
}

// coerceAuthTimeout is the auth-timeout coercion phase (it runs before the
// dial so the notice lands whatever the session does): the conf format carries
// no auth-timeout key, so an unset (zero) value takes the flag default rather
// than "disabled", matching the flags. The rewrite is logged once and the
// coerced value replaces the conf field, so later session attempts stop
// re-deriving it.
func (s *upSession) coerceAuthTimeout() time.Duration {
	authTimeout := s.cc.Shared.AuthTimeout
	if authTimeout == 0 && !s.cc.Shared.AuthTimeoutSet {
		_, _ = fmt.Fprintln(s.stderr, "up: auth-timeout unset; defaulting to 10s (the flag path treats --auth-timeout 0 as disabled)")
		authTimeout = upAuthTimeout
		s.cc.Shared.AuthTimeout = upAuthTimeout
	}
	return authTimeout
}

// dial is the dial phase: the session keeps the caller's context; only a pool
// attempt is bounded by the dial timeout, exactly like the flag path. The
// conf's endpoint string is replaced by the last-known-good address while the
// gap coverage is retained: during the gap the retained deny swallows the
// resolver's own query, and these are the one addresses the guard's exceptions
// keep reachable. The companion line names the rewrite before the dial line
// the establish seam prints.
func (s *upSession) dial(ctx context.Context) (net.Conn, error) {
	if line := s.gap.dialCompanion(s.ep.Addr, s.pool); line != "" {
		_, _ = fmt.Fprintln(s.stderr, line)
	}
	return dialUpConn(ctx, s.cc.Shared.Net, s.gap.dialAddr(s.ep.Addr), s.cc.Shared.DialTimeout, s.gap.dialPoolAddr(s.pool))
}

// establish runs the dial and the shared establish sequence
// (EstablishClientSession) with the conf path's shape: the resolved pin source
// (element, bundle pins, fingerprint pins) or none under InsecureUnpinned,
// plane=packet, no flag-path extras. The returned Conn is established with
// its rekey binder installed; ok=false means out names the session end and
// the caller returns it.
func (s *upSession) establish(authTimeout time.Duration) (c *tunnel.Conn, stopCancel func(), ok bool) {
	// The conf suite is validated at load; map it here defensively so a
	// malformed name can never reach auth as a wire byte.
	suiteID, err := conf.SuiteID(s.cc.Auth.Suite)
	if err != nil {
		s.out.Stage = runner.StageLocal
		s.out.Err = err
		return nil, nil, false
	}
	// The ESP data plane pins the sealed hybrid suite at establishment (the
	// owner's ruling of 2026-12-14): the ESP rekey track derives every
	// chained epoch through the hybrid chain, so this hello declares hybrid
	// regardless of [Auth].Suite. The daemon admits it and the negotiated
	// session records 0x02; a daemon that does not admit hybrid refuses the
	// session by name (fail closed). The userspace plane never reaches this
	// line: its DataPlane value is not conf.DataPlaneESP.
	if s.cc.Shared.DataPlane == conf.DataPlaneESP {
		suiteID = 0x02 // the sealed hybrid suite byte (conf.SuiteHybrid)
	}
	c, stopCancel, _, ok = EstablishClientSession(EstablishSpec{
		Ctx:                    s.ctx,
		Dial:                   s.dial,
		ClientID:               s.cc.Auth.ClientID,
		IdentitySeed:           s.identitySeed,
		ServerPublicKey:        s.serverKey,
		ServerBundlePins:       s.serverBundlePins,
		TrustedFingerprintPins: s.trustedFingerprintPins,
		Suite:                  suiteID,
		AuthTimeout:            authTimeout,
		Mode:                   "packet",
		Policy:                 s.cc.Shared.Policy,
		Net:                    s.cc.Shared.Net,
		Addr:                   s.ep.Addr,
		Pool:                   s.pool,
		ReadTimeout:            s.cc.Shared.ReadTimeout,
		WriteTimeout:           s.cc.Shared.WriteTimeout,
		Stderr:                 s.stderr,
		// The epoch seed seam: this conf client always runs the packet plane,
		// so the capture feeds the ESP handoff when the conf declares it;
		// sessions on any other plane leave the seed unused (owner's ruling
		// of 2026-12-13).
		SeedCapture: func(seed []byte) {
			s.espSeed = seed
		},
	}, &s.out)
	if !ok {
		return nil, nil, false
	}
	return c, stopCancel, true
}

// readRecord is the record phase: the server writes the network-info record as
// its first downlink frame; it is read before the lifecycle monitor and the
// packet forwarder start so the packet stream sees only framed packets. A
// decode error ends the session. Reconnect: every session consumes the record
// its own server just wrote.
func (s *upSession) readRecord(c *tunnel.Conn) (runner.NetinfoRecord, bool) {
	s.out.Stage = runner.StageRecord
	rec, err := runner.DecodeNetinfo(c)
	if err != nil {
		s.out.Err = err
		return runner.NetinfoRecord{}, false
	}
	// Everything from here to the pump is local resolution and local
	// commands: a refusal here is a conf-vs-record disagreement, terminal.
	s.out.Stage = runner.StageLocal
	_, _ = fmt.Fprint(s.stderr, FormatNetinfoLine(s.cc.Auth.ClientID, rec))
	return rec, true
}

// espHandoff is the ESP data-plane phase of an esp-declared conf session: it
// reads the daemon's inner-address record (required — absence or invalidity is
// a named failure with zero kernel objects and no silent userspace fallback),
// then installs the client's kernel plane through runner.ESPClientHandoff. The
// caller defers the plane's cleanup so every exit path tears it down.
func (s *upSession) espHandoff(c *tunnel.Conn, rec runner.NetinfoRecord) (*runner.ESPClientPlane, error) {
	innerRec, perr := runner.RequireInnerAddrRecord(c, s.cc.Shared.ReadTimeout)
	if perr != nil {
		return nil, perr
	}
	plane, herr := runner.ESPClientHandoff(s.ctx, runner.ESPClientHandoffSpec{
		Ctx:           s.ctx,
		Conn:          c,
		ClientInnerV4: rec.TunIP,
		ClientInnerV6: rec.Tun6,
		ServerInnerV4: innerRec.ServerV4,
		ServerInnerV6: innerRec.ServerV6,
		EpochSeed:     s.espSeed,
		RekeyCadence:  s.cc.Life.Rekey,
		// The watcher's ask path is the client's own sealed rekey exchange
		// (rekeyMu-serialized; ErrRekeyInProgress is benign).
		AskRekey: func(ctx context.Context) error { return c.Rekey(ctx) },
		Logf: func(format string, args ...any) {
			_, _ = fmt.Fprintf(s.stderr, format, args...)
		},
	})
	if herr != nil {
		return nil, herr
	}
	return plane, nil
}

// The two named ESP-budget floor refusals (owner's ruling of 2026-12-15): a
// kernel-ESP session whose locally computed budget lands under the device
// floor refuses — never clamps — and the named error tells which source
// produced the budget: the live outer route lookup, or the configured
// esp_outer_mtu override. The floor itself is arbitrated by
// conf.ValidateDeviceMTU, whose sentinel text quotes the breached floor.
var (
	// ErrESPBudgetBelowFloorLive names a refusal where the ESP budget computed
	// from the live outer route lookup to the outer peer is below the device
	// floor: the outer path is genuinely too small for the ESP overhead.
	ErrESPBudgetBelowFloorLive = errors.New("ESP budget from the live outer route is below the device floor")
	// ErrESPBudgetBelowFloorOverride names a refusal where the configured
	// esp_outer_mtu override yields an ESP budget below the device floor: the
	// operator named an outer path the kernel cannot carry the session on.
	ErrESPBudgetBelowFloorOverride = errors.New("configured esp_outer_mtu yields an ESP budget below the device floor")
)

// buildPlan is the plan phase: validate the record against the conf (the v4
// and v6 mismatch rules, the MTU budget and floors — all before any command
// runs), resolve the route sets, compute the endpoint guard, probe the
// pre-session egress (step 4, through the runner so it is logged and printed
// in dry-run), and build the apply/undo plan (step 6): address, link, each
// AllowedIPs route in conf order with the endpoint /32 inserted ahead of the
// first route that would carry the endpoint with it, then for the default
// route the endpoint /32 via the pre-session egress and finally default dev
// tun, mirrored for v6 when the record carries an IPv6 assignment.
func (s *upSession) buildPlan(c *tunnel.Conn, rec runner.NetinfoRecord) (upPlan, bool) {
	var p upPlan
	p.name = s.cc.Tun.Name
	assigned := rec.TunIP
	p.assigned = assigned
	if s.cc.AddressSet && s.cc.Address.Compare(assigned) != 0 {
		s.out.Err = fmt.Errorf("address mismatch: conf %s, server assigned %s", s.cc.Address, assigned)
		return p, false
	}
	// The v6 mismatch rules, evaluated before any command runs (this is above
	// the egress probe and the apply plan). conf Address6 set but the record
	// carries no v6 assignment fails closed (no silent v6-off); a set-but-
	// different assignment uses the same message shape as v4. A record that
	// carries v6 while the conf is silent applies v6 anyway (server knows best).
	if s.cc.Address6Set {
		if !rec.Tun6.IsValid() {
			s.out.Err = fmt.Errorf("up: conf sets Address6 but server assigned no IPv6")
			return p, false
		}
		if s.cc.Address6.Compare(rec.Tun6) != 0 {
			s.out.Err = fmt.Errorf("address mismatch: conf %s, server assigned %s", s.cc.Address6, rec.Tun6)
			return p, false
		}
	}
	// An explicit AllowedIPs6 is a v6 policy promise, and the whole v6 block
	// — those routes included — runs only when the record carries an IPv6
	// assignment. The same record with no v6 would therefore apply none of the
	// promised routes in silence and leave every v6 flow on the physical
	// default in cleartext. Fail closed on the same pre-command boundary as
	// Address6: nothing has run yet here, so the refusal mutates nothing.
	if s.cc.AllowedIPs6 != nil && !rec.Tun6.IsValid() {
		s.out.Err = fmt.Errorf("up: conf sets AllowedIPs6 but server assigned no IPv6")
		return p, false
	}
	mtu := rec.Mtu
	p.mtu = mtu
	maxMTU := tunnel.MaxFrame - c.Overhead() - 2 // the packet codec's 2-byte length prefix
	if mtu > maxMTU {
		s.out.Err = fmt.Errorf("burrow: assigned mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
			mtu, maxMTU, s.cc.Shared.Policy, tunnel.MaxFrame, c.Overhead())
		return p, false
	}
	// The kernel-ESP budget (owner's ruling of 2026-12-15): an ESP session's
	// device MTU is bounded by the outer path. The TUN device carries the ESP
	// overhead — header, ICV, pad trailer, the outer IP header, and UDP
	// encapsulation — out of the outer path MTU, so each peer computes its
	// budget locally from the outer route to the outer peer address (the
	// transport's remote, same source the kernel plane rides), or from the
	// configured esp_outer_mtu override when one is set. The lookup runs only
	// at a real open: dry-run never consults live netlink, so its pins stay
	// deterministic. A budget under the device floor refuses by name —
	// quoting the computed budget and the floor — rather than clamping, and
	// the named sentinel says which source produced it. The budget caps the
	// device MTU here; the userspace codec path keeps its own frame cap.
	if s.cc.Shared.DataPlane == conf.DataPlaneESP && !s.dryRun {
		outerHost := ""
		if ra := c.RemoteAddr(); ra != nil {
			if h, _, perr := net.SplitHostPort(ra.String()); perr == nil {
				outerHost = h
			}
		}
		if outerHost == "" {
			fallback := s.ep.Addr
			if fallback == "" {
				fallback = s.pool[0]
			}
			if h, _, perr := net.SplitHostPort(fallback); perr == nil {
				outerHost = h
			}
		}
		outerIP := net.ParseIP(outerHost)
		if outerIP == nil {
			s.out.Err = fmt.Errorf("up: ESP outer peer address %q is unusable", outerHost)
			return p, false
		}
		var outerMTU int
		override := s.cc.Shared.ESPOuterMTUSet
		if override {
			outerMTU = s.cc.Shared.ESPOuterMTU
		} else {
			routeMTU, rerr := xfrm.OuterRouteMTU(outerIP)
			if rerr != nil {
				s.out.Err = fmt.Errorf("up: ESP outer route lookup to %s failed: %w", outerIP, rerr)
				return p, false
			}
			outerMTU = routeMTU
		}
		budget := xfrm.MTUBudget(outerMTU, outerIP.To4() == nil, true)
		if ferr := conf.ValidateDeviceMTU(budget, rec.Tun6.IsValid()); ferr != nil {
			sentinel := ErrESPBudgetBelowFloorLive
			source := "the live outer route"
			if override {
				sentinel = ErrESPBudgetBelowFloorOverride
				source = fmt.Sprintf("the configured esp_outer_mtu override (%d)", outerMTU)
			}
			s.out.Err = fmt.Errorf("up: ESP budget %d from %s breaches the device floor: %w: %w",
				budget, source, sentinel, ferr)
			return p, false
		}
		// The honored budget is reported in the session log line, in the same
		// stderr idiom the neighbor pins use (the endpoint-pin and netinfo
		// lines): the override source names the configured value, the live
		// source names the outer peer and the route MTU it measured. The line
		// only lands once the budget clears the floor — a refused budget is
		// already reported by the named error above — and dry-run never
		// reaches here, so its pins stay silent.
		if override {
			_, _ = fmt.Fprintf(s.stderr, "up: ESP budget %d computed from configured esp_outer_mtu %d\n", budget, outerMTU)
		} else {
			_, _ = fmt.Fprintf(s.stderr, "up: ESP budget %d computed from the live outer route to %s (route MTU %d)\n", budget, outerIP, outerMTU)
		}
		if budget < p.mtu {
			p.mtu = budget
		}
	}
	// The record's MTU is the MTU this client is about to put on its own
	// device, so the floors the server applies to its device apply here too,
	// and they land before the first command runs: an IPv6 assignment on a
	// device whose MTU is under the IPv6 minimum loses that address in the
	// kernel (the client would report a v6 address it does not have), and an
	// MTU under the IPv4 link minimum is not a link MTU at all. Refusing here
	// means the client exits non-zero with the cause instead of quietly coming
	// up with half the assignment applied.
	if err := conf.ValidateDeviceMTU(rec.Mtu, rec.Tun6.IsValid()); err != nil {
		s.out.Err = fmt.Errorf("up: server-assigned device MTU is unusable: %w", err)
		return p, false
	}
	routes := s.cc.AllowedIPs
	if routes == nil {
		routes = []netip.Prefix{v4FallbackPrefix(assigned, rec.Prefix)}
	}
	p.routes = routes
	routeStrs := make([]string, 0, len(routes))
	needsDefault := false
	for _, r := range routes {
		routeStrs = append(routeStrs, r.String())
		if r.String() == defaultRouteCIDR {
			needsDefault = true
		}
	}
	p.routeStrs = routeStrs
	p.needsDefault = needsDefault

	// The endpoint address the default-route guard pins a /32 for:
	// the address the session socket ACTUALLY carries —
	// s.c.RemoteAddr() — not the conf string: a port pool dials a selected
	// port and a DNS endpoint resolves, and the /32 must name the address
	// the kernel routes the transport to, in the family the socket really
	// uses. Without a host:port remote address (a unix-domain transport) the
	// historic conf-string rule applies unchanged.
	endpoint := s.ep.Addr
	if endpoint == "" {
		endpoint = s.pool[0]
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
	p.endpointIP = endpointIP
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
	p.ep6 = ep6
	literalEndpoint := ep4.IsValid() || ep6.IsValid()
	needsGuard := (ep4.IsValid() && (needsDefault || routeSetCarries(routes, ep4))) ||
		(!literalEndpoint && needsDefault)
	if needsGuard && herr != nil {
		s.out.Err = fmt.Errorf("up: endpoint %q is not host:port", endpoint)
		return p, false
	}
	p.needsGuard = needsGuard
	// guard4 is the address the v4 guard probes and pins: the parsed,
	// unmapped IPv4 when the endpoint is an IP literal (an IPv4-mapped v6
	// literal is an IPv4 endpoint wearing v6 syntax and must be formatted
	// as v4), and the conf host only where no address exists to parse.
	guard4 := endpointIP
	if ep4.IsValid() {
		guard4 = ep4.String()
	}
	p.guard4 = guard4

	// Step 4: resolve the pre-session egress before the device opens, for every
	// route set that needs the endpoint pinned. The probe goes through the
	// runner so it is logged (and printed in dry-run); the value comes from the
	// resolver, which is never called in dry-run: no command runs there, so the
	// placeholder stands in.
	var egress EgressRoute
	// egress6 carries the v6 pre-session egress, captured by pinEndpoint6 when
	// the v6 endpoint pin is built (or the main-table case below). Kept at
	// plan scope so the policy-table pin can be installed after the device
	// opens, before the plan applies — the v4 shape, mirrored.
	var egress6 EgressRoute
	if needsGuard {
		host := guard4
		if err := s.run.Apply([]string{"ip", "-o", "route", "get", host}); err != nil {
			s.out.Err = fmt.Errorf("up: egress lookup for %s failed: %w", host, err)
			return p, false
		}
		if s.dryRun {
			egress = EgressRoute{Dev: dryRunEgressPlaceholder}
		} else {
			var rerr error
			egress, rerr = s.resolveEgress(s.ctx, host)
			if rerr != nil {
				s.out.Err = rerr
				return p, false
			}
		}
	}

	// Build the apply plan (step 6): address, link, each AllowedIPs route in
	// conf order with the endpoint /32 inserted ahead of the first route that
	// would carry the endpoint with it, then for the default route the endpoint
	// /32 via the pre-session egress and finally default dev tun.
	// The device name: the conf name in dry-run (no device opens), the opened
	// device's name in the live path — the plan itself is built with the conf
	// name the inline body used.
	name := p.name
	plan := []netcmd{
		{
			apply: []string{"ip", "addr", "add", assigned.String() + "/32", "dev", name},
			undo:  []string{"ip", "addr", "del", assigned.String() + "/32", "dev", name},
		},
		{apply: []string{"ip", "link", "set", name, "up", "mtu", strconv.Itoa(mtu)}},
	}
	pinEndpoint := func(dst []netcmd) []netcmd {
		dest := guard4 + "/32"
		// The ownership rule reads the kernel before anything runs: the same
		// destination alone is no collision — a suitable operator route already
		// reaches the endpoint, so the pin is redundant. Leave it in place and
		// register no undo for it. A failed or dry-run read falls through to
		// the historic install.
		var prior string
		probed := false
		if !s.dryRun {
			if out, err := defaultRouteShow(s.ctx, []string{"ip", "-o", "route", "show", "exact", dest}); err == nil {
				probed = true
				prior = out
				if operatorRouteSuitable(out, dest) {
					_, _ = fmt.Fprintf(s.stderr, "up: endpoint pin: operator route to %s already reaches the endpoint; left in place, no undo registered\n", guard4)
					return dst
				}
			}
		}
		// Reproduce the kernel's next hop when the endpoint is
		// off-link; without the via the /32 lands as on-link and the
		// transport loses its route out of the tunnel.
		apply := []string{"ip", "route", "replace", dest}
		undo := []string{"ip", "route", "del", dest}
		if egress.Via != "" {
			apply = append(apply, "via", egress.Via)
			undo = append(undo, "via", egress.Via)
		}
		apply = append(apply, "dev", egress.Dev)
		undo = append(undo, "dev", egress.Dev)
		if !s.dryRun {
			s.pinOwnerships = append(s.pinOwnerships, s.recordPinOwnership(dest, false, egress.Via, egress.Dev, undo, prior, probed))
		}
		return append(dst, netcmd{apply: apply, undo: undo})
	}
	pinned := false
	for _, r := range routes {
		if r.String() == defaultRouteCIDR {
			continue // emitted last, as `default`
		}
		// The pin must exist before the route that swallows the endpoint does,
		// or the endpoint's own traffic is already inside the tunnel.
		if needsGuard && !pinned && r.Contains(ep4) {
			plan = pinEndpoint(plan)
			pinned = true
		}
		plan = append(plan, netcmd{
			apply: []string{"ip", "route", "add", r.String(), "dev", name},
			undo:  []string{"ip", "route", "del", r.String(), "dev", name},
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
		routes6 := s.cc.AllowedIPs6
		if routes6 == nil {
			routes6 = []netip.Prefix{v6FallbackPrefix(rec.Tun6, rec.Prefix6)}
		}
		tun6CIDR := rec.Tun6.String() + "/128"
		plan = append(plan, netcmd{
			apply: []string{"ip", "-6", "addr", "add", tun6CIDR, "dev", name},
			undo:  []string{"ip", "-6", "addr", "del", tun6CIDR, "dev", name},
		})
		sessionRoutes6 = routes6
		p.routes6 = sessionRoutes6
		for _, r := range routes6 {
			if r.String() == defaultRoute6CIDR {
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
			egress6 = EgressRoute{Dev: dryRunEgressPlaceholder}
			if !s.dryRun {
				var rerr error
				egress6, rerr = s.resolveEgress(s.ctx, guard6)
				if rerr != nil {
					return nil, rerr
				}
			}
			apply := []string{"ip", "-6", "route", "replace", guard6 + "/128"}
			undo := []string{"ip", "-6", "route", "del", guard6 + "/128"}
			if egress6.Via != "" {
				apply = append(apply, "via", egress6.Via)
				undo = append(undo, "via", egress6.Via)
			}
			apply = append(apply, "dev", egress6.Dev)
			undo = append(undo, "dev", egress6.Dev)
			// The v4 ownership rule, mirrored: a suitable operator route at
			// the endpoint /128 is left in place with no undo registered; when
			// the pin is installed, its undo and shape are recorded for the
			// teardown rule.
			dest := guard6 + "/128"
			var prior string
			probed := false
			if !s.dryRun {
				if out, err := defaultRouteShow(s.ctx, []string{"ip", "-6", "-o", "route", "show", "exact", dest}); err == nil {
					probed = true
					prior = out
					if operatorRouteSuitable(out, dest) {
						_, _ = fmt.Fprintf(s.stderr, "up: endpoint pin: operator route to %s already reaches the endpoint; left in place, no undo registered\n", guard6)
						return dst, nil
					}
				}
			}
			if !s.dryRun {
				s.pinOwnerships = append(s.pinOwnerships, s.recordPinOwnership(dest, true, egress6.Via, egress6.Dev, undo, prior, probed))
			}
			return append(dst, netcmd{apply: apply, undo: undo}), nil
		}
		pinned6 := false
		for _, r := range routes6 {
			if r.String() == defaultRoute6CIDR {
				continue // emitted last, as the v6 default
			}
			if needsGuard6 && !pinned6 && r.Contains(ep6) {
				next, perr := pinEndpoint6(plan)
				if perr != nil {
					s.out.Err = perr
					return p, false
				}
				plan = next
				pinned6 = true
			}
			plan = append(plan, netcmd{
				apply: []string{"ip", "-6", "route", "add", r.String(), "dev", name},
				undo:  []string{"ip", "-6", "route", "del", r.String(), "dev", name},
			})
		}
		if needsDefault6 {
			if needsGuard6 && !pinned6 {
				next, perr := pinEndpoint6(plan)
				if perr != nil {
					s.out.Err = perr
					return p, false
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
	p.needsDefault6 = needsDefault6
	p.egress = egress
	p.egress6 = egress6
	p.cmds = plan
	return p, true
}

// dryRunPreview prints the dry-run summary and plan and previews the
// retained coverage the live path would widen; the session ends clean.
func (s *upSession) dryRunPreview(rec runner.NetinfoRecord, p upPlan) {
	prefixStr := "none"
	if rec.Prefix > 0 {
		prefixStr = strconv.Itoa(rec.Prefix)
	}
	summary := fmt.Sprintf("up[dry-run]: tun=%s address=%s/32 mtu=%d prefix=%s routes=%s",
		p.name, p.assigned, p.mtu, prefixStr, strings.Join(p.routeStrs, ","))
	if rec.Tun6.IsValid() {
		prefix6 := "none"
		if rec.Prefix6 > 0 {
			prefix6 = strconv.Itoa(rec.Prefix6)
		}
		summary += fmt.Sprintf(" ip6=%s prefix6=%s", rec.Tun6.String(), prefix6)
	}
	_, _ = fmt.Fprintln(s.stdout, summary)
	printDryRunPlan(s.stdout, p.cmds)
	// The preview completes the picture the live path will retain: the
	// coverage this session's record-driven routes widen. IPv6 denies
	// appear here precisely because this session's record delivered
	// IPv6 — the same rule that put them off the pre-dial install.
	if s.gap != nil {
		if gerr := s.gap.ensureSession(s.ctx, p.routes, p.routes6, p.endpointIP); gerr != nil {
			// A mid-session widen failure is a degradation, not a death:
			// one named warning, the session continues, and the next attempt
			// retries the widen (coverage is monotonic).
			_, _ = fmt.Fprintf(s.stderr, "up: gap coverage: session widen: %v\n", gerr)
		}
	}
}

// teardown is the per-session LIFO undo (step 9) the deferred chain held:
// lifecycle stop, session cancel, down hook against the live interface, the
// undo walk, link down, device close. It amends s.out exactly where the
// inline defer amended the named return: a teardown that could not finish on
// an otherwise-clean session becomes the session's terminal local cause.
func (s *upSession) teardown() {
	// The same order the pre-reconnect defers held at return: lifecycle
	// stop, session cancel, down hook, undo walk, link down, device close.
	if s.lc != nil {
		s.lc.Stop()
	}
	if s.cancelSession != nil {
		s.cancelSession()
	}
	if s.cc.Tun.DownCmd != "" && s.setupDone {
		// The link still exists here — the forwarder only
		// stopped packet I/O — so the hook sees the live interface, and
		// the undo walk below deletes real routes rather than the ghost
		// of an interface closed at pump end. A hook that fails is a
		// teardown that did not finish: the pinned hook=down line already
		// names it, so nothing new is logged — but on a session that
		// otherwise ended clean the failure becomes the session's cause
		// instead of being discarded.
		if err := runner.RunHook(s.stderr, "down", s.cc.Tun.DownCmd, s.name); err != nil && s.out.Err == nil {
			s.out.Err = fmt.Errorf("up: down hook: %w", err)
			s.out.Stage = runner.StageLocal
		}
	}
	before := s.out.Err
	// The endpoint-pin ownership rule runs before the undo walk: the kernel
	// delete the walk would run matches on the fields it names and ignores the
	// metric it does not, so a pin whose replacement a foreign route has taken
	// over must not run its delete — the foreign route is left in place and
	// the undo entry dropped. The saved prior state is restored only while
	// Burrow still owns the replacement and the destroyed prior state is still
	// owed (a type route the kernel still holds was never destroyed).
	var restores [][]string
	for _, o := range s.pinOwnerships {
		out, err := defaultRouteShow(s.ctx, o.showArgv())
		if err != nil {
			// Unreadable: the undo stands — a missing route answers the
			// delete ESRCH, the state the walk was trying to reach.
			continue
		}
		if undoWouldDeleteForeign(out, o) {
			if dropUndoCmd(s.undoWalk, o.undo) {
				_, _ = fmt.Fprintf(s.stderr, "up: endpoint pin: foreign route at %s left in place; undo skipped\n", o.dest)
			}
			continue // never restore over a foreign route
		}
		if o.restore != nil && !priorTypeHeld(out, o.priorTyp, o.dest) {
			restores = append(restores, o.restore)
		}
	}
	UndoTeardown(s.stderr, s.undoWalk, &s.out.Err)
	if before == nil && s.out.Err != nil {
		// A teardown that could not finish is a local, operator-visible
		// failure: never retried, exactly as a one-shot up treated it.
		s.out.Stage = runner.StageLocal
	}
	// The owed prior states run after the walk: the walk's delete removed
	// Burrow's replacement, and the re-add puts the kernel back to the state
	// the plan found. A restore failure is a teardown that did not finish —
	// on a clean session it becomes the session's cause, like the link-down
	// answer below.
	for _, argv := range restores {
		if err := s.run.Apply(argv); err != nil {
			_, _ = fmt.Fprintf(s.stderr, "up: endpoint pin restore: err=%v\n", err)
			if s.out.Err == nil {
				s.out.Err = fmt.Errorf("up: endpoint pin restore: %w", err)
				s.out.Stage = runner.StageLocal
			}
		}
	}
	// Teardown failures are logged, and when the session itself ended
	// cleanly they reach the exit status as the session's cause — a
	// successful session whose teardown could not finish must not exit
	// 0 silently. A session that already failed keeps its own cause:
	// the last cause is the session's failure, not the cleanup's.
	if err := linkDown(s.run, s.name); err != nil {
		_, _ = fmt.Fprintf(s.stderr, "up: link down: err=%v\n", err)
		// The interface is already gone — the same class the undo walk
		// treats as benign (the device deletes the link at close) — so
		// the link-down answer is neither a failure nor a cause. Any
		// other link-down error on a clean session must reach the exit.
		if !LinkNotPresent(err) && s.out.Err == nil {
			s.out.Err = fmt.Errorf("up: link down: %w", err)
			s.out.Stage = runner.StageLocal
		}
	}
	if cerr := s.dev.Close(); cerr != nil { // a dropped close error surfaces
		_, _ = fmt.Fprintf(s.stderr, "up: tun close: err=%v\n", cerr)
		if s.out.Err == nil {
			s.out.Err = fmt.Errorf("up: tun close: %w", cerr)
			s.out.Stage = runner.StageLocal
		}
	}
}

// runPump is the pump phase (step 8): the client lifecycle owns the session's
// tunnel control calls, the session is announced active from THIS session's
// record, and the packet forwarder runs to session end. The lifecycle's
// recorded reason and the forwarder's end classify the outcome exactly as the
// inline tail did.
func (s *upSession) runPump(c *tunnel.Conn, rec runner.NetinfoRecord, mtu int) {
	sctx, cancel := context.WithCancel(s.ctx)
	s.cancelSession = cancel
	s.lc = runner.StartClientLifecycle(sctx, s.cancelSession, c, s.cc.Life, s.cc.Auth.ClientID, s.stderr)

	// The session is active the moment its device is configured from THIS
	// session's record and its plane is about to run: the pinned reconnect ok
	// line reports the addresses of this record, never ones kept from a
	// previous session.
	s.loop.Active(rec)
	s.out.Stage = runner.StageSession
	if s.espPlane != nil {
		// ESP mode: the kernel data plane carries packets through the
		// client's xfrm objects, so no packet bytes are pumped through the
		// conn and the device stays configured as today. The sealed control
		// stream is still drained — tunnel.Conn dispatches control frames
		// only inside Read, so the lifecycle's pings get their pongs and
		// rekey replies dispatch, and liveness rides LastActivity — and the
		// drain's end is the session's end. The device, hooks, and conn close
		// stay owned by the session's deferred teardown.
		s.out.Err = s.runEspDrain(sctx, c)
	} else {
		st := packet.NewStream(c)
		st.SetMTU(mtu)
		// The forwarder's close stops packet I/O but keeps the link
		// (runner.IoStopCloser), so the session teardown can run --down-cmd and the
		// route/address undo against a live interface before the device close
		// destroys it.
		ferr := packet.ForwardClient(sctx, runner.IoStopCloser{TunDevice: s.dev}, st)
		s.out.Err = runner.ClientSessionEnd(s.cc.Auth.ClientID, s.lc.Reason(), sctx.Err(), ferr, s.stderr)
	}
	s.out.Reason = s.lc.Reason()
}

// runEspDrain is the ESP data-plane pump phase: the drain's end is the
// session's transport end, classified exactly like the userspace forwarder's
// (the lifecycle reason carries it, and a user cancel ends clean).
func (s *upSession) runEspDrain(sctx context.Context, c *tunnel.Conn) error {
	var drainErr error
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		buf := make([]byte, 2048)
		for {
			n, rerr := c.Read(buf)
			if rerr != nil {
				drainErr = rerr
				return
			}
			// The ESP rekey lane: the daemon's keying records ride the sealed
			// stream as DATA frames; decode each frame and dispatch valid
			// records to the plane's watcher (owner's ruling of 2026-12-13). A
			// frame that is not a record is discarded defensively (the kernel
			// carries data, so no lawful packet frame can arrive here).
			if rec, derr := tunnel.DecodeESPKeyRecord(buf[:n]); derr == nil {
				runner.DispatchESPKeyRecord(s.espPlane.Recs(), rec)
			}
		}
	}()
	select {
	case <-drainDone:
		// The close happens-after the drain's write, so reading drainErr here
		// is race-free: the drain's end is the session's transport end.
		return runner.ClientSessionEnd(s.cc.Auth.ClientID, s.lc.Reason(), sctx.Err(), drainErr, s.stderr)
	case <-s.espPlane.SaExpired():
		// The kernel ESP state expired and reprogramming could not rescue it:
		// the session ends by the named sa-expired class, recorded on the
		// lifecycle so the reconnect engine charges and retries it. The reason
		// wins the classification in ClientSessionEnd.
		_, _ = fmt.Fprintf(s.stderr, "burrow: ESP session ended by sa-expired: kernel SA state expired and reprogramming could not rescue it\n")
		s.lc.RecordEnd("sa-expired")
		return runner.ClientSessionEnd(s.cc.Auth.ClientID, s.lc.Reason(), sctx.Err(), nil, s.stderr)
	case <-s.espPlane.EspPathDead():
		// The in-band echo probe declared the ESP data path dead (three
		// consecutive misses): the session ends by the named esp-path-dead
		// class, recorded on the lifecycle so the reconnect engine charges and
		// retries it. The reason wins the classification in ClientSessionEnd.
		_, _ = fmt.Fprintf(s.stderr, "burrow: ESP session ended by esp-path-dead: the ESP data path stopped answering the inner-address echo probe\n")
		s.lc.RecordEnd("esp-path-dead")
		return runner.ClientSessionEnd(s.cc.Auth.ClientID, s.lc.Reason(), sctx.Err(), nil, s.stderr)
	case <-sctx.Done():
		// Cancellation ends the session clean, mirroring ForwardClient's
		// post-cancel end; the lifecycle reason carries the classification.
		// The drain goroutine outlives this call only until the session's
		// deferred conn close wakes its blocked read.
		return runner.ClientSessionEnd(s.cc.Auth.ClientID, s.lc.Reason(), sctx.Err(), nil, s.stderr)
	}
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
