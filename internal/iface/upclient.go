package iface

// upclient.go holds the client side of the up flow: the UpClient entry point,
// the reconnecting client session loop (one session per loop attempt, driven
// phase by phase through upSession), and the endpoint dial helpers the session
// drives.

import (
	"context"
	"crypto/ed25519"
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
	"github.com/deagy/burrow/internal/runner"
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
	serverPublicKey, err := LoadServerPublicKeyBytes(cc.Auth.ServerKey, pinBytes)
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
	loop          *runner.ReconnectLoop
	ctx           context.Context
	cc            *conf.Client
	ep            *conf.Endpoint
	pool          []string
	identitySeed  []byte
	serverKey     []byte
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
	pool []string, identitySeed, serverPublicKey []byte, run NetconfRunner,
	openDev func(string) (runner.TunDevice, error), resolveEgress egressResolver,
	gap *gapGuard, dryRun bool, stdout, stderr io.Writer) (out runner.SessionOutcome) {
	s := &upSession{
		loop: loop, ctx: ctx, cc: cc, ep: ep, pool: pool,
		identitySeed: identitySeed, serverKey: serverPublicKey,
		run: run, openDev: openDev, resolveEgress: resolveEgress,
		gap: gap, dryRun: dryRun, stdout: stdout, stderr: stderr,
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

	// Step 2: dial and run the v2 handshake with plane=packet through the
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
// (EstablishClientSession) with the conf path's shape: always-pinned auth,
// plane=packet, no flag-path extras. The returned Conn is established with
// its rekey binder installed; ok=false means out names the session end and
// the caller returns it.
func (s *upSession) establish(authTimeout time.Duration) (c *tunnel.Conn, stopCancel func(), ok bool) {
	c, stopCancel, _, ok = EstablishClientSession(EstablishSpec{
		Ctx:             s.ctx,
		Dial:            s.dial,
		ClientID:        s.cc.Auth.ClientID,
		IdentitySeed:    s.identitySeed,
		ServerPublicKey: s.serverKey,
		AuthTimeout:     authTimeout,
		Mode:            "packet",
		Policy:          s.cc.Shared.Policy,
		Net:             s.cc.Shared.Net,
		Addr:            s.ep.Addr,
		Pool:            s.pool,
		ReadTimeout:     s.cc.Shared.ReadTimeout,
		WriteTimeout:    s.cc.Shared.WriteTimeout,
		Stderr:          s.stderr,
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
		// Reproduce the kernel's next hop when the endpoint is
		// off-link; without the via the /32 lands as on-link and the
		// transport loses its route out of the tunnel.
		apply := []string{"ip", "route", "replace", guard4 + "/32"}
		undo := []string{"ip", "route", "del", guard4 + "/32"}
		if egress.Via != "" {
			apply = append(apply, "via", egress.Via)
			undo = append(undo, "via", egress.Via)
		}
		apply = append(apply, "dev", egress.Dev)
		undo = append(undo, "dev", egress.Dev)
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
	UndoTeardown(s.stderr, s.undoWalk, &s.out.Err)
	if before == nil && s.out.Err != nil {
		// A teardown that could not finish is a local, operator-visible
		// failure: never retried, exactly as a one-shot up treated it.
		s.out.Stage = runner.StageLocal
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
	st := packet.NewStream(c)
	st.SetMTU(mtu)
	// The forwarder's close stops packet I/O but keeps the link
	// (runner.IoStopCloser), so the session teardown can run --down-cmd and the
	// route/address undo against a live interface before the device close
	// destroys it.
	ferr := packet.ForwardClient(sctx, runner.IoStopCloser{TunDevice: s.dev}, st)
	s.out.Err = runner.ClientSessionEnd(s.cc.Auth.ClientID, s.lc.Reason(), sctx.Err(), ferr, s.stderr)
	s.out.Reason = s.lc.Reason()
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
