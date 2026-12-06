package iface

// upclient.go holds the client side of the up flow: the UpClient entry point,
// the reconnecting client session loop, and the endpoint dial helpers the
// session drives.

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
	// An operator signal outranks every other end observation:
	// this path's process context is cancelled only by SIGINT/SIGTERM.
	defer func() { out.Signal = ctx.Err() != nil }()

	// The conf format carries no auth-timeout key, so an unset (zero) value
	// takes the flag default rather than "disabled", matching the flags. The
	// rewrite is logged once and the coerced value replaces the conf field,
	// so later session attempts stop re-deriving it. It is done before the
	// dial: the notice must land regardless of whether the session gets to
	// the handshake.
	authTimeout := cc.Shared.AuthTimeout
	if authTimeout == 0 && !cc.Shared.AuthTimeoutSet {
		_, _ = fmt.Fprintln(stderr, "up: auth-timeout unset; defaulting to 10s (the flag path treats --auth-timeout 0 as disabled)")
		authTimeout = upAuthTimeout
		cc.Shared.AuthTimeout = upAuthTimeout
	}

	// Step 2: dial and run the v2 handshake with plane=packet. The session
	// keeps the caller's context; only a pool attempt is bounded by the dial
	// timeout, exactly like the flag path. The conf's endpoint string is
	// replaced by the last-known-good address while the gap coverage is
	// retained: during the gap the retained deny swallows the resolver's own
	// query, and these are the one addresses the guard's exceptions keep
	// reachable.
	out.Stage = runner.StageDial
	if line := gap.dialCompanion(ep.Addr, pool); line != "" {
		_, _ = fmt.Fprintln(stderr, line)
	}
	nc, err := dialUpConn(ctx, cc.Shared.Net, gap.dialAddr(ep.Addr), cc.Shared.DialTimeout, gap.dialPoolAddr(pool))
	if err != nil {
		out.Err = err
		return out
	}
	out.Stage = runner.StageAuth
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
	ClientIdentityLog(stderr, sess)
	out.Stage = runner.StageDial
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), cc.Shared.Policy, sess.Seed, true)
	auth.Zeroize(sess)
	if err != nil {
		_ = nc.Close()
		out.Err = err
		return out
	}
	// The session's own close, in the position the pre-reconnect function-level
	// defer held: after the pumps and classification, once per session.
	defer CloseLogged(c, stderr)
	c.SetReadTimeout(cc.Shared.ReadTimeout)
	c.SetWriteTimeout(cc.Shared.WriteTimeout)

	// Start the cancellation path before Handshake so a signal can
	// force-close the transport and unblock a stuck handshake. stop is deferred
	// with this session's own teardown so the watcher ends with the session:
	// a reconnect loop's process context is not cancelled between attempts, so
	// a watcher that only watches ctx leaks one goroutine per attempt.
	stopCancel := runner.CloseTransportOnContext(ctx, c)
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
	if err := c.SetRekeyBinder(runner.ComposeRekeyBinder(sess.ServerKeyFingerprint, sess.ClientID, sess.Mode)); err != nil {
		out.Stage = runner.StageLocal
		out.Err = fmt.Errorf("rekey binder: %w", err)
		return out
	}

	// Step 3: read and validate the network-info record, then resolve the
	// device configuration from it. Reconnect: every session configures itself
	// from the record its own server just wrote.
	out.Stage = runner.StageRecord
	rec, err := runner.DecodeNetinfo(c)
	if err != nil {
		out.Err = err
		return out
	}
	out.Stage = runner.StageLocal
	prefixStr := "none"
	if rec.Prefix > 0 {
		prefixStr = strconv.Itoa(rec.Prefix)
	}
	_, _ = fmt.Fprint(stderr, FormatNetinfoLine(cc.Auth.ClientID, rec))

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
	if err := conf.ValidateDeviceMTU(rec.Mtu, rec.Tun6.IsValid()); err != nil {
		out.Err = fmt.Errorf("up: server-assigned device MTU is unusable: %w", err)
		return out
	}
	routes := cc.AllowedIPs
	if routes == nil {
		routes = []netip.Prefix{v4FallbackPrefix(assigned, rec.Prefix)}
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
	var egress EgressRoute
	// egress6 carries the v6 pre-session egress, captured by pinEndpoint6 when
	// the v6 endpoint pin is built (or the main-table case below). Kept at
	// function scope so the policy-table pin can be installed after the device
	// opens, before the plan applies — the v4 shape, mirrored.
	var egress6 EgressRoute
	if needsGuard {
		host := guard4
		if err := run.Apply([]string{"ip", "-o", "route", "get", host}); err != nil {
			out.Err = fmt.Errorf("up: egress lookup for %s failed: %w", host, err)
			return out
		}
		if dryRun {
			egress = EgressRoute{Dev: dryRunEgressPlaceholder}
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
		if egress.Via != "" {
			apply = append(apply, "via", egress.Via)
			undo = append(undo, "via", egress.Via)
		}
		apply = append(apply, "dev", egress.Dev)
		undo = append(undo, "dev", egress.Dev)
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
			routes6 = []netip.Prefix{v6FallbackPrefix(rec.Tun6, rec.Prefix6)}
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
			egress6 = EgressRoute{Dev: dryRunEgressPlaceholder}
			if !dryRun {
				var rerr error
				egress6, rerr = resolveEgress(ctx, guard6)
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
			if gerr := gap.ensureSession(ctx, routes, sessionRoutes6, endpointIP); gerr != nil {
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
	dev, err := OpenDevice(ctx, openDev, cc.Tun.Name, gap != nil)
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
	undoWalk := NewUndoStack(run)
	// The endpoint pin is a route on the physical egress: if an uplink change
	// (or an external down) flushes it before teardown, ESRCH on its delete is
	// the achieved state, not a failure. Only the physical-egress pin is
	// exempt — live-TUN addr/route ops and link ops still count.
	if needsGuard {
		undoWalk.SetPhysicalEgress(egress.Dev)
	}
	// The endpoint pin's next hop is dropped by the policy table's local/
	// connected shape: install the same pin inside the table that served the
	// lookup, so the endpoint resolution — and the next redial — goes
	// through it. A failure degrades to the on-link pin and the warning.
	if needsGuard && !dryRun && egress.Table != "" && egress.Table != "main" {
		_ = installPolicyTablePin(run, undoWalk, guard4, egress, stderr)
	}
	// The v6 mirror of the v4 fix (H2): a policy-table v6 egress resolves the
	// endpoint on-link without the in-table pin, and the on-link /128 then
	// falls into the tunnel's own default — self-consumption black-hole with
	// a clean exit=0. Install the pin inside the owning table with the gateway
	// when the lookup came from one, else warn. The main-table v6 path keeps
	// today's exact commands.
	if !dryRun {
		installV6EndpointPolicyTablePin(run, undoWalk, ep6.String(), egress6, stderr)
	}
	var lc *runner.ClientLifecycle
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
			// of an interface closed at pump end. A hook that fails is a
			// teardown that did not finish: the pinned hook=down line already
			// names it, so nothing new is logged — but on a session that
			// otherwise ended clean the failure becomes the session's cause
			// instead of being discarded.
			if err := runner.RunHook(stderr, "down", cc.Tun.DownCmd, name); err != nil && out.Err == nil {
				out.Err = fmt.Errorf("up: down hook: %w", err)
				out.Stage = runner.StageLocal
			}
		}
		before := out.Err
		UndoTeardown(stderr, undoWalk, &out.Err)
		if before == nil && out.Err != nil {
			// A teardown that could not finish is a local, operator-visible
			// failure: never retried, exactly as a one-shot up treated it.
			out.Stage = runner.StageLocal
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
			if !LinkNotPresent(err) && out.Err == nil {
				out.Err = fmt.Errorf("up: link down: %w", err)
				out.Stage = runner.StageLocal
			}
		}
		if cerr := dev.Close(); cerr != nil { // a dropped close error surfaces
			_, _ = fmt.Fprintf(stderr, "up: tun close: err=%v\n", cerr)
			if out.Err == nil {
				out.Err = fmt.Errorf("up: tun close: %w", cerr)
				out.Stage = runner.StageLocal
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
		if verr := VerifyDefaultSelection(ctx, resolveEgress, name, needsDefault, needsDefault6); verr != nil {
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
		if gerr := gap.ensureSession(ctx, routes, sessionRoutes6, endpointIP); gerr != nil {
			// A mid-session widen failure is a degradation, not a death:
			// one named warning, the session continues, and the next attempt
			// retries the widen (coverage is monotonic).
			_, _ = fmt.Fprintf(stderr, "up: gap coverage: session widen: %v\n", gerr)
		}
	}

	// Step 7: the UpCmd hook after the device state is applied and before
	// traffic; a failure unwinds through the deferred teardown.
	if cc.Tun.UpCmd != "" {
		if err := runner.RunHook(stderr, "up", cc.Tun.UpCmd, name); err != nil {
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
	lc = runner.StartClientLifecycle(sctx, cancelSession, c, cc.Life, cc.Auth.ClientID, stderr)

	// The session is active the moment its device is configured from THIS
	// session's record and its plane is about to run: the pinned reconnect ok
	// line reports the addresses of this record, never ones kept from a
	// previous session.
	loop.Active(rec)
	out.Stage = runner.StageSession
	st := packet.NewStream(c)
	st.SetMTU(mtu)
	// The forwarder's close stops packet I/O but keeps the link
	// (runner.IoStopCloser), so the session teardown can run --down-cmd and the
	// route/address undo against a live interface before the device close
	// destroys it.
	ferr := packet.ForwardClient(sctx, runner.IoStopCloser{TunDevice: dev}, st)
	out.Err = runner.ClientSessionEnd(cc.Auth.ClientID, lc.Reason(), sctx.Err(), ferr, stderr)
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
