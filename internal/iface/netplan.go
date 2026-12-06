package iface

// netplan.go holds the netplan machinery the engine applies around a session:
// the parsed egress route to the endpoint, the route-parsing helpers, the
// policy-table endpoint pin, the command plan and its apply/undo walk, the
// device open, and the post-apply default-route selection verification.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/deagy/burrow/internal/runner"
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
	SelectionProbe4Low  = "1.1.1.1"
	SelectionProbe4High = "200.0.0.1"
	SelectionProbe6Low  = "2001:db8::1"
	selectionProbe6High = "fc00::1"
)

var (
	// Selection confirmation is polled for this window before the session
	// gives up: route installation is synchronous, so the window only absorbs
	// transient rtnl contention, and a lost selection fails closed.
	SelectionVerifyDeadline = 3 * time.Second
	SelectionVerifyInterval = 200 * time.Millisecond
)

// dryRunEgressPlaceholder stands in for the egress interface in dry-run
// output, where no command runs and the real egress is therefore unknown.
const dryRunEgressPlaceholder = "<egress>"

// EgressRoute is the pre-session path to the endpoint: the interface the
// kernel selects and, for an off-link target, the next hop that route names
// (empty when the target is on-link). The guard's pin must reproduce both
// The guard's pin must reproduce both:
// `ip route add <ep>/32 dev <dev>` alone is wrong for an
// off-link endpoint — the kernel installs the /32 as on-link, ARPs for the
// endpoint on the egress device, and the transport loses its gateway.
type EgressRoute struct {
	// Dev is the interface the kernel selected for the endpoint.
	Dev string
	// Via is the next hop for the selection, when the route has one.
	Via string
	// Table is the policy table that owns the selection, empty for main.
	Table string
	// PolicyVia is the next hop a policy-table selection names, retained
	// separately from Via (which the main-table pin drops) so the endpoint
	// can be pinned in the owning table itself — the kernel only validates
	// a gateway against the table the route is added to, so the gateway the
	// main table cannot carry is usable in the table the selection came from.
	PolicyVia string
}

// parseEgressRoute extracts the egress device and next hop from `ip -o route
// get` output: the tokens following "dev" and (when present) "via" on the
// first line that has a dev field. Minimal by design: an
// output without a usable dev field is an error, and the up flow aborts
// before any mutation.
// v4FallbackPrefix resolves the no-AllowedIPs v4 route from the pushed
// prefix. A pushed prefix shorter than /16 — a netinfo record claiming the
// client owns a share of the internet — is rejected as a prefix and the only
// installable route is the /32 host route; a /16-or-better prefix is masked
// to the network the assignment belongs to (the daemon's [Interface].Address
// the fallback means).
func v4FallbackPrefix(assigned netip.Addr, pushed int) netip.Prefix {
	bits := 32
	if pushed >= 16 {
		bits = pushed
	}
	return netip.PrefixFrom(assigned, bits).Masked()
}

// v6FallbackPrefix is the v6 mirror: pushed prefix must be >= /64 — anything
// under the floor keeps only the /128 host route instead. Masked, so the
// emitted prefix is the network the assignment belongs to, never the host
// address with a prefix length glued onto it.
func v6FallbackPrefix(tun6 netip.Addr, pushed int) netip.Prefix {
	bits := 128
	if pushed >= 64 {
		bits = pushed
	}
	return netip.PrefixFrom(tun6, bits).Masked()
}

func parseEgressRoute(out string) (EgressRoute, error) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		r := EgressRoute{}
		table := ""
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
			case "table":
				if i+1 < len(fields) {
					table = fields[i+1]
				}
			}
		}
		// A selection served by a policy table names a next hop the guard
		// cannot copy into the main Table: the kernel validates the gateway
		// against the table the route is added to and rejects the pin with
		// "Nexthop has invalid gateway". The device is still the egress the
		// lookup chose, so keep it and drop the unusable gateway — but keep
		// the gateway separately: the endpoint can be pinned in the owning
		// table itself, where the gateway is valid.
		if table != "" && table != "main" {
			r.PolicyVia = r.Via
			r.Via = ""
		}
		r.Table = table
		if r.Dev != "" {
			return r, nil
		}
	}
	return EgressRoute{}, errors.New("no dev <iface> field in route get output")
}

// defaultEgress is the production egress resolver: it runs
// `ip -o route get <host>` directly (the runner's apply does not expose
// command output) and parses the egress device and next hop out of it. The
// route-get command itself is applied and logged through the runner by the
// flows, so the operator sees one netconf line for the probe.
func defaultEgress(ctx context.Context, host string) (EgressRoute, error) {
	var r EgressRoute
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
		return EgressRoute{}, fmt.Errorf("up: egress lookup for %s: %w", host, perr)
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
func warnPolicyTableDrop(host string, r EgressRoute) {
	if r.Table == "" || r.Table == "main" || r.Dev == "" {
		return
	}
	key := fmt.Sprintf("%s|%s", host, r.Table)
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
		r.Table, host, bits, r.Dev)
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

// installV6EndpointPolicyTablePin installs the v6 endpoint pin inside the
// policy table its pre-session lookup selected (H2), mirroring the v4 path.
// On a failure — or silently unsatisfiable selection — the warning fires so
// the on-link fallback never goes silent. Main-table and empty egress
// selections are no-ops, keeping today's exact v6 command list.
func installV6EndpointPolicyTablePin(run NetconfRunner, undo *undoStack, host string, egress6 EgressRoute, stderr io.Writer) {
	if egress6.Table == "" || egress6.Table == "main" {
		return
	}
	if !installPolicyTablePin(run, undo, host, egress6, stderr) {
		warnPolicyTableDrop(host, egress6)
	}
}

// installPolicyTablePin installs the endpoint pin inside the policy table the
// pre-session lookup selected, so the endpoint resolution — and the redial
// that follows — goes through the table's own next hop instead of the dropped
// on-link shape. On success the standard LIFO undo is pushed (the delete runs
// through the same walk as every other route) and one installed line is
// emitted, keeping the operator signal without touching the pinned warning.
// On any failure the caller falls back to the on-link pin and the warning.
func installPolicyTablePin(run NetconfRunner, undo *undoStack, host string, r EgressRoute, stderr io.Writer) bool {
	if r.Table == "" || r.Table == "main" || r.Dev == "" || r.PolicyVia == "" {
		return false
	}
	apply, undoCmd := policyTablePinCmd(host, r.Dev, r.PolicyVia, r.Table)
	if err := run.Apply(apply); err != nil {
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
		r.Table, host, bits, r.PolicyVia, r.Dev)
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
func applyPlan(run NetconfRunner, undo *undoStack, plan []netcmd) error {
	for _, c := range plan {
		if err := run.Apply(c.apply); err != nil {
			return fmt.Errorf("up: %s: %w", ShlexJoin(c.apply), err)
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
// wearing the old name. Its error is returned so both flows can fold a
// clean-session teardown failure into the exit status; the gone-device class
// stays benign there (LinkNotPresent), everything else must not exit 0
// silently.
func linkDown(run NetconfRunner, name string) error {
	return run.Apply([]string{"ip", "link", "set", name, "down"})
}

var (
	// An exclusive TUN open (IFF_TUN_EXCL) answers EBUSY while the name is
	// still held by the previous session's destroy — the kernel releases the
	// name after RTM_DELLINK's netlink cleanup completes. Under reconnect the
	// re-open absorbs that lag within this window; a genuine conflict (a
	// foreign device holding the name) exhausts the window and is reported
	// unchanged. Without a reconnect budget the single-attempt behavior is
	// historical and stays byte-identical.
	DeviceReopenDeadline = 3 * time.Second
	DeviceReopenInterval = 100 * time.Millisecond
)

// openDevice opens the tunnel device. retryBusy bounds EBUSY retries (the
// previous session's destroy draining) to the reconnect path only.
func OpenDevice(ctx context.Context, openDev func(string) (runner.TunDevice, error), name string, retryBusy bool) (runner.TunDevice, error) {
	dev, err := openDev(name)
	if err == nil || !retryBusy || !errors.Is(err, syscall.EBUSY) {
		return dev, err
	}
	deadline := time.Now().Add(DeviceReopenDeadline)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(DeviceReopenInterval):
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
		_, _ = fmt.Fprintf(w, "up[dry-run]: %s\n", ShlexJoin(c.apply))
	}
}
