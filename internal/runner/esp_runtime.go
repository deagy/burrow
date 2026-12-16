// esp_runtime.go is the daemon-side ESP data-plane runtime (owner's ruling of
// 2026-12-13): one instance per daemon, built at startup after the listening
// address resolves, torn down at daemon stop. It owns everything the kernel
// ESP topology needs that is not per-session: the reqid ownership range, the
// xfrm interface, the UDP-4500 encap socket with its NAT-T drain and
// keepalives, and the startup reconciliation that clears stale objects in the
// instance's own range before serving.
//
// Ownership-range decision (owner's ruling of 2026-12-13): each daemon
// instance takes a base derived from its first listening TCP port —
// espSelectorBase(port) = 32 * (port mod 1024) — and a width of 32 reqids,
// split into 8 blocks of 4 (two SA reqids per session: Lo and Lo+1, with
// headroom). Two instances on distinct ports get disjoint ranges by
// construction: the largest base is 32*1023 = 32736, so the widest range tops
// out at 32767, strictly below the client's fixed [32768, 32799] band. The
// xfrm interface if_id is the listening port itself (1..65535, the full
// kernel-valid range), and ownership selectors AND reqid with if_id, so two
// instances whose ranges could never collide still cannot reach each other's
// objects.
//
// The encap socket is a raw AF_INET SOCK_DGRAM fd bound to :4500 wildcard
// with SO_REUSEADDR + SO_REUSEPORT (two daemon instances coexist: the kernel
// delivers each datagram to one socket, and ESP decap is kernel-global
// regardless) plus the UDP_ENCAP_ESPINUDP sockopt — the kernel's NAT-T
// decap hook. Failure of any startup step is a fail-closed named refusal:
// the daemon never serves with a half-built plane.
package runner

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/xfrm"
)

const (
	// espEncapPort is the fixed UDP port the espinudp encap rides: both SAs
	// carry sport=dport=4500 and the encap socket binds the same pair (the
	// owner's ruling of 2026-12-13).
	espEncapPort = 4500
	// espKeepaliveInterval is the RFC-3948 NAT-T keepalive cadence. The
	// kernel's XFRMA_NAT_KEEPALIVE_INTERVAL exists on 6.18 but the pinned
	// netlink XfrmState does not marshal it, so the keepalive is
	// daemon-driven (documented limitation of the pinned API).
	espKeepaliveInterval = 20 * time.Second
	// espInstanceWidth is the reqid width one daemon instance owns: 8 blocks
	// of 4. The widest base (32*1023) tops out at 32767, disjoint from the
	// client's fixed [32768, 32799] band.
	espInstanceWidth = 32
	// espBlockWidth is the reqid width one session owns: two SA reqids (Lo
	// and Lo+1) plus headroom, so validateESPSessionSpec's Lo+1 <= Hi law
	// holds with slack.
	espBlockWidth = 4
	// espMaxSessions is how many concurrent ESP sessions one instance can
	// carry: width / block width. Exhaustion is a named per-session refusal.
	espMaxSessions = espInstanceWidth / espBlockWidth
	// espSoftLifetimeSeconds and espHardLifetimeSeconds are the SA lifetimes
	// every daemon-side session installs with (the same pair the witnesses
	// pin).
	espSoftLifetimeSeconds = 3600
	espHardLifetimeSeconds = 7200
)

// espSelectorBase derives an instance's reqid base from its first listening
// TCP port. Ports modulo 1024 spread across [0, 32736]; the instance width
// keeps every range strictly below the client band at [32768, 32799].
func espSelectorBase(port int) int {
	return espInstanceWidth * (port % 1024)
}

// espListeningPort resolves the listening TCP port from a listen address. A
// unix socket path or an unparseable address is a named startup refusal: the
// ESP data plane requires a TCP transport whose 4-tuple becomes the SA outer
// pair, so there is no ESP shape for a unix listener (owner's ruling of
// 2026-12-13). An empty host ("​:4500") is a valid wildcard TCP bind.
func espListeningPort(addr string) (int, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("burrow: ESP data plane requires a TCP listen address (%q)", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("burrow: ESP data plane requires a TCP listen address (%q)", addr)
	}
	return port, nil
}

// espInstance is one daemon's ESP data-plane runtime: the ownership range,
// the xfrm interface, the encap socket, and the goroutines that drain and
// keep it. takeBlock hands out per-session reqid blocks; peers tracks the
// outer remote each live session rides toward so the keepalive ticker can
// reach it.
type espInstance struct {
	base      int
	ifID      int
	ifaceName string
	ifaceIdx  int

	installer *xfrm.Installer
	routeH    *netlink.Handle
	encapFd   int

	logf func(format string, args ...any)

	mu        sync.Mutex
	taken     [espMaxSessions]bool
	peers     map[int]netip.Addr
	drainDone chan struct{}
	keepStop  chan struct{}
	stopped   bool
}

// newESPInstance builds one instance for the given listen address, in
// fail-closed order: the port law first, then the installer and route handle,
// then the startup reconciliation (owner ruling of 2026-12-13: enumerate-and-delete stale
// burrow-owned objects in the instance's own range BEFORE serving — foreign
// objects survive because deletion is selector-scoped with AND semantics),
// then the xfrm interface (dev-bound to the listen address's carrier device
// when resolvable, if_id-only otherwise — both RX shapes proven by probe),
// then the encap socket with its sockopt, then the drain and keepalive
// goroutines. Any failure tears down what was already built and returns a
// named refusal; the daemon never serves with a half-built plane.
func newESPInstance(ctx context.Context, addr string, logf func(format string, args ...any)) (*espInstance, error) {
	port, err := espListeningPort(addr)
	if err != nil {
		return nil, err
	}
	inst := &espInstance{
		base:      espSelectorBase(port),
		ifID:      port,
		ifaceName: fmt.Sprintf("burrow-%d", port),
		logf:      logf,
		peers:     make(map[int]netip.Addr),
		drainDone: make(chan struct{}),
		keepStop:  make(chan struct{}),
	}
	fail := func(step string, err error) (*espInstance, error) {
		inst.closePartial()
		return nil, fmt.Errorf("burrow: ESP data plane: %s: %w", step, err)
	}

	installer, err := xfrm.NewInstaller()
	if err != nil {
		return fail("open installer", err)
	}
	inst.installer = installer

	routeH, err := netlink.NewHandle()
	if err != nil {
		installer.Close()
		inst.installer = nil
		return fail("open route handle", err)
	}
	inst.routeH = routeH

	// Startup reconciliation (owner's ruling of 2026-12-13): delete every stale burrow-owned SA and
	// policy in this instance's range before serving. Foreign objects never
	// match: ownership ANDs reqid with if_id, and deletion enumerates first
	// and deletes by full identity (owner's ruling of 2026-12-13).
	reconSel := xfrm.Selector{Lo: inst.base, Hi: inst.base + espInstanceWidth - 1, IfID: inst.ifID}
	if err := installer.DeleteSA(reconSel); err != nil {
		return fail("reconcile stale SAs", err)
	}
	if err := installer.DeletePolicy(reconSel); err != nil {
		return fail("reconcile stale policies", err)
	}

	// Crash-restart leftover reconciliation: a killed daemon leaves its xfrm
	// interface alive in the kernel (only a clean Stop deletes it), so
	// reopening on the same port would hit LinkAdd EEXIST. The name law ties
	// ifaceName to the listening port and if_id is the port itself, so any
	// pre-existing link under that name is evidence: a *Xfrmi carrying this
	// instance's if_id is burrow's own leftover from a crashed instance — it
	// gets deleted here so the fresh LinkAdd below binds a new carrier (the
	// crashed instance's carrier binding must not survive). Anything else —
	// wrong link type or wrong if_id — is a foreign object: fail closed with
	// a named refusal and never delete it.
	if existing, lerr := routeH.LinkByName(inst.ifaceName); lerr == nil {
		xfExisting, ok := existing.(*netlink.Xfrmi)
		if !ok || xfExisting.Ifid != uint32(inst.ifID) {
			return fail("reuse xfrm interface "+inst.ifaceName, errors.New("pre-existing link is not this instance's xfrm interface"))
		}
		if derr := routeH.LinkDel(xfExisting); derr != nil {
			return fail("delete crashed leftover xfrm interface "+inst.ifaceName, derr)
		}
	} else {
		var notFound netlink.LinkNotFoundError
		if !errors.As(lerr, &notFound) {
			return fail("inspect pre-existing xfrm interface "+inst.ifaceName, lerr)
		}
	}

	// The xfrm interface carrier: when the listen host is a concrete IP, its
	// route's link becomes the interface's carrier (ParentIndex); otherwise —
	// wildcard bind or unresolvable host — the interface is if_id-only. Both
	// RX shapes are probe-proven; the choice is documented here.
	parentIdx := 0
	if host, _, herr := net.SplitHostPort(addr); herr == nil && host != "" {
		if ip := net.ParseIP(host); ip != nil {
			if a, ok := netip.AddrFromSlice(ip); ok && !a.IsUnspecified() {
				if routes, rerr := routeH.RouteGet(ip); rerr == nil && len(routes) > 0 && routes[0].LinkIndex != 0 {
					parentIdx = routes[0].LinkIndex
				}
			}
		}
	}
	xfrmi := &netlink.Xfrmi{
		LinkAttrs: netlink.LinkAttrs{Name: inst.ifaceName, ParentIndex: parentIdx},
		Ifid:      uint32(inst.ifID),
	}
	if err := routeH.LinkAdd(xfrmi); err != nil {
		return fail("create xfrm interface "+inst.ifaceName, err)
	}
	link, err := routeH.LinkByName(inst.ifaceName)
	if err != nil {
		return fail("read back xfrm interface", err)
	}
	xf, ok := link.(*netlink.Xfrmi)
	if !ok {
		return fail("read back xfrm interface", errors.New("link is not *Xfrmi"))
	}
	if err := routeH.LinkSetUp(xf); err != nil {
		return fail("set xfrm interface up", err)
	}
	inst.ifaceIdx = xf.Attrs().Index

	fd, err := espOpenEncapSocket()
	if err != nil {
		return fail("open encap socket", err)
	}
	inst.encapFd = fd

	go inst.runDrain()
	go inst.runKeepalive(ctx)
	return inst, nil
}

// runKeepalive is the daemon-driven RFC-3948 NAT-T keepalive ticker: every
// espKeepaliveInterval it sends a one-byte 0xFF payload from the encap socket
// (sport 4500 implicit via the bind) to every registered outer peer's port
// 4500. v6 outer peers are skipped: the encap socket is AF_INET (documented).
// The pinned netlink API cannot marshal XFRMA_NAT_KEEPALIVE_INTERVAL, so the
// kernel's own keepalive is unreachable and the daemon drives it (owner's
// ruling of 2026-12-13).
func (inst *espInstance) runKeepalive(ctx context.Context) {
	t := time.NewTicker(espKeepaliveInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-inst.keepStop:
			return
		case <-t.C:
			inst.mu.Lock()
			peers := make([]netip.Addr, 0, len(inst.peers))
			for _, p := range inst.peers {
				peers = append(peers, p)
			}
			inst.mu.Unlock()
			for _, peer := range peers {
				if err := espSendKeepalive(inst.encapFd, peer); err != nil && inst.logf != nil {
					inst.logf("esp keepalive to %s: %v\n", peer, err)
				}
			}
		}
	}
}

// espDrainIsESP classifies a datagram the encap socket received: ESP-shaped
// means at least 4 bytes whose first-4-byte big-endian value is nonzero (the
// SPI field). SPI == 0 is not ESP — it is ordinary UDP traffic. The classifier
// is the drain's only test (owner ruling of 2026-12-13); the fuzz target pins it against arbitrary
// byte strings.
func espDrainIsESP(b []byte) bool {
	return len(b) >= 4 && binary.BigEndian.Uint32(b[:4]) != 0
}

// Stop tears the instance down in order: keepalive ticker, the drain goroutine
// (joined through its one-second receive timeout before the encap fd closes —
// close() cannot interrupt a blocked Recvfrom on Linux), the xfrm interface,
// then the netlink handles. Idempotent: a second call is a no-op. Errors are
// joined, never dropped.
func (inst *espInstance) Stop() error {
	inst.mu.Lock()
	if inst.stopped {
		inst.mu.Unlock()
		return nil
	}
	inst.stopped = true
	inst.mu.Unlock()

	var errs []error
	close(inst.keepStop)
	if inst.encapFd >= 0 {
		// Join the drain first: the goroutine exits within one second via the
		// receive timeout (EAGAIN + the stopped flag), and only then does the
		// fd close. Closing under a live Recvfrom would leave the syscall
		// running on the old socket object while the fd number could be reused.
		<-inst.drainDone
		if err := closeEncapFd(inst.encapFd); err != nil {
			errs = append(errs, fmt.Errorf("close encap socket: %w", err))
		}
	}
	if inst.routeH != nil {
		if link, err := inst.routeH.LinkByName(inst.ifaceName); err == nil {
			if err := inst.routeH.LinkDel(link); err != nil {
				errs = append(errs, fmt.Errorf("delete xfrm interface %s: %w", inst.ifaceName, err))
			}
		}
		inst.routeH.Close()
	}
	if inst.installer != nil {
		inst.installer.Close()
	}
	return errors.Join(errs...)
}

// closePartial tears down whatever newESPInstance already built when a later
// step failed: the encap fd (if open), the drain goroutine (if started), the
// xfrm interface (if created), and both netlink handles. It never blocks on
// the drain channel unless the goroutine actually ran.
func (inst *espInstance) closePartial() {
	if inst.encapFd >= 0 {
		_ = closeEncapFd(inst.encapFd)
		inst.encapFd = -1
	}
	if inst.routeH != nil {
		if inst.ifaceIdx != 0 {
			if link, err := inst.routeH.LinkByName(inst.ifaceName); err == nil {
				_ = inst.routeH.LinkDel(link)
			}
		}
		inst.routeH.Close()
		inst.routeH = nil
	}
	if inst.installer != nil {
		inst.installer.Close()
		inst.installer = nil
	}
}

// takeBlock hands out the next free per-session reqid block. Exhaustion is a
// named per-session refusal: the instance's 8 blocks are all in use, so the
// daemon refuses this session instead of overrunning its range (owner's
// ruling of 2026-12-13).
func (inst *espInstance) takeBlock() (int, error) {
	inst.mu.Lock()
	defer inst.mu.Unlock()
	for i := range inst.taken {
		if !inst.taken[i] {
			inst.taken[i] = true
			return i, nil
		}
	}
	return -1, errors.New("ownership blocks exhausted (instance range full)")
}

// releaseBlock returns a block to the allocator when its session ends.
func (inst *espInstance) releaseBlock(block int) {
	inst.mu.Lock()
	if block >= 0 && block < espMaxSessions {
		inst.taken[block] = false
	}
	inst.mu.Unlock()
}

// registerPeer records a live session's outer remote so the keepalive ticker
// can reach it. v6 peers are skipped (the encap socket is AF_INET).
func (inst *espInstance) registerPeer(block int, outer netip.Addr) {
	if !outer.IsValid() || outer.Is6() {
		return
	}
	inst.mu.Lock()
	inst.peers[block] = outer
	inst.mu.Unlock()
}

// removePeer forgets a session's outer remote at session end.
func (inst *espInstance) removePeer(block int) {
	inst.mu.Lock()
	delete(inst.peers, block)
	inst.mu.Unlock()
}

// addInnerRoutes installs the per-session inner routes that complete the
// daemon-side handoff: the client's assigned inner /32 (and /128 when both v6
// inner addresses are valid) reachable through this instance's xfrm interface
// with the daemon's inner address as source — the same shape the ground probe
// proved (route add <client-inner>/32 dev <iface> src <daemon-inner>).
func (inst *espInstance) addInnerRoutes(clientInner, clientInner6, daemonInner, daemonInner6 netip.Addr) error {
	routes := []netlink.Route{{
		Dst:       &net.IPNet{IP: clientInner.AsSlice(), Mask: net.IPv4Mask(255, 255, 255, 255)},
		Src:       daemonInner.AsSlice(),
		LinkIndex: inst.ifaceIdx,
	}}
	if clientInner6.IsValid() && daemonInner6.IsValid() {
		mask6 := make(net.IPMask, 16)
		for i := range mask6 {
			mask6[i] = 0xff
		}
		routes = append(routes, netlink.Route{
			Dst:       &net.IPNet{IP: clientInner6.AsSlice(), Mask: mask6},
			Src:       daemonInner6.AsSlice(),
			LinkIndex: inst.ifaceIdx,
		})
	}
	for i := range routes {
		if err := inst.routeH.RouteAdd(&routes[i]); err != nil {
			return fmt.Errorf("add inner route %s: %w", routes[i].Dst, err)
		}
	}
	return nil
}

// deleteInnerRoutes removes the per-session inner routes at session end,
// best-effort: a route that is already gone (namespace torn down, plane
// closed) never blocks the session's teardown.
func (inst *espInstance) deleteInnerRoutes(clientInner, clientInner6, daemonInner, daemonInner6 netip.Addr) {
	dels := []netlink.Route{{
		Dst:       &net.IPNet{IP: clientInner.AsSlice(), Mask: net.IPv4Mask(255, 255, 255, 255)},
		Src:       daemonInner.AsSlice(),
		LinkIndex: inst.ifaceIdx,
	}}
	if clientInner6.IsValid() && daemonInner6.IsValid() {
		mask6 := make(net.IPMask, 16)
		for i := range mask6 {
			mask6[i] = 0xff
		}
		dels = append(dels, netlink.Route{
			Dst:       &net.IPNet{IP: clientInner6.AsSlice(), Mask: mask6},
			Src:       daemonInner6.AsSlice(),
			LinkIndex: inst.ifaceIdx,
		})
	}
	for i := range dels {
		if err := inst.routeH.RouteDel(&dels[i]); err != nil && inst.logf != nil {
			inst.logf("esp cleanup: delete inner route %s: %v\n", dels[i].Dst, err)
		}
	}
}

// StartESP builds the daemon's ESP instance for the given first listening TCP
// address and attaches it to the runner. Fail-closed: any startup step failure
// returns a named refusal and the daemon never serves with a half-built
// plane. The startup probe already ran (espStartupGate); this builds the
// ownership range, reconciliation, xfrm interface, and encap socket.
func (r *DaemonRunner) StartESP(ctx context.Context, addr string) error {
	inst, err := newESPInstance(ctx, addr, r.Logf)
	if err != nil {
		return err
	}
	r.esp = inst
	return nil
}

// StopESP tears the daemon's ESP instance down. Idempotent: a daemon that
// never started one is a no-op. Stop errors are logged, never dropped.
func (r *DaemonRunner) StopESP() {
	if r.esp == nil {
		return
	}
	inst := r.esp
	r.esp = nil
	if err := inst.Stop(); err != nil {
		r.Logf("esp instance stop: %v\n", err)
	}
}

// kernelDataPath is the kernel's observed data path for one kernel-ESP
// session, read at record time. Every value comes from a kernel read — the
// installed security association's configured fields through the installer's
// read-back seam, the kernel release, and the two kernel knobs — never from
// this process's configuration. A nil snapshot means no kernel observation was
// recorded (a userspace session, a seed-source run, or a degraded read-back),
// so the compliance profile carries no kernel clause for that session.
type kernelDataPath struct {
	SAAlgo         string
	SAKeyBytes     int
	SAICVBits      int
	SAReplayWindow int
	Release        string
	CryptoFIPS     string
	Lockdown       string
}

// buildKernelDataPath reads the kernel's observed data path for one installed
// session. The security association's configured fields come through the
// installer's read-back seam; the kernel release is the uname release; the two
// kernel knobs fall back to the literal "absent" when their file is missing or
// unreadable. A read-back fault or a kernel-release fault is returned, not
// swallowed — the caller decides whether to degrade the observation.
func buildKernelDataPath(installer *xfrm.Installer, sel xfrm.Selector, reqid int, spi uint32) (*kernelDataPath, error) {
	rb, err := installer.SAReadback(sel, reqid, spi)
	if err != nil {
		return nil, fmt.Errorf("burrow: ESP data path read-back: %w", err)
	}
	release, err := kernelRelease()
	if err != nil {
		return nil, fmt.Errorf("burrow: ESP data path kernel release: %w", err)
	}
	return &kernelDataPath{
		SAAlgo:         rb.Algo,
		SAKeyBytes:     rb.KeyBytes,
		SAICVBits:      rb.ICVBits,
		SAReplayWindow: rb.ReplayWindow,
		Release:        release,
		CryptoFIPS:     readKernelKnob("/proc/sys/crypto/fips_enabled"),
		Lockdown:       readKernelKnob("/sys/kernel/security/lockdown"),
	}, nil
}

// kernelRelease returns the kernel release string, the same value uname -r
// reports. It is a hard kernel read: a fault is returned, never swallowed.
func kernelRelease() (string, error) {
	var un syscall.Utsname
	if err := syscall.Uname(&un); err != nil {
		return "", err
	}
	return utsNameField(un.Release), nil
}

// utsNameField converts a NUL-terminated C character array from the uname
// struct into a Go string.
func utsNameField(arr [65]int8) string {
	out := make([]byte, 0, len(arr))
	for _, b := range arr {
		if b == 0 {
			break
		}
		out = append(out, byte(b))
	}
	return string(out)
}

// readKernelKnob reads one kernel knob file and returns its trimmed contents,
// or the literal "absent" when the file is missing or unreadable. The knob is
// an observation: a missing or unreadable knob is reported as absent rather
// than failing the session, so the compliance record always carries the knob's
// observed state.
func readKernelKnob(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "absent"
	}
	return strings.TrimSpace(string(data))
}

// espHandoff is the daemon-side ESP exchange (owner's ruling of 2026-12-13):
// after the handshake succeeds and the packet session reserves its claim, but
// before admission — race-free. The sealed TCP conn stays the control channel;
// DATA forwarding moves to the kernel via the installed SAs and policies.
//
// Sequence: resolve the outer 4-tuple from the TCP conn (non-TCP transports
// are a named refusal — the SA outer pair IS the TCP 4-tuple), take an
// ownership block, write the inner-address record to the client (after
// netinfo, before the announce), run the server-role exchange, install the
// per-session inner routes, and register the keepalive peer. The returned
// cleanup unwinds every kernel object at session end: peer removal, route
// deletion, selector-scoped teardown, block release. Every session-end class
// (EOF, revoke, truncation, SIGTERM, eviction) causes HandlerAuth to return,
// so the deferred cleanup covers all of them.
//
// Failure disposition mirrors admitAndRecordSession exactly: the caller
// releases the slot, releases the address claim, closes the transport RAW,
// untracks, and logs the rejected line. The daemon-scope counters take the
// hit here: a kernel install failure (Step "install") counts as
// ESPInstallFailures; every other refusal counts as ESPRefusals. An ESP-mode
// daemon never silently runs a userspace plane for a client that does not
// complete the exchange — it refuses by name.
//
// The second return is the kernel-observed data path snapshot for this
// session, read at record time from the kernel itself (the installed SA's
// configured fields through the installer's read-back seam, the kernel
// release, and the two kernel knobs). It is nil when no kernel observation
// could be recorded — a degraded read-back — so the caller's compliance
// record carries no kernel clause for that session.
func (r *DaemonRunner) espHandoff(nc net.Conn, c *tunnel.Conn, sctx context.Context, id, clientID string, ring *auth.KeyRing, espSeed []byte, recs <-chan tunnel.ESPKeyRecord) (func(), *kernelDataPath, error) {
	inst := r.esp
	if inst == nil {
		return nil, nil, errors.New("burrow: ESP data plane runtime not started")
	}

	// The outer pair IS the TCP 4-tuple: a non-TCP transport has no 4-tuple
	// to bind, so it is a named refusal.
	tcpLocal, ok := nc.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, nil, fmt.Errorf("burrow: ESP data plane requires a TCP transport (local %T)", nc.LocalAddr())
	}
	tcpRemote, ok := nc.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, nil, fmt.Errorf("burrow: ESP data plane requires a TCP transport (remote %T)", nc.RemoteAddr())
	}
	outerLocal, ok := netip.AddrFromSlice(tcpLocal.IP)
	if !ok {
		return nil, nil, fmt.Errorf("burrow: ESP data plane: local outer address %s is unusable", tcpLocal.IP)
	}
	outerRemote, ok := netip.AddrFromSlice(tcpRemote.IP)
	if !ok {
		return nil, nil, fmt.Errorf("burrow: ESP data plane: remote outer address %s is unusable", tcpRemote.IP)
	}

	// The inner pair: the client's assigned addresses from the auth-time ring
	// snapshot, the daemon's from its configured interface address. A client
	// without an assigned inner address, or a daemon without one (the flag
	// path carries no interface address), is a named per-session refusal —
	// never a silent userspace plane (owner's ruling of 2026-12-13).
	if ring == nil {
		return nil, nil, errors.New("burrow: ESP data plane: no key ring for inner-address assignment")
	}
	clientInnerV4, ok := ring.TunIP(clientID)
	if !ok {
		return nil, nil, fmt.Errorf("burrow: ESP data plane: client %s has no assigned inner address", clientID)
	}
	var clientInnerV6 netip.Addr
	if r.Tun6 {
		if a6, ok6 := ring.Tun6IP(clientID); ok6 {
			clientInnerV6 = a6
		}
	}
	if !r.DeviceAddr.IsValid() {
		return nil, nil, errors.New("burrow: ESP data plane: daemon has no inner address (set the interface address)")
	}
	serverInnerV4 := r.DeviceAddr
	serverInnerV6 := r.DeviceAddr6

	// The lifetime invariant is validated before any kernel object is installed
	// (owner's ruling of 2026-12-13): a daemon whose conf drives rekeys slower
	// than the hard lifetime allows reprogramming in time is refused by name,
	// so the handoff never installs SAs it cannot rekey before the kernel
	// expires them. The cadence is the daemon lifecycle's RekeyMax; a nil or
	// zero lifecycle means the default cadence (conf.DefaultRekeyMax).
	cadence := conf.DefaultRekeyMax
	if r.Lf != nil && r.Lf.RekeyMax > 0 {
		cadence = r.Lf.RekeyMax
	}
	if err := ValidateSALifetimes(time.Duration(espHardLifetimeSeconds)*time.Second, cadence, espRekeyGraceWindow); err != nil {
		r.ESPRefusals.Add(1)
		return nil, nil, err
	}

	block, err := inst.takeBlock()
	if err != nil {
		r.ESPRefusals.Add(1)
		return nil, nil, fmt.Errorf("burrow: ESP data plane: %v", err)
	}
	release := func() { inst.releaseBlock(block) }

	// The inner-address record rides as a sealed frame after netinfo and
	// before the announce: the client consumes it before its own exchange
	// (owner's ruling of 2026-12-13).
	if err := WriteInnerAddrRecord(c, serverInnerV4, serverInnerV6); err != nil {
		release()
		r.ESPRefusals.Add(1)
		return nil, nil, fmt.Errorf("burrow: ESP data plane: write inner-address record: %w", err)
	}

	spec := ESPSessionSpec{
		Role:                ESPRoleServer,
		EpochSeed:           espSeed,
		Epoch:               0, // the initial install rides epoch 0; the rekey watcher reprograms on each later commit
		OuterLocal:          outerLocal,
		OuterRemote:         outerRemote,
		ClientInnerV4:       clientInnerV4,
		ClientInnerV6:       clientInnerV6,
		ServerInnerV4:       serverInnerV4,
		ServerInnerV6:       serverInnerV6,
		Attach:              xfrm.AttachSpec{IFID: inst.ifID},
		Selector:            xfrm.Selector{Lo: inst.base + block*espBlockWidth, Hi: inst.base + block*espBlockWidth + espBlockWidth - 1, IfID: inst.ifID},
		EncapSport:          espEncapPort,
		EncapDstPort:        espEncapPort,
		SoftLifetimeSeconds: espSoftLifetimeSeconds,
		HardLifetimeSeconds: espHardLifetimeSeconds,
		Conn:                c,
		Installer:           inst.installer,
	}
	sess, err := RunESPSession(sctx, spec)
	if err != nil {
		release()
		var se *ESPSessionError
		if errors.As(err, &se) && se.Step == "install" {
			r.ESPInstallFailures.Add(1)
		} else {
			r.ESPRefusals.Add(1)
		}
		return nil, nil, err
	}

	// The kernel-observed data path is read at record time (owner's ruling
	// of 2026-12-15): the installed SA's configured fields come through the
	// installer's read-back seam, the kernel release is the uname release,
	// and the two kernel knobs fall back to the literal "absent". The read
	// happens right after the install succeeds and before the rekey watcher
	// starts, so no reprogram can race it. A read-back fault or a kernel-
	// release fault degrades to no kernel observation — the session keeps
	// running (a working session is never torn down over an observation),
	// and the compliance record carries no kernel clause for it.
	var kdp *kernelDataPath
	if snap, serr := buildKernelDataPath(inst.installer, sess.Selector, sess.ReqID, sess.OwnSPI); serr != nil {
		r.Logf("session=%s esp: kernel data path observation degraded: err=%v\n", id, serr)
	} else {
		kdp = snap
	}

	// The per-session inner routes complete the daemon-side handoff: the
	// client's inner flow reaches the daemon through this instance's xfrm
	// interface. A route failure tears the session down and counts as an
	// install failure.
	if err := inst.addInnerRoutes(clientInnerV4, clientInnerV6, serverInnerV4, serverInnerV6); err != nil {
		_ = sess.Teardown()
		release()
		r.ESPInstallFailures.Add(1)
		return nil, nil, fmt.Errorf("burrow: ESP data plane: %w", err)
	}
	inst.registerPeer(block, outerRemote)

	// The rekey watcher reprograms this session's kernel SA pair on each
	// sealed-tunnel epoch commit (owner's ruling of 2026-12-13). It starts
	// after the exchange and the inner routes, so the initial install is done
	// and the peer is registered before any watcher I/O can run.
	//
	// The kernel XFRM multicast hints (EXPIRE, ACQUIRE) feed the watcher's
	// reconcile: EXPIRE is a hint reconciled with GETSA (a missed EXPIRE never
	// leaves a silent blackhole — the local timers are PRIMARY), and ACQUIRE
	// bursts are rate-limited per window and named. A subscribe fault degrades
	// to timer-only expiry handling by name; it never fails the handoff. The
	// daemon cannot seal an exchange alone (the peer commits the epoch), so its
	// ask path is the rekey ask frame (tunnel.Conn.RekeyAsk); the sa-expired
	// end is named in the logs only — the daemon does not cancel its own
	// session on an expiry it cannot rescue.
	sub, serr := xfrm.Subscribe()
	if serr != nil {
		r.Logf("session=%s esp: subscribe xfrm multicast: err=%v (timer-only expiry handling)\n", id, serr)
	}
	var events <-chan xfrm.Event
	if sub != nil {
		events = sub.Events()
	}
	watcher, werr := startESPRekeyWatcher(espRekeySpec{
		Ctx:                 sctx,
		Conn:                c,
		Recs:                recs,
		Installer:           inst.installer,
		Role:                ESPRoleServer,
		OuterLocal:          outerLocal,
		OuterRemote:         outerRemote,
		ClientInnerV4:       clientInnerV4,
		ClientInnerV6:       clientInnerV6,
		ServerInnerV4:       serverInnerV4,
		ServerInnerV6:       serverInnerV6,
		Attach:              xfrm.AttachSpec{IFID: inst.ifID},
		Selector:            spec.Selector,
		EncapSport:          espEncapPort,
		EncapDstPort:        espEncapPort,
		SoftLifetimeSeconds: espSoftLifetimeSeconds,
		HardLifetimeSeconds: espHardLifetimeSeconds,
		OwnSPI:              sess.OwnSPI,
		PeerSPI:             sess.PeerSPI,
		Session:             sess,
		Events:              events,
		AskRekey:            func(ctx context.Context) error { return c.RekeyAsk() },
		Logf:                func(format string, args ...any) { r.Logf(format, args...) },
	})
	if werr != nil {
		if sub != nil {
			sub.Close()
		}
		_ = sess.Teardown()
		inst.deleteInnerRoutes(clientInnerV4, clientInnerV6, serverInnerV4, serverInnerV6)
		release()
		r.ESPRefusals.Add(1)
		return nil, nil, fmt.Errorf("burrow: ESP data plane: rekey watcher: %w", werr)
	}

	// The ESP per-SA counters ride the kernel XFRM statistics of this session's
	// installed SA pair and its stats-loss mitigation (status_server.go
	// espStatsView). Registration happens after the install and the watcher are
	// done, so the accessor reads a fully-installed plane; cleanup untracks it
	// first so no snapshot can read an accessor whose session is being torn
	// down.
	r.TrackESPStats(id, func() ESPSessionStats {
		return espStatsView(inst.installer, spec.Selector, sess)
	})

	cleanup := func() {
		// Untrack the ESP counters FIRST so no snapshot reads an accessor whose
		// session is being torn down, then stop the watcher so no install can
		// race the teardown deletion, then close the multicast subscription so
		// no hint can arrive after the session is gone.
		r.UntrackESPStats(id)
		watcher.stop()
		if sub != nil {
			sub.Close()
		}
		inst.removePeer(block)
		inst.deleteInnerRoutes(clientInnerV4, clientInnerV6, serverInnerV4, serverInnerV6)
		if err := sess.Teardown(); err != nil {
			r.Logf("session=%s esp teardown: %v\n", id, err)
		}
		release()
	}
	return cleanup, kdp, nil
}
