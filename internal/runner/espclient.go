package runner

// espclient.go is the client end of the ESP data-plane handoff: everything
// the dial path needs installed in the client's own netns after the daemon's
// inner-address record declares the plane (owner's ruling of 2026-12-13).
// The daemon side lives in esp_runtime.go; this file mirrors its laws —
// TCP-only transport, fail-closed startup order, selector-only deletion, and
// the cleanup ordering of Stop — with the client's own derivations:
//
//   - the ownership band is fixed at [ESPClientBandLo, ESPClientBandHi],
//     above every daemon instance range (the widest daemon base is
//     32*(65535%1024)+31 = 32767), so client and daemon reqid ranges never
//     overlap;
//   - the if_id is the TCP local port, the same derivation law the daemon
//     uses for its listening port, and the xfrm interface is named
//     burrow-c<localport>;
//   - ownership ANDs reqid with if_id, so several clients sharing the band
//     each delete only their own state, and a foreign SA outside the band
//     survives every teardown (never a flush).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/tunnel"
)

const (
	// ESPClientBandLo and ESPClientBandHi are the fixed client ownership band
	// every client handoff installs inside. The daemon's per-instance ranges
	// top out at 32767 (espSelectorBase of port 1023 plus the instance width),
	// so the two planes never share a reqid.
	ESPClientBandLo = 32768
	ESPClientBandHi = 32799
)

// InnerAddrPeekDeadline bounds the inner-address record read of an
// ESP-data-plane client: the record rides the same establishment flush as
// netinfo, so an ESP daemon has already written it by the time the client
// consumes netinfo. The deadline applies ONLY to sessions whose data plane is
// ESP; userspace sessions never read a record byte and pay no latency from it.
const InnerAddrPeekDeadline = time.Second

// InnerAddrConn is the read surface RequireInnerAddrRecord needs from the
// sealed control stream: a byte reader whose deadline the record read sets
// temporarily and restores afterwards. *tunnel.Conn satisfies it.
type InnerAddrConn interface {
	io.Reader
	SetReadTimeout(time.Duration)
}

// RequireInnerAddrRecord reads the daemon's inner-address record for an
// ESP-data-plane client (owner's ruling of 2026-12-13): the record rides the
// same establishment flush as netinfo, so an ESP daemon has already written it
// by the time the client consumes netinfo. The first byte must be the record
// version (InnerAddrVersion, 0x03) and the full record must decode; the caller
// hands the session to ESPClientHandoff.
//
// Two named failure cases, each exiting non-zero with zero kernel objects and
// no silent userspace fallback:
//
//   - record absent: the deadline expires with zero bytes, or the read fails
//     before any byte — the daemon sent no record (a userspace daemon, or an
//     ESP daemon that never wrote one).
//   - record invalid: the first byte is not the record version, the record is
//     truncated, or it fails to decode. A handoff failure after a decoded
//     record is named by the handoff itself.
//
// sessionReadTimeout is restored afterwards: the read sets its own temporary
// deadline and the session keeps its configured timeout (0 = disabled).
func RequireInnerAddrRecord(c InnerAddrConn, sessionReadTimeout time.Duration) (*InnerAddrRecord, error) {
	c.SetReadTimeout(InnerAddrPeekDeadline)
	defer c.SetReadTimeout(sessionReadTimeout)
	var b [1]byte
	n, err := c.Read(b[:])
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) && n == 0 {
			return nil, fmt.Errorf("burrow: esp data plane: inner address record absent: the daemon sent no record within %s", InnerAddrPeekDeadline)
		}
		return nil, fmt.Errorf("burrow: esp data plane: inner address record absent: %w", err)
	}
	if b[0] != InnerAddrVersion {
		return nil, fmt.Errorf("burrow: esp data plane: inner address record invalid: first byte %#x, want version %#x", b[0], InnerAddrVersion)
	}
	var buf [InnerAddrLen]byte
	buf[0] = b[0]
	if _, rerr := io.ReadFull(c, buf[1:]); rerr != nil {
		return nil, fmt.Errorf("burrow: esp data plane: inner address record invalid: truncated record: %w", rerr)
	}
	rec, rerr := DecodeInnerAddr(bytes.NewReader(buf[:]))
	if rerr != nil {
		return nil, fmt.Errorf("burrow: esp data plane: inner address record invalid: %w", rerr)
	}
	return &rec, nil
}

// ESPClientHandoffSpec is everything one client handoff needs: the sealed
// control stream the keying exchange rides, the client's assigned inner
// addresses (from the netinfo record), the server's inner endpoints (from the
// inner-address record), and the epoch seed captured before the session
// zeroized it. The outer peer addresses are derived from the transport itself
// (TCP law below), never configured.
type ESPClientHandoffSpec struct {
	// Ctx bounds the keying exchange; the handoff installs nothing once it is
	// done.
	Ctx context.Context
	// Conn is the sealed control stream: a *tunnel.Conn whose LocalAddr and
	// RemoteAddr are the TCP endpoints the outer SAs ride between.
	Conn interface {
		Read(p []byte) (int, error)
		Write(p []byte) (int, error)
		LocalAddr() net.Addr
		RemoteAddr() net.Addr
	}
	// ClientInnerV4/ClientInnerV6 are the client's assigned inner addresses
	// from the netinfo record; ServerInnerV4/ServerInnerV6 are the server's
	// inner endpoints from the inner-address record.
	ClientInnerV4 netip.Addr
	ClientInnerV6 netip.Addr
	ServerInnerV4 netip.Addr
	ServerInnerV6 netip.Addr
	// EpochSeed is the fresh per-session seed captured before zeroization; it
	// carries the client's direction-key derivation (owner's ruling of
	// 2026-12-13).
	EpochSeed []byte
	// RekeyCadence is the conf cadence that drives this client's rekeys (the
	// lifecycle's rekey timer). ValidateSALifetimes checks the lifetime
	// invariant against it before any kernel object is installed; zero means
	// the default cadence (conf.DefaultRekey).
	RekeyCadence time.Duration
	// AskRekey triggers the client's own sealed rekey exchange when the watcher
	// acts on a soft expiry or hard expiry reconcile (*tunnel.Conn.Rekey). Nil
	// means no ask path: the timers still fire and are named.
	AskRekey func(ctx context.Context) error
	// Logf, when non-nil, receives best-effort cleanup complaints.
	Logf func(format string, args ...any)
}

// ESPClientPlane is the installed client plane: the completed keying
// session plus every kernel object the handoff created. Cleanup erases the
// whole plane in the Stop ordering — inner routes, session teardown by
// selector, encap socket, xfrm interface, handles — and is safe to call on
// every exit path (owner's ruling of 2026-12-13).
type ESPClientPlane struct {
	// Session is the completed keying exchange: the two SPIs and the selector
	// everything was installed under.
	Session *ESPSession

	ifaceName string
	ifaceIdx  int
	encapFd   int
	routeH    *netlink.Handle
	installer *xfrm.Installer

	clientInner  netip.Addr
	clientInner6 netip.Addr
	serverInner  netip.Addr
	serverInner6 netip.Addr

	// recs carries the peer's future keying records to the rekey watcher. The
	// client drains intercept records inline and dispatch them here.
	recs chan tunnel.ESPKeyRecord
	// watcher reprograms the kernel SA pair on each sealed-tunnel epoch commit;
	// nil when the control stream does not carry the key-state snapshot (test
	// fakes), in which case the plane runs without a rekey lane.
	watcher *espRekeyWatcher
	// subscription carries the kernel XFRM multicast hints (EXPIRE, ACQUIRE)
	// the watcher reconciles; nil when no rekey watcher started. Cleanup closes
	// it after the watcher stops.
	subscription *xfrm.Subscription
	// saExpired is closed once when the watcher reports that the ESP state
	// expired and reprogramming could not rescue it. The session loop selects
	// on it, names the sa-expired class, and records it on the lifecycle. It
	// is never closed by Cleanup — the end is an observation, not a teardown.
	saExpired chan struct{}
	// probe is the in-band inner-address echo probe that observes the ESP data
	// path's liveness (esp_path.go); nil when no probe started (a v6-only inner
	// pair, or a socket fault degraded by name). Cleanup closes its socket.
	probe *icmpEchoProbe
	// probeStop is closed by Cleanup so the probe goroutine exits before the
	// plane's kernel objects are erased — the probe's I/O must not race
	// teardown.
	probeStop chan struct{}
	// espPathDead is closed once when the probe declares the ESP data path dead
	// (three consecutive misses). The session loop selects on it, names the
	// esp-path-dead class, and records it on the lifecycle. It is never closed
	// by Cleanup — the end is an observation, not a teardown.
	espPathDead chan struct{}
}

// Recs returns the record channel the peer's keying records are dispatched to.
// Callers intercept records on the sealed stream and hand them here with
// DispatchESPKeyRecord; nil when no rekey watcher started.
func (h *ESPClientPlane) Recs() chan tunnel.ESPKeyRecord {
	return h.recs
}

// SaExpired returns the channel closed once when the kernel ESP state expired
// and reprogramming could not rescue it. The session loop selects on it to
// name the sa-expired class and record it on the lifecycle.
func (h *ESPClientPlane) SaExpired() chan struct{} {
	return h.saExpired
}

// EspPathDead returns the channel closed once when the in-band echo probe
// declares the ESP data path dead (three consecutive misses). The session loop
// selects on it to name the esp-path-dead class and record it on the lifecycle.
func (h *ESPClientPlane) EspPathDead() chan struct{} {
	return h.espPathDead
}

// ESPClientHandoff runs the client-side handoff: reconcile stale state in the
// client band, build the xfrm interface carrier over the route to the daemon,
// bind the NAT-T encap socket, run the client-role keying exchange on the
// sealed stream, and add the inner route that completes the reply path. Any
// failure after the exchange is named and wrapped; nothing falls back to the
// userspace plane silently.
func ESPClientHandoff(ctx context.Context, spec ESPClientHandoffSpec) (*ESPClientPlane, error) {
	// TCP law (owner's ruling of 2026-12-13): the outer endpoints come from
	// the transport's own TCP addresses; a non-TCP transport has no lawfully
	// derivable outer pair, so the handoff refuses by name.
	localTCP, ok := spec.Conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("burrow: ESP client handoff: requires a TCP transport")
	}
	remoteTCP, ok := spec.Conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("burrow: ESP client handoff: requires a TCP transport")
	}
	outerLocal, ok := netip.AddrFromSlice(localTCP.IP)
	if !ok || !outerLocal.IsValid() {
		return nil, fmt.Errorf("burrow: ESP client handoff: local address %s is not a valid outer endpoint", localTCP.IP)
	}
	outerRemote, ok := netip.AddrFromSlice(remoteTCP.IP)
	if !ok || !outerRemote.IsValid() {
		return nil, fmt.Errorf("burrow: ESP client handoff: remote address %s is not a valid outer endpoint", remoteTCP.IP)
	}
	ifID := localTCP.Port
	ifaceName := fmt.Sprintf("burrow-c%d", localTCP.Port)

	fail := func(step string, err error) (*ESPClientPlane, error) {
		return nil, fmt.Errorf("burrow: ESP client handoff: %s: %w", step, err)
	}

	// The lifetime invariant is validated before any kernel object is installed
	// (owner's ruling of 2026-12-13): a conf that drives rekeys slower than the
	// hard lifetime allows reprogramming in time is refused by name, so the
	// handoff never installs SAs it cannot rekey before the kernel expires
	// them. A zero cadence means the default cadence (conf.DefaultRekey).
	cadence := spec.RekeyCadence
	if cadence <= 0 {
		cadence = conf.DefaultRekey
	}
	if err := ValidateSALifetimes(time.Duration(espHardLifetimeSeconds)*time.Second, cadence, espRekeyGraceWindow); err != nil {
		return nil, err
	}

	installer, err := xfrm.NewInstaller()
	if err != nil {
		return fail("open installer", err)
	}
	routeH, err := netlink.NewHandle()
	if err != nil {
		installer.Close()
		return fail("open route handle", err)
	}

	// Startup reconciliation (owner's ruling of 2026-12-13): delete stale
	// client-owned state in this band for this if_id before installing. Foreign
	// objects never match: ownership ANDs reqid with if_id, and deletion
	// enumerates first and deletes by full identity, never a flush.
	reconSel := xfrm.Selector{Lo: ESPClientBandLo, Hi: ESPClientBandHi, IfID: ifID}
	if err := installer.DeleteSA(reconSel); err != nil {
		routeH.Close()
		installer.Close()
		return fail("reconcile stale SAs", err)
	}
	if err := installer.DeletePolicy(reconSel); err != nil {
		routeH.Close()
		installer.Close()
		return fail("reconcile stale policies", err)
	}

	// The xfrm interface carrier rides the route to the daemon's outer
	// address, the same ParentIndex law the daemon instance uses.
	parentIdx := 0
	if routes, rerr := routeH.RouteGet(outerRemote.AsSlice()); rerr == nil && len(routes) > 0 && routes[0].LinkIndex != 0 {
		parentIdx = routes[0].LinkIndex
	}
	xfrmi := &netlink.Xfrmi{
		LinkAttrs: netlink.LinkAttrs{Name: ifaceName, ParentIndex: parentIdx},
		Ifid:      uint32(ifID),
	}
	if err := routeH.LinkAdd(xfrmi); err != nil {
		routeH.Close()
		installer.Close()
		return fail("create xfrm interface "+ifaceName, err)
	}
	link, err := routeH.LinkByName(ifaceName)
	if err != nil {
		routeH.Close()
		installer.Close()
		return fail("read back xfrm interface", err)
	}
	xf, ok := link.(*netlink.Xfrmi)
	if !ok {
		routeH.Close()
		installer.Close()
		return fail("read back xfrm interface", errors.New("link is not *Xfrmi"))
	}
	if err := routeH.LinkSetUp(xf); err != nil {
		routeH.Close()
		installer.Close()
		return fail("set xfrm interface up", err)
	}
	ifaceIdx := xf.Attrs().Index

	fd, err := espOpenEncapSocket()
	if err != nil {
		closeClientPartial(routeH, installer, ifaceName)
		return fail("open encap socket", err)
	}

	// The keying exchange: client role, epoch 0, the 4500/4500 encap convention
	// and the daemon handoff's lifetimes. RunESPSession rolls back its own
	// install on failure, so a failure here leaves no session state behind.
	sess, err := RunESPSession(ctx, ESPSessionSpec{
		Role:                ESPRoleClient,
		EpochSeed:           spec.EpochSeed,
		Epoch:               0,
		OuterLocal:          outerLocal,
		OuterRemote:         outerRemote,
		ClientInnerV4:       spec.ClientInnerV4,
		ClientInnerV6:       spec.ClientInnerV6,
		ServerInnerV4:       spec.ServerInnerV4,
		ServerInnerV6:       spec.ServerInnerV6,
		Attach:              xfrm.AttachSpec{IFID: ifID},
		Selector:            reconSel,
		EncapSport:          espEncapPort,
		EncapDstPort:        espEncapPort,
		SoftLifetimeSeconds: espSoftLifetimeSeconds,
		HardLifetimeSeconds: espHardLifetimeSeconds,
		Conn:                spec.Conn,
		Installer:           installer,
	})
	if err != nil {
		_ = unix.Close(fd)
		closeClientPartial(routeH, installer, ifaceName)
		return nil, err // named by the exchange itself (ESPSessionError)
	}

	// The inner route completes the client's reply path: the server's inner
	// endpoint reachable through the client's xfrm interface with the client's
	// own inner address as source — the mirror of the daemon's addInnerRoutes.
	if err := addClientInnerRoutes(routeH, ifaceIdx, spec.ClientInnerV4, spec.ClientInnerV6, spec.ServerInnerV4, spec.ServerInnerV6); err != nil {
		if terr := sess.Teardown(); terr != nil && spec.Logf != nil {
			spec.Logf("esp client cleanup: teardown: %v\n", terr)
		}
		_ = unix.Close(fd)
		closeClientPartial(routeH, installer, ifaceName)
		return nil, fmt.Errorf("burrow: ESP client handoff: inner routes: %w", err)
	}

	// The rekey watcher reprograms this client's kernel SA pair on each
	// sealed-tunnel epoch commit (owner's ruling of 2026-12-13). It starts
	// after the exchange and the inner routes, so the initial install is done
	// before any watcher I/O can run. The watcher needs the key-state snapshot
	// (KeyState) on the control stream; a stream without it — the test fakes —
	// runs the plane without a rekey lane rather than failing the handoff.
	//
	// The kernel XFRM multicast hints (EXPIRE, ACQUIRE) feed the watcher's
	// reconcile: EXPIRE is a hint reconciled with GETSA (a missed EXPIRE never
	// leaves a silent blackhole — the local timers are PRIMARY), and ACQUIRE
	// bursts are rate-limited per window and named. A subscribe fault degrades
	// to timer-only expiry handling by name; it never fails the handoff.
	recs := make(chan tunnel.ESPKeyRecord, espRekeyRecsCap)
	saExpired := make(chan struct{})
	var expireOnce sync.Once
	var watcher *espRekeyWatcher
	var subscription *xfrm.Subscription
	if ksConn, ok := spec.Conn.(espKeyStateConn); ok {
		sub, serr := xfrm.Subscribe()
		if serr != nil {
			if spec.Logf != nil {
				spec.Logf("esp client: subscribe xfrm multicast: err=%v (timer-only expiry handling)\n", serr)
			}
		} else {
			subscription = sub
		}
		var events <-chan xfrm.Event
		if subscription != nil {
			events = subscription.Events()
		}
		w, werr := startESPRekeyWatcher(espRekeySpec{
			Ctx:                 spec.Ctx,
			Conn:                ksConn,
			Recs:                recs,
			Installer:           installer,
			Role:                ESPRoleClient,
			OuterLocal:          outerLocal,
			OuterRemote:         outerRemote,
			ClientInnerV4:       spec.ClientInnerV4,
			ClientInnerV6:       spec.ClientInnerV6,
			ServerInnerV4:       spec.ServerInnerV4,
			ServerInnerV6:       spec.ServerInnerV6,
			Attach:              xfrm.AttachSpec{IFID: ifID},
			Selector:            reconSel,
			EncapSport:          espEncapPort,
			EncapDstPort:        espEncapPort,
			SoftLifetimeSeconds: espSoftLifetimeSeconds,
			HardLifetimeSeconds: espHardLifetimeSeconds,
			OwnSPI:              sess.OwnSPI,
			PeerSPI:             sess.PeerSPI,
			Session:             sess,
			Events:              events,
			AskRekey:            spec.AskRekey,
			SaExpired:           func() { expireOnce.Do(func() { close(saExpired) }) },
			Logf:                spec.Logf,
		})
		if werr != nil {
			if subscription != nil {
				subscription.Close()
			}
			if terr := sess.Teardown(); terr != nil && spec.Logf != nil {
				spec.Logf("esp client cleanup: teardown: %v\n", terr)
			}
			_ = unix.Close(fd)
			closeClientPartial(routeH, installer, ifaceName)
			return nil, fmt.Errorf("burrow: ESP client handoff: rekey watcher: %w", werr)
		}
		watcher = w
	}

	// The in-band inner-address echo probe observes the ESP data path's
	// liveness (esp_path.go, owner's ruling of 2026-12-14): TCP control-channel
	// liveness says nothing about the kernel data plane, so the probe rides the
	// full round-trip — encrypt, encap, UDP/4500 out, peer decap, reply back —
	// and names esp-path-dead when the path stops answering. It starts after the
	// exchange and the inner routes, so the path is installed before any probe
	// I/O runs. A v6-only inner pair has no v4 probe target, and a socket fault
	// degrades to no probe by name; neither fails the handoff.
	//
	// The rekey-in-progress seam (owner's ruling of 2026-12-14 follow-up): the
	// rekey watcher owns the planned-rekey lifecycle and exposes the flag via
	// its accessor; the probe consults it so misses during a planned rekey
	// reprogramming never count toward the dead decision. A client without a
	// rekey lane (no key-state stream) passes nil, and the probe counts misses
	// normally.
	espPathDead := make(chan struct{})
	probeStop := make(chan struct{})
	var pathDeadOnce sync.Once
	var probe *icmpEchoProbe
	if spec.ClientInnerV4.IsValid() && spec.ServerInnerV4.IsValid() {
		p, perr := openICMPEchoProbe(spec.ClientInnerV4, spec.ServerInnerV4)
		if perr != nil {
			if spec.Logf != nil {
				spec.Logf("esp client: open ESP path probe: err=%v (no data-path liveness)\n", perr)
			}
		} else {
			probe = p
			var rekeyActive func() bool
			if watcher != nil {
				rekeyActive = watcher.rekeyInProgress
			}
			go runESPPathProbe(spec.Ctx, probeStop, probe,
				func() { pathDeadOnce.Do(func() { close(espPathDead) }) }, rekeyActive, spec.Logf)
		}
	}

	return &ESPClientPlane{
		Session:      sess,
		ifaceName:    ifaceName,
		ifaceIdx:     ifaceIdx,
		encapFd:      fd,
		routeH:       routeH,
		installer:    installer,
		clientInner:  spec.ClientInnerV4,
		clientInner6: spec.ClientInnerV6,
		serverInner:  spec.ServerInnerV4,
		serverInner6: spec.ServerInnerV6,
		recs:         recs,
		watcher:      watcher,
		subscription: subscription,
		saExpired:    saExpired,
		probe:        probe,
		probeStop:    probeStop,
		espPathDead:  espPathDead,
	}, nil
}

// Cleanup erases the whole client plane in the Stop ordering (owner's ruling
// of 2026-12-13): inner routes first (best-effort, logged), then the session's
// selector-only teardown, then the encap socket, the xfrm interface, and the
// two handles. Every step runs even after a failure; the joined errors report
// what could not be erased. Teardown deletes by selector alone, so a foreign
// SA outside the band survives untouched.
func (h *ESPClientPlane) Cleanup() error {
	var errs []error
	// Stop the echo probe FIRST so its socket I/O cannot race the teardown
	// deletion, then stop the rekey watcher so no install can race it either
	// (the same ordering law the daemon handoff follows), then close the
	// multicast subscription so no hint can arrive after the plane is gone.
	if h.probeStop != nil {
		close(h.probeStop)
	}
	if h.probe != nil {
		if err := h.probe.close(); err != nil {
			errs = append(errs, fmt.Errorf("esp client handoff: close path probe: %w", err))
		}
	}
	if h.watcher != nil {
		h.watcher.stop()
	}
	if h.subscription != nil {
		h.subscription.Close()
	}
	deleteClientInnerRoutes(h.routeH, h.ifaceIdx, h.clientInner, h.clientInner6, h.serverInner, h.serverInner6)
	if err := h.Session.Teardown(); err != nil {
		errs = append(errs, fmt.Errorf("esp client handoff: teardown: %w", err))
	}
	if err := unix.Close(h.encapFd); err != nil {
		errs = append(errs, fmt.Errorf("esp client handoff: close encap socket: %w", err))
	}
	if link, err := h.routeH.LinkByName(h.ifaceName); err == nil {
		if err := h.routeH.LinkDel(link); err != nil {
			errs = append(errs, fmt.Errorf("esp client handoff: delete xfrm interface %s: %w", h.ifaceName, err))
		}
	}
	h.routeH.Close()
	h.installer.Close()
	return errors.Join(errs...)
}

// closeClientPartial erases the kernel objects a failed handoff created, in
// the same order as Cleanup minus the session (the exchange rolls back its own
// install). Best-effort: every complaint is swallowed, because a failed
// handoff must not mask its own named error.
func closeClientPartial(routeH *netlink.Handle, installer *xfrm.Installer, ifaceName string) {
	if link, err := routeH.LinkByName(ifaceName); err == nil {
		_ = routeH.LinkDel(link)
	}
	routeH.Close()
	installer.Close()
}

// addClientInnerRoutes installs the client-side inner routes: the server's
// inner /32 (and /128 when both v6 inner addresses are valid) reachable
// through the client's xfrm interface with the client's assigned inner
// address as source.
func addClientInnerRoutes(routeH *netlink.Handle, ifaceIdx int, clientInner, clientInner6, serverInner, serverInner6 netip.Addr) error {
	routes := []netlink.Route{{
		Dst:       &net.IPNet{IP: serverInner.AsSlice(), Mask: net.IPv4Mask(255, 255, 255, 255)},
		Src:       clientInner.AsSlice(),
		LinkIndex: ifaceIdx,
	}}
	if clientInner6.IsValid() && serverInner6.IsValid() {
		mask6 := make(net.IPMask, 16)
		for i := range mask6 {
			mask6[i] = 0xff
		}
		routes = append(routes, netlink.Route{
			Dst:       &net.IPNet{IP: serverInner6.AsSlice(), Mask: mask6},
			Src:       clientInner6.AsSlice(),
			LinkIndex: ifaceIdx,
		})
	}
	for i := range routes {
		if err := routeH.RouteAdd(&routes[i]); err != nil {
			return fmt.Errorf("add client inner route %s: %w", routes[i].Dst, err)
		}
	}
	return nil
}

// deleteClientInnerRoutes removes the client-side inner routes at teardown,
// best-effort: a route that is already gone (namespace torn down, plane
// closed) never blocks the handoff's cleanup.
func deleteClientInnerRoutes(routeH *netlink.Handle, ifaceIdx int, clientInner, clientInner6, serverInner, serverInner6 netip.Addr) {
	dels := []netlink.Route{{
		Dst:       &net.IPNet{IP: serverInner.AsSlice(), Mask: net.IPv4Mask(255, 255, 255, 255)},
		Src:       clientInner.AsSlice(),
		LinkIndex: ifaceIdx,
	}}
	if clientInner6.IsValid() && serverInner6.IsValid() {
		mask6 := make(net.IPMask, 16)
		for i := range mask6 {
			mask6[i] = 0xff
		}
		dels = append(dels, netlink.Route{
			Dst:       &net.IPNet{IP: serverInner6.AsSlice(), Mask: mask6},
			Src:       clientInner6.AsSlice(),
			LinkIndex: ifaceIdx,
		})
	}
	for i := range dels {
		_ = routeH.RouteDel(&dels[i])
	}
}
