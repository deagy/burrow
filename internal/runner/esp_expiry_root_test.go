//go:build linux

package runner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/tunnel"
)

// espWitnessStubConn is the peer keying stand-in for the expiry witness: it
// reports the epoch and seed the reprogram reads, and its Write discards —
// the peer's own rekey path is disabled by design, which is what forces the
// expiry phase to prove the local timers and the sa-expired naming.
type espWitnessStubConn struct {
	mu    sync.Mutex
	epoch uint32
	seed  []byte
}

var _ espKeyStateConn = (*espWitnessStubConn)(nil)

func (c *espWitnessStubConn) KeyState() (uint32, []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]byte, len(c.seed))
	copy(out, c.seed)
	return c.epoch, out
}

func (c *espWitnessStubConn) Write(p []byte) (int, error) {
	// The peer's commit path is disabled: frames ride nowhere.
	return len(p), nil
}

func (c *espWitnessStubConn) flipEpoch(epoch uint32, seed []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.epoch = epoch
	c.seed = append([]byte(nil), seed...)
}

// espWitnessXfrmStatSnapshot reads the netns-bound xfrm_stat table and returns
// it as a name-to-value map. The file is namespaced and world-readable, so the
// helper briefly switches the calling thread into the target namespace and
// restores it. Two per-thread subtleties make the read deterministic: a
// namespace switch binds only the OS thread that made it, so this helper locks
// its own thread for the whole switch-read-restore sequence; and the table is
// read through /proc/thread-self rather than /proc/net, because the /proc/net
// magic symlink resolves through the thread-group leader's namespace — in a
// multithreaded process an unlocked or migrating reader, or even the leader
// itself sitting in another namespace, silently yields the wrong table.
func espWitnessXfrmStatSnapshot(t *testing.T, nsHandle netns.NsHandle) map[string]uint64 {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	saved, err := netns.Get()
	if err != nil {
		t.Fatalf("capturing the current namespace for the xfrm_stat snapshot: %v", err)
	}
	defer func() {
		_ = netns.Set(saved)
		_ = saved.Close()
	}()
	if err := netns.Set(nsHandle); err != nil {
		t.Fatalf("entering the namespace for the xfrm_stat snapshot: %v", err)
	}
	raw, err := os.ReadFile("/proc/thread-self/net/xfrm_stat")
	if err != nil {
		t.Fatalf("reading /proc/thread-self/net/xfrm_stat: %v", err)
	}
	out := map[string]uint64{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		var v uint64
		if _, err := fmt.Sscanf(fields[1], "%d", &v); err != nil {
			t.Fatalf("parsing xfrm_stat line %q: %v", line, err)
		}
		out[fields[0]] = v
	}
	return out
}

// TestESPExpirySaExpiredRootWitness is the AK3b root witness: it runs the
// real kernel data plane over two named netns with SA lifetimes shortened to
// what a witness window can reach (soft 6s, hard 8s), and proves the expiry
// laws end to end:
//
//   - step A: traffic moves the installed SAs' cumulative counters.
//   - step B: a peer-driven reprogram swaps the pair; the deleted old SAs'
//     counters survive in the session's cumulative record (stats-loss
//     mitigation), and no rekey-failed line appears.
//   - step C: the peer's rekey path is disabled, the kernel hard-expires the
//     SAs, reconcile finds them gone, the rescue deadline passes without a
//     new epoch, and the session ends named sa-expired; the kernel tables
//     lose the SAs while the policies persist, post-expiry traffic blackholes
//     with XfrmOutNoStates moving in the client namespace, and the foreign
//     SA survives.
//   - step D: teardown leaves both namespaces clean and the foreign SA up.
//
// The witness runs in-process (package runner) over RunESPSession and
// startESPRekeyWatcher directly — production's compile-time lifetime
// constants have no conf override seam, and the spec forbids inventing one.
func TestESPExpirySaExpiredRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "root witness requires root")
	}
	runtime.LockOSThread()

	origNS, err := netns.Get()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("capturing the original namespace: %v", err))
	}
	clientName, nsClient := espWitnessNetns(t, origNS, "burrow-esp-exp-client")
	daemonName, nsDaemon := espWitnessNetns(t, origNS, "burrow-esp-exp-daemon")
	t.Cleanup(func() {
		_ = nsClient.Close()
		_ = nsDaemon.Close()
		_ = netns.DeleteNamed(clientName)
		_ = netns.DeleteNamed(daemonName)
		_ = netns.Set(origNS)
		_ = origNS.Close()
		runtime.UnlockOSThread()
	})

	// Port base 24400+: the witness never collides with the production
	// witnesses' ports. The daemon if_id is the listening port, the client
	// if_id its own control-port identity.
	const (
		daemonPort  = 24400
		clientIFID  = 24401
		controlPort = 24410
		clientLo    = 32768
		clientHi    = 32799
	)

	// A veth pair joins the two namespaces: created in the original namespace,
	// then each end moved into its own.
	hOrig, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the netlink handle: %v", err))
	}
	defer hOrig.Close()
	rnd := make([]byte, 8)
	if _, err := rand.Read(rnd); err != nil {
		espSkipOrFatalOnRootAxis(t, "naming the veth ends")
	}
	vaName := "eva" + hex.EncodeToString(rnd[:4])
	vbName := "evb" + hex.EncodeToString(rnd[4:])
	if err := hOrig.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: vaName},
		PeerName:  vbName,
	}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("creating the veth pair: %v", err))
	}
	va, err := hOrig.LinkByName(vaName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the first veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(va, int(nsClient)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the first veth end: %v", err))
	}
	vb, err := hOrig.LinkByName(vbName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the second veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(vb, int(nsDaemon)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the second veth end: %v", err))
	}

	type endResult struct {
		h         *netlink.Handle
		installer *xfrm.Installer
		esp       *espInstance // daemon end only
		conn      net.Conn
		sub       *xfrm.Subscription // daemon end only
		ifaceIdx  int                // client end only
		encapFd   int                // client end only
		pingFd    int                // client end only
		err       error
	}
	clientDone := make(chan endResult, 1)
	daemonDone := make(chan endResult, 1)

	// The client end: address its veth, build its witness xfrm interface,
	// open the ping socket, install the inner route, then dial the daemon's
	// control port.
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := netns.Set(nsClient); err != nil {
			clientDone <- endResult{err: fmt.Errorf("entering the client namespace: %w", err)}
			return
		}
		h, err := netlink.NewHandleAt(nsClient)
		if err != nil {
			clientDone <- endResult{err: fmt.Errorf("opening the client netlink handle: %w", err)}
			return
		}
		defer func() { _ = netns.Set(origNS) }()
		lo, err := h.LinkByName("lo")
		if err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("resolving client loopback: %w", err)}
			return
		}
		if err := h.LinkSetUp(lo); err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("bringing client loopback up: %w", err)}
			return
		}
		espSetRpFilterQuiet()
		link, err := h.LinkByName(vaName)
		if err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("finding the client veth end: %w", err)}
			return
		}
		if err := h.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("10.98.0.1"), Mask: net.CIDRMask(24, 32)}}); err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("addressing the client outer: %w", err)}
			return
		}
		if err := h.AddrAdd(link, &netlink.Addr{IPNet: espHostNet("10.98.1.1")}); err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("addressing the client inner: %w", err)}
			return
		}
		if err := h.LinkSetUp(link); err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("bringing the client veth up: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(vaName)
		clientIfaceName := fmt.Sprintf("burrow-c%d", clientIFID)
		if err := h.LinkAdd(&netlink.Xfrmi{
			LinkAttrs: netlink.LinkAttrs{Name: clientIfaceName, ParentIndex: link.Attrs().Index},
			Ifid:      uint32(clientIFID),
		}); err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("creating the client xfrm interface: %w", err)}
			return
		}
		raw, err := h.LinkByName(clientIfaceName)
		if err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("reading back the client xfrm interface: %w", err)}
			return
		}
		xf, ok := raw.(*netlink.Xfrmi)
		if !ok {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("client xfrm interface readback is not an Xfrmi link")}
			return
		}
		if err := h.LinkSetUp(xf); err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("bringing the client xfrm interface up: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(clientIfaceName)
		// The client's encap socket is what makes the kernel's espinudp hook
		// decapsulate the inbound ESP-in-UDP echo reply: without a
		// UDP_ENCAP_ESPINUDP socket bound to :4500 in this namespace, the
		// reply arrives as undecapsulated UDP and never reaches the raw ping
		// socket (the data-path witness opens the same socket for the same
		// reason).
		encapFd, err := espOpenEncapSocket()
		if err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("opening the client encap socket: %w", err)}
			return
		}
		pingFd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
		if err != nil {
			_ = unix.Close(encapFd)
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("opening the client ping socket: %w", err)}
			return
		}
		rto := unix.Timeval{Sec: 5, Usec: 0}
		if err := unix.SetsockoptTimeval(pingFd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &rto); err != nil {
			_ = unix.Close(pingFd)
			_ = unix.Close(encapFd)
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("setting the ping receive timeout: %w", err)}
			return
		}
		installer, err := xfrm.NewInstaller()
		if err != nil {
			_ = unix.Close(pingFd)
			_ = unix.Close(encapFd)
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("opening the client installer: %w", err)}
			return
		}
		if err := h.RouteAdd(&netlink.Route{
			Dst:       espHostNet("10.98.1.2"),
			Src:       net.ParseIP("10.98.1.1"),
			LinkIndex: xf.Attrs().Index,
		}); err != nil {
			installer.Close()
			_ = unix.Close(pingFd)
			_ = unix.Close(encapFd)
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("installing the client inner route: %w", err)}
			return
		}
		conn, err := espWitnessDial(controlPort)
		if err != nil {
			installer.Close()
			_ = unix.Close(pingFd)
			_ = unix.Close(encapFd)
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("dialing the daemon control port: %w", err)}
			return
		}
		clientDone <- endResult{h: h, installer: installer, conn: conn, pingFd: pingFd, encapFd: encapFd, ifaceIdx: xf.Attrs().Index}
	}()

	// The daemon end: address its veth, seed the foreign SA, build the
	// witness instance, subscribe to the kernel's EXPIRE/ACQUIRE groups inside
	// this namespace, then listen and accept the client's control connection.
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := netns.Set(nsDaemon); err != nil {
			daemonDone <- endResult{err: fmt.Errorf("entering the daemon namespace: %w", err)}
			return
		}
		h, err := netlink.NewHandleAt(nsDaemon)
		if err != nil {
			daemonDone <- endResult{err: fmt.Errorf("opening the daemon netlink handle: %w", err)}
			return
		}
		defer func() { _ = netns.Set(origNS) }()
		lo, err := h.LinkByName("lo")
		if err != nil {
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("resolving daemon loopback: %w", err)}
			return
		}
		if err := h.LinkSetUp(lo); err != nil {
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("bringing daemon loopback up: %w", err)}
			return
		}
		espSetRpFilterQuiet()
		link, err := h.LinkByName(vbName)
		if err != nil {
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("finding the daemon veth end: %w", err)}
			return
		}
		if err := h.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("10.98.0.2"), Mask: net.CIDRMask(24, 32)}}); err != nil {
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("addressing the daemon outer: %w", err)}
			return
		}
		if err := h.AddrAdd(link, &netlink.Addr{IPNet: espHostNet("10.98.1.2")}); err != nil {
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("addressing the daemon inner: %w", err)}
			return
		}
		if err := h.LinkSetUp(link); err != nil {
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("bringing the daemon veth up: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(vbName)
		installer, err := xfrm.NewInstaller()
		if err != nil {
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("opening the daemon installer: %w", err)}
			return
		}
		// The foreign SA is seeded before the instance builds: reqid 900 sits
		// outside the witness selector, so teardown and expiry reconciliation
		// must leave it untouched.
		foreign := xfrm.SAMaterial{
			SPI:                 0x99990001,
			Direction:           xfrm.DirectionC2S,
			KeyMaterial:         espRootKey(),
			ReqID:               900,
			SoftLifetimeSeconds: 3600,
			HardLifetimeSeconds: 7200,
		}
		if err := installer.InstallSA(foreign); err != nil {
			installer.Close()
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("seeding the foreign SA: %w", err)}
			return
		}
		inst, err := newESPInstance(context.Background(), fmt.Sprintf("10.98.0.2:%d", daemonPort), func(string, ...any) {})
		if err != nil {
			installer.Close()
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("building the daemon ESP instance: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(inst.ifaceName)
		// The subscription binds the daemon namespace: opened here, after the
		// namespace switch, so EXPIRE and ACQUIRE events arrive from THIS
		// kernel's xfrm tables.
		sub, subErr := xfrm.Subscribe()
		if subErr != nil {
			// A subscription fault is tolerated: the witness degrades to
			// timer-only reconciliation and names the degrade.
			t.Logf("expiry witness: daemon subscription fault, degrading to timer-only: %v", subErr)
			sub = nil
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("10.98.0.2:%d", controlPort))
		if err != nil {
			if sub != nil {
				sub.Close()
			}
			_ = inst.Stop()
			installer.Close()
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("listening on the daemon control port: %w", err)}
			return
		}
		defer func() { _ = ln.Close() }()
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now().Add(60 * time.Second))
		}
		conn, err := ln.Accept()
		if err != nil {
			if sub != nil {
				sub.Close()
			}
			_ = inst.Stop()
			installer.Close()
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("accepting the client control connection: %w", err)}
			return
		}
		daemonDone <- endResult{h: h, installer: installer, esp: inst, conn: conn, sub: sub}
	}()

	daemonRes := <-daemonDone
	clientRes := <-clientDone
	if daemonRes.err != nil || clientRes.err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("preparing the expiry ends: daemon: %v; client: %v", daemonRes.err, clientRes.err))
	}
	inst := daemonRes.esp

	t.Cleanup(func() {
		if daemonRes.sub != nil {
			daemonRes.sub.Close() // once-only: closed here solely
		}
		_ = clientRes.conn.Close()
		_ = daemonRes.conn.Close()
		clientRes.installer.Close()
		daemonRes.installer.Close()
		clientRes.h.Close()
		daemonRes.h.Close()
		if clientRes.pingFd > 0 {
			_ = unix.Close(clientRes.pingFd)
		}
		if clientRes.encapFd > 0 {
			_ = unix.Close(clientRes.encapFd)
		}
		_ = inst.Stop()
	})

	serverInner := netip.MustParseAddr("10.98.1.2")

	// Witness lifetimes: soft 6s, hard 8s — reachable inside a witness window
	// while still leaving the reprogram phase (step B) room to complete
	// before the soft hint fires. Both ends carry the same shortened
	// lifetimes so the kernel hard-expires the whole pair.
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	daemonSel := xfrm.Selector{Lo: inst.base, Hi: inst.base + espBlockWidth - 1, IfID: daemonPort}
	clientSel := xfrm.Selector{Lo: clientLo, Hi: clientHi, IfID: clientIFID}

	daemonSpec := ESPSessionSpec{
		Role:                ESPRoleServer,
		EpochSeed:           seed,
		Epoch:               1,
		OuterLocal:          netip.MustParseAddr("10.98.0.2"),
		OuterRemote:         netip.MustParseAddr("10.98.0.1"),
		ClientInnerV4:       netip.MustParseAddr("10.98.1.1"),
		ServerInnerV4:       serverInner,
		Attach:              xfrm.AttachSpec{IFID: daemonPort},
		Selector:            daemonSel,
		EncapSport:          espEncapPort,
		EncapDstPort:        espEncapPort,
		SoftLifetimeSeconds: 6,
		HardLifetimeSeconds: 8,
		Conn:                daemonRes.conn,
		Installer:           daemonRes.installer,
	}
	clientSpec := ESPSessionSpec{
		Role:                ESPRoleClient,
		EpochSeed:           seed,
		Epoch:               1,
		OuterLocal:          netip.MustParseAddr("10.98.0.1"),
		OuterRemote:         netip.MustParseAddr("10.98.0.2"),
		ClientInnerV4:       netip.MustParseAddr("10.98.1.1"),
		ServerInnerV4:       serverInner,
		Attach:              xfrm.AttachSpec{IFID: clientIFID},
		Selector:            clientSel,
		EncapSport:          espEncapPort,
		EncapDstPort:        espEncapPort,
		SoftLifetimeSeconds: 6,
		HardLifetimeSeconds: 8,
		Conn:                clientRes.conn,
		Installer:           clientRes.installer,
	}
	type sessionResult struct {
		sess *ESPSession
		err  error
	}
	daemonSessionDone := make(chan sessionResult, 1)
	clientSessionDone := make(chan sessionResult, 1)
	go func() {
		sess, err := RunESPSession(context.Background(), daemonSpec)
		daemonSessionDone <- sessionResult{sess, err}
	}()
	go func() {
		sess, err := RunESPSession(context.Background(), clientSpec)
		clientSessionDone <- sessionResult{sess, err}
	}()
	daemonSess := <-daemonSessionDone
	if daemonSess.err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("daemon ESP session: %v", daemonSess.err))
	}
	clientSess := <-clientSessionDone
	if clientSess.err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("client ESP session: %v", clientSess.err))
	}
	if clientSess.sess.PeerSPI != daemonSess.sess.OwnSPI {
		t.Fatalf("client peer SPI = %#x, daemon own SPI = %#x — exchanges disagree", clientSess.sess.PeerSPI, daemonSess.sess.OwnSPI)
	}
	if daemonSess.sess.PeerSPI != clientSess.sess.OwnSPI {
		t.Fatalf("daemon peer SPI = %#x, client own SPI = %#x — exchanges disagree", daemonSess.sess.PeerSPI, clientSess.sess.OwnSPI)
	}

	// Inner routes and the peer record mirror the data-path witness.
	if err := inst.addInnerRoutes(netip.MustParseAddr("10.98.1.1"), netip.Addr{}, serverInner, netip.Addr{}); err != nil {
		t.Fatalf("adding inner routes: %v", err)
	}
	inst.registerPeer(0, netip.MustParseAddr("10.98.0.1"))

	// step A: traffic moves the installed SAs' cumulative counters. The
	// ICMP echo crosses the xfrm OUT path on the client and is decrypted by
	// the daemon's IN SA, so both ends' Bytes/Packets must move.
	pingOnce(t, clientRes.pingFd, 0xbeef, 0x0007, "burrow expiry witness phase-a probe")
	outStats, err := daemonRes.installer.StateGetOne(daemonSel, daemonSel.Lo, daemonSess.sess.OwnSPI)
	if err != nil {
		t.Fatalf("baseline read of the daemon OUT SA: %v", err)
	}
	inStats, err := daemonRes.installer.StateGetOne(daemonSel, daemonSel.Lo+1, daemonSess.sess.PeerSPI)
	if err != nil {
		t.Fatalf("baseline read of the daemon IN SA: %v", err)
	}
	if outStats.Packets == 0 || inStats.Packets == 0 {
		t.Fatalf("phase A traffic proof failed: OUT SA packets = %d, IN SA packets = %d — want both > 0", outStats.Packets, inStats.Packets)
	}
	baseline := SAStatsCumulative{
		Bytes:        outStats.Bytes + inStats.Bytes,
		Packets:      outStats.Packets + inStats.Packets,
		ReplayWindow: outStats.ReplayWindow + inStats.ReplayWindow,
		Replay:       outStats.Replay + inStats.Replay,
		Failed:       outStats.Failed + inStats.Failed,
	}

	// step B: the peer's rekey path fires through a flipped epoch and the
	// pre-fed keying records; the peer's own commit path stays disabled (the
	// stub's Write discards), which is what step C relies on.
	wlog := &espExpiryLog{}
	stub := &espWitnessStubConn{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	peerSPI := uint32(0x55550005)
	feedRec := func(kind uint8) {
		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: kind, SPI: peerSPI}
	}
	seed2 := make([]byte, 32)
	for i := range seed2 {
		seed2[i] = byte(i + 101)
	}
	stub.flipEpoch(2, seed2)
	feedRec(tunnel.ESPKeyKindAnnounce)
	feedRec(tunnel.ESPKeyKindConfirm)
	feedRec(tunnel.ESPKeyKindSwitched)

	var events <-chan xfrm.Event
	if daemonRes.sub != nil {
		events = daemonRes.sub.Events()
	}
	saExpiredSeen := make(chan struct{})
	var saExpiredOnce sync.Once
	w, err := startESPRekeyWatcher(espRekeySpec{
		Ctx:                 context.Background(),
		Conn:                stub,
		Recs:                recs,
		Installer:           daemonRes.installer,
		Role:                ESPRoleServer,
		OuterLocal:          netip.MustParseAddr("10.98.0.2"),
		OuterRemote:         netip.MustParseAddr("10.98.0.1"),
		ClientInnerV4:       netip.MustParseAddr("10.98.1.1"),
		ServerInnerV4:       serverInner,
		Attach:              xfrm.AttachSpec{IFID: daemonPort},
		Selector:            daemonSel,
		EncapSport:          espEncapPort,
		EncapDstPort:        espEncapPort,
		SoftLifetimeSeconds: 6,
		HardLifetimeSeconds: 8,
		OwnSPI:              daemonSess.sess.OwnSPI,
		PeerSPI:             daemonSess.sess.PeerSPI,
		Session:             daemonSess.sess,
		Events:              events,
		// The peer's ask path is disabled by design: every ask fails with a
		// named error, so no rescue epoch can arrive and the expiry phase must
		// prove the local timers carry the session to its named end.
		AskRekey: func(ctx context.Context) error {
			return fmt.Errorf("peer rekey path disabled by witness design")
		},
		SaExpired: func() {
			saExpiredOnce.Do(func() { close(saExpiredSeen) })
		},
		GraceWindow:         100 * time.Millisecond,
		PeerSyncTimeout:     2 * time.Second,
		SwitchedTimeout:     2 * time.Second,
		ExpiryRescueTimeout: 2 * time.Second,
		Logf:                wlog.logf,
	})
	if err != nil {
		t.Fatalf("starting the expiry watcher: %v", err)
	}
	t.Cleanup(w.stop)

	// The reprogram swaps the pair within the poll interval plus the record
	// round-trips; the old pair is grace-deleted shortly after.
	waitFor(t, 15*time.Second, "reprogram to install the new pair", func() bool {
		sas, err := daemonRes.installer.ListSAs(daemonSel)
		if err != nil {
			return false
		}
		if len(sas) != 2 {
			return false
		}
		reqids := map[int]bool{}
		for _, st := range sas {
			reqids[int(st.Reqid)] = true
		}
		return reqids[daemonSel.Lo+2] && reqids[daemonSel.Lo+3]
	})
	if n := wlog.countContaining("rekey-failed"); n != 0 {
		t.Fatalf("phase B reprogram logged %d rekey-failed lines, want 0", n)
	}
	// Stats-loss mitigation: the deleted old SAs' counters survive in the
	// session's cumulative record — exactly the phase-A baseline sum.
	cum := daemonSess.sess.CumulativeSAStats()
	if cum.Bytes != baseline.Bytes || cum.Packets != baseline.Packets ||
		cum.ReplayWindow != baseline.ReplayWindow || cum.Replay != baseline.Replay ||
		cum.Failed != baseline.Failed {
		t.Fatalf("phase B cumulative stats = %+v, want the baseline sum %+v", cum, baseline)
	}

	// step C: the kernel hard-expires the SAs (8s from install), reconcile
	// finds them gone, the rescue deadline passes without a new epoch, and the
	// session ends named sa-expired. The peer's ask path is disabled, so the
	// named ask failures must appear too.
	waitFor(t, 30*time.Second, "sa-expired named end", func() bool {
		return wlog.hasLine("state=sa-expired")
	})
	select {
	case <-saExpiredSeen:
	default:
		t.Fatal("phase C: the SaExpired seam did not fire after the sa-expired line")
	}
	if n := wlog.countContaining("ask rekey"); n < 1 {
		t.Fatalf("phase C logged %d ask-failure lines, want >= 1 (the disabled peer ask path must be named)", n)
	}
	sasAfterExpiry, err := daemonRes.installer.ListSAs(daemonSel)
	if err != nil {
		t.Fatalf("listing daemon SAs after expiry: %v", err)
	}
	if len(sasAfterExpiry) != 0 {
		t.Fatalf("phase C: daemon SAD still holds %d SAs after kernel hard expiry, want 0", len(sasAfterExpiry))
	}
	polsAfterExpiry, err := daemonRes.installer.ListPolicies(daemonSel)
	if err != nil {
		t.Fatalf("listing daemon policies after expiry: %v", err)
	}
	if len(polsAfterExpiry) != 2 {
		t.Fatalf("phase C: daemon policy table holds %d policies after SA expiry, want 2 (policies carry no lifetime and persist)", len(polsAfterExpiry))
	}

	// The blackhole proof: the client's OUT traffic still matches its policy
	// but its SAs are gone, so XfrmOutNoStates must move in the client
	// namespace. The snapshot helper runs inside the client namespace; the
	// ping rides the client's raw socket and must draw no reply.
	before := espWitnessXfrmStatSnapshot(t, nsClient)
	pingBlackhole(t, clientRes.pingFd, 0xcafe, 0x0009, "burrow expiry witness blackhole probe")
	after := espWitnessXfrmStatSnapshot(t, nsClient)
	for name, v := range after {
		if bv, ok := before[name]; ok && v > bv {
			t.Logf("phase C xfrm_stat delta: %s +%d", name, v-bv)
		}
	}
	if delta := after["XfrmOutNoStates"] - before["XfrmOutNoStates"]; delta < 1 {
		t.Fatalf("phase C blackhole proof failed: XfrmOutNoStates delta = %d, want >= 1", delta)
	}

	// step D: teardown leaves both namespaces clean and the foreign SA up.
	w.stop()
	inst.removePeer(0)
	inst.deleteInnerRoutes(netip.MustParseAddr("10.98.1.1"), netip.Addr{}, serverInner, netip.Addr{})
	if err := daemonSess.sess.Teardown(); err != nil {
		t.Fatalf("daemon session teardown: %v", err)
	}
	if err := clientSess.sess.Teardown(); err != nil {
		t.Fatalf("client session teardown: %v", err)
	}
	if err := clientRes.h.RouteDel(&netlink.Route{
		Dst:       espHostNet("10.98.1.2"),
		Src:       net.ParseIP("10.98.1.1"),
		LinkIndex: clientRes.ifaceIdx,
	}); err != nil {
		t.Fatalf("deleting the client inner route: %v", err)
	}
	sasDaemon, err := daemonRes.installer.ListSAs(daemonSel)
	if err != nil {
		t.Fatalf("list daemon SAs after teardown: %v", err)
	}
	if len(sasDaemon) != 0 {
		t.Errorf("daemon SAD after teardown = %d SAs, want 0 (selector-scoped deletion)", len(sasDaemon))
	}
	polsDaemon, err := daemonRes.installer.ListPolicies(daemonSel)
	if err != nil {
		t.Fatalf("list daemon policies after teardown: %v", err)
	}
	if len(polsDaemon) != 0 {
		t.Errorf("daemon policy table after teardown = %d policies, want 0 (selector-scoped deletion)", len(polsDaemon))
	}
	sasClient, err := clientRes.installer.ListSAs(clientSel)
	if err != nil {
		t.Fatalf("list client SAs after teardown: %v", err)
	}
	if len(sasClient) != 0 {
		t.Errorf("client SAD after teardown = %d SAs, want 0 (selector-scoped deletion)", len(sasClient))
	}
	polsClient, err := clientRes.installer.ListPolicies(clientSel)
	if err != nil {
		t.Fatalf("list client policies after teardown: %v", err)
	}
	if len(polsClient) != 0 {
		t.Errorf("client policy table after teardown = %d policies, want 0 (selector-scoped deletion)", len(polsClient))
	}
	espWitnessForeignSurvives(t, daemonRes.h)
	if err := inst.Stop(); err != nil {
		t.Fatalf("stopping the daemon instance (first): %v", err)
	}
	if err := inst.Stop(); err != nil {
		t.Fatalf("stopping the daemon instance (second): %v", err)
	}
	if _, err := daemonRes.h.LinkByName(inst.ifaceName); err == nil {
		t.Errorf("daemon xfrm interface %s still exists after instance stop", inst.ifaceName)
	}
}

// espWitnessDial dials the daemon control port with a bounded retry window.
func espWitnessDial(controlPort int) (net.Conn, error) {
	deadline := time.Now().Add(30 * time.Second)
	addr := fmt.Sprintf("10.98.0.2:%d", controlPort)
	for time.Now().Before(deadline) {
		conn, err := net.Dial("tcp", addr)
		if err == nil {
			return conn, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("dialing %s within 30s", addr)
}

// pingOnce sends one ICMP echo through the client's raw socket and asserts a
// matching reply comes back within the socket's receive timeout. The raw
// socket delivers the full IP datagram: the ICMP message starts after the IP
// header — the same accounting iproute2's ping applies to its raw-socket
// replies (owner's ruling of 2026-12-13).
func pingOnce(t *testing.T, pingFd int, id, seq uint16, payload string) {
	t.Helper()
	pkt := make([]byte, 8+len(payload))
	pkt[0] = 8 // ICMP echo request
	pkt[1] = 0 // code
	pkt[4] = byte(id >> 8)
	pkt[5] = byte(id)
	pkt[6] = byte(seq >> 8)
	pkt[7] = byte(seq)
	copy(pkt[8:], payload)
	ck := espICMPChecksum(pkt)
	pkt[2] = byte(ck >> 8)
	pkt[3] = byte(ck)
	if err := unix.Sendto(pingFd, pkt, 0, &unix.SockaddrInet4{Addr: [4]byte{10, 98, 1, 2}}); err != nil {
		t.Fatalf("sending the ICMP echo request: %v", err)
	}
	reply := make([]byte, 64)
	n, from, err := unix.Recvfrom(pingFd, reply, 0)
	if err != nil {
		t.Fatalf("receiving the ICMP echo reply: %v", err)
	}
	ihl := int(reply[0]&0x0f) << 2
	if ihl < 20 || n < ihl+8+len(payload) {
		t.Fatalf("echo reply = %d bytes, want at least %d", n, ihl+8+len(payload))
	}
	icmp := reply[ihl:]
	if icmp[0] != 0 {
		t.Fatalf("reply type = %d, want 0 (echo reply)", icmp[0])
	}
	if icmp[1] != 0 {
		t.Fatalf("reply code = %d, want 0", icmp[1])
	}
	sa4, ok := from.(*unix.SockaddrInet4)
	if !ok {
		t.Fatalf("reply source = %T, want *unix.SockaddrInet4", from)
	}
	if sa4.Addr != [4]byte{10, 98, 1, 2} {
		t.Fatalf("reply source = %v, want 10.98.1.2 (the daemon's inner address)", sa4.Addr)
	}
	if !bytes.Equal(icmp[8:8+len(payload)], []byte(payload)) {
		t.Fatal("echo payload did not round-trip: the reply is not this request's echo")
	}
}

// pingBlackhole sends one ICMP echo that must draw NO echo reply — the
// post-expiry blackhole the witness asserts. After the kernel hard-expires the
// SAs, the client's OUT traffic still matches its policy but its SA state is
// gone, so the kernel drops the probe and emits its no-state error notification
// (ICMP type 3, XfrmOutNoStates). That notification is corroborating evidence
// of the blackhole, not a reply: only an echo reply (type 0) would mean traffic
// still flows, and that is the failure this probe catches.
func pingBlackhole(t *testing.T, pingFd int, id, seq uint16, payload string) {
	t.Helper()
	pkt := make([]byte, 8+len(payload))
	pkt[0] = 8 // ICMP echo request
	pkt[1] = 0 // code
	pkt[4] = byte(id >> 8)
	pkt[5] = byte(id)
	pkt[6] = byte(seq >> 8)
	pkt[7] = byte(seq)
	copy(pkt[8:], payload)
	ck := espICMPChecksum(pkt)
	pkt[2] = byte(ck >> 8)
	pkt[3] = byte(ck)
	if err := unix.Sendto(pingFd, pkt, 0, &unix.SockaddrInet4{Addr: [4]byte{10, 98, 1, 2}}); err != nil {
		t.Fatalf("sending the blackhole probe: %v", err)
	}
	reply := make([]byte, 64)
	n, from, err := unix.Recvfrom(pingFd, reply, 0)
	if err != nil {
		// Timeout: no packet at all — the probe is blackholed.
		return
	}
	ihl := int(reply[0]&0x0f) << 2
	if n <= ihl {
		// Not enough bytes for an ICMP header; treat as no echo reply.
		return
	}
	icmpType := reply[ihl]
	src := "<unknown>"
	if sa4, ok := from.(*unix.SockaddrInet4); ok {
		src = net.IP(sa4.Addr[:]).String()
	}
	if icmpType == 0 {
		t.Fatalf("phase C: the blackhole probe drew an echo reply from %s — traffic is not blackholed after SA expiry", src)
	}
	t.Logf("phase C blackhole evidence: probe dropped; kernel returned icmp type %d from %s (no-state notification)", icmpType, src)
}
