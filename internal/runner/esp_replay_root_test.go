//go:build linux

package runner

import (
	"bytes"
	crand "crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// This file witnesses the kernel replay window on the production ESP shape:
// a byte-identical reinjection of one real outbound ESP frame must be dropped
// by the inbound SA's replay window at the production default (window 32),
// counted in the global XfrmInStateSeqError counter and in the per-SA replay
// statistic, and never delivered to the inner endpoint. The mutation witness
// installs the same topology with an explicit replay window of zero — bypassing
// the installer's zero-defaulting, which would substitute the default for a
// zero material — and witnesses the opposite behavior: the duplicate is
// delivered, the sequence-error counter does not move, and the per-SA counters
// double. Together the two runs are the differential: the drop witness goes red
// under the mutation knob (BURROW_ESP_REPLAY_MUTANT=1) because the duplicate
// delivers at window zero, which is the failing assertion output recorded as
// the mutation evidence.
//
// The topology mirrors the ground probe that proved the differential on this
// kernel: two dedicated namespaces joined by a veth pair, each end carrying its
// own xfrm interface and its own production-shaped SA and policy pair installed
// through the real installer (installESPState), an espinudp encap socket on the
// receiver end, and an inner UDP listener counting deliveries. The duplicate is
// a verbatim Ethernet-frame resend of one captured outbound ESP packet — no
// traffic-shaping machinery, byte-identical SPI and sequence number included.
//
// Per-SA counters are read through the shipped installer reader (StateGetOne),
// which carries the kernel's Statistics.Replay; the configured-window readback
// reads the raw kernel state (ListSAs), because the configured window round-
// trips through XfrmState.ReplayWindow while the statistics copy always reports
// zero for it on this kernel. The global sequence-error counter is parsed from
// the kernel's xfrm_stat file inside the receiver namespace; a missing counter
// name fails loudly rather than reading as zero drops.

const (
	espReplayCliOuter = "10.99.5.1"
	espReplaySrvOuter = "10.99.5.2"
	espReplayCliInner = "10.99.6.1"
	espReplaySrvInner = "10.99.6.2"

	// The witness-private ownership range and interface IDs: each end carries
	// its own xfrm interface ID, mirroring the production law that every
	// instance's objects carry that instance's interface ID.
	espReplaySelLo = 24600
	espReplaySelHi = 24603
	espReplayCliIf = 24601
	espReplaySrvIf = 24602

	// The two session SPIs: the client-to-server one and the server-to-client
	// one, fixed so both witnesses derive the same keys from one seed.
	espReplayCliSPI = 0x88880101
	espReplaySrvSPI = 0x88880102

	espReplayInnerPort = 9999

	// The capture deadline: a named cap with a fail-closed outcome when no
	// matching frame arrives within it.
	espReplayCaptureCap = 3 * time.Second

	// The global counter the drop is counted in. The name fails loudly when
	// absent from the xfrm_stat file rather than silently reading zero, for
	// the same reason the oversize counter reader pins its name: a counter-name
	// typo would otherwise masquerade as "no drops".
	espReplaySeqErrorName = "XfrmInStateSeqError"

	// The mutation knob: when set, the drop witness installs the replay window
	// of zero through the raw-netlink bypass instead of the production install,
	// and its drop assertions fail red — the recorded mutation evidence. The
	// default run is green.
	espReplayMutantEnv = "BURROW_ESP_REPLAY_MUTANT"
)

// espReplayEnd is one end's per-namespace resources: the namespace handle, the
// route handle built inside it, the installer bound to it, and the veth index
// the capture and reinjection bind.
type espReplayEnd struct {
	name      string
	ns        netns.NsHandle
	routeH    *netlink.Handle
	installer *xfrm.Installer
	vethIdx   int
	xfrmiName string
}

// espReplaySeed is the fixed 32-byte epoch seed both witnesses derive their
// keys from: the derivation contract needs exactly one seed-sized blob, and a
// fixed seed keeps the two witnesses' key schedules identical.
func espReplaySeed() []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return seed
}

// espReplaySetup builds the two-end topology: dedicated namespaces, the veth
// pair moved into them, per-end route handles, loopback up, reverse-path
// filtering off, the xfrm interface with its inner /32 bound, and the installer
// opened inside each namespace. The client end additionally carries the route
// to the server's inner address through its own xfrm interface, the shape the
// ground probe proved. Every prerequisite failure takes the skip-or-fatal gate.
func espReplaySetup(t *testing.T, origNS netns.NsHandle) (*espReplayEnd, *espReplayEnd) {
	t.Helper()
	cliName, cliNS := espWitnessNetns(t, origNS, "burrow-esp-replay-cli")
	srvName, srvNS := espWitnessNetns(t, origNS, "burrow-esp-replay-srv")

	rnd := make([]byte, 4)
	if _, err := crand.Read(rnd); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("naming the veth pair: %v", err))
	}
	suffix := fmt.Sprintf("%x", rnd)
	cliVeth := "bwrc-" + suffix
	srvVeth := "bwrs-" + suffix

	hOrig, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the original handle: %v", err))
	}
	t.Cleanup(func() { hOrig.Close() })
	if err := hOrig.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: cliVeth},
		PeerName:  srvVeth,
	}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("creating the veth pair: %v", err))
	}
	cliLink, err := hOrig.LinkByName(cliVeth)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("reading the client veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(cliLink, int(cliNS)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the client veth end: %v", err))
	}
	srvLink, err := hOrig.LinkByName(srvVeth)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("reading the server veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(srvLink, int(srvNS)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the server veth end: %v", err))
	}

	cliEnd := espReplaySetUpEnd(t, cliName, cliNS, cliVeth, espReplayCliOuter, espReplayCliInner, espReplayCliIf, espReplaySrvInner)
	srvEnd := espReplaySetUpEnd(t, srvName, srvNS, srvVeth, espReplaySrvOuter, espReplaySrvInner, espReplaySrvIf, "")
	// Deleting the namespaces removes every inner object with them (links,
	// SAs, policies, sockets), so no per-object cleanup is needed.
	t.Cleanup(func() {
		_ = cliNS.Close()
		_ = netns.DeleteNamed(cliName)
		_ = srvNS.Close()
		_ = netns.DeleteNamed(srvName)
	})
	return cliEnd, srvEnd
}

// espReplaySetUpEnd addresses one end inside its namespace: the outer /24 on
// the veth, loopback up, reverse-path filtering off, the xfrm interface with
// its inner /32 bound, and the installer opened inside the namespace. When
// innerRouteTo is non-empty, the end also carries the /32 route to the peer's
// inner address through its own xfrm interface — the client end's shape; the
// server end needs no route because its listener binds the inner address
// directly.
func espReplaySetUpEnd(t *testing.T, name string, ns netns.NsHandle, vethName, outerIP, innerIP string, ifID int, innerRouteTo string) *espReplayEnd {
	t.Helper()
	var end *espReplayEnd
	espReplayInNS(t, ns, func() {
		routeH, err := netlink.NewHandle()
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the handle in %s: %v", name, err))
		}
		t.Cleanup(func() { routeH.Close() })
		lo, err := routeH.LinkByName("lo")
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("finding loopback in %s: %v", name, err))
		}
		if err := routeH.LinkSetUp(lo); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing loopback up in %s: %v", name, err))
		}
		espSetRpFilter(t)

		veth, err := routeH.LinkByName(vethName)
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("finding the veth in %s: %v", name, err))
		}
		if err := routeH.AddrAdd(veth, &netlink.Addr{IPNet: &net.IPNet{
			IP:   net.ParseIP(outerIP),
			Mask: net.CIDRMask(24, 32),
		}}); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("addressing the veth in %s: %v", name, err))
		}
		if err := routeH.LinkSetUp(veth); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing the veth up in %s: %v", name, err))
		}

		xfrmiName := fmt.Sprintf("bwr-%d", ifID)
		if err := routeH.LinkAdd(&netlink.Xfrmi{
			LinkAttrs: netlink.LinkAttrs{Name: xfrmiName},
			Ifid:      uint32(ifID),
		}); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("creating the xfrm interface in %s: %v", name, err))
		}
		// LinkAdd does not populate the index on the returned link, so the
		// real index is re-fetched by name: the ground probe proved this.
		xfrmiReal, err := routeH.LinkByName(xfrmiName)
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("reading back the xfrm interface in %s: %v", name, err))
		}
		if err := routeH.LinkSetUp(xfrmiReal); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing the xfrm interface up in %s: %v", name, err))
		}
		espBestEffortIfaceRpFilter(xfrmiName)
		if err := routeH.AddrAdd(xfrmiReal, &netlink.Addr{IPNet: espHostNet(innerIP)}); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("binding the inner address in %s: %v", name, err))
		}
		if innerRouteTo != "" {
			if err := routeH.RouteAdd(&netlink.Route{
				Dst:       espHostNet(innerRouteTo),
				LinkIndex: xfrmiReal.Attrs().Index,
			}); err != nil {
				espSkipOrFatalOnRootAxis(t, fmt.Sprintf("routing the peer inner address in %s: %v", name, err))
			}
		}

		installer, err := xfrm.NewInstaller()
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the installer in %s: %v", name, err))
		}
		t.Cleanup(func() { installer.Close() })

		end = &espReplayEnd{
			name:      name,
			ns:        ns,
			routeH:    routeH,
			installer: installer,
			vethIdx:   veth.Attrs().Index,
			xfrmiName: xfrmiName,
		}
	})
	return end
}

// espReplayInNS runs fn with the current thread inside ns and restores the
// namespace afterwards, the pinned-thread discipline the path-dead witness
// uses. Sockets and netlink handles created inside fn keep working after the
// restore: the ground probe proved both.
func espReplayInNS(t *testing.T, ns netns.NsHandle, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ownNS, err := netns.Get()
	if err != nil {
		t.Fatalf("saving the current namespace: %v", err)
	}
	defer func() { _ = netns.Set(ownNS) }()
	if err := netns.Set(ns); err != nil {
		t.Fatalf("entering the namespace: %v", err)
	}
	fn()
}

// espReplayInstallProduction installs the production session shape on both
// ends through the real installer: each end's outbound and inbound SA derive
// from one epoch seed at epoch zero, and each end's policy pair rides the
// installESPState shape — the OUT template with the outer endpoints, the IN
// template matching the inbound SA by proto, mode, and reqid. The inbound SA
// of the receiver end carries the sender's outer address as its source, the
// orientation the ground probe proved.
func espReplayInstallProduction(t *testing.T, cliEnd, srvEnd *espReplayEnd) {
	t.Helper()
	seed := espReplaySeed()
	cliOuter := netip.MustParseAddr(espReplayCliOuter)
	srvOuter := netip.MustParseAddr(espReplaySrvOuter)
	cliInner := netip.MustParseAddr(espReplayCliInner)
	srvInner := netip.MustParseAddr(espReplaySrvInner)

	cliOwn, err := auth.DeriveESPSAKey(seed, 0, espReplayCliSPI, xfrm.DirectionC2S)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("deriving the client outbound key: %v", err))
	}
	cliPeer, err := auth.DeriveESPSAKey(seed, 0, espReplaySrvSPI, xfrm.DirectionS2C)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("deriving the client inbound key: %v", err))
	}
	srvOwn, err := auth.DeriveESPSAKey(seed, 0, espReplaySrvSPI, xfrm.DirectionS2C)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("deriving the server outbound key: %v", err))
	}
	srvPeer, err := auth.DeriveESPSAKey(seed, 0, espReplayCliSPI, xfrm.DirectionC2S)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("deriving the server inbound key: %v", err))
	}

	cliSpec := ESPSessionSpec{
		Role:                ESPRoleClient,
		EpochSeed:           seed,
		Epoch:               0,
		OuterLocal:          cliOuter,
		OuterRemote:         srvOuter,
		ClientInnerV4:       cliInner,
		ServerInnerV4:       srvInner,
		Attach:              xfrm.AttachSpec{IFID: espReplayCliIf},
		Selector:            xfrm.Selector{Lo: espReplaySelLo, Hi: espReplaySelHi, IfID: espReplayCliIf},
		EncapSport:          espEncapPort,
		EncapDstPort:        espEncapPort,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Conn:                &bytes.Buffer{},
		Installer:           cliEnd.installer,
	}
	srvSpec := ESPSessionSpec{
		Role:                ESPRoleServer,
		EpochSeed:           seed,
		Epoch:               0,
		OuterLocal:          srvOuter,
		OuterRemote:         cliOuter,
		ClientInnerV4:       cliInner,
		ServerInnerV4:       srvInner,
		Attach:              xfrm.AttachSpec{IFID: espReplaySrvIf},
		Selector:            xfrm.Selector{Lo: espReplaySelLo, Hi: espReplaySelHi, IfID: espReplaySrvIf},
		EncapSport:          espEncapPort,
		EncapDstPort:        espEncapPort,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Conn:                &bytes.Buffer{},
		Installer:           srvEnd.installer,
	}
	if err := installESPState(cliSpec, cliOwn, cliPeer); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the client session: %v", err))
	}
	if err := installESPState(srvSpec, srvOwn, srvPeer); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the server session: %v", err))
	}
}

// espReplayInstallMutant installs the same topology with an explicit replay
// window of zero, bypassing the installer's zero-defaulting by construction:
// the states go in through raw netlink handles opened inside each namespace,
// so the window the material carries is the window the kernel installs. The
// policy pairs still ride the real installer — the policies carry no replay
// window, so their install path is unchanged.
//
// Mutation this catches: if the installer's zero-defaulting were removed, or
// the production default were lowered to zero, production installs would carry
// window zero and duplicate packets would deliver — this witness proves the
// kernel delivers them at window zero, which is what makes the drop witness go
// red under the mutation knob.
func espReplayInstallMutant(t *testing.T, cliEnd, srvEnd *espReplayEnd) {
	t.Helper()
	seed := espReplaySeed()
	cliOuter := netip.MustParseAddr(espReplayCliOuter)
	srvOuter := netip.MustParseAddr(espReplaySrvOuter)

	cliOwn, err := auth.DeriveESPSAKey(seed, 0, espReplayCliSPI, xfrm.DirectionC2S)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("deriving the client outbound key: %v", err))
	}
	cliPeer, err := auth.DeriveESPSAKey(seed, 0, espReplaySrvSPI, xfrm.DirectionS2C)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("deriving the client inbound key: %v", err))
	}
	srvOwn, err := auth.DeriveESPSAKey(seed, 0, espReplaySrvSPI, xfrm.DirectionS2C)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("deriving the server outbound key: %v", err))
	}
	srvPeer, err := auth.DeriveESPSAKey(seed, 0, espReplayCliSPI, xfrm.DirectionC2S)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("deriving the server inbound key: %v", err))
	}

	// The client end: outbound and inbound states with window zero, installed
	// through a raw netlink handle opened inside the namespace.
	espReplayInNS(t, cliEnd.ns, func() {
		h, err := netlink.NewHandle(unix.NETLINK_XFRM)
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the raw xfrm handle in %s: %v", cliEnd.name, err))
		}
		defer h.Close()
		out := espReplayMutantState(int(espReplayCliSPI), espReplaySelLo, espReplayCliOuter, espReplaySrvOuter, espReplayCliIf, cliOwn.KeyMaterial)
		if err := h.XfrmStateAdd(out); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the client outbound mutant SA: %v", err))
		}
		in := espReplayMutantState(int(espReplaySrvSPI), espReplaySelLo+1, espReplaySrvOuter, espReplayCliOuter, espReplayCliIf, cliPeer.KeyMaterial)
		if err := h.XfrmStateAdd(in); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the client inbound mutant SA: %v", err))
		}
	})
	espReplayInNS(t, srvEnd.ns, func() {
		h, err := netlink.NewHandle(unix.NETLINK_XFRM)
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the raw xfrm handle in %s: %v", srvEnd.name, err))
		}
		defer h.Close()
		out := espReplayMutantState(int(espReplaySrvSPI), espReplaySelLo, espReplaySrvOuter, espReplayCliOuter, espReplaySrvIf, srvOwn.KeyMaterial)
		if err := h.XfrmStateAdd(out); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the server outbound mutant SA: %v", err))
		}
		in := espReplayMutantState(int(espReplayCliSPI), espReplaySelLo+1, espReplayCliOuter, espReplaySrvOuter, espReplaySrvIf, srvPeer.KeyMaterial)
		if err := h.XfrmStateAdd(in); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the server inbound mutant SA: %v", err))
		}
	})

	cliPolicy := xfrm.PolicySpec{
		Src:         espHostNet(espReplayCliInner),
		Dst:         espHostNet(espReplaySrvInner),
		ReqID:       espReplaySelLo,
		InReqID:     espReplaySelLo + 1,
		OuterLocal:  cliOuter,
		OuterRemote: srvOuter,
		Attach:      xfrm.AttachSpec{IFID: espReplayCliIf},
		InSrc:       espHostNet(espReplaySrvInner),
		InDst:       espHostNet(espReplayCliInner),
	}
	if err := cliEnd.installer.InstallPolicy(cliPolicy); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the client mutant policy pair: %v", err))
	}
	srvPolicy := xfrm.PolicySpec{
		Src:         espHostNet(espReplaySrvInner),
		Dst:         espHostNet(espReplayCliInner),
		ReqID:       espReplaySelLo,
		InReqID:     espReplaySelLo + 1,
		OuterLocal:  srvOuter,
		OuterRemote: cliOuter,
		Attach:      xfrm.AttachSpec{IFID: espReplaySrvIf},
		InSrc:       espHostNet(espReplayCliInner),
		InDst:       espHostNet(espReplaySrvInner),
	}
	if err := srvEnd.installer.InstallPolicy(srvPolicy); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the server mutant policy pair: %v", err))
	}
}

// espReplayMutantState builds one raw netlink state with an explicit replay
// window of zero: the production SA shape — RFC 4106 AEAD with the 128-bit
// ICV, the espinudp encap template, tunnel mode — carrying the window the
// caller sets. The zero window is what bypasses the installer's zero-
// defaulting: raw netlink serializes it as-is.
func espReplayMutantState(spi, reqid int, srcIP, dstIP string, ifID int, key []byte) *netlink.XfrmState {
	return &netlink.XfrmState{
		Proto:        netlink.XFRM_PROTO_ESP,
		Mode:         netlink.XFRM_MODE_TUNNEL,
		Spi:          spi,
		Reqid:        reqid,
		ReplayWindow: 0,
		Src:          net.ParseIP(srcIP),
		Dst:          net.ParseIP(dstIP),
		Ifid:         ifID,
		Aead: &netlink.XfrmStateAlgo{
			Name:   "rfc4106(gcm(aes))",
			Key:    key,
			ICVLen: 128,
		},
		Limits: netlink.XfrmStateLimits{
			TimeSoft: 3600,
			TimeHard: 7200,
		},
		Encap: &netlink.XfrmStateEncap{
			Type:    netlink.XFRM_ENCAP_ESPINUDP,
			SrcPort: espEncapPort,
			DstPort: espEncapPort,
		},
	}
}

// espReplaySeqErrorCounts parses the kernel's xfrm_stat file inside the given
// namespace into a name-to-count map. The caller asserts the pinned counter
// name is present; a missing name fails loudly rather than reading as zero.
//
// The table is read through /proc/thread-self rather than /proc/net, for the
// same reason the expiry witness's snapshot helper does: the /proc/net magic
// symlink resolves through the thread-group leader's namespace, so in a
// multithreaded process a reader whose thread was switched into another
// namespace (or the leader itself sitting elsewhere) silently yields the wrong
// table. espReplayInNS locks this thread and switches it into ns for the whole
// read, so /proc/thread-self reflects exactly the namespace under test.
func espReplaySeqErrorCounts(t *testing.T, ns netns.NsHandle) map[string]uint64 {
	t.Helper()
	var counts map[string]uint64
	espReplayInNS(t, ns, func() {
		data, err := os.ReadFile("/proc/thread-self/net/xfrm_stat")
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("reading xfrm_stat: %v", err))
		}
		counts = map[string]uint64{}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			var val uint64
			if _, err := fmt.Sscanf(fields[1], "%d", &val); err != nil {
				espSkipOrFatalOnRootAxis(t, fmt.Sprintf("parsing xfrm_stat line %q: %v", line, err))
			}
			counts[fields[0]] = val
		}
	})
	if _, ok := counts[espReplaySeqErrorName]; !ok {
		t.Fatalf("xfrm_stat carries no %s counter: the drop assertion would silently read zero", espReplaySeqErrorName)
	}
	return counts
}

// espReplayCaptureBind opens and binds an AF_PACKET raw socket on the receiver
// end's veth inside the receiver namespace and returns its fd. The socket is
// bound BEFORE the trigger rides: the outbound frame can arrive within
// milliseconds of the write, so binding after the trigger would race the
// packet and miss it. The socket keeps working after the thread leaves the
// namespace (the ground probe proved this).
func espReplayCaptureBind(t *testing.T, ns netns.NsHandle, vethIdx int) int {
	t.Helper()
	var fd int
	espReplayInNS(t, ns, func() {
		var err error
		fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(espHTONS(unix.ETH_P_ALL)))
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the capture socket: %v", err))
		}
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{
			Protocol: espHTONS(unix.ETH_P_ALL),
			Ifindex:  vethIdx,
		}); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("binding the capture socket: %v", err))
		}
	})
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

// espReplayCaptureOne receives one outbound ESP frame from the bound capture
// socket: IPv4 frames whose UDP port matches the encap port, compared in raw
// network order (sport and dport are both the encap port, so either offset
// carries it). The receive is a bounded retry loop under a named cap; no
// matching frame within the cap fails the witness closed rather than
// proceeding without a duplicate source.
func espReplayCaptureOne(t *testing.T, fd int) []byte {
	t.Helper()
	deadline := time.Now().Add(espReplayCaptureCap)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			continue
		}
		if n < 42 {
			continue
		}
		if binary.BigEndian.Uint16(buf[12:14]) != 0x0800 {
			continue
		}
		if binary.BigEndian.Uint16(buf[34:36]) != uint16(espEncapPort) {
			continue
		}
		frame := make([]byte, n)
		copy(frame, buf[:n])
		return frame
	}
	t.Fatalf("no ESP frame captured on the receiver veth within %s: the duplicate source is missing", espReplayCaptureCap)
	return nil
}

// espReplayReinject resends one captured Ethernet frame verbatim out of the
// sender end's veth inside the sender namespace: a second AF_PACKET raw socket
// bound to the sender veth, Sendto with the captured bytes untouched. The
// duplicate carries the same SPI and sequence number as the original — that is
// what the replay window sees.
func espReplayReinject(t *testing.T, ns netns.NsHandle, vethIdx int, frame []byte) {
	t.Helper()
	espReplayInNS(t, ns, func() {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(espHTONS(unix.ETH_P_ALL)))
		if err != nil {
			t.Fatalf("opening the reinjection socket: %v", err)
		}
		defer func() { _ = unix.Close(fd) }()
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{
			Protocol: espHTONS(unix.ETH_P_ALL),
			Ifindex:  vethIdx,
		}); err != nil {
			t.Fatalf("binding the reinjection socket: %v", err)
		}
		if err := unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: vethIdx}); err != nil {
			t.Fatalf("reinjection failed: %v", err)
		}
	})
}

// espReplayTrigger sends one inner UDP datagram from the client end toward the
// server's inner listener: the packet rides the client's outbound policy and SA,
// arrives encapped on the receiver veth, and is decapsulated by the espinudp
// socket into the inner listener.
func espReplayTrigger(t *testing.T, ns netns.NsHandle) {
	t.Helper()
	espReplayInNS(t, ns, func() {
		conn, err := net.DialUDP("udp4",
			&net.UDPAddr{IP: net.ParseIP(espReplayCliInner), Port: 0},
			&net.UDPAddr{IP: net.ParseIP(espReplaySrvInner), Port: espReplayInnerPort})
		if err != nil {
			t.Fatalf("dialing the inner endpoint: %v", err)
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.Write([]byte("esp-replay-witness-probe")); err != nil {
			t.Fatalf("writing the inner datagram: %v", err)
		}
	})
}

// espReplayReadbackConfigured reads one SA's configured shape back through the
// raw kernel state list and asserts the configured replay window and the ESN
// flag. The configured window round-trips through XfrmState.ReplayWindow; the
// statistics copy always reports zero for it on this kernel, so the assertion
// never reads through the statistics copy.
func espReplayReadbackConfigured(t *testing.T, installer *xfrm.Installer, sel xfrm.Selector, reqid int, spi uint32, wantWindow int) {
	t.Helper()
	states, err := installer.ListSAs(sel)
	if err != nil {
		t.Fatalf("listing SAs for the configured readback: %v", err)
	}
	var found *netlink.XfrmState
	for i := range states {
		st := &states[i]
		if st.Reqid == reqid && uint32(st.Spi) == spi {
			found = st
			break
		}
	}
	if found == nil {
		t.Fatalf("SA reqid %d spi 0x%x missing from the readback list", reqid, spi)
	}
	if found.ReplayWindow != wantWindow {
		t.Errorf("configured replay window = %d, want %d", found.ReplayWindow, wantWindow)
	}
	if found.ESN {
		t.Error("SA carries ESN: the production shape installs no extended sequence numbers")
	}
}

// espReplayWait polls cond every 25ms until it holds or limit expires. Unlike
// espRekeyWaitFor it never fails on expiry: the caller's own assertion fires
// then with the witness's named message, so a wait that times out still
// produces the recorded evidence instead of a timeout line.
func espReplayWait(t *testing.T, what string, limit time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Logf("wait expired without %s; the assertion below fires", what)
}

// TestESPReplayDropRootWitness witnesses the kernel replay window dropping a
// byte-identical reinjection of one real outbound ESP packet at the production
// default window. After the session is up and one inner datagram has been
// delivered, the captured ESP frame is resent verbatim from the sender end's
// veth. The assertions: the inner endpoint sees no duplicate, the global
// XfrmInStateSeqError counter moves by exactly one, the inbound SA's replay
// statistic moves by exactly one, and the per-SA packet and byte counters do
// not move. The configured readback confirms the production window (32) and
// ESN-off on both SAs before the trigger rides.
//
// Mutation this catches: a duplicate delivered at the production window — a
// lowered default, a disabled replay window, or a policy shape that skips the
// inbound SA — fails these assertions. Under BURROW_ESP_REPLAY_MUTANT=1 the
// witness installs window zero through the raw-netlink bypass instead, and the
// drop assertions fail red: that failing run is the recorded mutation evidence
// for the window-zero differential.
func TestESPReplayDropRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "kernel XFRM replay witnesses need root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	cliEnd, srvEnd := espReplaySetup(t, origNS)
	// The namespaces are closed and deleted by the setup's own cleanup; this
	// one only restores the caller's namespace pin.
	t.Cleanup(func() { _ = netns.Set(origNS) })

	mutant := os.Getenv(espReplayMutantEnv) == "1"
	if mutant {
		espReplayInstallMutant(t, cliEnd, srvEnd)
	} else {
		espReplayInstallProduction(t, cliEnd, srvEnd)
	}

	// The receiver end's espinudp socket and inner listener: the socket is
	// bound to the outer encap address with the ESP-in-UDP encap option set,
	// the listener counts every inner datagram delivered. Both sockets are
	// created inside the receiver namespace and keep counting after the thread
	// leaves it.
	var innerCount int64
	espReplayInNS(t, srvEnd.ns, func() {
		encapConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(espReplaySrvOuter), Port: espEncapPort})
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("binding the encap socket: %v", err))
		}
		t.Cleanup(func() { _ = encapConn.Close() })
		rc, rcErr := encapConn.SyscallConn()
		if rcErr != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("taking the encap socket control: %v", rcErr))
		}
		if err := rc.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_ENCAP, unix.UDP_ENCAP_ESPINUDP)
		}); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("setting the espinudp encap option: %v", err))
		}
		listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(espReplaySrvInner), Port: espReplayInnerPort})
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("binding the inner listener: %v", err))
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				if _, _, err := listener.ReadFrom(buf); err != nil {
					return
				}
				atomic.AddInt64(&innerCount, 1)
			}
		}()
	})

	srvSel := xfrm.Selector{Lo: espReplaySelLo, Hi: espReplaySelHi, IfID: espReplaySrvIf}
	// The configured readback rides before the trigger: the production shape
	// carries window 32 and no ESN on both SAs; the mutant shape carries window
	// zero, which fails this assertion red under the mutation knob.
	espReplayReadbackConfigured(t, srvEnd.installer, srvSel, espReplaySelLo+1, espReplayCliSPI, int(xfrm.DefaultReplayWindow))
	espReplayReadbackConfigured(t, srvEnd.installer, srvSel, espReplaySelLo, espReplaySrvSPI, int(xfrm.DefaultReplayWindow))

	// Baseline counters before the trigger rides.
	before := espReplaySeqErrorCounts(t, srvEnd.ns)
	inSA, err := srvEnd.installer.StateGetOne(srvSel, espReplaySelLo+1, espReplayCliSPI)
	if err != nil {
		t.Fatalf("reading the inbound SA counters before the trigger: %v", err)
	}
	if inSA.Replay != 0 {
		t.Errorf("inbound SA replay counter = %d before any traffic, want 0", inSA.Replay)
	}

	// The trigger rides: one inner datagram, delivered exactly once.
	captureFd := espReplayCaptureBind(t, srvEnd.ns, srvEnd.vethIdx)
	espReplayTrigger(t, cliEnd.ns)
	frame := espReplayCaptureOne(t, captureFd)
	// Bounded wait for the original delivery to land (poll 25ms, cap 3s), then
	// a settle so a premature second delivery would still land and be caught.
	// The Fatalf below fires only when the wait expired without the delivery.
	espReplayWait(t, "the original inner delivery", 3*time.Second, func() bool {
		return atomic.LoadInt64(&innerCount) >= 1
	})
	time.Sleep(250 * time.Millisecond)
	if got := atomic.LoadInt64(&innerCount); got != 1 {
		t.Fatalf("inner deliveries after the trigger = %d, want 1", got)
	}
	afterOriginal := espReplaySeqErrorCounts(t, srvEnd.ns)
	if afterOriginal[espReplaySeqErrorName] != before[espReplaySeqErrorName] {
		t.Fatalf("sequence-error counter moved on the original packet: %d -> %d", before[espReplaySeqErrorName], afterOriginal[espReplaySeqErrorName])
	}
	origSA, err := srvEnd.installer.StateGetOne(srvSel, espReplaySelLo+1, espReplayCliSPI)
	if err != nil {
		t.Fatalf("reading the inbound SA counters after the original delivery: %v", err)
	}

	// The duplicate: the captured frame, resent verbatim from the sender
	// end's veth. At the production window the replay check rejects it.
	espReplayReinject(t, cliEnd.ns, cliEnd.vethIdx, frame)
	// Bounded wait until either outcome surfaces: the sequence-error counter
	// bumps (rejected duplicate at the production window) or a delivery lands
	// (mutant window zero). Poll 25ms, cap 15s; then a settle so a late
	// duplicate delivery or a second counter bump would still surface before
	// the assertions read. The wait covers only the seq delta and the
	// deliveries — the per-SA and unchanged-counter assertions below are not
	// waited on; the settle protects them. The cap is generous because the
	// kernel's global xfrm stat counter propagates lazily under load: a
	// rejected duplicate was observed with its per-SA replay statistic moved
	// while the global sequence-error counter lagged past five seconds.
	espReplayWait(t, "the replay outcome (sequence-error bump or delivery)", 15*time.Second, func() bool {
		after := espReplaySeqErrorCounts(t, srvEnd.ns)
		return after[espReplaySeqErrorName]-before[espReplaySeqErrorName] >= 1 || atomic.LoadInt64(&innerCount) != 1
	})
	time.Sleep(250 * time.Millisecond)

	if got := atomic.LoadInt64(&innerCount); got != 1 {
		t.Errorf("inner deliveries after the reinjection = %d, want 1 (the duplicate must not deliver)", got)
	}
	afterDup := espReplaySeqErrorCounts(t, srvEnd.ns)
	if delta := afterDup[espReplaySeqErrorName] - before[espReplaySeqErrorName]; delta != 1 {
		t.Errorf("XfrmInStateSeqError delta = %d, want 1 (the duplicate is counted as a sequence error)", delta)
	}
	dupSA, err := srvEnd.installer.StateGetOne(srvSel, espReplaySelLo+1, espReplayCliSPI)
	if err != nil {
		t.Fatalf("reading the inbound SA counters after the reinjection: %v", err)
	}
	if delta := dupSA.Replay - origSA.Replay; delta != 1 {
		t.Errorf("per-SA replay delta = %d, want 1 (the rejected duplicate is counted)", delta)
	}
	if dupSA.Packets != origSA.Packets || dupSA.Bytes != origSA.Bytes {
		t.Errorf("per-SA counters moved on the rejected duplicate: packets %d -> %d, bytes %d -> %d, want unchanged", origSA.Packets, dupSA.Packets, origSA.Bytes, dupSA.Bytes)
	}
}

// TestESPReplayWindowZeroMutationRootWitness witnesses the opposite side of the
// differential: with the replay window explicitly zero — installed through the
// raw-netlink bypass that the installer's zero-defaulting cannot produce — a
// byte-identical reinjection DELIVERS. The inner endpoint sees the duplicate,
// the sequence-error counter does not move, the per-SA replay statistic stays
// at zero, and the packet and byte counters double. This is the mutation
// witness: it proves the kernel behavior the drop witness's red run depends
// on, so a production regression that installs window zero would turn the drop
// assertions red exactly here.
func TestESPReplayWindowZeroMutationRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "kernel XFRM replay witnesses need root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	cliEnd, srvEnd := espReplaySetup(t, origNS)
	// The namespaces are closed and deleted by the setup's own cleanup; this
	// one only restores the caller's namespace pin.
	t.Cleanup(func() { _ = netns.Set(origNS) })

	espReplayInstallMutant(t, cliEnd, srvEnd)

	var innerCount int64
	espReplayInNS(t, srvEnd.ns, func() {
		encapConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(espReplaySrvOuter), Port: espEncapPort})
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("binding the encap socket: %v", err))
		}
		t.Cleanup(func() { _ = encapConn.Close() })
		rc, rcErr := encapConn.SyscallConn()
		if rcErr != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("taking the encap socket control: %v", rcErr))
		}
		if err := rc.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_ENCAP, unix.UDP_ENCAP_ESPINUDP)
		}); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("setting the espinudp encap option: %v", err))
		}
		listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(espReplaySrvInner), Port: espReplayInnerPort})
		if err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("binding the inner listener: %v", err))
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				if _, _, err := listener.ReadFrom(buf); err != nil {
					return
				}
				atomic.AddInt64(&innerCount, 1)
			}
		}()
	})

	srvSel := xfrm.Selector{Lo: espReplaySelLo, Hi: espReplaySelHi, IfID: espReplaySrvIf}
	// The configured readback confirms the bypass landed: the kernel reports
	// window zero on both SAs — the window the installer's zero-defaulting
	// would never produce.
	espReplayReadbackConfigured(t, srvEnd.installer, srvSel, espReplaySelLo+1, espReplayCliSPI, 0)
	espReplayReadbackConfigured(t, srvEnd.installer, srvSel, espReplaySelLo, espReplaySrvSPI, 0)

	before := espReplaySeqErrorCounts(t, srvEnd.ns)

	captureFd := espReplayCaptureBind(t, srvEnd.ns, srvEnd.vethIdx)
	espReplayTrigger(t, cliEnd.ns)
	frame := espReplayCaptureOne(t, captureFd)
	time.Sleep(300 * time.Millisecond)
	if got := atomic.LoadInt64(&innerCount); got != 1 {
		t.Fatalf("inner deliveries after the trigger = %d, want 1", got)
	}
	origSA, err := srvEnd.installer.StateGetOne(srvSel, espReplaySelLo+1, espReplayCliSPI)
	if err != nil {
		t.Fatalf("reading the inbound SA counters after the original delivery: %v", err)
	}

	espReplayReinject(t, cliEnd.ns, cliEnd.vethIdx, frame)
	time.Sleep(500 * time.Millisecond)

	if got := atomic.LoadInt64(&innerCount); got != 2 {
		t.Errorf("inner deliveries after the reinjection = %d, want 2 (window zero delivers the duplicate)", got)
	}
	afterDup := espReplaySeqErrorCounts(t, srvEnd.ns)
	if afterDup[espReplaySeqErrorName] != before[espReplaySeqErrorName] {
		t.Errorf("XfrmInStateSeqError moved on the delivered duplicate: %d -> %d, want unmoved", before[espReplaySeqErrorName], afterDup[espReplaySeqErrorName])
	}
	dupSA, err := srvEnd.installer.StateGetOne(srvSel, espReplaySelLo+1, espReplayCliSPI)
	if err != nil {
		t.Fatalf("reading the inbound SA counters after the reinjection: %v", err)
	}
	if dupSA.Replay != 0 {
		t.Errorf("per-SA replay counter = %d at window zero, want 0 (no replay protection)", dupSA.Replay)
	}
	if dupSA.Packets != 2*origSA.Packets || dupSA.Bytes != 2*origSA.Bytes {
		t.Errorf("per-SA counters after the delivered duplicate: packets %d -> %d, bytes %d -> %d, want doubled", origSA.Packets, dupSA.Packets, origSA.Bytes, dupSA.Bytes)
	}
}
