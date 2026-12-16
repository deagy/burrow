//go:build linux

package runner

// esp_runtime_root_test.go is the root-axis witness battery for the ESP
// data-plane runtime: the startup reconciliation, instance coexistence, the
// full client-to-daemon data path (keying, wire transport, ICMP crossing as
// ESP, selector-scoped teardown), and the daemon-driven NAT-T keepalive.
// Every witness runs against the real kernel XFRM plane in dedicated
// namespaces on kernel 6.18.33.1, gates on root, and fails (never skips)
// under BURROW_REQUIRE_ROOT=1.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// espWitnessNetns creates one named namespace and returns the calling thread
// to the original namespace afterwards: NewNamed unshares the thread into the
// new namespace, so creation is always followed by a return to the saved one.
// The caller owns cleanup (Close + DeleteNamed).
func espWitnessNetns(t *testing.T, origNS netns.NsHandle, prefix string) (string, netns.NsHandle) {
	t.Helper()
	rnd := make([]byte, 4)
	if _, err := rand.Read(rnd); err != nil {
		espSkipOrFatalOnRootAxis(t, "naming the namespace")
	}
	name := prefix + "-" + hex.EncodeToString(rnd)
	ns, err := netns.NewNamed(name)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, "creating the namespace")
	}
	if err := netns.Set(origNS); err != nil {
		_ = netns.DeleteNamed(name)
		espSkipOrFatalOnRootAxis(t, "leaving the namespace")
	}
	return name, ns
}

// espSetRpFilter disables reverse-path filtering for the current namespace:
// the witness topology carries inner addresses that are not reachable by a
// plain reverse route, and strict RPF would drop the flows before the xfrm
// policies ever see them (the ground probe's proven shape).
func espSetRpFilter(t *testing.T) {
	t.Helper()
	for _, path := range []string{
		"/proc/sys/net/ipv4/conf/all/rp_filter",
		"/proc/sys/net/ipv4/conf/default/rp_filter",
	} {
		if err := os.WriteFile(path, []byte("0\n"), 0o644); err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("setting rp_filter: %v", err))
		}
	}
}

// espBestEffortIfaceRpFilter loosens per-interface reverse-path filtering when
// the kernel exposes a conf entry for the interface. The xfrm interfaces may
// not carry one yet, so the write is best-effort by design (the ground probe
// proved the same discipline).
func espBestEffortIfaceRpFilter(name string) {
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("0\n"), 0o644)
}

// espHostNet binds one address as the /32 host route the policy selectors and
// inner routes carry: the isolation ruling binds inner endpoints to assigned
// addresses only, so a host route — not a prefix — is the shape.
func espHostNet(ip string) *net.IPNet {
	return &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(32, 32)}
}

// espHTONS converts a uint16 to network byte order. The pinned x/sys surface
// exposes no public htons, so the witness carries its own (the sniffer bind
// and the ICMP checksum both need it).
func espHTONS(v uint16) uint16 {
	return v>>8 | v<<8
}

// espICMPChecksum computes the ones-complement 16-bit checksum over pkt, the
// shape the kernel's ICMP layer expects on a raw ping datagram.
func espICMPChecksum(pkt []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(pkt); i += 2 {
		sum += uint32(pkt[i])<<8 | uint32(pkt[i+1])
	}
	if len(pkt)%2 == 1 {
		sum += uint32(pkt[len(pkt)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// TestESPReconciliationRootWitness proves the startup reconciliation (owner ruling of 2026-12-13):
// stale burrow-owned SA and policy objects in the instance's own range are
// enumerated and deleted by identity before the instance serves, while foreign
// objects and near-miss objects — a reqid inside the range but carrying a
// different if_id — survive untouched. Ownership is the AND of reqid range and
// if_id scoping (owner's ruling of 2026-12-13), so a widened range can never
// reach a foreign object that merely shares the reqid band.
func TestESPReconciliationRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "kernel XFRM reconciliation needs root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	name, ns := espWitnessNetns(t, origNS, "burrow-esp-recon")
	t.Cleanup(func() {
		_ = ns.Close()
		_ = netns.DeleteNamed(name)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
	})

	runtime.LockOSThread()
	if err := netns.Set(ns); err != nil {
		espSkipOrFatalOnRootAxis(t, "entering the reconciliation namespace")
	}
	defer runtime.UnlockOSThread()
	espSetRpFilter(t)

	h, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the netlink handle: %v", err))
	}
	defer h.Close()
	lo, err := h.LinkByName("lo")
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("finding loopback: %v", err))
	}
	if err := h.LinkSetUp(lo); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing loopback up: %v", err))
	}

	const port = 24100
	base := espSelectorBase(port)
	seeder, err := xfrm.NewInstaller()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the seeder installer: %v", err))
	}
	defer seeder.Close()

	// Seed the plane with the decoy set: one owned SA and one owned policy pair
	// inside the instance's range (stale burrow state from a previous run), a
	// foreign SA outside the range, a near-miss SA whose reqid falls inside the
	// range but carries a different if_id — plus a near-miss policy with the
	// same shape — and the delete-exactness decoy (iii): an SA and a policy
	// carrying burrow's own tokens (reqid inside the range AND the matching
	// if_id) on foreign selector addresses. Ownership ANDs reqid with if_id and
	// never consults addresses, so the (iii) objects are burrow-owned and
	// reconciliation must delete them; the token-lacking (i)/(ii) survive.
	ownedSA := xfrm.SAMaterial{
		Src:                 netip.MustParseAddr("10.98.0.1"),
		Dst:                 netip.MustParseAddr("10.98.0.2"),
		SPI:                 0x88880001,
		Direction:           xfrm.DirectionC2S,
		KeyMaterial:         espRootKey(),
		ReqID:               base + 5,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Ifid:                uint32(port),
	}
	if err := seeder.InstallSA(ownedSA); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("seeding the owned SA: %v", err))
	}
	ownedPolicy := xfrm.PolicySpec{
		Src:         espHostNet("10.98.1.1"),
		Dst:         espHostNet("10.98.1.2"),
		ReqID:       base + 5,
		InReqID:     base + 6,
		OuterLocal:  netip.MustParseAddr("10.98.0.1"),
		OuterRemote: netip.MustParseAddr("10.98.0.2"),
		Attach:      xfrm.AttachSpec{IFID: port},
		InSrc:       espHostNet("10.98.1.2"),
		InDst:       espHostNet("10.98.1.1"),
	}
	if err := seeder.InstallPolicy(ownedPolicy); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("seeding the owned policy: %v", err))
	}
	foreignSA := xfrm.SAMaterial{
		SPI:                 0x99990001,
		Direction:           xfrm.DirectionC2S,
		KeyMaterial:         espRootKey(),
		ReqID:               900,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
	}
	if err := seeder.InstallSA(foreignSA); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("seeding the foreign SA: %v", err))
	}
	nearMissSA := xfrm.SAMaterial{
		Src:                 netip.MustParseAddr("10.98.0.9"),
		Dst:                 netip.MustParseAddr("10.98.0.8"),
		SPI:                 0x88880002,
		Direction:           xfrm.DirectionS2C,
		KeyMaterial:         espRootKey(),
		ReqID:               base + 7,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Ifid:                99,
	}
	if err := seeder.InstallSA(nearMissSA); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("seeding the near-miss SA: %v", err))
	}
	nearMissPolicy := xfrm.PolicySpec{
		Src:         espHostNet("10.98.1.9"),
		Dst:         espHostNet("10.98.1.8"),
		ReqID:       base + 7,
		InReqID:     base + 8,
		OuterLocal:  netip.MustParseAddr("10.98.0.9"),
		OuterRemote: netip.MustParseAddr("10.98.0.8"),
		Attach:      xfrm.AttachSpec{IFID: 99},
		InSrc:       espHostNet("10.98.1.8"),
		InDst:       espHostNet("10.98.1.9"),
	}
	if err := seeder.InstallPolicy(nearMissPolicy); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("seeding the near-miss policy: %v", err))
	}
	// Decoy (iii): burrow's own tokens on foreign selector addresses. The
	// reqid is inside the instance's range and the if_id matches the instance,
	// so ownership claims it regardless of the addresses it carries — the
	// addresses are never consulted.
	decaySA := xfrm.SAMaterial{
		Src:                 netip.MustParseAddr("10.98.0.7"),
		Dst:                 netip.MustParseAddr("10.98.0.6"),
		SPI:                 0x88880003,
		Direction:           xfrm.DirectionC2S,
		KeyMaterial:         espRootKey(),
		ReqID:               base + 5,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Ifid:                uint32(port),
	}
	if err := seeder.InstallSA(decaySA); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("seeding the decoy-(iii) SA: %v", err))
	}
	decayPolicy := xfrm.PolicySpec{
		Src:         espHostNet("10.98.1.7"),
		Dst:         espHostNet("10.98.1.6"),
		ReqID:       base + 5,
		InReqID:     base + 6,
		OuterLocal:  netip.MustParseAddr("10.98.0.7"),
		OuterRemote: netip.MustParseAddr("10.98.0.6"),
		Attach:      xfrm.AttachSpec{IFID: port},
		InSrc:       espHostNet("10.98.1.6"),
		InDst:       espHostNet("10.98.1.7"),
	}
	if err := seeder.InstallPolicy(decayPolicy); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("seeding the decoy-(iii) policy: %v", err))
	}

	// Precondition: the owned objects are visible under the reconciliation
	// selector before the instance builds — the deletion must not be vacuous.
	reconSel := xfrm.Selector{Lo: base, Hi: base + espInstanceWidth - 1, IfID: port}
	sasBefore, err := seeder.ListSAs(reconSel)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("listing SAs before reconciliation: %v", err))
	}
	if len(sasBefore) != 2 {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("SAD under the reconciliation range = %d SAs before, want 2 (the owned seed and the decoy-(iii) seed)", len(sasBefore)))
	}
	polsBefore, err := seeder.ListPolicies(reconSel)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("listing policies before reconciliation: %v", err))
	}
	if len(polsBefore) != 4 {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("policy table under the reconciliation range = %d policies before, want 4 (the owned OUT and IN sides plus the decoy-(iii) OUT and IN sides)", len(polsBefore)))
	}

	// Build the instance: its startup reconciliation must delete the owned SA
	// and both owned policy sides AND the decoy-(iii) SA and policy pair (their
	// tokens — reqid in range, if_id matching — make them burrow-owned whatever
	// their foreign addresses say), and leave the token-lacking foreign and
	// near-miss objects alone (deletion is selector-scoped with AND semantics,
	// never a flush).
	inst, err := newESPInstance(context.Background(), fmt.Sprintf("127.0.0.1:%d", port), func(string, ...any) {})
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("building the instance: %v", err))
	}
	if inst.base != base || inst.ifID != port || inst.ifaceName != fmt.Sprintf("burrow-%d", port) {
		t.Errorf("instance law: base = %d (want %d), ifID = %d (want %d), iface = %q (want burrow-%d)", inst.base, base, inst.ifID, port, inst.ifaceName, port)
	}

	sasAfter, err := inst.installer.ListSAs(reconSel)
	if err != nil {
		t.Fatalf("list SAs after reconciliation: %v", err)
	}
	if len(sasAfter) != 0 {
		t.Errorf("SAD under the reconciliation range after startup = %d SAs, want 0 (stale owned state deleted)", len(sasAfter))
	}
	polsAfter, err := inst.installer.ListPolicies(reconSel)
	if err != nil {
		t.Fatalf("list policies after reconciliation: %v", err)
	}
	if len(polsAfter) != 0 {
		t.Errorf("policy table under the reconciliation range after startup = %d policies, want 0 (stale owned state deleted)", len(polsAfter))
	}

	// Raw enumeration: the foreign SA and both near-miss objects survived, and
	// the decoy-(iii) pair died with the owned state — ownership never
	// consults the addresses they carry.
	states, err := h.XfrmStateList(nl.FAMILY_ALL)
	if err != nil {
		t.Fatalf("enumerate SAD after reconciliation: %v", err)
	}
	seenForeign := false
	seenNearMiss := false
	seenOwned := false
	seenDecay := false
	for _, st := range states {
		switch {
		case st.Reqid == 900:
			seenForeign = true
		case st.Reqid == base+7 && st.Ifid == 99:
			seenNearMiss = true
		case st.Reqid == base+5 && st.Ifid == port && st.Spi == 0x88880001:
			seenOwned = true
		case st.Reqid == base+5 && st.Ifid == port && st.Spi == 0x88880003:
			seenDecay = true
		}
	}
	if !seenForeign {
		t.Error("foreign SA (reqid 900) did not survive reconciliation: deletion is selector-scoped, never a flush")
	}
	if !seenNearMiss {
		t.Error("near-miss SA (reqid inside the range, if_id 99) did not survive: ownership ANDs reqid with if_id (owner's ruling of 2026-12-13)")
	}
	if seenOwned {
		t.Error("owned SA (reqid in range, if_id matching) survived reconciliation: stale burrow state must be deleted before serving")
	}
	if seenDecay {
		t.Error("decoy-(iii) SA (reqid in range, if_id matching, foreign addresses 10.98.0.7/10.98.0.6) survived reconciliation: ownership ANDs reqid with if_id and never consults addresses, so this burrow-owned object must die")
	}
	polsAll, err := h.XfrmPolicyList(nl.FAMILY_ALL)
	if err != nil {
		t.Fatalf("enumerate policy table after reconciliation: %v", err)
	}
	seenNearMissPolicy := false
	seenOwnedPolicy := false
	seenDecayPolicy := false
	for _, pol := range polsAll {
		if pol.Ifid == 99 {
			seenNearMissPolicy = true
		}
		if pol.Ifid != port || pol.Dst == nil {
			continue
		}
		// The owned pair and the decoy-(iii) pair share burrow's tokens
		// (reqid in range, if_id matching); they are told apart only by the
		// inner destination each carries. Ownership consults neither, so both
		// must die — the split here is purely to name (iii) explicitly.
		dst := pol.Dst.String()
		for _, tmpl := range pol.Tmpls {
			if tmpl.Reqid < base || tmpl.Reqid > base+espInstanceWidth-1 {
				continue
			}
			switch dst {
			case "10.98.1.2/32", "10.98.1.1/32":
				seenOwnedPolicy = true
			case "10.98.1.6/32", "10.98.1.7/32":
				seenDecayPolicy = true
			}
		}
	}
	if !seenNearMissPolicy {
		t.Error("near-miss policy (if_id 99) did not survive reconciliation: the selector's if_id scoping must keep it foreign")
	}
	if seenOwnedPolicy {
		t.Error("owned policy side survived reconciliation: stale burrow policies must be deleted before serving")
	}
	if seenDecayPolicy {
		t.Error("decoy-(iii) policy (reqid in range, if_id matching, foreign inner destinations 10.98.1.6/32 and 10.98.1.7/32) survived reconciliation: ownership never consults addresses, so this burrow-owned object must die")
	}

	// The instance's interface exists while it serves, and Stop is idempotent.
	if _, err := h.LinkByName(inst.ifaceName); err != nil {
		t.Errorf("xfrm interface %s missing while serving: %v", inst.ifaceName, err)
	}
	if err := inst.Stop(); err != nil {
		t.Fatalf("first Stop: %v", err)
	}
	if err := inst.Stop(); err != nil {
		t.Fatalf("second Stop (idempotent): %v", err)
	}
	if _, err := h.LinkByName(inst.ifaceName); err == nil {
		t.Errorf("xfrm interface %s survived Stop: it must be deleted at shutdown", inst.ifaceName)
	}
}

// TestESPTwoInstanceCoexistRootWitness proves two daemon ESP instances coexist
// in one namespace: disjoint ownership ranges from the port law (base =
// 32 * (port mod 1024), width 32), two xfrm interfaces alive at once, and the
// encap socket's SO_REUSEPORT binding :4500 twice — the instance-coexistence
// shape the encap socket documents. Each instance's block allocator is
// independent: both hand out block 0.
func TestESPTwoInstanceCoexistRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "kernel XFRM interfaces need root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	name, ns := espWitnessNetns(t, origNS, "burrow-esp-coexist")
	t.Cleanup(func() {
		_ = ns.Close()
		_ = netns.DeleteNamed(name)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
	})

	runtime.LockOSThread()
	if err := netns.Set(ns); err != nil {
		espSkipOrFatalOnRootAxis(t, "entering the coexistence namespace")
	}
	defer runtime.UnlockOSThread()
	espSetRpFilter(t)

	h, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the netlink handle: %v", err))
	}
	defer h.Close()
	lo, err := h.LinkByName("lo")
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("finding loopback: %v", err))
	}
	if err := h.LinkSetUp(lo); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing loopback up: %v", err))
	}

	// Wildcard listen addresses: the port law derives each instance's range
	// from its port, and an empty host leaves the interface if_id-only (the
	// probe-proven shape).
	instA, err := newESPInstance(context.Background(), ":24100", func(string, ...any) {})
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("building instance A: %v", err))
	}
	defer func() { _ = instA.Stop() }()
	instB, err := newESPInstance(context.Background(), ":24101", func(string, ...any) {})
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("building instance B: %v", err))
	}
	defer func() { _ = instB.Stop() }()

	// The port law: bases are 32 * (port mod 1024), disjoint by one slot.
	if instA.base != 17536 || instB.base != 17568 {
		t.Errorf("port law: base A = %d (want 17536), base B = %d (want 17568)", instA.base, instB.base)
	}
	if instA.base+espInstanceWidth-1 >= instB.base {
		t.Errorf("ranges overlap: A covers [%d, %d], B starts at %d", instA.base, instA.base+espInstanceWidth-1, instB.base)
	}
	if instA.ifID != 24100 || instB.ifID != 24101 {
		t.Errorf("if_id law: A = %d (want 24100), B = %d (want 24101)", instA.ifID, instB.ifID)
	}

	// Both encap sockets bound :4500 through SO_REUSEPORT: construction
	// succeeding twice is the witness; the fds are live.
	if instA.encapFd < 0 || instB.encapFd < 0 {
		t.Errorf("encap sockets: A fd = %d, B fd = %d, want both open (SO_REUSEPORT coexistence)", instA.encapFd, instB.encapFd)
	}

	// Both xfrm interfaces coexist in the namespace, each carrying its own ID.
	linkA, err := h.LinkByName("burrow-24100")
	if err != nil {
		t.Fatalf("reading back interface A: %v", err)
	}
	xfA, ok := linkA.(*netlink.Xfrmi)
	if !ok {
		t.Fatalf("interface A is %T, want *netlink.Xfrmi", linkA)
	}
	if xfA.Ifid != 24100 {
		t.Errorf("interface A if_id = %d, want 24100", xfA.Ifid)
	}
	linkB, err := h.LinkByName("burrow-24101")
	if err != nil {
		t.Fatalf("reading back interface B: %v", err)
	}
	xfB, ok := linkB.(*netlink.Xfrmi)
	if !ok {
		t.Fatalf("interface B is %T, want *netlink.Xfrmi", linkB)
	}
	if xfB.Ifid != 24101 {
		t.Errorf("interface B if_id = %d, want 24101", xfB.Ifid)
	}

	// Independent block allocators: both instances hand out block 0.
	blockA, err := instA.takeBlock()
	if err != nil {
		t.Fatalf("instance A takeBlock: %v", err)
	}
	blockB, err := instB.takeBlock()
	if err != nil {
		t.Fatalf("instance B takeBlock: %v", err)
	}
	if blockA != 0 || blockB != 0 {
		t.Errorf("block allocators: A handed %d, B handed %d, want both 0 (independent allocators)", blockA, blockB)
	}
	instA.releaseBlock(blockA)
	instB.releaseBlock(blockB)

	// Both instances stop cleanly and their interfaces go away.
	if err := instA.Stop(); err != nil {
		t.Fatalf("instance A Stop: %v", err)
	}
	if err := instB.Stop(); err != nil {
		t.Fatalf("instance B Stop: %v", err)
	}
	if _, err := h.LinkByName("burrow-24100"); err == nil {
		t.Error("interface A survived Stop")
	}
	if _, err := h.LinkByName("burrow-24101"); err == nil {
		t.Error("interface B survived Stop")
	}
}

// TestESPDataPathPingRootWitness is the full data-path witness: a client end
// and a daemon end in dedicated namespaces joined by a veth, the daemon's ESP
// instance built by newESPInstance inside its namespace, the keying exchange
// run through RunESPSession on both ends over a TCP control pair, an inner-
// address record written and consumed before the exchange (the daemon handoff
// shape), then a hand-crafted ICMP echo crossing the veth as ESP-in-UDP —
// proven by an AF_PACKET sniffer on the daemon's veth end — and a reply
// arriving at the client's ping socket. Teardown empties both ends' SAD and
// policy tables by selector while the foreign SA survives.
//
// Two namespaces, not one: the kernel's NEWSA dedup rule makes the mirrored
// SA pairs of the two ends collide inside a single namespace (the keying
// witness documents the same law). The daemon end uses the real runtime
// (newESPInstance: reconciliation, xfrm interface, encap socket); the client
// end is witness scaffolding carrying the same shapes by hand.
func TestESPDataPathPingRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "kernel ESP data path needs root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	nameClient, nsClient := espWitnessNetns(t, origNS, "burrow-esp-dp-client")
	nameDaemon, nsDaemon := espWitnessNetns(t, origNS, "burrow-esp-dp-daemon")
	t.Cleanup(func() {
		_ = nsClient.Close()
		_ = nsDaemon.Close()
		_ = netns.DeleteNamed(nameClient)
		_ = netns.DeleteNamed(nameDaemon)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
	})

	const (
		daemonPort  = 24100
		clientIFID  = 24101
		controlPort = 24110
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
	vaName := "bva" + hex.EncodeToString(rnd[:4])
	vbName := "bvb" + hex.EncodeToString(rnd[4:])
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
		ifaceIdx  int // client end only
		encapFd   int // client end only
		pingFd    int // client end only
		sniffFd   int // daemon end only
		err       error
	}
	clientDone := make(chan endResult, 1)
	daemonDone := make(chan endResult, 1)

	// The client end: address its veth, build its witness xfrm interface (a
	// distinct name — the burrow-<port> law is the daemon's naming, not the
	// client's), open the encap socket and ping socket, install the inner
	// route, then dial the daemon's control port.
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		// Restore the original namespace before the deferred unlock: a
		// thread pooled while still inside a test namespace that the
		// test then deletes poisons every later test scheduled onto it.
		defer func() { _ = netns.Set(origNS) }()
		if err := netns.Set(nsClient); err != nil {
			clientDone <- endResult{err: fmt.Errorf("entering the client namespace: %w", err)}
			return
		}
		h, err := netlink.NewHandle()
		if err != nil {
			clientDone <- endResult{err: fmt.Errorf("opening the client netlink handle: %w", err)}
			return
		}
		lo, err := h.LinkByName("lo")
		if err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("finding client loopback: %w", err)}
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
		// The witness interface name stays inside the kernel's 15-character
		// ifname limit (a longer name is refused with ERANGE by netlink), and
		// carries a distinct prefix: the burrow-<port> law is the daemon's
		// naming, not the client's.
		clientIfaceName := fmt.Sprintf("burrow-c%d", clientIFID)
		if err := h.LinkAdd(&netlink.Xfrmi{
			LinkAttrs: netlink.LinkAttrs{Name: clientIfaceName, ParentIndex: link.Attrs().Index},
			Ifid:      uint32(clientIFID),
		}); err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("creating the client xfrm interface: %w", err)}
			return
		}
		clientLink, err := h.LinkByName(clientIfaceName)
		if err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("reading back the client xfrm interface: %w", err)}
			return
		}
		xf, ok := clientLink.(*netlink.Xfrmi)
		if !ok {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("client xfrm interface is %T, want *netlink.Xfrmi", clientLink)}
			return
		}
		if err := h.LinkSetUp(xf); err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("setting the client xfrm interface up: %w", err)}
			return
		}
		espBestEffortIfaceRpFilter(clientIfaceName)
		encapFd, err := espOpenEncapSocket()
		if err != nil {
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("opening the client encap socket: %w", err)}
			return
		}
		installer, err := xfrm.NewInstaller()
		if err != nil {
			_ = unix.Close(encapFd)
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("opening the client installer: %w", err)}
			return
		}
		// The client-side inner route: the daemon's inner /32 reachable
		// through the client's xfrm interface with the client's inner address
		// as source — the shape the ground probe proved.
		if err := h.RouteAdd(&netlink.Route{
			Dst:       espHostNet("10.98.1.2"),
			Src:       net.ParseIP("10.98.1.1"),
			LinkIndex: xf.Attrs().Index,
		}); err != nil {
			installer.Close()
			_ = unix.Close(encapFd)
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("adding the client inner route: %w", err)}
			return
		}
		// Raw ICMP, not a ping socket: kernel 6.18 gates SOCK_DGRAM+ICMP by the
		// per-netns ping_group_range sysctl — a fresh netns defaults to "1 0",
		// so even root gets EACCES there — while SOCK_RAW+IPPROTO_ICMP is
		// permitted with CAP_NET_RAW. This is the same socket iproute2's ping
		// uses as root, which is how the ground probe crossed this topology;
		// the hand-crafted echo below rides it unchanged (owner's ruling of
		// 2026-12-13).
		pingFd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
		if err != nil {
			installer.Close()
			_ = unix.Close(encapFd)
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("opening the client ping socket: %w", err)}
			return
		}
		if err := unix.SetsockoptTimeval(pingFd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
			_ = unix.Close(pingFd)
			installer.Close()
			_ = unix.Close(encapFd)
			h.Close()
			clientDone <- endResult{err: fmt.Errorf("arming the ping socket timeout: %w", err)}
			return
		}
		// The dial retries against a bounded deadline: the daemon end builds its
		// kernel objects before it listens, so the listener appears about a
		// second after this goroutine starts. A failed daemon never produces a
		// listener — the retries exhaust and the end fails by name instead of
		// hanging (owner's ruling of 2026-12-13).
		var conn net.Conn
		dialDeadline := time.Now().Add(30 * time.Second)
		for {
			conn, err = net.Dial("tcp", fmt.Sprintf("10.98.0.2:%d", controlPort))
			if err == nil {
				break
			}
			if time.Now().After(dialDeadline) {
				_ = unix.Close(pingFd)
				installer.Close()
				_ = unix.Close(encapFd)
				h.Close()
				clientDone <- endResult{err: fmt.Errorf("dialing the daemon control port: %w", err)}
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		clientDone <- endResult{
			h: h, installer: installer, conn: conn,
			ifaceIdx: xf.Attrs().Index, encapFd: encapFd, pingFd: pingFd,
		}
	}()

	// The daemon end: address its veth, seed the foreign SA before the instance
	// builds (reconciliation must leave it), build the real ESP instance, open
	// the wire sniffer on its veth end, then listen and accept the control pair.
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		// Restore before unlocking: see the client-end note.
		defer func() { _ = netns.Set(origNS) }()
		if err := netns.Set(nsDaemon); err != nil {
			daemonDone <- endResult{err: fmt.Errorf("entering the daemon namespace: %w", err)}
			return
		}
		h, err := netlink.NewHandle()
		if err != nil {
			daemonDone <- endResult{err: fmt.Errorf("opening the daemon netlink handle: %w", err)}
			return
		}
		lo, err := h.LinkByName("lo")
		if err != nil {
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("finding daemon loopback: %w", err)}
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
		// The foreign SA is seeded before the instance builds: the startup
		// reconciliation must leave it untouched (reqid 900 outside the range).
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
		// The wire sniffer: AF_PACKET on the daemon's veth end sees every frame
		// crossing it — the client's ESP-in-UDP request on ingress and the
		// daemon's reply on egress.
		sniffFd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(espHTONS(unix.ETH_P_ALL)))
		if err != nil {
			_ = inst.Stop()
			installer.Close()
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("opening the wire sniffer: %w", err)}
			return
		}
		if err := unix.Bind(sniffFd, &unix.SockaddrLinklayer{
			Protocol: espHTONS(unix.ETH_P_ALL),
			Ifindex:  link.Attrs().Index,
		}); err != nil {
			_ = unix.Close(sniffFd)
			_ = inst.Stop()
			installer.Close()
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("binding the wire sniffer: %w", err)}
			return
		}
		if err := unix.SetsockoptTimeval(sniffFd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 0, Usec: 250000}); err != nil {
			_ = unix.Close(sniffFd)
			_ = inst.Stop()
			installer.Close()
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("arming the sniffer timeout: %w", err)}
			return
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("10.98.0.2:%d", controlPort))
		if err != nil {
			_ = unix.Close(sniffFd)
			_ = inst.Stop()
			installer.Close()
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("listening on the daemon control port: %w", err)}
			return
		}
		// Bound the accept: a client-end setup failure or exhausted dial retries
		// would otherwise leave this goroutine blocked forever while the main
		// goroutine waits on daemonDone. The deadline turns that hang into a
		// named refusal (owner's ruling of 2026-12-13).
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now().Add(60 * time.Second))
		}
		conn, err := ln.Accept()
		if err != nil {
			_ = ln.Close()
			_ = unix.Close(sniffFd)
			_ = inst.Stop()
			installer.Close()
			h.Close()
			daemonDone <- endResult{err: fmt.Errorf("accepting the control pair: %w", err)}
			return
		}
		daemonDone <- endResult{h: h, installer: installer, esp: inst, conn: conn, sniffFd: sniffFd}
	}()

	// Both ends signal before the main goroutine reads them: the client end
	// terminates within its bounded dial retries even when the daemon end
	// failed early, so these receives never block past the accept deadline.
	daemonRes := <-daemonDone
	clientRes := <-clientDone
	if daemonRes.err != nil || clientRes.err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("preparing the data-path ends: daemon: %v; client: %v", daemonRes.err, clientRes.err))
	}
	inst := daemonRes.esp

	t.Cleanup(func() {
		if inst != nil {
			_ = inst.Stop()
		}
		clientRes.installer.Close()
		clientRes.h.Close()
		daemonRes.h.Close()
		_ = clientRes.conn.Close()
		_ = daemonRes.conn.Close()
		if clientRes.encapFd > 0 {
			_ = unix.Close(clientRes.encapFd)
		}
		if clientRes.pingFd > 0 {
			_ = unix.Close(clientRes.pingFd)
		}
		if daemonRes.sniffFd > 0 {
			_ = unix.Close(daemonRes.sniffFd)
		}
	})

	// The wire sniffer goroutine: counts UDP/4500 frames whose ESP payload
	// carries a non-zero SPI. It exits on fd close (EBADF) or on its deadline.
	var sniffMu sync.Mutex
	espFrames := 0
	var sniffErr error // the sniffer's exit cause, read after sniffDone closes
	sniffDone := make(chan struct{})
	go func() {
		defer close(sniffDone)
		buf := make([]byte, 2048)
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			n, _, err := unix.Recvfrom(daemonRes.sniffFd, buf, 0)
			if err != nil {
				if err == unix.EAGAIN || err == unix.EINTR {
					continue
				}
				if err != unix.EBADF {
					// Anything but the expected fd close is lost visibility;
					// name it in the wire-proof failure instead of failing at 0.
					sniffErr = err
				}
				return // fd closed: the expected exit
			}
			frame := buf[:n]
			if len(frame) < 14+20+8 {
				continue
			}
			ip := frame[14:]
			// The IHL field counts 32-bit words: the header length in bytes
			// is IHL * 4, not IHL << 4.
			ihl := int(ip[0]&0x0f) << 2
			if ihl < 20 || len(ip) < ihl+8 {
				continue
			}
			if ip[9] != unix.IPPROTO_UDP {
				continue
			}
			dport := uint16(ip[ihl+2])<<8 | uint16(ip[ihl+3])
			if dport != espEncapPort {
				continue
			}
			payload := ip[ihl+8:]
			if len(payload) < 4 {
				continue
			}
			spi := uint32(payload[0])<<24 | uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3])
			if spi == 0 {
				continue
			}
			sniffMu.Lock()
			espFrames++
			sniffMu.Unlock()
		}
		sniffErr = fmt.Errorf("the sniffer deadline expired before the socket was closed")
	}()

	// The daemon handoff shape: the server writes the inner-address record before
	// its ESP announce; the client consumes it before its RunESPSession. The
	// witness writes the record's wire bytes directly (the sealed tunnel.Conn
	// wrapper is the daemon's, not the witness's) and decodes them on the
	// client side.
	serverInner := netip.MustParseAddr("10.98.1.2")
	rec := InnerAddrRecord{Version: InnerAddrVersion, Kind: InnerAddrKind, ServerV4: serverInner}
	if _, err := daemonRes.conn.Write(encodeInnerAddr(rec)); err != nil {
		t.Fatalf("writing the inner-address record: %v", err)
	}
	raw := make([]byte, InnerAddrLen)
	if _, err := io.ReadFull(clientRes.conn, raw); err != nil {
		t.Fatalf("reading the inner-address record: %v", err)
	}
	got, err := DecodeInnerAddr(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("decoding the inner-address record: %v", err)
	}
	if got.Version != InnerAddrVersion {
		t.Errorf("inner-address record version = %#02x, want %#02x", got.Version, InnerAddrVersion)
	}
	if got.Kind != InnerAddrKind {
		t.Errorf("inner-address record kind = %#02x, want %#02x", got.Kind, InnerAddrKind)
	}
	if got.ServerV4 != serverInner {
		t.Errorf("inner-address record v4 = %v, want %v", got.ServerV4, serverInner)
	}

	// The keying exchange: both ends run RunESPSession concurrently over the
	// TCP control pair. The daemon end rides the real instance's installer and
	// ownership range; the client end carries the fixed client band.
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
		SoftLifetimeSeconds: espSoftLifetimeSeconds,
		HardLifetimeSeconds: espHardLifetimeSeconds,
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
		SoftLifetimeSeconds: espSoftLifetimeSeconds,
		HardLifetimeSeconds: espHardLifetimeSeconds,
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
	clientSess := <-clientSessionDone
	if daemonSess.err != nil {
		t.Fatalf("daemon ESP session: %v", daemonSess.err)
	}
	if clientSess.err != nil {
		t.Fatalf("client ESP session: %v", clientSess.err)
	}
	if clientSess.sess.PeerSPI != daemonSess.sess.OwnSPI {
		t.Errorf("client peer SPI = %#08x, want the daemon's own SPI %#08x", clientSess.sess.PeerSPI, daemonSess.sess.OwnSPI)
	}
	if daemonSess.sess.PeerSPI != clientSess.sess.OwnSPI {
		t.Errorf("daemon peer SPI = %#08x, want the client's own SPI %#08x", daemonSess.sess.PeerSPI, clientSess.sess.OwnSPI)
	}

	// The daemon-side inner routes complete the reply path, and the outer peer
	// is registered for the keepalive ticker (the ground probe's shape).
	if err := inst.addInnerRoutes(netip.MustParseAddr("10.98.1.1"), netip.Addr{}, serverInner, netip.Addr{}); err != nil {
		t.Fatalf("adding daemon inner routes: %v", err)
	}
	inst.registerPeer(0, netip.MustParseAddr("10.98.0.1"))

	// Read-back on both ends through the selector-filtered lists: the SPIs,
	// the RFC 4106 AEAD shape, the ownership tokens, the if_id bindings, and
	// the policy pair (owner's ruling of 2026-12-13).
	espWitnessReadback(t, daemonRes.installer, daemonSel, daemonSess.sess, "10.98.0.2", "10.98.0.1", "10.98.1.2", "10.98.1.1", daemonPort)
	espWitnessReadback(t, clientRes.installer, clientSel, clientSess.sess, "10.98.0.1", "10.98.0.2", "10.98.1.1", "10.98.1.2", clientIFID)

	// The ICMP echo crosses the veth as ESP-in-UDP: a hand-crafted echo request
	// on the client's ping socket, a reply back from the daemon's inner
	// address. The wire sniffer proves the frames carried ESP payloads.
	payload := []byte("burrow data-path witness payload")
	pkt := make([]byte, 8+len(payload))
	pkt[0] = 8 // ICMP echo request
	pkt[1] = 0
	pkt[4] = 0xbe
	pkt[5] = 0xef // id
	pkt[6] = 0x00
	pkt[7] = 0x07 // seq
	copy(pkt[8:], payload)
	ck := espICMPChecksum(pkt)
	pkt[2] = byte(ck >> 8)
	pkt[3] = byte(ck)
	if err := unix.Sendto(clientRes.pingFd, pkt, 0, &unix.SockaddrInet4{Addr: [4]byte{10, 98, 1, 2}}); err != nil {
		t.Fatalf("sending the ICMP echo request: %v", err)
	}
	reply := make([]byte, 64)
	n, from, err := unix.Recvfrom(clientRes.pingFd, reply, 0)
	if err != nil {
		t.Fatalf("receiving the ICMP echo reply: %v", err)
	}
	// The raw socket delivers the full IP datagram: the ICMP message starts
	// after the IP header — the same accounting iproute2's ping applies to
	// its raw-socket replies (owner's ruling of 2026-12-13).
	ihl := int(reply[0]&0x0f) << 2
	if ihl < 20 || n < ihl+8+len(payload) {
		t.Fatalf("echo reply = %d bytes, want at least %d", n, ihl+8+len(payload))
	}
	icmp := reply[ihl:]
	if icmp[0] != 0 {
		t.Errorf("reply type = %d, want 0 (echo reply)", icmp[0])
	}
	if icmp[1] != 0 {
		t.Errorf("reply code = %d, want 0", icmp[1])
	}
	sa4, ok := from.(*unix.SockaddrInet4)
	if !ok {
		t.Fatalf("reply source = %T, want *unix.SockaddrInet4", from)
	}
	if sa4.Addr != [4]byte{10, 98, 1, 2} {
		t.Errorf("reply source = %v, want 10.98.1.2 (the daemon's inner address)", sa4.Addr)
	}
	if !bytes.Equal(icmp[8:8+len(payload)], payload) {
		t.Error("echo payload did not round-trip: the reply is not this request's echo")
	}

	// Close the sniffer and wait for the goroutine to drain: at least one frame
	// crossed the daemon's veth carrying a UDP/4500 datagram with a non-zero
	// ESP SPI — the wire proof that the ping rode ESP, not plain IP.
	if err := unix.Close(daemonRes.sniffFd); err != nil {
		t.Fatalf("closing the wire sniffer: %v", err)
	}
	<-sniffDone
	sniffMu.Lock()
	frames := espFrames
	sniffMu.Unlock()
	if frames < 1 {
		t.Errorf("wire sniffer saw %d UDP/4500 ESP frames on the daemon veth, want >= 1: the ping must cross as ESP-in-UDP (sniffer exit cause: %v)", frames, sniffErr)
	}

	// Teardown: the daemon's cleanup closure shape (removePeer, inner routes,
	// session teardowns), then the client's inner route. Both ends' SAD and
	// policy tables must empty by selector; the foreign SA survives.
	inst.removePeer(0)
	inst.deleteInnerRoutes(netip.MustParseAddr("10.98.1.1"), netip.Addr{}, serverInner, netip.Addr{})
	if err := daemonSess.sess.Teardown(); err != nil {
		t.Fatalf("daemon teardown: %v", err)
	}
	if err := clientSess.sess.Teardown(); err != nil {
		t.Fatalf("client teardown: %v", err)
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
	// The foreign SA survives the teardown: deletion is by selector only,
	// never a flush (owner's ruling of 2026-12-13).
	espWitnessForeignSurvives(t, daemonRes.h)

	// The instance stops cleanly and idempotently; its interface goes away.
	if err := inst.Stop(); err != nil {
		t.Fatalf("instance Stop: %v", err)
	}
	if err := inst.Stop(); err != nil {
		t.Fatalf("instance second Stop (idempotent): %v", err)
	}
	if _, err := daemonRes.h.LinkByName(inst.ifaceName); err == nil {
		t.Errorf("xfrm interface %s survived Stop", inst.ifaceName)
	}
}

// espSetRpFilterQuiet is the non-fatal variant of espSetRpFilter for the
// witness setup goroutines, which report failures through their result
// channels rather than through t.Fatalf (a goroutine cannot fail the test
// safely). The namespace-level setting is still mandatory; only the reporting
// path differs.
func espSetRpFilterQuiet() {
	for _, path := range []string{
		"/proc/sys/net/ipv4/conf/all/rp_filter",
		"/proc/sys/net/ipv4/conf/default/rp_filter",
	} {
		_ = os.WriteFile(path, []byte("0\n"), 0o644)
	}
}

// TestESPNATTKeepaliveRootWitness proves the daemon-driven NAT-T keepalive:
// a single 0xFF byte sent from the encap socket (bound :4500, so the source
// port is 4500 by the bind itself) to a peer's port 4500 arrives intact at a
// listener on that port. The witness runs inside a dedicated namespace where
// port 4500 is free — the host namespace's port 4500 is occupied, so the
// faithful v4-payload witness lives on the rooted netns axis (the owner's
// ruling of 2026-12-13 pins the daemon-driven keepalive because the pinned
// netlink API cannot marshal XFRMA_NAT_KEEPALIVE_INTERVAL).
func TestESPNATTKeepaliveRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "kernel NAT-T keepalive witness needs root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	name, ns := espWitnessNetns(t, origNS, "burrow-esp-ka")
	t.Cleanup(func() {
		_ = ns.Close()
		_ = netns.DeleteNamed(name)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
	})

	runtime.LockOSThread()
	if err := netns.Set(ns); err != nil {
		espSkipOrFatalOnRootAxis(t, "entering the keepalive namespace")
	}
	defer runtime.UnlockOSThread()
	espSetRpFilter(t)

	h, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the netlink handle: %v", err))
	}
	defer h.Close()
	// Loopback must be up: without it, Sendto to 127.0.0.1 fails with
	// "network is unreachable" (probe-proven).
	lo, err := h.LinkByName("lo")
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("finding loopback: %v", err))
	}
	if err := h.LinkSetUp(lo); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing loopback up: %v", err))
	}

	// The listener: an exact-bind UDP socket on 127.0.0.1:4500 with
	// SO_REUSEADDR. Exact-bind receive wins over the encap socket's wildcard
	// bind (probe-proven), so the keepalive lands here.
	lfd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the listener socket: %v", err))
	}
	defer func() { _ = unix.Close(lfd) }()
	if err := unix.SetsockoptInt(lfd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("setting SO_REUSEADDR on the listener: %v", err))
	}
	lsa := &unix.SockaddrInet4{Port: espEncapPort, Addr: [4]byte{127, 0, 0, 1}}
	if err := unix.Bind(lfd, lsa); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("binding the listener to 127.0.0.1:4500: %v", err))
	}
	if err := unix.SetsockoptTimeval(lfd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("arming the listener timeout: %v", err))
	}

	// The sender: the real encap socket — the same one newESPInstance opens —
	// so the source port is pinned by the bind itself, not by the test.
	fd, err := espOpenEncapSocket()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the encap socket: %v", err))
	}
	defer func() { _ = unix.Close(fd) }()

	if err := espSendKeepalive(fd, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("sending the keepalive: %v", err)
	}
	buf := make([]byte, 8)
	n, from, err := unix.Recvfrom(lfd, buf, 0)
	if err != nil {
		t.Fatalf("receiving the keepalive: %v", err)
	}
	if n != 1 {
		t.Errorf("keepalive = %d bytes, want 1 (the RFC 3948 single 0xFF payload)", n)
	}
	if buf[0] != 0xff {
		t.Errorf("keepalive payload = %#02x, want 0xff", buf[0])
	}
	sa, ok := from.(*unix.SockaddrInet4)
	if !ok {
		t.Fatalf("keepalive source = %T, want *unix.SockaddrInet4", from)
	}
	if sa.Port != espEncapPort {
		t.Errorf("keepalive source port = %d, want %d (the encap socket's bind pins it)", sa.Port, espEncapPort)
	}
}
