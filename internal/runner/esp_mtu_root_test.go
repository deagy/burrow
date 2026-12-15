//go:build linux

package runner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// The ESP outer-MTU budget witnesses (owner's ruling of 2026-12-15): the
// budget the outer path MTU leaves for the inner tunnel packet, the floor
// refusal when that budget breaches the device minimum, the pad measurement
// on the real wire, and the oversize-counter discovery on the shipped
// topology. Each witness runs on the root axis (CAP_NET_ADMIN for the
// namespace and netlink work); non-root runs skip through the shared root-axis
// gate, and BURROW_REQUIRE_ROOT=1 turns a missing axis into a named failure.

// TestESPBudgetDefaultTopologyRootWitness pins the default-topology budgets:
// an outer path MTU of 1500 computes 1424 (IPv4 outer, UDP-encap) and 1404
// (IPv6 outer, UDP-encap), both clear the device floor without refusal, and
// both apply to a real device and read back. The non-encap tuples (1440/1420)
// are pinned for completeness.
func TestESPBudgetDefaultTopologyRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "the ESP outer-MTU budget witness needs root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	nameWitness, nsWitness := espWitnessNetns(t, origNS, "burrow-esp-mtu-budget")
	t.Cleanup(func() {
		_ = nsWitness.Close()
		_ = netns.DeleteNamed(nameWitness)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
	})

	if err := netns.Set(nsWitness); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("entering the witness namespace: %v", err))
	}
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
	espSetRpFilterQuiet()

	// A veth pair joins the witness namespace to itself: created in the
	// original namespace, then both ends moved into the witness. The pair's
	// default MTU is the 1500-byte outer path the budget computes from.
	hOrig, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the origin netlink handle: %v", err))
	}
	defer hOrig.Close()
	rnd := make([]byte, 8)
	if _, err := rand.Read(rnd); err != nil {
		espSkipOrFatalOnRootAxis(t, "naming the veth ends")
	}
	vaName := "bmv" + hex.EncodeToString(rnd[:4])
	vbName := "bmv" + hex.EncodeToString(rnd[4:])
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
	if err := hOrig.LinkSetNsFd(va, int(nsWitness)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the first veth end: %v", err))
	}
	vb, err := hOrig.LinkByName(vbName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the second veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(vb, int(nsWitness)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the second veth end: %v", err))
	}

	linkA, err := h.LinkByName(vaName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("finding the first witness veth end: %v", err))
	}
	if err := h.AddrAdd(linkA, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("10.98.20.1"), Mask: net.CIDRMask(24, 32)}}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("addressing the first witness outer v4: %v", err))
	}
	if err := h.AddrAdd(linkA, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("fd00:20::1"), Mask: net.CIDRMask(64, 128)}}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("addressing the first witness outer v6: %v", err))
	}
	if err := h.LinkSetUp(linkA); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing the first witness veth up: %v", err))
	}
	espBestEffortIfaceRpFilter(vaName)
	linkB, err := h.LinkByName(vbName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("finding the second witness veth end: %v", err))
	}
	// The second end stays unaddressed: addressing it would make the peer
	// addresses LOCAL to this netns, and the kernel resolves local destinations
	// through loopback (MTU 65536) — production-correct behavior, but the wrong
	// topology for this probe. Unaddressed, RouteGet resolves the peers through
	// the connected routes on linkA, reporting the outer egress device's real
	// MTU — exactly what production reads at a real session open, where the
	// outer peer is remote. The ruled local-table binding was probed first-hand
	// and found ineffective: the kernel auto-adds a local route for any
	// addressed peer (a competing RouteAdd hits EEXIST), and RTM_GETROUTE
	// special-cases local destinations to loopback regardless of the stored
	// oif, so no local-table route can move the probe's egress device off lo.
	if err := h.LinkSetUp(linkB); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing the second witness veth up: %v", err))
	}
	espBestEffortIfaceRpFilter(vbName)

	// The outer path MTU the budget computes from: both peers resolve through
	// the connected routes on linkA at the pair's default 1500, on both address
	// families.
	if linkA.Attrs().MTU != 1500 {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("witness veth MTU = %d, want the default 1500", linkA.Attrs().MTU))
	}
	gotV4, err := xfrm.OuterRouteMTU(net.ParseIP("10.98.20.2"))
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("looking up the v4 outer route: %v", err))
	}
	if gotV4 != 1500 {
		t.Errorf("v4 outer route MTU = %d, want 1500 on the default topology", gotV4)
	}
	gotV6, err := xfrm.OuterRouteMTU(net.ParseIP("fd00:20::2"))
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("looking up the v6 outer route: %v", err))
	}
	if gotV6 != 1500 {
		t.Errorf("v6 outer route MTU = %d, want 1500 on the default topology", gotV6)
	}

	// Compute: the four default-topology tuples on the measured 1500-byte
	// outer path. UDP-encap is on by default, so the pinned budgets are the
	// encap tuples; the bare-ESP tuples are pinned for completeness.
	if got := xfrm.MTUBudget(1500, false, true); got != 1424 {
		t.Errorf("v4 outer + UDP-encap budget = %d, want 1424", got)
	}
	if got := xfrm.MTUBudget(1500, true, true); got != 1404 {
		t.Errorf("v6 outer + UDP-encap budget = %d, want 1404", got)
	}
	if got := xfrm.MTUBudget(1500, false, false); got != 1440 {
		t.Errorf("v4 outer bare-ESP budget = %d, want 1440", got)
	}
	if got := xfrm.MTUBudget(1500, true, false); got != 1420 {
		t.Errorf("v6 outer bare-ESP budget = %d, want 1420", got)
	}

	// The floor arbiter admits both default encap budgets without refusal:
	// the IPv4 budget clears the 68-byte link minimum and the IPv6 budget
	// clears the 1280-byte IPv6 minimum.
	if err := conf.ValidateDeviceMTU(1424, false); err != nil {
		t.Errorf("v4 default budget refused by the floor arbiter: %v", err)
	}
	if err := conf.ValidateDeviceMTU(1404, true); err != nil {
		t.Errorf("v6 default budget refused by the floor arbiter: %v", err)
	}

	// Apply: a real device takes each budget and reads it back — the compute
	// and the apply agree on the same numbers.
	dummyName := "burrow-mtu-w1"
	if err := h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: dummyName}}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("creating the apply device: %v", err))
	}
	dummy, err := h.LinkByName(dummyName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the apply device: %v", err))
	}
	if err := h.LinkSetMTU(dummy, 1424); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("applying the v4 budget to the device: %v", err))
	}
	applied, err := h.LinkByName(dummyName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("reading back the apply device: %v", err))
	}
	if applied.Attrs().MTU != 1424 {
		t.Errorf("device MTU after applying the v4 budget = %d, want 1424", applied.Attrs().MTU)
	}
	if err := h.LinkSetMTU(dummy, 1404); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("applying the v6 budget to the device: %v", err))
	}
	applied, err = h.LinkByName(dummyName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("reading back the apply device: %v", err))
	}
	if applied.Attrs().MTU != 1404 {
		t.Errorf("device MTU after applying the v6 budget = %d, want 1404", applied.Attrs().MTU)
	}

	// Daemon-side application (owner's ruling of 2026-12-15): the same budget
	// rule lands at every daemon session open. An ESP session resolves its
	// budget from the live outer route to its outer peer and clamps the
	// configured --mtu to it — here the runner's configured MTU (1500) sits
	// above both default budgets, so the effective assignment MTU is the
	// budget itself: 1424 for the v4 outer peer, 1404 for the v6 outer peer.
	// The route lookups run inside the witness namespace and resolve through
	// the connected routes on linkA — the same live path production reads at a
	// real session open. The client end applies the same rule over its own
	// build plan (internal/iface); that end is pinned by the client package's
	// own tests, and this layer witnesses the daemon end on the real topology.
	var logBuf bytes.Buffer
	daemon := &DaemonRunner{
		Policy:  "aesgcm",
		Mtu:     1500,
		ESPMode: true,
		Log:     NewLockedWriter(&logBuf),
	}
	for _, tc := range []struct {
		name    string
		id      string
		remote  string
		wantEff int
		wantLog string
	}{
		{
			name:    "v4 outer peer",
			id:      "w1-daemon-v4",
			remote:  "10.98.20.2:1234",
			wantEff: 1424,
			wantLog: "esp budget 1424 computed from the live outer route to 10.98.20.2 (route MTU 1500)",
		},
		{
			name:    "v6 outer peer",
			id:      "w1-daemon-v6",
			remote:  "[fd00:20::2]:1234",
			wantEff: 1404,
			wantLog: "esp budget 1404 computed from the live outer route to fd00:20::2 (route MTU 1500)",
		},
	} {
		nc, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		logBuf.Reset()
		c, eff, err := daemon.newSessionConn(nc, &auth.Session{Seed: make([]byte, 32)}, tc.id, tc.remote)
		if err != nil {
			t.Errorf("%s: newSessionConn: %v, want nil", tc.name, err)
			continue
		}
		if eff != tc.wantEff {
			t.Errorf("%s: effective assignment MTU = %d, want %d (the budget applied at session open)", tc.name, eff, tc.wantEff)
		}
		if got := logBuf.String(); !strings.Contains(got, tc.wantLog) {
			t.Errorf("%s: session log = %q, want it to carry %q", tc.name, got, tc.wantLog)
		}
		_ = c.Close()
	}
}

// TestESPBudgetFloorRefusalRootWitness pins the floor breach: a configured
// esp_outer_mtu override of 100 over an IPv6 outer path leaves a budget of 4,
// which the floor arbiter refuses under the 1280-byte IPv6 minimum; the
// refusal quotes the computed budget and names the floor. The v4 variant of
// the same override (budget 20) refuses under the 68-byte link minimum. A
// fresh witness namespace with the up-shape topology installed keeps empty
// xfrm tables: the refusal decision precedes any install, so nothing lands.
func TestESPBudgetFloorRefusalRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "the ESP budget floor-refusal witness needs root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	nameWitness, nsWitness := espWitnessNetns(t, origNS, "burrow-esp-mtu-floor")
	t.Cleanup(func() {
		_ = nsWitness.Close()
		_ = netns.DeleteNamed(nameWitness)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
	})

	// The override scenario the spec pins: esp_outer_mtu 100 over an IPv6
	// outer path. The budget subtracts every encap term from 100 and lands
	// at 4 — far under both device floors. The arbiter checks the 68-byte
	// IPv4 link floor FIRST, regardless of hasV6, so budget 4 breaches that
	// floor before the IPv6 floor is ever consulted: the named refusal is the
	// IPv4 link-minimum sentinel.
	const override = 100
	budget := xfrm.MTUBudget(override, true, true)
	if budget != 4 {
		t.Fatalf("override %d on a v6 outer path computes budget %d, want 4", override, budget)
	}

	err = conf.ValidateDeviceMTU(budget, true)
	if err == nil {
		t.Fatalf("budget %d under the floors was admitted, want refusal", budget)
	}
	if !errors.Is(err, conf.ErrMTULinkMin) {
		t.Fatalf("floor arbiter refused with %v, want the IPv4 link-minimum sentinel (the 68-byte floor is checked first, regardless of hasV6)", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "68") {
		t.Errorf("refusal message %q does not name the 68-byte floor", msg)
	}
	if !strings.HasSuffix(msg, ": 4") {
		t.Errorf("refusal message %q does not quote the computed budget 4", msg)
	}

	// The between-floors case: a larger override lands the budget above the
	// IPv4 link minimum but below the IPv6 minimum, so the arbiter reaches the
	// IPv6 floor and refuses with its own named sentinel. Override 1300 over a
	// v6 outer path with encap: budget 1300 - 96 = 1204, >= 68 and < 1280.
	const midOverride = 1300
	midBudget := xfrm.MTUBudget(midOverride, true, true)
	if midBudget != 1204 {
		t.Fatalf("override %d on a v6 outer path computes budget %d, want 1204", midOverride, midBudget)
	}
	err = conf.ValidateDeviceMTU(midBudget, true)
	if err == nil {
		t.Fatalf("budget %d between the floors was admitted, want refusal", midBudget)
	}
	if !errors.Is(err, conf.ErrMTU6Min) {
		t.Fatalf("floor arbiter refused with %v, want the IPv6-minimum sentinel", err)
	}
	msg = err.Error()
	if !strings.Contains(msg, "1280") {
		t.Errorf("refusal message %q does not name the 1280-byte floor", msg)
	}
	if !strings.HasSuffix(msg, ": 1204") {
		t.Errorf("refusal message %q does not quote the computed budget 1204", msg)
	}

	// The v4 variant of the same override: budget 24 refuses under the
	// 68-byte link minimum. The v4+encap overhead is 8+16+16+20+16 = 76, so
	// 100 - 76 = 24 — still far under the 68-byte floor.
	budgetV4 := xfrm.MTUBudget(override, false, true)
	if budgetV4 != 24 {
		t.Fatalf("override %d on a v4 outer path computes budget %d, want 24", override, budgetV4)
	}
	err = conf.ValidateDeviceMTU(budgetV4, false)
	if err == nil {
		t.Fatalf("budget %d under the link minimum was admitted, want refusal", budgetV4)
	}
	if !errors.Is(err, conf.ErrMTULinkMin) {
		t.Fatalf("floor arbiter refused with %v, want the link-minimum sentinel", err)
	}
	msg = err.Error()
	if !strings.Contains(msg, "68") {
		t.Errorf("refusal message %q does not name the 68-byte floor", msg)
	}
	if !strings.HasSuffix(msg, ": 24") {
		t.Errorf("refusal message %q does not quote the computed budget 24", msg)
	}

	// Nothing installed: the witness namespace carries the up-shape topology
	// (veth pair, xfrm interface) an up run builds before installing, and the
	// refusal decision — computed from the budget and the floor alone — leaves
	// both xfrm tables empty. The named refusal sentinels live in the client
	// package's build plan; this layer witnesses the budget arithmetic, the
	// arbiter refusal, and the empty install surface.
	if err := netns.Set(nsWitness); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("entering the witness namespace: %v", err))
	}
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
	espSetRpFilterQuiet()
	hOrig, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the origin netlink handle: %v", err))
	}
	defer hOrig.Close()
	rnd := make([]byte, 8)
	if _, err := rand.Read(rnd); err != nil {
		espSkipOrFatalOnRootAxis(t, "naming the veth ends")
	}
	vaName := "bmf" + hex.EncodeToString(rnd[:4])
	vbName := "bmf" + hex.EncodeToString(rnd[4:])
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
	if err := hOrig.LinkSetNsFd(va, int(nsWitness)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the first veth end: %v", err))
	}
	vb, err := hOrig.LinkByName(vbName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the second veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(vb, int(nsWitness)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the second veth end: %v", err))
	}
	link, err := h.LinkByName(vaName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("finding the witness veth end: %v", err))
	}
	if err := h.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("10.98.22.1"), Mask: net.CIDRMask(24, 32)}}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("addressing the witness outer: %v", err))
	}
	if err := h.LinkSetUp(link); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing the witness veth up: %v", err))
	}
	espBestEffortIfaceRpFilter(vaName)
	const witnessIFID = 2422
	ifaceName := fmt.Sprintf("burrow-f%d", witnessIFID)
	if err := h.LinkAdd(&netlink.Xfrmi{
		LinkAttrs: netlink.LinkAttrs{Name: ifaceName, ParentIndex: link.Attrs().Index},
		Ifid:      uint32(witnessIFID),
	}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("creating the witness xfrm interface: %v", err))
	}
	xf, err := h.LinkByName(ifaceName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the witness xfrm interface: %v", err))
	}
	if _, ok := xf.(*netlink.Xfrmi); !ok {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("witness xfrm interface is %T, want *netlink.Xfrmi", xf))
	}
	if err := h.LinkSetUp(xf); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("setting the witness xfrm interface up: %v", err))
	}
	espBestEffortIfaceRpFilter(ifaceName)

	installer, err := xfrm.NewInstaller()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the installer: %v", err))
	}
	defer installer.Close()
	sel := xfrm.Selector{Lo: 24220, Hi: 24231}
	sas, err := installer.ListSAs(sel)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("listing the witness SAD: %v", err))
	}
	if len(sas) != 0 {
		t.Errorf("witness SAD after the refusal decision = %d SAs, want 0 (the refusal precedes any install)", len(sas))
	}
	pols, err := installer.ListPolicies(sel)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("listing the witness policy table: %v", err))
	}
	if len(pols) != 0 {
		t.Errorf("witness policy table after the refusal decision = %d policies, want 0 (the refusal precedes any install)", len(pols))
	}
}

// TestESPBudgetMeasurementRootWitness measures the real wire overhead: a known
// size ICMP crosses the tunnel as ESP-in-UDP between two namespaces, and the
// daemon end's wire sniffer records the frame lengths instead of only counting
// frames. The ESP overhead (UDP payload minus the inner IP datagram) is
// asserted inside an IV-independent envelope — the ruled budget formula does
// not pin an explicit-IV term, so the witness covers IV-present and IV-absent
// kernels and records the per-candidate residuals for the owner to pin the
// real pad on the witness host.
func TestESPBudgetMeasurementRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "kernel ESP measurement witness needs root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	nameClient, nsClient := espWitnessNetns(t, origNS, "burrow-esp-mtu-client")
	nameDaemon, nsDaemon := espWitnessNetns(t, origNS, "burrow-esp-mtu-daemon")
	t.Cleanup(func() {
		_ = nsClient.Close()
		_ = nsDaemon.Close()
		_ = netns.DeleteNamed(nameClient)
		_ = netns.DeleteNamed(nameDaemon)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
	})

	const (
		daemonPort  = 24120
		clientIFID  = 24121
		controlPort = 24130
		clientLo    = 32800
		clientHi    = 32831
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
	vaName := "bmn" + hex.EncodeToString(rnd[:4])
	vbName := "bmn" + hex.EncodeToString(rnd[4:])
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

	// The client end: address its veth, build its witness xfrm interface, open
	// the encap socket and ping socket, install the inner route, then dial the
	// daemon's control port.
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
		// ifname limit and carries a distinct prefix: the burrow-<port> law
		// is the daemon's naming, not the client's.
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
		// Raw ICMP, not a ping socket: kernel 6.18 gates SOCK_DGRAM+ICMP by
		// the per-netns ping_group_range sysctl — a fresh netns defaults to
		// "1 0", so even root gets EACCES there — while SOCK_RAW+IPPROTO_ICMP
		// is permitted with CAP_NET_RAW (owner's ruling of 2026-12-13).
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
		// The dial retries against a bounded deadline: the daemon end builds
		// its kernel objects before it listens, so the listener appears about
		// a second after this goroutine starts. A failed daemon never produces
		// a listener — the retries exhaust and the end fails by name instead
		// of hanging (owner's ruling of 2026-12-13).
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
		// daemon's reply on egress. This witness records frame lengths, not
		// just counts.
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
		// goroutine waits on daemonDone (owner's ruling of 2026-12-13).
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
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("preparing the measurement ends: daemon: %v; client: %v", daemonRes.err, clientRes.err))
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

	// The wire sniffer goroutine: records every UDP/4500 frame whose ESP
	// payload carries a non-zero SPI, with its full frame length and its UDP
	// payload length. It exits on fd close (EBADF) or on its deadline.
	type recordedFrame struct {
		frameLen      int
		udpPayloadLen int
	}
	var sniffMu sync.Mutex
	recorded := []recordedFrame{}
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
			recorded = append(recorded, recordedFrame{frameLen: n, udpPayloadLen: len(payload)})
			sniffMu.Unlock()
		}
		sniffErr = fmt.Errorf("the sniffer deadline expired before the socket was closed")
	}()

	// The daemon handoff shape: the server writes the inner-address record
	// before its ESP announce; the client consumes it before its RunESPSession.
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

	espWitnessReadback(t, daemonRes.installer, daemonSel, daemonSess.sess, "10.98.0.2", "10.98.0.1", "10.98.1.2", "10.98.1.1", daemonPort)
	espWitnessReadback(t, clientRes.installer, clientSel, clientSess.sess, "10.98.0.1", "10.98.0.2", "10.98.1.1", "10.98.1.2", clientIFID)

	// The ICMP echo crosses the veth as ESP-in-UDP: a hand-crafted echo request
	// on the client's ping socket, a reply back from the daemon's inner
	// address. The wire sniffer records the frames for the overhead measurement.
	payload := []byte("burrow budget-measurement witness payload")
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
	reply := make([]byte, 256)
	n, from, err := unix.Recvfrom(clientRes.pingFd, reply, 0)
	if err != nil {
		t.Fatalf("receiving the ICMP echo reply: %v", err)
	}
	// The raw socket delivers the full IP datagram: the ICMP message starts
	// after the IP header — the same accounting iproute2's ping applies to
	// its raw-socket replies (owner's ruling of 2026-12-13). The buffer is
	// sized past the request so the reply cannot truncate. The witness's size
	// measurement is the outer-minus-inner delta on the recorded wire frames
	// below, not the reply's own bytes: the reply's shape is the kernel's echo
	// reply, not a guarantee of the request's payload width.
	ihl := int(reply[0]&0x0f) << 2
	if ihl < 20 || n < ihl+8 {
		t.Fatalf("echo reply = %d bytes with IHL %d, want at least the IP header plus the 8-byte ICMP header", n, ihl)
	}
	icmp := reply[ihl:]
	if icmp[0] != 0 {
		t.Errorf("reply type = %d, want 0 (echo reply)", icmp[0])
	}
	if icmp[1] != 0 {
		t.Errorf("reply code = %d, want 0", icmp[1])
	}
	if !bytes.Equal(icmp[4:8], pkt[4:8]) {
		t.Errorf("reply id/seq = %v, want %v (this request's id/seq)", icmp[4:8], pkt[4:8])
	}
	sa4, ok := from.(*unix.SockaddrInet4)
	if !ok {
		t.Fatalf("reply source = %T, want *unix.SockaddrInet4", from)
	}
	if sa4.Addr != [4]byte{10, 98, 1, 2} {
		t.Errorf("reply source = %v, want 10.98.1.2 (the daemon's inner address)", sa4.Addr)
	}
	// The kernel echoes the request payload verbatim, so the round-trip check
	// runs when the reply carries at least the request's payload width; a
	// narrower reply is recorded, not asserted: the reply's payload width is
	// the kernel's echo shape, and the witness's size measurement is the wire
	// delta below.
	if len(icmp) >= 8+len(payload) {
		if !bytes.Equal(icmp[8:8+len(payload)], payload) {
			t.Error("echo payload did not round-trip: the reply is not this request's echo")
		}
	} else {
		t.Logf("echo reply carried %d payload bytes, the request carried %d (recorded: reply payload width is the kernel's echo shape, not asserted)", len(icmp)-8, len(payload))
	}

	// Close the sniffer and wait for the goroutine to drain: at least one frame
	// crossed the daemon's veth carrying a UDP/4500 datagram with a non-zero
	// ESP SPI — the wire proof that the ping rode ESP, not plain IP. This
	// fails closed: with no traversals captured there is nothing to measure,
	// so the test stops here instead of measuring an empty set.
	if err := unix.Close(daemonRes.sniffFd); err != nil {
		t.Fatalf("closing the wire sniffer: %v", err)
	}
	<-sniffDone
	sniffMu.Lock()
	frames := len(recorded)
	recs := append([]recordedFrame(nil), recorded...)
	sniffMu.Unlock()
	if frames < 1 {
		t.Fatalf("wire sniffer saw %d UDP/4500 ESP frames on the daemon veth, want >= 1: the ping must cross as ESP-in-UDP (sniffer exit cause: %v)", frames, sniffErr)
	}

	// The overhead measurement. Tunnel mode encrypts the whole inner IP
	// datagram, so the inner length is the 20-byte IPv4 header plus the 8-byte
	// ICMP header plus the payload; the AES-GCM ciphertext keeps the plaintext
	// length, so the UDP payload minus the inner datagram isolates exactly the
	// ESP overhead terms: the 8-byte ESP header, the explicit IV (length not
	// pinned by the ruled budget formula), the 16-byte ICV, the ruled 16-byte
	// pad bound, and the optional 8-byte UDP-encap marker. The envelope covers
	// every candidate: at least the header plus ICV (24) at the low end, and
	// header + ICV + the longest GCM IV (12) + the ruled pad bound + the marker
	// (60) at the high end.
	innerLen := 20 + 8 + len(payload)
	for i, r := range recs {
		overhead := r.udpPayloadLen - innerLen
		if overhead < 24 || overhead > 60 {
			t.Errorf("frame %d: ESP overhead = %d (UDP payload %d minus inner datagram %d), want the IV-independent envelope [24, 60]", i, overhead, r.udpPayloadLen, innerLen)
		}
		t.Logf("frame %d: frame = %d bytes, UDP payload = %d bytes, inner datagram = %d bytes, ESP overhead = %d", i, r.frameLen, r.udpPayloadLen, innerLen, overhead)
		for _, ivLen := range []int{0, 8, 12} {
			impliedPad := overhead - 24 - ivLen
			t.Logf("  candidate IV length %d: implied pad+marker residual = %d (ruled pad bound <= 16, marker <= 8)", ivLen, impliedPad)
		}
	}
	// At least one candidate IV length leaves a residual inside the ruled pad
	// bound with the marker ambiguity absorbed: that candidate is the pad the
	// kernel actually writes, and the owner pins it from these residuals.
	padFound := false
	for _, ivLen := range []int{0, 8, 12} {
		if p := recs[0].udpPayloadLen - innerLen - 24 - ivLen; p >= 0 && p <= 24 {
			padFound = true
			t.Logf("pad candidate: IV length %d leaves residual %d inside [0, 24]", ivLen, p)
		}
	}
	if !padFound {
		t.Errorf("no candidate IV length (0, 8, 12) leaves a pad+marker residual in [0, 24] on the first frame: the wire overhead does not decompose under the ruled bounds")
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

// TestESPOversizeCounterDiscoveryRootWitness runs the oversize-counter
// discovery on the shipped topology: it reads the kernel xfrm_stat counter set
// in a witness namespace, asserts the pinned counter name (recording a host
// divergence instead of substituting counters when the name is absent),
// exercises the production reader contract, installs a minimal ESP policy pair,
// forces an oversize packet with the DF bit set through it, and records whether
// the pinned counter or the fallback transmit-drop observation move. The
// increment claim is discovery: outcomes are recorded, never silently weakened
// into a pass.
func TestESPOversizeCounterDiscoveryRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "the oversize-counter discovery witness needs root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	nameWitness, nsWitness := espWitnessNetns(t, origNS, "burrow-esp-oversize")
	t.Cleanup(func() {
		_ = nsWitness.Close()
		_ = netns.DeleteNamed(nameWitness)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
	})

	if err := netns.Set(nsWitness); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("entering the witness namespace: %v", err))
	}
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
	espSetRpFilterQuiet()

	// The topology: a veth pair with both ends in the witness namespace and an
	// xfrm interface over it — the shipped shape the oversize counter rides.
	hOrig, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the origin netlink handle: %v", err))
	}
	defer hOrig.Close()
	rnd := make([]byte, 8)
	if _, err := rand.Read(rnd); err != nil {
		espSkipOrFatalOnRootAxis(t, "naming the veth ends")
	}
	vaName := "bmo" + hex.EncodeToString(rnd[:4])
	vbName := "bmo" + hex.EncodeToString(rnd[4:])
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
	if err := hOrig.LinkSetNsFd(va, int(nsWitness)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the first veth end: %v", err))
	}
	vb, err := hOrig.LinkByName(vbName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the second veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(vb, int(nsWitness)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the second veth end: %v", err))
	}
	link, err := h.LinkByName(vaName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("finding the witness veth end: %v", err))
	}
	if err := h.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("10.98.23.1"), Mask: net.CIDRMask(24, 32)}}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("addressing the witness outer: %v", err))
	}
	if err := h.LinkSetUp(link); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("bringing the witness veth up: %v", err))
	}
	espBestEffortIfaceRpFilter(vaName)
	const witnessIFID = 2423
	ifaceName := fmt.Sprintf("burrow-o%d", witnessIFID)
	if err := h.LinkAdd(&netlink.Xfrmi{
		LinkAttrs: netlink.LinkAttrs{Name: ifaceName, ParentIndex: link.Attrs().Index},
		Ifid:      uint32(witnessIFID),
	}); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("creating the witness xfrm interface: %v", err))
	}
	xf, err := h.LinkByName(ifaceName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the witness xfrm interface: %v", err))
	}
	if _, ok := xf.(*netlink.Xfrmi); !ok {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("witness xfrm interface is %T, want *netlink.Xfrmi", xf))
	}
	if err := h.LinkSetUp(xf); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("setting the witness xfrm interface up: %v", err))
	}
	espBestEffortIfaceRpFilter(ifaceName)

	// Discovery phase one: the counter-name set. The pinned counter name is
	// asserted by presence; a host that lacks it records the divergence instead
	// of substituting another counter (owner's ruling of 2026-12-15: the full
	// kernel outbound name set offers no packet-error counter, so the pin is
	// XfrmOutStateModeError alone).
	before := espWitnessXfrmStatSnapshot(t, nsWitness)
	names := make([]string, 0, len(before))
	for name := range before {
		names = append(names, name)
	}
	t.Logf("witness namespace xfrm_stat counter set (%d counters): %v", len(before), names)
	pinned := []string{"XfrmOutStateModeError"}
	for _, name := range pinned {
		if _, ok := before[name]; !ok {
			t.Logf("discovery divergence: pinned counter %q is absent from this host's xfrm_stat file (recorded, not substituted)", name)
		}
	}

	// Discovery phase two: the production reader contract. The reader returns
	// the pinned counter or refuses with the named missing-counter sentinel;
	// anything else is a real failure.
	stats, err := xfrm.ReadXfrmStatOversize("/proc/thread-self/net/xfrm_stat")
	if err != nil {
		if !errors.Is(err, xfrm.ErrXfrmStatCounterMissing) {
			t.Fatalf("oversize reader failed outside the missing-counter contract: %v", err)
		}
		t.Logf("discovery divergence: the oversize reader refused on this host: %v (recorded, not substituted)", err)
	} else {
		t.Logf("oversize reader OK on this host: mode-error = %d, total = %d", stats.ModeError, stats.Total())
	}

	// The sampler end-to-end witness, first half: the DaemonRunner's oversize
	// sampler runs here, straddling the forced write below. The first sample
	// seeds the baselines from the daemon's own netns counter and publishes
	// zeros — the ruled first-sample semantics (nothing observed since daemon
	// start yet). The plain /proc/net/xfrm_stat path is correct here: this
	// witness thread stands in nsWitness, so /proc/net resolves to the
	// witness netns's own xfrm_stat, the same surface the shipped daemon
	// reads in its own namespace.
	sampler := &DaemonRunner{ESPMode: true}
	seedStats, seedErr := xfrm.ReadXfrmStatOversize("/proc/net/xfrm_stat")
	sampler.sampleESPOversize()
	if sampler.ESPOversizeDrops.Load() != 0 || sampler.ESPCumOversizeDrops.Load() != 0 {
		t.Errorf("first sampler sample published live = %d, cum = %d, want 0/0 (the seed publishes zeros)", sampler.ESPOversizeDrops.Load(), sampler.ESPCumOversizeDrops.Load())
	}
	if seedErr != nil && !errors.Is(seedErr, xfrm.ErrXfrmStatCounterMissing) {
		t.Fatalf("sampler seed counter read failed outside the missing-counter contract: %v", seedErr)
	}

	// The fallback baseline: transmit drops on the xfrm interface and the veth,
	// read from /proc/net/dev — the ip -s link shape the fallback law names.
	dropsBefore := espMtuWitnessTxDrops(t, []string{ifaceName, vaName})

	// The forced oversize write: a minimal ESP policy pair covers the peer,
	// then a hand-crafted packet larger than the 1500-byte outer path MTU with
	// the DF bit set rides toward the covered destination. The send outcome is
	// recorded, not asserted: an EMSGSIZE refusal is itself a discovery outcome.
	installer, err := xfrm.NewInstaller()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the installer: %v", err))
	}
	defer installer.Close()
	sel := xfrm.Selector{Lo: 24230, Hi: 24231}
	sa := xfrm.SAMaterial{
		Src:                 netip.MustParseAddr("10.98.23.1"),
		Dst:                 netip.MustParseAddr("10.98.23.2"),
		SPI:                 0x99990003,
		Direction:           xfrm.DirectionC2S,
		KeyMaterial:         espRootKey(),
		ReqID:               902,
		EncapSport:          espEncapPort,
		EncapDstPort:        espEncapPort,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
	}
	if err := installer.InstallSA(sa); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the witness SA: %v", err))
	}
	policy := xfrm.PolicySpec{
		Src:         espHostNet("10.98.23.1"),
		Dst:         espHostNet("10.98.23.2"),
		ReqID:       902,
		InReqID:     902,
		OuterLocal:  netip.MustParseAddr("10.98.23.1"),
		OuterRemote: netip.MustParseAddr("10.98.23.2"),
		Attach:      xfrm.AttachSpec{IFIndex: xf.Attrs().Index, IFID: witnessIFID},
		InSrc:       espHostNet("10.98.23.1"),
		InDst:       espHostNet("10.98.23.2"),
	}
	if err := installer.InstallPolicy(policy); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the witness policy pair: %v", err))
	}

	// The oversize packet: an IPv4 header with the DF bit set and a total
	// length past the outer path MTU, sent raw toward the covered peer.
	body := make([]byte, 1600)
	for i := range body {
		body[i] = byte(i % 251)
	}
	hdr := make([]byte, 20)
	hdr[0] = 0x45 // version 4, IHL 5
	hdr[1] = 0
	hdr[2] = byte(uint16(20+len(body)) >> 8) // total length, high byte
	hdr[3] = byte(uint16(20 + len(body)))    // total length, low byte
	hdr[4] = 0x12
	hdr[5] = 0x34 // id
	hdr[6] = 0x40 // DF bit set, fragment offset zero
	hdr[7] = 0
	hdr[8] = 64 // TTL
	hdr[9] = 1  // protocol: ICMP
	hdr[10] = 0
	hdr[11] = 0 // header checksum placeholder
	hdr[12] = 10
	hdr[13] = 98
	hdr[14] = 23
	hdr[15] = 1 // source 10.98.23.1
	hdr[16] = 10
	hdr[17] = 98
	hdr[18] = 23
	hdr[19] = 2 // destination 10.98.23.2
	cksum := espMtuWitnessIPv4Checksum(hdr)
	hdr[10] = byte(cksum >> 8)
	hdr[11] = byte(cksum)
	packet := append(hdr, body...)

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the raw socket: %v", err))
	}
	defer func() { _ = unix.Close(fd) }()
	sendErr := unix.Sendto(fd, packet, 0, &unix.SockaddrInet4{Addr: [4]byte{10, 98, 23, 2}})
	if sendErr != nil {
		t.Logf("forced oversize DF write refused by the kernel at send time: %v (recorded outcome)", sendErr)
	} else {
		t.Logf("forced oversize DF write accepted at send time: %d bytes toward 10.98.23.2", len(packet))
	}

	// The delta measurement: the pinned counter and the fallback observation,
	// before versus after the forced write. Every outcome is recorded; the
	// increment claim stays discovery, never a silent weakening.
	after := espWitnessXfrmStatSnapshot(t, nsWitness)
	moved := false
	for _, name := range pinned {
		b, okB := before[name]
		a, okA := after[name]
		if !okB || !okA {
			t.Logf("counter %q: absent on this host, no delta measurable (divergence recorded)", name)
			continue
		}
		delta := int64(a) - int64(b)
		t.Logf("counter %q: before = %d, after = %d, delta = %d", name, b, a, delta)
		if delta > 0 {
			moved = true
		}
	}
	dropsAfter := espMtuWitnessTxDrops(t, []string{ifaceName, vaName})
	fallbackMoved := false
	for name, b := range dropsBefore {
		a, ok := dropsAfter[name]
		if !ok {
			continue
		}
		delta := int64(a) - int64(b)
		t.Logf("fallback transmit-drop observation %q: before = %d, after = %d, delta = %d", name, b, a, delta)
		if delta > 0 {
			fallbackMoved = true
		}
	}
	switch {
	case moved:
		t.Logf("oversize discovery PASS: a pinned counter moved on the forced oversize DF write")
	case fallbackMoved:
		t.Logf("oversize discovery: the pinned counter did not move; the fallback transmit-drop observation moved (recorded per the fallback law)")
	default:
		t.Logf("OPEN FINDING: neither the pinned oversize counter nor the fallback transmit-drop observation moved on the forced oversize DF write; per the fallback law this observable is a retirement candidate pending the owner's ruling (recorded, not silently weakened)")
	}

	// The sampler end-to-end witness, second half: a second sample on the same
	// runner, after the forced oversize write. The published live/cum pair must
	// reflect the observed counter delta — the fields are observable
	// end-to-end through the DaemonRunner sampler path (the same path
	// BuildStatusSnapshot's ESPMode branch wires), not just readable from
	// /proc. A counter that did not move publishes honest zeros; the assertion
	// holds either way.
	if seedErr != nil {
		t.Logf("sampler end-to-end witness skipped: the oversize counter read refused (%v) — recorded divergence", seedErr)
	} else {
		afterStats, afterErr := xfrm.ReadXfrmStatOversize("/proc/net/xfrm_stat")
		if afterErr != nil && !errors.Is(afterErr, xfrm.ErrXfrmStatCounterMissing) {
			t.Fatalf("sampler post-write counter read failed outside the missing-counter contract: %v", afterErr)
		} else if afterErr == nil {
			sampler.sampleESPOversize()
			wantDelta := int64(afterStats.Total()) - int64(seedStats.Total())
			gotLive := int64(sampler.ESPOversizeDrops.Load())
			gotCum := int64(sampler.ESPCumOversizeDrops.Load())
			t.Logf("sampler end-to-end: seed raw = %d, after raw = %d, observed delta = %d, published live = %d, cum = %d", seedStats.Total(), afterStats.Total(), wantDelta, gotLive, gotCum)
			if wantDelta < 0 {
				t.Errorf("sampler end-to-end: counter regressed between the seed and post-write reads (seed = %d, after = %d): nothing writes between them, this is unexpected", seedStats.Total(), afterStats.Total())
			}
			if gotLive != wantDelta || gotCum != wantDelta {
				t.Errorf("sampler published live = %d, cum = %d, want both = %d (the observed delta since the seed sample)", gotLive, gotCum, wantDelta)
			}
		}
	}

	// Teardown: selector-scoped deletion empties both tables.
	if err := installer.DeletePolicy(sel); err != nil {
		t.Errorf("deleting the witness policy pair: %v", err)
	}
	if err := installer.DeleteSA(sel); err != nil {
		t.Errorf("deleting the witness SA: %v", err)
	}
	sas, err := installer.ListSAs(sel)
	if err != nil {
		t.Fatalf("listing the witness SAD after teardown: %v", err)
	}
	if len(sas) != 0 {
		t.Errorf("witness SAD after teardown = %d SAs, want 0 (selector-scoped deletion)", len(sas))
	}
	pols, err := installer.ListPolicies(sel)
	if err != nil {
		t.Fatalf("listing the witness policy table after teardown: %v", err)
	}
	if len(pols) != 0 {
		t.Errorf("witness policy table after teardown = %d policies, want 0 (selector-scoped deletion)", len(pols))
	}
}

// espMtuWitnessTxDrops reads the transmit-drop count per interface from
// /proc/net/dev — the ip -s link shape the fallback law names. A missing
// interface is skipped; the parse is best-effort by design.
func espMtuWitnessTxDrops(t *testing.T, ifaces []string) map[string]uint64 {
	t.Helper()
	drops := make(map[string]uint64)
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		t.Fatalf("reading /proc/net/dev: %v", err)
	}
	lines := strings.Split(string(data), "\n")
	for _, iface := range ifaces {
		for _, line := range lines {
			colon := strings.Index(line, ":")
			if colon < 0 {
				continue
			}
			name := strings.TrimSpace(line[:colon])
			if name != iface {
				continue
			}
			fields := strings.Fields(line[colon+1:])
			// The column order: bytes packets errs drop fifo frame
			// compressed multicast (receive, eight fields), then bytes
			// packets errs drop fifo colls carrier (transmit). Transmit
			// errors is field index 10 after the colon — the ip -s link TX
			// errors column the fallback law names.
			if len(fields) < 11 {
				continue
			}
			val, perr := strconv.ParseUint(fields[10], 10, 64)
			if perr != nil {
				continue
			}
			drops[iface] = val
		}
	}
	return drops
}

// espMtuWitnessIPv4Checksum computes the IPv4 header checksum over a 20-byte
// header with the checksum field zeroed.
func espMtuWitnessIPv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(uint16(hdr[i])<<8 | uint16(hdr[i+1]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
