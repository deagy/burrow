//go:build linux

package xfrm

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// xfrmRootHandle opens a netlink handle inside a dedicated named network
// namespace and registers the cleanup that leaves it as it was found. Every
// prerequisite that stops the test from running goes through the root-axis
// gate: an honest skip naming the reason when the axis is optional, a failure
// when BURROW_REQUIRE_ROOT=1 asked for the axis to run.
func xfrmRootHandle(t *testing.T) *netlink.Handle {
	t.Helper()
	if os.Geteuid() != 0 {
		skipOrFatalOnRootAxis(t, "kernel XFRM installs need root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		skipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	rnd := make([]byte, 4)
	if _, err := rand.Read(rnd); err != nil {
		runtime.UnlockOSThread()
		skipOrFatalOnRootAxis(t, "naming the namespace")
	}
	name := "burrow-xfrm-" + hex.EncodeToString(rnd)
	ns, err := netns.NewNamed(name)
	if err != nil {
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
		skipOrFatalOnRootAxis(t, "creating the namespace")
	}
	t.Cleanup(func() {
		_ = ns.Close()
		_ = netns.DeleteNamed(name)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
	})
	if err := netns.Set(ns); err != nil {
		skipOrFatalOnRootAxis(t, "entering the namespace")
	}
	h, err := netlink.NewHandle(unix.NETLINK_XFRM)
	if err != nil {
		skipOrFatalOnRootAxis(t, "opening the netlink handle in the namespace")
	}
	return h
}

// mustIPNet parses a CIDR for a test selector; a bad literal is a broken test,
// not an environment problem.
func mustIPNet(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("parse CIDR %q: %v", cidr, err)
	}
	return ipnet
}

// scratchKey is a non-secret 36-octet blob for the root-axis installs: the
// kernel validates the width and the AEAD resolution, not the key values.
func scratchKey() []byte {
	key := make([]byte, espKeyMaterialSize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// TestInstallSAAndPolicyReadback installs one SA and one policy pair in a
// dedicated namespace and reads both back through the selector-filtered
// lists: the AEAD name, the 36-octet key width, the explicit 128-bit ICV, the
// replay window default, the reqid ownership token, the lifetimes, the mark-
// free shape kernel law forces under the xfrm-interface topology, and the OUT
// template with its outer endpoints / IN template with its inbound reqid,
// both carrying their IF_ID bindings.
func TestInstallSAAndPolicyReadback(t *testing.T) {
	h := xfrmRootHandle(t)
	defer h.Close()
	inst := &Installer{handle: h}

	mat := SAMaterial{
		SPI:         0x1234,
		Direction:   DirectionC2S,
		KeyMaterial: scratchKey(),
		ReqID:       150,
		// The derivation contract zero-fills Mark; the installer must stay
		// mark-free even if a caller sets one, so the read-back proves it.
		Mark:                151,
		ReplayWindow:        0,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
	}
	if err := inst.InstallSA(mat); err != nil {
		t.Fatalf("InstallSA: %v", err)
	}

	spec := PolicySpec{
		Src:         mustIPNet(t, "10.99.0.0/24"),
		Dst:         mustIPNet(t, "10.99.1.0/24"),
		ReqID:       150,
		InReqID:     151,
		OuterLocal:  netip.AddrFrom4([4]byte{10, 98, 0, 1}),
		OuterRemote: netip.AddrFrom4([4]byte{10, 98, 0, 2}),
		Attach:      AttachSpec{IFIndex: 7, IFID: 42},
	}
	if err := inst.InstallPolicy(spec); err != nil {
		t.Fatalf("InstallPolicy: %v", err)
	}

	sel := Selector{Lo: 100, Hi: 200}

	t.Run("SA reads back through the selector list", func(t *testing.T) {
		states, err := inst.ListSAs(sel)
		if err != nil {
			t.Fatalf("ListSAs: %v", err)
		}
		if len(states) != 1 {
			t.Fatalf("owned SAs = %d, want 1", len(states))
		}
		st := states[0]
		if st.Aead == nil {
			t.Fatal("read-back SA carries no AEAD")
		}
		if st.Aead.Name != espAEADName {
			t.Errorf("Aead.Name = %q, want %q", st.Aead.Name, espAEADName)
		}
		if len(st.Aead.Key) != espKeyMaterialSize {
			t.Errorf("key width = %d octets, want %d", len(st.Aead.Key), espKeyMaterialSize)
		}
		if st.Aead.ICVLen != 128 {
			t.Errorf("ICVLen = %d, want 128 (explicit, never defaulted)", st.Aead.ICVLen)
		}
		if st.ReplayWindow != int(DefaultReplayWindow) {
			t.Errorf("ReplayWindow = %d, want %d (defaulted)", st.ReplayWindow, DefaultReplayWindow)
		}
		if st.Spi != 0x1234 {
			t.Errorf("Spi = %#08x, want %#08x", st.Spi, 0x1234)
		}
		if st.Reqid != 150 {
			t.Errorf("Reqid = %d, want 150", st.Reqid)
		}
		// Mark-free shape: kernel law forces it under the xfrm-interface
		// topology, so the read-back SA carries no mark even though the
		// material carried one.
		if st.Mark != nil {
			t.Errorf("read-back SA Mark = %v, want nil (mark-free shape, kernel law)", st.Mark)
		}
		if st.Limits.TimeSoft != uint64(3600) {
			t.Errorf("TimeSoft = %d, want 3600", st.Limits.TimeSoft)
		}
		if st.Limits.TimeHard != uint64(7200) {
			t.Errorf("TimeHard = %d, want 7200", st.Limits.TimeHard)
		}
	})

	t.Run("policy pair reads back with IF_ID bindings", func(t *testing.T) {
		policies, err := inst.ListPolicies(sel)
		if err != nil {
			t.Fatalf("ListPolicies: %v", err)
		}
		if len(policies) != 2 {
			t.Fatalf("owned policies = %d, want 2 (the OUT and IN sides of the pair)", len(policies))
		}
		var out, in *netlink.XfrmPolicy
		for i := range policies {
			switch policies[i].Dir {
			case netlink.XFRM_DIR_OUT:
				out = &policies[i]
			case netlink.XFRM_DIR_IN:
				in = &policies[i]
			}
		}
		if out == nil {
			t.Fatal("the OUT side of the pair is missing")
		}
		if in == nil {
			t.Fatal("the IN side of the pair is missing")
		}

		// Selector proto stays unset: netlink serializes it into the
		// selector, and the selector's proto must be zero to match the
		// inner flows and the interface flows (owner's ruling of
		// 2026-12-13, kernel-law verified).
		if out.Proto != 0 {
			t.Errorf("OUT Proto = %d, want 0 (unset selector proto, kernel law)", out.Proto)
		}
		if len(out.Tmpls) != 1 {
			t.Fatalf("OUT templates = %d, want 1", len(out.Tmpls))
		}
		if out.Tmpls[0].Proto != netlink.XFRM_PROTO_ESP {
			t.Errorf("OUT tmpl Proto = %d, want %d", out.Tmpls[0].Proto, netlink.XFRM_PROTO_ESP)
		}
		if out.Tmpls[0].Mode != netlink.XFRM_MODE_TUNNEL {
			t.Errorf("OUT tmpl Mode = %d, want %d", out.Tmpls[0].Mode, netlink.XFRM_MODE_TUNNEL)
		}
		if out.Tmpls[0].Reqid != 150 {
			t.Errorf("OUT tmpl Reqid = %d, want 150", out.Tmpls[0].Reqid)
		}
		// The OUT template carries its outer endpoints: tunnel-mode
		// templates resolve their SA by exact address (owner's ruling of
		// 2026-12-13, kernel-law verified).
		if !out.Tmpls[0].Src.Equal(net.IPv4(10, 98, 0, 1)) {
			t.Errorf("OUT tmpl Src = %v, want 10.98.0.1", out.Tmpls[0].Src)
		}
		if !out.Tmpls[0].Dst.Equal(net.IPv4(10, 98, 0, 2)) {
			t.Errorf("OUT tmpl Dst = %v, want 10.98.0.2", out.Tmpls[0].Dst)
		}
		// Mark-free shape: kernel law forces it under the xfrm-interface
		// topology.
		if out.Mark != nil {
			t.Errorf("OUT policy Mark = %v, want nil (mark-free shape, kernel law)", out.Mark)
		}
		// Ifindex stays unset: netlink serializes it into the selector, and
		// the selector's ifindex must be zero to match the interface flows.
		if out.Ifindex != 0 {
			t.Errorf("OUT Ifindex = %d, want 0 (unset selector ifindex, kernel law)", out.Ifindex)
		}
		if out.Ifid != 42 {
			t.Errorf("OUT Ifid = %d, want 42", out.Ifid)
		}

		// Selector proto stays unset on the IN side too.
		if in.Proto != 0 {
			t.Errorf("IN Proto = %d, want 0 (unset selector proto, kernel law)", in.Proto)
		}
		// The IN side carries the template matching the inbound SA:
		// tunnel-mode decapsulation requires it (owner's ruling of
		// 2026-12-13, kernel-law verified). It carries no endpoints.
		if len(in.Tmpls) != 1 {
			t.Fatalf("IN templates = %d, want 1 (the IN side matches the inbound SA)", len(in.Tmpls))
		}
		if in.Tmpls[0].Proto != netlink.XFRM_PROTO_ESP {
			t.Errorf("IN tmpl Proto = %d, want %d", in.Tmpls[0].Proto, netlink.XFRM_PROTO_ESP)
		}
		if in.Tmpls[0].Mode != netlink.XFRM_MODE_TUNNEL {
			t.Errorf("IN tmpl Mode = %d, want %d", in.Tmpls[0].Mode, netlink.XFRM_MODE_TUNNEL)
		}
		if in.Tmpls[0].Reqid != 151 {
			t.Errorf("IN tmpl Reqid = %d, want 151 (the inbound SA's reqid)", in.Tmpls[0].Reqid)
		}
		if in.Mark != nil {
			t.Errorf("IN policy Mark = %v, want nil (mark-free shape, kernel law)", in.Mark)
		}
		if in.Ifindex != 0 {
			t.Errorf("IN Ifindex = %d, want 0 (unset selector ifindex, kernel law)", in.Ifindex)
		}
		if in.Ifid != 42 {
			t.Errorf("IN Ifid = %d, want 42", in.Ifid)
		}
	})
}

// TestDeleteSABySelectorForeignSurvives pre-seeds two foreign SAs — one whose
// reqid sits outside the instance range and one whose reqid sits inside the
// range but carries a different if_id — installs an SA inside the range under
// the instance's if_id, and runs the delete-by-selector reconciliation: both
// foreign SAs survive and the instance's own SA is gone. This is the witness
// that deletion never reaches past the selector (owner's ruling of
// 2026-12-13): ownership is reqid AND if_id, so an in-range foreign object
// under a different interface survives.
func TestDeleteSABySelectorForeignSurvives(t *testing.T) {
	h := xfrmRootHandle(t)
	defer h.Close()
	inst := &Installer{handle: h}

	foreign := &netlink.XfrmState{
		Proto: netlink.XFRM_PROTO_ESP,
		Mode:  netlink.XFRM_MODE_TUNNEL,
		Spi:   0x9999,
		Reqid: 900,
		Mark:  &netlink.XfrmMark{Value: 901},
		Aead: &netlink.XfrmStateAlgo{
			Name:   espAEADName,
			Key:    scratchKey(),
			ICVLen: 128,
		},
	}
	if err := h.XfrmStateAdd(foreign); err != nil {
		t.Fatalf("seed foreign SA: %v", err)
	}

	// The in-range foreign: reqid inside [100, 200] but if_id 99, while the
	// instance's selector scopes if_id 7. The AND leaves it behind.
	foreignInRange := &netlink.XfrmState{
		Proto: netlink.XFRM_PROTO_ESP,
		Mode:  netlink.XFRM_MODE_TUNNEL,
		Spi:   0x8888,
		Reqid: 150,
		Ifid:  99,
		Aead: &netlink.XfrmStateAlgo{
			Name:   espAEADName,
			Key:    scratchKey(),
			ICVLen: 128,
		},
	}
	if err := h.XfrmStateAdd(foreignInRange); err != nil {
		t.Fatalf("seed in-range foreign SA: %v", err)
	}

	mat := SAMaterial{
		SPI:                 0x1234,
		Direction:           DirectionS2C,
		KeyMaterial:         scratchKey(),
		ReqID:               150,
		Mark:                151,
		ReplayWindow:        DefaultReplayWindow,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Ifid:                7,
	}
	if err := inst.InstallSA(mat); err != nil {
		t.Fatalf("InstallSA: %v", err)
	}

	sel := Selector{Lo: 100, Hi: 200, IfID: 7}
	if err := inst.DeleteSA(sel); err != nil {
		t.Fatalf("DeleteSA: %v", err)
	}

	t.Run("the foreign SAs survive", func(t *testing.T) {
		all, err := h.XfrmStateList(nl.FAMILY_ALL)
		if err != nil {
			t.Fatalf("XfrmStateList: %v", err)
		}
		if len(all) != 2 {
			t.Fatalf("SAD holds %d SAs, want 2 (only the foreign SAs remain)", len(all))
		}
		var seenOutOfRange, seenInRange bool
		for i := range all {
			switch all[i].Reqid {
			case 900:
				seenOutOfRange = true
				if all[i].Mark == nil || all[i].Mark.Value != uint32(901) {
					t.Errorf("out-of-range foreign SA mark = %v, want the foreign 901", all[i].Mark)
				}
			case 150:
				seenInRange = true
				if all[i].Ifid != 99 {
					t.Errorf("in-range foreign SA Ifid = %d, want 99 (it survived under the different interface)", all[i].Ifid)
				}
			}
		}
		if !seenOutOfRange {
			t.Error("the out-of-range foreign SA did not survive")
		}
		if !seenInRange {
			t.Error("the in-range foreign SA did not survive (the AND left it behind)")
		}
	})

	t.Run("the instance SA is gone", func(t *testing.T) {
		owned, err := inst.ListSAs(sel)
		if err != nil {
			t.Fatalf("ListSAs: %v", err)
		}
		if len(owned) != 0 {
			t.Errorf("owned SAs = %d, want 0 (nothing inside the range remains)", len(owned))
		}
	})
}

// TestProbeRoundTripZeroResidue runs the capability probe under root in a
// dedicated namespace: the probe returns nil, and enumerating the SAD before
// and after leaves zero scratch objects — the probe's own cleanup is witnessed,
// not assumed.
func TestProbeRoundTripZeroResidue(t *testing.T) {
	h := xfrmRootHandle(t)
	defer h.Close()

	before, err := h.XfrmStateList(nl.FAMILY_ALL)
	if err != nil {
		t.Fatalf("XfrmStateList before probe: %v", err)
	}
	if len(before) != 0 {
		t.Fatalf("namespace starts with %d SAs, want 0 (clean)", len(before))
	}

	if err := Probe(h); err != nil {
		t.Fatalf("Probe: %v", err)
	}

	after, err := h.XfrmStateList(nl.FAMILY_ALL)
	if err != nil {
		t.Fatalf("XfrmStateList after probe: %v", err)
	}
	if len(after) != 0 {
		t.Errorf("SAD holds %d SAs after the probe, want 0 (zero scratch residue)", len(after))
	}
}

// TestUpdateOutPolicySwitchesReqidInPlace witnesses the rekey lane's outbound
// switch at the kernel seam: an installed OUT policy whose template points at
// the old outbound reqid is switched in place to a new reqid via
// XFRM_MSG_UPDPOLICY. The update REPLACES the policy — exactly one OUT policy
// remains, carrying the new template reqid — rather than adding a second one,
// and the IN policy is untouched (its template keeps the old inbound reqid).
// This is the no-cleartext-egress guarantee: there is never a moment without a
// matching OUT policy (owner's ruling of 2026-12-13: no cleartext egress).
func TestUpdateOutPolicySwitchesReqidInPlace(t *testing.T) {
	h := xfrmRootHandle(t)
	defer h.Close()
	inst := &Installer{handle: h}

	src := mustIPNet(t, "10.200.1.1/32")
	dst := mustIPNet(t, "10.200.1.2/32")
	outerLocal := netip.MustParseAddr("10.98.0.1")
	outerRemote := netip.MustParseAddr("10.98.0.2")

	spec := PolicySpec{
		Src:         src,
		Dst:         dst,
		ReqID:       100,
		InReqID:     101,
		OuterLocal:  outerLocal,
		OuterRemote: outerRemote,
		Attach:      AttachSpec{}, // IFID 0: a pure policy test, no interface binding.
	}
	if err := inst.InstallPolicy(spec); err != nil {
		t.Fatalf("install policy pair: %v", err)
	}

	// Switch the OUT template to a new reqid in place; the inbound side stays.
	spec.ReqID = 200
	if err := inst.UpdateOutPolicy(spec); err != nil {
		t.Fatalf("UpdateOutPolicy: %v", err)
	}

	pols, err := h.XfrmPolicyList(nl.FAMILY_ALL)
	if err != nil {
		t.Fatalf("XfrmPolicyList: %v", err)
	}
	var outCount, inCount int
	var outReqid, inReqid int
	for i := range pols {
		p := &pols[i]
		// Count only the policies this test installed (match the selector pair).
		if p.Src == nil || p.Dst == nil || p.Src.String() != src.String() || p.Dst.String() != dst.String() {
			continue
		}
		switch p.Dir {
		case netlink.XFRM_DIR_OUT:
			outCount++
			if len(p.Tmpls) > 0 {
				outReqid = p.Tmpls[0].Reqid
			}
		case netlink.XFRM_DIR_IN:
			inCount++
			if len(p.Tmpls) > 0 {
				inReqid = p.Tmpls[0].Reqid
			}
		}
	}
	if outCount != 1 {
		t.Errorf("OUT policies matching the selector = %d, want 1 (the update must replace, not duplicate)", outCount)
	}
	if outReqid != 200 {
		t.Errorf("OUT template reqid = %d, want 200 (switched in place to the new outbound SA)", outReqid)
	}
	if inCount != 1 {
		t.Errorf("IN policies matching the selector = %d, want 1 (the inbound policy is untouched)", inCount)
	}
	if inReqid != 101 {
		t.Errorf("IN template reqid = %d, want 101 (unchanged during the grace window)", inReqid)
	}
}

// TestDeleteSAOneTargetsExactlyOneSA witnesses the rekey lane's targeted delete:
// with the old and new pair both live inside the selector range, DeleteSAOne
// removes exactly the old SA (by reqid + spi + if_id) and leaves the new one
// alive — a selector-scoped DeleteSA would have removed both during the grace
// window. A second DeleteSAOne for the same identity is a no-op (not-found is
// not an error), so the grace-end deletion stays idempotent.
func TestDeleteSAOneTargetsExactlyOneSA(t *testing.T) {
	h := xfrmRootHandle(t)
	defer h.Close()
	inst := &Installer{handle: h}

	outerLocal := netip.MustParseAddr("10.98.0.1")
	outerRemote := netip.MustParseAddr("10.98.0.2")

	oldMat := SAMaterial{
		SPI:                 0xAAAA,
		Direction:           DirectionC2S,
		KeyMaterial:         scratchKey(),
		ReqID:               50,
		Src:                 outerLocal,
		Dst:                 outerRemote,
		ReplayWindow:        DefaultReplayWindow,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Ifid:                7,
	}
	newMat := SAMaterial{
		SPI:                 0xBBBB,
		Direction:           DirectionC2S,
		KeyMaterial:         scratchKey(),
		ReqID:               52,
		Src:                 outerLocal,
		Dst:                 outerRemote,
		ReplayWindow:        DefaultReplayWindow,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Ifid:                7,
	}
	if err := inst.InstallSA(oldMat); err != nil {
		t.Fatalf("install old SA: %v", err)
	}
	if err := inst.InstallSA(newMat); err != nil {
		t.Fatalf("install new SA: %v", err)
	}

	sel := Selector{Lo: 50, Hi: 53, IfID: 7}
	if err := inst.DeleteSAOne(sel, 50, 0xAAAA); err != nil {
		t.Fatalf("DeleteSAOne old: %v", err)
	}

	owned, err := inst.ListSAs(sel)
	if err != nil {
		t.Fatalf("ListSAs: %v", err)
	}
	if len(owned) != 1 {
		t.Fatalf("owned SAs = %d, want 1 (only the new SA remains)", len(owned))
	}
	if owned[0].Spi != int(0xBBBB) || owned[0].Reqid != 52 {
		t.Errorf("remaining SA = spi %#08x reqid %d, want spi 0xBBBB reqid 52 (the new pair survived)", owned[0].Spi, owned[0].Reqid)
	}

	// Idempotent: deleting the already-gone old identity is not an error.
	if err := inst.DeleteSAOne(sel, 50, 0xAAAA); err != nil {
		t.Errorf("DeleteSAOne on a missing SA = %v, want nil (not-found is not an error)", err)
	}
}
