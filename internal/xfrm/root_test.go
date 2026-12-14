package xfrm

import (
	"crypto/rand"
	"encoding/hex"
	"net"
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
		netns.Set(origNS)
		runtime.UnlockOSThread()
		skipOrFatalOnRootAxis(t, "creating the namespace")
	}
	t.Cleanup(func() {
		ns.Close()
		netns.DeleteNamed(name)
		netns.Set(origNS)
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
// replay window default, the reqid/mark ownership tokens, the lifetimes, and
// the OUT template / IN filter shapes with their IF_ID bindings.
func TestInstallSAAndPolicyReadback(t *testing.T) {
	h := xfrmRootHandle(t)
	defer h.Close()
	inst := &Installer{handle: h}

	mat := SAMaterial{
		SPI:                 0x1234,
		Direction:           DirectionC2S,
		KeyMaterial:         scratchKey(),
		ReqID:               150,
		Mark:                151,
		ReplayWindow:        0,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
	}
	if err := inst.InstallSA(mat); err != nil {
		t.Fatalf("InstallSA: %v", err)
	}

	spec := PolicySpec{
		Src:    mustIPNet(t, "10.99.0.0/24"),
		Dst:    mustIPNet(t, "10.99.1.0/24"),
		ReqID:  150,
		Mark:   151,
		Attach: AttachSpec{IFIndex: 7, IFID: 42},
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
		if st.Mark == nil {
			t.Fatal("read-back SA carries no mark")
		}
		if st.Mark.Value != uint32(151) {
			t.Errorf("Mark.Value = %d, want 151", st.Mark.Value)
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

		if out.Proto != netlink.XFRM_PROTO_ESP {
			t.Errorf("OUT Proto = %d, want %d", out.Proto, netlink.XFRM_PROTO_ESP)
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
		if out.Mark == nil {
			t.Fatal("OUT policy carries no mark")
		}
		if out.Mark.Value != uint32(151) {
			t.Errorf("OUT Mark.Value = %d, want 151", out.Mark.Value)
		}
		if out.Ifindex != 7 {
			t.Errorf("OUT Ifindex = %d, want 7", out.Ifindex)
		}
		if out.Ifid != 42 {
			t.Errorf("OUT Ifid = %d, want 42", out.Ifid)
		}

		if in.Proto != netlink.XFRM_PROTO_ESP {
			t.Errorf("IN Proto = %d, want %d", in.Proto, netlink.XFRM_PROTO_ESP)
		}
		if len(in.Tmpls) != 0 {
			t.Errorf("IN templates = %d, want 0 (the IN side is the filter, no template)", len(in.Tmpls))
		}
		if in.Mark == nil {
			t.Fatal("IN policy carries no mark")
		}
		if in.Mark.Value != uint32(151) {
			t.Errorf("IN Mark.Value = %d, want 151", in.Mark.Value)
		}
		if in.Ifindex != 7 {
			t.Errorf("IN Ifindex = %d, want 7", in.Ifindex)
		}
		if in.Ifid != 42 {
			t.Errorf("IN Ifid = %d, want 42", in.Ifid)
		}
	})
}

// TestDeleteSABySelectorForeignSurvives pre-seeds a foreign SA whose reqid and
// mark sit outside the instance range, installs an SA inside the range, and
// runs the delete-by-selector reconciliation: the foreign SA survives and the
// instance's own SA is gone. This is the witness that deletion never reaches
// past the selector (owner's ruling of 2026-12-13).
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

	mat := SAMaterial{
		SPI:                 0x1234,
		Direction:           DirectionS2C,
		KeyMaterial:         scratchKey(),
		ReqID:               150,
		Mark:                151,
		ReplayWindow:        DefaultReplayWindow,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
	}
	if err := inst.InstallSA(mat); err != nil {
		t.Fatalf("InstallSA: %v", err)
	}

	sel := Selector{Lo: 100, Hi: 200}
	if err := inst.DeleteSA(sel); err != nil {
		t.Fatalf("DeleteSA: %v", err)
	}

	t.Run("the foreign SA survives", func(t *testing.T) {
		all, err := h.XfrmStateList(nl.FAMILY_ALL)
		if err != nil {
			t.Fatalf("XfrmStateList: %v", err)
		}
		if len(all) != 1 {
			t.Fatalf("SAD holds %d SAs, want 1 (only the foreign SA remains)", len(all))
		}
		if all[0].Reqid != 900 {
			t.Errorf("surviving SA Reqid = %d, want 900", all[0].Reqid)
		}
		if all[0].Mark == nil {
			t.Fatal("surviving SA carries no mark")
		}
		if all[0].Mark.Value != uint32(901) {
			t.Errorf("surviving SA Mark.Value = %d, want 901", all[0].Mark.Value)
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
