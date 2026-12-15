//go:build linux

package xfrm

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// rootAxisEnv is the root-axis switch: with BURROW_REQUIRE_ROOT=1 every skip
// of the root-requiring axis becomes a failure, so a runner where the rooted
// suite silently never ran cannot report green. The twin of rootAxisEnv in
// pkg/tun's tests; the two tables keep moving together.
const rootAxisEnv = "BURROW_REQUIRE_ROOT"

// requireRootRequested reports whether the process was asked to fail closed
// on the root axis.
func requireRootRequested() bool { return os.Getenv(rootAxisEnv) == "1" }

// rootAxisSkipAction is the override-table entry for root-axis prerequisites
// a test checks DIRECTLY — running as root, namespace creation — where there
// is no Open error to feed a gate. The verdict comes from the switch alone: an
// absent prerequisite is a "skip" when the axis is optional and a "fail" when
// it was required. TestRootAxisActions pins both rows.
func rootAxisSkipAction(requireRoot bool) string {
	if requireRoot {
		return "fail"
	}
	return "skip"
}

// skipOrFatalOnRootAxis routes every root-axis prerequisite skip in this
// package through one decision. Without BURROW_REQUIRE_ROOT the site keeps its
// honest skip with the reason; with the switch set, a prerequisite that stops
// a root-axis test from running fails the test: the switch exists precisely so
// a rooted suite that silently never ran cannot report green.
func skipOrFatalOnRootAxis(t *testing.T, reason string) {
	t.Helper()
	switch rootAxisSkipAction(requireRootRequested()) {
	case "skip":
		t.Skip(reason)
	case "fail":
		t.Fatalf("%s=1 but the root axis could not run: %s", rootAxisEnv, reason)
	}
}

// TestRootAxisActions pins the override table for this package (the twin of
// pkg/tun's TestRootAxisActions).
func TestRootAxisActions(t *testing.T) {
	for _, tc := range []struct {
		name        string
		requireRoot bool
		want        string
	}{
		{"prerequisite absent, axis not required", false, "skip"},
		{"prerequisite absent, axis required", true, "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rootAxisSkipAction(tc.requireRoot); got != tc.want {
				t.Errorf("rootAxisSkipAction(requireRoot=%v) = %q, want %q", tc.requireRoot, got, tc.want)
			}
		})
	}
}

// TestSAMaterialEncoding pins the pure encoding of SAMaterial into the netlink
// state: the AEAD name and explicit 128-bit ICV, the 36-octet key blob width,
// the reqid/spi pass-through, the replay-window default, the lifetimes, and
// the mark-free shape — kernel law forces it under the xfrm-interface
// topology, so a material carrying a mark encodes without one. The encap
// template rides only when both ports are set. The kernel-side acceptance is
// witnessed separately under root.
func TestSAMaterialEncoding(t *testing.T) {
	key := make([]byte, espKeyMaterialSize)
	for i := range key {
		key[i] = byte(i)
	}
	mat := SAMaterial{
		SPI:         0x1234,
		Direction:   DirectionC2S,
		KeyMaterial: key,
		ReqID:       150,
		// The derivation contract zero-fills Mark, but the installer must
		// stay mark-free even if a caller sets one: kernel law forces it.
		Mark:                151,
		ReplayWindow:        0,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
	}

	t.Run("zero replay window defaults to 32", func(t *testing.T) {
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if st.ReplayWindow != int(DefaultReplayWindow) {
			t.Errorf("ReplayWindow = %d, want %d (defaulted)", st.ReplayWindow, DefaultReplayWindow)
		}
	})

	t.Run("explicit replay window preserved", func(t *testing.T) {
		mat.ReplayWindow = 64
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if st.ReplayWindow != 64 {
			t.Errorf("ReplayWindow = %d, want 64 (explicit preserved)", st.ReplayWindow)
		}
	})

	t.Run("full encoding", func(t *testing.T) {
		mat.ReplayWindow = 0
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if st.Proto != netlink.XFRM_PROTO_ESP {
			t.Errorf("Proto = %d, want %d", st.Proto, netlink.XFRM_PROTO_ESP)
		}
		if st.Mode != netlink.XFRM_MODE_TUNNEL {
			t.Errorf("Mode = %d, want %d", st.Mode, netlink.XFRM_MODE_TUNNEL)
		}
		if st.Spi != 0x1234 {
			t.Errorf("Spi = %#08x, want %#08x", st.Spi, 0x1234)
		}
		if st.Reqid != 150 {
			t.Errorf("Reqid = %d, want 150", st.Reqid)
		}
		// Mark-free shape: kernel law forces it under the xfrm-interface
		// topology, so even a material carrying a mark encodes without one.
		if st.Mark != nil {
			t.Errorf("Mark = %v, want nil (mark-free shape, kernel law)", st.Mark)
		}
		if st.Aead == nil {
			t.Fatal("Aead is nil, want the RFC 4106 AEAD")
		}
		if st.Aead.Name != espAEADName {
			t.Errorf("Aead.Name = %q, want %q", st.Aead.Name, espAEADName)
		}
		if len(st.Aead.Key) != espKeyMaterialSize {
			t.Errorf("key width = %d octets, want %d", len(st.Aead.Key), espKeyMaterialSize)
		}
		// The ICV length is explicit, never defaulted.
		if st.Aead.ICVLen != 128 {
			t.Errorf("ICVLen = %d, want 128 (explicit, never defaulted)", st.Aead.ICVLen)
		}
		if st.Limits.TimeSoft != uint64(3600) {
			t.Errorf("TimeSoft = %d, want 3600", st.Limits.TimeSoft)
		}
		if st.Limits.TimeHard != uint64(7200) {
			t.Errorf("TimeHard = %d, want 7200", st.Limits.TimeHard)
		}
	})

	t.Run("s2c direction accepted", func(t *testing.T) {
		mat.Direction = DirectionS2C
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if st.Proto != netlink.XFRM_PROTO_ESP {
			t.Errorf("Proto = %d, want %d", st.Proto, netlink.XFRM_PROTO_ESP)
		}
	})

	t.Run("wrong key width refused", func(t *testing.T) {
		mat.Direction = DirectionC2S
		mat.KeyMaterial = make([]byte, espKeyMaterialSize-1)
		_, err := saFromMaterial(mat)
		if err == nil {
			t.Fatal("wrong key width accepted, want an error naming the octet count")
		}
		if !strings.Contains(err.Error(), "octets") {
			t.Errorf("error = %q, want it to name the octet count", err)
		}
	})

	t.Run("bad direction refused", func(t *testing.T) {
		mat.KeyMaterial = make([]byte, espKeyMaterialSize)
		for _, dir := range []Direction{0, 3} {
			mat.Direction = dir
			_, err := saFromMaterial(mat)
			if err == nil {
				t.Errorf("direction %d accepted, want an error", dir)
				continue
			}
			if !strings.Contains(err.Error(), "direction") {
				t.Errorf("error = %q, want it to name the direction", err)
			}
		}
	})

	t.Run("outer addresses encode when set", func(t *testing.T) {
		// The preceding refusal loop leaves the shared material on a bad
		// direction; restore it before encoding again.
		mat.Direction = DirectionC2S
		mat.Src = netip.AddrFrom4([4]byte{10, 98, 0, 1})
		mat.Dst = netip.AddrFrom4([4]byte{10, 98, 0, 2})
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if st.Src == nil || !st.Src.Equal(net.IP{10, 98, 0, 1}) {
			t.Errorf("Src = %v, want 10.98.0.1", st.Src)
		}
		if st.Dst == nil || !st.Dst.Equal(net.IP{10, 98, 0, 2}) {
			t.Errorf("Dst = %v, want 10.98.0.2", st.Dst)
		}
	})

	t.Run("unset outer addresses stay nil", func(t *testing.T) {
		mat.Src = netip.Addr{}
		mat.Dst = netip.Addr{}
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if st.Src != nil {
			t.Errorf("Src = %v, want nil (unset stays address-agnostic)", st.Src)
		}
		if st.Dst != nil {
			t.Errorf("Dst = %v, want nil (unset stays address-agnostic)", st.Dst)
		}
	})

	t.Run("v6 outer address encodes as sixteen bytes", func(t *testing.T) {
		var six [16]byte
		six[0] = 0xfd
		six[15] = 1
		mat.Src = netip.AddrFrom16(six)
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if len(st.Src) != 16 {
			t.Errorf("Src width = %d bytes, want 16 (v6 encodes whole)", len(st.Src))
		}
	})

	t.Run("ifid encodes when non-zero", func(t *testing.T) {
		mat.Ifid = 42
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if st.Ifid != 42 {
			t.Errorf("Ifid = %d, want 42", st.Ifid)
		}
	})

	t.Run("zero ifid stays unbound", func(t *testing.T) {
		mat.Ifid = 0
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if st.Ifid != 0 {
			t.Errorf("Ifid = %d, want 0 (zero stays unbound)", st.Ifid)
		}
	})

	t.Run("encap template rides when both ports set", func(t *testing.T) {
		mat.EncapSport = 4500
		mat.EncapDstPort = 4500
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if st.Encap == nil {
			t.Fatal("Encap is nil, want the espinudp template")
		}
		if st.Encap.Type != netlink.XFRM_ENCAP_ESPINUDP {
			t.Errorf("Encap.Type = %d, want %d", st.Encap.Type, netlink.XFRM_ENCAP_ESPINUDP)
		}
		if st.Encap.SrcPort != 4500 || st.Encap.DstPort != 4500 {
			t.Errorf("Encap ports = %d/%d, want 4500/4500", st.Encap.SrcPort, st.Encap.DstPort)
		}
	})

	t.Run("half-set encap ports refused", func(t *testing.T) {
		mat.EncapSport = 4500
		mat.EncapDstPort = 0
		_, err := saFromMaterial(mat)
		if err == nil {
			t.Fatal("half-set encap ports accepted, want an error")
		}
		if !strings.Contains(err.Error(), "encap ports") {
			t.Errorf("error = %q, want it to name the encap ports", err)
		}
		mat.EncapSport = 0
		mat.EncapDstPort = 4500
		_, err = saFromMaterial(mat)
		if err == nil {
			t.Fatal("half-set encap ports (dport only) accepted, want an error")
		}
	})

	t.Run("unset encap ports stay bare", func(t *testing.T) {
		mat.EncapSport = 0
		mat.EncapDstPort = 0
		st, err := saFromMaterial(mat)
		if err != nil {
			t.Fatalf("saFromMaterial: %v", err)
		}
		if st.Encap != nil {
			t.Errorf("Encap = %v, want nil (unset ports install bare ESP)", st.Encap)
		}
	})
}

// TestSelectorOwnership pins the ownership matching both deletion paths use:
// an SA is ours when its reqid falls inside the range AND its if_id matches
// the selector's interface scoping; a policy is ours when its if_id matches
// and at least one of its templates points at one of our reqids. The AND is
// exact: a foreign object whose reqid happens to fall inside the range but
// carries a different if_id survives untouched.
func TestSelectorOwnership(t *testing.T) {
	openSel := Selector{Lo: 100, Hi: 200}
	scopedSel := Selector{Lo: 100, Hi: 200, IfID: 7}

	t.Run("SA reqid inside open selector", func(t *testing.T) {
		st := &netlink.XfrmState{Reqid: 150, Ifid: 9}
		if !selectorOwnsSA(openSel, st) {
			t.Error("SA with reqid 150 inside [100, 200] not owned under the open selector, want owned")
		}
	})

	t.Run("SA reqid inside but if_id mismatch survives", func(t *testing.T) {
		st := &netlink.XfrmState{Reqid: 150, Ifid: 8}
		if selectorOwnsSA(scopedSel, st) {
			t.Error("SA with reqid 150 but if_id 8 owned under if_id 7 selector, want not owned (foreign survives)")
		}
	})

	t.Run("SA reqid inside matching if_id owned", func(t *testing.T) {
		st := &netlink.XfrmState{Reqid: 150, Ifid: 7}
		if !selectorOwnsSA(scopedSel, st) {
			t.Error("SA with reqid 150 and if_id 7 not owned under the matching selector, want owned")
		}
	})

	t.Run("SA reqid outside range", func(t *testing.T) {
		st := &netlink.XfrmState{Reqid: 900, Ifid: 7}
		if selectorOwnsSA(scopedSel, st) {
			t.Error("SA with reqid 900 owned, want not owned")
		}
	})

	t.Run("policy tmpl reqid inside with matching if_id owned", func(t *testing.T) {
		pol := &netlink.XfrmPolicy{
			Ifid:  7,
			Tmpls: []netlink.XfrmPolicyTmpl{{Reqid: 150}},
		}
		if !selectorOwnsPolicy(scopedSel, pol) {
			t.Error("policy with tmpl reqid 150 and if_id 7 not owned, want owned")
		}
	})

	t.Run("policy tmpl reqid inside but if_id mismatch survives", func(t *testing.T) {
		pol := &netlink.XfrmPolicy{
			Ifid:  8,
			Tmpls: []netlink.XfrmPolicyTmpl{{Reqid: 150}},
		}
		if selectorOwnsPolicy(scopedSel, pol) {
			t.Error("policy with tmpl reqid 150 but if_id 8 owned under if_id 7 selector, want not owned (foreign survives)")
		}
	})

	t.Run("policy tmpl reqid outside range", func(t *testing.T) {
		pol := &netlink.XfrmPolicy{
			Ifid:  7,
			Tmpls: []netlink.XfrmPolicyTmpl{{Reqid: 900}},
		}
		if selectorOwnsPolicy(scopedSel, pol) {
			t.Error("policy with tmpl reqid 900 owned, want not owned")
		}
	})

	t.Run("templateless policy is foreign by construction", func(t *testing.T) {
		pol := &netlink.XfrmPolicy{Ifid: 7}
		if selectorOwnsPolicy(scopedSel, pol) {
			t.Error("templateless policy owned, want not owned (both installed sides always carry a template)")
		}
	})
}

// TestProbeErrorTypingUnprivileged witnesses the probe's error typing without
// privileges: the socket opens (no privilege needed to create it), the scratch
// NEWSA is refused by the kernel, and the failure comes back as a ProbeError
// naming the NEWSA step with the underlying cause wrapped. Under root the same
// round-trip succeeds instead, so the test branches on privilege: the
// unprivileged witness runs when the process truly lacks CAP_NET_ADMIN, and a
// rooted run asserts the success path — the test never skips, so a rooted
// suite reports zero skips.
func TestProbeErrorTypingUnprivileged(t *testing.T) {
	h, err := netlink.NewHandle(unix.NETLINK_XFRM)
	if err != nil {
		t.Fatalf("netlink socket opens without privileges: %v", err)
	}
	defer h.Close()

	err = Probe(h)
	if os.Geteuid() == 0 {
		if err != nil {
			t.Fatalf("rooted run: scratch round-trip failed, want nil: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("unprivileged probe succeeded, want a ProbeError")
	}
	var probeErr *ProbeError
	if !errors.As(err, &probeErr) {
		t.Fatalf("error = %v (%T), want a *ProbeError", err, err)
	}
	if probeErr.Step != "NEWSA" {
		t.Errorf("Step = %q, want %q", probeErr.Step, "NEWSA")
	}
	if probeErr.Err == nil {
		t.Error("ProbeError.Err is nil, want the underlying kernel cause wrapped")
	}
}

// TestParseXfrmEvent pins the multicast parsing: an EXPIRE message (the
// xfrm_user_expire payload) and an ACQUIRE message (the bare xfrm_usersa_info
// payload) parse into typed events with the SPI swapped from wire order and
// the reqid carried through; short payloads and unknown message types are
// reported unparseable rather than fatal.
func TestParseXfrmEvent(t *testing.T) {
	info := nl.XfrmUsersaInfo{
		Id:           nl.XfrmId{Spi: nl.Swap32(0x1234), Proto: 50},
		Reqid:        7,
		Family:       2,
		Mode:         1,
		ReplayWindow: 32,
	}

	t.Run("expire parses into a typed event", func(t *testing.T) {
		expire := nl.XfrmUserExpire{XfrmUsersaInfo: info, Hard: 1}
		msg := syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: nl.XFRM_MSG_EXPIRE},
			Data:   expire.Serialize(),
		}
		ev, ok := parseXfrmEvent(msg)
		if !ok {
			t.Fatal("EXPIRE message unparseable, want a typed event")
		}
		if ev.Kind != EventExpire {
			t.Errorf("Kind = %v, want %v", ev.Kind, EventExpire)
		}
		if ev.SPI != 0x1234 {
			t.Errorf("SPI = %#08x, want %#08x (swapped from wire order)", ev.SPI, 0x1234)
		}
		if ev.ReqID != 7 {
			t.Errorf("ReqID = %d, want 7", ev.ReqID)
		}
		if !ev.Hard {
			t.Error("Hard = false, want true (hard expiry)")
		}
	})

	t.Run("acquire parses into a typed event", func(t *testing.T) {
		msg := syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: nl.XFRM_MSG_ACQUIRE},
			Data:   info.Serialize(),
		}
		ev, ok := parseXfrmEvent(msg)
		if !ok {
			t.Fatal("ACQUIRE message unparseable, want a typed event")
		}
		if ev.Kind != EventAcquire {
			t.Errorf("Kind = %v, want %v", ev.Kind, EventAcquire)
		}
		if ev.SPI != 0x1234 {
			t.Errorf("SPI = %#08x, want %#08x (swapped from wire order)", ev.SPI, 0x1234)
		}
		if ev.ReqID != 7 {
			t.Errorf("ReqID = %d, want 7", ev.ReqID)
		}
		if ev.Hard {
			t.Error("Hard = true, want false (acquire carries no hard flag)")
		}
	})

	t.Run("short expire payload is unparseable", func(t *testing.T) {
		msg := syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: nl.XFRM_MSG_EXPIRE},
			Data:   make([]byte, 8),
		}
		if _, ok := parseXfrmEvent(msg); ok {
			t.Error("short payload parsed, want it reported unparseable")
		}
	})

	t.Run("unknown message type is unparseable", func(t *testing.T) {
		msg := syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: 0x99},
			Data:   info.Serialize(),
		}
		if _, ok := parseXfrmEvent(msg); ok {
			t.Error("unknown message type parsed, want it reported unparseable")
		}
	})
}
