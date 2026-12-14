package xfrm

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// espAEADName is the RFC 4106 AES-GCM AEAD name the kernel's xfrm stack
// resolves for ESP traffic. The name carries the key width implicitly: the
// 36-octet blob is an AES-256 key (32) plus the 4-octet GCM salt, in that
// order, which is the order the kernel's rfc4106 setkey parses.
const espAEADName = "rfc4106(gcm(aes))"

// espKeyMaterialSize is the RFC 4106 AEAD blob width in octets. The kernel
// refuses any other width, so the installer validates before the netlink call
// rather than letting the kernel answer with a crypto-initialization failure.
const espKeyMaterialSize = 36

// Selector is the per-instance ownership range: every reqid and mark this
// instance assigns falls inside [Lo, Hi], inclusive. Reconciliation and
// deletion work through this range alone (owner's ruling of 2026-12-13): an
// object is ours when it carries one of our ownership tokens, so a selector
// widened past the range would reach foreign objects and delete them — the
// ranges stay disjoint per instance and are never widened at runtime.
type Selector struct {
	Lo int
	Hi int
}

// ownsReqid reports whether reqid falls inside the selector range.
func (s Selector) ownsReqid(reqid int) bool {
	return reqid >= s.Lo && reqid <= s.Hi
}

// ownsMark reports whether mark falls inside the selector range.
func (s Selector) ownsMark(mark int) bool {
	return mark >= s.Lo && mark <= s.Hi
}

// AttachSpec is the xfrm-interface binding a policy pair attaches to, per the
// owner's ruling of 2026-12-13: IFIndex is the xfrm interface index the SA
// attaches to and IFID the interface ID the policy templates follow. Policy
// mode on TUN-adjacent selectors is not used; the IF_ID binding carries the
// install shape, counters, and spoof attribution.
type AttachSpec struct {
	IFIndex int
	IFID    int
}

// PolicySpec is one peer's policy pair: the selectors the pair covers, the
// reqid the templates point at, the ownership mark both policies carry, and
// the xfrm-interface attach binding.
type PolicySpec struct {
	Src    *net.IPNet
	Dst    *net.IPNet
	ReqID  int
	Mark   int
	Attach AttachSpec
	// InSrc and InDst override the IN side's selectors when set: the
	// isolation ruling binds inbound traffic to the peer's assigned inner
	// address only (owner's ruling of 2026-12-13), while the OUT side rides
	// from this end's own endpoint toward the peer. Nil leaves the IN side
	// on the shared Src/Dst pair, so existing callers keep their behavior.
	InSrc *net.IPNet
	InDst *net.IPNet
}

// Installer installs and removes kernel XFRM state for burrow's security
// associations. It holds no key material of its own: InstallSA hands the
// caller's KeyMaterial to the kernel and keeps no copy, and erasure of the
// material after install is the caller's duty, exactly as sa.go documents for
// the material types.
//
// Pinned netlink API surface — github.com/vishvananda/netlink v1.3.1, the
// fields this package depends on recorded verbatim so a dependency bump shows
// up as a compile break rather than silent behavior drift (owner's ruling of
// 2026-12-13 that the pinned struct definitions land with this track):
//
//	netlink.XfrmState:      Dst, Src net.IP; Proto Proto; Mode Mode; Spi int;
//	                        Reqid int; ReplayWindow int; Mark *XfrmMark;
//	                        Aead *XfrmStateAlgo; Limits XfrmStateLimits
//	                        (TimeSoft, TimeHard uint64); Encap *XfrmStateEncap;
//	                        ESN bool
//	netlink.XfrmStateAlgo:  Name string; Key []byte; ICVLen int
//	netlink.XfrmStateEncap: Type EncapType; SrcPort, DstPort int;
//	                        OriginalAddress net.IP — pinned surface for the
//	                        optional ESP-in-UDP shape this track leaves unset
//	netlink.XfrmPolicy:     Dst, Src *net.IPNet; Proto Proto; Dir Dir;
//	                        Mark *XfrmMark; Tmpls []XfrmPolicyTmpl;
//	                        Ifindex int; Ifid int
//	netlink.XfrmPolicyTmpl: Proto Proto; Mode Mode; Reqid int
//
// Handle methods used: XfrmStateAdd/XfrmStateGet/XfrmStateDel/XfrmStateList
// and XfrmPolicyAdd/XfrmPolicyDel/XfrmPolicyList. DELSA and DELPOLICY match an
// object by its full identity — family, addresses, proto, spi for an SA;
// selector, direction, mark for a policy — never by reqid, so deletion by
// ownership selector enumerates first and deletes each matched object by its
// identity. The flush methods exist on the handle but are never called: every
// deletion is selector-scoped so foreign state survives (owner's ruling of
// 2026-12-13).
type Installer struct {
	handle *netlink.Handle
}

// NewInstaller opens a netlink handle bound to the current network namespace.
// The caller must hold CAP_NET_ADMIN for the install calls to succeed; socket
// creation itself needs no privilege.
func NewInstaller() (*Installer, error) {
	h, err := netlink.NewHandle(unix.NETLINK_XFRM)
	if err != nil {
		return nil, fmt.Errorf("xfrm: open netlink handle: %w", err)
	}
	return &Installer{handle: h}, nil
}

// InstallSA installs one security association as XFRM_MSG_NEWSA: proto esp,
// mode tunnel, the RFC 4106 AEAD with its 36-octet key blob and the ICV length
// set explicitly, plus the material's reqid, mark, replay window (defaulting
// to DefaultReplayWindow when zero), and soft/hard lifetimes.
//
// The ICV length is set explicitly to 128 bits per the owner's ruling of
// 2026-12-13; relying on any kernel default is not allowed. KeyMaterial is
// caller-owned: the installer passes it to the kernel and retains nothing, but
// it does not erase the caller's slice — erasure after install stays the
// caller's duty, exactly as sa.go documents.
func (inst *Installer) InstallSA(mat SAMaterial) error {
	state, err := saFromMaterial(mat)
	if err != nil {
		return err
	}
	if err := inst.handle.XfrmStateAdd(state); err != nil {
		return fmt.Errorf("xfrm: install SA reqid %d spi %#08x: %w", mat.ReqID, mat.SPI, err)
	}
	return nil
}

// saFromMaterial is the pure encoding of SAMaterial into the netlink state the
// kernel consumes. It is split out so the encoding can be unit-tested without
// privileges: the kernel-side acceptance is witnessed separately under root.
func saFromMaterial(mat SAMaterial) (*netlink.XfrmState, error) {
	if len(mat.KeyMaterial) != espKeyMaterialSize {
		return nil, fmt.Errorf("xfrm: SA key material must be %d octets, got %d", espKeyMaterialSize, len(mat.KeyMaterial))
	}
	if mat.Direction != DirectionC2S && mat.Direction != DirectionS2C {
		return nil, fmt.Errorf("xfrm: SA direction %d outside the derived directions", mat.Direction)
	}
	window := mat.ReplayWindow
	if window == 0 {
		window = DefaultReplayWindow
	}
	return &netlink.XfrmState{
		Proto:        netlink.XFRM_PROTO_ESP,
		Mode:         netlink.XFRM_MODE_TUNNEL,
		Spi:          int(mat.SPI),
		Reqid:        mat.ReqID,
		ReplayWindow: int(window),
		Mark:         ownershipMark(mat.Mark),
		Src:          outerAddr(mat.Src),
		Dst:          outerAddr(mat.Dst),
		// Zero stays unbound: netlink serializes the XFRMA_IF_ID attribute
		// only when Ifid is non-zero, so no unset guard is needed here.
		Ifid: int(mat.Ifid),
		Aead: &netlink.XfrmStateAlgo{
			Name: espAEADName,
			Key:  mat.KeyMaterial,
			// Explicit, never defaulted: the owner's ruling of 2026-12-13
			// pins the 128-bit ICV.
			ICVLen: 128,
		},
		Limits: netlink.XfrmStateLimits{
			TimeSoft: uint64(mat.SoftLifetimeSeconds),
			TimeHard: uint64(mat.HardLifetimeSeconds),
		},
	}, nil
}

// InstallPolicy installs one peer's paired OUT and IN policies, both carrying
// the ownership mark and the xfrm-interface attach binding (owner's ruling of
// 2026-12-13). The OUT side carries the template pointing at the SA's reqid;
// the IN side is the filter — no template, the ingress transform binding is
// the data-plane track's concern.
//
// The pair installs atomically per peer: if the IN side fails after the OUT
// side went in, the OUT side is removed again so no half-installed pair is
// left behind.
func (inst *Installer) InstallPolicy(spec PolicySpec) error {
	out := &netlink.XfrmPolicy{
		Src:     spec.Src,
		Dst:     spec.Dst,
		Proto:   netlink.XFRM_PROTO_ESP,
		Dir:     netlink.XFRM_DIR_OUT,
		Mark:    ownershipMark(spec.Mark),
		Ifindex: spec.Attach.IFIndex,
		Ifid:    spec.Attach.IFID,
		Tmpls: []netlink.XfrmPolicyTmpl{
			{
				Proto: netlink.XFRM_PROTO_ESP,
				Mode:  netlink.XFRM_MODE_TUNNEL,
				Reqid: spec.ReqID,
			},
		},
	}
	// The IN side binds the peer's assigned inner address when the spec
	// carries the override; otherwise it keeps the shared pair.
	inSrc, inDst := spec.Src, spec.Dst
	if spec.InSrc != nil {
		inSrc = spec.InSrc
	}
	if spec.InDst != nil {
		inDst = spec.InDst
	}
	in := &netlink.XfrmPolicy{
		Src:     inSrc,
		Dst:     inDst,
		Proto:   netlink.XFRM_PROTO_ESP,
		Dir:     netlink.XFRM_DIR_IN,
		Mark:    ownershipMark(spec.Mark),
		Ifindex: spec.Attach.IFIndex,
		Ifid:    spec.Attach.IFID,
	}
	if err := inst.handle.XfrmPolicyAdd(out); err != nil {
		return fmt.Errorf("xfrm: install OUT policy mark %d reqid %d: %w", spec.Mark, spec.ReqID, err)
	}
	if err := inst.handle.XfrmPolicyAdd(in); err != nil {
		// Roll the OUT side back so a failed pair leaves no half state.
		_ = inst.handle.XfrmPolicyDel(out)
		return fmt.Errorf("xfrm: install IN policy mark %d: %w", spec.Mark, err)
	}
	return nil
}

// DeleteSA removes every kernel SA the selector owns: enumerate the full SAD,
// keep the objects whose reqid or mark falls inside the range, and delete each
// by its full identity. Never a flush — foreign state outside the range
// survives untouched (owner's ruling of 2026-12-13).
func (inst *Installer) DeleteSA(sel Selector) error {
	states, err := inst.handle.XfrmStateList(nl.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("xfrm: enumerate SAs for selector [%d, %d]: %w", sel.Lo, sel.Hi, err)
	}
	for i := range states {
		st := &states[i]
		if !selectorOwnsSA(sel, st) {
			continue
		}
		if err := inst.handle.XfrmStateDel(st); err != nil {
			return fmt.Errorf("xfrm: delete SA spi %#08x reqid %d: %w", st.Spi, st.Reqid, err)
		}
	}
	return nil
}

// DeletePolicy removes every kernel policy the selector owns, by the same
// enumerate-then-delete-by-identity discipline as DeleteSA.
func (inst *Installer) DeletePolicy(sel Selector) error {
	policies, err := inst.handle.XfrmPolicyList(nl.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("xfrm: enumerate policies for selector [%d, %d]: %w", sel.Lo, sel.Hi, err)
	}
	for i := range policies {
		pol := &policies[i]
		if !selectorOwnsPolicy(sel, pol) {
			continue
		}
		if err := inst.handle.XfrmPolicyDel(pol); err != nil {
			return fmt.Errorf("xfrm: delete policy dir %s mark %d: %w", pol.Dir, markValue(pol.Mark), err)
		}
	}
	return nil
}

// selectorOwnsSA reports whether an SA carries one of the selector's
// ownership tokens. Reqids and marks are unique per instance and the ranges
// are disjoint, so in a healthy system both tokens agree; the OR also catches
// a leftover object whose other token was never assigned, which a strict AND
// would leave behind forever.
func selectorOwnsSA(sel Selector, st *netlink.XfrmState) bool {
	if sel.ownsReqid(st.Reqid) {
		return true
	}
	if st.Mark != nil && sel.ownsMark(int(st.Mark.Value)) {
		return true
	}
	return false
}

// selectorOwnsPolicy reports whether a policy carries the selector's mark and,
// when it carries templates, points at least one of them at one of the
// selector's reqids. The IN filter side carries no templates, so it rides the
// mark alone.
func selectorOwnsPolicy(sel Selector, pol *netlink.XfrmPolicy) bool {
	if pol.Mark == nil || !sel.ownsMark(int(pol.Mark.Value)) {
		return false
	}
	if len(pol.Tmpls) == 0 {
		return true
	}
	for _, tmpl := range pol.Tmpls {
		if sel.ownsReqid(tmpl.Reqid) {
			return true
		}
	}
	return false
}

// markValue reads the mark value off a possibly-nil mark pointer.
func markValue(mark *netlink.XfrmMark) int {
	if mark == nil {
		return 0
	}
	return int(mark.Value)
}

// ownershipMark builds the ownership-token mark with the full 32-bit mask: the
// tokens must match exactly, and a partial mask would collide with foreign
// objects sharing the masked bits (owner's ruling of 2026-12-13). netlink
// would default a zero mask to the full one on the wire; setting it explicitly
// keeps the encoding self-documenting and the read-back exact.
func ownershipMark(mark int) *netlink.XfrmMark {
	return &netlink.XfrmMark{Value: uint32(mark), Mask: 0xffffffff}
}

// outerAddr encodes one outer address for the netlink state, returning nil
// when the Addr is unset so the SA stays address-agnostic.
func outerAddr(addr netip.Addr) net.IP {
	if !addr.IsValid() {
		return nil
	}
	if addr.Is4() {
		v4 := addr.As4()
		return net.IP(v4[:])
	}
	v6 := addr.As16()
	return net.IP(v6[:])
}
