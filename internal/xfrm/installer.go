//go:build linux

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

// Selector is the per-instance ownership range: every reqid this instance
// assigns falls inside [Lo, Hi], inclusive, and IfID scopes the range to one
// xfrm interface. Reconciliation and deletion work through this range alone
// (owner's ruling of 2026-12-13): an object is ours when its reqid falls in
// the range AND its if_id matches the selector's, so a selector widened past
// the range would reach foreign objects and delete them — the ranges stay
// disjoint per instance and are never widened at runtime.
//
// Ownership rides reqid plus if_id because kernel law forces mark-free SAs
// and policies under the xfrm-interface topology: the interface scrubs
// skb->mark to zero, so a policy match (flowi_mark & mark.m == mark.v) can
// never carry a non-zero mark value, and the SA lookup with a zero policy
// mark forces the SA's own mark value to zero as well.
type Selector struct {
	Lo int
	Hi int
	// IfID is the xfrm-interface ID the owned objects carry. Zero leaves the
	// if_id check open (test and address-agnostic selectors); production
	// selectors carry the instance's interface ID, so two instances whose
	// reqid ranges could collide still cannot reach each other's objects.
	IfID int
}

// ownsReqid reports whether reqid falls inside the selector range.
func (s Selector) ownsReqid(reqid int) bool {
	return reqid >= s.Lo && reqid <= s.Hi
}

// ownsIfid reports whether an object's if_id falls under the selector's
// interface scoping. A zero selector IfID leaves the check open.
func (s Selector) ownsIfid(ifid int) bool {
	return s.IfID == 0 || ifid == s.IfID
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
// reqids the templates point at, the outer endpoints the OUT template rides,
// and the xfrm-interface attach binding. Kernel law forces both policies
// mark-free under the xfrm-interface topology (owner's ruling of
// 2026-12-13): the interface scrubs skb->mark, so ownership rides reqid plus
// the interface ID instead of a mark token.
type PolicySpec struct {
	Src *net.IPNet
	Dst *net.IPNet
	// ReqID is the outbound SA's reqid the OUT template points at.
	ReqID int
	// InReqID is the inbound SA's reqid the IN template points at. Tunnel-mode
	// decapsulation requires an IN policy whose template matches the inbound
	// SA (proto, mode, reqid): without it the kernel rejects the reinjected
	// inner packet for carrying a non-transport security path with no matching
	// policy (owner's ruling of 2026-12-13, kernel-law verified).
	InReqID int
	// OuterLocal and OuterRemote are the outer endpoints the OUT template
	// carries. Tunnel-mode templates must resolve their SA by exact address,
	// so a template without endpoints never finds the SA and the policy falls
	// to a dummy bundle (owner's ruling of 2026-12-13, kernel-law verified).
	OuterLocal  netip.Addr
	OuterRemote netip.Addr
	Attach      AttachSpec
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
//	                        OriginalAddress net.IP — set when the material
//	                        carries encap ports; OriginalAddress stays nil,
//	                        which marshals as the unspecified address
//	netlink.XfrmPolicy:     Dst, Src *net.IPNet; Proto Proto; Dir Dir;
//	                        Mark *XfrmMark; Tmpls []XfrmPolicyTmpl;
//	                        Ifindex int; Ifid int
//	netlink.XfrmPolicyTmpl: Proto Proto; Mode Mode; Reqid int; Src, Dst net.IP
//
// The mark-free shape is kernel law, not a preference (owner's ruling of
// 2026-12-13): the xfrm interface scrubs skb->mark to zero on both the TX and
// the reinjected RX path, so a policy with a non-zero mark value could never
// match an interface flow, and the SA lookup with a zero policy mark forces
// the SA's own mark value to zero. State.Mark and Policy.Mark therefore stay
// nil, and Policy.Proto and Policy.Ifindex stay unset: netlink serializes
// them into the selector, and the selector's proto and ifindex must be zero
// to match the inner flows and the interface flows this topology carries.
//
// Handle methods used: XfrmStateAdd/XfrmStateGet/XfrmStateDel/XfrmStateList
// and XfrmPolicyAdd/XfrmPolicyDel/XfrmPolicyList. DELSA and DELPOLICY match an
// object by its full identity — family, addresses, proto, spi for an SA;
// selector, direction, if_id, and mark for a policy (the stored mark being
// the mark-free {0, 0}) — never by reqid, so deletion by ownership selector
// enumerates first and deletes each matched object by its identity. The flush
// methods exist on the handle but are never called: every deletion is
// selector-scoped so foreign state survives (owner's ruling of 2026-12-13).
type Installer struct {
	handle *netlink.Handle

	// SAReadback is the kernel's configured-field readback of one security
	// association: the AEAD algorithm name, the key blob length, the ICV length,
	// the configured replay window, and the ESN flag — all as the kernel reports
	// them on GETSA, never as this process configured them. It is a function
	// field, not an interface, so a test can inject a fake readback and prove the
	// compliance profile's kernel-observation clause is driven by what the kernel
	// returns rather than by a template. NewInstaller wires it to the real
	// configured-field readback; see saReadbackConfigured below.
	SAReadback SAReadbackFunc
}

// XfrmStateReadback is one security association's configured-field state as the
// kernel reports it on readback. The fields mirror the netlink GETSA surface:
// Algo is the AEAD algorithm name, KeyBytes the key blob length in octets,
// ICVBits the ICV truncation length in bits, ReplayWindow the configured replay
// window (NOT the kernel statistics copy, which is always zero), and ESN whether
// extended sequence numbers are enabled. These are observed values recorded
// verbatim — a caller must never assert they equal some expected shape.
type XfrmStateReadback struct {
	Algo         string
	KeyBytes     int
	ICVBits      int
	ReplayWindow int
	ESN          bool
}

// SAReadbackFunc reads one security association's configured-field state back
// from the kernel by selector, reqid, and SPI. It returns ErrStateNotFound when
// the selector does not carry the SA, matching StateGetOne's contract.
type SAReadbackFunc func(sel Selector, reqid int, spi uint32) (*XfrmStateReadback, error)

// saReadbackConfigured is the default real readback wired by NewInstaller. It
// mirrors StateGetOne's match (reqid, SPI, selector owns the ifid) but returns
// the CONFIGURED fields — algorithm name, key blob length, ICV length, replay
// window, ESN — rather than the kernel statistics copy. The replay window here
// is the configured field, which round-trips; the statistics copy is always
// zero and must not be used for the observed window.
func saReadbackConfigured(inst *Installer) SAReadbackFunc {
	return func(sel Selector, reqid int, spi uint32) (*XfrmStateReadback, error) {
		states, err := inst.handle.XfrmStateList(netlink.FAMILY_ALL)
		if err != nil {
			return nil, fmt.Errorf("xfrm: list states for readback: %w", err)
		}
		for i := range states {
			st := &states[i]
			if st.Reqid != reqid || uint32(st.Spi) != spi || !sel.ownsIfid(st.Ifid) {
				continue
			}
			out := &XfrmStateReadback{ReplayWindow: st.ReplayWindow, ESN: st.ESN}
			if st.Aead != nil {
				out.Algo = st.Aead.Name
				out.KeyBytes = len(st.Aead.Key)
				out.ICVBits = st.Aead.ICVLen
			}
			return out, nil
		}
		return nil, ErrStateNotFound
	}
}

// NewInstaller opens a netlink handle bound to the current network namespace.
// The caller must hold CAP_NET_ADMIN for the install calls to succeed; socket
// creation itself needs no privilege. It wires SAReadback to the real
// configured-field readback.
func NewInstaller() (*Installer, error) {
	h, err := netlink.NewHandle(unix.NETLINK_XFRM)
	if err != nil {
		return nil, fmt.Errorf("xfrm: open netlink handle: %w", err)
	}
	inst := &Installer{handle: h}
	inst.SAReadback = saReadbackConfigured(inst)
	return inst, nil
}

// Close releases the installer's netlink handle. The daemon calls it when its
// ESP instance stops so the handle does not linger past shutdown.
func (inst *Installer) Close() {
	if inst == nil || inst.handle == nil {
		return
	}
	inst.handle.Close()
}

// InstallSA installs one security association as XFRM_MSG_NEWSA: proto esp,
// mode tunnel, the RFC 4106 AEAD with its 36-octet key blob and the ICV length
// set explicitly, plus the material's reqid, replay window (defaulting to
// DefaultReplayWindow when zero), soft/hard lifetimes, the xfrm-interface ID,
// and — when the material carries encap ports — the espinudp encap template.
// The SA stays mark-free: kernel law forces it under the xfrm-interface
// topology (owner's ruling of 2026-12-13).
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
	if (mat.EncapSport == 0) != (mat.EncapDstPort == 0) {
		return nil, fmt.Errorf("xfrm: encap ports must both be set or both unset: sport %d dport %d", mat.EncapSport, mat.EncapDstPort)
	}
	window := mat.ReplayWindow
	if window == 0 {
		window = DefaultReplayWindow
	}
	state := &netlink.XfrmState{
		Proto:        netlink.XFRM_PROTO_ESP,
		Mode:         netlink.XFRM_MODE_TUNNEL,
		Spi:          int(mat.SPI),
		Reqid:        mat.ReqID,
		ReplayWindow: int(window),
		// Mark stays nil: kernel law forces mark-free SAs under the
		// xfrm-interface topology (owner's ruling of 2026-12-13). The
		// material's Mark field stays zero-filled by the derivation
		// contract and is never serialized.
		Src: outerAddr(mat.Src),
		Dst: outerAddr(mat.Dst),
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
	}
	// The encap template rides only when both ports are set: it tells the
	// kernel to wrap outbound ESP in UDP between them, the NAT-T shape the
	// encap socket decapsulates. OriginalAddress stays nil, which marshals as
	// the unspecified address — the shape the kernel-law probe proved.
	if mat.EncapSport != 0 && mat.EncapDstPort != 0 {
		state.Encap = &netlink.XfrmStateEncap{
			Type:    netlink.XFRM_ENCAP_ESPINUDP,
			SrcPort: int(mat.EncapSport),
			DstPort: int(mat.EncapDstPort),
		}
	}
	return state, nil
}

// InstallPolicy installs one peer's paired OUT and IN policies, both mark-free
// and carrying the xfrm-interface attach binding (owner's ruling of
// 2026-12-13). The OUT side carries the template pointing at the outbound SA's
// reqid with the outer endpoints; the IN side carries the template matching
// the inbound SA by proto, mode, and reqid — tunnel-mode decapsulation
// requires it (owner's ruling of 2026-12-13, kernel-law verified).
//
// The pair installs atomically per peer: if the IN side fails after the OUT
// side went in, the OUT side is removed again so no half-installed pair is
// left behind.
func (inst *Installer) InstallPolicy(spec PolicySpec) error {
	out := &netlink.XfrmPolicy{
		Src: spec.Src,
		Dst: spec.Dst,
		// Proto and Ifindex stay unset: netlink serializes them into the
		// selector, and the selector's proto and ifindex must be zero to
		// match the inner flows and the interface flows (owner's ruling of
		// 2026-12-13, kernel-law verified). Mark stays nil: the interface
		// scrubs skb->mark, so a marked policy can never match.
		Dir:  netlink.XFRM_DIR_OUT,
		Ifid: spec.Attach.IFID,
		Tmpls: []netlink.XfrmPolicyTmpl{
			{
				Proto: netlink.XFRM_PROTO_ESP,
				Mode:  netlink.XFRM_MODE_TUNNEL,
				Reqid: spec.ReqID,
				// Tunnel-mode templates must carry their endpoints: the SA
				// resolves by exact address, and a template without them
				// falls to a dummy bundle with zero counters (owner's
				// ruling of 2026-12-13, kernel-law verified).
				Src: outerAddr(spec.OuterLocal),
				Dst: outerAddr(spec.OuterRemote),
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
		Src:  inSrc,
		Dst:  inDst,
		Dir:  netlink.XFRM_DIR_IN,
		Ifid: spec.Attach.IFID,
		Tmpls: []netlink.XfrmPolicyTmpl{
			{
				Proto: netlink.XFRM_PROTO_ESP,
				Mode:  netlink.XFRM_MODE_TUNNEL,
				Reqid: spec.InReqID,
				// The IN template carries no endpoints: tunnel-mode decap
				// matches the inbound SA by proto, mode, and reqid alone,
				// and the address comparison dispatches on the packet
				// family with zero endpoints skipping the check (owner's
				// ruling of 2026-12-13, kernel-law verified).
			},
		},
	}
	if err := inst.handle.XfrmPolicyAdd(out); err != nil {
		return fmt.Errorf("xfrm: install OUT policy reqid %d if_id %d: %w", spec.ReqID, spec.Attach.IFID, err)
	}
	if err := inst.handle.XfrmPolicyAdd(in); err != nil {
		// Roll the OUT side back so a failed pair leaves no half state.
		_ = inst.handle.XfrmPolicyDel(out)
		return fmt.Errorf("xfrm: install IN policy reqid %d if_id %d: %w", spec.InReqID, spec.Attach.IFID, err)
	}
	return nil
}

// DeleteSA removes every kernel SA the selector owns: enumerate the full SAD,
// keep the objects whose reqid falls inside the range and whose if_id matches
// the selector's interface scoping, and delete each by its full identity.
// Never a flush — foreign state outside the range survives untouched (owner's
// ruling of 2026-12-13).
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
			return fmt.Errorf("xfrm: delete policy dir %s reqid-scoped if_id %d: %w", pol.Dir, pol.Ifid, err)
		}
	}
	return nil
}

// UpdateOutPolicy switches the outbound policy's template in place: the same
// selector, direction, and if_id stay, and the template's reqid moves to the new
// outbound SA's reqid via XFRM_MSG_UPDPOLICY. The update replaces the policy
// atomically — there is no delete-then-add window in which outbound traffic
// could egress without a matching policy (owner's ruling of 2026-12-13: no
// cleartext egress during the switch). This is the rekey lane's outbound switch; the
// inbound policy is untouched and keeps its template reqid for the grace window
// (inbound ESP decapsulation selects the SA by SPI, so both the old and the new
// inbound SAs stay acceptable while the old pair is still alive).
//
// The method reads only the outbound-side fields of the spec — Src, Dst, ReqID
// (the NEW outbound reqid the template points at), OuterLocal, OuterRemote, and
// Attach.IFID. InReqID, InSrc, and InDst are ignored: the inbound policy is a
// separate kernel object (Dir IN) and this call never touches it.
func (inst *Installer) UpdateOutPolicy(spec PolicySpec) error {
	out := &netlink.XfrmPolicy{
		Src: spec.Src,
		Dst: spec.Dst,
		// Proto and Ifindex stay unset and Mark stays nil for the same kernel
		// law reasons InstallPolicy documents: the selector's proto and ifindex
		// must be zero to match the inner flows, and the interface scrubs the
		// mark so a marked policy can never match.
		Dir:  netlink.XFRM_DIR_OUT,
		Ifid: spec.Attach.IFID,
		Tmpls: []netlink.XfrmPolicyTmpl{
			{
				Proto: netlink.XFRM_PROTO_ESP,
				Mode:  netlink.XFRM_MODE_TUNNEL,
				Reqid: spec.ReqID,
				// The template keeps its outer endpoints: the SA resolves by
				// exact address, exactly as the install-time OUT template does.
				Src: outerAddr(spec.OuterLocal),
				Dst: outerAddr(spec.OuterRemote),
			},
		},
	}
	if err := inst.handle.XfrmPolicyUpdate(out); err != nil {
		return fmt.Errorf("xfrm: update OUT policy reqid %d if_id %d: %w", spec.ReqID, spec.Attach.IFID, err)
	}
	return nil
}

// DeleteSAOne removes exactly one kernel SA — the rekey lane's targeted delete.
// A selector-scoped DeleteSA would remove BOTH the old and the new pair during
// the grace window (both reqids fall inside the selector range), so the rekey
// lane deletes the old pair by its exact identity instead. The enumeration
// mirrors DeleteSA's discipline: find the object whose reqid, spi, and if_id all
// match, then delete it by its full kernel identity. Not-found is not an error:
// the rekey lane treats a missing old SA as already gone, so the grace-end
// deletion stays idempotent best-effort, exactly as rollbackESPInstall.
func (inst *Installer) DeleteSAOne(sel Selector, reqid int, spi uint32) error {
	states, err := inst.handle.XfrmStateList(nl.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("xfrm: enumerate SAs for targeted delete reqid %d spi %#08x: %w", reqid, spi, err)
	}
	for i := range states {
		st := &states[i]
		if st.Reqid != reqid || uint32(st.Spi) != spi || !sel.ownsIfid(st.Ifid) {
			continue
		}
		if err := inst.handle.XfrmStateDel(st); err != nil {
			return fmt.Errorf("xfrm: delete SA spi %#08x reqid %d: %w", st.Spi, st.Reqid, err)
		}
		return nil
	}
	return nil
}

// selectorOwnsSA reports whether an SA carries the selector's ownership tokens:
// its reqid inside the range AND its if_id under the selector's interface
// scoping. Reqids are unique per instance and the ranges are disjoint, and
// each instance's objects carry that instance's interface ID, so the AND is
// exact: a foreign SA whose reqid happens to fall inside the range but carries
// a different if_id survives untouched.
func selectorOwnsSA(sel Selector, st *netlink.XfrmState) bool {
	return sel.ownsReqid(st.Reqid) && sel.ownsIfid(st.Ifid)
}

// selectorOwnsPolicy reports whether a policy carries the selector's interface
// scoping and points at least one of its templates at one of the selector's
// reqids. Both installed policy sides always carry a template (the OUT side
// points at the outbound SA, the IN side at the inbound SA), so a policy with
// no templates is foreign by construction.
func selectorOwnsPolicy(sel Selector, pol *netlink.XfrmPolicy) bool {
	if !sel.ownsIfid(pol.Ifid) {
		return false
	}
	for _, tmpl := range pol.Tmpls {
		if sel.ownsReqid(tmpl.Reqid) {
			return true
		}
	}
	return false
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
