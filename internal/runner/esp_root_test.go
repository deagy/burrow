//go:build linux

package runner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"testing"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
)

// espSkipOrFatalOnRootAxis gates every prerequisite that stops the root-axis
// witness: an honest skip naming the reason when the axis is optional, a
// failure when BURROW_REQUIRE_ROOT=1 asked for the axis to run. The runner
// package's rootAxisEnv/requireRootRequested drive it (the twin of the xfrm
// package's helper).
func espSkipOrFatalOnRootAxis(t *testing.T, reason string) {
	t.Helper()
	if requireRootRequested() {
		t.Fatalf("%s=1 but the root axis could not run: %s", rootAxisEnv, reason)
	}
	t.Skipf("root axis unavailable: %s", reason)
}

// espRootKey is a non-secret 36-octet blob for the root-axis installs: the
// kernel validates the width and the AEAD resolution, not the key values. The
// exchange derives real keys from its own seed; this one seeds only the
// foreign SA that witnesses selector isolation.
func espRootKey() []byte {
	key := make([]byte, 36)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// TestESPKeyingExchangeRootWitness runs the full keying exchange against the
// real kernel XFRM plane in two dedicated namespaces — one per end — joined by
// a veth pair: a client-role end and a server-role end, each with its own real
// installer and its own ownership range, exchanging announce/confirm records
// over a TCP pair on loopback. It reads both ends back through the
// selector-filtered lists — the SPIs, the RFC 4106 AEAD shape, the ownership
// tokens, the if_id bindings, and the IN policies bound to the peer's assigned
// inner address only — then tears both sessions down and witnesses that a
// foreign SA outside both ranges survives.
//
// Two namespaces, not one: the kernel's NEWSA dedup rule (family+spi+proto+
// daddr with mark compatibility) makes the mirrored SA pair of the two ends —
// the client's outbound and the server's inbound share the same outer tuple
// and SPI — collide inside a single namespace, and the mark-free shape kernel
// law forces under the xfrm-interface topology cannot distinguish them. Each
// end therefore lives in its own namespace, mirroring the real two-host
// deployment.
//
// The pair is TCP, not net.Pipe: net.Pipe is synchronous and unbuffered, so
// two send-first exchanges would deadlock on it (each write blocks until the
// peer reads, and each side reads only after it writes). TCP buffers both
// writes, so the send-first ordering the exchange documents works as written.
func TestESPKeyingExchangeRootWitness(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "kernel XFRM installs need root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	rndA := make([]byte, 4)
	rndB := make([]byte, 4)
	if _, err := rand.Read(rndA); err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "naming the namespaces")
	}
	if _, err := rand.Read(rndB); err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "naming the namespaces")
	}
	nameA := "burrow-esp-a-" + hex.EncodeToString(rndA)
	nameB := "burrow-esp-b-" + hex.EncodeToString(rndB)
	// NewNamed unshares the calling thread into the new namespace, so each
	// creation is followed by a return to the original namespace: the two
	// namespaces end up siblings of the original, not nested.
	nsA, err := netns.NewNamed(nameA)
	if err != nil {
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "creating the client namespace")
	}
	if err := netns.Set(origNS); err != nil {
		_ = netns.DeleteNamed(nameA)
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "leaving the client namespace")
	}
	nsB, err := netns.NewNamed(nameB)
	if err != nil {
		_ = netns.DeleteNamed(nameA)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "creating the server namespace")
	}
	if err := netns.Set(origNS); err != nil {
		_ = netns.DeleteNamed(nameA)
		_ = netns.DeleteNamed(nameB)
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "leaving the server namespace")
	}
	t.Cleanup(func() {
		_ = nsA.Close()
		_ = nsB.Close()
		_ = netns.DeleteNamed(nameA)
		_ = netns.DeleteNamed(nameB)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
	})

	// A veth pair joins the two namespaces: created in the original
	// namespace, then each end moved into its own.
	hOrig, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, "opening the netlink handle")
	}
	defer hOrig.Close()
	vaName := "bva" + hex.EncodeToString(rndA)
	vbName := "bvb" + hex.EncodeToString(rndB)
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
	if err := hOrig.LinkSetNsFd(va, int(nsA)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the first veth end: %v", err))
	}
	vb, err := hOrig.LinkByName(vbName)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("resolving the second veth end: %v", err))
	}
	if err := hOrig.LinkSetNsFd(vb, int(nsB)); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("moving the second veth end: %v", err))
	}

	// Each end is prepared inside its own namespace: address its veth end,
	// bring it up, and open the installer — the installer's netlink handle
	// binds to the namespace current at construction, so every install,
	// enumeration, and deletion that follows goes to that end's namespace.
	type espEndSpec struct {
		ns   netns.NsHandle
		link string
		ip   string
	}
	type espEndResult struct {
		h    *netlink.Handle
		inst *xfrm.Installer
		err  error
	}
	ends := []espEndSpec{
		{ns: nsA, link: vaName, ip: "10.98.0.1"},
		{ns: nsB, link: vbName, ip: "10.98.0.2"},
	}
	endResults := make([]espEndResult, len(ends))
	var wg sync.WaitGroup
	for i, e := range ends {
		wg.Add(1)
		go func(i int, e espEndSpec) {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			// A thread returned to the pool while still inside a test
			// namespace — one this test then deletes — keeps serving
			// socket calls from that (dead) namespace and poisons every
			// later test scheduled on it. Restore before unlocking.
			defer func() { _ = netns.Set(origNS) }()
			if err := netns.Set(e.ns); err != nil {
				endResults[i] = espEndResult{err: fmt.Errorf("entering the namespace: %w", err)}
				return
			}
			h, err := netlink.NewHandle()
			if err != nil {
				endResults[i] = espEndResult{err: fmt.Errorf("opening the netlink handle: %w", err)}
				return
			}
			link, err := h.LinkByName(e.link)
			if err != nil {
				h.Close()
				endResults[i] = espEndResult{err: fmt.Errorf("finding the veth end: %w", err)}
				return
			}
			addr := &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(e.ip), Mask: net.CIDRMask(24, 32)}}
			if err := h.AddrAdd(link, addr); err != nil {
				h.Close()
				endResults[i] = espEndResult{err: fmt.Errorf("addressing the veth end: %w", err)}
				return
			}
			if err := h.LinkSetUp(link); err != nil {
				h.Close()
				endResults[i] = espEndResult{err: fmt.Errorf("bringing the veth end up: %w", err)}
				return
			}
			inst, err := xfrm.NewInstaller()
			if err != nil {
				h.Close()
				endResults[i] = espEndResult{err: fmt.Errorf("opening the installer: %w", err)}
				return
			}
			endResults[i] = espEndResult{h: h, inst: inst}
		}(i, e)
	}
	wg.Wait()
	for i, r := range endResults {
		if r.err != nil {
			espSkipOrFatalOnRootAxis(t, fmt.Sprintf("preparing end %d: %v", i, r.err))
		}
		defer r.h.Close()
	}
	clientEnd := endResults[0]
	serverEnd := endResults[1]

	// The foreign SA is seeded on the server end and sits outside both
	// ownership ranges: both teardowns must leave it untouched.
	foreign := xfrm.SAMaterial{
		SPI:                 0x99990001,
		Direction:           xfrm.DirectionC2S,
		KeyMaterial:         espRootKey(),
		ReqID:               900,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
	}
	if err := serverEnd.inst.InstallSA(foreign); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("seeding the foreign SA: %v", err))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("listening on loopback: %v", err))
	}
	defer func() { _ = ln.Close() }()
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("dialing loopback: %v", err))
	}
	defer func() { _ = clientConn.Close() }()
	serverConn, err := ln.Accept()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("accepting loopback: %v", err))
	}
	defer func() { _ = serverConn.Close() }()

	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	attach := xfrm.AttachSpec{IFIndex: 7, IFID: 42}
	clientSpec := ESPSessionSpec{
		Role:                ESPRoleClient,
		EpochSeed:           seed,
		Epoch:               7,
		OuterLocal:          netip.MustParseAddr("10.98.0.1"),
		OuterRemote:         netip.MustParseAddr("10.98.0.2"),
		ClientInnerV4:       netip.MustParseAddr("10.98.1.1"),
		ServerInnerV4:       netip.MustParseAddr("10.98.1.2"),
		Attach:              attach,
		Selector:            xfrm.Selector{Lo: 100, Hi: 150},
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Conn:                clientConn,
		Installer:           clientEnd.inst,
	}
	serverSpec := ESPSessionSpec{
		Role:                ESPRoleServer,
		EpochSeed:           seed,
		Epoch:               7,
		OuterLocal:          netip.MustParseAddr("10.98.0.2"),
		OuterRemote:         netip.MustParseAddr("10.98.0.1"),
		ClientInnerV4:       netip.MustParseAddr("10.98.1.1"),
		ServerInnerV4:       netip.MustParseAddr("10.98.1.2"),
		Attach:              attach,
		Selector:            xfrm.Selector{Lo: 200, Hi: 250},
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Conn:                serverConn,
		Installer:           serverEnd.inst,
	}

	type result struct {
		sess *ESPSession
		err  error
	}
	clientDone := make(chan result, 1)
	serverDone := make(chan result, 1)
	go func() {
		sess, err := RunESPSession(context.Background(), clientSpec)
		clientDone <- result{sess, err}
	}()
	go func() {
		sess, err := RunESPSession(context.Background(), serverSpec)
		serverDone <- result{sess, err}
	}()
	clientRes := <-clientDone
	serverRes := <-serverDone
	if clientRes.err != nil {
		t.Fatalf("client exchange: %v", clientRes.err)
	}
	if serverRes.err != nil {
		t.Fatalf("server exchange: %v", serverRes.err)
	}

	// The two ends must have exchanged the same SPIs in opposite order: each
	// end's peer SPI is the other end's own SPI.
	if clientRes.sess.PeerSPI != serverRes.sess.OwnSPI {
		t.Errorf("client peer SPI = %#08x, want the server's own SPI %#08x", clientRes.sess.PeerSPI, serverRes.sess.OwnSPI)
	}
	if serverRes.sess.PeerSPI != clientRes.sess.OwnSPI {
		t.Errorf("server peer SPI = %#08x, want the client's own SPI %#08x", serverRes.sess.PeerSPI, clientRes.sess.OwnSPI)
	}

	espWitnessReadback(t, clientEnd.inst, clientSpec.Selector, clientRes.sess, "10.98.0.1", "10.98.0.2", "10.98.1.1", "10.98.1.2", 42)
	espWitnessReadback(t, serverEnd.inst, serverSpec.Selector, serverRes.sess, "10.98.0.2", "10.98.0.1", "10.98.1.2", "10.98.1.1", 42)

	// The foreign SA survives the exchange: it sits outside both ranges.
	espWitnessForeignSurvives(t, serverEnd.h)

	if err := clientRes.sess.Teardown(); err != nil {
		t.Fatalf("client teardown: %v", err)
	}
	if err := serverRes.sess.Teardown(); err != nil {
		t.Fatalf("server teardown: %v", err)
	}
	sasA, err := clientEnd.inst.ListSAs(clientSpec.Selector)
	if err != nil {
		t.Fatalf("list client SAs after teardown: %v", err)
	}
	if len(sasA) != 0 {
		t.Errorf("client SAD after teardown = %d SAs, want 0", len(sasA))
	}
	polsA, err := clientEnd.inst.ListPolicies(clientSpec.Selector)
	if err != nil {
		t.Fatalf("list client policies after teardown: %v", err)
	}
	if len(polsA) != 0 {
		t.Errorf("client policy table after teardown = %d policies, want 0", len(polsA))
	}
	sasB, err := serverEnd.inst.ListSAs(serverSpec.Selector)
	if err != nil {
		t.Fatalf("list server SAs after teardown: %v", err)
	}
	if len(sasB) != 0 {
		t.Errorf("server SAD after teardown = %d SAs, want 0", len(sasB))
	}
	polsB, err := serverEnd.inst.ListPolicies(serverSpec.Selector)
	if err != nil {
		t.Fatalf("list server policies after teardown: %v", err)
	}
	if len(polsB) != 0 {
		t.Errorf("server policy table after teardown = %d policies, want 0", len(polsB))
	}
	// The foreign SA survives both teardowns: deletion is by selector only,
	// never a flush (owner's ruling of 2026-12-13).
	espWitnessForeignSurvives(t, serverEnd.h)
}

// espWitnessReadback reads one end back through the selector-filtered lists:
// two SAs (the outbound on the own SPI with the own outer pair, the inbound on
// the peer SPI with the pair swapped), the RFC 4106 AEAD shape with the
// explicit 128-bit ICV and the if_id binding, the mark-free shape kernel law
// forces under the xfrm-interface topology, and the policy pair whose OUT side
// rides the template to the outbound SA with its outer endpoints and whose IN
// side matches the inbound SA by reqid (the spoof/isolation ruling).
func espWitnessReadback(t *testing.T, inst *xfrm.Installer, sel xfrm.Selector, sess *ESPSession, outSrc, outDst, ownInner, peerInner string, wantIfID int) {
	t.Helper()
	states, err := inst.ListSAs(sel)
	if err != nil {
		t.Fatalf("list SAs for selector [%d, %d]: %v", sel.Lo, sel.Hi, err)
	}
	if len(states) != 2 {
		t.Fatalf("SAD under selector [%d, %d] = %d SAs, want 2 (outbound and inbound)", sel.Lo, sel.Hi, len(states))
	}
	spiSeen := map[uint32]bool{}
	for _, st := range states {
		spiSeen[uint32(st.Spi)] = true
		if st.Aead == nil {
			t.Errorf("SA spi %#08x carries no AEAD", st.Spi)
			continue
		}
		if st.Aead.Name != "rfc4106(gcm(aes))" {
			t.Errorf("SA spi %#08x AEAD = %q, want rfc4106(gcm(aes))", st.Spi, st.Aead.Name)
		}
		if len(st.Aead.Key) != 36 {
			t.Errorf("SA spi %#08x key width = %d octets, want 36", st.Spi, len(st.Aead.Key))
		}
		if st.Aead.ICVLen != 128 {
			t.Errorf("SA spi %#08x ICV = %d bits, want 128 (explicit)", st.Spi, st.Aead.ICVLen)
		}
		if st.ReplayWindow != int(xfrm.DefaultReplayWindow) {
			t.Errorf("SA spi %#08x replay window = %d, want %d", st.Spi, st.ReplayWindow, xfrm.DefaultReplayWindow)
		}
		if st.Ifid != wantIfID {
			t.Errorf("SA spi %#08x if_id = %d, want %d", st.Spi, st.Ifid, wantIfID)
		}
		// Mark-free shape: kernel law forces it under the xfrm-interface
		// topology, so the read-back SA carries no mark.
		if st.Mark != nil {
			t.Errorf("SA spi %#08x Mark = %v, want nil (mark-free shape, kernel law)", st.Spi, st.Mark)
		}
		// The reqid is the ownership token: outbound on sel.Lo, inbound on
		// sel.Lo+1.
		if st.Reqid != sel.Lo && st.Reqid != sel.Lo+1 {
			t.Errorf("SA spi %#08x reqid = %d, want %d or %d", st.Spi, st.Reqid, sel.Lo, sel.Lo+1)
		}
	}
	if !spiSeen[sess.OwnSPI] || !spiSeen[sess.PeerSPI] {
		t.Errorf("SAD SPIs = %v, want exactly %#08x (own) and %#08x (peer)", states, sess.OwnSPI, sess.PeerSPI)
	}

	policies, err := inst.ListPolicies(sel)
	if err != nil {
		t.Fatalf("list policies for selector [%d, %d]: %v", sel.Lo, sel.Hi, err)
	}
	if len(policies) != 2 {
		t.Fatalf("policy table under selector [%d, %d] = %d policies, want 2 (the OUT and IN sides)", sel.Lo, sel.Hi, len(policies))
	}
	for _, pol := range policies {
		// Mark-free shape: kernel law forces it under the xfrm-interface
		// topology.
		if pol.Mark != nil {
			t.Errorf("policy mark = %v, want nil (mark-free shape, kernel law)", pol.Mark)
		}
		if pol.Ifid != wantIfID {
			t.Errorf("policy if_id = %d, want %d", pol.Ifid, wantIfID)
		}
		// The selector ifindex stays unset: netlink serializes it into the
		// selector, and the selector's ifindex must be zero to match the
		// interface flows (owner's ruling of 2026-12-13, kernel-law
		// verified).
		if pol.Ifindex != 0 {
			t.Errorf("policy Ifindex = %d, want 0 (unset selector ifindex, kernel law)", pol.Ifindex)
		}
		if len(pol.Tmpls) != 1 {
			t.Fatalf("policy carries %d templates, want exactly 1 (the OUT and IN sides each ride one)", len(pol.Tmpls))
		}
		tmpl := pol.Tmpls[0]
		if tmpl.Proto != netlink.XFRM_PROTO_ESP || tmpl.Mode != netlink.XFRM_MODE_TUNNEL {
			t.Errorf("template = %+v, want ESP in tunnel mode", tmpl)
		}
		switch tmpl.Reqid {
		case sel.Lo:
			// The OUT side rides the template to the outbound SA and
			// carries its outer endpoints: tunnel-mode templates resolve
			// their SA by exact address.
			if !tmpl.Src.Equal(net.ParseIP(outSrc)) || !tmpl.Dst.Equal(net.ParseIP(outDst)) {
				t.Errorf("OUT template endpoints = %v -> %v, want %v -> %v", tmpl.Src, tmpl.Dst, outSrc, outDst)
			}
			if pol.Src == nil || pol.Src.String() != ownInner+"/32" {
				t.Errorf("OUT src = %v, want %s/32 (this end's own inner endpoint)", pol.Src, ownInner)
			}
			if pol.Dst == nil || pol.Dst.String() != peerInner+"/32" {
				t.Errorf("OUT dst = %v, want %s/32 (the peer's inner endpoint)", pol.Dst, peerInner)
			}
		case sel.Lo + 1:
			// The IN side matches the inbound SA by reqid with no
			// endpoints and binds the peer's assigned inner address only.
			if pol.Src == nil || pol.Src.String() != peerInner+"/32" {
				t.Errorf("IN src = %v, want the peer's assigned address only: %s/32", pol.Src, peerInner)
			}
			if pol.Dst == nil || pol.Dst.String() != ownInner+"/32" {
				t.Errorf("IN dst = %v, want %s/32 (this end's own inner endpoint)", pol.Dst, ownInner)
			}
		default:
			t.Errorf("template reqid = %d, want %d (OUT) or %d (IN)", tmpl.Reqid, sel.Lo, sel.Lo+1)
		}
	}
}

// espWitnessForeignSurvives proves the foreign SA (reqid 900, outside both
// ownership ranges) is still in the SAD: deletion by selector leaves foreign
// state untouched.
func espWitnessForeignSurvives(t *testing.T, h *netlink.Handle) {
	t.Helper()
	states, err := h.XfrmStateList(nl.FAMILY_ALL)
	if err != nil {
		t.Fatalf("enumerate SAD: %v", err)
	}
	found := false
	for _, st := range states {
		if st.Reqid == 900 {
			found = true
		}
	}
	if !found {
		t.Error("foreign SA (reqid 900) did not survive: selector-scoped deletion must leave it untouched")
	}
}
