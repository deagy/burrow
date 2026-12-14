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
// real kernel XFRM plane inside a dedicated namespace: a client-role end and a
// server-role end, each with its own real installer and its own ownership
// range, exchanging announce/confirm records over a TCP pair on loopback. It
// reads both ends back through the selector-filtered lists — the SPIs, the
// RFC 4106 AEAD shape, the ownership tokens, the if_id bindings, and the IN
// policies bound to the peer's assigned inner address only — then tears both
// sessions down and witnesses that a foreign SA outside both ranges survives.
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
	rnd := make([]byte, 4)
	if _, err := rand.Read(rnd); err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "naming the namespace")
	}
	name := "burrow-esp-" + hex.EncodeToString(rnd)
	ns, err := netns.NewNamed(name)
	if err != nil {
		netns.Set(origNS)
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "creating the namespace")
	}
	t.Cleanup(func() {
		ns.Close()
		netns.DeleteNamed(name)
		netns.Set(origNS)
		runtime.UnlockOSThread()
	})
	if err := netns.Set(ns); err != nil {
		espSkipOrFatalOnRootAxis(t, "entering the namespace")
	}

	// One handle covers the route family (loopback) and the XFRM family (the
	// foreign SA seed and the full enumeration below): NewHandle with no
	// families opens every family the netlink package supports.
	h, err := netlink.NewHandle()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, "opening the netlink handle in the namespace")
	}
	defer h.Close()

	lo, err := h.LinkByName("lo")
	if err != nil {
		espSkipOrFatalOnRootAxis(t, "finding loopback in the namespace")
	}
	if err := h.LinkSetUp(lo); err != nil {
		espSkipOrFatalOnRootAxis(t, "bringing loopback up")
	}

	clientInst, err := xfrm.NewInstaller()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the client installer: %v", err))
	}
	serverInst, err := xfrm.NewInstaller()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the server installer: %v", err))
	}

	// The foreign SA is seeded before the exchange and sits outside both
	// ownership ranges: both teardowns must leave it untouched.
	foreign := xfrm.SAMaterial{
		SPI:                 0x99990001,
		Direction:           xfrm.DirectionC2S,
		KeyMaterial:         espRootKey(),
		ReqID:               900,
		Mark:                901,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
	}
	if err := clientInst.InstallSA(foreign); err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("seeding the foreign SA: %v", err))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("listening on loopback: %v", err))
	}
	defer ln.Close()
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("dialing loopback: %v", err))
	}
	defer clientConn.Close()
	serverConn, err := ln.Accept()
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("accepting loopback: %v", err))
	}
	defer serverConn.Close()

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
		MarkBase:            100,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Conn:                clientConn,
		Installer:           clientInst,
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
		MarkBase:            200,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Conn:                serverConn,
		Installer:           serverInst,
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

	espWitnessReadback(t, clientInst, clientSpec.Selector, clientRes.sess, "10.98.0.1", "10.98.0.2", "10.98.1.1", "10.98.1.2")
	espWitnessReadback(t, serverInst, serverSpec.Selector, serverRes.sess, "10.98.0.2", "10.98.0.1", "10.98.1.2", "10.98.1.1")

	// The foreign SA survives the exchange: it sits outside both ranges.
	espWitnessForeignSurvives(t, h)

	if err := clientRes.sess.Teardown(); err != nil {
		t.Fatalf("client teardown: %v", err)
	}
	if err := serverRes.sess.Teardown(); err != nil {
		t.Fatalf("server teardown: %v", err)
	}
	sasA, err := clientInst.ListSAs(clientSpec.Selector)
	if err != nil {
		t.Fatalf("list client SAs after teardown: %v", err)
	}
	if len(sasA) != 0 {
		t.Errorf("client SAD after teardown = %d SAs, want 0", len(sasA))
	}
	polsA, err := clientInst.ListPolicies(clientSpec.Selector)
	if err != nil {
		t.Fatalf("list client policies after teardown: %v", err)
	}
	if len(polsA) != 0 {
		t.Errorf("client policy table after teardown = %d policies, want 0", len(polsA))
	}
	sasB, err := serverInst.ListSAs(serverSpec.Selector)
	if err != nil {
		t.Fatalf("list server SAs after teardown: %v", err)
	}
	if len(sasB) != 0 {
		t.Errorf("server SAD after teardown = %d SAs, want 0", len(sasB))
	}
	polsB, err := serverInst.ListPolicies(serverSpec.Selector)
	if err != nil {
		t.Fatalf("list server policies after teardown: %v", err)
	}
	if len(polsB) != 0 {
		t.Errorf("server policy table after teardown = %d policies, want 0", len(polsB))
	}
	// The foreign SA survives both teardowns: deletion is by selector only,
	// never a flush (owner's ruling of 2026-12-13).
	espWitnessForeignSurvives(t, h)
}

// espWitnessReadback reads one end back through the selector-filtered lists:
// two SAs (the outbound on the own SPI with the own outer pair, the inbound on
// the peer SPI with the pair swapped), the RFC 4106 AEAD shape with the
// explicit 128-bit ICV and the if_id binding, the ownership tokens, and the
// policy pair whose IN side binds the peer's assigned inner address only (the
// spoof/isolation ruling).
func espWitnessReadback(t *testing.T, inst *xfrm.Installer, sel xfrm.Selector, sess *ESPSession, outSrc, outDst, ownInner, peerInner string) {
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
		if st.Ifid != 42 {
			t.Errorf("SA spi %#08x if_id = %d, want 42", st.Spi, st.Ifid)
		}
		if st.Mark == nil || st.Mark.Value != uint32(sess.Mark+(st.Reqid-sel.Lo)) {
			t.Errorf("SA spi %#08x reqid/mark = %d/%v, want the ownership tokens", st.Spi, st.Reqid, st.Mark)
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
		if pol.Mark == nil || pol.Mark.Value != uint32(sess.Mark+2) {
			t.Errorf("policy mark = %v, want the policy-pair token %d", pol.Mark, sess.Mark+2)
		}
		if pol.Ifid != 42 || pol.Ifindex != 7 {
			t.Errorf("policy if_id/ifindex = %d/%d, want 42/7", pol.Ifid, pol.Ifindex)
		}
		if len(pol.Tmpls) == 1 {
			// The OUT side rides the template to the outbound SA.
			if pol.Tmpls[0].Proto != netlink.XFRM_PROTO_ESP || pol.Tmpls[0].Mode != netlink.XFRM_MODE_TUNNEL {
				t.Errorf("OUT template = %+v, want ESP in tunnel mode", pol.Tmpls[0])
			}
			if pol.Tmpls[0].Reqid != sel.Lo {
				t.Errorf("OUT template reqid = %d, want %d (the outbound SA)", pol.Tmpls[0].Reqid, sel.Lo)
			}
			if pol.Src == nil || pol.Src.String() != ownInner+"/32" {
				t.Errorf("OUT src = %v, want %s/32 (this end's own inner endpoint)", pol.Src, ownInner)
			}
			if pol.Dst == nil || pol.Dst.String() != peerInner+"/32" {
				t.Errorf("OUT dst = %v, want %s/32 (the peer's inner endpoint)", pol.Dst, peerInner)
			}
		} else if len(pol.Tmpls) == 0 {
			// The IN side binds the peer's assigned inner address only.
			if pol.Src == nil || pol.Src.String() != peerInner+"/32" {
				t.Errorf("IN src = %v, want the peer's assigned address only: %s/32", pol.Src, peerInner)
			}
			if pol.Dst == nil || pol.Dst.String() != ownInner+"/32" {
				t.Errorf("IN dst = %v, want %s/32 (this end's own inner endpoint)", pol.Dst, ownInner)
			}
		} else {
			t.Errorf("policy carries %d templates, want the OUT side's one or the IN side's none", len(pol.Tmpls))
		}
	}
}

// espWitnessForeignSurvives proves the foreign SA (reqid 900, mark 901,
// outside both ownership ranges) is still in the SAD: deletion by selector
// leaves foreign state untouched.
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
