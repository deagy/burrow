package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// fakeESPInstaller records what the exchange installed and deleted, and can
// refuse a chosen install call to witness the rollback path. The recorded key
// material is a copy: the exchange erases its own slices after install, so a
// recording that shared them would read zeros after the run.
type fakeESPInstaller struct {
	// mu guards the recorded state: the rekey gating test reads the fake from
	// another goroutine while the exchange is parked mid-run.
	mu                sync.Mutex
	sas               []xfrm.SAMaterial
	policies          []recordedPolicy
	deleteSACalls     int
	deletePolicyCalls int
	// outUpdates records the reqid of each UpdateOutPolicy call in order, so a
	// test can witness that the OUT policy template never moved before the
	// peer's confirm arrived.
	outUpdates []int
	// saOneDeletes records each targeted DeleteSAOne identity (reqid + spi).
	saOneDeletes []recordedSAOneDelete
	// stateStats programs the cumulative counters StateGetOne/StateGetOwned
	// report, keyed by reqid. Tests pre-program it to witness the stats-loss
	// mitigation: the read-back before a delete returns these counters.
	stateStats map[int]xfrm.SAStats
	// stateReadErr injects a read fault into StateGetOne/StateGetOwned, so a
	// reconcile or record site can be witnessed under a kernel read fault.
	stateReadErr error
	// stateGetOneCalls and stateGetOwnedCalls count the read-back calls, so a
	// test can witness that the counters were read before the delete.
	stateGetOneCalls   int
	stateGetOwnedCalls int
	// failAt is the 1-based install call that refuses: SA calls first, then
	// policy calls, then OUT-policy updates. Zero means every install succeeds.
	failAt int
	calls  int
}

// recordedSAOneDelete is one targeted deletion: the exact SA identity
// (reqid + spi) the rekey lane removed.
type recordedSAOneDelete struct {
	reqid int
	spi   uint32
}

// recordedPolicy is one side of an installed policy pair. The seam installs
// the OUT and IN sides together, so the fake records both sides from a single
// InstallPolicy call: the test then witnesses the pair's two policies by name.
// The recorded src/dst are the EFFECTIVE per-side selectors, mirroring the
// real installer: the IN side takes the InSrc/InDst overrides when set.
type recordedPolicy struct {
	spec xfrm.PolicySpec
	dir  string
	src  *net.IPNet
	dst  *net.IPNet
}

func (f *fakeESPInstaller) InstallSA(mat xfrm.SAMaterial) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.failAt != 0 && f.calls == f.failAt {
		return errors.New("fake: install refused")
	}
	rec := mat
	rec.KeyMaterial = append([]byte(nil), mat.KeyMaterial...)
	f.sas = append(f.sas, rec)
	return nil
}

func (f *fakeESPInstaller) InstallPolicy(spec xfrm.PolicySpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.failAt != 0 && f.calls == f.failAt {
		return errors.New("fake: install refused")
	}
	f.policies = append(f.policies, recordedPolicy{spec: spec, dir: "OUT", src: spec.Src, dst: spec.Dst})
	inSrc, inDst := spec.Src, spec.Dst
	if spec.InSrc != nil {
		inSrc = spec.InSrc
	}
	if spec.InDst != nil {
		inDst = spec.InDst
	}
	f.policies = append(f.policies, recordedPolicy{spec: spec, dir: "IN", src: inSrc, dst: inDst})
	return nil
}

func (f *fakeESPInstaller) DeleteSA(sel xfrm.Selector) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteSACalls++
	return nil
}

func (f *fakeESPInstaller) DeletePolicy(sel xfrm.Selector) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletePolicyCalls++
	return nil
}

// UpdateOutPolicy records the reqid of the OUT-template switch. It honors
// failAt like the other install calls, so a refusal can be injected in call
// order. The initial exchange never calls it, so existing tests are unaffected.
func (f *fakeESPInstaller) UpdateOutPolicy(spec xfrm.PolicySpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.failAt != 0 && f.calls == f.failAt {
		return errors.New("fake: update refused")
	}
	f.outUpdates = append(f.outUpdates, spec.ReqID)
	return nil
}

// DeleteSAOne records the exact identity the rekey lane deleted. Deletions are
// best-effort in production, so the fake always succeeds; failure injection is
// confined to installs.
func (f *fakeESPInstaller) DeleteSAOne(sel xfrm.Selector, reqid int, spi uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saOneDeletes = append(f.saOneDeletes, recordedSAOneDelete{reqid: reqid, spi: spi})
	return nil
}

// StateGetOne is the fake read-back: an identity whose counters were programmed
// in stateStats returns them; anything else is not found (ErrStateNotFound),
// mirroring the kernel's enumerate-and-match discipline. stateReadErr injects a
// read fault for reconcile witnesses.
func (f *fakeESPInstaller) StateGetOne(sel xfrm.Selector, reqid int, spi uint32) (xfrm.SAStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stateGetOneCalls++
	if f.stateReadErr != nil {
		return xfrm.SAStats{}, f.stateReadErr
	}
	st, ok := f.stateStats[reqid]
	if !ok || st.SPI != spi {
		return xfrm.SAStats{}, xfrm.ErrStateNotFound
	}
	return st, nil
}

// StateGetOwned returns every programmed SA's counters, in map order (tests
// must not depend on the order). Used to witness the teardown stats site.
func (f *fakeESPInstaller) StateGetOwned(sel xfrm.Selector) ([]xfrm.SAStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stateGetOwnedCalls++
	if f.stateReadErr != nil {
		return nil, f.stateReadErr
	}
	out := make([]xfrm.SAStats, 0, len(f.stateStats))
	for _, st := range f.stateStats {
		out = append(out, st)
	}
	return out, nil
}

// espPeer runs the peer side of one exchange on the other end of a pipe: it
// reads the local announce, writes its own announce with the given kind and
// SPI, then — when readConfirm — reads the local confirm and writes its own
// confirm back, so both sides send first on the confirm pair too. The confirm
// read is bounded: a mutation that drops the confirm step in production leaves
// the peer parked forever, and the deadline turns that hang into a named
// failure instead of a test timeout.
func espPeer(t *testing.T, other net.Conn, announceSPI uint32, announceKind byte, readConfirm bool) <-chan error {
	t.Helper()
	out := make(chan error, 1)
	go func() {
		var buf [tunnel.ESPKeyLen]byte
		if _, err := io.ReadFull(other, buf[:]); err != nil {
			out <- fmt.Errorf("peer read announce: %w", err)
			return
		}
		rec := tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: announceKind, SPI: announceSPI}
		b, err := tunnel.EncodeESPKeyRecord(rec)
		if err != nil {
			out <- err
			return
		}
		if _, err := other.Write(b); err != nil {
			out <- fmt.Errorf("peer write announce: %w", err)
			return
		}
		if !readConfirm {
			out <- nil
			return
		}
		confirmRead := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(other, buf[:])
			confirmRead <- err
		}()
		select {
		case err := <-confirmRead:
			if err != nil {
				out <- fmt.Errorf("peer read confirm: %w", err)
				return
			}
		case <-time.After(2 * time.Second):
			out <- errors.New("peer never saw the confirm")
			return
		}
		// The peer's own confirm goes out only after it has seen the local
		// one: both sides send first on every record pair. The write is
		// deadline-bounded like the read: net.Pipe blocks a write until a
		// reader takes it, so an exchange that never reads the confirm would
		// hang this goroutine forever instead of failing by name.
		c, err := tunnel.EncodeESPKeyRecord(tunnel.ESPKeyRecord{
			Version: tunnel.ESPKeyVersion,
			Kind:    tunnel.ESPKeyKindConfirm,
			SPI:     announceSPI,
		})
		if err != nil {
			out <- err
			return
		}
		confirmWrite := make(chan error, 1)
		go func() {
			_, err := other.Write(c)
			confirmWrite <- err
		}()
		select {
		case err := <-confirmWrite:
			if err != nil {
				out <- fmt.Errorf("peer write confirm: %w", err)
				return
			}
		case <-time.After(2 * time.Second):
			out <- errors.New("peer's confirm write never landed")
			return
		}
		out <- nil
	}()
	return out
}

// espTestSpec is the shared spec for the unit tests: dummy outer and inner
// addresses, a 32-octet seed, and one ownership range with room for both SA
// reqids. Encap ports stay unset: the unit tests witness the bare-ESP shape,
// and the encap socket is witnessed separately.
func espTestSpec(role ESPRole, conn io.ReadWriter, inst ESPInstaller) ESPSessionSpec {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return ESPSessionSpec{
		Role:                role,
		EpochSeed:           seed,
		Epoch:               7,
		OuterLocal:          netip.MustParseAddr("10.98.0.1"),
		OuterRemote:         netip.MustParseAddr("10.98.0.2"),
		ClientInnerV4:       netip.MustParseAddr("10.98.1.1"),
		ServerInnerV4:       netip.MustParseAddr("10.98.1.2"),
		Selector:            xfrm.Selector{Lo: 100, Hi: 150},
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		Conn:                conn,
		Installer:           inst,
	}
}

// espOwnInner returns this end's assigned inner v4 address for a role.
func espOwnInner(role ESPRole) netip.Addr {
	if role == ESPRoleClient {
		return netip.MustParseAddr("10.98.1.1")
	}
	return netip.MustParseAddr("10.98.1.2")
}

// espPeerInner returns the peer's assigned inner v4 address for a role.
func espPeerInner(role ESPRole) netip.Addr {
	if role == ESPRoleClient {
		return netip.MustParseAddr("10.98.1.2")
	}
	return netip.MustParseAddr("10.98.1.1")
}

// espNetIP converts one inner endpoint for net.IPNet.Contains, which takes a
// net.IP rather than a netip.Addr.
func espNetIP(addr netip.Addr) net.IP {
	if addr.Is4() {
		v4 := addr.As4()
		return net.IP(v4[:])
	}
	v6 := addr.As16()
	return net.IP(v6[:])
}

// TestESPSessionHappyPath runs the full exchange for both roles over a pipe
// pair with a fake installer and witnesses exactly what the seam saw: the
// outbound SA with the own SPI, own-direction key, outer addresses, and reqid;
// the inbound SA with the peer SPI, peer-direction key, and swapped addresses;
// the two policies of the pair with their inbound reqid and outer endpoints;
// and the confirm record going out before the exchange returned. Every SA
// stays mark-free: kernel law forces it under the xfrm-interface topology.
func TestESPSessionHappyPath(t *testing.T) {
	peerSPI := uint32(0xABCD0001)
	for _, role := range []ESPRole{ESPRoleClient, ESPRoleServer} {
		t.Run(fmt.Sprintf("role %d", role), func(t *testing.T) {
			localConn, peerConn := net.Pipe()
			defer func() { _ = localConn.Close() }()
			defer func() { _ = peerConn.Close() }()
			fake := &fakeESPInstaller{}
			spec := espTestSpec(role, localConn, fake)
			peerDone := espPeer(t, peerConn, peerSPI, tunnel.ESPKeyKindAnnounce, true)

			sess, err := RunESPSession(context.Background(), spec)
			if err != nil {
				t.Fatalf("RunESPSession: %v", err)
			}
			if err := <-peerDone; err != nil {
				t.Fatalf("peer side: %v", err)
			}

			if sess.OwnSPI == 0 {
				t.Fatal("own SPI is zero, want a random non-zero SPI")
			}
			if sess.PeerSPI != peerSPI {
				t.Errorf("PeerSPI = %#08x, want %#08x (the peer's announced SPI)", sess.PeerSPI, peerSPI)
			}
			if sess.ReqID != spec.Selector.Lo {
				t.Errorf("session identity ReqID = %d, want %d", sess.ReqID, spec.Selector.Lo)
			}

			if len(fake.sas) != 2 {
				t.Fatalf("installed SAs = %d, want 2 (outbound and inbound)", len(fake.sas))
			}
			out := fake.sas[0]
			if out.SPI != sess.OwnSPI {
				t.Errorf("outbound SA SPI = %#08x, want the own SPI %#08x", out.SPI, sess.OwnSPI)
			}
			if out.Src != spec.OuterLocal || out.Dst != spec.OuterRemote {
				t.Errorf("outbound SA addrs = %v/%v, want %v/%v", out.Src, out.Dst, spec.OuterLocal, spec.OuterRemote)
			}
			if out.ReqID != spec.Selector.Lo {
				t.Errorf("outbound SA ReqID = %d, want %d", out.ReqID, spec.Selector.Lo)
			}
			// Mark-free shape: the derivation contract zero-fills the mark
			// and the installer never serializes it (kernel law under the
			// xfrm-interface topology).
			if out.Mark != 0 {
				t.Errorf("outbound SA Mark = %d, want 0 (mark-free shape)", out.Mark)
			}
			in := fake.sas[1]
			if in.SPI != peerSPI {
				t.Errorf("inbound SA SPI = %#08x, want the peer's SPI %#08x", in.SPI, peerSPI)
			}
			if in.Src != spec.OuterRemote || in.Dst != spec.OuterLocal {
				t.Errorf("inbound SA addrs = %v/%v, want the pair swapped: %v/%v", in.Src, in.Dst, spec.OuterRemote, spec.OuterLocal)
			}
			if in.ReqID != spec.Selector.Lo+1 {
				t.Errorf("inbound SA ReqID = %d, want %d", in.ReqID, spec.Selector.Lo+1)
			}
			if in.Mark != 0 {
				t.Errorf("inbound SA Mark = %d, want 0 (mark-free shape)", in.Mark)
			}

			if len(fake.policies) != 2 {
				t.Fatalf("installed policies = %d, want 2 (the OUT and IN sides of the pair)", len(fake.policies))
			}
			outPol, inPol := fake.policies[0], fake.policies[1]
			if outPol.dir != "OUT" || inPol.dir != "IN" {
				t.Errorf("policy dirs = %s/%s, want OUT/IN", outPol.dir, inPol.dir)
			}
			for _, p := range fake.policies {
				if p.spec.ReqID != spec.Selector.Lo {
					t.Errorf("policy %s tmpl ReqID = %d, want %d (the outbound SA's reqid)", p.dir, p.spec.ReqID, spec.Selector.Lo)
				}
				// The IN template points at the inbound SA's reqid:
				// tunnel-mode decapsulation requires it (owner's ruling of
				// 2026-12-13, kernel-law verified).
				if p.spec.InReqID != spec.Selector.Lo+1 {
					t.Errorf("policy %s InReqID = %d, want %d (the inbound SA's reqid)", p.dir, p.spec.InReqID, spec.Selector.Lo+1)
				}
				// The OUT template carries the outer endpoints: tunnel-mode
				// templates resolve their SA by exact address.
				if p.spec.OuterLocal != spec.OuterLocal || p.spec.OuterRemote != spec.OuterRemote {
					t.Errorf("policy %s outer endpoints = %v/%v, want %v/%v", p.dir, p.spec.OuterLocal, p.spec.OuterRemote, spec.OuterLocal, spec.OuterRemote)
				}
			}
			// The selectors bind host routes on the assigned addresses: the
			// OUT side rides from the own inner endpoint to the peer's, and
			// the IN side binds the peer's assigned inner address only (the
			// spoof/isolation ruling). The recorded src/dst are the
			// effective per-side selectors, mirroring the real installer.
			own, peer := espOwnInner(role), espPeerInner(role)
			if !outPol.src.Contains(espNetIP(own)) || !outPol.dst.Contains(espNetIP(peer)) {
				t.Errorf("policy OUT selectors = %v -> %v, want %v -> %v (host routes)", outPol.src, outPol.dst, own, peer)
			}
			if !inPol.src.Contains(espNetIP(peer)) || !inPol.dst.Contains(espNetIP(own)) {
				t.Errorf("policy IN selectors = %v -> %v, want the peer's assigned address only: %v -> %v", inPol.src, inPol.dst, peer, own)
			}
		})
	}
}

// TestESPSessionSPIPairing pins the SPI-to-direction pairing for both roles:
// the c2s key derives from the client's announced SPI and the s2c key from
// the server's (owner's ruling of 2026-12-13, the splice-defense backbone —
// fresh per-session seed plus a per-SPI domain). Swapping the pairing in the
// exchange reddens this test by name.
func TestESPSessionSPIPairing(t *testing.T) {
	peerSPI := uint32(0x12345678)
	for _, tc := range []struct {
		name    string
		role    ESPRole
		ownDir  xfrm.Direction
		peerDir xfrm.Direction
	}{
		{"client role: own SPI carries c2s, peer SPI carries s2c", ESPRoleClient, xfrm.DirectionC2S, xfrm.DirectionS2C},
		{"server role: own SPI carries s2c, peer SPI carries c2s", ESPRoleServer, xfrm.DirectionS2C, xfrm.DirectionC2S},
	} {
		t.Run(tc.name, func(t *testing.T) {
			localConn, peerConn := net.Pipe()
			defer func() { _ = localConn.Close() }()
			defer func() { _ = peerConn.Close() }()
			fake := &fakeESPInstaller{}
			spec := espTestSpec(tc.role, localConn, fake)
			peerDone := espPeer(t, peerConn, peerSPI, tunnel.ESPKeyKindAnnounce, true)

			sess, err := RunESPSession(context.Background(), spec)
			if err != nil {
				t.Fatalf("RunESPSession: %v", err)
			}
			if err := <-peerDone; err != nil {
				t.Fatalf("peer side: %v", err)
			}

			wantOwn, err := auth.DeriveESPSAKey(spec.EpochSeed, spec.Epoch, sess.OwnSPI, tc.ownDir)
			if err != nil {
				t.Fatalf("derive expected own key: %v", err)
			}
			wantPeer, err := auth.DeriveESPSAKey(spec.EpochSeed, spec.Epoch, peerSPI, tc.peerDir)
			if err != nil {
				t.Fatalf("derive expected peer key: %v", err)
			}

			out := fake.sas[0]
			if out.Direction != tc.ownDir {
				t.Errorf("outbound SA direction = %d, want %d (the role's own direction)", out.Direction, tc.ownDir)
			}
			if !bytes.Equal(out.KeyMaterial, wantOwn.KeyMaterial) {
				t.Error("outbound SA key does not match the own-SPI/own-direction derivation")
			}
			in := fake.sas[1]
			if in.Direction != tc.peerDir {
				t.Errorf("inbound SA direction = %d, want %d (the peer's announced direction)", in.Direction, tc.peerDir)
			}
			if !bytes.Equal(in.KeyMaterial, wantPeer.KeyMaterial) {
				t.Error("inbound SA key does not match the peer-SPI/peer-direction derivation")
			}
		})
	}
}

// TestESPSessionPeerAnnounceWrongKind refuses a peer announce that carries a
// confirm kind: the exchange names the kind it received rather than accepting
// it silently.
func TestESPSessionPeerAnnounceWrongKind(t *testing.T) {
	localConn, peerConn := net.Pipe()
	defer func() { _ = localConn.Close() }()
	defer func() { _ = peerConn.Close() }()
	fake := &fakeESPInstaller{}
	spec := espTestSpec(ESPRoleClient, localConn, fake)
	peerDone := espPeer(t, peerConn, 0xABCD0001, tunnel.ESPKeyKindConfirm, false)

	_, err := RunESPSession(context.Background(), spec)
	if err == nil {
		t.Fatal("peer announce with kind confirm accepted, want a refusal")
	}
	var sessionErr *ESPSessionError
	if !errors.As(err, &sessionErr) {
		t.Fatalf("error = %v, want *ESPSessionError", err)
	}
	if sessionErr.Step != "announce-read" {
		t.Errorf("failed step = %q, want announce-read", sessionErr.Step)
	}
	if !strings.Contains(err.Error(), "confirm") {
		t.Errorf("error = %q, want it to name the received kind", err)
	}
	if len(fake.sas) != 0 || len(fake.policies) != 0 {
		t.Errorf("refused exchange installed %d SAs and %d policies, want none", len(fake.sas), len(fake.policies))
	}
	if err := <-peerDone; err != nil {
		t.Fatalf("peer side: %v", err)
	}
}

// TestESPSessionShortRead refuses a peer announce that arrives short: the read
// helper names the truncation (how many of the 8 bytes arrived) and the
// exchange refuses at the announce-read step.
func TestESPSessionShortRead(t *testing.T) {
	localConn, peerConn := net.Pipe()
	defer func() { _ = localConn.Close() }()
	defer func() { _ = peerConn.Close() }()
	fake := &fakeESPInstaller{}
	spec := espTestSpec(ESPRoleClient, localConn, fake)

	go func() {
		var buf [tunnel.ESPKeyLen]byte
		if _, err := io.ReadFull(peerConn, buf[:]); err != nil {
			return
		}
		// Write only the first 4 bytes of the record, then close: the peer
		// never completes the frame.
		rec := tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: 0xABCD0001}
		b, err := tunnel.EncodeESPKeyRecord(rec)
		if err != nil {
			return
		}
		_, _ = peerConn.Write(b[:4])
		// Closing the pipe ends the frame: the read side sees 4 bytes then
		// EOF, which io.ReadFull reports as an unexpected EOF. net.Pipe has
		// no CloseWrite, so the whole connection closes.
		_ = peerConn.Close()
	}()

	_, err := RunESPSession(context.Background(), spec)
	if err == nil {
		t.Fatal("short peer announce accepted, want a refusal")
	}
	var sessionErr *ESPSessionError
	if !errors.As(err, &sessionErr) {
		t.Fatalf("error = %v, want *ESPSessionError", err)
	}
	if sessionErr.Step != "announce-read" {
		t.Errorf("failed step = %q, want announce-read", sessionErr.Step)
	}
	if !strings.Contains(err.Error(), "truncated") || !strings.Contains(err.Error(), "4 of 8") {
		t.Errorf("error = %q, want it to name the truncation (4 of 8 bytes)", err)
	}
}

// TestESPSessionInstallFailureRollback witnesses the rollback path: an install
// refusal at the policy step leaves the exchange refusing by the named step
// and deleting everything the selector owns (best-effort delete-by-selector,
// never a flush).
func TestESPSessionInstallFailureRollback(t *testing.T) {
	localConn, peerConn := net.Pipe()
	defer func() { _ = localConn.Close() }()
	defer func() { _ = peerConn.Close() }()
	fake := &fakeESPInstaller{failAt: 3} // both SAs go in, the first policy refuses
	spec := espTestSpec(ESPRoleClient, localConn, fake)
	peerDone := espPeer(t, peerConn, 0xABCD0001, tunnel.ESPKeyKindAnnounce, false)

	_, err := RunESPSession(context.Background(), spec)
	if err == nil {
		t.Fatal("install refusal accepted, want a typed error")
	}
	var sessionErr *ESPSessionError
	if !errors.As(err, &sessionErr) {
		t.Fatalf("error = %v, want *ESPSessionError", err)
	}
	if sessionErr.Step != "install" {
		t.Errorf("failed step = %q, want install", sessionErr.Step)
	}
	if len(fake.sas) != 2 {
		t.Errorf("installed SAs before refusal = %d, want 2 (both SAs went in)", len(fake.sas))
	}
	if fake.deleteSACalls != 1 || fake.deletePolicyCalls != 1 {
		t.Errorf("rollback deletes: SA %d times, policy %d times, want 1 each (delete-by-selector)", fake.deleteSACalls, fake.deletePolicyCalls)
	}
	if err := <-peerDone; err != nil {
		t.Fatalf("peer side: %v", err)
	}
}

// TestESPSessionDeriveRefusalPropagates witnesses that a bad seed width
// refuses at the derive step and carries the auth package's sentinel through
// Unwrap: the exchange never silently re-derives or falls back.
func TestESPSessionDeriveRefusalPropagates(t *testing.T) {
	localConn, peerConn := net.Pipe()
	defer func() { _ = localConn.Close() }()
	defer func() { _ = peerConn.Close() }()
	fake := &fakeESPInstaller{}
	spec := espTestSpec(ESPRoleClient, localConn, fake)
	spec.EpochSeed = spec.EpochSeed[:16] // wrong width: the derivation refuses it
	peerDone := espPeer(t, peerConn, 0xABCD0001, tunnel.ESPKeyKindAnnounce, false)

	_, err := RunESPSession(context.Background(), spec)
	if err == nil {
		t.Fatal("bad seed width accepted, want a refusal")
	}
	var sessionErr *ESPSessionError
	if !errors.As(err, &sessionErr) {
		t.Fatalf("error = %v, want *ESPSessionError", err)
	}
	if sessionErr.Step != "derive" {
		t.Errorf("failed step = %q, want derive", sessionErr.Step)
	}
	if !errors.Is(err, auth.ErrKey) {
		t.Errorf("error = %v, want the auth key sentinel unwrapped through", err)
	}
	if len(fake.sas) != 0 {
		t.Errorf("derive refusal installed %d SAs, want none", len(fake.sas))
	}
	if err := <-peerDone; err != nil {
		t.Fatalf("peer side: %v", err)
	}
}

// TestESPSessionTeardownDeleteBySelector witnesses that teardown deletes by
// selector only — never a flush: the fake counts the delete calls, and a
// second teardown is safe (deleting an empty range is a no-op).
func TestESPSessionTeardownDeleteBySelector(t *testing.T) {
	localConn, peerConn := net.Pipe()
	defer func() { _ = localConn.Close() }()
	defer func() { _ = peerConn.Close() }()
	fake := &fakeESPInstaller{}
	spec := espTestSpec(ESPRoleServer, localConn, fake)
	peerDone := espPeer(t, peerConn, 0xABCD0001, tunnel.ESPKeyKindAnnounce, true)

	sess, err := RunESPSession(context.Background(), spec)
	if err != nil {
		t.Fatalf("RunESPSession: %v", err)
	}
	if err := <-peerDone; err != nil {
		t.Fatalf("peer side: %v", err)
	}

	if err := sess.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if fake.deleteSACalls != 1 || fake.deletePolicyCalls != 1 {
		t.Errorf("teardown deletes: SA %d times, policy %d times, want 1 each (by selector, never flush)", fake.deleteSACalls, fake.deletePolicyCalls)
	}

	if err := sess.Teardown(); err != nil {
		t.Fatalf("second Teardown: %v", err)
	}
	if fake.deleteSACalls != 2 || fake.deletePolicyCalls != 2 {
		t.Errorf("second teardown deletes: SA %d times, policy %d times, want 2 each (idempotent)", fake.deleteSACalls, fake.deletePolicyCalls)
	}
}

// TestESPKeyRecordStream pins the stream helpers' discipline: a clean EOF
// before a full record maps to the named closed error, a partial record names
// the truncation, and a decoded record comes back exactly as sent — decoded,
// never re-encoded.
func TestESPKeyRecordStream(t *testing.T) {
	rec := tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: 0xDEAD0001}
	b, err := tunnel.EncodeESPKeyRecord(rec)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	t.Run("round trip", func(t *testing.T) {
		r := bytes.NewReader(b)
		got, err := ReadESPKeyRecord(r)
		if err != nil {
			t.Fatalf("ReadESPKeyRecord: %v", err)
		}
		if got != rec {
			t.Errorf("decoded record = %+v, want %+v", got, rec)
		}
	})

	t.Run("clean EOF names the closed stream", func(t *testing.T) {
		_, err := ReadESPKeyRecord(bytes.NewReader(nil))
		if !errors.Is(err, errESPKeyClosed) {
			t.Errorf("clean EOF error = %v, want the named closed-stream sentinel", err)
		}
	})

	t.Run("partial record names the truncation", func(t *testing.T) {
		_, err := ReadESPKeyRecord(bytes.NewReader(b[:5]))
		if err == nil {
			t.Fatal("partial record accepted, want a refusal")
		}
		if !strings.Contains(err.Error(), "5 of 8") {
			t.Errorf("error = %q, want it to name the truncation (5 of 8 bytes)", err)
		}
	})

	t.Run("write refuses a bad record before I/O", func(t *testing.T) {
		var buf bytes.Buffer
		bad := tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: 0x09, SPI: 1}
		if err := WriteESPKeyRecord(&buf, bad); err == nil {
			t.Fatal("bad kind written, want a refusal before any I/O")
		}
		if buf.Len() != 0 {
			t.Errorf("bad record reached the stream: %d bytes written, want 0", buf.Len())
		}
	})
}
