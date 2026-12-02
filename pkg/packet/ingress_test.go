package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// TestReadPacketCapsAtNegotiatedMTU pins the ingress cap: a declared frame
// larger than the negotiated MTU (plus framing slack) is rejected before any
// payload allocation, without touching the recv counter.
func TestReadPacketCapsAtNegotiatedMTU(t *testing.T) {
	r, w := net.Pipe()
	defer func() { _ = r.Close(); _ = w.Close() }()
	st := NewStream(r)
	st.SetMTU(64)

	go func() {
		var prefix [2]byte
		binary.BigEndian.PutUint16(prefix[:], 200)
		if _, err := w.Write(prefix[:]); err != nil {
			return
		}
		_, _ = w.Write(make([]byte, 200))
	}()
	_, err := st.ReadPacket(make([]byte, MaxPacket))
	if err == nil {
		t.Fatal("ReadPacket accepted a declared frame above the negotiated cap")
	}
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("ReadPacket oversize error = %v, want ErrProtocol", err)
	}
	if _, recv, dropped := st.Stats(); recv != 0 || dropped != 0 {
		t.Fatalf("accounting touched by the oversize frame: recv=%d dropped=%d", recv, dropped)
	}
}

// TestLinkScopeControlTrafficDroppedNotSpoofed pins that benign link-scoped
// IPv6 control traffic — a link-local source with the link-local multicast
// destination — is dropped before source-address binding, so it is neither
// counted as spoofed nor reported to OnSpoofed.
func TestLinkScopeControlTrafficDroppedNotSpoofed(t *testing.T) {
	f := newFakeTUN()
	var mu sync.Mutex
	var spoofCalls int
	srv := NewServer(f, ServerOptions{OnSpoofed: func(id, src, assigned string) {
		mu.Lock()
		spoofCalls++
		mu.Unlock()
	}})
	defer func() { _ = srv.Close() }()

	aSrv, aCli := connPair()
	as, err := srv.Register("alice", mustIP("10.0.0.2"), mustIP("fd00::2"), aSrv)
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// A Router Solicitation shape: link-local source, link-local multicast
	// destination, deliberately not the session's assigned v6 address.
	pkt := v6PktSrc(mustIP("fe80::1"), mustIP("ff02::1"))
	if err := aCli.WritePacket(pkt); err != nil {
		t.Fatalf("write link-scope frame: %v", err)
	}
	poll(t, func() bool { return as.Stats().Dropped == 1 })
	if s := as.Stats(); s.Spoofed != 0 {
		t.Fatalf("link-scope control traffic counted as spoofed: %+v", s)
	}
	mu.Lock()
	calls := spoofCalls
	mu.Unlock()
	if calls != 0 {
		t.Fatalf("OnSpoofed fired %d times for link-scope traffic", calls)
	}
}

// TestReservedSessionNotRoutable pins that a reserved-but-unactivated session
// is not a routing target: TUN packets for its address take the
// unknown-destination path instead of being queued toward a session whose
// pumps never started.
func TestReservedSessionNotRoutable(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{})
	defer func() { _ = srv.Close() }()

	addr := mustIP("10.0.0.9")
	ss, err := srv.Reserve("alice", addr, netip.Addr{})
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	defer ss.Release()

	f.inject(mkPkt(addr))
	poll(t, func() bool { return srv.Stats().Dropped == 1 })
	if s := srv.Stats(); s.Sent != 0 {
		t.Fatalf("reserved session received a TUN packet: %+v", s)
	}
}

// TestOnPlaneDeathOffJoinedPath pins that the plane-death callback runs off
// the goroutine Close joins: a callback that blocks does not hang Close.
func TestOnPlaneDeathOffJoinedPath(t *testing.T) {
	dev := newFailingTUN(1, fmt.Errorf("device went away"))
	callbackBlocked := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	srv := NewServer(dev, ServerOptions{OnPlaneDeath: func(err error) {
		close(callbackBlocked)
		<-release
	}})

	addr := netip.MustParseAddr("10.99.0.2")
	aSrv, _ := connPair()
	if _, err := srv.Register("c1", addr, netip.Addr{}, aSrv); err != nil {
		t.Fatalf("register: %v", err)
	}
	dev.in <- []byte{0x45, 0x01}

	select {
	case <-callbackBlocked:
	case <-time.After(2 * time.Second):
		t.Fatal("plane-death callback never fired")
	}
	closed := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close hung behind the plane-death callback")
	}
}
