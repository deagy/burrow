package packet

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"
)

// TestU8SourceBinding pins the uplink source-address binding: a session may
// only send packets whose source is one of its assigned addresses of the
// packet's family. A mismatch is dropped, counted per session (Spoofed, not
// Dropped), and warned to the operator exactly once per session; a v6 packet
// on a v4-only session is a mismatch with assigned "none"; non-IP frames keep
// counting as ordinary drops.
func TestU8SourceBinding(t *testing.T) {
	f := newFakeTUN()
	var mu sync.Mutex
	var events []string
	srv := NewServer(f, ServerOptions{OnSpoofed: func(id, src, assigned string) {
		mu.Lock()
		events = append(events, id+"|"+src+"|"+assigned)
		mu.Unlock()
	}})
	defer func() { _ = srv.Close() }()

	// alice: IPv4 only. bob: dual-stack. carol: IPv4 only, used for the
	// first-spoof-is-v6 case so the assigned field pins "none".
	aSrv, aCli := connPair()
	as, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, aSrv)
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}
	bSrv, bCli := connPair()
	bs, err := srv.Register("bob", mustIP("10.0.0.3"), mustIP("fd00::3"), bSrv)
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}
	cSrv, cCli := connPair()
	cs, err := srv.Register("carol", mustIP("10.0.0.4"), netip.Addr{}, cSrv)
	if err != nil {
		t.Fatalf("register carol: %v", err)
	}

	t.Run("own source uplinks", func(t *testing.T) {
		pkt := mkPktSrc(mustIP("10.0.0.2"), mustIP("8.8.8.8"))
		writeClient(t, aCli, pkt)
		if got := f.readPacket(t); !bytes.Equal(got, pkt) {
			t.Fatalf("own-source uplink did not reach the TUN: %v", got)
		}
	})

	t.Run("own source forwards peer to peer", func(t *testing.T) {
		pkt := mkPktSrc(mustIP("10.0.0.2"), mustIP("10.0.0.3"))
		writeClient(t, aCli, pkt)
		if got := readOne(t, bCli); !bytes.Equal(got, pkt) {
			t.Fatalf("bob did not receive the direct forward: %v", got)
		}
	})

	t.Run("theft of another client address is dropped", func(t *testing.T) {
		// alice claims bob's address as her source; the packet must not be
		// forwarded to bob and must not reach the TUN.
		writeClient(t, aCli, mkPktSrc(mustIP("10.0.0.3"), mustIP("10.0.0.3")))
		poll(t, func() bool { return as.Stats().Spoofed == 1 })
		// alice's pump is single-threaded, so by the time the spoof counted,
		// the earlier forward already landed: bob's sent total is still 1.
		if s := bs.Stats(); s.Sent != 1 {
			t.Fatalf("the spoofed packet was routed anyway: bob %+v", s)
		}
	})

	t.Run("second spoof counts but does not re-log", func(t *testing.T) {
		writeClient(t, aCli, mkPktSrc(mustIP("10.99.99.99"), mustIP("9.9.9.9")))
		poll(t, func() bool { return as.Stats().Spoofed == 2 })
		mu.Lock()
		n := len(events)
		mu.Unlock()
		if n != 1 {
			t.Fatalf("spoof log fired %d times for one session: %v", n, events)
		}
	})

	t.Run("v6 packet on a v4-only session is spoofed", func(t *testing.T) {
		writeClient(t, aCli, v6PktSrc(mustIP("fd00::9"), mustIP("2001:4860::8888")))
		poll(t, func() bool { return as.Stats().Spoofed == 3 })
	})

	t.Run("non-IP still counts as a plain drop", func(t *testing.T) {
		writeClient(t, aCli, mkNonIPv4())
		poll(t, func() bool { return as.Stats().Dropped == 1 })
		if s := as.Stats(); s.Spoofed != 3 {
			t.Fatalf("a non-IP frame counted as spoofed: %+v", s)
		}
	})

	t.Run("dual-stack session may use its v6 source", func(t *testing.T) {
		pkt := v6PktSrc(mustIP("fd00::3"), mustIP("2001:4860::1"))
		writeClient(t, bCli, pkt)
		if got := f.readPacket(t); !bytes.Equal(got, pkt) {
			t.Fatalf("bob's own-source v6 uplink did not reach the TUN: %v", got)
		}
	})

	t.Run("wrong v6 source on a dual-stack session is spoofed", func(t *testing.T) {
		writeClient(t, bCli, v6PktSrc(mustIP("fd00::2"), mustIP("2001:4860::1")))
		poll(t, func() bool { return bs.Stats().Spoofed == 1 })
	})

	t.Run("v6-first spoof logs assigned none", func(t *testing.T) {
		writeClient(t, cCli, v6PktSrc(mustIP("fd00::9"), mustIP("2001:4860::8888")))
		poll(t, func() bool { return cs.Stats().Spoofed == 1 })
	})

	mu.Lock()
	got := append([]string(nil), events...)
	mu.Unlock()
	want := []string{"alice|10.0.0.3|10.0.0.2", "bob|fd00::2|fd00::3", "carol|fd00::9|none"}
	if len(got) != len(want) {
		t.Fatalf("spoof events = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("spoof event %d = %q, want %q", i, got[i], want[i])
		}
	}
}
