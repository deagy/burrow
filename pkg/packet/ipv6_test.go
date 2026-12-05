package packet

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

// v6PktDst builds a 40-byte IPv6 packet carrying dst in the destination field
// (bytes 24..40) and a fixed, distinct source address in bytes 8..24, so a test
// that checks a parsed address also pins the offset: reading the source field
// instead of the destination yields a different address.
func v6PktDst(dst [16]byte) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x60 // version 6, zero traffic class and flow label
	src := mustIP("2001:db8::1").AsSlice()
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])
	return pkt
}

// mkPkt6 builds a 40-byte IPv6 packet whose destination is ip6.
func mkPkt6(ip6 netip.Addr) []byte {
	var dst [16]byte
	src := ip6.AsSlice()
	copy(dst[:], src[:])
	return v6PktDst(dst)
}

// v6PktSrc builds a 40-byte IPv6 packet with an explicit source and
// destination. Source binding makes the source matter for every
// client-sent frame, so uplink and forward tests set it to the sending
// session's assigned address.
func v6PktSrc(src, dst netip.Addr) []byte {
	pkt := mkPkt6(dst)
	s := src.As16()
	copy(pkt[8:24], s[:])
	return pkt
}

// mapped16 returns the IPv4-mapped IPv6 form of a (v4) address as raw
// destination-field bytes: ::ffff:<v4>.
func mapped16(v4 netip.Addr) [16]byte {
	var b [16]byte
	b[10], b[11] = 0xff, 0xff
	a := v4.As4()
	copy(b[12:], a[:])
	return b
}

// pktByteAt returns a copy of pkt with byte i replaced by b.
func pktByteAt(pkt []byte, i int, b byte) []byte {
	out := append([]byte(nil), pkt...)
	out[i] = b
	return out
}

// TestIPv6Parse pins ParseIPv6Dest: the golden destination and its 24..40
// offset, the 40-byte floor, the version-6 nibble requirement, and that the two
// family parsers never read each other's headers.
func TestIPv6Parse(t *testing.T) {
	golden := mkPkt6(mustIP("2001:db8::2"))

	// v6Sized is a 40-byte frame whose nibble is 4: long enough for an IPv6
	// header, so only the version check can reject it.
	v6Sized := pktByteAt(golden, 0, 0x45)
	// classBits is a v6 frame whose low nibble is non-zero: only the top nibble
	// is the version, so it must still parse.
	classBits := pktByteAt(golden, 0, 0x6F)

	for _, tc := range []struct {
		name string
		pkt  []byte
		want string // "" means the frame must not parse
	}{
		{"golden destination", golden, "2001:db8::2"},
		{"golden plus payload", append(append([]byte(nil), golden...), 0x11, 0x22, 0x33), "2001:db8::2"},
		{"nibble 6 with traffic class bits", classBits, "2001:db8::2"},
		{"v4-mapped destination keeps v6 form", v6PktDst(mapped16(mustIP("10.0.0.2"))), "::ffff:10.0.0.2"},
		{"39-byte frame", golden[:39], ""},
		{"24-byte frame, destination truncated", golden[:24], ""},
		{"empty frame", nil, ""},
		{"nibble 4, IPv4 length", mkPkt(mustIP("10.0.0.2")), ""},
		{"nibble 4, IPv6 length", v6Sized, ""},
		{"nibble 5", pktByteAt(golden, 0, 0x50), ""},
		{"nibble 3", pktByteAt(golden, 0, 0x30), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseIPv6Dest(tc.pkt)
			if tc.want == "" {
				if ok {
					t.Fatalf("ParseIPv6Dest accepted %d bytes, returned %v", len(tc.pkt), got)
				}
				return
			}
			if !ok {
				t.Fatalf("ParseIPv6Dest rejected a %d-byte frame it should parse", len(tc.pkt))
			}
			if got.String() != tc.want {
				t.Fatalf("dest = %v, want %s", got, tc.want)
			}
		})
	}

	t.Run("offset 24..40", func(t *testing.T) {
		// The last source byte (23) is outside the destination field; the first
		// destination byte (24) is inside it.
		if got, ok := ParseIPv6Dest(pktByteAt(golden, 23, golden[23]^0xff)); !ok || got.String() != "2001:db8::2" {
			t.Fatalf("byte 23 (source) changed the parsed destination: %v %v", got, ok)
		}
		if got, ok := ParseIPv6Dest(pktByteAt(golden, 24, golden[24]^0xff)); !ok || got.String() == "2001:db8::2" {
			t.Fatalf("byte 24 (destination) did not change the parsed destination: %v %v", got, ok)
		}
		got, _ := ParseIPv6Dest(golden)
		if got == mustIP("2001:db8::1") {
			t.Fatal("parsed the source field instead of the destination")
		}
	})

	t.Run("families do not cross", func(t *testing.T) {
		if _, ok := ParseIPv4Dest(golden); ok {
			t.Fatal("ParseIPv4Dest accepted an IPv6 frame")
		}
		mapped, ok := ParseIPv6Dest(v6PktDst(mapped16(mustIP("10.0.0.2"))))
		if !ok {
			t.Fatal("ParseIPv6Dest rejected a v4-mapped destination")
		}
		// Routing keys are per family: ::ffff:10.0.0.2 must not equal the v4
		// table key 10.0.0.2, or a v4-only client would answer for v6 traffic.
		if mapped == mustIP("10.0.0.2") {
			t.Fatal("v4-mapped IPv6 destination equalled the IPv4 table key")
		}
	})
}

// TestServerIPv6Routes registers dual-stack clients and checks the v6 routing
// table in both pumps: TUN traffic to the owning client, client-to-client v6
// forwarding, v6 uplink when nothing owns the destination, and that the v4 table
// still serves a dual-stack client.
func TestServerIPv6Routes(t *testing.T) {
	const (
		aV4, aV6 = "10.0.0.2", "fd00::2"
		bV4, bV6 = "10.0.0.3", "fd00::3"
	)

	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{ClientToClient: true})
	defer func() { _ = srv.Close() }()

	aSrv, aCli := connPair()
	bSrv, bCli := connPair()
	as, err := srv.Register("alice", mustIP(aV4), mustIP(aV6), aSrv)
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}
	bs, err := srv.Register("bob", mustIP(bV4), mustIP(bV6), bSrv)
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}

	t.Run("TUN to v6 owner", func(t *testing.T) {
		pkt := mkPkt6(mustIP(bV6))
		f.inject(pkt)
		got := readOne(t, bCli)
		if !bytes.Equal(pkt, got) {
			t.Fatalf("bob did not receive its IPv6 TUN packet: %v", got)
		}
	})

	t.Run("v6 client to client direct", func(t *testing.T) {
		pkt := v6PktSrc(mustIP(aV6), mustIP(bV6))
		writeClient(t, aCli, pkt)
		got := readOne(t, bCli)
		if !bytes.Equal(pkt, got) {
			t.Fatalf("bob did not receive alice's IPv6 packet: %v", got)
		}
		poll(t, func() bool { return int(bs.Stats().Sent) >= 2 && int(as.Stats().Recv) >= 1 })
	})

	t.Run("v6 uplink when unmatched", func(t *testing.T) {
		pkt := v6PktSrc(mustIP(aV6), mustIP("fd00::dead"))
		writeClient(t, aCli, pkt)
		got := f.readPacket(t)
		if !bytes.Equal(pkt, got) {
			t.Fatalf("uplink did not receive alice's unmatched IPv6 packet: %v", got)
		}
	})

	t.Run("v6 uplink to own address", func(t *testing.T) {
		// Alice's own v6 is hers, not "another client", so it uplinks like any
		// other non-peer destination (the v4 rule, unchanged).
		pkt := v6PktSrc(mustIP(aV6), mustIP(aV6))
		writeClient(t, aCli, pkt)
		got := f.readPacket(t)
		if !bytes.Equal(pkt, got) {
			t.Fatalf("uplink did not receive alice's own-address IPv6 packet: %v", got)
		}
	})

	t.Run("v4 still routes for a dual-stack client", func(t *testing.T) {
		pkt := mkPkt(mustIP(aV4))
		f.inject(pkt)
		got := readOne(t, aCli)
		if !bytes.Equal(pkt, got) {
			t.Fatalf("alice did not receive her IPv4 TUN packet: %v", got)
		}
		pkt = mkPktSrc(mustIP(aV4), mustIP(bV4))
		writeClient(t, aCli, pkt)
		got = readOne(t, bCli)
		if !bytes.Equal(pkt, got) {
			t.Fatalf("bob did not receive alice's IPv4 packet: %v", got)
		}
	})
}

// TestServerIPv6UnroutableToTun checks the non-owner paths for IPv6: uplink
// traffic the daemon must forward to the TUN, downlink traffic counted as a
// server drop, and that a v4-mapped v6 destination does not borrow a v4 route.
func TestServerIPv6UnroutableToTun(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{})
	defer func() { _ = srv.Close() }()

	aSrv, aCli := connPair()
	as, err := srv.Register("alice", mustIP("10.0.0.2"), mustIP("fd00::2"), aSrv)
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}
	bSrv, _ := connPair()
	bs, err := srv.Register("bob", mustIP("10.0.0.3"), netip.Addr{}, bSrv)
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}

	t.Run("uplink unroutable v6 reaches the TUN", func(t *testing.T) {
		pkt := v6PktSrc(mustIP("fd00::2"), mustIP("2001:db8::beef"))
		writeClient(t, aCli, pkt)
		got := f.readPacket(t)
		if !bytes.Equal(pkt, got) {
			t.Fatalf("unroutable IPv6 packet did not reach the TUN: %v", got)
		}
		if d := as.Stats(); d.Dropped != 0 {
			t.Fatalf("unroutable IPv6 uplink was counted as a drop: %+v", d)
		}
	})

	t.Run("downlink unroutable v6 is a counted drop", func(t *testing.T) {
		f.inject(mkPkt6(mustIP("2001:db8::cafe")))
		poll(t, func() bool { return int(srv.Stats().Dropped) >= 1 })
		if s := as.Stats(); s.Sent != 0 {
			t.Fatalf("unroutable IPv6 reached a client queue: %+v", s)
		}
	})

	t.Run("v4-mapped v6 does not borrow the v4 route", func(t *testing.T) {
		// bob owns v4 10.0.0.3 and no v6 address; a v6 frame destined to
		// ::ffff:10.0.0.3 has no v6 route, so it is a drop and never bob's.
		f.inject(v6PktDst(mapped16(mustIP("10.0.0.3"))))
		poll(t, func() bool { return int(srv.Stats().Dropped) >= 2 })
		if s := bs.Stats(); s.Sent != 0 {
			t.Fatalf("a v6 frame was routed to the v4-only client: %+v", s)
		}
	})

	t.Run("non-IP is still dropped", func(t *testing.T) {
		before := as.Stats().Dropped
		writeClient(t, aCli, mkNonIPv4())
		poll(t, func() bool { return as.Stats().Dropped > before })
		f.inject(mkNonIPv4())
		poll(t, func() bool { return int(srv.Stats().Dropped) >= 3 })
	})
}

// logRec captures ServerOptions.Log calls (event plus flat key/value pairs) so a
// test can assert which fields a log event carries.
type logRec struct {
	mu     sync.Mutex
	events []string
	kvs    [][]any
}

func (l *logRec) log(event string, kv ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
	l.kvs = append(l.kvs, append([]any(nil), kv...))
}

// field returns the value logged under key for the first event named name, and
// whether that key was present at all.
func (l *logRec) field(name, key string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, ev := range l.events {
		if ev != name {
			continue
		}
		kv := l.kvs[i]
		for j := 0; j+1 < len(kv); j += 2 {
			if kv[j] == key {
				return fmt.Sprint(kv[j+1]), true
			}
		}
		return "", false
	}
	return "", false
}

// TestRegisterIPv6 covers the dual-family Register contract: ip is still
// required, ip6 is optional, a duplicate in either table fails ErrDuplicate
// naming the colliding address, the register log carries ip6 only when it is
// set, and Detach releases the v6 claim.
func TestRegisterIPv6(t *testing.T) {
	t.Run("zero ip6 registers a v4-only client", func(t *testing.T) {
		rec := &logRec{}
		f := newFakeTUN()
		srv := NewServer(f, ServerOptions{Log: rec.log})
		defer func() { _ = srv.Close() }()

		st, _ := connPair()
		if _, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, st); err != nil {
			t.Fatalf("v6-off registration failed: %v", err)
		}
		if _, ok := rec.field("register", "ip6"); ok {
			t.Fatal("register log carried ip6 for a v4-only client")
		}
		if v, ok := rec.field("register", "ip"); !ok || v != "10.0.0.2" {
			t.Fatalf("register log ip = %q (present %v), want 10.0.0.2", v, ok)
		}
	})

	t.Run("ip6 is logged only when set", func(t *testing.T) {
		rec := &logRec{}
		f := newFakeTUN()
		srv := NewServer(f, ServerOptions{Log: rec.log})
		defer func() { _ = srv.Close() }()

		st, _ := connPair()
		if _, err := srv.Register("alice", mustIP("10.0.0.2"), mustIP("fd00::2"), st); err != nil {
			t.Fatalf("dual registration failed: %v", err)
		}
		if v, ok := rec.field("register", "ip6"); !ok || v != "fd00::2" {
			t.Fatalf("register log ip6 = %q (present %v), want fd00::2", v, ok)
		}
	})

	t.Run("duplicate ip6 names the v6 address", func(t *testing.T) {
		f := newFakeTUN()
		srv := NewServer(f, ServerOptions{})
		defer func() { _ = srv.Close() }()

		s1, _ := connPair()
		if _, err := srv.Register("alice", mustIP("10.0.0.2"), mustIP("fd00::2"), s1); err != nil {
			t.Fatalf("first register: %v", err)
		}
		s2, _ := connPair()
		_, err := srv.Register("bob", mustIP("10.0.0.3"), mustIP("fd00::2"), s2)
		if !isDuplicate(err) {
			t.Fatalf("expected ErrDuplicate for a repeated ip6, got %v", err)
		}
		if !strings.Contains(err.Error(), "fd00::2") {
			t.Fatalf("duplicate error must name the colliding IPv6 address: %v", err)
		}
	})

	t.Run("duplicate ip still names the v4 address", func(t *testing.T) {
		f := newFakeTUN()
		srv := NewServer(f, ServerOptions{})
		defer func() { _ = srv.Close() }()

		s1, _ := connPair()
		if _, err := srv.Register("alice", mustIP("10.0.0.2"), mustIP("fd00::2"), s1); err != nil {
			t.Fatalf("first register: %v", err)
		}
		s2, _ := connPair()
		_, err := srv.Register("bob", mustIP("10.0.0.2"), mustIP("fd00::3"), s2)
		if !isDuplicate(err) {
			t.Fatalf("expected ErrDuplicate for a repeated ip, got %v", err)
		}
		if !strings.Contains(err.Error(), "10.0.0.2") {
			t.Fatalf("duplicate error must name the colliding IPv4 address: %v", err)
		}
	})

	t.Run("detach releases the ip6 claim", func(t *testing.T) {
		f := newFakeTUN()
		srv := NewServer(f, ServerOptions{})
		defer func() { _ = srv.Close() }()

		s1, _ := connPair()
		ss, err := srv.Register("alice", mustIP("10.0.0.2"), mustIP("fd00::2"), s1)
		if err != nil {
			t.Fatalf("register alice: %v", err)
		}
		s2, _ := connPair()
		if _, err := srv.Register("bob", mustIP("10.0.0.3"), mustIP("fd00::2"), s2); !isDuplicate(err) {
			t.Fatalf("bob should collide with alice's ip6, got %v", err)
		}
		ss.Detach()
		s3, _ := connPair()
		if _, err := srv.Register("bob", mustIP("10.0.0.3"), mustIP("fd00::2"), s3); err != nil {
			t.Fatalf("re-registering the released ip6 failed: %v", err)
		}
	})

	t.Run("ip is still required", func(t *testing.T) {
		f := newFakeTUN()
		srv := NewServer(f, ServerOptions{})
		defer func() { _ = srv.Close() }()

		st, _ := connPair()
		if _, err := srv.Register("alice", netip.Addr{}, mustIP("fd00::2"), st); err == nil {
			t.Fatal("registration with a zero ip should fail")
		} else if !strings.Contains(err.Error(), "invalid ip") {
			t.Fatalf("error = %v, want an invalid ip error", err)
		}
	})

	t.Run("Stats shape unchanged for a dual client", func(t *testing.T) {
		f := newFakeTUN()
		srv := NewServer(f, ServerOptions{})
		defer func() { _ = srv.Close() }()

		st, c := connPair()
		ss, err := srv.Register("alice", mustIP("10.0.0.2"), mustIP("fd00::2"), st)
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		// One routed v6 downlink and one non-IP uplink drop, counted in the
		// same three counters as the IPv4-only paths.
		f.inject(mkPkt6(mustIP("fd00::2")))
		_ = readOne(t, c)
		writeClient(t, c, mkNonIPv4())
		poll(t, func() bool { return ss.Stats().Dropped == 1 && ss.Stats().Sent == 1 })
	})
}

// TestServerMixedFamilyQueueCopy extends the queue-aliasing coverage to
// dual stack: several packets of mixed families are queued for one client while
// an earlier one is parked inside a blocked Write, so the shared TUN read buffer
// must not overwrite anything still queued — and every family must still reach
// the same client. Run under -race.
func TestServerMixedFamilyQueueCopy(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{QueueSize: 8})
	defer func() { _ = srv.Close() }()

	cli := newStepRW()
	ss, err := srv.Register("alice", mustIP("10.0.0.2"), mustIP("fd00::2"), NewStream(cli))
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// Distinct payloads on the client's own v4 and v6 routes; U is unroutable
	// v6 and exists to force one more read into the server's shared buffer.
	pktA := append(mkPkt(mustIP("10.0.0.2")), 0xAA, 0xAA, 0xAA, 0xAA)
	pktB := append(mkPkt6(mustIP("fd00::2")), 0xBB, 0xBB, 0xBB, 0xBB)
	pktC := append(mkPkt(mustIP("10.0.0.2")), 0x11, 0x11, 0x11, 0x11)
	pktU := append(mkPkt6(mustIP("fd00::9")), 0xCC, 0xCC, 0xCC, 0xCC)

	// A is dequeued by writePump and parked inside a blocked client Write.
	f.inject(pktA)
	<-cli.entered
	// B (v6) and C (v4) are queued while A is parked; under the aliasing bug
	// they share the server's read buffer.
	f.inject(pktB)
	f.inject(pktC)
	// U overwrites that buffer before B and C are ever delivered; the counted
	// drop proves the overwrite already happened.
	f.inject(pktU)
	poll(t, func() bool { return int(srv.Stats().Dropped) >= 1 })

	close(cli.release) // A is written, then B and C are dequeued and written
	poll(t, func() bool {
		g := cli.bytes()
		return bytes.Contains(g, pktA) && bytes.Contains(g, pktB) && bytes.Contains(g, pktC)
	})

	got := cli.bytes()
	for _, want := range [][]byte{pktA, pktB, pktC} {
		if !bytes.Contains(got, want) {
			t.Fatalf("delivered stream is missing a queued packet (len %d, first byte 0x%02x)", len(want), want[0])
		}
	}
	if bytes.Contains(got, pktU) {
		t.Fatal("unroutable packet leaked into the client stream")
	}
	if s := srv.Stats(); s.Sent != 3 {
		t.Fatalf("server-wide pushed count = %d, want 3 (two v4, one v6)", s.Sent)
	}
	if s := ss.Stats(); s.Dropped != 0 || s.Sent != 3 {
		t.Fatalf("client counters = %+v, want Sent 3 Dropped 0", s)
	}
}
