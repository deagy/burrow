package packet

import (
	"bytes"
	"net/netip"
	"testing"
)

// interclient_w6_test.go is the Phase W6a pin (SPEC-W.md AC-W6, review M1):
// client-to-client forwarding goes through the destination's bounded queue, so
// one client that stops reading can stall itself but never its senders.
//
// The fixture is deliberately the worst case the review described: net.Pipe is
// unbuffered and synchronous, so a client that never reads parks its own
// writePump inside WritePacket for the life of the session — which is exactly
// what used to park every SENDER too, because forwarding wrote into the peer's
// stream from inside the sender's readPump.

// TestW6aInterClientUsesBoundedQueue: bob never reads his stream, alice sends
// him far more than his queue holds. Alice must keep flowing (uplink delivered,
// her own session responsive, her pumps finishable), and the undeliverable
// packets must surface as bob's drops.
func TestW6aInterClientUsesBoundedQueue(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{QueueSize: 4})
	defer func() { _ = srv.Close() }()

	aSrv, aCli := connPair()
	as, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, aSrv)
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}
	bSrv, bCli := connPair()
	bs, err := srv.Register("bob", mustIP("10.0.0.3"), netip.Addr{}, bSrv)
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}
	// bCli is never read: bob's writePump parks in the first WritePacket and his
	// queue (4 packets) fills, so every later forward has to be a drop.
	defer func() { _ = bCli.Close() }()

	const n = 64
	dst := mkPktSrc(mustIP("10.0.0.2"), mustIP("10.0.0.3"))
	for i := 0; i < n; i++ {
		// writeClient times out after 2 s. With synchronous forwarding inside
		// alice's pump the second of these never completes, which is the red
		// this test exists to catch.
		writeClient(t, aCli, dst)
	}

	// The undeliverable packets are bob's drops, not alice's.
	poll(t, func() bool { return bs.Stats().Dropped > 0 })
	// A full queue means far more drops than the queue can hold, and nothing
	// delivered (bob never read), so the delivered half of the accounting is
	// empty by construction.
	if s := bs.Stats(); s.Sent != 0 {
		t.Fatalf("bob was charged %d sends with no reader: %+v", s.Sent, s)
	}
	if s := as.Stats(); s.Dropped != 0 {
		t.Fatalf("sender alice was charged %d drops for a stalled destination: %+v", s.Dropped, s)
	}

	// Alice's uplink still works after the flood: her pump is alive.
	up := mkPktSrc(mustIP("10.0.0.2"), mustIP("8.8.8.8"))
	writeClient(t, aCli, up)
	if got := f.readPacket(t); !bytes.Equal(got, up) {
		t.Fatalf("alice's post-flood uplink did not reach the TUN: %v", got)
	}
	if got := as.Stats().Recv; got != n+1 {
		t.Fatalf("alice recv = %d, want %d", got, n+1)
	}

	// No parked goroutine: closing alice's own stream ends her session even
	// though bob's stalled stream is still open. Under the old synchronous
	// forward her pump was unreachable inside bob's stream lock and done never
	// closed until bob himself went away.
	_ = aCli.Close()
	poll(t, func() bool {
		select {
		case <-as.Done():
			return true
		default:
			return false
		}
	})
}

// TestW6aInterClientDeliveryStillCounted pins the other half of W6a's "counted"
// rule: with a reader on the far side, a forwarded packet still lands in the
// destination's Sent, and the server-wide pushed counter now covers the
// client-to-client route as well as the TUN one.
func TestW6aInterClientDeliveryStillCounted(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{QueueSize: 8})
	defer func() { _ = srv.Close() }()

	aSrv, aCli := connPair()
	as, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, aSrv)
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}
	bSrv, bCli := connPair()
	bs, err := srv.Register("bob", mustIP("10.0.0.3"), netip.Addr{}, bSrv)
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}

	pkt := mkPktSrc(mustIP("10.0.0.2"), mustIP("10.0.0.3"))
	writeClient(t, aCli, pkt)
	if got := readOne(t, bCli); !bytes.Equal(got, pkt) {
		t.Fatalf("bob did not receive the direct forward: %v", got)
	}
	poll(t, func() bool { return bs.Stats().Sent == 1 })
	if s := srv.Stats(); s.Sent != 1 {
		t.Fatalf("server-wide pushed count = %d, want 1 (the inter-client forward)", s.Sent)
	}
	if s := as.Stats(); s.Dropped != 0 || s.Sent != 0 {
		t.Fatalf("sender counters = %+v, want Sent 0 Dropped 0", s)
	}
}
