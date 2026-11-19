package packet

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// waitUntil polls cond until it holds or the deadline passes.
func waitUntil(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestSessionDoneOnStreamDeath is the U6 packet-layer guarantee: a protocol
// error on the client stream — the wedge that used to leave the session
// active until an unrelated eviction — closes the session's Done channel and
// records the real reason in Err.
func TestSessionDoneOnStreamDeath(t *testing.T) {
	dev := newFakeTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()

	cli, srvEnd := net.Pipe()
	defer func() { _ = cli.Close() }()
	ip := netip.MustParseAddr("10.99.0.2")
	ss, err := srv.Register("alice", ip, netip.Addr{}, NewStream(srvEnd))
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// A zero-length declared frame: the stream is unusable from here on.
	if _, err := cli.Write([]byte{0x00, 0x00}); err != nil {
		t.Fatalf("write zero-length frame: %v", err)
	}

	select {
	case <-ss.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("protocol error did not end the session (the U6 wedge)")
	}
	if err := ss.Err(); !errors.Is(err, ErrProtocol) {
		t.Errorf("session end reason = %v, want it to be ErrProtocol", err)
	}

	// An honest death plus Detach releases the address claim: the very next
	// registration of the same IP must be admitted, no eviction grace needed.
	ss.Detach()
	reborn, err := srv.Register("alice-again", ip, netip.Addr{}, NewStream(srvEnd))
	if err != nil {
		t.Fatalf("re-register after an honest death: %v", err)
	}
	_ = reborn
}

// TestSessionDoneOnCleanEOF records the clean end: Done closes, but Err stays
// nil so the daemon's close line keeps its byte-identical stopped shape.
func TestSessionDoneOnCleanEOF(t *testing.T) {
	dev := newFakeTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()

	cli, srvEnd := net.Pipe()
	ss, err := srv.Register("bob", netip.MustParseAddr("10.99.0.3"), netip.Addr{}, NewStream(srvEnd))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	_ = cli.Close() // clean end: peer closed with nothing pending

	select {
	case <-ss.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("clean EOF did not end the session")
	}
	if err := ss.Err(); err != nil {
		t.Errorf("clean end recorded reason %v, want nil", err)
	}
}

// TestAllReturnsToBaselineAfterReconnects is the lane-3 DP1 fix: the live
// client set must return to its baseline after N reconnects, not carry one
// dead client per reconnect.
func TestAllReturnsToBaselineAfterReconnects(t *testing.T) {
	dev := newFakeTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()

	ip := netip.MustParseAddr("10.99.0.4")
	const rounds = 5
	for i := 0; i < rounds; i++ {
		cli, srvEnd := net.Pipe()
		ss, err := srv.Register("reconnect", ip, netip.Addr{}, NewStream(srvEnd))
		if err != nil {
			t.Fatalf("round %d register: %v", i, err)
		}
		// The client goes away for real: the stream ends, the session is
		// detached — the exact order the daemon follows at session end.
		_ = cli.Close()
		<-ss.Done()
		ss.Detach()

		// The reaper drops the client once both pumps are gone.
		waitUntil(t, 5*time.Second, "Server.all to return to baseline", func() bool {
			srv.mu.Lock()
			defer srv.mu.Unlock()
			return len(srv.all) == 0
		})
	}
}

// TestPushAfterWritePumpEndCountsDropped pins the U6 counter honesty: once the
// session's writer has stopped, a packet pushed into its queue can never be
// delivered, so it counts as dropped for the client and never inflates the
// server-wide sent total.
func TestPushAfterWritePumpEndCountsDropped(t *testing.T) {
	dev := newFakeTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()

	cli, srvEnd := net.Pipe()
	defer func() { _ = cli.Close() }()
	ss, err := srv.Register("carol", netip.MustParseAddr("10.99.0.5"), netip.Addr{}, NewStream(srvEnd))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	c := ss.cl
	sentBefore := srv.Stats().Sent

	ss.Detach()
	// Let the write pump finish its final drain so no leftover queue entry
	// can still be delivered.
	time.Sleep(50 * time.Millisecond)

	srv.push(c, []byte{0x45, 0x01})

	if got := srv.Stats().Sent; got != sentBefore {
		t.Errorf("server Sent = %d after push, want the unchanged baseline %d", got, sentBefore)
	}
	if got := ss.Stats().Dropped; got == 0 {
		t.Error("push after the write pump ended must count a client drop")
	}
}

// TestDrainLineTotalsMatchPushedTraffic is the packet-side counterpart of the
// drain-line append: the server-wide totals must reflect what the demux
// actually did (one routed packet counted as a send, one unroutable as a
// drop) so the fields the daemon logs are the truth.
func TestDrainLineTotalsMatchPushedTraffic(t *testing.T) {
	dev := newFakeTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()

	cli, srvEnd := net.Pipe()
	defer func() { _ = cli.Close() }()
	ip := netip.MustParseAddr("10.99.0.6")
	if _, err := srv.Register("dave", ip, netip.Addr{}, NewStream(srvEnd)); err != nil {
		t.Fatalf("register: %v", err)
	}

	routed := mkPkt(ip)
	dev.inject(routed)
	got := readOne(t, NewStream(cli))
	if !bytes.Equal(got, routed) {
		t.Fatalf("routed packet = %v, want %v", got, routed)
	}
	dev.inject(mkPkt(netip.MustParseAddr("10.99.0.9"))) // unroutable
	waitUntil(t, 5*time.Second, "the unroutable packet to be dropped", func() bool {
		return srv.Stats().Dropped == 1
	})

	st := srv.Stats()
	if st.Recv != 2 {
		t.Errorf("Recv = %d, want 2", st.Recv)
	}
	if st.Sent != 1 {
		t.Errorf("Sent = %d, want 1", st.Sent)
	}
}
