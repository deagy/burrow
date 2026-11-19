package packet

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// gatedConn wraps one end of a net.Pipe with a write gate: every Write either
// blocks until release (delivering normally, or failing with err when one is
// given). attempts signals each write attempt before it blocks, so a test can
// pin the pump at exactly one in-flight write.
type gatedConn struct {
	net.Conn
	mu        sync.Mutex
	gate      chan struct{} // closed by release()
	err       error         // delivery failure, if any
	attempts  chan struct{} // one token per Write attempt, buffered generously
	firstOnce sync.Once
}

func newGatedConn(c net.Conn) *gatedConn {
	return &gatedConn{Conn: c, gate: make(chan struct{}), attempts: make(chan struct{}, 4096)}
}

func (g *gatedConn) Write(p []byte) (int, error) {
	select {
	case g.attempts <- struct{}{}:
	default:
	}
	<-g.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.err != nil {
		return 0, g.err
	}
	return g.Conn.Write(p)
}

func (g *gatedConn) release(err error) {
	g.mu.Lock()
	g.err = err
	g.mu.Unlock()
	g.firstOnce.Do(func() { close(g.gate) })
}

// drainStream consumes everything the session's pump writes to st's peer so
// a gated downlink can finish its frames once released (net.Pipe is
// synchronous: a server-side write completes only when the test side reads).
func drainStream(st *Stream) {
	go func() {
		buf := make([]byte, MaxPacket)
		for {
			if _, err := st.ReadPacket(buf); err != nil {
				return
			}
		}
	}()
}

// waitPacket makes sure st's pump has consumed the frame from the pipe before
// the test moves on (net.Pipe hands a frame over only when the reader takes
// it).
func waitPacket(t *testing.T, st *Stream, pkt []byte) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		_ = st.WritePacket(pkt)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server pump did not consume the frame")
	}
}

// TestX1ReserveActivateRelease pins the X1/L3-3 lifecycle split: Reserve
// claims addresses WITHOUT starting any pump (nothing is forwarded, no
// register event yet), Activate starts traffic, and Release gives an
// un-activated claim back so the very next reservation succeeds.
func TestX1ReserveActivateRelease(t *testing.T) {
	dev := newFakeTUN()
	var mu sync.Mutex
	var events []string
	srv := NewServer(dev, ServerOptions{Log: func(event string, kv ...any) {
		mu.Lock()
		events = append(events, event)
		mu.Unlock()
	}})
	defer func() { _ = srv.Close() }()

	ip := netip.MustParseAddr("10.99.0.2")

	ss, err := srv.Reserve("alice", ip, netip.Addr{})
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}

	// The claim is live: a second reservation of the address is refused.
	if _, err := srv.Reserve("bob", ip, netip.Addr{}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("second reserve of a claimed ip: got %v, want ErrDuplicate", err)
	}
	// ... while nothing has been announced: the register event belongs to
	// Activate, not to the claim.
	mu.Lock()
	nEvents := len(events)
	mu.Unlock()
	if nEvents != 0 {
		t.Fatalf("log events after a bare reservation = %v, want none (register must wait for Activate)", events)
	}

	// Releasing an un-activated reservation frees the address immediately.
	ss.Release()
	carol, err := srv.Reserve("carol", ip, netip.Addr{})
	if err != nil {
		t.Fatalf("reserve after release: %v", err)
	}
	carol.Release()

	// Activating with a live stream starts traffic: an uplink packet reaches
	// the TUN only after Activate, and the register event fires there.
	cli, srvEnd := net.Pipe()
	defer func() { _ = cli.Close() }()
	ss2, err := srv.Reserve("dave", ip, netip.Addr{})
	if err != nil {
		t.Fatalf("reserve dave: %v", err)
	}
	go func() { _ = NewStream(cli).WritePacket(mkPktSrc(ip, ip)) }() // parked: no pump reads yet
	if err := ss2.Activate(NewStream(srvEnd)); err != nil {
		t.Fatalf("activate: %v", err)
	}
	select {
	case got := <-dev.toOS:
		if !bytes.Equal(got, mkPktSrc(ip, ip)) {
			t.Fatalf("uplink packet = %v, want %v", got, mkPktSrc(ip, ip))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("activated session did not forward the pending uplink")
	}
	mu.Lock()
	registered := false
	for _, e := range events {
		if e == "register" {
			registered = true
		}
	}
	mu.Unlock()
	if !registered {
		t.Fatalf("register event never fired; events=%v", events)
	}
}

// TestX1TerminalWriteEndsSession pins X1/L4-3: a stream-write failure that is
// not a packet-local validation drop ends the session with that cause,
// instead of the pump owning the address and counting drops forever on the
// tunnel Conn's sticky write error.
func TestX1TerminalWriteEndsSession(t *testing.T) {
	dev := newFakeTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()

	ip := netip.MustParseAddr("10.99.0.2")
	cli, srvEnd := net.Pipe()
	defer func() { _ = cli.Close() }()
	gated := newGatedConn(srvEnd)
	ss, err := srv.Register("alice", ip, netip.Addr{}, NewStream(gated))
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	const n = 3
	for i := 0; i < n; i++ {
		// From the TUN side to alice: routed onto her send queue.
		dev.inject(mkPkt(ip))
	}
	// Pin the write pump at its first in-flight write.
	select {
	case <-gated.attempts:
	case <-time.After(5 * time.Second):
		t.Fatal("write pump never attempted the first queued packet")
	}

	// Release with a hard write failure: every delivery from here fails.
	werr := errors.New("x1-test: injected write failure")
	gated.release(werr)

	select {
	case <-ss.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("terminal downlink write failure did not end the session (the L4-3 wedge)")
	}
	if err := ss.Err(); !errors.Is(err, werr) {
		t.Fatalf("session end reason = %v, want the injected write failure", err)
	}
	// The pump has joined, the queue is retired: the counters are final, the
	// undeliverable packets are counted (never silently vanished), and the
	// close-line wait returns. The read side is still parked on the live
	// stream — exactly what the daemon's conn Close ends — so close it first,
	// mirroring the close-line order (Detach-side close, then Wait).
	_ = cli.Close()
	ss.Wait()
	st := ss.Stats()
	if st.Sent != 0 || int(st.Dropped) != n {
		t.Fatalf("stats after terminal write failure = %+v, want %d drops and no sends", st, n)
	}
}

// TestX1DetachedPumpStopsRouting pins X1/L4-4 from the two angles the fix
// closes: a read pump quiesces the moment the session is stopped (a packet
// consumed after Detach is a drop, never a forward), and an uplink requires
// that the session still holds its table claim (comparing the packet's source
// to the session's own addresses is not ownership).
func TestX1DetachedPumpStopsRouting(t *testing.T) {
	t.Run("stop revokes authority", func(t *testing.T) {
		dev := newFakeTUN()
		srv := NewServer(dev, ServerOptions{})
		defer func() { _ = srv.Close() }()

		ipA := netip.MustParseAddr("10.99.0.2")
		ipB := netip.MustParseAddr("10.99.0.3")
		cliA, srvA := net.Pipe()
		defer func() { _ = cliA.Close() }()
		cliB, srvB := net.Pipe()
		defer func() { _ = cliB.Close() }()
		gatedB := newGatedConn(srvB)
		drainStream(NewStream(cliB))

		a, err := srv.Register("alice", ipA, netip.Addr{}, NewStream(srvA))
		if err != nil {
			t.Fatalf("register alice: %v", err)
		}
		if _, err := srv.Register("bob", ipB, netip.Addr{}, NewStream(gatedB)); err != nil {
			t.Fatalf("register bob: %v", err)
		}

		// Park alice's pump mid-route: a packet to bob is stuck in bob's
		// blocked downlink (via bob's queue).
		waitPacket(t, NewStream(cliA), mkPktSrc(ipA, ipB))
		select {
		case <-gatedB.attempts:
		case <-time.After(5 * time.Second):
			t.Fatal("bob's pump never attempted the first packet")
		}

		// Detach alice while her pump is parked; then let bob drain.
		a.Detach()
		gatedB.release(nil)

		// alice's pump resumes and blocks in ReadPacket. A new packet arrives.
		waitPacket(t, NewStream(cliA), mkPktSrc(ipA, ipB))
		// Let the pump consume it and settle its disposition.
		deadline := time.Now().Add(5 * time.Second)
		for a.Stats().Recv < 2 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if got := a.Stats().Recv; got != 2 {
			t.Fatalf("alice recv = %d, want 2", got)
		}
		// The post-Detach packet must be dropped, not routed, and nothing of
		// alice's may reach the TUN.
		deadline = time.Now().Add(2 * time.Second)
		for a.Stats().Dropped < 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if got := a.Stats().Dropped; got != 1 {
			t.Fatalf("alice dropped = %d, want 1 (post-Detach packet must not be routed)", got)
		}
		select {
		case pkt := <-dev.toOS:
			t.Fatalf("detached session uplinked %v to the TUN", pkt)
		default:
		}
	})

	t.Run("uplink requires the table claim", func(t *testing.T) {
		dev := newFakeTUN()
		srv := NewServer(dev, ServerOptions{})
		defer func() { _ = srv.Close() }()

		ipA := netip.MustParseAddr("10.99.0.2")
		cliA, srvA := net.Pipe()
		defer func() { _ = cliA.Close() }()
		a, err := srv.Register("alice", ipA, netip.Addr{}, NewStream(srvA))
		if err != nil {
			t.Fatalf("register: %v", err)
		}

		// While the claim is held, own-address traffic uplinks.
		waitPacket(t, NewStream(cliA), mkPktSrc(ipA, ipA))
		select {
		case <-dev.toOS:
		case <-time.After(5 * time.Second):
			t.Fatal("live session's own-address packet never uplinked")
		}

		// Detach WITHOUT reassignment: the pump stays alive (the stream does),
		// the claim is gone. A new own-address packet must not reach the TUN.
		a.Detach()
		waitPacket(t, NewStream(cliA), mkPktSrc(ipA, ipA))
		deadline := time.Now().Add(5 * time.Second)
		for a.Stats().Recv < 2 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		select {
		case pkt := <-dev.toOS:
			t.Fatalf("session without a table claim uplinked %v (the L4-4 ownership gap)", pkt)
		case <-time.After(200 * time.Millisecond):
		}
		if got := a.Stats().Dropped; got < 1 {
			t.Fatalf("dropped = %d, want the unowned packet counted", got)
		}
	})
}

// TestX1QueueConservationUnderDetachRace hammers X1/L4-6: producers push into
// a client's send queue while that client is detached and its write pump runs
// its final drain. Every push a producer completed must land exactly one
// final disposition (sent or dropped) before the pumps exit and the counters
// go final — the pre-fix window between push's stop-check and its enqueue
// could strand a counted-in-nobody's-bookkeeping packet in a queue whose
// final drain had already run, so the close line could under-report.
func TestX1QueueConservationUnderDetachRace(t *testing.T) {
	const producers = 8
	const per = 5000 // saturates the 256-packet queue and keeps pushes racing the detach

	dev := newFakeTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()

	ipB := netip.MustParseAddr("10.99.0.3")
	cliB, srvB := net.Pipe()
	defer func() { _ = cliB.Close() }()
	gatedB := newGatedConn(srvB)
	drainStream(NewStream(cliB))
	b, err := srv.Register("bob", ipB, netip.Addr{}, NewStream(gatedB))
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}
	var wg sync.WaitGroup
	for p := 0; p < producers; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pkt := mkPkt(ipB)
			for i := 0; i < per; i++ {
				srv.push(b.cl, pkt)
			}
		}()
	}

	// Pin bob's write pump at its first in-flight write (the gate is closed,
	// so the pump parks there and the queue backs up).
	select {
	case <-gatedB.attempts:
	case <-time.After(5 * time.Second):
		t.Fatal("bob's pump never took the first packet")
	}

	// Observation-gated: detach the moment the queue is saturated (the first
	// queue-full drop on bob is observable), so the detach lands mid-push-storm.
	deadline := time.Now().Add(5 * time.Second)
	for b.Stats().Dropped == 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Microsecond)
	}
	if b.Stats().Dropped == 0 {
		t.Fatal("push storm never filled the queue")
	}
	b.Detach()

	// Let the pumps run out: the drain delivers (gate open), the conn Close
	// (the daemon's step) wakes the parked read pump, Wait joins.
	gatedB.release(nil)
	wg.Wait() // every push call has returned: nothing is between check and enqueue
	_ = cliB.Close()
	b.Wait()

	st := b.Stats()
	want := int64(producers * per) // every issued push, including the one the pump holds in flight
	if st.Sent+st.Dropped != want {
		t.Fatalf("sent=%d dropped=%d, want sent+dropped=%d — a completed push never reached "+
			"a disposition (L4-6 stranding)", st.Sent, st.Dropped, want)
	}
}

// TestX1WaitJoinsPumps pins the close-line ordering primitive: Wait returns
// only after the pumps have run their final drain (while Detach alone does
// not wait), so a daemon that snapshots Stats behind Wait cannot lose a late
// disposition.
func TestX1WaitJoinsPumps(t *testing.T) {
	dev := newFakeTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()

	ip := netip.MustParseAddr("10.99.0.2")
	cli, srvEnd := net.Pipe()
	defer func() { _ = cli.Close() }()
	gated := newGatedConn(srvEnd)
	drainStream(NewStream(cli))
	ss, err := srv.Register("alice", ip, netip.Addr{}, NewStream(gated))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	dev.inject(mkPkt(ip))
	<-gated.attempts

	done := make(chan struct{})
	go func() {
		// The daemon's order: Detach revokes, the conn Close wakes the read
		// pump, Wait joins the finished pumps.
		ss.Detach()
		_ = cli.Close()
		ss.Wait()
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("Wait returned while the drain was still gated")
	case <-time.After(100 * time.Millisecond):
	}
	gated.release(nil)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Wait never returned after the pumps could finish")
	}
	st := ss.Stats()
	if st.Sent+st.Dropped != 1 {
		t.Fatalf("post-Wait stats = %+v, want the single packet disposed exactly once", st)
	}
}
