package packet

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// fakeTUN is an in-memory io.ReadWriter used as a server/TUN endpoint. Read
// returns one injected packet, io.EOF for a nil injection (a device ending its
// own stream), or the closed-device error once Close has run; Write records one
// packet for the test.
type fakeTUN struct {
	fromOS    chan []byte // test -> server (server reads these)
	toOS      chan []byte // server -> test (test reads these)
	closeOnce sync.Once
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{
		fromOS: make(chan []byte, 128),
		toOS:   make(chan []byte, 128),
	}
}

func (f *fakeTUN) Read(p []byte) (int, error) {
	pkt, ok := <-f.fromOS
	if !ok {
		// Closed by this process. The kernel-backed device answers a closed fd
		// with an error naming os.ErrClosed and never with a clean io.EOF, and
		// that difference is the entire content of the honest end classes: a
		// device this process closed is teardown's own footprint, while a
		// device that ends its stream on its own under a live session is this
		// side's failure. A fake that answered its own Close with io.EOF lets
		// the fixture, rather than the kernel, decide which class a session
		// end lands in.
		return 0, errClosedDevice
	}
	if pkt == nil {
		// A nil injection is the device ending its own stream: a clean end of
		// stream with nobody having closed it.
		return 0, io.EOF
	}
	return copy(p, pkt), nil
}

// errClosedDevice is how the real device answers a Read after this process
// closed it (pkg/tun wraps os.ErrClosed for exactly this reason). Test-side so
// the fixture and the tests that rely on it name one shape.
var errClosedDevice = fmt.Errorf("tun: device closed: %w", os.ErrClosed)

func (f *fakeTUN) Write(p []byte) (int, error) {
	f.toOS <- append([]byte(nil), p...)
	return len(p), nil
}

func (f *fakeTUN) inject(pkt []byte) { f.fromOS <- pkt }

func (f *fakeTUN) Close() error {
	f.closeOnce.Do(func() { close(f.fromOS) })
	return nil
}

func (f *fakeTUN) readPacket(t *testing.T) []byte {
	t.Helper()
	select {
	case pkt := <-f.toOS:
		return pkt
	case <-time.After(2 * time.Second):
		t.Fatal("timeout reading TUN packet")
		return nil
	}
}

func mustIP(s string) netip.Addr { return netip.MustParseAddr(s) }

// mkPkt builds a 20-byte IPv4 packet whose destination is ip.
func mkPkt(ip netip.Addr) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45 // v4, IHL 5
	b := ip.As4()
	copy(pkt[16:20], b[:])
	return pkt
}

// mkPktSrc builds a 20-byte IPv4 packet with an explicit source address.
// Source binding makes the source matter for every client-sent frame, so
// uplink and forward tests set it to the sending session's assigned address.
func mkPktSrc(src, dst netip.Addr) []byte {
	pkt := mkPkt(dst)
	s := src.As4()
	copy(pkt[12:16], s[:])
	return pkt
}

// mkNonIPv4 builds a 20-byte packet with version nibble 3 (not IPv4).
func mkNonIPv4() []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x35
	b := mustIP("1.2.3.4").As4()
	copy(pkt[16:20], b[:])
	return pkt
}

// poll waits until cond is true or the test times out.
func poll(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within timeout")
}

func connPair() (*Stream, *Stream) {
	r, w := net.Pipe()
	return NewStream(r), NewStream(w)
}

// writeClient writes pkt to st (blocking with a timeout), failing the test on error.
func writeClient(t *testing.T, st *Stream, pkt []byte) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- st.WritePacket(pkt) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("client WritePacket: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout writing to client stream")
	}
}

// blockingRW is an io.ReadWriter whose Write blocks forever, so a client
// write-pump delivers nothing and the queue fills. `grabbed` is closed on the
// first Write so a test can pin the write-pump to exactly one in-flight packet.
type blockingRW struct {
	writeCh chan []byte
	readCh  chan []byte
	grabbed chan struct{}
	once    sync.Once
}

func newBlockingRW() *blockingRW {
	return &blockingRW{
		writeCh: make(chan []byte),
		readCh:  make(chan []byte),
		grabbed: make(chan struct{}),
	}
}

func (b *blockingRW) Read(p []byte) (int, error) {
	pkt, ok := <-b.readCh
	if !ok {
		return 0, io.EOF
	}
	return copy(p, pkt), nil
}

func (b *blockingRW) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.grabbed) })
	<-b.writeCh
	return len(p), nil
}

func (b *blockingRW) Close() error {
	close(b.writeCh)
	close(b.readCh)
	return nil
}

// stepRW records every Write payload, parking the first (and every later)
// Write inside Write until the test closes release. Close closes the Read
// side so the client's readPump can end cleanly.
type stepRW struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	closed  chan struct{}
}

func newStepRW() *stepRW {
	return &stepRW{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		closed:  make(chan struct{}),
	}
}

func (w *stepRW) Read(_ []byte) (int, error) {
	<-w.closed
	return 0, io.EOF
}

func (w *stepRW) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.buf.Write(p)
	w.mu.Unlock()
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return len(p), nil
}

func (w *stepRW) Close() error {
	select {
	case <-w.closed:
	default:
		close(w.closed)
	}
	return nil
}

func (w *stepRW) bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.buf.Bytes()...)
}

// TestServerTunQueueCopy pins that the TUN->client queue owns its packets:
// readTUN reuses a single read buffer, so a packet still queued while the
// next TUN read lands must not be overwritten. The enqueue therefore takes an
// owned copy instead of aliasing the reused buffer — the aliasing shows up as
// a race-detector failure when the next read lands while an earlier packet is
// still queued.
func TestServerTunQueueCopy(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{})
	defer func() { _ = srv.Close() }()

	cli := newStepRW()
	if _, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, NewStream(cli)); err != nil {
		t.Fatalf("register: %v", err)
	}

	// Distinct byte patterns on the same route (registered tun_ip) so the
	// delivered stream can be checked per packet; C is unroutable and only
	// exists to force one more read into the server's shared buffer.
	pktA := append(mkPkt(mustIP("10.0.0.2")), 0xAA, 0xAA, 0xAA, 0xAA)
	pktB := append(mkPkt(mustIP("10.0.0.2")), 0xBB, 0xBB, 0xBB, 0xBB)
	pktC := append(mkPkt(mustIP("10.0.0.99")), 0xCC, 0xCC, 0xCC, 0xCC)

	// A is dequeued by writePump and parked inside a blocked client Write.
	f.inject(pktA)
	<-cli.entered
	// B is enqueued while A is parked; under the aliasing bug B shares the
	// server's read buffer.
	f.inject(pktB)
	// C overwrites that buffer before B is ever delivered; the counted drop
	// proves the overwrite already happened.
	f.inject(pktC)
	poll(t, func() bool { return int(srv.Stats().Dropped) >= 1 })

	close(cli.release) // A is written, then B is dequeued and written
	poll(t, func() bool {
		g := cli.bytes()
		return bytes.Contains(g, pktA) && bytes.Contains(g, pktB)
	})

	got := cli.bytes()
	if !bytes.Contains(got, pktA) {
		t.Fatalf("delivered stream lacks packet A: %d bytes", len(got))
	}
	if !bytes.Contains(got, pktB) {
		t.Fatalf("queued packet B was overwritten before delivery (aliasing bug)")
	}
	if bytes.Contains(got, pktC) {
		t.Fatalf("unroutable packet C leaked into the client stream")
	}
}

func TestServerDemux(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{ClientToClient: true})
	defer func() { _ = srv.Close() }()

	aSrv, aCli := connPair()
	bSrv, bCli := connPair()

	as, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, aSrv)
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}
	bs, err := srv.Register("bob", mustIP("10.0.0.3"), netip.Addr{}, bSrv)
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}
	_ = as
	_ = bs

	t.Run("TUN to assigned client", func(t *testing.T) {
		f.inject(mkPkt(mustIP("10.0.0.3")))
		got := readOne(t, bCli)
		if !bytes.Equal(mkPkt(mustIP("10.0.0.3")), got) {
			t.Fatalf("bob did not receive its TUN packet: %v", got)
		}
	})

	t.Run("client to uplink when unmatched", func(t *testing.T) {
		writeClient(t, aCli, mkPktSrc(mustIP("10.0.0.2"), mustIP("8.8.8.8")))
		got := f.readPacket(t)
		if !bytes.Equal(mkPktSrc(mustIP("10.0.0.2"), mustIP("8.8.8.8")), got) {
			t.Fatalf("uplink did not receive alice's unmatched packet: %v", got)
		}
	})

	t.Run("client to client direct", func(t *testing.T) {
		writeClient(t, aCli, mkPktSrc(mustIP("10.0.0.2"), mustIP("10.0.0.3")))
		got := readOne(t, bCli)
		if !bytes.Equal(mkPktSrc(mustIP("10.0.0.2"), mustIP("10.0.0.3")), got) {
			t.Fatalf("bob did not receive alice's direct packet: %v", got)
		}
	})

	t.Run("no-IPv4 dropped", func(t *testing.T) {
		writeClient(t, aCli, mkNonIPv4())
		poll(t, func() bool { return int(as.Stats().Dropped) == 1 })
	})

	t.Run("unroutable dropped from TUN", func(t *testing.T) {
		f.inject(mkPkt(mustIP("10.0.0.99")))
		poll(t, func() bool { return int(srv.Stats().Dropped) >= 1 })
	})
}

// TestServerClientToClient pins the bridge switch (the 2026-12 review ruling
// keeps the default off): with the switch
// off (the default), an alice->bob packet is written to the server TUN like
// any other routed packet (host netfilter/routing decides) — bob's session
// queue stays silent; with it on (the opt-in), the packet is pushed straight
// into bob's queue with nothing written to the TUN. Two distinct witnesses,
// one per case, and the same frame in both.
func TestServerClientToClient(t *testing.T) {
	t.Run("off (default) writes the packet to the TUN, bob's queue stays silent", func(t *testing.T) {
		f := newFakeTUN()
		srv := NewServer(f, ServerOptions{}) // ClientToClient defaults to false
		defer func() { _ = srv.Close() }()

		aSrv, aCli := connPair()
		bSrv, _ := connPair()
		as, _ := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, aSrv)
		bs, _ := srv.Register("bob", mustIP("10.0.0.3"), netip.Addr{}, bSrv)

		// alice -> bob (peer-addressed). Off: no delivery to bob, the packet
		// rides the TUN instead.
		writeClient(t, aCli, mkPktSrc(mustIP("10.0.0.2"), mustIP("10.0.0.3")))
		got := f.readPacket(t)
		if !bytes.Equal(mkPktSrc(mustIP("10.0.0.2"), mustIP("10.0.0.3")), got) {
			t.Fatalf("TUN did not receive alice's peer-addressed packet: %v", got)
		}
		poll(t, func() bool { return int(as.Stats().Recv) == 1 })
		// Bob's queue never took the packet: no Sent, Recv, or Dropped, and
		// the sending session kept zero Dropped (the TUN write succeeded).
		if s := bs.Stats(); s.Sent != 0 || s.Recv != 0 || s.Dropped != 0 {
			t.Errorf("bob's counters = %+v with the switch off, want all zero", s)
		}
		if s := as.Stats(); s.Dropped != 0 {
			t.Errorf("alice's Dropped = %d with the switch off, want 0", s.Dropped)
		}
	})

	t.Run("on (opt-in) forwards the frame to bob's queue, TUN stays silent", func(t *testing.T) {
		f := newFakeTUN()
		srv := NewServer(f, ServerOptions{ClientToClient: true})
		defer func() { _ = srv.Close() }()

		aSrv, aCli := connPair()
		bSrv, bCli := connPair()
		as, _ := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, aSrv)
		bs, _ := srv.Register("bob", mustIP("10.0.0.3"), netip.Addr{}, bSrv)

		// alice -> bob direct forward.
		writeClient(t, aCli, mkPktSrc(mustIP("10.0.0.2"), mustIP("10.0.0.3")))
		got := readOne(t, bCli)
		if !bytes.Equal(mkPktSrc(mustIP("10.0.0.2"), mustIP("10.0.0.3")), got) {
			t.Fatalf("bob did not get alice's packet: %v", got)
		}
		poll(t, func() bool { return int(bs.Stats().Sent) == 1 })
		poll(t, func() bool { return int(as.Stats().Recv) == 1 })
		select {
		case pkt := <-f.toOS:
			t.Errorf("TUN sink saw %v with the switch on, want silence", pkt)
		default:
		}
	})
}

func TestServerDropNoRoute(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{})
	defer func() { _ = srv.Close() }()

	aSrv, _ := connPair()
	if _, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, aSrv); err != nil {
		t.Fatal(err)
	}

	// Inject an unroutable TUN packet (dest not registered).
	f.inject(mkPkt(mustIP("192.0.2.1")))
	poll(t, func() bool { return int(srv.Stats().Dropped) >= 1 })
	if int(srv.Stats().Recv) < 1 {
		t.Fatalf("expected the TUN goroutine to read at least one packet")
	}
}

func TestServerQueueDrop(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{QueueSize: 5})
	defer func() { _ = srv.Close() }()

	br := newBlockingRW()
	bSt := NewStream(br)
	bs, err := srv.Register("bob", mustIP("10.0.0.3"), netip.Addr{}, bSt)
	if err != nil {
		t.Fatal(err)
	}

	const q, m = 5, 50
	// Inject one packet so the write-pump grabs it and blocks (k=1 in-flight).
	f.inject(mkPkt(mustIP("10.0.0.3")))
	<-br.grabbed // write-pump has taken 1 packet and is stuck in Write
	// Inject the rest; the queue (cap q) now has q-1 free, so m-q-1 drop.
	for i := 0; i < m-1; i++ {
		f.inject(mkPkt(mustIP("10.0.0.3")))
	}
	poll(t, func() bool { return int(bs.Stats().Dropped) == m-q-1 })
	if s := bs.Stats(); s.Sent != 0 {
		t.Fatalf("expected 0 sent (write-pump blocked), got %d", s.Sent)
	}
}

func TestServerDuplicateRegister(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{})
	defer func() { _ = srv.Close() }()

	a1, _ := connPair()
	if _, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, a1); err != nil {
		t.Fatal("first register should succeed:", err)
	}
	// second registration of the SAME ip -> ErrDuplicate
	a2, _ := connPair()
	if _, err := srv.Register("alice2", mustIP("10.0.0.2"), netip.Addr{}, a2); !isDuplicate(err) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	// a different ip registers fine
	a3, _ := connPair()
	if _, err := srv.Register("carol", mustIP("10.0.0.4"), netip.Addr{}, a3); err != nil {
		t.Fatal("different IP should register:", err)
	}
}

func TestServerDetach(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{})
	aSrv, _ := connPair()
	bs, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, aSrv)
	if err != nil {
		t.Fatal(err)
	}
	bs.Detach()
	bs.Detach() // idempotent
	if err := srv.Close(); err != nil {
		t.Fatalf("close after detach: %v", err)
	}
}

func TestServerDetachRacesReconnect(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{})
	defer func() { _ = srv.Close() }()

	ip := mustIP("10.0.0.2")
	s1r, _ := connPair()
	ss1, err := srv.Register("a", ip, netip.Addr{}, s1r)
	if err != nil {
		t.Fatal(err)
	}
	ss1.Detach() // evicts session 1 from the table

	s2r, s2c := connPair()
	ss2, err := srv.Register("b", ip, netip.Addr{}, s2r)
	if err != nil {
		t.Fatalf("reconnect at same IP should succeed: %v", err)
	}

	// A stale second detach of session 1 must not evict the reconnect.
	ss1.Detach()

	// Session 2 is still routable: a TUN packet for ip reaches its client.
	f.inject(mkPkt(ip))
	got := readOne(t, s2c)
	if !bytes.Equal(mkPkt(ip), got) {
		t.Fatalf("reconnected session not routable after stale detach: %v", got)
	}
	poll(t, func() bool { return int(ss2.Stats().Sent) >= 1 })
}

func TestServerCloseIdempotent(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{})
	aSrv, _ := connPair()
	if _, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, aSrv); err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close (idempotent): %v", err)
	}
}

func isDuplicate(err error) bool {
	return err != nil && bytes.Contains([]byte(err.Error()), []byte("already registered"))
}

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

// TestReserveActivateRelease pins the lifecycle split: Reserve
// claims addresses WITHOUT starting any pump (nothing is forwarded, no
// register event yet), Activate starts traffic, and Release gives an
// un-activated claim back so the very next reservation succeeds.
func TestReserveActivateRelease(t *testing.T) {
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

// TestTerminalWriteEndsSession pins that a stream-write failure that is
// not a packet-local validation drop ends the session with that cause,
// instead of the pump owning the address and counting drops forever on the
// tunnel Conn's sticky write error.
func TestTerminalWriteEndsSession(t *testing.T) {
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
	werr := errors.New("injected write failure")
	gated.release(werr)

	select {
	case <-ss.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("terminal downlink write failure did not end the session (the wedged-session case)")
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

// TestDetachedPumpStopsRouting pins routing authority from the two angles the
// fix closes: a read pump quiesces the moment the session is stopped (a packet
// consumed after Detach is a drop, never a forward), and an uplink requires
// that the session still holds its table claim (comparing the packet's source
// to the session's own addresses is not ownership).
func TestDetachedPumpStopsRouting(t *testing.T) {
	t.Run("stop revokes authority", func(t *testing.T) {
		dev := newFakeTUN()
		srv := NewServer(dev, ServerOptions{ClientToClient: true})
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
			t.Fatalf("session without a table claim uplinked %v (the ownership gap)", pkt)
		case <-time.After(200 * time.Millisecond):
		}
		if got := a.Stats().Dropped; got < 1 {
			t.Fatalf("dropped = %d, want the unowned packet counted", got)
		}
	})
}

// TestOwnsGatesRoutingWhenClaimEvictedWithPumpLive pins the route-path
// !s.owns(c) check in the case that guards it: the session's table claim is
// evicted (a reconnect remapped the address — the daemon's Reserve/Activate
// or the Detach path) while the old pump is STILL live on its open stream.
// TestDetachedPumpStopsRouting exercises the stop channel instead — Stop is
// closed before the claim is dropped, so the stop check always fires first
// and owns() is never the operative gate. Here the claim is evicted directly
// (srv.evict) while stop stays open, making owns() the only gate between the
// stale pump and the TUN. A packet whose destination no client owns must be
// dropped (counted) and never uplinked, and the stale session must not
// forward through the NEW generation either.
func TestOwnsGatesRoutingWhenClaimEvictedWithPumpLive(t *testing.T) {
	dev := newFakeTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()

	ipA := netip.MustParseAddr("10.99.0.2")
	cliA, srvA := net.Pipe()
	defer func() { _ = cliA.Close() }()

	old, err := srv.Register("alice-old", ipA, netip.Addr{}, NewStream(srvA))
	if err != nil {
		t.Fatalf("register old alice: %v", err)
	}

	// Remap the same IP to a new generation: the old session's claim is
	// evicted while its stop channel stays open and its stream stays live,
	// so the old pump is still reading. The new session must claim the IP.
	srv.evict(old.cl)

	cliB, srvB := net.Pipe()
	defer func() { _ = cliB.Close() }()
	drainStream(NewStream(cliB))
	newSess, err := srv.Register("alice-new", ipA, netip.Addr{}, NewStream(srvB))
	if err != nil {
		t.Fatalf("register new alice (same IP): %v", err)
	}

	// An unroutable destination (no client owns it): the stale pump must not
	// inject it onto the shared TUN.
	stale := mkPktSrc(ipA, netip.MustParseAddr("10.99.0.99"))
	waitPacket(t, NewStream(cliA), stale)
	deadline := time.Now().Add(5 * time.Second)
	for old.Stats().Recv < 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := old.Stats().Recv; got != 1 {
		t.Fatalf("old pump recv = %d, want 1", got)
	}

	deadline = time.Now().Add(5 * time.Second)
	for old.Stats().Dropped < 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := old.Stats().Dropped; got != 1 {
		t.Fatalf("old pump dropped = %d, want 1 (the stale packet must not uplink)", got)
	}
	// Nothing stale may reach the TUN.
	select {
	case pkt := <-dev.toOS:
		t.Fatalf("stale session uplinked %v to the TUN", pkt)
	case <-time.After(200 * time.Millisecond):
	}
	// The new generation must not receive the stale packet either.
	if got := newSess.Stats().Sent; got != 0 {
		t.Fatalf("new session sent = %d, want 0 (the stale packet must not forward)", got)
	}

	// And the new generation itself still uplinks its own live traffic.
	waitPacket(t, NewStream(cliB), mkPktSrc(ipA, ipA))
	select {
	case <-dev.toOS:
	case <-time.After(5 * time.Second):
		t.Fatal("live new generation's own-address packet never uplinked")
	}
}

// TestQueueConservationUnderDetachRace hammers queue conservation: producers push into
// a client's send queue while that client is detached and its write pump runs
// its final drain. Every push a producer completed must land exactly one
// final disposition (sent or dropped) before the pumps exit and the counters
// go final — the pre-fix window between push's stop-check and its enqueue
// could strand a counted-in-nobody's-bookkeeping packet in a queue whose
// final drain had already run, so the close line could under-report.
func TestQueueConservationUnderDetachRace(t *testing.T) {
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
			"a disposition (a stranded packet)", st.Sent, st.Dropped, want)
	}
}

// TestWaitJoinsPumps pins the close-line ordering primitive: Wait returns
// only after the pumps have run their final drain (while Detach alone does
// not wait), so a daemon that snapshots Stats behind Wait cannot lose a late
// disposition.
func TestWaitJoinsPumps(t *testing.T) {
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

// The inter-client queueing pin:
// client-to-client forwarding goes through the destination's bounded queue, so
// one client that stops reading can stall itself but never its senders.
//
// The fixture is deliberately the worst case: net.Pipe is unbuffered and
// synchronous, so a client that never reads parks its own
// writePump inside WritePacket for the life of the session — which is exactly
// what used to park every SENDER too, because forwarding wrote into the peer's
// stream from inside the sender's readPump.

// TestInterClientUsesBoundedQueue: bob never reads his stream, alice sends
// him far more than his queue holds. Alice must keep flowing (uplink delivered,
// her own session responsive, her pumps finishable), and the undeliverable
// packets must surface as bob's drops.
func TestInterClientUsesBoundedQueue(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{QueueSize: 4, ClientToClient: true})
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

// TestInterClientDeliveryStillCounted pins the other half of the "counted"
// rule: with a reader on the far side, a forwarded packet still lands in the
// destination's Sent, and the server-wide pushed counter now covers the
// client-to-client route as well as the TUN one.
func TestInterClientDeliveryStillCounted(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{QueueSize: 8, ClientToClient: true})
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
	// The server-wide pushed counter is bumped after the queue handoff, so the
	// destination's per-client sent can lead it under load; gate on the
	// server-wide counter observing the forward before asserting its exact value.
	poll(t, func() bool { return srv.Stats().Sent == 1 })
	if s := srv.Stats(); s.Sent != 1 {
		t.Fatalf("server-wide pushed count = %d, want 1 (the inter-client forward)", s.Sent)
	}
	if s := as.Stats(); s.Dropped != 0 || s.Sent != 0 {
		t.Fatalf("sender counters = %+v, want Sent 0 Dropped 0", s)
	}
}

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

// TestSessionDoneOnStreamDeath is the packet-layer session-lifecycle
// guarantee: a protocol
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
		t.Fatal("protocol error did not end the session (the wedged-session case)")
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

// TestAllReturnsToBaselineAfterReconnects pins the live-set fix: the live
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

// TestPushAfterWritePumpEndCountsDropped pins counter honesty: once the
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

// errPlaneGone is the injected TUN read failure for the plane-death tests.
var errPlaneGone = errors.New("tun device gone")

// failingTUN serves the packets pushed to in, then — once more than failAfter
// reads have happened — fails every read with err. Closing it ends reads with
// io.EOF like a real device teardown.
type failingTUN struct {
	in        chan []byte
	failAfter int
	err       error
	closed    chan struct{}
	once      sync.Once

	mu    sync.Mutex
	reads int
}

func newFailingTUN(failAfter int, err error) *failingTUN {
	return &failingTUN{
		in:        make(chan []byte, 16),
		failAfter: failAfter,
		err:       err,
		closed:    make(chan struct{}),
	}
}

func (f *failingTUN) Read(p []byte) (int, error) {
	f.mu.Lock()
	f.reads++
	n := f.reads
	f.mu.Unlock()
	if f.failAfter > 0 && n > f.failAfter {
		return 0, f.err
	}
	pkt, ok := <-f.in
	if !ok {
		return 0, io.EOF
	}
	return copy(p, pkt), nil
}

func (f *failingTUN) Write(p []byte) (int, error) { return len(p), nil }

func (f *failingTUN) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

// deadEndTUN ends the first read with (0, nil): a clean end nobody asked for.
type deadEndTUN struct{}

func (deadEndTUN) Read([]byte) (int, error)    { return 0, nil }
func (deadEndTUN) Write(p []byte) (int, error) { return len(p), nil }
func (deadEndTUN) Close() error                { return nil }

// planeRecorder collects OnPlaneDeath calls on a buffered channel so tests can
// assert the callback fired, with what, and how often.
type planeRecorder struct {
	calls chan error
}

func newPlaneRecorder() *planeRecorder {
	return &planeRecorder{calls: make(chan error, 8)}
}

func (r *planeRecorder) onPlaneDeath(err error) { r.calls <- err }

// one waits for a call; it fails the test when none arrives.
func (r *planeRecorder) one(t *testing.T, what string) error {
	t.Helper()
	select {
	case err := <-r.calls:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("no plane-death call for %s", what)
		return nil
	}
}

// quiet asserts no call arrives within the grace window.
func (r *planeRecorder) quiet(t *testing.T, within time.Duration) {
	t.Helper()
	select {
	case err := <-r.calls:
		t.Fatalf("unexpected plane-death call: %v", err)
	case <-time.After(within):
	}
}

// TestServerPlaneDeathAfterReads covers plane death at the packet layer: a TUN read
// error that is not the server's own teardown fires OnPlaneDeath exactly once,
// carrying the read error.
func TestServerPlaneDeathAfterReads(t *testing.T) {
	dev := newFailingTUN(2, errPlaneGone)
	rec := newPlaneRecorder()
	srv := NewServer(dev, ServerOptions{OnPlaneDeath: rec.onPlaneDeath})

	addr := netip.MustParseAddr("10.99.0.2")
	stC, stS := net.Pipe()
	defer func() { _ = stC.Close() }()
	sess, err := srv.Register("c1", addr, netip.Addr{}, NewStream(stS))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer sess.Detach()

	// Two packets survive; the third read fails.
	dev.in <- []byte{0x45, 0x01}
	dev.in <- []byte{0x45, 0x02}

	if got := rec.one(t, "the failing read"); !errors.Is(got, errPlaneGone) {
		t.Errorf("plane-death error = %v, want %v", got, errPlaneGone)
	}
	// Exactly once: the loop returns after reporting, and a later Close must
	// not report the expected teardown as a second death.
	rec.quiet(t, 100*time.Millisecond)
	_ = srv.Close()
	rec.quiet(t, 100*time.Millisecond)
}

// TestServerCloseIsQuietTeardown pins the other half of the rule: a read error
// that follows the server's own Close is expected teardown and never reaches
// OnPlaneDeath.
func TestServerCloseIsQuietTeardown(t *testing.T) {
	dev := newFakeTUN()
	rec := newPlaneRecorder()
	srv := NewServer(dev, ServerOptions{OnPlaneDeath: rec.onPlaneDeath})

	if err := srv.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	_ = dev.Close() // unblocks the read with io.EOF, after closed was set
	rec.quiet(t, 200*time.Millisecond)
}

// TestServerCleanEndIsPlaneDeath covers the (0, nil) end: a TUN that ends its
// reads on its own, while nobody closed the server, is a dead plane reported
// with io.EOF as the cause.
func TestServerCleanEndIsPlaneDeath(t *testing.T) {
	rec := newPlaneRecorder()
	srv := NewServer(deadEndTUN{}, ServerOptions{OnPlaneDeath: rec.onPlaneDeath})
	defer func() { _ = srv.Close() }()

	if got := rec.one(t, "the clean end"); !errors.Is(got, io.EOF) {
		t.Errorf("plane-death error = %v, want io.EOF", got)
	}
}

// TestSourceBinding pins the uplink source-address binding: a session may
// only send packets whose source is one of its assigned addresses of the
// packet's family. A mismatch is dropped, counted per session (Spoofed, not
// Dropped), and warned to the operator exactly once per session; a v6 packet
// on a v4-only session is a mismatch with assigned "none"; non-IP frames keep
// counting as ordinary drops.
func TestSourceBinding(t *testing.T) {
	f := newFakeTUN()
	var mu sync.Mutex
	var events []string
	srv := NewServer(f, ServerOptions{ClientToClient: true, OnSpoofed: func(id, src, assigned string) {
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
		// The spoof counter increments on alice's read pump; bob's sent
		// total increments on bob's downlink pump, a different goroutine —
		// so poll for both instead of trusting one side to imply the other.
		poll(t, func() bool { return as.Stats().Spoofed == 1 && bs.Stats().Sent == 1 })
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

// Regression tests: the packet counters are typed atomics (atomic.Int64)
// so 64-bit access is safe on 32-bit builds, where raw int64 fields at
// unaligned offsets panic under sync/atomic. These cover the round trip, the
// Stats value semantics, and the counters under concurrent pumps + concurrent
// Stats readers (run with -race).

// xfixIPv4 builds a minimal 20-byte IPv4 header packet with the given source
// and destination; ParseIPv4Src/ParseIPv4Dest only need the fixed offsets.
func xfixIPv4(src, dst netip.Addr) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45 // IPv4, 20-byte header
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	return pkt
}

// TestServerCountersConcurrent drives both server pump directions while
// Stats is read concurrently from the session and the server, verifying the
// typed-atomic session and server-wide counters (sent/recv/dropped/spoofed and
// the tunSent/tunRecv/tunDropped trio) exactly and race-free.
func TestServerCountersConcurrent(t *testing.T) {
	const up, down, spoofed = 40, 40, 5
	ip := netip.MustParseAddr("10.99.0.2")
	other := netip.MustParseAddr("10.9.9.9")

	srvCA, cliCA := net.Pipe() // server <-> test-side client stream
	srvTun, testTun := net.Pipe()
	srv := NewServer(srvTun, ServerOptions{})
	ss, err := srv.Register("l42", ip, netip.Addr{}, NewStream(srvCA))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	cli := NewStream(cliCA)
	cliUp := xfixIPv4(ip, ip)       // src and dst are the client's own -> uplink
	cliSpoof := xfixIPv4(other, ip) // wrong source -> spoofed drop
	tunDown := xfixIPv4(other, ip)  // from the TUN toward the client -> queue

	// Drain the uplink side of the shared TUN; uplink writes must not block the
	// read pump. Exits when the server closes its end on Close.
	var uplinkSeen atomic.Int64
	var tunDrain sync.WaitGroup
	tunDrain.Add(1)
	go func() {
		defer tunDrain.Done()
		buf := make([]byte, MaxPacket)
		for {
			n, err := testTun.Read(buf)
			if err != nil {
				return
			}
			if n > 0 {
				uplinkSeen.Add(1)
			}
		}
	}()

	// Read the client side of the session stream so writePump never stalls.
	var downSeen atomic.Int64
	var cliRead sync.WaitGroup
	cliRead.Add(1)
	go func() {
		defer cliRead.Done()
		buf := make([]byte, MaxPacket)
		for {
			if _, err := cli.ReadPacket(buf); err != nil {
				return
			}
			downSeen.Add(1)
		}
	}()

	// Hammer Stats from both surfaces while traffic flows.
	var statsDone sync.WaitGroup
	statsDone.Add(2)
	go func() {
		defer statsDone.Done()
		for i := 0; i < 2000; i++ {
			_ = ss.Stats()
			_ = srv.Stats()
		}
	}()
	go func() {
		defer statsDone.Done()
		for i := 0; i < 2000; i++ {
			_ = ss.Stats()
			cli.Stats()
		}
	}()

	go func() {
		for i := 0; i < up; i++ {
			if err := cli.WritePacket(cliUp); err != nil {
				t.Errorf("uplink write: %v", err)
				return
			}
		}
	}()
	go func() {
		for i := 0; i < spoofed; i++ {
			if err := cli.WritePacket(cliSpoof); err != nil {
				t.Errorf("spoof write: %v", err)
				return
			}
		}
	}()
	go func() {
		for i := 0; i < down; i++ {
			if _, err := testTun.Write(tunDown); err != nil {
				t.Errorf("downlink inject: %v", err)
				return
			}
		}
	}()

	statsDone.Wait()
	xfixWaitFor(t, "all uplink drained", func() bool { return uplinkSeen.Load() == up })
	xfixWaitFor(t, "all downlink delivered", func() bool { return downSeen.Load() == down })
	xfixWaitFor(t, "session counters settled", func() bool {
		st := ss.Stats()
		return st.Sent == down && st.Recv == up+spoofed && st.Spoofed == spoofed && st.Dropped == 0
	})
	xfixWaitFor(t, "server counters settled", func() bool {
		st := srv.Stats()
		return st.Sent == down && st.Recv == down && st.Dropped == 0
	})
	st := ss.Stats()
	if st.Sent != down || st.Recv != up+spoofed || st.Dropped != 0 || st.Spoofed != spoofed {
		t.Errorf("session Stats() = %+v, want {Sent:%d Recv:%d Dropped:0 Spoofed:%d}", st, down, up+spoofed, spoofed)
	}
	if srvSt := srv.Stats(); srvSt.Sent != down || srvSt.Recv != down || srvSt.Dropped != 0 {
		t.Errorf("server Stats() = %+v, want {Sent:%d Recv:%d Dropped:0}", srvSt, down, down)
	}

	if err := srv.Close(); err != nil {
		t.Errorf("server Close: %v", err)
	}
	tunDrain.Wait()
	cliRead.Wait()
}

// errCloseTUN wraps the fake TUN and fails Close, mimicking the tun.Device
// that reports an undeletable interface. It still performs the real
// close so blocked readers unblock.
type errCloseTUN struct{ *fakeTUN }

func (e *errCloseTUN) Close() error {
	_ = e.fakeTUN.Close()
	return errors.New("server tun boom")
}

// TestServerCloseReturnsTunCloseError is the server-side close-error rule: the
// shared TUN's close failure rides out of Server.Close instead of vanishing.
func TestServerCloseReturnsTunCloseError(t *testing.T) {
	dev := &errCloseTUN{fakeTUN: newFakeTUN()}
	srv := NewServer(dev, ServerOptions{})
	cli, srvEnd := net.Pipe()
	defer func() { _ = cli.Close() }()
	if _, err := srv.Register("a", netip.MustParseAddr("10.99.1.2"), netip.Addr{}, NewStream(srvEnd)); err != nil {
		t.Fatalf("register: %v", err)
	}
	err := srv.Close()
	if err == nil || !strings.Contains(err.Error(), "server tun boom") {
		t.Fatalf("Server.Close error = %v, want it to carry the TUN close failure", err)
	}
}

// parkingTUN is a fakeTUN whose every Write parks inside the device: the
// attempt announces itself on parked, then the write waits for one release
// token. It is the in-flight-TUN-commit shape the forwarding fence pins.
type parkingTUN struct {
	*fakeTUN
	parked  chan struct{}
	release chan struct{}
}

func newParkingTUN() *parkingTUN {
	return &parkingTUN{
		fakeTUN: newFakeTUN(),
		parked:  make(chan struct{}, 16),
		release: make(chan struct{}),
	}
}

func (p *parkingTUN) Write(b []byte) (int, error) {
	p.parked <- struct{}{}
	<-p.release
	return p.fakeTUN.Write(b)
}

// TestDetachFencesInFlightForward pins the forwarding drain fence: Detach
// must not release the address claim while a forward that passed the stop
// check has not committed. The pump is parked inside the TUN write (the
// commit point), Detach runs concurrently, and the mutation this test names
// is the missing routeMu acquire/release in Detach — without the fence
// Detach returns immediately, the claim is handed to a new generation, and
// the old generation's packet commits after the reassignment.
func TestDetachFencesInFlightForward(t *testing.T) {
	dev := newParkingTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()
	// Free any write still parked when the test ends — registered after the
	// Close defer so it runs first: a mutation that fails before the release
	// token is handed out then fails fast instead of hanging the pumps and
	// the server close.
	defer close(dev.release)

	ipA := mustIP("10.99.0.2")
	cliA, srvA := net.Pipe()
	defer func() { _ = cliA.Close() }()
	a, err := srv.Register("alice", ipA, netip.Addr{}, NewStream(srvA))
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}

	// Uplink frame (own source, unroutable dest): the commit is the TUN
	// write, so park the pump there.
	waitPacket(t, NewStream(cliA), mkPktSrc(ipA, mustIP("10.99.0.9")))
	select {
	case <-dev.parked:
	case <-time.After(5 * time.Second):
		t.Fatal("alice's pump never reached the TUN write")
	}

	detached := make(chan struct{})
	go func() {
		a.Detach()
		close(detached)
	}()
	select {
	case <-detached:
		t.Fatal("Detach released the claim while an in-flight forward had not committed (no drain fence)")
	case <-time.After(200 * time.Millisecond):
	}

	// The commit completes, and only then does the fence let Detach proceed.
	dev.release <- struct{}{}
	select {
	case <-detached:
	case <-time.After(5 * time.Second):
		t.Fatal("Detach never returned after the in-flight forward committed")
	}
	if got := dev.readPacket(t); !bytes.Equal(got, mkPktSrc(ipA, mustIP("10.99.0.9"))) {
		t.Fatalf("committed packet = %v, want the pre-fence uplink", got)
	}

	// The claim became reusable only after the fence: a new generation takes
	// the same address.
	a2, err := srv.Reserve("alice2", ipA, netip.Addr{})
	if err != nil {
		t.Fatalf("re-reserve after the fenced detach: %v", err)
	}
	a2.Release()

	// The retired generation never commits again: its next packet drops.
	waitPacket(t, NewStream(cliA), mkPktSrc(ipA, mustIP("10.99.0.9")))
	poll(t, func() bool { return a.Stats().Dropped >= 1 })
	select {
	case pkt := <-dev.toOS:
		t.Fatalf("retired generation committed %v after the address was reassigned", pkt)
	case <-time.After(200 * time.Millisecond):
	}
}

// perWriteBlocker is a net.Conn wrapper that parks EVERY Write inside the
// connection: the attempt announces itself on attempts, then the write waits
// for one release token from the test. fail makes every later write return
// err (sticky, like the tunnel Conn's write failures), so a test can force a
// terminal downlink failure at the exact packet parked there.
type perWriteBlocker struct {
	net.Conn
	attempts chan struct{}
	release  chan struct{}
	mu       sync.Mutex
	err      error
}

func newPerWriteBlocker(c net.Conn) *perWriteBlocker {
	// Both channels are buffered so a test that hands out more tokens than
	// the (dead-path shortened) write sequence ever collects cannot block
	// the test itself; ordering still comes from the attempts announcements.
	return &perWriteBlocker{Conn: c, attempts: make(chan struct{}, 16), release: make(chan struct{}, 16)}
}

func (p *perWriteBlocker) Write(b []byte) (int, error) {
	p.attempts <- struct{}{}
	<-p.release
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return 0, p.err
	}
	return p.Conn.Write(b)
}

func (p *perWriteBlocker) fail(err error) {
	p.mu.Lock()
	p.err = err
	p.mu.Unlock()
}

// TestRetireSettlesBacklogOffAdmissionLock pins that queue retirement
// performs no stream I/O under the admission lock: retirement latches the
// queue and detaches the finite backlog under the lock, and the backlog's
// (blocking) writes happen after it is released, so a producer routing to
// the retiring client is admitted or refused immediately instead of parking
// behind a write to a peer nobody reads. The mutation this test names is
// holding admitMu across the backlog writes (the lock-holding drain): the
// push below then blocks until the test frees the parked write, stalling
// the shared TUN read goroutine and with it every client's downlink.
func TestRetireSettlesBacklogOffAdmissionLock(t *testing.T) {
	dev := newFakeTUN()
	srv := NewServer(dev, ServerOptions{})
	defer func() { _ = srv.Close() }()

	ipB := mustIP("10.99.0.3")
	cliB, srvB := net.Pipe()
	defer func() { _ = cliB.Close() }()
	pw := newPerWriteBlocker(srvB)
	// Release any parked write if the test fails before handing out its
	// tokens: a mutation must fail fast, not hang the pumps.
	defer close(pw.release)
	drainStream(NewStream(cliB))
	b, err := srv.Register("bob", ipB, netip.Addr{}, NewStream(pw))
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}

	// Three packets route onto bob's queue; the write pump takes the first
	// and parks inside the stream write, leaving two queued.
	for i := 0; i < 3; i++ {
		dev.inject(mkPkt(ipB))
	}
	select {
	case <-pw.attempts:
	case <-time.After(5 * time.Second):
		t.Fatal("bob's write pump never took the first queued packet")
	}

	// A terminal write failure on that packet forces the retirement path
	// with two packets still queued; retirement parks on the backlog's
	// first stream write.
	werr := errors.New("injected terminal write failure")
	pw.fail(werr)
	pw.release <- struct{}{}
	select {
	case <-pw.attempts:
	case <-time.After(5 * time.Second):
		t.Fatal("retirement never attempted the first backlog packet")
	}

	// Admission while retirement is parked inside a stream write: it must
	// be refused on the spot, not wait behind the write.
	droppedBefore := b.Stats().Dropped
	pushed := make(chan struct{})
	go func() {
		srv.push(b.cl, mkPkt(ipB))
		close(pushed)
	}()
	select {
	case <-pushed:
	case <-time.After(2 * time.Second):
		t.Fatal("queue admission blocked behind a stream write issued by queue retirement (I/O under the admission lock)")
	}
	// The refusal must already be counted when push returns: it cannot be
	// deferred or stranded. The bound is >=, not ==: the terminal write's own
	// disposition (and any backlog drop the settle path takes once freed)
	// lands asynchronously relative to this read, so the exact value is the
	// scheduler's — the conservation of every push's single disposition is
	// pinned by the checks after the backlog is freed, and what THIS check
	// pins is that the refused push counted its own drop before returning,
	// which only the admission path under the (never-held) lock can do.
	if got := b.Stats().Dropped; got < droppedBefore+1 {
		t.Fatalf("dropped = %d, want the refused push to count its own drop immediately", got)
	}

	// Free the parked backlog writes (both fail on the sticky error): every
	// push ever issued must still have reached exactly one disposition.
	pw.release <- struct{}{}
	pw.release <- struct{}{}
	_ = cliB.Close()
	b.Wait()
	// Wait joins the pump group only. The terminal write's disposition is
	// counted inside that pump and can still be in flight when this read runs,
	// so gate on the total reaching 4 before asserting its exact value.
	poll(t, func() bool {
		st := b.Stats()
		return st.Sent+st.Dropped >= 4
	})
	if st := b.Stats(); st.Sent+st.Dropped != 4 {
		t.Fatalf("sent=%d dropped=%d, want 4 dispositions for the 4 pushes issued", st.Sent, st.Dropped)
	}
}

// TestActivateTwiceRefused pins the activation state guard: Activate on an
// already-active session errors instead of replacing the live stream and
// starting a competing pump set. The mutation this test names is deleting
// the active check — the second Activate then returns nil, the register
// event fires twice, and two pump sets race over the same session.
func TestActivateTwiceRefused(t *testing.T) {
	dev := newFakeTUN()
	var mu sync.Mutex
	var events []string
	srv := NewServer(dev, ServerOptions{Log: func(event string, kv ...any) {
		mu.Lock()
		events = append(events, event)
		mu.Unlock()
	}})
	defer func() { _ = srv.Close() }()

	ip := mustIP("10.99.0.2")
	cli1, srv1 := net.Pipe()
	defer func() { _ = cli1.Close() }()
	cli2, srv2 := net.Pipe()
	defer func() { _ = cli2.Close() }()

	ss, err := srv.Reserve("alice", ip, netip.Addr{})
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if err := ss.Activate(NewStream(srv1)); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if err := ss.Activate(NewStream(srv2)); err == nil {
		t.Fatal("second Activate on an active session returned nil; want refusal")
	}

	// The first pump set still owns the session alone: traffic forwards
	// once and only once, and exactly one register event ever fired.
	waitPacket(t, NewStream(cli1), mkPktSrc(ip, ip))
	if got := dev.readPacket(t); !bytes.Equal(got, mkPktSrc(ip, ip)) {
		t.Fatalf("uplink packet = %v, want the forwarded frame", got)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	n := 0
	for _, e := range events {
		if e == "register" {
			n++
		}
	}
	mu.Unlock()
	if n != 1 {
		t.Fatalf("register events = %d, want exactly 1 (no competing pump set)", n)
	}
}

// TestReserveRejectsWrongFamilyAddresses pins the family guards on the two
// routing tables: ip keys the v4 table and must be IPv4; ip6 keys the v6
// table and must be a true IPv6 — IPv4-mapped syntax is rejected so no
// v4-shaped key ever hides behind the v6 table's family-specific guards.
// A wrong-family claim would route packets to source-binding that never
// matches their family and silently drops them for the session's lifetime.
// Deleting the family checks reddens this test on the wrong-family cases.
func TestReserveRejectsWrongFamilyAddresses(t *testing.T) {
	srv := NewServer(newFakeTUN(), ServerOptions{})
	defer func() { _ = srv.Close() }()

	if _, err := srv.Reserve("v6-in-v4-slot", netip.MustParseAddr("fd00::5"), netip.Addr{}); err == nil ||
		!strings.Contains(err.Error(), "not IPv4") {
		t.Fatalf("Reserve with an IPv6 ip: got %v, want a not-IPv4 rejection", err)
	}
	if _, err := srv.Reserve("v4-in-v6-slot", netip.MustParseAddr("10.99.7.1"),
		netip.MustParseAddr("10.99.7.2")); err == nil ||
		!strings.Contains(err.Error(), "not an IPv6") {
		t.Fatalf("Reserve with an IPv4 ip6: got %v, want a not-IPv6 rejection", err)
	}
	if _, err := srv.Reserve("mapped-in-v6-slot", netip.MustParseAddr("10.99.7.3"),
		netip.MustParseAddr("::ffff:10.99.7.4")); err == nil ||
		!strings.Contains(err.Error(), "not an IPv6") {
		t.Fatalf("Reserve with an IPv4-mapped ip6: got %v, want a not-IPv6 rejection", err)
	}
	if _, err := srv.Reserve("zone-in-v6-slot", netip.MustParseAddr("10.99.7.5"),
		netip.MustParseAddr("fd00::8%eth0")); err == nil ||
		!strings.Contains(err.Error(), "zone-scoped") {
		t.Fatalf("Reserve with a zone-scoped ip6: got %v, want a zone-scoped rejection", err)
	}
	// A rejected claim must not touch the tables: these addresses stay free.
	if _, err := srv.Reserve("clean", netip.MustParseAddr("10.99.7.1"),
		netip.MustParseAddr("fd00::99")); err != nil {
		t.Fatalf("Reserve after rejections: %v", err)
	}
}

// TestNilDeviceServerIsHonestAndPanicFree pins the control-plane-only
// contract of NewServer(nil, ...): every map, queue size, and callback is
// initialized, Reserve/Activate behave normally, uplink-routed packets are
// dropped and counted (there is no device to write to), and Close completes.
// Before the fix the nil-device server carried a nil all map, Reserve
// panicked on the first claim, and queueSize stayed 0.
func TestNilDeviceServerIsHonestAndPanicFree(t *testing.T) {
	srv := NewServer(nil, ServerOptions{})

	ip := netip.MustParseAddr("10.99.8.2")
	ss, err := srv.Reserve("alice", ip, netip.Addr{})
	if err != nil {
		t.Fatalf("Reserve on nil-device server: %v", err)
	}
	cli, srvEnd := net.Pipe()
	defer func() { _ = cli.Close() }()
	if err := ss.Activate(NewStream(srvEnd)); err != nil {
		t.Fatalf("Activate on nil-device server: %v", err)
	}
	go func() { _ = NewStream(cli).WritePacket(mkPktSrc(ip, ip)) }() // own address ⇒ uplink

	deadline := time.Now().Add(5 * time.Second)
	for ss.Stats().Dropped == 0 {
		if time.Now().After(deadline) {
			t.Fatal("uplink packet on a nil-device server was neither dropped nor delivered")
		}
		time.Sleep(time.Millisecond)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close on nil-device server: %v", err)
	}
}

// writeFailTUN is a device whose uplink dies on command: reads and writes behave
// until failWith arms it, after which every Write returns the armed error. That
// is the shape of a server TUN the kernel took away while sessions were still
// routing through it — the read side never reports anything, because the daemon
// is not reading when it happens.
type writeFailTUN struct {
	*fakeTUN
	mu      sync.Mutex
	err     error
	failing bool
	failed  atomic.Int64
}

func newWriteFailTUN() *writeFailTUN {
	return &writeFailTUN{fakeTUN: newFakeTUN()}
}

func (d *writeFailTUN) failWith(err error) {
	d.mu.Lock()
	d.err, d.failing = err, true
	d.mu.Unlock()
}

func (d *writeFailTUN) Write(p []byte) (int, error) {
	d.mu.Lock()
	fail, err := d.failing, d.err
	d.mu.Unlock()
	if fail {
		d.failed.Add(1)
		return 0, err
	}
	return d.fakeTUN.Write(p)
}

// TestServerDeviceWriteDeathPublishesOnce is the uplink-write half of the plane
// death contract: a device that stops accepting writes under live sessions
// publishes the failure once. Before this the error only moved one number —
// every session dropped its uplink forever and the daemon kept reporting itself
// healthy — and the naive fix (publish per failure) storms the watcher with one
// call per packet per session.
func TestServerDeviceWriteDeathPublishesOnce(t *testing.T) {
	dev := newWriteFailTUN()
	rec := newPlaneRecorder()
	srv := NewServer(dev, ServerOptions{OnPlaneDeath: rec.onPlaneDeath})
	defer func() { _ = srv.Close() }()

	aSrv, aCli := connPair()
	if _, err := srv.Register("a", mustIP("10.99.0.2"), netip.Addr{}, aSrv); err != nil {
		t.Fatalf("register a: %v", err)
	}
	bSrv, bCli := connPair()
	if _, err := srv.Register("b", mustIP("10.99.0.3"), netip.Addr{}, bSrv); err != nil {
		t.Fatalf("register b: %v", err)
	}

	dev.failWith(syscall.ENODEV)

	// Both sessions keep uplinking after the device is gone.
	for i := 0; i < 3; i++ {
		writeClient(t, aCli, mkPktSrc(mustIP("10.99.0.2"), mustIP("8.8.8.8")))
		writeClient(t, bCli, mkPktSrc(mustIP("10.99.0.3"), mustIP("8.8.8.8")))
	}
	xfixWaitFor(t, "the failed uplink writes", func() bool { return dev.failed.Load() >= 3 })

	if got := rec.one(t, "the dead uplink"); !errors.Is(got, syscall.ENODEV) {
		t.Errorf("plane-death error = %v, want the device error ENODEV", got)
	}
	// Exactly once: the deaths after the first are the same dead device seen
	// from another packet, and the first cause is the truth.
	rec.quiet(t, 200*time.Millisecond)
}

// TestServerUplinkRejectIsNotPlaneDeath is the other half of that
// classification: a device that refuses THIS frame (EMSGSIZE, EINVAL) or is
// momentarily full (EAGAIN) loses that packet, counted, with every session still
// routing. Publishing that as a plane death would end a healthy daemon because
// one frame was too big for the interface.
func TestServerUplinkRejectIsNotPlaneDeath(t *testing.T) {
	for _, reject := range []error{syscall.EMSGSIZE, syscall.EINVAL, syscall.EAGAIN} {
		t.Run(reject.Error(), func(t *testing.T) {
			dev := newWriteFailTUN()
			dev.failWith(reject)
			rec := newPlaneRecorder()
			srv := NewServer(dev, ServerOptions{OnPlaneDeath: rec.onPlaneDeath})
			defer func() { _ = srv.Close() }()

			aSrv, aCli := connPair()
			sess, err := srv.Register("a", mustIP("10.99.0.2"), netip.Addr{}, aSrv)
			if err != nil {
				t.Fatalf("register a: %v", err)
			}
			for i := 0; i < 2; i++ {
				writeClient(t, aCli, mkPktSrc(mustIP("10.99.0.2"), mustIP("8.8.8.8")))
			}
			xfixWaitFor(t, "both refused uplinks", func() bool { return dev.failed.Load() >= 2 })

			rec.quiet(t, 100*time.Millisecond)
			xfixWaitFor(t, "the counted drops", func() bool { return sess.Stats().Dropped >= 2 })
		})
	}
}

// TestDoubleDetachFencesBothCallers is the L5 witness for the drain fence:
// two goroutines racing Detach must both return (neither is stuck behind the
// other's fence), and both must take routeMu — that is what lets the second
// caller observe the address claim as reusable. The loser is the one that
// used to skip the fence: a pump preempted between its stop check and its
// commit would race the claim release.
func TestDoubleDetachFencesBothCallers(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{})
	defer func() { _ = srv.Close() }()

	_, st := connPair()
	sess, err := srv.Register("alice", mustIP("10.0.0.2"), netip.Addr{}, st)
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}
	defer sess.Detach()

	// Fire two Detachs from two goroutines; both must return promptly.
	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			sess.Detach()
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent Detaches did not both return")
	}

	// The claim is released: the same address must register cleanly now.
	bSrv, _ := connPair()
	bSess, err := srv.Register("bob", mustIP("10.0.0.2"), netip.Addr{}, bSrv)
	if err != nil {
		t.Fatalf("address not reusable after concurrent Detaches: %v", err)
	}
	defer bSess.Detach()
}
