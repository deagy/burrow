package packet

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// fakeTUN is an in-memory io.ReadWriter used as a server/TUN endpoint. Read returns one
// injected packet (or EOF once closed); Write records one packet for the test.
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
	pkt := <-f.fromOS
	if pkt == nil {
		return 0, io.EOF
	}
	return copy(p, pkt), nil
}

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
// U8 source binding makes the source matter for every client-sent frame, so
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
// next TUN read lands must not be overwritten. Phase O aliased the queue
// entry into that buffer; the Phase P rekey test surfaced it under -race.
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
	srv := NewServer(f, ServerOptions{})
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

func TestServerClientToClient(t *testing.T) {
	f := newFakeTUN()
	srv := NewServer(f, ServerOptions{})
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
