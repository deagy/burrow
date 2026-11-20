package packet

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// errTUN is an io.ReadWriter whose Read fails with a fatal error, so the TUN
// pump returns it.
type errTUN struct{}

func (errTUN) Read(p []byte) (int, error)  { return 0, io.ErrUnexpectedEOF }
func (errTUN) Write(p []byte) (int, error) { return len(p), nil }

func TestForwardClientPumpSymmetry(t *testing.T) {
	tun := newFakeTUN()
	r, w := net.Pipe()
	st := NewStream(r)
	peer := NewStream(w)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ForwardClient(ctx, tun, st) }()

	// Direction 1: TUN -> stream -> peer.
	pkt := mkPkt(mustIP("8.8.8.8"))
	tun.inject(pkt)
	got := readOne(t, peer)
	if !bytes.Equal(pkt, got) {
		t.Fatalf("TUN->stream: got %q want %q", got, pkt)
	}

	// Direction 2: stream -> TUN.
	writeClient(t, peer, pkt)
	got = readTUNPacket(t, tun)
	if !bytes.Equal(pkt, got) {
		t.Fatalf("stream->TUN: got %q want %q", got, pkt)
	}

	// Clean EOF on both ends ends both pumps.
	_ = peer.Close()
	_ = tun.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil on clean EOF, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ForwardClient did not return after clean EOF")
	}
}

func TestForwardClientEitherDirectionEOF(t *testing.T) {
	tun := newFakeTUN()
	r, w := net.Pipe()
	st := NewStream(r)
	peer := NewStream(w)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ForwardClient(ctx, tun, st) }()

	// Only the TUN side EOFs (peer keeps its end open; stream pump unblocks via
	// closeResources closing st).
	tun.inject(mkPkt(mustIP("8.8.8.8")))
	_ = readOne(t, peer)
	_ = tun.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil on clean single-sided EOF, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ForwardClient did not return")
	}
}

// gatedErrTUN is an io.ReadWriter with independent failure gates so a test can
// force which pump fails first: Read blocks until releaseRead closes then fails
// with errRead; Write signals writeStarted on entry, blocks until failWrite
// closes then fails with errWrite; Close signals closed and fails with errClose.
// A pump calls closeResources — and thus Close — only after recording its
// outcome, so receiving from closed orders a test strictly after the first
// pump's recordFirst.
type gatedErrTUN struct {
	releaseRead  chan struct{}
	failWrite    chan struct{}
	writeStarted chan struct{}
	closed       chan struct{}
	errRead      error
	errWrite     error
	errClose     error
	writeOnce    sync.Once
	closeOnce    sync.Once
}

func (g *gatedErrTUN) Read(p []byte) (int, error) {
	<-g.releaseRead
	return 0, g.errRead
}

func (g *gatedErrTUN) Write(p []byte) (int, error) {
	g.writeOnce.Do(func() { close(g.writeStarted) })
	<-g.failWrite
	return 0, g.errWrite
}

func (g *gatedErrTUN) Close() error {
	g.closeOnce.Do(func() { close(g.closed) })
	return g.errClose
}

func TestForwardClientFirstError(t *testing.T) {
	// The TUN-read pump fails and nothing else can: the returned error must
	// carry that pump's error identity, not a teardown or close error.
	t.Run("pump error survives as the returned error", func(t *testing.T) {
		r, w := net.Pipe()
		defer func() { _ = w.Close() }()
		st := NewStream(r)

		err := ForwardClient(t.Context(), errTUN{}, st)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("ForwardClient error = %v, want the TUN pump's io.ErrUnexpectedEOF in its chain", err)
		}
	})

	// Both pumps fail with distinct errors, ordered deterministically: the
	// TUN->stream pump records its error first, the stream->TUN pump only
	// fails after that, and the returned error must keep the first and drop
	// the later one. The teardown close failure rides along, chain-findable.
	t.Run("first pump error is not overwritten by the later pump", func(t *testing.T) {
		errRead := errors.New("first pump: TUN read boom")
		errWrite := errors.New("later pump: TUN write boom")
		errClose := errors.New("tun teardown boom")

		tunRW := &gatedErrTUN{
			releaseRead:  make(chan struct{}),
			failWrite:    make(chan struct{}),
			writeStarted: make(chan struct{}),
			closed:       make(chan struct{}),
			errRead:      errRead,
			errWrite:     errWrite,
			errClose:     errClose,
		}
		r, w := net.Pipe()
		st := NewStream(r)
		peer := NewStream(w)
		defer func() { _ = peer.Close() }()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- ForwardClient(ctx, tunRW, st) }()

		// Park the stream->TUN pump inside the gated TUN Write so its only
		// possible failure point is strictly after the TUN pump's.
		writeClient(t, peer, mkPkt(mustIP("8.8.8.8")))
		select {
		case <-tunRW.writeStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("stream->TUN pump never entered the gated TUN Write")
		}

		// Fail the TUN pump first.
		close(tunRW.releaseRead)
		// Close runs inside closeResources, which each pump calls only after
		// recordFirst; this receive therefore happens after the TUN pump
		// recorded errRead and nothing else could have recorded yet.
		select {
		case <-tunRW.closed:
		case <-time.After(2 * time.Second):
			t.Fatal("ForwardClient never closed the TUN")
		}
		// Only now unblock the parked Write: the second pump fails, but late.
		close(tunRW.failWrite)

		var err error
		select {
		case err = <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("ForwardClient did not return")
		}
		if !errors.Is(err, errRead) {
			t.Fatalf("ForwardClient error = %v, want the first pump's %v in its chain", err, errRead)
		}
		if errors.Is(err, errWrite) {
			t.Fatalf("ForwardClient error = %v, want the later pump's %v dropped, not in the chain", err, errWrite)
		}
		if strings.Contains(err.Error(), errWrite.Error()) {
			t.Fatalf("ForwardClient error text = %q, want the later pump's %q absent", err, errWrite)
		}
		if !errors.Is(err, errClose) {
			t.Fatalf("ForwardClient error = %v, want the teardown close failure %v in its chain (U7)", err, errClose)
		}
	})
}

func TestForwardClientMTUDrop(t *testing.T) {
	tun := newFakeTUN()
	r, w := net.Pipe()
	st := NewStream(r)
	st.SetMTU(4) // small MTU so 10-byte packets are dropped, not sent
	peer := NewStream(w)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ForwardClient(ctx, tun, st) }()

	const m = 3
	for i := 0; i < m; i++ {
		tun.inject(make([]byte, 10))
	}
	poll(t, func() bool {
		_, _, d := st.Stats()
		return d == int64(m)
	})

	// Clean EOF: close the peer (so st.ReadPacket returns io.EOF) and the TUN.
	_ = peer.Close()
	_ = tun.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil (drops are not fatal), got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ForwardClient did not return")
	}
}

// readTUNPacket reads one packet the client wrote to the fake TUN.
func readTUNPacket(t *testing.T, f *fakeTUN) []byte {
	t.Helper()
	select {
	case pkt := <-f.toOS:
		return pkt
	case <-time.After(2 * time.Second):
		t.Fatal("timeout reading TUN packet")
		return nil
	}
}

// namedErrRW is a clean-ended ReadWriter whose Close fails, standing in for
// a client TUN whose teardown fails after an otherwise normal session.
type namedErrRW struct {
	in  chan []byte
	err error
}

func (r *namedErrRW) Read(p []byte) (int, error) {
	if _, ok := <-r.in; !ok {
		return 0, io.EOF // clean end
	}
	return 0, io.EOF
}
func (r *namedErrRW) Write(p []byte) (int, error) { return len(p), nil }
func (r *namedErrRW) Close() error                { return r.err }

// TestForwardClientReturnsCloseError is the U7 packet/client bullet: after an
// otherwise clean end, teardown close failures are joined into the returned
// error instead of vanishing; the clean pump result stays the primary cause
// for errors.Is purposes when there is one.
func TestForwardClientReturnsCloseError(t *testing.T) {
	tunRW := &namedErrRW{in: make(chan []byte), err: errors.New("client tun boom")}
	close(tunRW.in) // the TUN ends cleanly
	pipeEnd, other := net.Pipe()
	_ = other.Close() // the stream ends cleanly too
	defer func() { _ = pipeEnd.Close() }()

	err := ForwardClient(t.Context(), tunRW, NewStream(pipeEnd))
	if err == nil || !strings.Contains(err.Error(), "client tun boom") {
		t.Fatalf("ForwardClient error = %v, want it to carry the close failure", err)
	}
}
