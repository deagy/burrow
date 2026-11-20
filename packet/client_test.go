package packet

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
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

func TestForwardClientFirstError(t *testing.T) {
	r, w := net.Pipe()
	st := NewStream(r)
	peer := NewStream(w)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ForwardClient(ctx, errTUN{}, st) }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected a non-nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ForwardClient did not return")
	}
	_ = peer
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
