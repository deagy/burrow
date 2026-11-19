package packet

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// errCloseTUN wraps the fake TUN and fails Close, mimicking the tun.Device
// that reports an undeletable interface (U7). It still performs the real
// close so blocked readers unblock.
type errCloseTUN struct{ *fakeTUN }

func (e *errCloseTUN) Close() error {
	_ = e.fakeTUN.Close()
	return errors.New("server tun boom")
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

// TestServerCloseReturnsTunCloseError is the U7 packet/server bullet: the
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
