package packet

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// errTUN is an io.ReadWriter whose Read fails with a fatal error, so the TUN
// pump returns it.
type errTUN struct{}

func (errTUN) Read(p []byte) (int, error)  { return 0, io.ErrUnexpectedEOF }
func (errTUN) Write(p []byte) (int, error) { return len(p), nil }

// TestForwardClientPumpSymmetry proves both directions of the client forwarder
// carry bytes, and that a session ended on the clean class — a cancelled
// context — ends both pumps with nil.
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

	// Clean end: cancellation, the operator-stop shape. Closing the local
	// device is NOT a clean end at this layer and cannot be used to end the
	// session — the kernel answers a device this process closed with an error
	// naming os.ErrClosed (see errClosedDevice), which only the CLI lifecycle
	// classifier turns into a clean exit — and the peer's EOF frame has to be
	// paired with a pump that observes a clean end first, which is a scheduler
	// coin toss. Cancelling before closing makes the outcome independent of
	// which pump sees the end first: the pumps return nil on a cancelled
	// context whatever the device answers on the way out, because the watchdog
	// closes both ends precisely so a pump blocked in Read can return.
	cancel()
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

// TestForwardClientOurDeviceCloseIsNotDeviceFailure pins the other half of the
// local-end class, the half a fixture that lies about its own Close hides: a
// device this process closed, with its session still live, is neither this
// side's failure (no ErrDeviceFailure, so no non-zero device-failure exit) nor
// a swallowed clean end — the pump returns the closed-device error unchanged so
// the lifecycle classifier, which owns teardown attribution, can see
// os.ErrClosed in its chain.
func TestForwardClientOurDeviceCloseIsNotDeviceFailure(t *testing.T) {
	tun := newFakeTUN()
	r, w := net.Pipe()
	defer func() { _ = w.Close() }()
	st := NewStream(r)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- pumpTUNToStream(ctx, tun, st) }()

	// Nothing here cancels: the pump is parked in Read when this process closes
	// the device, so the error it returns is the closed-device answer itself.
	_ = tun.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("pump end on our own close = nil, want the closed-device error: " +
				"the clean exit is the classifier's call, not the pump's")
		}
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("pump end = %v, want os.ErrClosed in its chain so the classifier can "+
				"attribute it to our own teardown", err)
		}
		if errors.Is(err, ErrDeviceFailure) {
			t.Fatalf("pump end = %v classified as a device failure: a device we closed is "+
				"teardown's footprint, not this side losing its tunnel", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pumpTUNToStream did not return after our own close")
	}
}

// TestPumpStreamToTUNCancellationCleanEnd pins the stream pump's post-read
// cancellation rule — the mirror of the TUN pump's post-read rule and this
// pump's own post-write rule, which the pump lacked: cancellation exists to
// release a pump parked in Read, so the closed-pipe answer that the teardown
// close provokes is a clean end, not a protocol violation. The CI race run
// caught the missing rule as a clean operator stop surfacing
// `length prefix: io: read/write on closed pipe` from the pump.
func TestPumpStreamToTUNCancellationCleanEnd(t *testing.T) {
	tun := newFakeTUN()
	r, w := net.Pipe()
	defer func() { _ = w.Close() }()
	st := NewStream(r)
	peer := NewStream(w)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- pumpStreamToTUN(ctx, st, tun) }()

	// One packet both ways proves the pump is parked in Read on an empty
	// stream; only then does the teardown sequence run: cancel, then the
	// stream close whose parked-read answer used to surface as a protocol
	// violation from a clean stop.
	if err := peer.WritePacket([]byte{0x45, 0x01}); err != nil {
		t.Fatalf("peer write: %v", err)
	}
	select {
	case <-tun.toOS:
	case <-time.After(2 * time.Second):
		t.Fatal("pumpStreamToTUN never forwarded the first packet")
	}
	cancel()
	_ = r.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil on cancel with a parked read, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pumpStreamToTUN did not return after cancel and local close")
	}
}

// TestForwardClientPeerEOFClean pins the clean half of the end contract: the
// peer ending its half of the stream is a clean end, returning nil even though
// the local device was healthy and still open when it was closed on the way out.
func TestForwardClientPeerEOFClean(t *testing.T) {
	tun := newFakeTUN()
	r, w := net.Pipe()
	st := NewStream(r)
	peer := NewStream(w)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ForwardClient(ctx, tun, st) }()

	// Traffic proves the pumps are live; then only the peer EOFs (the TUN keeps
	// its end open and unblocks via closeResources closing st).
	tun.inject(mkPkt(mustIP("8.8.8.8")))
	_ = readOne(t, peer)
	_ = peer.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil on a clean peer EOF, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ForwardClient did not return")
	}
}

// eofOnDemandTUN is a device whose Read blocks until the test closes end, then
// reports the end of its stream — a device going away on its own, with no
// cancellation and no Close from this process. An emptyRead variant reports the
// same end the way a device that returns no bytes does. entered closes on the
// first Read so a test can be sure the pump is parked inside the device before
// it ends it: without that, a cancellation test can pass by the pump never
// having reached the Read whose answer it is meant to classify.
type eofOnDemandTUN struct {
	end       chan struct{}
	entered   chan struct{}
	once      sync.Once
	enterOnce sync.Once
	emptyRead bool
}

func (d *eofOnDemandTUN) Read([]byte) (int, error) {
	d.enterOnce.Do(func() { close(d.entered) })
	<-d.end
	if d.emptyRead {
		return 0, nil
	}
	return 0, io.EOF
}

func (d *eofOnDemandTUN) Write(p []byte) (int, error) { return len(p), nil }

func (d *eofOnDemandTUN) Close() error {
	d.once.Do(func() { close(d.end) })
	return nil
}

func (d *eofOnDemandTUN) kill() { d.once.Do(func() { close(d.end) }) }

// TestForwardClientLocalDeviceEndIsFailure is the named-mutation proof for the
// local-end class: a device that ends while its session is live is a device
// failure — reported as one, so the exit is non-zero and the reason names this
// side — while the same end after cancellation stays the clean teardown it was.
func TestForwardClientLocalDeviceEndIsFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		emptyRead bool
	}{
		{name: "end of stream"},
		{name: "empty read", emptyRead: true},
	} {
		t.Run(tc.name+" while the session is live", func(t *testing.T) {
			tun := &eofOnDemandTUN{end: make(chan struct{}), entered: make(chan struct{}), emptyRead: tc.emptyRead}
			r, w := net.Pipe()
			defer func() { _ = w.Close() }()
			st := NewStream(r)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- ForwardClient(ctx, tun, st) }()

			tun.kill()
			select {
			case err := <-done:
				if !errors.Is(err, ErrDeviceFailure) {
					t.Fatalf("ForwardClient error = %v, want ErrDeviceFailure: a device "+
						"that ends with its session live is this side's failure", err)
				}
				if err == nil {
					t.Fatal("device end reported nil, want the failure")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("ForwardClient did not return")
			}
		})

		t.Run(tc.name+" after cancellation is clean", func(t *testing.T) {
			tun := &eofOnDemandTUN{end: make(chan struct{}), entered: make(chan struct{}), emptyRead: tc.emptyRead}
			r, w := net.Pipe()
			defer func() { _ = w.Close() }()
			st := NewStream(r)

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- pumpTUNToStream(ctx, tun, st) }()

			// Park the pump inside the device first, then cancel, then let the
			// device answer the way a closed end does. The order is the point: the
			// pump's end belongs to the teardown, so it must classify the answer as
			// clean — and the pump has to be past its top-of-loop context check for
			// the answer to be the thing under test.
			select {
			case <-tun.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("pump never entered the device")
			}
			cancel()
			tun.kill()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("pump end after cancellation = %v, want the clean nil", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("pumpTUNToStream did not return")
			}
		})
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
			t.Fatalf("ForwardClient error = %v, want the teardown close failure %v in its chain", err, errClose)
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

	// Clean end: the peer closes its half. The forwarder closes the TUN itself
	// as teardown, so the device's end of stream is this process's own doing and
	// not a failure of its own.
	_ = peer.Close()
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

// errRW is a clean-ended ReadWriter whose Close fails, standing in for an
// underlying stream whose teardown the test never closes itself.
type errRW struct {
	in  chan []byte
	err error
}

func (r *errRW) Read(p []byte) (int, error) {
	if _, ok := <-r.in; !ok {
		return 0, io.EOF
	}
	return 0, io.EOF
}

func (r *errRW) Write(p []byte) (int, error) { return len(p), nil }

func (r *errRW) Close() error { return r.err }

// TestForwardClientCloseErrorOnFileWeDidNotClose pins the joined-end rule
// for the half of the forwarder the test never closes: the stream is
// closed by the production teardown, so a Close error on it must ride along
// in the returned error instead of vanishing. Named against the sibling
// TestForwardClientReturnsCloseError, whose TUN-closable side the test
// knows about.
//
// Production mutation this test catches: drop the stream close from
// closeResources (or swallow its error) — the joined end carries only the
// pump outcome and this assertion fails.
func TestForwardClientCloseErrorOnFileWeDidNotClose(t *testing.T) {
	closeErr := errors.New("stream close boom")
	rw := &errRW{in: make(chan []byte), err: closeErr}
	close(rw.in) // the underlying stream ends cleanly on its own
	tun := newFakeTUN()
	// The test never closes rw (the stream); the production teardown does.
	err := ForwardClient(t.Context(), tun, NewStream(rw))
	if err == nil || !strings.Contains(err.Error(), "stream close boom") {
		t.Fatalf("ForwardClient error = %v, want it to carry the close failure %q", err, closeErr.Error())
	}
}

// TestForwardClientReturnsCloseError is the client-side close-error rule: after an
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

// TestForwardClientCancelDuringWritePacket pins the clean-stop rule for a
// pump parked inside a stream write: a SIGTERM that lands while the pump is
// blocked in WritePacket must exit 0, not 1. The watchdog closes the stream
// precisely so a pump parked in a write can return; the write error it answers
// with is this process's own teardown, so the pump returns nil.
//
// Mutation: drop the ctx.Err() check after WritePacket → the pump returns the
// write error instead of nil, and the session exits 1 on a clean stop.
func TestForwardClientCancelDuringWritePacket(t *testing.T) {
	tun := newFakeTUN()
	r, w := net.Pipe()
	defer func() { _ = w.Close() }()
	st := NewStream(r)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- pumpTUNToStream(ctx, tun, st) }()

	// Inject a packet; the pump reads it and calls WritePacket, which blocks
	// on the pipe (no reader).
	tun.inject(mkPkt(mustIP("8.8.8.8")))

	// Park the pump inside WritePacket: a reader that reads one byte then
	// blocks proves the pump is parked in the pipe write.
	readStarted := make(chan struct{})
	releaseReader := make(chan struct{})
	go func() {
		buf := make([]byte, 1)
		_, _ = w.Read(buf) // reads the first byte of the frame
		close(readStarted)
		<-releaseReader // block until the test releases us
	}()

	// Wait for the pump to enter WritePacket (the reader read a byte).
	select {
	case <-readStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("pump never entered WritePacket")
	}

	// Cancel the context, then close the peer: the pipe write fails.
	cancel()
	_ = w.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("pump end after cancellation = %v, want nil: a clean stop must not exit 1", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pumpTUNToStream did not return")
	}
	close(releaseReader)
}

// TestDownlinkDeviceDeathIsDeviceFailure pins the downlink half of the device-death
// classification: a TUN whose Write answers EBADFD/ENODEV kills the session with
// ErrDeviceFailure — the same answer the kernel gives the read side. Without the
// classification the downlink error rides as a raw local failure and the
// classifier sees a local break instead of a device death.
//
// Mutation: drop the EBADFD/ENODEV/EIO → deviceFailure branch in
// pumpStreamToTUN → the write error classifies as a raw failure → red.
func TestDownlinkDeviceDeathIsDeviceFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"EBADFD", syscall.EBADFD},
		{"ENODEV", syscall.ENODEV},
		{"EIO", syscall.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := make([]byte, 30)
			pkt[0] = 0x45
			pkt[2] = 0x00
			pkt[3] = 30

			r, w := net.Pipe()
			defer func() { _ = w.Close() }()
			st := NewStream(r)

			tun := &failingWriteTUN{err: tc.err}

			go func() {
				p := NewStream(w)
				_ = p.WritePacket(pkt)
			}()

			err := pumpStreamToTUN(context.Background(), st, tun)
			if !errors.Is(err, ErrDeviceFailure) {
				t.Fatalf("pumpStreamToTUN error = %v, want ErrDeviceFailure (the kernel removed the interface under a running session)", err)
			}
		})
	}
}

// failingWriteTUN answers every Write with the injected errno and never ends
// the stream itself.
type failingWriteTUN struct {
	err error
}

func (d *failingWriteTUN) Read([]byte) (int, error)    { return 0, io.EOF }
func (d *failingWriteTUN) Write(p []byte) (int, error) { return 0, d.err }
func (d *failingWriteTUN) Close() error                { return nil }
