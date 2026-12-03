package runner

import (
	"context"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// The client lifecycle must arm the Conn-side volume check with the shared
// frame limit: with keepalive off there is no tick to fall back on, so the
// CLI-side wiring is the only route to the volume rekey. Mutation: delete
// the SetVolumeRekeyLimit call in StartClientLifecycle and this assertion
// fails — VolumeRekeyLimit reads 0.
func TestStartClientLifecycleWiresVolumeRekeyLimit(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()
	plain, err := tunnel.NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make plain: %v", err)
	}
	c, err := tunnel.NewConn(l, plain, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	// The test returns while the lifecycle goroutine may still run on the
	// same ctx; stopFn cancels it at cleanup.
	defer cancel()
	lc := StartClientLifecycle(ctx, cancel, c, &conf.Lifecycle{}, "agent", io.Discard)
	defer lc.Stop()

	if got := c.VolumeRekeyLimit(); got != rekeyFrameLimit {
		t.Fatalf("VolumeRekeyLimit = %d, want rekeyFrameLimit (%d)", got, rekeyFrameLimit)
	}
}

// TestRekeyAskFailureLogged is the lifecycle logging bullet: a rekey ask that
// cannot reach the client names the session instead of vanishing.
func TestRekeyAskFailureLogged(t *testing.T) {
	// A Conn whose transport is already dead: every RekeyAsk write fails.
	p1, p2 := net.Pipe()
	_ = p2.Close()
	c, err := tunnel.NewConnWithPolicy(p1, tunnel.NewPolicy(), "plain", nil, false)
	if err != nil {
		t.Fatalf("new conn: %v", err)
	}

	sctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logged := &safeBuffer{}
	logf := func(format string, args ...any) { _, _ = fmt.Fprintf(logged, format, args...) }
	lf := &conf.Lifecycle{RekeyMax: 40 * time.Millisecond}
	m := startSessionMonitor(sctx, cancel, logf, c, "sess1", "alice", lf)
	defer m.stop()

	waitFor(t, 5*time.Second, "the rekey-ask failure line", func() bool {
		return strings.Contains(logged.String(), "rekey-ask: err=")
	})
	if !strings.Contains(logged.String(), "session=sess1 client=alice rekey-ask: err=") {
		t.Errorf("rekey-ask line must name the session and client:\n%s", logged.String())
	}
}

// TestClientSessionEndClasses is the end-class table: every end class maps to its
// documented exit outcome (nil error ⇒ exit 0; non-nil ⇒ non-zero, compared
// against the exact full text — a reason or state token that grows a suffix
// reddens its own row).
func TestClientSessionEndClasses(t *testing.T) {
	canceledCtx := context.Canceled
	// truncated is exactly the chain ReadPacket produces once frame.go rides
	// the cause: ErrProtocol wrapping tunnel.ErrTruncated.
	truncated := errors.Join(packet.ErrProtocol, tunnel.ErrTruncated)
	// exitLifecycle and exitState spell the classifier's two composed exit
	// texts. Every non-nil row below compares the WHOLE string: the reason
	// and state tokens are pinned at their boundaries, so a padded token
	// ("rekey-failed-mut") reddens its own row instead of shipping under a
	// substring match.
	exitLifecycle := func(reason string) string {
		return "burrow: session ended by client lifecycle: " + reason
	}
	exitState := func(state string, ferr error) string {
		return "burrow: session ended state=" + state + ": " + ferr.Error()
	}
	transportClosed := errors.Join(packet.ErrProtocol, tunnel.ErrTransportClosed)
	// packetTeardown is the exact two-component shape ForwardClient returns
	// when a cancel's teardown closes the transport underneath the pumps: the
	// stream read hits the local close, and the stream close reports it too
	// (the captured pre-fix flake error on the packet plane).
	packetTeardown := errors.Join(
		fmt.Errorf("%w: length prefix: %w", packet.ErrProtocol, tunnel.ErrTransportClosed),
		fmt.Errorf("packet: close stream: %w", tunnel.ErrTransportClosed),
	)
	// The two independent failures the split is about: a local input that stopped
	// working and a stdout write that could not be made. Neither is produced by
	// teardown, so neither may vanish because a signal closed the transport
	// afterwards.
	localInput := errors.New("read stdin: input/output error")
	stdoutWrite := errors.New("write stdout: broken pipe")

	for _, tc := range []struct {
		name    string
		reason  string
		ctxErr  error
		ferr    error
		wantNil bool
		want    string // exact full text of the exit error
	}{
		{name: "clean peer EOF frame", wantNil: true},
		{name: "user cancel during transport teardown", ctxErr: canceledCtx, ferr: transportClosed, wantNil: true},
		{name: "lifecycle liveness-timeout", reason: "liveness-timeout", ctxErr: canceledCtx, ferr: transportClosed, want: exitLifecycle("liveness-timeout")},
		{name: "lifecycle rekey-failed", reason: "rekey-failed", ctxErr: canceledCtx, ferr: transportClosed, want: exitLifecycle("rekey-failed")},
		{name: "transport truncation", ferr: truncated, want: exitState("truncated", truncated)},
		{name: "truncation racing a cancel", ferr: truncated, ctxErr: canceledCtx, want: exitState("truncated", truncated)},
		{name: "lifecycle reason outranks a racing truncation", reason: "rekey-failed", ferr: truncated, want: exitLifecycle("rekey-failed")},
		{name: "unclassified forwarder error", ferr: packet.ErrProtocol, want: packet.ErrProtocol.Error()},
		// The teardown races the classification, so the ctx.Err() sample
		// taken there can still read nil even though the cancel caused the
		// close. The self-caused end must classify clean either way — this is
		// the exact captured state of the pre-fix flake.
		{name: "self-caused close with the cancel not yet observable", ferr: transportClosed, wantNil: true},
		{name: "protocol error whose only cause is our own close", ctxErr: canceledCtx, ferr: fmt.Errorf("%w: length prefix: %w", packet.ErrProtocol, tunnel.ErrTransportClosed), wantNil: true},
		{name: "packet teardown close with the cancel not yet observable", ferr: packetTeardown, wantNil: true},
		// A failure the session published on its own — a local
		// input that stopped working, a stdout write that could not be made —
		// survives a cancellation that merely arrives afterwards, and it
		// survives being joined with a teardown component in the same chain.
		// Before the fix, any ctxErr at all, or one ErrTransportClosed member
		// anywhere in the join, erased the independent failure and the process
		// exited 0 on a real failure.
		{name: "published local input failure with a later cancel", ctxErr: canceledCtx, ferr: localInput, want: localInput.Error()},
		{name: "published failure joined with our own close, cancelled", ctxErr: canceledCtx, ferr: errors.Join(localInput, transportClosed), want: localInput.Error()},
		{name: "published failure joined with our own close, not cancelled", ferr: errors.Join(localInput, transportClosed), want: localInput.Error()},
		{name: "published stdout failure joined with a packet teardown", ctxErr: canceledCtx, ferr: errors.Join(stdoutWrite, packetTeardown), want: stdoutWrite.Error()},
		{name: "published failure joined with a locally closed end", ctxErr: canceledCtx, ferr: errors.Join(stdoutWrite, io.ErrClosedPipe), want: stdoutWrite.Error()},
		{name: "published failure beside a truncation and our own close", ctxErr: canceledCtx, ferr: errors.Join(stdoutWrite, transportClosed, truncated), want: exitState("truncated", errors.Join(stdoutWrite, transportClosed, truncated))},
		// What cancellation DOES suppress: a pump whose outcome is the signal it
		// was waiting on, and a pump that hit an end this process had already
		// closed. Both are teardown's own footprint, not an independent failure.
		{name: "pump reporting the cancellation it waited on", ctxErr: canceledCtx, ferr: context.Canceled, wantNil: true},
		{name: "pump on a locally closed device", ctxErr: canceledCtx, ferr: fmt.Errorf("packet: tun write: %w", io.ErrClosedPipe), wantNil: true},
		{name: "pump on a locally closed socket", ctxErr: canceledCtx, ferr: fmt.Errorf("read frame: %w", net.ErrClosed), wantNil: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stderr := &safeBuffer{}
			err := ClientSessionEnd("alice", tc.reason, tc.ctxErr, tc.ferr, stderr)
			if tc.wantNil {
				if err != nil {
					t.Fatalf("exit error = %v, want nil (exit 0)", err)
				}
				if s := stderr.String(); strings.Contains(s, "state=truncated") {
					t.Errorf("clean end logged truncation: %s", s)
				}
				return
			}
			if err == nil {
				t.Fatalf("exit error = nil, want exactly %q", tc.want)
			}
			if got := err.Error(); got != tc.want {
				t.Errorf("exit error = %q, want exactly %q", got, tc.want)
			}
		})
	}

	// The truncation class logs its own state line, from the pinned field
	// vocabulary, and it is the only line this end writes.
	stderr := &safeBuffer{}
	_ = ClientSessionEnd("alice", "", nil, truncated, stderr)
	if got := stderr.String(); got != "client=alice state=truncated\n" {
		t.Errorf("truncation state lines = %q, want exactly %q", got, "client=alice state=truncated\n")
	}
}

// byteQueue is one direction of a buffered in-memory duplex transport. Writes
// complete into the buffer instead of blocking, so a rekey exchange the peer
// never answers is *observable* — the bytes are provably on the wire, which is
// the observation gate the slot-contended classification test needs (over an
// unbuffered pipe a parked write is invisible until someone reads it, and the
// reader would then answer it).
type byteQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newByteQueue() *byteQueue {
	q := &byteQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// duplex wires two queues into one io.ReadWriter.
type duplex struct{ in, out *byteQueue }

// newHandshakedPipePair builds a live plain-policy Conn pair over buffered
// transports. The responder handshakes and then reads nothing at all, so the
// initiator's next exchange parks with its bytes on the wire; toPeer exposes
// those bytes as the observation gate.
func newHandshakedPipePair(t *testing.T) (initiator, responder *tunnel.Conn, toPeer *byteQueue) {
	t.Helper()
	a2b, b2a := newByteQueue(), newByteQueue()
	ia := &duplex{in: b2a, out: a2b}
	ib := &duplex{in: a2b, out: b2a}
	ic, err := tunnel.NewConnWithPolicy(ia, tunnel.NewPolicy(), "plain", nil, true)
	if err != nil {
		t.Fatalf("initiator conn: %v", err)
	}
	rc, err := tunnel.NewConnWithPolicy(ib, tunnel.NewPolicy(), "plain", nil, false)
	if err != nil {
		t.Fatalf("responder conn: %v", err)
	}
	t.Cleanup(func() { a2b.close(); b2a.close() })
	done := make(chan error, 1)
	go func() { done <- rc.Handshake() }()
	if err := ic.Handshake(); err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("responder handshake: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("responder handshake never completed")
	}
	return ic, rc, a2b
}

// newPlainTunnelPair builds a bare tunnel Conn pair over an unbuffered pipe,
// initiator first. No handshake, no auth: exactly the pre-session shape the
// rekey classifier's rejects are produced by.
func newPlainTunnelPair(t *testing.T) (initiator, responder *tunnel.Conn) {
	t.Helper()
	ia, ib := net.Pipe()
	ic, err := tunnel.NewConnWithPolicy(ia, tunnel.NewPolicy(), "plain", nil, true)
	if err != nil {
		t.Fatalf("initiator conn: %v", err)
	}
	rc, err := tunnel.NewConnWithPolicy(ib, tunnel.NewPolicy(), "plain", nil, false)
	if err != nil {
		_ = ia.Close()
		t.Fatalf("responder conn: %v", err)
	}
	t.Cleanup(func() { _ = ia.Close(); _ = ib.Close() })
	return ic, rc
}

// TestSoftRekeyErrAcceptsTheTunnelsOwnRejects is the bridge across the package
// boundary that the soft/terminal rekey decision spans: the errors it
// classifies are produced inside the tunnel package, so hand-built strings
// would let producer and consumer drift apart with both suites green (a
// reworded pre-handshake reject once shipped as session death + exit-code
// change under a green suite). Every error here is the real error a real Conn
// returned to the real caller path, classified as the lifecycle loop
// classifies it.
func TestSoftRekeyErrAcceptsTheTunnelsOwnRejects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("pre-handshake reject is soft", func(t *testing.T) {
		c, _ := newPlainTunnelPair(t)
		err := c.Rekey(ctx) // the real production error, not a stand-in
		if err == nil {
			t.Fatal("Rekey before the handshake succeeded, want the pre-handshake reject")
		}
		if !errors.Is(err, tunnel.ErrRekeyBeforeHandshake) {
			t.Fatalf("Rekey = %v, want tunnel.ErrRekeyBeforeHandshake in its chain", err)
		}
		if !softRekeyErr(err) {
			t.Errorf("softRekeyErr(%v) = false, want true: a rekey tick that fired before the handshake completed would kill the session", err)
		}
	})

	t.Run("slot-contended reject is soft", func(t *testing.T) {
		c, _, toPeer := newHandshakedPipePair(t)
		baseline := toPeer.len()
		// Park one real exchange: the responder reads nothing after its
		// handshake, so the exchange sits in its REPLY wait holding the slot.
		pctx, pcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer pcancel()
		parked := make(chan error, 1)
		go func() { parked <- c.Rekey(pctx) }()
		// Observation gate: the parked exchange's INIT is provably on the
		// wire before the second caller asks — bytes on the wire mean the
		// reservation was taken, because INIT is sealed only after it, and
		// the slot cannot have been released either: that needs a REPLY, and
		// this responder never reads.
		deadline := time.Now().Add(5 * time.Second)
		for toPeer.len() == baseline {
			if time.Now().After(deadline) {
				t.Fatal("the parked exchange's INIT never reached the wire")
			}
			time.Sleep(time.Millisecond)
		}
		err := c.Rekey(ctx) // second caller: the slot is provably held
		if !errors.Is(err, tunnel.ErrRekeyInProgress) {
			t.Fatalf("contended Rekey = %v, want tunnel.ErrRekeyInProgress in its chain", err)
		}
		if !softRekeyErr(err) {
			t.Errorf("softRekeyErr(%v) = false, want true: losing the rekey race must not kill the session", err)
		}
		pcancel()
		<-parked // the parked exchange retires with its ctx deadline
	})

	t.Run("transport death stays terminal", func(t *testing.T) {
		c, _ := newPlainTunnelPair(t)
		if err := c.CloseTransport(); err != nil {
			t.Fatalf("close transport: %v", err)
		}
		err := c.Rekey(ctx)
		if err == nil || !errors.Is(err, tunnel.ErrTransportClosed) {
			t.Fatalf("Rekey on a closed transport = %v, want tunnel.ErrTransportClosed", err)
		}
		if softRekeyErr(err) {
			t.Errorf("softRekeyErr(%v) = true, want false: a dead transport is session death", err)
		}
	})

	// The classifier's own boundary, pinned at both ends: nil and a
	// cancellation retire the loop cleanly, a deadline is terminal.
	if !softRekeyErr(nil) || !softRekeyErr(context.Canceled) {
		t.Error("nil and context.Canceled must classify soft")
	}
	if softRekeyErr(context.DeadlineExceeded) {
		t.Error("a REPLY-wait deadline must classify terminal")
	}
}

// TestRekeySoftRejectMessagesArePinned locks the exact text the two soft
// rekey rejects carry. The classifier binds to the sentinels, not the text —
// which is exactly why the text needs its own pin: it is what operators read
// in `state=rekey-failed err=…` lines and what any log-pinning test on a
// reworded message would have matched. A reword must fail HERE first, as a
// deliberate change, and it leaves the bridge test green by design.
func TestRekeySoftRejectMessagesArePinned(t *testing.T) {
	for _, tc := range []struct {
		name      string
		got, want string
	}{
		{"pre-handshake", tunnel.ErrRekeyBeforeHandshake.Error(), "tunnel: rekey requires a completed handshake"},
		{"slot-contended", tunnel.ErrRekeyInProgress.Error(), "tunnel: rekey already in progress"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s reject message = %q, want exactly %q", tc.name, tc.got, tc.want)
		}
	}
	// And what the CLI actually receives is that text whole: an unhandled
	// wrapper around the sentinel would change the operator-visible line
	// while errors.Is still matches.
	c, _ := newPlainTunnelPair(t)
	if got := c.Rekey(context.Background()).Error(); got != "tunnel: rekey requires a completed handshake" {
		t.Errorf("the real pre-handshake Rekey error = %q, want the pinned text whole", got)
	}
}

// truncRW is a stream whose every read fails with err: it stands in for a
// tunnel Conn whose transport died (truncated) mid-frame.
type truncRW struct{ err error }

// TestReadPacketRidesTheCause pins the frame.go fix: the stream error keeps
// the tunnel cause inspectable through errors.Is (message text unchanged).
func TestReadPacketRidesTheCause(t *testing.T) {
	cause := errors.Join(tunnel.ErrTruncated, io.ErrUnexpectedEOF)
	_, err := packet.NewStream(truncRW{err: cause}).ReadPacket(make([]byte, 64))
	if !errors.Is(err, packet.ErrProtocol) {
		t.Fatalf("ReadPacket = %v, want ErrProtocol", err)
	}
	if !errors.Is(err, tunnel.ErrTruncated) {
		t.Fatalf("ReadPacket lost the truncation cause: %v", err)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadPacket lost the io cause: %v", err)
	}
}

func (q *byteQueue) Write(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return 0, io.ErrClosedPipe
	}
	q.buf = append(q.buf, p...)
	q.cond.Broadcast()
	return len(p), nil
}

func (q *byteQueue) Read(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.buf) == 0 && !q.closed {
		q.cond.Wait()
	}
	if len(q.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(p, q.buf)
	q.buf = q.buf[n:]
	return n, nil
}

func (q *byteQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.buf)
}

func (q *byteQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (d *duplex) Read(p []byte) (int, error) { return d.in.Read(p) }

func (d *duplex) Write(p []byte) (int, error) { return d.out.Write(p) }

func (r truncRW) Read(p []byte) (int, error) { return 0, r.err }

func (r truncRW) Write(p []byte) (int, error) { return len(p), nil }
