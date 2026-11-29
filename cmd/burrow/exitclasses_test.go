package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
)

// exitclasses_test.go holds the exit-code contract: the table test mapping
// each client session-end class to its exit outcome, and the end-to-end proof
// on the conf-path (up) client that each class exits as documented in
// USAGE.md "Key rotation and liveness": clean ⇒ 0, lifecycle-cancelled ⇒
// non-zero naming the reason, transport truncation ⇒ non-zero with
// state=truncated.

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
			err := clientSessionEnd("alice", tc.reason, tc.ctxErr, tc.ferr, stderr)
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
	_ = clientSessionEnd("alice", "", nil, truncated, stderr)
	if got := stderr.String(); got != "client=alice state=truncated\n" {
		t.Errorf("truncation state lines = %q, want exactly %q", got, "client=alice state=truncated\n")
	}
}

// --- rekey soft/terminal classification -------------------------------------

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

// duplex wires two queues into one io.ReadWriter.
type duplex struct{ in, out *byteQueue }

func (d *duplex) Read(p []byte) (int, error)  { return d.in.Read(p) }
func (d *duplex) Write(p []byte) (int, error) { return d.out.Write(p) }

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

func (r truncRW) Read(p []byte) (int, error)  { return 0, r.err }
func (r truncRW) Write(p []byte) (int, error) { return len(p), nil }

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

// exitClassServer is the end-class trigger: it completes auth and the
// tunnel handshake, sends the netinfo record, then holds the session silent
// (burrow-layer dead, TCP alive) until the test names the end mode.
func exitClassServer(t *testing.T, ctx context.Context, addr, clientsPath string, sk testServerKey, endCmd <-chan string) {
	t.Helper()
	keyRing, err := auth.LoadKeyRing(clientsPath)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{KeyRing: keyRing, Timeout: 5 * time.Second, ServerPrivateKeySeed: sk.seed, Plane: "packet"})
		if err != nil {
			return
		}
		c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
		auth.Zeroize(sess)
		if err != nil {
			return
		}
		if err := c.Handshake(); err != nil {
			return
		}
		c.SetSeed(nil)
		if err := writeNetinfoRecord(c, netip.MustParseAddr("10.77.0.2"), netip.Addr{}, 0, 0, 1420); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			_ = c.Close()
		case mode := <-endCmd:
			switch mode {
			case "eof": // authenticated EOF frame; the socket stays open
				_ = c.CloseWrite()
				<-ctx.Done()
				_ = c.Close()
			case "truncate": // raw socket death, no EOF frame
				_ = nc.Close()
			}
		}
	}()
}

// TestUpClientExitClasses drives the conf-path up client through each end
// class and asserts the exit outcome and its log vocabulary. The expectations
// are exact: wantExit is the whole exit-error string, wantExitPrefix is the
// classifier's own wording up to its terminating colon-space (the cause tail
// behind it is the real end chain, not this contract's text), and wantLine is
// a whole log line. A state or reason token that grows a suffix reddens the
// row — the substring form did not.
func TestUpClientExitClasses(t *testing.T) {
	for _, tc := range []struct {
		name           string
		end            string // "eof" | "truncate" | "" (keep silent)
		cancel         bool
		wantNil        bool
		wantExit       string // exact full exit error
		wantExitPrefix string // exact classifier wording, terminator included
		wantLine       string // exact log line
	}{
		{name: "clean", end: "eof", wantNil: true},
		{name: "truncated", end: "truncate", wantExitPrefix: "burrow: session ended state=truncated: ", wantLine: "client=alice state=truncated"},
		{name: "liveness-timeout", wantExit: "burrow: session ended by client lifecycle: liveness-timeout", wantLine: "client=alice state=liveness-timeout"},
		{name: "signal stop", cancel: true, wantNil: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
			sk := makeTestServerKey(t, dir)
			srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
			installFakeTuns(t, srv, cli)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := reserveAddr(t, lifecyclePortBase)
			endCmd := make(chan string, 1)
			exitClassServer(t, ctx, addr, clients, sk, endCmd)

			confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
			cc, err := LoadClientConf(confPath)
			if err != nil {
				t.Fatal(err)
			}
			cc.life = &lifecycleFlags{keepalive: 60 * time.Millisecond, keepaliveSet: true, deadTimeout: 200 * time.Millisecond, deadSet: true}
			rec := newRecorderRunner(io.Discard)
			op := &tunOpener{dev: openTunFake(t, "cli0")}
			stderr := &safeBuffer{}
			done, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
			defer clientCancel()
			waitFor(t, 5*time.Second, "netinfo (session established)", func() bool {
				return strings.Contains(stderr.String(), "netinfo client=alice")
			})
			switch tc.end {
			case "eof":
				endCmd <- "eof"
			case "truncate":
				endCmd <- "truncate"
			}
			if tc.cancel {
				clientCancel()
			}

			var exit error
			select {
			case exit = <-done:
			case <-time.After(8 * time.Second):
				t.Fatalf("client never exited; log:\n%s", stderr.String())
			}
			combined := stderr.String() + "\n" + errString(exit)
			if tc.wantNil {
				if exit != nil {
					t.Fatalf("exit = %v, want 0\n%s", exit, stderr.String())
				}
				return
			}
			if exit == nil {
				t.Fatalf("exit = 0, want non-zero %q\n%s", tc.wantExit+tc.wantExitPrefix, stderr.String())
			}
			if tc.wantExit != "" && errString(exit) != tc.wantExit {
				t.Errorf("exit error = %q, want exactly %q", errString(exit), tc.wantExit)
			}
			if tc.wantExitPrefix != "" && !strings.HasPrefix(errString(exit), tc.wantExitPrefix) {
				t.Errorf("exit error = %q, want the exact class wording %q", errString(exit), tc.wantExitPrefix)
			}
			if tc.wantLine != "" && !hasExactLine(combined, tc.wantLine) {
				t.Errorf("no log line equals %q:\n%s", tc.wantLine, combined)
			}
		})
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// hasExactLine reports whether log carries a line equal to want — whole-line
// matching, so a state token padded on either side does not satisfy it.
func hasExactLine(log, want string) bool {
	for _, line := range strings.Split(log, "\n") {
		if line == want {
			return true
		}
	}
	return false
}

// This section is the exit-code contract for the one-shot stdio
// paths: a cancellation must not erase a session
// end that already happened. The stdio paths share the classifier with the
// packet plane, so the three documented classes hold on every plane: a
// transport truncation exits non-zero with state=truncated, a lifecycle reason
// exits non-zero naming that reason, and a clean signal stop still exits 0 with
// its pinned lines unchanged.
//
// The scenario that motivated the ruling is the first subtest: the peer's raw
// transport dies with no authenticated EOF frame, and a signal arrives after.
// Before the fix the dial exited 0, hiding a dead tunnel from a supervisor.
//
// Ports come from the 20900-20999 range.

// stdioExitServer is the stdio twin of exitClassServer: it authenticates one
// client on the stdio plane (no network-info record), completes the tunnel
// handshake, then holds the session silent (burrow layer dead, TCP alive)
// until the test names the end mode.
func stdioExitServer(t *testing.T, ctx context.Context, addr, clientsPath string, sk testServerKey, endCmd <-chan string) {
	t.Helper()
	keyRing, err := auth.LoadKeyRing(clientsPath)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{
			KeyRing: keyRing, Timeout: 5 * time.Second, ServerPrivateKeySeed: sk.seed, Plane: "",
		})
		if err != nil {
			return
		}
		c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
		auth.Zeroize(sess)
		if err != nil {
			return
		}
		if err := c.Handshake(); err != nil {
			return
		}
		c.SetSeed(nil)
		select {
		case <-ctx.Done():
			_ = c.Close()
		case mode := <-endCmd:
			switch mode {
			case "eof": // authenticated EOF frame; the socket stays open
				_ = c.CloseWrite()
				<-ctx.Done()
				_ = c.Close()
			case "truncate": // raw socket death, no EOF frame
				_ = nc.Close()
			}
		}
	}()
}

// TestStdioDialExitClasses drives the authenticated stdio `dial` through each
// end class and asserts its exit outcome and log vocabulary. Expectations are
// exact (whole exit string where the classifier composes it whole, the exact
// class wording plus the exact state line where the cause tail rides behind
// it).
func TestStdioDialExitClasses(t *testing.T) {
	for _, tc := range []struct {
		name           string
		end            string // "eof" | "truncate" | "" (keep the peer silent)
		lifecycle      bool   // drive a real liveness timeout instead of a signal
		observeEnd     bool   // gate on the reported end instead of sleeping
		wantNil        bool
		wantExit       string // exact full exit error
		wantExitPrefix string // exact classifier wording, terminator included
		wantLine       string // exact log line
	}{
		{name: "truncated then signal stop", end: "truncate", wantExitPrefix: "burrow: session ended state=truncated: ", wantLine: "client=alice state=truncated"},
		// The sleep above is a mitigation, not a
		// gate — "the truncation already happened" rests on a timer. This
		// subtest removes every timing assumption: the peer transport dies
		// and the LOCAL INPUT ends (pipe close) instead of a signal, so by
		// the time the run can retire at all, both facts are certain — and
		// the pinned classifier (an end that happened wins over
		// the local retirement) must name state=truncated. Exit 0 here can
		// only mean the classifier lost, never that the timer lost.
		{name: "truncated, local input ends (no signal)", end: "truncate", observeEnd: true, wantExitPrefix: "burrow: session ended state=truncated: ", wantLine: "client=alice state=truncated"},
		{name: "clean peer EOF frame", end: "eof", wantNil: true},
		{name: "clean signal stop", wantNil: true},
		{name: "liveness timeout", lifecycle: true, wantExit: "burrow: session ended by client lifecycle: liveness-timeout", wantLine: "client=alice state=liveness-timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeClientsFile(t, clients, alice)
			sk := makeTestServerKey(t, dir)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := reserveAddr(t, handshakeStdioPortBase)
			endCmd := make(chan string, 1)
			stdioExitServer(t, ctx, addr, clients, sk, endCmd)

			args := []string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned"}
			if tc.lifecycle {
				// The peer answers nothing, so the liveness clock — not the
				// signal — ends the session.
				args = append(args, "--keepalive", "60ms", "--dead-timeout", "200ms")
			}
			stderr := &safeBuffer{}
			done := make(chan error, 1)
			stdin := daemonStdin(ctx)
			var stdinEOF *io.PipeWriter
			if tc.observeEnd {
				// Controllable local input — closing it retires the
				// process in place of a signal, with no timer involved.
				var pr *io.PipeReader
				pr, stdinEOF = io.Pipe()
				stdin = pr
			}
			go func() {
				// stdin blocks until ctx ends (or, in the observed case,
				// until the test closes the pipe), so the forwarder is still
				// open when the end happens: exactly the shape that used to
				// exit 0.
				done <- runContext(ctx, args, stdin, io.Discard, stderr)
			}()
			waitFor(t, 5*time.Second, "the dial line", func() bool {
				return strings.Contains(stderr.String(), "dialing "+addr+" [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n")
			})

			if tc.end != "" {
				endCmd <- tc.end
				if tc.observeEnd {
					// No timer and no signal: the transport dies AND the local
					// input ends, each a definite fact (kernel-visible socket
					// death; pipe EOF). Whichever the process notices first,
					// both ends are certainly ended by the time it can run its
					// classifier at all, and the pinned priority
					// makes it name the truncation — exit 0 here is a real
					// bug, not a timing accident, so the strongest assertion
					// in this file no longer rests on a sleep.
					_ = stdinEOF.Close()
				} else {
					// Let the client observe the transport end before the signal
					// lands: an end that already happened must survive the cancel.
					time.Sleep(300 * time.Millisecond)
				}
			}
			if tc.lifecycle {
				waitFor(t, 5*time.Second, "the liveness state line", func() bool {
					return strings.Contains(stderr.String(), "client=alice state=liveness-timeout\n")
				})
			}
			if !tc.observeEnd {
				cancel()
			}

			var exit error
			select {
			case exit = <-done:
			case <-time.After(8 * time.Second):
				t.Fatalf("dial never exited; log:\n%s", stderr.String())
			}

			if tc.wantNil {
				if exit != nil {
					t.Fatalf("dial exit = %v (exit code %d), want 0\n%s", exit, exitCode(exit), stderr.String())
				}
				if s := stderr.String(); strings.Contains(s, "state=") {
					t.Errorf("a clean end logged a state line: %q", s)
				}
				return
			}
			if exit == nil {
				t.Fatalf("dial exit = 0, want non-zero %q\n%s", tc.wantExit+tc.wantExitPrefix, stderr.String())
			}
			if exitCode(exit) == 0 {
				t.Fatalf("exitCode(%v) = 0, want non-zero", exit)
			}
			if tc.wantExit != "" && errString(exit) != tc.wantExit {
				t.Errorf("dial exit = %q, want exactly %q", errString(exit), tc.wantExit)
			}
			if tc.wantExitPrefix != "" && !strings.HasPrefix(errString(exit), tc.wantExitPrefix) {
				t.Errorf("dial exit = %q, want the exact class wording %q", errString(exit), tc.wantExitPrefix)
			}
			if tc.wantLine != "" && !hasExactLine(stderr.String(), tc.wantLine) {
				t.Errorf("no log line equals %q:\n%s", tc.wantLine, stderr.String())
			}
			if tc.end == "truncate" {
				// The truncation class carries its own state line (the field
				// vocabulary), naming the authenticated identity.
				if !errors.Is(exit, tunnel.ErrTruncated) {
					t.Errorf("dial exit = %v, want it to wrap tunnel.ErrTruncated", exit)
				}
			}
		})
	}
}

// TestStdioServeTruncationSurvivesCancel covers the other one-shot side named
// here: a legacy (shared-seed, unauthenticated) `serve` whose peer's raw
// transport dies after its own side of the session has verifiably ended exits
// non-zero for the truncation. With no client identity the session carries no
// standalone `client=` state line — its exit error is the report.
//
// The sequencing that used to rest on two sleeps is now gated on
// observations. The local input is a controllable pipe: closing it makes the
// serve side's forwarder half-close the tunnel, and the EOF frame that
// half-close sends surfaces at the test's own peer reader — proof, not a
// timer, that the serve side finished its handshake and is inside the copy
// loop. Only then is the raw transport killed: the copy loop is provably
// parked on a read when the FIN lands, so the end it records is the
// truncation. No signal is involved; by the time the session can retire at
// all, both facts are certain, and a clean exit can only mean the classifier
// lost, never that a timer lost.
func TestStdioServeTruncationSurvivesCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, handshakeStdioPortBase)

	stdinPipe, stdinWrite := io.Pipe()
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"serve", "--addr", addr, "--net", "tcp", "--policy", "plain"},
			stdinPipe, io.Discard, stderr)
	}()

	// The peer handshakes over a raw connection the test can kill outright,
	// so the session ends with no EOF frame. tunnel.ListenContext returns once
	// a connection is accepted, so the peer has to connect before the serve
	// side logs or handshakes; the dial retries while the listener binds.
	var nc net.Conn
	deadline := time.Now().Add(5 * time.Second)
	for {
		var derr error
		nc, derr = net.Dial("tcp", addr)
		if derr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial the serve side: %v", derr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "plain", nil, true)
	if err != nil {
		t.Fatalf("build the client conn: %v", err)
	}
	if err := c.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(stderr.String(), "serving on "+addr+" [tcp] policy=plain\n")
	})

	// End the local input, then gate on its consequence: the forwarder's
	// half-close puts an EOF frame on the wire, and the peer reader sees it
	// as io.EOF. That byte-level observation is what the 200 ms settle sleep
	// only hoped for.
	if err := stdinWrite.Close(); err != nil {
		t.Fatalf("end the local input: %v", err)
	}
	if err := nc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set peer read deadline: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err != io.EOF {
		t.Fatalf("peer read after the local input ended = %v, want io.EOF from the half-close frame", err)
	}
	if err := nc.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear peer read deadline: %v", err)
	}

	// Now the copy loop is provably parked on the read direction; killing the
	// transport under it ends the session mid-frame.
	if err := nc.Close(); err != nil {
		t.Fatalf("kill the peer transport: %v", err)
	}

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("serve never exited; log:\n%s", stderr.String())
	}
	if exit == nil {
		t.Fatalf("serve exit = 0, want non-zero naming state=truncated\n%s", stderr.String())
	}
	if got := errString(exit); !strings.HasPrefix(got, "burrow: session ended state=truncated: ") {
		t.Errorf("serve exit = %q, want the exact truncation class wording", got)
	}
	if !errors.Is(exit, tunnel.ErrTruncated) {
		t.Errorf("serve exit = %v, want it to wrap tunnel.ErrTruncated", exit)
	}
	if s := stderr.String(); strings.Contains(s, "client=") {
		t.Errorf("an unauthenticated session logged a client state line: %q", s)
	}
}

// TestStdioDialLifecycleFailureAfterPeerHalfClose is the late-lifecycle-reason proof. The peer
// half-closes first — an authenticated EOF frame, socket left open — so the
// client's copy direction is finished while its own stdin is still open. The
// failure that ends the session is recorded later, while completion is still
// waiting on that forwarder.
//
// That ordering is the whole finding: the lifecycle reason used to be evaluated
// as a call argument before completion waited, so it was still empty here. The
// client logged client=alice state=liveness-timeout and exited 0, and
// Restart=on-failure-style supervision left the client down with no failure to
// react to. The reason is now read at the terminal decision, so this session
// exits non-zero naming the same reason it logged. No signal is involved: the
// liveness clock is the only thing that can end it.
func TestStdioDialLifecycleFailureAfterPeerHalfClose(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, handshakeStdioPortBase)
	endCmd := make(chan string, 1)
	stdioExitServer(t, ctx, addr, clients, sk, endCmd)

	args := []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
		"--keepalive", "60ms", "--dead-timeout", "500ms"}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		// stdin never ends, so the forwarder is still open when the lifecycle
		// failure lands: the exact shape the early reason read hid.
		done <- runContext(ctx, args, blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()
	waitFor(t, 5*time.Second, "the dial line", func() bool {
		return strings.Contains(stderr.String(), "dialing "+addr+" [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n")
	})
	// Observation gate: the peer ends the read direction first, long before the
	// 500 ms liveness bound can matter (loopback lands in ~1 ms).
	endCmd <- "eof"

	waitFor(t, 5*time.Second, "the liveness state line", func() bool {
		return strings.Contains(stderr.String(), "client=alice state=liveness-timeout\n")
	})

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit == nil {
		t.Fatalf("dial exit = 0 with a lifecycle failure recorded during the completion wait, want exit 1 naming liveness-timeout\n%s", stderr.String())
	}
	if code := exitCode(exit); code == 0 {
		t.Fatalf("exitCode(%v) = 0, want 1", exit)
	}
	if got := errString(exit); got != "burrow: session ended by client lifecycle: liveness-timeout" {
		t.Errorf("dial exit = %q, want exactly the liveness-timeout lifecycle text", got)
	}
	// The half-close itself was clean, so the truthful end is the lifecycle
	// failure alone: no truncation line, and no other state reported.
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.Contains(line, "state=") && !strings.Contains(line, "state=liveness-timeout") {
			t.Errorf("session reported a state beside liveness-timeout: %q\nfull log:\n%s", line, stderr.String())
		}
	}
}
