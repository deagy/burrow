//go:build unix

package runner

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tun"
	"github.com/deagy/burrow/pkg/tunnel"
)

// classify_matrix_test.go is the whole classification contract in one table:
// every family of way a session can end, the exact state= / reason= text it
// produces, and the exit class it earns. Each family is the one an operator
// actually sees from a different failure — this machine's device vanishing, the
// server's device vanishing, a peer torn mid-frame, a signal, the kernel giving
// up on a socket, burrow's own stdout dying — and before this table existed
// several of them shared a single word ("truncated") or, worse, reported
// nothing at all and exited 0.
//
// The rows are built from the chains the producers actually return, so a change
// in any producer's error shape (frame.go, conn.go, client.go, tun.go) shows up
// here as a wrong state or a wrong exit class rather than as a passing test.

// TestSessionEndClassificationMatrix is the end-class contract table: producer
// chain in, classified error + logged state line + reconnect reason + exit class
// out.
func TestSessionEndClassificationMatrix(t *testing.T) {
	// The chains, exactly as their producers build them:
	//   - the client forwarder wraps a local device end in ErrDeviceFailure;
	//   - the frame layer wraps a torn payload in ErrProtocol + ErrUnexpectedEOF,
	//     over the truncation the tunnel Conn recorded;
	//   - the tunnel Conn joins ErrTruncated with the errno that killed the
	//     socket, at the frame stage it died in;
	//   - the tun layer reports its own close carrying os.ErrClosed.
	tornPayload := fmt.Errorf("%w: payload: %w", packet.ErrProtocol,
		errors.Join(tunnel.ErrTruncated, io.ErrUnexpectedEOF))
	deviceEnd := fmt.Errorf("%w: %w", packet.ErrDeviceFailure, io.ErrUnexpectedEOF)
	deviceEOF := fmt.Errorf("%w: EOF", packet.ErrDeviceFailure)
	localInterrupt := fmt.Errorf("packet: tun read: %w", os.ErrClosed)
	stdioDeath := fmt.Errorf("%w: %w", errStdoutWrite, syscall.EPIPE)

	kernelAbort := func(errno error) error {
		return errors.Join(tunnel.ErrTruncated, errno,
			fmt.Errorf("partial header: 0 of 9 bytes consumed before the transport failed"))
	}

	for _, tc := range []struct {
		name    string
		ferr    error
		ctxErr  error
		wantErr bool   // non-nil classified error ⇒ non-zero exit
		state   string // exact standalone client state line, "" = none expected
		// wantText must all appear in the classified error: the specific cause,
		// so no family reads as a bare word.
		wantText []string
		// wantReason is the reconnect trigger table's verdict for this end.
		wantReason string
		wantRetry  bool
	}{
		{
			name: "local device EOF with the session live",
			ferr: deviceEOF, wantErr: true, state: "client=alice state=device-failure\n",
			wantText: []string{"state=device-failure: packet: local device failure"}, wantReason: "device-failure", wantRetry: true,
		},
		{
			name: "local device empty read with the session live",
			ferr: deviceEnd, wantErr: true, state: "client=alice state=device-failure\n",
			wantText: []string{"state=device-failure"}, wantReason: "device-failure", wantRetry: true,
		},
		{
			name: "payload torn mid-frame",
			ferr: tornPayload, wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "packet: protocol violation: payload:",
				"tunnel: stream truncated", "unexpected EOF"},
			wantReason: "truncated", wantRetry: true,
		},
		{
			name: "kernel gave up retransmitting (ETIMEDOUT)",
			ferr: kernelAbort(syscall.ETIMEDOUT), wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "connection timed out"}, wantReason: "truncated", wantRetry: true,
		},
		{
			name: "route to peer gone (EHOSTUNREACH)",
			ferr: kernelAbort(syscall.EHOSTUNREACH), wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "no route to host"}, wantReason: "truncated", wantRetry: true,
		},
		{
			name: "network unreachable (ENETUNREACH)",
			ferr: kernelAbort(syscall.ENETUNREACH), wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "network is unreachable"}, wantReason: "truncated", wantRetry: true,
		},
		{
			name: "socket reset (ECONNRESET)",
			ferr: kernelAbort(syscall.ECONNRESET), wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "connection reset by peer"}, wantReason: "truncated", wantRetry: true,
		},
		{
			name: "transport write to a gone reader (EPIPE)",
			ferr: kernelAbort(syscall.EPIPE), wantErr: true, state: "client=alice state=truncated\n",
			wantText: []string{"state=truncated", "broken pipe"}, wantReason: "truncated", wantRetry: true,
		},
		{
			name: "our own device close during a signal",
			ferr: localInterrupt, ctxErr: context.Canceled, wantErr: false,
			state: "", wantReason: "", wantRetry: false,
		},
		{
			name: "burrow's own stdout died",
			ferr: stdioDeath, wantErr: true, state: "",
			wantText: []string{"stdout write failed", "broken pipe"}, wantReason: "", wantRetry: false,
		},
		{
			name: "frame stream desynchronized here",
			ferr: fmt.Errorf("%w: length prefix: short header", packet.ErrProtocol), wantErr: true, state: "",
			wantText: []string{"packet: protocol violation"}, wantReason: "local-failure", wantRetry: true,
		},
		{
			name: "device write refused on this side",
			ferr: fmt.Errorf("packet: tun write: %w", syscall.ENOSPC), wantErr: true, state: "",
			wantText: []string{"packet: tun write: no space left on device"}, wantReason: "local-failure", wantRetry: true,
		},
		// EBADFD/ENODEV from the device read: the kernel removed the interface
		// under a running session. The producer chain (pumpTUNToStream) is
		// deviceFailure(errno); this row feeds that exact shape to the classifier
		// and asserts it surfaces as state=device-failure, not local-failure.
		// Mutation: drop the ErrDeviceFailure branch in clientSessionEnd →
		// these rows classify as local-failure (red). The producer half is the
		// rooted test below (TestRootedIPLinkDelUnderForwardClient).
		{
			name: "kernel removed the interface (EBADFD)",
			ferr: fmt.Errorf("%w: %w", packet.ErrDeviceFailure, syscall.EBADFD), wantErr: true, state: "client=alice state=device-failure\n",
			wantText: []string{"state=device-failure", "file descriptor in bad state"}, wantReason: "device-failure", wantRetry: true,
		},
		{
			name: "kernel removed the interface (ENODEV)",
			ferr: fmt.Errorf("%w: %w", packet.ErrDeviceFailure, syscall.ENODEV), wantErr: true, state: "client=alice state=device-failure\n",
			wantText: []string{"state=device-failure", "no such device"}, wantReason: "device-failure", wantRetry: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stderr := &safeBuffer{}
			end := ClientSessionEnd("alice", "", tc.ctxErr, tc.ferr, stderr)

			// 1. The exit class: nil ⇒ 0, non-nil ⇒ non-zero.
			if tc.wantErr && end == nil {
				t.Fatalf("classified end = nil, want non-zero: %v would exit 0", tc.ferr)
			}
			if !tc.wantErr && end != nil {
				t.Fatalf("classified end = %v, want nil (exit 0): the producer chain %v "+
					"is this process's own teardown", end, tc.ferr)
			}
			// 2. The state line, exact, or absent.
			if got := stderr.String(); got != tc.state {
				t.Errorf("state line = %q, want %q", got, tc.state)
			}
			// 3. The classified error names the specific cause.
			if tc.wantErr {
				for _, want := range tc.wantText {
					if !strings.Contains(end.Error(), want) {
						t.Errorf("classified end = %q, want it to name %q", end, want)
					}
				}
			}
			// 4. The reconnect trigger table's verdict on the same end.
			reason, retry := reconnectEnd(SessionOutcome{Err: end, Stage: StageSession})
			if reason != tc.wantReason || retry != tc.wantRetry {
				t.Errorf("reconnectEnd = (%q, %v), want (%q, %v)", reason, retry, tc.wantReason, tc.wantRetry)
			}
			if reason != "" && !isReconnectState(reason) {
				t.Errorf("reason %q is not in the pinned reconnect vocabulary", reason)
			}
		})
	}
}

// TestServerPlaneWriteDeathExitClass is the daemon half of the matrix: a shared
// server device that dies — on a read, or on any session's uplink write — stops
// the run with the pinned plane-stopped line naming the cause, once, and leaves
// the daemon a non-zero cause to exit with. An operator needs to tell "my server's
// interface went away" from "a client left", and a supervisor needs the non-zero.
func TestServerPlaneWriteDeathExitClass(t *testing.T) {
	for _, death := range []error{syscall.ENODEV, syscall.ENETDOWN, syscall.EIO} {
		t.Run(death.Error(), func(t *testing.T) {
			cancelled := make(chan struct{})
			logged := &safeBuffer{}
			pw := NewPlaneWatch(func() { close(cancelled) }, func(format string, args ...any) {
				_, _ = fmt.Fprintf(logged, format, args...)
			})
			pw.OnPlaneDeath(death)
			pw.OnPlaneDeath(death) // the same dead device seen from another session

			want := fmt.Sprintf("state=server-plane-stopped err=%v\n", death)
			if got := logged.String(); got != want {
				t.Errorf("plane-death log = %q, want exactly %q", got, want)
			}
			select {
			case <-cancelled:
			default:
				t.Fatal("plane death did not cancel the daemon context")
			}
			if err := pw.Err(); !errors.Is(err, death) {
				t.Errorf("daemon exit cause = %v, want %v (non-zero exit)", err, death)
			}
		})
	}
}

// TestRootedIPLinkDelUnderForwardClient is the rooted half of the EBADFD row:
// a real TUN device, a real ForwardClient pumping it, and the kernel removing
// the interface under the running session. The pump must classify the kernel's
// answer as ErrDeviceFailure — the same class the server side already
// recognizes — not as a local-failure or a clean end.
//
// Mutation: drop the EBADFD/ENODEV branch in pumpTUNToStream → the pump
// returns the raw errno, ForwardClient wraps it, and the error is NOT
// ErrDeviceFailure (it classifies as local-failure).
//
// Gated on root (CAP_NET_ADMIN): the tun.Open probe runs through
// skipOrFatalOnOpenFailure, which skips on EPERM/EACCES/ENOENT and fails when
// the process is root and the device was still refused.
func TestRootedIPLinkDelUnderForwardClient(t *testing.T) {
	probe, err := tun.Open("burrow-probe0")
	if err != nil {
		skipOrFatalOnOpenFailure(t, "root probe tun.Open burrow-probe0", err)
	}
	_ = probe.Close()

	dev, err := tun.Open("burrow-deld0")
	if err != nil {
		skipOrFatalOnOpenFailure(t, "tun.Open burrow-deld0", err)
	}
	defer func() { _ = dev.Close() }()
	// Bring the interface up and give it an address: a TUN device that is
	// down rejects writes with EINVAL, which would kill the downlink pump
	// before the kernel sees the link disappear underneath it.
	linkUp := exec.Command("ip", "link", "set", "burrow-deld0", "up")
	if out, err := linkUp.CombinedOutput(); err != nil {
		t.Fatalf("ip link set burrow-deld0 up: %v %s", err, out)
	}
	addrAdd := exec.Command("ip", "addr", "add", "10.254.99.1/24", "dev", "burrow-deld0")
	if out, err := addrAdd.CombinedOutput(); err != nil {
		t.Fatalf("ip addr add: %v %s", err, out)
	}

	r, w := net.Pipe()
	defer func() { _ = w.Close() }()
	st := packet.NewStream(r)

	// Stream downlink packets into the forwarder's stream pump while the link
	// is deleted: the read pump is not the only direction the kernel answers.
	streamStop := make(chan struct{})
	defer close(streamStop)
	go func() {
		pipe := packet.NewStream(w)
		// A valid 60-byte IPv4 packet (UDP to loopback): the kernel rejects
		// malformed packets on write, which would kill the downlink pump
		// before the kernel ever sees the link disappear underneath it.
		payload := make([]byte, 60)
		payload[0] = 0x45
		binary.BigEndian.PutUint16(payload[2:4], 60)
		payload[8] = 17
		copy(payload[12:16], net.ParseIP("10.254.99.1").To4())
		copy(payload[16:20], net.ParseIP("10.254.99.2").To4())
		for i := 0; i < 4; i++ {
			select {
			case <-streamStop:
				return
			case <-time.After(10 * time.Millisecond):
			}
			if err := pipe.WritePacket(payload); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- packet.ForwardClient(ctx, dev, st) }()

	// Delete the link under the running forwarder.
	// Delete the link under the running forwarder.
	cmd := exec.Command("ip", "link", "del", "burrow-deld0")
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("ip link del burrow-deld0: %v\n%s", err, errb.String())
	}

	select {
	case err := <-done:
		if !errors.Is(err, packet.ErrDeviceFailure) {
			t.Fatalf("ForwardClient error = %v, want ErrDeviceFailure: the kernel removed the interface under a running session", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ForwardClient did not return after ip link del")
	}
}

// resetSocketWriteChain builds the real producer chain for the send-side death
// row: a plain-policy Conn pair over a live TCP socket, the peer killed with
// SO_LINGER-0 (the kernel's RST), and the initiator's actual write on the dead
// socket. It returns the error the producer returned, so the row below classifies
// exactly what the session would carry.
//
// Mutation: drop the terminalTransportDeath/killTerminalWrite path in
// pkg/tunnel/conn.go (writeRawFrame and writeControlEOF) → the write returns a
// raw errno or a hand-built chain, not the truncation join (red).
func resetSocketWriteChain(t *testing.T) error {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		raw, err := ln.Accept()
		if err == nil {
			accepted <- raw
		}
	}()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peerRaw := <-accepted
	responder, err := tunnel.NewConnWithPolicy(peerRaw, tunnel.NewPolicy(), "plain", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	initiator, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "plain", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- responder.Handshake() }()
	if err := initiator.Handshake(); err != nil {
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
	// The peer dies abruptly: SO_LINGER on with a zero timeout sends RST.
	tcpRaw := peerRaw.(*net.TCPConn)
	rc, err := tcpRaw.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptLinger(int(fd), syscall.SOL_SOCKET, syscall.SO_LINGER,
			&syscall.Linger{Onoff: 1, Linger: 0})
	}); err != nil {
		t.Fatal(err)
	}
	if serr != nil {
		t.Fatal(serr)
	}
	_ = tcpRaw.Close()
	// Drive the initiator's write path until the dead socket answers. The write
	// may land after the RST is consumed; retrying in bounded fashion pins the
	// observed chain.
	var werr error
	for i := 0; i < 5; i++ {
		_, werr = initiator.Write([]byte("x"))
		if werr != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if werr == nil {
		t.Fatal("write to a dead reset socket never failed")
	}
	return werr
}

// TestWriteSideDeathMatrixRowsBuiltFromRealProducers pins the classification
// matrix's send-side rows against the chains a real Conn.Write/Conn.CloseWrite
// produce on a socket the kernel reset. The static table next door builds its
// rows by hand; these rows come from the socket, so a producer change that
// stops classifying a send-side death as truncation reddens here too.
func TestWriteSideDeathMatrixRowsBuiltFromRealProducers(t *testing.T) {
	// Mutation: remove the terminalTransportDeath path in pkg/tunnel/conn.go →
	// the producer returns a raw errno, the rows below classify as local-failure
	// or break on wantReason "truncated" (red).
	err := resetSocketWriteChain(t)
	if !errors.Is(err, tunnel.ErrTruncated) {
		t.Fatalf("send-side death = %v, want ErrTruncated (a real Conn.Write on a reset socket)", err)
	}
	stderr := &safeBuffer{}
	end := ClientSessionEnd("alice", "", nil, err, stderr)
	if got := stderr.String(); got != "client=alice state=truncated\n" {
		t.Errorf("state line = %q, want the truncation line", got)
	}
	// The exit-class verdict must match the read-side shape: truncated => retried.
	reason, retry := reconnectEnd(SessionOutcome{Err: end, Stage: StageSession})
	if reason != "truncated" || !retry {
		t.Errorf("reconnectEnd = (%q, %v), want (truncated, true)", reason, retry)
	}
}

// tunGateAction classifies a failed tun.Open: skip when the environment
// cannot host the device, fail when it should have been able to.
func tunGateAction(err error, root bool) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "skip"
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		if root {
			return "fail"
		}
		return "skip"
	default:
		return "fail"
	}
}

const rootAxisEnv = "BURROW_REQUIRE_ROOT"

// requireRootRequested reports whether the process was asked to fail closed
// on the root axis.
func requireRootRequested() bool { return os.Getenv(rootAxisEnv) == "1" }

// rootAxisAction is tunGateAction with the root-axis override applied.
func rootAxisAction(err error, root, requireRoot bool) string {
	if action := tunGateAction(err, root); action == "skip" && requireRoot {
		return "fail"
	} else {
		return action
	}
}

// skipOrFatalOnOpenFailure applies tunGateAction to a failed tun.Open.
func skipOrFatalOnOpenFailure(t *testing.T, what string, err error) {
	t.Helper()
	reason := fmt.Sprintf("%s: %v", what, err)
	switch rootAxisAction(err, os.Geteuid() == 0, requireRootRequested()) {
	case "skip":
		t.Skipf("TUN device unavailable here: %s", reason)
	case "fail":
		if requireRootRequested() {
			t.Fatalf("%s=1 but the root axis could not run: %s", rootAxisEnv, reason)
		}
		t.Fatalf("TUN device expected but unavailable: %s", reason)
	}
}
