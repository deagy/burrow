//go:build unix

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/deagy/burrow/pkg/packet"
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
	stdioDeath := fmt.Errorf("write stdout: %w", syscall.EPIPE)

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
			wantText: []string{"write stdout: broken pipe"}, wantReason: "", wantRetry: false,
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			stderr := &safeBuffer{}
			end := clientSessionEnd("alice", "", tc.ctxErr, tc.ferr, stderr)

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
			reason, retry := reconnectEnd(sessionOutcome{err: end, stage: stageSession})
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
			pw := newPlaneWatch(func() { close(cancelled) }, func(format string, args ...any) {
				_, _ = fmt.Fprintf(logged, format, args...)
			})
			pw.onPlaneDeath(death)
			pw.onPlaneDeath(death) // the same dead device seen from another session

			want := fmt.Sprintf("state=server-plane-stopped err=%v\n", death)
			if got := logged.String(); got != want {
				t.Errorf("plane-death log = %q, want exactly %q", got, want)
			}
			select {
			case <-cancelled:
			default:
				t.Fatal("plane death did not cancel the daemon context")
			}
			if err := pw.err(); !errors.Is(err, death) {
				t.Errorf("daemon exit cause = %v, want %v (non-zero exit)", err, death)
			}
		})
	}
}
