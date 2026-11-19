package main

// reconnect_gate_y0_test.go holds the two end-to-end proofs SPEC-Y's gate names
// (REVIEW-X L3-4 and L5-1), written before Phase Y's reconnect lanes build on
// them:
//
//   - L3-4: a lifecycle failure recorded AFTER the peer ended the read direction
//     must still decide the exit code, not only the log line.
//   - L5-1: the terminal rekey-failure path (state=rekey-failed ⇒ the session
//     ends, the reason drives the exit, and the exchange is never retried) is
//     executed by these tests; at dcbc071 a panic injected into that branch
//     survived the whole suite.
//
// Ports come from the range each suite's subject already owns: the stdio exit
// classes (phaseVBase) and rekey/keepalive (phasePBase).

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deagy/burrow/auth"
	"github.com/deagy/burrow/tunnel"
)

// TestStdioDialLifecycleFailureAfterPeerHalfClose is the L3-4 proof. The peer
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
	addr := reserveAddr(t, phaseVBase)
	endCmd := make(chan string, 1)
	stdioExitServer(t, ctx, addr, clients, sk, endCmd)

	args := []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath,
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
	if !strings.Contains(errString(exit), "session ended by client lifecycle: liveness-timeout") {
		t.Errorf("dial exit = %v, want it to name the lifecycle reason it logged", exit)
	}
	// The half-close itself was clean, so the truthful end is the lifecycle
	// failure alone: no truncation line, and no other state reported.
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.Contains(line, "state=") && !strings.Contains(line, "state=liveness-timeout") {
			t.Errorf("session reported a state beside liveness-timeout: %q\nfull log:\n%s", line, stderr.String())
		}
	}
}

// rekeyFatalPeer authenticates one stdio-plane client, completes the tunnel
// handshake, then drains the raw socket without answering a single burrow frame
// (burrow layer dead, TCP alive) — the startHalfOpenV2Server shape — while
// counting the client's REKEY frames (opcode 0x02, the 9-byte header is
// plaintext). On the truncate command it kills the raw transport with no EOF
// frame, which fails the parked rekey exchange terminally instead of letting it
// burn the 10 s REPLY deadline.
func rekeyFatalPeer(t *testing.T, ctx context.Context, addr, clientsPath string, sk testServerKey,
	endCmd <-chan string, rekeyFrames *atomic.Int64) {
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
			_ = nc.Close()
			return
		}
		c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
		auth.Zeroize(sess)
		if err != nil {
			_ = nc.Close()
			return
		}
		if err := c.Handshake(); err != nil {
			_ = nc.Close()
			return
		}
		c.SetSeed(nil)
		// The peer's Conn never reads again, so this drain owns the wire: it can
		// count frames without competing with a frame reader.
		go func() {
			hdr := make([]byte, 9)
			for {
				if _, err := io.ReadFull(nc, hdr); err != nil {
					return
				}
				length := binary.BigEndian.Uint64(hdr[:8])
				if length > 1<<20 {
					return // nothing this peer sends is oversized: framing is off
				}
				if _, err := io.CopyN(io.Discard, nc, int64(length)); err != nil {
					return
				}
				if hdr[8] == 0x02 { // tunnel's opRekey
					rekeyFrames.Add(1)
				}
			}
		}()
		select {
		case <-ctx.Done():
			_ = nc.Close()
		case <-endCmd:
			_ = nc.Close() // raw death, no EOF frame: the parked exchange fails now
		}
	}()
}

// TestRekeyFailureIsTerminal executes the client's terminal rekey-failure path
// (lifecycle.go doRekey's default branch), which REVIEW-X L5-1 proved was dead to
// every test in the repository: a panic injected into that branch left the suite
// green at dcbc071. Deleting the branch, downgrading it to a soft retry, dropping
// its stop(), or misnaming the reason all ship undetected — and forward secrecy
// is what the rotation exists to protect.
//
// The scenario parks a real rekey exchange in flight against a peer that answers
// nothing, then kills that peer's transport: the parked Rekey comes back with a
// terminal error, which is the same default branch a malformed REPLY or a
// failed CONFIRM write takes. The assertions are the contract the branch owns:
// the pinned line exactly once, the reason that drives the exit, the exit itself,
// and no retry (a retrying loop at --rekey 50ms would log many such lines).
//
// The exit is only reachable through the branch: the peer is silent, the client's
// stdin never ends, and nothing here sends a signal, so with the branch neutered
// nothing cancels the session and this test hangs at its own deadline instead.
func TestRekeyFailureIsTerminal(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phasePBase)
	endCmd := make(chan string, 1)
	var rekeyFrames atomic.Int64
	rekeyFatalPeer(t, ctx, addr, clients, sk, endCmd, &rekeyFrames)

	args := []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath,
		// Rekey fast; keep the liveness bound far outside the test window so the
		// rekey failure is the only cause that can end this session.
		"--rekey", "50ms", "--keepalive", "100ms", "--dead-timeout", "30s"}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, args, blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()
	waitFor(t, 5*time.Second, "the dial line", func() bool {
		return strings.Contains(stderr.String(), "dialing "+addr+" [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n")
	})
	// Observation gate: an INIT is on the wire, so the exchange is parked when
	// its transport is taken away below.
	waitFor(t, 5*time.Second, "a rekey INIT on the wire", func() bool {
		return rekeyFrames.Load() >= 1
	})
	endCmd <- "truncate"

	waitFor(t, 5*time.Second, "the rekey-failed state line", func() bool {
		return strings.Contains(stderr.String(), "client=alice state=rekey-failed err=")
	})

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited after the terminal rekey failure; log:\n%s", stderr.String())
	}
	if exit == nil {
		t.Fatalf("dial exit = 0 after a terminal rekey failure, want exit 1 naming rekey-failed\n%s", stderr.String())
	}
	if code := exitCode(exit); code == 0 {
		t.Fatalf("exitCode(%v) = 0, want 1", exit)
	}
	if !strings.Contains(errString(exit), "session ended by client lifecycle: rekey-failed") {
		t.Errorf("dial exit = %v, want it to name the rekey-failed reason", exit)
	}
	log := stderr.String()
	// The pinned line, exactly once: one failed exchange and no retry, fail
	// closed (SPEC-P). A retrying loop would repeat it at the 50 ms tick.
	if got := strings.Count(log, "client=alice state=rekey-failed err="); got != 1 {
		t.Errorf("rekey-failed line count = %d, want exactly 1 (never retry):\n%s", got, log)
	}
	if strings.Contains(log, "client=alice rekey epoch=") {
		t.Errorf("a failed rekey logged a success line:\n%s", log)
	}
	// The recorded reason outranks the truncation the same peer death caused
	// (the documented precedence), so rekey-failed is the only state this
	// session reports.
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "state=") && !strings.Contains(line, "state=rekey-failed") {
			t.Errorf("session reported a state beside rekey-failed: %q\nfull log:\n%s", line, log)
		}
	}
	// And the INIT count stops growing: the exchange was abandoned, not re-issued.
	frozen := rekeyFrames.Load()
	time.Sleep(200 * time.Millisecond)
	if got := rekeyFrames.Load(); got != frozen {
		t.Errorf("rekey INIT frames kept growing after the terminal failure: %d then %d", frozen, got)
	}
}
