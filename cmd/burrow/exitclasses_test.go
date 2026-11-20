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
	"testing"
	"time"

	"github.com/deagy/burrow/auth"
	"github.com/deagy/burrow/packet"
	"github.com/deagy/burrow/tunnel"
)

// exitclasses_test.go holds the U3 exit-code contract: the table test mapping
// each client session-end class to its exit outcome, and the end-to-end proof
// on the conf-path (up) client that each class exits as documented in
// USAGE.md "Key rotation and liveness": clean ⇒ 0, lifecycle-cancelled ⇒
// non-zero naming the reason, transport truncation ⇒ non-zero with
// state=truncated.

// TestClientSessionEndClasses is the U3 table: every end class maps to its
// documented exit outcome (nil error ⇒ exit 0; non-nil ⇒ non-zero).
func TestClientSessionEndClasses(t *testing.T) {
	canceledCtx := context.Canceled
	// truncated is exactly the chain ReadPacket produces once frame.go rides
	// the cause: ErrProtocol wrapping tunnel.ErrTruncated.
	truncated := errors.Join(packet.ErrProtocol, tunnel.ErrTruncated)
	transportClosed := errors.Join(packet.ErrProtocol, tunnel.ErrTransportClosed)
	// packetTeardown is the exact two-component shape ForwardClient returns
	// when a cancel's teardown closes the transport underneath the pumps: the
	// stream read hits the local close, and the stream close reports it too
	// (the captured pre-fix flake error on the packet plane).
	packetTeardown := errors.Join(
		fmt.Errorf("%w: length prefix: %w", packet.ErrProtocol, tunnel.ErrTransportClosed),
		fmt.Errorf("packet: close stream: %w", tunnel.ErrTransportClosed),
	)
	// The two independent failures L3-5 is about: a local input that stopped
	// working and a stdout write that could not be made. Neither is produced by
	// teardown, so neither may vanish because a signal closed the transport
	// afterwards.
	localInput := errors.New("read stdin: input/output error")
	stdoutWrite := errors.New("write stdout: broken pipe")

	for _, tc := range []struct {
		name     string
		reason   string
		ctxErr   error
		ferr     error
		wantNil  bool
		contains string
	}{
		{name: "clean peer EOF frame", wantNil: true},
		{name: "user cancel during transport teardown", ctxErr: canceledCtx, ferr: transportClosed, wantNil: true},
		{name: "lifecycle liveness-timeout", reason: "liveness-timeout", ctxErr: canceledCtx, ferr: transportClosed, contains: "liveness-timeout"},
		{name: "lifecycle rekey-failed", reason: "rekey-failed", ctxErr: canceledCtx, ferr: transportClosed, contains: "rekey-failed"},
		{name: "transport truncation", ferr: truncated, contains: "state=truncated"},
		{name: "truncation racing a cancel", ferr: truncated, ctxErr: canceledCtx, contains: "state=truncated"},
		{name: "lifecycle reason outranks a racing truncation", reason: "rekey-failed", ferr: truncated, contains: "rekey-failed"},
		{name: "unclassified forwarder error", ferr: packet.ErrProtocol, contains: "protocol violation"},
		// V7: the teardown races the classification, so the ctx.Err() sample
		// taken there can still read nil even though the cancel caused the
		// close. The self-caused end must classify clean either way — this is
		// the exact captured state of the pre-fix flake.
		{name: "self-caused close with the cancel not yet observable", ferr: transportClosed, wantNil: true},
		{name: "protocol error whose only cause is our own close", ctxErr: canceledCtx, ferr: fmt.Errorf("%w: length prefix: %w", packet.ErrProtocol, tunnel.ErrTransportClosed), wantNil: true},
		{name: "packet teardown close with the cancel not yet observable", ferr: packetTeardown, wantNil: true},
		// L3-5 (REVIEW-X): a failure the session published on its own — a local
		// input that stopped working, a stdout write that could not be made —
		// survives a cancellation that merely arrives afterwards, and it
		// survives being joined with a teardown component in the same chain.
		// Before the fix, any ctxErr at all, or one ErrTransportClosed member
		// anywhere in the join, erased the independent failure and the process
		// exited 0 on a real failure.
		{name: "published local input failure with a later cancel", ctxErr: canceledCtx, ferr: localInput, contains: "input/output error"},
		{name: "published failure joined with our own close, cancelled", ctxErr: canceledCtx, ferr: errors.Join(localInput, transportClosed), contains: "input/output error"},
		{name: "published failure joined with our own close, not cancelled", ferr: errors.Join(localInput, transportClosed), contains: "input/output error"},
		{name: "published stdout failure joined with a packet teardown", ctxErr: canceledCtx, ferr: errors.Join(stdoutWrite, packetTeardown), contains: "broken pipe"},
		{name: "published failure joined with a locally closed end", ctxErr: canceledCtx, ferr: errors.Join(stdoutWrite, io.ErrClosedPipe), contains: "broken pipe"},
		{name: "published failure beside a truncation and our own close", ctxErr: canceledCtx, ferr: errors.Join(stdoutWrite, transportClosed, truncated), contains: "broken pipe"},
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
				t.Fatalf("exit error = nil, want non-zero naming %q", tc.contains)
			}
			if !strings.Contains(err.Error(), tc.contains) {
				t.Errorf("exit error = %v, want it to name %q", err, tc.contains)
			}
		})
	}

	// The truncation class logs its own state line, U1's field vocabulary.
	stderr := &safeBuffer{}
	_ = clientSessionEnd("alice", "", nil, truncated, stderr)
	if !strings.Contains(stderr.String(), "client=alice state=truncated\n") {
		t.Errorf("truncation state line missing:\n%s", stderr.String())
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

// exitClassServer is the U3 end-class trigger: it completes auth and the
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
// class and asserts the exit outcome and its log vocabulary.
func TestUpClientExitClasses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		end      string // "eof" | "truncate" | "" (keep silent)
		cancel   bool
		wantNil  bool
		contains string // in client stderr or exit error
	}{
		{name: "clean", end: "eof", wantNil: true},
		{name: "truncated", end: "truncate", contains: "state=truncated"},
		{name: "liveness-timeout", contains: "state=liveness-timeout"},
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
			addr := reserveAddr(t, phaseUBase)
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
				t.Fatalf("exit = 0, want non-zero naming %q\n%s", tc.contains, stderr.String())
			}
			if !strings.Contains(combined, tc.contains) {
				t.Errorf("exit=%v log=%q, want %q", exit, combined, tc.contains)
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

// This section is the Phase V exit-code contract for the one-shot stdio
// paths (SPEC-V ruling D-V3, AC-V2): a cancellation must not erase a session
// end that already happened. The stdio paths share the U3 classifier with the
// packet plane, so the three documented classes hold on every plane: a
// transport truncation exits non-zero with state=truncated, a lifecycle reason
// exits non-zero naming that reason, and a clean signal stop still exits 0 with
// its pinned lines unchanged.
//
// The scenario that motivated the ruling is the first subtest: the peer's raw
// transport dies with no authenticated EOF frame, and a signal arrives after.
// Before D-V3 the dial exited 0, hiding a dead tunnel from a supervisor.
//
// Ports come from the Phase V range (20900-20999).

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
// end class and asserts its exit outcome and log vocabulary.
func TestStdioDialExitClasses(t *testing.T) {
	for _, tc := range []struct {
		name       string
		end        string // "eof" | "truncate" | "" (keep the peer silent)
		lifecycle  bool   // drive a real liveness timeout instead of a signal
		observeEnd bool   // gate on the reported end instead of sleeping (L5-8)
		wantNil    bool
		contains   string // required substring of the exit error
	}{
		{name: "truncated then signal stop", end: "truncate", contains: "state=truncated"},
		// L5-8 (PHASE-WORKFLOW §4b): the sleep above is a mitigation, not a
		// gate — "the truncation already happened" rests on a timer. This
		// subtest removes every timing assumption: the peer transport dies
		// and the LOCAL INPUT ends (pipe close) instead of a signal, so by
		// the time the run can retire at all, both facts are certain — and
		// the pinned classifier (X2/L3-10: an end that happened wins over
		// the local retirement) must name state=truncated. Exit 0 here can
		// only mean the classifier lost, never that the timer lost.
		{name: "truncated, local input ends (no signal)", end: "truncate", observeEnd: true, contains: "state=truncated"},
		{name: "clean peer EOF frame", end: "eof", wantNil: true},
		{name: "clean signal stop", wantNil: true},
		{name: "liveness timeout", lifecycle: true, contains: "session ended by client lifecycle: liveness-timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
				"--client-id", "alice", "--identity-file", alice.seedPath}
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
				// L5-8: controllable local input — closing it retires the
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
					// classifier at all, and the pinned priority (X2/L3-10)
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
				t.Fatalf("dial exit = 0, want non-zero naming %q\n%s", tc.contains, stderr.String())
			}
			if exitCode(exit) == 0 {
				t.Fatalf("exitCode(%v) = 0, want non-zero", exit)
			}
			if !strings.Contains(errString(exit), tc.contains) {
				t.Errorf("dial exit = %v, want it to name %q", exit, tc.contains)
			}
			if tc.end == "truncate" {
				// The truncation class carries its own state line (U1 field
				// vocabulary), naming the authenticated identity.
				if !strings.Contains(stderr.String(), "client=alice state=truncated\n") {
					t.Errorf("truncation state line missing:\n%s", stderr.String())
				}
				if !errors.Is(exit, tunnel.ErrTruncated) {
					t.Errorf("dial exit = %v, want it to wrap tunnel.ErrTruncated", exit)
				}
			}
		})
	}
}

// TestStdioServeTruncationSurvivesCancel covers the other one-shot side named
// by AC-V2: a legacy (shared-seed, unauthenticated) `serve` whose peer's raw
// transport dies exits non-zero for the cancel. With no client identity the
// session carries no standalone `client=` state line — its exit error is the
// report.
func TestStdioServeTruncationSurvivesCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseVBase)

	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"serve", "--addr", addr, "--net", "tcp", "--policy", "plain"},
			daemonStdin(ctx), io.Discard, stderr)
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
	// Let the serve side finish its own handshake and settle into the copy
	// loop before its transport dies.
	time.Sleep(200 * time.Millisecond)
	if err := nc.Close(); err != nil {
		t.Fatalf("kill the peer transport: %v", err)
	}
	// Let the serve side observe the truncation before the signal lands.
	time.Sleep(300 * time.Millisecond)
	cancel()

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("serve never exited; log:\n%s", stderr.String())
	}
	if exit == nil {
		t.Fatalf("serve exit = 0, want non-zero naming state=truncated\n%s", stderr.String())
	}
	if !errors.Is(exit, tunnel.ErrTruncated) {
		t.Errorf("serve exit = %v, want it to wrap tunnel.ErrTruncated", exit)
	}
	if s := stderr.String(); strings.Contains(s, "client=") {
		t.Errorf("an unauthenticated session logged a client state line: %q", s)
	}
}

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
