package main

import (
	"context"
	"errors"
	"github.com/deagy/burrow/internal/runner"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// exitclasses_test.go holds the exit-code contract: the table test mapping
// each client session-end class to its exit outcome, and the end-to-end proof
// on the conf-path (up) client that each class exits as documented in
// USAGE.md "Key rotation and liveness": clean ⇒ 0, lifecycle-cancelled ⇒
// non-zero naming the reason, transport truncation ⇒ non-zero with
// state=truncated.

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
		if err := runner.WriteNetinfoRecord(c, netip.MustParseAddr("10.77.0.2"), netip.Addr{}, 0, 0, 1420); err != nil {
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
			cc.Life = &lifecycleFlags{Keepalive: 60 * time.Millisecond, KeepaliveSet: true, DeadTimeout: 200 * time.Millisecond, DeadSet: true}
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
