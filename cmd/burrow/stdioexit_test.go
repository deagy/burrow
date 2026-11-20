package main

// stdioexit_test.go is the Phase V exit-code contract for the one-shot stdio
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

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/auth"
	"github.com/deagy/burrow/tunnel"
)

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
