package main

// mixed_version_interop_test.go pins the mixed-version one-shot gate of the
// wire contract §8: a build carrying the v4 flights must still complete a
// one-shot stdio session with a v3 peer in both directions, with real data
// flowing and the v3 hello byte observed on the wire in every role. One-shot
// stdio peers speak v3 permanently (the daemon-side authenticated flights do
// not change them), so neither side of these tests calls SetHandshakeV4.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/tunnel"
)

// mixedVersionInteropPortBase is this suite's own port range; every other
// suite keeps its base so the ranges stay separable in `ss`/`netstat` output.
const mixedVersionInteropPortBase = 23400

// mixedVersionV3Byte is the tunnel hello version byte a one-shot stdio peer
// must put on the wire; the tunnel package keeps its own constants
// unexported, so the wire assertion spells the observed byte directly.
const mixedVersionV3Byte = 0x03

// helloRecorder wraps a net.Conn and records the first bytes seen in each
// direction, so a test can pin the version byte that actually crossed the
// wire rather than trusting configuration flags. Embedding net.Conn keeps
// Close and the deadline plumbing intact for tunnel.Conn's type assertions.
type helloRecorder struct {
	net.Conn
	mu    sync.Mutex
	read  []byte
	wrote []byte
}

func (r *helloRecorder) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if n > 0 {
		r.mu.Lock()
		keep := min(n, 200-len(r.read))
		if keep > 0 {
			r.read = append(r.read, p[:keep]...)
		}
		r.mu.Unlock()
	}
	return n, err
}

func (r *helloRecorder) Write(p []byte) (int, error) {
	n, err := r.Conn.Write(p)
	if n > 0 {
		r.mu.Lock()
		keep := min(n, 200-len(r.wrote))
		if keep > 0 {
			r.wrote = append(r.wrote, p[:keep]...)
		}
		r.mu.Unlock()
	}
	return n, err
}

func (r *helloRecorder) firstRead() byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.read) == 0 {
		return 0
	}
	return r.read[0]
}

func (r *helloRecorder) firstWrite() byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.wrote) == 0 {
		return 0
	}
	return r.wrote[0]
}

// mixedVersionSeed is the shared seed both one-shot sides resolve to; the
// scripted sides decode it themselves so no exported test API is needed.
func mixedVersionSeed(t *testing.T) []byte {
	t.Helper()
	seed, err := hex.DecodeString(testSeedHex)
	if err != nil {
		t.Fatalf("decode seed: %v", err)
	}
	return seed
}

// TestMixedVersionOneShotV4BuildDialCompletesScriptedV3ServerSession runs the
// real one-shot dial against an in-process scripted v3 server: the dial side
// sends its hello on v3, the session completes, and the greeting written by
// the scripted server reaches the dial's stdout before it exits cleanly.
func TestMixedVersionOneShotV4BuildDialCompletesScriptedV3ServerSession(t *testing.T) {
	seed := mixedVersionSeed(t)
	clientLine := "mixed-version-a: client line\n"
	greeting := "mixed-version-a: greeting\n"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			select {
			case accepted <- nc:
			default:
			}
			return
		}
		accepted <- nc
	}()

	serverDone := make(chan error, 1)
	var rec *helloRecorder
	go func() {
		nc := <-accepted
		rec = &helloRecorder{Conn: nc}
		// One-shot stdio peers keep the v3 hello permanently
		// (contract §8): this scripted server never calls SetHandshakeV4.
		c, err := tunnel.NewConnWithPolicy(rec, tunnel.NewPolicy(), "aesgcm", seed, false)
		if err != nil {
			serverDone <- err
			return
		}
		if err := c.Handshake(); err != nil {
			serverDone <- err
			return
		}
		// The dial half-closes once stdin drains; ReadAll collects the
		// client line and returns on the peer's EOF.
		data, err := io.ReadAll(c)
		if err != nil {
			serverDone <- err
			return
		}
		if string(data) != clientLine {
			serverDone <- fmt.Errorf("scripted server received %q, want %q", data, clientLine)
			return
		}
		if _, err := c.Write([]byte(greeting)); err != nil {
			serverDone <- err
			return
		}
		if err := c.Close(); err != nil {
			serverDone <- err
			return
		}
		serverDone <- nil
	}()

	var dialOut bytes.Buffer
	dialDone := make(chan error, 1)
	go func() {
		args := []string{"dial", "--addr", ln.Addr().String(), "--net", "tcp",
			"--policy", "aesgcm", "--seed", testSeedHex}
		dialDone <- dialAfterBind(3*time.Second, args,
			func() io.Reader { return strings.NewReader(clientLine) }, &dialOut, os.Stderr)
	}()

	for name, ch := range map[string]chan error{"server": serverDone, "dial": dialDone} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s timeout", name)
		}
	}

	if got := dialOut.String(); got != greeting {
		t.Errorf("dial stdout = %q, want %q", got, greeting)
	}
	// The real dial side sends the v3 hello byte on the wire even though
	// this build carries the v4 flights: one-shot stdio peers keep v3.
	if got := rec.firstRead(); got != mixedVersionV3Byte {
		t.Errorf("scripted server saw hello byte 0x%02x, want 0x03", got)
	}
	// The scripted v3 server replies with its own v3 version byte.
	if got := rec.firstWrite(); got != mixedVersionV3Byte {
		t.Errorf("scripted server reply byte = 0x%02x, want 0x03", got)
	}
}

// TestMixedVersionOneShotScriptedV3ClientCompletesV4BuildServeSession runs
// the real one-shot serve against a scripted v3-shaped client: the scripted
// side sends its hello on v3, serve completes the session and forwards the
// client line to its stdout before it exits cleanly.
func TestMixedVersionOneShotScriptedV3ClientCompletesV4BuildServeSession(t *testing.T) {
	seed := mixedVersionSeed(t)
	addr := reserveAddr(t, mixedVersionInteropPortBase)
	clientLine := "mixed-version-b: client line\n"
	serveLine := "mixed-version-b: serve line\n"

	var servedOut bytes.Buffer
	serveDone := make(chan error, 1)
	go func() {
		args := []string{"serve", "--addr", addr, "--net", "tcp",
			"--policy", "aesgcm", "--seed", testSeedHex}
		serveDone <- run(args, strings.NewReader(serveLine), &servedOut, os.Stderr)
	}()

	var rec *helloRecorder
	var c *tunnel.Conn
	deadline := time.Now().Add(3 * time.Second)
	for {
		nc, derr := net.Dial("tcp", addr)
		if derr == nil {
			rec = &helloRecorder{Conn: nc}
			var err error
			c, err = tunnel.NewConnWithPolicy(rec, tunnel.NewPolicy(), "aesgcm", seed, true)
			if err == nil {
				err = c.Handshake()
				if err == nil {
					break
				}
			}
			if !connectNeverLanded(err) {
				t.Fatalf("scripted client handshake: %v", err)
			}
		} else if !connectNeverLanded(derr) {
			t.Fatalf("dial: %v", derr)
		}
		if time.Now().After(deadline) {
			t.Fatalf("scripted client never reached serve within 3s")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, err := c.Write([]byte(clientLine)); err != nil {
		t.Fatalf("write client line: %v", err)
	}
	// An orderly one-shot peer half-closes its stream as soon as its input is
	// drained, exactly as the production dial does (ForwardChunked followed by
	// CloseWrite), so the server's reader sees EOF promptly instead of waiting
	// on the socket.
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("close-write client stream: %v", err)
	}
	resp := make([]byte, len(serveLine))
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("read serve line: %v", err)
	}
	if string(resp) != serveLine {
		t.Errorf("client received %q, want %q", resp, serveLine)
	}
	// Drain to the peer's EOF frame before closing, the way the production
	// dial drains its stdout copy (io.Copy until the peer EOF). Closing with
	// the server's trailing frames unread turns the TCP close into a reset
	// that discards the server's unread queue — including the client's own
	// EOF frame if it had just arrived — so the exchange is timing-dependent
	// and occasionally truncated. Draining first makes the close a clean FIN.
	if _, err := io.Copy(io.Discard, c); err != nil {
		t.Fatalf("drain serve stream: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close client conn: %v", err)
	}

	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve timeout")
	}

	if got := servedOut.String(); got != clientLine {
		t.Errorf("serve stdout = %q, want %q", got, clientLine)
	}
	// The scripted client sends the v3 hello byte on the wire: one-shot
	// stdio peers keep v3 (contract §8).
	if got := rec.firstWrite(); got != mixedVersionV3Byte {
		t.Errorf("scripted client hello byte = 0x%02x, want 0x03", got)
	}
	// The real serve side replies with its own v3 version byte.
	if got := rec.firstRead(); got != mixedVersionV3Byte {
		t.Errorf("serve reply byte = 0x%02x, want 0x03", got)
	}
}
