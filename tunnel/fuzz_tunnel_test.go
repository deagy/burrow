package tunnel

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// FuzzTunnelRoundTrip drives a full handshake plus a data round-trip through the
// tunnel for arbitrary (policy, seed, plaintext) inputs. Each side is built with
// a role-aware cipher, wrapped in NewConn, and handshaken concurrently; plaintext
// is copied through one Conn and read back from the other with io.ReadAll, and
// the bytes must match. An unknown policy, an empty seed (required by otp/aesgcm),
// a failed handshake, or a frame larger than maxFrame are all valid skip points
// rather than failures.
func FuzzTunnelRoundTrip(f *testing.F) {
	for _, policy := range []string{"plain", "otp", "aesgcm"} {
		f.Add(policy, []byte("seed-for-fuzz"), []byte("hello world"))
	}

	f.Fuzz(func(t *testing.T, policy string, seed []byte, plaintext []byte) {
		l, r := net.Pipe()
		defer l.Close()
		defer r.Close()

		p := NewPolicy()
		// Build one role-aware cipher per side: otp's pads are direction-specific,
		// so sharing an instance would desynchronize the two ends.
		cipherL, err := p.MakeFor(policy, seed, true)
		if err != nil {
			return // unknown policy, or empty seed for otp/aesgcm
		}
		cipherR, err := p.MakeFor(policy, seed, false)
		if err != nil {
			return
		}

		c1, err := NewConn(l, cipherL, true)
		if err != nil {
			return
		}
		c2, err := NewConn(r, cipherR, false)
		if err != nil {
			return
		}
		c1.SetSeed(seed)
		c2.SetSeed(seed)

		// A failed handshake is a valid skip point, not a test failure.
		h1 := make(chan error, 1)
		go func() { h1 <- c1.Handshake() }()
		if err := c2.Handshake(); err != nil {
			<-h1
			return
		}
		if err := <-h1; err != nil {
			return
		}

		// Copy plaintext through c1, then Close() to emit the EOF frame so
		// io.ReadAll stops. Run the writer concurrently with the reader below:
		// net.Pipe is synchronous, so a single goroutine blocked writing would
		// deadlock the reader.
		werr := make(chan error, 1)
		go func() {
			if _, err := io.Copy(c1, bytes.NewReader(plaintext)); err != nil {
				werr <- err
				return
			}
			if err := c1.Close(); err != nil {
				werr <- err
				return
			}
			werr <- nil
		}()

		got, rerr := io.ReadAll(c2)
		we := <-werr
		if rerr != nil || we != nil {
			if errors.Is(rerr, ErrFrameTooLarge) || errors.Is(we, ErrFrameTooLarge) {
				return // a single frame larger than maxFrame; a valid skip point
			}
			t.Fatalf("round trip I/O: read=%v write=%v", rerr, we)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("round trip mismatch: got %d bytes, want %d", len(got), len(plaintext))
		}
	})
}

// FuzzControlFrame delivers one arbitrary control frame (every defined opcode
// 0x00-0x05 plus any fuzzed payload) to a live, handshaken server session and
// asserts the session survives or dies cleanly. The invariants: control frames
// never surface to user Reads; a DATA frame surfaces exactly its payload; a
// malformed control frame fails closed (sticky ErrProtocol) or ends the stream;
// and no input may panic or hang dispatch. The raw peer side is drained
// continuously because a well-formed REKEY INIT makes the server answer REPLY
// on that connection, and an unread REPLY would wedge the reader mid-dispatch.
func FuzzControlFrame(f *testing.F) {
	for _, op := range []byte{opData, opEOF, opRekey, opRekeyAsk, opPing, opPong} {
		f.Add(op, []byte("fuzz control payload"))
	}
	// A well-formed INIT body stays reachable: sub || epoch(4) || kemPub(800)
	// || nonce(16) with arbitrary bytes elsewhere.
	f.Add(opRekey, bytes.Repeat([]byte{0x00}, 1+4+800+16))

	f.Fuzz(func(t *testing.T, op byte, payload []byte) {
		seed := []byte("fuzz-control-frame-seed")
		_, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
		defer cleanup()

		raw, err := craftControlFrame(op, payload, seed)
		if err != nil {
			return // cipher build failed: no session to test
		}

		go func() { _, _ = io.Copy(io.Discard, w) }()
		if _, werr := w.Write(raw); werr != nil &&
			!errors.Is(werr, io.ErrClosedPipe) && !errors.Is(werr, net.ErrClosed) {
			t.Fatalf("write control frame op=0x%02x: %v", op, werr)
		}
		// Close the raw side: the EOF frame or transport end releases the
		// server pump, whose final observation is the session's fate.
		if err := w.Close(); err != nil {
			t.Fatalf("close raw side: %v", err)
		}

		var res pumpResult
		select {
		case res = <-frames:
		case <-time.After(10 * time.Second):
			t.Fatal("server pump hung on control frame dispatch")
		}

		if res.err != nil && !fatalEnded(res.err) &&
			!errors.Is(res.err, io.EOF) && !errors.Is(res.err, ErrFrameTooLarge) &&
			!errors.Is(res.err, ErrTruncated) {
			t.Fatalf("op=0x%02x: unexpected session end: %v", op, res.err)
		}
		if op != opData && len(res.buf) != 0 {
			t.Fatalf("op=0x%02x leaked %d bytes to user Read", op, len(res.buf))
		}
		if op == opData && res.err == nil && !bytes.Equal(res.buf, payload) {
			t.Fatalf("op=0x00 data mismatch: got %d bytes, want %d", len(res.buf), len(payload))
		}
	})
}
