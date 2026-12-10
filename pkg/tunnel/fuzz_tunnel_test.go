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
		f.Add(policy, []byte("seed-for-fuzz-x"), []byte("hello world"))
	}

	f.Fuzz(func(t *testing.T, policy string, seed []byte, plaintext []byte) {
		l, r := net.Pipe()
		defer func() { _ = l.Close() }()
		defer func() { _ = r.Close() }()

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
			// A failed handshake is a valid skip point; c1's outcome is
			// irrelevant here — drain so the goroutine finishes cleanly.
			if peerErr := <-h1; peerErr != nil {
				t.Logf("c1 handshake also failed: %v (a failed handshake is a skip point)", peerErr)
			}
			return
		}
		if err := <-h1; err != nil {
			return
		}

		// Copy plaintext through c1, then Close() to emit the EOF frame so
		// io.ReadAll stops. Run the writer concurrently with the reader below:
		// net.Pipe is synchronous, so a single goroutine blocked writing would
		// deadlock the reader. EVERY exit path closes c1: an early io.Copy
		// failure (a frame over maxFrame) that left the Conn open would hang
		// c2's ReadAll forever instead of reaching its skip point.
		werr := make(chan error, 1)
		go func() {
			defer func() { _ = c1.Close() }() // idempotent; bounds the error path
			if _, err := io.Copy(c1, bytes.NewReader(plaintext)); err != nil {
				werr <- err
				return
			}
			werr <- c1.Close()
		}()

		// Bound the observation the way FuzzControlFrame bounds its
		// pump wait (rawPeerWait, same scheduling tolerance). Before this, a
		// reader whose terminal frame never arrived parked io.ReadAll forever
		// and the WHOLE tunnel package died at the package timeout — under
		// `make fuzz` and CI alike — instead of failing THIS input and saving
		// it to the corpus. The deadline is shared across both joins, so the
		// per-input bound stays rawPeerWait regardless of which side parks.
		type readEnd struct {
			got []byte
			err error
		}
		reads := make(chan readEnd, 1)
		go func() {
			got, err := io.ReadAll(c2)
			reads <- readEnd{got, err}
		}()
		var got []byte
		var rerr, we error
		var gotRead, gotWrite bool
		deadline := time.NewTimer(rawPeerWait)
		defer deadline.Stop()
		for !gotRead || !gotWrite {
			select {
			case r := <-reads:
				got, rerr, gotRead = r.got, r.err, true
			case e := <-werr:
				we, gotWrite = e, true
			case <-deadline.C:
				t.Fatalf("round trip hung: read=%v write=%v",
					endStatus(gotRead, rerr), endStatus(gotWrite, we))
			}
		}
		if errors.Is(rerr, ErrFrameTooLarge) || errors.Is(we, ErrFrameTooLarge) {
			return // a single frame larger than maxFrame; a valid skip point
		}
		// The payload comparison runs on EVERY path: a terminal error must
		// never mask a short or corrupted stream (the old order
		// returned or failed on I/O errors before comparing bytes).
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("round trip mismatch: got %d bytes, want %d (read=%v write=%v)", len(got), len(plaintext), rerr, we)
		}
		if rerr != nil || we != nil {
			t.Fatalf("round trip I/O: read=%v write=%v", rerr, we)
		}
	})
}

// endStatus renders one side of the bounded round-trip join for the hang
// message: done with its terminal error, or "parked" when that side never
// returned before rawPeerWait expired.
func endStatus(done bool, err error) string {
	if !done {
		return "parked"
	}
	if err != nil {
		return err.Error()
	}
	return "ok"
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
	// A well-formed INIT body stays reachable: its size comes from the same
	// constants the production parser pins (subtype || epoch(4) || kemPub
	// || nonce), so a constant change here cannot silently stale the corpus.
	f.Add(opRekey, bytes.Repeat([]byte{0x00}, rekeyMsgInitSize))

	f.Fuzz(func(t *testing.T, op byte, payload []byte) {
		seed := []byte("fuzz-control-frame-seed")
		c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
		defer cleanup()

		raw, err := craftControlFrame(op, payload, epoch0Root(t, c2))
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
		case <-time.After(rawPeerWait):
			// Same scheduling tolerance as rawPeerWait documents: a hung pump
			// is a real bug, a slow pump is a busy box.
			t.Fatal("server pump hung on control frame dispatch")
		}

		if res.err != nil && !fatalEnded(res.err) &&
			!errors.Is(res.err, io.EOF) && !errors.Is(res.err, ErrFrameTooLarge) &&
			!errors.Is(res.err, ErrTruncated) {
			t.Fatalf("op=0x%02x: unexpected session end: %v", op, res.err)
		}
		if errors.Is(res.err, ErrFrameTooLarge) {
			return // a fuzzed frame over maxFrame: valid skip point, no bytes expected
		}
		if op != opData && len(res.buf) != 0 {
			t.Fatalf("op=0x%02x leaked %d bytes to user Read", op, len(res.buf))
		}
		// A DATA frame's payload must match whatever ended the stream: the
		// comparison is independent of the terminal error, because the
		// normal end of this test is a transport close that always leaves
		// res.err set (gated on res.err == nil, this once never compared).
		if op == opData && !bytes.Equal(res.buf, payload) {
			t.Fatalf("op=0x00 data mismatch: got %d bytes, want %d (end=%v)", len(res.buf), len(payload), res.err)
		}
	})
}
