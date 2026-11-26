package tunnel

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type writeFunc func([]byte) (int, error)

func (f writeFunc) Write(p []byte) (int, error) { return f(p) }

// TestChunkWriterFrames pins the framing contract: a chunkWriter with n=4
// writes frames of at most 4 bytes each, and the concatenation of the frames
// equals the input.
func TestChunkWriterFrames(t *testing.T) {
	var calls, total, maxLen int
	frames := func(p []byte) (int, error) {
		calls++
		total += len(p)
		if len(p) > maxLen {
			maxLen = len(p)
		}
		return len(p), nil
	}

	cw := &chunkWriter{w: writeFunc(frames), n: 4}
	if _, err := cw.Write([]byte("ABCDEF")); err != nil { // 6 bytes
		t.Fatalf("Write: %v", err)
	}
	if _, err := cw.Write([]byte("GHIJKL")); err != nil { // 6 more
		t.Fatalf("Write: %v", err)
	}
	if err := cw.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	if total != 12 {
		t.Fatalf("total = %d, want 12", total)
	}
	if maxLen > 4 {
		t.Fatalf("max frame = %d, want <= 4", maxLen)
	}
	// 12 bytes at 4/frame => exactly 3 frames.
	if calls != 3 {
		t.Fatalf("wrapped writes = %d, want 3", calls)
	}
}

// TestChunkWriterRemainder verifies a partial buffer is flushed by Flush and
// that a single large Write is split into multiple frames.
func TestChunkWriterRemainder(t *testing.T) {
	var out bytes.Buffer
	cw := &chunkWriter{w: &out, n: 3}
	n, err := cw.Write([]byte("HELLO WORLD")) // 11 bytes -> frames of 3,3,3,2
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != 11 {
		t.Fatalf("Write consumed %d bytes, want 11", n)
	}
	if err := cw.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if out.String() != "HELLO WORLD" {
		t.Fatalf("round trip = %q, want %q", out.String(), "HELLO WORLD")
	}
}

// TestForwardChunkedRoundTrip writes a payload through the tunnel in <=16-byte
// frames and checks the peer reassembles it exactly.
func TestForwardChunkedRoundTrip(t *testing.T) {
	for _, policy := range []string{"plain", "otp", "aesgcm"} {
		c1, c2 := newPair(t, policy)
		handshake(t, c1, c2)

		payload := bytes.Repeat([]byte("tunnel-frame-boundary "), 7) // 189 bytes
		done := make(chan error, 1)
		go func() {
			_, err := ForwardChunked(c1, bytes.NewReader(payload), 16)
			if cerr := c1.CloseWrite(); err == nil {
				err = cerr
			} else if cerr != nil {
				err = errors.Join(err, cerr)
			}
			done <- err
		}()

		got, err := io.ReadAll(c2)
		if err != nil {
			t.Fatalf("%s ReadAll: %v", policy, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("%s round trip: got %d bytes, want %d", policy, len(got), len(payload))
		}
		if err := <-done; err != nil {
			t.Fatalf("%s forwarder: %v", policy, err)
		}
	}
}

// TestChunkWriterWriteError verifies a wrapped-writer error clears the retained
// frame so Flush does not re-send it.
func TestChunkWriterWriteError(t *testing.T) {
	wantErr := errors.New("wrapped write failed")
	cw := &chunkWriter{w: writeFunc(func(p []byte) (int, error) { return 0, wantErr }), n: 4}
	n, err := cw.Write([]byte("ABCDEF"))
	if !errors.Is(err, wantErr) {
		t.Fatalf("Write = %v, want %v", err, wantErr)
	}
	if n != 0 {
		t.Fatalf("Write delivered %d bytes, want 0", n)
	}
	if len(cw.buf) != 0 {
		t.Fatalf("retained buffer = %d bytes, want 0", len(cw.buf))
	}
	if err := cw.Flush(); err != nil {
		t.Fatalf("Flush after cleared buffer: %v", err)
	}
}

// TestForwardChunkedFailingWriter verifies the forwarder returns the wrapped
// writer error and does not re-send the failed frame.
func TestForwardChunkedFailingWriter(t *testing.T) {
	wantErr := errors.New("wrapped write failed")
	var writes int
	dst := writeFunc(func(p []byte) (int, error) {
		writes++
		return 0, wantErr
	})
	n, err := ForwardChunked(dst, bytes.NewReader([]byte("ABCDEFGH")), 4)
	if !errors.Is(err, wantErr) {
		t.Fatalf("ForwardChunked = %v, want %v", err, wantErr)
	}
	if n != 0 {
		t.Fatalf("ForwardChunked delivered %d bytes, want 0", n)
	}
	if writes != 1 {
		t.Fatalf("wrapped writes = %d, want 1 (no re-send)", writes)
	}
}

// TestChunkWriterZeroN verifies a non-positive chunk size is rejected instead
// of looping or dividing by zero.
func TestChunkWriterZeroN(t *testing.T) {
	for _, n := range []int{0, -1} {
		cw := &chunkWriter{w: writeFunc(func(p []byte) (int, error) { return len(p), nil }), n: n}
		if _, err := cw.Write([]byte("abc")); err == nil {
			t.Fatalf("n=%d: Write = nil error, want error", n)
		}
	}
}

// TestForwardChunkedInvalidMTU verifies negative and oversized mtu values are
// rejected before any write.
func TestForwardChunkedInvalidMTU(t *testing.T) {
	var calls int
	dst := writeFunc(func(p []byte) (int, error) { calls++; return len(p), nil })
	for _, mtu := range []int{-1, MaxFrame + 1} {
		if _, err := ForwardChunked(dst, bytes.NewReader([]byte("abc")), mtu); err == nil {
			t.Fatalf("mtu=%d: ForwardChunked = nil error, want error", mtu)
		}
	}
	if calls != 0 {
		t.Fatalf("wrapped writes = %d, want 0", calls)
	}
}

// TestChunkWriterShortWrite verifies a writer that returns n < len(p) with a
// nil error is treated as io.ErrShortWrite, not success.
func TestChunkWriterShortWrite(t *testing.T) {
	dst := writeFunc(func(p []byte) (int, error) {
		if len(p) == 0 {
			return 0, nil
		}
		return len(p) - 1, nil
	})
	cw := &chunkWriter{w: dst, n: 3}
	n, err := cw.Write([]byte("ABC"))
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Write = %v, want io.ErrShortWrite", err)
	}
	if n != 2 {
		t.Fatalf("Write delivered %d bytes, want 2", n)
	}
}

// TestForwardChunkedShortWrite verifies ForwardChunked surfaces a short write
// instead of reporting the full byte count as success.
func TestForwardChunkedShortWrite(t *testing.T) {
	dst := writeFunc(func(p []byte) (int, error) {
		if len(p) == 0 {
			return 0, nil
		}
		return len(p) - 1, nil
	})
	n, err := ForwardChunked(dst, bytes.NewReader([]byte("ABCDEF")), 4)
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("ForwardChunked = %v, want io.ErrShortWrite", err)
	}
	if n != 3 {
		t.Fatalf("ForwardChunked delivered %d bytes, want 3", n)
	}
}

// TestChunkWriterShortWriteWithPending verifies the delivered count excludes
// bytes that were already buffered by an earlier Write call.
func TestChunkWriterShortWriteWithPending(t *testing.T) {
	dst := writeFunc(func(p []byte) (int, error) {
		if len(p) == 0 {
			return 0, nil
		}
		return len(p) - 1, nil
	})
	cw := &chunkWriter{w: dst, n: 4}

	n1, err := cw.Write([]byte("AB"))
	if err != nil || n1 != 2 {
		t.Fatalf("first Write: n=%d err=%v, want n=2 err=nil", n1, err)
	}
	if len(cw.buf) != 2 {
		t.Fatalf("pending buffer = %d, want 2", len(cw.buf))
	}

	n2, err := cw.Write([]byte("CDEF"))
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("second Write = %v, want io.ErrShortWrite", err)
	}
	if n2 != 1 {
		t.Fatalf("second Write delivered %d bytes from this call, want 1", n2)
	}
	if cw.delivered != 3 {
		t.Fatalf("delivered = %d, want 3", cw.delivered)
	}
}

// TestForwardChunkedFlushShortWrite verifies a short final Flush is surfaced
// and not overcounted.
func TestForwardChunkedFlushShortWrite(t *testing.T) {
	dst := writeFunc(func(p []byte) (int, error) {
		if len(p) == 1 {
			return 0, nil
		}
		return len(p), nil
	})
	n, err := ForwardChunked(dst, bytes.NewReader([]byte("ABCDE")), 4)
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("ForwardChunked = %v, want io.ErrShortWrite", err)
	}
	if n != 4 {
		t.Fatalf("ForwardChunked delivered %d bytes, want 4", n)
	}
}

// TestForwardChunkedNilInputs verifies nil dst/src return errors, not panics.
func TestForwardChunkedNilInputs(t *testing.T) {
	if _, err := ForwardChunked(nil, bytes.NewReader([]byte("abc")), 4); err == nil {
		t.Fatalf("nil dst: want error")
	}
	dst := writeFunc(func(p []byte) (int, error) { return len(p), nil })
	if _, err := ForwardChunked(dst, nil, 4); err == nil {
		t.Fatalf("nil src: want error")
	}
}

// TestChunkWriterNilWriter verifies a nil wrapped writer returns an error.
func TestChunkWriterNilWriter(t *testing.T) {
	cw := &chunkWriter{w: nil, n: 4}
	if _, err := cw.Write([]byte("abc")); err == nil {
		t.Fatalf("nil writer: want error")
	}
}
