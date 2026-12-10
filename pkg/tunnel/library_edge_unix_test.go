//go:build unix

package tunnel

import (
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

// Post-EOF, the control pump must not retry a deadline that fired mid-frame:
// the decoder is then desynchronized and the stream is over, not a timer.
// After the authenticated EOF ends the DATA stream, the pump owns the frame
// reader; a torn DATA frame (full header, partial body, then the deadline
// fires) is terminal and must retire the session, not be re-read from a
// desynchronized position.
func TestPostEOFPumpDoesNotRetryMidFrameDeadline(t *testing.T) {
	_, c2, nc1, _ := tcpPair(t) // nc1 plays the raw peer
	c2.SetReadTimeout(80 * time.Millisecond)

	if _, err := nc1.Write(sealRawFrame(opEOF, nil)); err != nil {
		t.Fatal(err)
	}
	readErr := make(chan error, 1)
	go func() {
		_, err := c2.Read(make([]byte, 16))
		readErr <- err
	}()
	select {
	case err := <-readErr:
		if err != io.EOF {
			t.Fatalf("EOF read = %v, want io.EOF", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("EOF frame never reached the reader")
	}

	// A DATA frame: full header, then only 4 of 100 declared body bytes,
	// then a deadline.
	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], 100)
	hdr[8] = opData
	if _, err := nc1.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := nc1.Write(make([]byte, 4)); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for !c2.isClosed() {
		if time.Now().After(deadline) {
			t.Fatal("post-EOF pump retried the mid-frame deadline instead of retiring the session (transport never closed)")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Same torn frame, but the caller must see the death, not a sticky clean
// io.EOF: after the EOF frame, a terminal condition recorded for the stream
// must surface through every later Read, never be masked by the clean-end
// verdict the pump was started to protect.
func TestPostEOFPumpDeathSurfacesInRead(t *testing.T) {
	_, c2, nc1, _ := tcpPair(t) // nc1 plays the raw peer
	c2.SetReadTimeout(80 * time.Millisecond)

	if _, err := nc1.Write(sealRawFrame(opEOF, nil)); err != nil {
		t.Fatal(err)
	}
	readErr := make(chan error, 1)
	go func() {
		_, err := c2.Read(make([]byte, 16))
		readErr <- err
	}()
	select {
	case err := <-readErr:
		if err != io.EOF {
			t.Fatalf("EOF read = %v, want io.EOF", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("EOF frame never reached the reader")
	}

	var hdr [9]byte
	binary.BigEndian.PutUint64(hdr[:8], 100)
	hdr[8] = opData
	if _, err := nc1.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := nc1.Write(make([]byte, 4)); err != nil {
		t.Fatal(err)
	}

	// Wait for the terminal classification to be recorded.
	deadline := time.Now().Add(3 * time.Second)
	for c2.streamEnd.Load() == nil {
		if time.Now().After(deadline) {
			t.Fatal("mid-frame death after EOF was never classified")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := 0; i < 3; i++ {
		if _, err := c2.Read(make([]byte, 4096)); err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("Read #%d after a torn mid-frame death = %v, want the terminal error not io.EOF", i, err)
		} else if !errors.Is(err, ErrTruncated) {
			t.Fatalf("Read #%d after a torn mid-frame death = %v, want ErrTruncated", i, err)
		}
	}
}

// With no write deadline configured, a standalone CloseWrite follows the
// data-write deadline semantics: an unbounded wait on the send path, exactly
// like a data Write with a zero write timeout. The 200 ms closeWriteTimeout
// is Close's graceful half only — it is not the standalone path's bound.
func TestStandaloneCloseWriteFollowsDataWriteSemantics(t *testing.T) {
	client, peer := cappedTCPConnPair(t)
	_ = peer // zero-window: never read
	plain, err := NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := NewConn(client, plain, true)
	if err != nil {
		t.Fatal(err)
	}
	writeDone := parkZeroWindowWriter(t, c1)

	cwDone := make(chan error, 1)
	go func() { cwDone <- c1.CloseWrite() }()
	// With default timeouts the bound is gone: CloseWrite must keep waiting
	// on the slot rather than give up at the graceful-half bound.
	select {
	case err := <-cwDone:
		t.Fatalf("standalone CloseWrite gave up early (err=%v) with no write deadline configured", err)
	case <-time.After(closeWriteTimeout*4 + 500*time.Millisecond):
	}
	// Cleanup: release the parked writer so the process does not linger.
	_ = c1.CloseTransport()
	select {
	case err := <-writeDone:
		// CloseTransport killed the transport, so the parked writer's socket
		// write died with it: a terminal error is expected here.
		if err == nil {
			t.Fatal("parked writer returned nil after CloseTransport: want the terminal error from the dead transport")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CloseTransport did not release the parked writer")
	}
	// Drain the abandoned CloseWrite's eventual outcome so the process does not linger.
	// The outcome is intentionally not pinned — the assertion is that it
	// returned at all — so discard it explicitly rather than fail on it.
	select {
	case err := <-cwDone:
		_ = err
	case <-time.After(2 * time.Second):
		t.Fatal("abandoned CloseWrite never returned after CloseTransport")
	}
}
