package packet

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// newStreamPair returns two Streams over a net.Pipe: writes on a are readable
// from b and vice versa.
func newStreamPair() (*Stream, *Stream) {
	r, w := net.Pipe()
	return NewStream(r), NewStream(w)
}

// readOne reads one packet from st with a timeout so a framing bug fails fast.
func readOne(t *testing.T, st *Stream) []byte {
	t.Helper()
	buf := make([]byte, MaxPacket)
	done := make(chan []byte, 1)
	go func() {
		pkt, err := st.ReadPacket(buf)
		if err == nil && len(pkt) > 0 {
			done <- pkt
		}
	}()
	select {
	case pkt := <-done:
		return pkt
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for packet")
		return nil
	}
}

// writeThenRead writes pkt from a and reads it back from b concurrently, then
// waits for the write goroutine to finish so sent counters are settled.
func writeThenRead(t *testing.T, a, b *Stream, pkt []byte) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- a.WritePacket(pkt) }()
	got := readOne(t, b)
	if !bytes.Equal(pkt, got) {
		t.Fatalf("round trip mismatch: got %q want %q", got, pkt)
	}
	if err := <-done; err != nil {
		t.Fatalf("write packet: %v", err)
	}
}

func TestStreamCodec(t *testing.T) {
	t.Run("round trip both directions", func(t *testing.T) {
		a, b := newStreamPair()
		pkt := []byte("the quick brown fox jumps over the lazy dog")
		writeThenRead(t, a, b, pkt)

		c, d := newStreamPair()
		writeThenRead(t, d, c, pkt)
	})

	t.Run("interleaved", func(t *testing.T) {
		a, b := newStreamPair()
		want := [][]byte{[]byte("one"), []byte("two"), []byte("three")}
		for _, p := range want {
			writeAsync(a, p)
		}
		seen := make(map[string]bool)
		for range want {
			got := readOne(t, b)
			seen[string(got)] = true
		}
		if len(seen) != len(want) {
			t.Fatalf("interleaved: expected %d distinct packets, got %d", len(want), len(seen))
		}
	})

	t.Run("zero length", func(t *testing.T) {
		a, b := newStreamPair()
		// Emit a zero-length frame directly: a 2-byte length prefix of 0.
		go func() {
			_, _ = a.rw.Write([]byte{0, 0})
		}()
		buf := make([]byte, MaxPacket)
		got, err := b.ReadPacket(buf)
		if err == nil {
			t.Fatal("expected ErrProtocol for zero-length frame")
		}
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("expected ErrProtocol, got %v", err)
		}
		_ = got
		// The stream is still aligned: a following valid frame reads cleanly.
		writeThenRead(t, a, b, []byte("after"))
	})

	t.Run("WritePacket empty", func(t *testing.T) {
		a, _ := newStreamPair()
		if err := a.WritePacket(nil); !errors.Is(err, ErrEmpty) {
			t.Fatalf("expected ErrEmpty, got %v", err)
		}
		if err := a.WritePacket([]byte{}); !errors.Is(err, ErrEmpty) {
			t.Fatalf("expected ErrEmpty for empty slice, got %v", err)
		}
	})

	t.Run("oversize no partial frame", func(t *testing.T) {
		a, b := newStreamPair()
		a.SetMTU(10)
		// Oversize write returns before emitting any bytes.
		done := make(chan error, 1)
		go func() {
			done <- a.WritePacket(make([]byte, 20))
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrTooLarge) {
				t.Fatalf("expected ErrTooLarge, got %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("oversize WritePacket did not return")
		}
		// A subsequent valid packet must round-trip as a single clean frame,
		// proving no partial prefix leaked for the oversize write.
		writeThenRead(t, a, b, []byte("small"))
	})

	t.Run("over MaxPacket", func(t *testing.T) {
		a, _ := newStreamPair()
		done := make(chan error, 1)
		go func() { done <- a.WritePacket(make([]byte, MaxPacket+1)) }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrTooLarge) {
				t.Fatalf("expected ErrTooLarge, got %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("WritePacket(MaxPacket+1) did not return")
		}
	})

	t.Run("concurrent writers on one stream", func(t *testing.T) {
		a, b := newStreamPair()
		const n = 20
		for i := 0; i < n; i++ {
			pkt := bytes.Repeat([]byte{byte(i)}, 100)
			writeAsync(a, pkt)
		}
		seen := make(map[string]bool)
		for i := 0; i < n; i++ {
			got := readOne(t, b)
			seen[string(got)] = true
		}
		if len(seen) != n {
			t.Fatalf("expected %d distinct packets, got %d", n, len(seen))
		}
	})
}

// writeAsync writes pkt from st without waiting, so a synchronous net.Pipe write
// is not blocked on the reader.
func writeAsync(st *Stream, pkt []byte) {
	go func() { _ = st.WritePacket(pkt) }()
}

func TestStreamStats(t *testing.T) {
	a, b := newStreamPair()
	writeThenRead(t, a, b, []byte("x"))
	as, _, _ := a.Stats()
	_, br, _ := b.Stats()
	if as != 1 || br != 1 {
		t.Fatalf("expected 1 sent and 1 recv, got sent=%d recv=%d", as, br)
	}
}

func TestStreamMTUCap(t *testing.T) {
	fake := &bufferRW{}
	a := NewStream(fake)

	a.SetMTU(0)
	if got := a.MTU(); got != 0 {
		t.Fatalf("MTU = %d, want 0", got)
	}
	a.SetMTU(MaxPacket + 100) // clamp to MaxPacket
	if got := a.MTU(); got != MaxPacket {
		t.Fatalf("MTU clamp = %d, want %d", got, MaxPacket)
	}
	a.SetMTU(-5) // clamp to 0
	if got := a.MTU(); got != 0 {
		t.Fatalf("MTU negative clamp = %d, want 0", got)
	}

	a.SetMTU(10)
	if err := a.WritePacket(make([]byte, 11)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge for 11 > mtu 10, got %v", err)
	}
	if err := a.WritePacket(make([]byte, 10)); err != nil {
		t.Fatalf("WritePacket at mtu should succeed: %v", err)
	}
	if err := a.WritePacket(make([]byte, 12)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge for 12 > mtu 10, got %v", err)
	}
}

// bufferRW is a non-blocking in-memory ReadWriter used to size MTU tests without
// blocking on net.Pipe.
type bufferRW struct {
	mu sync.Mutex
	wr bytes.Buffer
	ro bytes.Buffer
}

func (f *bufferRW) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.wr.Write(p)
}

func (f *bufferRW) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, err := f.ro.Read(p)
	if err == io.EOF && n == 0 {
		return 0, io.EOF
	}
	return n, err
}

// Regression tests: the packet counters are typed atomics (atomic.Int64)
// so 64-bit access is safe on 32-bit builds, where raw int64 fields at
// unaligned offsets panic under sync/atomic. These cover the round trip, the
// Stats value semantics, and the counters under concurrent pumps + concurrent
// Stats readers (run with -race).

// xfixWaitFor polls check until it reports true or the deadline passes.
func xfixWaitFor(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestStreamStatsRoundTrip covers the single-threaded paths: zero-value
// stats, a framed round trip counted on both sides, and MTU drops.
func TestStreamStatsRoundTrip(t *testing.T) {
	ca, cb := net.Pipe()
	a, b := NewStream(ca), NewStream(cb)

	if s, r, d := a.Stats(); s != 0 || r != 0 || d != 0 {
		t.Fatalf("fresh Stats() = (%d,%d,%d), want (0,0,0)", s, r, d)
	}

	pkt := []byte("l4-2 round trip")
	const n = 3
	go func() {
		for i := 0; i < n; i++ {
			if err := a.WritePacket(pkt); err != nil {
				t.Errorf("WritePacket: %v", err)
				return
			}
		}
	}()
	buf := make([]byte, 128)
	for i := 0; i < n; i++ {
		got, err := b.ReadPacket(buf)
		if err != nil {
			t.Fatalf("ReadPacket %d: %v", i, err)
		}
		if !bytes.Equal(got, pkt) {
			t.Fatalf("ReadPacket %d = %q, want %q", i, got, pkt)
		}
	}
	// The writer goroutine's sent++ lands just after the final Write returns;
	// wait for it to settle before asserting.
	xfixWaitFor(t, "writer sent to settle", func() bool { s, _, _ := a.Stats(); return s == n })
	if s, r, d := a.Stats(); s != n || r != 0 || d != 0 {
		t.Errorf("writer Stats() = (%d,%d,%d), want (%d,0,0)", s, r, d, n)
	}
	if s, r, d := b.Stats(); s != 0 || r != n || d != 0 {
		t.Errorf("reader Stats() = (%d,%d,%d), want (0,%d,0)", s, r, d, n)
	}

	// Oversized packets count as drops on the writer and never reach the wire.
	a.SetMTU(4)
	if err := a.WritePacket(make([]byte, 5)); err == nil {
		t.Fatal("oversized WritePacket = nil error, want ErrTooLarge")
	}
	if s, _, d := a.Stats(); s != n || d != 1 {
		t.Errorf("after MTU drop Stats() = (%d,%d), want (%d,1)", s, d, n)
	}
	_ = b.Close()
	_ = a.Close()
}

// TestStreamCountersConcurrent hammers sent/dropped from many writer
// goroutines and Stats from reader goroutines at the same time, and checks the
// exact totals afterwards — the exact interleaving the old raw-int64 atomics
// raced on (and panicked on when unaligned on 32-bit).
func TestStreamCountersConcurrent(t *testing.T) {
	const writers, perWriter = 8, 64
	ca, cb := net.Pipe()
	a, b := NewStream(ca), NewStream(cb)
	a.SetMTU(4) // every 8-byte write is oversized: pure dropped traffic

	var done sync.WaitGroup
	readStats := func() {
		for i := 0; i < 200_000; i++ {
			a.Stats()
			b.Stats()
		}
	}
	done.Add(3)
	go func() { defer done.Done(); readStats() }()
	go func() { defer done.Done(); readStats() }()
	go func() {
		defer done.Done()
		buf := make([]byte, 16)
		for {
			if _, err := b.ReadPacket(buf); err != nil {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if err := a.WritePacket(make([]byte, 8)); err == nil {
					t.Error("oversized write should fail")
					return
				}
			}
		}()
	}
	wg.Wait()
	if s, _, d := a.Stats(); s != 0 || d != writers*perWriter {
		t.Errorf("Stats() = (sent %d, dropped %d), want (0, %d)", s, d, writers*perWriter)
	}
	_ = b.Close() // unblock the reader pump
	done.Wait()
}

// truncatedFrameStream hands out a frame's length prefix and then ends the
// stream: the shape of a peer that dies after promising a packet and before
// sending any of it.
type truncatedFrameStream struct {
	prefix []byte
}

func (r *truncatedFrameStream) Read(p []byte) (int, error) {
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]
		return n, nil
	}
	return 0, io.EOF
}

func (r *truncatedFrameStream) Write(p []byte) (int, error) { return len(p), nil }

// TestReadPacketPayloadEndIsPartialFrame pins the frame layer's end-of-stream
// truth: a stream that ends between a frame's length prefix and the last byte
// it promised is a PARTIAL frame, so its error chain carries
// io.ErrUnexpectedEOF and never io.EOF. io.EOF in that chain is what let a
// session record a torn frame as a clean peer close and report no reason at all.
func TestReadPacketPayloadEndIsPartialFrame(t *testing.T) {
	st := NewStream(&truncatedFrameStream{prefix: []byte{0x00, 0x04}})
	_, err := st.ReadPacket(make([]byte, 64))
	if err == nil {
		t.Fatal("ReadPacket on a stream that ended mid-frame = nil, want an error")
	}
	if !errors.Is(err, ErrProtocol) {
		t.Errorf("error = %v, want it in the ErrProtocol family", err)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("error = %v, want io.ErrUnexpectedEOF in its chain: a frame the "+
			"prefix promised and the stream never delivered is torn, not ended", err)
	}
	if errors.Is(err, io.EOF) {
		t.Errorf("error = %v must not read as a clean io.EOF end: the session owner "+
			"records io.EOF as a polite peer close and loses the reason", err)
	}
	if want := "packet: protocol violation: payload: unexpected EOF"; err.Error() != want {
		t.Errorf("error text = %q, want %q", err.Error(), want)
	}
}
