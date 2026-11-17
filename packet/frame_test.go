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
	<-done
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

// writePacket writes pkt from st, failing the test on error or timeout.
func writePacket(t *testing.T, st *Stream, pkt []byte) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- st.WritePacket(pkt) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("WritePacket: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout writing packet")
	}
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
