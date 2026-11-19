package packet

// L4-2 regression tests: the packet counters are typed atomics (atomic.Int64)
// so 64-bit access is safe on 32-bit builds, where raw int64 fields at
// unaligned offsets panic under sync/atomic. These cover the round trip, the
// Stats value semantics, and the counters under concurrent pumps + concurrent
// Stats readers (run with -race).

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// xfixIPv4 builds a minimal 20-byte IPv4 header packet with the given source
// and destination; ParseIPv4Src/ParseIPv4Dest only need the fixed offsets.
func xfixIPv4(src, dst netip.Addr) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45 // IPv4, 20-byte header
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	return pkt
}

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

// TestL42StreamStatsRoundTrip covers the single-threaded paths: zero-value
// stats, a framed round trip counted on both sides, and MTU drops.
func TestL42StreamStatsRoundTrip(t *testing.T) {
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

// TestL42StreamCountersConcurrent hammers sent/dropped from many writer
// goroutines and Stats from reader goroutines at the same time, and checks the
// exact totals afterwards — the exact interleaving the old raw-int64 atomics
// raced on (and panicked on when unaligned on 32-bit).
func TestL42StreamCountersConcurrent(t *testing.T) {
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

// TestL42ServerCountersConcurrent drives both server pump directions while
// Stats is read concurrently from the session and the server, verifying the
// typed-atomic session and server-wide counters (sent/recv/dropped/spoofed and
// the tunSent/tunRecv/tunDropped trio) exactly and race-free.
func TestL42ServerCountersConcurrent(t *testing.T) {
	const up, down, spoofed = 40, 40, 5
	ip := netip.MustParseAddr("10.99.0.2")
	other := netip.MustParseAddr("10.9.9.9")

	srvCA, cliCA := net.Pipe() // server <-> test-side client stream
	srvTun, testTun := net.Pipe()
	srv := NewServer(srvTun, ServerOptions{})
	ss, err := srv.Register("l42", ip, netip.Addr{}, NewStream(srvCA))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	cli := NewStream(cliCA)
	cliUp := xfixIPv4(ip, ip)       // src and dst are the client's own -> uplink
	cliSpoof := xfixIPv4(other, ip) // wrong source -> spoofed drop
	tunDown := xfixIPv4(other, ip)  // from the TUN toward the client -> queue

	// Drain the uplink side of the shared TUN; uplink writes must not block the
	// read pump. Exits when the server closes its end on Close.
	var uplinkSeen atomic.Int64
	var tunDrain sync.WaitGroup
	tunDrain.Add(1)
	go func() {
		defer tunDrain.Done()
		buf := make([]byte, MaxPacket)
		for {
			n, err := testTun.Read(buf)
			if err != nil {
				return
			}
			if n > 0 {
				uplinkSeen.Add(1)
			}
		}
	}()

	// Read the client side of the session stream so writePump never stalls.
	var downSeen atomic.Int64
	var cliRead sync.WaitGroup
	cliRead.Add(1)
	go func() {
		defer cliRead.Done()
		buf := make([]byte, MaxPacket)
		for {
			if _, err := cli.ReadPacket(buf); err != nil {
				return
			}
			downSeen.Add(1)
		}
	}()

	// Hammer Stats from both surfaces while traffic flows.
	var statsDone sync.WaitGroup
	statsDone.Add(2)
	go func() {
		defer statsDone.Done()
		for i := 0; i < 2000; i++ {
			_ = ss.Stats()
			_ = srv.Stats()
		}
	}()
	go func() {
		defer statsDone.Done()
		for i := 0; i < 2000; i++ {
			_ = ss.Stats()
			cli.Stats()
		}
	}()

	go func() {
		for i := 0; i < up; i++ {
			if err := cli.WritePacket(cliUp); err != nil {
				t.Errorf("uplink write: %v", err)
				return
			}
		}
	}()
	go func() {
		for i := 0; i < spoofed; i++ {
			if err := cli.WritePacket(cliSpoof); err != nil {
				t.Errorf("spoof write: %v", err)
				return
			}
		}
	}()
	go func() {
		for i := 0; i < down; i++ {
			if _, err := testTun.Write(tunDown); err != nil {
				t.Errorf("downlink inject: %v", err)
				return
			}
		}
	}()

	statsDone.Wait()
	xfixWaitFor(t, "all uplink drained", func() bool { return uplinkSeen.Load() == up })
	xfixWaitFor(t, "all downlink delivered", func() bool { return downSeen.Load() == down })
	xfixWaitFor(t, "session counters settled", func() bool {
		st := ss.Stats()
		return st.Sent == down && st.Recv == up+spoofed && st.Spoofed == spoofed && st.Dropped == 0
	})
	xfixWaitFor(t, "server counters settled", func() bool {
		st := srv.Stats()
		return st.Sent == down && st.Recv == down && st.Dropped == 0
	})
	st := ss.Stats()
	if st.Sent != down || st.Recv != up+spoofed || st.Dropped != 0 || st.Spoofed != spoofed {
		t.Errorf("session Stats() = %+v, want {Sent:%d Recv:%d Dropped:0 Spoofed:%d}", st, down, up+spoofed, spoofed)
	}
	if srvSt := srv.Stats(); srvSt.Sent != down || srvSt.Recv != down || srvSt.Dropped != 0 {
		t.Errorf("server Stats() = %+v, want {Sent:%d Recv:%d Dropped:0}", srvSt, down, down)
	}

	if err := srv.Close(); err != nil {
		t.Errorf("server Close: %v", err)
	}
	tunDrain.Wait()
	cliRead.Wait()
}
