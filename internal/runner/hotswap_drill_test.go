//go:build unix

package runner

// hotswap_drill_test.go is the rotation drill: the daemon's signing identity
// is swapped WHILE sessions stream payload, and the assertions are the
// operator-visible ones — the process keeps its PID, no payload packet is
// lost in either direction (checked by the numbering instrument, which names
// the first missing sequence number), the live session is neither
// re-authenticated nor re-keyed, and the next handshake authenticates under
// the new identity while a client pinned to the old one is turned away. The
// second test proves the in-flight rule: a rekey flight that started under
// generation A completes entirely under A across a mid-flight swap, and only
// the FOLLOWING flight is judged under B.

import (
	"bytes"
	"context"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

func TestAI3HotSwapDrill(t *testing.T) {
	pid := os.Getpid()
	d := ai3Start(t, "load", 0)
	cli, row := ai3Live(t, d)
	if row.Rekeys != 0 {
		t.Fatalf("fresh session reports %d rekeys", row.Rekeys)
	}

	// Rotate while both directions are streaming.
	d.ai3InstallGen(t, d.genB)
	go func() {
		// Pacing only: the swap is TRIGGERED mid-stream, asserted by the
		// gap-free check, never by sleeping and hoping.
		time.Sleep(5 * time.Millisecond)
		d.r.ReloadServerIdentity()
	}()
	ai3StreamPair(t, d, cli, 400, time.Millisecond)

	if os.Getpid() != pid {
		t.Fatalf("hot swap changed the PID: %d -> %d", pid, os.Getpid())
	}
	if got := cli.c.KeyEpoch(); got != 0 {
		t.Fatalf("identity swap disturbed the live session's keys: epoch %d", got)
	}
	// The session was never re-authenticated or re-keyed: still listed, no
	// close line, no eviction.
	if r := ai3Row(t, d, d.alice.id, time.Second); r.Rekeys != 0 {
		t.Fatalf("swap forced a rekey: %+v", r)
	}
	waitForLog(t, 5*time.Second, "signer reload line", d.log,
		func(s string) bool { return bytesContains(s, "daemon server-key reloaded") })
	if n := ai3Count(d, "state=evicted"); n != 0 {
		t.Fatalf("swap evicted a live session: %d evicted close lines\n%s", n, d.log.String())
	}

	// The swapped daemon answers a rekey on the SAME session with no
	// re-handshake: the flight rides the per-epoch keys, not the signer.
	cli.startPump() // relay stand-in: the REPLY needs a reader (see startPump)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := cli.c.Rekey(ctx); err != nil {
		t.Fatalf("post-swap rekey on the live session: %v", err)
	}
	if got := cli.c.KeyEpoch(); got != 1 {
		t.Fatalf("post-swap rekey advanced the epoch to %d, want 1", got)
	}

	// A clean close, then the NEXT session sees the new identity.
	_ = cli.nc.Close()
	ai3RowGone(t, d, d.alice.id, 10*time.Second)
	waitForLog(t, 5*time.Second, "clean close line for the drilled session", d.log,
		func(s string) bool {
			for _, line := range splitLines(s) {
				if bytesContains(line, "session="+row.ID) && bytesContains(line, "state=stopped") {
					return true
				}
			}
			return false
		})
	waitStdioActive(t, d.r, 0, "drilled session fully retired")

	cli2, err := ai3Dial(t, d, d.alice, d.genB.pin)
	if err != nil {
		t.Fatalf("session under the rotated signer (pinned to B): %v", err)
	}
	row2 := ai3Row(t, d, d.alice.id, 10*time.Second)
	if row2.ServerIdentityFingerprint != d.genB.fp {
		t.Fatalf("second session authenticated under fingerprint %s, want the rotated %s",
			row2.ServerIdentityFingerprint, d.genB.fp)
	}
	if got := ai3StatusFingerprint(d); got != d.genB.fp {
		t.Fatalf("status document fingerprint = %s, want %s", got, d.genB.fp)
	}
	_ = cli2.nc.Close()
	ai3RowGone(t, d, d.alice.id, 10*time.Second)
	waitStdioActive(t, d.r, 0, "rotated-signer session retired")

	// A client pinned to the OLD generation is turned away by name.
	if _, err := ai3Dial(t, d, d.alice, d.genA.pin); err == nil {
		t.Fatal("client pinned to the retired generation was accepted after the swap")
	}
}

// TestAI3SwapMidFlightRekey pins the in-flight rule at the flight level: the
// responder answers rekey flight one while the signing generation is swapped
// mid-flight, and the flight still completes on the generation it started
// with (no re-handshake, epoch advances by exactly one); the NEXT flight is
// the one judged under the new generation.
func TestAI3SwapMidFlightRekey(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	ringPath := dir + "/ring.json"
	writeClientsFile(t, ringPath, alice)
	ring, err := auth.LoadKeyRing(ringPath)
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	genA := ai3LoadGen(t, dir, "server-a")
	genB := ai3LoadGen(t, dir, "server-b")
	holder := NewServerIdentityHolder(genA.seed, genA.bundle, genA.path, genA.accepted)

	r := &DaemonRunner{
		Conns:       make(map[string]io.Closer),
		evictables:  make(map[string]*evictableSession),
		KeyRing:     NewKeyRingHolder(ring, ringPath, "x"),
		Log:         NewLockedWriter(&safeBuffer{}),
		RekeyPeriod: time.Hour,
	}

	// Gated duplex: the responder->initiator direction can be paused, so a
	// REPLY provably sits on the wire mid-flight.
	a2b, b2a := newAi3Gate(), newAi3Gate()
	ic, err := tunnel.NewConnWithPolicy(&ai3End{in: b2a, out: a2b}, tunnel.NewPolicy(), "plain", nil, true)
	if err != nil {
		t.Fatalf("initiator conn: %v", err)
	}
	rc, err := tunnel.NewConnWithPolicy(&ai3End{in: a2b, out: b2a}, tunnel.NewPolicy(), "plain", nil, false)
	if err != nil {
		t.Fatalf("responder conn: %v", err)
	}
	t.Cleanup(func() { a2b.close(); b2a.close() })

	gate := r.registerRekeyGate("s1", "alice", rc.KeyEpoch)
	defer r.unregisterRekeyGate("s1")

	seen := &ai3Fps{}
	rc.SetRekeyAuthorize(func() error {
		_, _, _, fp := holder.Snapshot()
		return seen.record(fp, gate.authorize())
	})

	done := make(chan error, 1)
	go func() { done <- rc.Handshake() }()
	if err := ic.Handshake(); err != nil {
		t.Fatalf("initiator handshake: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("responder handshake: %v", err)
	}
	// Pumps stand in for the relay loops: frames are processed as they are
	// read, exactly like production.
	var toInitiator safeBuffer
	go func() { _, _ = io.Copy(&toInitiator, ic) }()
	go func() { _, _ = io.Copy(io.Discard, rc) }()

	// Flight 1 starts, then the REPLY direction parks mid-flight.
	b2a.pause()
	rekeyDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		rekeyDone <- ic.Rekey(ctx)
	}()
	waitFor(t, 10*time.Second, "flight 1 to reach the authorization seam", func() bool {
		return seen.calls() >= 1
	})
	// The swap lands WHILE the flight is in flight.
	holder.replace(genB.seed, genB.bundle, genB.path, genB.accepted)
	b2a.resume()

	select {
	case err := <-rekeyDone:
		if err != nil {
			t.Fatalf("flight started under generation A did not complete on it: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("flight started under generation A never completed")
	}
	if got := ic.KeyEpoch(); got != 1 {
		t.Fatalf("mid-flight swap changed the flight outcome: epoch %d, want exactly 1", got)
	}
	if fps := seen.list(); len(fps) != 1 || fps[0] != genA.fp {
		t.Fatalf("flight 1 was judged under %v, want exactly [%s]", fps, genA.fp)
	}
	if _, err := rc.Write([]byte("after-flight-1")); err != nil {
		t.Fatalf("post-flight write: %v", err)
	}
	waitFor(t, 5*time.Second, "post-flight traffic to reach the initiator", func() bool {
		return bytes.Contains(toInitiator.Bytes(), []byte("after-flight-1"))
	})

	// Flight 2 is the one that meets the new generation.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel2()
	if err := ic.Rekey(ctx2); err != nil {
		t.Fatalf("flight under the rotated generation: %v", err)
	}
	if fps := seen.list(); len(fps) != 2 || fps[1] != genB.fp {
		t.Fatalf("flight 2 was judged under %v, want second entry %s", fps, genB.fp)
	}
	if got := ic.KeyEpoch(); got != 2 {
		t.Fatalf("epoch after two flights = %d, want 2", got)
	}
}

// ---- helpers ----

// ai3Fps records, per authorization call, the holder fingerprint visible
// when the flight arrived and the gate's verdict.
type ai3Fps struct {
	mu   sync.Mutex
	seen []string
	errs []error
}

func (f *ai3Fps) record(fp string, err error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = append(f.seen, fp)
	f.errs = append(f.errs, err)
	return err
}

func (f *ai3Fps) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.seen)
}

func (f *ai3Fps) list() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

// ai3Gate is a byteQueue that can also PAUSE: while paused, reads block even
// though bytes are queued — the observation gate that makes "the REPLY is on
// the wire but not yet delivered" a real, held state.
type ai3Gate struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
	paused bool
}

func newAi3Gate() *ai3Gate {
	g := &ai3Gate{}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *ai3Gate) Read(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for {
		if g.closed {
			return 0, io.EOF
		}
		if len(g.buf) > 0 && !g.paused {
			n := copy(p, g.buf)
			g.buf = g.buf[n:]
			return n, nil
		}
		g.cond.Wait()
	}
}

func (g *ai3Gate) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return 0, io.ErrClosedPipe
	}
	g.buf = append(g.buf, p...)
	g.cond.Broadcast()
	return len(p), nil
}

func (g *ai3Gate) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed {
		g.closed = true
		g.cond.Broadcast()
	}
	return nil
}

func (g *ai3Gate) pause() {
	g.mu.Lock()
	g.paused = true
	g.mu.Unlock()
}

func (g *ai3Gate) resume() {
	g.mu.Lock()
	g.paused = false
	g.cond.Broadcast()
	g.mu.Unlock()
}

func (g *ai3Gate) close() { _ = g.Close() }

// ai3End wires two gated directions into one io.ReadWriter for a Conn.
type ai3End struct{ in, out *ai3Gate }

func (e *ai3End) Read(p []byte) (int, error)  { return e.in.Read(p) }
func (e *ai3End) Write(p []byte) (int, error) { return e.out.Write(p) }

func bytesContains(s, sub string) bool { return bytes.Contains([]byte(s), []byte(sub)) }

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
