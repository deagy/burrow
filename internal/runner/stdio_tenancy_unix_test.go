//go:build unix

package runner

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// waitStdioActive polls the tenancy slot until it reads want, or fails.
func waitStdioActive(t *testing.T, r *DaemonRunner, want int32, desc string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if r.stdioActive.Load() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("stdio slot never %d (%s): reads %d", want, desc, r.stdioActive.Load())
}

// TestStdioSlotHeldByLiveSessionReleasedOnHandlerReturn pins the three
// clauses of the single-stdio-session tenancy contract that a readiness
// probe and a real client race against when they dial back to back:
//
//   - a session that was admitted but never finished its handshake — a
//     half-open read parked on the wire — HOLDS the slot: it is a live
//     concurrent session until its handler retires, and the next dial is
//     refused before any keygen with reason=stdio-single-session;
//   - the slot is released when the holding session's handler RETURNS, not
//     when the socket closes: joining the handler goroutine is therefore the
//     only sound way for a caller to observe the release (a peer-side close
//     is visible in the kernel long before the release defer has run);
//   - once a handler has returned, the next dial is admitted again.
//
// The CI race run proved the middle clause from outside: a probe whose close
// the kernel had already delivered was still holding the slot while its
// handler unwound, and the client dialing in that window was refused. This
// test pins the same shape from inside, in one goroutine timeline.
func TestStdioSlotHeldByLiveSessionReleasedOnHandlerReturn(t *testing.T) {
	var buf safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &DaemonRunner{
		Policy:        "aesgcm",
		Admission:     NewHandshakeAdmission(0),
		Ctx:           ctx,
		KeyRing:       NewKeyRingHolder(ringOf(t, nil), "", ""),
		ServerKeySeed: make([]byte, 32),
		Conns:         make(map[string]io.Closer),
		Log:           NewLockedWriter(&buf),
		refuseCh:      make(chan string, refusalLogQueue),
		refusalEvents: make(chan refusalEvent, refusalLogQueue),
	}
	go drainRefusalLogs(ctx, r)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	dialAccept := func() (net.Conn, net.Conn) {
		t.Helper()
		nc, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		sc, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return nc, sc
	}

	// Clause 1: the half-open session holds the slot.
	nc1, sc1 := dialAccept()
	done1 := make(chan error, 1)
	go func() { done1 <- r.HandlerAuth(sc1) }()
	waitStdioActive(t, r, 1, "held by the parked first session")

	// Clause 1 (cont.): the next dial is refused, synchronously, with the
	// named reason — and the refusal costs it no slot of its own.
	nc2, sc2 := dialAccept()
	if err := r.HandlerAuth(sc2); err != nil {
		t.Fatalf("refused session must return nil, got %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(buf.String(), "stdio-single-session") {
		if time.Now().After(deadline) {
			t.Fatalf("no stdio-single-session refusal line: %s", buf.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.stdioActive.Load(); got != 1 {
		t.Fatalf("refused session took a slot of its own: reads %d", got)
	}
	_ = nc2.Close()
	_ = sc2.Close()

	// Clause 2: closing the socket does not release the slot early — the
	// handler returning does. Join it, then the slot must read zero at the
	// join point (the release defer runs before the return).
	_ = nc1.Close()
	select {
	case err := <-done1:
		if err == nil {
			t.Fatal("parked session returned nil on a closed socket")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first session's handler never returned after its socket closed")
	}
	if got := r.stdioActive.Load(); got != 0 {
		t.Fatalf("slot not released at handler return: reads %d", got)
	}

	// Clause 3: the next dial is admitted once the holder has retired.
	nc3, sc3 := dialAccept()
	done3 := make(chan error, 1)
	go func() { done3 <- r.HandlerAuth(sc3) }()
	waitStdioActive(t, r, 1, "taken again after the holder retired")
	_ = nc3.Close()
	select {
	case err := <-done3:
		if err == nil {
			t.Fatal("third session returned clean after a close mid-read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("third session's handler never returned")
	}
	waitStdioActive(t, r, 0, "released by the third handler")
}
