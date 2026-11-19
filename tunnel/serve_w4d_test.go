package tunnel

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
)

// W4d (SPEC-W, H11): cancellation must leave no accepted socket without an
// owner. Each shape drives a backlog of clients into a serve loop and
// cancels while connections are still being accepted and handed off; then
// every client socket must observably close (its read stops blocking), and
// no accept goroutine may outlive the loop.

func TestServeCancellationClosesEveryAcceptedConn(t *testing.T) {
	cancellationClosesBacklog(t, false, false)
}

func TestServePoolCancellationClosesEveryAcceptedConn(t *testing.T) {
	cancellationClosesBacklog(t, false, true)
}

func TestRawCancellationClosesEveryAcceptedConn(t *testing.T) {
	cancellationClosesBacklog(t, true, false)
}

func TestRawPoolCancellationClosesEveryAcceptedConn(t *testing.T) {
	cancellationClosesBacklog(t, true, true)
}

// cancellationClosesBacklog runs one H11 shape: n clients pile onto the
// listener(s), cancel lands with no synchronization against the accept path
// — that unsynchronized moment IS the test — and the serve loop must return
// nil with every accepted socket closed and every accept goroutine gone.
//
// The observable failure being pinned: the handoff channel was buffered, so
// a conn could land in it after the loop's closing drain had finished.
// Nobody owned that socket any more: the client's read hangs forever, the
// descriptor leaks, and the accept goroutine parked mid-send holds it.
func cancellationClosesBacklog(t *testing.T, raw, pool bool) {
	t.Helper()

	const clients = 12
	members := 1
	if pool {
		members = 3
	}
	addrs := serveFreeAddresses(t, members)

	// Goroutine headroom is captured before anything starts; unrelated test
	// residue gets slack, a parked acceptLoop does not fit under it.
	base := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		var err error
		switch {
		case raw && pool:
			err = ServeRawPoolContext(ctx, "tcp", addrs, func(net.Conn) error { return nil })
		case raw:
			err = ServeRawContext(ctx, "tcp", addrs[0], func(net.Conn) error { return nil })
		case pool:
			err = ServePoolContext(ctx, "tcp", addrs, "aesgcm", []byte("test-seed-42"),
				func(*Conn) error { return nil })
		default:
			err = ServeContext(ctx, "tcp", addrs[0], "aesgcm", []byte("test-seed-42"),
				func(*Conn) error { return nil })
		}
		serveErr <- err
	}()

	// Dial the backlog. The first dials retry until the listener is bound;
	// after that every dial lands against the live loop, so connections are
	// queued, accepted, and handed off while cancel is in flight.
	conns := make([]net.Conn, 0, clients)
	defer func() {
		for _, nc := range conns {
			_ = nc.Close()
		}
	}()
	dialStart := time.Now()
	for i := 0; i < clients; i++ {
		for {
			if time.Since(dialStart) > rawPeerWait {
				t.Fatalf("dialed only %d of %d clients", len(conns), clients)
			}
			nc, err := net.DialTimeout("tcp", addrs[i%len(addrs)], 2*time.Second)
			if err != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			conns = append(conns, nc)
			break
		}
	}

	cancel()

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("serve returned %v, want nil after cancellation", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("serve loop never returned after cancellation")
	}

	// Ownership proof, observed from the peer side: every socket the server
	// accepted must be CLOSED by the time the loop returns. A clean tunnel
	// close legitimately sends an authenticated EOF frame first, so the
	// proof is not "the first read fails" but "reads END": EOF, a reset, or
	// any terminal error. Only a read that exhausts its deadline names a
	// leak — a server side still open with nobody left to own it.
	var stuck []int
	for i, nc := range conns {
		deadline := time.Now().Add(rawPeerWait)
		for {
			if err := nc.SetReadDeadline(deadline); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			_, err := nc.Read(make([]byte, 1))
			if err == nil {
				continue // bytes of a clean close; the close must still arrive
			}
			if os.IsTimeout(err) || errors.Is(err, os.ErrDeadlineExceeded) {
				stuck = append(stuck, i)
			}
			break // EOF, reset, or any death: the socket is closed
		}
	}
	if len(stuck) > 0 {
		t.Fatalf("%d of %d client sockets stayed open after ServeContext returned (server-side leak): clients %v",
			len(stuck), len(conns), stuck)
	}

	// The accept goroutines must not outlive the loop they fed: a parked
	// sender holding a socket is the same leak seen from inside.
	waitGoroutinesBackTo(t, base+3)
}

// waitGoroutinesBackTo gives the runtime a bounded window to prove that the
// goroutines the serve loop started are gone, and dumps every stack when
// they are not.
func waitGoroutinesBackTo(t *testing.T, ceiling int) {
	t.Helper()
	deadline := time.Now().Add(rawPeerWait)
	for {
		n := runtime.NumGoroutine()
		if n <= ceiling {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			size := runtime.Stack(buf, true)
			t.Fatalf("%d goroutines still live (ceiling %d):\n%s", n, ceiling, buf[:size])
		}
		time.Sleep(20 * time.Millisecond)
	}
}
