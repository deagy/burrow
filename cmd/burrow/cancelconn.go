package main

// cancelconn.go is the cancellation seam: bind cancellation to a CONNECTED
// socket, not just to the dial. DialContext and the pool dialers already
// honor ctx while connecting, but once the socket exists the CLI's blocking
// reads (the auth exchange, the status-document read) ignored cancellation
// entirely — a stalled peer could hold `burrow dial` in a pre-handshake
// exchange past SIGINT indefinitely (--auth-timeout 0 is legal on the dial
// side), and a silent daemon could hold `burrow status` forever. Watching
// ctx here and interrupting the raw socket's pending I/O gives every full
// operation the prompt exit the flags path promised.

import (
	"context"
	"net"
	"time"
)

// interruptOnContext binds ctx's cancellation to c for as long as the
// returned stop function has not run: when ctx is cancelled the socket's I/O
// deadline is moved into the past, which fails every blocked read and write
// on it and unblocks the caller. Calling stop retires the watcher, so a
// session that owns the socket afterwards (deadlines of its own) never has
// them overwritten by a late cancellation. If ctx is already cancelled the
// deadline is set before returning.
func interruptOnContext(ctx context.Context, c net.Conn) (stop func()) {
	deadline := func() { _ = c.SetDeadline(time.Now()) }
	select {
	case <-ctx.Done():
		deadline()
		return func() {}
	default:
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			// Give stop a chance to win before interrupting: once stop has
			// run, the socket belongs to its session again, and a stale
			// deadline stamped here would poison deadlines the session set
			// for itself. A cancellation concurrent with stop may still
			// interrupt, which is honest — the cancellation won the race.
			select {
			case <-done:
			default:
				deadline()
			}
		case <-done:
		}
	}()
	var once bool
	return func() {
		if !once {
			once = true
			close(done)
		}
	}
}
