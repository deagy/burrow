package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sync/atomic"
)

// maxServePoolSize caps how many listeners a serve pool may bind. The cap is
// deliberately smaller than maxPoolSize: a serve pool keeps every member open
// for the whole life of the process, so the members are all live file
// descriptors at once.
const maxServePoolSize = 16

// serveLogger reports session-level failures. A failing session must not stop
// the serve loop, so the error is logged instead of being returned. The
// pointer is atomic so a test can silence the logger while sessions run
// without racing the goroutines that log.
var serveLogger atomic.Pointer[log.Logger]

func init() {
	serveLogger.Store(log.New(os.Stderr, "burrow: serve: ", log.LstdFlags))
}

// ServeContext binds a listener on network/addr and serves tunnel sessions on
// it until ctx is cancelled.
//
// Every accepted connection becomes a server-side *Conn built with
// newConnFromNet and is handed to handler in its own goroutine. The handler
// owns the session: it performs the handshake and whatever forwarding it
// needs. The connection is closed once the handler returns.
//
// A handler error is logged and the session is closed; the serve loop keeps
// serving. Cancelling ctx stops accepting, closes the listener, and makes
// ServeContext return nil. Any other accept failure is returned to the caller.
func ServeContext(ctx context.Context, network, addr, policyName string, seed []byte,
	handler func(*Conn) error) error {
	if handler == nil {
		return errors.New("tunnel: serve handler must not be nil")
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		return fmt.Errorf("tunnel: serve listen %s: %w", addr, err)
	}
	return serveListeners(ctx, []net.Listener{ln}, policyName, seed, handler)
}

// ServePoolContext binds every address in the pool and serves tunnel sessions
// on any of them until ctx is cancelled.
//
// Unlike ListenPoolContext, every pool listener stays open for the whole life
// of the serve loop: the pool is a set of equivalent entry points, not a
// one-shot selection, so the pool does not need a fresh key per member. The
// pool is capped at maxServePoolSize members because a daemon holds every
// member open at once.
//
// The same handler contract as ServeContext applies: the handler owns the
// session, a handler error is logged and does not stop the loop, and
// cancelling ctx closes every listener and returns nil.
func ServePoolContext(ctx context.Context, network string, addresses []string, policyName string,
	seed []byte, handler func(*Conn) error) error {
	if handler == nil {
		return errors.New("tunnel: serve handler must not be nil")
	}
	if len(addresses) == 0 {
		return errors.New("tunnel: serve pool must not be empty")
	}
	// The cap is checked before binding so an oversized pool never opens a
	// single file descriptor.
	if len(addresses) > maxServePoolSize {
		return fmt.Errorf("tunnel: serve pool exceeds %d members", maxServePoolSize)
	}
	if network != "tcp" {
		return fmt.Errorf("tunnel: serve pool requires tcp, got %q", network)
	}
	listeners, err := bindPool(addresses)
	if err != nil {
		return err
	}
	return serveListeners(ctx, listeners, policyName, seed, handler)
}

// serveListeners runs the accept loop over listeners until the context is
// cancelled or every listener fails.
//
// One goroutine accepts on each listener and forwards the accepted conns to a
// shared channel, so a pool accepts from any member. The listeners are closed
// when the context is cancelled, which unblocks every blocked Accept.
func serveListeners(ctx context.Context, listeners []net.Listener, policyName string, seed []byte,
	handler func(*Conn) error) error {
	defer closeListeners(listeners)

	// Closing the listeners on cancellation unblocks every blocked Accept, so
	// the loop returns promptly instead of waiting for the next connection.
	stop := context.AfterFunc(ctx, func() { closeListeners(listeners) })
	defer stop()

	conns := make(chan net.Conn, len(listeners))
	acceptErrs := make(chan error, len(listeners))
	for _, ln := range listeners {
		go acceptLoop(ctx, ln, conns, acceptErrs)
	}

	var firstErr error
	remaining := len(listeners)
	for remaining > 0 {
		select {
		case <-ctx.Done():
			return nil
		case nc := <-conns:
			if ctx.Err() != nil {
				_ = nc.Close()
				return nil
			}
			go runSession(nc, policyName, seed, handler)
		case err := <-acceptErrs:
			remaining--
			if ctx.Err() != nil {
				return nil
			}
			// One listener failed; the remaining ones keep serving.
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if firstErr != nil {
		return fmt.Errorf("tunnel: serve accept: %w", firstErr)
	}
	return nil
}

// acceptLoop accepts connections on ln until the listener fails or the
// context is cancelled. Every send is guarded by the context so the goroutine
// cannot outlive the serve loop with a blocked send.
func acceptLoop(ctx context.Context, ln net.Listener, conns chan<- net.Conn, acceptErrs chan<- error) {
	for {
		nc, err := ln.Accept()
		if err != nil {
			select {
			case acceptErrs <- err:
			case <-ctx.Done():
			}
			return
		}
		select {
		case conns <- nc:
		case <-ctx.Done():
			_ = nc.Close()
			return
		}
	}
}

// runSession builds the server-side Conn for an accepted connection and runs
// the handler. The connection is closed when the handler returns, and a
// handler error is logged rather than propagated: one bad session must not
// stop the serve loop.
func runSession(nc net.Conn, policyName string, seed []byte, handler func(*Conn) error) {
	c, err := newConnFromNet(nc, policyName, seed, false)
	if err != nil {
		// newConnFromNet already closed the underlying conn.
		serveLogger.Load().Printf("session setup failed: %v", err)
		return
	}
	defer c.Close()
	if err := handler(c); err != nil {
		serveLogger.Load().Printf("session failed: %v", err)
	}
}
