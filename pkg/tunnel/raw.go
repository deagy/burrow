package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// ServeRawContext binds a listener on network/addr and hands every accepted
// raw connection to handler in its own goroutine until ctx is cancelled.
//
// The handler owns the raw connection: it runs the protocol (for example an
// auth exchange followed by a tunnel handshake) and does not build a tunnel
// Conn itself. The raw connection is closed when the handler returns, and a
// handler error is logged without stopping the serve loop.
//
// Cancelling ctx closes the listener and makes ServeRawContext return nil. Any
// other accept failure is returned to the caller.
func ServeRawContext(ctx context.Context, network, addr string, handler func(net.Conn) error, onListening ...func(addr string)) error {
	if handler == nil {
		return errors.New("tunnel: raw serve handler must not be nil")
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		return fmt.Errorf("tunnel: raw serve listen %s: %w", addr, err)
	}
	callOnListening(onListening, addr)
	return serveRawListeners(ctx, []net.Listener{ln}, handler)
}

// ServeRawPoolContext binds every address in the pool and hands raw connections
// to handler until ctx is cancelled.
//
// Every pool listener stays open for the whole life of the serve loop, so the
// pool is a set of equivalent entry points rather than a one-shot selection.
// The pool is capped at maxServePoolSize members, checked before binding, so an
// oversized pool never opens a single file descriptor.
func ServeRawPoolContext(ctx context.Context, network string, addresses []string, handler func(net.Conn) error, onListening ...func(addr string)) error {
	if handler == nil {
		return errors.New("tunnel: raw serve handler must not be nil")
	}
	if len(addresses) == 0 {
		return errors.New("tunnel: raw serve pool must not be empty")
	}
	// The cap is checked before binding so an oversized pool never opens a
	// single file descriptor.
	if len(addresses) > maxServePoolSize {
		return fmt.Errorf("tunnel: raw serve pool exceeds %d members", maxServePoolSize)
	}
	if network != "tcp" {
		return fmt.Errorf("tunnel: raw serve pool requires tcp, got %q", network)
	}
	listeners, err := bindPool(addresses)
	if err != nil {
		return err
	}
	callOnListening(onListening, strings.Join(addresses, ","))
	return serveRawListeners(ctx, listeners, handler)
}

// serveRawListeners runs the accept loop over listeners until the context is
// cancelled or every listener fails.
//
// One goroutine accepts on each listener and forwards the accepted conns to a
// shared channel, so a pool accepts from any member. Cancelling the context
// closes the listeners, which unblocks every blocked Accept.
func serveRawListeners(ctx context.Context, listeners []net.Listener, handler func(net.Conn) error) error {
	defer closeListeners(listeners)

	// Closing the listeners on cancellation unblocks every blocked Accept, so
	// the loop returns promptly instead of waiting for the next connection.
	stop := context.AfterFunc(ctx, func() { closeListeners(listeners) })
	defer stop()

	// Unbuffered ownership handoff, exactly as in serveListeners:
	// a conn is owned by its accept loop until this loop receives it, and
	// every path that stops receiving also closes what the loops hold, so no
	// accepted socket can end up buffered without an owner.
	conns := make(chan net.Conn)
	acceptErrs := make(chan error, len(listeners))
	for i, ln := range listeners {
		go acceptLoop(ctx, ln, memberTag(i, listeners, ln), conns, acceptErrs)
	}

	var lastErr error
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
			go runRawSession(nc, handler)
		case err := <-acceptErrs:
			remaining--
			if ctx.Err() != nil {
				return nil
			}
			// One listener failed; the remaining ones keep serving. The
			// terminal error is the MOST RECENT failure: an earlier member
			// error no longer describes why the pool stopped.
			lastErr = err
		}
	}
	if lastErr != nil {
		return fmt.Errorf("tunnel: raw serve accept: %w", lastErr)
	}
	return nil
}

// runRawSession runs the handler on an accepted raw connection. The connection
// is closed when the handler returns, and a handler error is logged rather than
// propagated: one bad session must not stop the serve loop.
func runRawSession(nc net.Conn, handler func(net.Conn) error) {
	defer func() { _ = nc.Close() }()
	if err := handler(nc); err != nil {
		serveLogger.Load().Printf("raw session failed: %v", err)
	}
}

// DialRawContext connects to addr over network with a dialer bounded by
// timeout, and returns the raw connection. A timeout of zero leaves the dial
// bounded only by ctx.
func DialRawContext(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	if timeout < 0 {
		timeout = 0
	}
	d := net.Dialer{Timeout: timeout}
	nc, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("tunnel: raw dial: %w", err)
	}
	return nc, nil
}

// DialRawPoolContext selects one pool member uniformly at random, then tries the
// other members in shuffled order if the selected dial fails. Each member is
// tried at most once. A per-attempt timeout bounds each member dial: the caller's
// timeout when positive, otherwise dialAttemptTimeout. The caller's context
// bounds the whole attempt.
//
// The order comes from poolDialOrder, the same order DialPoolContext consumes,
// so both pool dialers fall back the same shuffled way.
func DialRawPoolContext(ctx context.Context, network string, addresses []string, timeout time.Duration) (net.Conn, error) {
	if err := validatePool(addresses, network); err != nil {
		return nil, err
	}
	order, err := poolDialOrder(len(addresses))
	if err != nil {
		return nil, err
	}

	attemptTimeout := timeout
	if attemptTimeout <= 0 {
		attemptTimeout = dialAttemptTimeout
	}

	var lastErr error
	for _, idx := range order {
		addr := addresses[idx]
		d := net.Dialer{Timeout: attemptTimeout}
		nc, err := d.DialContext(ctx, network, addr)
		if err == nil {
			return nc, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("tunnel: raw pool dial failed: %w", lastErr)
}
