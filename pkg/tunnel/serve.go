package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// acceptRetryTotal is the process-wide counter of temporary accept retries
// across every serve loop: it backs the status snapshot's accept_retries
// field so an operator can see the retry volume without parsing logs.
var acceptRetryTotal atomic.Int64

// AcceptRetryCount reports how many temporary accept retries the tunnel
// serve loop(s) have performed since the process started.
func AcceptRetryCount() int64 {
	return acceptRetryTotal.Load()
}

// Accept-retry backoff bounds. A transient accept failure (descriptor
// exhaustion, a connection aborted between accept and handoff) is retried with
// capped exponential backoff instead of ending the serve loop: one EMFILE
// burst must not take the whole daemon down.
const (
	acceptRetryStart = 5 * time.Millisecond
	acceptRetryCap   = 1 * time.Second
	// acceptSummaryEvery: how many consecutive retries of one loop log the
	// periodic total line. A retry storm must not be silent for minutes
	// after the first "suppressed" line — every tenth retry re-states the
	// running total and which member is struggling.
	acceptSummaryEvery = 10
)

// acceptTemporary reports whether an Accept error is transient: the listener
// is still healthy and a retry can succeed. net.ErrClosed is always terminal
// (the listener is gone). Beyond that, two signals qualify: the error
// implements net.Error and reports Timeout (the well-defined half of the
// retired Temporary predicate — net.Error.Temporary is deprecated because
// "temporary" was never specified beyond timeouts), or it wraps a syscall
// errno in the known transient accept class (EMFILE/ENFILE descriptor
// exhaustion, ECONNABORTED a connection died mid-accept, ENOBUFS/ENOMEM kernel
// memory pressure, EINTR interrupted before completion).
func acceptTemporary(err error) bool {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.EMFILE, syscall.ENFILE, syscall.ECONNABORTED,
			syscall.ENOBUFS, syscall.ENOMEM, syscall.EINTR:
			return true
		}
	}
	return false
}

// maxServePoolSize caps how many listeners a serve pool may bind. The cap is
// deliberately smaller than maxPoolSize: a serve pool keeps every member open
// for the whole life of the process, so the members are all live file
// descriptors at once.
const maxServePoolSize = 16

// ErrServePolicyRefused marks a serve configuration the library refuses at
// configuration time, before any listener binds and before a handshake byte
// is written.
var ErrServePolicyRefused = errors.New("tunnel: serve policy refused")

// refuseFixedSeedOTP rejects the one serve configuration the policy rules
// out: "otp" driven by a FIXED seed on a shared
// listener. otp is a stream cipher whose pads come from expanding the seed
// alone — the handshake nonce never feeds the streams — so every session the
// listener accepts starts the same directional pads at offset zero and two
// sessions' plaintexts are recoverable from each other's ciphertexts. A
// serve-loop listener accepts many sessions, so this is not a caller mistake
// the library can pass through: the config itself is refused. The single
// session helpers (Listen/Dial and their Context variants) serve exactly one
// session per seed and stay allowed. Passing an EMPTY seed is not a way to
// smuggle otp back onto the shared listener: no serve path invents a seed,
// the otp constructor rejects an empty one, and every accepted session would
// fail at construction — which is why the refusal message points at another
// policy or the single-session helpers instead. The refusal resolves the
// REGISTRY (an alias registered onto the otp constructor is refused too); an
// unknown policy name is left to fail later with its own error.
func refuseFixedSeedOTP(endpoint, policyName string, seed []byte) error {
	if len(seed) == 0 {
		return nil // no fixed seed to reuse; per-policy seed rules decide the config
	}
	// Resolve through the same lookup MakeFor uses, so a role-only registration
	// (or an alias onto the otp constructor) is refused as well.
	ctor, err := NewPolicy().lookupFor(policyName, true)
	if err != nil {
		return nil
	}
	cipher, err := ctor(seed, true)
	if err != nil || cipher.Name() != "otp" {
		return nil
	}
	return fmt.Errorf("%w: refusing policy %q with a fixed seed on shared listener %s: every session expands the same otp pads from offset zero (keystream reuse across sessions); use another policy on the shared listener, or drive the sessions through the single-session helpers (Listen/ListenContext/Dial), one seed per session",
		ErrServePolicyRefused, policyName, endpoint)
}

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
	handler func(*Conn) error, onListening ...func(addr string)) error {
	if handler == nil {
		return errors.New("tunnel: serve handler must not be nil")
	}
	if err := refuseFixedSeedOTP(network+"/"+addr, policyName, seed); err != nil {
		return err
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		return fmt.Errorf("tunnel: serve listen %s: %w", addr, err)
	}
	callOnListening(onListening, addr)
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
	seed []byte, handler func(*Conn) error, onListening ...func(addr string)) error {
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
	if err := refuseFixedSeedOTP(fmt.Sprintf("pool{%s}", strings.Join(addresses, " ")), policyName, seed); err != nil {
		return err
	}
	listeners, err := bindPool(addresses)
	if err != nil {
		return err
	}
	callOnListening(onListening, strings.Join(addresses, ","))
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

	// The handoff channel is UNBUFFERED so socket ownership is provable at
	// every instant: an accepted conn is either still owned by its
	// accept loop — whose send is guarded by ctx.Done and closes the conn on
	// that branch — or it has been received here, where it goes to a session
	// goroutine or is closed when the context is already done. A buffered
	// channel broke that proof: a send could commit after the closing drain
	// below had finished, leaving a socket inside the buffer with no owner —
	// descriptor open forever, accept goroutine parked on the next send,
	// peer waiting for an EOF that never came. Without a buffer there is
	// nothing left to drain when the loop exits, and the exit paths stay
	// identical.
	//
	// A sender can never park across a return: the loop only leaves on
	// cancellation (every sender's ctx guard fires) or after every accept
	// loop reported its terminal error — and a loop parked on a send has
	// not reported one, so the count keeps the loop reading.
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
			go runSession(nc, policyName, seed, handler)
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
		return fmt.Errorf("tunnel: serve accept: %w", lastErr)
	}
	return nil
}

// callOnListening fires the optional OnListening hook after a listener
// (or pool) has actually bound, so callers can announce a successful serve
// without lying about a failed bind.
func callOnListening(hooks []func(string), addr string) {
	for _, h := range hooks {
		h(addr)
	}
}

// memberTag labels a pool member in accept-retry logs. A single listener is
// anonymous (no tag); every member of a pool is identified by index and bound
// address, so a line names the member whose accept loop died.
func memberTag(i int, listeners []net.Listener, ln net.Listener) string {
	if len(listeners) <= 1 {
		return ""
	}
	return fmt.Sprintf("member=%d addr=%s ", i, ln.Addr())
}

// acceptLoop accepts connections on ln until the listener fails permanently or
// the context is cancelled. Every send is guarded by the context so the
// goroutine cannot outlive the serve loop with a blocked send.
//
// A TEMPORARY accept failure (descriptor exhaustion, a connection aborted
// mid-accept) does not end the loop: the accept is retried with capped
// exponential backoff, and the first retry of a run logs one line naming the
// member; later retries are silent and a successful accept only resets the
// backoff. A permanent failure ends the loop, reports err on acceptErrs, and —
// while the context is still alive — logs the member's death so the operator
// learns which pool member stopped accepting.
func acceptLoop(ctx context.Context, ln net.Listener, member string, conns chan<- net.Conn, acceptErrs chan<- error) {
	backoff := acceptRetryStart
	retryLogged := false
	retryCount := 0
	for {
		nc, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if acceptTemporary(err) {
				retryCount++
				acceptRetryTotal.Add(1)
				if !retryLogged {
					serveLogger.Load().Printf("accept retrying after temporary error: %s%v (further retry lines suppressed)", member, err)
					retryLogged = true
				}
				if retryCount%acceptSummaryEvery == 0 {
					serveLogger.Load().Printf("accept retries summary: total=%d (member=%s)", acceptRetryTotal.Load(), member)
				}
				t := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
				if backoff *= 2; backoff > acceptRetryCap {
					backoff = acceptRetryCap
				}
				continue
			}
			// The error is reported before the line is written: a test (or an
			// operator reading the log) that sees the death line can rely on
			// the error already having reached the serve loop.
			select {
			case acceptErrs <- err:
			case <-ctx.Done():
				return
			}
			// net.ErrClosed while the context is alive is an orderly listener
			// stop (pool.Stop), not a death worth a line.
			if !errors.Is(err, net.ErrClosed) {
				serveLogger.Load().Printf("accept loop ended: %s%v", member, err)
			}
			return
		}
		backoff = acceptRetryStart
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
	defer func() { _ = c.Close() }()
	if err := handler(c); err != nil {
		serveLogger.Load().Printf("session failed: %v", err)
	}
}
