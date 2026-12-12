package runner

// streams.go holds the generic stream plumbing the daemon sessions run on:
// the mutex-guarded stdio reader and writer, the stdin hub that fans one
// input stream out to per-session subscribers, and the hello-window
// connection wrapper that bounds the version/hello exchange before handing
// the socket to the auth-timeout deadline.

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// lockedReader serializes the reads of a shared source. Every daemon session
// forwards the same stdin, so the reads must not race.
type lockedReader struct {
	mu sync.Mutex
	r  io.Reader
}

// NewLockedReader serializes the reads of a shared source.
func NewLockedReader(r io.Reader) *lockedReader {
	return &lockedReader{r: r}
}

func (l *lockedReader) Read(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.r.Read(p)
}

// lockedWriter serializes the writes of a shared sink. Every daemon session
// writes to the same stdout and stderr, so the writes must not race.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// NewLockedWriter serializes the writes of a shared sink.
func NewLockedWriter(w io.Writer) *lockedWriter {
	return &lockedWriter{w: w}
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// stdinHub is the daemon's single reader of its shared stdin. Every
// stdio session used to read the same descriptor under a mutex with no session
// cancellation, so an ended session could park forever on a blocking terminal or
// pipe read (retaining its slot and blocking completion) or consume-and-discard
// the NEXT session's bytes after it had been killed. The hub reads the descriptor
// in exactly one goroutine and hands each chunk to an active subscriber; a
// subscriber's reads end the moment its session's context is cancelled (the
// session's forced teardown) or the owner marks the copy side finished (EOF), so
// an ended forwarder always returns and the hub never delivers to it again.
//
// A nil *stdinHub is usable from the subscriber side (subscribe falls back to a
// direct reader) so a hand-built runner with no hub behaves exactly as before.
//
// Send-on-closed invariant: a subscriber's delivery channel ch has exactly one
// sender (the hub goroutine) and exactly one closer (also the hub, in closeAll,
// after its send loop has retired). Subscriber teardown — detach — closes the
// separate gone channel instead of ch, because detach can land while the hub is
// blocked sending on ch, and close-under-blocked-sender is a panic the hub
// goroutine cannot recover.
type stdinHub struct {
	r      io.Reader
	mu     sync.Mutex
	subs   []*stdinHubSub
	rr     int
	closed bool
	// wake nudges the run loop when a subscriber appears while it is parked
	// with no one to read for. Buffered(1): a burst of subscribes coalesces
	// into one wake, and the loop re-checks the subscriber list under the lock.
	wake chan struct{}
}

func newStdinHub(r io.Reader) *stdinHub {
	return &stdinHub{r: r, wake: make(chan struct{}, 1)}
}

// run reads stdin until it ends, delivering each chunk to an active subscriber.
// It is a daemon-lifetime goroutine: a blocking read on a terminal/pipe is not
// cancellable, so the loop retires on stdin EOF or the process exit. ctx ends
// the loop only between reads (it cannot interrupt a parked Read, which is the
// very property that made the per-session reader unkillable — here it lives on a
// daemon-owned goroutine instead of a session's).
//
// The loop NEVER reads ahead of its subscribers: with no session attached it
// parks before the Read, so bytes a client sent before any session existed
// wait in the descriptor for the first session to claim them — exactly what
// the old shared-descriptor reader did by construction.
func (h *stdinHub) run(ctx context.Context) {
	buf := make([]byte, 4096)
	for {
		if !h.waitSubscriber(ctx) {
			h.closeAll()
			return
		}
		n, err := h.r.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			h.deliver(chunk)
		}
		if err != nil {
			h.closeAll()
			return
		}
	}
}

// waitSubscriber parks until at least one live subscriber exists. It reports
// false when the hub is closing or ctx ended instead, which retires the loop.
func (h *stdinHub) waitSubscriber(ctx context.Context) bool {
	h.mu.Lock()
	for len(h.subs) == 0 && !h.closed && ctx.Err() == nil {
		h.mu.Unlock()
		select {
		case <-h.wake:
		case <-ctx.Done():
		}
		h.mu.Lock()
	}
	ok := len(h.subs) > 0 && !h.closed && ctx.Err() == nil
	h.mu.Unlock()
	return ok
}

// deliver hands a freshly-read chunk to one active subscriber (round-robin, so
// several sessions keep the original competing-reader semantics) and prunes any
// dead subscribers it meets. A subscriber whose context is already done is
// dropped; the chunk goes to the next live one, never to a dead session — which
// is precisely the "never steals the next session's bytes" property.
func (h *stdinHub) deliver(chunk []byte) {
	h.mu.Lock()
	// The scan bound is the LIVE slice, re-evaluated every iteration: pruning a
	// dead subscriber shrinks h.subs mid-scan, so a length captured before the
	// loop lets the next round-robin index run past its end — with two
	// subscribers and one dying mid-scan the read of h.subs[idx] panics out of
	// range, and this goroutine has no recover: the whole daemon goes with it.
	for len(h.subs) > 0 {
		idx := h.rr % len(h.subs)
		sub := h.subs[idx]
		if sub == nil || sub.Ctx.Err() != nil {
			h.removeAtLocked(idx)
			continue
		}
		h.rr = (idx + 1) % len(h.subs)
		h.mu.Unlock()
		// Blocking-but-cancellable send: a slow forwarder applies backpressure
		// to the daemon's stdin (as the shared mutex did), while a subscriber
		// that dies mid-delivery abandons the chunk rather than parking the hub.
		// gone is closed by detach under h.mu, so once this select is entered a
		// detach cannot also close ch — the send below can never race a close.
		select {
		case sub.ch <- chunk:
		case <-sub.gone:
		case <-sub.Ctx.Done():
		}
		return
	}
	h.mu.Unlock()
	// No live subscriber: the chunk is dropped (no session existed to own it).
}

// closeAll ends every subscriber's stream (stdin EOF or the hub shutting down):
// a forwarder parked on idle stdin sees EOF and retires.
func (h *stdinHub) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for _, s := range h.subs {
		s.closeOnce()
	}
	h.subs = nil
}

// removeAtLocked removes the subscriber at idx, tolerating a slice that shrank.
// Callers hold h.mu.
func (h *stdinHub) removeAtLocked(idx int) {
	if idx < 0 || idx >= len(h.subs) {
		return
	}
	h.subs = append(h.subs[:idx], h.subs[idx+1:]...)
	if h.rr >= len(h.subs) {
		h.rr = 0
	}
}

// subscribe attaches a cancellable subscriber and returns it with its detach
// func. The forwarder reads through the subscriber; detach removes it from the
// hub (and ends its delivery) and must be deferred by the forwarder so an ended
// session stops receiving the shared stream immediately.
func (h *stdinHub) subscribe(ctx context.Context) (*stdinHubSub, func()) {
	sub := &stdinHubSub{Ctx: ctx, ch: make(chan []byte, 64), eof: make(chan struct{}), gone: make(chan struct{})}
	if h == nil {
		sub.hub = nil
		return sub, func() {}
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		sub.closeOnce()
	} else {
		h.subs = append(h.subs, sub)
		// Nudge the run loop: bytes may already be waiting in the descriptor
		// for this first subscriber.
		select {
		case h.wake <- struct{}{}:
		default:
		}
		h.mu.Unlock()
	}
	sub.hub = h
	return sub, sub.detach
}

// stdinHubSub is one session's view of the daemon stdin hub. Its Read returns
// delivered chunks until the session's context is cancelled (forced teardown),
// the owner marks the copy side finished (eof), or the hub ends (EOF). It reads
// only from its own channel — never the shared descriptor — so it cannot steal
// another session's bytes.
type stdinHubSub struct {
	Ctx      context.Context
	ch       chan []byte
	hub      *stdinHub
	eof      chan struct{} // closed by markEOF(); allocated eagerly so Read never races its creation
	gone     chan struct{} // closed by detach() only; ends delivery WITHOUT closing ch (see the send-on-closed invariant on stdinHub)
	pending  []byte        // touched only on the Read (forwarder) goroutine
	eofOnce  sync.Once
	goneOnce sync.Once
	closed   bool // touched only under the hub's lock
}

// markEOF marks the peer's read side finished: the subscriber stops delivering
// (returns EOF to the forwarder) so a forwarder parked on idle stdin retires
// promptly when the copy side ends, releasing the session slot. Safe
// to call more than once and safe against a concurrent Read.
func (s *stdinHubSub) markEOF() {
	if s == nil {
		return
	}
	s.eofOnce.Do(func() { close(s.eof) })
}

func (s *stdinHubSub) closeOnce() {
	if s.closed {
		return
	}
	s.closed = true
	close(s.ch)
}

// markGone ends delivery to a detached subscriber. It MUST NOT close ch: the
// hub goroutine is the only sender AND the only closer of ch, because detach
// can land exactly while deliver is blocked in its send on that channel — a
// close there is a send-on-closed panic, and the hub goroutine has no
// recover. Closing gone instead lets the blocked send abandon the chunk.
func (s *stdinHubSub) markGone() {
	if s == nil {
		return
	}
	s.goneOnce.Do(func() { close(s.gone) })
}

func (s *stdinHubSub) detach() {
	if s == nil || s.hub == nil {
		return
	}
	h := s.hub
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, x := range h.subs {
		if x == s {
			h.removeAtLocked(i)
			break
		}
	}
	s.markGone()
}

func (s *stdinHubSub) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if len(s.pending) > 0 {
			n := copy(p, s.pending)
			s.pending = s.pending[n:]
			return n, nil
		}
		select {
		case chunk, ok := <-s.ch:
			if !ok {
				return 0, io.EOF
			}
			s.pending = chunk
		case <-s.gone:
			return 0, io.EOF
		case <-s.eof:
			return 0, io.EOF
		case <-s.Ctx.Done():
			return 0, s.Ctx.Err()
		}
	}
}

// peekedStream replays bytes already consumed from a stream ahead of the rest
// of it and forwards every write untouched. It exists so the daemon can read
// the identity a hello declares BEFORE the auth package parses that hello: the
// bytes must reach the parser exactly as the peer sent them, so the only
// honest read-ahead is one that hands all of it back.
type peekedStream struct {
	prefix []byte
	rw     io.ReadWriter
}

func (p *peekedStream) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.rw.Read(b)
}

func (p *peekedStream) Write(b []byte) (int, error) { return p.rw.Write(b) }

// helloConn applies the hello deadline in the auth exchange. The client's
// hello — version/idLen/clientID/mode — is bounded by helloWindow; after the
// server's first write (the KEM offer, which is the moment the hello is done)
// the socket deadline switches to the operator-configured --auth-timeout, so
// the rest of the exchange is still bounded by it. The flag helloTimedOut
// records when the deadline was the hello window that fired, which lets the
// caller distinguish the hello refusal from an ordinary exchange failure.
type helloConn struct {
	net.Conn
	window      time.Time
	authTimeout time.Duration
	done        bool
	timedOut    bool
}

func (w *helloConn) Read(b []byte) (int, error) {
	if !w.done {
		_ = w.SetDeadline(w.window)
	}
	n, err := w.Conn.Read(b)
	if err != nil && !w.done {
		// Only a socket deadline that fired inside the hello window is a
		// hello refusal; an EOF (client closed its socket) is an ordinary
		// exchange failure, not the window expiring.
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			w.timedOut = true
		}
	}
	return n, err
}

func (w *helloConn) Write(b []byte) (int, error) {
	if !w.done {
		w.done = true
		if w.authTimeout > 0 {
			_ = w.SetDeadline(time.Now().Add(w.authTimeout))
		} else {
			_ = w.SetDeadline(time.Time{})
		}
	}
	return w.Conn.Write(b)
}

// clear drops the socket deadline after the exchange returns, exactly as the
// deadline that --auth-timeout installs today.
func (w *helloConn) clear() {
	_ = w.SetDeadline(time.Time{})
}
