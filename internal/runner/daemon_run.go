package runner

// daemon_run.go is the daemon runtime, split out of main.go (file
// move only, same package). It holds everything only the long-lived daemon
// paths use: the daemonRunner state and its session handler (handlerAuth;
// the v1 handler is gone with the v1 daemon), the drain machinery,
// planeWatch, the locked stdio wrappers, and the two shared lifecycle pieces
// every daemon entry point calls — startDaemonServices (the single
// SIGHUP-watcher install site) and runDaemonLifecycle (the single
// serve-loop/drain implementation). The serve-daemon entry point lives here;
// the conf-path daemon entry point upServer stays in up.go and calls into
// these.
//
// The "--- daemon mode ---" section marker below is the moved region's
// original heading from main.go.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/seedlayer"
	"github.com/deagy/burrow/pkg/tunnel"
)

// --- daemon mode: burrow serve --daemon ---

const (
	// forceCloseGrace bounds how long the daemon waits for the force-closed
	// sessions to unwind before it returns anyway.
	forceCloseGrace = 2 * time.Second
	// serveReturnWait bounds how long the daemon waits for the serve loop to
	// report that it stopped accepting.
	serveReturnWait = 5 * time.Second
	// drainPoll is the interval between two drain observations.
	drainPoll = 5 * time.Millisecond
	// endReasonGrace bounds how long the packet-session handler waits, after the
	// raw stream end wakes it, for the packet pump to record the session's own end
	// reason. A healthy pump records within a scheduler hop; the bound only
	// elapses for a pump parked routing one last packet, and then the handler
	// proceeds exactly as it did before the wait existed.
	endReasonGrace = 200 * time.Millisecond
)

// errDaemonStopping is returned by a session handler that is refused because
// the daemon is already draining.
var errDaemonStopping = errors.New("burrow: daemon is shutting down")

// planeWatch turns a server TUN plane death into an orderly-looking shutdown
// with a dishonest exit code fixed. It is the wiring between
// packet.Server's OnPlaneDeath hook and the daemon loop: the first non-teardown
// TUN read error logs the plane-stopped line once, records the cause, and
// cancels the daemon's own context so the pinned drain sequence still runs;
// the daemon then returns the cause and exits non-zero with it. A death that
// arrives after the first is ignored — the first cause is the truth.
//
// A nil *planeWatch is usable (every method is a no-op) so a daemon without a
// packet plane needs no special case.
type planeWatch struct {
	mu     sync.Mutex
	cause  error
	cancel context.CancelFunc
	logf   func(format string, args ...any)
}

func NewPlaneWatch(cancel context.CancelFunc, logf func(format string, args ...any)) *planeWatch {
	return &planeWatch{cancel: cancel, logf: logf}
}

// onPlaneDeath matches packet.ServerOptions.OnPlaneDeath. packet.Server only
// reports an error that is not its own Close, so anything reaching here is a
// real plane failure.
func (p *planeWatch) OnPlaneDeath(err error) {
	if p == nil || err == nil {
		return
	}
	p.mu.Lock()
	first := p.cause == nil
	if first {
		p.cause = err
	}
	p.mu.Unlock()
	if !first {
		return
	}
	p.logf("state=server-plane-stopped err=%v\n", err)
	p.cancel()
}

// err returns the recorded plane-death cause, or nil when the plane died
// healthy (or was never watched).
func (p *planeWatch) Err() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cause
}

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

// daemonRunner holds the state of one daemon process: the session registry,
// the live connections, and the sinks the sessions share.
type DaemonRunner struct {
	Registry *daemon.Registry
	// maxClients mirrors the registry's session cap (0 = unlimited) so the
	// packet admission path can reserve a slot BEFORE writing the client's
	// assignment record: an over-capacity client gets no assignment at all.
	// Both daemon paths set it — the flag path from --max-clients, the conf
	// path from [Daemon].MaxClients — because the record is the client's
	// signal to configure its device: writing it to a client the registry then
	// refuses leaves that client holding addresses, routes and hooks for a
	// session that never forwards a packet. The registry's Add stays the
	// authoritative admission decision; the reservation is what makes the
	// pre-record answer and the post-record decision agree instead of racing.
	MaxClients int

	// deviceAddr and deviceAddr6 are the addresses the daemon's own TUN device
	// answers to: the conf path's [Interface].Address and [Interface].Address6
	// hosts. The flag path leaves them zero because it does not own the device
	// network, and a zero address collides with nothing. They are what the
	// assignment gate refuses a client assignment against.
	DeviceAddr  netip.Addr
	DeviceAddr6 netip.Addr

	mu sync.Mutex
	// conns tracks the closable transport of every session. v1 sessions track a
	// *tunnel.Conn; v2 sessions track the raw net.Conn during auth and replace it
	// with the session Conn once auth succeeds. The interface lets the drain path
	// force-close a connection blocked in the v2 auth exchange.
	Conns map[string]io.Closer
	// handshakes records the ids whose tunnel handshake has COMPLETED. The
	// evictor reads it to choose the right release for a session it is killing:
	// a completed handshake gets the authenticated-EOF Close, a still-parked
	// handshake gets the raw CloseTransport that wakes it — registry
	// membership misread this because stdio registers before its handshake).
	// Entries live exactly as long as a tracked conn: set after Handshake
	// succeeds, cleared with the conn in untrack.
	handshakes map[string]struct{}
	// reservations holds one entry per authenticated packet session that has a
	// reserved admission slot but is not in the registry yet — the window
	// between the slot being taken and the assignment record being written,
	// plus the rest of the admission decisions. Without it the pre-record
	// answer was a read of the live count and two clients that both read "one
	// slot left" could both be handed a record. Entries live exactly as long
	// as that window: taken in openPacketSession, dropped by releaseClientSlot
	// when the session reaches the registry or its handler returns.
	reservations map[string]struct{}
	inflight     int
	stopping     bool

	Policy       string
	Mtu          int
	ReadTimeout  time.Duration
	WriteTimeout time.Duration

	// v2 daemon state: the pinned key-ring holder (ring, path, and
	// accepted-bytes hash as one swap unit, see keyring_holder.go), the
	// auth-exchange timeout, and the optional per-session evidence file.
	// Every read of the ring goes through the holder's Snapshot, so a reload
	// cannot split a session between two rings.
	KeyRing *keyRingHolder
	// serverKeySeed is the 32-byte Ed25519 seed of the daemon's server identity
	// key, loaded once at startup and used to sign every session's identity
	// proof. It is secret and never logged (only its fingerprint is).
	ServerKeySeed []byte
	AuthTimeout   time.Duration
	// admission bounds the number of concurrent pre-auth (pre-registry-
	// admission) handshakes a daemon runs: past its cap a fresh
	// connection is refused before its keygen, so an unauthenticated flood
	// cannot spend a goroutine + fd + ML-KEM keygen per accept beyond the bound.
	Admission *handshakeAdmission
	// refuseCh carries the counted overload-refusal lines off the handler
	// goroutines: with a blocked stderr the refusal used to park
	// every rejected handler on the shared log writer. A single drainer
	// goroutine writes the lines; the queue is bounded and a full queue drops
	// (refusal evidence must never become a new unbounded resource). nil on a
	// hand-built runner, which then logs inline as before.
	refuseCh chan string
	// refusals counts every connection this daemon turned away: the
	// pre-auth budget refusals and the hello-deadline refusals. The counts
	// are surfaced in the status document (refusals / refusals_dropped),
	// bumped 1->2 by the 2026-12 review ruling that surfaced the counters.
	refusals        atomic.Int64
	refusalsDropped atomic.Int64
	EvidenceFile    string
	// StdioMulti opts into more than one concurrent stdio session (the
	// 2026-12 review ruling on stdio tenancy). The default is one: a second
	// concurrent stdio session is refused
	// with reason=stdio-single-session before any keygen or handshake work,
	// because every concurrent stdio session reads the same stdin and writes
	// the same stdout — a stated-contract single-writer line, not ambient
	// sharing. Packet sessions never reach the gate.
	StdioMulti bool
	// LegacyV2 is the daemon-side migration switch (the conf
	// [Daemon].LegacyV2 key). When true the daemon admits auth sessions that
	// hello at version 0x02 and runs their tunnel handshake under the
	// pre-v3 layout, one line is logged at startup and one per legacy
	// session; every other session runs v3. Default false: a v2 hello is
	// refused, naming the version and this key. The flag path never sets
	// it — the switch is deliberately conf-only so it is visible in the
	// conf document an operator audits.
	LegacyV2 bool
	// stdioActive counts live stdio sessions: the single-session gate takes
	// one slot per admitted stdio session in handlerAuth and releases it when
	// the session returns.
	stdioActive atomic.Int32
	// lf carries the v2 lifecycle policy (--rekey-max, --idle-timeout).
	// Every v2 session monitor reads it; v1 sessions never see it.
	Lf *conf.Lifecycle
	// prefix is the interface prefix the session's network-info record
	// carries: the conf path's [Interface].Address prefix on a `up`-started
	// daemon, and 0 (no guidance) on the flag path, which does not own the
	// device network.
	Prefix int
	// tun6 reports whether the daemon's IPv6 device is enabled: true only when
	// the conf path's server [Interface].Address6 was set. When true, each
	// session's record carries the client's ring-assigned tun6_ip (and the
	// record's prefix6), and the packet server routes both families; a ring
	// entry without tun6_ip still produces a v6-off record (dual-stack is
	// opt-in per client). The flag path never sets it, so its records say
	// "v6 off" exactly as before the v6 surface existed.
	Tun6 bool
	// prefix6 is the v6 interface prefix carried in a v6-bearing record: the
	// conf [Interface].Address6 prefix on a `up`-started daemon, 0 on the flag
	// path. It is written only for a session whose ring entry has tun6_ip (a
	// record with a zero tun6_ip must carry prefix6 0 to stay valid).
	Prefix6 int
	// evidenceMu serializes concurrent session appends so records never interleave.
	evidenceMu sync.Mutex

	// --- operability state (status socket, key-ring reload) ---

	// statusSocket is the path of the status control socket ("" = disabled).
	// The socket is bound before the listener serves and removed on shutdown.
	StatusSocket string
	// startedAt is the daemon start instant; the status document reports it and
	// derives uptime from it.
	StartedAt time.Time
	// The key ring's path and accepted-bytes hash that the status document
	// reports live on the keyRing holder: the holder is the one unit that a
	// SIGHUP reload swaps (ring, path, and hash together, keyring_holder.go).
	//
	// reloadMu serialises reloads so back-to-back SIGHUPs cannot interleave
	// their read/swap of the holder.
	reloadMu sync.Mutex
	// reloadGen counts holder swaps. A session's live-ring recheck wraps its
	// snapshot in a gen-read / snapshot / gen-recheck loop: the
	// eviction pass now decides and dispatches BEFORE the swap publishes the
	// new SHA, so a session that registered just before the pass scanned could
	// otherwise snapshot the old ring and slip through unjudged. A gen change
	// across the snapshot means a swap landed mid-decision and the snapshot is
	// re-taken against the ring the daemon actually serves.
	reloadGen atomic.Uint64
	// evictMu guards evictables: the per-session cancel hooks registered for
	// every admitted session so a key-ring reload that removes the session's
	// client can evict it. Entries live exactly as long as
	// the admitted session: registered after the session is admitted,
	// removed when its handler returns.
	evictMu    sync.Mutex
	evictables map[string]*evictableSession
	// liveMu guards the cmd-local live-session tracker: the per-session plane
	// and counter accessors the frozen registry does not carry.
	liveMu sync.Mutex
	live   map[string]liveSession

	// packetSrv is non-nil in packet mode (--tun); sessions then use the packet
	// data plane instead of stdio.
	PacketSrv *packet.Server

	Ctx    context.Context
	Stdin  *lockedReader
	Stdout *lockedWriter
	Log    *lockedWriter

	// --- termination-owner state (one owner: record cause → interrupt I/O →
	// join workers) ---
	//
	// forceCtx is the session WORK base: it stays live across the whole drain
	// window and is cancelled only when the drain force-closes the remaining
	// sessions (or when runDaemonLifecycle finishes teardown). Session contexts
	// derive from it, not from ctx, so a packet client keeps its shutdown-timeout
	// window instead of dying at drain START, and the stdin hub's
	// per-session reads release only at force-close/eviction — never at drain
	// start, which would cut a healthy stdio forwarder short. forceCtx is nil on
	// a hand-built runner (a unit test with no daemon services), in which case
	// sessions fall back to ctx.
	forceCtx    context.Context
	forceCancel context.CancelFunc
	// termCtx bounds the SIGHUP reload watcher's lifetime so SIGHUP keeps being
	// CONSUMED (not terminating) through the whole teardown, not just to drain
	// start. It is cancelled by runDaemonLifecycle as its last act.
	termCtx    context.Context
	termCancel context.CancelFunc
	// hub is the daemon-owned single reader of stdin. nil on a
	// hand-built runner; runSession then falls back to the raw shared stdin.
	hub *stdinHub
}

// requireRingTunIPs is the pre-bind tun_ip completeness check shared by the
// two v2 daemon paths: packet mode cannot route a client without an
// assigned tun_ip, so every key-ring entry must carry one before anything
// binds or mutates. what names the mode in the error ("--tun" on the flag
// path, "up" on the conf path), keeping both messages byte-identical to
// their original text.
func RequireRingTunIPs(keyRing *auth.KeyRing, what string) error {
	for _, id := range keyRing.IDs() {
		if _, ok := keyRing.TunIP(id); !ok {
			return fmt.Errorf("burrow: %s requires a tun_ip for every key ring entry; %q has none", what, id)
		}
	}
	return nil
}

// startDaemonServices is the shared daemon-startup constructor every daemon
// entry point calls between building the runner and announcing the serving
// banner (the review called the pre-split state a verbatim triplication).
// It runs exactly the three steps that were identical at all three sites:
//
//   - the daemon-mode-only SIGHUP key-ring watcher: this is
//     the one install site, and non-daemon commands never reach it and keep
//     Go's default SIGHUP disposition. It stops when ctx is cancelled.
//   - the one startup warning when --idle-timeout sits below the window a
//     default client keeps alive with: pings at the default 30s interval
//     refresh LastActivity every 30s, so any idle-timeout under 3x that
//     margin can evict a client that is only following the defaults. A v1
//     daemon has no lifecycle policy and passes a nil lf.
//   - the status socket bind (CLI contract): the socket exists exactly
//     when sessions can exist, and a bind failure is a startup failure. The
//     shutdown closure is returned so each caller keeps its own defer
//     ordering relative to its other teardown defers.
//
// meta is the mode-specific status metadata: a v1 daemon has no identity key
// and no key ring, so its document reports an empty fingerprint and a null
// keyring; the v2 paths carry the server key fingerprint.
func StartDaemonServices(ctx context.Context, rd *DaemonRunner, lf *conf.Lifecycle, meta StatusMeta) (func(), error) {
	// Termination-owner wiring. The session-work context (forceCtx) and the
	// reload-watcher lifetime (termCtx) are created here, where every daemon
	// path passes, so neither up.go nor the flag path needs to know about them;
	// runDaemonLifecycle cancels them. Both derive from a Background base, NOT
	// the daemon ctx: they must survive drain START and end only at force-close
	// (forceCtx) / final teardown (termCtx).
	rd.forceCtx, rd.forceCancel = context.WithCancel(context.Background())
	rd.termCtx, rd.termCancel = context.WithCancel(context.Background())
	// The single daemon-owned stdin reader. It reads rd.stdin and
	// hands chunks to cancellable per-session subscribers, so an ended session
	// neither parks on the shared descriptor nor steals the next session's
	// bytes. Its lifetime is the daemon's: it retires when stdin reaches EOF or
	// the process exits.
	if rd.Stdin != nil {
		rd.hub = newStdinHub(rd.Stdin)
		go rd.hub.run(ctx)
	}
	// The bounded overload-refusal log queue: handlers never block
	// on the shared log writer for a refusal line; one drainer writes them, and
	// a full queue drops rather than growing.
	rd.refuseCh = make(chan string, refusalLogQueue)
	go drainRefusalLogs(ctx, rd)
	// The SIGHUP reload watcher (reloads from the ring path, swaps the holder on
	// success, keeps the running ring on any failure). Its lifetime is the
	// teardown context, not the daemon context: a SIGHUP that lands during the
	// drain window is consumed, never terminating.
	rd.watchKeyRingReload(rd.termCtx)
	if lf != nil && lf.IdleSet && lf.IdleTimeout > 0 && lf.IdleTimeout < 3*defaultClientKeepalive {
		rd.Logf("warning: --idle-timeout=%s is below 3x the default client --keepalive (30s); a default-rate keepalive client can be evicted as idle\n",
			lf.IdleTimeout)
	}
	if rd.LegacyV2 {
		// The migration switch is a deliberate exposure of the pre-v3
		// intake (no server identity in the client transcript): say so once
		// at startup, and point at the per-session line that counts what
		// still uses it.
		rd.Logf("warning: LegacyV2 = true admits pre-v3 (version 0x02) auth and handshakes; each legacy session logs handshake=legacy-v2 — set LegacyV2 = false when none remain\n")
	}
	statusShutdown, err := rd.StartStatusSocket(meta)
	if err != nil {
		// The status bind is the last startup step: a failure must not orphan
		// the SIGHUP watcher (termCtx) or the session-work context (forceCtx)
		// the startup just installed. Cancel both before propagating.
		if rd.termCancel != nil {
			rd.termCancel()
		}
		if rd.forceCancel != nil {
			rd.forceCancel()
		}
		return nil, err
	}
	return statusShutdown, nil
}

// runDaemonLifecycle owns the serve-loop and drain half of every daemon's
// life, verbatim: spawn the serve loop, wait for it or for ctx
// cancellation, stop accepting, mark the registry draining and log the
// pinned drain line, drain within shutdownTimeout, wait bounded for the serve
// loop to return, then assemble the terminal error. Everything mode-specific
// stays with the caller: which serve loop runs (v1 seed handlers, v2 raw
// auth handlers), the packet plane and its watcher, the status socket, and
// each path's own deferred teardown ordering.
//
// serve is the blocking serve loop, run on the goroutine this function
// spawns; it must return when ctx is cancelled.
//
// planeCause is the optional terminal-cause hook: a daemon
// with a packet plane passes its planeWatch err so a dead server plane
// outranks the swallowed serve error, because the plane death is what brought
// the daemon down even though the cancellation made the shutdown look
// orderly. The v1 path has no plane and passes nil.
func RunDaemonLifecycle(ctx context.Context, rd *DaemonRunner, shutdownTimeout time.Duration, serve func() error, planeCause func() error) error {
	// Termination-owner teardown: forceCtx and termCtx were created in
	// startDaemonServices and are released here as the very last act of the
	// lifecycle. forceCancel is also fired earlier (by drain, at force-close) to
	// release session I/O that a transport close cannot reach — the stdin hub's
	// parked reads — but this defer guarantees both contexts are gone even on the
	// paths that never drain (the serve loop returned on its own). termCtx is
	// cancelled last-of-the-defers so SIGHUP stays consumed until teardown is
	// genuinely over.
	if rd.termCancel != nil {
		defer rd.termCancel()
	}
	if rd.forceCancel != nil {
		defer rd.forceCancel()
	}

	// The serve loop owns the listeners and returns when the context is
	// cancelled. The daemon watches it in the background so the shutdown
	// sequence (stop accepting, drain, force-close) runs on this goroutine.
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- serve()
	}()

	var serveErr error
	served := false
	select {
	case serveErr = <-serveErrCh:
		served = true
	case <-ctx.Done():
	}

	// Stop accepting new sessions: a connection that arrives after the
	// shutdown started is refused instead of opening a session that would
	// never be drained. The active sessions are not cut short here: a client
	// that is still talking gets the whole shutdown window to finish.
	rd.stopAccepting()
	if ctx.Err() != nil {
		// The shutdown path: mark the sessions draining and wait for them.
		rd.Registry.SetDraining()
		rd.logDraining()
		rd.drain(shutdownTimeout)
	}

	if !served {
		select {
		case serveErr = <-serveErrCh:
		case <-time.After(serveReturnWait):
		}
	}
	if planeCause != nil {
		if pe := planeCause(); pe != nil {
			return fmt.Errorf("server TUN plane stopped: %w", pe)
		}
	}
	if serveErr != nil && ctx.Err() == nil {
		return serveErr
	}
	return nil
}

// serveDaemonAuth runs the authenticated daemon: it loads the pinned key
// ring, accepts raw connections, authenticates each one, then wraps the
// authenticated stream in the tunnel Conn and serves it like a daemon session.
func ServeDaemonAuth(ctx context.Context, addr string, pool []string, policy, netName string, mtu int,
	readTimeout, writeTimeout time.Duration, clientKeyFile, serverKeyFile string, authTimeout time.Duration,
	evidenceFile string, maxClients int, shutdownTimeout time.Duration, statusSocket string, tf *conf.Tun, lf *conf.Lifecycle, stdin io.Reader, stdout, stderr io.Writer, clientToClient, stdioMulti bool) error {
	// The daemon owns a cancellation of its own: a server plane death
	// cancels this context so the normal drain sequence runs, while signals
	// cancel the parent and take the same path.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Backstop: a daemon with --auth-timeout 0 has no bound on a stalled
	// pre-auth handshake. The CLI validator already refuses the flag path; this
	// also covers the conf path and any future caller. (The conf `up` path
	// coerces 0 to a default before reaching here, so it never trips.)
	if authTimeout == 0 {
		return errors.New(AuthTimeoutZeroDaemonMsg)
	}
	// Trust-anchor governance at the point of use: the daemon authenticates
	// every client against this ring (a public anchor: writable outside root
	// refuses, loose read warns) and proves itself with this seed (a private
	// seed: group/other-readable refuses). A non-root daemon leaves the audit
	// to the owner's discretion and is silent.
	auditedRing, err := conf.AuditAnchorsForRunBytes(stderr, clientKeyFile)
	if err != nil {
		return err
	}
	auditedSeed, err := conf.AuditPrivateSeedsForRunBytes(stderr, serverKeyFile)
	if err != nil {
		return err
	}
	var keyRing *auth.KeyRing
	var ringSHA string
	ringBytes, ok := auditedRing[clientKeyFile]
	if ok {
		// The audited bytes are the exact bytes the daemon parses.
		var err error
		keyRing, ringSHA, err = LoadKeyRingHashedBytes(clientKeyFile, ringBytes)
		if err != nil {
			return err
		}
	} else {
		// The audit skips missing files; the loader reports the absence.
		var err error
		keyRing, ringSHA, err = LoadKeyRingHashed(clientKeyFile)
		if err != nil {
			return err
		}
	}
	// Load the server identity seed before anything binds: a missing or
	// malformed key is a startup failure, never a half-bound listener. The
	// fingerprint is identity, not secret, so it is logged once here.
	var ServerKeySeed, serverPub []byte
	seedBytes, ok := auditedSeed[serverKeyFile]
	if ok {
		var err error
		ServerKeySeed, serverPub, err = LoadServerKeySeedBytes(serverKeyFile, seedBytes)
		if err != nil {
			return err
		}
	} else {
		var err error
		ServerKeySeed, serverPub, err = LoadServerKeySeed(serverKeyFile)
		if err != nil {
			return err
		}
	}
	serverKeyFingerprint := auth.IdentityFingerprint(serverPub)
	_, _ = fmt.Fprintf(stderr, "daemon server-key fingerprint=%s\n", serverKeyFingerprint)
	packetMode := tf != nil && tf.Name != ""
	if packetMode {
		// Step 1: every client needs a tun_ip, checked before anything binds.
		if err := RequireRingTunIPs(keyRing, "--tun"); err != nil {
			return err
		}
	}
	if len(pool) == 0 {
		switch netName {
		case "tcp", "unix":
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", netName)
		}
	}

	runner := &DaemonRunner{
		Registry:      daemon.NewRegistry(maxClients),
		MaxClients:    maxClients,
		Conns:         make(map[string]io.Closer),
		handshakes:    make(map[string]struct{}),
		Policy:        policy,
		Mtu:           mtu,
		ReadTimeout:   readTimeout,
		WriteTimeout:  writeTimeout,
		KeyRing:       NewKeyRingHolder(keyRing, clientKeyFile, ringSHA),
		ServerKeySeed: ServerKeySeed,
		AuthTimeout:   authTimeout,
		Admission:     NewHandshakeAdmission(maxClients),
		StdioMulti:    stdioMulti,
		// The flag path never opens the pre-v3 migration window: the
		// LegacyV2 switch is conf-only, so it is visible in the conf
		// document an operator audits. See DaemonRunner.LegacyV2.
		LegacyV2:     false,
		EvidenceFile: evidenceFile,
		Lf:           lf,
		StatusSocket: statusSocket,
		StartedAt:    time.Now(),
		Ctx:          ctx,
		Stdin:        &lockedReader{r: stdin},
		Stdout:       &lockedWriter{w: stdout},
		Log:          &lockedWriter{w: stderr},
	}

	// pw records a server TUN plane death. Non-packet modes
	// have no plane and leave it nil.
	var pw *planeWatch
	if packetMode {
		// The assignment record carries the MTU in a
		// 16-bit field, so packet mode refuses an unusable MTU here, before the
		// device binds: a flag-path server at 65536 used to advertise 0 (every
		// client rejects) and at 66956 to advertise 1420 while the local stream
		// cap was 65535. The decision is the shared device-MTU gate (see
		// assignment.go); the wording stays the flag path's own because it names
		// the flag the operator typed. The per-session transport-cap check below
		// still bounds MTU against MaxFrame and overhead.
		if err := conf.ValidateDeviceMTU(mtu, false); err != nil {
			if errors.Is(err, conf.ErrMTURange) {
				return fmt.Errorf("burrow: --mtu %d out of 1..65535 for --tun (the netinfo MTU field is 16-bit)", mtu)
			}
			return fmt.Errorf("burrow: --mtu %d is unusable for --tun: %w", mtu, err)
		}
		// The same gate every daemon path and every key-ring reload runs: every
		// pinned assignment must be deliverable before the device opens.
		if err := runner.CheckAssignments(keyRing); err != nil {
			return err
		}
		// Steps 2-4: open the device, run --up-cmd, build the packet server.
		dev, err := OpenTunDevice(tf.Name)
		if err != nil {
			return err
		}
		if tf.UpCmd != "" {
			if err := RunHook(runner.Log, "up", tf.UpCmd, dev.Name()); err != nil {
				if cerr := dev.Close(); cerr != nil { // log, never drop
					runner.Logf("tun close: err=%v\n", cerr)
				}
				return err
			}
		}
		pw = NewPlaneWatch(cancel, runner.Logf)
		runner.PacketSrv = packet.NewServer(dev, packet.ServerOptions{
			QueueSize:    tf.Queue,
			OnPlaneDeath: pw.OnPlaneDeath,
			OnSpoofed: func(clientID, src, assigned string) {
				runner.Logf("spoofed source dropped: client=%s src=%s assigned=%s\n", clientID, src, assigned)
			},
			ClientToClient: clientToClient,
		})
		// Step 9 tail: after the sessions drain, run --down-cmd, then close
		// the server, which closes the TUN. A down-hook failure is logged and
		// never blocks shutdown.
		defer func() {
			if tf.DownCmd != "" {
				_ = RunHook(runner.Log, "down", tf.DownCmd, dev.Name())
			}
			if cerr := runner.PacketSrv.Close(); cerr != nil { // the plane's close errors surface here
				runner.Logf("packet server close: err=%v\n", cerr)
			}
		}()
	}

	listening := addr
	if len(pool) > 0 {
		listening = strings.Join(pool, ",")
	}
	// The shared daemon-startup constructor installs the SIGHUP key-ring
	// watcher (reloads from clientKeyFile, swaps the holder unit on success,
	// keeps the running ring on any failure, stops when ctx is cancelled),
	// emits the idle-timeout startup warning, and binds the status socket
	// before the listener serves (CLI contract).
	statusShutdown, err := StartDaemonServices(ctx, runner, lf, StatusMeta{
		Listening:   listening,
		Fingerprint: serverKeyFingerprint,
		MaxClients:  maxClients,
	})
	if err != nil {
		return err
	}
	defer statusShutdown()

	// The banner is emitted by the OnListening hook, after the listener is
	// actually bound: a bind failure must not print a line that claims the
	// daemon is serving.
	serve := func() error {
		banner := func(_ string) {
			if len(pool) > 0 {
				runner.Logf("daemon serving pool %s [tcp] policy=%s max_clients=%d handshake=v2%s\n",
					strings.Join(pool, ","), policy, maxClients, BuildStampSuffix())
			} else {
				runner.Logf("daemon serving on %s [%s] policy=%s max_clients=%d handshake=v2%s\n",
					addr, netName, policy, maxClients, BuildStampSuffix())
			}
		}
		if len(pool) > 0 {
			return tunnel.ServeRawPoolContext(ctx, "tcp", pool, runner.HandlerAuth, banner)
		}
		return tunnel.ServeRawContext(ctx, netName, addr, runner.HandlerAuth, banner)
	}
	// pw.err is the terminal-cause hook, so a dead server plane
	// still returns its cause after the orderly-looking drain.
	return RunDaemonLifecycle(ctx, runner, shutdownTimeout, serve, pw.Err)
}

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

// reasonHelloDeadline is the per-connection refusal reason logged when the
// hello window expired before the client sent a complete hello.
const reasonHelloDeadline = "hello-deadline"

// reasonStdioSingle is the per-connection refusal reason logged when a second
// concurrent stdio session arrives while the daemon is not in --stdio-multi
// mode (the 2026-12 review ruling on stdio tenancy, M12).
const reasonStdioSingle = "stdio-single-session"

// acquireStdioSession takes one stdio slot. Only one session may hold it in
// the default (single-session) mode; --stdio-multi bypasses the gate entirely.
func (r *DaemonRunner) acquireStdioSession() bool {
	for {
		n := r.stdioActive.Load()
		if n >= 1 {
			return false
		}
		if r.stdioActive.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// releaseStdioSession gives one stdio slot back. Called exactly once per
// admitted stdio session (handlerAuth's deferred release).
func (r *DaemonRunner) releaseStdioSession() {
	r.stdioActive.Add(-1)
}

// handlerAuth runs one v2 session on a raw connection. The raw connection is
// tracked before auth so a drain can force-close a connection blocked in the
// exchange; after auth the tracked closer is replaced by the session Conn.
func (r *DaemonRunner) HandlerAuth(nc net.Conn) error {
	if !r.begin() {
		_ = nc.Close()
		return errDaemonStopping
	}
	defer r.end()

	// started anchors the close line's duration: the handler lifetime, hand-
	// shake and auth exchange included, as the close-line contract defines it.
	started := time.Now()

	id := newDaemonSessionID()
	remote := ""
	if ra := nc.RemoteAddr(); ra != nil {
		remote = ra.String()
	}
	// Pre-auth admission gate: take a handshake slot BEFORE any keygen
	// (auth.ServerEstablish below). If the budget is full, refuse now — log the
	// counted overloaded= line, close, and return without spending a keygen.
	// The slot is released the moment the session is admitted to the registry
	// (maxClients then bounds it); every early return path releases via the
	// deferred call.
	releaseHandshake, ok, pending, reason := r.Admission.acquireMeasured(remote)
	if !ok {
		_ = nc.Close()
		r.logOverloaded(id, remote, pending, r.Admission.Limit(), reason)
		return nil
	}
	defer releaseHandshake()
	// Stdio single-session gate (per the 2026-12 review ruling on stdio
	// tenancy): with --stdio-multi unset, a
	// second concurrent stdio session is refused with a stated reason
	// BEFORE the keygen/handshake below, so a flooding second client costs
	// no keygen and no session slot. Track is deliberately NOT taken — a
	// refused connection retires as a plain closed socket. Packet sessions
	// never reach the gate.
	if r.PacketSrv == nil && !r.StdioMulti {
		if !r.acquireStdioSession() {
			_ = nc.Close()
			r.logRefusal(id, remote, reasonStdioSingle)
			return nil
		}
		defer r.releaseStdioSession()
	}
	r.track(id, nc)

	plane := ""
	if r.PacketSrv != nil {
		plane = "packet"
	}
	// One key-ring snapshot for this session's whole life: the auth exchange
	// and the tun_ip/tun6_ip lookups in openPacketSession below read the same
	// generation, so a reload landing mid-session cannot split the session
	// between two rings, and the session keeps running against the ring it
	// authenticated with.
	ring, _, _ := r.KeyRing.Snapshot()
	// The hello window bounds only the client's hello; the rest of the
	// exchange runs on the operator's auth timeout (distinct from the hello
	// window, by design).
	hw := &helloConn{Conn: nc, window: time.Now().Add(helloWindow), authTimeout: r.AuthTimeout}
	defer hw.clear()
	sess, err := auth.ServerEstablish(r.Ctx, hw, auth.ServerConfig{
		KeyRing:              ring,
		Timeout:              0, // the deadlines are the helloConn's concern
		Plane:                plane,
		ServerPrivateKeySeed: r.ServerKeySeed,
		AllowLegacyV2:        r.LegacyV2,
	})
	if err != nil {
		r.untrack(id)
		if hw.timedOut {
			// The hello window expired: a client that sent nothing (or
			// nothing valid) inside the window. Refused with its reason.
			r.logRefusal(id, remote, reasonHelloDeadline)
			return err
		}
		r.Logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.Policy, err)
		return err
	}
	// Migration witness: only the LegacyV2 switch can admit an auth session
	// at version 2, and that session must confirm its keys under the same
	// pre-v3 handshake. One named line per legacy session lets the operator
	// count the remaining v2 clients and close the switch when it stops
	// printing. Captured before auth.Zeroize below.
	legacyHandshake := sess.Version == 2
	if legacyHandshake {
		r.Logf("session=%s remote=%s policy=%s handshake=legacy-v2 client=%s\n", id, remote, r.Policy, sess.ClientID)
	}

	// The eviction hook registers NOW, at auth
	// success, not at admission. A session that authenticated against this
	// ring snapshot and is admitted only after a reload lands was previously
	// invisible to the eviction pass forever (a session keeps running on the ring
	// it authenticated with). The conns seam already tracks the raw conn from
	// accept, so forceCloseSession reaches a transport that is still
	// handshaking. The session-scoped context is created here too — the hook
	// needs its cancel — and bounds the session body below exactly as before.
	//
	// The authenticated key is the ring's key for the id the exchange
	// verified the signature against: auth.ServerEstablish checks against
	// exactly KeyRing.Lookup(sess.ClientID) of this snapshot (auth.go), so
	// these bytes are the identity the session proved, and the reload
	// compares them against the live ring.
	sctx, cancelSession := context.WithCancel(r.sessionBaseCtx())
	defer cancelSession()
	var authKey []byte
	if ring != nil {
		authKey, _ = ring.Lookup(sess.ClientID)
	}
	r.trackEvictable(id, sess.ClientID, authKey, cancelSession)
	defer r.untrackEvictable(id)
	// Capture the session's assigned v4/v6 addresses on the eviction hook
	// from the auth-time ring snapshot right now: a reload landing during
	// the handshake must judge the session on the addresses it authenticated
	// with, not on a re-read that would hand the client a stale address.
	if ring != nil && r.PacketSrv != nil {
		r.captureHookAssignments(id, sess.ClientID, ring)
	}
	// Register first, then snapshot the live ring: a reload that swapped
	// BEFORE this snapshot is caught here, and one that lands AFTER the
	// registration is caught by evictRemovedClients, which already sees this
	// hook — no reload slips between the two observations. On a hit the hook
	// records the reason and releases the transport now; the handshake or
	// admission path below then fails against the closed transport and its
	// ordinary close path writes the state=evicted line naming the reason.
	r.RecheckRingAfterRegister(id, sess.ClientID, authKey)

	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), r.Policy, sess.Seed, false)
	// Copy the seed into the cipher before zeroizing the auth session.
	auth.Zeroize(sess)
	if err != nil {
		r.untrack(id)
		r.Logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.Policy, err)
		return err
	}
	// A version-2 auth session confirms its keys with the matching pre-v3
	// tunnel handshake; a version-3 session never sees this knob, so the
	// transport can never downgrade a v3-authenticated session.
	if legacyHandshake {
		c.SetLegacyV2Handshake(true)
	}

	maxMTU := tunnel.MaxFrame - c.Overhead()
	if r.PacketSrv != nil {
		maxMTU -= 2 // the packet codec's 2-byte length prefix
	}
	if r.Mtu > maxMTU {
		err := fmt.Errorf("burrow: --mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
			r.Mtu, maxMTU, r.Policy, tunnel.MaxFrame, c.Overhead())
		err = errors.Join(err, c.Close()) // a failed close is logged, not dropped
		r.untrack(id)
		r.Logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.Policy, err)
		return err
	}

	var ss *packet.ServerSession
	var stream *packet.Stream
	var ew *endRW
	// Both ends compose the same rekey binder from the authenticated session
	// identity: pinned server key fingerprint, client id, and plane mode. The
	// binder is key material and is never logged. It is set on the Conn after
	// the handshake, inside openPacketSession and runSession.
	binder := ComposeRekeyBinder(sess.ServerKeyFingerprint, sess.ClientID, sess.Mode)
	if r.PacketSrv != nil {
		// Returns the session with its address claim RESERVED (no pumps
		// running yet): activation waits for the admission decisions below
		// The admission contract.
		ss, stream, ew, err = r.openPacketSession(c, id, remote, sess.ClientID, binder, ring)
		if err != nil {
			return err
		}
	}

	session := &daemon.Session{
		ID:         id,
		RemoteAddr: remote,
		Policy:     r.Policy,
		ClientID:   sess.ClientID,
		AuthMethod: "mlkem-1024",
		StartedAt:  time.Now(),
		State:      daemon.StateActive,
	}
	if err := r.admitSession(id, session); err != nil {
		// The reserved admission slot goes back to the daemon: this session is
		// not in the registry, so it never occupies the capacity it asked for.
		r.releaseClientSlot(id)
		if ss != nil {
			// Admission failed: give up the address claim. No pumps ever
			// ran, so there is nothing to drain — Release, not Detach.
			ss.Release()
		}
		// A transient post-record refusal closes the transport RAW (no
		// authenticated EOF frame). The client already holds its assignment
		// record, so an authenticated EOF is read as a server-instructed clean
		// end — exit 0, terminal — and a reconnecting client stays down with a
		// slot that will free itself seconds later. Without the EOF frame the
		// same end is a truncated stream, which the trigger table retries.
		err = errors.Join(err, c.CloseTransport()) // a failed close is logged, not dropped
		r.untrack(id)
		r.Logf("session=%s client=%s remote=%s policy=%s auth=mlkem-1024 fingerprint=%s state=rejected err=%v\n",
			id, sess.ClientID, remote, r.Policy, sess.ServerKeyFingerprint, err)
		return err
	}
	// Admitted: the registry now bounds this session (maxClients), so it no
	// longer needs a pre-auth handshake slot. Releasing here (idempotent with
	// the deferred call) frees the budget for the next flood arrival the moment
	// a handshake graduates to an active session. The admission-slot hand-over
	// (reservation -> registry) happened inside admitSession's critical
	// section, so no interleaving can double-count this session.
	releaseHandshake()

	// Record the admitted v2 session. The record carries provenance only and
	// never the derived seed.
	if err := r.appendSessionEvidence(seedlayer.Record{
		Source:            "session",
		Method:            "mlkem-1024",
		SessionID:         id,
		ClientID:          sess.ClientID,
		KeyFingerprint:    sess.ServerKeyFingerprint,
		Consumed:          true,
		FallbackUsed:      false,
		ComplianceProfile: ComplianceProfile(r.Policy),
		Timestamp:         time.Now().UTC(),
	}); err != nil {
		r.Registry.Remove(id)
		if ss != nil {
			// Evidence failure ends the admission: the claim is given up,
			// the pumps never started.
			ss.Release()
		}
		// Fold the CloseTransport outcome into the logged error: a clean close
		// changes nothing; a failed one stops vanishing. The transport dies
		// RAW — no authenticated EOF frame — because an evidence-write failure
		// (a full disk, a read-only path) is transient and the client that
		// already holds its record must see a truncation and retry, not a
		// server-instructed clean end it would exit 0 on.
		err = errors.Join(err, c.CloseTransport())
		r.untrack(id)
		r.Logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=stopped err=%v\n",
			id, sess.ClientID, r.Policy, sess.ServerKeyFingerprint, err)
		return err
	}

	// Every admission decision has passed — capacity holds
	// the registry slot, the address claim survived, the evidence is
	// written — so the session Activates NOW, as the last step before it is
	// published active. Before this point the session could not have
	// forwarded a single packet; activation failure (the plane closed under
	// it) is disposed of exactly like the admission failures above.
	if ss != nil {
		// The last revocation decision lands here — after
		// admission, before the plane starts. A key-ring reload that removed
		// or rotated this client between the auth-time re-check and now would
		// otherwise hand a revoked client a live session. The re-check
		// records the reason and releases the transport; the session is given
		// up without ever forwarding a packet, with the same evicted line a
		// pre-admission eviction writes.
		r.RecheckRingAfterRegister(id, sess.ClientID, authKey)
		if reason := r.evictReason(id); reason != "" {
			// An assignment-change eviction closes raw: the client is still
			// authorized and must see a truncation and reconnect at the new
			// address, not an authenticated EOF it would exit 0 on. Removal and
			// rotation keep the authenticated EOF.
			if reason == evictCloseReasonAssignment {
				aerr := errors.Join(errors.New("burrow: evicted before activation"), c.CloseTransport())
				r.Registry.Remove(id)
				ss.Release()
				r.untrack(id)
				r.Logf("session=%s client=%s remote=%s plane=packets state=evicted err=%s reason=%s\n",
					id, sess.ClientID, remote, flatErr(aerr), reason)
				return aerr
			}
			aerr := errors.Join(errors.New("burrow: evicted before activation"), c.Close()) // a failed close is logged, not dropped
			r.Registry.Remove(id)
			ss.Release()
			r.untrack(id)
			r.Logf("session=%s client=%s remote=%s plane=packets state=evicted err=%s reason=%s\n",
				id, sess.ClientID, remote, flatErr(aerr), reason)
			return aerr
		}
		if aerr := ss.Activate(stream); aerr != nil {
			r.Registry.Remove(id)
			ss.Release()
			// Raw close, as for the evidence failure above: an Activate
			// failure (the plane closed under the session) is transient and
			// post-record, so the client must see a truncation and retry
			// rather than an authenticated EOF it would exit 0 on.
			aerr = errors.Join(aerr, c.CloseTransport()) // a failed close is logged, not dropped
			r.untrack(id)
			r.Logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=stopped err=%v\n",
				id, sess.ClientID, r.Policy, sess.ServerKeyFingerprint, aerr)
			return aerr
		}
	}

	// The tracked raw connection is now owned by the session Conn.
	r.track(id, c)
	// Wire the eviction hook's claim-release seam the instant the packet
	// session owns its address claims: an assignment-change eviction then
	// releases the address before the raw close, so the client's reconnect
	// never races the retired session for it.
	if ss != nil {
		r.evictMu.Lock()
		if e := r.evictables[id]; e != nil {
			e.setDetach(ss.Detach)
		}
		r.evictMu.Unlock()
	}
	// The status tracker pairs this id with its plane and live counters: a
	// packet session reports sent/recv/dropped and the rekey epoch, a stdio
	// session reports neither (its rows omit the counters). The accessor
	// closures capture these locals, not the loop state.
	if ss != nil {
		r.TrackSession(id, "packets", ss.Stats, func() int { return int(c.KeyEpoch()) })
	} else {
		// Stdio rows must report the session's real rekey count. The
		// same Conn's KeyEpoch drives the close line's rekeys=, so wiring the
		// accessor here keeps the status row and the close line agreeing instead
		// of both a rekeys=0 row and a non-zero close line.
		r.TrackSession(id, "stdio", nil, func() int { return int(c.KeyEpoch()) })
	}
	r.Logf("session=%s client=%s remote=%s policy=%s auth=mlkem-1024 fingerprint=%s state=active\n",
		id, sess.ClientID, remote, r.Policy, sess.ServerKeyFingerprint)

	// The lifecycle monitor runs for v2 daemon sessions only, and only when a
	// policy is configured. It owns the session-scoped context: an eviction
	// cancels it and closes the Conn, and the close line carries the eviction
	// state. It joins at session end like the other per-session goroutines;
	// a plain v1 session never starts one. The eviction hook already registered
	// at auth success and its untrack defer was
	// registered there, still after every close line below.
	var mon *sessionMonitor
	if r.Lf != nil && (r.Lf.RekeyMax > 0 || r.Lf.IdleTimeout > 0) {
		mon = startSessionMonitor(sctx, cancelSession, r.Logf, c, id, sess.ClientID, r.Lf)
	}

	if ss != nil {
		// Step 8: block until the stream ends, the packet session dies with
		// its own reason (a dead stream closes ss.Done), ctx is cancelled,
		// drain force-closes the Conn, or the monitor evicts the session; then
		// detach and log the counters.
		select {
		case <-ew.done:
			// The raw read ending and the session recording why it ended are the
			// same event observed at two layers, and this handler can win the
			// race. Detach ends the session, and an end recorded without a cause
			// is a CLEAN end — so a stream that died mid-frame would reach its
			// close line as an unremarkable stop. The decoded session owns the
			// end reason, so the raw end does not get to close the book first:
			// wait for the pump to record the truth. The wait is bounded because
			// a pump parked routing one last packet (a device write that will not
			// return) must not hold the session open past its own end.
			select {
			case <-ss.Done():
			case <-time.After(endReasonGrace):
			}
		case <-ss.Done():
		case <-sctx.Done():
		}
		state := "stopped"
		if mon != nil {
			// The monitor may be parked in a blocking rekey-ask (a
			// control write on a backpressured peer that observes no context),
			// which would deadlock this join. stop() interrupts the transport
			// first ONLY when the monitor is actually parked, then joins.
			mon.stopWithInterrupt(c.CloseTransport)
			if s := mon.stopReason(); s != "" {
				state = s
			}
		}
		// A key-ring eviction overrides the close state (the
		// operator's removal is the truthful reason when both fire in the
		// same window) and appends its reason at line end; a session that was
		// evicted keeps this line byte-identical (the append idiom).
		evict := r.evictReason(id)
		if evict != "" {
			state = evictCloseState
		}
		// An assignment-change eviction's contract is the raw-close class on
		// BOTH retire paths: the client must observe truncation and redial at
		// its new address, never a clean EOF it would exit 0 on. The inline
		// hook cancel wakes THIS handler while the dispatched force-close is
		// still queued, so under load the handler used to win and its
		// authenticated Close reached the wire first — the client exited 0
		// and never redialed. Interrupting the transport here (idempotent
		// against the dispatcher's) retires the EOF for this reason on every
		// path; Close then reports the remembered first close error as usual.
		if evict == evictCloseReasonAssignment {
			_ = c.CloseTransport()
		}
		ss.Detach()
		// The session-end Close reports the FIRST close-path error,
		// including one remembered from an earlier eviction or drain Close,
		// so a close failure can no longer vanish; it appends at line end.
		cerr := c.Close()
		// The completion point. Detach revoked routing and stopped
		// the pumps; the Close above is what unblocks a read pump parked on
		// the stream. Wait joins both pumps, behind which the send queue was
		// retired — every accepted push has reached its one final
		// disposition (sent or dropped) — so the snapshot below is the final
		// one and the close line cannot omit a late disposition.
		ss.Wait()
		st := ss.Stats()
		r.UntrackSession(id)
		r.untrack(id)
		r.Registry.Remove(id)
		r.Logf("session=%s client=%s plane=packets sent=%d recv=%d dropped=%d state=%s rekeys=%d duration=%ds%s%s%s%s%s\n",
			id, sess.ClientID, st.Sent, st.Recv, st.Dropped, state, c.KeyEpoch(), int64(time.Since(started).Seconds()), truncatedField(ew.ReadErr()), closeErrField(cerr), streamErrField(ss.Err()), spoofedField(st.Spoofed), evictField(evict))
		return nil
	}

	err = r.runSession(c, binder, sctx, id)
	state := "stopped"
	if mon != nil {
		// Same bounded join as the packet path — a monitor parked in a
		// blocking rekey-ask is released by interrupting the transport, but only
		// when it is actually parked, so a normal end keeps its graceful close.
		mon.stopWithInterrupt(c.CloseTransport)
		if s := mon.stopReason(); s != "" {
			state = s
		}
	}
	// The eviction override and line-end reason, as on the
	// packet branch above.
	evict := r.evictReason(id)
	if evict != "" {
		state = evictCloseState
	}
	r.UntrackSession(id)
	r.untrack(id)
	r.Registry.Remove(id)
	if err != nil {
		r.Logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=%s rekeys=%d err=%v duration=%ds%s%s\n",
			id, sess.ClientID, r.Policy, sess.ServerKeyFingerprint, state, c.KeyEpoch(), err, int64(time.Since(started).Seconds()), truncatedField(err), evictField(evict))
	} else {
		r.Logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=%s rekeys=%d duration=%ds%s\n",
			id, sess.ClientID, r.Policy, sess.ServerKeyFingerprint, state, c.KeyEpoch(), int64(time.Since(started).Seconds()), evictField(evict))
	}
	// The pinned close line is the one per-session contract on both planes;
	// the handler has already reported the end, so the serve loop must not
	// double-report it as a raw session failure.
	return nil
}

// captureHookAssignments records the session's assigned v4/v6 addresses on
// its eviction hook, from the auth-time ring snapshot. Captured once, right
// after registration: a reload inside the handshake is judged against the
// addresses the session authenticated with, not a re-read of the live ring.
func (r *DaemonRunner) captureHookAssignments(id, clientID string, ring *auth.KeyRing) {
	tunIP, ok := ring.TunIP(clientID)
	if !ok {
		tunIP = netip.Addr{}
	}
	var tun6 netip.Addr
	if r.Tun6 {
		if a, ok := ring.Tun6IP(clientID); ok {
			tun6 = a
		}
	}
	r.evictMu.Lock()
	if e := r.evictables[id]; e != nil {
		e.setAssignments(tunIP, tun6)
	}
	r.evictMu.Unlock()
}

// openPacketSession runs the tunnel handshake of a packet session, applies the
// admission decisions observable before activation, claims (Reserve) the
// client's tun_ip, and returns the session WITHOUT starting its pumps: the
// caller (handlerAuth) Activates only after the authoritative admission
// decisions land — registry cap, evidence write — so a rejected client never
// forwards a packet and an over-capacity client never even receives its
// assignment record (the reserve → decide → activate order).
// A duplicate IP is rejected by Reserve, before the --max-clients slot is
// taken AND before the assignment record is written, so a rejected session
// never consumes a slot and never learns an address it will not get. Every
// refusal raised here therefore reaches the client as a close with no record
// behind it. A non-nil binder is the v2 rekey binder, set right after the
// handshake and before any user traffic.
// The ring is the session's key-ring snapshot, threaded in from handlerAuth so
// the tun_ip/tun6_ip lookups read the same generation the session
// authenticated against, not whatever the holder holds now.
func (r *DaemonRunner) openPacketSession(c *tunnel.Conn, id, remote, clientID string, binder []byte, ring *auth.KeyRing) (*packet.ServerSession, *packet.Stream, *endRW, error) {
	fail := func(err error, extra string) (*packet.ServerSession, *packet.Stream, *endRW, error) {
		// Every exit from here is a session that never reaches the registry, so
		// the admission slot it reserved (if it got that far) goes back to the
		// daemon. Idempotent: the pre-reservation failures below release
		// nothing.
		r.releaseClientSlot(id)
		err = errors.Join(err, c.Close()) // a failed close is logged, not dropped
		r.untrack(id)
		// A session rejected before admission because an
		// eviction released its transport (key-ring removal or rotation under
		// eviction rules, including one caught at auth by the re-check) reports the
		// evicted close line, not a plain rejection: the operator's
		// revocation is the truthful cause, and the reason appends at line end
		// exactly like the admitted sessions' evicted lines. Rejections that
		// sessions that were not evicted keep this line byte-identical (the append idiom).
		if evict := r.evictReason(id); evict != "" {
			r.Logf("session=%s client=%s remote=%s plane=packets state=evicted%s err=%s reason=%s\n", id, clientID, remote, extra, flatErr(err), evict)
		} else {
			r.Logf("session=%s client=%s remote=%s plane=packets state=rejected%s err=%v\n", id, clientID, remote, extra, err)
		}
		return nil, nil, nil, err
	}
	tunIP, ok := ring.TunIP(clientID)
	if !ok {
		return fail(fmt.Errorf("burrow: client %q has no tun_ip", clientID), "")
	}
	// Track the Conn now so a drain can force-close it during the handshake.
	r.track(id, c)
	// The post-auth tunnel handshake runs under
	// the auth-exchange window. Handshake bounds its socket with the Conn's
	// handshake-timeout knob (tunnel-internal default 10 s; the per-frame
	// readTimeout does NOT gate it, and auth.ServerEstablish clears its
	// deadline on return), so the daemon arms the configured authTimeout as
	// that bound and restores the default the moment the handshake
	// completes — a client that authenticated and then stopped talking
	// dies inside the operator's auth window instead of holding a handler
	// and a socket for the tunnel default. An authTimeout of 0 keeps the
	// tunnel default, exactly as before this item.
	r.armAuthWindowHandshake(c)
	c.SetReadTimeout(r.ReadTimeout)
	c.SetWriteTimeout(r.WriteTimeout)
	if err := c.Handshake(); err != nil {
		r.restoreHandshakeTimeout(c)
		return fail(fmt.Errorf("handshake: %w", err), "")
	}
	r.restoreHandshakeTimeout(c)
	// From this point the evictor may use the authenticated-EOF Close;
	// before it, a parked handshake must be released with the raw CloseTransport.
	r.trackHandshake(id)
	c.SetSeed(nil)
	if binder != nil {
		if err := c.SetRekeyBinder(binder); err != nil {
			return fail(fmt.Errorf("rekey binder: %w", err), "")
		}
	}

	// The admission slot is reserved BEFORE the assignment record is written
	// and held until this session reaches the registry — an over-capacity
	// client gets no assignment and its session never reaches the plane. This
	// is a reservation, not a read of the live count: two clients that both
	// see "one slot left" used to both be handed a record and only then learn
	// that the registry admits one of them, and the loser had already been
	// told which address to configure. The registry's Add below stays the
	// authoritative admission decision; the release is deferred by handlerAuth
	// so every path after the reservation — a failed record write, a duplicate
	// IP, a refused admission, the evidence write — gives the slot back.
	if !r.reserveClientSlot(id) {
		return fail(fmt.Errorf("%w (%d)", daemon.ErrMaxClients, r.MaxClients), "")
	}
	// A stopping daemon refuses new packet sessions here too —
	// the drain has begun, and a session that activates into it can only be
	// force-closed. (stdio sessions keep their existing accept-time gate.)
	if r.stoppingNow() {
		return fail(errors.New("burrow: daemon is stopping"), "")
	}

	// The network-info record is the server's first downlink write: the
	// client's assigned tun_ip, the interface prefix, and the effective MTU.
	// It is one sealed data frame, written before the session's pumps can
	// start (the pumps begin at Activate, after admission) so no downlink
	// packet can precede it. A flag-path server (no conf Address) sends
	// prefix = 0 (no subnet guidance); a `up`-started daemon sends the prefix
	// of its conf [Interface].Address. IPv6 is opt-in per client: the record
	// carries the client's ring tun6_ip (and the daemon's conf prefix6) only
	// when the daemon's v6 device is enabled AND this client's ring entry
	// pinned a tun6_ip — otherwise the record stays v6-off (zero tun6_ip
	// forces prefix6 to 0 so the record is valid). A write failure ends the
	// session, since it precedes any recoverable state.
	var tun6 netip.Addr
	var prefix6 int
	if r.Tun6 {
		if a, ok := ring.Tun6IP(clientID); ok {
			tun6 = a
			prefix6 = r.Prefix6
		}
	}
	if err := validateClientAssignment(clientID, tunIP, tun6, r.DeviceAddr, r.DeviceAddr6); err != nil {
		return fail(err, "")
	}
	// Final revocation gate: a reload that landed across the auth/handshake
	// window must stop this session before anything reaches the client —
	// no stale address, no duplicate-IP refusal for the legitimate holder.
	if evict := r.evictReason(id); evict != "" {
		return fail(fmt.Errorf("burrow: evicted before admission"), "")
	}
	// Claim the addresses BEFORE the assignment record is written, so the
	// duplicate-IP decision is taken while the client still has nothing: the
	// refusal reaches it as a close before any record, which the client's own
	// classifier reads as a failed connection (stageRecord → connect-failed)
	// and a reconnecting client charges the attempt and retries. Written after
	// the record, the same refusal arrived as a clean authenticated EOF on a
	// client that had already been told its address, which the trigger table
	// reads as a server-instructed clean end: exit 0, no retry, offline until
	// the stale session dies on its own. The claim is given back on every path
	// that does not reach the caller (a refusal leaves no assignment side effect). The caller Activates once admission completes.
	ss, err := r.PacketSrv.Reserve(clientID, tunIP, tun6)
	if err != nil {
		if errors.Is(err, packet.ErrDuplicate) {
			return fail(err, " reason=duplicate-ip")
		}
		return fail(err, "")
	}
	if err := WriteNetinfoRecord(c, tunIP, tun6, r.Prefix, prefix6, r.Mtu); err != nil {
		// The record never reached the client, so the claim it was written for
		// is given back before the close: no pumps ever ran — Release, not
		// Detach.
		ss.Release()
		return fail(fmt.Errorf("netinfo record: %w", err), "")
	}

	ew := newEndRW(c)
	stream := packet.NewStream(ew)
	stream.SetMTU(r.Mtu)
	return ss, stream, ew, nil
}

// runSession runs the per-connection stdio logic of a daemon session:
// handshake, forward stdio in both directions, then close. The binder is the
// rekey binder composed from the authenticated session identity, set right
// after the handshake and before any user traffic. sctx is the context that
// bounds the session: a plain session runs on the daemon context, while a
// policy-monitored session gets a session-scoped cancel so an eviction can end
// the session promptly.
func (r *DaemonRunner) runSession(c *tunnel.Conn, binder []byte, sctx context.Context, id string) error {
	// Same auth-window bound on the post-auth
	// handshake as openPacketSession applies on the packet plane.
	r.armAuthWindowHandshake(c)
	c.SetReadTimeout(r.ReadTimeout)
	c.SetWriteTimeout(r.WriteTimeout)

	if err := c.Handshake(); err != nil {
		r.restoreHandshakeTimeout(c)
		return fmt.Errorf("handshake: %w", err)
	}
	r.restoreHandshakeTimeout(c)
	// Stdio registers BEFORE this handshake, so an eviction landing
	// while the handler is parked here must use the raw CloseTransport (which
	// wakes the parked read), not the authenticated-EOF Close that would queue
	// behind it on writeMu. The completion marker switches the evictor's choice
	// the instant the handshake succeeds.
	r.trackHandshake(id)
	// An authenticated Conn holds a copy of the session seed only for the
	// handshake. Clear it once the handshake has derived its MAC key; the
	// cipher key remains.
	c.SetSeed(nil)
	if binder != nil {
		if err := c.SetRekeyBinder(binder); err != nil {
			return fmt.Errorf("rekey binder: %w", err)
		}
	}

	// stdin -> burrow: framed in <= mtu-byte chunks when mtu > 0, half-closing
	// once stdin is drained so the peer's reader sees EOF promptly. The bytes
	// come from the daemon-owned stdin hub: the forwarder reads a
	// cancellable subscriber, not the shared descriptor, so this session neither
	// parks forever on a blocking stdin read (retaining its slot past a terminal
	// peer end and blocking completion) nor steals the next session's bytes. A
	// hand-built runner with no hub falls back to the raw shared stdin, behaving
	// exactly as before.
	var forwardErr error
	forwardDone := make(chan struct{})
	var sub *stdinHubSub
	var unsub func()
	var src io.Reader = r.Stdin
	if r.hub != nil {
		sub, unsub = r.hub.subscribe(sctx)
		src = sub
	}
	go func() {
		defer close(forwardDone)
		if unsub != nil {
			defer unsub()
		}
		_, ferr := tunnel.ForwardChunked(c, src, r.Mtu)
		forwardErr = ferr
		if cerr := c.CloseWrite(); cerr != nil {
			if forwardErr == nil {
				forwardErr = cerr
			} else {
				forwardErr = errors.Join(forwardErr, cerr)
			}
		}
	}()

	// The peer -> stdout direction runs until the peer closes its side.
	_, cerr := io.Copy(r.Stdout, c)
	copyErr := WrapStdoutCopyErr(cerr)
	// After a TERMINAL peer failure the session must not keep waiting
	// on local input — release the forwarder parked on the shared stdin so the
	// slot retires now instead of whenever stdin next moves. A clean EOF is NOT
	// terminal: the documented (and pinned) shape is that a half-closed peer
	// leaves the session living while its local input lives, so the forwarder
	// stays attached and only the session's own teardown (its ctx, the drain's
	// force-cancel, or an eviction) releases it.
	if copyErr != nil {
		sub.markEOF()
	}
	// The daemon names the end in its own close line (state, err=, and the
	// truncated field), so the session reports no client identity or lifecycle
	// reason here: it only needs the classifier's verdict, which keeps a plain
	// drain-time force close a clean (nil) end and makes a truncation truthful
	// even when it races the shutdown cancel.
	return Completion(sctx, forwardDone, &forwardErr, copyErr, "", nil, r.Log)
}

// logf writes one structured log line to the daemon log.
func (r *DaemonRunner) Logf(format string, args ...any) {
	_, _ = fmt.Fprintf(r.Log, format, args...)
}

// tunnelDefaultHandshakeTimeout mirrors tunnel's unexported
// defaultHandshakeTimeout — the socket bound Handshake installs when nothing
// else has been armed. The daemon restores it after the post-auth handshake so
// the Conn keeps the library default.
const tunnelDefaultHandshakeTimeout = 10 * time.Second

// armAuthWindowHandshake bounds the next tunnel handshake with the daemon's
// authTimeout window. Handshake gates its socket on this knob —
// the per-frame readTimeout does not reach it — so this is the seam that turns
// "post-auth handshake bounded by the auth window" into a socket deadline.
// An authTimeout of 0 leaves the tunnel default in place.
func (r *DaemonRunner) armAuthWindowHandshake(c *tunnel.Conn) {
	if r.AuthTimeout > 0 {
		c.SetHandshakeTimeout(r.AuthTimeout)
	}
}

// restoreHandshakeTimeout puts the tunnel default back after the post-auth
// handshake, on success and on failure alike.
func (r *DaemonRunner) restoreHandshakeTimeout(c *tunnel.Conn) {
	c.SetHandshakeTimeout(tunnelDefaultHandshakeTimeout)
}

// appendSessionEvidence appends one provenance record to the evidence file.
// The append mode keeps records from prior sessions, and the mutex serializes
// concurrent writes so records never interleave. The record carries no seed.
func (r *DaemonRunner) appendSessionEvidence(rec seedlayer.Record) error {
	if r.EvidenceFile == "" {
		return nil
	}
	r.evidenceMu.Lock()
	defer r.evidenceMu.Unlock()

	// Same no-follow + regular-file guard as the seed-source evidence
	// write — a per-session append through a planted symlink used to let a
	// directory writer aim a root daemon's appends at any file on the box.
	f, err := OpenEvidenceFile(r.EvidenceFile, true)
	if err != nil {
		return err
	}
	if err := seedlayer.WriteRecord(f, rec); err != nil {
		_ = f.Close()
		return fmt.Errorf("burrow: write evidence file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("burrow: write evidence file: %w", err)
	}
	return nil
}

// begin registers a session goroutine. It reports false once the daemon is
// draining, which is how a connection that arrives after the shutdown started
// is refused.
func (r *DaemonRunner) begin() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return false
	}
	r.inflight++
	return true
}

// end unregisters a session goroutine.
func (r *DaemonRunner) end() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inflight > 0 {
		r.inflight--
	}
}

// inflightCount returns the number of running session goroutines.
func (r *DaemonRunner) inflightCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inflight
}

// track records the closable transport of a session so it can be force-closed.
func (r *DaemonRunner) track(id string, c io.Closer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Conns[id] = c
}

// untrack forgets the connection of a finished session. It also clears the
// session's handshake-completion marker, so the evictor's choice (raw close vs
// authenticated EOF) and the tracked transport retire together — the marker can
// never outlive the transport it describes (the right close is decided
// before untracking).
func (r *DaemonRunner) untrack(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.Conns, id)
	if r.handshakes != nil {
		delete(r.handshakes, id)
	}
}

// trackHandshake marks a session's tunnel handshake COMPLETED, switching the
// evictor's release choice for that id from a raw CloseTransport to the
// authenticated-EOF Close. It is called the instant Handshake returns nil on
// either plane. The map is created lazily so hand-built runners (no daemon
// services) stay valid.
func (r *DaemonRunner) trackHandshake(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.handshakes == nil {
		r.handshakes = make(map[string]struct{})
	}
	r.handshakes[id] = struct{}{}
}

// handshakeDone reports whether a tracked session's tunnel handshake has
// completed. The evictor reads it (under the same lock, together with the
// tracked transport) to pick the right close.
func (r *DaemonRunner) handshakeDone(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.handshakes[id]
	return ok
}

// sessionBaseCtx is the base every session-scoped context derives from: the
// force-close context when the daemon services are wired (so the session keeps
// its full drain window and is cut only at force-close), and the daemon
// context on a hand-built runner that never installed forceCtx.
func (r *DaemonRunner) sessionBaseCtx() context.Context {
	if r.forceCtx != nil {
		return r.forceCtx
	}
	if r.Ctx != nil {
		return r.Ctx
	}
	return context.Background()
}

// admitSession adds a session to the registry under the runner lock, stamping
// its state against the drain transition: a session that wins the race to admit
// AFTER the daemon has begun draining is admitted as draining, never active,
// so the status document cannot show an `active` row created after the
// SetDraining sweep. The single lock across the stopping-read and the
// Add is the whole proof: stopAccepting takes the same lock, so an admission
// that saw stopping==false happened before stopAccepting and is therefore swept
// by the SetDraining that follows it, while one that saw stopping==true lands
// draining.
func (r *DaemonRunner) admitSession(id string, s *daemon.Session) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		s.State = daemon.StateDraining
	} else {
		s.State = daemon.StateActive
	}
	if err := r.Registry.Add(s); err != nil {
		return err
	}
	// The registry now bounds this session (maxClients): the pre-admission
	// reservation it used to hold is the slot it now occupies. Delete it in
	// the SAME critical section as the Add — between Add and a release here
	// the session counted twice against maxClients, spuriously refusing the
	// legitimate next arrival at the boundary.
	delete(r.reservations, id)
	return nil
}

// reserveClientSlot takes one of maxClients admission slots for a session that
// has authenticated but is not in the registry yet, so the count the cap is
// judged against includes every session already promised a record. It reports
// false when the daemon is at capacity, counting live sessions AND outstanding
// reservations. An unlimited daemon (maxClients 0) still records the
// reservation so releaseClientSlot stays symmetric.
func (r *DaemonRunner) reserveClientSlot(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.MaxClients > 0 && r.Registry.Count()+len(r.reservations) >= r.MaxClients {
		return false
	}
	if r.reservations == nil {
		r.reservations = make(map[string]struct{})
	}
	r.reservations[id] = struct{}{}
	return true
}

// releaseClientSlot gives back the reservation id holds, if any. It is
// idempotent (a session that never reserved, or already released, is a no-op)
// so a handler can defer it once and cover every exit path. Once the session is
// in the registry the slot it reserved is the slot it occupies, and releasing
// the reservation is exactly the hand-over from "promised" to "live".
func (r *DaemonRunner) releaseClientSlot(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.reservations, id)
}

// stoppingNow reports whether the daemon has begun its shutdown (stopAccepting
// has run). The packet admission path consults it so a session that is still
// mid-handshake when the drain starts refuses to activate into it
// (decide set: cap / duplicate-IP / stopping / eviction re-check).
func (r *DaemonRunner) stoppingNow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopping
}

// stopAccepting marks the daemon as draining so a connection that arrives
// after the shutdown started is refused instead of starting a new session.
func (r *DaemonRunner) stopAccepting() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopping = true
}

// logDraining writes the pinned drain-started line. A daemon with a packet
// plane appends the server-wide packet totals at line end (pinned
// fields never move, new fields only ever append), so shutdown reports what
// the shared TUN demux did over the daemon's whole life; a daemon without a
// packet plane keeps the line byte-identical.
func (r *DaemonRunner) logDraining() {
	if r.PacketSrv != nil {
		st := r.PacketSrv.Stats()
		r.Logf("state=draining packets_recv=%d packets_sent=%d packets_dropped=%d\n",
			st.Recv, st.Sent, st.Dropped)
		return
	}
	r.Logf("state=draining\n")
}

// drain waits for the active sessions to finish, up to timeout. When the
// timeout expires the remaining sessions are force-closed.
func (r *DaemonRunner) drain(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	// Two consecutive empty observations are needed: a session goroutine that
	// the serve loop spawned but that has not started yet would otherwise be
	// missed by a single empty reading.
	empty := 0
	for {
		if r.inflightCount() == 0 && r.Registry.Count() == 0 {
			empty++
			if empty >= 2 {
				return
			}
		} else {
			empty = 0
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(drainPoll)
	}

	// The timeout expired: cut the remaining sessions short, loudly. The
	// leftover count names what is being interrupted, and a short bounded
	// grace after the force-close gives the session goroutines time to write
	// their close lines before the daemon exits, so they are not silently
	// dropped.
	r.Logf("drain: timeout with %d active session(s); force-closing\n", r.Registry.Count())
	// Termination-owner order: record cause (the line above) → interrupt I/O
	// (force-close every transport, then release the reads a transport close
	// cannot reach — a stdio forwarder parked on the daemon's shared stdin) →
	// join workers (the bounded grace below). forceCancel ends every session's
	// work context, so a forwarder parked on idle stdin returns and its handler
	// can retire within the grace window.
	r.forceCloseAll()
	if r.forceCancel != nil {
		r.forceCancel()
	}
	grace := time.Now().Add(forceCloseGrace)
	for r.inflightCount() > 0 && time.Now().Before(grace) {
		time.Sleep(drainPoll)
	}
	if still := r.inflightCount(); still > 0 {
		r.Logf("drain: %d session(s) still closing after grace; their close lines may not appear\n", still)
	}
}

// forceCloseAll closes the transport of every live session. A tunnel Conn is
// closed with CloseTransport so it does not wait on handshakeMu; a raw net.Conn
// (a v2 connection still blocked in auth) is closed directly.
func (r *DaemonRunner) forceCloseAll() {
	r.mu.Lock()
	Conns := make([]io.Closer, 0, len(r.Conns))
	for _, c := range r.Conns {
		Conns = append(Conns, c)
	}
	r.mu.Unlock()
	for _, c := range Conns {
		if tc, ok := c.(*tunnel.Conn); ok {
			_ = tc.CloseTransport()
		} else {
			_ = c.Close()
		}
	}
}

// The eviction surface (evictable-session registry, the reload
// diff, and forceCloseSession) lives in evict.go — a deliberate
// layout move.

// newDaemonSessionID returns a unique id for a daemon session. It reuses the
// seed-source session id: 16 random bytes from the crypto/rand source, hex
// encoded, carrying no key material.
func newDaemonSessionID() string {
	return NewSessionID()
}
