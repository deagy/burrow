package runner

// lifecycle.go holds the CLI layer for session rekey and keepalive:
// the five v2-only lifecycle flags and their validation, the rekey binder
// composition shared by both ends, and the two session goroutines (the client
// control loop and the daemon session monitor) that drive the tunnel/rekey
// primitives. v1 sessions never start either goroutine: without v2 the
// behavior is exactly what it was without the lifecycle flags.

import (
	"context"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
)

// Flag defaults. The dead timeout derives 3x the effective keepalive interval
// when it is unset, so only the keepalive default is a literal here.
const (
	defaultClientKeepalive = 30 * time.Second // reference for the --idle-timeout warning
	// rekeyRequestTimeout bounds one initiator rekey flight waiting for its
	// REPLY: it is a pure transport timeout and never an authorization
	// deadline. Whether a rekey is allowed at all is a judgement made by the
	// responder-side seam (SetRekeyAuthorize, consulted at the top of
	// handleRekeyInit in pkg/tunnel/rekey.go) against the live identity ring —
	// a refusal kills the session immediately rather than waiting on this
	// timer, and a slow-but-allowed flight still gets its full window.
	rekeyRequestTimeout        = 10 * time.Second // spec constant, never a flag
	rekeyFrameLimit     uint64 = 1 << 28          // frames in one key window that force a rekey
	monitorTickCeiling         = 15 * time.Second // daemon monitor tick ceiling
	minMonitorTick             = 10 * time.Millisecond
)

// composeRekeyBinder builds the 32-byte rekey binder both ends must agree on:
// SHA-384("burrow:rekey:v1:binder" || ServerKeyFingerprint || ClientID || Mode)
// truncated to the 32 bytes the tunnel binder field holds. The three identity
// fields come from the auth Session and survive auth.Zeroize.
func ComposeRekeyBinder(serverKeyFingerprint, clientID, mode string) []byte {
	h := sha512.New384()
	h.Write([]byte("burrow:rekey:v1:binder"))
	h.Write([]byte(serverKeyFingerprint))
	h.Write([]byte(clientID))
	h.Write([]byte(mode))
	return h.Sum(nil)[:rekeyBinderLen]
}

// rekeyBinderLen is tunnel.Conn.SetRekeyBinder's exact input size.
const rekeyBinderLen = 32

// idleAge floors the P0 zero-value timestamp: tunnel.Conn reports a zero
// LastActivity until the first received frame, so the idle clock counts from
// the session start the caller captured right after the handshake. The key
// clock does NOT use LastKeyChange — see keyClock.
func idleAge(c *tunnel.Conn, sessionStart time.Time) time.Duration {
	if t := c.LastActivity(); !t.IsZero() {
		return time.Since(t)
	}
	return time.Since(sessionStart)
}

// softRekeyErr classifies the Rekey errors that do not kill the session:
// the two pre-send state rejects (identified by the tunnel's exported
// sentinels, never by message text — the strings are a log contract, not the
// contract this classifier binds to), and a context cancel that ends the loop
// anyway. A 10s REPLY-wait deadline or any transport failure is terminal.
func softRekeyErr(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, tunnel.ErrRekeyBeforeHandshake) || errors.Is(err, tunnel.ErrRekeyInProgress) {
		return true
	}
	return errors.Is(err, context.Canceled)
}

// startClientLifecycle starts the single v2 client control goroutine: it
// sends keepalive pings, runs timer-, ask-, and frame-limit-driven rekeys,
// and closes the Conn when the dead-timeout elapses without any received
// frame. All tunnel control calls happen on this one goroutine; the reader
// loop driven by the session's user traffic runs concurrently and answers
// the ask callback, which only signals this loop.
//
// cancel is the session's own cancel function: a policy-driven death (dead
// timeout or rekey failure) cancels the session context and closes the Conn,
// so a forwarder blocked on a local stdin cannot outlive the connection.
// The returned lifecycle's Stop does the same and is safe to call twice.
//
// Reason reports why the lifecycle itself ended the session — the same
// vocabulary the daemon monitor uses for its close lines ("liveness-timeout",
// "rekey-failed") — and empty when the session ended for any other cause.
// The client exit code is keyed on this recorded reason, never on
// error-string matching.
type ClientLifecycle struct {
	stopFn func()

	mu     sync.Mutex
	reason string
}

func (l *ClientLifecycle) Stop() {
	if l.stopFn != nil { // the zero lifecycle (no policy configured) is inert
		l.stopFn()
	}
}

func (l *ClientLifecycle) setReason(reason string) {
	l.mu.Lock()
	l.reason = reason
	l.mu.Unlock()
}

// Reason returns the lifecycle's own end reason, empty when the lifecycle
// did not end the session.
func (l *ClientLifecycle) Reason() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reason
}

// RecordEnd records one externally named session end (the ESP data plane's
// sa-expired class, for example). It is first-recorded-wins: an end already
// recorded is never overwritten, so the first named end keeps its class even
// if the lifecycle would later record another reason. The lifecycle's own
// timer/ask/liveness paths keep using setReason (last-wins) — they are the
// lifecycle's own ends, not external observations.
func (l *ClientLifecycle) RecordEnd(reason string) {
	l.mu.Lock()
	if l.reason == "" {
		l.reason = reason
	}
	l.mu.Unlock()
}

// clientSessionEnd classifies a client packet-plane session end into the
// four documented classes (see USAGE "Key rotation and liveness"):
//
//	lifecycle-cancelled (rekey failure, liveness timeout) ⇒ error naming the
//	    recorded reason, so Restart=on-failure-style units react;
//	transport truncation (peer died without an authenticated EOF frame) ⇒
//	    error with state=truncated, logging its own client line;
//	    local device failure (this side's TUN ended while the session lived) ⇒
//	    error with state=device-failure, logging its own client line;
//	clean (EOF frame, or our own transport teardown) ⇒ nil.
//
// The reason wins because a lifecycle death closes the Conn itself and its
// read error would otherwise classify as a local transport close; the
// truncation check precedes the local-close rule so a peer that dies first is
// still truthful when a cancel races in behind it.
//
// What is left classifies clean only when every part of it is attributable to
// intentional teardown: our own transport close, a pump that
// returned the cancellation it was waiting on, or a pump that hit an end this
// process had already closed. Everything else is a failure the session
// published on its own — a local input that stopped working, a stdout write
// that could not be made — and it must survive a cancellation that merely
// arrives afterwards, or a supervisor restarting on failure never sees the
// failure it exists to react to. Before the split, a single teardown component in a
// joined chain, or any cancellation at all, erased those independent failures
// with it and the process exited 0.
//
// The split is therefore per PART of the end, not per chain: an end that names
// a teardown cause at all is decomposed and only the parts teardown cannot
// explain are reported, while an end that names none is reported whole (the
// unclassified-forwarder-error class). The decomposition follows both error
// shapes Go has — errors.Join, meaning "these happened separately", and a
// wrapped chain, meaning "this failure has this cause" — because a session's
// published failure rides inside either: the forwarder joins its own write
// error with the close it attempted, and a frame decode rides the close as the
// cause of a protocol error. A wrapper whose cause is teardown is teardown
// itself ("protocol: length prefix: transport closed" is our close); a wrapper
// whose cause is not ("write stdout: broken pipe") keeps its whole message, so
// the operator still reads which direction failed.
//
// An empty clientID means the caller is a session that has no client identity
// to name — a legacy one-shot stdio session, or a daemon session that reports
// its own close line (the stdio paths reuse this classifier).
// Such a caller still gets the non-zero exit; only the standalone `client=`
// state line is skipped, so no line ever reads `client= state=truncated`.
func ClientSessionEnd(clientID string, reason string, ctxErr, ferr error, stderr io.Writer) error {
	if reason != "" {
		return fmt.Errorf("burrow: session ended by client lifecycle: %s", reason)
	}
	if errors.Is(ferr, tunnel.ErrTruncated) {
		if clientID != "" {
			_, _ = fmt.Fprintf(stderr, "client=%s state=truncated\n", clientID)
		}
		return fmt.Errorf("burrow: session ended state=truncated: %w", ferr)
	}
	// A local packet device that ended while its session was still live is this
	// side's failure — the interface was removed, drained, or killed under a
	// running tunnel. It is neither a truncation (the peer had nothing to say)
	// nor teardown (nothing here closed the device), so it gets its own state:
	// the operator reading the log sees which side died, and a supervisor still
	// sees a non-zero exit for a client whose tunnel vanished.
	if errors.Is(ferr, packet.ErrDeviceFailure) {
		if clientID != "" {
			_, _ = fmt.Fprintf(stderr, "client=%s state=device-failure\n", clientID)
		}
		return fmt.Errorf("burrow: session ended state=device-failure: %w", ferr)
	}
	if !namesTeardown(ferr, ctxErr) {
		return ferr
	}
	return teardownFreeParts(ferr, ctxErr)
}

// namesTeardown reports whether an end chain names a cause only this session's
// own teardown — its close, its already-closed ends — or the cancellation the
// caller reports, can produce.
func namesTeardown(err, ctxErr error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, tunnel.ErrTransportClosed) {
		return true
	}
	// Kept verbatim: ErrTransportClosed is produced only when the transport
	// was closed with no death recorded — this process's own local
	// Close/CloseTransport. A peer death records a sticky fatal (the
	// truncation join, the seal-budget sentinel) before the socket closes,
	// and transportState reports that fatal ahead of the local sentinel, so a
	// chain naming ErrTransportClosed with no fatal behind it is teardown's
	// own footprint and needs no ctx.Err() sample at all — the teardown and
	// this classification race the cancellation itself, and sampling the
	// signal there could flip the exit class for the same end.
	if ctxErr != nil && errors.Is(err, ctxErr) {
		return true
	}
	// With stop-I/O wake semantics, the forwarder's watchdog closes
	// the packet fd under a pump still blocked in Read, and os answers that
	// race with EBADF wrapped as os.ErrClosed. The only os.Files a pump chain
	// touches are this process's own ends (the TUN char device, stdio), and
	// those are closed only by teardown, so a chain naming a closed file is
	// its own close — the same class as the closed pipe and closed socket
	// above.
	return errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed)
}

// teardownFreeParts returns the parts of a teardown-touched end that teardown
// cannot explain, joined, or nil when every part of it is its own teardown,
// cancellation, or the noise either one produces.
func teardownFreeParts(err, ctxErr error) error {
	if err == nil {
		return nil
	}
	// errors.Join, or a multi-%w wrapper: both mean several errors share this
	// node, and each is judged on its own.
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var kept []error
		for _, part := range joined.Unwrap() {
			if k := teardownFreeParts(part, ctxErr); k != nil {
				kept = append(kept, k)
			}
		}
		return errors.Join(kept...)
	}
	if cause := errors.Unwrap(err); cause != nil {
		// A wrapper is only as independent as its cause, and when the cause
		// stands the wrapper stays whole: its text names the direction
		// ("write stdout"), which is the half an operator needs.
		if teardownFreeParts(cause, ctxErr) != nil {
			return err
		}
		return nil
	}
	// A leaf the chain's teardown explains.
	if namesTeardown(err, ctxErr) {
		return nil
	}
	// A packet protocol error inside a teardown-touched end is the frame
	// decoder reading its own close land mid-frame (frame.go rides the close
	// as its cause); on its own, with no teardown in the chain, the caller
	// reports it whole as the unclassified class.
	if errors.Is(err, packet.ErrProtocol) {
		return nil
	}
	// A local end that reached its end of stream is teardown's footprint too:
	// every close of a local end here is ours, and a peer's death never reads
	// back as one (it is truncation, checked first).
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return nil
	}
	return err
}

func StartClientLifecycle(ctx context.Context, cancel context.CancelFunc, c *tunnel.Conn, lf *conf.Lifecycle, clientID string, logw io.Writer) *ClientLifecycle {
	// A zero dead-timeout (unset or explicitly zero) derives 3x the effective
	// keepalive; with keepalive off it stays off.
	dead := lf.DeadTimeout
	if dead == 0 && lf.Keepalive > 0 {
		dead = 3 * lf.Keepalive
	}

	// The ask callback fires on the reader goroutine and must not block: the
	// buffered channel of size one coalesces asks that arrive while a rekey
	// is in flight into a single follow-up rekey.
	ask := make(chan struct{}, 1)
	c.SetOnRekeyAsk(func() {
		select {
		case ask <- struct{}{}:
		default:
		}
	})
	// Rotate on volume too, with keepalive off as well: the Conn
	// asks on its own; the keepalive tick stays unchanged for the active case.
	c.SetVolumeRekeyLimit(rekeyFrameLimit)

	// Liveness is checked at least as often as it is refreshed: on every
	// keepalive tick when pings run, otherwise on a dead/3 tick.
	sessionStart := time.Now()

	var keepTicker, rekeyTicker, checkTicker *time.Ticker
	if lf.Keepalive > 0 {
		keepTicker = time.NewTicker(lf.Keepalive)
	}
	if lf.Rekey > 0 {
		rekeyTicker = time.NewTicker(lf.Rekey)
	}
	if dead > 0 && lf.Keepalive == 0 {
		interval := dead / 3
		if interval < minMonitorTick {
			interval = minMonitorTick
		}
		checkTicker = time.NewTicker(interval)
	}
	var keepTick, rekeyTick, checkTick <-chan time.Time
	if keepTicker != nil {
		keepTick = keepTicker.C
	}
	if rekeyTicker != nil {
		rekeyTick = rekeyTicker.C
	}
	if checkTicker != nil {
		checkTick = checkTicker.C
	}

	lc := &ClientLifecycle{}
	lc.stopFn = func() {
		cancel()
		if keepTicker != nil {
			keepTicker.Stop()
		}
		if rekeyTicker != nil {
			rekeyTicker.Stop()
		}
		if checkTicker != nil {
			checkTicker.Stop()
		}
	}
	stop := lc.stopFn

	go func() {
		// doRekey runs one exchange and logs the spec rekey line on success.
		// A terminal error closes the Conn: fail closed, never retry.
		doRekey := func(reason string) (fatal bool) {
			start := time.Now()
			rctx, rcancel := context.WithTimeout(ctx, rekeyRequestTimeout)
			err := c.Rekey(rctx)
			rcancel()
			switch {
			case err == nil:
				_, _ = fmt.Fprintf(logw, "client=%s rekey epoch=%d reason=%s duration=%s\n",
					clientID, c.KeyEpoch(), reason, time.Since(start).Round(time.Millisecond))
				return false
			case softRekeyErr(err):
				return ctx.Err() != nil
			default:
				// Log first: stop() releases the session and the CLI can
				// return while this goroutine is still running, so the
				// pinned line must be written before the close. A failed
				// close is reported on a dedicated line after it; a
				// clean close adds nothing.
				_, _ = fmt.Fprintf(logw, "client=%s state=rekey-failed err=%v\n", clientID, err)
				lc.setReason("rekey-failed")
				stop()
				if cerr := c.Close(); cerr != nil {
					_, _ = fmt.Fprintf(logw, "client=%s state=rekey-failed close-err=%v\n", clientID, cerr)
				}
				return true
			}
		}
		// checkDead closes the Conn when no frame (user data or pong) has
		// been received within the dead timeout. Closing the Conn is what
		// releases the stdio forwarder and the packet plane's detach path.
		checkDead := func() bool {
			if dead > 0 && idleAge(c, sessionStart) > dead {
				// Log before stop() for the same reason as doRekey: the
				// pinned line must exist before the session is released.
				_, _ = fmt.Fprintf(logw, "client=%s state=liveness-timeout\n", clientID)
				lc.setReason("liveness-timeout")
				stop()
				if cerr := c.Close(); cerr != nil { // report a failed close
					_, _ = fmt.Fprintf(logw, "client=%s state=liveness-timeout close-err=%v\n", clientID, cerr)
				}
				return true
			}
			return false
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ask:
				if doRekey("ask") {
					return
				}
				if checkDead() {
					return
				}
			case <-rekeyTick:
				if doRekey("timer") {
					return
				}
				if checkDead() {
					return
				}
			case <-keepTick:
				// A dropped ping (write contention or a dying transport) is
				// not an error here: the liveness check below decides death.
				_ = c.Ping(ctx)
				if c.FramesSinceKey() > rekeyFrameLimit {
					if doRekey("frames") {
						return
					}
				}
				if checkDead() {
					return
				}
			case <-checkTick:
				if checkDead() {
					return
				}
			}
		}
	}()
	return lc
}

// monitorTick derives the daemon monitor interval: the spec ceiling is 15s,
// but a session configured with a shorter threshold must be checked often
// enough for the ask, the 2x eviction, and the idle eviction to be timely.
// Production hour-scale policies therefore tick at 15s exactly; short test
// scales tick BELOW their driving threshold, floored to keep the loop from
// spinning.
//
// The shave exists because the ask and eviction decisions compare ages with
// strict > against thresholds the tick itself can land on exactly: with
// tick == threshold, every crossing happens on the sub-millisecond scheduling
// jitter of one tick, so each decision is a coin toss — an ask that misses
// its crossing leaves the age to grow past the 2x eviction horizon before the
// next tick can act (observed in the AK3a kernel witness at RekeyMax = 2s:
// asks landed on exact 2s multiples, one missed, and the session was evicted
// rekey-timeout at 4s instead of rotating again). Three quarters of the
// driving threshold can never divide it exactly (k * 3d/4 == d only for
// k = 4/3, not an integer), so key ages cross the ask threshold BETWEEN ticks
// with margin and the strict comparisons are deterministic.
func monitorTick(lf *conf.Lifecycle) time.Duration {
	drive := monitorTickCeiling
	if lf.RekeyMax > 0 && lf.RekeyMax < drive {
		drive = lf.RekeyMax
	}
	if lf.IdleTimeout > 0 && lf.IdleTimeout < drive {
		drive = lf.IdleTimeout
	}
	tick := drive
	if drive < monitorTickCeiling {
		tick = drive * 3 / 4
	}
	if tick < minMonitorTick {
		tick = minMonitorTick
	}
	return tick
}

// keyClock is the daemon monitor's key-age clock. It ages
// from the last COMPLETED key rotation, measured by an advance of the tunnel
// connection's key epoch, and NOT from Conn.LastKeyChange. That timestamp moves
// at each direction's switch point INSIDE an exchange, so a rekey that has
// switched one cipher but not yet committed its epoch — or one that then fails,
// or loses its reservation — used to reset the daemon's clock on a half
// exchange. A client whose rekeys keep starting and never completing could
// therefore defer the ask and the 2x eviction forever. The epoch counter
// advances only at the exchange's commit point (the responder publishes
// rekeyEpoch when it verifies CONFIRM), so an epoch advance observed here is
// exactly "a key completed": that instant, and only that instant, restarts the
// clock.
type keyClock struct {
	start time.Time
	epoch uint32
	reset time.Time // zero until the first completed rotation
}

func newKeyClock(epoch uint32, start time.Time) *keyClock {
	return &keyClock{start: start, epoch: epoch}
}

// observe feeds the connection's current epoch to the clock and reports whether
// it advanced — the sole event that restarts the clock. Repeated observations
// of the same epoch never reset it, no matter what else moved on the Conn.
func (k *keyClock) observe(epoch uint32, now time.Time) bool {
	if epoch == k.epoch {
		return false
	}
	k.epoch = epoch
	k.reset = now
	return true
}

// age is the time since the last completed rotation, or since the session start
// when no rotation has completed yet.
func (k *keyClock) age(now time.Time) time.Duration {
	if k.reset.IsZero() {
		return now.Sub(k.start)
	}
	return now.Sub(k.reset)
}

// sessionMonitor watches one v2 daemon session: it asks the client to rekey
// when the key ages past --rekey-max or the frame budget runs out, evicts the
// session when the key ages past 2x --rekey-max (state=rekey-timeout) or the
// session idles past --idle-timeout (state=idle-timeout), and records the
// rekey the exchange completes after one of its asks.
//
// Either side may initiate a rekey; simultaneous initiation terminates the
// session.
type sessionMonitor struct {
	cancel context.CancelFunc
	done   chan struct{}

	mu     sync.Mutex
	reason string // eviction state set when the monitor itself closes the Conn
}

// stopReason returns the eviction reason, empty when the session ended for
// another cause. Call after stop.
func (m *sessionMonitor) stopReason() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reason
}

func (m *sessionMonitor) setReason(reason string) {
	m.mu.Lock()
	m.reason = reason
	m.mu.Unlock()
}

// monitorJoinGrace bounds how long stop waits for an already-cancelled
// monitor goroutine before concluding it is parked in a transport call and
// interrupting the socket. A healthy monitor retires on cancel within a
// scheduler hop, so this only elapses for the parked-in-RekeyAsk shape.
const monitorJoinGrace = 100 * time.Millisecond

// stop cancels the monitor goroutine and joins it, like the other per-session
// goroutines at shutdown. The join is BOUNDED: a monitor parked in
// c.RekeyAsk — a control write that observes no context, because the ask is
// sent from the tick loop with no call site to cancel — would otherwise pin
// this join (and with it the handler's close line) until the write's own
// deadline, which --write-timeout 0 leaves unbounded. If the goroutine has
// not retired within the grace, stop calls interrupt — the session's
// CloseTransport, which provably wakes every parked reader and writer — and
// only then joins unconditionally. interrupt runs ONLY when the join is
// actually parked, so a normal session end never disturbs the transport
// before the handler performs its own graceful close. A nil interrupt joins
// unconditionally after the grace, the shape callers that have no transport
// seam (tests) use.
func (m *sessionMonitor) stopWithInterrupt(interrupt func() error) {
	m.cancel()
	select {
	case <-m.done:
		return
	case <-time.After(monitorJoinGrace):
	}
	if interrupt != nil {
		_ = interrupt()
	}
	<-m.done
}

// stop is the plain cancel-and-join form (no transport interrupt).
func (m *sessionMonitor) stop() {
	m.cancel()
	<-m.done
}

// startSessionMonitor watches one v2 daemon session on a session-scoped
// context: a policy eviction retires the Conn raw first (suppressing the
// authenticated EOF frame) and then cancels that context, so the session's
// completion path returns promptly, the close line carries the eviction
// state, and a reconnecting client observes truncation rather than a clean
// end it would exit 0 on. Either side may initiate a rekey; the daemon asks
// (RekeyAsk) and the client answers, and simultaneous initiation terminates
// the session.
func startSessionMonitor(ctx context.Context, cancel context.CancelFunc, logf func(format string, args ...any), c *tunnel.Conn, id, clientID string, lf *conf.Lifecycle) *sessionMonitor {
	m := &sessionMonitor{cancel: cancel, done: make(chan struct{})}
	sessionStart := time.Now()

	go func() {
		defer close(m.done)
		ticker := time.NewTicker(monitorTick(lf))
		defer ticker.Stop()

		// One ask is outstanding at a time: it is answered when the epoch
		// moves, and a never-rekeying client is evicted at 2x rekey-max
		// instead of being asked forever.
		askPending := false
		askAt := time.Time{}
		clock := newKeyClock(c.KeyEpoch(), sessionStart)

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}

			// A completed rotation restarts the key clock and answers any
			// outstanding ask; the ask-driven completion is logged with the
			// ask-to-completion duration. Client-timer rekeys are not logged
			// here: the daemon would have no truthful reason or duration for
			// them, and the client logs its own.
			if clock.observe(c.KeyEpoch(), time.Now()) && askPending {
				logf("session=%s client=%s rekey epoch=%d reason=ask duration=%s\n",
					id, clientID, c.KeyEpoch(), time.Since(askAt).Round(time.Millisecond))
				askPending = false
			}

			age := clock.age(time.Now())
			if lf.RekeyMax > 0 && age > 2*lf.RekeyMax {
				m.setReason("rekey-timeout")
				// Retire the transport RAW before cancelling: a health-timeout
				// eviction is not an instruction, so the authenticated EOF frame
				// must not reach the wire. The mark lets the graceful writers the
				// cancellation wakes — the session handler's own Close and the
				// stdio forwarder's CloseWrite — observe it and stay silent, so a
				// still-authorized reconnecting client sees truncation and redials
				// instead of a clean EOF it would exit 0 on. CloseTransport writes
				// no EOF frame and waits on no send slot, so it is safe inline on
				// this monitor goroutine; its error is best-effort, as on every
				// other kill path.
				_ = c.CloseTransport()
				cancel()
				return
			}
			if lf.RekeyMax > 0 && !askPending && (age > lf.RekeyMax || c.FramesSinceKey() > rekeyFrameLimit) {
				if err := c.RekeyAsk(); err == nil {
					askPending = true
					askAt = time.Now()
				} else {
					// A failed rekey-ask used to vanish; name it with the
					// session so a stalled key rotation is attributable.
					logf("session=%s client=%s rekey-ask: err=%v\n", id, clientID, err)
				}
			}
			if lf.IdleTimeout > 0 && idleAge(c, sessionStart) > lf.IdleTimeout {
				m.setReason("idle-timeout")
				// Raw retirement before cancellation, as in the rekey-timeout
				// eviction above: the EOF frame is suppressed so a reconnecting
				// client redials instead of exiting 0 on a clean close.
				_ = c.CloseTransport()
				cancel()
				return
			}
		}
	}()
	return m
}
