package runner

// auth_admission.go is the daemon's pre-auth admission budget.
//
// The daemon spawns a goroutine and runs a full ML-KEM-1024 keygen for every
// accepted connection BEFORE --max-clients (the registry cap) applies
// (the unauthenticated-flood finding). A flood therefore costs a
// goroutine + fd + expensive keygen per accept with nothing bounding it, and a
// zero --auth-timeout removes the only timer that would ever retire a stalled
// handshake. The budget has two bounds:
//
//  1. A bounded pending-handshake semaphore: at most max(2*maxClients, 64)
//     concurrent pre-auth (pre-registry-admission) handshakes. Past the cap a
//     connection is refused immediately — logged once with an counted
//     overloaded= line and closed — before any keygen runs, so a refusal costs
//     nothing beyond the accept itself. The slot is released the moment a
//     session is admitted to the registry (where maxClients then bounds it), so
//     steady-state active sessions hold no handshake slot; the semaphore caps
//     only the in-flight pre-admission population.
//
//  2. --auth-timeout 0 is refused in daemon mode (the flag path refuses it at
//     CLI validation, and serveDaemonAuth refuses it as a backstop that also
//     covers any future conf-driven path). A stdio one-shot serve/dial still
//     allows 0, where it means "no idle bound" and there is no accept flood.

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// handshakeAdmissionFloor is the minimum pre-auth handshake budget. Even a
// daemon with a tiny (or zero = unlimited) --max-clients admits at least this
// many concurrent handshakes, so the bound never starves a healthy small
// server while still capping a flood.
const handshakeAdmissionFloor = 64

// perSourceCap bounds PENDING handshakes (pre-registry-admission) per remote
// source: a /32 in the v4 family and a /64 in the v6 family (mapped v4 sources
// share the v4 bucket). 4 is small enough that one hostile source flooding
// idle connections cannot starve the global budget from every other source,
// while a legitimate small client (a gateway, a single reconnecting client)
// always fits. It is a plain constant — the global budget above keeps
// --max-clients for the registry cap; no new flag is needed to tune this.
const perSourceCap = 4

// reasonPerSource is the refusal reason the overloaded line carries when the
// per-source bound is what refused the connection (vs the global budget).
const reasonPerSource = "per-source"

// authTimeoutZeroDaemonMsg is the named, CLI-visible refusal for a daemon that
// turns off its only pre-auth bound (--auth-timeout 0 with --daemon). It is one
// constant so the CLI validator and the daemon constructor refuse with byte-
// identical text and a single test pins both.
const AuthTimeoutZeroDaemonMsg = "burrow: --daemon requires --auth-timeout > 0: a zero timeout removes the only bound on pre-auth handshakes (stdio serve/dial still allow 0)"

// handshakeAdmission is a non-blocking counting semaphore of handshake slots.
type handshakeAdmission struct {
	sem   chan struct{}
	limit int

	// held is the live count of acquired slots, reported in the overloaded=
	// line so the refusal is counted, not just signalled.
	held atomic.Int64

	// perSrc tracks the pending handshakes per source bucket (see sourceKey).
	// Guarded by perSrcMu. Empty/absent key means the global budget answered.
	perSrc   map[string]int
	perSrcMu sync.Mutex
}

// newHandshakeAdmission builds the budget for a daemon with the given
// maxClients, sized max(2*maxClients, handshakeAdmissionFloor). maxClients of
// 0 (unlimited registry) yields the floor.
func NewHandshakeAdmission(maxClients int) *handshakeAdmission {
	limit := 2 * maxClients
	if limit < handshakeAdmissionFloor {
		limit = handshakeAdmissionFloor
	}
	return &handshakeAdmission{sem: make(chan struct{}, limit), limit: limit, perSrc: make(map[string]int)}
}

// Limit returns the global budget this instance enforces, for the refusal
// line's limit= field.
func (h *handshakeAdmission) Limit() int {
	if h == nil {
		return 0
	}
	return h.limit
}

// acquire takes one handshake slot without blocking. ok is false when the
// budget is already full, in which case the caller must refuse the connection.
// On success it returns an idempotent release func; calling it more than once
// frees the slot exactly once. A nil receiver (a hand-wired daemonRunner built
// without an admission budget — e.g. a white-box test) reports unlimited and
// returns a no-op release, so such a runner behaves exactly as it did before
// the budget existed.
func (h *handshakeAdmission) acquire(remote string) (release func(), ok bool) {
	release, ok, _, _ = h.acquireMeasured(remote)
	return release, ok
}

// acquireMeasured is acquire with the occupancy of the semaphore AND the
// per-source bucket at the DECISION INSTANT. The overloaded= line's pending=
// must describe what the daemon was holding when it turned this connection
// away, so the value is read inside the very check that made the decision:
// on success the slot that was just taken (len after the send), on refusal
// the per-source occupancy (this is the cap that refused) for a per-source
// refusal, or the full budget as observed by the default branch that refused
// a budget refusal. A value sampled later off a separately-adjusted counter
// could read below or above the limit during turnover — a session admitted
// between the decision and the log flipped it.
//
// The per-source check runs BEFORE the semaphore: an over-cap source is
// refused without taking a global slot, so one flooding host cannot freeze
// the budget for every other source.
func (h *handshakeAdmission) acquireMeasured(remote string) (release func(), ok bool, pending int, reason string) {
	if h == nil {
		return func() {}, true, 0, ""
	}
	key := sourceKey(remote)
	h.perSrcMu.Lock()
	if h.perSrc[key] >= perSourceCap {
		pending = h.perSrc[key]
		h.perSrcMu.Unlock()
		return nil, false, pending, reasonPerSource
	}
	h.perSrc[key]++
	h.perSrcMu.Unlock()

	select {
	case h.sem <- struct{}{}:
		pending = len(h.sem)
		h.held.Add(1)
		var once sync.Once
		return func() {
			once.Do(func() {
				<-h.sem
				h.held.Add(-1)
				h.perSrcMu.Lock()
				// A bucket drained back to zero is deleted, never kept at
				// zero: the map is bounded by the LIVE pre-auth population,
				// not by the number of distinct sources the daemon has ever
				// seen (a long-lived flood would otherwise grow it forever).
				h.perSrc[key]--
				if h.perSrc[key] == 0 {
					delete(h.perSrc, key)
				}
				h.perSrcMu.Unlock()
			})
		}, true, pending, ""
	default:
		h.perSrcMu.Lock()
		h.perSrc[key]--
		if h.perSrc[key] == 0 {
			delete(h.perSrc, key)
		}
		h.perSrcMu.Unlock()
		pending = len(h.sem)
		return nil, false, pending, "budget"
	}
}

// sourceKey buckets a remote address by the scope the cap is defined against:
// /32 for an IPv4 source (a v4-mapped v6 remote is a v4 source) and /64 for
// an IPv6 source. An unparseable remote shares a single "unknown" bucket, so
// a broken remote string cannot buy an unlimited budget.
func sourceKey(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	if a.Is4() || a.Is4In6() {
		return "v4:" + a.Unmap().String()
	}
	if a.Is6() {
		b := a.As16()
		return "v6:" + hex.EncodeToString(b[:8])
	}
	return "unknown"
}

// refusalLogQueue bounds how many undelivered overload-refusal lines the
// daemon keeps. The lines exist to make a flood visible, not to be a
// durable record; past the queue a refusal is still refused and counted in
// the status document, only its log line is dropped.
const refusalLogQueue = 64

// drainRefusalLogs is the single writer for queued refusal lines. It is a
// daemon-services goroutine with the daemon's own lifetime: a blocked sink
// parks HERE, off every handler's path, instead of parking one handler per
// refused connection on the shared log writer.
func drainRefusalLogs(ctx context.Context, r *DaemonRunner) {
	for {
		select {
		case <-ctx.Done():
			return
		case line := <-r.refuseCh:
			r.Logf("%s", line)
		}
	}
}

// logOverloaded writes the single counted refusal line for a connection turned
// away by the budget. It follows the existing session close-line shape and
// carries the overloaded= reason plus the pending/limit counts, with
// pending read at the acquire decision. Delivery is OFF the
// enforcement path: the line is formatted here and handed to the
// daemon's bounded refusal-log queue, so a blocked stderr cannot park the
// refusing handler — that handler has already closed its socket and returns
// now. When no queue exists (a hand-built runner) the line is written inline,
// exactly as before.
func (r *DaemonRunner) logOverloaded(id, remote string, pending, limit int, reason string) {
	r.refusals.Add(1)
	line := fmt.Sprintf("session=%s remote=%s policy=%s state=rejected overloaded=pre-auth handshake budget pending=%d limit=%d",
		id, remote, r.Policy, pending, limit)
	if reason != "" {
		line += " reason=" + reason
	}
	line += "\n"
	if r.refuseCh == nil {
		r.Logf("%s", line)
		return
	}
	select {
	case r.refuseCh <- line:
	default:
		r.refusalsDropped.Add(1)
	}
}

// logRefusal writes a reasoned refusal line through the same bounded refuse
// queue as the overloaded= line (a blocked sink must not park the handler),
// counting every delivery attempt in refusals and every queue drop in
// refusals_dropped. The line is `state=rejected reason=<reason>` — no
// pending/limit — and is used for the hello-deadline refusal.
func (r *DaemonRunner) logRefusal(id, remote, reason string) {
	r.refusals.Add(1)
	line := fmt.Sprintf("session=%s remote=%s policy=%s state=rejected reason=%s\n",
		id, remote, r.Policy, reason)
	if r.refuseCh == nil {
		r.Logf("%s", line)
		return
	}
	select {
	case r.refuseCh <- line:
	default:
		r.refusalsDropped.Add(1)
	}
}

// helloWindow is the bound on the client's hello (the first version/idLen/
// clientID/mode bytes) — the one thing in the exchange the daemon can refuse
// BEFORE deliberation: a connection that sends nothing (or sends nothing
// valid) inside this window is refused without spending a goroutine or keygen.
// It is a distinct constant, not a slice of --auth-timeout, because the
// hello is one small read with no keygen behind it, while the rest of the
// exchange (keygen, signature verification, identity proof) runs on the
// operator's configured timeout.
const helloWindow = 2 * time.Second
