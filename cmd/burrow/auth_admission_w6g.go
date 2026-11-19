package main

// auth_admission_w6g.go is the SPEC-W D-W5 pre-auth admission budget.
//
// The daemon spawns a goroutine and runs a full ML-KEM-1024 keygen for every
// accepted connection BEFORE --max-clients (the registry cap) applies
// (REVIEW-W: the unauthenticated-flood finding). A flood therefore costs a
// goroutine + fd + expensive keygen per accept with nothing bounding it, and a
// zero --auth-timeout removes the only timer that would ever retire a stalled
// handshake. D-W5 rules two bounds:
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
	"fmt"
	"sync"
	"sync/atomic"
)

// handshakeAdmissionFloor is the minimum pre-auth handshake budget. Even a
// daemon with a tiny (or zero = unlimited) --max-clients admits at least this
// many concurrent handshakes, so the bound never starves a healthy small
// server while still capping a flood.
const handshakeAdmissionFloor = 64

// authTimeoutZeroDaemonMsg is the named, CLI-visible refusal for a daemon that
// turns off its only pre-auth bound (--auth-timeout 0 with --daemon). It is one
// constant so the CLI validator and the daemon constructor refuse with byte-
// identical text and a single test pins both.
const authTimeoutZeroDaemonMsg = "burrow: --daemon requires --auth-timeout > 0: a zero timeout removes the only bound on pre-auth handshakes (stdio serve/dial still allow 0)"

// handshakeAdmission is a non-blocking counting semaphore of handshake slots.
type handshakeAdmission struct {
	sem   chan struct{}
	limit int

	// held is the live count of acquired slots, reported in the overloaded=
	// line so the refusal is counted, not just signalled.
	held atomic.Int64
}

// newHandshakeAdmission builds the budget for a daemon with the given
// maxClients, sized max(2*maxClients, handshakeAdmissionFloor). maxClients of
// 0 (unlimited registry) yields the floor.
func newHandshakeAdmission(maxClients int) *handshakeAdmission {
	limit := 2 * maxClients
	if limit < handshakeAdmissionFloor {
		limit = handshakeAdmissionFloor
	}
	return &handshakeAdmission{sem: make(chan struct{}, limit), limit: limit}
}

// acquire takes one handshake slot without blocking. ok is false when the
// budget is already full, in which case the caller must refuse the connection.
// On success it returns an idempotent release func; calling it more than once
// frees the slot exactly once. A nil receiver (a hand-wired daemonRunner built
// without an admission budget — e.g. a white-box test) reports unlimited and
// returns a no-op release, so such a runner behaves exactly as it did before
// the budget existed.
func (h *handshakeAdmission) acquire() (release func(), ok bool) {
	release, ok, _ = h.acquireMeasured()
	return release, ok
}

// acquireMeasured is acquire with the occupancy of the semaphore AT THE
// DECISION INSTANT (X2/L3-20). The overloaded= line's pending= must describe
// what the daemon was holding when it turned this connection away, so the
// value is read inside the very select that made the decision: on success the
// slot that was just taken (len after the send), on refusal the full budget as
// observed by the default branch that refused. A value sampled later off a
// separately-adjusted counter could read below or above the limit during
// turnover — a session admitted between the decision and the log flipped it.
// len(h.sem) is the semaphore's own truth and cannot leave 0..limit.
func (h *handshakeAdmission) acquireMeasured() (release func(), ok bool, pending int) {
	if h == nil {
		return func() {}, true, 0
	}
	select {
	case h.sem <- struct{}{}:
		pending = len(h.sem)
		h.held.Add(1)
		var once sync.Once
		return func() {
			once.Do(func() {
				<-h.sem
				h.held.Add(-1)
			})
		}, true, pending
	default:
		return nil, false, len(h.sem)
	}
}

// refusalLogQueue bounds how many undelivered overload-refusal lines the
// daemon keeps. The lines exist to make a flood visible, not to be a
// durable record; past the queue a refusal is still refused and counted in
// the status document, only its log line is dropped (X2/L3-12).
const refusalLogQueue = 64

// drainRefusalLogs is the single writer for queued refusal lines. It is a
// daemon-services goroutine with the daemon's own lifetime: a blocked sink
// parks HERE, off every handler's path, instead of parking one handler per
// refused connection on the shared log writer.
func drainRefusalLogs(ctx context.Context, r *daemonRunner) {
	for {
		select {
		case <-ctx.Done():
			return
		case line := <-r.refuseCh:
			r.logf("%s", line)
		}
	}
}

// logOverloaded writes the single counted refusal line for a connection turned
// away by the budget. It follows the existing session close-line shape and
// carries the overloaded= reason plus the pending/limit counts (D-W5), with
// pending read at the acquire decision (X2/L3-20). Delivery is OFF the
// enforcement path (X2/L3-12): the line is formatted here and handed to the
// daemon's bounded refusal-log queue, so a blocked stderr cannot park the
// refusing handler — that handler has already closed its socket and returns
// now. When no queue exists (a hand-built runner) the line is written inline,
// exactly as before.
func (r *daemonRunner) logOverloaded(id, remote string, pending int) {
	line := fmt.Sprintf("session=%s remote=%s policy=%s state=rejected overloaded=pre-auth handshake budget pending=%d limit=%d\n",
		id, remote, r.policy, pending, r.admission.limit)
	if r.refuseCh == nil {
		r.logf("%s", line)
		return
	}
	select {
	case r.refuseCh <- line:
	default:
	}
}
