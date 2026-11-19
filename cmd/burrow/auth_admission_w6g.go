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
	"errors"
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

// errDaemonOverloaded is the internal cause carried (only for clarity, not for
// branching) on a connection refused by the admission budget. The handler logs
// its own overloaded= line and returns, so this is not surfaced to the client.
var errDaemonOverloaded = errors.New("burrow: pre-auth handshake budget exhausted")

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
	if h == nil {
		return func() {}, true
	}
	select {
	case h.sem <- struct{}{}:
		h.held.Add(1)
		var once sync.Once
		return func() {
			once.Do(func() {
				<-h.sem
				h.held.Add(-1)
			})
		}, true
	default:
		return nil, false
	}
}

// logOverloaded writes the single counted refusal line for a connection turned
// away by the budget. It follows the existing session close-line shape and
// carries the overloaded= reason plus the pending/limit counts (D-W5).
func (r *daemonRunner) logOverloaded(id, remote string) {
	r.logf("session=%s remote=%s policy=%s state=rejected overloaded=pre-auth handshake budget pending=%d limit=%d\n",
		id, remote, r.policy, r.admission.held.Load(), r.admission.limit)
}
