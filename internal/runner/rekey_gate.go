package runner

// rekey_gate.go is the rekey-time authorization seam: the per-session gate
// the daemon consults at the start of every rekey flight it ANSWERS (wired
// through tunnel.Conn.SetRekeyAuthorize), plus the bookkeeping behind the
// status document's per-session enforce_after field.
//
// The rule it enforces: expiry and revocation are judged at ring load and
// enforced at authentication AND at every rekey. There is deliberately NO
// session-killer timer — enforcement rides the session's own rekey clock, so
// a session that never rekeys (periodic rekey disabled) is never killed out
// from under its operator by a timer nobody asked for. Two daemon-scope
// policies select the live-session behaviour (DaemonRunner.RevocationEnforce):
//
//   - "load" (default, and any unrecognised value — fail closed): the reload
//     that finds a session's authenticated identity inactive evicts it
//     immediately through the same eviction primitive membership eviction
//     uses (reason first, cancel, dispatched close).
//   - "next-rekey": the session keeps flowing. The reload records the
//     session's enforce_after — the LATER of the next scheduled rekey and the
//     reload itself, since a rekey already due is enforced now — and emits
//     exactly one line naming it. The session's next rekey INIT is then
//     refused and the session dies carrying the eviction close reason.
//
// Membership and validity stay SEPARATE mechanisms: evict.go judges
// presence (a revoked-but-listed key retains its session), this file judges
// validity of what the session authenticated as. The close reason reuses the
// evict.go vocabulary rather than inventing a second one, and it is
// CLASS-specific: a revoked identity takes the terminal class, every other
// lifecycle refusal takes the reconnectable one.
//
// The refusal error is NAMED ("rekey refused: key revoked", "... key
// expired", "... key not yet valid") so the daemon log names the reason the
// session died. The rekey ask/reply timeout (lifecycle.go) remains a pure
// transport timeout: it bounds waiting, it never decides authorization, and
// authorization never borrows it as a deadline.

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/deagy/burrow/pkg/auth"
)

// helloVersionByte is the flight-1 version byte a current client declares
// (PRDs/pq-wire-contract-2026-12-09.md §3). It is spelled here rather than
// imported because the auth package keeps its version bytes to itself, and a
// hello declaring anything else is the version refusal's business, never this
// gate's.
const helloVersionByte = 0x04

// clientIDLenMin and clientIDLenMax mirror the codec's own bound on the ID
// length byte. A hello outside it is handed to the exchange untouched so the
// auth package answers it with the structural refusal it already words.
const (
	clientIDLenMin = 1
	clientIDLenMax = 64
)

// identityAuthGate is the pre-authentication identity gate: it reads the
// flight-1 prefix the peer has already committed to the stream (version, suite
// flags, ID length, ID) and turns away a REVOKED identity before the exchange
// spends a single key operation on it.
//
// Refusing here, rather than after the session exists, is what makes the
// refusal LEGIBLE to the peer. A v4 client reads a refusal record in exactly
// one slot — where flight 2 would begin (PRDs/pq-wire-contract-2026-12-09.md
// §8) — so a daemon that waits until the tunnel is established can only ever
// kill the transport and leave the peer to guess. Here the record goes first
// and the raw close follows, the ordering law §8 states; the client then
// classifies an understood record as terminal and spends no reconnect budget
// on it.
//
// Only the revoked class is refused at this seam. Keys outside their validity
// window are routine lifecycle — the client is expected to come back on a
// usable key — so they proceed to the ordinary exchange and take the
// reconnectable close at the authentication seam below.
//
// It returns the stream to hand the exchange (every peeked byte replayed
// first, so a hello the gate read is a hello the codec cannot tell was
// touched) and whether the peer was refused.
func (r *DaemonRunner) identityAuthGate(hw *helloConn, ring *auth.KeyRing, id, remote string) (io.ReadWriter, bool) {
	stream := &peekedStream{rw: hw}
	if ring == nil {
		return stream, false
	}
	head := make([]byte, 3)
	n, err := io.ReadFull(hw, head)
	stream.prefix = append(stream.prefix, head[:n]...)
	if err != nil || head[0] != helloVersionByte {
		return stream, false
	}
	idLen := int(head[2])
	if idLen < clientIDLenMin || idLen > clientIDLenMax {
		return stream, false
	}
	peerID := make([]byte, idLen)
	n, err = io.ReadFull(hw, peerID)
	stream.prefix = append(stream.prefix, peerID[:n]...)
	if err != nil {
		return stream, false
	}
	now := r.identityNow()
	if err := ring.CheckIdentity(string(peerID), now); !errors.Is(err, auth.ErrKeyRevoked) {
		return stream, false
	}
	// Record first, close second: the bytes are the last thing the peer reads
	// before the transport death it must not mistake for a network fault.
	_ = writeRefusalRecord(hw, identityRevokedRefusalText)
	// The refusal rides the bounded aggregation queue like every other named
	// refusal (never an inline write), and it names the REJECTED key: the
	// computed selector and sha384 fingerprint of the bytes the ring refused,
	// plus the deciding clock, so the line can be replayed against the window.
	r.noteVersionedRefusal(remote, identityRefusalSubject(ring, string(peerID), err, now))
	return stream, true
}

// rekeyGate is one session's authorization bookkeeping. It is registered in
// handlerAuth next to the eviction hook and retired with it.
type rekeyGate struct {
	r            *DaemonRunner
	id           string
	client       string
	period       time.Duration // daemon view of the client rekey interval; <=0 = cannot name a next rekey
	sessionStart time.Time
	epoch        func() uint32 // the session Conn's rekey epoch, when it has one

	mu            sync.Mutex
	lastEpoch     uint32
	lastRotation  time.Time // when the gate last OBSERVED an epoch advance (INIT arrival granularity)
	enforceAt     time.Time
	enforceNever  bool // marked, but no next rekey is nameable (periodic rekey disabled)
	enforceLogged bool // the one log line per session has been emitted
}

// registerRekeyGate installs the gate for a session (call after the
// authenticated handshake produced a Conn with an epoch accessor) and returns
// it. Gates exist only for daemons with a key ring; a hand-built runner with
// no ring never consults one.
func (r *DaemonRunner) registerRekeyGate(id, client string, epoch func() uint32) *rekeyGate {
	g := &rekeyGate{
		r:            r,
		id:           id,
		client:       client,
		period:       r.RekeyPeriod,
		sessionStart: time.Now(),
		epoch:        epoch,
	}
	r.gateMu.Lock()
	if r.gates == nil {
		r.gates = make(map[string]*rekeyGate)
	}
	r.gates[id] = g
	r.gateMu.Unlock()
	return g
}

// unregisterRekeyGate retires a session's gate with the session.
func (r *DaemonRunner) unregisterRekeyGate(id string) {
	r.gateMu.Lock()
	delete(r.gates, id)
	r.gateMu.Unlock()
}

// gateFor returns the live gate for a session id, or nil. It is the status
// document's read path and any caller that must not create state.
func (r *DaemonRunner) gateFor(id string) *rekeyGate {
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	return r.gates[id]
}

// revocationPolicy normalises DaemonRunner.RevocationEnforce: only the exact
// string "next-rekey" selects deferred enforcement; everything else — the
// empty default and any unrecognised value — is "load", the fail-closed
// policy. Configuration parsing is NOT done here: the composition layer sets
// the field (internal/conf is a different lane).
func (r *DaemonRunner) revocationPolicy() string {
	if r.RevocationEnforce == "next-rekey" {
		return "next-rekey"
	}
	return "load"
}

// lifecycleReasonWord maps a CheckIdentity refusal to the one-word reason the
// enforcement line and the refusal error name: revoked outranks expired
// outranks not-yet-valid inside auth.CheckIdentity itself, so the dominant
// sentinel is already decided by the time it returns.
func lifecycleReasonWord(err error) string {
	switch {
	case errors.Is(err, auth.ErrKeyRevoked):
		return "revoked"
	case errors.Is(err, auth.ErrKeyExpired):
		return "expired"
	case errors.Is(err, auth.ErrKeyNotYetValid):
		return "not yet valid"
	default:
		return "refused"
	}
}

// authorize is the seam wired into the session's tunnel.Conn: it runs on the
// reader goroutine at the top of every rekey INIT this daemon answers. The
// session's authenticated identity is re-judged against the CURRENT ring
// generation — the same CheckIdentity truth authentication uses — and a
// refused identity fails the flight, which kills the session.
func (g *rekeyGate) authorize() error {
	now := g.r.identityNow()
	// Observe an epoch advance FIRST: a flight arriving after an unobserved
	// rotation resets the rekey clock this gate estimates from.
	if g.epoch != nil {
		g.mu.Lock()
		if e := g.epoch(); e != g.lastEpoch {
			g.lastEpoch = e
			g.lastRotation = now
		}
		g.mu.Unlock()
	}
	ring, _, _ := g.r.KeyRing.Snapshot()
	if ring == nil {
		// No ring installed: nothing to judge against (hand-built runner).
		return nil
	}
	err := ring.CheckIdentity(g.client, now)
	if err == nil {
		return nil
	}
	// Record the close reason on the eviction hook BEFORE the kill wakes the
	// session: setReason ONLY, no cancel and no dispatched close — the
	// transport kill below is the session's sole wake-up, which keeps the
	// refusal's close shape the raw one the revoked class requires, and the
	// close line still names the reason because the handler reads the hook
	// after the close line. Vocabulary is evict.go's, and it is class-specific:
	// a revoked identity is the terminal class, every other lifecycle refusal
	// is the reconnectable one the client returns from on a fresh key.
	g.r.evictMu.Lock()
	if e := g.r.evictables[g.id]; e != nil {
		e.setReason(identityCloseReason(err))
	}
	g.r.evictMu.Unlock()
	return fmt.Errorf("rekey refused: key %s daemon_clock=%s", lifecycleReasonWord(err), now.UTC().Format(time.RFC3339))
}

// markEnforce records that the just-published ring made this session's
// identity inactive (the caller holds evictMu and judged the new ring). The
// FIRST marking fixes the schedule and asks for the one log line; later
// markings return the remaining time without moving it — a session's
// enforcement is promised once. enforce_after is the LATER of the next
// scheduled rekey and the reload instant itself (the now the caller passes).
// It returns the rendered duration for the line: "never" when the daemon
// cannot name a next rekey.
func (g *rekeyGate) markEnforce(now time.Time) (rendered string, first bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	first = !g.enforceLogged
	g.enforceLogged = true
	if g.enforceAt.IsZero() && !g.enforceNever {
		nxt := g.nextRekeyAtLocked(now)
		if nxt.IsZero() {
			// Periodic rekey disabled: this session may never reach a rekey,
			// so under next-rekey it keeps its old identity indefinitely. That
			// is the named consequence, not a bug to paper over with a timer.
			g.enforceNever = true
			return "never", first
		}
		if nxt.Before(now) {
			nxt = now
		}
		g.enforceAt = nxt
	}
	if g.enforceNever {
		return "never", first
	}
	d := g.enforceAt.Sub(now)
	if d < 0 {
		d = 0
	}
	return d.Round(time.Millisecond).String(), first
}

// nextRekeyAtLocked estimates the session's next scheduled rekey from the
// daemon's view: period past the last observed rotation (or session start).
// A period the daemon cannot name (zero: periodic rekey disabled or not
// configured) yields the zero time — "never", rendered as such, rather than
// an invented deadline. The rotation granularity is INIT arrival (the gate
// sees an epoch advance when the FOLLOWING flight arrives), which biases the
// estimate later, never earlier: enforcement is never promised sooner than it
// can land. Caller holds g.mu.
func (g *rekeyGate) nextRekeyAtLocked(now time.Time) time.Time {
	if g.period <= 0 {
		return time.Time{}
	}
	base := g.sessionStart
	if !g.lastRotation.IsZero() {
		base = g.lastRotation
	}
	t := base.Add(g.period)
	if t.Before(now) {
		return now
	}
	return t
}

// status renders the per-session enforce_after field: "" (absent) when no
// enforcement is pending, otherwise the duration until enforcement, clamped at
// zero and millisecond-rounded. Scope: per session. Absence semantics: no
// pending enforcement (identity active, load policy, or gate absent). Bound:
// a Go duration string, under 24 characters.
func (g *rekeyGate) status(now time.Time) string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.enforceAt.IsZero() {
		return ""
	}
	d := g.enforceAt.Sub(now)
	if d < 0 {
		d = 0
	}
	return d.Round(time.Millisecond).String()
}

// errIdentityRevoked is the error a connection retired at the pre-auth gate
// carries. The refusal itself is already logged by the gate with its own
// accounting; this value exists so the handler's retire path has something
// named to return rather than a bare io.EOF the log cannot distinguish from a
// peer that hung up.
var errIdentityRevoked = errors.New("burrow: identity revoked")

// checkIdentityAtAuth is the authentication-time enforcement pass: an
// identity the session's ring generation refuses outright (every key revoked,
// or none of them inside its validity window) is turned away even though the
// handshake verified the signature on one of its keys. Membership eviction
// judged presence only; validity is judged here and at every rekey, never by
// the eviction diff. The refusal routes through the eviction primitive so the
// close line names the reason, and the reason is class-specific: a revoked
// identity takes the terminal raw-close class, an out-of-window identity takes
// the reconnectable rotated class so the client comes back on a usable key.
// Returns the recorded reason ("" when the identity is active).
func (r *DaemonRunner) checkIdentityAtAuth(id, client string, ring *auth.KeyRing) string {
	if ring == nil {
		return ""
	}
	err := ring.CheckIdentity(client, r.identityNow())
	if err == nil {
		return ""
	}
	reason := identityCloseReason(err)
	r.evictMu.Lock()
	e := r.evictables[id]
	r.evictMu.Unlock()
	if e != nil {
		r.evictSession(id, e, reason)
	}
	return reason
}

// enforceIdentityTruth is the reload-time enforcement pass. The caller holds
// evictMu and passes the generation JUST published: every still-clean
// registered session's authenticated identity is judged against it with
// CheckIdentity (active when ANY key of the id is usable). A load-policy
// refusal joins the returned victim list with its reason already recorded; a
// next-rekey refusal marks the session's gate and returns a log line for the
// caller to emit after the window. Sessions with no gate yet (still pre-Conn)
// fail closed through eviction under BOTH policies.
func (r *DaemonRunner) enforceIdentityTruth(newRing *auth.KeyRing, now time.Time) ([]pendingEviction, []string) {
	if newRing == nil || r.KeyRing == nil {
		return nil, nil
	}
	policy := r.revocationPolicy()
	var victims []pendingEviction
	var lines []string
	for id, e := range r.evictables {
		if e.closeReason() != "" {
			continue // membership eviction already decided this session
		}
		err := newRing.CheckIdentity(e.client, now)
		if err == nil {
			continue
		}
		word := lifecycleReasonWord(err)
		if policy == "next-rekey" {
			if g := r.gateFor(id); g != nil {
				d, first := g.markEnforce(now)
				if first {
					lines = append(lines, fmt.Sprintf("client=%s key %s enforcement=next-rekey enforce_after=%s",
						e.client, word, d))
				}
				continue
			}
		}
		reason := identityCloseReason(err)
		e.setReason(reason)
		victims = append(victims, pendingEviction{id: id, hook: e, reason: reason})
	}
	sort.Slice(victims, func(i, j int) bool { return victims[i].id < victims[j].id })
	return victims, lines
}
