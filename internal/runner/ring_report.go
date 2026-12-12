package runner

import (
	"errors"
	"fmt"
	"time"

	"github.com/deagy/burrow/pkg/auth"
)

// The state words a key can be reported in. They are the lifecycle layer's own
// verdicts, not adjectives invented for a report: each one is what the ring
// answers when it is asked whether that key is usable right now.
const (
	KeyStateActive      = "active"
	KeyStateRevoked     = "revoked"
	KeyStateExpired     = "expired"
	KeyStateNotYetValid = "not-yet-valid"
	KeyStateUnusable    = "unusable"
)

// ringTime renders a ring timestamp the way the ring itself writes it, and says
// so plainly when the key carries no bound. A blank field would leave a reader
// guessing between "unbounded" and "not reported".
func ringTime(t time.Time) string {
	if t.IsZero() {
		return "unbounded"
	}
	return t.UTC().Format(time.RFC3339)
}

// StatusRingKey is one key of the loaded ring, reported at DAEMON scope: it is
// what the daemon knows about the document it is serving from, so it is
// complete with zero live sessions. Absence of the whole list means the daemon
// has no ring installed at all, never "no keys"; an unbounded window renders as
// "unbounded" rather than an empty string. The list is bounded by the ring's own
// size ceiling (auth.MaxKeyRingBytes), so the document stays inside
// StatusResponseMax. Order position: last in the document, after the session
// rows and the counters. Version policy: additive at StatusVersion 2.
type StatusRingKey struct {
	ID          string `json:"id"`
	Alg         string `json:"alg"`
	Selector    string `json:"selector"`
	Fingerprint string `json:"fingerprint"`
	NotBefore   string `json:"not_before"`
	NotAfter    string `json:"not_after"`
	Revoked     bool   `json:"revoked"`
	State       string `json:"state"`
	RefusesAt   string `json:"refuses_at,omitempty"`
	Expiring    bool   `json:"expiring_soon,omitempty"`
}

// RingKeyVerdicts reports every key of a ring generation the way the daemon
// judges it at the instant now, with warn as the expiry-warning window.
//
// The verdict is the ring's own: CheckKey is the one place identity validity is
// decided, and the five-minute tolerance is applied outward on both ends inside
// it (PRDs/pq-wire-contract-2026-12-09.md §6). Nothing here re-reads the
// document or re-implements a window, which is what lets an offline reporter and
// the running daemon answer the same question with the same words — a second
// parser is how a check command starts disagreeing with the process it is
// checking.
func RingKeyVerdicts(ring *auth.KeyRing, now time.Time, warn time.Duration) []StatusRingKey {
	if ring == nil {
		return nil
	}
	var rows []StatusRingKey
	for _, id := range ring.IDs() {
		for _, rk := range ring.Keys(id) {
			row := StatusRingKey{
				ID:          id,
				Alg:         rk.Alg,
				Selector:    rk.SelectorString(),
				Fingerprint: ringFingerprint(rk),
				NotBefore:   ringTime(rk.NotBefore),
				NotAfter:    ringTime(rk.NotAfter),
				Revoked:     rk.Revoked,
			}
			err := keyVerdict(ring, id, rk, now)
			switch {
			case err == nil:
				row.State = KeyStateActive
			case errors.Is(err, auth.ErrKeyRevoked):
				row.State = KeyStateRevoked
			case errors.Is(err, auth.ErrKeyExpired):
				row.State = KeyStateExpired
			case errors.Is(err, auth.ErrKeyNotYetValid):
				row.State = KeyStateNotYetValid
			default:
				row.State = KeyStateUnusable
			}
			if refusal, ok := expiryInstant(rk); ok {
				row.RefusesAt = refusal.UTC().Format(time.RFC3339)
				if until := refusal.Sub(now); warn > 0 && until > 0 && until <= warn {
					row.Expiring = true
				}
			}
			rows = append(rows, row)
		}
	}
	return rows
}

// ringFingerprint renders a key's fingerprint in the same sha384: family form
// every other burrow surface prints, so a refusal line, a warning, a status row
// and a check report all name the same bytes the same way.
func ringFingerprint(rk auth.RingKey) string {
	return "sha384:" + rk.Fingerprint()
}

// keyVerdict asks the ring about one specific key rather than about the identity:
// an identity is usable when ANY of its keys is, so an identity-level answer
// cannot say which key is the problem. CheckKey judges the exact bundle the
// selector was computed from.
func keyVerdict(ring *auth.KeyRing, id string, rk auth.RingKey, now time.Time) error {
	if _, err := ring.CheckKey(id, rk.Selector, now); err != nil {
		return err
	}
	return nil
}

// expiryInstant is the moment the daemon will stop accepting this key: the ring's
// not_after plus the tolerance the identity layer grants outward, which is the
// instant the refusal actually lands. A warning that named not_after instead of
// this would tell the operator a time the daemon has already agreed to keep
// accepting the key for. Keys with no not_after never expire and have none.
func expiryInstant(rk auth.RingKey) (time.Time, bool) {
	if rk.NotAfter.IsZero() {
		return time.Time{}, false
	}
	return rk.NotAfter.Add(auth.IdentityClockSkew), true
}

// ExpiringSoonCount counts the keys inside the warning window.
func ExpiringSoonCount(rows []StatusRingKey) int {
	n := 0
	for _, row := range rows {
		if row.Expiring {
			n++
		}
	}
	return n
}

// identityRefusalSubject renders an identity refusal the way the error-text rule
// asks for it (PRDs/pq-wire-contract-2026-12-09.md §8): the identity, the reason
// word, the COMPUTED selector, and the fingerprint of the bytes that were
// rejected — never a truncated prefix of a public key, which is the one form an
// operator cannot grep out of a ring file. It also names the deciding clock, so a
// refusal can be replayed against the window it was judged against.
func identityRefusalSubject(ring *auth.KeyRing, id string, err error, now time.Time) string {
	subject := fmt.Sprintf("id=%q key=%s computed_selector=%s fingerprint=%s",
		id, lifecycleReasonWord(err), "", "unknown")
	if rk, ok := refusedKey(ring, id, err); ok {
		subject = fmt.Sprintf("id=%q key=%s computed_selector=%s fingerprint=%s not_after=%s",
			id, lifecycleReasonWord(err), rk.SelectorString(), ringFingerprint(rk), ringTime(rk.NotAfter))
	}
	return subject + " daemon_clock=" + now.UTC().Format(time.RFC3339)
}

// refusedKey picks the key a lifecycle refusal was about: the revoked one for a
// revocation, the key that gives the identity the longest leeway for an expiry
// (the last one to expire is the one an operator needs to fix), and the earliest
// to become valid for a not-yet-valid refusal. Those are the same keys the
// identity-level refusal text quotes counts for.
func refusedKey(ring *auth.KeyRing, id string, err error) (auth.RingKey, bool) {
	if ring == nil {
		return auth.RingKey{}, false
	}
	var best auth.RingKey
	var found bool
	for _, rk := range ring.Keys(id) {
		switch {
		case errors.Is(err, auth.ErrKeyRevoked):
			if rk.Revoked {
				return rk, true
			}
		case errors.Is(err, auth.ErrKeyExpired):
			if !rk.NotAfter.IsZero() && (!found || rk.NotAfter.After(best.NotAfter)) {
				best, found = rk, true
			}
		case errors.Is(err, auth.ErrKeyNotYetValid):
			if !rk.NotBefore.IsZero() && (!found || rk.NotBefore.Before(best.NotBefore)) {
				best, found = rk, true
			}
		}
	}
	return best, found
}

// expiryWarn is the warning window in force: the configured value, or the default
// when nothing configured one. A negative value turns the warning off, which is
// what a caller that wants silence asks for.
func (r *DaemonRunner) expiryWarn() time.Duration {
	if r.ExpiryWarn < 0 {
		return 0
	}
	if r.ExpiryWarn == 0 {
		return DefaultExpiryWarn
	}
	return r.ExpiryWarn
}

// warnExpiring reports the keys of a freshly loaded generation that are inside
// the warning window. It is a warning and nothing more: it cannot fail a load, it
// closes no session, and when no key is inside the window it says nothing at all.
// It runs on startup and on every reload, which is the only two moments the
// answer changes. The count it returns is what the status document reports at
// daemon scope.
func (r *DaemonRunner) warnExpiring(ring *auth.KeyRing, phase string) int {
	if ring == nil {
		r.expiringSoon.Store(0)
		return 0
	}
	warn := r.expiryWarn()
	now := r.identityNow()
	rows := RingKeyVerdicts(ring, now, warn)
	n := 0
	for _, row := range rows {
		if !row.Expiring {
			continue
		}
		n++
		r.Logf("warning: identity %s key selector=%s fingerprint=%s not_after=%s daemon refuses at=%s window=%s phase=%s daemon_clock=%s\n",
			row.ID, row.Selector, row.Fingerprint, row.NotAfter, row.RefusesAt, warn, phase, now.UTC().Format(time.RFC3339))
	}
	r.expiringSoon.Store(int64(n))
	return n
}

// DefaultExpiryWarn is the warning window a daemon runs with when nothing
// configured one: thirty days ahead of a key's refusal instant, the horizon at
// which a routine key rotation becomes a task with a date on it. The status
// field that carries the count is named for this default because the default is
// what a shipped build uses; the window actually in force is always reported
// beside it.
const DefaultExpiryWarn = 30 * 24 * time.Hour

// noteKeyringLoad records what the last ring load attempt produced: the size of
// the accepted bytes (the figure the ceiling is judged against) and, if the
// attempt failed, the refusal text the operator would otherwise have to infer
// from the document still being the old one. Both are daemon-scope facts, true
// with zero live sessions. An accepted load clears any previous error: the
// reported error is always about the LAST attempt, beside the generation
// actually in service.
func (r *DaemonRunner) noteKeyringLoad(size int, err error) {
	r.keyringBytes.Store(int64(size))
	r.keyringLoadMu.Lock()
	defer r.keyringLoadMu.Unlock()
	if err != nil {
		r.keyringLoadErr = err.Error()
		return
	}
	r.keyringLoadErr = ""
}

// keyringLoadError reads the last load outcome: "" means the last load of this
// process succeeded (or no load was ever attempted, which for a daemon means no
// ring block appears in the document either).
func (r *DaemonRunner) keyringLoadError() string {
	r.keyringLoadMu.Lock()
	defer r.keyringLoadMu.Unlock()
	return r.keyringLoadErr
}
