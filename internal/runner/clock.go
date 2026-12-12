package runner

import (
	"sync"
	"time"

	"github.com/deagy/burrow/pkg/auth"
)

// clockTolerance is how far the daemon's wall clock may step backward before the
// daemon says so out loud. It is the same five minutes the identity layer already
// grants in both directions when it judges a validity window
// (PRDs/pq-wire-contract-2026-12-09.md §6), so a correction the window rules
// would absorb anyway stays quiet, and a larger one — an NTP step after a
// suspend, a VM resumed from a snapshot taken hours ago — is reported instead of
// quietly making an expired key look valid again.
const clockTolerance = auth.IdentityClockSkew

// clockAuthority is the daemon's single answer to "what time is it" for identity
// validity. The pre-authentication gate, the authentication seam, the rekey gate,
// the reload enforcement pass, the expiry warnings and the status document all
// take their instant from here, so two of them can never disagree because one
// read the wall clock either side of a correction.
//
// The wall clock stays authoritative: the daemon never invents a time, and a
// computer whose clock is wrong is wrong for the daemon as it is for every other
// program on it. What the authority adds is memory. It keeps the furthest instant
// it has handed out, and when the wall clock returns something smaller than that
// by more than the tolerance it counts and reports the step. The furthest time
// seen is the number an operator needs: it is what says whether a key that looks
// valid again right now was already refused an hour ago.
//
// now is injectable for the same reason the reconnect policy's clock is
// (reconnect.go): the behaviour at the edge of a validity window cannot be tested
// by waiting for a wall clock to cross it.
type clockAuthority struct {
	mu       sync.Mutex
	now      func() time.Time
	maxSeen  time.Time
	steps    int64
	lastStep time.Duration
}

// newClockAuthority wraps a clock source; nil means the wall clock.
func newClockAuthority(now func() time.Time) *clockAuthority {
	if now == nil {
		now = time.Now
	}
	return &clockAuthority{now: now}
}

// observe returns the instant this daemon decides identity validity with, and
// reports whether this observation stepped backward past the tolerance from
// anything it has handed out before. The deciding instant is the wall clock —
// the memory only makes a restored snapshot visible, it never overrules it.
func (c *clockAuthority) observe() (time.Time, bool) {
	if c == nil {
		return time.Now(), false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.maxSeen.IsZero() || now.After(c.maxSeen) {
		c.maxSeen = now
		return now, false
	}
	if step := c.maxSeen.Sub(now); step > clockTolerance {
		c.steps++
		c.lastStep = step
		return now, true
	}
	return now, false
}

// report reads the authority without advancing it: the deciding clock as last
// handed out, the furthest instant ever handed out, how many steps past the
// tolerance were seen, and the size of the most recent one. A daemon that has
// never been asked has no clock to report and returns zero times.
func (c *clockAuthority) report() (now, maxSeen time.Time, steps int64, last time.Duration) {
	if c == nil {
		return time.Time{}, time.Time{}, 0, 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maxSeen, c.maxSeen, c.steps, c.lastStep
}

// identityNow is the daemon's deciding clock for an identity verdict. Every call
// site that asks "is this key live right now" uses it rather than time.Now, and a
// step larger than the tolerance is announced the moment it is seen: the daemon
// does not silently re-admit a key it had already watched expire, it says that
// its clock went backward and reports both instants so the reader can tell which
// verdicts were made against which time.
func (r *DaemonRunner) identityNow() time.Time {
	now, stepped := r.clockAuthority().observe()
	if stepped {
		_, maxSeen, steps, last := r.clockAuthority().report()
		r.Logf("warning: daemon clock stepped backward step=%s daemon_clock=%s max_seen_clock=%s steps=%d: identity verdicts now fall inside a window already passed, nothing was re-admitted silently\n",
			last, now.UTC().Format(time.RFC3339), maxSeen.UTC().Format(time.RFC3339), steps)
	}
	return now
}

// clockAuthority returns the daemon's clock authority, installing the default
// (the wall clock, or r.Clock when the composition layer or a test set one) on
// first use. DaemonRunner is built by struct literal in several places, so the
// authority cannot be required at construction.
func (r *DaemonRunner) clockAuthority() *clockAuthority {
	r.clockMu.Lock()
	defer r.clockMu.Unlock()
	if r.clock == nil {
		r.clock = newClockAuthority(r.Clock)
	}
	return r.clock
}

// setIdentityClock replaces the daemon's clock source and forgets what the old
// one had seen (house style: ReconnectPolicy.withClock). Tests drive the
// boundaries of a validity window, and a snapshot-restore simulation, through it.
func (r *DaemonRunner) setIdentityClock(now func() time.Time) *DaemonRunner {
	r.clockMu.Lock()
	defer r.clockMu.Unlock()
	r.clock = newClockAuthority(now)
	return r
}
