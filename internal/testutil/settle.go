// Package testutil holds test-support helpers shared across the module's
// test suites. Every file here is production-compiled but test-consumed:
// only *_test.go files import this package.
//
// The goroutine settle check implements the project's goroutine-leak policy:
// stdlib NumGoroutine arithmetic behind a bounded retry loop, with a full
// stack dump as the failure witness. External leak-detection libraries are
// declined (the module is stdlib-only); the leak ruling lives in the vault's
// PHASE-WORKFLOW house rulings, not here, because the module carries no spec
// citations.
package testutil

import (
	"fmt"
	"runtime"
	"testing"
	"time"
)

// settlePollInterval is how often the settle wait re-reads the goroutine
// count. It matches the polling cadence the suites already use for bounded
// waits, so a settle that has to wait does so at the same cost as every
// other observation gate in the tree.
const settlePollInterval = 20 * time.Millisecond

// Mark returns the current goroutine count, the baseline for CheckSince.
func Mark() int {
	return runtime.NumGoroutine()
}

// Settle runs action and then waits, in bounded polling fashion, for the
// process's goroutine count to return to the count recorded before action
// ran, plus slack.
//
// The baseline is taken only after the count has quiesced: a goroutine that is
// mid-retirement still counts, so a bare point-in-time read can record an
// inflated baseline, and that goroutine's retirement during the wait below then
// cancels a real surplus and turns a leak green. Quiescing first means the
// baseline carries no retiring goroutine whose drop could mask the leak.
//
// Slack is the honest headroom for unrelated runtime and harness goroutines
// that come and go while tests run; a leaked watcher parked forever does not
// fit under any slack and outlives every bound. Settle returns nil once the
// count is back at or below the ceiling, or an error naming the surplus and
// carrying a full dump of every live goroutine's stack when the bound
// expires, so the leak names itself instead of merely failing a count.
func Settle(bound time.Duration, slack int, action func()) error {
	before := quiesce(bound)
	if action != nil {
		action()
	}
	return settleFrom(before, bound, slack)
}

// quiescePollInterval is how often the quiesce gate re-reads the count while
// it waits for the count to hold steady. Two back-to-back reads can agree while
// a goroutine is still mid-retirement: it exits a moment later and its drop
// then cancels a real surplus inside the settle wait below. Spacing the reads
// and requiring the count to hold for a sustained window means a retiring
// goroutine exits inside the window, the count changes, and the stability
// requirement resets — so the baseline never carries a goroutine whose drop
// could mask the leak.
const quiescePollInterval = 20 * time.Millisecond

// quiesceStableWindow is how long the count must hold unchanged before quiesce
// accepts it as the baseline. It is long enough that a goroutine mid-retirement
// at baseline time completes its exit inside the window and is observed as a
// count change, not folded into the baseline.
const quiesceStableWindow = 3 * quiescePollInterval

// quiesce polls the goroutine count until it holds unchanged for a sustained
// window — no goroutine is mid-retirement — or the bound expires, and returns
// the settled count. It is the observation gate Settle uses before recording
// its baseline.
func quiesce(bound time.Duration) int {
	deadline := time.Now().Add(bound)
	prev := runtime.NumGoroutine()
	stableSince := time.Now()
	for {
		time.Sleep(quiescePollInterval)
		n := runtime.NumGoroutine()
		if n != prev {
			prev = n
			stableSince = time.Now()
		} else if time.Now().After(stableSince.Add(quiesceStableWindow)) {
			return n
		}
		if time.Now().After(deadline) {
			return n
		}
	}
}

// Check is the t-bound form of Settle. A settle failure reports through
// t.Errorf, not t.Fatalf, so the leak names itself while the rest of the
// test's pins still run.
func Check(t *testing.T, bound time.Duration, slack int, action func()) {
	t.Helper()
	if err := Settle(bound, slack, action); err != nil {
		t.Error(err)
	}
}

// CheckSince is the t-bound settle for suites whose work is the body of the
// test rather than one closure: take the baseline with Mark before the work
// and call CheckSince after it, with the same slack and bound.
func CheckSince(t *testing.T, mark int, bound time.Duration, slack int) {
	t.Helper()
	if err := settleFrom(mark, bound, slack); err != nil {
		t.Error(err)
	}
}

// settleFrom polls the goroutine count until it is at or below mark+slack or
// the bound expires. On expiry it returns the surplus together with every
// live goroutine's stack.
func settleFrom(mark int, bound time.Duration, slack int) error {
	ceiling := mark + slack
	deadline := time.Now().Add(bound)
	for {
		n := runtime.NumGoroutine()
		if n <= ceiling {
			return nil
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			size := runtime.Stack(buf, true)
			return fmt.Errorf("goroutines did not settle: %d still live, ceiling %d (baseline %d + slack %d) after %s\n%s",
				n, ceiling, mark, slack, bound, buf[:size])
		}
		time.Sleep(settlePollInterval)
	}
}
