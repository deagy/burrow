// The client-side accounting rows for a refusal the server NAMED by record:
// terminal, zero charge, and — the rule that keeps them separate — an end this
// side could not read stays charged exactly as before (contract §8). These are
// the engine-level pins; the wire-level pairings live in cmd/burrow.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/auth"
)

// refusalEnds are the two named refusals as a client observes them: the auth
// exchange ended on an understood record whose reason names the class.
func refusalEnds() []struct {
	err   error
	state string
} {
	return []struct {
		err   error
		state string
	}{
		{fmtErrWrap(auth.ErrRefusalVersion), "unsupported-version"},
		{fmtErrWrap(auth.ErrRefusalSuite), "refused-suite"},
	}
}

// fmtErrWrap is the shape a client path hands the loop: the auth package's error
// wrapped by the session-establishment call, so errors.Is still reaches the
// sentinel through the chain.
func fmtErrWrap(sentinel error) error {
	return fmt.Errorf("auth: %w", sentinel)
}

// TestReconnectEndNamedRefusalsAreTerminal pins the two named-refusal rows: the
// end names its own state and is terminal, so nothing is scheduled and nothing
// is charged. The bare-close row beside them stays rejected and reconnectable —
// the two rows are never merged, because a refusal the client understood and a
// stream that simply ended are different facts.
func TestReconnectEndNamedRefusalsAreTerminal(t *testing.T) {
	for _, tc := range refusalEnds() {
		state, retry := reconnectEnd(SessionOutcome{Err: tc.err, Stage: StageAuth})
		if state != tc.state {
			t.Errorf("named refusal %v classified %q, want %q", tc.err, state, tc.state)
		}
		if retry {
			t.Errorf("named refusal %v is reconnectable, want terminal", tc.err)
		}
		if !isRefusalState(state) {
			t.Errorf("state %q is not a refusal state", state)
		}
		if !isReconnectState(state) {
			t.Errorf("state %q is missing from the pinned vocabulary", state)
		}
	}

	// The rows beside them: an exchange that died mid-flight on a clean stream
	// end (what a bare close looks like to this side) keeps the rejected row and
	// stays reconnectable.
	for _, sentinel := range []error{io.EOF, io.ErrUnexpectedEOF, io.ErrClosedPipe} {
		state, retry := reconnectEnd(SessionOutcome{Err: sentinel, Stage: StageAuth})
		if state != "rejected" || !retry {
			t.Errorf("bare close %v classified (%q, %v), want (rejected, true)", sentinel, state, retry)
		}
		if isRefusalState(state) {
			t.Errorf("bare close %v inherited a named-refusal state %q", sentinel, state)
		}
	}
}

// TestNamedRefusalChargesNothingAndEndsTheProcess pins the zero-charge rule end
// to end through the loop: an understood refusal names its state on the client's
// state line, ends the process with its own error, and charges no attempt — even
// with a budget that would have allowed several.
func TestNamedRefusalChargesNothingAndEndsTheProcess(t *testing.T) {
	for _, tc := range refusalEnds() {
		var log bytes.Buffer
		loop := NewReconnectLoop(context.Background(), NewReconnectPolicy(3, &log), "bob", &log)
		retErr, retry := loop.AfterSession(SessionOutcome{Err: tc.err, Stage: StageAuth})
		if !errors.Is(retErr, tc.err) {
			t.Errorf("named refusal %v returned %v, want the session's own error", tc.err, retErr)
		}
		if retry {
			t.Errorf("named refusal %v scheduled another session, want the process ended", tc.err)
		}
		if got := loop.RP.failures(); got != 0 {
			t.Errorf("named refusal %v charged %d attempts, want 0", tc.err, got)
		}
		out := log.String()
		want := "client=bob state=" + tc.state + " err="
		if !strings.Contains(out, want) {
			t.Errorf("log =\n%s\nwant a state line starting %q", out, want)
		}
		if strings.Count(out, "client=bob state=") != 1 {
			t.Errorf("log =\n%s\nwant exactly one state line", out)
		}
		if strings.Contains(out, "reconnect attempt=") || strings.Contains(out, "reconnect exhausted") {
			t.Errorf("named refusal %v wrote a budget line: %s", tc.err, out)
		}
	}
}

// TestNamedRefusalWithEngineOffWritesNothing pins the no-engine-by-default hinge
// for the new rows: a client built with the default still writes no line, and
// its own error stands unchanged.
func TestNamedRefusalWithEngineOffWritesNothing(t *testing.T) {
	ends := refusalEnds()
	var log bytes.Buffer
	loop := NewReconnectLoop(context.Background(), NewReconnectPolicy(0, &log), "bob", &log)
	retErr, retry := loop.AfterSession(SessionOutcome{Err: ends[1].err, Stage: StageAuth})
	if !errors.Is(retErr, ends[1].err) {
		t.Errorf("engine off returned %v, want the session's own error", retErr)
	}
	if retry {
		t.Error("engine off scheduled another session, want none")
	}
	if log.Len() != 0 {
		t.Errorf("engine off wrote %q, want no line", log.String())
	}
}

// TestGenericEOFStillChargesTheBudget is the never-merged pin from the other
// side: an end this side could NOT read — a bare close, an EOF mid-exchange —
// keeps the existing rejected classification and stays charged, so a real
// network fault never becomes free by inheriting the refusal rule. The run ends
// when the budget is spent, exactly as before.
func TestGenericEOFStillChargesTheBudget(t *testing.T) {
	var log bytes.Buffer
	loop := NewReconnectLoop(context.Background(), NewReconnectPolicy(2, &log), "bob", &log)
	for i := 0; i < 2; i++ {
		retErr, retry := loop.AfterSession(SessionOutcome{Err: io.ErrUnexpectedEOF, Stage: StageAuth})
		if retry != true {
			t.Fatalf("attempt %d: retry = false, want another session (budget left)", i)
		}
		if retErr != nil {
			t.Fatalf("attempt %d returned %v, want nil while reconnecting", i, retErr)
		}
	}
	retErr, retry := loop.AfterSession(SessionOutcome{Err: io.ErrUnexpectedEOF, Stage: StageAuth})
	if retry {
		t.Error("budget spent but another session was scheduled")
	}
	if !errors.Is(retErr, io.ErrUnexpectedEOF) {
		t.Errorf("exhausted returned %v, want the session's own error", retErr)
	}
	if got := loop.RP.failures(); got != 2 {
		t.Errorf("charged %d attempts, want 2 (the budget)", got)
	}
	out := log.String()
	if !strings.Contains(out, "reconnect exhausted attempts=2 last=rejected") {
		t.Errorf("log =\n%s\nwant the exhaustion line naming rejected", out)
	}
	if strings.Count(out, "client=bob state=rejected err=") != 3 {
		t.Errorf("log =\n%s\nwant one rejection state line per refused session (3)", out)
	}
	if strings.Contains(out, "unsupported-version") || strings.Contains(out, "refused-suite") {
		t.Errorf("log =\n%s\na generic EOF inherited a named-refusal state", out)
	}
}

// TestReconnectEndUnderstoodRefusalBeyondNames pins the row for an understood
// refusal record whose reason this build cannot NAME: the client read and
// understood the record (that is what makes it an ErrPeerRefusal), so the end
// is terminal and charges nothing exactly like the two named rows — a fresh
// session is told the same thing by the same server. The bare-close row beside
// it stays charged "rejected": the never-merged distinction holds, and the two
// known reasons are unchanged.
func TestReconnectEndUnderstoodRefusalBeyondNames(t *testing.T) {
	end := fmtErrWrap(&auth.PeerRefusal{Reason: "identity revoked", Class: auth.ErrPeerRefusal})
	state, retry := reconnectEnd(SessionOutcome{Err: end, Stage: StageAuth})
	if state != "refused" {
		t.Errorf("understood unnamed refusal classified %q, want %q", state, "refused")
	}
	if retry {
		t.Error("understood unnamed refusal is reconnectable, want terminal")
	}
	if !isRefusalState(state) {
		t.Errorf("state %q is not a refusal state", state)
	}
	if !isReconnectState(state) {
		t.Errorf("state %q is missing from the pinned vocabulary", state)
	}

	// End to end through the loop: a budget that would allow several attempts,
	// and the process still ends on its own error with nothing charged.
	var log bytes.Buffer
	loop := NewReconnectLoop(context.Background(), NewReconnectPolicy(3, &log), "bob", &log)
	retErr, retry := loop.AfterSession(SessionOutcome{Err: end, Stage: StageAuth})
	if !errors.Is(retErr, end) {
		t.Errorf("unnamed refusal returned %v, want the session's own error", retErr)
	}
	if retry {
		t.Error("unnamed refusal scheduled another session, want the process ended")
	}
	if got := loop.RP.failures(); got != 0 {
		t.Errorf("unnamed refusal charged %d attempts, want 0", got)
	}
	out := log.String()
	if !strings.Contains(out, "client=bob state=refused err=") {
		t.Errorf("log =\n%s\nwant a state line starting %q", out, "client=bob state=refused err=")
	}
	if strings.Count(out, "client=bob state=") != 1 {
		t.Errorf("log =\n%s\nwant exactly one state line", out)
	}
	if strings.Contains(out, "reconnect attempt=") || strings.Contains(out, "reconnect exhausted") {
		t.Errorf("unnamed refusal wrote a budget line: %s", out)
	}

	// The negative side of the distinction: a bare close — an end this side
	// could not read — never inherits the refusal row and stays charged.
	for _, sentinel := range []error{io.EOF, io.ErrUnexpectedEOF} {
		state, retry := reconnectEnd(SessionOutcome{Err: sentinel, Stage: StageAuth})
		if state != "rejected" || !retry {
			t.Errorf("bare close %v classified (%q, %v), want (rejected, true)", sentinel, state, retry)
		}
		if isRefusalState(state) {
			t.Errorf("bare close %v inherited a refusal state %q", sentinel, state)
		}
	}

	// The two known reasons are unchanged by the new row.
	for _, tc := range refusalEnds() {
		state, retry := reconnectEnd(SessionOutcome{Err: tc.err, Stage: StageAuth})
		if state != tc.state || retry {
			t.Errorf("named refusal %v classified (%q, %v), want (%q, false)", tc.err, state, retry, tc.state)
		}
	}
}

// TestReconnectEndSuiteEchoDeathStaysCharged pins the echo-death row: the
// server's answer contradicted the declared suite (a pre-v4 daemon's
// cleartext reply reads as exactly this echo) so no refusal record was ever
// read — this is an unreadable answer, not an understood refusal. It stays
// the charged "rejected" beside a bare close and never inherits a zero-charge
// refusal state. A plain protocol violation with no echo sentinel keeps its
// own connect-failed row: the two boundaries do not blur.
func TestReconnectEndSuiteEchoDeathStaysCharged(t *testing.T) {
	echo := fmt.Errorf("auth: %w: echo prose that pins no words: %w", auth.ErrProtocol, auth.ErrSuiteEcho)
	state, retry := reconnectEnd(SessionOutcome{Err: echo, Stage: StageAuth})
	if state != "rejected" || !retry {
		t.Errorf("echo death classified (%q, %v), want (rejected, true)", state, retry)
	}
	if isRefusalState(state) {
		t.Errorf("echo death inherited refusal state %q", state)
	}

	plain := fmt.Errorf("auth: %w: some other protocol prose", auth.ErrProtocol)
	state, retry = reconnectEnd(SessionOutcome{Err: plain, Stage: StageAuth})
	if state != "connect-failed" || !retry {
		t.Errorf("plain protocol violation classified (%q, %v), want (connect-failed, true)", state, retry)
	}
}
