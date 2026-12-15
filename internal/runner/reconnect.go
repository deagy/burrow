package runner

// reconnect.go is the bounded-reconnect engine: the attempt schedule
// (delay = min(1s × 2^(k-1), 30s), full jitter from crypto/rand), the
// survival reset that clears the consecutive-failure counter once a session has
// been active for at least 600 s, and the three pinned log lines.
//
// The engine is deliberately pure: it owns the schedule, the counter, and the
// lines, and nothing else. It does not dial, does not tear anything down, and
// does not decide the exit status — it answers "how long do I wait, is the
// budget spent" and renders what happened, so the session loop that consults it
// (the session loop, wiring lane) keeps ownership of the transport, the teardown,
// and the honest exit.
//
// The two seams — the jitter drawer and the clock — exist so the schedule and
// the 600 s reset are testable without sleeping or waiting: tests inject a
// deterministic drawer and a stepped clock. Production draws jitter
// from crypto/rand, per the spec.
//
// Usage sketch for the wiring lane:
//
//	rp := newReconnectPolicy(shared.Reconnect, stderr) // 0 => disabled
//	for {
//		err, rec := runOneSession(ctx, ...)            // dial + auth + handshake + pumps
//		if terminal(err) { rp.sessionEnded(); return classify(err) } // trigger table:
//		//   clean EOF / signal / local error / ErrServerIdentity all return here
//		if rp.sessionEnded() { /* 600 s survival: counter cleared */ }
//		state := endState(err)                         // rekey-failed, truncated, …
//		delay, attempt, ok := rp.nextBackoff(state)    // logs "reconnect attempt=k/n in=…s reason=…"
//		if !ok {                                       // budget spent
//			rp.logExhausted(state)                     // logs "reconnect exhausted attempts=n last=…"
//			return classify(err)                       // exit 1 with the last reason
//		}
//		if err := wait(ctx, delay); err != nil {       // timer bounded by ctx.Done()
//			return nil                                 // signal during backoff: exit 0, no attempt charged
//		}
//		err, rec = runOneSession(ctx, ...)             // full fresh session, new netinfo record
//		if err != nil { continue }                     // charges the next attempt
//		rp.markActive()                                // session reached state=active
//		rp.logOK(attempt, sessionID, rec.TunIP, rec.tun6) // logs "reconnect ok attempt=k/n session=… ip=… ip6=…"
//	}
//
// With --reconnect 0 — the default — enabled() is false and the engine is never
// consulted: the client paths behave byte-identically to every run without
// the feature.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
)

const (
	// reconnectBackoffBase is the k=1 cap the exponential schedule starts from,
	// and reconnectBackoffCeiling is the cap it saturates at
	// (delay = min(1s × 2^(k-1), 30s)).
	reconnectBackoffBase    = time.Second
	reconnectBackoffCeiling = 30 * time.Second
	// reconnectSurvival is how long a session must stay active before it clears
	// the consecutive-failure counter (ruled at 10
	// minutes): n bounds consecutive attempts, not the process lifetime.
	reconnectSurvival = 600 * time.Second
)

// The pinned refusal messages. They are named constants so the
// CLI tests pin them verbatim instead of restating them.
const (
	// ReconnectAuthRequiredMsg is --reconnect on a stdio path that has no
	// authenticated session to reconnect.
	ReconnectAuthRequiredMsg = "burrow: --reconnect requires an authenticated session"
	// ReconnectClientOnlyMsg is --reconnect on the listening side (serve, or an
	// up server conf): the listener never reconnects, it is reconnected to.
	ReconnectClientOnlyMsg = "burrow: --reconnect requires a client role (dial with auth, or up with a [Server] conf)"
	// reconnectConflictFmt is the flag-vs-conf disagreement refusal: the flag
	// and [Tunnel] Reconnect must be equal, or only one of them present.
	reconnectConflictFmt = "burrow: --reconnect %d conflicts with [Tunnel] Reconnect %d in %s"
)

// reconnectStates are the reason values the pinned lines accept: the existing
// client-side state vocabulary, plus the values the engine itself names —
// connect-failed for dial-level failures, device-failure for this side's packet
// device dying under a live session, and local-failure for an established
// session that broke here rather than being truncated by the peer (the pinned
// line set). Exported as a table so a test can pin the whole set.
//
// The last three are the refusals the server NAMED rather than the ones this side
// inferred: unsupported-version and refused-suite are written when the client
// read a refusal record and recognised its reason, and refused when the record
// was understood but its reason is from beyond this build's names — which is the
// whole difference between a turn-away that costs a reconnect and one that costs
// nothing (contract §8). A close this side could not read stays "rejected".
//
// The final entry, sa-expired, is the kernel SA lifetime/expiry failure class:
// a session that ended because its ESP state expired and reprogramming could
// not rescue it (the local hard-expiry timer + GETSA reconcile found the SA
// gone and no epoch arrived within the rescue bound). It is reconnectable like
// the rest of this vocabulary — never a refusal — and is named here so the
// reconnect engine charges and retries it instead of dropping it unnamed.
//
// The last entry, esp-path-dead, is the kernel ESP data-path liveness failure
// class: a session that ended because the in-band inner-address echo probe
// declared the data path dead (three consecutive misses — esp_path.go). TCP
// control-channel liveness says nothing about the ESP path, so this class names
// the data plane dying while the control channel stayed healthy. It is
// reconnectable like the rest of this vocabulary — never a refusal — and is
// named here so the reconnect engine charges and retries it.
var reconnectStates = []string{
	"rekey-failed",
	"liveness-timeout",
	"truncated",
	"connect-failed",
	"device-failure",
	"local-failure",
	"rejected",
	"evicted",
	"unsupported-version",
	"refused-suite",
	"refused",
	"sa-expired",
	"esp-path-dead",
}

// refusalStates are the named-refusal states, and the set is what the
// zero-charge rule is keyed on: all three are terminal, so none ever reaches
// the budget path. Kept separate from reconnectStates because the rest of that
// vocabulary is reconnectable — a state named here must never be retried.
var refusalStates = []string{"unsupported-version", "refused-suite", "refused"}

// isRefusalState reports whether a classified end is a refusal this client read
// and named — the ends that charge nothing and end the process.
func isRefusalState(state string) bool {
	for _, s := range refusalStates {
		if s == state {
			return true
		}
	}
	return false
}

// IsTerminalRefusal reports whether err is the one refusal this build treats as
// final for the identity rather than merely terminal for the session: the
// server refused it with the revoked-identity reason in a record the client
// read. The peer was told why, and unlike a suite or version refusal — where
// the client could ask again differently — no retry, reload, or fresh session
// changes the answer for a revoked identity. That difference is what the
// process exit code has to carry, so a supervisor can leave the client down
// instead of cycling it.
//
// The match is on the record's reason text, which the wire contract freezes
// (PRDs/pq-wire-contract-2026-12-09.md §8) and the daemon writes from the same
// constant in this package. It is not a substring test and not prose guesswork:
// any other understood reason — including one from a newer daemon — keeps the
// classification it has today.
func IsTerminalRefusal(err error) bool {
	var refusal *auth.PeerRefusal
	if !errors.As(err, &refusal) {
		return false
	}
	return refusal.Reason == identityRevokedRefusalText
}

// reconnectFlag is one observation of the --reconnect flag: the value and
// whether the flag was given at all. The "given at all" half is what the
// authenticated-role rule and the flag-vs-conf reconciliation need, because the
// value 0 is both the default and a meaningful explicit "off".
type ReconnectFlag struct {
	Budget int
	Set    bool
}

// validate enforces the reconnect rules before any network I/O: the 0..1000
// bound always applies to a value that was given, an unset flag is accepted on
// any path (it is today's behavior), a set flag needs a client role, and on a
// client it needs an authenticated session. role is the runTunnel mode.
func (r ReconnectFlag) Validate(role string, auth bool) error {
	if r.Budget < 0 || r.Budget > reconnectBudgetMax {
		return fmt.Errorf("burrow: --reconnect must be 0..%d, got %d", reconnectBudgetMax, r.Budget)
	}
	if !r.Set {
		return nil
	}
	if role == "serve" {
		return errors.New(ReconnectClientOnlyMsg)
	}
	if !auth {
		return errors.New(ReconnectAuthRequiredMsg)
	}
	return nil
}

// resolveUp reconciles the --reconnect flag with a client conf's
// [Tunnel] Reconnect key into shared: conf-path-only,
// flag-path-only, or both equal. A disagreement is fatal before the dial, the
// same fail-closed stance the conf's Address override takes against the
// server-assigned address. The conf's own value is already bound-checked by the
// parser; the flag's is checked here.
func (r ReconnectFlag) ResolveUp(path string, shared *conf.Tunnel) error {
	if err := r.Validate("dial", true); err != nil {
		return err
	}
	if !r.Set {
		return nil
	}
	if shared.ReconnectSet && shared.Reconnect != r.Budget {
		return fmt.Errorf(reconnectConflictFmt, r.Budget, shared.Reconnect, path)
	}
	shared.Reconnect = r.Budget
	shared.ReconnectSet = true
	return nil
}

// reconnectPolicy is the bounded-reconnect engine: a budget of n consecutive
// failed attempts, the counter of failures since the last session that cleared
// it, and the log stream the pinned lines go to.
//
// It is not safe for concurrent use: one session loop owns one policy, exactly
// like the client lifecycle it sits beside.
type ReconnectPolicy struct {
	budget int
	Log    io.Writer

	// jitter draws the full-jitter delay in [0, max]. Injected by tests for a
	// deterministic schedule; production uses cryptoJitter.
	jitter func(max time.Duration) time.Duration
	// now is the clock seam the survival reset reads.
	now func() time.Time

	// attempts counts consecutive failed attempts since the last reset.
	attempts int
	// activeSince is when the current session reached the active state, and is
	// zero before that or between sessions. Only a session that got here can
	// clear the counter: a failed reconnect attempt never counts as survival.
	activeSince time.Time
}

// newReconnectPolicy builds the engine for a budget of n (0 = disabled)
// writing its lines to log.
func NewReconnectPolicy(n int, log io.Writer) *ReconnectPolicy {
	return &ReconnectPolicy{budget: n, Log: log, jitter: cryptoJitter, now: time.Now}
}

// withJitter replaces the jitter drawer (test seam) and returns the policy.
func (p *ReconnectPolicy) withJitter(f func(max time.Duration) time.Duration) *ReconnectPolicy {
	if f != nil {
		p.jitter = f
	}
	return p
}

// withClock replaces the clock (test seam) and returns the policy.
func (p *ReconnectPolicy) withClock(f func() time.Time) *ReconnectPolicy {
	if f != nil {
		p.now = f
	}
	return p
}

// enabled reports whether a reconnect budget was asked for. A disabled engine
// is consulted nowhere: --reconnect 0 reproduces today's behavior exactly.
func (p *ReconnectPolicy) Enabled() bool { return p != nil && p.budget > 0 }

// failures reports the consecutive failed attempts charged so far (a test and
// log-verbosity seam for the wiring lane).
func (p *ReconnectPolicy) failures() int {
	if p == nil {
		return 0
	}
	return p.attempts
}

// reconnectCap is the un-jittered delay cap for attempt k:
// min(1s × 2^(k-1), 30s). The loop stops at the ceiling, so it never shifts far
// enough to overflow no matter how large k grows.
func reconnectCap(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := reconnectBackoffBase
	for i := 1; i < attempt; i++ {
		d *= 2
		if d >= reconnectBackoffCeiling {
			return reconnectBackoffCeiling
		}
	}
	return d
}

// cryptoJitter is the production full-jitter drawer: a uniform draw in
// [0, max] from crypto/rand, at millisecond resolution (the resolution the
// pinned line renders, so no jitter is hidden below the printed precision). A
// failing crypto/rand read degrades to the un-jittered cap — the most
// conservative delay — rather than to 0, which would turn a failing backoff
// into a hammering one.
func cryptoJitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	ms := int64(max / time.Millisecond)
	n, err := rand.Int(rand.Reader, big.NewInt(ms+1))
	if err != nil {
		return max
	}
	return time.Duration(n.Int64()) * time.Millisecond
}

// nextBackoff charges the next attempt against the budget and renders the
// pinned attempt line. ok=false means the budget is already spent (the caller
// then logs the exhausted line and exits 1 with its last failure); attempt is
// then budget+1, the attempt that will not be made.
func (p *ReconnectPolicy) nextBackoff(state string) (delay time.Duration, attempt int, ok bool) {
	if !p.Enabled() {
		return 0, 0, false
	}
	attempt = p.attempts + 1
	if attempt > p.budget {
		return 0, attempt, false
	}
	p.attempts = attempt

	max := reconnectCap(attempt)
	delay = p.jitter(max)
	if delay < 0 {
		delay = 0
	}
	if delay > max {
		// A drawer that overshoots its bound must not outrun the spec cap.
		delay = max
	}
	delay = delay.Truncate(time.Millisecond)

	_, _ = fmt.Fprintf(p.Log, "reconnect attempt=%d/%d in=%s reason=%s\n",
		attempt, p.budget, formatReconnectDelay(delay), state)
	return delay, attempt, true
}

// logOK renders the pinned success line for a reconnect that established
// session sessionID and consumed a fresh netinfo record (ip/ip6 are that
// record's addresses; an absent v6 renders none, exactly like the netinfo
// line's own convention).
func (p *ReconnectPolicy) logOK(attempt int, sessionID string, ip, ip6 netip.Addr) {
	if !p.Enabled() || p.Log == nil {
		return
	}
	_, _ = fmt.Fprintf(p.Log, "reconnect ok attempt=%d/%d session=%s ip=%s ip6=%s\n",
		attempt, p.budget, sessionID, reconnectIPField(ip), reconnectIPField(ip6))
}

// logExhausted renders the pinned exhaustion line for a last failure of the
// given state. The caller owns the exit: n consecutive attempts failed, so the
// process exits 1 carrying that last failure, same shape as today's terminal
// failure.
func (p *ReconnectPolicy) logExhausted(state string) {
	if !p.Enabled() || p.Log == nil {
		return
	}
	_, _ = fmt.Fprintf(p.Log, "reconnect exhausted attempts=%d last=%s\n", p.budget, state)
}

// markActive records that the current session reached the active state, which
// starts the 600 s survival window. It is idempotent within a session: a
// repeated call keeps the original window.
func (p *ReconnectPolicy) markActive() {
	if p == nil || !p.activeSince.IsZero() {
		return
	}
	p.activeSince = p.now()
}

// sessionEnded closes the survival window for the session that just ended and
// reports whether it cleared the consecutive-failure counter. Only a session
// that reached the active state and stayed there for at least 600 s clears it
// (the survival rule); a shorter session, or one that never got to active, leaves the
// counter alone so a blip loop still burns its budget.
func (p *ReconnectPolicy) sessionEnded() (reset bool) {
	if p == nil {
		return false
	}
	start := p.activeSince
	p.activeSince = time.Time{}
	if start.IsZero() || p.now().Before(start.Add(reconnectSurvival)) {
		return false
	}
	p.attempts = 0
	return true
}

// formatReconnectDelay renders a delay for the pinned in=<delay>s field:
// seconds with millisecond precision, trailing zeros trimmed, so the line
// reads in=1s, in=0.5s, in=30s.
func formatReconnectDelay(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	return strconv.FormatFloat(float64(d.Milliseconds())/1000, 'f', -1, 64) + "s"
}

// reconnectIPField renders one address field of the pinned ok line: the
// address, or none when it is absent (a v4-only assignment).
func reconnectIPField(a netip.Addr) string {
	if !a.IsValid() {
		return "none"
	}
	return a.String()
}

// ---------------------------------------------------------------------------
// Session-loop wiring.
//
// Everything above is the engine: schedule, counter, lines. Everything below is
// the trigger table and the loop shape the authenticated client paths drive it
// with, so the table is enforced in exactly one place. The engine still owns no
// transport and decides no exit status; reconnectLoop only answers "is this end
// terminal, and if not what does the next attempt look like", and the client
// path keeps running its own dial, teardown, and honest exit.
// ---------------------------------------------------------------------------

// sessionStage names where in one session's establishment it ended, which is
// what separates a local refusal (terminal) from a transport failure the trigger
// table sends to a reconnect. The session body RECORDS the stage as
// it walks its own steps rather than the loop deriving it from error text, so
// every pre-existing message stays byte-identical when --reconnect is off —
// re-wording an error to make it classifiable would have broken the exit/log
// pins the no-engine-by-default contract exists to protect.
type sessionStage int

const (
	// stageLocal is a config/validation failure before the socket opens, or a
	// conf-vs-record disagreement, or a device/command/hook failure: an
	// operator fix is required, so it is terminal (exit 1, zero attempts).
	StageLocal sessionStage = iota
	// stageDial is the raw dial or the tunnel handshake: connect-failed.
	StageDial
	// stageAuth is the v2 exchange: a pinned-identity mismatch is terminal,
	// anything else the server did to the exchange burns an attempt.
	StageAuth
	// stageRecord is the network-info record read/decode: connect-failed.
	StageRecord
	// stageSession is an established session that then ended: the lifecycle
	// reason, a truncation, or a transport error decides the state.
	StageSession
)

// errStdoutWrite marks a failure of the process's own stdout as a local,
// unrepairable end: the consumer is gone for the rest of the process's life,
// retrying cannot bring it back. It is wrapped around raw stdout write errors
// at the producer (the io.Copy(stdout, …) sites) so the terminal row below can
// match only a wrapped stdout failure — a transport EPIPE must not end the
// reconnect budget, because the message that brought the decision up is carried
// by the session's own classification.
var errStdoutWrite = errors.New("burrow: stdout write failed")

// wrapStdoutCopyErr marks a raw io.Copy(stdout, …) error with errStdoutWrite.
func WrapStdoutCopyErr(err error) error {
	if err == nil || errors.Is(err, io.EOF) {
		return err
	}
	// A tunnel-side error keeps its classification: only a failure of the
	// stdout writer itself (broken pipe to the consumer) is marked.
	if errors.Is(err, tunnel.ErrTruncated) || errors.Is(err, tunnel.ErrTransportClosed) ||
		errors.Is(err, tunnel.ErrKeyExhausted) || errors.Is(err, tunnel.ErrProtocol) {
		return err
	}
	return fmt.Errorf("%w: %v", errStdoutWrite, err)
}

// sessionOutcome is one session's end, in the terms the trigger table reads. The
// three authenticated client paths build one per session; err is exactly the
// error that path returns today, so a disabled engine returns it unchanged.
type SessionOutcome struct {
	// err is the session's end error: nil for a clean end (an authenticated EOF
	// frame, or our own teardown), non-nil for every failure end.
	Err error
	// reason is the client lifecycle's own recorded end reason
	// (clientLifecycle.Reason): "rekey-failed", "liveness-timeout", empty when
	// the lifecycle did not end the session.
	Reason string
	// signal reports the caller's (process) context was cancelled — an operator
	// SIGINT/SIGTERM. A lifecycle death cancels only the session context, so it
	// never sets this.
	Signal bool
	// stage is where the session ended.
	Stage sessionStage
	// QKDDegraded reports a client session that ran plain because its QKD
	// source degraded: the conf's explicit degrade answer let a missing or
	// unreadable key file drop the QKD demand instead of refusing the dial,
	// and the session established without the demand bit. The fact is
	// recorded here — a named field on the runner, for the later status
	// landing — and nothing renders it yet. False on every session that did
	// not take the degrade path.
	QKDDegraded bool
}

// isReconnectState reports whether a recorded lifecycle reason is a state the
// pinned vocabulary accepts. The check is what keeps an unknown future reason
// terminal instead of silently inventing a reason= value the log contract does
// not carry.
func isReconnectState(state string) bool {
	for _, s := range reconnectStates {
		if s == state {
			return true
		}
	}
	return false
}

// reconnectEnd applies the trigger table to one session end. It
// returns the pinned <state> name and whether the end is reconnectable;
// retry=false is terminal, and the caller exits with o.Err (nil ⇒ exit 0).
func reconnectEnd(o SessionOutcome) (state string, retry bool) {
	// Row: operator signal ⇒ exit 0. The reconnect contract is explicit that a
	// reconnect-enabled process exits 0 exactly when the last session ended
	// clean or a signal stopped it, so a signal outranks a failure recorded in
	// the same end: the operator asked for this process to stop, and the budget
	// is not the reason it did.
	if o.Signal {
		return "", false
	}
	// Row: clean authenticated EOF (the server closed the session) ⇒ exit 0. A
	// clean close is an instruction, not a failure.
	if o.Err == nil {
		return "", false
	}
	// Row: local config/validation error ⇒ exit 1. Retrying a bad identity file,
	// a conf address the server did not assign, or a refused ip command cannot
	// produce a different answer.
	if o.Stage == StageLocal {
		return "", false
	}
	// Rows: state=rekey-failed and state=liveness-timeout. These are ends the
	// client's own lifecycle recorded and reported; recovery is a fresh session
	// (ruled: no in-session rekey retry).
	if o.Reason != "" {
		if !isReconnectState(o.Reason) {
			return "", false
		}
		return o.Reason, true
	}
	// Rows: a refusal the server NAMED by record (contract §8). The client read
	// the record and its reason, so the server's answer is known and retrying
	// cannot change it: terminal, and nothing charged. These rows come first
	// because the same end could otherwise be read as an exchange that died
	// mid-flight (StageAuth + EOF) — a bare close, which stays charged. A record
	// that this build could not read keeps that reading instead of inheriting
	// zero-charge by silence.
	if errors.Is(o.Err, auth.ErrRefusalVersion) {
		return "unsupported-version", false
	}
	if errors.Is(o.Err, auth.ErrRefusalSuite) {
		return "refused-suite", false
	}
	// Row: an understood refusal record whose reason this build cannot NAME —
	// a reason from a newer build riding the same framing. The client read and
	// understood the record (that is what makes it an ErrPeerRefusal at all),
	// so the server's answer is known and retrying cannot change it: terminal,
	// nothing charged, exactly like the two named rows above. Only the named
	// classes carry their own state; this row names the understood end itself.
	// A record this build could NOT read never matches the sentinel — a bare
	// close stays charged below, which is the whole point of the distinction.
	if errors.Is(o.Err, auth.ErrPeerRefusal) {
		return "refused", false
	}
	// Row: the server's echo contradicted the suite this client declared —
	// a suite id never declared (a pre-v4 daemon's cleartext answer is read
	// as exactly this echo) or a silently cleared demanded chaining bit.
	// The no-negotiation rule ends the exchange there, and no refusal record
	// was read: this is the same event as a close this side could not read,
	// so it stays a charged "rejected" and never inherits the named
	// refusals' zero charge.
	if errors.Is(o.Err, auth.ErrSuiteEcho) {
		return "rejected", true
	}
	// Row: pinned server identity mismatch ⇒ terminal, fail closed.
	// Row: auth rejected by the server ⇒ burns an attempt, logs the refusal.
	// Both ride the ErrServerIdentity sentinel (auth's proof errors are one
	// family); the two transient shapes are separated by their own sentinels,
	// not by prose, so a wording change cannot silently reclassify them.
	if errors.Is(o.Err, auth.ErrServerIdentity) {
		switch {
		case errors.Is(o.Err, auth.ErrProofRefused):
			return "rejected", true
		case errors.Is(o.Err, auth.ErrProofTruncated):
			return "connect-failed", true
		default:
			return "", false
		}
	}
	// Row: truncated end (state=truncated) / transport error ⇒ yes. The
	// classifier's truncation sentinel is the peer-died-without-an-EOF-frame
	// shape, checked before any transport-error fallback exactly as the
	// classifier itself orders them.
	if errors.Is(o.Err, tunnel.ErrTruncated) {
		return "truncated", true
	}
	// The exchange dying mid-flight on a clean stream end is the server hanging
	// up on us: a refusal, per the row above. Other exchange failures (a deadline
	// or a protocol error) are dial-level transport failures.
	if o.Stage == StageAuth {
		if errors.Is(o.Err, io.EOF) || errors.Is(o.Err, io.ErrUnexpectedEOF) || errors.Is(o.Err, io.ErrClosedPipe) {
			return "rejected", true
		}
		return "connect-failed", true
	}
	// Rows: dial-timeout / connection refused (including the FIRST dial, so an
	// `up` started before its server works), a failed tunnel handshake, and a
	// record that never arrived or did not decode.
	if o.Stage == StageDial || o.Stage == StageRecord {
		return "connect-failed", true
	}
	// Row: this side's own packet device died while the session lived (its read
	// ended on its own, or the kernel took the interface away). It is not the
	// peer's doing, so calling it truncated pointed the operator at the wrong
	// machine; it is reconnectable because the interface a different process
	// owns can come back between attempts, and each attempt opens its own device.
	if errors.Is(o.Err, packet.ErrDeviceFailure) {
		return "device-failure", true
	}
	// Row: a local end this process cannot repair by reconnecting. A
	// sentinel-wrapped stdout write failure is the shape of it — the consumer
	// is gone for the rest of the process's life, and retrying would burn the
	// whole budget to fail the same way. Terminal, carrying the whole message
	// that names which end failed. A transport EPIPE in the chain is NOT this
	// row: it classifies as truncated (or local-failure), never terminal.
	if errors.Is(o.Err, errStdoutWrite) {
		return "", false
	}
	// Row: an established session that broke on this side without the transport
	// being truncated — the frame stream desynchronized, a downlink write that
	// failed for a reason other than the transport dying. The session is over,
	// but nothing about the local ends or the server says a fresh session fails
	// the same way, so it reconnects. It is NOT truncated: naming it that told
	// the operator the server died when the stream broke here.
	return "local-failure", true
}

// reconnectWait waits for d with the caller's context as its bound: a signal
// during the backoff interrupts the wait immediately and the process exits 0
// (a signal during backoff is a clean local close). The engine never sleeps — this is the only wait in the loop, and
// it holds no lock and charges nothing, so an interrupted wait costs no attempt.
func reconnectWait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// reconnectLoop is the per-process driver of the engine for one authenticated
// client path: the trigger table, the ctx-bounded wait, and the attempt the
// pending reconnect will report when its session reaches the active state.
//
// One loop instance belongs to one client process, exactly like the policy it
// wraps, and is not safe for concurrent use.
type ReconnectLoop struct {
	Ctx context.Context
	RP  *ReconnectPolicy
	// clientID names the refusal line. A path with no client identity passes "",
	// and then no refusal line is written (the same rule the classifier's
	// standalone client= line follows).
	clientID string
	// log is where the refusal line goes (the same stream the engine writes to).
	Log io.Writer

	// attempt is the attempt number granted by the last nextBackoff whose
	// session has not reported itself active yet, and 0 when no reconnect is
	// outstanding — so the very first session of a run never logs an ok line.
	attempt int
	// sessionID is the id the pending reconnect's ok line will carry. Fresh per
	// attempt, random, and carrying no key material (NewSessionID).
	sessionID string
}

// newReconnectLoop builds the driver for one policy. A disabled policy is fine:
// the loop then runs exactly one session and returns its error.
func NewReconnectLoop(ctx context.Context, rp *ReconnectPolicy, clientID string, log io.Writer) *ReconnectLoop {
	return &ReconnectLoop{Ctx: ctx, RP: rp, clientID: clientID, Log: log}
}

// active is the session body's report that the session reached the active state
// — handshake done, network-info record consumed, planes running. It starts the
// 600 s survival window and, when this session is the result of a reconnect,
// writes the pinned ok line naming the attempt it satisfied and the addresses
// from the record it just consumed (never one kept from the previous session).
func (l *ReconnectLoop) Active(rec NetinfoRecord) {
	l.RP.markActive()
	if l.attempt == 0 {
		return
	}
	l.RP.logOK(l.attempt, l.sessionID, rec.TunIP, rec.Tun6)
	l.attempt = 0
}

// afterSession closes one session against the trigger table and either ends the
// process or schedules the next attempt. Its error is what the caller returns as
// the process result — today's error, unchanged, whenever the end is terminal or
// the engine is off. retry=true means the caller must run one more full
// session.
func (l *ReconnectLoop) AfterSession(o SessionOutcome) (retErr error, retry bool) {
	// The engine's own contract: the survival window closes before the next
	// delay is computed, so a session that lived long enough clears the counter
	// the schedule is read from.
	l.RP.sessionEnded()

	state, reconnectable := reconnectEnd(o)
	// With the engine off — the default — nothing below runs: one session, its
	// own error, no new line. This is the no-engine-by-default hinge.
	if !reconnectable || !l.RP.Enabled() {
		// A named refusal is terminal, so it never reaches the attempt line or
		// the refused-attempt line below — and the reason the server wrote is
		// still the operator's whole diagnosis for a client that will never be
		// admitted. It rides the same state-line shape and the same engine gate:
		// with the engine off this process writes no new line at all.
		if l.RP.Enabled() && isRefusalState(state) && l.clientID != "" && l.Log != nil {
			_, _ = fmt.Fprintf(l.Log, "client=%s state=%s err=%s\n", l.clientID, state, flatErr(o.Err))
		}
		// The signal row of the engine contract, applied where it was only
		// documented before: with the engine on, a signal stops the process
		// with exit 0 even when the cancellation interrupted a redial attempt
		// mid-flight and left a failed command (a canceled `ip route get`
		// re-pinning the endpoint is the observed shape) as this end's error.
		// A signal outranks a failure recorded in the same end. Without the
		// engine the session's own error still stands, unchanged.
		if o.Signal && l.RP.Enabled() {
			// A signal that lands with a genuine session error recorded alongside
			// it must not swallow that error silently: the one line names it and
			// the process still exits 0 on the sanctioned signal row. Signal-only
			// stays byte-identical (no line), and an error-only end never reaches
			// this branch.
			if o.Err != nil {
				_, _ = fmt.Fprintf(l.Log, "up: stopped by signal; last session error: %s\n", flatErr(o.Err))
			}
			return nil, false
		}
		return o.Err, false
	}

	// The refusal the server gave is the operator's whole diagnosis for a client
	// that keeps being turned away, and the pinned attempt line has no field for
	// it. It rides the client's existing state-line shape (client=… state=…
	// err=…, the same vocabulary lifecycle.go already writes) rather than a new
	// prefix, once per refused attempt. flatErr keeps it one line; the common
	// refusal message carries no key material, and the reconnect-line guard
	// checks that it stays that way.
	if state == "rejected" && l.clientID != "" && l.Log != nil {
		_, _ = fmt.Fprintf(l.Log, "client=%s state=rejected err=%s\n", l.clientID, flatErr(o.Err))
	}

	delay, attempt, ok := l.RP.nextBackoff(state)
	if !ok {
		// Budget spent: n consecutive attempts failed. Exit 1 carrying this
		// session's failure, same shape as today's terminal failure.
		l.RP.logExhausted(state)
		return o.Err, false
	}
	if err := reconnectWait(l.Ctx, delay); err != nil {
		// Signal during the backoff: class-3 local close, exit 0, and nothing
		// more was charged.
		return nil, false
	}
	l.attempt = attempt
	l.sessionID = NewSessionID()
	return nil, true
}

// ---------------------------------------------------------------------------
// Stdin relay.
// ---------------------------------------------------------------------------

// stdioRelay is the stdio plane's cross-session stdin forwarder: ONE goroutine
// owns the process's stdin and hands chunks to the currently attached session's
// forwarder in strict order. Between sessions no session exists to receive, so
// the relay parks — it reads no further chunk while a chunk is undelivered and
// reads nothing at all while detached, which is the "suspend forwarding
// during the gap, backpressure, nothing silently swallowed": a chunk read from
// stdin is either in a session's stream, queued for the next one, or counted in
// the shutdown line when the process ends before delivery.
//
// With the engine OFF the stdio path does not use a relay at all: the
// forwarder reads stdin directly, byte-identically to every run without
// the feature. The relay exists only once reconnecting is on.
type StdioRelay struct {
	Stdin    io.Reader
	stderr   io.Writer
	clientID string

	mu      sync.Mutex
	cond    *sync.Cond
	w       *io.PipeWriter // the attached session's write end; nil between sessions
	queued  [][]byte       // chunks read but not yet delivered, in order
	eof     bool           // stdin reached end of stream
	readErr error          // sticky first-wins non-EOF stdin read error
	closed  bool           // relay stopped (process end)
}

func NewStdioRelay(stdin io.Reader, stderr io.Writer, clientID string) *StdioRelay {
	r := &StdioRelay{Stdin: stdin, stderr: stderr, clientID: clientID}
	r.cond = sync.NewCond(&r.mu)
	go r.loop()
	return r
}

// attach installs the write end of a new session's stdin pipe. A relay whose
// stdin already ended closes the pipe at once: the session's forwarder then
// sees the end of stream exactly when a direct stdin read would have.
func (r *StdioRelay) Attach(w *io.PipeWriter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		if r.readErr != nil {
			_ = w.CloseWithError(r.readErr)
		} else {
			_ = w.Close()
		}
		return
	}
	r.w = w
	r.cond.Broadcast()
}

// detach ends one session's stdin pipe: a forwarder parked on it unblocks at
// once (suspend forwarding between sessions, never strand a
// session), and the relay parks until the next session attaches. Only the
// session that owns w is detached, so a late detach can never cut short a
// session that has already taken the relay.
func (r *StdioRelay) Detach(w *io.PipeWriter) {
	r.mu.Lock()
	if r.w == w {
		r.w = nil
	}
	readErr := r.readErr
	r.mu.Unlock()
	if readErr != nil {
		_ = w.CloseWithError(readErr)
	} else {
		_ = w.Close()
	}
}

// Close stops the relay. Anything still queued can never be delivered again —
// the process is ending — and the loop counts and names that loss, never
// silently. Close does not clear the queue: the loop owns the accounting.
func (r *StdioRelay) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	if r.w != nil {
		if r.readErr != nil {
			_ = r.w.CloseWithError(r.readErr)
		} else {
			_ = r.w.Close()
		}
		r.w = nil
	}
	r.cond.Broadcast()
	r.mu.Unlock()
}

// loop reads stdin in chunks and hands them to sessions in strict order. The
// invariant is that a chunk leaves the queue only once a session has accepted
// it, so a session that dies mid-write leaves its chunk at the head for the
// next one, and the queue is exactly the set of bytes that were read from stdin
// but have not reached a session yet.
//
// Between sessions the relay parks holding that queue: it starts no further
// read while detached, and it never reads a second chunk while an earlier one
// is undelivered. That is the "suspend forwarding during the gap,
// backpressure, nothing silently swallowed" — bytes read from stdin are always
// either in a session's stream, still in the queue for the next one, or counted
// and named on the log when the process ends before delivery.
func (r *StdioRelay) loop() {
	buf := make([]byte, 64*1024)
	for {
		r.mu.Lock()
		for !r.closed && r.w == nil {
			r.cond.Wait()
		}
		if r.closed {
			lost := len(r.queued)
			r.queued = nil
			r.mu.Unlock()
			r.reportLoss(lost)
			return
		}
		w := r.w
		if len(r.queued) == 0 {
			if r.eof {
				// stdin already drained: end this session's stream exactly
				// where a direct read would return io.EOF, so its forwarder
				// half-closes and the session classifies clean rather than
				// hanging. A sticky read error rides the pipe instead of a
				// polite EOF, so the session names the stdin fault.
				r.w = nil
				r.mu.Unlock()
				if r.readErr != nil {
					_ = w.CloseWithError(r.readErr)
				} else {
					_ = w.Close()
				}
				continue
			}
			// Only read stdin while a session stands ready to receive.
			r.mu.Unlock()
			n, err := r.Stdin.Read(buf)
			r.mu.Lock()
			if n > 0 {
				r.queued = append(r.queued, append([]byte(nil), buf[:n]...))
			}
			if err != nil {
				r.eof = true
				// A non-EOF read failure is sticky and first-wins: the session
				// must see the real fault, not a polite EOF, so the exit class
				// names the stdin failure exactly as the engine-off path does.
				if err != io.EOF && r.readErr == nil {
					r.readErr = err
				}
			}
			if len(r.queued) == 0 && r.eof && r.w == w {
				r.w = nil
				r.mu.Unlock()
				if r.readErr != nil {
					_ = w.CloseWithError(r.readErr)
				} else {
					_ = w.Close()
				}
				continue
			}
			r.mu.Unlock()
			continue
		}

		// Deliver the head chunk outside the lock; advance the queue by what the
		// session accepted, and remove the chunk only once it is fully drained.
		chunk := r.queued[0]
		r.mu.Unlock()
		n, werr := w.Write(chunk)
		r.mu.Lock()
		if n > 0 {
			// Advance the queue past bytes the session accepted before a
			// mid-write close: already-delivered bytes are never re-sent.
			if n >= len(chunk) {
				r.queued = r.queued[1:]
			} else {
				r.queued[0] = append([]byte(nil), chunk[n:]...)
			}
		}
		if werr != nil && r.w == w {
			r.w = nil // that session's pipe ended: stop offering it the chunk
		}
		r.mu.Unlock()
	}
}

// reportLoss names chunks that never reached a session on the client's log
// (they cannot be delivered any more: the process is ending).
func (r *StdioRelay) reportLoss(n int) {
	if n > 0 && r.clientID != "" && r.stderr != nil {
		_, _ = fmt.Fprintf(r.stderr, "client=%s stdin: %d chunks dropped at shutdown\n", r.clientID, n)
	}
}
