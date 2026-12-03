package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// reconnect_test.go pins the reconnect engine and policy surface: the attempt
// schedule (exponential, capped at 30 s, fully jittered from crypto/rand) and
// the 600 s survival reset, the three pinned log lines byte-exact with no
// key material in them (the unit half — the e2e half lands with the
// wiring lane), and the policy surface: the 0..1000 bound, the
// [Tunnel] Reconnect conf key, the flag-vs-conf disagreement refusal, and the
// refusal of --reconnect on paths that have no authenticated session to
// reconnect.

// fixedJitter is a deterministic jitter drawer for the schedule pins: it always
// returns d, whatever the cap.
func fixedJitter(d time.Duration) func(time.Duration) time.Duration {
	return func(time.Duration) time.Duration { return d }
}

// halfJitter draws exactly half the cap: the midpoint of the full-jitter range.
func halfJitter(max time.Duration) time.Duration { return max / 2 }

// TestReconnectCapSchedule pins the un-jittered cap of the schedule:
// min(1s × 2^(k-1), 30s). The cap is monotonic in the attempt number and
// saturates at the ceiling, which is what keeps a long failure loop honest about
// how long it will wait without letting the shift overflow.
func TestReconnectCapSchedule(t *testing.T) {
	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{1, time.Second},
		{2, 2 * time.Second},
		{3, 4 * time.Second},
		{4, 8 * time.Second},
		{5, 16 * time.Second},
		{6, 30 * time.Second}, // 2^5 = 32s saturates at the 30s ceiling
		{7, 30 * time.Second},
		{64, 30 * time.Second},
		{0, time.Second}, // defensive: a sub-1 attempt still waits a base interval
		{-3, time.Second},
	}
	prev := time.Duration(-1)
	for _, tc := range cases {
		got := reconnectCap(tc.attempt)
		if got != tc.want {
			t.Errorf("reconnectCap(%d) = %s, want %s", tc.attempt, got, tc.want)
		}
		if tc.attempt >= 1 && prev >= 0 && got < prev {
			t.Errorf("reconnectCap(%d) = %s went backwards from %s", tc.attempt, got, prev)
		}
		if tc.attempt >= 1 {
			prev = got
		}
	}
}

// TestReconnectNextBackoffSchedule pins the charged schedule end to end: the
// attempt counter advances one per failure, every returned delay sits inside the
// cap for that attempt, and the counter counts consecutive failures only.
func TestReconnectNextBackoffSchedule(t *testing.T) {
	var log bytes.Buffer
	p := newReconnectPolicy(6, &log).withJitter(halfJitter)

	wantDelays := []time.Duration{
		500 * time.Millisecond, // k=1: half of 1s
		1 * time.Second,        // k=2: half of 2s
		2 * time.Second,        // k=3: half of 4s
		4 * time.Second,        // k=4: half of 8s
		8 * time.Second,        // k=5: half of 16s
		15 * time.Second,       // k=6: half of the 30s ceiling
	}
	for i, want := range wantDelays {
		delay, attempt, ok := p.nextBackoff("truncated")
		if !ok {
			t.Fatalf("attempt %d was refused, budget 6 not yet spent", i+1)
		}
		if attempt != i+1 {
			t.Errorf("attempt = %d, want %d", attempt, i+1)
		}
		if delay != want {
			t.Errorf("attempt %d delay = %s, want %s", attempt, delay, want)
		}
		if cap := reconnectCap(attempt); delay < 0 || delay > cap {
			t.Errorf("attempt %d delay %s outside [0, %s]", attempt, delay, cap)
		}
		if got := p.failures(); got != attempt {
			t.Errorf("failures after attempt %d = %d, want %d", attempt, got, attempt)
		}
	}
	// The budget is 6 consecutive attempts; the seventh is refused and named
	// budget+1, so the exhausted line can report the attempt that will not run.
	if _, attempt, ok := p.nextBackoff("connect-failed"); ok || attempt != 7 {
		t.Errorf("exhausted nextBackoff = attempt %d, ok %v; want attempt 7, ok false", attempt, ok)
	}
	// One line per charged attempt, and nothing for the refusal.
	if got := strings.Count(log.String(), "reconnect attempt="); got != 6 {
		t.Errorf("attempt lines = %d, want 6:\n%s", got, log.String())
	}
}

// TestReconnectDelayAlwaysInsideCap checks the bound over every attempt number
// with a drawer that saturates the range, one that empties it, and one that
// overshoots its bound (which must be clamped, not trusted).
func TestReconnectDelayAlwaysInsideCap(t *testing.T) {
	cases := []struct {
		name   string
		jitter func(time.Duration) time.Duration
	}{
		{"full range", func(max time.Duration) time.Duration { return max }},
		{"zero", func(time.Duration) time.Duration { return 0 }},
		{"negative", func(time.Duration) time.Duration { return -time.Second }},
		{"overshoots the cap", func(max time.Duration) time.Duration { return max + time.Hour }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for attempt := 1; attempt <= 12; attempt++ {
				p := newReconnectPolicy(100, io.Discard).withJitter(tc.jitter)
				var delay time.Duration
				var ok bool
				// Charge forward to the attempt under test.
				for k := 1; k <= attempt; k++ {
					var granted bool
					delay, _, granted = p.nextBackoff("truncated")
					if !granted {
						t.Fatalf("attempt %d refused with budget 100", k)
					}
					ok = granted
				}
				if !ok {
					t.Fatalf("attempt %d was not granted", attempt)
				}
				if cap := reconnectCap(attempt); delay < 0 || delay > cap {
					t.Errorf("attempt %d delay = %s, want inside [0, %s]", attempt, delay, cap)
				}
				if delay != delay.Truncate(time.Millisecond) {
					t.Errorf("attempt %d delay = %s is finer than the rendered millisecond precision", attempt, delay)
				}
			}
		})
	}
}

// TestReconnectCryptoJitter pins the production drawer's contract: a value in
// [0, max] from crypto/rand at millisecond resolution that actually varies — a
// drawer that always returned the cap would silently drop the jitter the spec
// requires to de-synchronise a fleet of reconnecting clients.
func TestReconnectCryptoJitter(t *testing.T) {
	if got := cryptoJitter(0); got != 0 {
		t.Errorf("cryptoJitter(0) = %s, want 0", got)
	}
	if got := cryptoJitter(-time.Second); got != 0 {
		t.Errorf("cryptoJitter(-1s) = %s, want 0", got)
	}
	for _, max := range []time.Duration{time.Second, 16 * time.Second, 30 * time.Second} {
		seen := map[time.Duration]bool{}
		for i := 0; i < 200; i++ {
			d := cryptoJitter(max)
			if d < 0 || d > max {
				t.Fatalf("cryptoJitter(%s) = %s, outside [0, %s]", max, d, max)
			}
			if d != d.Truncate(time.Millisecond) {
				t.Fatalf("cryptoJitter(%s) = %s, want millisecond resolution", max, d)
			}
			seen[d] = true
		}
		if len(seen) < 2 {
			t.Errorf("cryptoJitter(%s) returned the same value 200 times", max)
		}
	}
}

// TestCryptoJitterIsUniformOverTheWholeRange pins the shape of the production
// draw: uniform over every millisecond bucket of 0..max inclusive, which is what
// the full-jitter rule means. A biased drawer (say one that only ever
// picked the extremes, or dropped the endpoints) fails here.
func TestCryptoJitterIsUniformOverTheWholeRange(t *testing.T) {
	const max = 10 * time.Millisecond
	const draws = 40000
	buckets := int(max/time.Millisecond) + 1
	counts := map[time.Duration]int{}
	for i := 0; i < draws; i++ {
		counts[cryptoJitter(max)]++
	}
	if len(counts) != buckets {
		t.Fatalf("draws landed in %d buckets, want all %d of 0..%dms", len(counts), buckets, max/time.Millisecond)
	}
	per := draws / buckets // ~3636 at these settings
	for d, n := range counts {
		if n < per/2 || n > per*2 {
			t.Errorf("bucket %s got %d of %d draws, want roughly %d", d, n, draws, per)
		}
	}
}

// TestReconnectSurvivalReset pins the survival reset's second half: a session that reached
// the active state and stayed there at least 600 s clears the consecutive
// failure counter; anything shorter leaves it alone. The clock is the injected
// seam, so the pin is exact at the boundary.
func TestReconnectSurvivalReset(t *testing.T) {
	t0 := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name       string
		active     bool // the session reached state=active at all
		survived   time.Duration
		wantReset  bool
		wantFailed int
	}{
		{"599s active keeps the counter", true, 599 * time.Second, false, 2},
		{"one nanosecond short keeps the counter", true, 600*time.Second - time.Nanosecond, false, 2},
		{"600s active resets it", true, 600 * time.Second, true, 0},
		{"1h active resets it", true, time.Hour, true, 0},
		{"a session that never reached active keeps it", false, time.Hour, false, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := t0
			p := newReconnectPolicy(5, io.Discard).
				withJitter(halfJitter).
				withClock(func() time.Time { return now })

			// Two charged failures first, so there is a counter to clear.
			for i := 1; i <= 2; i++ {
				if _, _, ok := p.nextBackoff("liveness-timeout"); !ok {
					t.Fatalf("attempt %d refused with budget 5", i)
				}
			}
			if tc.active {
				p.markActive()
			}
			now = now.Add(tc.survived)
			if got := p.sessionEnded(); got != tc.wantReset {
				t.Errorf("sessionEnded() = %v, want %v", got, tc.wantReset)
			}
			if got := p.failures(); got != tc.wantFailed {
				t.Errorf("counter after the session = %d, want %d", got, tc.wantFailed)
			}
			// After a reset the schedule restarts from the base interval; without
			// one it keeps climbing the exponential. The half-cap drawer makes the
			// delay itself evidence of which slot was charged.
			delay, attempt, ok := p.nextBackoff("truncated")
			if !ok {
				t.Fatal("nextBackoff refused with budget 5")
			}
			wantAttempt, wantDelay := 3, 2*time.Second
			if tc.wantReset {
				wantAttempt, wantDelay = 1, 500*time.Millisecond
			}
			if attempt != wantAttempt {
				t.Errorf("next attempt = %d, want %d", attempt, wantAttempt)
			}
			if delay != wantDelay {
				t.Errorf("next delay = %s, want %s (attempt %d of the schedule)", delay, wantDelay, wantAttempt)
			}
		})
	}
}

// TestReconnectSurvivalSpansMultipleBlips pins the operational point of the
// reset: n bounds consecutive attempts, not the process lifetime, so a
// long-lived client survives many isolated blips on a budget of 2.
func TestReconnectSurvivalSpansMultipleBlips(t *testing.T) {
	now := time.Now()
	var log bytes.Buffer
	p := newReconnectPolicy(2, &log).
		withJitter(fixedJitter(time.Second)).
		withClock(func() time.Time { return now })

	for round := 1; round <= 5; round++ {
		for i := 1; i <= 2; i++ {
			if _, _, ok := p.nextBackoff("connect-failed"); !ok {
				t.Fatalf("round %d: attempt %d refused, budget 2 spent", round, i)
			}
		}
		p.markActive()
		now = now.Add(reconnectSurvival + time.Second)
		if !p.sessionEnded() {
			t.Fatalf("round %d: a %s session must clear the counter", round, reconnectSurvival+time.Second)
		}
		p.logOK(2, fmt.Sprintf("s%d", round), netip.MustParseAddr("10.77.0.7"), netip.Addr{})
	}
	if got := p.failures(); got != 0 {
		t.Errorf("counter after 5 surviving rounds = %d, want 0", got)
	}
	if got := strings.Count(log.String(), "reconnect ok "); got != 5 {
		t.Errorf("ok lines = %d, want 5:\n%s", got, log.String())
	}
}

// TestReconnectExhaustionCount pins the budget as a count of consecutive
// attempts and the exhausted line that closes it (the log half of that rule).
func TestReconnectExhaustionCount(t *testing.T) {
	for _, n := range []int{1, 2, 3, 7, 1000} {
		var log bytes.Buffer
		p := newReconnectPolicy(n, &log).withJitter(fixedJitter(time.Second))
		for i := 1; i <= n; i++ {
			if _, attempt, ok := p.nextBackoff("rejected"); !ok || attempt != i {
				t.Fatalf("budget %d: attempt %d = attempt %d, ok %v; want %d, true", n, i, attempt, ok, i)
			}
		}
		if _, attempt, ok := p.nextBackoff("evicted"); ok {
			t.Fatalf("budget %d: attempt %d was granted, want exhaustion", n, attempt)
		}
		if got := p.failures(); got != n {
			t.Errorf("budget %d charged %d failures, want %d", n, got, n)
		}
		p.logExhausted("evicted")

		lines := strings.Split(strings.TrimSuffix(log.String(), "\n"), "\n")
		if len(lines) != n+1 {
			t.Fatalf("budget %d logged %d lines, want %d (one per attempt plus exhausted):\n%s",
				n, len(lines), n+1, log.String())
		}
		wantFirst := "reconnect attempt=1/" + strconv.Itoa(n) + " in=1s reason=rejected"
		if lines[0] != wantFirst {
			t.Errorf("first line = %q, want %q", lines[0], wantFirst)
		}
		wantLast := "reconnect exhausted attempts=" + strconv.Itoa(n) + " last=evicted"
		if lines[len(lines)-1] != wantLast {
			t.Errorf("last line = %q, want %q", lines[len(lines)-1], wantLast)
		}
		// No line was emitted for the attempt the budget refused.
		if strings.Contains(log.String(), "attempt="+strconv.Itoa(n+1)+"/") {
			t.Errorf("budget %d logged the refused attempt:\n%s", n, log.String())
		}
	}
}

// TestReconnectLogLinesPinned pins the three reconnect log lines byte-exact. The format is
// an operator contract: field order, field names, and the none spelling of an
// absent v6 address.
func TestReconnectLogLinesPinned(t *testing.T) {
	var log bytes.Buffer
	p := newReconnectPolicy(3, &log).withJitter(func(max time.Duration) time.Duration {
		return 500 * time.Millisecond
	})

	if _, _, ok := p.nextBackoff("rekey-failed"); !ok {
		t.Fatal("attempt 1 refused with budget 3")
	}
	p.logOK(1, "9f2c1a7b4d5e6f01a2b3c4d5e6f70819", netip.MustParseAddr("10.77.0.7"), netip.Addr{})
	if _, _, ok := p.nextBackoff("liveness-timeout"); !ok {
		t.Fatal("attempt 2 refused with budget 3")
	}
	p.logOK(2, "0819a2b3c4d5e6f79f2c1a7b4d5e6f01", netip.MustParseAddr("10.77.0.9"), netip.MustParseAddr("fd00::9"))
	if _, _, ok := p.nextBackoff("truncated"); !ok {
		t.Fatal("attempt 3 refused with budget 3")
	}
	if _, _, ok := p.nextBackoff("connect-failed"); ok {
		t.Fatal("attempt 4 granted with budget 3")
	}
	p.logExhausted("connect-failed")

	want := "reconnect attempt=1/3 in=0.5s reason=rekey-failed\n" +
		"reconnect ok attempt=1/3 session=9f2c1a7b4d5e6f01a2b3c4d5e6f70819 ip=10.77.0.7 ip6=none\n" +
		"reconnect attempt=2/3 in=0.5s reason=liveness-timeout\n" +
		"reconnect ok attempt=2/3 session=0819a2b3c4d5e6f79f2c1a7b4d5e6f01 ip=10.77.0.9 ip6=fd00::9\n" +
		"reconnect attempt=3/3 in=0.5s reason=truncated\n" +
		"reconnect exhausted attempts=3 last=connect-failed\n"
	if got := log.String(); got != want {
		t.Errorf("reconnect log =\n%q\nwant\n%q", got, want)
	}
}

// TestReconnectLinesCarryNoKeyMaterial is the no-key-material guard: the pinned lines name
// attempt counters, a session id, and addresses only. Nothing that looks like
// seed, key, or binder material appears — the same hex-blob and seed-byte checks
// the rekey log test applies.
func TestReconnectLinesCarryNoKeyMaterial(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef") // 32 bytes of stand-in seed
	var log bytes.Buffer
	p := newReconnectPolicy(2, &log).withJitter(halfJitter)
	p.nextBackoff("evicted")
	p.logOK(1, newSessionID(), netip.MustParseAddr("10.77.0.7"), netip.MustParseAddr("fd00::7"))
	p.nextBackoff("rejected")
	p.logExhausted("rejected")

	out := log.String()
	hexBlob := regexp.MustCompile(`[0-9a-f]{64,}`)
	attemptRE := regexp.MustCompile(`^reconnect attempt=\d+/\d+ in=[0-9]+(\.[0-9]+)?s reason=[a-z-]+$`)
	okRE := regexp.MustCompile(`^reconnect ok attempt=\d+/\d+ session=\S+ ip=\S+ ip6=(none|[0-9a-f:.]+)$`)
	exhaustedRE := regexp.MustCompile(`^reconnect exhausted attempts=\d+ last=[a-z-]+$`)

	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("logged %d lines, want 4:\n%s", len(lines), out)
	}
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "reconnect attempt="):
			if !attemptRE.MatchString(line) {
				t.Errorf("attempt line shape: %q", line)
			}
		case strings.HasPrefix(line, "reconnect ok "):
			if !okRE.MatchString(line) {
				t.Errorf("ok line shape: %q", line)
			}
		case strings.HasPrefix(line, "reconnect exhausted "):
			if !exhaustedRE.MatchString(line) {
				t.Errorf("exhausted line shape: %q", line)
			}
		default:
			t.Errorf("unexpected line: %q", line)
		}
		if hexBlob.MatchString(line) {
			t.Errorf("reconnect line leaks key material: %q", line)
		}
	}
	assertNoSeedLeak(t, "reconnect log", []byte(out), seed)
}

// TestReconnectStatesVocabulary pins the pinned reason vocabulary: the existing
// client-side states plus the values the engine names itself — connect-failed
// for dial-level failures, device-failure for this side's packet device dying
// under a live session, and local-failure for an established session that broke
// here rather than being truncated by the peer. The two local values exist so an
// operator is never sent to diagnose the server for a failure of their own
// machine's device or stdout.
func TestReconnectStatesVocabulary(t *testing.T) {
	want := []string{"rekey-failed", "liveness-timeout", "truncated", "connect-failed",
		"device-failure", "local-failure", "rejected", "evicted"}
	if got := strings.Join(reconnectStates, ","); got != strings.Join(want, ",") {
		t.Errorf("reconnect states = %s, want %s", got, strings.Join(want, ","))
	}
}

// TestReconnectDisabledIsSilent pins the default-off engine rule: a zero budget is
// disabled, grants nothing, charges nothing, and writes nothing — so a client
// built with the default behaves exactly as it did without the feature.
func TestReconnectDisabledIsSilent(t *testing.T) {
	var log bytes.Buffer
	p := newReconnectPolicy(0, &log)
	if p.enabled() {
		t.Error("budget 0 must be disabled")
	}
	if _, _, ok := p.nextBackoff("truncated"); ok {
		t.Error("nextBackoff granted on a disabled engine")
	}
	p.markActive()
	p.logOK(1, "s1", netip.MustParseAddr("10.77.0.7"), netip.Addr{})
	p.logExhausted("truncated")
	if p.sessionEnded() {
		t.Error("a session shorter than the survival window must not report a reset")
	}
	if p.failures() != 0 {
		t.Errorf("disabled engine charged %d failures, want 0", p.failures())
	}
	if log.String() != "" {
		t.Errorf("disabled engine logged %q, want nothing", log.String())
	}

	// A nil policy is usable too: the wiring lane can hold one unconditionally.
	var nilPolicy *reconnectPolicy
	if nilPolicy.enabled() {
		t.Error("nil policy must read as disabled")
	}
	if _, _, ok := nilPolicy.nextBackoff("truncated"); ok {
		t.Error("nil policy granted an attempt")
	}
	nilPolicy.markActive()
	nilPolicy.logOK(1, "s", netip.Addr{}, netip.Addr{})
	nilPolicy.logExhausted("truncated")
	if nilPolicy.sessionEnded() {
		t.Error("nil policy reported a reset")
	}
	if nilPolicy.failures() != 0 {
		t.Errorf("nil policy charged %d failures", nilPolicy.failures())
	}
}

// TestFormatReconnectDelay pins the in=<delay>s rendering: whole seconds carry no
// fraction, sub-second jitter renders at millisecond precision with trailing
// zeros trimmed.
func TestFormatReconnectDelay(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{0, "0s"},
		{time.Second, "1s"},
		{2 * time.Second, "2s"},
		{30 * time.Second, "30s"},
		{500 * time.Millisecond, "0.5s"},
		{1500 * time.Millisecond, "1.5s"},
		{1001 * time.Millisecond, "1.001s"},
		{999 * time.Millisecond, "0.999s"},
		{-time.Second, "0s"},
	}
	for _, tc := range cases {
		if got := formatReconnectDelay(tc.d); got != tc.want {
			t.Errorf("formatReconnectDelay(%s) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

// TestReconnectFlagValidate pins the validation table: the bound, the
// client-role rule, and the authenticated-session rule — including that an unset
// flag is accepted everywhere (it is today's behavior) while an explicit
// --reconnect 0 is still a flag, and so still needs a session to act on.
func TestReconnectFlagValidate(t *testing.T) {
	cases := []struct {
		name    string
		flag    reconnectFlag
		role    string
		auth    bool
		wantErr string // exact message; empty means accepted
	}{
		{name: "unset accepted on a one-shot dial", flag: reconnectFlag{}, role: "dial"},
		{name: "unset accepted on serve", flag: reconnectFlag{}, role: "serve"},
		{
			name: "explicit 0 on a one-shot dial refused",
			flag: reconnectFlag{budget: 0, set: true}, role: "dial",
			wantErr: reconnectAuthRequiredMsg,
		},
		{
			name: "unauthenticated dial refused",
			flag: reconnectFlag{budget: 5, set: true}, role: "dial",
			wantErr: reconnectAuthRequiredMsg,
		},
		{
			name: "serve refused even though it is authenticated",
			flag: reconnectFlag{budget: 5, set: true}, role: "serve", auth: true,
			wantErr: reconnectClientOnlyMsg,
		},
		{name: "authenticated dial accepts an explicit 0", flag: reconnectFlag{budget: 0, set: true}, role: "dial", auth: true},
		{name: "authenticated dial accepts the bound", flag: reconnectFlag{budget: 1000, set: true}, role: "dial", auth: true},
		{
			name: "above the bound refused",
			flag: reconnectFlag{budget: 1001, set: true}, role: "dial", auth: true,
			wantErr: "burrow: --reconnect must be 0..1000, got 1001",
		},
		{
			name: "negative refused",
			flag: reconnectFlag{budget: -1, set: true}, role: "dial", auth: true,
			wantErr: "burrow: --reconnect must be 0..1000, got -1",
		},
		{
			name: "a wild value is refused before the role rule",
			flag: reconnectFlag{budget: 1001}, role: "dial", auth: true,
			wantErr: "burrow: --reconnect must be 0..1000, got 1001",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.flag.validate(tc.role, tc.auth)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validate = %v, want accepted", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validate accepted %+v, want %q", tc.flag, tc.wantErr)
			}
			if err.Error() != tc.wantErr {
				t.Errorf("validate = %q, want %q", err, tc.wantErr)
			}
		})
	}
}

// TestReconnectResolveUp pins the flag-vs-conf rule for the up client path:
// conf-path-only, flag-path-only, and equal are all accepted and land in the
// shared flags the session path reads; a disagreement is fatal with a message
// naming both values and the file.
func TestReconnectResolveUp(t *testing.T) {
	cases := []struct {
		name      string
		confValue int
		confSet   bool
		flag      reconnectFlag
		want      int
		wantSet   bool
		wantErr   string
	}{
		{name: "neither side: default off", want: 0, wantSet: false},
		{name: "conf only", confValue: 4, confSet: true, want: 4, wantSet: true},
		{name: "conf only, explicit zero", confValue: 0, confSet: true, want: 0, wantSet: true},
		{name: "flag only", flag: reconnectFlag{budget: 7, set: true}, want: 7, wantSet: true},
		{name: "both equal", confValue: 7, confSet: true, flag: reconnectFlag{budget: 7, set: true}, want: 7, wantSet: true},
		{
			name: "disagreement refused", confValue: 3, confSet: true, flag: reconnectFlag{budget: 5, set: true},
			want: 3, wantSet: true, wantErr: "conflict",
		},
		{
			name: "flag above the bound refused against a valid conf", confValue: 3, confSet: true,
			flag: reconnectFlag{budget: 5000, set: true}, want: 3, wantSet: true,
			wantErr: "burrow: --reconnect must be 0..1000, got 5000",
		},
	}
	const confPath = "/etc/burrow/client.conf"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shared := &tunnelFlags{Reconnect: tc.confValue, ReconnectSet: tc.confSet}
			err := tc.flag.resolveUp(confPath, shared)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("resolveUp accepted the run, want %q", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error %q does not contain %q", err, tc.wantErr)
				}
				if tc.wantErr == "conflict" {
					want := fmt.Sprintf(reconnectConflictFmt, tc.flag.budget, tc.confValue, confPath)
					if err.Error() != want {
						t.Errorf("conflict message = %q, want %q", err, want)
					}
				}
			} else if err != nil {
				t.Fatalf("resolveUp: %v", err)
			}
			// A refusal leaves the resolved conf value standing: nothing is
			// half-applied before the run dies.
			if shared.Reconnect != tc.want || shared.ReconnectSet != tc.wantSet {
				t.Errorf("resolved = %d (set %v), want %d (set %v)",
					shared.Reconnect, shared.ReconnectSet, tc.want, tc.wantSet)
			}
		})
	}
}

// TestConfTunnelReconnect pins the [Tunnel] Reconnect conf key: it
// parses on a client conf into the same field --reconnect feeds, keeps the 0
// default when absent, is bounded 0..1000, follows the house conf error shape,
// and is refused on a server conf, which owns no reconnect budget.
func TestConfTunnelReconnect(t *testing.T) {
	clientHead := "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = s\n[Interface]\nTun = t\n"
	serverHead := "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n"

	cases := []struct {
		name    string
		conf    string
		server  bool
		want    int
		wantSet bool
		wantErr []string
	}{
		{name: "client absent keeps the default off", conf: clientHead},
		{name: "client sets 5", conf: clientHead + "[Tunnel]\nReconnect = 5\n", want: 5, wantSet: true},
		{name: "client explicit 0 is still a set key", conf: clientHead + "[Tunnel]\nReconnect = 0\n", want: 0, wantSet: true},
		{name: "client bound accepted", conf: clientHead + "[Tunnel]\nReconnect = 1000\n", want: 1000, wantSet: true},
		{
			name: "case-insensitive section and key",
			conf: clientHead + "[tunnel]\nreconnect = 3\n", want: 3, wantSet: true,
		},
		{
			name: "client key coexists with WriteTimeout",
			conf: clientHead + "[Tunnel]\nWriteTimeout = 2s\nReconnect = 4\n", want: 4, wantSet: true,
		},
		{
			name: "above the bound rejected", conf: clientHead + "[Tunnel]\nReconnect = 1001\n",
			wantErr: []string{"conf:", "Reconnect must be 0..1000, got 1001"},
		},
		{
			name: "negative rejected", conf: clientHead + "[Tunnel]\nReconnect = -1\n",
			wantErr: []string{"conf:", "Reconnect must be 0..1000, got -1"},
		},
		{
			name: "non-integer rejected", conf: clientHead + "[Tunnel]\nReconnect = always\n",
			wantErr: []string{"conf:", "Reconnect", `"always"`},
		},
		{
			name: "duplicate key rejected", conf: clientHead + "[Tunnel]\nReconnect = 2\nReconnect = 3\n",
			wantErr: []string{"conf:", "duplicate key Reconnect in [Tunnel]"},
		},
		{
			name: "server conf refuses a client key", conf: serverHead + "[Tunnel]\nReconnect = 5\n", server: true,
			wantErr: []string{"conf:", "Reconnect is a client key"},
		},
		{
			name: "server conf refuses an explicit 0 too", conf: serverHead + "[Tunnel]\nReconnect = 0\n", server: true,
			wantErr: []string{"conf:", "Reconnect is a client key"},
		},
		{name: "server conf without the key still loads", conf: serverHead, server: true},
		{name: "server conf keeps WriteTimeout working", conf: serverHead + "[Tunnel]\nWriteTimeout = 2s\n", server: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "reconnect.conf", tc.conf)
			var got, gotSet = 0, false
			var err error
			if tc.server {
				sc, serr := LoadServerConf(path)
				err = serr
				if serr == nil {
					got, gotSet = sc.Shared.Reconnect, sc.Shared.ReconnectSet
				}
			} else {
				cc, cerr := LoadClientConf(path)
				err = cerr
				if cerr == nil {
					got, gotSet = cc.Shared.Reconnect, cc.Shared.ReconnectSet
				}
			}
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("load was accepted, want error containing %q", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err, sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if got != tc.want || gotSet != tc.wantSet {
				t.Errorf("shared.Reconnect = %d (set %v), want %d (set %v)", got, gotSet, tc.want, tc.wantSet)
			}
		})
	}
}

// TestReconnectCLI pins the bound rule at the CLI seam: the bound is enforced pre-dial on
// both client commands, --reconnect is refused on the unauthenticated one-shot
// stdio dial and on serve, an up run on a server conf is refused, and a flag
// that disagrees with the conf is refused — always with exit 1, and with no
// reconnect line ever written.
func TestReconnectCLI(t *testing.T) {
	dir := t.TempDir()
	// A real 32-byte Ed25519 seed, so the accepted authenticated dial reaches the
	// socket instead of stopping on the identity.
	identity := filepath.Join(dir, "alice.key")
	seed := bytes.Repeat([]byte{0x2a}, ed25519.SeedSize)
	if err := os.WriteFile(identity, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	serverKey := filepath.Join(dir, "server.pub")
	clientConfPath := filepath.Join(dir, "client.conf")
	serverConfPath := filepath.Join(dir, "server.conf")

	// 127.0.0.1:1 has nothing behind it. A run that reached the socket reports a
	// transport error, which is how the "rejected pre-dial" half of that rule is
	// observed: a refusal case must never contain one.
	const dialReached = "dial tcp"

	clientConfBody := func(body string) string {
		return "[Server]\nEndpoint = 127.0.0.1:1\nClientID = alice\nIdentityFile = " + identity +
			"\nServerKey = " + serverKey + "\n[Interface]\nTun = cli0\n" + body
	}
	if err := os.WriteFile(serverConfPath, []byte("[Daemon]\nListen = 127.0.0.1:1\nClientKeyFile = "+
		filepath.Join(dir, "clients.json")+"\nServerKeyFile = "+serverKey+
		"\n[Interface]\nTun = srv0\nAddress = 10.77.0.1/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		args     []string
		confBody string // non-empty: CONF resolves to a fresh client conf with this [Tunnel] body
		wantErr  string // exact, when non-empty
		contains []string
		accepted bool
		// reconnects marks an accepted case whose engine is ENABLED (a
		// non-zero budget that reaches the socket). Since the engine was wired in, such a
		// run drives the engine for real: its pinned lines are the positive
		// proof the surface was accepted. Accepted cases without it keep the
		// default-off guarantee: an engine that is off logs no reconnect line ever.
		reconnects bool
	}{
		{
			name:    "one-shot stdio dial refused",
			args:    []string{"dial", "--addr", "127.0.0.1:1", "--policy", "plain", "--reconnect", "3"},
			wantErr: reconnectAuthRequiredMsg,
		},
		{
			name:    "one-shot stdio dial refuses even an explicit 0",
			args:    []string{"dial", "--addr", "127.0.0.1:1", "--policy", "plain", "--reconnect", "0"},
			wantErr: reconnectAuthRequiredMsg,
		},
		{
			name: "authenticated dial above the bound refused pre-dial",
			args: []string{"dial", "--addr", "127.0.0.1:1", "--client-id", "alice", "--identity-file", identity,
				"--reconnect", "1001"},
			wantErr: "burrow: --reconnect must be 0..1000, got 1001",
		},
		{
			name: "authenticated dial negative refused pre-dial",
			args: []string{"dial", "--addr", "127.0.0.1:1", "--client-id", "alice", "--identity-file", identity,
				"--reconnect", "-1"},
			wantErr: "burrow: --reconnect must be 0..1000, got -1",
		},
		{
			name: "authenticated dial inside the bound is accepted",
			args: []string{"dial", "--addr", "127.0.0.1:1", "--dial-timeout", "1s",
				"--client-id", "alice", "--identity-file", identity, "--reconnect", "5", "--insecure-unpinned"},
			accepted:   true,
			reconnects: true,
			// The run gets all the way to the socket and fails there, which is
			// the proof that the policy surface accepted it.
			contains: []string{"raw dial"},
		},
		{
			name:     "serve refuses the flag outright",
			args:     []string{"serve", "--addr", "127.0.0.1:1", "--policy", "plain", "--reconnect", "3"},
			contains: []string{"unknown flag", "--reconnect"},
		},
		{
			name: "serve --daemon refuses the flag too",
			args: []string{"serve", "--daemon", "--addr", "127.0.0.1:1",
				"--client-key-file", filepath.Join(dir, "clients.json"),
				"--server-key-file", serverKey, "--reconnect", "3"},
			contains: []string{"unknown flag", "--reconnect"},
		},
		{
			name:    "up on a server conf refuses the flag",
			args:    []string{"up", "--reconnect", "2", "SERVER"},
			wantErr: reconnectClientOnlyMsg,
		},
		{
			name:     "up on a client conf above the bound refused pre-dial",
			args:     []string{"up", "--reconnect", "5000", "CONF"},
			confBody: "",
			wantErr:  "burrow: --reconnect must be 0..1000, got 5000",
		},
		{
			name:     "up flag disagreeing with the conf is refused",
			args:     []string{"up", "--reconnect", "5", "CONF"},
			confBody: "[Tunnel]\nReconnect = 3\n",
			contains: []string{"--reconnect 5", "[Tunnel] Reconnect 3", "conflicts"},
		},
		{
			name:     "up flag equal to the conf is accepted",
			args:     []string{"up", "--reconnect", "5", "CONF"},
			confBody: "[Tunnel]\nReconnect = 5\n",
			accepted: true,
		},
		{
			name:     "up conf-only key is accepted",
			args:     []string{"up", "CONF"},
			confBody: "[Tunnel]\nReconnect = 5\n",
			accepted: true,
		},
		{
			name:     "up flag-only is accepted",
			args:     []string{"up", "--reconnect", "1", "CONF"},
			confBody: "",
			accepted: true,
		},
		{
			name:     "up default is accepted",
			args:     []string{"up", "CONF"},
			confBody: "",
			accepted: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := make([]string, len(tc.args))
			copy(args, tc.args)
			for i, a := range args {
				switch a {
				case "CONF":
					if err := os.WriteFile(clientConfPath, []byte(clientConfBody(tc.confBody)), 0o600); err != nil {
						t.Fatal(err)
					}
					args[i] = clientConfPath
				case "SERVER":
					args[i] = serverConfPath
				}
			}
			var stderr bytes.Buffer
			err := runContext(context.Background(), args, strings.NewReader(""), io.Discard, &stderr)

			if tc.accepted {
				// The accepted cases prove the reconnect surface never refused the
				// run. They still fail (no server behind 127.0.0.1:1, or the
				// pinned key file is absent). A case whose engine is enabled
				// drives it for real once the engine is wired in: its attempt lines and
				// the exhaustion line with the last failure are the proof. Every
				// other accepted case must print no reconnect line at all — the
				// default-off guarantee for an engine that is off.
				for _, leak := range []string{"--reconnect", reconnectAuthRequiredMsg, reconnectClientOnlyMsg} {
					if err != nil && strings.Contains(err.Error(), leak) {
						t.Errorf("accepted run reported %q, want no reconnect refusal", err)
					}
				}
				out := stderr.String()
				if tc.reconnects {
					for _, want := range []string{
						"reconnect attempt=1/5 in=",
						"reconnect attempt=5/5 in=",
						"reconnect exhausted attempts=5 last=connect-failed",
					} {
						if !strings.Contains(out, want) {
							t.Errorf("accepted reconnecting run missing %q:\n%s", want, out)
						}
					}
					if strings.Count(out, "reconnect attempt=") != 5 {
						t.Errorf("accepted reconnecting run burned %d attempts, want 5:\n%s",
							strings.Count(out, "reconnect attempt="), out)
					}
				} else if strings.Contains(out, "reconnect ") {
					t.Errorf("accepted run with the engine off logged reconnect lines:\n%s", out)
				}
				for _, sub := range tc.contains {
					if err == nil || !strings.Contains(err.Error(), sub) {
						t.Errorf("accepted run error = %v, want it to reach %q", err, sub)
					}
				}
				return
			}

			if err == nil {
				t.Fatalf("run was accepted, want refusal (%s / %q)", tc.wantErr, tc.contains)
			}
			if got := exitCode(err); got != 1 {
				t.Errorf("exit code = %d, want 1 (%v)", got, err)
			}
			if tc.wantErr != "" && err.Error() != tc.wantErr {
				t.Errorf("error = %q, want %q", err, tc.wantErr)
			}
			for _, sub := range tc.contains {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q does not contain %q", err, sub)
				}
			}
			// Every refusal here is a pre-dial validation refusal: a run that
			// reached the socket reports the socket, not the policy.
			if strings.Contains(err.Error(), dialReached) {
				t.Errorf("the run reached the socket before refusing: %v", err)
			}
		})
	}
}

// TestReconnectFlagIsDocumented keeps the flag discoverable on both client
// commands, in the same shape as the other client lifecycle flags.
func TestReconnectFlagIsDocumented(t *testing.T) {
	for _, cmd := range []string{"dial", "up"} {
		var out bytes.Buffer
		err := runContext(context.Background(), []string{cmd, "--help"}, strings.NewReader(""), io.Discard, &out)
		if code := exitCode(err); code != 0 {
			t.Fatalf("%s --help exit = %d (%v)", cmd, code, err)
		}
		if !strings.Contains(out.String(), "--reconnect") {
			t.Errorf("%s --help does not document --reconnect:\n%s", cmd, out.String())
		}
	}
	// serve never takes it, so its help must not advertise it either.
	var out bytes.Buffer
	if err := runContext(context.Background(), []string{"serve", "--help"}, strings.NewReader(""), io.Discard, &out); exitCode(err) != 0 {
		t.Fatalf("serve --help: %v", err)
	}
	if strings.Contains(out.String(), "--reconnect") {
		t.Errorf("serve help advertises a flag it refuses:\n%s", out.String())
	}
}

// Holds the end-to-end proof the gate asked for, written
// before the reconnect lanes built on them:
//
//   - the terminal rekey-failure path (state=rekey-failed ⇒ the session
//     ends, the reason drives the exit, and the exchange is never retried) is
//     executed by this test; at dcbc071 a panic injected into that branch
//     survived the whole suite.
//
// Its sibling proof (a lifecycle failure recorded AFTER the
// peer ended the read direction must still decide the exit code, not only the
// log line) lives in exitclasses_test.go: that is the subject and the port
// range (handshakeStdioPortBase) it belongs to, while this file's subject owns
// rekey/keepalive (rekeyNetinfoPortBase).

// rekeyFatalPeer authenticates one stdio-plane client, completes the tunnel
// handshake, then drains the raw socket without answering a single burrow frame
// (burrow layer dead, TCP alive) — the startHalfOpenV2Server shape — while
// counting the client's REKEY frames (opcode 0x02, the 9-byte header is
// plaintext). On the truncate command it kills the raw transport with no EOF
// frame, which fails the parked rekey exchange terminally instead of letting it
// burn the 10 s REPLY deadline.
func rekeyFatalPeer(t *testing.T, ctx context.Context, addr, clientsPath string, sk testServerKey,
	endCmd <-chan string, rekeyFrames *atomic.Int64) {
	t.Helper()
	keyRing, err := auth.LoadKeyRing(clientsPath)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{
			KeyRing: keyRing, Timeout: 5 * time.Second, ServerPrivateKeySeed: sk.seed, Plane: "",
		})
		if err != nil {
			_ = nc.Close()
			return
		}
		c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
		auth.Zeroize(sess)
		if err != nil {
			_ = nc.Close()
			return
		}
		if err := c.Handshake(); err != nil {
			_ = nc.Close()
			return
		}
		c.SetSeed(nil)
		// The peer's Conn never reads again, so this drain owns the wire: it can
		// count frames without competing with a frame reader.
		go func() {
			hdr := make([]byte, 9)
			for {
				if _, err := io.ReadFull(nc, hdr); err != nil {
					return
				}
				length := binary.BigEndian.Uint64(hdr[:8])
				if length > 1<<20 {
					return // nothing this peer sends is oversized: framing is off
				}
				if _, err := io.CopyN(io.Discard, nc, int64(length)); err != nil {
					return
				}
				if hdr[8] == 0x02 { // tunnel's opRekey
					rekeyFrames.Add(1)
				}
			}
		}()
		select {
		case <-ctx.Done():
			_ = nc.Close()
		case <-endCmd:
			_ = nc.Close() // raw death, no EOF frame: the parked exchange fails now
		}
	}()
}

// TestRekeyFailureIsTerminal executes the client's terminal rekey-failure path
// (lifecycle.go doRekey's default branch), which was proved dead to
// every test in the repository: a panic injected into that branch left the suite
// green at dcbc071. Deleting the branch, downgrading it to a soft retry, dropping
// its stop(), or misnaming the reason all ship undetected — and forward secrecy
// is what the rotation exists to protect.
//
// The scenario parks a real rekey exchange in flight against a peer that answers
// nothing, then kills that peer's transport: the parked Rekey comes back with a
// terminal error, which is the same default branch a malformed REPLY or a
// failed CONFIRM write takes. The assertions are the contract the branch owns:
// the pinned line exactly once, the reason that drives the exit, the exit itself,
// and no retry (a retrying loop at --rekey 50ms would log many such lines).
//
// The exit is only reachable through the branch: the peer is silent, the client's
// stdin never ends, and nothing here sends a signal, so with the branch neutered
// nothing cancels the session and this test hangs at its own deadline instead.
func TestRekeyFailureIsTerminal(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, rekeyNetinfoPortBase)
	endCmd := make(chan string, 1)
	var rekeyFrames atomic.Int64
	rekeyFatalPeer(t, ctx, addr, clients, sk, endCmd, &rekeyFrames)

	args := []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
		// Rekey fast; keep the liveness bound far outside the test window so the
		// rekey failure is the only cause that can end this session.
		"--rekey", "50ms", "--keepalive", "100ms", "--dead-timeout", "30s"}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, args, blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()
	waitFor(t, 5*time.Second, "the dial line", func() bool {
		return strings.Contains(stderr.String(), "dialing "+addr+" [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n")
	})
	// Observation gate: an INIT is on the wire, so the exchange is parked when
	// its transport is taken away below.
	waitFor(t, 5*time.Second, "a rekey INIT on the wire", func() bool {
		return rekeyFrames.Load() >= 1
	})
	endCmd <- "truncate"

	waitFor(t, 5*time.Second, "the rekey-failed state line", func() bool {
		return strings.Contains(stderr.String(), "client=alice state=rekey-failed err=")
	})

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited after the terminal rekey failure; log:\n%s", stderr.String())
	}
	if exit == nil {
		t.Fatalf("dial exit = 0 after a terminal rekey failure, want exit 1 naming rekey-failed\n%s", stderr.String())
	}
	if code := exitCode(exit); code == 0 {
		t.Fatalf("exitCode(%v) = 0, want 1", exit)
	}
	if got := errString(exit); got != "burrow: session ended by client lifecycle: rekey-failed" {
		t.Errorf("dial exit = %q, want exactly the rekey-failed lifecycle text", got)
	}
	log := stderr.String()
	// The pinned line, exactly once: one failed exchange and no retry, fail
	// closed. A retrying loop would repeat it at the 50 ms tick.
	if got := strings.Count(log, "client=alice state=rekey-failed err="); got != 1 {
		t.Errorf("rekey-failed line count = %d, want exactly 1 (never retry):\n%s", got, log)
	}
	if strings.Contains(log, "client=alice rekey epoch=") {
		t.Errorf("a failed rekey logged a success line:\n%s", log)
	}
	// The recorded reason outranks the truncation the same peer death caused
	// (the documented precedence), so rekey-failed is the only state this
	// session reports.
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "state=") && !strings.Contains(line, "state=rekey-failed") {
			t.Errorf("session reported a state beside rekey-failed: %q\nfull log:\n%s", line, log)
		}
	}
	// And the INIT count stops growing: the exchange was abandoned, not re-issued.
	frozen := rekeyFrames.Load()
	time.Sleep(200 * time.Millisecond)
	if got := rekeyFrames.Load(); got != frozen {
		t.Errorf("rekey INIT frames kept growing after the terminal failure: %d then %d", frozen, got)
	}
}

// Holds the engine-wiring proofs: the trigger table
// driving a real reconnecting client against a fake daemon that is killed and
// respawned, the stdio relay rules across a session gap (suspend, backpressure,
// nothing swallowed, no duplicate stdout), the rule that a re-established
// session configures itself from the NEW session's own record, and the pinned
// attempt/ok/exhausted lines with their exit outcomes.
//
// Everything here is observation-gated: each step waits for the log line or
// counter that proves the previous one landed. No sleep decides an ordering.

// respawnServer is the "kill and respawn" fake: one address serving session
// after session, like a daemon that keeps being restarted. Every session runs a
// complete fresh handshake (auth, tunnel, and in packet mode its own
// network-info record carrying the address the test chose for that session
// index), and ends when the test commands it through end. Nothing about a
// previous session survives into the next one — that is the point.
type respawnServer struct {
	t          *testing.T
	ctx        context.Context
	addr       string
	ring       string // client key ring path
	sk         testServerKey
	plane      string // "" stdio | "packet"
	ipFor      func(n int) netip.Addr
	ip6For     func(n int) netip.Addr
	prefix     int
	marker     string // stdio: prefix for one unique stdout line per session
	readUp     bool   // stdio: drain and record each session's up-direction bytes
	countRekey bool   // stdio: raw-drain and count REKEY frames instead
	// closeOnUpEnd (stdio, with readUp): tear the session down the moment its
	// up-direction stream ends — the client half-closed (EOF frame) or the
	// transport died. This is what a real peer does on a half-close, and it is
	// what lets a stdin-fault test observe the forwarder's published error as
	// the session's dominant cause instead of a later liveness-timeout.
	closeOnUpEnd bool

	// switchAt/sk2 let one server present a DIFFERENT identity from session
	// switchAt onward, so a reconnect test can reach the same address and meet
	// a different server identity. Chosen by the atomic session index, so
	// there is no data race on the swap.
	switchAt int // 0: never switch
	sk2      testServerKey

	sessions atomic.Int64 // accepted and established session indexes
	ready    atomic.Int64 // sessions whose handshake (and record) is done
	consumed atomic.Int64 // test-side: sessions already commanded to die
	upEOF    atomic.Int64 // stdio: sessions whose up-direction stream ended at a real EOF
	rekeys   atomic.Int64
	end      chan string // "truncate" | "eof" ends the current session

	mu     sync.Mutex
	upText []string // per-session up-direction text (1-based index padded at 0)
}

func newRespawnServer(t *testing.T, ctx context.Context, s *respawnServer) *respawnServer {
	t.Helper()
	s.mu.Lock()
	s.upText = []string{""}
	s.mu.Unlock()
	return s
}

// start begins accepting. The test controls when the address comes up, which is
// what lets the first dial itself be a reconnectable attempt.
func (s *respawnServer) start() {
	s.t.Helper()
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		s.t.Fatalf("listen: %v", err)
	}
	go func() {
		<-s.ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.session(nc)
		}
	}()
}

func (s *respawnServer) session(nc net.Conn) {
	n := int(s.sessions.Add(1))
	keyRing, err := auth.LoadKeyRing(s.ring)
	if err != nil {
		_ = nc.Close()
		return
	}
	sk := s.sk
	if s.switchAt > 0 && n >= s.switchAt && len(s.sk2.seed) == ed25519.SeedSize {
		sk = s.sk2
	}
	sess, err := auth.ServerEstablish(s.ctx, nc, auth.ServerConfig{
		KeyRing: keyRing, Timeout: 5 * time.Second, ServerPrivateKeySeed: sk.seed, Plane: s.plane,
	})
	if err != nil {
		_ = nc.Close() // the admission refusal the "rejected" trigger row reads
		return
	}
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
	auth.Zeroize(sess)
	if err != nil {
		_ = nc.Close()
		return
	}
	if err := c.Handshake(); err != nil {
		_ = nc.Close()
		return
	}
	c.SetSeed(nil)
	if s.plane == "packet" {
		ip := netip.MustParseAddr("10.77.0.2")
		if s.ipFor != nil {
			ip = s.ipFor(n)
		}
		var ip6 netip.Addr
		if s.ip6For != nil {
			ip6 = s.ip6For(n)
		}
		pfx := s.prefix
		if pfx == 0 {
			pfx = 24
		}
		if err := writeNetinfoRecord(c, ip, ip6, pfx, 0, 1420); err != nil {
			_ = nc.Close()
			return
		}
	}
	if s.marker != "" {
		_, _ = fmt.Fprintf(c, "%s-%d\n", s.marker, n)
	}
	switch {
	case s.readUp:
		// Record each session's up-direction bytes as they arrive, so a test
		// can observe delivery mid-session rather than only at its end, and
		// count the sessions whose stream ended at a real EOF (the client's
		// stdin drained and half-closed) rather than a teardown error.
		go func() {
			buf := make([]byte, 4096)
			for {
				nr, rerr := c.Read(buf)
				s.mu.Lock()
				for len(s.upText) <= n {
					s.upText = append(s.upText, "")
				}
				s.upText[n] += string(buf[:nr])
				s.mu.Unlock()
				if rerr == io.EOF {
					s.upEOF.Add(1)
					if s.closeOnUpEnd {
						// The client half-closed: a real peer ends the session
						// here, so the client's down pump sees the close and
						// completion runs on the forwarder's published error.
						_ = c.Close()
						_ = nc.Close()
					}
					return
				}
				if rerr != nil {
					if s.closeOnUpEnd {
						_ = c.Close()
						_ = nc.Close()
					}
					return
				}
			}
		}()
	case s.countRekey:
		// Nobody reads the Conn, so this drain owns the wire: it counts REKEY
		// frames (opcode 0x02; the 9-byte header is plaintext) while the
		// client's parked exchange waits for an answer that never comes.
		go func() {
			hdr := make([]byte, 9)
			for {
				if _, err := io.ReadFull(nc, hdr); err != nil {
					return
				}
				length := binary.BigEndian.Uint64(hdr[:8])
				if length > 1<<20 {
					return
				}
				if _, err := io.CopyN(io.Discard, nc, int64(length)); err != nil {
					return
				}
				if hdr[8] == 0x02 {
					s.rekeys.Add(1)
				}
			}
		}()
	}
	s.ready.Add(1)

	select {
	case <-s.ctx.Done():
		_ = c.Close()
		_ = nc.Close()
	case mode := <-s.end:
		switch mode {
		case "truncate": // raw socket death, no EOF frame
			_ = nc.Close()
			<-s.ctx.Done()
			_ = c.Close()
		case "eof": // authenticated EOF frame; the socket stays open
			_ = c.CloseWrite()
			<-s.ctx.Done()
			_ = c.Close()
			_ = nc.Close()
		}
	}
}

func (s *respawnServer) up(n int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < len(s.upText) {
		return s.upText[n]
	}
	return ""
}

// reconnectLineGuard is the key-material guard: a reconnect line, or the refusal line that names
// a refused attempt, carries no long hex blob (no seed, key, or binder
// material). The session id is 32 hex characters, below the blob bound.
var reconnectLineGuard = regexp.MustCompile(`[0-9a-f]{64,}`)

func checkReconnectLineGuard(t *testing.T, log string) {
	t.Helper()
	for _, line := range strings.Split(log, "\n") {
		if (strings.HasPrefix(line, "reconnect ") || strings.Contains(line, " state=rejected ")) &&
			reconnectLineGuard.MatchString(line) {
			t.Errorf("reconnect line leaks a long hex blob: %q", line)
		}
	}
}

// dialLine is the exact per-session dial line a stdio dial writes.
func dialLine(addr string) string {
	return "dialing " + addr + " [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n"
}

// TestStdioTruncateReconnectThenCleanEOF is the truncated-stdio reconnect end-to-end: a stdio
// client with --reconnect whose server dies (raw truncation) mid-session, with
// local stdin still open, reconnects into a full fresh session, keeps feeding
// it from the same stdin in order (nothing swallowed), never repeats
// stdout, and ends 0 on the next session's clean EOF.
func TestStdioTruncateReconnectThenCleanEOF(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		marker: "s", readUp: true, end: make(chan string, 1),
	})
	srv.start()

	stdin, stdinW := io.Pipe()
	stdout, stderr := &safeBuffer{}, &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
			"--keepalive", "60ms", "--dead-timeout", "30s", "--reconnect", "3"},
			stdin, stdout, stderr)
	}()

	waitFor(t, 5*time.Second, "session 1 dialing line", func() bool {
		return strings.Contains(stderr.String(), dialLine(addr)) && srv.ready.Load() >= 1
	})
	// Stdin rides the relay: the chunk must reach session 1's server.
	if _, err := fmt.Fprintln(stdinW, "hello-1"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "hello-1 at the server", func() bool { return strings.Contains(srv.up(1), "hello-1") })

	// Kill the server's socket while the client's stdin is still open: the
	// session ends truncated, the relay parks, and the attempt is scheduled.
	srv.end <- "truncate"
	waitFor(t, 5*time.Second, "the scheduled attempt", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/3 in=") &&
			strings.Contains(stderr.String(), "reason=truncated")
	})
	waitFor(t, 5*time.Second, "session 2 active (fresh dial + ok line)", func() bool {
		return strings.Count(stderr.String(), dialLine(addr)) == 2 &&
			strings.Contains(stderr.String(), "reconnect ok attempt=1/3 session=") &&
			srv.ready.Load() >= 2
	})

	// The relay rule across the gap: the same stdin, in order, delivered to session 2.
	if _, err := fmt.Fprintln(stdinW, "hello-2"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "hello-2 at the new server", func() bool { return strings.Contains(srv.up(2), "hello-2") })

	// Drained stdin: closing stdin must reach the session as a real
	// stream end (the relay's EOF sentinel), not hang the relay and not read as
	// a truncation.
	_ = stdinW.Close()
	waitFor(t, 5*time.Second, "the server saw the client's stream end at EOF", func() bool {
		return srv.upEOF.Load() >= 1
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 (truncated session reconnected, last session ended clean)\n%s", exit, stderr.String())
	}

	log := stderr.String()
	if got := strings.Count(log, "state=truncated"); got != 1 {
		t.Errorf("truncation lines = %d, want exactly 1 (one per dead session):\n%s", got, log)
	}
	if got := strings.Count(log, "reconnect attempt="); got != 1 {
		t.Errorf("attempt lines = %d, want 1:\n%s", got, log)
	}
	if got := strings.Count(log, "reconnect ok "); got != 1 {
		t.Errorf("ok lines = %d, want 1 (the first session never reconnects):\n%s", got, log)
	}
	if strings.Contains(log, "reconnect exhausted") {
		t.Errorf("a successful reconnect reported exhaustion:\n%s", log)
	}
	// No duplicate stdout: every stdout marker arrived exactly once — no reset, no
	// duplication across the session boundary.
	for _, want := range []string{"s-1", "s-2"} {
		if got := strings.Count(stdout.String(), want); got != 1 {
			t.Errorf("stdout marker %s appeared %d times, want exactly 1:\n%s", want, got, stdout.String())
		}
	}
	// And no reconnect or refusal line carried key material.
	checkReconnectLineGuard(t, log)
}

// TestRekeyFailureReconnects is the rekey-failed trigger row end-to-end: a parked
// rekey exchange whose transport dies ends the session terminally for the
// lifecycle (state=rekey-failed, never retried there) but reconnectably for the
// process — a full fresh session, the ok line, and a clean 0 exit after.
func TestRekeyFailureReconnects(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		countRekey: true, end: make(chan string, 1),
	})
	srv.start()

	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
			// Rekey fast; the liveness bound is outside the test window so the
			// rekey failure is the only cause that can end a session.
			"--rekey", "50ms", "--keepalive", "100ms", "--dead-timeout", "30s", "--reconnect", "3"},
			blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()
	waitFor(t, 5*time.Second, "a rekey INIT on the wire", func() bool { return srv.rekeys.Load() >= 1 })
	srv.end <- "truncate" // the parked exchange dies with its transport

	// One kill, two witnesses. The parked rekey exchange fails terminally for the
	// lifecycle (its pinned line, unchanged from the one-session world), and the
	// transport dies mid-exchange so the down pump reports truncation. Both are
	// reconnect rows: `state=rekey-failed` -> yes and
	// `truncated end (state=truncated) / transport error` -> yes —
	// and the pinned line format lets reason= carry either name from the existing
	// vocabulary. Whichever the session loop's classifier observes first names the
	// attempt, per the deliberate decision order in dial.go: a lifecycle
	// reason that exists outranks the truncation the same teardown caused, but the
	// down pump can publish truncation first. So the attempt line's reason is
	// genuinely one of {rekey-failed, truncated} — a race in EMISSION ORDER
	// between two true rows, not an unpinned verdict (observed ~50/50 across
	// repeated runs). What is pinned below so the alternation cannot hide a
	// regression: the reason is exactly that set, named exactly once for
	// attempt=1, and the deterministic row — the lifecycle's own
	// client=alice state=rekey-failed line — appears exactly once, so the test
	// cannot pass if the rekey row vanishes entirely.
	attempt := regexp.MustCompile(`^reconnect attempt=1/3 in=[0-9.]+s reason=(\S+)$`)
	waitFor(t, 5*time.Second, "the failed rekey scheduled an attempt", func() bool {
		log := stderr.String()
		return strings.Contains(log, "client=alice state=rekey-failed err=") &&
			strings.Contains(log, "reconnect attempt=1/3 in=")
	})
	waitFor(t, 5*time.Second, "the reconnected session active", func() bool {
		return strings.Contains(stderr.String(), "reconnect ok attempt=1/3 session=") &&
			strings.Count(stderr.String(), dialLine(addr)) == 2 && srv.ready.Load() >= 2
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 after a successful reconnect\n%s", exit, stderr.String())
	}
	log := stderr.String()
	// The attempt line carries exactly one reason, drawn exactly from the two
	// trigger rows this kill can produce; no third value and no duplicate reason can
	// hide in the alternation.
	var attemptReasons []string
	for _, line := range strings.Split(log, "\n") {
		if m := attempt.FindStringSubmatch(line); m != nil {
			attemptReasons = append(attemptReasons, m[1])
		}
	}
	if got := strings.Count(log, "reconnect attempt="); got != 1 || len(attemptReasons) != 1 {
		t.Fatalf("attempt lines = %d (captured reasons %v), want exactly 1:\n%s", got, attemptReasons, log)
	}
	switch attemptReasons[0] {
	case "rekey-failed", "truncated":
	default:
		t.Errorf("attempt=1 reason=%q, want rekey-failed or truncated (the two trigger rows this kill produces):\n%s", attemptReasons[0], log)
	}
	if got := strings.Count(log, "reconnect ok "); got != 1 {
		t.Errorf("ok lines = %d, want 1 (only the failed session reconnects):\n%s", got, log)
	}
	// The dead session's own vocabulary, unchanged from the one-session world:
	// the lifecycle's rekey-failed line plus its close-time twin. Exactly one
	// exchange failed, and the reconnected session reported no failure at all.
	// This is the deterministic row of the race above: it pins that the lifecycle
	// really recorded rekey-failed, so the test fails even if the attempt line's
	// reason comes out truncated every time.
	if got := strings.Count(log, "client=alice state=rekey-failed err="); got != 1 {
		t.Errorf("rekey-failed lines = %d, want exactly 1 (only the dead session reports it):\n%s", got, log)
	}
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "state=") &&
			!strings.Contains(line, "state=rekey-failed") && !strings.Contains(line, "state=truncated") {
			t.Errorf("a session reported a state beside the failed rekey and its truncation: %q\n%s", line, log)
		}
	}
	checkReconnectLineGuard(t, log)
}

// TestAuthRefusalIsLoggedAndRetried is the rejected trigger row: a client the
// ring does not know is turned away, and every turn-away is both logged (the
// operator's whole diagnosis) and charged against the budget, with the last
// failure and exit 1 at exhaustion.
func TestAuthRefusalIsLoggedAndRetried(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice) // bob is not in the ring
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	srv.start()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "bob", "--identity-file", alice.seedPath, "--reconnect", "2", "--insecure-unpinned"},
		blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want non-zero (exit 1) after exhausting refusals\n%s", err, stderr.String())
	}
	log := stderr.String()
	if got := strings.Count(log, "client=bob state=rejected err="); got != 3 {
		// One refusal per refused session: the initial session plus the two
		// re-establishments the budget allows.
		t.Errorf("refusal lines = %d, want 3 (the initial session and both attempts):\n%s", got, log)
	}
	if !strings.Contains(log, "reconnect exhausted attempts=2 last=rejected") {
		t.Errorf("missing the pinned exhaustion line naming rejected:\n%s", log)
	}
	if got := strings.Count(log, "reconnect attempt="); got != 2 {
		t.Errorf("attempt lines = %d, want 2:\n%s", got, log)
	}
	// The refused sessions never reached the tunnel layer: no dial line, no
	// state line from the end classifier beside the refusal.
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "dialing ") {
			t.Errorf("a refused client logged a dial line: %q\n%s", line, log)
		}
	}
	checkReconnectLineGuard(t, log)
}

// TestIdentityMismatchIsTerminal is the identity trigger row: a pin that does not
// match the server's proof is a config fact, so the run ends immediately —
// exit 1, zero attempts, no reconnect line ever.
func TestIdentityMismatchIsTerminal(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	otherDir := filepath.Join(dir, "other")
	if err := os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wrong := makeTestServerKey(t, otherDir) // the pin the client holds

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	srv.start()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath,
		"--server-key", wrong.pubPath, "--reconnect", "5"},
		blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want exit 1 (identity mismatch is terminal)\n%s", err, stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "reconnect ") {
		t.Errorf("an identity mismatch burned reconnect attempts:\n%s", log)
	}
	if got := srv.sessions.Load(); got != 1 {
		t.Errorf("the fake served %d connections, want exactly 1 (zero retries):\n%s", got, log)
	}
	if !strings.Contains(err.Error(), "identity") {
		t.Errorf("exit = %v, want it to name the identity failure", err)
	}
}

// TestFirstDialFailureIsRetried pins the ruled behavior that the FIRST dial is an
// attempt like any other. Nothing listens yet; the server comes up while the
// client is backing off, and the run then succeeds.
func TestFirstDialFailureIsRetried(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	// No start(): the address is dark for the first attempts.

	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--reconnect", "6", "--insecure-unpinned"},
			blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()

	waitFor(t, 10*time.Second, "the first scheduled attempt", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/6 in=") &&
			strings.Contains(stderr.String(), "reason=connect-failed")
	})
	srv.start() // the respawned daemon finally answers

	waitFor(t, 10*time.Second, "a reconnected session active", func() bool {
		return strings.Contains(stderr.String(), "reconnect ok attempt=") && srv.ready.Load() >= 1
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 (a late server is no failure to a reconnecting client)\n%s", exit, stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "reconnect exhausted") {
		t.Errorf("the client gave up while the server came up:\n%s", log)
	}
	checkReconnectLineGuard(t, log)
}

// TestExhaustionPinsLastFailure pins the exhaustion shape: the budget spent on
// a server that dies every session, the attempt ladder, the exhaustion line
// naming the last state, exit 1 carrying that last failure, and exactly one
// truncation line per dead session.
func TestExhaustionPinsLastFailure(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	srv.start()
	// Every session dies the moment it is up.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if srv.ready.Load() > srv.consumed.Load() {
				srv.consumed.Add(1)
				select {
				case srv.end <- "truncate":
				case <-ctx.Done():
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
		"--keepalive", "60ms", "--dead-timeout", "30s", "--reconnect", "2"},
		blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want exit 1 carrying the last failure\n%s", err, stderr.String())
	}
	log := stderr.String()
	for _, want := range []string{
		"reconnect attempt=1/2 in=", "reconnect attempt=2/2 in=",
		"reconnect exhausted attempts=2 last=truncated",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("missing pinned line %q:\n%s", want, log)
		}
	}
	// Three dead sessions (first + two attempts), one truncation line each.
	if got := strings.Count(log, "state=truncated"); got != 3 {
		t.Errorf("truncation lines = %d, want 3 (one per dead session):\n%s", got, log)
	}
	// Each of the three dead sessions reached the active state before it was
	// killed, so each attempt that succeeded in establishing one reports it:
	// the ok line names the attempt, never the survival.
	if got := strings.Count(log, "reconnect ok "); got != 2 {
		t.Errorf("ok lines = %d, want 2 (one per re-established session):\n%s", got, log)
	}
	checkReconnectLineGuard(t, log)
}

// TestSignalDuringBackoffExitsZero pins the signal rule: SIGINT (the process context
// ending) while the client is waiting out a backoff interrupts the wait, exits
// 0, and starts no further session.
func TestSignalDuringBackoffExitsZero(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase) // nothing ever listens here

	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--reconnect", "5",
			"--insecure-unpinned"},
			blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()

	// Observation gate: the wait is running (the attempt line names its delay).
	waitFor(t, 10*time.Second, "the scheduled attempt (waiting out its delay)", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/5 in=")
	})
	cancel() // the operator's SIGINT

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("exit = %v, want 0 (a signal during the backoff is a class-3 local close)\n%s", err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the signal never interrupted the backoff wait\n%s", stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "reconnect attempt=2/5") {
		t.Errorf("a signal during the backoff charged another attempt:\n%s", log)
	}
	if strings.Contains(log, "reconnect exhausted") {
		t.Errorf("a signalled exit reported exhaustion:\n%s", log)
	}
}

// TestUpReconnectReappliesNewRecord proves the new-record rule without root: the conf-path
// client reconnects onto a server that assigned a DIFFERENT address, and the
// rebuilt interface is configured from the NEW session's record — the dead
// session's state is undone first (LIFO), then the new address, MTU, and routes
// are applied from the new record, and the pinned ok line names the new one.
func TestUpReconnectReappliesNewRecord(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	srv0, cli0 := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv0, cli0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		plane: "packet",
		// Session 1 owns 10.77.0.2; the respawned server reassigns.
		ipFor: func(n int) netip.Addr {
			if n == 1 {
				return netip.MustParseAddr("10.77.0.2")
			}
			return netip.MustParseAddr("10.99.0.2")
		},
		end: make(chan string, 1),
	})
	srv.start()

	confPath := filepath.Join(dir, "client.conf")
	if err := os.WriteFile(confPath, []byte(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = "+addr+"\nClientID = alice\n"+
			"IdentityFile = "+alice.seedPath+"\nServerKey = "+sk.pubPath+"\n"+
			"[Tunnel]\nReconnect = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if cc.Shared.Reconnect != 2 {
		t.Fatalf("conf Reconnect did not reach the client flags: %+v", cc.Shared)
	}
	// Liveness outside the window so only the test's kills end sessions.
	cc.Life = &lifecycleFlags{Keepalive: 60 * time.Millisecond, KeepaliveSet: true, DeadTimeout: 30 * time.Second, DeadSet: true}
	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
	defer clientCancel()

	waitFor(t, 5*time.Second, "session 1 configured from its record", func() bool {
		return containsLine(cmdLines(rec.commands()), "ip addr add 10.77.0.2/32 dev cli0") &&
			strings.Contains(stderr.String(), "netinfo client=alice ip=10.77.0.2")
	})
	// Kill session 1 now that its state is provably applied.
	srv.end <- "truncate"
	waitFor(t, 5*time.Second, "session 2 active with the NEW assignment", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/2 in=") &&
			strings.Contains(stderr.String(), "reconnect ok attempt=1/2 session=") &&
			strings.Contains(stderr.String(), "ip=10.99.0.2 ip6=none") && srv.ready.Load() >= 2
	})
	waitFor(t, 5*time.Second, "the rebuilt interface carries the new address", func() bool {
		return containsLine(cmdLines(rec.commands()), "ip addr add 10.99.0.2/32 dev cli0")
	})

	srv.end <- "eof"
	var exit error
	select {
	case exit = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("up client never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0\n%s", exit, stderr.String())
	}

	// The rollback ordering, read off the applied-command sequence: the
	// dead session's undo walk (addr del 10.77.0.2) completes BEFORE the new
	// session's state lands (addr add 10.99.0.2).
	cmds := cmdLines(rec.commands())
	oldAdd := indexLine(cmds, "ip addr add 10.77.0.2/32 dev cli0")
	oldDel := indexLine(cmds, "ip addr del 10.77.0.2/32 dev cli0")
	newAdd := indexLine(cmds, "ip addr add 10.99.0.2/32 dev cli0")
	if oldAdd < 0 || oldDel < 0 || newAdd < 0 {
		t.Fatalf("address commands missing from the applied sequence:\n%s", strings.Join(cmds, "\n"))
	}
	if oldAdd >= oldDel || oldDel >= newAdd {
		t.Errorf("command order: old add=%d, old del=%d, new add=%d — want add < del < add (undo the dead session, then apply the new record):\n%s",
			oldAdd, oldDel, newAdd, strings.Join(cmds, "\n"))
	}
	// The dead session's netinfo line named the old address; the ok line named
	// the new one — never a stale record.
	if got := strings.Count(stderr.String(), "netinfo client=alice"); got != 2 {
		t.Errorf("netinfo lines = %d, want 2 (one per session):\n%s", got, stderr.String())
	}
	checkReconnectLineGuard(t, stderr.String())
}

// chanReader hands a chunk over only when a reader actually asks for one: the
// send itself is the observation of "the relay started a read".
type chanReader struct{ ch chan []byte }

func (c *chanReader) Read(p []byte) (int, error) {
	b, ok := <-c.ch
	if !ok {
		return 0, io.EOF
	}
	return copy(p, b), nil
}

// TestStdioRelayParksQueuesAndNamesLoss reads the stdio relay rules directly off the
// relay, with no transport in the way: while no session is attached it starts no
// read at all; a chunk read while no session can take it rides the queue and
// reaches the NEXT session in order (nothing swallowed); and a chunk that can
// never be delivered again is counted and named at shutdown instead of dropped
// in silence.
func TestStdioRelayParksQueuesAndNamesLoss(t *testing.T) {
	src := &chanReader{ch: make(chan []byte)}
	stderr := &safeBuffer{}
	r := newStdioRelay(src, stderr, "alice")

	// Parked while detached: a hand-over that nobody consumes proves the relay
	// is not reading stdin between sessions. (A negative check: the send must
	// NOT complete.)
	handover := make(chan struct{})
	go func() { src.ch <- []byte("one"); close(handover) }()
	select {
	case <-handover:
		t.Fatal("the relay read stdin while no session was attached")
	case <-time.After(200 * time.Millisecond):
	}

	// Attaching resumes it, in order.
	prA, pwA := io.Pipe()
	r.attach(pwA)
	waitFor(t, 3*time.Second, "the pending chunk taken up", func() bool {
		select {
		case <-handover:
			return true
		default:
			return false
		}
	})
	buf := make([]byte, 8)
	n, err := prA.Read(buf)
	if err != nil || string(buf[:n]) != "one" {
		t.Fatalf("session A read %q, %v; want \"one\", nil", buf[:n], err)
	}

	// The gap: session A's pipe ends while a second chunk is in flight. The
	// chunk must survive to session B, in order.
	go func() { src.ch <- []byte("two") }()
	r.detach(pwA)
	prB, pwB := io.Pipe()
	r.attach(pwB)
	waitFor(t, 3*time.Second, "the chunk across the gap reaches the next session", func() bool {
		nn, _ := prB.Read(buf) //nolint:errcheck // test pipe
		return nn > 0
	})
	if got := string(buf[:1]); got != "t" {
		t.Fatalf("session B received %q, want the queued \"two\" to arrive intact", got)
	}

	// Undeliverable loss: C never reads, so the chunk stays in the queue when
	// the process ends. The shutdown line names exactly one lost chunk, and C
	// really did receive nothing.
	waitFor(t, 3*time.Second, "the queue drained into session B", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.queued) == 0
	})
	r.detach(pwB)
	prC, pwC := io.Pipe()
	r.attach(pwC)
	go func() { src.ch <- []byte("three") }()
	waitFor(t, 3*time.Second, "the undeliverable chunk held in the queue", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.queued) == 1
	})
	r.Close()
	waitFor(t, 3*time.Second, "the shutdown line names the loss", func() bool {
		return strings.Contains(stderr.String(), "client=alice stdin: 1 chunks dropped at shutdown")
	})
	if nn, _ := prC.Read(buf); nn != 0 { //nolint:errcheck // closed pipe yields EOF
		t.Fatalf("session C received %d bytes after the loss was named", nn)
	}
	_ = prC.Close()
	_ = prB.Close()
	_ = prA.Close()
}

func indexLine(lines []string, want string) int {
	for i, l := range lines {
		if l == want {
			return i
		}
	}
	return -1
}

// TestStdioRelayReadErrorExitsNonZero pins the non-EOF stdin read fix: a non-EOF stdin read
// error under --reconnect must exit non-zero naming the stdin fault, matching
// the engine-off path. The relay records the error sticky and first-wins, and
// closes the pipe with CloseWithError so the session's forwarder sees the real
// fault instead of a polite EOF.
//
// Mutation: drop the readErr sticky (record only eof) → the pipe closes with a
// plain Close, the forwarder sees io.EOF, the session classifies clean, and
// the exit is 0 — this test goes red.
func TestStdioRelayReadErrorExitsNonZero(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, exitHonestyPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
		readUp: true, closeOnUpEnd: true,
	})
	srv.start()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--reconnect", "2", "--insecure-unpinned"},
		errReader{err: syscall.EIO}, io.Discard, stderr)
	if err == nil || exitCode(err) == 0 {
		t.Fatalf("exit = %v, want non-zero naming the stdin fault\n%s", err, stderr.String())
	}
	// The exit must name the stdin fault itself, not a downstream symptom: the
	// error chain carries the real errno (EIO renders as "input/output error").
	if !errors.Is(err, syscall.EIO) {
		t.Errorf("exit = %v, want it to name the stdin fault (EIO)\n%s", err, stderr.String())
	}
}

// TestTriggerTableKeysOnSentinels pins the sentinel-keyed trigger fix: the trigger table branches
// on errors.Is against the exported auth sentinels, not on prose. The consumer
// rows must stay green when the refusal prose is reworded — the sentinels are
// the contract, the message text is not.
//
// Mutation: swap errors.Is for strings.Contains of the old prose → the rows
// go red when the prose is reworded.
// rewordedProofError is a test stand-in for the production proofError (auth):
// its message is a REWORDED string that contains none of the pinned prose,
// while errors.Is still finds the joined sentinels via Unwrap — exactly the
// shape a wording change leaves behind. It is what makes the sentinel pin a
// real contract rather than a prose coincidence.
type rewordedProofError struct {
	msg       string
	sentinels []error
}

func (e rewordedProofError) Error() string { return e.msg }
func (e rewordedProofError) Unwrap() []error {
	return e.sentinels
}

func TestTriggerTableKeysOnSentinels(t *testing.T) {
	// Each error Is ErrServerIdentity (so the trigger table enters the proof
	// branch) AND the specific transient sentinel, but carries a REWORDED
	// message. A strings.Contains match on the old prose would miss all three.
	refused := rewordedProofError{"reworded refusal prose that pins no pinned words", []error{auth.ErrServerIdentity, auth.ErrProofRefused}}
	truncated := rewordedProofError{"reworded truncated prose that pins no pinned words", []error{auth.ErrServerIdentity, auth.ErrProofTruncated}}
	// The pin-mismatch shape: ErrServerIdentity with no transient sentinel joined.
	mismatch := rewordedProofError{"reworded mismatch prose that pins no pinned words", []error{auth.ErrServerIdentity}}

	for _, tc := range []struct {
		name      string
		err       error
		wantState string
		wantRetry bool
	}{
		{"refusal", refused, "rejected", true},
		{"truncated", truncated, "connect-failed", true},
		{"mismatch", mismatch, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, retry := reconnectEnd(sessionOutcome{err: tc.err, stage: stageAuth})
			if state != tc.wantState || retry != tc.wantRetry {
				t.Errorf("reconnectEnd = (%q, %v), want (%q, %v)", state, retry, tc.wantState, tc.wantRetry)
			}
		})
	}
}

// TestAfterSessionSignalOvershadowsAttemptError pins the signal row's exit
// shape at the loop: a cancelled context mid-attempt leaves a failed command
// as the session's error (a canceled `ip route get` re-pinning the endpoint is
// the observed shape), and the signal still outranks that failure — exit 0.
// Without the engine the session's own error still stands.
func TestAfterSessionSignalOvershadowsAttemptError(t *testing.T) {
	attemptErr := errors.New("up: egress lookup for 127.0.0.1 failed: ip route get: context canceled")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	enabled := newReconnectLoop(ctx, newReconnectPolicy(3, io.Discard), "alice", io.Discard)
	err, retry := enabled.afterSession(sessionOutcome{err: attemptErr, signal: true, stage: stageDial})
	if retry {
		t.Errorf("reconnect retried after a signal: err=%v", err)
	}
	if err != nil {
		t.Errorf("afterSession err = %v, want nil (the signal outranks the failure)", err)
	}

	disabled := newReconnectLoop(ctx, newReconnectPolicy(0, io.Discard), "alice", io.Discard)
	err, retry = disabled.afterSession(sessionOutcome{err: attemptErr, signal: true, stage: stageDial})
	if retry {
		t.Errorf("engine-off run retried: err=%v", err)
	}
	if err != attemptErr {
		t.Errorf("engine-off afterSession err = %v, want the session's own error", err)
	}
}

// TestAfterSessionSignalWithErrorEmitsOneLine pins the signal+error coexistence rule: a
// signal that lands with a genuine session error recorded alongside it emits exactly one
// line naming the error and still exits 0; a signal-only end emits no line; an error-only
// end keeps the error standalone (the failure stands as the reconnect trigger).
//
// Mutation: swallow the error on the signal row without naming it → the line is missing
// (red). Revert to the pre-existing silence and the test below fails.
func TestAfterSessionSignalWithErrorEmitsOneLine(t *testing.T) {
	attemptErr := errors.New("up: egress lookup for 127.0.0.1 failed: ip route get: context canceled")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	logBuf := &safeBuffer{}
	enabled := newReconnectLoop(ctx, newReconnectPolicy(3, io.Discard), "alice", logBuf)
	err, retry := enabled.afterSession(sessionOutcome{err: attemptErr, signal: true, stage: stageDial})
	if retry {
		t.Errorf("reconnect retried after a signal: err=%v", err)
	}
	if err != nil {
		t.Errorf("afterSession err = %v, want nil (the signal outranks the failure)", err)
	}
	wantLine := "up: stopped by signal; last session error: " + flatErr(attemptErr)
	if got := logBuf.String(); !strings.Contains(got, wantLine+"\n") {
		t.Errorf("signal+error log = %q, want the one line %q", got, wantLine)
	}
	if n := strings.Count(logBuf.String(), "up: stopped by signal"); n != 1 {
		t.Errorf("signal+error emitted %d stopped-by-signal lines, want exactly 1", n)
	}

	// Signal-only: byte-identical to today — no line at all.
	signalOnly := &safeBuffer{}
	enabled2 := newReconnectLoop(ctx, newReconnectPolicy(3, io.Discard), "alice", signalOnly)
	err, retry = enabled2.afterSession(sessionOutcome{signal: true, stage: stageDial})
	if retry {
		t.Errorf("signal-only retried: err=%v", err)
	}
	if err != nil {
		t.Errorf("signal-only afterSession err = %v, want nil", err)
	}
	if got := signalOnly.String(); got != "" {
		t.Errorf("signal-only log = %q, want empty (byte-identical)", got)
	}

	// Error-only: the failure stays the reconnect trigger (the loop retries);
	// no stopped-by-signal line.
	only := &safeBuffer{}
	fresh, freshCancel := context.WithCancel(context.Background())
	defer freshCancel()
	enabled3 := newReconnectLoop(fresh, newReconnectPolicy(3, io.Discard), "alice", only)
	err, retry = enabled3.afterSession(sessionOutcome{err: attemptErr, stage: stageDial})
	if err != nil {
		t.Errorf("error-only afterSession err = %v, want the retry shape", err)
	}
	if !retry {
		t.Error("error-only afterSession retry = false, want the reconnect shape")
	}
	if got := only.String(); strings.Contains(got, "stopped by signal") {
		t.Errorf("error-only log = %q, want no stopped-by-signal line", got)
	}
}

// TestStdoutSentinelIsTerminalRow pins the terminal stdout row: a sentinel-wrapped
// stdout write failure is the only shape that ends the budget, and a raw transport
// EPIPE (a genuine transport write failure, never wrapped) classifies on its own
// rows instead — never as the terminal stdout row.
//
// Mutation: match the terminal row on any errors.Is(err, syscall.EPIPE) shape →
// the EPIPE transport case goes red.
func TestStdoutSentinelIsTerminalRow(t *testing.T) {
	// A wrapped stdout failure: the consumer is gone for the rest of the process.
	wrapped := fmt.Errorf("%w: %v", errStdoutWrite, syscall.EPIPE)
	state, retry := reconnectEnd(sessionOutcome{err: wrapped, stage: stageSession})
	if retry {
		t.Errorf("terminal stdout row retry = true, state = %q", state)
	}
	if state != "" {
		t.Errorf("terminal stdout row state = %q, want empty", state)
	}

	// A raw EPIPE from the transport chain (never sentinel-wrapped) must not
	// terminalize: the chain classifies on its own rows.
	raw := fmt.Errorf("tunnel: %w", syscall.EPIPE)
	state, retry = reconnectEnd(sessionOutcome{err: raw, stage: stageSession})
	if retry == false && state == "" {
		t.Errorf("raw EPIPE classified as terminal stdout row (state=%q retry=%v)", state, retry)
	}
}
