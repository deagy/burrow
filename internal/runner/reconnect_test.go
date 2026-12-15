package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/auth"
)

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
	p := NewReconnectPolicy(6, &log).withJitter(halfJitter)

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
				p := NewReconnectPolicy(100, io.Discard).withJitter(tc.jitter)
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
			p := NewReconnectPolicy(5, io.Discard).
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
	p := NewReconnectPolicy(2, &log).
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
		p := NewReconnectPolicy(n, &log).withJitter(fixedJitter(time.Second))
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
	p := NewReconnectPolicy(3, &log).withJitter(func(max time.Duration) time.Duration {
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
	p := NewReconnectPolicy(2, &log).withJitter(halfJitter)
	p.nextBackoff("evicted")
	p.logOK(1, NewSessionID(), netip.MustParseAddr("10.77.0.7"), netip.MustParseAddr("fd00::7"))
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
// machine's device or stdout. The last three are the refusals the server named
// by record: terminal, and never charged — refused-suite and unsupported-version
// for the reasons this build names, refused for an understood record whose
// reason is beyond this build's names (contract §8). The sa-expired entry is the
// kernel SA lifetime/expiry failure class: a session that ended because its ESP
// state expired and reprogramming could not rescue it — reconnectable, never a
// refusal. The final entry, esp-path-dead, is the kernel ESP data-path liveness
// failure class: a session that ended because the in-band echo probe declared
// the data path dead — reconnectable, never a refusal.
func TestReconnectStatesVocabulary(t *testing.T) {
	want := []string{"rekey-failed", "liveness-timeout", "truncated", "connect-failed",
		"device-failure", "local-failure", "rejected", "evicted",
		"unsupported-version", "refused-suite", "refused", "sa-expired",
		"esp-path-dead"}
	if got := strings.Join(reconnectStates, ","); got != strings.Join(want, ",") {
		t.Errorf("reconnect states = %s, want %s", got, strings.Join(want, ","))
	}
}

// TestReconnectDisabledIsSilent pins the default-off engine rule: a zero budget is
// disabled, grants nothing, charges nothing, and writes nothing — so a client
// built with the default behaves exactly as it did without the feature.
func TestReconnectDisabledIsSilent(t *testing.T) {
	var log bytes.Buffer
	p := NewReconnectPolicy(0, &log)
	if p.Enabled() {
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
	var nilPolicy *ReconnectPolicy
	if nilPolicy.Enabled() {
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
		flag    ReconnectFlag
		role    string
		auth    bool
		wantErr string // exact message; empty means accepted
	}{
		{name: "unset accepted on a one-shot dial", flag: ReconnectFlag{}, role: "dial"},
		{name: "unset accepted on serve", flag: ReconnectFlag{}, role: "serve"},
		{
			name: "explicit 0 on a one-shot dial refused",
			flag: ReconnectFlag{Budget: 0, Set: true}, role: "dial",
			wantErr: ReconnectAuthRequiredMsg,
		},
		{
			name: "unauthenticated dial refused",
			flag: ReconnectFlag{Budget: 5, Set: true}, role: "dial",
			wantErr: ReconnectAuthRequiredMsg,
		},
		{
			name: "serve refused even though it is authenticated",
			flag: ReconnectFlag{Budget: 5, Set: true}, role: "serve", auth: true,
			wantErr: ReconnectClientOnlyMsg,
		},
		{name: "authenticated dial accepts an explicit 0", flag: ReconnectFlag{Budget: 0, Set: true}, role: "dial", auth: true},
		{name: "authenticated dial accepts the bound", flag: ReconnectFlag{Budget: 1000, Set: true}, role: "dial", auth: true},
		{
			name: "above the bound refused",
			flag: ReconnectFlag{Budget: 1001, Set: true}, role: "dial", auth: true,
			wantErr: "burrow: --reconnect must be 0..1000, got 1001",
		},
		{
			name: "negative refused",
			flag: ReconnectFlag{Budget: -1, Set: true}, role: "dial", auth: true,
			wantErr: "burrow: --reconnect must be 0..1000, got -1",
		},
		{
			name: "a wild value is refused before the role rule",
			flag: ReconnectFlag{Budget: 1001}, role: "dial", auth: true,
			wantErr: "burrow: --reconnect must be 0..1000, got 1001",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.flag.Validate(tc.role, tc.auth)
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
		flag      ReconnectFlag
		want      int
		wantSet   bool
		wantErr   string
	}{
		{name: "neither side: default off", want: 0, wantSet: false},
		{name: "conf only", confValue: 4, confSet: true, want: 4, wantSet: true},
		{name: "conf only, explicit zero", confValue: 0, confSet: true, want: 0, wantSet: true},
		{name: "flag only", flag: ReconnectFlag{Budget: 7, Set: true}, want: 7, wantSet: true},
		{name: "both equal", confValue: 7, confSet: true, flag: ReconnectFlag{Budget: 7, Set: true}, want: 7, wantSet: true},
		{
			name: "disagreement refused", confValue: 3, confSet: true, flag: ReconnectFlag{Budget: 5, Set: true},
			want: 3, wantSet: true, wantErr: "conflict",
		},
		{
			name: "flag above the bound refused against a valid conf", confValue: 3, confSet: true,
			flag: ReconnectFlag{Budget: 5000, Set: true}, want: 3, wantSet: true,
			wantErr: "burrow: --reconnect must be 0..1000, got 5000",
		},
	}
	const confPath = "/etc/burrow/client.conf"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shared := &conf.Tunnel{Reconnect: tc.confValue, ReconnectSet: tc.confSet}
			err := tc.flag.ResolveUp(confPath, shared)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("resolveUp accepted the run, want %q", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error %q does not contain %q", err, tc.wantErr)
				}
				if tc.wantErr == "conflict" {
					want := fmt.Sprintf(reconnectConflictFmt, tc.flag.Budget, tc.confValue, confPath)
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
				sc, serr := conf.LoadServerConf(path)
				err = serr
				if serr == nil {
					got, gotSet = sc.Shared.Reconnect, sc.Shared.ReconnectSet
				}
			} else {
				cc, cerr := conf.LoadClientConf(path)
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
	r := NewStdioRelay(src, stderr, "alice")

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
	r.Attach(pwA)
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
	r.Detach(pwA)
	prB, pwB := io.Pipe()
	r.Attach(pwB)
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
	r.Detach(pwB)
	prC, pwC := io.Pipe()
	r.Attach(pwC)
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
			state, retry := reconnectEnd(SessionOutcome{Err: tc.err, Stage: StageAuth})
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
	enabled := NewReconnectLoop(ctx, NewReconnectPolicy(3, io.Discard), "alice", io.Discard)
	err, retry := enabled.AfterSession(SessionOutcome{Err: attemptErr, Signal: true, Stage: StageDial})
	if retry {
		t.Errorf("reconnect retried after a signal: err=%v", err)
	}
	if err != nil {
		t.Errorf("afterSession err = %v, want nil (the signal outranks the failure)", err)
	}

	disabled := NewReconnectLoop(ctx, NewReconnectPolicy(0, io.Discard), "alice", io.Discard)
	err, retry = disabled.AfterSession(SessionOutcome{Err: attemptErr, Signal: true, Stage: StageDial})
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
	enabled := NewReconnectLoop(ctx, NewReconnectPolicy(3, io.Discard), "alice", logBuf)
	err, retry := enabled.AfterSession(SessionOutcome{Err: attemptErr, Signal: true, Stage: StageDial})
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
	enabled2 := NewReconnectLoop(ctx, NewReconnectPolicy(3, io.Discard), "alice", signalOnly)
	err, retry = enabled2.AfterSession(SessionOutcome{Signal: true, Stage: StageDial})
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
	enabled3 := NewReconnectLoop(fresh, NewReconnectPolicy(3, io.Discard), "alice", only)
	err, retry = enabled3.AfterSession(SessionOutcome{Err: attemptErr, Stage: StageDial})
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

// TestSignalDuringBackoffExitsZeroWithoutAnotherAttempt pins the loop's
// signal-during-backoff row: when the operator's stop lands while the loop is
// waiting out a reconnect delay, the process exits 0 and no further attempt is
// charged — the interrupted wait neither consumes budget nor schedules another
// session. The context is cancelled before the wait is entered, which is the
// shape a signal produces mid-backoff; the wait then returns immediately and
// deterministically, with no timing dependence on the jittered delay.
//
// Mutation: return the attempt error (exit 1) on the interrupted wait, or
// record the scheduled attempt before the wait returns, and this test reddens.
func TestSignalDuringBackoffExitsZeroWithoutAnotherAttempt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the stop signal arrives during the backoff wait
	loop := NewReconnectLoop(ctx, NewReconnectPolicy(3, io.Discard), "alice", io.Discard)
	err, retry := loop.AfterSession(SessionOutcome{
		Err:   errors.New("dial tcp 127.0.0.1:7: connect: connection refused"),
		Stage: StageDial,
	})
	if err != nil {
		t.Errorf("signal during backoff: err = %v, want nil (exit 0)", err)
	}
	if retry {
		t.Error("signal during backoff: retry = true, want no further attempt")
	}
	if loop.attempt != 0 {
		t.Errorf("signal during backoff charged attempt %d, want 0 (nothing scheduled)", loop.attempt)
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
	state, retry := reconnectEnd(SessionOutcome{Err: wrapped, Stage: StageSession})
	if retry {
		t.Errorf("terminal stdout row retry = true, state = %q", state)
	}
	if state != "" {
		t.Errorf("terminal stdout row state = %q, want empty", state)
	}

	// A raw EPIPE from the transport chain (never sentinel-wrapped) must not
	// terminalize: the chain classifies on its own rows.
	raw := fmt.Errorf("tunnel: %w", syscall.EPIPE)
	state, retry = reconnectEnd(SessionOutcome{Err: raw, Stage: StageSession})
	if retry == false && state == "" {
		t.Errorf("raw EPIPE classified as terminal stdout row (state=%q retry=%v)", state, retry)
	}
}

// assertNoSeedLeak fails when the seed material shows up in b, either as raw
// bytes or hex encoded.
func assertNoSeedLeak(t *testing.T, name string, b, seed []byte) {
	t.Helper()
	if len(seed) == 0 {
		t.Fatal("the seed must not be empty")
	}
	if bytes.Contains(b, seed) {
		t.Errorf("%s contains the raw seed bytes", name)
	}
	if bytes.Contains(b, []byte(fmt.Sprintf("%x", seed))) {
		t.Errorf("%s contains the hex encoded seed", name)
	}
}

// readBounded reads from r within d; on timeout it fails the test with a
// parked-read message instead of hanging. Same shape as readWithin in
// daemon_unix_test.go, but returns bytes instead of a string.
func readBounded(t *testing.T, r io.Reader, d time.Duration, what string, buf []byte) (int, error) {
	t.Helper()
	type res struct {
		n   int
		err error
	}
	ch := make(chan res, 1)
	go func() {
		n, err := r.Read(buf)
		ch <- res{n, err}
	}()
	select {
	case got := <-ch:
		if got.n == 0 && got.err != nil {
			return 0, got.err
		}
		return got.n, got.err
	case <-time.After(d):
		t.Fatalf("%s: parked for %s (bounded read)", what, d)
		return 0, nil
	}
}

// TestStdioRelayWriteErrorAdvancesConsumedBytes pins a write that
// fails after consuming bytes must not re-deliver them. 64 KiB queued as one
// chunk, consumer reads 32 KiB, Detach closes the pipe mid-write, and the
// re-attached session must receive ONLY the undelivered tail.
func TestStdioRelayWriteErrorAdvancesConsumedBytes(t *testing.T) {
	chunk := make([]byte, 64*1024)
	for i := range chunk {
		if i < 32*1024 {
			chunk[i] = 'a'
		} else {
			chunk[i] = 'b'
		}
	}
	tail := make([]byte, 32*1024)
	copy(tail, chunk[32*1024:])

	src := &chanReader{ch: make(chan []byte, 1)}
	src.ch <- chunk
	stderr := &safeBuffer{}
	r := NewStdioRelay(src, stderr, "alice")

	prA, pwA := io.Pipe()
	r.Attach(pwA)
	buf := make([]byte, 32*1024)
	n, err := readBounded(t, prA, 5*time.Second, "session A read", buf)
	if err != nil {
		t.Fatalf("session A read: %v", err)
	}
	if n != 32*1024 {
		t.Fatalf("session A read %d bytes, want 32768", n)
	}
	r.Detach(pwA) // closes the pipe mid-write; the relay sees n=32KiB, error

	prB, pwB := io.Pipe()
	r.Attach(pwB)
	got := make([]byte, 0, 32*1024)
	rest := make([]byte, 32*1024)
	for len(got) < 32*1024 {
		m, err := readBounded(t, prB, 5*time.Second, "session B read", rest)
		if err != nil {
			t.Fatalf("session B read: %v (got %d of %d bytes)", err, len(got), 32*1024)
		}
		got = append(got, rest[:m]...)
	}
	if !bytes.Equal(got, tail) {
		t.Fatalf("session B received %d bytes; want only the undelivered tail (%d bytes)", len(got), len(tail))
	}
	_ = prA.Close()
	_ = prB.Close()
	r.Close()
}
