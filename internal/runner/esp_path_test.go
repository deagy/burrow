package runner

// esp_path_test.go covers the ESP data-path liveness probe (esp_path.go) with
// non-root unit tests: the pure miss-streak decision logic, the echo-reply
// classification, the ICMP checksum, and the probe loop's exit and dead
// transitions driven through a scripted fake transport. No testify; hand-written
// assertions.

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// scriptedProbe is a fake espPathProbe: send always succeeds (or returns a
// scripted error), waitReply pops one scripted outcome per call, and close marks
// the probe closed. A unit test scripts the outcomes to drive the decision
// logic without real socket I/O.
type scriptedProbe struct {
	sendErr  error
	replies  []probeOutcome
	idx      int
	mu       sync.Mutex
	closedOK bool
}

type probeOutcome struct {
	alive bool
	err   error
}

func (p *scriptedProbe) send() error { return p.sendErr }

func (p *scriptedProbe) waitReply() (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idx < len(p.replies) {
		o := p.replies[p.idx]
		p.idx++
		return o.alive, o.err
	}
	// Default: a clean miss (the path did not answer).
	return false, nil
}

func (p *scriptedProbe) close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closedOK = true
	return nil
}

// TestESPPathLivenessDeadAfterConsecutiveMisses pins the dead bound: the path
// is declared dead exactly when the miss streak crosses deadAfter. A reply
// resets the streak, so only CONSECUTIVE misses count.
func TestESPPathLivenessDeadAfterConsecutiveMisses(t *testing.T) {
	l := newESPPathLiveness(3)
	if l.Record(false) {
		t.Fatal("first miss must not dead the path")
	}
	if l.missStreak != 1 {
		t.Fatalf("streak after first miss = %d, want 1", l.missStreak)
	}
	if l.Record(false) {
		t.Fatal("second miss must not dead the path")
	}
	if !l.Record(false) {
		t.Fatal("third consecutive miss must dead the path")
	}
	if l.missStreak != 3 {
		t.Fatalf("streak at dead = %d, want 3", l.missStreak)
	}
}

// TestESPPathLivenessReplyResetsStreakNoFalsePositive pins the no-false-positive
// law: a path that answers is never declared dead, even across many probes. A
// reply resets the streak to zero, so interleaved misses can never cross the
// bound while replies keep arriving.
func TestESPPathLivenessReplyResetsStreakNoFalsePositive(t *testing.T) {
	l := newESPPathLiveness(3)
	// Miss, miss, reply (resets), miss, miss, reply, ... — the streak never
	// reaches 3 because every reply clears it.
	for i := 0; i < 20; i++ {
		if l.Record(false) {
			t.Fatalf("iteration %d: miss must not dead while replies keep arriving", i)
		}
		if l.Record(false) {
			t.Fatalf("iteration %d: second miss must not dead while replies keep arriving", i)
		}
		if l.Record(true) {
			t.Fatalf("iteration %d: a reply must never dead the path", i)
		}
		if l.missStreak != 0 {
			t.Fatalf("iteration %d: streak after reply = %d, want 0", i, l.missStreak)
		}
	}
}

// TestESPPathLivenessDeadAfterOne pins the parameterized bound: with deadAfter=1
// a single miss deads the path (the decision logic is driven by the bound, not
// by a hardcoded count).
func TestESPPathLivenessDeadAfterOne(t *testing.T) {
	l := newESPPathLiveness(1)
	if !l.Record(false) {
		t.Fatal("with deadAfter=1 a single miss must dead the path")
	}
}

// TestESPClassifyEchoReply pins the echo-reply classification: only a true echo
// reply (type 0, code 0) carrying the probe's id from the probe's target counts
// as the path answering. A type-3 destination-unreachable — the kernel's
// no-state notification — is a miss, not life (the AK3b blackhole semantics).
func TestESPClassifyEchoReply(t *testing.T) {
	target := netip.MustParseAddr("10.98.1.2")
	wantID := uint16(0x1234)

	// buildEchoReply assembles a full IP datagram whose ICMP payload is an echo
	// reply (or whatever type/code the test wants) sourced from src.
	buildEchoReply := func(typ, code byte, id uint16, src netip.Addr) []byte {
		ip := make([]byte, 20)
		ip[0] = 0x45 // version 4, IHL 5 (20-byte header)
		ip[9] = 1    // TTL
		copy(ip[12:16], src.AsSlice())
		icmp := []byte{typ, code, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(icmp[2:4], 0) // checksum placeholder
		binary.BigEndian.PutUint16(icmp[4:6], id)
		msg := append(ip, icmp...)
		return msg
	}

	t.Run("matching echo reply is alive", func(t *testing.T) {
		msg := buildEchoReply(0, 0, wantID, target)
		if !espEchoReplyMatches(msg, wantID, target) {
			t.Fatal("a type-0 echo reply with the right id and src must count as alive")
		}
	})
	t.Run("type-3 no-state notification is a miss", func(t *testing.T) {
		msg := buildEchoReply(3, 0, wantID, target)
		if espEchoReplyMatches(msg, wantID, target) {
			t.Fatal("a type-3 destination-unreachable must be a miss, not life")
		}
	})
	t.Run("wrong id is a miss", func(t *testing.T) {
		msg := buildEchoReply(0, 0, wantID+1, target)
		if espEchoReplyMatches(msg, wantID, target) {
			t.Fatal("an echo reply with the wrong id must be a miss")
		}
	})
	t.Run("wrong source is a miss", func(t *testing.T) {
		msg := buildEchoReply(0, 0, wantID, netip.MustParseAddr("10.98.1.9"))
		if espEchoReplyMatches(msg, wantID, target) {
			t.Fatal("an echo reply from the wrong source must be a miss")
		}
	})
	t.Run("truncated datagram is a miss", func(t *testing.T) {
		msg := buildEchoReply(0, 0, wantID, target)[:10]
		if espEchoReplyMatches(msg, wantID, target) {
			t.Fatal("a truncated datagram must be a miss")
		}
	})
	t.Run("empty datagram is a miss", func(t *testing.T) {
		if espEchoReplyMatches(nil, wantID, target) {
			t.Fatal("an empty datagram must be a miss")
		}
	})
}

// TestICMPChecksumRoundTrip pins the checksum's receiver-verification law: after
// inserting the computed checksum into the message, recomputing the checksum over
// the whole checksummed message yields zero (a correct checksum re-checks to
// zero). It also exercises an odd-length message, where the trailing byte is
// padded as the high-order octet of a 16-bit word, and a corrupted checksum that
// must fail verification.
func TestICMPChecksumRoundTrip(t *testing.T) {
	// An odd-length message (8-byte header + 21-byte payload = 29 bytes).
	msg := []byte{8, 0, 0, 0, 0x12, 0x34, 0, 1}
	msg = append(msg, []byte(espPathProbePayload)...)
	if len(msg)%2 != 1 {
		t.Fatalf("test message length = %d, want odd", len(msg))
	}
	// Insert the computed checksum, then recompute over the checksummed message:
	// the receiver's verification law says a correct checksum re-checks to zero.
	checksum := icmpChecksum(msg)
	binary.BigEndian.PutUint16(msg[2:4], checksum)
	if got := icmpChecksum(msg); got != 0 {
		t.Fatalf("recomputed checksum over a valid message = %#04x, want 0", got)
	}
	// A corrupted checksum must fail verification.
	binary.BigEndian.PutUint16(msg[2:4], checksum^0x0001)
	if got := icmpChecksum(msg); got == 0 {
		t.Fatal("a corrupted checksum must fail verification")
	}
}

// TestRunESPPathProbeExitPaths pins that the probe loop returns without naming
// the path dead when the context is cancelled or stop is closed. The first probe
// still fires on the scripted transport, but the loop exits before any dead
// transition.
func TestRunESPPathProbeExitPaths(t *testing.T) {
	t.Run("cancelled context exits without dead", func(t *testing.T) {
		probe := &scriptedProbe{}
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // already cancelled before the loop starts
		deadCalled := false
		done := make(chan struct{})
		go func() {
			runESPPathProbe(ctx, make(chan struct{}), probe, func() { deadCalled = true }, nil, nil)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("runESPPathProbe did not return on a cancelled context")
		}
		if deadCalled {
			t.Fatal("a cancelled context must not name the path dead")
		}
	})
	t.Run("closed stop exits without dead", func(t *testing.T) {
		probe := &scriptedProbe{}
		stop := make(chan struct{})
		close(stop)
		deadCalled := false
		done := make(chan struct{})
		go func() {
			runESPPathProbe(context.Background(), stop, probe, func() { deadCalled = true }, nil, nil)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("runESPPathProbe did not return on a closed stop")
		}
		if deadCalled {
			t.Fatal("a closed stop must not name the path dead")
		}
	})
}

// TestRunESPPathProbeNamesDeadOnceOnMisses pins the dead transition at the loop
// level: an always-missing path is named dead exactly once, and the loop returns
// after naming it. The scripted transport answers each waitReply with a clean
// miss, so the miss streak crosses the bound and dead fires.
func TestRunESPPathProbeNamesDeadOnceOnMisses(t *testing.T) {
	probe := &scriptedProbe{} // default: every waitReply is a clean miss
	var mu sync.Mutex
	deadCount := 0
	dead := func() {
		mu.Lock()
		deadCount++
		mu.Unlock()
	}
	done := make(chan struct{})
	go func() {
		runESPPathProbe(context.Background(), make(chan struct{}), probe, dead, nil, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("runESPPathProbe did not return (dead never fired)")
	}
	mu.Lock()
	defer mu.Unlock()
	if deadCount != 1 {
		t.Fatalf("dead fired %d times, want exactly 1", deadCount)
	}
}

// TestRunESPPathProbeLivePathNeverDeads pins the loop-level no-false-positive
// law: a path that answers every probe is never named dead, even as the loop
// runs across several probe cycles. The scripted transport replies to each
// waitReply, so the miss streak never crosses the bound.
func TestRunESPPathProbeLivePathNeverDeads(t *testing.T) {
	// Script enough alive replies to cover the immediate probe plus the first
	// couple of ticker cycles; beyond that the default is a miss, but the test
	// cancels the context before the streak can cross the bound.
	probe := &scriptedProbe{replies: []probeOutcome{
		{alive: true}, {alive: true}, {alive: true}, {alive: true}, {alive: true},
	}}
	deadCalled := false
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runESPPathProbe(ctx, make(chan struct{}), probe, func() { deadCalled = true }, nil, nil)
		close(done)
	}()
	// Cancel well before the miss streak could cross the bound (the first probe
	// is answered, so the streak is reset; only misses would build it up, and
	// the scripted replies keep answering).
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runESPPathProbe did not return after cancellation")
	}
	if deadCalled {
		t.Fatal("a live path must never be named dead")
	}
}

// TestESPPathLivenessResetClearsStreak pins the streak reset used while a
// planned rekey is underway: Reset clears the miss streak without changing the
// dead bound, so misses accumulated before or during the churn never carry into
// the post-cycle count. Only fresh misses after the reset can cross the bound.
func TestESPPathLivenessResetClearsStreak(t *testing.T) {
	l := newESPPathLiveness(3)
	if l.Record(false) {
		t.Fatal("first miss must not dead the path")
	}
	if l.Record(false) {
		t.Fatal("second miss must not dead the path")
	}
	if l.missStreak != 2 {
		t.Fatalf("streak before reset = %d, want 2", l.missStreak)
	}
	l.Reset()
	if l.missStreak != 0 {
		t.Fatalf("streak after reset = %d, want 0", l.missStreak)
	}
	// Fresh misses after the reset start from zero: two of them must not dead.
	if l.Record(false) {
		t.Fatal("first fresh miss after reset must not dead the path")
	}
	if l.Record(false) {
		t.Fatal("second fresh miss after reset must not dead the path")
	}
	if !l.Record(false) {
		t.Fatal("third fresh miss after reset must dead the path")
	}
}

// rekeyFlag is a test-owned rekey-in-progress signal: probes counts every call
// of the accessor (one per probe cycle), and the flag flips off once the stale
// window has run. It doubles as the probe counter for the loop-level tests.
type rekeyFlag struct {
	mu     sync.Mutex
	flag   bool
	probes int
	unset  int // flip the flag off after this many accessor calls (0 = never)
}

func (f *rekeyFlag) accessor() func() bool {
	return func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.probes++
		if f.unset > 0 && f.probes > f.unset {
			f.flag = false
		}
		return f.flag
	}
}

func (f *rekeyFlag) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.probes
}

// TestRunESPPathProbeRekeyActiveNeverDeads pins the loop-level law: misses
// observed while the rekey-in-progress signal is set never count toward the dead
// decision. An always-missing path with the flag permanently set runs across
// several probe cycles — enough for the unguarded streak to cross the bound —
// and is never named dead. The loop exits normally on cancellation.
func TestRunESPPathProbeRekeyActiveNeverDeads(t *testing.T) {
	probe := &scriptedProbe{}      // default: every waitReply is a clean miss
	flag := &rekeyFlag{flag: true} // never unset: the churn window stays open
	deadCalled := false
	var mu sync.Mutex
	dead := func() {
		mu.Lock()
		defer mu.Unlock()
		deadCalled = true
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runESPPathProbe(ctx, make(chan struct{}), probe, dead, flag.accessor(), nil)
		close(done)
	}()
	// Run across four probe cycles (the immediate probe plus three ticker
	// cycles): without the gating the streak would cross the bound at the third
	// miss. Poll for the fourth cycle rather than sleeping.
	waitFor(t, 15*time.Second, "four probe cycles under an open rekey window", func() bool {
		return flag.count() >= 4
	})
	mu.Lock()
	stillAlive := !deadCalled
	mu.Unlock()
	if !stillAlive {
		t.Fatal("misses during a planned rekey must never name the path dead")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("runESPPathProbe did not return after cancellation")
	}
	mu.Lock()
	defer mu.Unlock()
	if deadCalled {
		t.Fatal("a rekey-active path must never be named dead")
	}
}

// TestRunESPPathProbeStreakResetsAfterRekeyClears pins the streak arithmetic at
// the loop level: three misses accumulated while the signal was set are stale
// and never count; when the signal clears, the streak restarts, so two fresh
// misses must not dead the path, and the third fresh miss must. The flag flips
// off after the first three accessor calls (the stale window); the scripted
// transport answers every waitReply with a clean miss.
func TestRunESPPathProbeStreakResetsAfterRekeyClears(t *testing.T) {
	probe := &scriptedProbe{}                // default: every waitReply is a clean miss
	flag := &rekeyFlag{flag: true, unset: 3} // stale window = first three probes
	var mu sync.Mutex
	deadCalled := false
	dead := func() {
		mu.Lock()
		defer mu.Unlock()
		deadCalled = true
	}
	done := make(chan struct{})
	go func() {
		runESPPathProbe(context.Background(), make(chan struct{}), probe, dead, flag.accessor(), nil)
		close(done)
	}()
	// Five probe cycles: three stale misses (suppressed) plus two fresh misses
	// (counted, streak 2 — below the bound). The path must not be dead yet.
	waitFor(t, 15*time.Second, "five probe cycles across the rekey-window boundary", func() bool {
		return flag.count() >= 5
	})
	mu.Lock()
	notYet := !deadCalled
	mu.Unlock()
	if !notYet {
		t.Fatal("two fresh misses after the rekey window cleared must not dead the path")
	}
	// The sixth probe is the third fresh miss: the streak crosses the bound and
	// the path is named dead exactly once.
	select {
	case <-done:
	case <-time.After(25 * time.Second):
		t.Fatal("runESPPathProbe did not return (fresh misses after the clear never named the path dead)")
	}
	mu.Lock()
	defer mu.Unlock()
	if !deadCalled {
		t.Fatal("three fresh misses after the rekey window cleared must dead the path")
	}
}

// TestRunESPPathProbeExitPathsWhileRekeyActive pins that the exit paths stay
// clear-safe while the rekey-in-progress signal is set: a cancelled context or
// a closed stop still ends the loop without naming the path dead, exactly as
// without the signal.
func TestRunESPPathProbeExitPathsWhileRekeyActive(t *testing.T) {
	t.Run("cancelled context exits without dead under rekey window", func(t *testing.T) {
		probe := &scriptedProbe{}
		flag := &rekeyFlag{flag: true}
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // already cancelled before the loop starts
		deadCalled := false
		done := make(chan struct{})
		go func() {
			runESPPathProbe(ctx, make(chan struct{}), probe, func() { deadCalled = true }, flag.accessor(), nil)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("runESPPathProbe did not return on a cancelled context")
		}
		if deadCalled {
			t.Fatal("a cancelled context must not name the path dead")
		}
	})
	t.Run("closed stop exits without dead under rekey window", func(t *testing.T) {
		probe := &scriptedProbe{}
		flag := &rekeyFlag{flag: true}
		stop := make(chan struct{})
		close(stop)
		deadCalled := false
		done := make(chan struct{})
		go func() {
			runESPPathProbe(context.Background(), stop, probe, func() { deadCalled = true }, flag.accessor(), nil)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("runESPPathProbe did not return on a closed stop")
		}
		if deadCalled {
			t.Fatal("a closed stop must not name the path dead")
		}
	})
}
