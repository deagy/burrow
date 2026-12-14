package runner

// Unit witnesses for the ESP expiry/lifetime lane (AK3b, owner's ruling of
// 2026-12-13): the lifetime invariant validator, the local expiry timers as
// PRIMARY expiry handling (a missed EXPIRE multicast never leaves a silent
// blackhole), the soft-expiry rekey path (never a teardown), the EXPIRE
// reconcile with GETSA, the sa-expired named end, the ACQUIRE rate limiting,
// and the stats-loss mitigation (deleted SAs' cumulative counters kept).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/tunnel"
)

// espExpiryLog captures the watcher's named lines for assertions.
type espExpiryLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *espExpiryLog) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *espExpiryLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

// hasLine reports whether any captured line contains all the given fragments.
func (l *espExpiryLog) hasLine(fragments ...string) bool {
	for _, line := range l.snapshot() {
		all := true
		for _, f := range fragments {
			if !strings.Contains(line, f) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

func (l *espExpiryLog) countContaining(frag string) int {
	n := 0
	for _, line := range l.snapshot() {
		if strings.Contains(line, frag) {
			n++
		}
	}
	return n
}

// TestValidateSALifetimesTable witnesses the lifetime invariant validator:
// "hard > rekey + grace + margin" is accepted when it holds, and every conf
// that drives rekeys slower than the hard lifetime allows reprogramming in
// time is refused by name. A mutation that loosens the comparison (>= instead
// of >) or drops the grace term turns the boundary rows red.
func TestValidateSALifetimesTable(t *testing.T) {
	tests := []struct {
		name    string
		hard    time.Duration
		cadence time.Duration
		grace   time.Duration
		wantErr bool
		frag    string
	}{
		{name: "production lifetimes accepted", hard: 7200 * time.Second, cadence: 3600 * time.Second, grace: 5 * time.Second},
		{name: "root-witness lifetimes accepted", hard: 60 * time.Second, cadence: 3 * time.Second, grace: 5 * time.Second},
		{name: "hard equal to deadline refused", hard: 3635 * time.Second, cadence: 3600 * time.Second, grace: 5 * time.Second, wantErr: true, frag: "does not outlast"},
		{name: "hard one second short refused", hard: 3634 * time.Second, cadence: 3600 * time.Second, grace: 5 * time.Second, wantErr: true, frag: "does not outlast"},
		{name: "cadence zero never fires refused", hard: 7200 * time.Second, cadence: 0, grace: 5 * time.Second, wantErr: true, frag: "never fires"},
		{name: "negative cadence refused", hard: 7200 * time.Second, cadence: -time.Second, grace: 5 * time.Second, wantErr: true, frag: "never fires"},
		{name: "zero hard lifetime refused", hard: 0, cadence: 3600 * time.Second, grace: 5 * time.Second, wantErr: true, frag: "not positive"},
		{name: "negative grace refused", hard: 7200 * time.Second, cadence: 3600 * time.Second, grace: -time.Second, wantErr: true, frag: "negative"},
	}
	for _, tt := range tests {
		err := ValidateSALifetimes(tt.hard, tt.cadence, tt.grace)
		if tt.wantErr {
			if err == nil {
				t.Errorf("%s: ValidateSALifetimes accepted, want a named refusal", tt.name)
				continue
			}
			if !strings.Contains(err.Error(), tt.frag) {
				t.Errorf("%s: error = %v, want it to contain %q", tt.name, err, tt.frag)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: ValidateSALifetimes = %v, want nil", tt.name, err)
		}
	}
}

// TestESPRekeySoftExpiryAsksRekeyNeverTeardowns witnesses the soft-expiry law:
// the soft timer and a soft EXPIRE hint both take the early-rekey path (the
// ask), and neither is ever a teardown — no SA or policy deletion happens and
// the watcher keeps serving the session. A mutation that routes soft expiry to
// teardown turns this red by the deletion witness.
func TestESPRekeySoftExpiryAsksRekeyNeverTeardowns(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)
	// One-second soft lifetime: the timer fires within the test's wait budget.
	spec.SoftLifetimeSeconds = 1

	log := &espExpiryLog{}
	spec.Logf = log.logf
	var askMu sync.Mutex
	askCalls := 0
	spec.AskRekey = func(ctx context.Context) error {
		askMu.Lock()
		defer askMu.Unlock()
		askCalls++
		return nil
	}

	events := make(chan xfrm.Event)
	spec.Events = events
	w := newRekeyTestWatcher(spec)
	defer close(w.done)
	go w.run()

	// The soft timer fires on its own (no EXPIRE multicast delivered): the ask
	// path runs, the session is untouched.
	espRekeyWaitFor(t, "soft timer asking for a rekey", func() bool {
		askMu.Lock()
		defer askMu.Unlock()
		return askCalls >= 1
	})

	// A soft EXPIRE hint takes the same early-rekey path.
	events <- xfrm.Event{Kind: xfrm.EventExpire, SPI: spec.OwnSPI, ReqID: spec.Selector.Lo, Hard: false}
	espRekeyWaitFor(t, "soft EXPIRE hint asking for a rekey", func() bool {
		askMu.Lock()
		defer askMu.Unlock()
		return askCalls >= 2
	})

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deleteSACalls != 0 || fake.deletePolicyCalls != 0 || len(fake.saOneDeletes) != 0 {
		t.Errorf("soft expiry tore the session down: DeleteSA=%d DeletePolicy=%d saOneDeletes=%v",
			fake.deleteSACalls, fake.deletePolicyCalls, fake.saOneDeletes)
	}
}

// TestESPRekeyMissedExpireHardTimerReconciles witnesses the missed-EXPIRE law:
// the local hard timer is PRIMARY — with NO EXPIRE multicast delivered at all,
// the hard timer reconciles with GETSA. The SA alive means the ask goes out;
// the SA gone (the kernel hard-expired and deleted it) means the ask plus a
// bounded rescue wait, and past the bound the session ends by the named
// sa-expired class. A mutation that drops the local hard timer and relies on
// EXPIRE alone turns this red (nothing fires with the multicast suppressed).
func TestESPRekeyMissedExpireHardTimerReconciles(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)
	// One-second hard lifetime; a fast rescue bound keeps the test quick.
	spec.HardLifetimeSeconds = 1
	spec.ExpiryRescueTimeout = 200 * time.Millisecond

	log := &espExpiryLog{}
	spec.Logf = log.logf
	var askMu sync.Mutex
	askCalls := 0
	spec.AskRekey = func(ctx context.Context) error {
		askMu.Lock()
		defer askMu.Unlock()
		askCalls++
		return nil
	}
	var endMu sync.Mutex
	endCalls := 0
	spec.SaExpired = func() {
		endMu.Lock()
		defer endMu.Unlock()
		endCalls++
	}

	// The SA is GONE: the kernel hard-expired and deleted it (GETSA reads not
	// found), so the reconcile must ask and wait for a rescue that never comes.
	events := make(chan xfrm.Event)
	spec.Events = events
	w := newRekeyTestWatcher(spec)
	defer close(w.done)
	go w.run()

	// The local hard timer fires with no EXPIRE multicast delivered: the
	// reconcile read happens and the ask goes out.
	espRekeyWaitFor(t, "hard timer reconciling (GETSA read + ask)", func() bool {
		fake.mu.Lock()
		gets := fake.stateGetOneCalls
		fake.mu.Unlock()
		askMu.Lock()
		defer askMu.Unlock()
		return gets >= 1 && askCalls >= 1
	})

	// Past the rescue bound with no epoch advance: the session ends by the
	// named sa-expired class.
	espRekeyWaitFor(t, "the sa-expired named end", func() bool {
		endMu.Lock()
		defer endMu.Unlock()
		return endCalls == 1
	})
	if !log.hasLine("state=sa-expired") {
		t.Errorf("no named sa-expired log line; lines=%v", log.snapshot())
	}

	// The watcher never tore the session down itself: the caller owns the end.
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deleteSACalls != 0 || len(fake.saOneDeletes) != 0 {
		t.Errorf("watcher tore the session down on expiry: DeleteSA=%d saOneDeletes=%v",
			fake.deleteSACalls, fake.saOneDeletes)
	}
}

// TestESPRekeyHardExpiryReconcileSAAliveAsks witnesses the other reconcile
// branch: the hard timer (or a hard EXPIRE hint) fires while GETSA still finds
// the SA alive — the peer rekeys now through the ask path, and no rescue bound
// is armed (the session is not ending).
func TestESPRekeyHardExpiryReconcileSAAliveAsks(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)
	spec.HardLifetimeSeconds = 1
	spec.ExpiryRescueTimeout = 200 * time.Millisecond

	// The SA is ALIVE: programmed counters for the old OUT identity.
	fake.mu.Lock()
	fake.stateStats = map[int]xfrm.SAStats{
		spec.Selector.Lo: {ReqID: spec.Selector.Lo, SPI: spec.OwnSPI, Bytes: 42},
	}
	fake.mu.Unlock()

	var askMu sync.Mutex
	askCalls := 0
	spec.AskRekey = func(ctx context.Context) error {
		askMu.Lock()
		defer askMu.Unlock()
		askCalls++
		return nil
	}
	var endMu sync.Mutex
	endCalls := 0
	spec.SaExpired = func() {
		endMu.Lock()
		defer endMu.Unlock()
		endCalls++
	}

	events := make(chan xfrm.Event)
	spec.Events = events
	w := newRekeyTestWatcher(spec)
	defer close(w.done)
	go w.run()

	espRekeyWaitFor(t, "hard expiry reconcile asking with the SA alive", func() bool {
		fake.mu.Lock()
		gets := fake.stateGetOneCalls
		fake.mu.Unlock()
		askMu.Lock()
		defer askMu.Unlock()
		return gets >= 1 && askCalls >= 1
	})

	// No rescue was armed: the session keeps living, no sa-expired end. Poll
	// through a full rescue bound plus a poll interval: any early firing fails
	// immediately, and surviving the window proves the bound never fires.
	deadline := time.Now().Add(2*spec.ExpiryRescueTimeout + espRekeyPollInterval)
	for time.Now().Before(deadline) {
		endMu.Lock()
		n := endCalls
		endMu.Unlock()
		if n != 0 {
			t.Fatalf("sa-expired fired while the SA was alive: endCalls=%d", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestESPRekeyAcquireStormRateLimited witnesses the ACQUIRE rate limiting: a
// burst of owned ACQUIRE events is counted per window and reported as ONE
// named summary line with the suppressed count — the log never floods, and
// foreign events are ignored. A mutation that logs one line per event turns
// this red by the line count (50 events, not <= 3 lines).
func TestESPRekeyAcquireStormRateLimited(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)

	log := &espExpiryLog{}
	spec.Logf = log.logf

	events := make(chan xfrm.Event)
	spec.Events = events
	w := newRekeyTestWatcher(spec)
	defer close(w.done)
	go w.run()

	// A storm of 50 owned ACQUIRE events.
	for i := 0; i < 50; i++ {
		events <- xfrm.Event{Kind: xfrm.EventAcquire, SPI: spec.OwnSPI, ReqID: spec.Selector.Lo}
	}

	// One named summary line appears; then the line count stays bounded over
	// two window periods (the storm is counted, not logged per event).
	espRekeyWaitFor(t, "the acquire-storm summary line", func() bool {
		return log.countContaining("state=acquire-storm") >= 1
	})
	deadline := time.Now().Add(2*espAcquireWindow + espRekeyPollInterval)
	for time.Now().Before(deadline) {
		if log.countContaining("state=acquire-storm") > 3 {
			t.Fatalf("ACQUIRE storm flooded the log: %d summary lines for 50 events", log.countContaining("state=acquire-storm"))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if log.countContaining("state=acquire-storm") > 3 {
		t.Fatalf("ACQUIRE storm flooded the log: %d summary lines for 50 events", log.countContaining("state=acquire-storm"))
	}

	// Foreign ACQUIRE events are ignored: no further summary lines for them.
	before := log.countContaining("state=acquire-storm")
	for i := 0; i < 10; i++ {
		events <- xfrm.Event{Kind: xfrm.EventAcquire, SPI: 0xDEAD0001, ReqID: 999} // outside the range, foreign SPI
	}
	deadline = time.Now().Add(2*espAcquireWindow + espRekeyPollInterval)
	for time.Now().Before(deadline) {
		if after := log.countContaining("state=acquire-storm"); after != before {
			t.Fatalf("foreign ACQUIRE events produced summary lines: %d -> %d", before, after)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestESPRekeyClosedEventsChannelNoSpin witnesses the closed-subscription
// handling: when the multicast subscription closes, the watcher nils its event
// source (the select never spins on a closed channel) and keeps serving the
// session — a later epoch advance still reprograms.
func TestESPRekeyClosedEventsChannelNoSpin(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)

	events := make(chan xfrm.Event)
	spec.Events = events
	w := newRekeyTestWatcher(spec)
	defer close(w.done)
	go w.run()

	// Deliver one owned event, then close the subscription (the unbuffered
	// send hands the event to the watcher first; the close makes the next
	// receive report ok=false).
	events <- xfrm.Event{Kind: xfrm.EventExpire, SPI: spec.OwnSPI, ReqID: spec.Selector.Lo, Hard: false}
	close(events)
	espRekeyWaitFor(t, "the watcher niling the closed event source", func() bool {
		return w.eventsNil()
	})

	// The watcher survived the close: a later epoch advance still reprograms.
	seed := espRekeySeed(13)
	conn.setKeyState(1, seed)
	peerSPI := uint32(0xEEE00006)
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: peerSPI}
	espRekeyWaitFor(t, "the reprogram after the subscription closed", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return len(fake.sas) == 2
	})
}

// TestESPRekeyStatsLossMitigationGraceEnd witnesses the stats-loss mitigation
// at the grace-end DELSA site: each old SA's cumulative kernel counters are
// read BEFORE the delete and accumulated into the session, so deleting an SA
// does not lose its counts. The accumulation math is witnessed exactly.
func TestESPRekeyStatsLossMitigationGraceEnd(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)

	// Program the old pair's cumulative counters (the kernel read-back).
	oldOutStats := xfrm.SAStats{ReqID: spec.Selector.Lo, SPI: spec.OwnSPI, Bytes: 1000, Packets: 10, ReplayWindow: 3, Replay: 1, Failed: 2}
	oldInStats := xfrm.SAStats{ReqID: spec.Selector.Lo + 1, SPI: spec.PeerSPI, Bytes: 2000, Packets: 20, ReplayWindow: 4, Replay: 0, Failed: 0}
	fake.mu.Lock()
	fake.stateStats = map[int]xfrm.SAStats{spec.Selector.Lo: oldOutStats, spec.Selector.Lo + 1: oldInStats}
	fake.mu.Unlock()

	// The session keeps the cumulative counters.
	sess := &ESPSession{Role: ESPRoleServer, OwnSPI: spec.OwnSPI, PeerSPI: spec.PeerSPI, Selector: spec.Selector, installer: fake}
	spec.Session = sess

	seed := espRekeySeed(17)
	peerSPI := uint32(0xFFFF0007)
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: peerSPI}
	w := newRekeyTestWatcher(spec)
	defer close(w.done)
	if err := w.reprogram(1, seed); err != nil {
		t.Fatalf("reprogram: %v", err)
	}

	got := sess.CumulativeSAStats()
	want := SAStatsCumulative{
		Bytes:        oldOutStats.Bytes + oldInStats.Bytes,
		Packets:      oldOutStats.Packets + oldInStats.Packets,
		ReplayWindow: oldOutStats.ReplayWindow + oldInStats.ReplayWindow,
		Replay:       oldOutStats.Replay + oldInStats.Replay,
		Failed:       oldOutStats.Failed + oldInStats.Failed,
	}
	if got != want {
		t.Errorf("cumulative stats = %+v, want %+v (the old pair's counters kept)", got, want)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.stateGetOneCalls < 2 {
		t.Errorf("StateGetOne calls = %d, want >= 2 (both old SAs read before deletion)", fake.stateGetOneCalls)
	}
	if len(fake.saOneDeletes) != 2 {
		t.Errorf("saOneDeletes = %v, want the two old-pair deletions", fake.saOneDeletes)
	}
}

// TestESPRekeyStatsLossMitigationTeardown witnesses the teardown stats site:
// Teardown reads every owned SA's cumulative counters BEFORE the selector
// delete and accumulates them, so the session keeps its counts after teardown.
func TestESPRekeyStatsLossMitigationTeardown(t *testing.T) {
	fake := &fakeESPInstaller{}
	fake.mu.Lock()
	fake.stateStats = map[int]xfrm.SAStats{
		100: {ReqID: 100, SPI: 0x11110001, Bytes: 500, Packets: 5},
		101: {ReqID: 101, SPI: 0x22220002, Bytes: 700, Packets: 7, Replay: 2},
	}
	fake.mu.Unlock()

	sel := xfrm.Selector{Lo: 100, Hi: 150, IfID: 1234}
	sess := &ESPSession{Role: ESPRoleClient, Selector: sel, installer: fake}
	if err := sess.Teardown(); err != nil {
		t.Fatalf("teardown: %v", err)
	}

	fake.mu.Lock()
	gets := fake.stateGetOwnedCalls
	dels := fake.deleteSACalls
	fake.mu.Unlock()
	if gets != 1 {
		t.Errorf("StateGetOwned calls = %d, want 1 (read before the delete)", gets)
	}
	if dels != 1 {
		t.Errorf("DeleteSA calls = %d, want 1", dels)
	}

	got := sess.CumulativeSAStats()
	if got.Bytes != 1200 || got.Packets != 12 || got.Replay != 2 {
		t.Errorf("cumulative stats = %+v, want Bytes=1200 Packets=12 Replay=2", got)
	}
}

// TestESPRekeyStatsReadFaultIsNamed witnesses that a kernel read fault at a
// stats site is a named non-class line and never fails the rekey or the
// teardown: the exchange still completes, the counters stay untouched.
func TestESPRekeyStatsReadFaultIsNamed(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)
	fake.mu.Lock()
	fake.stateReadErr = errors.New("fake: sad dump refused")
	fake.mu.Unlock()

	log := &espExpiryLog{}
	spec.Logf = log.logf
	sess := &ESPSession{Role: ESPRoleServer, Selector: spec.Selector, installer: fake}
	spec.Session = sess

	seed := espRekeySeed(19)
	peerSPI := uint32(0xAAAA0008)
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: peerSPI}
	w := newRekeyTestWatcher(spec)
	defer close(w.done)
	if err := w.reprogram(1, seed); err != nil {
		t.Fatalf("reprogram under a stats read fault: %v", err)
	}

	if !log.hasLine("stats read") {
		t.Errorf("stats read fault not named; lines=%v", log.snapshot())
	}
	got := sess.CumulativeSAStats()
	if got != (SAStatsCumulative{}) {
		t.Errorf("cumulative stats = %+v, want zero (a read fault records nothing)", got)
	}
}

// TestESPRekeyAskRekeyInProgressIsBenign witnesses that an ask landing while a
// rekey is already in flight is benign: ErrRekeyInProgress never fails the
// watcher and never produces a named failure line.
func TestESPRekeyAskRekeyInProgressIsBenign(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)

	log := &espExpiryLog{}
	spec.Logf = log.logf
	spec.AskRekey = func(ctx context.Context) error { return tunnel.ErrRekeyInProgress }

	w := newRekeyTestWatcher(spec)
	defer close(w.done)
	w.askRekey("soft-expiry")

	if len(log.snapshot()) != 0 {
		t.Errorf("ErrRekeyInProgress produced lines %v, want silence (benign)", log.snapshot())
	}
}

// TestClientLifecycleRecordEndFirstWins witnesses the first-recorded-wins end
// recording: an externally named end (sa-expired) is never overwritten by a
// later RecordEnd, and ClientSessionEnd classifies it by name.
func TestClientLifecycleRecordEndFirstWins(t *testing.T) {
	lc := &ClientLifecycle{}
	lc.RecordEnd("sa-expired")
	lc.RecordEnd("rekey-failed") // later: must not overwrite
	if got := lc.Reason(); got != "sa-expired" {
		t.Errorf("reason = %q, want sa-expired (first-recorded wins)", got)
	}

	var log strings.Builder
	err := ClientSessionEnd("client-1", lc.Reason(), nil, nil, &log)
	if err == nil {
		t.Fatal("ClientSessionEnd with reason sa-expired returned nil, want the named error")
	}
	if !strings.Contains(err.Error(), "sa-expired") {
		t.Errorf("error = %v, want it to name sa-expired", err)
	}
}
