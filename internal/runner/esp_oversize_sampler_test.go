package runner

import "testing"

// The oversize-counter sampler (owner's ruling of 2026-12-15): espOversizeSample
// is the pure step behind DaemonRunner.sampleESPOversize — seed on first
// observation, delta since the previous snapshot, cumulative since the first
// observation, and a counter reset restarts both baselines from the reset
// reading. The cases below pin each transition; the debug hook (t.Logf) records
// every published pair so a failing case shows the state it moved through.

func TestESPOverizeSampleFirstObservationSeedsAndPublishesZeros(t *testing.T) {
	// First snapshot: nothing has been observed since daemon start yet, so the
	// published pair is 0/0 and both baselines seed from the reading.
	live, cum, nextStart, nextLast, nextFirst := espOversizeSample(false, 0, 0, 42)
	t.Logf("first sample raw=42: live=%d cum=%d start=%d last=%d first=%v", live, cum, nextStart, nextLast, nextFirst)
	if live != 0 || cum != 0 {
		t.Fatalf("first sample published live=%d cum=%d, want 0/0", live, cum)
	}
	if nextStart != 42 || nextLast != 42 || !nextFirst {
		t.Fatalf("first sample state = start %d last %d first %v, want 42/42/true", nextStart, nextLast, nextFirst)
	}
	// A zero reading seeds the same way: the honest count of an ESP daemon
	// that engaged without a drop.
	live, cum, nextStart, nextLast, nextFirst = espOversizeSample(false, 0, 0, 0)
	if live != 0 || cum != 0 || nextStart != 0 || nextLast != 0 || !nextFirst {
		t.Fatalf("zero first sample = live %d cum %d start %d last %d first %v, want all zero and first true", live, cum, nextStart, nextLast, nextFirst)
	}
}

func TestESPOverizeSampleDeltaAndCumulative(t *testing.T) {
	// Second snapshot: the live value is the delta since the previous reading,
	// the cumulative is the total since the first observation; the start
	// baseline stays put and last moves to the new reading.
	live, cum, nextStart, nextLast, nextFirst := espOversizeSample(true, 100, 100, 150)
	t.Logf("second sample start=100 last=100 raw=150: live=%d cum=%d", live, cum)
	if live != 50 || cum != 50 {
		t.Fatalf("second sample published live=%d cum=%d, want 50/50", live, cum)
	}
	if nextStart != 100 || nextLast != 150 || !nextFirst {
		t.Fatalf("second sample state = start %d last %d, want 100/150", nextStart, nextLast)
	}
	// Third snapshot with no counter movement: the live delta is zero and the
	// cumulative holds its running total.
	live, cum, nextStart, nextLast, _ = espOversizeSample(true, 100, 150, 150)
	if live != 0 || cum != 50 {
		t.Fatalf("flat sample published live=%d cum=%d, want 0/50", live, cum)
	}
	if nextStart != 100 || nextLast != 150 {
		t.Fatalf("flat sample state = start %d last %d, want 100/150 unchanged", nextStart, nextLast)
	}
	// A later snapshot: live is the newest delta, cum the full running total.
	live, cum, nextStart, nextLast, _ = espOversizeSample(true, 100, 150, 200)
	if live != 50 || cum != 100 {
		t.Fatalf("third sample published live=%d cum=%d, want 50/100", live, cum)
	}
	if nextStart != 100 || nextLast != 200 {
		t.Fatalf("third sample state = start %d last %d, want 100/200", nextStart, nextLast)
	}
}

func TestESPOverizeSampleCounterResetRestartsBaselines(t *testing.T) {
	// A reading below the last baseline is a netns counter reset (a new
	// namespace or a kernel reload): the live delta saturates at zero and the
	// cumulative restarts from the reset reading, so a stale baseline can
	// never inflate the total.
	live, cum, nextStart, nextLast, nextFirst := espOversizeSample(true, 100, 500, 10)
	t.Logf("reset sample start=100 last=500 raw=10: live=%d cum=%d start=%d last=%d", live, cum, nextStart, nextLast)
	if live != 0 || cum != 0 {
		t.Fatalf("reset sample published live=%d cum=%d, want 0/0", live, cum)
	}
	if nextStart != 10 || nextLast != 10 || !nextFirst {
		t.Fatalf("reset sample state = start %d last %d first %v, want 10/10/true (restart from the reset reading)", nextStart, nextLast, nextFirst)
	}
	// After the restart, the next delta measures against the reset baseline.
	live, cum, _, _, _ = espOversizeSample(true, 10, 10, 15)
	if live != 5 || cum != 5 {
		t.Fatalf("post-reset sample published live=%d cum=%d, want 5/5", live, cum)
	}
}

func TestDaemonRunnerSampleESPOversizeFirstCallPublishesZeros(t *testing.T) {
	// The method's publish path: on any platform the first call leaves the
	// published pair at zero — linux seeds both baselines from the reading and
	// publishes 0/0 (nothing observed since daemon start yet); a read error
	// (non-root dev host, odd kernel, or the non-linux stub) publishes nothing
	// and the atomics keep their zero start values. Both outcomes are the
	// honest zero the status document reports before any observation.
	r := &DaemonRunner{}
	r.sampleESPOversize()
	if got := r.ESPOversizeDrops.Load(); got != 0 {
		t.Errorf("ESPOversizeDrops after first sample = %d, want 0", got)
	}
	if got := r.ESPCumOversizeDrops.Load(); got != 0 {
		t.Errorf("ESPCumOversizeDrops after first sample = %d, want 0", got)
	}
	// A second call with no counter movement also publishes 0/0 on linux; on
	// platforms where the read errors it keeps 0. Either way the published
	// pair stays zero — the assertion is portable by construction.
	r.sampleESPOversize()
	if got := r.ESPOversizeDrops.Load(); got != 0 {
		t.Errorf("ESPOversizeDrops after second sample = %d, want 0 (no counter movement between samples)", got)
	}
	if got := r.ESPCumOversizeDrops.Load(); got != 0 {
		t.Errorf("ESPCumOversizeDrops after second sample = %d, want 0", got)
	}
}
