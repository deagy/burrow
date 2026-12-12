//go:build unix

package runner

// rekey_gate_test.go drives the enforcement ruling end to end: expiry and
// revocation are judged at load and enforced at authentication AND at every
// rekey, under two daemon-scope policies — "load" evicts at the reload that
// finds the identity inactive, "next-rekey" lets the session flow, names its
// enforce_after once, and refuses its next rekey with a named reason. There
// is no session-killer timer anywhere: the periodic-rekey-disabled case is
// asserted as its own named consequence.

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestAI3AuthGateRefusesInactiveIdentity: an identity every key of which is
// revoked (or expired) is turned away at authentication even though the
// handshake verifies its signature — membership retained presence, validity
// is judged here. The refusal close line names the reason from the eviction
// vocabulary. Runs under next-rekey so the pre-existing live session (whose
// rekey has not arrived yet) proves the two sessions are judged apart.
func TestAI3AuthGateRefusesInactiveIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rewire func(*ai3Daemon, *testing.T)
		await  func(*testing.T, *ai3Daemon)
	}{
		{
			"revoked",
			(*ai3Daemon).ai3RevokeRing,
			// A revoked identity is refused before its session exists, so the
			// answer is a refusal line and a record, not a close line for a
			// session that never started.
			func(t *testing.T, d *ai3Daemon) {
				waitFor(t, 5*time.Second, "refused connection counted", func() bool {
					return d.r.BuildStatusSnapshot(StatusMeta{}).Refusals >= 1
				})
			},
		},
		{
			"expired",
			(*ai3Daemon).ai3ExpireRing,
			// An expired-but-listed identity authenticates and takes the
			// reconnectable rotation close at the authentication seam.
			func(t *testing.T, d *ai3Daemon) {
				waitForLog(t, 10*time.Second, "rotation-class close line", d.log,
					func(s string) bool {
						return strings.Contains(s, "state=evicted") &&
							strings.Contains(s, "reason="+evictCloseReasonRotated)
					})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := ai3Start(t, "next-rekey", time.Hour)
			_, row := ai3Live(t, d)

			tc.rewire(d, t)

			// The live session keeps flowing (its next rekey has not arrived).
			if r := ai3Row(t, d, d.alice.id, 3*time.Second); r.ID != row.ID {
				t.Fatalf("next-rekey session vanished: %+v", r)
			}
			// A NEW session on the same revoked-but-listed key is refused.
			if _, err := ai3Dial(t, d, d.alice, d.genA.pin); err == nil {
				t.Fatal("authentication accepted an identity with no usable key")
			}
			tc.await(t, d)
		})
	}
}

// TestAI3RevokedAtRekeyNextRekeyPolicy is the full AC enforcement path: the
// reload marks the session instead of killing it, names enforce_after once,
// and the session's own next rekey is refused — the flight error is NAMED,
// the close line carries the eviction reason, and the status document showed
// the pending enforcement the whole time in between. Removing the
// rekey-time CheckIdentity makes the rekey SUCCEED and this test fail.
func TestAI3RevokedAtRekeyNextRekeyPolicy(t *testing.T) {
	d := ai3Start(t, "next-rekey", time.Hour)
	cli, row := ai3Live(t, d)
	if row.EnforceAfter != "" {
		t.Fatalf("fresh session already pending enforcement: %q", row.EnforceAfter)
	}

	d.ai3RevokeRing(t)

	waitForLog(t, 10*time.Second, "one enforcement line naming enforce_after", d.log,
		func(s string) bool {
			return strings.Contains(s, "client=alice key revoked enforcement=next-rekey enforce_after=")
		})
	if n := ai3Count(d, "enforcement=next-rekey"); n != 1 {
		t.Fatalf("enforcement lines = %d, want exactly 1\n%s", n, d.log.String())
	}
	if n := ai3Count(d, "state=evicted"); n != 0 {
		t.Fatalf("next-rekey reload evicted the live session immediately")
	}
	row = ai3Row(t, d, d.alice.id, 3*time.Second)
	dur, err := time.ParseDuration(row.EnforceAfter)
	if err != nil || dur <= 0 || dur > time.Hour {
		t.Fatalf("status enforce_after = %q, want a positive duration under an hour", row.EnforceAfter)
	}

	// The session's own next rekey is the enforcement point.
	cli.startPump() // relay stand-in: the flight needs a reader for its frames
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := cli.c.Rekey(ctx); err == nil {
		t.Fatal("rekey of a revoked identity succeeded; the rekey-time check is not enforced")
	}
	waitForLog(t, 10*time.Second, "close line naming the refusal", d.log,
		func(s string) bool {
			// The stdio close lands as the state line plus its wrapped
			// reason line; the refusal is named on the state line (err=)
			// and the eviction reason is appended to the end record.
			stateOK, reasonOK := false, false
			for _, line := range strings.Split(s, "\n") {
				if strings.Contains(line, "session="+row.ID) &&
					strings.Contains(line, "state=evicted") &&
					strings.Contains(line, "rekey refused: key revoked") {
					stateOK = true
				}
				if strings.Contains(line, "reason="+evictCloseReasonRevoked) {
					reasonOK = true
				}
			}
			return stateOK && reasonOK
		})
	ai3RowGone(t, d, d.alice.id, 10*time.Second)
	// The gate retires with the session.
	waitFor(t, 5*time.Second, "gate retirement", func() bool { return d.r.gateFor(row.ID) == nil })
}

// TestAI3EnforceAfterTiming pins enforce_after = LATER of the next scheduled
// rekey and the reload itself, under both policies: load evicts at the reload
// (no enforcement line at all), next-rekey schedules the remaining time to
// the next rekey and never earlier than the reload. Computing it from the
// reload instant alone makes the scheduled case render ~0s and fails here.
func TestAI3EnforceAfterTiming(t *testing.T) {
	t.Run("load-evicts-at-reload", func(t *testing.T) {
		d := ai3Start(t, "load", 2*time.Second)
		cli, _ := ai3Live(t, d)
		d.ai3RevokeRing(t)
		waitForLog(t, 10*time.Second, "immediate eviction close line", d.log,
			func(s string) bool {
				return strings.Contains(s, "state=evicted") &&
					strings.Contains(s, "reason="+evictCloseReasonRevoked)
			})
		if n := ai3Count(d, "enforcement=next-rekey"); n != 0 {
			t.Fatalf("load policy emitted an enforcement line: %s", d.log.String())
		}
		ai3RowGone(t, d, d.alice.id, 10*time.Second)
		if _, err := cli.c.Read(make([]byte, 1)); err == nil {
			t.Fatal("evicted session still readable")
		}
	})

	t.Run("next-rekey-schedules-next-rekey", func(t *testing.T) {
		d := ai3Start(t, "next-rekey", 2*time.Second)
		_, _ = ai3Live(t, d)
		time.Sleep(300 * time.Millisecond) // pacing only: some period has elapsed
		d.ai3RevokeRing(t)
		var line string
		waitForLog(t, 10*time.Second, "enforcement line", d.log, func(s string) bool {
			for _, l := range strings.Split(s, "\n") {
				if strings.HasPrefix(l, "client=alice key revoked enforcement=next-rekey enforce_after=") {
					line = l
					return true
				}
			}
			return false
		})
		raw := strings.TrimPrefix(line, "client=alice key revoked enforcement=next-rekey enforce_after=")
		dur, err := time.ParseDuration(raw)
		if err != nil {
			t.Fatalf("enforce_after %q does not parse: %v", raw, err)
		}
		// Session start preceded the reload by >= the pacing sleep, and the
		// reload marks the line within milliseconds: the promise must be the
		// remaining period (under 2s, and NOT the reload instant ~0s).
		if dur <= time.Second || dur > 2*time.Second {
			t.Fatalf("enforce_after = %s, want the remaining slice of the 2s rekey period (1s < d <= 2s)", dur)
		}
		// The session stays listed with the promise visible (log dumped on
		// timeout so a vanished session reports what killed it).
		var row StatusSession
		waitForLog(t, 3*time.Second, "status row still listed with enforce_after", d.log, func(s string) bool {
			for _, r := range d.r.BuildStatusSnapshot(StatusMeta{}).Sessions {
				if r.Client == d.alice.id {
					row = r
					return r.EnforceAfter != ""
				}
			}
			return false
		})
		if sd, err := time.ParseDuration(row.EnforceAfter); err != nil || sd <= 0 || sd > 2*time.Second {
			t.Fatalf("status enforce_after = %q", row.EnforceAfter)
		}
		// A second reload cannot move or re-log the promise.
		d.ai3RevokeRing(t)
		if n := ai3Count(d, "enforcement=next-rekey"); n != 1 {
			t.Fatalf("enforcement promised twice: %d lines", n)
		}
	})

	t.Run("next-rekey-due-rekey-enforces-now", func(t *testing.T) {
		// The LATER rule bites from the other side: when the next scheduled
		// rekey has already passed, the reload instant is later, so
		// enforce_after lands at zero.
		d := ai3Start(t, "next-rekey", 200*time.Millisecond)
		_, _ = ai3Live(t, d)
		time.Sleep(400 * time.Millisecond) // pacing only: the period has passed
		d.ai3RevokeRing(t)
		waitForLog(t, 10*time.Second, "enforce_after=0s line (rekey already due)", d.log,
			func(s string) bool {
				return strings.Contains(s, "client=alice key revoked enforcement=next-rekey enforce_after=0s")
			})
	})
}

// TestAI3RekeyDisabledKeepsIdentityForever is the named consequence of
// --rekey 0 under next-rekey: the daemon cannot name a next rekey, so it
// promises "never" and the session keeps its authenticated identity
// indefinitely — no session-killer timer is invented to hide that. The
// stream keeps flowing gap-free across the reload.
func TestAI3RekeyDisabledKeepsIdentityForever(t *testing.T) {
	d := ai3Start(t, "next-rekey", 0) // RekeyPeriod 0: periodic rekey disabled
	cli, _ := ai3Live(t, d)

	go func() {
		time.Sleep(30 * time.Millisecond) // pacing only: land the reload mid-stream
		d.ai3RevokeRing(t)
	}()
	// Half the stream before, half after the reload: the session never
	// stopped, in either direction.
	ai3StreamPair(t, d, cli, 200, time.Millisecond)

	waitForLog(t, 10*time.Second, "enforce_after=never line", d.log,
		func(s string) bool {
			return strings.Contains(s, "client=alice key revoked enforcement=next-rekey enforce_after=never")
		})
	if n := ai3Count(d, "state=evicted"); n != 0 {
		t.Fatalf("a session with no nameable next rekey was killed anyway: %s", d.log.String())
	}
	row := ai3Row(t, d, d.alice.id, 3*time.Second)
	if row.EnforceAfter != "" {
		t.Fatalf("a never-enforced session carries enforce_after %q", row.EnforceAfter)
	}
	// It only dies when its OWN transport dies.
	_ = cli.nc.Close()
	ai3RowGone(t, d, d.alice.id, 10*time.Second)
}
