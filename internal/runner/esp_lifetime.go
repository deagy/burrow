package runner

import (
	"fmt"
	"time"
)

// espLifetimeMargin is the safety margin ValidateSALifetimes requires between
// the hard lifetime and the point where the rekey cadence plus grace window
// ends. The spec pins the invariant ("hard > rekey + grace + margin") but no
// number, so this is an interpretation anchored on the house precedents:
// espRekeyPeerSyncTimeout=10s and espRekeySwitchedTimeout=10s bound one
// serialized exchange; 30s leaves room for a full exchange plus scheduling
// slack before the kernel hard-expires the SA.
const espLifetimeMargin = 30 * time.Second

// ValidateSALifetimes checks the lifetime invariant the ESP data plane needs:
// the hard lifetime must outlast the rekey cadence plus the grace window plus
// the margin, so a rekey can always be programmed BEFORE the kernel
// hard-expires the SA and blackholes traffic. A daemon whose conf drives rekeys
// slower than that cannot reprogram in time and is refused by name (owner's
// ruling of 2026-12-13; SPEC-AK AK3).
//
// hardLifetime is the SA hard lifetime, rekeyCadence is the conf cadence that
// drives rekeys, and graceWindow is the grace window the old pair stays alive
// after a switch. Cadence <= 0 means the timer never fires, which is refused:
// a session that never rekeys cannot honour the invariant either.
func ValidateSALifetimes(hardLifetime, rekeyCadence, graceWindow time.Duration) error {
	if hardLifetime <= 0 {
		return fmt.Errorf("burrow: ESP SA lifetimes: hard lifetime %s is not positive", hardLifetime)
	}
	if rekeyCadence <= 0 {
		return fmt.Errorf("burrow: ESP SA lifetimes: rekey cadence %s never fires, so the hard lifetime %s cannot be rekeyed in time", rekeyCadence, hardLifetime)
	}
	if graceWindow < 0 {
		return fmt.Errorf("burrow: ESP SA lifetimes: grace window %s is negative", graceWindow)
	}
	deadline := rekeyCadence + graceWindow + espLifetimeMargin
	if hardLifetime <= deadline {
		return fmt.Errorf("burrow: ESP SA lifetimes: hard lifetime %s does not outlast rekey cadence %s + grace window %s + margin %s (%s): the kernel would hard-expire the SA before a rekey could be programmed", hardLifetime, rekeyCadence, graceWindow, espLifetimeMargin, deadline)
	}
	return nil
}
