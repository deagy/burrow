package runner

// esp_path.go is the ESP data-path liveness probe (owner's ruling of
// 2026-12-14). TCP control-channel liveness says nothing about the ESP path:
// the control channel can stay healthy while the kernel data plane is dead, so
// this file adds an in-band inner-address echo probe that observes the full
// round-trip through the kernel ESP path — encrypt, encap, UDP/4500 out, peer
// decap, reply back — and names the esp-path-dead end class when the path stops
// answering.
//
// Why an echo probe and not a byte-progress watchdog: with the outer UDP/4500
// path dropped (the acceptance witness's tc-drop cell), the TUN write counters
// and the SA outbound-processing counters still move — the kernel processes the
// packets locally before the outer drop — so a progress watchdog would report
// the path ALIVE while it is dead (a false negative against the acceptance).
// The echo probe rides the whole round-trip, so the drop manifests as missing
// replies. The probe is also independent of user traffic, so an idle session
// never produces a false positive: it probes on its own cadence regardless of
// whether any data flows.

import (
	"context"
	"encoding/binary"
	"net/netip"
	"time"
)

const (
	// espPathProbeInterval is the cadence between echo probes. Three misses on
	// this cadence name the path dead within roughly six seconds of the path
	// going dead (the first probe fires immediately, later ones ride the
	// ticker), which is the dead-timeout the acceptance witness waits on.
	espPathProbeInterval = 2 * time.Second
	// espPathDeadMisses is the number of consecutive probe misses that declare
	// the ESP data path dead. A single reply resets the streak, so a path that
	// answers is never declared dead.
	espPathDeadMisses = 3
	// espPathProbeReplyTimeout bounds each reply wait: a dead path manifests as
	// a clean miss (the receive timeout), not a goroutine blocked forever. It
	// is shorter than the probe interval so one probe's wait never overlaps the
	// next tick.
	espPathProbeReplyTimeout = 1500 * time.Millisecond
	// espPathProbePayload is the echo-request payload. It carries no meaning;
	// it exists so the request is a well-formed, checksummed ICMP datagram.
	espPathProbePayload = "burrow-esp-path-probe"
)

// espPathLiveness is the pure decision logic: a miss streak that crosses a dead
// bound. It carries no I/O, so a unit test can drive it directly.
type espPathLiveness struct {
	missStreak int
	deadAfter  int
}

// newESPPathLiveness builds a liveness tracker that declares the path dead
// after deadAfter consecutive misses.
func newESPPathLiveness(deadAfter int) *espPathLiveness {
	return &espPathLiveness{deadAfter: deadAfter}
}

// Record folds one probe outcome into the streak. A reply (replySeen true)
// resets the streak — the path answered, so it is alive. A miss increments the
// streak. It returns true exactly when the streak crosses the dead bound, which
// is the moment the path is declared dead.
func (l *espPathLiveness) Record(replySeen bool) bool {
	if replySeen {
		l.missStreak = 0
		return false
	}
	l.missStreak++
	return l.missStreak >= l.deadAfter
}

// Reset clears the miss streak without changing the dead bound. The probe loop
// calls it while a planned rekey reprogramming is underway (the watcher's
// rekey-in-progress signal, esp_rekey.go), so misses accumulated before or
// during the churn never count toward the dead decision — only fresh misses
// after the cycle finishes can name the path dead.
func (l *espPathLiveness) Reset() {
	l.missStreak = 0
}

// espPathProbe is the transport seam the probe loop drives: send one echo
// request, wait for the reply, and close. waitReply returns (alive, err): a
// clean timeout miss is (false, nil); a socket fault is (false, err); a matched
// echo reply is (true, nil). The real transport is icmpEchoProbe below; a unit
// test injects a scripted fake.
type espPathProbe interface {
	send() error
	waitReply() (bool, error)
	close() error
}

// runESPPathProbe drives the probe loop until the path is declared dead, the
// context is cancelled, or stop is closed. The first probe fires immediately so
// a dead path is named without waiting for the first interval; every later
// probe rides the ticker. dead is called exactly once when the streak crosses
// the bound (the caller wraps it in sync.Once); logf, when non-nil, receives
// best-effort complaints.
//
// rekeyActive, when non-nil, reports whether a planned rekey reprogramming is
// underway on this end (the watcher's rekey-in-progress signal, esp_rekey.go).
// While it reports true the probe still sends and observes, but misses never
// count toward the dead decision — planned churn can leave echo replies absent
// for seconds around the SA switch — and the miss streak resets, so only fresh
// misses after the cycle finishes can name the path dead. A nil rekeyActive (no
// rekey lane on this end) counts misses normally.
func runESPPathProbe(ctx context.Context, stop <-chan struct{}, probe espPathProbe, dead func(), rekeyActive func() bool, logf func(format string, args ...any)) {
	liveness := newESPPathLiveness(espPathDeadMisses)
	// rekeyWasActive tracks the previous probe's view of the signal, so a flag
	// that cleared between two probes resets the stale streak on the next one.
	rekeyWasActive := false
	foldOutcome := func(active bool, replySeen bool) bool {
		if active {
			// Planned churn: observe, never count, and discard the stale streak.
			liveness.Reset()
			return false
		}
		if rekeyWasActive {
			// The signal just cleared: only fresh misses after the cycle
			// finished count toward the dead decision.
			liveness.Reset()
		}
		return liveness.Record(replySeen)
	}
	probeOne := func() bool {
		active := rekeyActive != nil && rekeyActive()
		rekeyWasActive = active
		if err := probe.send(); err != nil {
			if logf != nil {
				logf("esp path probe: send: %v\n", err)
			}
			return foldOutcome(active, false)
		}
		alive, rerr := probe.waitReply()
		if rerr != nil && logf != nil {
			logf("esp path probe: reply read fault: %v\n", rerr)
		}
		return foldOutcome(active, alive)
	}
	named := func() {
		if logf != nil {
			logf("esp path probe: %d consecutive misses: ESP data path dead\n", espPathDeadMisses)
		}
		dead()
	}
	if probeOne() {
		named()
		return
	}
	ticker := time.NewTicker(espPathProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if probeOne() {
			named()
			return
		}
	}
}

// espEchoReplyMatches reports whether msg is an ICMP echo reply (type 0, code
// 0) carrying wantID and sourced from wantSrc. The raw socket delivers the full
// IP datagram, so the IP header is parsed to locate the ICMP message. A type-3
// destination-unreachable — the kernel's no-state notification after a policy
// match with no state — is a MISS, not life (the AK3b blackhole semantics):
// only a true echo reply counts as the path answering.
func espEchoReplyMatches(msg []byte, wantID uint16, wantSrc netip.Addr) bool {
	// 20-byte IP header plus the 8-byte ICMP header is the smallest well-formed
	// datagram this can match.
	if len(msg) < 28 {
		return false
	}
	ihl := int(msg[0]&0x0f) << 2 // IHL is in 4-byte words: 5 words = 20 bytes
	if ihl < 20 || len(msg) < ihl+8 {
		return false
	}
	icmp := msg[ihl:]
	if icmp[0] != 0 || icmp[1] != 0 {
		return false // not an echo reply
	}
	if binary.BigEndian.Uint16(icmp[4:6]) != wantID {
		return false
	}
	src, ok := netip.AddrFromSlice(msg[12:16])
	if !ok {
		return false
	}
	return src == wantSrc
}

// icmpChecksum is the ones' complement sum over msg (RFC 1075), used to fill the
// ICMP checksum field.
func icmpChecksum(msg []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(msg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(msg[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// icmpEchoProbe is the real transport: a raw ICMP socket bound to the client's
// inner address, sending echo requests toward the server's inner address and
// matching the replies. It needs CAP_NET_RAW, which the ESP mode already holds
// (the data plane is root anyway).
type icmpEchoProbe struct {
	fd     int
	target netip.Addr
	id     uint16
	seq    uint16
}
