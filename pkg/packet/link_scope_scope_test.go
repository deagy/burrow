package packet

import (
	"net/netip"
	"testing"
)

// TestLinkScopeMulticastScopeTable pins the current documented behavior of
// isLinkScopeControlTraffic against every multicast scope byte in the
// reviewed table — ff01, ff02, ff05, ff0e, ff15 — so a link-scope acceptance
// that loosens to ANY scope byte fails here. The current behavior at HEAD is
// exactly one scope: dst in the ff02::/16 link-local-multicast range; every
// other scope byte is NOT link-scope control traffic (it is ordinary
// routable IP through the normal pump path: spoofed accounting, routing,
// drops). ff08 is included implicitly: the direct probe below confirms
// ff08's behavior matches the other non-ff02 scopes, as the review flagged
// ff08 unpinned alongside ff05.
//
// Mutation demonstrated red: accepting any multicast scope byte (e.g. the
// `dst.As16()[1] == 0x02` check widened to any value, or the IsMulticast
// check decoupled from the range check) turns the ff01/ff05/ff0e/ff15
// subtests red against HEAD.
func TestLinkScopeMulticastScopeTable(t *testing.T) {
	// One packet per scope byte: source 100-byte-free, v6, dst in ffXX::1.
	// The source is a link-local address so the ff02 row exercises the
	// pure-multicast arm, not the unicast path.
	const src = "fe80::1"
	scope := map[string]bool{
		"ff01::1": false,
		"ff02::1": true, // the ONLY link-local-multicast scope
		"ff05::1": false,
		"ff08::1": false, // flagged unpinned at review; same rule
		"ff0e::1": false,
		"ff15::1": false,
	}
	for dst, want := range scope {
		t.Run(dst, func(t *testing.T) {
			pkt := v6PktSrc(netip.MustParseAddr(src), netip.MustParseAddr(dst))
			if got := isLinkScopeControlTraffic(pkt); got != want {
				t.Fatalf("isLinkScopeControlTraffic(%s -> %s) = %v, want %v", src, dst, got, want)
			}
		})
	}
}
