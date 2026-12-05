package iface

import (
	"net/netip"
	"testing"
)

// TestV4FallbackPrefixPinsFloor pins the pushed-prefix floor rule from the
// 2026-12 review (the fail-closed ruling's adjacent floor):
// without AllowedIPs, a pushed prefix below /16 installs only the /32 host
// route (never PrefixFrom(tun_ip, pushed)); a /16-or-better pushed prefix is
// masked to the network the assignment belongs to — the daemon's
// [Interface].Address the fallback means. Benign normal case unchanged.
func TestV4FallbackPrefixPinsFloor(t *testing.T) {
	assigned := netip.MustParseAddr("10.77.0.2")
	cases := []struct {
		name   string
		pushed int
		want   string
	}{
		{"pushed 1 (the capture attack) keeps /32 host route", 1, "10.77.0.2/32"},
		{"pushed 8 keeps /32 host route", 8, "10.77.0.2/32"},
		{"pushed 15 keeps /32 host route", 15, "10.77.0.2/32"},
		{"pushed 16 (floor) masks to the /16", 16, "10.77.0.0/16"},
		{"pushed 17 masks to /17", 17, "10.77.0.0/17"},
		{"pushed 24 (benign normal case unchanged) masks to /24", 24, "10.77.0.0/24"},
		{"pushed 32 keeps /32", 32, "10.77.0.2/32"},
		{"pushed 0 (no guidance) keeps /32", 0, "10.77.0.2/32"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := v4FallbackPrefix(assigned, tc.pushed)
			if got.String() != tc.want {
				t.Errorf("v4FallbackPrefix(%s, %d) = %s, want %s", assigned, tc.pushed, got, tc.want)
			}
		})
	}
}

// TestV6FallbackPrefixPinsFloor pins the v6 mirror: pushed prefix >= /64 is
// masked to the network; below the floor only the /128 host route.
func TestV6FallbackPrefixPinsFloor(t *testing.T) {
	tun6 := netip.MustParseAddr("fd00:dead:beef::2")
	cases := []struct {
		name   string
		pushed int
		want   string
	}{
		{"pushed 1 (the capture attack) keeps /128 host route", 1, "fd00:dead:beef::2/128"},
		{"pushed 63 keeps /128 host route", 63, "fd00:dead:beef::2/128"},
		{"pushed 64 (floor) masks to /64", 64, "fd00:dead:beef::/64"},
		{"pushed 65 masks to /65", 65, "fd00:dead:beef::/65"},
		{"pushed 128 keeps /128 host route", 128, "fd00:dead:beef::2/128"},
		{"pushed 0 (no guidance) keeps /128", 0, "fd00:dead:beef::2/128"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := v6FallbackPrefix(tun6, tc.pushed)
			if got.String() != tc.want {
				t.Errorf("v6FallbackPrefix(%s, %d) = %s, want %s", tun6, tc.pushed, got, tc.want)
			}
		})
	}
}
