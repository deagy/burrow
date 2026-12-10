package runner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/auth"
)

// assignment_test.go pins the pre-device gate: the device MTU and every client
// assignment a daemon is about to advertise or apply. The cases are decided at
// the function boundary the daemon calls, before any device or session exists,
// so a refusal here is a startup failure and never a half-configured device.

func ringOf(t *testing.T, entries []auth.Entry) *auth.KeyRing {
	t.Helper()
	ring, err := auth.NewKeyRing(entries)
	if err != nil {
		t.Fatalf("build key ring: %v", err)
	}
	return ring
}

func testKey(t *testing.T, seed byte) ed25519.PublicKey {
	t.Helper()
	var s [ed25519.SeedSize]byte
	s[0] = seed
	return ed25519.NewKeyFromSeed(s[:]).Public().(ed25519.PublicKey)
}

// testBundleOf wraps an Ed25519 public key in a valid v2 identity bundle: a
// deterministic ML-DSA-87 public key followed by the given Ed25519 key, the
// layout the admission paths split on.
func testBundleOf(t *testing.T, edPub ed25519.PublicKey) []byte {
	t.Helper()
	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{0x5A}, 32))
	if err != nil {
		t.Fatalf("derive ML-DSA test key: %v", err)
	}
	mlPub := mlPriv.Public().(*mldsa.PublicKey).Bytes()
	bundle := make([]byte, 0, auth.IdentityBundleSize)
	bundle = append(bundle, mlPub...)
	bundle = append(bundle, edPub...)
	return bundle
}

// TestDeviceMTULimits pins the accepted band and both floors. Each refusal
// names the mutation that would let the value through: dropping the range
// check advertises a wrapped MTU (the 16-bit field), dropping the link floor
// accepts an MTU no kernel configures on a device, and dropping the v6 floor
// configures an IPv6 address the kernel removes again.
func TestDeviceMTULimits(t *testing.T) {
	cases := []struct {
		mtu     int
		hasV6   bool
		wantErr error // nil = accepted; otherwise the sentinel it must match
	}{
		{mtu: 0, wantErr: conf.ErrMTURange},
		{mtu: -1, wantErr: conf.ErrMTURange},
		{mtu: 1, wantErr: conf.ErrMTULinkMin},  // encodable, but no device runs this
		{mtu: 67, wantErr: conf.ErrMTULinkMin}, // one under the IPv4 link minimum
		{mtu: 68},                              // the IPv4 link minimum itself
		{mtu: 1279},                            // fine while no IPv6 address is configured
		{mtu: 1279, hasV6: true, wantErr: conf.ErrMTU6Min},
		{mtu: 1280, hasV6: true}, // the IPv6 minimum itself
		{mtu: 1420, hasV6: true},
		{mtu: 65535}, // the largest value the field can carry
		{mtu: 65536, wantErr: conf.ErrMTURange},
		{mtu: 66956, wantErr: conf.ErrMTURange}, // the value that used to advertise 1420
	}
	for _, tc := range cases {
		err := conf.ValidateDeviceMTU(tc.mtu, tc.hasV6)
		switch {
		case tc.wantErr == nil && err != nil:
			t.Errorf("conf.ValidateDeviceMTU(%d, v6=%v) = %v, want accepted", tc.mtu, tc.hasV6, err)
		case tc.wantErr != nil && err == nil:
			t.Errorf("conf.ValidateDeviceMTU(%d, v6=%v) accepted, want %v", tc.mtu, tc.hasV6, tc.wantErr)
		case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
			t.Errorf("conf.ValidateDeviceMTU(%d, v6=%v) = %v, want %v", tc.mtu, tc.hasV6, err, tc.wantErr)
		}
	}
}

// TestAssignedIPClasses pins the address classes a client cannot be routed to.
// Relaxing any single predicate re-admits exactly its own class, so each row
// names the class it guards.
func TestAssignedIPClasses(t *testing.T) {
	for _, bad := range []string{
		"0.0.0.0",         // the unspecified address is not a host
		"127.0.0.1",       // loopback belongs to the host that owns it
		"169.254.5.6",     // link-local is scoped to a link the peer is not on
		"224.0.0.5",       // multicast is a group, not a destination
		"255.255.255.255", // limited broadcast is a group too
		"::",              // the v6 unspecified address
		"::1",             // v6 loopback
		"fe80::1",         // v6 link-local
		"ff02::1",         // v6 multicast
	} {
		addr := netip.MustParseAddr(bad)
		if err := validateAssignedIP(addr); err == nil {
			t.Errorf("validateAssignedIP(%s) accepted, want refusal", bad)
		} else if !strings.Contains(err.Error(), bad) {
			t.Errorf("validateAssignedIP(%s) = %v, want the message to name the address", bad, err)
		}
	}
	for _, ok := range []string{"10.77.0.2", "192.168.1.50", "172.16.0.9", "fd00::2", "2001:db8::1"} {
		if err := validateAssignedIP(netip.MustParseAddr(ok)); err != nil {
			t.Errorf("validateAssignedIP(%s) = %v, want accepted", ok, err)
		}
	}
}

// TestClientAssignmentCollision pins that a client pinned to the daemon's own
// device address is refused in both families, and that a zero device address
// (the flag path, which does not own the device network) collides with nothing.
func TestClientAssignmentCollision(t *testing.T) {
	v4 := netip.MustParseAddr("10.77.0.1")
	v6 := netip.MustParseAddr("fd00:b0::1")
	client4 := netip.MustParseAddr("10.77.0.2")
	client6 := netip.MustParseAddr("fd00:b0::2")

	// Same address, same family: refused.
	if err := validateClientAssignment("alice", v4, netip.Addr{}, v4, netip.Addr{}); err == nil {
		t.Error("a client pinned to the daemon's own IPv4 was accepted")
	} else if !strings.Contains(err.Error(), "own device address") {
		t.Errorf("v4 collision err = %v, want the device-address message", err)
	}
	if err := validateClientAssignment("alice", client4, v6, v4, v6); err == nil {
		t.Error("a client pinned to the daemon's own IPv6 was accepted")
	} else if !strings.Contains(err.Error(), "tun6_ip") {
		t.Errorf("v6 collision err = %v, want it to name tun6_ip", err)
	}
	// Distinct addresses: accepted.
	if err := validateClientAssignment("alice", client4, client6, v4, v6); err != nil {
		t.Errorf("distinct assignment err = %v, want accepted", err)
	}
	// No device address of its own: the flag path never refuses on collision.
	if err := validateClientAssignment("alice", v4, v6, netip.Addr{}, netip.Addr{}); err != nil {
		t.Errorf("flag-path assignment err = %v, want accepted (no device address to collide with)", err)
	}
	// An undeliverable address is refused even when it does not collide.
	if err := validateClientAssignment("alice", netip.MustParseAddr("127.0.0.1"), netip.Addr{}, v4, v6); err == nil {
		t.Error("a loopback client assignment was accepted")
	}
}

// TestCheckAssignmentsSweep pins the sweep every daemon path runs before it
// serves and the reload runs before it publishes: the MTU and every entry are
// judged together, and the refusal names the entry the operator has to fix.
func TestCheckAssignmentsSweep(t *testing.T) {
	pub := testKey(t, 1)
	other := testKey(t, 2)
	ring := ringOf(t, []auth.Entry{
		{ID: "alice", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, pub), TunIP: netip.MustParseAddr("10.77.0.2")},
		{ID: "bob", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, other), TunIP: netip.MustParseAddr("10.77.0.3"), Tun6IP: netip.MustParseAddr("fd00:b0::2")},
	})
	dev4 := netip.MustParseAddr("10.77.0.1")
	dev6 := netip.MustParseAddr("fd00:b0::1")

	if err := CheckAssignments(ring, 1420, true, dev4, dev6); err != nil {
		t.Errorf("checkAssignments on a sound ring = %v, want accepted", err)
	}
	// The MTU is judged in the same call: an IPv6 device under the IPv6 minimum
	// is a startup failure even when every assignment is fine.
	if err := CheckAssignments(ring, 1000, true, dev4, dev6); err == nil {
		t.Error("checkAssignments accepted an IPv6 device under the IPv6 minimum MTU")
	}
	// A collision anywhere in the ring is refused, and says which client.
	clash := ringOf(t, []auth.Entry{
		{ID: "alice", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, pub), TunIP: netip.MustParseAddr("10.77.0.2")},
		{ID: "mallory", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, other), TunIP: netip.MustParseAddr("10.77.0.1")},
	})
	err := CheckAssignments(clash, 1420, false, dev4, dev6)
	if err == nil {
		t.Fatal("checkAssignments accepted a ring whose entry is the daemon's own address")
	}
	if !strings.Contains(err.Error(), `client "mallory"`) || !strings.Contains(err.Error(), "10.77.0.1") {
		t.Errorf("sweep refusal = %v, want the client id and the address", err)
	}
}

// TestRunnerCheckAssignmentsUsesDeviceState pins that the runner form of the
// sweep judges the ring against the runner's OWN device MTU and addresses — the
// values a reload has no other way to be checked against.
func TestRunnerCheckAssignmentsUsesDeviceState(t *testing.T) {
	pub := testKey(t, 3)
	ring := ringOf(t, []auth.Entry{{ID: "alice", Alg: auth.RingV2Algorithm, PublicKey: testBundleOf(t, pub), TunIP: netip.MustParseAddr("10.77.0.1")}})
	r := &DaemonRunner{
		Mtu:         1420,
		DeviceAddr:  netip.MustParseAddr("10.77.0.1"),
		DeviceAddr6: netip.MustParseAddr("fd00:b0::1"),
	}
	if err := r.CheckAssignments(ring); err == nil {
		t.Error("runner sweep accepted a ring entry equal to its own device address")
	}
	// With the device address cleared (the flag path), the same ring passes:
	// the collision rule is a conf-path rule.
	r.DeviceAddr = netip.Addr{}
	if err := r.CheckAssignments(ring); err != nil {
		t.Errorf("runner sweep with no device address = %v, want accepted", err)
	}
	// And the runner's MTU is the MTU the sweep judges: an IPv6 device under
	// the IPv6 minimum is refused with the ring unchanged.
	r.Mtu = 1200
	r.Tun6 = true
	if err := r.CheckAssignments(ring); err == nil {
		t.Error("runner sweep accepted a v6 device at MTU 1200")
	}
}
