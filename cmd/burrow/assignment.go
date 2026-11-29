package main

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/deagy/burrow/pkg/auth"
)

// assignment.go is the pre-device gate for everything a packet-mode daemon is
// about to hand to a client or to its own TUN device: the device MTU and each
// client's pinned addresses. Every rule here is decided BEFORE the device is
// opened or an assignment record is written, so a configuration the kernel or
// the data path would refuse never becomes a half-started daemon or a client
// that configures itself from an assignment it cannot use.
//
// The gate has one entry point per shape of the question and both daemon paths
// call it at the same moment in their sequence, plus the key-ring reload calls
// it on every new ring generation:
//
//   - validateDeviceMTU: can this MTU be advertised and applied at all?
//   - validateAssignedIP: is this address deliverable to a client?
//   - validateClientAssignment: can THIS client's addresses be delivered
//     through THIS device (deliverability plus the daemon's own addresses)?
//   - checkAssignments: the whole-ring sweep a daemon runs before it serves,
//     and a reload runs before it publishes a new ring.
//
// The address predicates deliberately mirror the checks the key-ring parser
// applies when the ring is loaded (pkg/auth): the load is the first line of
// defence and a hand-built ring or a future assignment source must not be able
// to smuggle an undeliverable address past it, so the daemon re-checks the
// same properties at the assignment site.

const (
	// minDeviceMTU is the smallest MTU the daemon will apply and advertise:
	// the minimum IPv4 link MTU. Anything below it is not a link MTU the
	// kernel accepts on a tun device, and every fragment-averse path (the
	// packet codec caps frames at the MTU) silently loses traffic instead.
	minDeviceMTU = 68
	// minDevice6MTU is the minimum IPv6 link MTU. A device configured with an
	// IPv6 address below it loses that address: the kernel removes it rather
	// than keeping an address family it cannot send a minimum-sized packet on,
	// which is why the daemon refuses it instead of applying it.
	minDevice6MTU = 1280
	// maxDeviceMTU is the largest MTU the assignment record can carry: the
	// field is 16 bits wide, and a larger value used to be advertised as its
	// low 16 bits (65536 advertised 0) while the local stream cap stayed put.
	maxDeviceMTU = 65535
)

// Device-MTU and assignment refusals. Each carries the offending value; the
// callers add the path-specific prefix (the flag path keeps its --mtu wording,
// the conf path its conf: file:line: prefix) so the decision lives here and the
// wording stays where it is pinned.
var (
	errMTURange   = errors.New("mtu out of 1..65535 (the assignment record field is 16-bit)")
	errMTULinkMin = errors.New("mtu below the 68-byte minimum IPv4 link MTU")
	errMTU6Min    = errors.New("mtu below the 1280-byte IPv6 minimum with an IPv6 address assigned")
)

// validateDeviceMTU reports whether mtu is usable as the daemon's device MTU
// and as the value every session's assignment record advertises. hasV6 is
// whether the daemon configures an IPv6 address on that device: with one, the
// floor rises to the IPv6 minimum, because the kernel drops the v6 address
// instead of keeping it on a device whose MTU cannot carry a minimum-sized
// IPv6 packet — the daemon would keep advertising v6 guidance from a device
// that has no v6 address left.
func validateDeviceMTU(mtu int, hasV6 bool) error {
	if mtu < 1 || mtu > maxDeviceMTU {
		return fmt.Errorf("%w: %d", errMTURange, mtu)
	}
	if mtu < minDeviceMTU {
		return fmt.Errorf("%w: %d", errMTULinkMin, mtu)
	}
	if hasV6 && mtu < minDevice6MTU {
		return fmt.Errorf("%w: %d", errMTU6Min, mtu)
	}
	return nil
}

// validateAssignedIP reports whether addr is deliverable to a client through a
// tunnel device: a single, routable unicast host address. The rejected classes
// are the addresses a client cannot be routed to — the unspecified address is
// not a host, the loopback range belongs to the host that owns it, link-local
// addresses are scoped to a link the peer is not on, multicast addresses are
// group addresses rather than a destination, and the limited broadcast address
// is a group address too.
func validateAssignedIP(addr netip.Addr) error {
	a := addr.Unmap()
	switch {
	case !a.IsValid():
		return errors.New("assigned address is not an address")
	case a.IsUnspecified():
		return fmt.Errorf("assigned address %s is the unspecified address", a)
	case a.IsLoopback():
		return fmt.Errorf("assigned address %s is a loopback address", a)
	case a.IsLinkLocalUnicast():
		return fmt.Errorf("assigned address %s is a link-local address", a)
	case a.IsMulticast():
		return fmt.Errorf("assigned address %s is a multicast address", a)
	case a.Compare(netip.AddrFrom4([4]byte{255, 255, 255, 255})) == 0:
		return fmt.Errorf("assigned address %s is the broadcast address", a)
	}
	return nil
}

// validateClientAssignment reports whether the addresses pinned for client id
// can be delivered through a device that owns deviceAddr and deviceAddr6 (the
// zero address means the device has no address in that family, so nothing can
// collide with it). Every assigned address must be deliverable in its own
// right and must not be an address the device itself already answers to: a
// client pinned to the daemon's own address makes the daemon route the
// gateway's and resolver's traffic into a session that is the same host, so
// the packets arrive at the peer as if they had been sent to itself.
func validateClientAssignment(id string, tunIP, tun6, deviceAddr, deviceAddr6 netip.Addr) error {
	if tunIP.IsValid() {
		if err := validateAssignedIP(tunIP); err != nil {
			return fmt.Errorf("burrow: client %q tun_ip: %w", id, err)
		}
		if deviceAddr.IsValid() && tunIP.Unmap().Compare(deviceAddr.Unmap()) == 0 {
			return fmt.Errorf("burrow: client %q tun_ip %s is the daemon's own device address", id, tunIP)
		}
	}
	if tun6.IsValid() {
		if err := validateAssignedIP(tun6); err != nil {
			return fmt.Errorf("burrow: client %q tun6_ip: %w", id, err)
		}
		if deviceAddr6.IsValid() && tun6.Compare(deviceAddr6) == 0 {
			return fmt.Errorf("burrow: client %q tun6_ip %s is the daemon's own device address", id, tun6)
		}
	}
	return nil
}

// checkAssignments is the sweep both daemon paths run before the listener
// serves and the key-ring reload runs before it publishes a new ring
// generation: the device MTU must be usable with the families the device
// configures, and every client in the ring must have a deliverable assignment
// that does not collide with the device's own addresses. deviceAddr and
// deviceAddr6 are the daemon's own device addresses; the flag path passes the
// zero values because it does not own the device network.
func checkAssignments(ring *auth.KeyRing, mtu int, hasV6 bool, deviceAddr, deviceAddr6 netip.Addr) error {
	if err := validateDeviceMTU(mtu, hasV6); err != nil {
		return fmt.Errorf("burrow: %w", err)
	}
	if ring == nil {
		return nil
	}
	for _, id := range ring.IDs() {
		tunIP, _ := ring.TunIP(id)
		tun6, _ := ring.Tun6IP(id)
		if err := validateClientAssignment(id, tunIP, tun6, deviceAddr, deviceAddr6); err != nil {
			return err
		}
	}
	return nil
}

// checkAssignments runs the sweep against the runner's own device MTU and
// device addresses. It is the reload-path form of the same gate.
func (r *daemonRunner) checkAssignments(ring *auth.KeyRing) error {
	return checkAssignments(ring, r.mtu, r.tun6, r.deviceAddr, r.deviceAddr6)
}
