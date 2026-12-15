//go:build !linux

package runner

// esp_runtime_encap_other.go is the !linux half of the ESP encap seam (owner's
// ruling of 2026-12-14): the ESP data plane's kernel surface — the UDP_ENCAP_
// ESPINUDP decap sockopt and the raw fd lifecycle — is linux-only, so every
// function moved to esp_runtime_encap_linux.go exists here with the same
// signature and refuses by name (runtime.GOOS). Nothing on this platform can
// open or drive the encap socket: newESPInstance fails at the open, so the
// drain goroutine and the keepalive send never start.

import (
	"fmt"
	"net/netip"
	"runtime"
)

// espOpenEncapSocket refuses on this platform: the encap socket needs the
// kernel's NAT-T decap hook, which only linux carries. The refusal is named
// by platform so the caller's fail-closed startup path logs the degrade.
func espOpenEncapSocket() (int, error) {
	return -1, fmt.Errorf("esp encap socket unsupported on %s", runtime.GOOS)
}

// runDrain exists for signature identity only: it never runs on this platform,
// because espOpenEncapSocket refuses and newESPInstance fails before the drain
// goroutine launches.
func (inst *espInstance) runDrain() {
}

// espSendKeepalive refuses on this platform: there is no encap socket to send
// the RFC-3948 NAT-T keepalive from.
func espSendKeepalive(fd int, peer netip.Addr) error {
	return fmt.Errorf("esp keepalive unsupported on %s", runtime.GOOS)
}

// closeEncapFd refuses on this platform: no encap fd exists to close.
func closeEncapFd(fd int) error {
	return fmt.Errorf("esp encap socket close unsupported on %s", runtime.GOOS)
}

// isExistErr is always false on this platform: EEXIST is a linux errno, and no
// kernel-ESP install path exists here for it to name (owner's ruling of
// 2026-12-14).
func isExistErr(err error) bool {
	return false
}
