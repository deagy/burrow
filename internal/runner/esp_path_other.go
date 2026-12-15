//go:build !linux

package runner

// esp_path_other.go is the !linux half of the ESP path-probe seam (owner's
// ruling of 2026-12-14): the raw ICMP socket is linux-only, so every probe
// method exists here with the same signature and refuses by name
// (runtime.GOOS) — the same degrade-by-name contract the client already logs
// for a socket fault. The portable probe loop (runESPPathProbe in esp_path.go)
// sees the refusal as a socket fault and degrades; nothing else changes.

import (
	"fmt"
	"net/netip"
	"runtime"
)

// openICMPEchoProbe refuses on this platform: the raw ICMP socket needs
// CAP_NET_RAW plus linux's AF_INET/SOCK_RAW surface, neither of which exists
// here. The named refusal is what the client handoff logs and degrades on.
func openICMPEchoProbe(src, target netip.Addr) (*icmpEchoProbe, error) {
	return nil, fmt.Errorf("esp path probe unsupported on %s", runtime.GOOS)
}

// send refuses on this platform: there is no socket to send the echo request
// from.
func (p *icmpEchoProbe) send() error {
	return fmt.Errorf("esp path probe unsupported on %s", runtime.GOOS)
}

// waitReply refuses on this platform: with no socket there is no reply to
// wait for; the (false, err) shape is the probe loop's socket-fault contract.
func (p *icmpEchoProbe) waitReply() (bool, error) {
	return false, fmt.Errorf("esp path probe unsupported on %s", runtime.GOOS)
}

// close refuses on this platform: no socket fd exists to close.
func (p *icmpEchoProbe) close() error {
	return fmt.Errorf("esp path probe unsupported on %s", runtime.GOOS)
}
