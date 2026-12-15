package runner

import (
	"errors"
	"fmt"
	"io"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/vishvananda/netlink"
)

// esp_daemon.go is the daemon-side ESP data-plane posture: the startup
// capability gate and the options the composition layer hands the daemon
// when [Tunnel] DataPlane = esp selects the kernel ESP plane (the owner's
// ruling of 2026-12-13). Nil options leave the userspace posture exactly as
// it was before this surface: no probe, no kernel state, no ESP status
// fields.
//
// The gate is fail-closed: an ESP-serving daemon probes the kernel once,
// before anything binds, and refuses by name when the kernel cannot carry
// the plane — a daemon that cannot install what it promises never serves.

// ESPUnavailableMsg is the daemon's named startup refusal when the kernel
// probe fails under the ESP data plane. It is pinned byte for byte against
// testdata/goldens/esp-unavailable.txt: editing either side reddens the
// golden-link test.
const ESPUnavailableMsg = "burrow: ESP unavailable"

// ESPDaemonOptions is the daemon-side ESP posture handed to ServeDaemonAuth
// by the composition layer. It carries what startup needs today: the
// capability probe, and the configured esp_outer_mtu override the per-session
// ESP budget is computed from (owner's ruling of 2026-12-15). The per-session
// install seam, the ownership range, and the encap socket land with the
// handoff wiring.
type ESPDaemonOptions struct {
	// Probe runs the kernel capability check once at startup. Nil runs the
	// real probe: a fresh netlink handle and xfrm.Probe's scratch round-trip
	// (NEWSA, GETSA, read-back, DELSA) under CAP_NET_ADMIN. Tests inject a
	// func so the gate is deterministic on hosts whose kernel posture varies.
	Probe func() error
	// ESPOuterMTU and ESPOuterMTUSet carry the configured esp_outer_mtu
	// override: when set, each ESP session's budget computes from it instead
	// of the live outer route lookup to the session's outer peer. Unset
	// leaves the budget to the route lookup.
	ESPOuterMTU    int
	ESPOuterMTUSet bool
}

// probe runs the capability check: the injected seam when set, otherwise the
// real xfrm.Probe over a fresh netlink handle.
func (o *ESPDaemonOptions) probe() error {
	if o.Probe != nil {
		return o.Probe()
	}
	h, err := netlink.NewHandle()
	if err != nil {
		return err
	}
	defer h.Close()
	return xfrm.Probe(h)
}

// espStartupGate is the pre-bind capability gate: nil options leave the
// userspace posture and pass silently; an ESP posture runs the probe once
// and refuses by name — the golden-pinned ESPUnavailableMsg — when the
// kernel cannot carry the plane. The probe's own failure (step, cause) is
// logged to stderr as a diagnostic line before the refusal; the refusal
// text itself stays pinned and unwrapped.
func espStartupGate(esp *ESPDaemonOptions, stderr io.Writer) error {
	if esp == nil {
		return nil
	}
	if err := esp.probe(); err != nil {
		_, _ = fmt.Fprintf(stderr, "ESP data plane probe failed: %v\n", err)
		return errors.New(ESPUnavailableMsg)
	}
	return nil
}

// ESPStartupGate is the exported conf-path counterpart of the flag path's
// startup gate (owner's ruling of 2026-12-13): the composition layer calls it
// with the daemon's log writer when [Tunnel] DataPlane is "esp", before the
// listener binds. It runs the real capability probe — a fresh netlink handle
// and xfrm.Probe's scratch round-trip under CAP_NET_ADMIN — and refuses by
// name with the golden-pinned text when the kernel cannot carry the plane.
func ESPStartupGate(stderr io.Writer) error {
	return espStartupGate(&ESPDaemonOptions{}, stderr)
}
