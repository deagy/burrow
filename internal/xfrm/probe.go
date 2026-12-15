//go:build linux

package xfrm

import (
	"fmt"

	"github.com/vishvananda/netlink"
)

// probeScratchSPI is the SPI the probe's scratch SA carries. SPIs below 256
// are reserved, so a high value keeps the scratch out of collision range with
// any real SA in the namespace being probed. Typed uint32 (owner's ruling of
// 2026-12-14): the wire field is uint32, and 0xfffffffe does not fit a 32-bit
// int as a constant — Probe converts it through a variable so the kernel sees
// the same SPI on every platform.
const probeScratchSPI uint32 = 0xfffffffe

// ProbeError names the step of the probe that failed: NEWSA, GETSA, READBACK,
// or DELSA. The typed error is what callers branch on — a nil Probe means the
// kernel accepted the scratch round-trip under CAP_NET_ADMIN; anything else is
// a ProbeError naming the step and wrapping the underlying cause.
type ProbeError struct {
	Step string
	Err  error
}

// Error implements the error interface.
func (e *ProbeError) Error() string {
	return fmt.Sprintf("xfrm probe: %s: %v", e.Step, e.Err)
}

// Unwrap exposes the underlying netlink cause for errors.Is/As callers.
func (e *ProbeError) Unwrap() error { return e.Err }

// Probe runs the capability round-trip the owner ruled on 2026-12-13: a
// scratch NEWSA, a GETSA read-back verifying the algorithm name, the 36-octet
// key width, and the explicit 128-bit ICV, then a DELSA — all under
// CAP_NET_ADMIN. No /proc/config.gz logic anywhere: the kernel's acceptance of
// the scratch SA is the capability witness.
//
// When a step after NEWSA fails, the scratch SA is deleted best-effort so a
// failed probe leaves no residue; a DELSA failure is reported rather than
// swallowed, because a lingering scratch SA is exactly what reconciliation
// would have to clean up later.
func Probe(h *netlink.Handle) error {
	// netlink's Spi field is int; the typed uint32 constant assigns into a
	// variable first, so the int conversion below is a runtime conversion
	// (no 32-bit constant overflow) and netlink marshals it back to uint32
	// on the wire — the kernel sees the same scratch SPI everywhere.
	scratchSpi := probeScratchSPI
	scratch := &netlink.XfrmState{
		Proto: netlink.XFRM_PROTO_ESP,
		Mode:  netlink.XFRM_MODE_TUNNEL,
		Spi:   int(scratchSpi),
		Aead: &netlink.XfrmStateAlgo{
			Name: espAEADName,
			// The scratch blob is not secret — all zeroes; the kernel
			// validates the width, and the width is what the probe witnesses.
			Key:    make([]byte, espKeyMaterialSize),
			ICVLen: 128,
		},
	}
	if err := h.XfrmStateAdd(scratch); err != nil {
		return &ProbeError{Step: "NEWSA", Err: err}
	}
	got, err := h.XfrmStateGet(scratch)
	if err != nil {
		_ = h.XfrmStateDel(scratch)
		return &ProbeError{Step: "GETSA", Err: err}
	}
	if err := verifyProbeReadback(got); err != nil {
		_ = h.XfrmStateDel(scratch)
		return &ProbeError{Step: "READBACK", Err: err}
	}
	if err := h.XfrmStateDel(scratch); err != nil {
		return &ProbeError{Step: "DELSA", Err: err}
	}
	return nil
}

// verifyProbeReadback checks the kernel echoed back what the probe installed:
// the AEAD name, the full 36-octet key blob, and the explicit 128-bit ICV.
func verifyProbeReadback(got *netlink.XfrmState) error {
	if got.Aead == nil {
		return fmt.Errorf("read-back carries no AEAD")
	}
	if got.Aead.Name != espAEADName {
		return fmt.Errorf("read-back algo %q, want %q", got.Aead.Name, espAEADName)
	}
	if len(got.Aead.Key) != espKeyMaterialSize {
		return fmt.Errorf("read-back key %d octets, want %d", len(got.Aead.Key), espKeyMaterialSize)
	}
	if got.Aead.ICVLen != 128 {
		return fmt.Errorf("read-back ICV %d bits, want 128", got.Aead.ICVLen)
	}
	return nil
}
