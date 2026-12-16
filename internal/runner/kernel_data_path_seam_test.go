//go:build linux

package runner

// kernel_data_path_seam_test.go proves the compliance profile's kernel-observed
// clause is driven by what the installer's read-back seam returns, never by a
// template. A fake read-back injected into the seam changes the clause; a second
// fake with different values changes it again, so the wording tracks the
// observation rather than a hard-coded shape. The test runs without root and
// without a real kernel: the security-association values come from the fake, the
// kernel release comes from uname, and the two kernel knobs fall back to the
// literal "absent" when their file is missing or unreadable. The host-dependent
// tail — the kernel release and the two knob values — is recorded verbatim and
// never asserted equal to any known kernel, so the test stays stable on any
// host. Precedent: compliance_goldens_test.go (golden binding) and the seam's own
// configured-field readback in internal/xfrm.

import (
	"errors"
	"strings"
	"testing"

	"github.com/deagy/burrow/internal/xfrm"
)

// obsFromKernelDataPath mirrors the admission wiring: a kernel-ESP session's
// compliance observation carries the kernel data path snapshot's fields, and a
// nil snapshot leaves every kernel field empty. The module FIPS mode and the
// kernel FIPS knob stay two separate observations.
func obsFromKernelDataPath(base ComplianceObservation, kdp *kernelDataPath) ComplianceObservation {
	obs := base
	if kdp != nil {
		obs.KernelSAAlgo = kdp.SAAlgo
		obs.KernelSAKeyBytes = kdp.SAKeyBytes
		obs.KernelSAICVBits = kdp.SAICVBits
		obs.KernelSAReplayWindow = kdp.SAReplayWindow
		obs.KernelRelease = kdp.Release
		obs.KernelCryptoFIPS = kdp.CryptoFIPS
		obs.KernelLockdown = kdp.Lockdown
	}
	return obs
}

// TestKernelDataPathClauseFollowsSeamReadback injects two fake read-backs into
// the seam and shows the profile's kernel clause tracks each fake's values. The
// first fake returns a 36-octet RFC 4106 blob (a 256-bit key), a 128-bit ICV,
// and a configured 32 replay window; the second returns a different blob width,
// a different ICV, and the statistics-copy shape the kernel's replay-window
// counter always reads (zero). The two profiles differ only in their kernel
// clause, proving the wording is observation-driven rather than template-driven.
func TestKernelDataPathClauseFollowsSeamReadback(t *testing.T) {
	sel := xfrm.Selector{}

	// The first fake: a production-shaped security association.
	inst1 := &xfrm.Installer{
		SAReadback: func(sel xfrm.Selector, reqid int, spi uint32) (*xfrm.XfrmStateReadback, error) {
			return &xfrm.XfrmStateReadback{
				Algo:         "rfc4106(gcm(aes))",
				KeyBytes:     36,
				ICVBits:      128,
				ReplayWindow: 32,
				ESN:          false,
			}, nil
		},
	}
	kdp1, err := buildKernelDataPath(inst1, sel, 1, 0x1234)
	if err != nil {
		t.Fatalf("buildKernelDataPath (first fake): %v", err)
	}
	profile1 := ComplianceProfile(obsFromKernelDataPath(sessionObservation("aesgcm", true), kdp1))
	wantPrefix1 := "kernel data path observed: rfc4106(gcm(aes)) key 256-bit icv 128-bit replay window 32 esn off on kernel "
	if !strings.Contains(profile1, wantPrefix1) {
		t.Errorf("first fake profile lacks the expected kernel clause prefix:\n got: %q\nwant prefix: %q", profile1, wantPrefix1)
	}
	t.Logf("first fake kernel clause tail (host-dependent, recorded verbatim): %q", kernelClauseTail(profile1))

	// The second fake: a different blob width, ICV, and the statistics-copy
	// replay-window shape (zero). The clause must track these observed values.
	inst2 := &xfrm.Installer{
		SAReadback: func(sel xfrm.Selector, reqid int, spi uint32) (*xfrm.XfrmStateReadback, error) {
			return &xfrm.XfrmStateReadback{
				Algo:         "rfc4106(gcm(aes))",
				KeyBytes:     24,
				ICVBits:      96,
				ReplayWindow: 0,
				ESN:          false,
			}, nil
		},
	}
	kdp2, err := buildKernelDataPath(inst2, sel, 2, 0x5678)
	if err != nil {
		t.Fatalf("buildKernelDataPath (second fake): %v", err)
	}
	profile2 := ComplianceProfile(obsFromKernelDataPath(sessionObservation("aesgcm", true), kdp2))
	wantPrefix2 := "kernel data path observed: rfc4106(gcm(aes)) key 160-bit icv 96-bit replay window 0 esn off on kernel "
	if !strings.Contains(profile2, wantPrefix2) {
		t.Errorf("second fake profile lacks the expected kernel clause prefix:\n got: %q\nwant prefix: %q", profile2, wantPrefix2)
	}
	t.Logf("second fake kernel clause tail (host-dependent, recorded verbatim): %q", kernelClauseTail(profile2))

	// The two profiles differ only in their kernel clause: the observation drives
	// the wording, not a template. A template would render the same clause for
	// both fakes.
	if profile1 == profile2 {
		t.Errorf("both fakes rendered the same profile; the kernel clause is not observation-driven:\n %q", profile1)
	}
}

// TestKernelDataPathSeamFaultNotSwallowed proves a read-back fault is returned,
// never swallowed: a fake that reports the selector carries no security
// association makes buildKernelDataPath fail with the named fault, so the caller
// can degrade the observation rather than record a phantom kernel clause.
func TestKernelDataPathSeamFaultNotSwallowed(t *testing.T) {
	inst := &xfrm.Installer{
		SAReadback: func(sel xfrm.Selector, reqid int, spi uint32) (*xfrm.XfrmStateReadback, error) {
			return nil, xfrm.ErrStateNotFound
		},
	}
	_, err := buildKernelDataPath(inst, xfrm.Selector{}, 1, 0x1234)
	if err == nil {
		t.Fatalf("buildKernelDataPath with a not-found read-back returned no error; the fault was swallowed")
	}
	if !errors.Is(err, xfrm.ErrStateNotFound) {
		t.Errorf("buildKernelDataPath fault = %v, want it to wrap the named not-found fault", err)
	}
}

// kernelClauseTail extracts the host-dependent tail of a profile's kernel data
// path clause — everything after "on kernel " — for verbatim recording. It is
// never asserted equal to any known kernel; it is logged so the witness names
// what the kernel actually reported.
func kernelClauseTail(profile string) string {
	const anchor = "on kernel "
	if i := strings.Index(profile, anchor); i >= 0 {
		// The clause ends at the closing parenthesis of the observed tail.
		tail := profile[i+len(anchor):]
		if j := strings.Index(tail, ")"); j >= 0 {
			return strings.TrimSpace(tail[:j])
		}
		return strings.TrimSpace(tail)
	}
	return ""
}
