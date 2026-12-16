//go:build linux

package runner

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/deagy/burrow/internal/xfrm"
)

// kernel_data_path_linux.go is the linux half of the kernel-observation read
// (owner's ruling of 2026-12-15): the kernel ESP data path is read from the
// kernel itself — the installed security association's configured fields
// through the installer's read-back seam, the kernel release, and the two
// kernel knobs — so every read here needs a linux kernel and the linux xfrm
// installer, both of which exist only on linux. kernel_data_path_other.go
// carries the !linux counterpart: there is no kernel XFRM plane to observe, so
// the observation returns nil and the compliance profile carries no kernel
// clause for that session. The kernelDataPath struct itself stays in the
// cross-platform esp_runtime.go: its fields are portable strings and ints.
//
// The kernel release read goes through x/sys/unix's Uname rather than the
// stdlib syscall.Uname because the syscall package's Utsname element type is
// architecture-dependent on linux ([65]int8 on some targets, [65]uint8 on
// others — ppc64le, s390x, arm), while x/sys/unix's Utsname carries
// [65]byte fields uniformly across every linux architecture. The value read is
// the same SYS_uname the kernel answers, so the release string is identical to
// what uname -r reports on every target.

// buildKernelDataPath reads the kernel's observed data path for one installed
// session. The security association's configured fields come through the
// installer's read-back seam; the kernel release is the uname release; the two
// kernel knobs fall back to the literal "absent" when their file is missing or
// unreadable. A read-back fault or a kernel-release fault is returned, not
// swallowed — the caller decides whether to degrade the observation.
func buildKernelDataPath(installer *xfrm.Installer, sel xfrm.Selector, reqid int, spi uint32) (*kernelDataPath, error) {
	rb, err := installer.SAReadback(sel, reqid, spi)
	if err != nil {
		return nil, fmt.Errorf("burrow: ESP data path read-back: %w", err)
	}
	release, err := kernelRelease()
	if err != nil {
		return nil, fmt.Errorf("burrow: ESP data path kernel release: %w", err)
	}
	return &kernelDataPath{
		SAAlgo:         rb.Algo,
		SAKeyBytes:     rb.KeyBytes,
		SAICVBits:      rb.ICVBits,
		SAReplayWindow: rb.ReplayWindow,
		Release:        release,
		CryptoFIPS:     readKernelKnob("/proc/sys/crypto/fips_enabled"),
		Lockdown:       readKernelKnob("/sys/kernel/security/lockdown"),
	}, nil
}

// kernelRelease returns the kernel release string, the same value uname -r
// reports. It is a hard kernel read: a fault is returned, never swallowed.
func kernelRelease() (string, error) {
	var un unix.Utsname
	if err := unix.Uname(&un); err != nil {
		return "", err
	}
	return utsNameField(un.Release), nil
}

// utsNameField converts a NUL-terminated C character array from the uname
// struct into a Go string.
func utsNameField(arr [65]byte) string {
	out := make([]byte, 0, len(arr))
	for _, b := range arr {
		if b == 0 {
			break
		}
		out = append(out, byte(b))
	}
	return string(out)
}

// readKernelKnob reads one kernel knob file and returns its trimmed contents,
// or the literal "absent" when the file is missing or unreadable. The knob is
// an observation: a missing or unreadable knob is reported as absent rather
// than failing the session, so the compliance record always carries the knob's
// observed state.
func readKernelKnob(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "absent"
	}
	return strings.TrimSpace(string(data))
}
