//go:build !linux

package runner

import (
	"github.com/deagy/burrow/internal/xfrm"
)

// kernel_data_path_other.go is the !linux half of the kernel-observation read
// (owner's ruling of 2026-12-15): kernel ESP is linux-only — there is no
// kernel XFRM plane, no installer read-back seam, and no uname/procfs kernel
// state to observe on this platform. buildKernelDataPath returns a nil snapshot
// so the kernel clause can never be emitted on non-linux: a session on this
// platform carries no kernel observation, exactly as a degraded read-back does
// on linux. The signature mirrors kernel_data_path_linux.go so the
// cross-platform caller (esp_runtime.go's espHandoff) type-checks unchanged.

// buildKernelDataPath returns no observation on this platform: there is no
// kernel ESP plane to read from, so the compliance profile carries no kernel
// clause for a session here. The installer and selector parameters keep the
// signature identical to the linux build.
func buildKernelDataPath(installer *xfrm.Installer, sel xfrm.Selector, reqid int, spi uint32) (*kernelDataPath, error) {
	return nil, nil
}
