//go:build linux

package runner

// kernel_data_path_root_test.go pins ONE real-kernel readback as a golden: it
// installs a production-shaped security association in a dedicated namespace,
// reads the kernel's own configured fields back through the installer's
// read-back seam, and pins the host-independent prefix of the rendered kernel
// data path clause. The host-dependent tail — the kernel release and the two
// kernel knobs — is recorded verbatim and never asserted equal to any known
// kernel: the compliance clause records whatever kernel it runs on rather than
// asserting a known one (host-honesty ruling). The witness names its host and
// kernel in the row: the dev host kernel 7.0.0-48-generic (linux/amd64), one of
// the two kernels this phase has evidence on. It also stands as the seam's
// mutation catcher: mutating the shipped configured-field readback reddens this
// golden, so the seam carries its own mutation witness through this test.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/vishvananda/netns"
)

// TestKernelDataPathRootedGolden witnesses one real-kernel readback: a
// production-shaped SA installed in a dedicated namespace, read back through
// the seam, rendered into the kernel data path clause, and pinned against the
// host-independent golden prefix. The observed kernel release, kernel-fips
// knob, and lockdown knob are recorded verbatim via the log — never compared
// to any expected value — so the test stays honest on any kernel it runs on.
func TestKernelDataPathRootedGolden(t *testing.T) {
	if os.Geteuid() != 0 {
		espSkipOrFatalOnRootAxis(t, "kernel XFRM installs need root (CAP_NET_ADMIN)")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "saving the original namespace")
	}
	rnd := make([]byte, 4)
	if _, err := rand.Read(rnd); err != nil {
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "naming the namespace")
	}
	name := "burrow-kdp-" + hex.EncodeToString(rnd)
	// NewNamed unshares the calling thread into the new namespace, so the
	// install and the read-back both run inside it.
	ns, err := netns.NewNamed(name)
	if err != nil {
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "creating the namespace")
	}
	if err := netns.Set(ns); err != nil {
		_ = netns.DeleteNamed(name)
		_ = netns.Set(origNS)
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, "entering the namespace")
	}

	// The installer's netlink socket binds to this namespace at creation, so
	// every kernel read below is the namespace's own kernel state.
	inst, err := xfrm.NewInstaller()
	if err != nil {
		_ = netns.Set(origNS)
		_ = ns.Close()
		_ = netns.DeleteNamed(name)
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("opening the installer in the namespace: %v", err))
	}
	t.Cleanup(func() {
		inst.Close()
	})

	// One production-shaped security association: the RFC 4106 AEAD with its
	// 36-octet key blob, the ownership token, the replay window left to the
	// installer's default (32), and the soft/hard lifetimes. The key material
	// is a non-secret blob: the kernel validates the width and the AEAD
	// resolution, not the key values.
	sel := xfrm.Selector{Lo: 200, Hi: 299}
	const reqid = 201
	const spi uint32 = 0x4321
	mat := xfrm.SAMaterial{
		SPI:                 spi,
		Direction:           xfrm.DirectionC2S,
		KeyMaterial:         espRootKey(),
		ReqID:               reqid,
		ReplayWindow:        0,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
	}
	if err := inst.InstallSA(mat); err != nil {
		_ = inst.DeleteSAOne(sel, reqid, spi)
		_ = netns.Set(origNS)
		_ = ns.Close()
		_ = netns.DeleteNamed(name)
		runtime.UnlockOSThread()
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("installing the SA: %v", err))
	}
	// The SA comes out of the namespace before the namespace itself is torn
	// down, so cleanup runs in reverse order of setup.
	t.Cleanup(func() {
		if err := inst.DeleteSAOne(sel, reqid, spi); err != nil {
			t.Logf("kernel data path rooted cleanup: deleting the SA: %v", err)
		}
	})
	t.Cleanup(func() {
		_ = netns.Set(origNS)
		_ = ns.Close()
		_ = netns.DeleteNamed(name)
		runtime.UnlockOSThread()
	})

	// The read-back runs through the seam against the real kernel, and the
	// snapshot carries the kernel release and the two kernel knobs alongside
	// it. A fault is named, never swallowed.
	kdp, err := buildKernelDataPath(inst, sel, reqid, spi)
	if err != nil {
		espSkipOrFatalOnRootAxis(t, fmt.Sprintf("reading back the kernel data path: %v", err))
	}

	// The clause renders from the observation: the host-independent prefix is
	// pinned against the golden; the host-dependent tail — release, kernel-fips
	// knob, lockdown knob — is recorded verbatim and never asserted equal to
	// any known kernel.
	obs := obsFromKernelDataPath(sessionObservation("aesgcm", true), kdp)
	clause := kernelDataPathClause(obs)
	wantPrefix := readGolden(t, "kernel-data-path-rooted.txt")
	if !strings.HasPrefix(clause, wantPrefix) {
		t.Errorf("rooted kernel data path clause =\n  %q\nwant prefix\n  %q", clause, wantPrefix)
	}
	t.Logf("rooted witness host facts (recorded verbatim, never asserted): kernel release %q, kernel-fips %q, lockdown %q",
		kdp.Release, kdp.CryptoFIPS, kdp.Lockdown)
	t.Logf("rooted witness observed SA fields: algo %q, key bytes %d, icv bits %d, replay window %d",
		kdp.SAAlgo, kdp.SAKeyBytes, kdp.SAICVBits, kdp.SAReplayWindow)
}
