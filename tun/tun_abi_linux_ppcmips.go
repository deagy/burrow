//go:build linux && (ppc64 || ppc64le || mips || mipsle || mips64 || mips64le)

package tun

// TUNSETIFF on the powerpc and MIPS ioctl ABI: those arches encode the ioctl
// direction with the opposite bit polarity from asm-generic, so the same
// _IOW('T', 202, int) request number lands as 0x800454ca. Using the
// asm-generic value there fails the bind (ENOTTY). Kernel source of truth:
// arch/powerpc/include/uapi/asm/ioctls.h and arch/mips/include/uapi/asm/
// ioctls.h combined with their if_tun.h; golang.org/x/sys/unix mirrors
// 0x800454ca in zerrors_linux_ppc64{,le}.go and all four zerrors_linux_mips*
// files (X5, L4-11).
const TUNSETIFF = 0x800454ca
