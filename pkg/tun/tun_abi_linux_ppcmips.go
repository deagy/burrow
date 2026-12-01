//go:build linux && (ppc64 || ppc64le || mips || mipsle || mips64 || mips64le)

package tun

import "syscall"

// TUNSETIFF on the powerpc and MIPS ioctl ABI: those arches encode the ioctl
// direction with the opposite bit polarity from asm-generic, so the same
// _IOW('T', 202, int) request number lands as 0x800454ca. Using the
// asm-generic value there fails the bind (ENOTTY). Kernel source of truth:
// arch/powerpc/include/uapi/asm/ioctls.h and arch/mips/include/uapi/asm/
// ioctls.h combined with their if_tun.h; golang.org/x/sys/unix mirrors
// 0x800454ca in zerrors_linux_ppc64{,le}.go and all four zerrors_linux_mips*
// files.
const TUNSETIFF = 0x800454ca

// TUNGETIFF on the powerpc and MIPS ioctl ABI: the direction bits at 30-31
// carry the opposite polarity from asm-generic (the _IOC_READ direction lands
// at bit 30 value 1, not 2), so the same _IOR('T', 210, unsigned int) request
// lands at
// (1<<30)|(4<<16)|('T'<<8)|210 = 0x400454d2. Using the asm-generic value here
// fails with ENOTTY, exactly as the historic single-constant TUNSETIFF did.
// Kernel source of truth: arch/{powerpc,mips}/include/uapi/asm/ioctls.h with
// their if_tun.h; mirrored by golang.org/x/sys/unix in
// zerrors_linux_ppc64{,le}.go and all four zerrors_linux_mips* files.
const TUNGETIFF = 0x400454d2

// Compile-time value asserts: make cross's go build proves the per-arch ioctl
// values against the stdlib syscall oracle, so a flipped constant fails the
// build, not just a runtime test on the native runner. uint(a-b) and uint(b-a)
// each overflow (a compile error) when a != b, in either direction; both are
// zero when the constant matches the pinned value.
const _ = uint(TUNSETIFF - syscall.TUNSETIFF)
const _ = uint(syscall.TUNSETIFF - TUNSETIFF)
const _ = uint(TUNGETIFF - syscall.TUNGETIFF)
const _ = uint(syscall.TUNGETIFF - TUNGETIFF)
