//go:build linux && !(ppc64 || ppc64le || mips || mipsle || mips64 || mips64le)

package tun

import "syscall"

// TUNSETIFF on the asm-generic ioctl ABI (amd64, arm64, 386, arm, riscv64,
// s390x, loong64): _IOW('T', 202, int) with direction at bits 30-31, size at
// bits 16-29, type at 8-15, nr at 0-7 → (1<<30)|(4<<16)|('T'<<8)|202 =
// 0x400454ca. Kernel source of truth: include/uapi/asm-generic/ioctls.h via
// arch/*/include/uapi/asm/if_tun.h; the same value is mirrored by
// golang.org/x/sys/unix (zerrors_linux_<arch>.go) for every arch in this tag.
const TUNSETIFF = 0x400454ca

// TUNGETIFF reads back the current name and flags of the interface THIS file
// descriptor is attached to: _IOR('T', 210, unsigned int). On the asm-generic
// ioctl ABI the read direction encodes at bits 30-31 as 2, so
// (2<<30)|(4<<16)|('T'<<8)|210 = 0x800454d2. Kernel source of truth:
// include/uapi/linux/if_tun.h; mirrored by golang.org/x/sys/unix
// (zerrors_linux_<arch>.go) for every arch in this tag. tun_abi_test.go pins
// it against that uapi value per target.
const TUNGETIFF = 0x800454d2

// Compile-time value asserts: make cross's go build proves the per-arch ioctl
// values against the stdlib syscall oracle, so a flipped constant fails the
// build, not just a runtime test on the native runner. uint(a-b) and uint(b-a)
// each overflow (a compile error) when a != b, in either direction; both are
// zero when the constant matches the pinned value.
const _ = uint(TUNSETIFF - syscall.TUNSETIFF)
const _ = uint(syscall.TUNSETIFF - TUNSETIFF)
const _ = uint(TUNGETIFF - syscall.TUNGETIFF)
const _ = uint(syscall.TUNGETIFF - TUNGETIFF)
