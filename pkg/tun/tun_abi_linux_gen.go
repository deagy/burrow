//go:build linux && !(ppc64 || ppc64le || mips || mipsle || mips64 || mips64le)

package tun

// TUNSETIFF on the asm-generic ioctl ABI (amd64, arm64, 386, arm, riscv64,
// s390x, loong64): _IOW('T', 202, int) with direction at bits 30-31, size at
// bits 16-29, type at 8-15, nr at 0-7 → (1<<30)|(4<<16)|('T'<<8)|202 =
// 0x400454ca. Kernel source of truth: include/uapi/asm-generic/ioctls.h via
// arch/*/include/uapi/asm/if_tun.h; the same value is mirrored by
// golang.org/x/sys/unix (zerrors_linux_<arch>.go) for every arch in this tag.
const TUNSETIFF = 0x400454ca
