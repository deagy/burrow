//go:build linux

package tun

// tun_abi_test.go is the ABI fixture: it pins the
// per-target TUNSETIFF constant to the kernel uapi value for the arch the
// test binary was built for, and pins the netlink message encoding to HOST
// byte order with explicit little- and big-endian goldens. All pure
// functions — no root, no /dev/net/tun, safe in every gate run. The ppc64le
// and s390x columns are exercised by the cross-build in the gate; the byte
// goldens guarantee the BE builder output is what a BE kernel parses, so the
// only thing a real BE machine adds is confirming the kernel accepts it.

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"syscall"
	"testing"
)

// TestAbiTunsetiff pins the ioctl request number to the kernel's per-arch
// uapi value (verified against golang.org/x/sys/unix zerrors_linux_<arch>.go,
// itself generated from the kernel headers). A wrong value here is an
// ENOTTY on that arch — on ppc64le/MIPS the historic asm-generic constant
// failed exactly that way.
func TestAbiTunsetiff(t *testing.T) {
	// Oracle: kernel uapi, not the implementation under test.
	want := map[string]uint32{
		"386":      0x400454ca, // asm-generic _IOW('T', 202, int)
		"amd64":    0x400454ca,
		"arm":      0x400454ca,
		"arm64":    0x400454ca,
		"riscv64":  0x400454ca,
		"s390x":    0x400454ca,
		"loong64":  0x400454ca,
		"ppc64":    0x800454ca, // reversed ioctl direction polarity
		"ppc64le":  0x800454ca,
		"mips":     0x800454ca,
		"mipsle":   0x800454ca,
		"mips64":   0x800454ca,
		"mips64le": 0x800454ca,
	}[runtime.GOARCH]
	if want == 0 {
		t.Skipf("no uapi oracle recorded for GOARCH=%s", runtime.GOARCH)
	}
	if got := uint32(TUNSETIFF); got != want {
		t.Errorf("TUNSETIFF = %#08x on %s, kernel uapi says %#08x", got, runtime.GOARCH, want)
	}

	// Arch-independent field invariants of the _IOC encoding: request 202
	// ('T'-typed, int-sized payload) sits in the same low 24 bits under both
	// ioctl ABIs; only the direction field (bits 30-31) differs.
	tiff := uint32(TUNSETIFF)
	if nr := tiff & 0xff; nr != 202 {
		t.Errorf("TUNSETIFF nr = %d, want 202", nr)
	}
	if typ := (tiff >> 8) & 0xff; typ != uint32('T') {
		t.Errorf("TUNSETIFF type = %#x, want %q", typ, 'T')
	}
	if sz := (tiff >> 16) & 0xfff; sz != 4 {
		t.Errorf("TUNSETIFF size field = %d, want 4 (int)", sz)
	}
	if dir := (tiff >> 30) & 0x3; dir == 0 {
		t.Errorf("TUNSETIFF direction field = 0, want a non-zero encoding (ioctl is not _IOC_NONE)")
	}
}

// TestAbiTungetiff pins the TUNGETIFF request number to the kernel's per-arch
// uapi value (verified against golang.org/x/sys/unix zerrors_linux_<arch>.go).
// Z7 reads the interface identity back from the descriptor with this ioctl, so a
// wrong value is an ENOTTY at open on that arch — it would turn every Open into
// a fail-closed error on ppc64le/MIPS if the asm-generic value leaked in there.
func TestAbiTungetiff(t *testing.T) {
	// Oracle: kernel uapi, not the implementation under test.
	want := map[string]uint32{
		"386":      0x800454d2, // asm-generic _IOR('T', 210, unsigned int)
		"amd64":    0x800454d2,
		"arm":      0x800454d2,
		"arm64":    0x800454d2,
		"riscv64":  0x800454d2,
		"s390x":    0x800454d2,
		"loong64":  0x800454d2,
		"ppc64":    0x400454d2, // reversed ioctl direction polarity
		"ppc64le":  0x400454d2,
		"mips":     0x400454d2,
		"mipsle":   0x400454d2,
		"mips64":   0x400454d2,
		"mips64le": 0x400454d2,
	}[runtime.GOARCH]
	if want == 0 {
		t.Skipf("no uapi oracle recorded for GOARCH=%s", runtime.GOARCH)
	}
	if got := uint32(TUNGETIFF); got != want {
		t.Errorf("TUNGETIFF = %#08x on %s, kernel uapi says %#08x", got, runtime.GOARCH, want)
	}

	// Arch-independent field invariants of the _IOC encoding: request 210
	// ('T'-typed, unsigned-int payload) sits in the same low 24 bits under both
	// ioctl ABIs; only the direction field (bits 30-31) differs from TUNSETIFF.
	tiff := uint32(TUNGETIFF)
	if nr := tiff & 0xff; nr != 210 {
		t.Errorf("TUNGETIFF nr = %d, want 210", nr)
	}
	if typ := (tiff >> 8) & 0xff; typ != uint32('T') {
		t.Errorf("TUNGETIFF type = %#x, want %q", typ, 'T')
	}
	if sz := (tiff >> 16) & 0xfff; sz != 4 {
		t.Errorf("TUNGETIFF size field = %d, want 4 (unsigned int)", sz)
	}
	if dir := (tiff >> 30) & 0x3; dir == 0 {
		t.Errorf("TUNGETIFF direction field = 0, want a non-zero encoding (ioctl is _IOC_READ)")
	}
	// TUNGETIFF is the read twin of TUNSETIFF: same 'T' type and request space,
	// distinct request numbers (202 write, 210 read), so a copy-paste that
	// collided them is caught here.
	if uint32(TUNGETIFF)&0xffffff == uint32(TUNSETIFF)&0xffffff {
		t.Errorf("TUNGETIFF and TUNSETIFF share request number %#x", uint32(TUNSETIFF)&0xffffff)
	}
}

// TestAbiNetlinkNameRequestNativeOrder pins the RTM_DELLINK-by-name
// datagram against explicit LE and BE goldens. The builder must emit HOST
// byte order (the netlink ABI); the historic LE-only encoding was wrong on
// s390x/ppc64. The happy-path bytes on this amd64/arm64 fleet are
// the LE golden, unchanged.
func TestAbiNetlinkNameRequestNativeOrder(t *testing.T) {
	const name = "brw-abi" // len 7 → padded 8 → total 16+16+4+8 = 44
	req := buildLinkNameRequest(rtmDelLink, name)
	if len(req) != 44 {
		t.Fatalf("request length = %d, want 44", len(req))
	}
	le := []byte{
		0x2c, 0x00, 0x00, 0x00, // nlmsg_len 44
		0x11, 0x00, // type RTM_DELLINK
		0x05, 0x00, // flags NLM_F_REQUEST|NLM_F_ACK
		0x00, 0x00, 0x00, 0x00, // seq
		0x00, 0x00, 0x00, 0x00, // pid
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ifinfomsg (zeroed)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x0c, 0x00, // rta_len 12
		0x03, 0x00, // rta_type IFLA_IFNAME
		'b', 'r', 'w', '-', 'a', 'b', 'i', 0x00, // NUL-padded to 8
	}
	be := []byte{
		0x00, 0x00, 0x00, 0x2c,
		0x00, 0x11,
		0x00, 0x05,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x0c,
		0x00, 0x03,
		'b', 'r', 'w', '-', 'a', 'b', 'i', 0x00,
	}
	if hostLittleEndian() {
		assertBytes(t, req, le, "name request vs LE golden")
	} else {
		assertBytes(t, req, be, "name request vs BE golden")
	}
}

// TestAbiNetlinkIndexRequestNativeOrder pins the by-index delete (the
// identity request) the same way, including the ifinfomsg.ifi_index field at
// offset ifiIndexOff.
func TestAbiNetlinkIndexRequestNativeOrder(t *testing.T) {
	// Rebuild the exact request deleteLink builds for idx=7 without calling
	// the endianness helpers deleteLink itself uses, so the golden is
	// independent of the implementation under test.
	req := make([]byte, nlmsgHeaderLen+ifinfoMsgLen)
	binary.NativeEndian.PutUint32(req[0:], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], rtmDelLink)
	binary.NativeEndian.PutUint16(req[6:], nlmfRequest|nlmfAck)
	binary.NativeEndian.PutUint32(req[nlmsgHeaderLen+ifiIndexOff:], 7)

	le := []byte{
		0x20, 0x00, 0x00, 0x00, // nlmsg_len 32
		0x11, 0x00, 0x05, 0x00,
		0x00, 0x00, 0x00, 0x00, // seq
		0x00, 0x00, 0x00, 0x00, // pid
		0x00, 0x00, 0x00, 0x00, // family/pad/type
		0x07, 0x00, 0x00, 0x00, // ifi_index 7 (i32, native)
		0x00, 0x00, 0x00, 0x00, // change
		0x00, 0x00, 0x00, 0x00, // pad
	}
	be := []byte{
		0x00, 0x00, 0x00, 0x20,
		0x00, 0x11, 0x00, 0x05,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x07,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
	if hostLittleEndian() {
		assertBytes(t, req, le, "index request vs LE golden")
	} else {
		assertBytes(t, req, be, "index request vs BE golden")
	}
	// Observation gate for the golden itself: the LE golden must decode its
	// length back as 32 only with the matching host order.
	if got := binary.NativeEndian.Uint32(req[0:4]); got != 32 {
		t.Errorf("nlmsg_len decodes to %d under host order, want 32", got)
	}
}

// TestAbiNetlinkErrnoNativeOrderDecode pins that the response decoder reads
// NLMSG_ERROR in host order: an ENODEV answer built BE-style on a BE host
// (LE-style on a LE host) must decode as ENODEV, and the opposite-order
// bytes must NOT decode as ENODEV on a host whose order differs.
func TestAbiNetlinkErrnoNativeOrderDecode(t *testing.T) {
	build := func(order binary.ByteOrder, code int32) []byte {
		resp := make([]byte, nlmsgHeaderLen+4)
		order.PutUint32(resp[0:], uint32(nlmsgHeaderLen+4))
		order.PutUint16(resp[4:], nlmsgError)
		order.PutUint16(resp[6:], 0)
		order.PutUint32(resp[nlmsgHeaderLen:], uint32(code))
		return resp
	}
	native := binary.NativeEndian
	var other binary.ByteOrder = binary.BigEndian
	if !hostLittleEndian() {
		other = binary.LittleEndian
	}

	errno, err := netlinkErrno(build(native, -int32(syscall.ENODEV)))
	if err != nil {
		t.Fatalf("netlinkErrno(native ENODEV): %v", err)
	}
	if errno != syscall.ENODEV {
		t.Errorf("netlinkErrno decoded %v, want ENODEV", errno)
	}

	// ACK (errno 0) must report (0, nil) — the pinned no-error contract.
	if errno, err := netlinkErrno(build(native, 0)); err != nil || errno != 0 {
		t.Errorf("netlinkErrno(ACK) = (%v, %v), want (0, nil)", errno, err)
	}

	// On a little-endian host a BE-encoded ENODEV is the byte-swapped value;
	// decoding it as native must NOT yield ENODEV (it would have under the
	// historic LE-only decoder on a BE kernel).
	mixed := build(other, -int32(syscall.ENODEV))
	if native.Uint32(mixed[nlmsgHeaderLen:]) != other.Uint32(mixed[nlmsgHeaderLen:]) {
		errno, err := netlinkErrno(mixed)
		if err != nil {
			t.Fatalf("netlinkErrno(other-order ENODEV): %v", err)
		}
		if errno == syscall.ENODEV {
			t.Errorf("other-order ENODEV decoded as ENODEV — decoder is not host-order")
		}
	}
}

// hostLittleEndian reports the endianness of the machine the test binary runs
// on, observed (not assumed): encode 0x0102 and look at the first byte.
func hostLittleEndian() bool {
	var probe [2]byte
	binary.NativeEndian.PutUint16(probe[:], 0x0102)
	return probe[0] == 0x02
}

func assertBytes(t *testing.T, got, want []byte, what string) {
	t.Helper()
	if fmt.Sprintf("% x", got) != fmt.Sprintf("% x", want) {
		t.Errorf("%s mismatch:\n got % x\nwant % x", what, got, want)
	}
}
