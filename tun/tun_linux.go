//go:build linux

package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"
)

const (
	// tunDev is the character device every TUN/TAP interface is served through.
	tunDev = "/dev/net/tun"
	// TUNSETIFF is the ioctl number for creating/configuring a TUN/TAP interface:
	// _IOW('T', 202, int). Verified empirically on arm64/x86-64.
	TUNSETIFF = 0x400454ca
	ifnamsiz  = 16
)

// tunIfreq mirrors the kernel's struct tun_ifreq passed to TUNSETIFF. The kernel
// reads name, flags and ifindex; the trailing pad keeps the structure at least as
// large as the kernel reads.
type tunIfreq struct {
	Name    [ifnamsiz]byte
	Flags   uint16
	Ifindex uint16
	pad     [46 - ifnamsiz - 2 - 2]byte
}

// open creates a TUN interface named name with IFF_TUN | IFF_NO_PI. Without
// CAP_NET_ADMIN the TUNSETIFF ioctl returns EPERM, which Open propagates so callers
// (and tests) can skip the round trip.
//
// The character device is opened O_CLOEXEC (no `ip`/hook child inherits the
// plaintext packet device — M12) and O_NONBLOCK, then wrapped in an *os.File so
// the runtime poller drives it: Read/Write block in Go (epoll), Close wakes a
// blocked read, and the poller holds the fd for the life of an in-flight syscall
// so Close cannot race it onto a recycled fd number.
func open(name string) (*Device, error) {
	fd, err := syscall.Open(tunDev, syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var req tunIfreq
	copy(req.Name[:], name)
	req.Flags = uint16(syscall.IFF_TUN | syscall.IFF_NO_PI)
	if _, _, e := syscall.Syscall(
		syscall.SYS_IOCTL, uintptr(fd), uintptr(TUNSETIFF), uintptr(unsafe.Pointer(&req)),
	); e != 0 {
		_ = syscall.Close(fd)
		return nil, e
	}
	n := 0
	for n < ifnamsiz && req.Name[n] != 0 {
		n++
	}
	// os.NewFile takes ownership of fd; from here Close goes through file.Close.
	return &Device{file: os.NewFile(uintptr(fd), tunDev), name: string(req.Name[:n])}, nil
}

// fileLocked returns the live device file, or nil once Close has run. The
// *os.File itself is never swapped, only closed, so the nil check is the only
// work the lock must do for an operation.
func (d *Device) fileLocked() *os.File {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	return d.file
}

// Read implements io.Reader: it returns exactly one packet per call. When p is
// shorter than the packet the kernel delivers it returns 0, ErrShortBuffer (never
// truncates). It blocks in the Go poller until a packet is available and returns
// once Close runs.
func (d *Device) Read(p []byte) (int, error) {
	f := d.fileLocked()
	if f == nil {
		return 0, errClosed()
	}
	n, err := f.Read(p)
	if err != nil {
		if errors.Is(err, syscall.EMSGSIZE) {
			return 0, ErrShortBuffer
		}
		return 0, err
	}
	return n, nil
}

// Write implements io.Writer: one write(2) per call, delivering one packet.
func (d *Device) Write(p []byte) (int, error) {
	f := d.fileLocked()
	if f == nil {
		return 0, errClosed()
	}
	n, err := f.Write(p)
	if err != nil {
		return n, err
	}
	return n, nil
}

// Close releases the device: it first deletes the interface (RTM_DELLINK), then
// closes the file descriptor. It is idempotent.
//
// The delete comes first because it is what removes the interface, its addresses
// and its routes — the behavior every burrow caller wants at session end (the
// "ip link del" teardown wg-quick uses) — and it also purges the kernel's read
// queue. Closing the wrapped *os.File additionally wakes a Read parked in the Go
// poller with os.ErrClosed (the device fd is non-blocking and owned by the
// runtime poller since W6d), and the poller's fd reference means that wake cannot
// land on a recycled fd number: the fd is released only once any in-flight
// syscall returns.
func (d *Device) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	f := d.file
	d.file = nil
	name := d.name
	d.mu.Unlock()

	// Best effort: a failed delete (permissions, device already gone) leaves
	// the fd close below to at least release this process's reference. The
	// failure is not swallowed (U7): it is joined with the fd-close result so
	// every caller that closes the device learns the interface survived.
	dlErr := deleteLink(name)
	if dlErr != nil {
		dlErr = fmt.Errorf("tun: interface %s not deleted: %w", name, dlErr)
	}
	return errors.Join(dlErr, f.Close())
}

// Netlink request building for RTM_DELLINK. The whole request fits one datagram,
// so the socket stays synchronous with a short receive timeout for the ACK.
const (
	netlinkRoute   = 0  // NETLINK_ROUTE protocol number
	afNet          = 16 // AF_NET; absent from Linux's syscall const set, value fixed by socket.h
	rtmDelLink     = 17 // RTM_DELLINK
	nlmfRequest    = 0x1
	nlmfAck        = 0x4
	nlmsgError     = 2 // NLMSG_ERROR
	rtaIfname      = 3 // IFLA_IFNAME
	nlmsgHeaderLen = 16
	ifinfoMsgLen   = 16
	rtaHeaderLen   = 4
)

// deleteLink sends RTM_DELLINK for the named interface over a NETLINK_ROUTE
// socket, matching the kernel's name lookup (ifi_index 0 plus IFLA_IFNAME,
// exactly what "ip link del <name>" sends). ENOENT counts as success: the
// interface is already gone, which is the requested end state.
func deleteLink(name string) error {
	// SOCK_CLOEXEC so the netlink socket, like the device fd, is not inherited
	// by any `ip`/hook child this process forks (M12).
	fd, err := syscall.Socket(afNet, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkRoute)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: afNet}); err != nil {
		return err
	}
	tv := syscall.NsecToTimeval(int64(2 * time.Second))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return err
	}

	padded := (len(name) + 1 + 3) & ^3
	buf := make([]byte, nlmsgHeaderLen+ifinfoMsgLen+rtaHeaderLen+padded)
	copy(buf[nlmsgHeaderLen+ifinfoMsgLen+rtaHeaderLen:], name)
	buf[nlmsgHeaderLen+ifinfoMsgLen+rtaHeaderLen+padded-1] = 0 // NUL-terminated name

	// nlmsghdr is {u32 len; u16 type; u16 flags; u32 seq; u32 pid}: the length
	// is the first field, not the fifth (a zero length is dropped silently).
	binary.LittleEndian.PutUint32(buf[0:], uint32(len(buf)))
	binary.LittleEndian.PutUint16(buf[4:], rtmDelLink)
	binary.LittleEndian.PutUint16(buf[6:], nlmfRequest|nlmfAck)
	// ifinfomsg is all zeros: ifi_index 0 selects the kernel's name lookup.
	binary.LittleEndian.PutUint16(buf[nlmsgHeaderLen+ifinfoMsgLen:], uint16(rtaHeaderLen+padded)) // rta_len
	binary.LittleEndian.PutUint16(buf[nlmsgHeaderLen+ifinfoMsgLen+2:], rtaIfname)                 // rta_type

	if err := syscall.Sendto(fd, buf, 0, &syscall.SockaddrNetlink{Family: afNet, Pid: 0, Groups: 0}); err != nil {
		return err
	}

	resp := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, resp, 0)
	if err != nil {
		return err
	}
	if n < nlmsgHeaderLen+4 {
		return syscall.EIO
	}
	if typ := binary.LittleEndian.Uint16(resp[4:6]); typ == nlmsgError {
		code := int32(binary.LittleEndian.Uint32(resp[nlmsgHeaderLen:]))
		if code == -int32(syscall.ENOENT) {
			return nil
		}
		if code != 0 {
			return syscall.Errno(-code)
		}
	}
	return nil
}
