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
	tunDev   = "/dev/net/tun"
	ifnamsiz = 16
)

// TUNSETIFF is the ioctl number for creating/configuring a TUN/TAP interface.
// Its value is architecture ABI: the asm-generic encoding _IOW('T', 202, int)
// is 0x400454ca, but powerpc and MIPS encode the ioctl direction bits at the
// opposite polarity, so their kernels expect 0x800454ca. The constant is
// therefore defined per-target in tun_abi_linux_*.go;
// tun_abi_test.go pins the per-arch table against the kernel uapi values.

// tunIfreq mirrors the kernel's struct tun_ifreq passed to TUNSETIFF. The kernel
// reads name, flags and ifindex; the trailing pad keeps the structure at least as
// large as the kernel reads.
type tunIfreq struct {
	Name    [ifnamsiz]byte
	Flags   uint16
	Ifindex uint16
	pad     [46 - ifnamsiz - 2 - 2]byte
}

// open creates a TUN interface named name with IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL
// and binds the returned device to the link THIS open created, identified by the
// descriptor — never by a later name lookup.
//
// IFF_TUN_EXCL makes the bind exclusive: TUNSETIFF CREATES the interface and
// returns EBUSY if one of that name already exists, so this handle can never
// attach to — and therefore never later destroy — a persistent or foreign
// device (for example an operator's `ip tuntap add ... user svc`) that merely
// shares the name. Without CAP_NET_ADMIN TUNSETIFF returns EPERM, which Open
// propagates so callers (and tests) can skip the round trip.
//
// The link identity is taken from the descriptor. Right after the bind,
// TUNGETIFF reads back the interface THIS fd is attached to — the kernel
// (drivers/net/tun.c tun_get_iff) returns that link's current name and flags,
// but NOT its index — and the descriptor-sourced name is resolved to an index
// with SIOCGIFINDEX while this fd still exclusively holds the link. The index is
// retained for the device's whole life and is the only thing Close deletes by.
// If that identity cannot be established, the open fails closed: the fd is
// closed and the error returned. A device kept with no identity could otherwise
// only delete by name at teardown, which is the wrong-link hazard — a renamed or
// recreated interface bearing our old name — that this whole path exists to
// remove.
//
// The character device is opened O_CLOEXEC (no `ip`/hook child inherits the
// plaintext packet device) and O_NONBLOCK, then wrapped in an *os.File so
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
	req.Flags = uint16(syscall.IFF_TUN | syscall.IFF_NO_PI | syscall.IFF_TUN_EXCL)
	if _, _, e := syscall.Syscall(
		syscall.SYS_IOCTL, uintptr(fd), uintptr(TUNSETIFF), uintptr(unsafe.Pointer(&req)),
	); e != 0 {
		_ = syscall.Close(fd)
		return nil, e
	}
	// Read back the interface this descriptor is bound to, straight from the
	// kernel's view of THIS fd, so the identity tracks the device even if its
	// name is not what we asked for. TUNGETIFF yields name + flags only.
	var got tunIfreq
	if _, _, e := syscall.Syscall(
		syscall.SYS_IOCTL, uintptr(fd), uintptr(TUNGETIFF), uintptr(unsafe.Pointer(&got)),
	); e != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("tun: read back identity of %s from its descriptor: %w", name, e)
	}
	openedName := cstring(got.Name[:])
	if openedName == "" {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("tun: TUNGETIFF returned no interface name for %s", name)
	}
	// Resolve the descriptor-sourced name to its index while this fd still
	// exclusively owns the link (IFF_TUN_EXCL guarantees nothing else attached
	// it). A failure here is fatal, not a fallback to idx 0.
	idx, err := linkIndex(openedName)
	if err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("tun: identify %s from its descriptor: %w", openedName, err)
	}
	// os.NewFile takes ownership of fd; from here Close goes through file.Close.
	return &Device{file: os.NewFile(uintptr(fd), tunDev), name: openedName, ifindex: idx, keeper: -1}, nil
}

// cstring returns the bytes of b up to the first NUL — the interface name the
// kernel wrote into a tun_ifreq.Name field (struct ifr_name is a NUL-terminated
// IFNAMSIZ buffer).
func cstring(b []byte) string {
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return string(b[:n])
}

// fileLocked returns the live device file, or nil once Close (or StopIO) has
// run. The *os.File itself is never swapped, only closed, so the nil check is
// the only work the lock must do for an operation.
func (d *Device) fileLocked() *os.File {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.ioStopped {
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

// Close destroys the interface: it deletes the link (RTM_DELLINK, bound to
// this device's interface index when the identity was captured at open,
// so a same-name replacement link meanwhile created by someone else
// is never deleted in its place), then closes every descriptor this device
// holds (the pump fd, and the StopIO keeper if one exists). It is idempotent.
//
// The delete comes first because it is what removes the interface, its addresses
// and its routes — the behavior every burrow caller wants at session end (the
// "ip link del" teardown wg-quick uses) — and it also purges the kernel's read
// queue. Closing the wrapped *os.File additionally wakes a Read parked in the Go
// poller with os.ErrClosed (the device fd is non-blocking and owned by the
// runtime poller), and the poller's fd reference means that wake cannot
// land on a recycled fd number: the fd is released only once any in-flight
// syscall returns. After StopIO the pump fd is already gone and the wake has
// already happened; Close then deletes the link the keeper was holding and
// releases the keeper.
func (d *Device) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	f := d.file // nil after StopIO
	keeper := d.keeper
	d.file = nil
	d.keeper = -1
	name := d.name
	idx := d.ifindex
	d.mu.Unlock()

	// Best effort: a failed delete (permissions, device already gone) leaves
	// the fd close below to at least release this process's reference. The
	// failure is not swallowed: it is joined with the fd-close results
	// so every caller that closes the device learns the interface survived.
	var errs []error
	if dlErr := deleteLink(idx); dlErr != nil {
		errs = append(errs, fmt.Errorf("tun: interface %s not deleted: %w", name, dlErr))
	}
	if f != nil {
		errs = append(errs, f.Close())
	}
	if keeper >= 0 {
		errs = append(errs, syscall.Close(keeper))
	}
	return errors.Join(errs...)
}

// StopIO closes the descriptor the packet pumps block on — waking them, with
// later Read/Write returning the same "device closed" error they return after
// Close — but keeps the network interface itself: the link is held by a
// duplicate close-on-exec descriptor until Close runs or the process exits.
// That window is what lets a lifecycle hook (--down-cmd) run against the live
// interface before the device is destroyed. StopIO then Close
// is a split of Close; a second StopIO is a no-op, Close after StopIO deletes
// the link and releases the keeper, and an abnormal exit drops the keeper
// (CLOEXEC, process death) so the nonpersistent interface still disappears
// with the process, preserving the documented down-after-kill -9 semantics.
//
// If no duplicate descriptor can be made (fd exhaustion), StopIO degrades to
// Close's destroy semantics so the pumps still wake, and reports both causes.
func (d *Device) StopIO() error {
	d.mu.Lock()
	if d.closed || d.ioStopped {
		d.mu.Unlock()
		return nil
	}
	d.ioStopped = true
	f := d.file
	d.file = nil
	name := d.name
	idx := d.ifindex
	d.mu.Unlock()

	keeper, kerr := dupCloexec(int(f.Fd()))
	if kerr != nil {
		// No reference to hold the interface: delete it here, exactly as
		// Close would, so no interface outlives the failed StopIO.
		dlErr := deleteLink(idx)
		if dlErr != nil {
			dlErr = fmt.Errorf("tun: interface %s not deleted: %w", name, dlErr)
		}
		return errors.Join(fmt.Errorf("tun: hold interface %s: %w", name, kerr), dlErr, f.Close())
	}
	d.mu.Lock()
	if d.closed {
		// Close ran while StopIO was past its initial lock: the device is
		// already torn down (Close retired everything it could see), so the
		// freshly duped keeper must not leak. Close the duplicate here.
		d.mu.Unlock()
		_ = syscall.Close(keeper)
		return f.Close()
	}
	d.keeper = keeper
	d.mu.Unlock()
	return f.Close()
}

// dupCloexec duplicates fd with the close-on-exec flag set in one syscall
// (F_DUPFD_CLOEXEC), so a hook child can never inherit the keeper even if it
// forks before the flag could be set separately (the inheritance rule
// every burrow descriptor follows).
func dupCloexec(fd int) (int, error) {
	n, _, e := syscall.RawSyscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(syscall.F_DUPFD_CLOEXEC), 0)
	if e != 0 {
		return 0, e
	}
	return int(n), nil
}

// Netlink request building for RTM_DELLINK, plus the SIOCGIFINDEX identity
// lookup. Requests fit one datagram; sockets stay synchronous with a short
// receive timeout for the ACK.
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
	// ifiIndexOff is the byte offset of struct ifinfomsg.ifi_index inside an
	// ifinfomsg: family u8, pad u8, type u16, index i32.
	ifiIndexOff = 4
)

// netlinkAsk sends one request datagram over a short-lived NETLINK_ROUTE
// socket and returns the first response datagram. SOCK_CLOEXEC so the socket,
// like the device fd, is not inherited by any `ip`/hook child this process
// forks.
//
// All netlink message fields — nlmsghdr, rtattr, ifinfomsg — are encoded in
// HOST byte order by the kernel ABI: binary.NativeEndian is
// byte-identical to the historic LittleEndian on the little-endian developer
// and production arches (amd64/arm64/386/arm/riscv64/loong64) and finally
// correct on the big-endian ones (s390x, ppc64). This is kernel-facing
// encoding only — the Burrow wire format (packet frames, netinfo) stays
// explicitly big-endian in its own packages.
func netlinkAsk(req []byte) ([]byte, error) {
	fd, err := syscall.Socket(afNet, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkRoute)
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Close(fd) }()
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: afNet}); err != nil {
		return nil, err
	}
	tv := syscall.NsecToTimeval(int64(2 * time.Second))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: afNet, Pid: 0, Groups: 0}); err != nil {
		return nil, err
	}
	resp := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, resp, 0)
	if err != nil {
		return nil, err
	}
	if n < nlmsgHeaderLen+4 {
		return nil, syscall.EIO
	}
	return resp[:n], nil
}

// netlinkErrno reports the errno carried by an NLMSG_ERROR response, or
// (0, nil) for an ACK.
func netlinkErrno(resp []byte) (syscall.Errno, error) {
	if typ := binary.NativeEndian.Uint16(resp[4:6]); typ == nlmsgError {
		code := int32(binary.NativeEndian.Uint32(resp[nlmsgHeaderLen:]))
		if code != 0 {
			return syscall.Errno(-code), nil
		}
	}
	return 0, nil
}

// buildLinkNameRequest assembles an RTM_DELLINK datagram for the named
// interface: nlmsghdr + all-zero ifinfomsg + IFLA_IFNAME, exactly what
// "ip link del <name>" sends. nlmsghdr is {u32 len; u16 type; u16 flags;
// u32 seq; u32 pid}: the length is the first field, not the fifth (a zero
// length is dropped silently).
func buildLinkNameRequest(typ uint16, name string) []byte {
	padded := (len(name) + 1 + 3) & ^3
	buf := make([]byte, nlmsgHeaderLen+ifinfoMsgLen+rtaHeaderLen+padded)
	copy(buf[nlmsgHeaderLen+ifinfoMsgLen+rtaHeaderLen:], name)
	buf[nlmsgHeaderLen+ifinfoMsgLen+rtaHeaderLen+padded-1] = 0 // NUL-terminated name
	binary.NativeEndian.PutUint32(buf[0:], uint32(len(buf)))
	binary.NativeEndian.PutUint16(buf[4:], typ)
	binary.NativeEndian.PutUint16(buf[6:], nlmfRequest|nlmfAck)
	binary.NativeEndian.PutUint16(buf[nlmsgHeaderLen+ifinfoMsgLen:], uint16(rtaHeaderLen+padded)) // rta_len
	binary.NativeEndian.PutUint16(buf[nlmsgHeaderLen+ifinfoMsgLen+2:], rtaIfname)                 // rta_type
	return buf
}

// linkIndex resolves an interface name to its index with SIOCGIFINDEX over
// an AF_INET datagram socket — the same primitive Go's own net package uses.
// It runs right after the TUN bind, while the name is unique, and lets
// Close delete the link by identity. Ioctls are answered from the
// process network namespace, so this is correct in every namespace a daemon
// runs in. (RTM_GETLINK would work in theory, but this kernel — and this
// kernel family — answer the request with a bare ACK or ENODEV instead of a
// link dump, verified empirically; SIOCGIFINDEX does not care.)
func linkIndex(name string) (int, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = syscall.Close(fd) }()
	// struct ifreq for SIOCGIFINDEX: ifr_name[16] at offset 0, the
	// ifr_ifindex union member (int) at offset 16.
	var ifr [40]byte
	copy(ifr[:16], name)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.SIOCGIFINDEX), uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		return 0, e
	}
	idx := int(int32(binary.NativeEndian.Uint32(ifr[16:20])))
	if idx <= 0 {
		return 0, syscall.ENOENT
	}
	return idx, nil
}

// deleteLink deletes THIS device's interface over RTM_DELLINK, by the ifindex
// captured from the descriptor at open. The request carries that index and no
// name, so the kernel deletes THAT link: if the original was deleted out from
// under this device and its name later reused by a different link, the
// replacement survives (the kernel answer of "no such device" counts as
// success: this device's link is gone, which is the requested end state).
//
// There is no name fallback. A device whose identity was never established
// (idx <= 0) must not be deleted by name — that is exactly the wrong-link
// hazard a renamed or recreated interface bearing our old name would reopen —
// so deleteLink fails closed instead, and the caller's fd close still releases
// this process's reference without destroying an unrelated link.
func deleteLink(idx int) error {
	if idx <= 0 {
		return fmt.Errorf("tun: refuse to delete by name: this device has no descriptor-derived interface index")
	}
	req := make([]byte, nlmsgHeaderLen+ifinfoMsgLen)
	binary.NativeEndian.PutUint32(req[0:], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], rtmDelLink)
	binary.NativeEndian.PutUint16(req[6:], nlmfRequest|nlmfAck)
	binary.NativeEndian.PutUint32(req[nlmsgHeaderLen+ifiIndexOff:], uint32(int32(idx)))
	resp, err := netlinkAsk(req)
	if err != nil {
		return err
	}
	errno, err := netlinkErrno(resp)
	if err != nil {
		return err
	}
	// ENOENT/ENODEV mean this device's link is already gone (the kernel
	// answers a by-index delete of a dead index with ENODEV), which is the
	// requested end state. Anything but a clean ACK (errno 0) is a failure;
	// note syscall.Errno(0) is a non-nil error, so it must not be returned.
	switch errno {
	case 0, syscall.ENOENT, syscall.ENODEV:
		return nil
	}
	return errno
}
