//go:build linux

package tun

import (
	"errors"
	"syscall"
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
func open(name string) (*Device, error) {
	fd, err := syscall.Open(tunDev, syscall.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	var req tunIfreq
	copy(req.Name[:], name)
	req.Flags = uint16(syscall.IFF_TUN | syscall.IFF_NO_PI)
	if _, _, e := syscall.Syscall(
		syscall.SYS_IOCTL, uintptr(fd), uintptr(TUNSETIFF), uintptr(unsafe.Pointer(&req)),
	); e != 0 {
		syscall.Close(fd)
		return nil, e
	}
	n := 0
	for n < ifnamsiz && req.Name[n] != 0 {
		n++
	}
	return &Device{fd: fd, name: string(req.Name[:n])}, nil
}

// Read implements io.Reader: it returns exactly one packet per call. When p is
// shorter than the packet the kernel delivers it returns 0, ErrShortBuffer (never
// truncates).
func (d *Device) Read(p []byte) (int, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return 0, errClosed()
	}
	fd := d.fd
	d.mu.Unlock()

	n, err := syscall.Read(fd, p)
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
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return 0, errClosed()
	}
	fd := d.fd
	d.mu.Unlock()

	n, err := syscall.Write(fd, p)
	if err != nil {
		return n, err
	}
	return n, nil
}

// Close releases the device file descriptor. It is idempotent and, because it runs
// with the mutex held, unblocks a pending Read (the kernel returns an error on the
// closed fd).
func (d *Device) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	fd := d.fd
	d.fd = -1
	d.mu.Unlock()

	return syscall.Close(fd)
}
