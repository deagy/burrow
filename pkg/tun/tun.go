// Package tun is a minimal, stdlib-only wrapper around a Linux TUN interface
// opened through /dev/net/tun. It exposes a single Device type that speaks the
// io.ReaderWriter contract the packet plane expects: one packet per Read and one
// packet per Write.
//
// The Linux implementation opens the character device with syscall.Open and runs
// the TUNSETIFF ioctl with IFF_TUN | IFF_NO_PI to create a routed IPv4 interface
// with no length prefix. Every other platform returns ErrUnsupported at Open time
// so callers get a clear error at startup instead of a silent stub.
//
// Read, Write and Close live in the platform files (tun_linux.go / tun_other.go)
// because they call syscall.Read / syscall.Write / syscall.Close, whose fd type
// differs across OSes (int on unix, syscall.Handle on windows). The shared type
// keeps only the fields they touch.
package tun

import (
	"errors"
	"fmt"
	"os"
	"sync"
)

// ErrUnsupported is returned by Open on platforms without a TUN backend. It is
// wrapped with the OS name so callers can report a clear "TUN not supported on X"
// message.
var ErrUnsupported = errors.New("tun: unsupported platform")

// ErrShortBuffer is returned by Read when p is shorter than the packet that was
// read. A TUN device always delivers a whole packet, so a buffer that is too
// small is never truncated: Read returns 0, ErrShortBuffer and the caller retries
// with a larger buffer (callers size buffers to MaxPacket = 65535).
var ErrShortBuffer = errors.New("tun: buffer too short")

// Device is an open TUN interface. It is safe for concurrent use by multiple
// goroutines: every field access is guarded by mu.
//
// The fd is wrapped in an *os.File (Linux) so the Go runtime poller owns it.
// os.File keeps a reference on the fd for the duration of an in-flight Read or
// Write and only releases it once that syscall returns, so a concurrent Close can
// never race an in-flight syscall onto a recycled fd number; a blocked read
// wakes the moment Close runs. The non-Linux stub never sets file.
//
// The Linux device also carries the link identity captured from the descriptor
// at open (ifindex, so Close deletes by index the interface it opened and never
// a same-name replacement), the stop-IO flag, and the descriptor StopIO keeps
// as the interface's reference until Close destroys the link.
type Device struct {
	file   *os.File
	name   string
	closed bool
	mu     sync.Mutex

	// ifindex is the interface index of the link this device opened, read back
	// from the descriptor (TUNGETIFF then SIOCGIFINDEX) at open. A live Linux
	// device always has a positive index: open fails closed rather than return
	// a handle with no identity. Close deletes ONLY by this index, so a link
	// deleted and recreated (or renamed) under the same name meanwhile can
	// never be destroyed by this handle.
	ifindex int
	// ioStopped marks the half-torn state between StopIO and Close: the fd
	// the pumps block on is gone, the interface is held by keeper.
	ioStopped bool
	// keeper holds the interface alive after StopIO, or -1 when no
	// reference is held (the state after a plain open or Close).
	keeper int
}

// Name returns the interface name the device was opened with. It never fails and
// is safe to call after Close.
func (d *Device) Name() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.name
}

// validateName checks the two rules the kernel enforces on an interface name:
// it must be non-empty and at most 15 bytes (IFNAMSIZ is 16, leaving room for the
// NUL terminator). Validation happens before the platform-specific open so callers
// get a clear error even on non-Linux where the syscall path is not compiled in.
func validateName(name string) error {
	if name == "" {
		return errors.New("tun: empty name")
	}
	if len(name) > 15 {
		return fmt.Errorf("tun: name %q exceeds 15 bytes", name)
	}
	return nil
}

// errClosed returns a consistent error for a Read/Write/Close after Close.
//
// It carries os.ErrClosed as its cause because "this process already closed the
// device" is a LOCAL INTERRUPT — our own teardown — and a session classifier
// must be able to tell it apart from a device the kernel took away. Without the
// wrapped cause a signal that races a pump parked in Read produced an
// unclassifiable error text and a non-zero exit for a session the operator
// stopped on purpose. The message keeps its original leading text; the cause
// appends at the end.
func errClosed() error {
	return fmt.Errorf("tun: device closed: %w", os.ErrClosed)
}

// Open creates (or reopens) a TUN interface named name using IFF_TUN | IFF_NO_PI.
//
// name must be a non-empty interface name of at most 15 bytes. On non-Linux
// systems Open returns an error wrapping ErrUnsupported. Opening a device requires
// CAP_NET_ADMIN (typically root); without it the TUNSETIFF ioctl returns EPERM.
func Open(name string) (*Device, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	return open(name)
}
