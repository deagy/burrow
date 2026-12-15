//go:build linux

package runner

// esp_runtime_encap_linux.go is the Linux half of the ESP encap seam (owner's
// ruling of 2026-12-14): the NAT-T UDP/4500 socket, the drain goroutine, and
// the keepalive send ride raw unix syscalls, so they live here behind
// //go:build linux; esp_runtime_encap_other.go carries the !linux counterparts.
// The moved bodies are verbatim from esp_runtime.go — linux behavior is
// unchanged. The two seam funcs below (closeEncapFd, isExistErr) are the thin
// platform boundaries the portable files call instead of unix directly.

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// espOpenEncapSocket opens the NAT-T encap socket: AF_INET SOCK_DGRAM bound to
// :4500 wildcard with SO_REUSEADDR + SO_REUSEPORT (instance coexistence), and
// the UDP_ENCAP_ESPINUDP sockopt that turns on the kernel's espinudp decap
// hook. A sockopt failure is a fail-closed startup refusal: the plane cannot
// serve without kernel decap. The fd stays raw — the drain and keepalive use
// unix.Recvfrom/Sendto directly, never an os.File wrapper (no double-close
// hazard with the goroutines).
func espOpenEncapSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return -1, fmt.Errorf("socket: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.FD_CLOEXEC, 1); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("FD_CLOEXEC: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("SO_REUSEADDR: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("SO_REUSEPORT: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_UDP, unix.UDP_ENCAP, unix.UDP_ENCAP_ESPINUDP); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("UDP_ENCAP_ESPINUDP sockopt (kernel NAT-T decap support): %w", err)
	}
	sa := &unix.SockaddrInet4{Port: espEncapPort}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("bind :%d: %w", espEncapPort, err)
	}
	// One-second receive timeout: close() on Linux does not wake a goroutine
	// blocked in Recvfrom (the blocked syscall keeps holding the file
	// reference), so Stop joins the drain through this timeout instead of
	// through the fd close (owner's ruling of 2026-12-13). The timeout does
	// not alter ESPINUDP decap or keepalive send semantics, and a sockopt
	// failure is fail-closed like every other step of this socket.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("SO_RCVTIMEO: %w", err)
	}
	return fd, nil
}

// runDrain is the encap-socket drain (owner ruling of 2026-12-13): every datagram the socket receives
// is read-and-discarded. ESP-shaped datagrams (first-4-byte SPI != 0) should
// never arrive here — the kernel's espinudp hook decaps them before delivery
// — so an ESP-shaped arrival is logged as an anomaly. SPI == 0 datagrams are
// ordinary UDP traffic toward port 4500 (keepalives, stray senders): unread
// and discarded, per the drain ruling. The goroutine exits when Stop sets the
// stopped flag and the socket's one-second receive timeout fires: close() does
// not interrupt a blocked Recvfrom on Linux, so the timeout is the wake path
// (owner's ruling of 2026-12-13).
func (inst *espInstance) runDrain() {
	defer close(inst.drainDone)
	buf := make([]byte, 2048)
	for {
		n, _, err := unix.Recvfrom(inst.encapFd, buf, 0)
		if err != nil {
			// EAGAIN is the receive timeout and EINTR a signal: both mean the
			// call did not fail the socket. Exit when the instance is already
			// stopped — Stop joins drainDone before closing the fd, so a
			// stopped instance never issues another Recvfrom on a reused fd
			// number — and keep draining otherwise. Any other error is an
			// unexpected exit.
			if err == unix.EAGAIN || err == unix.EINTR {
				inst.mu.Lock()
				stopped := inst.stopped
				inst.mu.Unlock()
				if stopped {
					return
				}
				continue
			}
			return
		}
		if espDrainIsESP(buf[:n]) && inst.logf != nil {
			inst.logf("esp drain: ESP-shaped datagram (%d bytes) arrived on the encap socket: kernel did not decap it\n", n)
		}
	}
}

// espSendKeepalive sends one RFC-3948 NAT-T keepalive: a single 0xFF byte from
// the encap socket (bound :4500, so sport is 4500) to the peer's port 4500.
// The peer kernel reads a non-ESP payload on port 4500 as a NAT keepalive and
// refreshes its mapping. v6 peers are skipped (AF_INET socket). Split out as
// a pure method so tests call it directly without waiting for a tick.
func espSendKeepalive(fd int, peer netip.Addr) error {
	if !peer.IsValid() || peer.Is6() {
		return nil
	}
	sa := &unix.SockaddrInet4{Port: espEncapPort}
	copy(sa.Addr[:], peer.AsSlice())
	if err := unix.Sendto(fd, []byte{0xff}, 0, sa); err != nil {
		return fmt.Errorf("send NAT-T keepalive: %w", err)
	}
	return nil
}

// closeEncapFd closes a raw encap fd. The portable teardown paths (Stop,
// closePartial, the client handoff cleanup) call this seam instead of unix.Close
// so the unix import stays linux-only (owner's ruling of 2026-12-14).
func closeEncapFd(fd int) error {
	return unix.Close(fd)
}

// isExistErr reports whether err wraps EEXIST. The installer wraps netlink
// errors with %w, so errors.As reaches the underlying errno; the check is
// linux-only (EEXIST is a linux errno), hence the seam (owner's ruling of
// 2026-12-14).
func isExistErr(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == unix.EEXIST
}
