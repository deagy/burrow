//go:build linux

package runner

// esp_path_linux.go is the Linux half of the ESP path-probe seam (owner's
// ruling of 2026-12-14): the raw ICMP socket open/send/waitReply/close ride
// unix syscalls, so they live here behind //go:build linux; esp_path_other.go
// carries the !linux counterparts. The moved bodies are verbatim from
// esp_path.go — linux behavior is unchanged.

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

// openICMPEchoProbe opens the raw ICMP socket bound to src (the client's inner
// address) and probes toward target (the server's inner address). The probe id
// is random so a probe reply is never mistaken for unrelated ICMP traffic in
// the same namespace; a rand fault is fail-closed (no probe, degraded by name).
func openICMPEchoProbe(src, target netip.Addr) (*icmpEchoProbe, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, fmt.Errorf("socket: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.FD_CLOEXEC, 1); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("FD_CLOEXEC: %w", err)
	}
	sa := &unix.SockaddrInet4{}
	copy(sa.Addr[:], src.AsSlice())
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind %s: %w", src, err)
	}
	rto := espPathRecvTimeout(espPathProbeReplyTimeout)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &rto); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("SO_RCVTIMEO: %w", err)
	}
	var idBuf [2]byte
	if _, rerr := rand.Read(idBuf[:]); rerr != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("probe id: %w", rerr)
	}
	return &icmpEchoProbe{fd: fd, target: target, id: binary.BigEndian.Uint16(idBuf[:]), seq: 1}, nil
}

// send writes one ICMP echo request toward the probe's target.
func (p *icmpEchoProbe) send() error {
	payload := []byte(espPathProbePayload)
	msg := make([]byte, 8+len(payload))
	msg[0] = 8                              // ICMP echo request
	msg[1] = 0                              // code 0
	binary.BigEndian.PutUint16(msg[2:4], 0) // checksum placeholder
	binary.BigEndian.PutUint16(msg[4:6], p.id)
	binary.BigEndian.PutUint16(msg[6:8], p.seq)
	copy(msg[8:], payload)
	binary.BigEndian.PutUint16(msg[2:4], icmpChecksum(msg))
	tsa := &unix.SockaddrInet4{}
	copy(tsa.Addr[:], p.target.AsSlice())
	if err := unix.Sendto(p.fd, msg, 0, tsa); err != nil {
		return err
	}
	return nil
}

// waitReply reads datagrams until a matched echo reply arrives or the reply
// window expires. Unrelated ICMP in the namespace — another process's echo
// traffic sharing this raw socket's receive queue — is ignored rather than
// counted as a miss: the probe's random id marks its own reply, so a single
// non-matching datagram must not preempt the wait or be mistaken for the path's
// answer. Each receive is bounded to the remaining reply window so unrelated
// traffic cannot extend the wait past espPathProbeReplyTimeout. A receive
// timeout is a clean miss (false, nil); any other fault is a miss too
// (false, err).
func (p *icmpEchoProbe) waitReply() (bool, error) {
	buf := make([]byte, 1500)
	deadline := time.Now().Add(espPathProbeReplyTimeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false, nil
		}
		rto := espPathRecvTimeout(remaining)
		if err := unix.SetsockoptTimeval(p.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &rto); err != nil {
			return false, err
		}
		n, _, err := unix.Recvfrom(p.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.ETIMEDOUT) {
				return false, nil
			}
			return false, err
		}
		if espEchoReplyMatches(buf[:n], p.id, p.target) {
			return true, nil
		}
	}
}

// close erases the raw socket.
func (p *icmpEchoProbe) close() error {
	return unix.Close(p.fd)
}
