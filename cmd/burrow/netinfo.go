package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/deagy/burrow/tunnel"
)

// netinfo.go is the Phase Q network-info record codec: the 10-byte value the
// server writes as the first packet-mode downlink frame after the v2 handshake,
// carrying the client's assigned tun_ip, the server interface prefix, and the
// effective MTU so the client configures its device from the authenticated
// session itself. It is CLI protocol surface (cmd/burrow), stdlib-only, and
// adds no new public API to tunnel or packet.
//
// The record is an ordinary sealed data frame on the tunnel.Conn, written with
// one Write call before packet.Server.Register starts the session pumps and
// consumed with io.ReadFull before packet.ForwardClient starts. The packet
// codec and its zero-length-is-violation rule are untouched.
//
// Layout (10 bytes):
//
//	0 version   1 byte   0x01; anything else ends the session
//	1 tun_ip    4 bytes  the assigned IPv4 (key-ring validated; re-checked)
//	5 prefix    1 byte   server [Interface].Address prefix, 0..32; 0 = no guidance
//	6 mtu       2 bytes  BE uint16, the server's effective per-session MTU, 1..65535
//	8 reserved  2 bytes  zero-filled; non-zero ends the session (strict)

const (
	// netinfoVersion is the only supported record version.
	netinfoVersion byte = 0x01
	// netinfoLen is the record width on the wire.
	netinfoLen = 10
)

// netinfo record errors. The version error carries the offending value; the
// rest are sentinels matched by the tests with errors.Is.
var (
	// errNetinfoClosed maps a clean EOF before a full record to the
	// "server closed before assignment" message.
	errNetinfoClosed = errors.New("netinfo: server closed before assignment")
	// errNetinfoReserved is returned for a non-zero reserved field.
	errNetinfoReserved = errors.New("netinfo: reserved field must be zero")
	// errNetinfoPrefix is returned for a prefix length above 32.
	errNetinfoPrefix = errors.New("netinfo: prefix > 32")
	// errNetinfoMTU is returned for an MTU outside 1..65535.
	errNetinfoMTU = errors.New("netinfo: mtu out of 1..65535")
	// errNetinfoIP is returned when the assigned address is not a valid,
	// non-zero, non-broadcast IPv4.
	errNetinfoIP = errors.New("netinfo: assigned ip is not a valid non-zero non-broadcast IPv4")
)

// netinfoRecord is the decoded network-info record. prefix and mtu are int so
// the flag-path log line can format them directly.
type netinfoRecord struct {
	version  byte
	tunIP    netip.Addr
	prefix   int
	mtu      int
	reserved int
}

// encodeNetinfo serialises rec to its exact 10-byte wire form.
func encodeNetinfo(rec netinfoRecord) []byte {
	var buf [netinfoLen]byte
	buf[0] = rec.version
	octets := rec.tunIP.As4()
	copy(buf[1:5], octets[:])
	buf[5] = byte(rec.prefix)
	binary.BigEndian.PutUint16(buf[6:8], uint16(rec.mtu))
	binary.BigEndian.PutUint16(buf[8:10], uint16(rec.reserved))
	return buf[:]
}

// decodeNetinfo reads a full record from r and validates it. A clean EOF before
// a full record maps to errNetinfoClosed; a partial record then EOF is a
// truncated-frame error; any other read error is surfaced as-is.
func decodeNetinfo(r io.Reader) (netinfoRecord, error) {
	var buf [netinfoLen]byte
	n, err := io.ReadFull(r, buf[:])
	switch {
	case err == nil:
		// full record; validate below
	case errors.Is(err, io.EOF):
		return netinfoRecord{}, fmt.Errorf("%w", errNetinfoClosed)
	case errors.Is(err, io.ErrUnexpectedEOF):
		return netinfoRecord{}, fmt.Errorf("netinfo: truncated record (got %d of %d bytes)", n, netinfoLen)
	default:
		return netinfoRecord{}, fmt.Errorf("netinfo: read record: %w", err)
	}
	var rec netinfoRecord
	rec.version = buf[0]
	rec.tunIP = netip.AddrFrom4([4]byte{buf[1], buf[2], buf[3], buf[4]})
	rec.prefix = int(buf[5])
	rec.mtu = int(binary.BigEndian.Uint16(buf[6:8]))
	rec.reserved = int(binary.BigEndian.Uint16(buf[8:10]))

	if rec.version != netinfoVersion {
		return netinfoRecord{}, fmt.Errorf("netinfo: unsupported version %d", rec.version)
	}
	if rec.reserved != 0 {
		return netinfoRecord{}, fmt.Errorf("%w: got %d", errNetinfoReserved, rec.reserved)
	}
	if rec.prefix > 32 {
		return netinfoRecord{}, fmt.Errorf("%w: %d", errNetinfoPrefix, rec.prefix)
	}
	if rec.mtu < 1 || rec.mtu > 65535 {
		return netinfoRecord{}, fmt.Errorf("%w: %d", errNetinfoMTU, rec.mtu)
	}
	if a := rec.tunIP.Unmap(); !a.IsValid() || !a.Is4() ||
		a.Compare(netip.IPv4Unspecified()) == 0 || a.Compare(netip.AddrFrom4([4]byte{255, 255, 255, 255})) == 0 {
		return netinfoRecord{}, fmt.Errorf("%w: %v", errNetinfoIP, rec.tunIP)
	}
	return rec, nil
}

// writeNetinfoRecord writes the record for one session as a single sealed data
// frame on c: version 0x01, the assigned ip, the flag-path/server prefix, and
// the effective MTU. It is the server's first downlink write, before Register
// starts the session pumps. A write failure is surfaced (session death).
func writeNetinfoRecord(c *tunnel.Conn, ip netip.Addr, prefix, mtu int) error {
	rec := netinfoRecord{version: netinfoVersion, tunIP: ip, prefix: prefix, mtu: mtu, reserved: 0}
	_, err := c.Write(encodeNetinfo(rec))
	return err
}
