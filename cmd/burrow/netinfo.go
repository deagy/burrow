package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/deagy/burrow/tunnel"
)

// netinfo.go is the network-info record codec: the 28-byte v2 value the
// server writes as the first packet-mode downlink frame after the v2
// handshake, carrying the client's assigned tun_ip and tun6_ip, the server
// interface prefixes, and the effective MTU so the client configures both
// stacks from the authenticated session itself. It is CLI protocol surface
// (cmd/burrow), stdlib-only, and adds no new public API to tunnel or packet.
//
// The record is an ordinary sealed data frame on the tunnel.Conn, written with
// one Write call before packet.Server.Register starts the session pumps and
// consumed with io.ReadFull before packet.ForwardClient starts. The packet
// codec and its zero-length-is-violation rule are untouched.
//
// The record shipped as a 10-byte IPv4-only v1 codec in Phase Q and was
// amended in place to version 0x02 (28 bytes) by Phase S: the decoder accepts
// 0x02 only, so an old v1 record fails "netinfo: unsupported version 1"
// (no-compat-shim precedent: the Q record and the R proof).
//
// Layout (28 bytes):
//
//	 0 version   1 byte   0x02; anything else ends the session
//	 1 tun_ip    4 bytes  the assigned IPv4 (key-ring validated; re-checked)
//	 5 prefix    1 byte   server [Interface].Address prefix, 0..32; 0 = no guidance
//	 6 mtu       2 bytes  BE uint16, the server's effective per-session MTU, 1..65535
//	 8 tun6_ip   16 bytes assigned IPv6; all-zero = v6 off for this client
//	24 prefix6   1 byte   server v6 prefix, 0..128; 0 = no guidance; nonzero
//	                      prefix6 with a zero tun6_ip ends the session
//	25 reserved  3 bytes  zero-filled; non-zero ends the session (strict)

const (
	// netinfoVersion is the only supported record version.
	netinfoVersion byte = 0x02
	// netinfoLen is the record width on the wire.
	netinfoLen = 28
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
	// errNetinfoPrefix6 is returned for a v6 prefix length above 128.
	errNetinfoPrefix6 = errors.New("netinfo: prefix6 > 128")
	// errNetinfoPrefix6NoIP is returned when prefix6 is non-zero while the
	// record carries no IPv6 assignment (tun6_ip all-zero).
	errNetinfoPrefix6NoIP = errors.New("netinfo: prefix6 set without ipv6 assignment")
	// errNetinfoMTU is returned for an MTU outside 1..65535.
	errNetinfoMTU = errors.New("netinfo: mtu out of 1..65535")
	// errNetinfoIP is returned when the assigned address is not a valid,
	// non-zero, non-broadcast IPv4.
	errNetinfoIP = errors.New("netinfo: assigned ip is not a valid non-zero non-broadcast IPv4")
)

// netinfoRecord is the decoded network-info record. prefix, prefix6, and mtu
// are int so the flag-path log line can format them directly. tun6 is the
// assigned IPv6 address; its zero value means v6 is off for this client. The
// decoder accepts any non-zero tun6 as-is — semantic address checks (loopback,
// link-local, multicast, uniqueness) live in the key ring and conf parsers.
type netinfoRecord struct {
	version  byte
	tunIP    netip.Addr
	prefix   int
	mtu      int
	tun6     netip.Addr
	prefix6  int
	reserved int
}

// encodeNetinfo serialises rec to its exact 28-byte wire form.
func encodeNetinfo(rec netinfoRecord) []byte {
	var buf [netinfoLen]byte
	buf[0] = rec.version
	octets := rec.tunIP.As4()
	copy(buf[1:5], octets[:])
	buf[5] = byte(rec.prefix)
	binary.BigEndian.PutUint16(buf[6:8], uint16(rec.mtu))
	six := rec.tun6.As16()
	copy(buf[8:24], six[:])
	buf[24] = byte(rec.prefix6)
	buf[25] = byte(rec.reserved >> 16)
	buf[26] = byte(rec.reserved >> 8)
	buf[27] = byte(rec.reserved)
	return buf[:]
}

// decodeNetinfo reads a full record from r and validates it. A clean EOF before
// a full record maps to errNetinfoClosed; a partial record then EOF is a
// truncated-frame error; any other read error is surfaced as-is. Validation
// order: version, reserved, prefix, prefix6 range, prefix6-without-assignment,
// mtu, tun_ip.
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
	var sixBytes [16]byte
	copy(sixBytes[:], buf[8:24])
	if six := netip.AddrFrom16(sixBytes); !six.IsUnspecified() {
		rec.tun6 = six
	}
	rec.prefix6 = int(buf[24])
	rec.reserved = int(buf[25])<<16 | int(buf[26])<<8 | int(buf[27])

	if rec.version != netinfoVersion {
		return netinfoRecord{}, fmt.Errorf("netinfo: unsupported version %d", rec.version)
	}
	if rec.reserved != 0 {
		return netinfoRecord{}, fmt.Errorf("%w: got %d", errNetinfoReserved, rec.reserved)
	}
	if rec.prefix > 32 {
		return netinfoRecord{}, fmt.Errorf("%w: %d", errNetinfoPrefix, rec.prefix)
	}
	if rec.prefix6 > 128 {
		return netinfoRecord{}, fmt.Errorf("%w: %d", errNetinfoPrefix6, rec.prefix6)
	}
	if rec.prefix6 > 0 && !rec.tun6.IsValid() {
		return netinfoRecord{}, fmt.Errorf("%w", errNetinfoPrefix6NoIP)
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
// frame on c: version 0x02, the assigned v4 and v6 addresses (ip6 zero means
// v6 off), the flag-path/server prefixes, and the effective MTU. It is the
// server's first downlink write, before Register starts the session pumps. A
// write failure is surfaced (session death).
func writeNetinfoRecord(c *tunnel.Conn, ip, ip6 netip.Addr, prefix, prefix6, mtu int) error {
	rec := netinfoRecord{version: netinfoVersion, tunIP: ip, tun6: ip6, prefix: prefix, prefix6: prefix6, mtu: mtu, reserved: 0}
	_, err := c.Write(encodeNetinfo(rec))
	return err
}
