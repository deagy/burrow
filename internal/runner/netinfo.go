package runner

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/deagy/burrow/pkg/tunnel"
)

// netinfo.go is the network-info record codec: the 28-byte v2 value the
// server writes as the first packet-mode downlink frame after the v2
// handshake, carrying the client's assigned tun_ip and tun6_ip, the server
// interface prefixes, and the effective MTU so the client configures both
// stacks from the authenticated session itself. It is CLI protocol surface
// (cmd/burrow), stdlib-only, and adds no new public API to tunnel or packet.
//
// The record is an ordinary sealed data frame on the tunnel.Conn, written with
// one Write call before the session is activated and consumed with
// io.ReadFull before packet.ForwardClient starts. The packet codec and its
// zero-length-is-violation rule are untouched.
//
// The record shipped as a 10-byte IPv4-only v1 codec and was
// amended in place to version 0x02 (28 bytes): the decoder accepts
// 0x02 only, so an old v1 record fails "netinfo: unsupported version 1"
// (no-compat-shim precedent: the original record and the server-identity proof).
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
	// NetinfoLen is the record width on the wire; the CLI and cmd e2e tests
	// use it to read exactly one record.
	NetinfoLen = netinfoLen
	// NetinfoVersion is the only supported record version; the CLI and cmd
	// e2e tests compare the record's Version field against it.
	NetinfoVersion = netinfoVersion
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
	// errNetinfoIP6 is returned when the assigned IPv6 address is unusable:
	// not a true IPv6 (IPv4 or IPv4-mapped), unspecified, loopback,
	// link-local, or multicast.
	errNetinfoIP6 = errors.New("netinfo: assigned ip6 is not a valid IPv6 address")
)

// netinfoRecord is the decoded network-info record. prefix, prefix6, and mtu
// are int so the flag-path log line can format them directly. tun6 is the
// assigned IPv6 address; its zero value means v6 is off for this client. The
// decoder accepts any non-zero tun6 as-is — semantic address checks (loopback,
// link-local, multicast, uniqueness) live in the key ring and conf parsers.
type NetinfoRecord struct {
	Version  byte
	TunIP    netip.Addr
	Prefix   int
	Mtu      int
	Tun6     netip.Addr
	Prefix6  int
	Reserved int
}

// encodeNetinfo serialises rec to its exact 28-byte wire form.
func encodeNetinfo(rec NetinfoRecord) []byte {
	var buf [netinfoLen]byte
	buf[0] = rec.Version
	octets := rec.TunIP.As4()
	copy(buf[1:5], octets[:])
	buf[5] = byte(rec.Prefix)
	binary.BigEndian.PutUint16(buf[6:8], uint16(rec.Mtu))
	six := rec.Tun6.As16()
	copy(buf[8:24], six[:])
	buf[24] = byte(rec.Prefix6)
	buf[25] = byte(rec.Reserved >> 16)
	buf[26] = byte(rec.Reserved >> 8)
	buf[27] = byte(rec.Reserved)
	return buf[:]
}

// decodeNetinfo reads a full record from r and validates it. The version byte
// is read and checked FIRST: a real 10-byte v1 record (the original
// width) is refused as soon as its first byte is in hand, without waiting for
// bytes a v1 writer never sends — the pre-fix reader blocked on the 28-byte
// ReadFull and hung whenever the writer kept the connection open. The record
// width only matters once the version is known to be 0x02.
//
// A clean EOF before any byte of the record maps to errNetinfoClosed; a
// partial v2 record then EOF is a truncated-frame error; any other read error
// is surfaced as-is. Validation order: version (pre-width), reserved,
// prefix, prefix6 range, prefix6-without-assignment, mtu, tun_ip.
func DecodeNetinfo(r io.Reader) (NetinfoRecord, error) {
	var buf [netinfoLen]byte
	if _, err := io.ReadFull(r, buf[:1]); err != nil {
		if errors.Is(err, io.EOF) {
			return NetinfoRecord{}, fmt.Errorf("%w", errNetinfoClosed)
		}
		return NetinfoRecord{}, fmt.Errorf("netinfo: read record: %w", err)
	}
	rec := NetinfoRecord{Version: buf[0]}
	if rec.Version != netinfoVersion {
		return NetinfoRecord{}, fmt.Errorf("netinfo: unsupported version %d", rec.Version)
	}
	n, err := io.ReadFull(r, buf[1:])
	if err != nil {
		switch {
		case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
			return NetinfoRecord{}, fmt.Errorf("netinfo: truncated record (got %d of %d bytes)", n+1, netinfoLen)
		default:
			return NetinfoRecord{}, fmt.Errorf("netinfo: read record: %w", err)
		}
	}
	rec.TunIP = netip.AddrFrom4([4]byte{buf[1], buf[2], buf[3], buf[4]})
	rec.Prefix = int(buf[5])
	rec.Mtu = int(binary.BigEndian.Uint16(buf[6:8]))
	var sixBytes [16]byte
	copy(sixBytes[:], buf[8:24])
	if six := netip.AddrFrom16(sixBytes); !six.IsUnspecified() {
		rec.Tun6 = six
	}
	rec.Prefix6 = int(buf[24])
	rec.Reserved = int(buf[25])<<16 | int(buf[26])<<8 | int(buf[27])

	if rec.Reserved != 0 {
		return NetinfoRecord{}, fmt.Errorf("%w: got %d", errNetinfoReserved, rec.Reserved)
	}
	if rec.Prefix > 32 {
		return NetinfoRecord{}, fmt.Errorf("%w: %d", errNetinfoPrefix, rec.Prefix)
	}
	if rec.Prefix6 > 128 {
		return NetinfoRecord{}, fmt.Errorf("%w: %d", errNetinfoPrefix6, rec.Prefix6)
	}
	if rec.Prefix6 > 0 && !rec.Tun6.IsValid() {
		return NetinfoRecord{}, fmt.Errorf("%w", errNetinfoPrefix6NoIP)
	}
	if rec.Mtu < 1 || rec.Mtu > 65535 {
		return NetinfoRecord{}, fmt.Errorf("%w: %d", errNetinfoMTU, rec.Mtu)
	}
	if a := rec.TunIP.Unmap(); !a.IsValid() || !a.Is4() ||
		a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() ||
		a.Compare(netip.AddrFrom4([4]byte{255, 255, 255, 255})) == 0 {
		return NetinfoRecord{}, fmt.Errorf("%w: %v", errNetinfoIP, rec.TunIP)
	}
	if rec.Tun6.IsValid() {
		a6 := rec.Tun6
		if !a6.Is6() || a6.Is4In6() || a6.Unmap().Is4() ||
			a6.IsUnspecified() || a6.IsLoopback() || a6.IsLinkLocalUnicast() || a6.IsMulticast() {
			return NetinfoRecord{}, fmt.Errorf("%w: %v", errNetinfoIP6, rec.Tun6)
		}
	}
	return rec, nil
}

// WriteNetinfoRecord writes the record for one session as a single sealed data
// frame on c: version 0x02, the assigned v4 and v6 addresses (ip6 zero means
// v6 off), the flag-path/server prefixes, and the effective MTU. It is the
// server's first downlink write, before the session is activated so no
// downlink packet can precede it. A write failure is surfaced (session death).
//
// The MTU rides a 16-bit field, so a value outside 1..65535 is
// refused here instead of silently wrapping (65536 advertising 0, 66956
// advertising 1420). The daemon's packet-mode startup pre-binds the same
// bound; this guard makes the record itself the last line of defence for
// every caller, including the conf path.
func WriteNetinfoRecord(c *tunnel.Conn, ip, ip6 netip.Addr, Prefix, Prefix6, Mtu int) error {
	if Mtu < 1 || Mtu > 65535 {
		return fmt.Errorf("%w: %d", errNetinfoMTU, Mtu)
	}
	rec := NetinfoRecord{Version: netinfoVersion, TunIP: ip, Tun6: ip6, Prefix: Prefix, Prefix6: Prefix6, Mtu: Mtu, Reserved: 0}
	_, err := c.Write(encodeNetinfo(rec))
	return err
}
