package runner

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/deagy/burrow/pkg/tunnel"
)

// inneraddr.go is the inner-address record codec: the 24-byte v3 value the
// server writes in an ESP-mode session after the netinfo record and before its
// ESP announce, carrying the daemon's own inner IPv4 (and optional inner IPv6)
// so the client can complete the ESP exchange against the right inner pair
// (owner's ruling of 2026-12-13). It is CLI protocol surface, stdlib-only, and
// adds no new public API to tunnel or packet.
//
// The record is an ordinary sealed data frame on the tunnel.Conn, written with
// one Write call after netinfo and before the session is activated, and
// consumed with io.ReadFull before the client's RunESPSession starts. The
// packet codec and its zero-length-is-violation rule are untouched.
//
// Discriminator law: the first byte is a record version on the same axis as
// netinfo (0x02) and the ESP keying record (0x01) — never an IP version
// nibble. The widths are pairwise disjoint (8 for the keying record, 28 for
// netinfo, 24 here), and the version byte 0x03 is distinct from 0x01, 0x02,
// and the on-wire IP version nibbles 4/6, so a reader can never mistake this
// record for a packet or for either sibling record.
//
// Layout (24 bytes):
//
//	 0 version   1 byte   0x03; anything else ends the session
//	 1 kind      1 byte   0x01 inner-address record; anything else ends it
//	 2 reserved  2 bytes  zero-filled; non-zero ends the session (strict)
//	 4 inner_v4  4 bytes  the daemon's inner IPv4 (valid, non-zero)
//	 8 inner_v6  16 bytes the daemon's inner IPv6; all-zero = v6 absent,
//	                      else valid non-loopback

const (
	// innerAddrVersion is the only supported record version.
	innerAddrVersion byte = 0x03
	// innerAddrKind is the only supported record kind.
	innerAddrKind byte = 0x01
	// innerAddrLen is the record width on the wire.
	innerAddrLen = 24
	// InnerAddrLen is the record width on the wire; callers use it to read
	// exactly one record.
	InnerAddrLen = innerAddrLen
	// InnerAddrVersion is the only supported record version; callers compare
	// the record's Version field against it.
	InnerAddrVersion = innerAddrVersion
	// InnerAddrKind is the only supported record kind; callers compare the
	// record's Kind field against it.
	InnerAddrKind = innerAddrKind
)

// inneraddr record errors. The version, kind, and reserved errors carry the
// offending value; the address errors are sentinels matched with errors.Is.
var (
	// errInnerAddrClosed maps a clean EOF before a full record to the
	// "server closed before inner address" message.
	errInnerAddrClosed = errors.New("inneraddr: server closed before inner address")
	// errInnerAddrReserved is returned for a non-zero reserved field.
	errInnerAddrReserved = errors.New("inneraddr: reserved field must be zero")
	// errInnerAddrV4 is returned when the daemon's inner IPv4 is not a valid,
	// non-zero, non-broadcast IPv4.
	errInnerAddrV4 = errors.New("inneraddr: server inner ip is not a valid non-zero non-broadcast IPv4")
	// errInnerAddrV6 is returned when the daemon's inner IPv6 is unusable:
	// not a true IPv6 (IPv4 or IPv4-mapped), unspecified, loopback,
	// link-local, or multicast.
	errInnerAddrV6 = errors.New("inneraddr: server inner ip6 is not a valid IPv6 address")
)

// InnerAddrRecord is the decoded inner-address record. ServerV6's zero value
// means v6 is absent for this daemon. The decoder accepts any non-zero
// ServerV6 that passes the semantic checks below — loopback, link-local, and
// multicast are refused here rather than left to the caller.
type InnerAddrRecord struct {
	Version  byte
	Kind     byte
	ServerV4 netip.Addr
	ServerV6 netip.Addr
}

// encodeInnerAddr serialises rec to its exact 24-byte wire form.
func encodeInnerAddr(rec InnerAddrRecord) []byte {
	var buf [innerAddrLen]byte
	buf[0] = rec.Version
	buf[1] = rec.Kind
	// Bytes 2-3 stay zero: the reserved field must be zero on the wire.
	octets := rec.ServerV4.As4()
	copy(buf[4:8], octets[:])
	six := rec.ServerV6.As16()
	copy(buf[8:24], six[:])
	return buf[:]
}

// innerAddrValidateAddrs applies the semantic address checks shared by the
// decoder and the writer: the inner v4 must be a valid non-zero non-broadcast
// IPv4; the inner v6, when present, must be a true IPv6 that is not
// unspecified, loopback, link-local, or multicast.
func innerAddrValidateAddrs(v4, v6 netip.Addr) error {
	if a := v4.Unmap(); !a.IsValid() || !a.Is4() ||
		a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() ||
		a.Compare(netip.AddrFrom4([4]byte{255, 255, 255, 255})) == 0 {
		return fmt.Errorf("%w: %v", errInnerAddrV4, v4)
	}
	if v6.IsValid() {
		a6 := v6
		if !a6.Is6() || a6.Is4In6() || a6.Unmap().Is4() ||
			a6.IsUnspecified() || a6.IsLoopback() || a6.IsLinkLocalUnicast() || a6.IsMulticast() {
			return fmt.Errorf("%w: %v", errInnerAddrV6, v6)
		}
	}
	return nil
}

// DecodeInnerAddr reads a full record from r and validates it. The ruling
// fixes the validation order width→version→kind→reserved→addresses: the whole
// 24-byte record is read first (unlike netinfo, whose version byte is checked
// pre-width because a real v1 writer never sends the rest), then the fields
// are validated in that order. A clean EOF before any byte maps to
// errInnerAddrClosed; a partial record then EOF is a truncated-frame error;
// any other read error is surfaced as-is. Refusals name the offending value.
func DecodeInnerAddr(r io.Reader) (InnerAddrRecord, error) {
	var buf [innerAddrLen]byte
	n, err := io.ReadFull(r, buf[:])
	if err != nil {
		switch {
		case errors.Is(err, io.EOF):
			return InnerAddrRecord{}, fmt.Errorf("%w", errInnerAddrClosed)
		case errors.Is(err, io.ErrUnexpectedEOF):
			return InnerAddrRecord{}, fmt.Errorf("inneraddr: truncated record (got %d of %d bytes)", n, innerAddrLen)
		default:
			return InnerAddrRecord{}, fmt.Errorf("inneraddr: read record: %w", err)
		}
	}
	rec := InnerAddrRecord{Version: buf[0], Kind: buf[1]}
	if rec.Version != innerAddrVersion {
		return InnerAddrRecord{}, fmt.Errorf("inneraddr: unsupported version %d", rec.Version)
	}
	if rec.Kind != innerAddrKind {
		return InnerAddrRecord{}, fmt.Errorf("inneraddr: unsupported kind %d", rec.Kind)
	}
	reserved := int(binary.BigEndian.Uint16(buf[2:4]))
	if reserved != 0 {
		return InnerAddrRecord{}, fmt.Errorf("%w: got %d", errInnerAddrReserved, reserved)
	}
	rec.ServerV4 = netip.AddrFrom4([4]byte{buf[4], buf[5], buf[6], buf[7]})
	var sixBytes [16]byte
	copy(sixBytes[:], buf[8:24])
	if six := netip.AddrFrom16(sixBytes); !six.IsUnspecified() {
		rec.ServerV6 = six
	}
	if err := innerAddrValidateAddrs(rec.ServerV4, rec.ServerV6); err != nil {
		return InnerAddrRecord{}, err
	}
	return rec, nil
}

// WriteInnerAddrRecord writes the daemon's inner address record for one ESP-mode
// session as a single sealed data frame on c: version 0x03, kind 0x01, the
// daemon's inner IPv4, and its inner IPv6 (zero means v6 absent). It is the
// server's downlink write after netinfo and before the ESP announce, so the
// client can complete the exchange against the right inner pair. A write
// failure is surfaced (session death). The address checks run here as the last
// line of defence for every caller, including the conf path.
func WriteInnerAddrRecord(c *tunnel.Conn, v4, v6 netip.Addr) error {
	if err := innerAddrValidateAddrs(v4, v6); err != nil {
		return err
	}
	rec := InnerAddrRecord{Version: innerAddrVersion, Kind: innerAddrKind, ServerV4: v4, ServerV6: v6}
	_, err := c.Write(encodeInnerAddr(rec))
	return err
}
