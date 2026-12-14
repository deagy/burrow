package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// espkey.go is the sealed keying record codec: the fixed 8-octet control-channel
// payload by which each end announces and confirms its outbound ESP SA security
// parameter index (SPI). It mirrors the netinfo record's discipline — fixed
// width, a version byte hard-rejected before anything else, reserved fields that
// MUST-BE-ZERO, typed refusal errors that name what was wrong — but it carries
// IDs only, never key material.
//
// Semantics (the owner's ruling of 2026-12-13): each side generates its own
// outbound SPI and sends an announce carrying it; the peer answers a confirm
// carrying its own outbound SPI. Once both ends have installed the new pair
// and flipped their outbound policy, each side sends a switched record
// carrying the SPI it switched to: one end's own switch plus the peer's
// switched record is the both-ends-switched signal that lets that end delete
// the old SA pair. The ownership selectors (reqid, mark, interface id) are
// LOCAL to each end and deliberately never travel: the kernel's XFRM state
// carries them, not the wire. The record rides inside the session's
// already-encrypted frames, so key material never appears on it — the SA keys
// are derived locally from the session seed and installed into the kernel,
// and the wire carries only the IDs that bind them. Random SPI generation
// stays with the caller: this codec holds no randomness and erases nothing.
//
// Layout (8 bytes):
//
//	 0 version   1 byte   0x01; anything else ends the session (hard-reject)
//	 1 kind      1 byte   0x01 announce, 0x02 confirm, 0x03 switched;
//	                     anything else hard-rejected
//	 2 reserved  2 bytes  MUST-BE-ZERO; nonzero hard-rejected
//	 4 spi       4 bytes  BE uint32, the sender's outbound SA SPI
//
// Width 8 is provably unambiguous against what the sealed channel already
// carries: the TUN carries only IPv4 and IPv6 packets, whose minimum header
// widths are 20 and 40 octets — neither is 8 — and every IP packet begins with
// a version nibble of 4 or 6, never this record's 0x01; the frozen 28-octet
// netinfo record differs on both axes (width 28 vs 8, version 0x02 vs 0x01).

const (
	// ESPKeyVersion is the only supported record version. Mirroring the
	// netinfo record's no-compat discipline, any other value is refused by
	// name rather than negotiated.
	ESPKeyVersion byte = 0x01
	// ESPKeyLen is the record width on the wire; callers use it to read
	// exactly one record.
	ESPKeyLen = 8
	// ESPKeyKindAnnounce carries the sender's own outbound SPI: each side
	// announces first, so the peer learns this end's inbound SA before it
	// installs its own.
	ESPKeyKindAnnounce byte = 0x01
	// ESPKeyKindConfirm is the peer's answer to an announce, carrying the
	// answering side's own outbound SPI.
	ESPKeyKindConfirm byte = 0x02
	// ESPKeyKindSwitched carries the sender's new outbound SPI after that
	// end has flipped its outbound policy to it: sent once both ends have
	// installed the new pair. One end's own switch plus the peer's switched
	// record is the both-ends-switched signal that lets that end delete the
	// old SA pair; until then the old pair stays live.
	ESPKeyKindSwitched byte = 0x03
)

// ESP key record errors. Each names what was wrong; the tests match them with
// errors.Is and the wrapped messages carry the offending value.
var (
	// ErrESPKeyWidth is returned when the payload is not exactly ESPKeyLen
	// octets: the width is the framing boundary, so it is checked first.
	ErrESPKeyWidth = errors.New("espkey: record width must be 8")
	// ErrESPKeyVersion is returned for a version byte other than
	// ESPKeyVersion.
	ErrESPKeyVersion = errors.New("espkey: unsupported version")
	// ErrESPKeyKind is returned for a kind outside announce/confirm.
	ErrESPKeyKind = errors.New("espkey: unsupported kind")
	// ErrESPKeyReserved is returned for a nonzero reserved field.
	ErrESPKeyReserved = errors.New("espkey: reserved field must be zero")
)

// ESPKeyRecord is the decoded sealed keying record. Reserved carries no field:
// the layout pins it to zero, so a decoded record never holds it.
type ESPKeyRecord struct {
	Version byte
	Kind    byte
	SPI     uint32
}

// EncodeESPKeyRecord serialises rec to its exact 8-byte wire form. The version
// and kind are validated here — a record built with a bad version or kind is
// refused by name instead of silently riding the wire. The reserved bytes are
// zero by construction, so no validation is possible on them at encode time.
func EncodeESPKeyRecord(rec ESPKeyRecord) ([]byte, error) {
	if rec.Version != ESPKeyVersion {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrESPKeyVersion, rec.Version, ESPKeyVersion)
	}
	if rec.Kind != ESPKeyKindAnnounce && rec.Kind != ESPKeyKindConfirm && rec.Kind != ESPKeyKindSwitched {
		return nil, fmt.Errorf("%w: got %d, want announce (%d), confirm (%d) or switched (%d)",
			ErrESPKeyKind, rec.Kind, ESPKeyKindAnnounce, ESPKeyKindConfirm, ESPKeyKindSwitched)
	}
	var buf [ESPKeyLen]byte
	buf[0] = rec.Version
	buf[1] = rec.Kind
	// Bytes 2-3 stay zero: the layout pins them MUST-BE-ZERO.
	binary.BigEndian.PutUint32(buf[4:8], rec.SPI)
	return buf[:], nil
}

// DecodeESPKeyRecord parses and validates one full record payload. Validation
// order: width (the framing boundary), version, kind, reserved — mirroring the
// netinfo decoder's version-first discipline, widened to the whole payload
// because the record rides as one complete sealed frame, not a stream.
func DecodeESPKeyRecord(b []byte) (ESPKeyRecord, error) {
	if len(b) != ESPKeyLen {
		return ESPKeyRecord{}, fmt.Errorf("%w: got %d bytes", ErrESPKeyWidth, len(b))
	}
	rec := ESPKeyRecord{Version: b[0], Kind: b[1]}
	if rec.Version != ESPKeyVersion {
		return ESPKeyRecord{}, fmt.Errorf("%w: got %d, want %d", ErrESPKeyVersion, rec.Version, ESPKeyVersion)
	}
	if rec.Kind != ESPKeyKindAnnounce && rec.Kind != ESPKeyKindConfirm && rec.Kind != ESPKeyKindSwitched {
		return ESPKeyRecord{}, fmt.Errorf("%w: got %d, want announce (%d), confirm (%d) or switched (%d)",
			ErrESPKeyKind, rec.Kind, ESPKeyKindAnnounce, ESPKeyKindConfirm, ESPKeyKindSwitched)
	}
	if b[2] != 0 || b[3] != 0 {
		return ESPKeyRecord{}, fmt.Errorf("%w: got %02x%02x", ErrESPKeyReserved, b[2], b[3])
	}
	rec.SPI = binary.BigEndian.Uint32(b[4:8])
	return rec, nil
}
