package runner

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// inneraddr_test.go pins the inner-address record codec: the golden byte-freeze
// of the canonical record, the dual-stack wire form, every rejection rule from
// the layout table (including the EOF-before-record and truncated-record
// messages), and the write-side address guard. The golden binds the encoder to
// the exact bytes under testdata/goldens/; editing either side reddens this
// file.

// TestInnerAddrGoldenByteFreeze pins the canonical record (v4 present, v6
// absent) byte for byte against the golden, decodes the golden back into the
// record, and re-encodes it byte-identically. The golden is raw bytes, so it
// is read without trailing-whitespace trimming.
func TestInnerAddrGoldenByteFreeze(t *testing.T) {
	path := filepath.Join("testdata", "goldens", "inneraddr-record.txt")
	golden, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v", path, err)
	}
	if len(golden) != InnerAddrLen {
		t.Fatalf("golden width = %d, want %d", len(golden), InnerAddrLen)
	}

	rec := InnerAddrRecord{
		Version:  InnerAddrVersion,
		Kind:     InnerAddrKind,
		ServerV4: netip.MustParseAddr("10.98.0.2"),
	}
	got := encodeInnerAddr(rec)
	if !bytes.Equal(got, golden) {
		t.Fatalf("encode = % x, want % x", got, golden)
	}

	back, err := DecodeInnerAddr(bytes.NewReader(golden))
	if err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	if back.Version != InnerAddrVersion || back.Kind != InnerAddrKind ||
		back.ServerV4.String() != "10.98.0.2" {
		t.Fatalf("decode round-trip = %+v", back)
	}
	if back.ServerV6.IsValid() {
		t.Fatalf("v6-absent decode = %+v, want zero ServerV6", back)
	}
	if re := encodeInnerAddr(back); !bytes.Equal(re, golden) {
		t.Fatalf("re-encode = % x, want % x (byte-identical round-trip, v6 off)", re, golden)
	}
}

// TestInnerAddrCodecDualStack pins the v6-present wire form in-test: the same
// v4 fields plus an inner IPv6 at offset 8, decoded back and re-encoded
// byte-identically.
func TestInnerAddrCodecDualStack(t *testing.T) {
	golden := []byte{
		0x03,
		0x01,
		0x00, 0x00,
		10, 98, 0, 2,
		0xfd, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
	}
	rec := InnerAddrRecord{
		Version:  InnerAddrVersion,
		Kind:     InnerAddrKind,
		ServerV4: netip.MustParseAddr("10.98.0.2"),
		ServerV6: netip.MustParseAddr("fd00:dead:beef::2"),
	}
	got := encodeInnerAddr(rec)
	if !bytes.Equal(got, golden) {
		t.Fatalf("dual-stack encode = % x, want % x", got, golden)
	}
	back, err := DecodeInnerAddr(bytes.NewReader(golden))
	if err != nil {
		t.Fatalf("decode dual-stack golden: %v", err)
	}
	if back.ServerV6.String() != "fd00:dead:beef::2" || back.ServerV4.String() != "10.98.0.2" {
		t.Fatalf("dual-stack round-trip = %+v", back)
	}
	if re := encodeInnerAddr(back); !bytes.Equal(re, golden) {
		t.Fatalf("dual-stack re-encode = % x, want % x (byte-identical round-trip, v6 on)", re, golden)
	}
}

// TestInnerAddrRecordRefusesBadAddresses pins the write-side guard: the writer
// refuses an unusable inner v4 or v6 before any I/O, so a nil Conn proves
// nothing was written for a rejected record.
func TestInnerAddrRecordRefusesBadAddresses(t *testing.T) {
	good := netip.MustParseAddr("10.98.0.2")
	cases := []struct {
		name string
		v4   netip.Addr
		v6   netip.Addr
		want error
	}{
		{name: "zero v4", v4: netip.Addr{}, v6: netip.Addr{}, want: errInnerAddrV4},
		{name: "loopback v4", v4: netip.MustParseAddr("127.0.0.1"), v6: netip.Addr{}, want: errInnerAddrV4},
		{name: "broadcast v4", v4: netip.MustParseAddr("255.255.255.255"), v6: netip.Addr{}, want: errInnerAddrV4},
		{name: "v6 unspecified", v4: good, v6: netip.MustParseAddr("::"), want: errInnerAddrV6},
		{name: "v6 loopback", v4: good, v6: netip.MustParseAddr("::1"), want: errInnerAddrV6},
		{name: "v6 4-in-6", v4: good, v6: netip.MustParseAddr("::ffff:10.98.0.2"), want: errInnerAddrV6},
		{name: "v6 link-local", v4: good, v6: netip.MustParseAddr("fe80::1"), want: errInnerAddrV6},
		{name: "v6 multicast", v4: good, v6: netip.MustParseAddr("ff00::1"), want: errInnerAddrV6},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := WriteInnerAddrRecord(nil, tc.v4, tc.v6)
			if err == nil {
				t.Fatalf("WriteInnerAddrRecord(%v, %v) = nil, want the address refusal", tc.v4, tc.v6)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want errors.Is(%v)", err, tc.want)
			}
		})
	}
}

// TestInnerAddrRejectPaths pins every record-rejection rule from the layout
// table, including the EOF-before-record and truncated-record messages. The
// validation order is width→version→kind→reserved→addresses per the ruling.
func TestInnerAddrRejectPaths(t *testing.T) {
	// A valid base record to mutate: version 0x03, kind 0x01, reserved 0,
	// inner v4 10.98.0.2, v6 absent.
	base := func(mutate func(b []byte)) []byte {
		b := []byte{
			0x03,
			0x01,
			0x00, 0x00,
			10, 98, 0, 2,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		}
		mutate(b)
		return b
	}

	t.Run("field rejections", func(t *testing.T) {
		cases := []struct {
			name   string
			rec    []byte
			wantIs error
			wantIn string
		}{
			{
				// The netinfo version fails the version check — the
				// discriminator axis is shared, never an IP version nibble.
				name:   "netinfo version 0x02 rejected",
				rec:    base(func(b []byte) { b[0] = 0x02 }),
				wantIn: "unsupported version 2",
			},
			{
				name:   "espkey version 0x01 rejected",
				rec:    base(func(b []byte) { b[0] = 0x01 }),
				wantIn: "unsupported version 1",
			},
			{
				name:   "IP version nibble 4 rejected",
				rec:    base(func(b []byte) { b[0] = 0x04 }),
				wantIn: "unsupported version 4",
			},
			{
				name:   "IP version nibble 6 rejected",
				rec:    base(func(b []byte) { b[0] = 0x06 }),
				wantIn: "unsupported version 6",
			},
			{
				name:   "unknown kind 0x02 rejected",
				rec:    base(func(b []byte) { b[1] = 0x02 }),
				wantIn: "unsupported kind 2",
			},
			{
				name:   "unknown kind 0x00 rejected",
				rec:    base(func(b []byte) { b[1] = 0x00 }),
				wantIn: "unsupported kind 0",
			},
			{
				name:   "reserved byte 2 non-zero",
				rec:    base(func(b []byte) { b[2] = 0x01 }),
				wantIs: errInnerAddrReserved,
				wantIn: "got 256",
			},
			{
				name:   "reserved byte 3 non-zero",
				rec:    base(func(b []byte) { b[3] = 0x01 }),
				wantIs: errInnerAddrReserved,
				wantIn: "got 1",
			},
			{
				name:   "zero inner v4",
				rec:    base(func(b []byte) { b[4], b[5], b[6], b[7] = 0, 0, 0, 0 }),
				wantIs: errInnerAddrV4,
			},
			{
				name:   "loopback inner v4",
				rec:    base(func(b []byte) { b[4], b[5], b[6], b[7] = 127, 0, 0, 1 }),
				wantIs: errInnerAddrV4,
			},
			{
				name:   "broadcast inner v4",
				rec:    base(func(b []byte) { b[4], b[5], b[6], b[7] = 255, 255, 255, 255 }),
				wantIs: errInnerAddrV4,
			},
			{
				name:   "v6 loopback",
				rec:    base(func(b []byte) { b[23] = 1 }),
				wantIs: errInnerAddrV6,
			},
			{
				// ::ffff:10.98.0.2: the v6 field starts at record byte 8,
				// so the mapped marker rides at bytes 18-19 and the v4 at
				// bytes 20-23.
				name:   "v6 4-in-6",
				rec:    base(func(b []byte) { b[18], b[19] = 0xff, 0xff; b[20], b[21], b[22], b[23] = 10, 98, 0, 2 }),
				wantIs: errInnerAddrV6,
			},
			{
				name:   "v6 link-local",
				rec:    base(func(b []byte) { b[8], b[9] = 0xfe, 0x80; b[23] = 1 }),
				wantIs: errInnerAddrV6,
			},
			{
				name:   "v6 multicast",
				rec:    base(func(b []byte) { b[8], b[9] = 0xff, 0x00; b[23] = 1 }),
				wantIs: errInnerAddrV6,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if len(tc.rec) != innerAddrLen {
					t.Fatalf("fixture width = %d, want %d", len(tc.rec), innerAddrLen)
				}
				_, err := DecodeInnerAddr(bytes.NewReader(tc.rec))
				if err == nil {
					t.Fatalf("err = nil, want rejection of % x", tc.rec)
				}
				if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
					t.Fatalf("err = %v, want errors.Is(%v)", err, tc.wantIs)
				}
				if tc.wantIn != "" && !strings.Contains(err.Error(), tc.wantIn) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantIn)
				}
			})
		}
	})

	t.Run("all-zero v6 decodes as absent", func(t *testing.T) {
		rec := base(func([]byte) {})
		back, err := DecodeInnerAddr(bytes.NewReader(rec))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if back.ServerV6.IsValid() {
			t.Fatalf("decode = %+v, want zero ServerV6 (all-zero = absent)", back)
		}
	})

	t.Run("clean EOF before the record", func(t *testing.T) {
		_, err := DecodeInnerAddr(bytes.NewReader(nil))
		if !errors.Is(err, errInnerAddrClosed) {
			t.Fatalf("err = %v, want errors.Is(errInnerAddrClosed)", err)
		}
		if err.Error() != "inneraddr: server closed before inner address" {
			t.Fatalf("err message = %q", err.Error())
		}
	})

	t.Run("partial record then EOF", func(t *testing.T) {
		full := base(func([]byte) {})
		for n := 1; n < innerAddrLen; n++ {
			_, err := DecodeInnerAddr(bytes.NewReader(full[:n]))
			if err == nil {
				t.Fatalf("err = nil at %d bytes, want truncated-record error", n)
			}
			if want := fmt.Sprintf("inneraddr: truncated record (got %d of 24 bytes)", n); err.Error() != want {
				t.Fatalf("err = %q at %d bytes, want %q", err.Error(), n, want)
			}
		}
	})
}
