package runner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestNetinfoCodec pins the exact 28-byte v2 wire form of known records (a
// v4-only record and a full dual-stack record) and the decode round-trip, so
// the layout table in netinfo.go cannot drift from the bytes on the wire.
func TestNetinfoCodec(t *testing.T) {
	// v4-only record: ip 10.77.0.2, Prefix 24, Mtu 1420 (0x058c), Tun6
	// all-zero (v6 off), Prefix6 0, Reserved 0.
	golden := []byte{
		0x02,
		10, 77, 0, 2,
		24,
		0x05, 0x8c,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00,
		0x00, 0x00, 0x00,
	}

	rec := NetinfoRecord{
		Version:  netinfoVersion,
		TunIP:    netip.MustParseAddr("10.77.0.2"),
		Prefix:   24,
		Mtu:      1420,
		Reserved: 0,
	}
	got := encodeNetinfo(rec)
	if !bytes.Equal(got, golden) {
		t.Fatalf("encode = % x, want % x", got, golden)
	}
	if len(got) != netinfoLen {
		t.Fatalf("encoded length = %d, want %d", len(got), netinfoLen)
	}

	back, err := DecodeNetinfo(bytes.NewReader(golden))
	if err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	if back.Version != netinfoVersion ||
		!back.TunIP.Is4() || back.TunIP.String() != "10.77.0.2" ||
		back.Prefix != 24 || back.Mtu != 1420 || back.Reserved != 0 {
		t.Fatalf("decode round-trip = %+v", back)
	}
	if back.Tun6.IsValid() || back.Prefix6 != 0 {
		t.Fatalf("v6-off decode = %+v, want zero Tun6 and Prefix6 0", back)
	}
	if re := encodeNetinfo(back); !bytes.Equal(re, golden) {
		t.Fatalf("re-encode = % x, want % x (byte-identical round-trip, v6 off)", re, golden)
	}

	// Full dual-stack record: the same v4 fields plus Tun6 fd00:dead:beef::2
	// (offset 8) and Prefix6 64 (offset 24).
	goldenDual := []byte{
		0x02,
		10, 77, 0, 2,
		24,
		0x05, 0x8c,
		0xfd, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
		64,
		0x00, 0x00, 0x00,
	}
	recDual := NetinfoRecord{
		Version: netinfoVersion,
		TunIP:   netip.MustParseAddr("10.77.0.2"),
		Prefix:  24,
		Mtu:     1420,
		Tun6:    netip.MustParseAddr("fd00:dead:beef::2"),
		Prefix6: 64,
	}
	if got := encodeNetinfo(recDual); !bytes.Equal(got, goldenDual) {
		t.Fatalf("dual-stack encode = % x, want % x", got, goldenDual)
	}
	back6, err := DecodeNetinfo(bytes.NewReader(goldenDual))
	if err != nil {
		t.Fatalf("decode dual-stack golden: %v", err)
	}
	if back6.Tun6.String() != "fd00:dead:beef::2" || back6.Prefix6 != 64 ||
		back6.TunIP.String() != "10.77.0.2" || back6.Prefix != 24 || back6.Mtu != 1420 {
		t.Fatalf("dual-stack round-trip = %+v", back6)
	}
	if re := encodeNetinfo(back6); !bytes.Equal(re, goldenDual) {
		t.Fatalf("dual-stack re-encode = % x, want % x (byte-identical round-trip, v6 on)", re, goldenDual)
	}

	// The flag-path form: Prefix 0 ("no guidance") is legal and encodes a
	// zero byte at offset 5; the flag path also sends v6 off.
	flag := NetinfoRecord{Version: netinfoVersion, TunIP: netip.MustParseAddr("10.77.0.2"), Prefix: 0, Mtu: 1420}
	wantFlag := []byte{
		0x02,
		10, 77, 0, 2,
		0,
		0x05, 0x8c,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00,
		0x00, 0x00, 0x00,
	}
	if got := encodeNetinfo(flag); !bytes.Equal(got, wantFlag) {
		t.Fatalf("flag-path encode = % x, want % x", got, wantFlag)
	}
	if back, err := DecodeNetinfo(bytes.NewReader(wantFlag)); err != nil || back.Prefix != 0 {
		t.Fatalf("Prefix 0 decode = %+v, %v", back, err)
	}

	// Boundary values the spec allows: Prefix 0/32, Prefix6 0/128 (only
	// with a v6 assignment), and Mtu 1 and 65535.
	for _, pfx := range []struct{ Prefix, Prefix6 int }{
		{0, 0}, {32, 0}, {0, 64}, {32, 128},
	} {
		for _, Mtu := range []int{1, 1420, 65535} {
			r := NetinfoRecord{Version: netinfoVersion, TunIP: netip.MustParseAddr("192.0.2.1"),
				Prefix: pfx.Prefix, Prefix6: pfx.Prefix6, Mtu: Mtu}
			if pfx.Prefix6 > 0 {
				r.Tun6 = netip.MustParseAddr("2001:db8::1")
			}
			if back, err := DecodeNetinfo(bytes.NewReader(encodeNetinfo(r))); err != nil ||
				back.Prefix != pfx.Prefix || back.Prefix6 != pfx.Prefix6 || back.Mtu != Mtu {
				t.Fatalf("boundary Prefix=%d Prefix6=%d Mtu=%d: %+v, %v", pfx.Prefix, pfx.Prefix6, Mtu, back, err)
			}
		}
	}
}

// TestNetinfoRecordRefusesMTUOverflow pins the write-side 16-bit guard:
// the record encoder refuses an out-of-range MTU instead of
// silently truncating it (65536 -> 0, 66956 -> 1420). The guard precedes any
// I/O, so a nil Conn proves nothing was written for a rejected record.
func TestNetinfoRecordRefusesMTUOverflow(t *testing.T) {
	ip := netip.MustParseAddr("10.77.0.2")
	for _, Mtu := range []int{0, 65536, 66956, 1 << 20} {
		err := WriteNetinfoRecord(nil, ip, netip.Addr{}, 0, 0, Mtu)
		if err == nil {
			t.Fatalf("WriteNetinfoRecord(Mtu=%d) = nil, want the 16-bit range refusal", Mtu)
		}
		if !errors.Is(err, errNetinfoMTU) {
			t.Fatalf("WriteNetinfoRecord(Mtu=%d) err = %v, want it to wrap errNetinfoMTU", Mtu, err)
		}
	}
}

// TestNetinfoV1RefusedBeforeWidth pins the Version-first check: the decoder checks the
// Version byte FIRST, so a real 10-byte v1 record (the original width) is
// refused as soon as its first byte is in hand. The pre-fix reader wanted all
// 28 bytes up front and hung whenever the v1 writer kept the connection open.
func TestNetinfoV1RefusedBeforeWidth(t *testing.T) {
	for _, Version := range []byte{0x00, 0x01, 0x03} {
		Version := Version
		t.Run(versionName(Version), func(t *testing.T) {
			pr, pw := io.Pipe()
			defer func() { _ = pw.Close() }()
			// A complete 10-byte v1 record; the writer then goes silent with
			// the pipe still OPEN — exactly the mixed-Version wire shape.
			go func() {
				_, _ = pw.Write([]byte{Version, 10, 77, 0, 2, 24, 5, 0xdc, 0, 0})
			}()
			errCh := make(chan error, 1)
			go func() {
				_, err := DecodeNetinfo(pr)
				errCh <- err
			}()
			select {
			case err := <-errCh:
				if err == nil || !strings.Contains(err.Error(), "unsupported version") {
					t.Fatalf("DecodeNetinfo err = %v, want an unsupported-version refusal", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("decoder waited for the 28-byte width before refusing the Version (the pre-fix hang)")
			}
		})
	}
}

func versionName(v byte) string {
	switch v {
	case 0:
		return "Version 0"
	case 1:
		return "Version 1 (original width)"
	default:
		return "future Version"
	}
}

// TestNetinfoRejectPaths pins every record-rejection rule from the
// protocol table, including the EOF-before-record and truncated-record
// messages.
func TestNetinfoRejectPaths(t *testing.T) {
	// A valid v2 base record to mutate: ip 10.77.0.2, Prefix 24, Mtu 1420,
	// v6 off, Prefix6 0, Reserved 0.
	base := func(mutate func(b []byte)) []byte {
		b := []byte{
			0x02,
			10, 77, 0, 2,
			24,
			0x05, 0x8c,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00,
			0x00, 0x00, 0x00,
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
				// The old 10-byte-era v1 record fails at the Version
				// check — no compat shim.
				name:   "old Version 1 record rejected",
				rec:    base(func(b []byte) { b[0] = 0x01 }),
				wantIn: "unsupported version 1",
			},
			{
				name:   "Version 3 rejected",
				rec:    base(func(b []byte) { b[0] = 0x03 }),
				wantIn: "unsupported version 3",
			},
			{
				name:   "Version 0 rejected",
				rec:    base(func(b []byte) { b[0] = 0x00 }),
				wantIn: "unsupported version 0",
			},
			{
				name:   "Reserved byte 25 non-zero",
				rec:    base(func(b []byte) { b[25] = 0x01 }),
				wantIs: errNetinfoReserved,
			},
			{
				name:   "Reserved byte 26 non-zero",
				rec:    base(func(b []byte) { b[26] = 0x01 }),
				wantIs: errNetinfoReserved,
			},
			{
				name:   "Reserved byte 27 non-zero",
				rec:    base(func(b []byte) { b[27] = 0x01 }),
				wantIs: errNetinfoReserved,
			},
			{
				name:   "Prefix above 32",
				rec:    base(func(b []byte) { b[5] = 33 }),
				wantIs: errNetinfoPrefix,
			},
			{
				name:   "Prefix6 above 128",
				rec:    base(func(b []byte) { b[24] = 129 }),
				wantIs: errNetinfoPrefix6,
			},
			{
				name:   "Prefix6 set with zero Tun6",
				rec:    base(func(b []byte) { b[24] = 64 }),
				wantIs: errNetinfoPrefix6NoIP,
				wantIn: "netinfo: prefix6 set without ipv6 assignment",
			},
			{
				name:   "Mtu zero",
				rec:    base(func(b []byte) { b[6] = 0x00; b[7] = 0x00 }),
				wantIs: errNetinfoMTU,
			},
			{
				name:   "zero tun_ip",
				rec:    base(func(b []byte) { b[1], b[2], b[3], b[4] = 0, 0, 0, 0 }),
				wantIs: errNetinfoIP,
			},
			{
				name:   "broadcast tun_ip",
				rec:    base(func(b []byte) { b[1], b[2], b[3], b[4] = 255, 255, 255, 255 }),
				wantIs: errNetinfoIP,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if len(tc.rec) != netinfoLen {
					t.Fatalf("fixture width = %d, want %d", len(tc.rec), netinfoLen)
				}
				_, err := DecodeNetinfo(bytes.NewReader(tc.rec))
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

	t.Run("dual-stack forms accepted", func(t *testing.T) {
		withV6 := func(b []byte) {
			copy(b[8:24], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
		}
		cases := []struct {
			name   string
			mutate func(b []byte)
			wantP6 int
			wantV6 string
		}{
			{name: "Tun6 with Prefix6", mutate: func(b []byte) { withV6(b); b[24] = 64 }, wantP6: 64, wantV6: "2001:db8::1"},
			{name: "Tun6 with Prefix6 0 (no guidance)", mutate: withV6, wantP6: 0, wantV6: "2001:db8::1"},
			{name: "Prefix6 128 boundary", mutate: func(b []byte) { withV6(b); b[24] = 128 }, wantP6: 128, wantV6: "2001:db8::1"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rec := base(tc.mutate)
				back, err := DecodeNetinfo(bytes.NewReader(rec))
				if err != nil {
					t.Fatalf("decode % x: %v", rec, err)
				}
				if !back.Tun6.IsValid() || back.Tun6.String() != tc.wantV6 || back.Prefix6 != tc.wantP6 {
					t.Fatalf("decode = %+v, want Tun6 %s Prefix6 %d", back, tc.wantV6, tc.wantP6)
				}
			})
		}
	})

	t.Run("clean EOF before the record", func(t *testing.T) {
		_, err := DecodeNetinfo(bytes.NewReader(nil))
		if !errors.Is(err, errNetinfoClosed) {
			t.Fatalf("err = %v, want errors.Is(errNetinfoClosed)", err)
		}
		if err.Error() != "netinfo: server closed before assignment" {
			t.Fatalf("err message = %q", err.Error())
		}
	})

	t.Run("partial record then EOF", func(t *testing.T) {
		full := base(func([]byte) {})
		for n := 1; n < netinfoLen; n++ {
			_, err := DecodeNetinfo(bytes.NewReader(full[:n]))
			if err == nil {
				t.Fatalf("err = nil at %d bytes, want truncated-record error", n)
			}
			if want := fmt.Sprintf("netinfo: truncated record (got %d of 28 bytes)", n); err.Error() != want {
				t.Fatalf("err = %q at %d bytes, want %q", err.Error(), n, want)
			}
		}
	})

}
