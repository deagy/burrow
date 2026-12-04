package runner

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

// netinfoRecordBytes builds a 28-byte v2 record by replacing the given
// fields of the base v4-only golden (ip 10.77.0.2, prefix 24, mtu 1420).
func netinfoRecordBytes(mutate func(b []byte)) []byte {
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

func setV4(b []byte, a netip.Addr) {
	oct := a.As4()
	copy(b[1:5], oct[:])
}

func setV6(b []byte, a netip.Addr) {
	oct := a.As16()
	copy(b[8:24], oct[:])
}

// TestNetinfoAddressValidationMatrix pins (AC-AD13): the client-side netinfo
// decoder refuses loopback/link-local/multicast/unspecified addresses for
// both families and IPv4-mapped forms, while keeping the benign and
// gateway-IP-as-address cases decodable — the pushed prefix is a hint, not
// an address, so prefix 1 decodes and is governed by the route-plan floor.
func TestNetinfoAddressValidationMatrix(t *testing.T) {
	t.Run("v4 loopback refused", func(t *testing.T) {
		_, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {
			setV4(b, netip.AddrFrom4([4]byte{127, 0, 0, 1}))
		})))
		if err == nil || !errors.Is(err, errNetinfoIP) {
			t.Fatalf("err = %v, want errNetinfoIP", err)
		}
	})
	t.Run("v4 link-local refused", func(t *testing.T) {
		_, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {
			setV4(b, netip.AddrFrom4([4]byte{169, 254, 1, 1}))
		})))
		if err == nil || !errors.Is(err, errNetinfoIP) {
			t.Fatalf("err = %v, want errNetinfoIP", err)
		}
	})
	t.Run("v4 multicast refused", func(t *testing.T) {
		_, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {
			setV4(b, netip.AddrFrom4([4]byte{224, 0, 0, 1}))
		})))
		if err == nil || !errors.Is(err, errNetinfoIP) {
			t.Fatalf("err = %v, want errNetinfoIP", err)
		}
	})
	t.Run("v6 loopback refused", func(t *testing.T) {
		_, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {
			setV6(b, netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}))
			b[24] = 64
		})))
		if err == nil || !errors.Is(err, errNetinfoIP6) {
			t.Fatalf("err = %v, want errNetinfoIP6", err)
		}
	})
	t.Run("v6 link-local refused", func(t *testing.T) {
		_, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {
			setV6(b, netip.AddrFrom16([16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}))
			b[24] = 64
		})))
		if err == nil || !errors.Is(err, errNetinfoIP6) {
			t.Fatalf("err = %v, want errNetinfoIP6", err)
		}
	})
	t.Run("v6 multicast refused", func(t *testing.T) {
		_, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {
			setV6(b, netip.AddrFrom16([16]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}))
			b[24] = 64
		})))
		if err == nil || !errors.Is(err, errNetinfoIP6) {
			t.Fatalf("err = %v, want errNetinfoIP6", err)
		}
	})
	t.Run("v6 IPv4-mapped refused", func(t *testing.T) {
		_, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {
			setV6(b, netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 77, 0, 2}))
			b[24] = 64
		})))
		if err == nil || !errors.Is(err, errNetinfoIP6) {
			t.Fatalf("err = %v, want errNetinfoIP6", err)
		}
	})
	t.Run("gateway-IP-as-address accepted (valid address, not a prefix)", func(t *testing.T) {
		// The server pushes the gateway's address as tun_ip — an ordinary,
		// routable address; the decoder must not refuse it (the host route
		// is installed from the assigned address, whatever it is).
		rec, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {
			setV4(b, netip.AddrFrom4([4]byte{192, 168, 1, 1}))
		})))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if rec.TunIP.String() != "192.168.1.1" {
			t.Errorf("TunIP = %s, want 192.168.1.1", rec.TunIP)
		}
	})
	t.Run("benign normal case unchanged", func(t *testing.T) {
		rec, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {})))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if rec.TunIP.String() != "10.77.0.2" || rec.Prefix != 24 || rec.Mtu != 1420 {
			t.Errorf("benign record = %+v", rec)
		}
	})
	t.Run("pushed prefix 1 decodes (prefix is a hint; the route floor governs it)", func(t *testing.T) {
		rec, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {
			b[5] = 1
		})))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if rec.Prefix != 1 {
			t.Errorf("Prefix = %d, want 1", rec.Prefix)
		}
	})
	t.Run("pushed prefix 1 with v6 still decodes (route-plan floor governs)", func(t *testing.T) {
		rec, err := DecodeNetinfo(bytes.NewReader(netinfoRecordBytes(func(b []byte) {
			setV6(b, netip.AddrFrom16([16]byte{0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}))
			b[24] = 1
		})))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if rec.Prefix6 != 1 {
			t.Errorf("Prefix6 = %d, want 1", rec.Prefix6)
		}
	})
}
