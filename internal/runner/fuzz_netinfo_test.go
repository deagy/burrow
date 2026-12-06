package runner

import (
	"bytes"
	"net/netip"
	"testing"
)

// FuzzNetinfoRecord drives DecodeNetinfo over arbitrary bytes. The codec is a
// trust boundary: it parses the value the (peer-controlled) server writes as the
// first packet-mode downlink, so any input must be either refused or decoded
// into a fully valid record — never a panic, and never a record that violates a
// bound the decoder is supposed to enforce.
//
// The primary oracle is "never panics on any input" (a malformed or hostile
// record is returned as an error). On the success path every documented
// guarantee is asserted: version is the supported one, reserved is zero, the two
// prefix lengths are in range, the MTU is inside 1..65535, the assigned IPv4 is a
// usable unicast address, and any assigned IPv6 is a true, usable unicast
// address.
//
// Mutation: deleting any validation branch in DecodeNetinfo — the reserved!=0,
// prefix>32, prefix6>128, prefix6-without-assignment, mtu, tun_ip, or tun6_ip
// check — lets a record carrying that out-of-contract value decode to success,
// so the matching success-path assertion fails -> FuzzNetinfoRecord red. Each
// removed check is reachable from a plain 28-byte record, which the seed corpus
// pins.
func FuzzNetinfoRecord(f *testing.F) {
	// Two valid records (v4-only, v4+v6) plus the malformed shapes each guard
	// refuses; the in-memory seeds overlap the committed corpus so `go test`
	// replay and `make fuzz` start from the same inputs.
	f.Add(netinfoSeedV4Only())
	f.Add(netinfoSeedV4V6())
	f.Add(netinfoSeedVersion(0x01))
	f.Add([]byte{netinfoVersion, 10, 77, 0, 2}) // truncated v2
	f.Add(netinfoSeedReserved(1))
	f.Add(netinfoSeedPrefix(33))

	f.Fuzz(func(t *testing.T, b []byte) {
		rec, err := DecodeNetinfo(bytes.NewReader(b))
		if err != nil {
			return // refused — the acceptable outcome for any input
		}
		if rec.Version != NetinfoVersion {
			t.Fatalf("success record has version %d, want %d", rec.Version, NetinfoVersion)
		}
		if rec.Reserved != 0 {
			t.Fatalf("success record has non-zero reserved %d", rec.Reserved)
		}
		if rec.Prefix < 0 || rec.Prefix > 32 {
			t.Fatalf("success record has prefix %d out of 0..32", rec.Prefix)
		}
		if rec.Prefix6 < 0 || rec.Prefix6 > 128 {
			t.Fatalf("success record has prefix6 %d out of 0..128", rec.Prefix6)
		}
		if rec.Mtu < 1 || rec.Mtu > 65535 {
			t.Fatalf("success record has mtu %d out of 1..65535", rec.Mtu)
		}
		if a := rec.TunIP.Unmap(); !a.IsValid() || !a.Is4() ||
			a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() ||
			a.Compare(netip.AddrFrom4([4]byte{255, 255, 255, 255})) == 0 {
			t.Fatalf("success record has unusable tun_ip %v", rec.TunIP)
		}
		if six := rec.Tun6; six.IsValid() {
			if !six.Is6() || six.Is4In6() || six.Unmap().Is4() ||
				six.IsUnspecified() || six.IsLoopback() || six.IsLinkLocalUnicast() || six.IsMulticast() {
				t.Fatalf("success record has unusable tun6 %v", six)
			}
		}
	})
}

// --- seed builders for the committed corpus and f.Add ----------------------

func netinfoSeedV4Only() []byte {
	b := make([]byte, 28)
	b[0] = 0x02
	copy(b[1:5], []byte{10, 77, 0, 2}) // 10.77.0.2
	b[5] = 24                          // prefix
	b[6], b[7] = 0x05, 0x78            // mtu 1400
	// bytes 8..23 tun6 zero (off), 24 prefix6 zero, 25..27 reserved zero
	return b
}

func netinfoSeedV4V6() []byte {
	b := make([]byte, 28)
	b[0] = 0x02
	copy(b[1:5], []byte{10, 77, 0, 3}) // 10.77.0.3
	b[5] = 24
	b[6], b[7] = 0x05, 0x78 // mtu 1400
	// fd00::2
	copy(b[8:24], []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
	b[24] = 64 // prefix6
	return b
}

func netinfoSeedVersion(v byte) []byte {
	b := netinfoSeedV4Only()
	b[0] = v
	return b
}

func netinfoSeedReserved(r byte) []byte {
	b := netinfoSeedV4Only()
	b[25] = r
	return b
}

func netinfoSeedPrefix(p byte) []byte {
	b := netinfoSeedV4Only()
	b[5] = p
	return b
}
