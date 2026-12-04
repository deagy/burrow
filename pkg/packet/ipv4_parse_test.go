package packet

import (
	"fmt"
	"testing"
)

// TestIPv4ParseLengthBoundary pins ParseIPv4Dest's contract over every length
// 0..40, mirroring TestIPv6Parse: the v4 floor is 20 bytes (a 20-byte IPv4
// header with destination in bytes 16..20), the version nibble must be 4, and
// the 16..19-byte band is the exact spot a loosened floor would either
// mis-parse or index past the slice with no recover() in production.
func TestIPv4ParseLengthBoundary(t *testing.T) {
	golden := mkPkt(mustIP("10.0.0.2"))

	for n := 0; n <= 40; n++ {
		t.Run(fmt.Sprintf("len=%d", n), func(t *testing.T) {
			var pkt []byte
			if n <= len(golden) {
				pkt = append([]byte(nil), golden[:n]...)
			} else {
				pkt = append(append([]byte(nil), golden...), make([]byte, n-len(golden))...)
			}
			got, ok := ParseIPv4Dest(pkt)
			if n < 20 {
				if ok {
					t.Fatalf("ParseIPv4Dest accepted a %d-byte packet (want reject)", n)
				}
				return
			}
			if !ok {
				t.Fatalf("ParseIPv4Dest rejected a %d-byte v4 packet", n)
			}
			if got != mustIP("10.0.0.2") {
				t.Fatalf("ParseIPv4Dest(%d-byte packet) = %v, want 10.0.0.2", n, got)
			}
		})
	}

	t.Run("nibble 4 with traffic class bits (low nibble)", func(t *testing.T) {
		pkt := pktByteAt(golden, 0, 0x47)
		if got, ok := ParseIPv4Dest(pkt); !ok || got != mustIP("10.0.0.2") {
			t.Fatalf("nibble 4 with low-nibble bits rejected or mis-parsed: %v %v", got, ok)
		}
	})

	t.Run("rejects other versions at the same length", func(t *testing.T) {
		for _, v := range []byte{0x35, 0x25, 0x65, 0x05} {
			pkt := pktByteAt(golden, 0, v)
			if _, ok := ParseIPv4Dest(pkt); ok {
				t.Fatalf("ParseIPv4Dest accepted version nibble %d v4-length packet", v>>4)
			}
		}
	})

	// The 16..19-byte band spelled out: each length must be rejected, and
	// with the floor loosened to 16 (the reviewed survivor), pkt[16]
	// indexes out of range — the test panics, which is the point.
	t.Run("explicit 16..19 band", func(t *testing.T) {
		for _, n := range []int{16, 17, 18, 19} {
			pkt := append([]byte(nil), golden[:n]...)
			if _, ok := ParseIPv4Dest(pkt); ok {
				t.Fatalf("ParseIPv4Dest accepted a %d-byte packet in the 16..19 band", n)
			}
		}
	})

	// Offset pin: bytes 12..16 are the source field; byte 15 (last source
	// byte) must not affect the parsed destination.
	t.Run("offset 16..20", func(t *testing.T) {
		if got, ok := ParseIPv4Dest(pktByteAt(golden, 15, golden[15]^0xff)); !ok || got != mustIP("10.0.0.2") {
			t.Fatalf("byte 15 (source) changed the parsed destination: %v %v", got, ok)
		}
		if got, ok := ParseIPv4Dest(pktByteAt(golden, 16, golden[16]^0xff)); !ok || got == mustIP("10.0.0.2") {
			t.Fatalf("byte 16 (destination) did not change the parsed destination: %v %v", got, ok)
		}
	})
}
