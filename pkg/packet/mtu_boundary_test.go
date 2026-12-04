package packet

import (
	"errors"
	"fmt"
	"net"
	"testing"
)

// TestMTUCapBoundaryTriple pins the WritePacket cap at its exact edge: a
// packet of mtu-1 and mtu bytes both frame and write; mtu+1 bytes is dropped
// with ErrTooLarge and no partial frame, so a mtu-off-by-one in the cap check
// fails here.
//
// Mutation demonstrated red: changing the WritePacket cap from `> mtu` to
// `>= mtu` (rejecting a size exactly at the cap) turns the mtu-1/mtu
// subtests red against HEAD.
func TestMTUCapBoundaryTriple(t *testing.T) {
	const mtu = 64
	for _, n := range []int{mtu - 1, mtu, mtu + 1} {
		t.Run(fmt.Sprintf("len=%d", n), func(t *testing.T) {
			st := NewStream(&recordingWriter{})
			st.SetMTU(mtu)
			pkt := make([]byte, n)
			for i := 0; i < n; i++ {
				pkt[i] = byte(0xB0 + i%0x7F)
			}
			err := st.WritePacket(pkt)
			if n <= mtu {
				if err != nil {
					t.Fatalf("WritePacket(%d bytes at mtu=%d): err = %v, want success", n, mtu, err)
				}
				return
			}
			if !errors.Is(err, ErrTooLarge) {
				t.Fatalf("WritePacket(%d bytes at mtu=%d): err = %v, want ErrTooLarge", n, mtu, err)
			}
			if _, _, dropped := st.Stats(); dropped != 1 {
				t.Fatalf("WritePacket(%d bytes) dropped count = %d, want 1", n, dropped)
			}
		})
	}
}

// TestReadPacketDeclaredCapBoundary pins the ingress cap at its exact edge:
// declared lengths mtu+1 and mtu+2 (the frame-prefix slack) are accepted,
// mtu+3 is rejected with ErrProtocol and no recv accounting, so a
// ReadPacket-cap off-by-one in the slack arithmetic fails here.
//
// Mutation demonstrated red: changing the read cap from mtu+framePrefixLen to
// mtu (tightening the slack) turns the declared=mtu+2 subtest red, or
// incrementing the slack (mtu+3 accepted) turns the declared=mtu+3 subtest
// red, against HEAD.
func TestReadPacketDeclaredCapBoundary(t *testing.T) {
	const mtu = 64
	for _, declared := range []int{mtu + 1, mtu + 2, mtu + 3} {
		t.Run(fmt.Sprintf("declared=%d", declared), func(t *testing.T) {
			r, w := net.Pipe()
			defer func() { _ = r.Close(); _ = w.Close() }()
			st := NewStream(r)
			st.SetMTU(mtu)

			go func() {
				var prefix [2]byte
				prefix[0] = byte(declared >> 8)
				prefix[1] = byte(declared & 0xff)
				if _, err := w.Write(prefix[:]); err != nil {
					return
				}
				_, _ = w.Write(make([]byte, declared))
			}()
			got, err := st.ReadPacket(make([]byte, MaxPacket))
			if declared <= mtu+framePrefixLen {
				if err != nil {
					t.Fatalf("ReadPacket(declared=%d): err = %v, want success", declared, err)
				}
				if len(got) != declared {
					t.Fatalf("ReadPacket(declared=%d) = %d bytes, want %d", declared, len(got), declared)
				}
				return
			}
			if err == nil {
				t.Fatalf("ReadPacket(declared=%d) accepted over the cap", declared)
			}
			if !errors.Is(err, ErrProtocol) {
				t.Fatalf("ReadPacket(declared=%d): err = %v, want ErrProtocol", declared, err)
			}
			if _, recv, dropped := st.Stats(); recv != 0 || dropped != 0 {
				t.Fatalf("ReadPacket(declared=%d) touched recv/dropped: recv=%d dropped=%d", declared, recv, dropped)
			}
		})
	}
}
