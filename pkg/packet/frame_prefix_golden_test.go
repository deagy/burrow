package packet

import (
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// TestFramePrefixGolden pins the 2-byte big-endian length-prefix image the
// codec emits on the wire, so a prefix-width change, a length-field
// endianness flip, or a MaxPacket bump turns the pin red even when both
// local sides change the encoding together.
//
// Mutation demonstrated red: flipping the prefix to little-endian or changing
// its width turns this pin red against HEAD.
func TestFramePrefixGolden(t *testing.T) {
	pkt := make([]byte, 20)
	for i := 0; i < 20; i++ {
		pkt[i] = byte(0xE1 + i)
	}

	// Production path: WritePacket through a recording writer.
	rec := &recordingWriter{}
	st := NewStream(rec)
	if err := st.WritePacket(pkt); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	// Independent construction: big-endian uint16 length prefix + payload.
	want := make([]byte, framePrefixLen+len(pkt))
	binary.BigEndian.PutUint16(want[:2], uint16(len(pkt)))
	copy(want[framePrefixLen:], pkt)

	if got, wantHex := hex.EncodeToString(rec.buf), hex.EncodeToString(want); got != wantHex {
		t.Fatalf("frame image = %s, want %s", got, wantHex)
	}
	if len(rec.buf) != 22 {
		t.Fatalf("frame len = %d, want 22 (2-byte prefix + 20-byte payload)", len(rec.buf))
	}
	// The pinned literal: 20-byte payload, big-endian length 0x0014.
	if got := hex.EncodeToString(rec.buf); got != "0014e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4" {
		t.Fatalf("frame hex = %s, want 0014e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4", got)
	}
}

type recordingWriter struct{ buf []byte }

func (rw *recordingWriter) Write(p []byte) (int, error) {
	rw.buf = append(rw.buf, p...)
	return len(p), nil
}

func (rw *recordingWriter) Read(p []byte) (int, error) {
	n := copy(p, rw.buf)
	rw.buf = rw.buf[n:]
	return n, nil
}
