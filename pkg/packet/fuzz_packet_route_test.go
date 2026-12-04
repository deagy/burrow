package packet

import (
	"bytes"
	"testing"
)

// readWriter is a no-op write, fuzz-fed read io.ReadWriter. ReadPacket never
// writes; the Write side exists so NewStream sees a full io.ReadWriter.
type readWriter struct {
	r *bytes.Reader
}

func (rw *readWriter) Read(p []byte) (int, error)  { return rw.r.Read(p) }
func (rw *readWriter) Write(p []byte) (int, error) { return len(p), nil }

// FuzzPacketRoute feeds random and structured bytes at the packet-path parse
// and read entry points — ParseIPv4Dest, ParseIPv6Dest and Stream.ReadPacket
// — and pins the one deadline the production code has: no input ever panics.
// There is no recover() in production, so a parser that indexes past the
// slice would take the whole process down; this is the fuzz target that
// makes the v4 length floor a checked claim rather than a hope. The
// deterministic length-boundary table lives in ipv4_parse_test.go.
func FuzzPacketRoute(f *testing.F) {
	// IPv4 golden: 20-byte packet, destination in bytes 16..20.
	f.Add(mkPkt(mustIP("10.0.0.2")))
	// IPv4 plus payload, and the 16-byte boundary case.
	pkt20 := mkPkt(mustIP("10.0.0.2"))
	f.Add(append(append([]byte(nil), pkt20...), 0x11, 0x22))
	f.Add(pkt20[:16])
	// IPv6 golden: 40-byte packet, destination in bytes 24..40.
	f.Add(v6PktDst([16]byte{0x20, 0x01, 0x0d, 0xb8}))
	// Zero-length, malformed-version, empty.
	f.Add([]byte{})
	f.Add([]byte{0x45})
	f.Add([]byte{0x60})

	f.Fuzz(func(t *testing.T, data []byte) {
		// Both family parsers: never panic, never read past the slice.
		_, _ = ParseIPv4Dest(data)
		_, _ = ParseIPv6Dest(data)

		// The stream read path: random bytes fed through the framing codec.
		// A truncated prefix, an over-declared length and a clean frame
		// are all legal inputs; ReadPacket must never panic.
		rs := &readWriter{r: bytes.NewReader(data)}
		st := NewStream(rs)
		buf := make([]byte, MaxPacket)
		_, _ = st.ReadPacket(buf)
	})
}
