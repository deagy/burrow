// Package packet is the packet data plane for burrow. It frames IP
// packets over a byte stream (the tunnel.Conn does not preserve message
// boundaries), demultiplexes server-side packets to clients by destination
// address (IPv4 and IPv6), and runs the client-side forwarder.
// It is stdlib-only and never imports
// the `tun`, `tunnel`, `auth`, or `daemon` packages: both transports are plain
// io.ReadWriter values, so every test runs on net.Pipe and in-memory fakes.
package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// MaxPacket is the maximum framed payload the codec accepts: 65535 bytes, the
// IPv4 total-length ceiling and the ceiling of the 2-byte length prefix.
const MaxPacket = 65535

// framePrefixLen is the width, in bytes, of the length prefix on the wire.
const framePrefixLen = 2

// ErrProtocol is returned by ReadPacket when the peer declares a zero-length
// frame or a short read desynchronizes the stream; after a zero-length frame
// the stream is unusable and the session ends.
var ErrProtocol = errors.New("packet: protocol violation")

// ErrEmpty is returned by WritePacket for a zero-length packet.
var ErrEmpty = errors.New("packet: empty packet")

// ErrTooLarge is returned by WritePacket when the packet exceeds the configured
// MTU or MaxPacket. An oversized packet is dropped, never fragmented.
var ErrTooLarge = errors.New("packet: packet too large")

// Stream is a packet-framing codec over a single io.ReadWriter. Each packet is
// framed with a 2-byte big-endian length field (1..65535) followed by the raw
// payload, written as a single Write so a tunnel.Conn frames it as one frame and
// the read side consumes the prefix. The zero value is ready for use via NewStream.
type Stream struct {
	// mu serializes Writes so two packets are never interleaved on the wire.
	mu sync.Mutex
	rw io.ReadWriter
	// mtu is the max WritePacket size; 0 means unlimited. Readers never take
	// mu (ReadPacket must not block behind a blocked write), so it is an
	// atomic; writers store it under mu.
	mtu atomic.Int32
	// sent, recv and dropped count framed packets. They are typed atomics so
	// concurrent pumps can read them without the write lock, and so 64-bit
	// atomic access stays safe on 32-bit builds (raw int64 fields at
	// unaligned offsets panic under sync/atomic on 386/ARM; the align64
	// guarantee for types containing atomic.Int64 lives in go.mod's go 1.19+
	// directive).
	sent    atomic.Int64
	recv    atomic.Int64
	dropped atomic.Int64
}

// NewStream wraps rw as a packet stream.
func NewStream(rw io.ReadWriter) *Stream {
	return &Stream{rw: rw}
}

// SetMTU sets the maximum packet size WritePacket will frame. n in 1..MaxPacket
// caps writes; n == 0 disables the cap. Values outside that range are clamped.
func (s *Stream) SetMTU(n int) {
	if n < 0 {
		n = 0
	}
	if n > MaxPacket {
		n = MaxPacket
	}
	s.mu.Lock()
	s.mtu.Store(int32(n))
	s.mu.Unlock()
}

// MTU reports the currently configured packet cap (0 = unlimited).
func (s *Stream) MTU() int {
	return int(s.mtu.Load())
}

// Stats returns the number of packets written, read and dropped by the stream.
func (s *Stream) Stats() (sent, recv, dropped int64) {
	return s.sent.Load(), s.recv.Load(), s.dropped.Load()
}

// Close closes the stream's underlying writer if it is an io.Closer, unblocking
// any pending ReadPacket. It is a no-op when rw is not a Closer.
//
// Interruptibility requirement: the server's teardown (Server.Close,
// ServerSession.Detach) unblocks a session's pumps by closing their stream and
// then JOINS them. If rw is not an io.Closer — and its reads are not otherwise
// interruptible (a deadline, an external close) — a pump parked in ReadPacket
// never returns and the join blocks forever, taking Server.Close with it. A
// transport handed to a long-lived Server must therefore be an io.Closer; the
// CLI's own pipes are (the TUN device and net.Conn both close their blocked
// reads).
func (s *Stream) Close() error {
	if c, ok := s.rw.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// WritePacket frames pkt and writes it in a single Write. It returns ErrEmpty
// for a zero-length packet, ErrTooLarge if pkt exceeds the MTU or MaxPacket (with
// no partial frame emitted), or an I/O error from the underlying writer.
func (s *Stream) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return ErrEmpty
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if mtu := int(s.mtu.Load()); mtu > 0 && len(pkt) > mtu {
		s.dropped.Add(1)
		return fmt.Errorf("%w: %d > mtu %d", ErrTooLarge, len(pkt), mtu)
	}
	if len(pkt) > MaxPacket {
		s.dropped.Add(1)
		return fmt.Errorf("%w: %d > %d", ErrTooLarge, len(pkt), MaxPacket)
	}
	frame := make([]byte, framePrefixLen+len(pkt))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(pkt)))
	copy(frame[framePrefixLen:], pkt)
	if _, err := s.rw.Write(frame); err != nil {
		return err
	}
	s.sent.Add(1)
	return nil
}

// ReadPacket reads one framed packet into buf, returning at most len(buf) bytes.
// It returns io.EOF when the peer ends the stream cleanly — at a frame boundary,
// with nothing promised — ErrProtocol on a zero-length declared frame or a
// partial frame, and I/O errors otherwise. A stream that ends between a frame's
// length prefix and its last byte is a partial frame, not a clean end: the
// error's chain carries io.ErrUnexpectedEOF, never io.EOF.
func (s *Stream) ReadPacket(buf []byte) ([]byte, error) {
	var prefix [framePrefixLen]byte
	if _, err := io.ReadFull(s.rw, prefix[:]); err != nil {
		// A clean EOF (peer closed with no bytes to read) ends the stream; a
		// partial prefix is a truncated frame and treated as protocol error.
		// The cause rides the error chain with %w — text unchanged — so
		// callers can classify with errors.Is (tunnel.ErrTruncated,
		// tunnel.ErrTransportClosed) instead of matching strings.
		if err == io.EOF {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("%w: length prefix: %w", ErrProtocol, err)
	}
	length := int(binary.BigEndian.Uint16(prefix[:]))
	if length == 0 {
		// Zero-length frame: the stream is then unusable.
		return nil, ErrProtocol
	}
	// Cap the declared length at the negotiated MTU plus framing slack so a
	// peer cannot force an unbounded payload allocation on the read side.
	// A declared frame over the cap is a protocol error and retires the
	// session through the existing protocol-error path. When no MTU was
	// configured, MaxPacket remains the ceiling.
	maxPayload := MaxPacket
	if mtu := int(s.mtu.Load()); mtu > 0 {
		maxPayload = mtu + framePrefixLen
	}
	if length > maxPayload {
		return nil, fmt.Errorf("%w: declared %d exceeds cap %d", ErrProtocol, length, maxPayload)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(s.rw, payload); err != nil {
		// The prefix already declared this frame's length, so a stream that
		// ends exactly here did not end cleanly: it ended mid-frame, with bytes
		// of a promised packet missing. io.EOF at this point therefore becomes
		// io.ErrUnexpectedEOF — the one truth a session owner can act on. Left
		// as io.EOF it rode the error chain into the session's end record,
		// which reads io.EOF as "peer closed politely", and a truncated frame
		// was reported as a clean session end with no reason at all.
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("%w: payload: %w", ErrProtocol, err)
	}
	n := copy(buf, payload)
	s.recv.Add(1)
	return buf[:n], nil
}
