package tunnel

import (
	"errors"
	"fmt"
	"io"
)

// chunkWriter splits an input stream into frames of at most n plaintext bytes
// each, so a large stdin does not produce a single maxFrame Conn.Write. Each
// call to the wrapped writer (a *Conn) is exactly one frame, so framing stays
// intact: a chunked write round-trips byte-for-byte against an unbounded one.
type chunkWriter struct {
	w         io.Writer
	n         int
	buf       []byte
	delivered int64
}

// Write buffers p and writes one frame per n-byte fill. It returns len(p) on
// success so io.Copy's byte accounting stays correct; on an error or short write
// it returns the bytes from p that were actually delivered. The delivered field
// tracks total bytes accepted by the wrapped writer, including bytes that were
// buffered by an earlier call.
func (c *chunkWriter) Write(p []byte) (int, error) {
	if c.w == nil {
		return 0, errors.New("tunnel: wrapped writer must not be nil")
	}
	if c.n <= 0 {
		return 0, fmt.Errorf("tunnel: chunk size must be positive, got %d", c.n)
	}
	start := 0
	// Flush full n-byte frames as they accumulate; the trailing remainder is
	// buffered for the next Write or for Flush.
	for len(p)-start >= c.n-len(c.buf) {
		space := c.n - len(c.buf)
		oldPending := len(c.buf)
		end := start + space
		c.buf = append(c.buf, p[start:end]...)
		frameLen := len(c.buf)
		n, err := c.w.Write(c.buf)
		if n > 0 {
			c.delivered += int64(n)
		}
		// Bytes from p delivered by this frame, excluding bytes that were
		// already buffered and consumed by an earlier Write call.
		newDelivered := n - oldPending
		if newDelivered < 0 {
			newDelivered = 0
		}
		if newDelivered > space {
			newDelivered = space
		}
		if err != nil {
			// Clear the retained frame so ForwardChunked's Flush does not
			// re-send bytes that already failed.
			c.buf = c.buf[:0]
			return start + newDelivered, err
		}
		if n != frameLen {
			// A writer that reports success but consumed fewer bytes loses data.
			// Treat the short write as an error rather than reporting success.
			c.buf = c.buf[:0]
			return start + newDelivered, io.ErrShortWrite
		}
		start = end
		c.buf = c.buf[:0]
	}
	c.buf = append(c.buf, p[start:]...)
	return len(p), nil
}

// Flush writes any buffered bytes as a final, possibly shorter, frame.
func (c *chunkWriter) Flush() error {
	if c.w == nil {
		return errors.New("tunnel: wrapped writer must not be nil")
	}
	if len(c.buf) == 0 {
		return nil
	}
	frameLen := len(c.buf)
	n, err := c.w.Write(c.buf)
	if n > 0 {
		c.delivered += int64(n)
	}
	c.buf = c.buf[:0]
	if err != nil {
		return err
	}
	if n != frameLen {
		return io.ErrShortWrite
	}
	return nil
}

// ForwardChunked copies src to dst, framing plaintext in chunks of at most mtu
// bytes when mtu > 0 (via chunkWriter), otherwise an unbounded copy. It always
// flushes a trailing partial frame before returning. For the framed path it
// returns the bytes actually accepted by dst, not io.Copy's consumed count, so
// a short write or short Flush is not overcounted.
func ForwardChunked(dst io.Writer, src io.Reader, mtu int) (int64, error) {
	if dst == nil {
		return 0, errors.New("tunnel: destination writer must not be nil")
	}
	if src == nil {
		return 0, errors.New("tunnel: source reader must not be nil")
	}
	if mtu < 0 {
		return 0, fmt.Errorf("tunnel: mtu must be non-negative, got %d", mtu)
	}
	if mtu > MaxFrame {
		return 0, fmt.Errorf("tunnel: mtu %d exceeds MaxFrame %d", mtu, MaxFrame)
	}
	if mtu > 0 {
		cw := &chunkWriter{w: dst, n: mtu}
		_, err := io.Copy(cw, src)
		ferr := cw.Flush()
		if err == nil {
			err = ferr
		} else if ferr != nil {
			err = errors.Join(err, ferr)
		}
		return cw.delivered, err
	}
	return io.Copy(dst, src)
}
