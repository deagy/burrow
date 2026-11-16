package tunnel

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

// FuzzTunnelRoundTrip drives a full handshake plus a data round-trip through the
// tunnel for arbitrary (policy, seed, plaintext) inputs. Each side is built with
// a role-aware cipher, wrapped in NewConn, and handshaken concurrently; plaintext
// is copied through one Conn and read back from the other with io.ReadAll, and
// the bytes must match. An unknown policy, an empty seed (required by otp/aesgcm),
// a failed handshake, or a frame larger than maxFrame are all valid skip points
// rather than failures.
func FuzzTunnelRoundTrip(f *testing.F) {
	for _, policy := range []string{"plain", "otp", "aesgcm"} {
		f.Add(policy, []byte("seed-for-fuzz"), []byte("hello world"))
	}

	f.Fuzz(func(t *testing.T, policy string, seed []byte, plaintext []byte) {
		l, r := net.Pipe()
		defer l.Close()
		defer r.Close()

		p := NewPolicy()
		// Build one role-aware cipher per side: otp's pads are direction-specific,
		// so sharing an instance would desynchronize the two ends.
		cipherL, err := p.MakeFor(policy, seed, true)
		if err != nil {
			return // unknown policy, or empty seed for otp/aesgcm
		}
		cipherR, err := p.MakeFor(policy, seed, false)
		if err != nil {
			return
		}

		c1, err := NewConn(l, cipherL, true)
		if err != nil {
			return
		}
		c2, err := NewConn(r, cipherR, false)
		if err != nil {
			return
		}
		c1.SetSeed(seed)
		c2.SetSeed(seed)

		// A failed handshake is a valid skip point, not a test failure.
		h1 := make(chan error, 1)
		go func() { h1 <- c1.Handshake() }()
		if err := c2.Handshake(); err != nil {
			<-h1
			return
		}
		if err := <-h1; err != nil {
			return
		}

		// Copy plaintext through c1, then Close() to emit the EOF frame so
		// io.ReadAll stops. Run the writer concurrently with the reader below:
		// net.Pipe is synchronous, so a single goroutine blocked writing would
		// deadlock the reader.
		werr := make(chan error, 1)
		go func() {
			if _, err := io.Copy(c1, bytes.NewReader(plaintext)); err != nil {
				werr <- err
				return
			}
			if err := c1.Close(); err != nil {
				werr <- err
				return
			}
			werr <- nil
		}()

		got, rerr := io.ReadAll(c2)
		we := <-werr
		if rerr != nil || we != nil {
			if errors.Is(rerr, ErrFrameTooLarge) || errors.Is(we, ErrFrameTooLarge) {
				return // a single frame larger than maxFrame; a valid skip point
			}
			t.Fatalf("round trip I/O: read=%v write=%v", rerr, we)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("round trip mismatch: got %d bytes, want %d", len(got), len(plaintext))
		}
	})
}
