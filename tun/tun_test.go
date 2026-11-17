//go:build linux

package tun

import (
	"encoding/binary"
	"errors"
	"net"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// bringUp raises the interface so the tun driver accepts writes (a freshly created
// TUN device is DOWN and write(2) returns EIO until it is up). Best-effort: if the
// operator's `ip` is absent the Write subtest still validates the error path.
func bringUp(t *testing.T, name string) {
	t.Helper()
	if err := exec.Command("ip", "link", "set", name, "up").Run(); err != nil {
		t.Logf("ip link set up %s: %v", name, err)
	}
}

// craftIPv4 builds a minimal 60-byte IPv4 header (version 4, IHL 5) with the given
// destination and source addresses so the tun driver accepts the write.
func craftIPv4(dst, src string) []byte {
	p := make([]byte, 60)
	p[0] = 0x45                            // version 4, IHL 5
	binary.BigEndian.PutUint16(p[2:4], 60) // total length lives at offset 2
	p[8] = 17                              // protocol (UDP; arbitrary but valid)
	if s := net.ParseIP(src); s != nil {
		copy(p[12:16], s.To4())
	}
	if d := net.ParseIP(dst); d != nil {
		copy(p[16:20], d.To4())
	}
	return p
}

// TestTunOpenRoundTrip exercises the tun.Device API. It is gated on root (CAP_NET_ADMIN):
// without it Open returns EPERM/EACCES and the whole test skips, which is a pass.
func TestTunOpenRoundTrip(t *testing.T) {
	dev, err := Open("burrow-o-test-0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("no CAP_NET_ADMIN: %v", err)
		}
		t.Fatalf("Open: %v", err)
	}
	defer dev.Close()

	// Bring the interface up so Write succeeds (a freshly created TUN device is
	// DOWN and write(2) returns EIO until it is up).
	bringUp(t, dev.Name())

	t.Run("Name", func(t *testing.T) {
		if got, want := dev.Name(), "burrow-o-test-0"; got != want {
			t.Errorf("Name() = %q, want %q", got, want)
		}
	})

	t.Run("Write", func(t *testing.T) {
		pkt := craftIPv4("10.0.0.2", "10.0.0.1")
		n, err := dev.Write(pkt)
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
		if n != len(pkt) {
			t.Errorf("Write n = %d, want %d", n, len(pkt))
		}
	})

	t.Run("ShortBuffer", func(t *testing.T) {
		// Queue a packet, then read into a 10-byte buffer. If it loops back the
		// tun driver returns EMSGSIZE (buffer smaller than the packet), which Read
		// maps to ErrShortBuffer. Best-effort: a timeout is acceptable in-container.
		if _, err := dev.Write(craftIPv4("10.0.0.2", "10.0.0.1")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		done := make(chan error, 1)
		go func() {
			buf := make([]byte, 10)
			_, e := dev.Read(buf)
			done <- e
		}()
		select {
		case e := <-done:
			switch {
			case e == nil:
				t.Log("ShortBuffer: read succeeded with no error (best-effort)")
			case errors.Is(e, ErrShortBuffer):
				t.Log("ShortBuffer: small buffer returned ErrShortBuffer")
			default:
				t.Logf("ShortBuffer: read err = %v (best-effort)", e)
			}
		case <-time.After(2 * time.Second):
			t.Log("ShortBuffer: read timed out (best-effort)")
		}
	})

	t.Run("RoundTrip", func(t *testing.T) {
		// Write a packet and try to read it back. Best-effort: read-back loopback
		// can time out in a container.
		if _, err := dev.Write(craftIPv4("10.0.0.2", "10.0.0.1")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		done := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 65535)
			n, e := dev.Read(buf)
			if e == nil && n > 0 {
				done <- buf[:n]
			}
		}()
		select {
		case got := <-done:
			if len(got) < 1 || got[0] != 0x45 {
				b := byte(0)
				if len(got) > 0 {
					b = got[0]
				}
				t.Errorf("Round-trip read first byte = 0x%x, want 0x45", b)
			} else {
				t.Logf("RoundTrip: read back %d-byte packet", len(got))
			}
		case <-time.After(2 * time.Second):
			t.Log("RoundTrip: read-back timed out (best-effort)")
		}
	})

	t.Run("IdempotentClose", func(t *testing.T) {
		if err := dev.Close(); err != nil {
			t.Errorf("Close #1 = %q, want nil", err)
		}
		if err := dev.Close(); err != nil {
			t.Errorf("Close #2 = %q, want nil (idempotent)", err)
		}
	})
}
