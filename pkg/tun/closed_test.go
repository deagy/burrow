package tun

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

// TestClosedDeviceErrorIsLocalInterrupt pins what a closed device reports. The
// error must name os.ErrClosed, because "this process already closed the
// device" is a LOCAL INTERRUPT: the session classifier that decides the exit
// code attributes a chain carrying os.ErrClosed to its own teardown and exits
// 0, while an unattributable text is a failure and exits non-zero. Before the
// cause was carried, a signal landing while a pump was parked in Read produced
// a non-zero exit for a session the operator stopped on purpose. The message
// keeps its original leading text so an operator reading a log sees the same
// words as before, with the cause appended.
func TestClosedDeviceErrorIsLocalInterrupt(t *testing.T) {
	// keeper -1 so closing this never-opened handle cannot touch a real
	// descriptor number.
	d := &Device{name: "burrowtest0", keeper: -1}
	_ = d.Close() // an unprivileged link delete may fail; the closed state is the point

	for _, op := range []struct {
		name string
		call func() (int, error)
	}{
		{"Read", func() (int, error) { return d.Read(make([]byte, 64)) }},
		{"Write", func() (int, error) { return d.Write([]byte{0x45, 0x00}) }},
	} {
		_, err := op.call()
		if err == nil {
			t.Fatalf("%s after Close = nil, want the closed-device error", op.name)
		}
		if !errors.Is(err, os.ErrClosed) {
			t.Errorf("%s after Close = %v, want os.ErrClosed in its chain so a session "+
				"owner can tell our own close from a device the kernel killed", op.name, err)
		}
		if !strings.HasPrefix(err.Error(), "tun: device closed") {
			t.Errorf("%s after Close = %q, want the message to keep its leading text", op.name, err)
		}
		// And it must not be mistaken for a kernel device death, which is a
		// plane failure and a non-zero exit.
		if errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.EIO) || errors.Is(err, syscall.ENETDOWN) {
			t.Errorf("%s after Close = %v reads as a kernel device-death class", op.name, err)
		}
	}
}
