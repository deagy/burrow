package runner

import (
	"io"
	"testing"
)

// fakeKeeperDevice records the two halves of a split teardown: StopIO (the
// keeper — the pump wake and descriptor close, link kept alive) and Close
// (the destroy). A device that implements ioStoppable is the real *tun.Device
// shape; StopIO keeps the link for --down-cmd.
type fakeKeeperDevice struct {
	named   string
	stopped bool
	closed  bool
}

func (d *fakeKeeperDevice) Read([]byte) (int, error)    { return 0, io.EOF }
func (d *fakeKeeperDevice) Write(p []byte) (int, error) { return len(p), nil }
func (d *fakeKeeperDevice) Close() error                { d.closed = true; return nil }
func (d *fakeKeeperDevice) StopIO() error               { d.stopped = true; return nil }
func (d *fakeKeeperDevice) Name() string                { return d.named }

// fakePlainDevice has no StopIO — the seam must treat it as the single-shot
// destroy it is, the pre-split behavior for fakes.
type fakePlainDevice struct {
	named  string
	closed bool
}

func (d *fakePlainDevice) Read([]byte) (int, error)    { return 0, io.EOF }
func (d *fakePlainDevice) Write(p []byte) (int, error) { return len(p), nil }
func (d *fakePlainDevice) Close() error                { d.closed = true; return nil }
func (d *fakePlainDevice) Name() string                { return d.named }

// TestIoStopCloserKeeperSeam exercises Close through the IoStopCloser seam
// (L12): with a stoppable device, Close lands on StopIO and the link survives
// the teardown — the link is released only by the raw Close the teardown
// performs after the hook. Without StopIO the seam falls back to the single-
// shot Close that destroys the device outright.
func TestIoStopCloserKeeperSeam(t *testing.T) {
	t.Run("stoppable device: StopIO, link survives, raw Close releases it", func(t *testing.T) {
		dev := &fakeKeeperDevice{named: "fake0"}
		c := IoStopCloser{TunDevice: dev}
		if err := c.Close(); err != nil {
			t.Fatalf("close through the seam: %v", err)
		}
		if !dev.stopped {
			t.Error("Close through the seam did not reach StopIO — the keeper wake is skipped")
		}
		if dev.closed {
			t.Error("the seam destroyed the link — StopIO/Close must stay a split")
		}
		// The teardown runs --down-cmd against the still-live interface and
		// then closes the device; the link is released only by the raw Close.
		if err := dev.Close(); err != nil {
			t.Fatalf("raw Close after the seam: %v", err)
		}
		if !dev.closed {
			t.Error("the raw Close did not release the link")
		}
	})

	t.Run("non-stoppable device: seam falls back to the single-shot Close", func(t *testing.T) {
		dev := &fakePlainDevice{named: "fake1"}
		c := IoStopCloser{TunDevice: dev}
		if err := c.Close(); err != nil {
			t.Fatalf("close through the seam: %v", err)
		}
		if !dev.closed {
			t.Error("Close through the seam did not destroy a device without StopIO")
		}
	})
}
