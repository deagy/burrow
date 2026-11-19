//go:build !linux

package tun

import (
	"fmt"
	"runtime"
)

// open returns a Device whose Read/Write/Close are no-ops, paired with an error
// wrapping ErrUnsupported that names the OS. Open surfaces the error so callers get
// a clear "TUN not supported on X" at startup.
func open(name string) (*Device, error) {
	return &Device{}, fmt.Errorf(
		"tun: %s: %w", runtime.GOOS, ErrUnsupported,
	)
}

// Read implements io.Reader with a best-effort stub for non-Linux platforms.
func (d *Device) Read(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, errClosed()
	}
	return len(p), nil
}

// Write implements io.Writer with a best-effort stub for non-Linux platforms.
func (d *Device) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, errClosed()
	}
	return len(p), nil
}

// Close implements io.Closer with a best-effort stub for non-Linux platforms.
func (d *Device) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	return nil
}

// StopIO mirrors Close for the non-Linux stub: there is no kernel link to
// keep, so waking the pumps and destroying the device are the same no-op.
func (d *Device) StopIO() error {
	return d.Close()
}
