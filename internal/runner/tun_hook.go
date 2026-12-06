package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/tun"
)

// tunDevice is the TUN surface the CLI needs; tests inject a fake.
type TunDevice interface {
	io.ReadWriteCloser
	Name() string
}

// openTun opens the named TUN device. Tests replace it with a fake device.
var OpenTun = func(name string) (TunDevice, error) {
	d, err := tun.Open(name)
	if err != nil {
		return nil, err
	}
	return d, nil
}

// validateTun checks the packet-plane flags that do not depend on other
// flags. Empty hook strings are treated as unset. auth reports whether the
// side runs an authenticated session (the packet plane always needs
// one; the old --handshake gate is gone).
func ValidateTun(mode string, tf *conf.Tun, daemon bool, clientKeyFile string, auth bool) error {
	if tf.Name == "" {
		if tf.UpCmd != "" {
			return fmt.Errorf("burrow: --up-cmd requires --tun")
		}
		if tf.DownCmd != "" {
			return fmt.Errorf("burrow: --down-cmd requires --tun")
		}
		if tf.QueueSet {
			return fmt.Errorf("burrow: --tun-queue requires --tun")
		}
		return nil
	}
	if mode == "dial" && !auth {
		return fmt.Errorf("burrow: --tun requires --client-id and --identity-file")
	}
	if len(tf.Name) > 15 || !tunNameRE.MatchString(tf.Name) {
		return fmt.Errorf("burrow: --tun %q must be 1..15 bytes of [a-zA-Z0-9._-]", tf.Name)
	}
	if mode == "serve" {
		if !daemon {
			return fmt.Errorf("burrow: --tun requires --daemon")
		}
		if clientKeyFile == "" {
			return fmt.Errorf("burrow: --tun requires --client-key-file")
		}
		if tf.Queue < 16 || tf.Queue > 4096 {
			return fmt.Errorf("burrow: --tun-queue must be 16..4096, got %d", tf.Queue)
		}
	}
	return nil
}

// openTunDevice opens the device with an operator-facing error message.
func OpenTunDevice(name string) (TunDevice, error) {
	dev, err := OpenTun(name)
	if err != nil {
		return nil, fmt.Errorf("burrow: open TUN device %q failed (needs /dev/net/tun and CAP_NET_ADMIN): %w", name, err)
	}
	return dev, nil
}

// ioStoppable is implemented by devices whose Close splits into two steps:
// StopIO wakes the packet pumps (a later Read/Write returns the closed-device
// error exactly as after Close) while the network interface itself survives
// until Close destroys it. The real *tun.Device has it; test fakes need not.
type ioStoppable interface {
	StopIO() error
}

// ioStopCloser adapts a tunDevice for packet.ForwardClient so the close it
// performs at pump end stops packet I/O without destroying the interface:
// USAGE documents --down-cmd as running before the client closes the TUN,
// and the session teardown now honors that — the link is deleted only when
// the teardown closes the wrapped device. A device without
// StopIO (a fake) keeps its single-shot Close, which remains the destroy.
type IoStopCloser struct {
	TunDevice
}

func (w IoStopCloser) Close() error {
	if s, ok := w.TunDevice.(ioStoppable); ok {
		return s.StopIO()
	}
	return w.TunDevice.Close()
}

// endRW wraps a stream and closes done the first time a Read fails, which is
// how a session learns that its packet stream ended. It also remembers that
// first error so the session close line can classify the end (truncation vs
// clean end vs a force-close during eviction).
type endRW struct {
	rw   io.ReadWriter
	done chan struct{}
	once sync.Once

	errMu   sync.Mutex
	readErr error
}

func newEndRW(rw io.ReadWriter) *endRW {
	return &endRW{rw: rw, done: make(chan struct{})}
}

func (e *endRW) Read(p []byte) (int, error) {
	n, err := e.rw.Read(p)
	if err != nil {
		e.once.Do(func() {
			e.errMu.Lock()
			e.readErr = err
			e.errMu.Unlock()
			close(e.done)
		})
	}
	return n, err
}

// ReadErr reports the first failed Read, nil while the stream is healthy.
func (e *endRW) ReadErr() error {
	e.errMu.Lock()
	defer e.errMu.Unlock()
	return e.readErr
}

func (e *endRW) Write(p []byte) (int, error) { return e.rw.Write(p) }

func (e *endRW) Close() error {
	if c, ok := e.rw.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// hookTimeout bounds every operator hook command.
const hookTimeout = 30 * time.Second

// runHook runs cmd via /bin/sh -c with BURROW_TUN_NAME set. stdout and stderr
// go to os.Stderr. One log line per hook is written to logw.
func RunHook(logw io.Writer, hook, cmd, tunName string) error {
	return runHookTimeout(logw, hook, cmd, tunName, hookTimeout)
}

func runHookTimeout(logw io.Writer, hook, cmd, tunName string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	c.Env = append(os.Environ(), "BURROW_TUN_NAME="+tunName)
	// Hook output goes to the daemon's writer (the locked writer in the daemon
	// path), never raw os.Stderr, so it cannot interleave with other log lines
	// out from under the lock.
	c.Stdout = logw
	c.Stderr = logw
	// Run the hook in its own process group so a timeout can kill the whole
	// tree, not just the direct /bin/sh child. Without this, a hook that forks
	// leaves its children orphaned and alive after the timeout. The
	// platform pair hookproc_unix/hookproc_other supplies the behavior where
	// process groups exist and a kill-direct-child fallback where they don't;
	// on unix the bytes of behavior are unchanged.
	c.SysProcAttr = hookSysProcAttr()
	// On timeout, SIGKILL the entire group (negative pid). The default Cancel
	// only signals the direct child, which a trapped-TERM shell ignores and
	// whose forked children would survive.
	c.Cancel = func() error { return killHookGroup(c) }
	c.WaitDelay = time.Second
	start := time.Now()
	err := c.Run()
	code := 0
	if err != nil {
		code = -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
	}
	// exit=-1 alone conflates a timeout kill with a signal death or an
	// unresolvable exit; a hook whose own deadline fired appends
	// reason=timeout at line end (the pinned default form, including every
	// non-timeout failure, stays byte-identical).
	line := fmt.Sprintf("hook=%s tun=%s exit=%d duration=%s", hook, tunName, code, time.Since(start).Round(time.Millisecond))
	if err != nil && ctx.Err() != nil {
		line += " reason=timeout"
	}
	_, _ = fmt.Fprintln(logw, line)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s hook timed out after %s", hook, timeout)
		}
		return fmt.Errorf("%s hook failed: %w", hook, err)
	}
	return nil
}
