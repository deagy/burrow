//go:build unix

package tunnel

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
)

// kernelAbortRW passes traffic through until arm is called, then every Read
// fails with the armed error: the shape of the kernel aborting a live socket
// under a session that is still reading.
type kernelAbortRW struct {
	rw    io.ReadWriter
	mu    sync.Mutex
	abort error
}

func (k *kernelAbortRW) Read(p []byte) (int, error) {
	k.mu.Lock()
	err := k.abort
	k.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return k.rw.Read(p)
}

func (k *kernelAbortRW) Write(p []byte) (int, error) { return k.rw.Write(p) }

func (k *kernelAbortRW) arm(err error) {
	k.mu.Lock()
	k.abort = err
	k.mu.Unlock()
}

// TestKernelAbortErrnosEndTheSession is the read-path errno table: a kernel that
// gives up on the socket — retransmissions exhausted (ETIMEDOUT, which is how a
// silently dead peer host reads with no keepalive answer), no route to the peer
// (EHOSTUNREACH, ENETUNREACH), a pipe whose reader is gone (EPIPE), a reset —
// ends the session as a truncation carrying that errno as its cause, so the
// close line names which of them happened. A stall is not a death: this
// process's own read deadline (os.ErrDeadlineExceeded, a value of its own, not
// syscall.ETIMEDOUT) and a transient EAGAIN pass through untouched, because the
// liveness timeout every idle session rides must never become terminal.
func TestKernelAbortErrnosEndTheSession(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		terminal bool
	}{
		{name: "ECONNRESET", err: syscall.ECONNRESET, terminal: true},
		{name: "ETIMEDOUT", err: syscall.ETIMEDOUT, terminal: true},
		{name: "EHOSTUNREACH", err: syscall.EHOSTUNREACH, terminal: true},
		{name: "ENETUNREACH", err: syscall.ENETUNREACH, terminal: true},
		{name: "EPIPE", err: syscall.EPIPE, terminal: true},
		{name: "read deadline is a stall", err: os.ErrDeadlineExceeded, terminal: false},
		{name: "EAGAIN is a stall", err: syscall.EAGAIN, terminal: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, r := net.Pipe()
			t.Cleanup(func() {
				_ = l.Close()
				_ = r.Close()
			})
			gate := &kernelAbortRW{rw: l}
			p := NewPolicy()
			seed := []byte("kernel-abort-suite-seed")
			cipherL, err := p.MakeFor("plain", seed, true)
			if err != nil {
				t.Fatalf("Make client: %v", err)
			}
			cipherR, err := p.MakeFor("plain", seed, false)
			if err != nil {
				t.Fatalf("Make server: %v", err)
			}
			c1, err := NewConn(gate, cipherL, true)
			if err != nil {
				t.Fatalf("NewConn client: %v", err)
			}
			c1.SetSeed(seed)
			c2, err := NewConn(r, cipherR, false)
			if err != nil {
				t.Fatalf("NewConn server: %v", err)
			}
			c2.SetSeed(seed)
			handshake(t, c1, c2)

			gate.arm(tc.err)
			_, err = c1.Read(make([]byte, 16))
			if err == nil {
				t.Fatal("Read returned nil after the transport reported a condition")
			}
			if tc.terminal {
				if !errors.Is(err, ErrTruncated) {
					t.Errorf("Read = %v, want ErrTruncated: a kernel abort is the peer's "+
						"death, not a stream that can be read again", err)
				}
				if !errors.Is(err, tc.err) {
					t.Errorf("Read = %v, want %v kept as the cause so the reason is specific", err, tc.err)
				}
				return
			}
			if errors.Is(err, ErrTruncated) {
				t.Errorf("Read = %v, want the stall to pass through untouched: turning a "+
					"deadline into a truncation ends every idle session", err)
			}
			if !errors.Is(err, tc.err) {
				t.Errorf("Read = %v, want %v unchanged", err, tc.err)
			}
		})
	}
}
