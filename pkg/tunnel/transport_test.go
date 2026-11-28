package tunnel

import (
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// TestListenDialUnix exercises ListenUnix/DialUnix over a real unix socket:
// the client writes a payload, the server reads it back in full.
func TestListenDialUnix(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "t.sock")

	seed := []byte("unix-seed-value")
	payload := []byte("over a unix socket")

	done := make(chan error, 2)

	// Server: ListenUnix accepts one connection, handshakes, reads all input.
	go func() {
		c, err := ListenUnix(sock, "plain", seed)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = c.Close() }()
		if err := c.Handshake(); err != nil {
			done <- err
			return
		}
		_, err = io.ReadAll(c)
		done <- err
	}()

	// Give the serve side time to create the socket file before the client
	// dials, avoiding a connect: ENOENT race.
	time.Sleep(50 * time.Millisecond)

	// Client: DialUnix connects, handshakes, writes the payload, half-closes.
	go func() {
		c, err := DialUnix(sock, "plain", seed)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = c.Close() }()
		if err := c.Handshake(); err != nil {
			done <- err
			return
		}
		if _, err := c.Write(payload); err != nil {
			done <- err
			return
		}
		_ = c.CloseWrite()
		done <- nil
	}()

	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("unix side %d: %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("unix side %d timed out", i)
		}
	}
}

// TestListenDialTCP ensures the tcp Listen/Dial pair still works over real TCP.
func TestListenDialTCP(t *testing.T) {
	// Retry the bind: :0 can occasionally hand back a port still in TIME_WAIT.
	var (
		ln  net.Listener
		err error
	)
	for i := 0; i < 5; i++ {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()

	seed := []byte("tcp-seed-value")
	payload := []byte("over tcp")
	done := make(chan error, 2)

	// Server: accept from the shared listener, build a Conn, handshake, read.
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		c, err := newConnFromNet(nc, "plain", seed, false)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = c.Close() }()
		if err := c.Handshake(); err != nil {
			done <- err
			return
		}
		_, err = io.ReadAll(c)
		done <- err
	}()

	time.Sleep(20 * time.Millisecond)

	// Client: Dial connects to the shared listener, handshake, write, half-close.
	go func() {
		c, err := Dial(ln.Addr().String(), "plain", seed)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = c.Close() }()
		if err := c.Handshake(); err != nil {
			done <- err
			return
		}
		if _, err := c.Write(payload); err != nil {
			done <- err
			return
		}
		_ = c.CloseWrite()
		done <- nil
	}()

	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("tcp side %d: %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("tcp side %d timed out", i)
		}
	}
}
