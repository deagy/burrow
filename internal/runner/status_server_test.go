package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// flakyListener wraps a real listener and fails the first n Accepts with a
// non-fatal error, then delegates.
type flakyListener struct {
	net.Listener
	mu      sync.Mutex
	fail    int
	failErr error
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail > 0 {
		l.fail--
		return nil, l.failErr
	}
	return l.Listener.Accept()
}

func TestAcceptLoopLogsAndRetries(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/status.sock"
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	defer func() { _ = ln.Close(); _ = os.Remove(path) }()

	var mu sync.Mutex
	var lines []string
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}

	fl := &flakyListener{Listener: ln, fail: 1, failErr: errors.New("boom: simulated accept failure")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	snapshot := func() StatusSnapshot {
		return StatusSnapshot{Version: 1}
	}
	go func() {
		defer close(done)
		acceptLoop(ctx, fl, snapshot, logf)
	}()

	// Dial; the first accept fails, the loop logs once and retries; the real
	// accept then serves the connection.
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read after retry: %v", err)
	}
	if !strings.Contains(string(buf[:n]), "status") && n == 0 {
		t.Fatal("empty status read")
	}
	_ = conn.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 1 {
		t.Fatalf("want exactly 1 logged line, got %d: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "state=status-accept") || !strings.Contains(lines[0], "reason=") {
		t.Fatalf("unexpected log line: %q", lines[0])
	}
	cancel()
	_ = ln.Close()
	<-done
}

func TestAcceptLoopShutdownExitsSilently(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/status.sock"
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	defer func() { _ = ln.Close(); _ = os.Remove(path) }()

	var mu sync.Mutex
	var lines []string
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}

	ctx, cancel := context.WithCancel(context.Background())
	snapshot := func() StatusSnapshot { return StatusSnapshot{Version: 1} }
	done := make(chan struct{})
	go func() {
		defer close(done)
		acceptLoop(ctx, ln, snapshot, logf)
	}()
	cancel()
	// also close directly in case ctx path races
	_ = ln.Close()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 0 {
		t.Fatalf("shutdown path must be silent, got %v", lines)
	}
}
