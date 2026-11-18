package main

// halfclose_test.go holds the Phase U close-semantics proofs: the AC-U1
// half-closed stdio transfer, and the U1/U2 line-end append helpers. Ports
// come from the Phase U range 20700-20799 (phaseUAddr, following the
// phasePAddr/phaseTAddr allocation pattern).

import (
	"bytes"
	"context"
	"fmt"
	"github.com/deagy/burrow/tunnel"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// phaseUAddr reserves a port from the Phase U range 20700-20799.
var phaseUPort int32

func phaseUAddr(t *testing.T) string {
	t.Helper()
	for i := 0; i < 100; i++ {
		port := 20700 + int(atomic.AddInt32(&phaseUPort, 1)%100)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		ln.Close()
		time.Sleep(20 * time.Millisecond)
		return addr
	}
	t.Fatal("no free port in 20700-20799")
	return ""
}

// pacedReader releases its payload one chunk per delay tick and then EOF, so
// a transfer's wall-clock duration is paced by the reader and stays well
// bounded regardless of loopback socket speed.
type pacedReader struct {
	data  []byte
	chunk int
	delay time.Duration
}

func (r *pacedReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	time.Sleep(r.delay)
	n := min(len(p), r.chunk, len(r.data))
	copy(p[:n], r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

// TestHalfClosedStdioTransfer is the AC-U1 proof (H1): a v2 stdio session in
// which the daemon's stdin is an immediate EOF — the systemd
// StandardInput=null shape — moves 1 MiB from the client's stdin to the
// daemon's stdout byte-exactly and both sides exit 0. The daemon's early EOF
// frame ends the client's data read at once, so before U1 the client's frame
// reader stopped with it: pongs went unread, LastActivity froze, and the
// client invented a liveness-timeout at ~3x keepalive, closing the session
// mid-transfer. The truncated upload still exited 0 on both sides, and the
// daemon's capture came up short. After U1 the control pump keeps dispatching
// control frames on the half-closed stream, so no timeout fires and every
// byte lands.
func TestHalfClosedStdioTransfer(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := phaseUAddr(t)
	dlog := &safeBuffer{}
	dstout := &safeBuffer{}
	// Immediate-EOF daemon stdin: the first Read returns io.EOF, so the
	// daemon half-closes every session at startup.
	done := startAuthDaemonStdin(t, ctx, addr, clientsPath, nil, strings.NewReader(""), dstout, dlog)
	waitFor(t, 5*time.Second, "the daemon banner", func() bool { return strings.Contains(dlog.String(), "daemon serving") })

	// 1 MiB of positional bytes, paced at 16 KiB per 3 ms (~200 ms total).
	// The client pings every 30 ms with a 90 ms dead timeout: before the U1
	// fix the liveness-timeout fired at ~120 ms, roughly 80 ms before the
	// transfer could finish.
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i*7 + i>>8)
	}
	cliLog := &safeBuffer{}
	cstdout := &safeBuffer{}
	args := []string{
		"dial", "--handshake", "v2", "--addr", addr,
		"--client-id", alice.id, "--identity-file", alice.seedPath,
		"--mtu", "4096", "--rekey", "0", "--keepalive", "30ms", "--dead-timeout", "90ms",
	}
	clientDone := make(chan error, 1)
	go func() {
		clientDone <- runContext(ctx, args, &pacedReader{data: payload, chunk: 16 << 10, delay: 3 * time.Millisecond}, cstdout, cliLog)
	}()

	select {
	case err := <-clientDone:
		if err != nil {
			t.Fatalf("client exit = %v, want 0\nclient log:\n%s", err, cliLog.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("client did not finish\nclient log:\n%s", cliLog.String())
	}
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit = %v, want 0\ndaemon log:\n%s", err, dlog.String())
	}

	if got := dstout.Bytes(); !bytes.Equal(got, payload) {
		t.Errorf("daemon captured %d of %d bytes byte-exact (prefix match: %v)\ndaemon log:\n%s",
			len(got), len(payload), bytes.HasPrefix(payload, got), dlog.String())
	}
	if got := cstdout.Bytes(); len(got) != 0 {
		t.Errorf("client downlink = %d bytes, want 0", len(got))
	}
	// The bug is named in the client log when it happens: the half-closed
	// client must never invent a liveness (or rekey) failure against a live
	// peer that is still receiving its upload.
	if s := cliLog.String(); strings.Contains(s, "state=liveness-timeout") || strings.Contains(s, "state=rekey-failed") {
		t.Errorf("half-closed client invented a lifecycle failure:\n%s", s)
	}
}

// TestCloseAndTruncatedFields pins the U1/U2 line-end append helpers: clean
// ends append nothing (existing close lines stay byte-identical), truncation
// appends state=truncated, and a non-nil Close error appends err=.
func TestCloseAndTruncatedFields(t *testing.T) {
	if got := truncatedField(nil); got != "" {
		t.Errorf("truncatedField(nil) = %q, want empty", got)
	}
	if got := truncatedField(io.EOF); got != "" {
		t.Errorf("truncatedField(io.EOF) = %q, want empty", got)
	}
	if got := truncatedField(tunnel.ErrTruncated); got != " state=truncated" {
		t.Errorf("truncatedField(ErrTruncated) = %q", got)
	}
	if got := truncatedField(fmt.Errorf("wrapped: %w", tunnel.ErrTruncated)); got != " state=truncated" {
		t.Errorf("truncatedField(wrapped ErrTruncated) = %q", got)
	}
	if got := closeErrField(nil); got != "" {
		t.Errorf("closeErrField(nil) = %q, want empty", got)
	}
	if got := closeErrField(errDaemonStopping); got != " err=burrow: daemon is shutting down" {
		t.Errorf("closeErrField(err) = %q", got)
	}
}
