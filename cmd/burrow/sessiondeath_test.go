package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// packetsCloseLine returns the session close line for the nth packet session
// (1-based), or "" when fewer lines exist.
func packetsCloseLine(log string, n int) string {
	seen := 0
	for _, line := range strings.Split(log, "\n") {
		if strings.HasPrefix(line, "session=") && strings.Contains(line, "plane=packets") &&
			strings.Contains(line, "sent=") {
			seen++
			if seen == n {
				return line
			}
		}
	}
	return ""
}

// TestPacketSessionDiesWithRealReason is the session-death proof end to end: a client whose
// packet stream breaks on a protocol error retires immediately with that
// reason recorded, its tun_ip is immediately reusable by a reconnect, and the
// drain line carries the server-wide packet totals at line end.
func TestPacketSessionDiesWithRealReason(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)

	addr := planeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial packet-mode client: %v", err)
	}
	defer func() { _ = c.Close() }()
	waitFor(t, 5*time.Second, "the packet session to activate", func() bool {
		return strings.Contains(stderr.String(), "state=active")
	})

	// A zero-length declared frame: the server's packet stream is unusable,
	// and the session must die of THAT, not linger until an eviction.
	if _, err := c.Write([]byte{0x00, 0x00}); err != nil {
		t.Fatalf("write zero-length frame: %v", err)
	}

	waitFor(t, 5*time.Second, "the honest session close line", func() bool {
		line := packetsCloseLine(stderr.String(), 1)
		return line != "" && strings.Contains(line, "stream_err=")
	})
	line := packetsCloseLine(stderr.String(), 1)
	if !strings.Contains(line, "state=stopped") {
		t.Errorf("session close line does not end the session cleanly: %q", line)
	}
	if strings.Contains(line, "state=rekey-timeout") {
		t.Errorf("dead stream was reported as %q, want its real reason", line)
	}
	if !strings.Contains(line, "stream_err=packet:") {
		t.Errorf("close line %q must name the stream failure at line end", line)
	}

	// The tun_ip is released NOW: an immediate reconnect of the same client
	// is admitted, not refused with reason=duplicate-ip.
	c2, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("reconnect after the honest death: %v", err)
	}
	defer func() { _ = c2.Close() }()
	waitFor(t, 5*time.Second, "the reconnect to activate", func() bool {
		return strings.Count(stderr.String(), "state=active") >= 2
	})
	if strings.Contains(stderr.String(), "reason=duplicate-ip") {
		t.Errorf("reconnect was refused as a duplicate IP:\n%s", stderr.String())
	}

	// The drain line carries the packet totals as a line-END append.
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	if !strings.Contains(stderr.String(), "state=draining packets_recv=0 packets_sent=0 packets_dropped=0") {
		t.Errorf("drain line lacks the packet totals append:\n%s", stderr.String())
	}
}

// TestPacketSessionTornPayloadIsNotClean is the end-to-end proof that a packet
// frame torn in half cannot masquerade as a polite session end. The client
// declares a payload of four bytes and then ends its half of the stream with an
// authenticated EOF frame: the TRANSPORT really did end cleanly, so nothing at
// the transport layer is wrong, and the only witness is the frame layer — a
// length was promised and never delivered. Before that was recorded here the
// stream ended with io.EOF at the payload read, the session's owner read io.EOF
// as "peer closed politely" and stored no reason at all, and the daemon's raw
// end-of-stream watcher (which fires on the same event, one layer lower) used to
// reach Detach first — Detach ends a session with no cause, which is the same
// clean verdict. The close line must therefore carry stream_err naming the torn
// payload, and still not claim a transport truncation it did not see.
func TestPacketSessionTornPayloadIsNotClean(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)

	addr := planeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial packet-mode client: %v", err)
	}
	defer func() { _ = c.Close() }()
	waitFor(t, 5*time.Second, "the packet session to activate", func() bool {
		return strings.Contains(stderr.String(), "state=active")
	})

	// Promise four payload bytes, then close politely: the frame the prefix
	// promised never arrives.
	if _, err := c.Write([]byte{0x00, 0x04}); err != nil {
		t.Fatalf("write length prefix: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("close write half: %v", err)
	}

	waitFor(t, 5*time.Second, "the torn-frame session close line", func() bool {
		line := packetsCloseLine(stderr.String(), 1)
		return line != "" && strings.Contains(line, "stream_err=")
	})
	line := packetsCloseLine(stderr.String(), 1)
	if !strings.Contains(line, "stream_err=packet: protocol violation: payload: unexpected EOF") {
		t.Errorf("close line %q must name the torn payload as the session's reason", line)
	}
	if !strings.Contains(line, "state=stopped") {
		t.Errorf("close line %q must keep the ordinary stop state (the transport itself ended cleanly)", line)
	}
	if strings.Contains(line, "state=truncated") {
		t.Errorf("close line %q claims a transport truncation the transport did not suffer", line)
	}

	// The session bookkeeping still closes normally afterwards.
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}
