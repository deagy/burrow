package main

// u8_test.go holds the U8 end to end: a dialing packet client whose uplink
// frames carry a source address other than its assigned one is dropped by the
// daemon, counted per session, warned exactly once on the daemon log, and
// reported at line end on the session's close line.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var u8Port int32

// u8Addr returns a free 127.0.0.1 address in the U8 range 20900-20949.
func u8Addr(t *testing.T) string {
	t.Helper()
	for i := 0; i < 50; i++ {
		port := 20900 + int(atomic.AddInt32(&u8Port, 1)%50)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = ln.Close()
		time.Sleep(20 * time.Millisecond)
		return addr
	}
	t.Fatal("no free port in 20900-20949")
	return ""
}

// drainTun moves every packet currently waiting on the fake TUN's write side
// into got; a test polls it to observe uplink deliveries without blocking.
func drainTun(f *fakeTun, got *[][]byte) {
	for {
		select {
		case p := <-f.out:
			*got = append(*got, p)
		default:
			return
		}
	}
}

// tunHasPayload reports whether any drained packet carries the payload.
func tunHasPayload(pkts [][]byte, payload string) bool {
	for _, p := range pkts {
		if bytes.Contains(p, []byte(payload)) {
			return true
		}
	}
	return false
}

// TestPacketUplinkSourceBinding is the AC-U8 end to end: over a real daemon
// and a real dial, a client may only send from its assigned address. Own-source
// IPv4 flows; a stolen IPv4 source, and any IPv6 frame on a v4-only session,
// are dropped and counted; the operator sees exactly one warning line for the
// session; a non-IP frame still counts as an ordinary drop; and the close line
// carries the spoofed total at line end.
func TestPacketUplinkSourceBinding(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv, cli)

	addr := u8Addr(t)
	sctx, scancel := context.WithCancel(context.Background())
	defer scancel()
	sstderr := &safeBuffer{}
	sdone := startPacketDaemon(t, sctx, addr, clients, nil, sstderr)

	cctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	cdone := make(chan error, 1)
	// D-W3: this U8 test asserts spoofed-frame accounting, not server identity,
	// so the --tun dial runs unpinned via the --insecure-unpinned opt-out.
	go func() {
		cdone <- runContext(cctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
			strings.NewReader(""), io.Discard, io.Discard)
	}()
	waitFor(t, 10*time.Second, "alice's packet session to activate", func() bool {
		return strings.Contains(sstderr.String(), "client=alice") &&
			strings.Contains(sstderr.String(), "state=active")
	})

	// Own-source IPv4 flows to the server TUN.
	cli.in <- ipv4Packet("8.8.8.8", "own-src")
	var up [][]byte
	waitFor(t, 5*time.Second, "the own-source packet to reach the server TUN", func() bool {
		drainTun(srv, &up)
		return tunHasPayload(up, "own-src")
	})

	// Two stolen-source IPv4 frames, two IPv6 frames on a v4-only session,
	// and one non-IP frame.
	cli.in <- ipv4PacketSrc("10.77.0.9", "8.8.8.8", "steal-1")
	cli.in <- ipv4PacketSrc("10.77.0.9", "1.1.1.1", "steal-2")
	cli.in <- ipv6PacketSrc("fd00::9", "2001:4860::8888", "v6-on-v4-1")
	cli.in <- ipv6PacketSrc("fd00::9", "2001:4860::8888", "v6-on-v4-2")
	cli.in <- bytes.Repeat([]byte{0xff}, 14) // non-IP: counted as before

	// None of the dropped frames may reach the server TUN. Wait long enough
	// that any (wrong) delivery would have landed, then drain and check.
	waitFor(t, 5*time.Second, "the spoof warning line", func() bool {
		return strings.Contains(sstderr.String(), "spoofed source dropped:")
	})
	time.Sleep(200 * time.Millisecond)
	drainTun(srv, &up)
	for _, payload := range []string{"steal-1", "steal-2", "v6-on-v4-1", "v6-on-v4-2"} {
		if tunHasPayload(up, payload) {
			t.Errorf("spoofed packet %q reached the server TUN", payload)
		}
	}

	// Exactly one warning line for the session, from the first stolen frame,
	// naming the claimant, the claimed source, and the assigned address.
	if n := strings.Count(sstderr.String(), "spoofed source dropped:"); n != 1 {
		t.Errorf("spoof warning fired %d times, want exactly 1:\n%s", n, sstderr.String())
	}
	if !strings.Contains(sstderr.String(), "spoofed source dropped: client=alice src=10.77.0.9 assigned=10.77.0.2\n") {
		t.Errorf("spoof warning line is not the pinned one:\n%s", sstderr.String())
	}

	// Retire the session and read the close line: the four violating frames
	// are counted in the line-end spoofed field, the non-IP frame stays in
	// dropped.
	ccancel()
	if err := <-cdone; err != nil {
		t.Logf("client exit after cancel: %v", err)
	}
	waitFor(t, 5*time.Second, "the packet session close line", func() bool {
		return packetsCloseLine(sstderr.String(), 1) != ""
	})
	line := packetsCloseLine(sstderr.String(), 1)
	for _, want := range []string{" recv=6 ", " dropped=1 ", " spoofed=4"} {
		if !strings.Contains(line, want) {
			t.Errorf("close line %q lacks %q", line, want)
		}
	}
	if strings.Contains(line, "spoofed=0") {
		t.Errorf("close line carries a zero spoofed field: %q", line)
	}

	scancel()
	if err := waitDaemonExit(t, sdone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}
