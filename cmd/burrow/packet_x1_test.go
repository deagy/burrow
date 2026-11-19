package main

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestX1MaxClientsPacketGetsNoAssignment pins X1/L3-3 at the wire: when the
// daemon is at --max-clients, a second packet client is refused BEFORE the
// assignment record is written, so its decoder ends on "server closed before
// assignment" and never sees an address it does not get to use. The pre-fix
// order wrote the record first (Register started the pumps before the
// registry cap ran), so the over-capacity client received a full 28-byte
// assignment and then a clean EOF.
func TestX1MaxClientsPacketGetsNoAssignment(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	sk := makeTestServerKey(t, dir)
	installFakeTuns(t, newFakeTun("srv0"))

	addr := reserveAddr(t, phaseX1Base)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--max-clients", "1"}, stderr)

	c1, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("alice dial: %v", err)
	}
	defer func() { _ = c1.Close() }()
	waitFor(t, 5*time.Second, "alice active", func() bool {
		return strings.Contains(stderr.String(), "state=active")
	})

	c2, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("bob dial: %v", err)
	}
	defer func() { _ = c2.Close() }()

	// The admission refusal must arrive as "no record at all": the client's
	// first read ends on the closed connection, not on an assignment.
	_, err = decodeNetinfo(c2)
	if err == nil {
		t.Fatal("over-capacity packet client received an assignment record (the L3-3 pre-fix order)")
	}
	if !strings.Contains(err.Error(), "server closed before assignment") {
		t.Fatalf("over-capacity client decode err = %v, want %q", err, "netinfo: server closed before assignment")
	}
	waitFor(t, 5*time.Second, "the cap rejection", func() bool {
		return strings.Contains(stderr.String(), "client=bob") &&
			strings.Contains(stderr.String(), "state=rejected") &&
			strings.Contains(stderr.String(), "client cap reached")
	})
	if strings.Contains(stderr.String(), "client=bob plane=packets state=active") {
		t.Fatalf("the over-capacity client reached active:\n%s", stderr.String())
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestX1PacketDaemonRefusesWideMTU pins X1/L4-7 + L3-17-MTU at startup: the
// assignment record carries the MTU in a 16-bit field, so a flag-path packet
// daemon refuses an MTU outside 1..65535 before the device binds, instead of
// starting and advertising a wrapped value (65536 advertised 0, every client
// rejecting its own assignment).
func TestX1PacketDaemonRefusesWideMTU(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	addr := reserveAddr(t, phaseX1Base+1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, mtu := range []string{"65536", "66956"} {
		done := startPacketDaemon(t, ctx, addr, clients, []string{"--mtu", mtu}, &safeBuffer{})
		err := waitDaemonExit(t, done)
		if err == nil {
			t.Fatalf("the packet daemon started with --mtu %s, want a startup refusal", mtu)
		}
		if !strings.Contains(err.Error(), "out of 1..65535") {
			t.Fatalf("--mtu %s exit err = %v, want the MTU range refusal", mtu, err)
		}
	}
}

// TestX1PacketDaemonAdvertisesMTU65535 pins the accepted edge: 65535 is the
// largest value the 16-bit record field can carry, so it starts and the
// client's record advertises exactly 65535 (not a wrapped value).
func TestX1PacketDaemonAdvertisesMTU65535(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	installFakeTuns(t, newFakeTun("srv0"))
	addr := reserveAddr(t, phaseX1Base+2)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startPacketDaemon(t, ctx, addr, clients, []string{"--mtu", "65535"}, &safeBuffer{})

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	rec, err := decodeNetinfo(c)
	if err != nil {
		t.Fatalf("decode record: %v", err)
	}
	if rec.mtu != 65535 {
		t.Fatalf("advertised mtu = %d, want 65535", rec.mtu)
	}
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestX1NetinfoRecordRefusesMTUOverflow pins the write-side 16-bit guard
// (X1/L4-7): the record encoder refuses an out-of-range MTU instead of
// silently truncating it (65536 -> 0, 66956 -> 1420). The guard precedes any
// I/O, so a nil Conn proves nothing was written for a rejected record.
func TestX1NetinfoRecordRefusesMTUOverflow(t *testing.T) {
	ip := netip.MustParseAddr("10.77.0.2")
	for _, mtu := range []int{0, 65536, 66956, 1 << 20} {
		err := writeNetinfoRecord(nil, ip, netip.Addr{}, 0, 0, mtu)
		if err == nil {
			t.Fatalf("writeNetinfoRecord(mtu=%d) = nil, want the 16-bit range refusal", mtu)
		}
		if !errors.Is(err, errNetinfoMTU) {
			t.Fatalf("writeNetinfoRecord(mtu=%d) err = %v, want it to wrap errNetinfoMTU", mtu, err)
		}
	}
}

// TestX1NetinfoV1RefusedBeforeWidth pins X1/L4-8: the decoder checks the
// version byte FIRST, so a real 10-byte v1 record (the Phase Q width) is
// refused as soon as its first byte is in hand. The pre-fix reader wanted all
// 28 bytes up front and hung whenever the v1 writer kept the connection open.
func TestX1NetinfoV1RefusedBeforeWidth(t *testing.T) {
	for _, version := range []byte{0x00, 0x01, 0x03} {
		version := version
		t.Run(versionName(version), func(t *testing.T) {
			pr, pw := io.Pipe()
			defer func() { _ = pw.Close() }()
			// A complete 10-byte v1 record; the writer then goes silent with
			// the pipe still OPEN — exactly the mixed-version wire shape.
			go func() {
				_, _ = pw.Write([]byte{version, 10, 77, 0, 2, 24, 5, 0xdc, 0, 0})
			}()
			errCh := make(chan error, 1)
			go func() {
				_, err := decodeNetinfo(pr)
				errCh <- err
			}()
			select {
			case err := <-errCh:
				if err == nil || !strings.Contains(err.Error(), "unsupported version") {
					t.Fatalf("decodeNetinfo err = %v, want an unsupported-version refusal", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("decoder waited for the 28-byte width before refusing the version (the L4-8 hang)")
			}
		})
	}
}

func versionName(v byte) string {
	switch v {
	case 0:
		return "version 0"
	case 1:
		return "version 1 (Phase Q width)"
	default:
		return "future version"
	}
}
