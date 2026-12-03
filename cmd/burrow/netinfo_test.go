package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
)

// netinfo_test.go is the network-info record test slice:
// field rejections (unit), wire order (record frame before every packet frame),
// the flag-path log line, and the stdio plane's zero record bytes. The codec
// golden-byte cases live in internal/runner.

// TestNetinfoWireOrder asserts the record is the first framed payload the
// client reads on a packet-mode v2 session. The loopback-daemon subtest runs a
// real session; the spy subtest pins the raw frame sequence on the transport.
func TestNetinfoWireOrder(t *testing.T) {
	t.Run("loopback daemon session", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		srv := newFakeTun("srv0")
		installFakeTuns(t, srv)

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

		c, err := dialModeConn(t, ctx, addr, alice, "packet")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()

		// The first thing the client reads is the record: the exact golden
		// bytes for the assigned ip, Prefix 0 (flag-path server), the
		// default MTU, and v6 off. If a packet frame had been written
		// first, these 28 bytes would be the packet's header and this
		// comparison would fail.
		recBuf := make([]byte, runner.NetinfoLen)
		if _, err := io.ReadFull(c, recBuf); err != nil {
			t.Fatalf("read record: %v", err)
		}
		want := []byte{
			0x02,
			10, 77, 0, 2,
			0x00,
			0x05, 0x8c,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00,
			0x00, 0x00, 0x00,
		}
		if !bytes.Equal(recBuf, want) {
			t.Fatalf("first frame = % x, want record % x", recBuf, want)
		}
		rec, err := decodeNetinfo(bytes.NewReader(recBuf))
		if err != nil {
			t.Fatalf("decode first frame: %v", err)
		}
		if rec.TunIP.String() != "10.77.0.2" || rec.Prefix != 0 || rec.Mtu != 1420 ||
			rec.Tun6.IsValid() || rec.Prefix6 != 0 {
			t.Fatalf("record = %+v", rec)
		}

		// Only after the record do packet frames follow: a downlink packet
		// arrives as the next frame on the packet stream.
		waitFor(t, 5*time.Second, "active", func() bool {
			return strings.Contains(stderr.String(), "state=active")
		})
		pkt := ipv4Packet("10.77.0.2", "after-record")
		srv.in <- pkt
		bs := packet.NewStream(c)
		buf := make([]byte, 2048)
		got, err := bs.ReadPacket(buf)
		if err != nil || !bytes.Equal(got, pkt) {
			t.Fatalf("packet after record: %v (got % x)", err, got)
		}

		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("spy transport frame sequence", func(t *testing.T) {
		// A tunnel session over a spy-wrapped transport: the server writes the
		// record then one packet payload. The spy records raw writes (one per
		// Conn.Write, which flushes per frame), so the frame sequence is
		// pinned: the first downlink frame seals exactly the 28-byte record,
		// the second seals the packet.
		seed := bytes.Repeat([]byte{0x51}, 32)
		addr := reserveAddr(t, ifaceConfigPortBase)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = ln.Close() }()
		accepted := make(chan net.Conn, 1)
		go func() {
			nc, err := ln.Accept()
			if err == nil {
				accepted <- nc
			}
		}()
		clientTCP, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = clientTCP.Close() }()
		serverTCP := <-accepted
		defer func() { _ = serverTCP.Close() }()

		spy := &frameSpy{rw: serverTCP}
		srvConnCh := make(chan *tunnel.Conn, 1)
		hsDone := make(chan struct{})
		go func() {
			sc, err := tunnel.NewConnWithPolicy(spy, tunnel.NewPolicy(), "aesgcm", seed, false)
			if err != nil {
				t.Errorf("server conn: %v", err)
				close(hsDone)
				return
			}
			if err := sc.Handshake(); err != nil {
				t.Errorf("server handshake: %v", err)
				close(hsDone)
				return
			}
			srvConnCh <- sc
			close(hsDone)
		}()
		cli, err := tunnel.NewConnWithPolicy(clientTCP, tunnel.NewPolicy(), "aesgcm", seed, true)
		if err != nil {
			t.Fatalf("client conn: %v", err)
		}
		if err := cli.Handshake(); err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		<-hsDone
		srv := <-srvConnCh
		defer func() { _ = srv.Close() }()
		defer func() { _ = cli.Close() }()

		// Start recording after the handshake: only data-plane frames count.
		spy.reset()
		pkt := ipv4Packet("10.77.0.2", "spy-packet")
		go func() {
			if err := runner.WriteNetinfoRecord(srv, netip.MustParseAddr("10.77.0.2"), netip.Addr{}, 24, 0, 1420); err != nil {
				t.Errorf("write record: %v", err)
				return
			}
			if _, err := srv.Write(pkt); err != nil {
				t.Errorf("write packet: %v", err)
			}
		}()

		rec, err := decodeNetinfo(cli)
		if err != nil {
			t.Fatalf("decode record: %v", err)
		}
		if rec.TunIP.String() != "10.77.0.2" || rec.Prefix != 24 || rec.Mtu != 1420 {
			t.Fatalf("record = %+v", rec)
		}
		buf := make([]byte, 2048)
		n, err := cli.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], pkt) {
			t.Fatalf("packet read: %v (got % x)", err, buf[:n])
		}

		// The tunnel frame header is 9 bytes (8-byte BE sealed length +
		// opcode); the sealed length is plaintext + cipher overhead.
		frames := spy.frames()
		if len(frames) != 2 {
			t.Fatalf("spy recorded %d writes, want 2 (record, packet): %v", len(frames), frameLens(frames))
		}
		oh := cli.Overhead()
		if got := len(frames[0]); got != 9+runner.NetinfoLen+oh {
			t.Fatalf("first frame length = %d, want %d (9 header + 28 record + %d overhead)", got, 9+runner.NetinfoLen+oh, oh)
		}
		if got := binary.BigEndian.Uint64(frames[0][:8]); got != uint64(runner.NetinfoLen+oh) {
			t.Fatalf("first frame sealed length = %d, want %d", got, runner.NetinfoLen+oh)
		}
		if got := len(frames[1]); got != 9+len(pkt)+oh {
			t.Fatalf("second frame length = %d, want %d", got, 9+len(pkt)+oh)
		}
	})
}

// frameSpy wraps an io.ReadWriter and records a copy of every Write payload
// while recording is on. tunnel.Conn flushes once per frame, so one recorded
// write is one wire frame.
type frameSpy struct {
	rw   io.ReadWriter
	mu   sync.Mutex
	hits [][]byte
	on   bool
}

func (s *frameSpy) Read(p []byte) (int, error) { return s.rw.Read(p) }

func (s *frameSpy) Write(p []byte) (int, error) {
	s.mu.Lock()
	if s.on {
		s.hits = append(s.hits, append([]byte(nil), p...))
	}
	s.mu.Unlock()
	return s.rw.Write(p)
}

func (s *frameSpy) reset() {
	s.mu.Lock()
	s.hits = nil
	s.on = true
	s.mu.Unlock()
}

func (s *frameSpy) frames() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.hits...)
}

func frameLens(frames [][]byte) []int {
	out := make([]int, len(frames))
	for i, f := range frames {
		out[i] = len(f)
	}
	return out
}

// TestTunFlagPathLogsNetinfo pins the flag-path client log line
// `netinfo client=<id> ip=<a> prefix=<n|none> mtu=<n>`: Prefix 0 renders as
// "none" (a flag-path server sends no subnet guidance), a positive Prefix
// renders in decimal.
func TestTunFlagPathLogsNetinfo(t *testing.T) {
	t.Run("Prefix 0 logs none", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		sk := makeTestServerKey(t, dir)
		srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
		installFakeTuns(t, srv, cli)

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dstderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, dstderr)

		// A real flag-path netinfo e2e runs the primary pinned path.
		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		go func() {
			cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", sk.pubPath},
				strings.NewReader("never-read"), io.Discard, cstderr)
		}()
		waitFor(t, 5*time.Second, "the netinfo log line", func() bool {
			return strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
		})
		if fp := "server identity=verified fingerprint=" + sk.fingerprint + "\n"; !strings.Contains(cstderr.String(), fp) {
			t.Fatalf("pinned client stderr missing the identity line %q:\n%s", fp, cstderr.String())
		}

		cancel()
		select {
		case err := <-cdone:
			if err != nil {
				t.Fatalf("dial exit: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("dial did not exit")
		}
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("positive Prefix logs decimal", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		cli := newFakeTun("cli0")
		installFakeTuns(t, cli)

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// A v2 server that writes the record with Prefix 24 (the conf-path
		// shape) and then holds the session open.
		startNetinfoV2Server(t, ctx, addr, clients, 24, 1420, true)

		// The fixture server pins its own throwaway identity; this test
		// asserts the Prefix-24 record renders as decimal, so identity is
		// orthogonal to the assertion and --insecure-unpinned is the right opt-out.
		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		go func() {
			cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
				strings.NewReader("never-read"), io.Discard, cstderr)
		}()
		waitFor(t, 5*time.Second, "the Prefixed netinfo log line", func() bool {
			return strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=24 mtu=1420 ip6=none prefix6=none\n")
		})

		cancel()
		select {
		case err := <-cdone:
			if err != nil {
				t.Fatalf("dial exit: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("dial did not exit")
		}
	})
}

// startNetinfoV2Server accepts v2 packet clients, completes auth and the
// tunnel handshake, then either writes the network-info record with the given
// Prefix and MTU (the conf-server shape the flag-path daemon cannot produce)
// or closes without writing one (sendRecord=false: the server-died-before-
// assignment shape). With a record it holds the session open.
func startNetinfoV2Server(t *testing.T, ctx context.Context, addr, clientsPath string, Prefix, Mtu int, sendRecord bool) {
	t.Helper()
	keyRing, err := auth.LoadKeyRing(clientsPath)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	sk := makeTestServerKey(t, t.TempDir())
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = nc.Close() }()
				sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{KeyRing: keyRing, Timeout: 5 * time.Second, Plane: "packet", ServerPrivateKeySeed: sk.seed})
				if err != nil {
					return
				}
				ip, ok := keyRing.TunIP(sess.ClientID)
				c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
				auth.Zeroize(sess)
				if err != nil {
					return
				}
				if err := c.Handshake(); err != nil {
					return
				}
				c.SetSeed(nil)
				if !sendRecord || !ok {
					_ = c.Close()
					return
				}
				if err := runner.WriteNetinfoRecord(c, ip, netip.Addr{}, Prefix, 0, Mtu); err != nil {
					return
				}
				<-ctx.Done()
				_ = c.Close()
			}()
		}
	}()
}

// TestStdioNoNetinfoRecord asserts stdio-plane v2 sessions carry no record:
// the downlink is exactly the daemon's stdin bytes (no 28-byte record Prefix)
// and the uplink is exactly what the client wrote.
func TestStdioNoNetinfoRecord(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)

	addr := reserveAddr(t, ifaceConfigPortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients, nil,
		strings.NewReader("stdio-downlink"), stdout, stderr)

	c := dialAuthOK(t, ctx, addr, alice)
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("stdio-uplink")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("client close write: %v", err)
	}

	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(got) != "stdio-downlink" {
		t.Fatalf("downlink = %q, want exactly %q (no record Prefix)", got, "stdio-downlink")
	}
	waitFor(t, 5*time.Second, "the uplink at the daemon", func() bool {
		return strings.Contains(stdout.String(), "stdio-uplink")
	})
	if stdout.String() != "stdio-uplink" {
		t.Fatalf("daemon stdout = %q, want exactly %q (no record suffix)", stdout.String(), "stdio-uplink")
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestNetinfoRejectPathsE2E carries the loopback-daemon subtests of
// TestNetinfoRejectPaths: they need the cmd e2e scaffolding (fake TUN install,
// runContext, startPacketDaemon, the deterministic port reservation).
func TestNetinfoRejectPathsE2E(t *testing.T) {
	t.Run("server closes before the record", func(t *testing.T) {
		// A session that dies post-auth and pre-record (the duplicate-IP
		// shape the spec describes): the client's record read sees a clean
		// EOF and the dial fails with the mapped message.
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		installFakeTuns(t, newFakeTun("cli0"))

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		startNetinfoV2Server(t, ctx, addr, clients, 0, 1420, false)

		// This fixture server pins its own throwaway identity; the test
		// asserts the EOF->"closed before assignment" mapping, so identity is
		// orthogonal to the assertion and --insecure-unpinned is the right opt-out.
		err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
			strings.NewReader("never-read"), io.Discard, io.Discard)
		if err == nil {
			t.Fatal("err = nil, want the closed-before-assignment error")
		}
		if !strings.Contains(err.Error(), "server closed before assignment") {
			t.Fatalf("err = %v, want it to contain %q", err, "server closed before assignment")
		}
	})

	t.Run("duplicate-ip rejection closes before the record", func(t *testing.T) {
		// The duplicate path is an adjudication BEFORE the record: Reserve
		// refuses the second client, so it never receives one. The client
		// exits with "server closed before assignment" (stageRecord: the
		// reconnect classifier treats it as a connect-failed retry), the
		// daemon logs the rejection, and the identity line — sent before
		// the duplicate refusal — still lands on the client's stderr. This
		// test fails (at close-time assertion) if the record is written
		// before the duplicate check: the client would then exit clean.
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		sk := makeTestServerKey(t, dir)
		srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
		installFakeTuns(t, srv, cli)

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, stderr)

		c1, err := dialModeConn(t, ctx, addr, alice, "packet")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c1.Close() }()
		waitFor(t, 5*time.Second, "alice active", func() bool {
			return strings.Contains(stderr.String(), "state=active")
		})

		// A real netinfo-delivery e2e runs the primary pinned path
		// (--server-key), and the pinned handshake is asserted to succeed.
		cstderr := &safeBuffer{}
		err = runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", sk.pubPath},
			strings.NewReader("never-read"), io.Discard, cstderr)
		if err == nil {
			t.Fatal("err = nil, want the closed-before-assignment error after the duplicate refusal")
		}
		if !strings.Contains(err.Error(), "server closed before assignment") {
			t.Fatalf("err = %v, want it to contain %q", err, "server closed before assignment")
		}
		if fp := "server identity=verified fingerprint=" + sk.fingerprint + "\n"; !strings.Contains(cstderr.String(), fp) {
			t.Fatalf("duplicate client stderr missing the pinned identity line %q:\n%s", fp, cstderr.String())
		}
		waitFor(t, 5*time.Second, "the duplicate rejection", func() bool {
			return strings.Contains(stderr.String(), "state=rejected reason=duplicate-ip")
		})
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})
}
