package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deagy/burrow/auth"
	"github.com/deagy/burrow/packet"
	"github.com/deagy/burrow/tunnel"
)

// netinfo_test.go is the Phase Q T-Q01 test slice (SPEC-Q.md "Test plan"):
// golden-byte codec, field rejections, EOF/truncation mapping, wire order
// (record frame before every packet frame), the flag-path log line, and the
// stdio plane's zero record bytes.

// ---------------------------------------------------------------------------
// Phase Q: test port allocation (SPEC-Q.md: range 20300-20399)
// ---------------------------------------------------------------------------

// phaseQAddr reserves a port from the Phase Q range 20300-20399, following the
// Phase P allocation pattern.
var phaseQPort int32

func phaseQAddr(t *testing.T) string {
	t.Helper()
	for i := 0; i < 100; i++ {
		port := 20300 + int(atomic.AddInt32(&phaseQPort, 1)%100)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		ln.Close()
		time.Sleep(20 * time.Millisecond)
		return addr
	}
	t.Fatal("no free port in 20300-20399")
	return ""
}

// ---------------------------------------------------------------------------
// Codec: golden bytes and field rejections (AC-Q2)
// ---------------------------------------------------------------------------

// TestNetinfoCodec pins the exact 10-byte wire form of a known record and the
// decode round-trip, so the layout table in netinfo.go cannot drift from the
// bytes on the wire.
func TestNetinfoCodec(t *testing.T) {
	// ip 10.77.0.2, prefix 24, mtu 1420 (0x058c), reserved 0.
	golden := []byte{0x01, 10, 77, 0, 2, 24, 0x05, 0x8c, 0x00, 0x00}

	rec := netinfoRecord{
		version:  netinfoVersion,
		tunIP:    netip.MustParseAddr("10.77.0.2"),
		prefix:   24,
		mtu:      1420,
		reserved: 0,
	}
	got := encodeNetinfo(rec)
	if !bytes.Equal(got, golden) {
		t.Fatalf("encode = % x, want % x", got, golden)
	}
	if len(got) != netinfoLen {
		t.Fatalf("encoded length = %d, want %d", len(got), netinfoLen)
	}

	back, err := decodeNetinfo(bytes.NewReader(golden))
	if err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	if back.version != netinfoVersion ||
		!back.tunIP.Is4() || back.tunIP.String() != "10.77.0.2" ||
		back.prefix != 24 || back.mtu != 1420 || back.reserved != 0 {
		t.Fatalf("decode round-trip = %+v", back)
	}

	// The flag-path form: prefix 0 ("no guidance") is legal and encodes a
	// zero byte at offset 5.
	flag := netinfoRecord{version: netinfoVersion, tunIP: netip.MustParseAddr("10.77.0.2"), prefix: 0, mtu: 1420}
	wantFlag := []byte{0x01, 10, 77, 0, 2, 0, 0x05, 0x8c, 0x00, 0x00}
	if got := encodeNetinfo(flag); !bytes.Equal(got, wantFlag) {
		t.Fatalf("flag-path encode = % x, want % x", got, wantFlag)
	}
	if back, err := decodeNetinfo(bytes.NewReader(wantFlag)); err != nil || back.prefix != 0 {
		t.Fatalf("prefix 0 decode = %+v, %v", back, err)
	}

	// Boundary values the spec allows: prefix 32 and mtu 1 and 65535.
	for _, prefix := range []int{0, 32} {
		for _, mtu := range []int{1, 1420, 65535} {
			r := netinfoRecord{version: netinfoVersion, tunIP: netip.MustParseAddr("192.0.2.1"), prefix: prefix, mtu: mtu}
			if back, err := decodeNetinfo(bytes.NewReader(encodeNetinfo(r))); err != nil || back.prefix != prefix || back.mtu != mtu {
				t.Fatalf("boundary prefix=%d mtu=%d: %+v, %v", prefix, mtu, back, err)
			}
		}
	}
}

// TestNetinfoRejectPaths pins every record-rejection rule from SPEC-Q.md's
// protocol table, including the EOF-before-record and truncated-record
// messages.
func TestNetinfoRejectPaths(t *testing.T) {
	// A valid base record to mutate: ip 10.77.0.2, prefix 24, mtu 1420.
	base := func(mutate func(b []byte)) []byte {
		b := []byte{0x01, 10, 77, 0, 2, 24, 0x05, 0x8c, 0x00, 0x00}
		mutate(b)
		return b
	}

	t.Run("field rejections", func(t *testing.T) {
		cases := []struct {
			name   string
			rec    []byte
			wantIs error
			wantIn string
		}{
			{
				name:   "unsupported version carries the value",
				rec:    base(func(b []byte) { b[0] = 0x02 }),
				wantIn: "unsupported version 2",
			},
			{
				name:   "version 0 rejected",
				rec:    base(func(b []byte) { b[0] = 0x00 }),
				wantIn: "unsupported version 0",
			},
			{
				name:   "reserved non-zero",
				rec:    base(func(b []byte) { b[8] = 0x01 }),
				wantIs: errNetinfoReserved,
			},
			{
				name:   "prefix above 32",
				rec:    base(func(b []byte) { b[5] = 33 }),
				wantIs: errNetinfoPrefix,
			},
			{
				name:   "mtu zero",
				rec:    base(func(b []byte) { b[6] = 0x00; b[7] = 0x00 }),
				wantIs: errNetinfoMTU,
			},
			{
				name:   "zero tun_ip",
				rec:    base(func(b []byte) { b[1], b[2], b[3], b[4] = 0, 0, 0, 0 }),
				wantIs: errNetinfoIP,
			},
			{
				name:   "broadcast tun_ip",
				rec:    base(func(b []byte) { b[1], b[2], b[3], b[4] = 255, 255, 255, 255 }),
				wantIs: errNetinfoIP,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := decodeNetinfo(bytes.NewReader(tc.rec))
				if err == nil {
					t.Fatalf("err = nil, want rejection of % x", tc.rec)
				}
				if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
					t.Fatalf("err = %v, want errors.Is(%v)", err, tc.wantIs)
				}
				if tc.wantIn != "" && !strings.Contains(err.Error(), tc.wantIn) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantIn)
				}
			})
		}
	})

	t.Run("clean EOF before the record", func(t *testing.T) {
		_, err := decodeNetinfo(bytes.NewReader(nil))
		if !errors.Is(err, errNetinfoClosed) {
			t.Fatalf("err = %v, want errors.Is(errNetinfoClosed)", err)
		}
		if err.Error() != "netinfo: server closed before assignment" {
			t.Fatalf("err message = %q", err.Error())
		}
	})

	t.Run("partial record then EOF", func(t *testing.T) {
		_, err := decodeNetinfo(bytes.NewReader([]byte{0x01, 10, 77, 0}))
		if err == nil {
			t.Fatal("err = nil, want truncated-record error")
		}
		if want := "netinfo: truncated record (got 4 of 10 bytes)"; err.Error() != want {
			t.Fatalf("err = %q, want %q", err.Error(), want)
		}
	})

	t.Run("server closes before the record", func(t *testing.T) {
		// A session that dies post-auth and pre-record (the duplicate-IP
		// shape the spec describes): the client's record read sees a clean
		// EOF and the dial fails with the mapped message.
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		installFakeTuns(t, newFakeTun("cli0"))

		addr := phaseQAddr(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		startNetinfoV2Server(t, ctx, addr, clients, 0, 1420, false)

		err := runContext(ctx, []string{"dial", "--handshake", "v2", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0"},
			strings.NewReader("never-read"), io.Discard, io.Discard)
		if err == nil {
			t.Fatal("err = nil, want the closed-before-assignment error")
		}
		if !strings.Contains(err.Error(), "server closed before assignment") {
			t.Fatalf("err = %v, want it to contain %q", err, "server closed before assignment")
		}
	})

	t.Run("duplicate-ip rejection closes after the record", func(t *testing.T) {
		// The daemon writes the record pre-Register, so the duplicate client
		// receives the record and then a clean EOF: the dial exits without
		// error while the daemon logs the rejection. (SPEC-Q.md's "pre-record"
		// parenthetical describes the EOF case; the shipped wiring places the
		// record before Register, so the duplicate path lands after it.)
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
		installFakeTuns(t, srv, cli)

		addr := phaseQAddr(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

		c1, err := dialModeConn(t, ctx, addr, alice, "packet")
		if err != nil {
			t.Fatal(err)
		}
		defer c1.Close()
		waitFor(t, 5*time.Second, "alice active", func() bool {
			return strings.Contains(stderr.String(), "state=active")
		})

		cstderr := &safeBuffer{}
		err = runContext(ctx, []string{"dial", "--handshake", "v2", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0"},
			strings.NewReader("never-read"), io.Discard, cstderr)
		if err != nil {
			t.Fatalf("duplicate dial err = %v, want a clean EOF exit after the record", err)
		}
		if !strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420") {
			t.Fatalf("duplicate client stderr = %q, want the netinfo line", cstderr.String())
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

// ---------------------------------------------------------------------------
// Wire order: the record frame precedes every packet frame (AC-Q2)
// ---------------------------------------------------------------------------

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

		addr := phaseQAddr(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

		c, err := dialModeConn(t, ctx, addr, alice, "packet")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		// The first thing the client reads is the record: the exact golden
		// bytes for the assigned ip, prefix 0 (flag-path server), and the
		// default MTU. If a packet frame had been written first, these 10
		// bytes would be the packet's header and this comparison would fail.
		recBuf := make([]byte, netinfoLen)
		if _, err := io.ReadFull(c, recBuf); err != nil {
			t.Fatalf("read record: %v", err)
		}
		want := []byte{0x01, 10, 77, 0, 2, 0x00, 0x05, 0x8c, 0x00, 0x00}
		if !bytes.Equal(recBuf, want) {
			t.Fatalf("first frame = % x, want record % x", recBuf, want)
		}
		rec, err := decodeNetinfo(bytes.NewReader(recBuf))
		if err != nil {
			t.Fatalf("decode first frame: %v", err)
		}
		if rec.tunIP.String() != "10.77.0.2" || rec.prefix != 0 || rec.mtu != 1420 {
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
		// pinned: the first downlink frame seals exactly the 10-byte record,
		// the second seals the packet.
		seed := bytes.Repeat([]byte{0x51}, 32)
		addr := phaseQAddr(t)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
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
		defer clientTCP.Close()
		serverTCP := <-accepted
		defer serverTCP.Close()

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
		defer srv.Close()
		defer cli.Close()

		// Start recording after the handshake: only data-plane frames count.
		spy.reset()
		pkt := ipv4Packet("10.77.0.2", "spy-packet")
		go func() {
			if err := writeNetinfoRecord(srv, netip.MustParseAddr("10.77.0.2"), 24, 1420); err != nil {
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
		if rec.tunIP.String() != "10.77.0.2" || rec.prefix != 24 || rec.mtu != 1420 {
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
		if got := len(frames[0]); got != 9+netinfoLen+oh {
			t.Fatalf("first frame length = %d, want %d (9 header + 10 record + %d overhead)", got, 9+netinfoLen+oh, oh)
		}
		if got := binary.BigEndian.Uint64(frames[0][:8]); got != uint64(netinfoLen+oh) {
			t.Fatalf("first frame sealed length = %d, want %d", got, netinfoLen+oh)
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

// ---------------------------------------------------------------------------
// Flag-path log line (AC-Q3)
// ---------------------------------------------------------------------------

// TestTunFlagPathLogsNetinfo pins the flag-path client log line
// `netinfo client=<id> ip=<a> prefix=<n|none> mtu=<n>`: prefix 0 renders as
// "none" (a flag-path server sends no subnet guidance), a positive prefix
// renders in decimal.
func TestTunFlagPathLogsNetinfo(t *testing.T) {
	t.Run("prefix 0 logs none", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
		installFakeTuns(t, srv, cli)

		addr := phaseQAddr(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dstderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, nil, dstderr)

		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		go func() {
			cdone <- runContext(ctx, []string{"dial", "--handshake", "v2", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0"},
				strings.NewReader("never-read"), io.Discard, cstderr)
		}()
		waitFor(t, 5*time.Second, "the netinfo log line", func() bool {
			return strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420\n")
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
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("positive prefix logs decimal", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		cli := newFakeTun("cli0")
		installFakeTuns(t, cli)

		addr := phaseQAddr(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// A v2 server that writes the record with prefix 24 (the conf-path
		// shape) and then holds the session open.
		startNetinfoV2Server(t, ctx, addr, clients, 24, 1420, true)

		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		go func() {
			cdone <- runContext(ctx, []string{"dial", "--handshake", "v2", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0"},
				strings.NewReader("never-read"), io.Discard, cstderr)
		}()
		waitFor(t, 5*time.Second, "the prefixed netinfo log line", func() bool {
			return strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=24 mtu=1420\n")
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
// prefix and MTU (the conf-server shape the flag-path daemon cannot produce)
// or closes without writing one (sendRecord=false: the server-died-before-
// assignment shape). With a record it holds the session open.
func startNetinfoV2Server(t *testing.T, ctx context.Context, addr, clientsPath string, prefix, mtu int, sendRecord bool) {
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
				defer nc.Close()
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
				if err := writeNetinfoRecord(c, ip, prefix, mtu); err != nil {
					return
				}
				<-ctx.Done()
				_ = c.Close()
			}()
		}
	}()
}

// ---------------------------------------------------------------------------
// Stdio plane: zero record bytes (AC-Q3)
// ---------------------------------------------------------------------------

// TestStdioNoNetinfoRecord asserts stdio-plane v2 sessions carry no record:
// the downlink is exactly the daemon's stdin bytes (no 10-byte record prefix)
// and the uplink is exactly what the client wrote.
func TestStdioNoNetinfoRecord(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)

	addr := phaseQAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients, nil,
		strings.NewReader("stdio-downlink"), stdout, stderr)

	c := dialAuthOK(t, ctx, addr, alice)
	defer c.Close()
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
		t.Fatalf("downlink = %q, want exactly %q (no record prefix)", got, "stdio-downlink")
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
