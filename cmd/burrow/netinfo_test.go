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
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
)

// netinfo_test.go is the network-info record test slice:
// golden-byte codec, field rejections, EOF/truncation mapping, wire order
// (record frame before every packet frame), the flag-path log line, and the
// stdio plane's zero record bytes.

// ---------------------------------------------------------------------------
// Test port allocation (range 20300-20399,
// reserveAddr(t, ifaceConfigPortBase) from helpers_test.go)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Codec: golden bytes and field rejections
// ---------------------------------------------------------------------------

// TestNetinfoCodec pins the exact 28-byte v2 wire form of known records (a
// v4-only record and a full dual-stack record) and the decode round-trip, so
// the layout table in netinfo.go cannot drift from the bytes on the wire.
func TestNetinfoCodec(t *testing.T) {
	// v4-only record: ip 10.77.0.2, prefix 24, mtu 1420 (0x058c), tun6
	// all-zero (v6 off), prefix6 0, reserved 0.
	golden := []byte{
		0x02,
		10, 77, 0, 2,
		24,
		0x05, 0x8c,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00,
		0x00, 0x00, 0x00,
	}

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
	if back.tun6.IsValid() || back.prefix6 != 0 {
		t.Fatalf("v6-off decode = %+v, want zero tun6 and prefix6 0", back)
	}
	if re := encodeNetinfo(back); !bytes.Equal(re, golden) {
		t.Fatalf("re-encode = % x, want % x (byte-identical round-trip, v6 off)", re, golden)
	}

	// Full dual-stack record: the same v4 fields plus tun6 fd00:dead:beef::2
	// (offset 8) and prefix6 64 (offset 24).
	goldenDual := []byte{
		0x02,
		10, 77, 0, 2,
		24,
		0x05, 0x8c,
		0xfd, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
		64,
		0x00, 0x00, 0x00,
	}
	recDual := netinfoRecord{
		version: netinfoVersion,
		tunIP:   netip.MustParseAddr("10.77.0.2"),
		prefix:  24,
		mtu:     1420,
		tun6:    netip.MustParseAddr("fd00:dead:beef::2"),
		prefix6: 64,
	}
	if got := encodeNetinfo(recDual); !bytes.Equal(got, goldenDual) {
		t.Fatalf("dual-stack encode = % x, want % x", got, goldenDual)
	}
	back6, err := decodeNetinfo(bytes.NewReader(goldenDual))
	if err != nil {
		t.Fatalf("decode dual-stack golden: %v", err)
	}
	if back6.tun6.String() != "fd00:dead:beef::2" || back6.prefix6 != 64 ||
		back6.tunIP.String() != "10.77.0.2" || back6.prefix != 24 || back6.mtu != 1420 {
		t.Fatalf("dual-stack round-trip = %+v", back6)
	}
	if re := encodeNetinfo(back6); !bytes.Equal(re, goldenDual) {
		t.Fatalf("dual-stack re-encode = % x, want % x (byte-identical round-trip, v6 on)", re, goldenDual)
	}

	// The flag-path form: prefix 0 ("no guidance") is legal and encodes a
	// zero byte at offset 5; the flag path also sends v6 off.
	flag := netinfoRecord{version: netinfoVersion, tunIP: netip.MustParseAddr("10.77.0.2"), prefix: 0, mtu: 1420}
	wantFlag := []byte{
		0x02,
		10, 77, 0, 2,
		0,
		0x05, 0x8c,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00,
		0x00, 0x00, 0x00,
	}
	if got := encodeNetinfo(flag); !bytes.Equal(got, wantFlag) {
		t.Fatalf("flag-path encode = % x, want % x", got, wantFlag)
	}
	if back, err := decodeNetinfo(bytes.NewReader(wantFlag)); err != nil || back.prefix != 0 {
		t.Fatalf("prefix 0 decode = %+v, %v", back, err)
	}

	// Boundary values the spec allows: prefix 0/32, prefix6 0/128 (only
	// with a v6 assignment), and mtu 1 and 65535.
	for _, pfx := range []struct{ prefix, prefix6 int }{
		{0, 0}, {32, 0}, {0, 64}, {32, 128},
	} {
		for _, mtu := range []int{1, 1420, 65535} {
			r := netinfoRecord{version: netinfoVersion, tunIP: netip.MustParseAddr("192.0.2.1"),
				prefix: pfx.prefix, prefix6: pfx.prefix6, mtu: mtu}
			if pfx.prefix6 > 0 {
				r.tun6 = netip.MustParseAddr("2001:db8::1")
			}
			if back, err := decodeNetinfo(bytes.NewReader(encodeNetinfo(r))); err != nil ||
				back.prefix != pfx.prefix || back.prefix6 != pfx.prefix6 || back.mtu != mtu {
				t.Fatalf("boundary prefix=%d prefix6=%d mtu=%d: %+v, %v", pfx.prefix, pfx.prefix6, mtu, back, err)
			}
		}
	}
}

// TestNetinfoRejectPaths pins every record-rejection rule from the
// protocol table, including the EOF-before-record and truncated-record
// messages.
func TestNetinfoRejectPaths(t *testing.T) {
	// A valid v2 base record to mutate: ip 10.77.0.2, prefix 24, mtu 1420,
	// v6 off, prefix6 0, reserved 0.
	base := func(mutate func(b []byte)) []byte {
		b := []byte{
			0x02,
			10, 77, 0, 2,
			24,
			0x05, 0x8c,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00,
			0x00, 0x00, 0x00,
		}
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
				// The old 10-byte-era v1 record fails at the version
				// check — no compat shim.
				name:   "old version 1 record rejected",
				rec:    base(func(b []byte) { b[0] = 0x01 }),
				wantIn: "unsupported version 1",
			},
			{
				name:   "version 3 rejected",
				rec:    base(func(b []byte) { b[0] = 0x03 }),
				wantIn: "unsupported version 3",
			},
			{
				name:   "version 0 rejected",
				rec:    base(func(b []byte) { b[0] = 0x00 }),
				wantIn: "unsupported version 0",
			},
			{
				name:   "reserved byte 25 non-zero",
				rec:    base(func(b []byte) { b[25] = 0x01 }),
				wantIs: errNetinfoReserved,
			},
			{
				name:   "reserved byte 26 non-zero",
				rec:    base(func(b []byte) { b[26] = 0x01 }),
				wantIs: errNetinfoReserved,
			},
			{
				name:   "reserved byte 27 non-zero",
				rec:    base(func(b []byte) { b[27] = 0x01 }),
				wantIs: errNetinfoReserved,
			},
			{
				name:   "prefix above 32",
				rec:    base(func(b []byte) { b[5] = 33 }),
				wantIs: errNetinfoPrefix,
			},
			{
				name:   "prefix6 above 128",
				rec:    base(func(b []byte) { b[24] = 129 }),
				wantIs: errNetinfoPrefix6,
			},
			{
				name:   "prefix6 set with zero tun6",
				rec:    base(func(b []byte) { b[24] = 64 }),
				wantIs: errNetinfoPrefix6NoIP,
				wantIn: "netinfo: prefix6 set without ipv6 assignment",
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
				if len(tc.rec) != netinfoLen {
					t.Fatalf("fixture width = %d, want %d", len(tc.rec), netinfoLen)
				}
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

	t.Run("dual-stack forms accepted", func(t *testing.T) {
		withV6 := func(b []byte) {
			copy(b[8:24], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
		}
		cases := []struct {
			name   string
			mutate func(b []byte)
			wantP6 int
			wantV6 string
		}{
			{name: "tun6 with prefix6", mutate: func(b []byte) { withV6(b); b[24] = 64 }, wantP6: 64, wantV6: "2001:db8::1"},
			{name: "tun6 with prefix6 0 (no guidance)", mutate: withV6, wantP6: 0, wantV6: "2001:db8::1"},
			{name: "prefix6 128 boundary", mutate: func(b []byte) { withV6(b); b[24] = 128 }, wantP6: 128, wantV6: "2001:db8::1"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rec := base(tc.mutate)
				back, err := decodeNetinfo(bytes.NewReader(rec))
				if err != nil {
					t.Fatalf("decode % x: %v", rec, err)
				}
				if !back.tun6.IsValid() || back.tun6.String() != tc.wantV6 || back.prefix6 != tc.wantP6 {
					t.Fatalf("decode = %+v, want tun6 %s prefix6 %d", back, tc.wantV6, tc.wantP6)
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
		full := base(func([]byte) {})
		for n := 1; n < netinfoLen; n++ {
			_, err := decodeNetinfo(bytes.NewReader(full[:n]))
			if err == nil {
				t.Fatalf("err = nil at %d bytes, want truncated-record error", n)
			}
			if want := fmt.Sprintf("netinfo: truncated record (got %d of 28 bytes)", n); err.Error() != want {
				t.Fatalf("err = %q at %d bytes, want %q", err.Error(), n, want)
			}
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

// ---------------------------------------------------------------------------
// Wire order: the record frame precedes every packet frame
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
		// bytes for the assigned ip, prefix 0 (flag-path server), the
		// default MTU, and v6 off. If a packet frame had been written
		// first, these 28 bytes would be the packet's header and this
		// comparison would fail.
		recBuf := make([]byte, netinfoLen)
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
		if rec.tunIP.String() != "10.77.0.2" || rec.prefix != 0 || rec.mtu != 1420 ||
			rec.tun6.IsValid() || rec.prefix6 != 0 {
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
			if err := writeNetinfoRecord(srv, netip.MustParseAddr("10.77.0.2"), netip.Addr{}, 24, 0, 1420); err != nil {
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
			t.Fatalf("first frame length = %d, want %d (9 header + 28 record + %d overhead)", got, 9+netinfoLen+oh, oh)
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
// Flag-path log line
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

	t.Run("positive prefix logs decimal", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		cli := newFakeTun("cli0")
		installFakeTuns(t, cli)

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// A v2 server that writes the record with prefix 24 (the conf-path
		// shape) and then holds the session open.
		startNetinfoV2Server(t, ctx, addr, clients, 24, 1420, true)

		// The fixture server pins its own throwaway identity; this test
		// asserts the prefix-24 record renders as decimal, so identity is
		// orthogonal to the assertion and --insecure-unpinned is the right opt-out.
		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		go func() {
			cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
				strings.NewReader("never-read"), io.Discard, cstderr)
		}()
		waitFor(t, 5*time.Second, "the prefixed netinfo log line", func() bool {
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
				if err := writeNetinfoRecord(c, ip, netip.Addr{}, prefix, 0, mtu); err != nil {
					return
				}
				<-ctx.Done()
				_ = c.Close()
			}()
		}
	}()
}

// ---------------------------------------------------------------------------
// Stdio plane: zero record bytes
// ---------------------------------------------------------------------------

// TestStdioNoNetinfoRecord asserts stdio-plane v2 sessions carry no record:
// the downlink is exactly the daemon's stdin bytes (no 28-byte record prefix)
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

// TestNetinfoRecordRefusesMTUOverflow pins the write-side 16-bit guard:
// the record encoder refuses an out-of-range MTU instead of
// silently truncating it (65536 -> 0, 66956 -> 1420). The guard precedes any
// I/O, so a nil Conn proves nothing was written for a rejected record.
func TestNetinfoRecordRefusesMTUOverflow(t *testing.T) {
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

// TestNetinfoV1RefusedBeforeWidth pins the version-first check: the decoder checks the
// version byte FIRST, so a real 10-byte v1 record (the original width) is
// refused as soon as its first byte is in hand. The pre-fix reader wanted all
// 28 bytes up front and hung whenever the v1 writer kept the connection open.
func TestNetinfoV1RefusedBeforeWidth(t *testing.T) {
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
				t.Fatal("decoder waited for the 28-byte width before refusing the version (the pre-fix hang)")
			}
		})
	}
}

func versionName(v byte) string {
	switch v {
	case 0:
		return "version 0"
	case 1:
		return "version 1 (original width)"
	default:
		return "future version"
	}
}
