package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// poolFreeAddresses returns n free 127.0.0.1:port addresses. Each probe listener
// is closed immediately so the address is free for the pool to bind.
func poolFreeAddresses(t *testing.T, n int) []string {
	t.Helper()
	addrs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("find free TCP address: %v", err)
		}
		addr := ln.Addr().String()
		if err := ln.Close(); err != nil {
			t.Fatalf("close free-address probe: %v", err)
		}
		addrs = append(addrs, addr)
	}
	return addrs
}

// TestPortPoolParse verifies that a comma-separated pool becomes full host:port
// addresses and that surrounding whitespace is tolerated.
func TestPortPoolParse(t *testing.T) {
	addrs, err := ParsePortPool("127.0.0.1", "4000, 4001 ,4002")
	if err != nil {
		t.Fatalf("ParsePortPool: %v", err)
	}
	want := []string{"127.0.0.1:4000", "127.0.0.1:4001", "127.0.0.1:4002"}
	if len(addrs) != len(want) {
		t.Fatalf("ParsePortPool len = %d, want %d", len(addrs), len(want))
	}
	for i := range want {
		if addrs[i] != want[i] {
			t.Fatalf("ParsePortPool[%d] = %q, want %q", i, addrs[i], want[i])
		}
	}

	addrs, err = ParsePortPool("  127.0.0.1  ", " 4000 ")
	if err != nil {
		t.Fatalf("ParsePortPool with whitespace: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != "127.0.0.1:4000" {
		t.Fatalf("ParsePortPool whitespace result = %v", addrs)
	}
}

// TestPortPoolValidation rejects every malformed pool shape.
func TestPortPoolValidation(t *testing.T) {
	tooMany := make([]string, 0, maxPoolSize+1)
	for port := 1; port <= maxPoolSize+1; port++ {
		tooMany = append(tooMany, strconv.Itoa(port))
	}
	cases := []struct {
		name string
		host string
		raw  string
	}{
		{"empty host", "", "4000"},
		{"empty ports", "127.0.0.1", ""},
		{"empty element", "127.0.0.1", "4000,"},
		{"leading empty element", "127.0.0.1", ",4000"},
		{"non-numeric", "127.0.0.1", "abc"},
		{"zero", "127.0.0.1", "0"},
		{"too large", "127.0.0.1", "65536"},
		{"negative", "127.0.0.1", "-1"},
		{"duplicate", "127.0.0.1", "4000,4000"},
		{"too many", "127.0.0.1", strings.Join(tooMany, ",")},
	}
	for _, tc := range cases {
		if _, err := ParsePortPool(tc.host, tc.raw); err == nil {
			t.Fatalf("%s: ParsePortPool accepted %q", tc.name, tc.raw)
		}
	}
}

// TestPortPoolRejectsUnix rejects a port pool on a Unix transport and an empty
// pool on TCP.
func TestPortPoolRejectsUnix(t *testing.T) {
	ctx := context.Background()

	if _, err := ListenPoolContext(ctx, "unix", []string{"/tmp/portpool.sock"}, "plain", nil); err == nil {
		t.Fatalf("ListenPoolContext accepted unix network")
	} else if !strings.Contains(err.Error(), "tcp") {
		t.Fatalf("ListenPoolContext unix error = %v, want tcp mention", err)
	}

	if _, err := DialPoolContext(ctx, "unix", []string{"/tmp/portpool.sock"}, "plain", nil); err == nil {
		t.Fatalf("DialPoolContext accepted unix network")
	} else if !strings.Contains(err.Error(), "tcp") {
		t.Fatalf("DialPoolContext unix error = %v, want tcp mention", err)
	}

	if _, err := ListenPoolContext(ctx, "tcp", nil, "plain", nil); err == nil {
		t.Fatalf("ListenPoolContext accepted empty pool")
	}
	if _, err := DialPoolContext(ctx, "tcp", []string{}, "plain", nil); err == nil {
		t.Fatalf("DialPoolContext accepted empty pool")
	}
}

// TestListenPoolBinding binds a three-member pool, accepts the first dial, and
// proves a live handshake and data round trip on the returned session.
func TestListenPoolBinding(t *testing.T) {
	addrs := poolFreeAddresses(t, 3)
	ctx := context.Background()

	type result struct {
		c   *Conn
		err error
	}
	serverCh := make(chan result, 1)
	go func() {
		c, err := ListenPoolContext(ctx, "tcp", addrs, "plain", nil)
		serverCh <- result{c: c, err: err}
	}()

	// Let the goroutine bind every member before the client dials.
	time.Sleep(50 * time.Millisecond)

	client, err := DialPoolContext(ctx, "tcp", addrs, "plain", nil)
	if err != nil {
		t.Fatalf("DialPoolContext: %v", err)
	}
	defer client.Close()

	res := <-serverCh
	if res.err != nil {
		t.Fatalf("ListenPoolContext: %v", res.err)
	}
	server := res.c
	defer server.Close()

	handshake(t, client, server)

	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("server received %q, want %q", buf, "ping")
	}

	if _, err := server.Write([]byte("pong")); err != nil {
		t.Fatalf("server write: %v", err)
	}
	buf = make([]byte, 4)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("client received %q, want %q", buf, "pong")
	}
}

// TestListenPoolClosesUnused proves the listeners that did not accept the session
// are closed, so every pool address can be bound again.
func TestListenPoolClosesUnused(t *testing.T) {
	addrs := poolFreeAddresses(t, 3)
	ctx := context.Background()

	type result struct {
		c   *Conn
		err error
	}
	serverCh := make(chan result, 1)
	go func() {
		c, err := ListenPoolContext(ctx, "tcp", addrs, "plain", nil)
		serverCh <- result{c: c, err: err}
	}()

	time.Sleep(50 * time.Millisecond)

	client, err := DialPoolContext(ctx, "tcp", addrs, "plain", nil)
	if err != nil {
		t.Fatalf("DialPoolContext: %v", err)
	}
	defer client.Close()

	res := <-serverCh
	if res.err != nil {
		t.Fatalf("ListenPoolContext: %v", res.err)
	}
	server := res.c
	defer server.Close()

	handshake(t, client, server)

	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("pool listener still bound at %s: %v", addr, err)
		}
		if err := ln.Close(); err != nil {
			t.Fatalf("close rebind listener %s: %v", addr, err)
		}
	}
}

// TestDialPoolSelectsMember dials two live members repeatedly and requires both
// to be selected at least once over 30 trials. The assertion is tolerant: it
// does not demand an exact distribution.
func TestDialPoolSelectsMember(t *testing.T) {
	ctx := context.Background()

	listeners := make([]net.Listener, 2)
	addrs := make([]string, 2)
	for i := 0; i < 2; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen member %d: %v", i, err)
		}
		listeners[i] = ln
		addrs[i] = ln.Addr().String()
	}

	hits := make(chan string, 64)
	var acceptWG sync.WaitGroup
	var handshakeWG sync.WaitGroup

	for i, ln := range listeners {
		addr := addrs[i]
		acceptWG.Add(1)
		go func(ln net.Listener, addr string) {
			defer acceptWG.Done()
			for {
				nc, err := ln.Accept()
				if err != nil {
					return
				}
				hits <- addr
				srv, err := NewConnWithPolicy(nc, NewPolicy(), "plain", nil, false)
				if err != nil {
					_ = nc.Close()
					continue
				}
				handshakeWG.Add(1)
				go func(c *Conn) {
					defer handshakeWG.Done()
					_ = c.Handshake()
					_ = c.Close()
				}(srv)
			}
		}(ln, addr)
	}

	defer func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
		acceptWG.Wait()
		handshakeWG.Wait()
	}()

	seen := make(map[string]bool, 2)
	for trial := 0; trial < 30; trial++ {
		client, err := DialPoolContext(ctx, "tcp", addrs, "plain", nil)
		if err != nil {
			t.Fatalf("trial %d dial: %v", trial, err)
		}
		if err := client.Handshake(); err != nil {
			client.Close()
			t.Fatalf("trial %d handshake: %v", trial, err)
		}
		client.Close()

		select {
		case addr := <-hits:
			seen[addr] = true
		case <-time.After(2 * time.Second):
			t.Fatalf("trial %d: no listener recorded the accepted connection", trial)
		}
	}

	if !seen[addrs[0]] || !seen[addrs[1]] {
		t.Fatalf("selection never hit both members: %v", seen)
	}
}

// TestDialPoolFallback requires success when the pool contains one dead port and
// one live member. The random start may hit the dead port; fallback must still
// reach the live member.
func TestDialPoolFallback(t *testing.T) {
	ctx := context.Background()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen live member: %v", err)
	}
	defer ln.Close()
	liveAddr := ln.Addr().String()

	// TEST-NET-1 (RFC 5737): no local process can accept a connect to this
	// address, so the member fails its dial deterministically (refused or,
	// when routed to a black hole, after dialAttemptTimeout). A
	// probed-then-closed loopback port raced ephemeral-port reuse: an
	// unrelated process could rebind it before the pool dialed, turning the
	// "dead" member's connect into a success and its handshake into a
	// broken pipe with no fallback.
	_, deadPort, err := net.SplitHostPort(poolFreeAddresses(t, 1)[0])
	if err != nil {
		t.Fatalf("split dead port: %v", err)
	}
	deadAddr := net.JoinHostPort("192.0.2.1", deadPort)

	done := make(chan struct{})
	go func() {
		defer close(done)
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		srv, err := NewConnWithPolicy(nc, NewPolicy(), "plain", nil, false)
		if err != nil {
			_ = nc.Close()
			return
		}
		_ = srv.Handshake()
		_ = srv.Close()
	}()

	addrs := []string{deadAddr, liveAddr}
	client, err := DialPoolContext(ctx, "tcp", addrs, "plain", nil)
	if err != nil {
		t.Fatalf("DialPoolContext fallback: %v", err)
	}
	defer client.Close()

	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("live member did not finish the session")
	}
}

// TestPortPoolTCPRoundTrip is a full bidirectional round trip through the pool,
// including EOF on both sides.
func TestPortPoolTCPRoundTrip(t *testing.T) {
	addrs := poolFreeAddresses(t, 2)
	ctx := context.Background()

	type result struct {
		c   *Conn
		err error
	}
	serverCh := make(chan result, 1)
	go func() {
		c, err := ListenPoolContext(ctx, "tcp", addrs, "plain", nil)
		serverCh <- result{c: c, err: err}
	}()

	time.Sleep(50 * time.Millisecond)

	client, err := DialPoolContext(ctx, "tcp", addrs, "plain", nil)
	if err != nil {
		t.Fatalf("DialPoolContext: %v", err)
	}
	defer client.Close()

	res := <-serverCh
	if res.err != nil {
		t.Fatalf("ListenPoolContext: %v", res.err)
	}
	server := res.c
	defer server.Close()

	handshake(t, client, server)

	clientPayload := []byte("client-payload")
	if _, err := client.Write(clientPayload); err != nil {
		t.Fatalf("client write: %v", err)
	}
	got := make([]byte, len(clientPayload))
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatalf("server read client payload: %v", err)
	}
	if string(got) != string(clientPayload) {
		t.Fatalf("server got %q, want %q", got, clientPayload)
	}

	serverPayload := []byte("server-payload")
	if _, err := server.Write(serverPayload); err != nil {
		t.Fatalf("server write: %v", err)
	}
	got = make([]byte, len(serverPayload))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatalf("client read server payload: %v", err)
	}
	if string(got) != string(serverPayload) {
		t.Fatalf("client got %q, want %q", got, serverPayload)
	}

	// Tunnel-layer EOF in both directions.
	if err := client.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}
	if _, err := server.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("server EOF = %v, want io.EOF", err)
	}

	if err := server.CloseWrite(); err != nil {
		t.Fatalf("server CloseWrite: %v", err)
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("client EOF = %v, want io.EOF", err)
	}
}

// TestPortPoolCancelBind cancels the context before binding and requires prompt
// return plus listener cleanup.
func TestPortPoolCancelBind(t *testing.T) {
	addrs := poolFreeAddresses(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	_, err := ListenPoolContext(ctx, "tcp", addrs, "plain", nil)
	if err == nil {
		t.Fatalf("cancelled ListenPoolContext returned nil error")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ListenPoolContext error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancelled bind took %s, want prompt return", elapsed)
	}

	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("listener not closed at %s: %v", addr, err)
		}
		_ = ln.Close()
	}
}

// TestPortPoolCancelAccept starts the pool, blocks with no dialer, cancels, and
// requires prompt return plus listener cleanup.
func TestPortPoolCancelAccept(t *testing.T) {
	addrs := poolFreeAddresses(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type result struct {
		c   *Conn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := ListenPoolContext(ctx, "tcp", addrs, "plain", nil)
		ch <- result{c: c, err: err}
	}()

	// Let the listeners bind before cancelling.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case res := <-ch:
		if res.err == nil {
			if res.c != nil {
				res.c.Close()
			}
			t.Fatalf("cancelled pool accept returned a session with nil error")
		}
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("cancelled pool accept error = %v, want context.Canceled", res.err)
		}
		if res.c != nil {
			res.c.Close()
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("pool accept did not return promptly after cancellation")
	}

	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("listener not closed after cancel at %s: %v", addr, err)
		}
		_ = ln.Close()
	}
}

// TestPortPoolDuplicateAddr checks that binding the same address twice fails and
// leaves no listener behind.
func TestPortPoolDuplicateAddr(t *testing.T) {
	addr := poolFreeAddresses(t, 1)[0]

	_, err := ListenPoolContext(context.Background(), "tcp", []string{addr, addr}, "plain", nil)
	if err == nil {
		t.Fatalf("duplicate pool addresses accepted")
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("duplicate bind left a listener bound at %s: %v", addr, err)
	}
	_ = ln.Close()
}
