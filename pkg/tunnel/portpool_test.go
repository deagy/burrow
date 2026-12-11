package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// poolFreeAddresses returns n free 127.0.0.1:port addresses. Each probe listener
// is closed immediately so the address is free for the pool to bind.
//
// The addresses come from the private port range the serve suite established
// (servePortBase) rather than from `:0`, and that choice is the point of this
// helper: the kernel reissues a just-closed ephemeral port to whoever asks next,
// so a pool member probed from the ephemeral range could be rebound by another
// process between the probe and the pool's bind. Two failures came out of that,
// both seen under -race: the dial failing with "connect: connection refused"
// (the port had been taken), and a dial that "succeeded" against somebody
// else's socket on the recycled port — the pool's own listeners then stayed
// parked in Accept forever, and the client's connection came back reset. The
// same lesson is recorded in TestDialPoolFallsBackOnDeadMember, and
// serveFreeAddresses exists for the same reason.
func poolFreeAddresses(t *testing.T, n int) []string {
	t.Helper()
	return serveFreeAddresses(t, n)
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

// dialPoolReady dials a pool whose listener goroutine the test started itself,
// and returns only a connection that is still live and idle.
//
// The three suites below start ListenPoolContext on a goroutine and then dial.
// The old code slept 50ms in between, which is a bet on the scheduler rather
// than a synchronisation point, and the bet loses two ways:
//
//   - DialPoolContext tries each member exactly once, so dialing while the
//     listener goroutine is still binding means a member that is not bound yet
//     answers ECONNREFUSED. When the dial happened to try that member last the
//     whole call failed — "connect: connection refused" at portpool_test.go:191
//     in an earlier run. Retrying the dial is how the serve suite solves the same
//     problem (dialServeAddr), and a bind probe instead would race the pool's own
//     bind, or be accepted by it and steal the session slot the test still wants.
//   - A connection can also come back established and then die before the
//     handshake — that is what a recycled port handed to another process looks
//     like from here, and it is worse than a refused dial: the dial "succeeds",
//     every pool listener stays parked in Accept, and the test's `<-serverCh`
//     blocks until the package timeout dumps a thousand goroutines. So each
//     candidate connection is checked with poolConnLive, and a dead one is
//     dropped and dialed again rather than handed back.
//
// The window is bounded, so a pool that is genuinely broken still fails — at the
// end of the window, with the last error.
func dialPoolReady(t *testing.T, ctx context.Context, addrs []string) *Conn {
	t.Helper()
	const (
		window = 10 * time.Second
		// idleProbe is how long a fresh connection is watched for the death that
		// says it is not the pool's session. Nothing is sent before the handshake,
		// so this is only waiting for an RST that arrives as soon as the wrong
		// socket is reached: a scheduling bound, not a protocol timeout.
		idleProbe = 250 * time.Millisecond
		interval  = 20 * time.Millisecond
	)
	deadline := time.Now().Add(window)
	for {
		client, err := DialPoolContext(ctx, "tcp", addrs, "plain", nil)
		switch {
		case err != nil:
			// Nothing bound yet, or every member refused: try again.
		case poolConnLive(t, client, idleProbe):
			return client
		default:
			// The socket is not a session the pool will serve; no handshake can
			// start on it, so drop it and dial again.
			_ = client.Close()
			err = errPoolConnDiscarded
		}
		if time.Now().After(deadline) {
			t.Fatalf("no usable pool connection within %s (last attempt: %v)", window, err)
		}
		time.Sleep(interval)
	}
}

// errPoolConnDiscarded labels a dial that connected to a socket which was not a
// usable pool session, so the retry loop can say why it is still trying.
var errPoolConnDiscarded = errors.New("connection died before the handshake")

// poolConnLive reports whether a freshly dialled pool connection is a live, idle
// session — the state it has to be in before the test drives the handshake.
//
// The check is a read with a deadline. The handshake has not started, so a
// healthy connection has nothing to read and the read times out, while a
// connection the pool discarded answers with a reset or an EOF. A byte arriving
// here would be a protocol surprise, so it fails the test instead of being
// swallowed ahead of the caller's framing.
func poolConnLive(t *testing.T, c *Conn, wait time.Duration) bool {
	t.Helper()
	raw := c.nc
	if raw == nil {
		return true // not a TCP transport: nothing to observe
	}
	if err := raw.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatalf("set read deadline on pool connection: %v", err)
	}
	defer func() { _ = raw.SetReadDeadline(time.Time{}) }()
	n, err := raw.Read(make([]byte, 1))
	if n > 0 {
		t.Fatalf("pool connection carried %d byte(s) before the handshake", n)
	}
	if err == nil {
		return false // EOF: the peer closed it
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return false // reset, refused, or any other death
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

	client := dialPoolReady(t, ctx, addrs)
	defer func() { _ = client.Close() }()

	res := <-serverCh
	if res.err != nil {
		t.Fatalf("ListenPoolContext: %v", res.err)
	}
	server := res.c
	defer func() { _ = server.Close() }()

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
// are closed, so no pool address is still being listened on.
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

	client := dialPoolReady(t, ctx, addrs)
	defer func() { _ = client.Close() }()

	res := <-serverCh
	if res.err != nil {
		t.Fatalf("ListenPoolContext: %v", res.err)
	}
	server := res.c
	defer func() { _ = server.Close() }()

	handshake(t, client, server)

	for _, addr := range addrs {
		requireListenerClosed(t, addr)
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
			_ = client.Close()
			t.Fatalf("trial %d handshake: %v", trial, err)
		}
		_ = client.Close()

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
	defer func() { _ = ln.Close() }()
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
	defer func() { _ = client.Close() }()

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

	client := dialPoolReady(t, ctx, addrs)
	defer func() { _ = client.Close() }()

	res := <-serverCh
	if res.err != nil {
		t.Fatalf("ListenPoolContext: %v", res.err)
	}
	server := res.c
	defer func() { _ = server.Close() }()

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

	// A rebind is not the release proof: Go listeners do not set SO_REUSEADDR,
	// so a TIME_WAIT on the number, or a foreign LISTEN from a concurrent run
	// over the shared private range, refuses it while this process holds no
	// socket at all. The procfs check is the proof (helpers_test.go).
	for _, addr := range addrs {
		requireListenerClosed(t, addr)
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
				_ = res.c.Close()
			}
			t.Fatalf("cancelled pool accept returned a session with nil error")
		}
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("cancelled pool accept error = %v, want context.Canceled", res.err)
		}
		if res.c != nil {
			_ = res.c.Close()
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("pool accept did not return promptly after cancellation")
	}

	// The same rebind unsoundness the cancellation tests already migrated
	// away from (helpers_test.go): TIME_WAIT or a foreign LISTEN in the shared
	// private range can refuse a rebind after the socket is provably gone.
	for _, addr := range addrs {
		requireListenerClosed(t, addr)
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

	requireListenerClosed(t, addr)
}

// TestPoolDialOrderExactPermutation is the deterministic half of the
// shuffle pin: with a scripted sequence of Fisher-Yates picks, the order
// is exactly computable, so the expected permutation is pinned byte-for-byte
// rather than sampled.
//
// Two of the cases are orders a rotation cannot produce at all: a rotation that
// starts at s emits s, s+1, s+2, ... so order[1] == (order[0]+1)%n always. The
// cases below include order[1] == order[0]-1 and order[1] == order[0]+2, which
// is why they fail against the old (start+i)%len loop.
func TestPoolDialOrderExactPermutation(t *testing.T) {
	cases := []struct {
		name  string
		n     int
		picks []int
		want  []int
	}{
		{name: "single member", n: 1, picks: nil, want: []int{0}},
		{name: "two members swapped", n: 2, picks: []int{0}, want: []int{1, 0}},
		{name: "two members kept", n: 2, picks: []int{1}, want: []int{0, 1}},
		{
			// i=2 pick 0: [0 1 2] -> [2 1 0]; i=1 pick 1: unchanged.
			name: "three members, fallback not a rotation", n: 3, picks: []int{0, 1}, want: []int{2, 1, 0},
		},
		{
			// i=3 pick 0: [0 1 2 3] -> [3 1 2 0]; i=2 pick 0: -> [2 1 3 0];
			// i=1 pick 1: unchanged. order[1] is 1, order[0]-1, and a rotation
			// starting at 2 would put 3 next: this order is unreachable.
			name: "four members, fallback not a rotation", n: 4, picks: []int{0, 0, 1}, want: []int{2, 1, 3, 0},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := &scriptedIndex{picks: tc.picks}
			got, err := shuffleOrder(tc.n, src.next)
			if err != nil {
				t.Fatalf("shuffleOrder: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("order = %v, want %v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("order = %v, want %v", got, tc.want)
				}
			}
			if !src.exhausted() {
				t.Fatalf("shuffleOrder consumed %d of %d scripted picks, want all of them", src.drawn, len(tc.picks))
			}
		})
	}
}

// TestPoolDialOrderCoversEveryPermutation is the exact, non-statistical proof
// that the fallback is shuffled and not rotated.
//
// Fisher-Yates over n members consumes one pick per swap position, so the pick
// sequences form a product space of exactly n! elements, and the map from
// sequence to permutation is a bijection: enumerating every sequence must
// therefore reach every permutation, each once. A rotation reaches n orders at
// most. For n=4 that is 24 versus 4 — the whole gap is the bug, and it is
// checked by enumeration, not by sampling.
func TestPoolDialOrderCoversEveryPermutation(t *testing.T) {
	const n = 4

	// One pick per swap position, each drawn from [0,i], so the sequence space
	// is 4*3*2 = 24 = n!.
	total := 1
	for i := 1; i < n; i++ {
		total *= i + 1
	}
	if total != 24 {
		t.Fatalf("expected 24 pick sequences for %d members, got %d", n, total)
	}

	seen := make(map[string]int, total)
	for seq := 0; seq < total; seq++ {
		// Decode seq into one pick per swap position: position i draws from
		// [0,i], so it is the digit of seq with weight i+1.
		rem := seq
		picks := make([]int, 0, n-1)
		for i := n - 1; i > 0; i-- {
			picks = append(picks, rem%(i+1))
			rem /= i + 1
		}
		src := &scriptedIndex{picks: picks}
		order, err := shuffleOrder(n, src.next)
		if err != nil {
			t.Fatalf("sequence %d: shuffleOrder: %v", seq, err)
		}
		if !src.exhausted() {
			t.Fatalf("sequence %d: consumed %d of %d picks", seq, src.drawn, len(picks))
		}
		seen[fmt.Sprint(order)]++
	}

	if len(seen) != total {
		t.Fatalf("pick sequences produced %d distinct orders, want %d: the order is not a full shuffle", len(seen), total)
	}
	for order, count := range seen {
		if count != 1 {
			t.Fatalf("order %s produced by %d pick sequences, want 1", order, count)
		}
	}
}

// TestPoolDialOrderShuffledDistribution is the statistical half of the
// shuffle pin: over the real crypto/rand source, the first choice stays
// uniform (the existing pin) and the fallback order behind it does too.
//
// The bounds are deliberately loose — roughly seven standard deviations from
// the expectation — so the test cannot flake while still refusing the old
// behaviour outright: a rotation puts every trial in exactly one cell of the
// second-position table, so the other cells hold zero and fail a floor bound
// by construction, not by chance.
func TestPoolDialOrderShuffledDistribution(t *testing.T) {
	const (
		n       = 4
		trials  = 4000
		firstLo = 700  // expected 1000 per first position
		firstHi = 1300 // ~9.5 sigma away from 1000
		// secondLo/secondHi bound each (first, second) pair: expected 333,
		// sigma about 16, so the bounds sit more than 10 sigma out.
		secondLo = 200
		secondHi = 470
	)

	first := make([]int, n)
	second := make([][n]int, n)
	rotationSuccessors := 0

	for i := 0; i < trials; i++ {
		order, err := poolDialOrder(n)
		if err != nil {
			t.Fatalf("trial %d: poolDialOrder: %v", i, err)
		}
		if len(order) != n {
			t.Fatalf("trial %d: order %v is not %d long", i, order, n)
		}
		seen := make(map[int]bool, n)
		for _, idx := range order {
			if idx < 0 || idx >= n || seen[idx] {
				t.Fatalf("trial %d: order %v is not a permutation", i, order)
			}
			seen[idx] = true
		}
		head := order[0]
		first[head]++
		second[head][order[1]]++
		if order[1] == (head+1)%n {
			rotationSuccessors++
		}
	}

	for idx, count := range first {
		if count < firstLo || count > firstHi {
			t.Errorf("member %d was first choice %d times in %d trials, want %d..%d", idx, count, trials, firstLo, firstHi)
		}
	}
	for head, successors := range second {
		for succ, count := range successors {
			if succ == head {
				if count != 0 {
					t.Errorf("member %d followed itself %d times, want 0: each member is tried at most once", head, count)
				}
				continue
			}
			if count < secondLo || count > secondHi {
				t.Errorf("member %d followed %d %d times in %d trials, want %d..%d", succ, head, count, trials, secondLo, secondHi)
			}
		}
	}
	// A rotation puts the whole distribution in one successor cell per head,
	// i.e. rotationSuccessors == trials. The uniform expectation is a third of
	// that; anything above two thirds is rotation-shaped.
	if rotationSuccessors*3 > trials*2 {
		t.Errorf("%d of %d orders had successor (first+1)%%%d, want well under two thirds: the fallback rotates",
			rotationSuccessors, trials, n)
	}
}

// scriptedIndex replays a fixed sequence of Fisher-Yates picks. It records
// every draw and fails when asked for a pick it does not hold, so a test pins
// both the resulting order and the number of draws the algorithm makes.
type scriptedIndex struct {
	picks []int
	drawn int
	err   error
}

// next returns the next scripted pick, which must lie in [0,m).
func (s *scriptedIndex) next(m int) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if s.drawn >= len(s.picks) {
		s.err = fmt.Errorf("index source exhausted after %d picks", len(s.picks))
		return 0, s.err
	}
	v := s.picks[s.drawn]
	s.drawn++
	if v < 0 || v >= m {
		s.err = fmt.Errorf("pick %d out of range [0,%d)", v, m)
		return 0, s.err
	}
	return v, nil
}

// exhausted reports whether every scripted pick was consumed and no draw
// failed.
func (s *scriptedIndex) exhausted() bool { return s.err == nil && s.drawn == len(s.picks) }

// countingListener holds a listener that records every connection it accepts
// and keeps those connections open, so a test can count how many times a pool
// member was reached. Accepted sockets are closed when the test ends.
type countingListener struct {
	addr  string
	mu    sync.Mutex
	conns []net.Conn
}

// startCountingListener binds addr and records its accepts. Pass
// "127.0.0.1:0" for a member whose port must not collide with another test
// binary's private-range ports; pass a probed address when the pool itself has
// to name the member.
func startCountingListener(t *testing.T, addr string) *countingListener {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	c := &countingListener{addr: ln.Addr().String()}
	t.Cleanup(func() {
		_ = ln.Close()
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, nc := range c.conns {
			_ = nc.Close()
		}
	})
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			c.mu.Lock()
			c.conns = append(c.conns, nc)
			c.mu.Unlock()
		}
	}()
	return c
}

// deadPoolAddresses returns n loopback addresses that refuse a connect, so a
// pool test can put dead members in front of a live one. They are probed free
// from the private port range and then dial-checked immediately, because a port
// another process has taken would turn a dead member into a live one — the same
// recycled-port trap the pool suites document — and the accept tally would then
// measure the wrong thing.
func deadPoolAddresses(t *testing.T, n int) []string {
	t.Helper()
	addrs := serveFreeAddresses(t, n)
	for _, addr := range addrs {
		nc, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = nc.Close()
			t.Skipf("dead pool member %s was taken by another process before the dial", addr)
		}
	}
	return addrs
}

// accepts reports how many connections have been recorded. The count is polled
// with a deadline because an accept lands asynchronously after the dial
// returns: want is the exact number the test expects.
func (c *countingListener) acceptsWithin(t *testing.T, want int, wait time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		c.mu.Lock()
		got := len(c.conns)
		c.mu.Unlock()
		if got >= want || time.Now().After(deadline) {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// awaitTotalAccepts waits until the listeners together have recorded want
// connections, and returns that total. An accept is recorded on the server side
// after the client's dial has already returned, so a test that counts accepts
// after the last dial has to wait for the tally to settle before it can call a
// shortfall real.
func awaitTotalAccepts(t *testing.T, listeners []*countingListener, want int, wait time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		total := 0
		for _, l := range listeners {
			l.mu.Lock()
			total += len(l.conns)
			l.mu.Unlock()
		}
		if total >= want || time.Now().After(deadline) {
			return total
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestDialPoolFallbackShuffledReachesLiveMember drives the framed pool dialer
// over a three-member pool whose leading members are down, so the attempt has
// to fall back from wherever the shuffle put the live member.
//
// Each trial must succeed and must produce exactly one accepted connection on
// the live member: one accept per dial is the at-most-once-per-member rule seen
// from the server side, and "the leading members are dead" is what makes the
// fallback path, not the first choice, the thing under test.
func TestDialPoolFallbackShuffledReachesLiveMember(t *testing.T) {
	ctx := context.Background()
	const trials = 6

	dead := deadPoolAddresses(t, 2)
	live := startCountingListener(t, "127.0.0.1:0")
	addrs := append(append([]string{}, dead...), live.addr)

	for trial := 0; trial < trials; trial++ {
		client, err := DialPoolContext(ctx, "tcp", addrs, "plain", nil)
		if err != nil {
			t.Fatalf("trial %d: DialPoolContext with two dead leading members: %v", trial, err)
		}
		_ = client.Close()
	}

	if got := live.acceptsWithin(t, trials, 2*time.Second); got != trials {
		t.Fatalf("live member accepted %d connections in %d dials, want %d: each member is tried at most once",
			got, trials, trials)
	}
}

// TestDialPoolDeadFirstStillDialsLive puts the dead member at the head of a
// two-member pool and requires the dial to reach the live member every time.
// The shuffle decides which member is tried first, so the trials cover both
// orders; either way the survivor is the live member and exactly one
// connection lands, which is the at-most-once rule seen from the server side.
func TestDialPoolDeadFirstStillDialsLive(t *testing.T) {
	ctx := context.Background()
	const trials = 8

	dead := deadPoolAddresses(t, 1)
	live := startCountingListener(t, "127.0.0.1:0")
	addrs := append(append([]string{}, dead...), live.addr)

	for trial := 0; trial < trials; trial++ {
		client, err := DialPoolContext(ctx, "tcp", addrs, "plain", nil)
		if err != nil {
			t.Fatalf("trial %d: DialPoolContext with a dead first member: %v", trial, err)
		}
		_ = client.Close()
	}

	if got := live.acceptsWithin(t, trials, 2*time.Second); got != trials {
		t.Fatalf("live member accepted %d connections in %d dials, want %d", got, trials, trials)
	}
}

// TestDialPoolExhaustedReportsEveryMemberCause pins what a fully failed pool
// attempt reports. A single lastErr made the error describe only whichever
// member the shuffle happened to try last, so an operator could not tell one
// wrong port from a whole pool down, and the address that failed first
// disappeared from the message entirely. Every member's cause must be present,
// each named by its own address, the terminal line must keep its prefix, and
// errors.Is must still find the LAST member's error identity — the one the old
// single-cause error carried — because the joined error puts that cause first.
func TestDialPoolExhaustedReportsEveryMemberCause(t *testing.T) {
	addrs := deadPoolAddresses(t, 2)

	client, err := DialPoolContext(context.Background(), "tcp", addrs, "plain", nil)
	if client != nil {
		_ = client.Close()
		t.Fatalf("DialPoolContext returned a conn for a fully dead pool: %v", client)
	}
	if err == nil {
		t.Fatal("DialPoolContext returned nil error for a fully dead pool")
	}

	msg := err.Error()
	const prefix = "tunnel: pool dial failed: "
	if !strings.HasPrefix(msg, prefix) {
		t.Fatalf("error = %q, want the %q prefix", msg, prefix)
	}
	for _, addr := range addrs {
		if !strings.Contains(msg, addr) {
			t.Errorf("error = %q, must name every member; %s is missing", msg, addr)
		}
	}
	// The last cause leads the joined error, so the first reported member is
	// one of the pool's own addresses rather than a bare transport error.
	first := strings.SplitN(strings.TrimPrefix(msg, prefix), "\n", 2)[0]
	if !strings.HasPrefix(first, addrs[0]) && !strings.HasPrefix(first, addrs[1]) {
		t.Errorf("first reported cause = %q, want it to open with the address that failed", first)
	}
	// Every dead loopback member fails the same way, so this is the last
	// member's error identity, and it must survive the join: callers branch on
	// the underlying failure, exactly as they did on the single wrapped error.
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("errors.Is(err, syscall.ECONNREFUSED) = false for %q, want the last member's cause reachable", msg)
	}
}

// TestDialPoolCancelNamesPoolAndWrapsContext pins the cancellation shape
// against its sibling ListenPoolContext: a cancelled attempt says the pool was
// cancelled and how far it got, wraps the context error so callers can branch
// on it, and still names the member whose dial the cancellation ended. Before,
// a bare ctx.Err() came back with no mention of the pool at all — the same
// cancellation looked like a failed dial of an unknown address in the logs.
func TestDialPoolCancelNamesPoolAndWrapsContext(t *testing.T) {
	addrs := deadPoolAddresses(t, 2)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	client, err := DialPoolContext(ctx, "tcp", addrs, "plain", nil)
	if client != nil {
		_ = client.Close()
		t.Fatal("cancelled pool dial returned a conn")
	}
	if err == nil {
		t.Fatal("cancelled pool dial returned nil error")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("errors.Is(err, context.Canceled) = false for %q, want the context error wrapped", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "tunnel: pool dial cancelled after 1/2 members") {
		t.Errorf("error = %q, want it to name the pool and the 1/2 members attempted", msg)
	}
	if !strings.Contains(msg, addrs[0]) && !strings.Contains(msg, addrs[1]) {
		t.Errorf("error = %q, want it to also carry the member error that was in flight", msg)
	}
}
