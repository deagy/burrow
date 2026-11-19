package main

// reconnect_y2_test.go holds the SPEC-Y Y2 wiring proofs: the §Y2 trigger table
// driving a real reconnecting client against a fake daemon that is killed and
// respawned, the §Y4 stdio rules across a session gap (suspend, backpressure,
// nothing swallowed, no duplicate stdout), the §Y5 rule that a re-established
// session configures itself from the NEW session's own record, and the pinned
// attempt/ok/exhausted lines with their exit outcomes (AC-Y5, AC-Y6, AC-Y7,
// AC-Y8, AC-Y9).
//
// Everything here is observation-gated: each step waits for the log line or
// counter that proves the previous one landed. No sleep decides an ordering.

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deagy/burrow/auth"
	"github.com/deagy/burrow/tunnel"
)

// y2Server is the SPEC-Y "kill and respawn" fake: one address serving session
// after session, like a daemon that keeps being restarted. Every session runs a
// complete fresh handshake (auth, tunnel, and in packet mode its own
// network-info record carrying the address the test chose for that session
// index), and ends when the test commands it through end. Nothing about a
// previous session survives into the next one — that is the point.
type y2Server struct {
	t          *testing.T
	ctx        context.Context
	addr       string
	ring       string // client key ring path
	sk         testServerKey
	plane      string // "" stdio | "packet"
	ipFor      func(n int) netip.Addr
	ip6For     func(n int) netip.Addr
	prefix     int
	marker     string // stdio: prefix for one unique stdout line per session
	readUp     bool   // stdio: drain and record each session's up-direction bytes
	countRekey bool   // stdio: raw-drain and count REKEY frames instead

	sessions atomic.Int64 // accepted and established session indexes
	ready    atomic.Int64 // sessions whose handshake (and record) is done
	consumed atomic.Int64 // test-side: sessions already commanded to die
	upEOF    atomic.Int64 // stdio: sessions whose up-direction stream ended at a real EOF
	rekeys   atomic.Int64
	end      chan string // "truncate" | "eof" ends the current session

	mu     sync.Mutex
	upText []string // per-session up-direction text (1-based index padded at 0)
}

func newY2Server(t *testing.T, ctx context.Context, s *y2Server) *y2Server {
	t.Helper()
	s.mu.Lock()
	s.upText = []string{""}
	s.mu.Unlock()
	return s
}

// start begins accepting. The test controls when the address comes up, which is
// what lets the first dial itself be a reconnectable attempt.
func (s *y2Server) start() {
	s.t.Helper()
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		s.t.Fatalf("listen: %v", err)
	}
	go func() {
		<-s.ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.session(nc)
		}
	}()
}

func (s *y2Server) session(nc net.Conn) {
	n := int(s.sessions.Add(1))
	keyRing, err := auth.LoadKeyRing(s.ring)
	if err != nil {
		_ = nc.Close()
		return
	}
	sess, err := auth.ServerEstablish(s.ctx, nc, auth.ServerConfig{
		KeyRing: keyRing, Timeout: 5 * time.Second, ServerPrivateKeySeed: s.sk.seed, Plane: s.plane,
	})
	if err != nil {
		_ = nc.Close() // the admission refusal the §Y2 "rejected" row reads
		return
	}
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
	auth.Zeroize(sess)
	if err != nil {
		_ = nc.Close()
		return
	}
	if err := c.Handshake(); err != nil {
		_ = nc.Close()
		return
	}
	c.SetSeed(nil)
	if s.plane == "packet" {
		ip := netip.MustParseAddr("10.77.0.2")
		if s.ipFor != nil {
			ip = s.ipFor(n)
		}
		var ip6 netip.Addr
		if s.ip6For != nil {
			ip6 = s.ip6For(n)
		}
		pfx := s.prefix
		if pfx == 0 {
			pfx = 24
		}
		if err := writeNetinfoRecord(c, ip, ip6, pfx, 0, 1420); err != nil {
			_ = nc.Close()
			return
		}
	}
	if s.marker != "" {
		_, _ = fmt.Fprintf(c, "%s-%d\n", s.marker, n)
	}
	switch {
	case s.readUp:
		// Record each session's up-direction bytes as they arrive, so a test
		// can observe delivery mid-session rather than only at its end, and
		// count the sessions whose stream ended at a real EOF (the client's
		// stdin drained and half-closed) rather than a teardown error.
		go func() {
			buf := make([]byte, 4096)
			for {
				nr, rerr := c.Read(buf)
				s.mu.Lock()
				for len(s.upText) <= n {
					s.upText = append(s.upText, "")
				}
				s.upText[n] += string(buf[:nr])
				s.mu.Unlock()
				if rerr == io.EOF {
					s.upEOF.Add(1)
					return
				}
				if rerr != nil {
					return
				}
			}
		}()
	case s.countRekey:
		// Nobody reads the Conn, so this drain owns the wire: it counts REKEY
		// frames (opcode 0x02; the 9-byte header is plaintext) while the
		// client's parked exchange waits for an answer that never comes.
		go func() {
			hdr := make([]byte, 9)
			for {
				if _, err := io.ReadFull(nc, hdr); err != nil {
					return
				}
				length := binary.BigEndian.Uint64(hdr[:8])
				if length > 1<<20 {
					return
				}
				if _, err := io.CopyN(io.Discard, nc, int64(length)); err != nil {
					return
				}
				if hdr[8] == 0x02 {
					s.rekeys.Add(1)
				}
			}
		}()
	}
	s.ready.Add(1)

	select {
	case <-s.ctx.Done():
		_ = c.Close()
		_ = nc.Close()
	case mode := <-s.end:
		switch mode {
		case "truncate": // raw socket death, no EOF frame
			_ = nc.Close()
			<-s.ctx.Done()
			_ = c.Close()
		case "eof": // authenticated EOF frame; the socket stays open
			_ = c.CloseWrite()
			<-s.ctx.Done()
			_ = c.Close()
			_ = nc.Close()
		}
	}
}

func (s *y2Server) up(n int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < len(s.upText) {
		return s.upText[n]
	}
	return ""
}

// reconnectLineGuard is AC-Y8: a reconnect line, or the refusal line that names
// a refused attempt, carries no long hex blob (no seed, key, or binder
// material). The session id is 32 hex characters, below the blob bound.
var reconnectLineGuard = regexp.MustCompile(`[0-9a-f]{64,}`)

func checkReconnectLineGuard(t *testing.T, log string) {
	t.Helper()
	for _, line := range strings.Split(log, "\n") {
		if (strings.HasPrefix(line, "reconnect ") || strings.Contains(line, " state=rejected ")) &&
			reconnectLineGuard.MatchString(line) {
			t.Errorf("reconnect line leaks a long hex blob: %q", line)
		}
	}
}

// dialLine is the exact per-session dial line a stdio dial writes.
func dialLine(addr string) string {
	return "dialing " + addr + " [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n"
}

// TestY2StdioTruncateReconnectThenCleanEOF is the §Y2/§Y4 end-to-end: a stdio
// client with --reconnect whose server dies (raw truncation) mid-session, with
// local stdin still open, reconnects into a full fresh session, keeps feeding
// it from the same stdin in order (nothing swallowed, §Y4), never repeats
// stdout (AC-Y6), and ends 0 on the next session's clean EOF.
func TestY2StdioTruncateReconnectThenCleanEOF(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseYBase)
	srv := newY2Server(t, ctx, &y2Server{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		marker: "s", readUp: true, end: make(chan string, 1),
	})
	srv.start()

	stdin, stdinW := io.Pipe()
	stdout, stderr := &safeBuffer{}, &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath,
			"--keepalive", "60ms", "--dead-timeout", "30s", "--reconnect", "3"},
			stdin, stdout, stderr)
	}()

	waitFor(t, 5*time.Second, "session 1 dialing line", func() bool {
		return strings.Contains(stderr.String(), dialLine(addr)) && srv.ready.Load() >= 1
	})
	// Stdin rides the relay: the chunk must reach session 1's server.
	if _, err := fmt.Fprintln(stdinW, "hello-1"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "hello-1 at the server", func() bool { return strings.Contains(srv.up(1), "hello-1") })

	// Kill the server's socket while the client's stdin is still open: the
	// session ends truncated, the relay parks, and the attempt is scheduled.
	srv.end <- "truncate"
	waitFor(t, 5*time.Second, "the scheduled attempt", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/3 in=") &&
			strings.Contains(stderr.String(), "reason=truncated")
	})
	waitFor(t, 5*time.Second, "session 2 active (fresh dial + ok line)", func() bool {
		return strings.Count(stderr.String(), dialLine(addr)) == 2 &&
			strings.Contains(stderr.String(), "reconnect ok attempt=1/3 session=") &&
			srv.ready.Load() >= 2
	})

	// §Y4/AC-Y6 across the gap: the same stdin, in order, delivered to session 2.
	if _, err := fmt.Fprintln(stdinW, "hello-2"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "hello-2 at the new server", func() bool { return strings.Contains(srv.up(2), "hello-2") })

	// Drained stdin (AC-Y6): closing stdin must reach the session as a real
	// stream end (the relay's EOF sentinel), not hang the relay and not read as
	// a truncation.
	_ = stdinW.Close()
	waitFor(t, 5*time.Second, "the server saw the client's stream end at EOF", func() bool {
		return srv.upEOF.Load() >= 1
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 (truncated session reconnected, last session ended clean)\n%s", exit, stderr.String())
	}

	log := stderr.String()
	if got := strings.Count(log, "state=truncated"); got != 1 {
		t.Errorf("truncation lines = %d, want exactly 1 (one per dead session):\n%s", got, log)
	}
	if got := strings.Count(log, "reconnect attempt="); got != 1 {
		t.Errorf("attempt lines = %d, want 1:\n%s", got, log)
	}
	if got := strings.Count(log, "reconnect ok "); got != 1 {
		t.Errorf("ok lines = %d, want 1 (the first session never reconnects):\n%s", got, log)
	}
	if strings.Contains(log, "reconnect exhausted") {
		t.Errorf("a successful reconnect reported exhaustion:\n%s", log)
	}
	// AC-Y6: every stdout marker arrived exactly once — no reset, no
	// duplication across the session boundary.
	for _, want := range []string{"s-1", "s-2"} {
		if got := strings.Count(stdout.String(), want); got != 1 {
			t.Errorf("stdout marker %s appeared %d times, want exactly 1:\n%s", want, got, stdout.String())
		}
	}
	// AC-Y8: no key material rode any reconnect or refusal line.
	checkReconnectLineGuard(t, log)
}

// TestY2RekeyFailureReconnects is the §Y2 rekey-failed row end-to-end: a parked
// rekey exchange whose transport dies ends the session terminally for the
// lifecycle (state=rekey-failed, never retried there) but reconnectably for the
// process — a full fresh session, the ok line, and a clean 0 exit after.
func TestY2RekeyFailureReconnects(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseYBase)
	srv := newY2Server(t, ctx, &y2Server{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		countRekey: true, end: make(chan string, 1),
	})
	srv.start()

	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath,
			// Rekey fast; the liveness bound is outside the test window so the
			// rekey failure is the only cause that can end a session.
			"--rekey", "50ms", "--keepalive", "100ms", "--dead-timeout", "30s", "--reconnect", "3"},
			blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()
	waitFor(t, 5*time.Second, "a rekey INIT on the wire", func() bool { return srv.rekeys.Load() >= 1 })
	srv.end <- "truncate" // the parked exchange dies with its transport

	// One kill, two witnesses: the parked rekey fails terminally for the
	// lifecycle (its pinned line, unchanged from the one-session world), and
	// the transport death is the §Y2 end that schedules the attempt. Whichever
	// witness publishes first names the attempt's state — both rows reconnect.
	attempt := regexp.MustCompile(`reconnect attempt=1/3 in=[0-9.]+s reason=(rekey-failed|truncated)`)
	waitFor(t, 5*time.Second, "the failed rekey scheduled an attempt", func() bool {
		log := stderr.String()
		return strings.Contains(log, "client=alice state=rekey-failed err=") && attempt.MatchString(log)
	})
	waitFor(t, 5*time.Second, "the reconnected session active", func() bool {
		return strings.Contains(stderr.String(), "reconnect ok attempt=1/3 session=") &&
			strings.Count(stderr.String(), dialLine(addr)) == 2 && srv.ready.Load() >= 2
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 after a successful reconnect\n%s", exit, stderr.String())
	}
	log := stderr.String()
	// The dead session's own vocabulary, unchanged from the one-session world:
	// the lifecycle's rekey-failed line plus its close-time twin. Exactly one
	// exchange failed, and the reconnected session reported no failure at all.
	if got := strings.Count(log, "client=alice state=rekey-failed err="); got != 1 {
		t.Errorf("rekey-failed lines = %d, want exactly 1 (only the dead session reports it):\n%s", got, log)
	}
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "state=") &&
			!strings.Contains(line, "state=rekey-failed") && !strings.Contains(line, "state=truncated") {
			t.Errorf("a session reported a state beside the failed rekey and its truncation: %q\n%s", line, log)
		}
	}
	checkReconnectLineGuard(t, log)
}

// TestY2AuthRefusalIsLoggedAndRetried is the §Y2 rejected row: a client the
// ring does not know is turned away, and every turn-away is both logged (the
// operator's whole diagnosis) and charged against the budget, with the last
// failure and exit 1 at exhaustion.
func TestY2AuthRefusalIsLoggedAndRetried(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice) // bob is not in the ring
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseYBase)
	srv := newY2Server(t, ctx, &y2Server{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	srv.start()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "bob", "--identity-file", alice.seedPath, "--reconnect", "2"},
		blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want non-zero (exit 1) after exhausting refusals\n%s", err, stderr.String())
	}
	log := stderr.String()
	if got := strings.Count(log, "client=bob state=rejected err="); got != 3 {
		// One refusal per refused session: the initial session plus the two
		// re-establishments the budget allows.
		t.Errorf("refusal lines = %d, want 3 (the initial session and both attempts):\n%s", got, log)
	}
	if !strings.Contains(log, "reconnect exhausted attempts=2 last=rejected") {
		t.Errorf("missing the pinned exhaustion line naming rejected:\n%s", log)
	}
	if got := strings.Count(log, "reconnect attempt="); got != 2 {
		t.Errorf("attempt lines = %d, want 2:\n%s", got, log)
	}
	// The refused sessions never reached the tunnel layer: no dial line, no
	// state line from the end classifier beside the refusal.
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "dialing ") {
			t.Errorf("a refused client logged a dial line: %q\n%s", line, log)
		}
	}
	checkReconnectLineGuard(t, log)
}

// TestY2IdentityMismatchIsTerminal is the §Y2 identity row: a pin that does not
// match the server's proof is a config fact, so the run ends immediately —
// exit 1, zero attempts, no reconnect line ever.
func TestY2IdentityMismatchIsTerminal(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	otherDir := filepath.Join(dir, "other")
	if err := os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wrong := makeTestServerKey(t, otherDir) // the pin the client holds

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseYBase)
	srv := newY2Server(t, ctx, &y2Server{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	srv.start()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath,
		"--server-key", wrong.pubPath, "--reconnect", "5"},
		blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want exit 1 (identity mismatch is terminal)\n%s", err, stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "reconnect ") {
		t.Errorf("an identity mismatch burned reconnect attempts:\n%s", log)
	}
	if got := srv.sessions.Load(); got != 1 {
		t.Errorf("the fake served %d connections, want exactly 1 (zero retries):\n%s", got, log)
	}
	if !strings.Contains(err.Error(), "identity") {
		t.Errorf("exit = %v, want it to name the identity failure", err)
	}
}

// TestY2FirstDialFailureIsRetried is the Q3 ruling: the FIRST dial is an
// attempt like any other. Nothing listens yet; the server comes up while the
// client is backing off, and the run then succeeds.
func TestY2FirstDialFailureIsRetried(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseYBase)
	srv := newY2Server(t, ctx, &y2Server{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	// No start(): the address is dark for the first attempts.

	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--reconnect", "6"},
			blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()

	waitFor(t, 10*time.Second, "the first scheduled attempt", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/6 in=") &&
			strings.Contains(stderr.String(), "reason=connect-failed")
	})
	srv.start() // the respawned daemon finally answers

	waitFor(t, 10*time.Second, "a reconnected session active", func() bool {
		return strings.Contains(stderr.String(), "reconnect ok attempt=") && srv.ready.Load() >= 1
	})
	srv.end <- "eof"

	var exit error
	select {
	case exit = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0 (a late server is no failure to a reconnecting client)\n%s", exit, stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "reconnect exhausted") {
		t.Errorf("the client gave up while the server came up:\n%s", log)
	}
	checkReconnectLineGuard(t, log)
}

// TestY2ExhaustionPinsLastFailure is AC-Y5's pinned shape: the budget spent on
// a server that dies every session, the attempt ladder, the exhaustion line
// naming the last state, exit 1 carrying that last failure, and exactly one
// truncation line per dead session.
func TestY2ExhaustionPinsLastFailure(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseYBase)
	srv := newY2Server(t, ctx, &y2Server{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	srv.start()
	// Every session dies the moment it is up.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if srv.ready.Load() > srv.consumed.Load() {
				srv.consumed.Add(1)
				select {
				case srv.end <- "truncate":
				case <-ctx.Done():
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath,
		"--keepalive", "60ms", "--dead-timeout", "30s", "--reconnect", "2"},
		blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want exit 1 carrying the last failure\n%s", err, stderr.String())
	}
	log := stderr.String()
	for _, want := range []string{
		"reconnect attempt=1/2 in=", "reconnect attempt=2/2 in=",
		"reconnect exhausted attempts=2 last=truncated",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("missing pinned line %q:\n%s", want, log)
		}
	}
	// Three dead sessions (first + two attempts), one truncation line each.
	if got := strings.Count(log, "state=truncated"); got != 3 {
		t.Errorf("truncation lines = %d, want 3 (one per dead session):\n%s", got, log)
	}
	// Each of the three dead sessions reached the active state before it was
	// killed, so each attempt that succeeded in establishing one reports it:
	// the ok line names the attempt, never the survival.
	if got := strings.Count(log, "reconnect ok "); got != 2 {
		t.Errorf("ok lines = %d, want 2 (one per re-established session):\n%s", got, log)
	}
	checkReconnectLineGuard(t, log)
}

// TestY2SignalDuringBackoffExitsZero is AC-Y9: SIGINT (the process context
// ending) while the client is waiting out a backoff interrupts the wait, exits
// 0, and starts no further session.
func TestY2SignalDuringBackoffExitsZero(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseYBase) // nothing ever listens here

	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--reconnect", "5"},
			blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()

	// Observation gate: the wait is running (the attempt line names its delay).
	waitFor(t, 10*time.Second, "the scheduled attempt (waiting out its delay)", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/5 in=")
	})
	cancel() // the operator's SIGINT

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("exit = %v, want 0 (a signal during the backoff is a class-3 local close)\n%s", err, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the signal never interrupted the backoff wait\n%s", stderr.String())
	}
	log := stderr.String()
	if strings.Contains(log, "reconnect attempt=2/5") {
		t.Errorf("a signal during the backoff charged another attempt:\n%s", log)
	}
	if strings.Contains(log, "reconnect exhausted") {
		t.Errorf("a signalled exit reported exhaustion:\n%s", log)
	}
}

// TestY2UpReconnectReappliesNewRecord is AC-Y7 without root: the conf-path
// client reconnects onto a server that assigned a DIFFERENT address, and the
// rebuilt interface is configured from the NEW session's record — the dead
// session's state is undone first (LIFO), then the new address, MTU, and routes
// are applied from the new record, and the pinned ok line names the new one.
func TestY2UpReconnectReappliesNewRecord(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	srv0, cli0 := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv0, cli0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseYBase)
	srv := newY2Server(t, ctx, &y2Server{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk,
		plane: "packet",
		// Session 1 owns 10.77.0.2; the respawned server reassigns.
		ipFor: func(n int) netip.Addr {
			if n == 1 {
				return netip.MustParseAddr("10.77.0.2")
			}
			return netip.MustParseAddr("10.99.0.2")
		},
		end: make(chan string, 1),
	})
	srv.start()

	confPath := filepath.Join(dir, "client.conf")
	if err := os.WriteFile(confPath, []byte(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = "+addr+"\nClientID = alice\n"+
			"IdentityFile = "+alice.seedPath+"\nServerKey = "+sk.pubPath+"\n"+
			"[Tunnel]\nReconnect = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if cc.shared.reconnect != 2 {
		t.Fatalf("conf Reconnect did not reach the client flags: %+v", cc.shared)
	}
	// Liveness outside the window so only the test's kills end sessions.
	cc.life = &lifecycleFlags{keepalive: 60 * time.Millisecond, keepaliveSet: true, deadTimeout: 30 * time.Second, deadSet: true}
	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	done, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
	defer clientCancel()

	waitFor(t, 5*time.Second, "session 1 configured from its record", func() bool {
		return containsLine(cmdLines(rec.commands()), "ip addr add 10.77.0.2/32 dev cli0") &&
			strings.Contains(stderr.String(), "netinfo client=alice ip=10.77.0.2")
	})
	// Kill session 1 now that its state is provably applied.
	srv.end <- "truncate"
	waitFor(t, 5*time.Second, "session 2 active with the NEW assignment", func() bool {
		return strings.Contains(stderr.String(), "reconnect attempt=1/2 in=") &&
			strings.Contains(stderr.String(), "reconnect ok attempt=1/2 session=") &&
			strings.Contains(stderr.String(), "ip=10.99.0.2 ip6=none") && srv.ready.Load() >= 2
	})
	waitFor(t, 5*time.Second, "the rebuilt interface carries the new address", func() bool {
		return containsLine(cmdLines(rec.commands()), "ip addr add 10.99.0.2/32 dev cli0")
	})

	srv.end <- "eof"
	var exit error
	select {
	case exit = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("up client never exited; log:\n%s", stderr.String())
	}
	if exit != nil {
		t.Fatalf("exit = %v, want 0\n%s", exit, stderr.String())
	}

	// AC-Y7's rollback ordering, read off the applied-command sequence: the
	// dead session's undo walk (addr del 10.77.0.2) completes BEFORE the new
	// session's state lands (addr add 10.99.0.2).
	cmds := cmdLines(rec.commands())
	oldAdd := indexLine(cmds, "ip addr add 10.77.0.2/32 dev cli0")
	oldDel := indexLine(cmds, "ip addr del 10.77.0.2/32 dev cli0")
	newAdd := indexLine(cmds, "ip addr add 10.99.0.2/32 dev cli0")
	if oldAdd < 0 || oldDel < 0 || newAdd < 0 {
		t.Fatalf("address commands missing from the applied sequence:\n%s", strings.Join(cmds, "\n"))
	}
	if oldAdd >= oldDel || oldDel >= newAdd {
		t.Errorf("command order: old add=%d, old del=%d, new add=%d — want add < del < add (undo the dead session, then apply the new record):\n%s",
			oldAdd, oldDel, newAdd, strings.Join(cmds, "\n"))
	}
	// The dead session's netinfo line named the old address; the ok line named
	// the new one — never a stale record.
	if got := strings.Count(stderr.String(), "netinfo client=alice"); got != 2 {
		t.Errorf("netinfo lines = %d, want 2 (one per session):\n%s", got, stderr.String())
	}
	checkReconnectLineGuard(t, stderr.String())
}

// chanReader hands a chunk over only when a reader actually asks for one: the
// send itself is the observation of "the relay started a read".
type chanReader struct{ ch chan []byte }

func (c *chanReader) Read(p []byte) (int, error) {
	b, ok := <-c.ch
	if !ok {
		return 0, io.EOF
	}
	return copy(p, b), nil
}

// TestY2StdioRelayParksQueuesAndNamesLoss reads SPEC-Y §Y4 directly off the
// relay, with no transport in the way: while no session is attached it starts no
// read at all; a chunk read while no session can take it rides the queue and
// reaches the NEXT session in order (nothing swallowed); and a chunk that can
// never be delivered again is counted and named at shutdown instead of dropped
// in silence.
func TestY2StdioRelayParksQueuesAndNamesLoss(t *testing.T) {
	src := &chanReader{ch: make(chan []byte)}
	stderr := &safeBuffer{}
	r := newStdioRelay(src, stderr, "alice")

	// Parked while detached: a hand-over that nobody consumes proves the relay
	// is not reading stdin between sessions. (A negative check: the send must
	// NOT complete.)
	handover := make(chan struct{})
	go func() { src.ch <- []byte("one"); close(handover) }()
	select {
	case <-handover:
		t.Fatal("the relay read stdin while no session was attached")
	case <-time.After(200 * time.Millisecond):
	}

	// Attaching resumes it, in order.
	prA, pwA := io.Pipe()
	r.attach(pwA)
	waitFor(t, 3*time.Second, "the pending chunk taken up", func() bool {
		select {
		case <-handover:
			return true
		default:
			return false
		}
	})
	buf := make([]byte, 8)
	n, err := prA.Read(buf)
	if err != nil || string(buf[:n]) != "one" {
		t.Fatalf("session A read %q, %v; want \"one\", nil", buf[:n], err)
	}

	// The gap: session A's pipe ends while a second chunk is in flight. The
	// chunk must survive to session B, in order.
	go func() { src.ch <- []byte("two") }()
	r.detach(pwA)
	prB, pwB := io.Pipe()
	r.attach(pwB)
	waitFor(t, 3*time.Second, "the chunk across the gap reaches the next session", func() bool {
		nn, _ := prB.Read(buf) //nolint:errcheck // test pipe
		return nn > 0
	})
	if got := string(buf[:1]); got != "t" {
		t.Fatalf("session B received %q, want the queued \"two\" to arrive intact", got)
	}

	// Undeliverable loss: C never reads, so the chunk stays in the queue when
	// the process ends. The shutdown line names exactly one lost chunk, and C
	// really did receive nothing.
	waitFor(t, 3*time.Second, "the queue drained into session B", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.queued) == 0
	})
	r.detach(pwB)
	prC, pwC := io.Pipe()
	r.attach(pwC)
	go func() { src.ch <- []byte("three") }()
	waitFor(t, 3*time.Second, "the undeliverable chunk held in the queue", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.queued) == 1
	})
	r.Close()
	waitFor(t, 3*time.Second, "the shutdown line names the loss", func() bool {
		return strings.Contains(stderr.String(), "client=alice stdin: 1 chunks dropped at shutdown")
	})
	if nn, _ := prC.Read(buf); nn != 0 { //nolint:errcheck // closed pipe yields EOF
		t.Fatalf("session C received %d bytes after the loss was named", nn)
	}
	_ = prC.Close()
	_ = prB.Close()
	_ = prA.Close()
}

func indexLine(lines []string, want string) int {
	for i, l := range lines {
		if l == want {
			return i
		}
	}
	return -1
}
