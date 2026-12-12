// The four audience pairings, end to end: who is on the other end decides what
// a refusal looks like and what it costs. A pre-v4 peer is answered in bare
// cleartext before any v4 parse and then raw-closed; a v4 peer is answered with
// the refusal record, which the client can read and name. Naming is what makes a
// turn-away free — an end the client could not read stays charged against the
// reconnect budget exactly as any other refusal does (contract §8).
package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
)

// refusalPairingPortBase keeps this group's leases in their own range, the way
// every other group in this package keeps its own.
const refusalPairingPortBase = 21600

// refusalVersionReason is what this build tells a peer whose protocol it does
// not speak, and refusalSuiteReason what it tells a v4 peer whose suite it will
// not run. Both are taken from the emitters rather than written out, so these
// pairings cannot drift from the shipped texts.
func refusalVersionReason(t *testing.T) string {
	t.Helper()
	return (&auth.ErrProtocolVersion{Version: 3}).Error()
}

func refusalSuiteReason(t *testing.T) string {
	t.Helper()
	return (&auth.ErrSuiteFIPS{Suite: 0x02}).WireReason()
}

// scriptedRefusals is one address that turns every peer away the scripted way:
// it reads what the peer sends, writes write's bytes (possibly none), and closes
// the transport — the raw-first ordering the auth plane follows, where the
// truncation the peer observes is the transport death itself.
type scriptedRefusals struct {
	t      *testing.T
	ctx    context.Context
	addr   string
	write  func(nc net.Conn)
	conns  atomic.Int64
	closed atomic.Int64
}

func (s *scriptedRefusals) start() {
	s.t.Helper()
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		s.t.Fatalf("listen %s: %v", s.addr, err)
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
			go s.serve(nc)
		}
	}()
}

func (s *scriptedRefusals) serve(nc net.Conn) {
	s.conns.Add(1)
	defer func() {
		_ = nc.Close()
		s.closed.Add(1)
	}()
	// One bounded read of whatever the peer sent. The refusal is decided from the
	// first bytes, so the script never needs the whole exchange — and never
	// reading the rest is exactly what makes a short write reach the peer as a
	// truncated read.
	_ = nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	_, _ = nc.Read(buf)
	_ = nc.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if s.write != nil {
		s.write(nc)
	}
}

// TestPairingPreV4PeerMeetsV4DaemonIsCleartextAndCharged is pairing one: a peer
// that speaks the pre-v4 hello meets the real v4 auth plane and is answered
// BEFORE any v4 parse — the reason arrives as bare cleartext, with no marker byte
// and no length byte, and the transport dies right after it. It also pins why
// such a peer is charged: reading the bytes the way a pre-v4 client reads its own
// expected fields yields a truncated read, which is the shape no client can name
// as a refusal.
func TestPairingPreV4PeerMeetsV4DaemonIsCleartextAndCharged(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, reconnectPortBase)
	srv := newRespawnServer(t, ctx, &respawnServer{
		t: t, ctx: ctx, addr: addr, ring: clients, sk: sk, end: make(chan string, 1),
	})
	srv.start()

	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = nc.Close() }()
	// The pre-v4 hello at the widths the v3 client actually wrote: version,
	// idLen, client ID, mode — and then this peer blocks READING. The two
	// header bytes the daemon reads for its decision are not the whole hello:
	// the refused remainder must be drained so the daemon's close is a FIN
	// instead of an RST. A fixture that sent only the header bytes could never
	// observe the reset the drain prevents.
	clientID := []byte("v3peer")
	flight1 := append([]byte{0x03, byte(len(clientID))}, clientID...)
	flight1 = append(flight1, 0x00) // stdio mode byte
	if _, err := nc.Write(flight1); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	observed, err := io.ReadAll(nc)
	if err != nil {
		t.Fatalf("read the refusal: %v (want the frozen cleartext with no ECONNRESET: a reset here means the kernel discarded the reason before the peer read it)", err)
	}
	got := string(observed)
	want := refusalVersionReason(t)
	if got != want {
		t.Errorf("pre-v4 peer observed %q, want the bare cleartext reason %q", got, want)
	}
	if len(observed) == 0 {
		t.Fatalf("pre-v4 peer observed nothing, want the cleartext reason before the close")
	}
	if len(observed) > 32 {
		t.Errorf("pre-v4 reason is %d bytes, want at most 32", len(observed))
	}
	if observed[0] == 0x00 {
		t.Errorf("pre-v4 peer was given the v4 record framing: %q", observed)
	}

	// The charged half: a pre-v4 client reads its own reply field by field, so
	// this short write reaches it as a truncated read — the unclassifiable end
	// that the accounting table charges rather than forgives.
	field := make([]byte, 64)
	if _, err := io.ReadFull(strings.NewReader(got), field); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("field-by-field read of the cleartext = %v, want a truncated read", err)
	}
}

// runRefusalPairing runs one real stdio dial against addr with the given budget
// and returns its log and exit error.
func runRefusalPairing(ctx context.Context, addr, clientID, identityFile string, budget int) (string, error) {
	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", clientID, "--identity-file", identityFile,
		"--reconnect", strconv.Itoa(budget), "--insecure-unpinned"},
		blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	return stderr.String(), err
}

// TestPairingV4ClientMeetsPreV4DaemonStaysCharged is pairing two: the real v4
// client meets a daemon that only speaks the pre-v4 way — cleartext reason, then
// the transport dies — and cannot name the refusal it was given. Every
// turn-away is therefore charged: the refusal is logged once per attempt, the
// budget is spent, and the run ends on the exhaustion line naming rejected.
func TestPairingV4ClientMeetsPreV4DaemonStaysCharged(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	reason := refusalVersionReason(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, refusalPairingPortBase)
	srv := &scriptedRefusals{t: t, ctx: ctx, addr: addr, write: func(nc net.Conn) {
		_, _ = nc.Write([]byte(reason))
	}}
	srv.start()

	log, err := runRefusalPairing(ctx, addr, "bob", alice.seedPath, 2)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want non-zero after the budget is spent\n%s", err, log)
	}
	if got := strings.Count(log, "client=bob state=rejected err="); got != 3 {
		t.Errorf("rejection lines = %d, want 3 (the first session and both attempts):\n%s", got, log)
	}
	if !strings.Contains(log, "reconnect exhausted attempts=2 last=rejected") {
		t.Errorf("missing the exhaustion line naming rejected:\n%s", log)
	}
	if strings.Contains(log, "state=unsupported-version") || strings.Contains(log, "state=refused-suite") {
		t.Errorf("a cleartext refusal was read as a named refusal:\n%s", log)
	}
	if got := srv.conns.Load(); got != 3 {
		t.Errorf("the daemon turned away %d peers, want 3 (the run charged every attempt)", got)
	}
	checkReconnectLineGuard(t, log)
}

// TestPairingV4ClientMeetsBareCloseStaysCharged is pairing three, the downgrade
// direction that matters most: a v4 peer met with a bare close — no reason bytes
// at all, the shape a real network fault also produces. A generic end like this
// must NOT inherit the zero-charge rule of an understood record, so it keeps the
// rejected row and burns the budget.
func TestPairingV4ClientMeetsBareCloseStaysCharged(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, refusalPairingPortBase)
	srv := &scriptedRefusals{t: t, ctx: ctx, addr: addr, write: nil} // close, write nothing
	srv.start()

	log, err := runRefusalPairing(ctx, addr, "bob", alice.seedPath, 2)
	if err == nil || exitCode(err) != 1 {
		t.Fatalf("exit = %v, want non-zero after the budget is spent\n%s", err, log)
	}
	if got := strings.Count(log, "client=bob state=rejected err="); got != 3 {
		t.Errorf("rejection lines = %d, want 3 (a bare close is charged like any refusal):\n%s", got, log)
	}
	if !strings.Contains(log, "reconnect exhausted attempts=2 last=rejected") {
		t.Errorf("missing the exhaustion line naming rejected:\n%s", log)
	}
	if strings.Contains(log, "unsupported-version") || strings.Contains(log, "refused-suite") {
		t.Errorf("a bare close inherited a named-refusal state:\n%s", log)
	}
	checkReconnectLineGuard(t, log)
}

// TestPairingV4ClientMeetsRefusalRecordIsTerminalAndFree is pairing four, the
// other downgrade direction: the daemon answers with the record — marker byte,
// length byte, reason — and the client names it. Each reason lands in its own
// state, the run ends at once, and nothing is charged: the server's answer is
// known, and a fresh session would only be told the same thing.
func TestPairingV4ClientMeetsRefusalRecordIsTerminalAndFree(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reason string
		state  string
	}{
		{"version", refusalVersionReason(t), "unsupported-version"},
		{"suite", refusalSuiteReason(t), "refused-suite"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reason := tc.reason
			if len(reason) > 32 {
				t.Fatalf("reason %q is %d bytes, want at most 32", reason, len(reason))
			}
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeClientsFile(t, clients, alice)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := reserveAddr(t, refusalPairingPortBase)
			srv := &scriptedRefusals{t: t, ctx: ctx, addr: addr, write: func(nc net.Conn) {
				rec := append([]byte{0x00, byte(len(reason))}, reason...)
				_, _ = nc.Write(rec)
			}}
			srv.start()

			log, err := runRefusalPairing(ctx, addr, "bob", alice.seedPath, 2)
			if err == nil || exitCode(err) != 1 {
				t.Fatalf("exit = %v, want non-zero (a named refusal is terminal)\n%s", err, log)
			}
			if got := strings.Count(log, "client=bob state="+tc.state+" err="); got != 1 {
				t.Errorf("state lines for %s = %d, want exactly 1:\n%s", tc.state, got, log)
			}
			if !strings.Contains(log, reason) {
				t.Errorf("the log does not carry the reason the server wrote (%q):\n%s", reason, log)
			}
			if got := strings.Count(log, "reconnect attempt="); got != 0 {
				t.Errorf("attempt lines = %d, want 0 (a named refusal charges nothing):\n%s", got, log)
			}
			if strings.Contains(log, "reconnect exhausted") {
				t.Errorf("a named refusal ended on the exhaustion line, want the budget untouched:\n%s", log)
			}
			if strings.Contains(log, "state=rejected") {
				t.Errorf("a named refusal also read as rejected:\n%s", log)
			}
			if got := srv.conns.Load(); got != 1 {
				t.Errorf("the daemon turned away %d peers, want 1 (the client stopped at once)", got)
			}
			checkReconnectLineGuard(t, log)
		})
	}
}

// TestPairingInjectedRefusalRecordEndsTheAttempt is pairing five: the refusal
// slot sits before the server's signature is verified, so ANY peer on the path
// — not only the real daemon — can end a --reconnect client by answering the
// hello with a well-formed refusal record. This fixture is exactly that
// stranger: it never runs the v4 exchange. It answers with a record whose
// reason this build cannot name — deliberately NOT "identity revoked", which
// this build now names as the terminal class for an identity (its own exit
// code, asserted in ai5_test.go) and which would therefore test the wrong
// path — with and without trailing bytes after the record, and the
// operator-visible outcome is pinned identical both ways: the
// run ends at once (exit non-zero), names the understood end as refused,
// charges nothing, and never reconnects. Under a restarting service unit
// (RestartSec) this injection flaps the tunnel forever rather than tripping a
// start limit — an availability consequence, not an integrity one: the
// session was never established, so nothing confidential or unauthenticated
// was ever trusted.
func TestPairingInjectedRefusalRecordEndsTheAttempt(t *testing.T) {
	const reason = "identity retired"
	for _, framing := range []struct {
		name    string
		trailer []byte
	}{
		{"record alone", nil},
		{"record with trailing bytes", bytes.Repeat([]byte{0xEE}, 512)},
	} {
		t.Run(framing.name, func(t *testing.T) {
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeClientsFile(t, clients, alice)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := reserveAddr(t, refusalPairingPortBase)
			srv := &scriptedRefusals{t: t, ctx: ctx, addr: addr, write: func(nc net.Conn) {
				rec := append([]byte{0x00, byte(len(reason))}, reason...)
				_, _ = nc.Write(append(rec, framing.trailer...))
			}}
			srv.start()

			log, err := runRefusalPairing(ctx, addr, "bob", alice.seedPath, 2)
			if err == nil || exitCode(err) != 1 {
				t.Fatalf("exit = %v, want non-zero (an understood refusal is terminal)\n%s", err, log)
			}
			if got := strings.Count(log, "client=bob state=refused err="); got != 1 {
				t.Errorf("refused state lines = %d, want exactly 1:\n%s", got, log)
			}
			if !strings.Contains(log, reason) {
				t.Errorf("the log does not carry the reason the injector wrote (%q):\n%s", reason, log)
			}
			if got := strings.Count(log, "reconnect attempt="); got != 0 {
				t.Errorf("attempt lines = %d, want 0 (an understood refusal charges nothing):\n%s", got, log)
			}
			if strings.Contains(log, "reconnect exhausted") {
				t.Errorf("the injection ended on the exhaustion line, want the budget untouched:\n%s", log)
			}
			if strings.Contains(log, "state=rejected") {
				t.Errorf("the injected record also read as rejected:\n%s", log)
			}
			if strings.Contains(log, "unsupported-version") || strings.Contains(log, "refused-suite") {
				t.Errorf("a reason beyond this build's names inherited a named-refusal state:\n%s", log)
			}
			if got := srv.conns.Load(); got != 1 {
				t.Errorf("the injector turned away %d peers, want 1 (the client stopped at once)", got)
			}
			checkReconnectLineGuard(t, log)
		})
	}
}
