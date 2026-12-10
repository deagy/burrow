//go:build unix

package runner

import (
	"context"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// refusal_storm_unix_test.go pins the repeated-refusal accounting law: a stale
// peer that retries on its whole reconnect budget produces exactly ONE
// aggregate line per (source, reason), never one line per retry, and the line
// carries its own integrity field — the summed x-count equals the offered
// refusals only while the same line reports refusals_dropped=0, and that field
// is asserted from the line, never assumed.

// versionRefusalLine matches the aggregate line shape emitted at daemon
// retirement, capturing the count and the drop counter.
var versionRefusalLine = regexp.MustCompile(`peer version=(\d+) refused x(\d+), first=(\S+), last=(\S+), refusals_dropped=(\d+)`)

// cappedListener listens on a loopback port whose receive buffers are bounded
// BEFORE any data flows: the accepted socket inherits the LISTEN socket's
// SO_RCVBUF (SetReadBuffer on the accepted conn is inert and net.TCPListener
// has no setter), so the cap is set on the listener through
// net.ListenConfig{Control}, per the socket-window test rules.
func cappedListener(t *testing.T) net.Listener {
	t.Helper()
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var opErr error
		if err := c.Control(func(fd uintptr) {
			opErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
		}); err != nil {
			return err
		}
		return opErr
	}}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("capped listen: %v", err)
	}
	return ln
}

// TestVersionRefusalStormAggregatesIntoOneLine drives forty pre-v4 peers — one
// test process, forty connections, each writing the old version byte and a
// suite byte on the auth plane — through the real handler ladder, and pins:
//
//   - every peer is refused at the version byte, before any key work, with the
//     contract cleartext seen byte-for-byte on its own wire and then EOF;
//   - the refusals aggregate into exactly one line for the (source, version=3)
//     bucket when the daemon retires;
//   - the line reports refusals_dropped=0 (asserted from the line), and only
//     under that condition its x-count equals the forty peers offered;
//   - the counted refusals equal the offered total.
func TestVersionRefusalStormAggregatesIntoOneLine(t *testing.T) {
	const peers = 40

	var buf safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &DaemonRunner{
		Policy:    "aesgcm",
		Admission: NewHandshakeAdmission(0),
		// The storm is forty refused connections, not forty stdio sessions:
		// the tenancy gate must not be what refuses them.
		StdioMulti:    true,
		Ctx:           context.Background(),
		KeyRing:       NewKeyRingHolder(ringOf(t, nil), "", ""),
		ServerKeySeed: make([]byte, 32),
		Conns:         make(map[string]io.Closer),
		Log:           NewLockedWriter(&buf),
		refuseCh:      make(chan string, refusalLogQueue),
		refusalEvents: make(chan refusalEvent, refusalLogQueue),
	}
	go drainRefusalLogs(ctx, r)

	ln := cappedListener(t)
	defer func() { _ = ln.Close() }()

	for i := 0; i < peers; i++ {
		nc, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("peer %d dial: %v", i, err)
		}
		// An old hello: version byte 0x03, suite 0x01. Two bytes — the
		// refusal lands at the version byte, before any key work.
		if _, err := nc.Write([]byte{0x03, 0x01}); err != nil {
			t.Fatalf("peer %d write hello: %v", i, err)
		}
		sc, err := ln.Accept()
		if err != nil {
			t.Fatalf("peer %d accept: %v", i, err)
		}
		err = r.HandlerAuth(sc)
		if err == nil {
			t.Fatalf("peer %d: handler accepted a pre-v4 hello", i)
		}
		// The serve loop owns the transport close; the test closes it here so
		// the peer sees EOF after the cleartext reason.
		_ = sc.Close()
		got, err := io.ReadAll(nc)
		_ = nc.Close()
		if err != nil {
			t.Fatalf("peer %d read refusal: %v", i, err)
		}
		if want := "burrow: need protocol v4"; string(got) != want {
			t.Fatalf("peer %d wire refusal = %q (%d bytes), want %q", i, got, len(got), want)
		}
	}

	// The aggregate lines are written when the refusal drainer retires.
	cancel()
	waitForLog(t, 5*time.Second, "the one aggregate version-refusal line", &buf, func(s string) bool {
		return strings.Contains(s, "peer version=3 refused x")
	})

	log := buf.String()
	hits := versionRefusalLine.FindAllStringSubmatch(log, -1)
	if len(hits) != 1 {
		t.Fatalf("aggregate lines for the storm = %d, want exactly one per (source, reason); log:\n%s", len(hits), log)
	}
	m := hits[0]
	if m[1] != "3" {
		t.Fatalf("aggregate line names version %s, want 3", m[1])
	}
	// The integrity field is read off the line and asserted, never assumed:
	// the x-count may only be trusted as a sum while dropped reads zero.
	dropped, err := strconv.Atoi(m[5])
	if err != nil {
		t.Fatalf("refusals_dropped not a number in %q: %v", m[0], err)
	}
	if dropped != 0 {
		t.Fatalf("aggregate line reports refusals_dropped=%d: the sum below is untrusted, and the storm offered %d refusals", dropped, peers)
	}
	counted, err := strconv.Atoi(m[2])
	if err != nil {
		t.Fatalf("x-count not a number in %q: %v", m[0], err)
	}
	if counted != peers {
		t.Fatalf("aggregate x-count = %d, want the %d peers offered (dropped reads 0, so the sum is trusted)", counted, peers)
	}
	for _, ts := range []string{m[3], m[4]} {
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
			t.Fatalf("aggregate timestamp %q is not RFC3339Nano: %v", ts, err)
		}
	}
	if got := r.refusals.Load(); got != peers {
		t.Fatalf("counted refusals = %d, want %d", got, peers)
	}
	// The aggregate is the only line the storm produced: forty retries must
	// not also leave forty per-connection rejected lines behind.
	if n := strings.Count(log, "state=rejected"); n != 0 {
		t.Fatalf("storm also wrote %d per-connection rejected lines, want only the aggregate; log:\n%s", n, log)
	}
}

// TestVersionedRefusalInlineWithoutQueue pins the hand-built-runner half of
// the delivery law: with no refusal queue the event is written inline (one
// line per event, same shape minus the drop field), never silently lost.
func TestVersionedRefusalInlineWithoutQueue(t *testing.T) {
	var buf safeBuffer
	r := &DaemonRunner{
		Policy: "aesgcm",
		Log:    NewLockedWriter(&buf),
	}
	r.noteVersionedRefusal("127.0.0.1:9", "version=3")
	if got := r.refusals.Load(); got != 1 {
		t.Fatalf("counted refusals = %d, want 1", got)
	}
	line := strings.TrimSuffix(buf.String(), "\n")
	if !strings.HasPrefix(line, "peer version=3 refused x1, first=") {
		t.Fatalf("inline refusal line = %q, want the aggregate shape with x1", line)
	}
	// The inline line must still parse as first==last==now: both timestamps
	// name the same single event.
	parts := strings.Split(line, ", ")
	if len(parts) != 3 {
		t.Fatalf("inline refusal line %q must be subject, first=, last=", line)
	}
	first, last := strings.TrimPrefix(parts[1], "first="), strings.TrimPrefix(parts[2], "last=")
	if first != last {
		t.Fatalf("inline refusal line %q must carry equal first/last timestamps", line)
	}
	if _, err := time.Parse(time.RFC3339Nano, first); err != nil {
		t.Fatalf("inline first= timestamp invalid: %v", err)
	}
}
