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

// versionRefusalLine matches the aggregate line shape (one per source bucket,
// source named), capturing the source, count and drop counter.
var versionRefusalLine = regexp.MustCompile(`peer source=(\S+) version=(\d+) refused x(\d+), first=(\S+), last=(\S+), refusals_dropped=(\d+)`)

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
		// An old hello at the widths the v3 client actually wrote: version
		// byte 0x03, idLen, client ID, mode byte. Not just the header pair:
		// the v4 server drains the refused hello's remainder before writing
		// its reason (so its close is a FIN, not an RST), and a peer that
		// never sends that remainder is a stalled peer — the hello deadline
		// refuses it, not the version line this storm is pinning.
		if _, err := nc.Write([]byte{0x03, 0x01, 'x', 0x00}); err != nil {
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
		return strings.Contains(s, "peer source=v4:127.0.0.1 version=3 refused x")
	})

	log := buf.String()
	hits := versionRefusalLine.FindAllStringSubmatch(log, -1)
	if len(hits) != 1 {
		t.Fatalf("aggregate lines for the storm = %d, want exactly one per (source, reason); log:\n%s", len(hits), log)
	}
	m := hits[0]
	// The line names the source bucket the aggregate is keyed on: every peer
	// here dials from loopback, so one source is all there is — and the line
	// must say so rather than printing the bare reason N times over.
	if m[1] != "v4:127.0.0.1" {
		t.Fatalf("aggregate line names source %s, want v4:127.0.0.1", m[1])
	}
	if m[2] != "3" {
		t.Fatalf("aggregate line names version %s, want 3", m[2])
	}
	// The integrity field is read off the line and asserted, never assumed:
	// the x-count may only be trusted as a sum while dropped reads zero.
	dropped, err := strconv.Atoi(m[6])
	if err != nil {
		t.Fatalf("refusals_dropped not a number in %q: %v", m[0], err)
	}
	if dropped != 0 {
		t.Fatalf("aggregate line reports refusals_dropped=%d: the sum below is untrusted, and the storm offered %d refusals", dropped, peers)
	}
	counted, err := strconv.Atoi(m[3])
	if err != nil {
		t.Fatalf("x-count not a number in %q: %v", m[0], err)
	}
	if counted != peers {
		t.Fatalf("aggregate x-count = %d, want the %d peers offered (dropped reads 0, so the sum is trusted)", counted, peers)
	}
	for _, ts := range []string{m[4], m[5]} {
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

// aggregateLine matches any aggregate refusal line, capturing source, subject,
// count, both timestamps and the drop counter.
var aggregateLine = regexp.MustCompile(`peer source=(\S+) (\S+) refused x(\d+), first=(\S+), last=(\S+), refusals_dropped=(\d+)`)

// TestRefusalFlushIntervalIsPerRunner is the machine check that lowering the
// aggregate flush interval is per-runner state, not shared state. The CI race
// report paired a drainer started by one runner reading the interval at its
// start with a later test writing a package-level hook: goroutine start
// synchronises the runner's write into the goroutine, never a later write from
// another test back out, so two concurrently living drainers and one shared
// word is a race report on the CI's schedule even when local schedules miss it.
// The interval therefore travels on each runner, read at drainer start through
// the goroutine-creation edge.
func TestRefusalFlushIntervalIsPerRunner(t *testing.T) {
	// A drainer living under its own runner, started first and left to run:
	// it must read only its own runner's state.
	live := &DaemonRunner{
		Log:           NewLockedWriter(io.Discard),
		refuseCh:      make(chan string, refusalLogQueue),
		refusalEvents: make(chan refusalEvent, refusalLogQueue),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go drainRefusalLogs(ctx, live)

	// A second runner configured while the first drainer is live. Under the
	// old package-level hook this was a write to the word the live drainer
	// had just read, which is the report the CI printed.
	own := &DaemonRunner{
		Log:                  NewLockedWriter(io.Discard),
		refuseCh:             make(chan string, refusalLogQueue),
		refusalEvents:        make(chan refusalEvent, refusalLogQueue),
		refusalFlushInterval: 1 * time.Second,
	}
	go drainRefusalLogs(ctx, own)
	if own.refusalFlushInterval != 1*time.Second {
		t.Fatalf("per-runner interval not honoured: %v", own.refusalFlushInterval)
	}
}

// TestVersionRefusalAggregatesNameSourcesAndPrune drives several distinct
// sources that share one refusal reason through the aggregate path and pins
// the three laws the (source, subject) key owes:
//
//   - every line names its source bucket (the key is honoured, so a storm of
//     sources sharing one reason is attributable, not N identical lines);
//   - exactly one line per (source, reason) per flush — never a duplicate;
//   - the bucket set is PRUNED: after the periodic flush the map is drained,
//     so a later flush carries only the fresh arrival and nothing from the
//     earlier history (the sibling per-source cap map's bounded-key law —
//     flush-and-delete, observable, never a silent reset);
//   - refusals_dropped still rides every line, reads zero here, and the
//     per-source x-counts sum to what was offered.
func TestVersionRefusalAggregatesNameSourcesAndPrune(t *testing.T) {
	var buf safeBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &DaemonRunner{
		Policy:               "aesgcm",
		Log:                  NewLockedWriter(&buf),
		refuseCh:             make(chan string, refusalLogQueue),
		refusalEvents:        make(chan refusalEvent, refusalLogQueue),
		refusalFlushInterval: 1 * time.Second,
	}
	go drainRefusalLogs(ctx, r)

	// Three sources, one shared reason. Sources A and B repeat; C appears once.
	const (
		srcA = "10.22.0.1:443"
		srcB = "10.22.0.2:443"
		srcC = "10.22.0.3:443"
		srcD = "10.22.0.4:443"
	)
	offered := map[string]int{"v4:10.22.0.1": 2, "v4:10.22.0.2": 2, "v4:10.22.0.3": 1}
	r.noteVersionedRefusal(srcA, "version=3")
	r.noteVersionedRefusal(srcA, "version=3")
	r.noteVersionedRefusal(srcB, "version=3")
	r.noteVersionedRefusal(srcB, "version=3")
	r.noteVersionedRefusal(srcC, "version=3")

	// The periodic flush must carry every source out WITHOUT the daemon
	// retiring: a map that only flushed at ctx.Done() would show nothing here.
	waitForLog(t, 5*time.Second, "one aggregate line naming every source of the shared reason", &buf, func(s string) bool {
		return strings.Contains(s, "peer source=v4:10.22.0.1 version=3 refused") &&
			strings.Contains(s, "peer source=v4:10.22.0.2 version=3 refused") &&
			strings.Contains(s, "peer source=v4:10.22.0.3 version=3 refused")
	})

	// Fresh arrival from a NEW source, still without retiring. Its line proves
	// the prune: the earlier buckets were flushed AND deleted, so this flush
	// carries only the new arrival — the old sources must not reappear.
	r.noteVersionedRefusal(srcD, "version=3")
	waitForLog(t, 5*time.Second, "a line for the fresh source alone after the prune", &buf, func(s string) bool {
		return strings.Contains(s, "peer source=v4:10.22.0.4 version=3 refused")
	})

	cancel()
	waitForLog(t, 5*time.Second, "the retirement flush", &buf, func(s string) bool {
		return strings.Contains(s, "refusals_dropped=")
	})

	hits := aggregateLine.FindAllStringSubmatch(buf.String(), -1)
	if len(hits) == 0 {
		t.Fatalf("no aggregate lines at all; log:\n%s", buf.String())
	}
	sums := map[string]int{}
	perSourceLines := map[string]int{}
	for _, m := range hits {
		if m[2] != "version=3" {
			t.Errorf("aggregate line %q names subject %s, want version=3", m[0], m[2])
		}
		// (iv) the drop counter is read off every line, never assumed.
		if m[6] != "0" {
			t.Errorf("aggregate line %q reports refusals_dropped=%s, want 0 for this test's queue", m[0], m[6])
		}
		count, err := strconv.Atoi(m[3])
		if err != nil {
			t.Fatalf("x-count not a number in %q: %v", m[0], err)
		}
		sums[m[1]] += count
		perSourceLines[m[1]]++
	}
	// (i)+(ii)+(iii): each source's x-counts sum to exactly what was offered —
	// no duplication within a flush and no resurrection of flushed history
	// after the prune (a flushed bucket re-emitted would overshoot; a
	// source never named would undershoot the per-source line count below).
	for src, want := range offered {
		if sums[src] != want {
			t.Errorf("source %s aggregate sum = %d, want the %d offered", src, sums[src], want)
		}
		if perSourceLines[src] != 1 {
			t.Errorf("source %s produced %d aggregate lines, want exactly one (one line per flush, and nothing re-emitted after the prune)", src, perSourceLines[src])
		}
	}
	if sums["v4:10.22.0.4"] != 1 || perSourceLines["v4:10.22.0.4"] != 1 {
		t.Errorf("fresh source after the prune: sum=%d lines=%d, want one line of x1 (the flush after the prune must carry only the fresh arrival)", sums["v4:10.22.0.4"], perSourceLines["v4:10.22.0.4"])
	}
	if extra := len(sums) - 4; extra != 0 {
		t.Errorf("%d unexpected source buckets appeared in the aggregate lines", extra)
	}
	if got := r.refusals.Load(); got != 6 {
		t.Errorf("counted refusals = %d, want the 6 offered", got)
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
	if !strings.HasPrefix(line, "peer source=v4:127.0.0.1 version=3 refused x1, first=") {
		t.Fatalf("inline refusal line = %q, want the aggregate shape with the source named and x1", line)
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
