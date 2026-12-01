package main

// aa_reconnect_test.go — AA-B gap-redial and admission-ordering coverage:
// the duplicate-ip refusal now happens BEFORE the record (the client sees a
// closed-before-assignment retry, never a clean EOF), the gap dials the
// last-known-good resolved address instead of re-resolving through the deny
// it installed, and the pre-redial exception re-pin re-derives itself from
// kernel truth. Every assertion below comment-names the production mutation
// it catches.

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// simpleRecorder is the minimal netconfRunner that captures argv lines into a
// slice for inspection, logging nothing.
type simpleRecorder struct {
	applied *[]string
}

func (r *simpleRecorder) apply(argv []string) error {
	*r.applied = append(*r.applied, strings.Join(argv, " "))
	return nil
}
func (r *simpleRecorder) log(argv []string, exitCode int, firstOutputLine string) {}

// attemptReasons parses the pinned attempt lines into their attempt and reason
// halves. The order is the log's order.
func attemptReasons(log string) ([]string, []string) {
	var attempts, reasons []string
	for _, line := range strings.Split(log, "\n") {
		if !strings.Contains(line, "reconnect attempt=") {
			continue
		}
		i := strings.Index(line, "attempt=")
		j := strings.Index(line, " reason=")
		if i < 0 || j < i {
			continue
		}
		attempts = append(attempts, line[i:j])
		reasons = append(reasons, line[j:])
	}
	return attempts, reasons
}

func containsPair(attempts, reasons []string, a, r string) bool {
	for i := range attempts {
		if strings.HasPrefix(attempts[i], a) && strings.Contains(reasons[i], r) {
			return true
		}
	}
	return false
}

// aaReconnectPortBase — new test suites in this file start at 23000; the
// shared base values in helpers_test.go end at opsIdentityPortBase=22000.
const aaReconnectPortBase = 23000

// TestDuplicateReconnectChargesAndRetries pins the AA-B admission ordering
// against a real daemon pair: the first raw packet session holds 10.77.0.2,
// so the upClient's first attempt is an adjudicated duplicate-ip refusal. The
// client must NOT exit clean — it must see the closed-before-assignment shape
// (the record never reached it), charge the attempt as connect-failed, and
// the second attempt must be refused the same way, leaving the exhausted line
// with last=connect-failed.
//
// Production mutation this test catches: move the duplicate check back AFTER
// the record write — then the client receives its record and exits 0, no
// reconnect line appears, and the exhaust-line assertion fails, exactly the
// bug this ordering fixes.
func TestDuplicateReconnectChargesAndRetries(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	srv0, cli0 := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv0, cli0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, aaReconnectPortBase)
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, dstderr)
	defer cancel()

	// Hold the address: a raw packet session that never ends before the loop.
	c1, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()
	waitFor(t, 5*time.Second, "alice active", func() bool {
		return strings.Contains(dstderr.String(), "state=active")
	})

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
	cc.life = &lifecycleFlags{keepalive: 60 * time.Millisecond, keepaliveSet: true, deadTimeout: 30 * time.Second, deadSet: true}
	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	loopDone, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
	defer clientCancel()

	var exit error
	select {
	case exit = <-loopDone:
	case <-time.After(20 * time.Second):
		t.Fatalf("up client never exited; log:\n%s", stderr.String())
	}
	if exit == nil {
		t.Fatal("exit = nil, want the exhausted-budget failure (last session refused)")
	}
	log := stderr.String()
	attempts, reasons := attemptReasons(log)
	if !containsPair(attempts, reasons, "attempt=1/2", "reason=connect-failed") {
		t.Errorf("first attempt not classified connect-failed (expected the duplicate refusal to be charged, not a clean EOF):\n%s", log)
	}
	if !containsPair(attempts, reasons, "attempt=2/2", "reason=connect-failed") {
		t.Errorf("second attempt missing — the loop did not retry the duplicate refusal:\n%s", log)
	}
	if !strings.Contains(log, "reconnect exhausted attempts=2 last=connect-failed") {
		t.Errorf("exhausted line missing or misclassified:\n%s", log)
	}
	checkReconnectLineGuard(t, log)
	if !strings.Contains(dstderr.String(), "state=rejected reason=duplicate-ip") {
		t.Errorf("daemon never logged the duplicate rejection:\n%s", dstderr.String())
	}
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestEvidenceFailurePostRecordTruncatedRetries pins the raw-close contract:
// the client receives its record, the daemon fails to write the evidence
// file (a non-existent directory), and it must see a truncation retry — the
// evidence failure is transient and post-record, so it must not look like a
// clean authenticated EOF the client would exit 0 on.
//
// Production mutation this test catches: make the evidence-failure path close
// with the authenticated Close() again — the client observes a clean EOF and
// exits 0 with no reconnect line, exactly the exit-0-on-failure shape this
// pins closed.
func TestEvidenceFailurePostRecordTruncatedRetries(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	srv0, cli0 := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv0, cli0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, aaReconnectPortBase+1)
	// The evidence path is a missing directory: openEvidenceFile refuses.
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, []string{
		"--server-key-file", sk.seedPath,
		"--evidence-file", filepath.Join(dir, "missing", "evidence.json"),
	}, dstderr)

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
	// One fresh device per session: the loop drives the redial through the
	// same tunOpener seam, but each session must see a device nobody else
	// closed (the real kernel hands out a live device every session).
	rec := newRecorderRunner(io.Discard)
	stderr := &safeBuffer{}
	cctx, clientCancel := context.WithCancel(ctx)
	defer clientCancel()
	loopDone := make(chan error, 1)
	openDev := func(name string) (tunDevice, error) {
		return newFakeTun(name), nil
	}
	go func() {
		loopDone <- upClient(cctx, cc, io.Discard, stderr, rec, openDev, nil, false)
	}()

	var exit error
	select {
	case exit = <-loopDone:
	case <-time.After(20 * time.Second):
		t.Fatalf("up client never exited; log:\n%s", stderr.String())
	}
	t.Logf("exit=%v; log:\n%s", exit, stderr.String())
	if exit == nil {
		t.Fatalf("exit = nil: an evidence-failure must not read as a clean exit — attempts must be charged and the budget exhausted")
	}
	log := stderr.String()
	attempts, reasons := attemptReasons(log)
	if !containsPair(attempts, reasons, "attempt=1/2", "reason=truncated") {
		t.Errorf("first attempt not classified truncated (expected the post-record close to read as a truncation retry):\n%s", log)
	}
	if !strings.Contains(log, "reconnect exhausted attempts=2 last=truncated") {
		t.Errorf("exhausted line missing or misclassified:\n%s", log)
	}
	checkReconnectLineGuard(t, log)
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestGapGuardBareHostArgument pins the endpoint-resolution seam: a hostname
// Endpoint must reach the resolver as the bare host, never as host:port.
//
// Production mutation this test catches: pass the conf's host:port form back
// to the resolver — LookupIPAddr answers "no such host" and a hostname Endpoint
// with any gap coverage refuses to start, which is the refused-start the bug
// made common.
func TestGapGuardBareHostArgument(t *testing.T) {
	rec := newRecorderRunner(io.Discard)
	resolve := func(context.Context, string) (egressRoute, error) {
		return egressRoute{dev: "eth-test"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	var gotCall string
	g.lookup = func(_ context.Context, host string) ([]net.IPAddr, error) {
		gotCall = host
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}}, nil
	}
	g.show = func(_ context.Context, argv []string) (string, error) {
		return "", nil // no kernel knowledge: record stands in
	}
	// A hostname endpoint must drive BOTH the probe and the exception.
	if err := g.install(context.Background(), []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")}, "vpn.example.com:443"); err != nil {
		t.Fatalf("install: %v (resolver must not be handed host:port)", err)
	}
	if gotCall != "vpn.example.com" {
		t.Errorf("resolver received %q, want the bare host %q", gotCall, "vpn.example.com")
	}
}

// TestGapRepinReplacesMissingAndStaleException pins the pre-redial kernel walk:
// an address the kernel no longer holds is replaced, an address whose
// exception points at a stale egress is replaced with the new default's
// egress, and an address the kernel already holds exactly is left alone.
//
// Production mutation this test catches: regress the guard to the in-memory
// pin map — every repin is skipped and nothing is re-derived, which left the
// gap swallowing redials after an uplink flush.
func TestGapRepinReplacesMissingAndStaleException(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.51.100.9")}
	show := func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main default") {
			return "default via 192.0.2.1 dev new-eth\n", nil
		}
		// kernelException's exact-prefix show: no answer for .7 (missing),
		// stale-egress answer for .9.
		if strings.Contains(joined, "route show exact") {
			prefix := ""
			for i, f := range argv {
				if f == "exact" && i+1 < len(argv) {
					prefix = argv[i+1]
				}
			}
			if prefix == "203.0.113.7/32" {
				return "", nil
			}
			if prefix == "198.51.100.9/32" {
				return "198.51.100.9 dev old-eth metric 9100\n", nil
			}
		}
		return "", nil
	}
	applied := []string{}
	rec := &simpleRecorder{applied: &applied}
	resolve := func(context.Context, string) (egressRoute, error) {
		return egressRoute{dev: "new-eth", via: "192.0.2.1"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	g.show = show
	g.pinnedAddrs = addrs
	g.pinned = map[string]bool{
		"203.0.113.7":  true,
		"198.51.100.9": true,
	}
	if err := g.repinEndpoints(context.Background()); err != nil {
		t.Fatalf("repinEndpoints: %v", err)
	}
	// Both addresses must be replaced with the new default's egress.
	if len(applied) < 2 {
		t.Fatalf("commands applied: %v, want 2 re-pins", applied)
	}
	joined := strings.Join(applied, "; ")
	if !strings.Contains(joined, "ip route replace 203.0.113.7/32") || !strings.Contains(joined, "ip route replace 198.51.100.9/32") {
		t.Errorf("expected replace commands for both addresses lacking kernel truth: %s", joined)
	}
	if !strings.Contains(joined, "dev new-eth") {
		t.Errorf("re-pin must point at the kernel's new egress (new-eth): %s", joined)
	}
}

// TestGapRepinNoOpWhenKernelHolds pins the no-op: an address whose metric-9100
// exception is already held with the current default's egress is left alone.
func TestGapRepinNoOpWhenKernelHolds(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.7")
	var applied []string
	rec := &simpleRecorder{applied: &applied}
	resolve := func(context.Context, string) (egressRoute, error) {
		return egressRoute{dev: "eth-test"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	g.show = func(_ context.Context, argv []string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "show table main default") {
			return "default dev eth-test metric 100\n", nil
		}
		return "203.0.113.7 dev eth-test metric 9100\n", nil
	}
	g.pinnedAddrs = []netip.Addr{addr}
	g.pinned = map[string]bool{"203.0.113.7": true}
	if err := g.repinEndpoints(context.Background()); err != nil {
		t.Fatalf("repinEndpoints: %v", err)
	}
	if len(applied) != 0 {
		t.Errorf("commands applied: %v, want none — the kernel already holds the exception", applied)
	}
}

// TestGapDialAddrLastKnownGood pins the gap dial selection: the conf endpoint
// while no last-known-good exists, the last-known-good address (with the conf
// port) once a session has recorded one.
func TestGapDialAddrLastKnownGood(t *testing.T) {
	rec := newRecorderRunner(io.Discard)
	resolve := func(context.Context, string) (egressRoute, error) {
		return egressRoute{dev: "eth-test"}, nil
	}
	g := newGapGuard(rec, resolve, false)
	if got := g.dialAddr("203.0.113.7:443"); got != "203.0.113.7:443" {
		t.Errorf("no lastGood: dialAddr = %q, want the conf endpoint", got)
	}
	g.lastGood = netip.MustParseAddr("198.51.100.9")
	if got := g.dialAddr("203.0.113.7:443"); got != "198.51.100.9:443" {
		t.Errorf("lastGood: dialAddr = %q, want %q", got, "198.51.100.9:443")
	}
}

// TestParseMainDefaultTable pins the main-table default parser against the
// lines the ip binary prints — including a via and a missing-dev case.
func TestParseMainDefaultTable(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    egressRoute
		wantErr bool
	}{
		{
			name:  "dev only",
			input: "default dev eth-test metric 100\n",
			want:  egressRoute{dev: "eth-test"},
		},
		{
			name:  "dev with via",
			input: "default via 192.0.2.1 dev eth-test metric 100\n",
			want:  egressRoute{dev: "eth-test", via: "192.0.2.1"},
		},
		{
			name:  "ipv6",
			input: "default via fe80::1 dev eth-test metric 100\n",
			want:  egressRoute{dev: "eth-test", via: "fe80::1"},
		},
		{
			name:    "no default",
			input:   "10.0.0.0/8 dev tunnel0 metric 100\n",
			wantErr: true,
		},
		{
			name:    "empty",
			input:   "",
			wantErr: true,
		},
		{
			name:    "default without dev",
			input:   "default via 192.0.2.1\n",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseMainDefault(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Errorf("parseMainDefault(%q) = %+v, want an error", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseMainDefault(%q): %v", tc.input, err)
			}
			if got != tc.want {
				t.Errorf("parseMainDefault(%q) = %+v, want %+v", tc.input, got, tc.want)
			}
		})
	}
}
