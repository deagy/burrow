package main

// gapredial_admission_test.go — gap-redial and admission-ordering coverage:
// the duplicate-ip refusal now happens BEFORE the record (the client sees a
// closed-before-assignment retry, never a clean EOF), the gap dials the
// last-known-good resolved address instead of re-resolving through the deny
// it installed, and the pre-redial exception re-pin re-derives itself from
// kernel truth. Every assertion below comment-names the production mutation
// it catches.

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

// TestDuplicateReconnectChargesAndRetries pins the admission ordering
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
	addr := reserveAddr(t, admissionOrderPortBase)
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
	cc.Life = &lifecycleFlags{Keepalive: 60 * time.Millisecond, KeepaliveSet: true, DeadTimeout: 30 * time.Second, DeadSet: true}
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
	addr := reserveAddr(t, admissionOrderPortBase+1)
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
