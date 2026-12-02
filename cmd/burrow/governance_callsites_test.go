//go:build unix

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// governance_callsites_test.go pins the trust-anchor audit WIRED AT POINTS OF
// USE: every flow that authenticates against a key — the flag-path daemon
// (ring + server seed), the conf-path up server (ring at load), the SIGHUP
// key-ring reload, the dial's pinned server key, and the up client's identity
// and pin — routes its anchor paths through the audit before trusting the
// bytes. The capture tests drive the seam (trustAnchorAudit): they prove each
// call site exists, passes the right paths, honors a refusal, and (reload)
// keeps the running ring in service when the refusal lands. The end-to-end
// root tests drive the real audit against real file modes; under
// BURROW_REQUIRE_ROOT=1 they must run, never skip.

// withAuditCapture installs a recording trustAnchorAudit for one test and
// restores the real one afterwards. When refusal is non-nil the fake refuses
// every audit (a synthetic governance refusal, same shape as the real one);
// otherwise audits pass silently. The returned slice pointer accumulates one
// entry per audited path, in call order.
func withAuditCapture(t *testing.T, refusal error) *[]string {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	old := trustAnchorAuditBytes
	trustAnchorAuditBytes = func(_ bool, paths ...string) ([]string, map[string][]byte, error) {
		mu.Lock()
		for _, p := range paths {
			if p != "" {
				calls = append(calls, p)
			}
		}
		mu.Unlock()
		if refusal != nil {
			return nil, nil, refusal
		}
		warns, audited, realRefusal := auditTrustAnchorsBytes(true, paths...)
		return warns, audited, realRefusal
	}
	t.Cleanup(func() { trustAnchorAuditBytes = old })
	return &calls
}

// withPrivateSeedCapture installs a recording privateSeedAudit for one test
// and restores the real one afterwards. Same shape as withAuditCapture.
func withPrivateSeedCapture(t *testing.T, refusal error) *[]string {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	old := privateSeedAuditBytes
	privateSeedAuditBytes = func(_ bool, paths ...string) ([]string, map[string][]byte, error) {
		mu.Lock()
		for _, p := range paths {
			if p != "" {
				calls = append(calls, p)
			}
		}
		mu.Unlock()
		if refusal != nil {
			return nil, nil, refusal
		}
		warns, audited, realRefusal := auditPrivateSeedsBytes(true, paths...)
		return warns, audited, realRefusal
	}
	t.Cleanup(func() { privateSeedAuditBytes = old })
	return &calls
}

func TestServeDaemonAuditsRingAndServerKey(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	calls := withAuditCapture(t, nil)
	seedCalls := withPrivateSeedCapture(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, opsIdentityPortBase)
	stderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath},
		strings.NewReader(""), &safeBuffer{}, stderr)
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving")
	})
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	if strings.Join(*calls, ",") != clients {
		t.Errorf("audited paths = %v, want [%s]", *calls, clients)
	}
	if strings.Join(*seedCalls, ",") != sk.seedPath {
		t.Errorf("private-seed audited paths = %v, want [%s]", *seedCalls, sk.seedPath)
	}
}

func TestServeDaemonRefusesLooseAnchor(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	refusal := errors.New("burrow: trust anchor " + clients + ": mode 0666 owned by uid 0, writable outside root; refusing to authenticate against it")
	withAuditCapture(t, refusal)
	withPrivateSeedCapture(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, opsIdentityPortBase)
	stderr := &safeBuffer{}
	err := runContext(ctx, []string{"serve", "--daemon", "--addr", addr,
		"--client-key-file", clients, "--server-key-file", sk.seedPath},
		strings.NewReader(""), &safeBuffer{}, stderr)
	if err == nil || !strings.Contains(err.Error(), "refusing to authenticate against it") {
		t.Fatalf("serve err = %v, want the governance refusal", err)
	}
	if strings.Contains(stderr.String(), "daemon serving") {
		t.Errorf("the daemon served despite the refusal:\n%s", stderr.String())
	}
}

func TestDialAuthAuditsPin(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)

	t.Run("pinned dial audits the pin", func(t *testing.T) {
		calls := withAuditCapture(t, nil)
		stderr := &safeBuffer{}
		addr := reserveAddr(t, opsIdentityPortBase)
		err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--server-key", sk.pubPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("err = %v, want the dead-socket failure", err)
		}
		if strings.Join(*calls, ",") != sk.pubPath {
			t.Errorf("audited paths = %v, want [%s]", *calls, sk.pubPath)
		}
	})

	t.Run("unpinned dial audits nothing it does not trust", func(t *testing.T) {
		calls := withAuditCapture(t, nil)
		stderr := &safeBuffer{}
		addr := reserveAddr(t, opsIdentityPortBase)
		_ = runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned"},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if len(*calls) != 0 {
			t.Errorf("an unpinned dial audited %v; it trusts no key file", *calls)
		}
	})

	t.Run("loose pin refuses before the socket", func(t *testing.T) {
		refusal := errors.New("burrow: trust anchor " + sk.pubPath + ": mode 0666 owned by uid 0, writable outside root; refusing to authenticate against it")
		calls := withAuditCapture(t, refusal)
		stderr := &safeBuffer{}
		addr := reserveAddr(t, opsIdentityPortBase)
		err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--server-key", sk.pubPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if err == nil || !strings.Contains(err.Error(), "refusing to authenticate against it") {
			t.Fatalf("err = %v, want the governance refusal", err)
		}
		if strings.Contains(err.Error(), "connection refused") {
			t.Errorf("the dial reached the socket despite the refusal: %v", err)
		}
		if len(*calls) != 1 {
			t.Errorf("audits = %v, want exactly the one pin", *calls)
		}
	})
}

func TestReloadKeyRingAuditsAndRefusalKeepsRing(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Run("reload audits the ring path", func(t *testing.T) {
		r := handWiredRunner(t, ctx, clients)
		calls := withAuditCapture(t, nil)
		r.reloadKeyRing()
		if strings.Join(*calls, ",") != clients {
			t.Errorf("audited paths = %v, want [%s]", *calls, clients)
		}
	})

	t.Run("refusal keeps the running ring", func(t *testing.T) {
		r := handWiredRunner(t, ctx, clients)
		_, _, shaBefore := r.keyRing.Snapshot()
		// Rewrite the ring WITHOUT bob: if the refusal were ignored, the
		// reload would publish the one-client ring and the log would say
		// reloaded clients=1.
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		t.Cleanup(func() {
			writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
		})
		calls := withAuditCapture(t, errors.New("burrow: trust anchor "+clients+": mode 0666 owned by uid 0, writable outside root; refusing to authenticate against it"))
		r.reloadKeyRing()
		if len(*calls) != 1 || (*calls)[0] != clients {
			t.Errorf("audited paths = %v, want [%s]", *calls, clients)
		}
		_, _, shaAfter := r.keyRing.Snapshot()
		if shaAfter != shaBefore {
			t.Errorf("the refused reload published a new ring: sha %s -> %s", shaBefore[:8], shaAfter[:8])
		}
		if ring, _, _ := r.keyRing.Snapshot(); len(ring.IDs()) != 2 {
			t.Errorf("running ring has %d clients after the refusal, want the original 2", len(ring.IDs()))
		}
	})
}

func TestUpServerAuditsRingAtLoad(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
	sc, err := LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}
	calls := withAuditCapture(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- upServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving")
	})
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("up server exit: %v", err)
	}
	// The ring is audited where upServer trusts its bytes; the server
	// identity seed is audited at conf load by auditConfSnapshot (pinned
	// against real modes by the root end-to-end).
	joined := strings.Join(*calls, ",")
	if !strings.Contains(joined, clients) {
		t.Errorf("audited paths = %v, want the ring %s", *calls, clients)
	}
}

// TestRootUpClientConfWarnsOnReadablePin runs the REAL conf-path audit: an up
// client whose pinned server key is group/other-readable gets the trust-anchor
// warning line before anything connects — the pin is a PUBLIC anchor, so it
// warns and never refuses, and carries no false secret-class line. Root axis
// only.
func TestRootUpClientConfWarnsOnReadablePin(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	if err := os.Chmod(sk.pubPath, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sk.pubPath, 0o600) })
	addr := reserveAddr(t, opsIdentityPortBase) // dead: the client fails after the audit
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address = 10.77.0.2")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	_ = runUp(ctx, strings.NewReader(""), confPath, false, reconnectFlag{}, io.Discard, stderr)
	want := "burrow: trust anchor " + sk.pubPath + ": mode 0644 is looser than 0600"
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr lacks the readable-pin warning %q:\n%s", want, stderr.String())
	}
	if strings.Contains(stderr.String(), "secret "+sk.pubPath) {
		t.Errorf("the public pin got a secret-class line:\n%s", stderr.String())
	}
}

// TestRootDaemonAuditEndToEnd drives the REAL audit against real file modes:
// root-owned-but-world-writable anchors refuse the daemon, and an anchor only
// group-readable warns while the daemon serves. It runs only on the root axis
// (BURROW_REQUIRE_ROOT=1 makes it a failure, never a skip).
func TestRootDaemonAuditEndToEnd(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	t.Run("loose anchor refuses", func(t *testing.T) {
		if err := os.Chmod(clients, 0o666); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(clients, 0o600) })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		stderr := &safeBuffer{}
		err := runContext(ctx, []string{"serve", "--daemon", "--addr", addr,
			"--client-key-file", clients, "--server-key-file", sk.seedPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if err == nil || !strings.Contains(err.Error(), "writable outside root; refusing to authenticate against it") {
			t.Fatalf("serve err = %v, want the governance refusal", err)
		}
	})

	t.Run("readable-but-tight public anchor warns and serves", func(t *testing.T) {
		if err := os.Chmod(clients, 0o640); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(clients, 0o600) })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		stderr := &safeBuffer{}
		done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		warn := "trust anchor " + clients + ": mode 0640 is looser than 0600"
		warnDeadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(stderr.String(), warn) {
			if time.Now().After(warnDeadline) {
				t.Fatalf("no %q warning in daemon stderr:\n%s", warn, stderr.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !strings.Contains(stderr.String(), "daemon serving") {
			t.Errorf("the warning blocked serving:\n%s", stderr.String())
		}
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("readable-but-tight private seed refuses", func(t *testing.T) {
		// The server seed is a private anchor: group-readable is a refusal,
		// not a warning — the warn-only class is public anchors only.
		if err := os.Chmod(sk.seedPath, 0o640); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sk.seedPath, 0o600) })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		stderr := &safeBuffer{}
		err := runContext(ctx, []string{"serve", "--daemon", "--addr", addr,
			"--client-key-file", clients, "--server-key-file", sk.seedPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if err == nil || !strings.Contains(err.Error(), "private seed "+sk.seedPath) {
			t.Fatalf("serve err = %v, want the private-seed refusal", err)
		}
	})
}

// TestUpClientAuditsPinAndIdentity mirrors TestDialAuthAuditsPin for the
// conf-path up client: the pinned server key is audited as a public anchor
// and the client identity file as a private seed, both before anything dials.
func TestUpClientAuditsPinAndIdentity(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, opsIdentityPortBase) // dead: the client fails after the audit
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address = 10.77.0.2")

	calls := withAuditCapture(t, nil)
	seedCalls := withPrivateSeedCapture(t, nil)
	stderr := &safeBuffer{}
	_ = runUp(context.Background(), strings.NewReader(""), confPath, false, reconnectFlag{}, io.Discard, stderr)
	if strings.Join(*calls, ",") != sk.pubPath {
		t.Errorf("audited paths = %v, want [%s]", *calls, sk.pubPath)
	}
	if strings.Join(*seedCalls, ",") != alice.seedPath {
		t.Errorf("private-seed audited paths = %v, want [%s]", *seedCalls, alice.seedPath)
	}
}

// TestUpServerAuditsServerKeyFile mirrors TestDialAuthAuditsPin for the
// conf-path up server: the server identity seed is audited as a private seed
// before anything binds.
func TestUpServerAuditsServerKeyFile(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)

	seedCalls := withPrivateSeedCapture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runUp(ctx, strings.NewReader(""), confPath, false, reconnectFlag{}, io.Discard, stderr)
	}()
	// The audit runs before the TUN opens. Unprivileged the run then fails
	// at the device open; under root the device opens and the server keeps
	// serving, so the run is bounded by cancellation either way — the
	// audited paths are what this test pins.
	select {
	case <-done:
		// Ended on its own (unprivileged: the device open fails the run).
	case <-time.After(2 * time.Second):
		// Rooted: the device opened and the server keeps serving; bound
		// the run with cancellation.
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("the run did not exit after cancellation")
		}
	}
	if strings.Join(*seedCalls, ",") != sk.seedPath {
		t.Errorf("private-seed audited paths = %v, want [%s]", *seedCalls, sk.seedPath)
	}
}

// TestUpClientRefusesLoosePin is the root end-to-end proof: a root-run up
// client whose pinned server key is writable outside root is refused before
// anything dials.
func TestUpClientRefusesLoosePin(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	if err := os.Chmod(sk.pubPath, 0o666); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sk.pubPath, 0o600) })
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address = 10.77.0.2")

	stderr := &safeBuffer{}
	err := runUp(context.Background(), strings.NewReader(""), confPath, false, reconnectFlag{}, io.Discard, stderr)
	if err == nil || !strings.Contains(err.Error(), "writable outside root; refusing to authenticate against it") {
		t.Fatalf("runUp err = %v, want the governance refusal", err)
	}
}

// TestUpServerRefusesLooseServerKeyFile is the root end-to-end proof: a
// root-run up server whose server identity seed is writable outside root is
// refused before anything binds.
func TestUpServerRefusesLooseServerKeyFile(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	if err := os.Chmod(sk.seedPath, 0o666); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sk.seedPath, 0o600) })
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)

	stderr := &safeBuffer{}
	err := runUp(context.Background(), strings.NewReader(""), confPath, false, reconnectFlag{}, io.Discard, stderr)
	if err == nil || !strings.Contains(err.Error(), "writable outside root; refusing to use it") {
		t.Fatalf("runUp err = %v, want the private-seed refusal", err)
	}
}

// TestUpClientRefusesReadablePrivateSeed is the root end-to-end proof: a
// root-run up client whose identity file is group/other-readable is refused
// (the private-seed class, distinct from the public-anchor warn rule).
func TestUpClientRefusesReadablePrivateSeed(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	if err := os.Chmod(alice.seedPath, 0o640); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(alice.seedPath, 0o600) })
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Address = 10.77.0.2")

	stderr := &safeBuffer{}
	err := runUp(context.Background(), strings.NewReader(""), confPath, false, reconnectFlag{}, io.Discard, stderr)
	if err == nil || !strings.Contains(err.Error(), "readable by group or other; refusing to use it") {
		t.Fatalf("runUp err = %v, want the private-seed refusal", err)
	}
}

// TestUpServerRefusesReadablePrivateSeed is the root end-to-end proof: a
// root-run up server whose server identity seed is group/other-readable is
// refused.
func TestUpServerRefusesReadablePrivateSeed(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	if err := os.Chmod(sk.seedPath, 0o640); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sk.seedPath, 0o600) })
	addr := reserveAddr(t, opsIdentityPortBase)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)

	stderr := &safeBuffer{}
	err := runUp(context.Background(), strings.NewReader(""), confPath, false, reconnectFlag{}, io.Discard, stderr)
	if err == nil || !strings.Contains(err.Error(), "readable by group or other; refusing to use it") {
		t.Fatalf("runUp err = %v, want the private-seed refusal", err)
	}
}

// TestAnchorSymlinkRefused pins the O_NOFOLLOW refusal: an anchor planted as
// a symlink is refused by the audit, never followed.
func TestAnchorSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.pub")
	if err := os.WriteFile(real, []byte("public-key-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.pub")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, refusal := auditTrustAnchors(true, link); refusal == nil {
		t.Errorf("auditTrustAnchors followed a symlink anchor; want a refusal")
	}
	if _, refusal := auditPrivateSeeds(true, link); refusal == nil {
		t.Errorf("auditPrivateSeeds followed a symlink anchor; want a refusal")
	}
}

// TestEvidenceFIFODoesNotWedge pins the O_NONBLOCK fix: a FIFO at the
// evidence path cannot wedge the open — the open returns promptly and the
// regular-file check refuses it.
func TestEvidenceFIFODoesNotWedge(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "evidence.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := openEvidenceFile(fifo, true)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Errorf("openEvidenceFile on a FIFO returned nil; want a refusal")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("openEvidenceFile wedged on a FIFO")
	}
}
