//go:build unix

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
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
	var calls []string
	old := trustAnchorAudit
	trustAnchorAudit = func(_ bool, paths ...string) ([]string, error) {
		for _, p := range paths {
			if p != "" {
				calls = append(calls, p)
			}
		}
		if refusal != nil {
			return nil, refusal
		}
		return nil, nil
	}
	t.Cleanup(func() { trustAnchorAudit = old })
	return &calls
}

// requireRootAxis gates the end-to-end root audit tests: root runs them,
// non-root skips, and a required-but-unavailable root axis fails.
func requireRootAxis(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		if requireRootRequested() {
			t.Fatalf("%s=1 but this process is not root; the root audit axis must run", rootAxisEnv)
		}
		t.Skip("root axis: not running as root")
	}
}

func TestServeDaemonAuditsRingAndServerKey(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	calls := withAuditCapture(t, nil)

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
	if strings.Join(*calls, ",") != clients+","+sk.seedPath {
		t.Errorf("audited paths = %v, want [%s %s]", *calls, clients, sk.seedPath)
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
// client whose pinned server key is group/other-readable gets the warning
// line before anything connects. Root axis only.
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
	want := "burrow: secret " + sk.pubPath + ": mode 0644 readable by group or other"
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr lacks the readable-pin warning %q:\n%s", want, stderr.String())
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

	t.Run("readable-but-tight anchor warns and serves", func(t *testing.T) {
		if err := os.Chmod(sk.seedPath, 0o640); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sk.seedPath, 0o600) })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		stderr := &safeBuffer{}
		done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath},
			strings.NewReader(""), &safeBuffer{}, stderr)
		waitFor(t, 5*time.Second, "the 0600 warning", func() bool {
			return strings.Contains(stderr.String(), "trust anchor "+sk.seedPath+": mode 0640 is looser than 0600")
		})
		if !strings.Contains(stderr.String(), "daemon serving") {
			t.Errorf("the warning blocked serving:\n%s", stderr.String())
		}
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})
}
