package main

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
)

// version_test.go pins the build identity: `burrow --version` prints the
// stamp, and the two daemon startup lines carry it appended at line END — the
// sanctioned append — so every byte of the documented prefix stays exactly as
// pinned elsewhere in the suite.

// withStamp sets the link-time build identity for one test and restores the
// process values afterwards. The stamp is what -ldflags writes into
// main.version / main.commit; a test sets the same variables directly so the
// rendering is pinned without a stamped test binary.
func withStamp(t *testing.T, v, c string) {
	t.Helper()
	oldVersion, oldCommit := version, commit
	t.Cleanup(func() {
		version, commit = oldVersion, oldCommit
		runner.SetBuildIdentity(oldVersion, oldCommit)
	})
	version, commit = v, c
	runner.SetBuildIdentity(v, c)
}

// TestVersionFlagPrintsStamp pins the whole --version line, commit included.
// --version goes to stdout, never stderr: a redirect must capture it.
func TestVersionFlagPrintsStamp(t *testing.T) {
	withStamp(t, "9.9.9-test", "deadbee")

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	if err := runContext(context.Background(), []string{"--version"},
		strings.NewReader(""), stdout, stderr); err != nil {
		t.Fatalf("--version returned %v, want success", err)
	}
	if got, want := stdout.String(), "burrow version 9.9.9-test (commit deadbee)\n"; got != want {
		t.Fatalf("--version stdout = %q, want %q", got, want)
	}
	if got := stderr.String(); got != "" {
		t.Fatalf("--version wrote to stderr: %q", got)
	}
}

// TestVersionFlagOmitsAbsentCommit pins the unstamped half: a build that
// cannot name its commit says version only, with no empty commit= remainder.
func TestVersionFlagOmitsAbsentCommit(t *testing.T) {
	withStamp(t, "9.9.9-test", "")

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	if err := runContext(context.Background(), []string{"--version"},
		strings.NewReader(""), stdout, stderr); err != nil {
		t.Fatalf("--version returned %v, want success", err)
	}
	if got, want := stdout.String(), "burrow version 9.9.9-test\n"; got != want {
		t.Fatalf("--version stdout = %q, want %q", got, want)
	}
	if got := stderr.String(); got != "" {
		t.Fatalf("--version wrote to stderr: %q", got)
	}
}

// TestDaemonServingLinesCarryStampAtLineEnd pins both startup lines byte for
// byte with the stamp at the very end of the line: the documented prefix —
// address, transport, policy, max_clients, handshake=v2 — is unchanged, and
// removing the append (or moving it before handshake=v2) reddens this test.
func TestDaemonServingLinesCarryStampAtLineEnd(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	withStamp(t, "9.9.9-test", "deadbee")

	stamp := " version=9.9.9-test commit=deadbee"

	t.Run("single address", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		stderr := &safeBuffer{}
		done := make(chan error, 1)
		go func() {
			done <- runContext(ctx, []string{"serve", "--daemon", "--addr", addr,
				"--client-key-file", clients, "--server-key-file", sk.seedPath},
				daemonStdin(ctx), &safeBuffer{}, stderr)
		}()
		waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
			return strings.Contains(stderr.String(), "daemon serving on")
		})
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
		want := "daemon serving on " + addr + " [tcp] policy=aesgcm max_clients=64 handshake=v2" + stamp
		assertLineEndsWith(t, stderr.String(), want)
	})

	t.Run("port pool", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("split %s: %v", addr, err)
		}
		stderr := &safeBuffer{}
		done := make(chan error, 1)
		go func() {
			done <- runContext(ctx, []string{"serve", "--daemon", "--ports", port,
				"--host", "127.0.0.1", "--client-key-file", clients, "--server-key-file", sk.seedPath},
				daemonStdin(ctx), &safeBuffer{}, stderr)
		}()
		waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
			return strings.Contains(stderr.String(), "daemon serving pool")
		})
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
		want := "daemon serving pool 127.0.0.1:" + port + " [tcp] policy=aesgcm max_clients=64 handshake=v2" + stamp
		assertLineEndsWith(t, stderr.String(), want)
	})
}

// assertLineEndsWith requires exactly one line equal to want: the prefix must
// be the documented line and the stamp must be the last thing on it.
func assertLineEndsWith(t *testing.T, out, want string) {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if line == want {
			return
		}
	}
	t.Fatalf("no line equal to %q in output:\n%s", want, out)
}

// TestUpServingLineCarriesStampAtLineEnd pins the conf-path (upServer) serving
// line carrying the stamp appended at line END — the flag path is covered by
// TestDaemonServingLinesCarryStampAtLineEnd. Mutation: remove buildStampSuffix()
// from the upServer logf in up.go and this reddens.
func TestUpServingLineCarriesStampAtLineEnd(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
	sc, err := LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	withStamp(t, "9.9.9-test", "deadbee")

	rec := newRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- upServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving on")
	})
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("upServer exit: %v", err)
	}
	want := "daemon serving on " + addr + " [tcp] policy=aesgcm max_clients=64 handshake=v2" + " version=9.9.9-test commit=deadbee"
	assertLineEndsWith(t, stderr.String(), want)
}

// TestFlagGateRejectsRootPersistentFlagsOnConfDrivenCommands pins the
// PersistentPreRunE gate: up/down must refuse root persistent tunnel flags.
// Mutation: remove the PersistentPreRunE wiring in newRootCommand and this
// reddens (the command would reach its post-preRun path instead of erroring).
func TestFlagGateRejectsRootPersistentFlagsOnConfDrivenCommands(t *testing.T) {
	// up accepts --evidence-file (a root persistent flag); the gate must
	// refuse it before any conf is read.
	err := runContext(context.Background(), []string{"up", "--evidence-file", "/tmp/nope.ev", "conf.txt"},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("up accepted --evidence-file; want a refusal")
	}
	if !strings.Contains(err.Error(), "--evidence-file") {
		t.Fatalf("error = %q, want a message naming --evidence-file", err.Error())
	}
	if !strings.Contains(err.Error(), "conf file") {
		t.Fatalf("error = %q, want a pointer to the conf equivalent", err.Error())
	}

	// The `down` twin: the same gate fires on the teardown command, naming
	// the flag and pointing at the conf equivalent.
	err = runContext(context.Background(), []string{"down", "--evidence-file", "/tmp/nope.ev", "conf.txt"},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("down accepted --evidence-file; want a refusal")
	}
	if !strings.Contains(err.Error(), "--evidence-file") {
		t.Fatalf("error = %q, want a message naming --evidence-file", err.Error())
	}
	if !strings.Contains(err.Error(), "conf file") {
		t.Fatalf("error = %q, want a pointer to the conf equivalent", err.Error())
	}
}

// TestFlagGateRejectsRootPersistentFlagsOnNonTunnelCommands pins the gate on
// status/keygen/server-keygen/identity-keygen. Mutation: remove the gate and
// these commands would proceed with inert flags.
func TestFlagGateRejectsRootPersistentFlagsOnNonTunnelCommands(t *testing.T) {
	for _, cmd := range []string{"status", "identity-keygen", "server-keygen", "keygen"} {
		args := []string{cmd, "--policy", "aesgcm", "--seed-file", "/tmp/nope"}
		if cmd == "status" {
			args = append(args, "/tmp/status.sock")
		}
		err := runContext(context.Background(), args,
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil {
			t.Errorf("%s accepted inert root flags; want a refusal", cmd)
			continue
		}
		if !strings.Contains(err.Error(), "--policy") || !strings.Contains(err.Error(), "--seed-file") {
			t.Errorf("%s error = %q, want a message naming both flags", cmd, err.Error())
		}
	}
}
