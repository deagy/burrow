package main

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	t.Cleanup(func() { version, commit = oldVersion, oldCommit })
	version, commit = v, c
}

// TestVersionFlagPrintsStamp pins the whole --version line, commit included.
func TestVersionFlagPrintsStamp(t *testing.T) {
	withStamp(t, "9.9.9-test", "deadbee")

	stderr := &safeBuffer{}
	if err := runContext(context.Background(), []string{"--version"},
		strings.NewReader(""), &safeBuffer{}, stderr); err != nil {
		t.Fatalf("--version returned %v, want success", err)
	}
	if got, want := stderr.String(), "burrow version 9.9.9-test (commit deadbee)\n"; got != want {
		t.Fatalf("--version output = %q, want %q", got, want)
	}
}

// TestVersionFlagOmitsAbsentCommit pins the unstamped half: a build that
// cannot name its commit says version only, with no empty commit= remainder.
func TestVersionFlagOmitsAbsentCommit(t *testing.T) {
	withStamp(t, "9.9.9-test", "")

	stderr := &safeBuffer{}
	if err := runContext(context.Background(), []string{"--version"},
		strings.NewReader(""), &safeBuffer{}, stderr); err != nil {
		t.Fatalf("--version returned %v, want success", err)
	}
	if got, want := stderr.String(), "burrow version 9.9.9-test\n"; got != want {
		t.Fatalf("--version output = %q, want %q", got, want)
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
