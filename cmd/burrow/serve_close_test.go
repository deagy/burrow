//go:build unix

package main

// serve_close_test.go pins the serve-line parity: an established stdio
// session that ends (a peer that established but dies before its stream
// completes) logs exactly ONE pinned close line and the handler returns nil,
// so the serve loop does not double-report the end as a raw session failure.

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/daemon"
)

// TestStdioHandlerCloseLineExactlyOnce pins the contract for a truncated
// stdio session: the pinned close line appears exactly once in the log, and
// the handler returns nil (the serve loop must not additionally relay a
// "raw session failed" line).
//
// Mutation: log the close line twice (or return err) → the session logs two
// close lines / the handler reports a failure → this test goes red.
func TestStdioHandlerCloseLineExactlyOnce(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logbuf := &safeBuffer{}
	r := &runner.DaemonRunner{
		Registry:      daemon.NewRegistry(0),
		Conns:         make(map[string]io.Closer),
		Policy:        "aesgcm",
		KeyRing:       runner.NewKeyRingHolder(mustLoadRing(t, clients), clients, sha256HexFile(t, clients)),
		ServerKeySeed: sk.seed,
		AuthTimeout:   5 * time.Second,
		Ctx:           ctx,
		Stdin:         runner.NewLockedReader(strings.NewReader("")),
		Stdout:        runner.NewLockedWriter(io.Discard),
		Log:           runner.NewLockedWriter(logbuf),
	}

	// An in-process peer that establishes auth (via a real client) and then
	// dies, so the session truncates mid-handshake.
	clientEnd, serverEnd := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- r.HandlerAuth(serverEnd) }()

	// Real client handshake: authenticate against the ring, then die.
	if _, err := auth.ClientEstablish(ctx, clientEnd, auth.ClientConfig{
		ClientID:       "alice",
		PrivateKeySeed: alice.seed,
		Timeout:        5 * time.Second,
	}); err != nil {
		_ = clientEnd.Close()
		t.Fatalf("client establish: %v", err)
	}
	// Client dies before the tunnel handshake → the daemon's Handshake fails.
	_ = clientEnd.Close()

	err := <-done
	// The handler reports its own close line and returns nil.
	if err != nil {
		t.Fatalf("HandlerAuth returned %v, want nil (the serve loop must not double-report)", err)
	}

	// Exactly one pinned close line — the duration-bearing line the per-session
	// contract pins (the admission "state=active" line is a different line and
	// carries no duration field).
	log := logbuf.String()
	closeLines := 0
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "duration=") {
			closeLines++
		}
	}
	if closeLines != 1 {
		t.Errorf("log has %d close lines, want exactly 1:\n%s", closeLines, log)
	}
	if !strings.Contains(log, "duration=") {
		t.Errorf("close line did not carry the duration field:\n%s", log)
	}
}

// mustLoadRing is a helper so the test reads as a whole.
func mustLoadRing(t *testing.T, path string) *auth.KeyRing {
	t.Helper()
	ring, err := auth.LoadKeyRing(path)
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	return ring
}
