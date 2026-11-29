package main

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dial_pin_test.go pins the server-identity pin requirement: every authenticated
// dial — stdio or --tun — without a server identity pin is refused with a named
// error and a hint, and --insecure-unpinned restores the prior unpinned
// behavior (byte-identical identity line).

// TestDialTunRequiresPin pins the refusal: --tun with no --server-key fails
// before any connection, naming the flag, the missing pin, and the opt-out.
func TestDialTunRequiresPin(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)

	err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0"},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("an unpinned --tun dial was accepted")
	}
	msg := err.Error()
	for _, want := range []string{"an authenticated dial requires a pinned server identity", "--server-key", "--insecure-unpinned"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal missing %q: %v", want, err)
		}
	}
	// The refusal happens before the socket opens: the dead address is never
	// reached, so the error is not a connection error.
	if strings.Contains(msg, "connection refused") {
		t.Errorf("the refusal happened after connecting, not before: %v", err)
	}
}

// TestDialTunInsecureUnpinnedProceeds pins that --insecure-unpinned clears the
// gate: the dial proceeds past validation to the (dead) socket and fails there,
// not at the pin check.
func TestDialTunInsecureUnpinnedProceeds(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)

	err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("expected the dial to fail at the dead socket")
	}
	if strings.Contains(err.Error(), "pinned server identity") {
		t.Errorf("--insecure-unpinned was not honored: %v", err)
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("dial did not reach the connect stage as expected: %v", err)
	}
}

// TestDialTunPinnedProceeds pins that a --tun dial with --server-key clears the
// gate without needing --insecure-unpinned.
func TestDialTunPinnedProceeds(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, teardownRevocationPortBase)

	err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", sk.pubPath},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("expected the dial to fail at the dead socket")
	}
	if strings.Contains(err.Error(), "pinned server identity") {
		t.Errorf("a pinned --tun dial was refused: %v", err)
	}
}

// TestStdioDialRequiresPin pins that the pin requirement covers the stdio
// authenticated dial too: no --server-key and no --insecure-unpinned is refused
// before any connection, with the same named error as the --tun shape.
func TestStdioDialRequiresPin(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, teardownRevocationPortBase)

	err := runContext(context.Background(), []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("an unpinned stdio dial was accepted")
	}
	msg := err.Error()
	for _, want := range []string{"an authenticated dial requires a pinned server identity", "--server-key", "--insecure-unpinned"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal missing %q: %v", want, err)
		}
	}
	if strings.Contains(msg, "connection refused") {
		t.Errorf("the refusal happened after connecting, not before: %v", err)
	}
}

// TestStdioDialUnpinnedProceeds pins the two ways a stdio authenticated dial
// still proceeds unpinned-or-pinned past the gate: --insecure-unpinned and a
// real --server-key both reach the (dead) socket instead of the pin check.
func TestStdioDialUnpinnedProceeds(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"insecure-unpinned", []string{"--insecure-unpinned"}},
		{"pinned", []string{"--server-key", sk.pubPath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := reserveAddr(t, teardownRevocationPortBase)
			args := append([]string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath}, tc.args...)
			err := runContext(context.Background(), args,
				strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
			if err == nil {
				t.Fatal("expected the dial to fail at the dead socket")
			}
			if strings.Contains(err.Error(), "pinned server identity") {
				t.Errorf("%s was not honored: %v", tc.name, err)
			}
			if !strings.Contains(err.Error(), "connection refused") {
				t.Errorf("dial did not reach the connect stage as expected: %v", err)
			}
		})
	}
}

// TestDialTunInsecureUnpinnedLine proves the opt-out restores today's behavior
// end to end: an authenticated --tun dial with --insecure-unpinned against a
// real daemon logs exactly one byte-identical unpinned identity line carrying
// the server's fingerprint.
func TestDialTunInsecureUnpinnedLine(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, teardownRevocationPortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dstderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath},
		strings.NewReader(""), &safeBuffer{}, dstderr)
	waitFor(t, 5*time.Second, "the daemon server-key line", func() bool {
		return strings.Contains(dstderr.String(), "daemon server-key fingerprint="+sk.fingerprint+"\n")
	})

	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
			strings.NewReader("never-read"), io.Discard, cstderr)
	}()
	waitFor(t, 5*time.Second, "the unpinned identity line", func() bool {
		return strings.Contains(cstderr.String(), "server identity=unpinned fingerprint="+sk.fingerprint+"\n")
	})
	state, fp := countIdentityLines(t, cstderr.String())
	if state != "unpinned" || fp != sk.fingerprint {
		t.Errorf("client identity line = (%s, %s), want (unpinned, %s)", state, fp, sk.fingerprint)
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	<-cdone // the --tun client may exit with a TUN error once the line is logged
}

// TestDialTunPinnedMatrix pins the full pin matrix on the packet plane against
// one real pinned daemon: a real --tun client carrying the correct --server-key
// verifies the server identity and establishes the session (one verified line,
// session active), and the same --tun client with the wrong --server-key fails
// ClientEstablish with the byte-identical auth mismatch line and logs no
// identity line. The stdio-path wrong-pin twin already ships as
// TestServerIdentityPinnedRejectsAttacker; this adds the packet-plane shape.
func TestDialTunPinnedMatrix(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	wrong := makeTestServerKey(t, filepath.Join(dir, "wrong"))
	srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv, cli)

	addr := reserveAddr(t, teardownRevocationPortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, dstderr)

	// (a) correct pin: the session establishes and logs one verified line.
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", sk.pubPath},
			strings.NewReader("never-read"), io.Discard, cstderr)
	}()
	waitFor(t, 5*time.Second, "the pinned packet session", func() bool {
		return strings.Contains(dstderr.String(), "state=active")
	})
	if state, fp := countIdentityLines(t, cstderr.String()); state != "verified" || fp != sk.fingerprint {
		t.Errorf("pinned client identity line = (%s, %s), want (verified, %s)", state, fp, sk.fingerprint)
	}

	// (b) wrong pin: the proof is rejected at ClientEstablish, before any
	// session, with the byte-identical mismatch line naming both fingerprints.
	wstderr := &safeBuffer{}
	werr := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", wrong.pubPath},
		strings.NewReader("never-read"), io.Discard, wstderr)
	want := "auth: server identity mismatch: pinned " + wrong.fingerprint + ", presented " + sk.fingerprint
	if werr == nil || !strings.Contains(werr.Error(), want) {
		t.Fatalf("wrong-pin dial err = %v, want it to contain the byte-identical line %q", werr, want)
	}
	if identityLineRe.MatchString(wstderr.String()) {
		t.Errorf("a rejected session must not log an identity line: %q", wstderr.String())
	}

	cancel()
	<-cdone
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}
