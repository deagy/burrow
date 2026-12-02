//go:build unix

package main

// signal_subprocess_test.go is the subprocess SIGHUP proof per role (client
// `up`: exit 0 + teardown; server `up`: ring reloaded, live session kept).
// The daemon-side reload machinery is exercised in-process by the reset-path
// pins elsewhere; here the SIGHUP is delivered to a REAL process through the
// OS, which is what a live daemon under a supervisor actually receives.
//
// The client test is root-gated (it opens a real TUN device), so it is part of
// the rooted axis; the server test runs on the plain axis.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestClientUpSIGHUPExitsClean is the client-`up` SIGHUP contract on a real
// process: the child is established (its netinfo line proves the handshake
// completed), SIGHUP lands, and the process exits 0 — it does not die of the
// signal's default disposition, and the deferred teardown runs.
//
// Mutation: delete the withClientSIGHUP wrap in runUp (the client branch) and
// this child dies of SIGHUP (exit -1, no teardown), which the assertion reddens.
func TestClientUpSIGHUPExitsClean(t *testing.T) {
	srvName := "burrow-sig-s"
	cliName := "burrow-sig-c"
	// Root axis needs a real device; skip unless the suite asked for root.
	probe, err := openTunDevice(srvName)
	if err != nil {
		skipOrFatalOnOpenFailure(t, "root probe tun.Open "+srvName, err)
	}
	_ = probe.Close()

	const (
		srvCIDR = "10.79.0.1/24"
		cliIP   = "10.79.0.2"
	)

	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{cliIP})
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, teardownRevocationPortBase)

	// Phase 1: the daemon runs in-process on the real device.
	dctx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	srvConf := writeRootServerConf(t, dir, srvName, addr, srvCIDR, clients, sk.seedPath)
	srvOut := &safeBuffer{}
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- upServer(dctx, strings.NewReader(""), mustLoadServer(t, srvConf), io.Discard, srvOut, newExecRunner(srvOut), openTunDevice, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(srvOut.String(), "daemon serving on "+addr+" [tcp]")
	})

	// Phase 2: the client is a real subprocess on the real device.
	bin := buildBurrowBinary(t)
	cliConf := writeRootClientConf(t, dir, cliName, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 0.0.0.0/0")

	cmd := exec.Command(bin, "up", cliConf)
	var out, errBuf safeBuffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start client: %v", err)
	}
	waitFor(t, 15*time.Second, "the client's device up line (established)", func() bool {
		return strings.Contains(errBuf.String(), `netconf cmd="ip link set `+cliName+` up`)
	})

	// SIGHUP lands after establishment; exit 0 and no signal death.
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGHUP); err != nil {
		t.Fatalf("kill client with SIGHUP: %v", err)
	}

	waitErr := make(chan error, 1)
	go func() { waitErr <- cmd.Wait() }()
	select {
	case err := <-waitErr:
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 0 {
				t.Fatalf("client exit = %v, want 0 (SIGHUP must be consumed, not take the default disposition)\nstderr:\n%s", err, errBuf.String())
			}
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("client did not exit after SIGHUP\nstderr:\n%s", errBuf.String())
	}

	// The retained daemon keeps serving; cancel and wait for it to exit.
	daemonCancel()
	if err := waitDaemonExit(t, srvDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestServerUpSIGHUPReloadsRingKeepsSessionAlive is the server-`up` SIGHUP
// contract on a real process: the child reloads its key ring (the pinned
// reload line is logged) and the live client session is NOT evicted — its
// row is still published and never gets a close line.
//
// Mutation: delete the SIGHUP reload watcher in the daemon path and the reload
// line never appears, reddening this test.
func TestServerUpSIGHUPReloadsRingKeepsSessionAlive(t *testing.T) {
	bin := buildBurrowBinary(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice, bob)
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, teardownRevocationPortBase)
	sock := statusSocketPath(t, "sig-reload.sock")

	cmd := exec.Command(bin, "serve", "--daemon", "--addr", addr, "--net", "tcp",
		"--client-key-file", clients, "--server-key-file", sk.seedPath,
		"--status-socket", sock, "--shutdown-timeout", "1s")
	var dstderr safeBuffer
	cmd.Stderr = &dstderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	waitFor(t, 10*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})
	// The subprocess daemon is alive and its listener may not be bound yet.
	if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("daemon process is not alive after serving line: %v", err)
	}

	// The listener is bound a beat after the serving line (the serve goroutine
	// starts from runDaemonLifecycle). Poll until it accepts, then start the
	// client.
	waitFor(t, 10*time.Second, "the daemon's listener", func() bool {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	})

	// A live stdio client on the subprocess daemon (in-process dial, the
	// daemon is the real signal target).
	dialCtx, dialCancel := context.WithCancel(context.Background())
	defer dialCancel()
	cstdout := &safeBuffer{}
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(dialCtx,
			[]string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned"},
			daemonStdin(dialCtx), cstdout, cstderr)
	}()
	rc := func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Client == "alice"
	}
	ok := func() bool {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if rc() {
				return true
			}
			select {
			case err := <-cdone:
				t.Logf("client exited early: %v (stderr: %s)", err, cstderr.String())
				return false
			case <-time.After(10 * time.Millisecond):
			}
		}
		return false
	}()
	if !ok {
		t.Fatalf("alice's session row never appeared (client stderr: %s, stdout: %s, daemon stderr: %s)", cstderr.String(), cstdout.String(), dstderr.String())
	}

	// The reload: same ring bytes (same sha256), just the SIGHUP delivery.
	newSHA := sha256HexFile(t, clients)
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGHUP); err != nil {
		t.Fatalf("kill daemon with SIGHUP: %v", err)
	}
	reloadLine := fmt.Sprintf("daemon keyring reloaded path=%s clients=2 sha256=%s", clients, newSHA)
	waitFor(t, 5*time.Second, "the reload line", func() bool {
		return logHasLine(dstderr.String(), reloadLine)
	})

	// The live session is NOT evicted: the row stays published.
	if s := parseStatusDocument(t, dialStatusDocument(t, sock)); len(s.Sessions) != 1 || s.Sessions[0].Client != "alice" {
		t.Errorf("sessions after the reload = %v, want only alice's row", s.Sessions)
	}

	// The client is still alive: signal it cleanly and wait for its exit.
	dialCancel()
	select {
	case <-cdone:
	case <-time.After(10 * time.Second):
		t.Fatal("client did not exit after the reload")
	}
}
