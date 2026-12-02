//go:build unix

package main

// signal_epipe_test.go is the SIGPIPE/exit-contract pin (AA-A step 3): the
// one thing a process-wide ignored SIGPIPE protects is the exit classifier —
// a broken stdout pipe must surface as a named error (exit 1), never as a
// process death of the exiting kind, because the exit classifier needs the
// error to name the end that died the broken-pipe row in the reconnect table in USAGE.md ("terminal, exit 1 naming which end died"). This test runs the binary as
// a real subprocess against a live daemon and asserts the EPIPE contract on
// the stdout side of a status command.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSIGPIPEIgnoredExitOne pins the SIGPIPE class: a stdout pipe whose read
// end is gone must not kill the process — the write fails, the error is
// classified, and the exit is 1 with a named cause. Removing the ignored
// SIGPIPE in run() turns this test red: the child dies of the signal (exit -1,
// no error message, no exit 1), which is exactly the daemon-stranding failure
// the ignore exists to prevent.
func TestSIGPIPEIgnoredExitOne(t *testing.T) {
	bin := buildBurrowBinary(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, lifecyclePortBase)
	sockPath := filepath.Join(dir, "status.sock")

	// A plain serve --daemon: plain-TCP daemon, no device, no handshake with
	// the test's client — just enough for the status socket to appear.
	cmd := exec.Command(bin, "serve", "--daemon", "--addr", addr, "--net", "tcp",
		"--client-key-file", clients, "--server-key-file", sk.seedPath,
		"--status-socket", sockPath, "--max-clients", "1", "--shutdown-timeout", "1s")
	var daemonErr bytes.Buffer
	cmd.Stderr = &daemonErr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	waitFor(t, 10*time.Second, "the status socket", func() bool {
		_, err := os.Stat(sockPath)
		return err == nil
	})

	// The status child writes its document to a pipe with no reader. Closing
	// the read end before the write is the EPIPE the ignore protects.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	child := exec.Command(bin, "status", "--json", sockPath)
	child.Stdout = w
	var childErr bytes.Buffer
	child.Stderr = &childErr
	if err := child.Start(); err != nil {
		t.Fatalf("start status child: %v", err)
	}
	_ = r.Close() // no reader anywhere from here on
	err = child.Wait()
	_ = w.Close()

	if err == nil {
		t.Fatalf("status child exited 0 with a dead stdout pipe; it must exit nonzero")
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		if exitErr.ExitCode() != 1 {
			t.Fatalf("status child exit code = %d, want 1 (named error, not a signal death)", exitErr.ExitCode())
		}
	} else if !strings.Contains(err.Error(), "exit") {
		t.Fatalf("status child error = %v, want an exit failure", err)
	}
	if exit := child.ProcessState.ExitCode(); exit != 1 {
		t.Fatalf("status child ExitCode = %d, want 1 (a process that died of SIGPIPE would be -1)", exit)
	}
	if got := childErr.String(); !strings.Contains(got, "broken pipe") {
		t.Errorf("status child stderr = %q, want a broken pipe message", got)
	}
}
