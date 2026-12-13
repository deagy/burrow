package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/runner"
)

// conf_governance_up_test.go pins the conf-governance ENFORCEMENT at the up
// callsites: when the conf-governance audit refuses, runUp must abort with the
// refusal before it applies any ip command or starts serving. The audit's rule
// table (loose conf refuses, off-root is a no-op, metadata failure refuses) is
// pinned in internal/conf, and the root end-to-end refusal against the real
// function is pinned by BURROW_REQUIRE_ROOT. What was unpinned is the gate
// itself: off root the real AuditConfSnapshot cannot refuse, so the refusal
// return at the up governance gate had no witness. The conf.ConfGovernanceAudit
// seam closes that gap — this file installs a synthetic refusal of the real
// shape (same text, wrapping conf.ErrConfGovernance) for BOTH conf shapes up
// accepts and asserts the flow aborts.
//
// Mutation: deleting the refusal return at up.go's governance gate -> this test
// red: runUp proceeds into the flow the gate protects, the returned error loses
// the governance sentinel, the ip shim records commands, and the server shape
// binds its Listen address.

// swapConfGovernanceRefusal installs a conf.ConfGovernanceAudit replacement
// that refuses like the real loose-conf verdict (burrow: conf ...: writable
// outside root; refusing to start, wrapping conf.ErrConfGovernance) for one
// test, and restores the real seam afterwards. The seam's first parameter is
// the unexported governance-snapshot type, which a test in this package cannot
// name; passing the seam by pointer lets the compiler infer it from the
// target's own type at the swap site.
func swapConfGovernanceRefusal[T any](t *testing.T, target *func(T, error, bool, bool, []string) ([]string, error), confPath string) {
	t.Helper()
	refusal := fmt.Errorf("burrow: conf %s: mode 0666 owned by uid 0, writable outside root; refusing to start (%w)",
		confPath, conf.ErrConfGovernance)
	old := *target
	*target = func(_ T, _ error, _, _ bool, _ []string) ([]string, error) {
		return nil, refusal
	}
	t.Cleanup(func() { *target = old })
}

// installRecordingIpShim puts an `ip` shim on PATH that records every argv it
// is invoked with (one line per invocation, the TestTunHookLifecycle precedent).
// runUp builds its own iface.ExecRunner, so intercepting the binary is how a
// full-flow test observes "no command applied".
func installRecordingIpShim(t *testing.T, dir string) string {
	t.Helper()
	logPath := filepath.Join(dir, "ip.log")
	shim := "#!/bin/sh\necho \"$*\" >> \"" + logPath + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

// assertNoIpCommandsApplied fails if the shim recorded any invocation.
func assertNoIpCommandsApplied(t *testing.T, logPath string) {
	t.Helper()
	log, err := os.ReadFile(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return // the shim was never exec'ed
		}
		t.Fatalf("read ip shim log: %v", err)
	}
	if len(log) > 0 {
		t.Errorf("ip commands applied despite the governance refusal:\n%s", log)
	}
}

func TestUpRefusesConfGovernanceRefusal(t *testing.T) {
	// The ctx bounds the mutation case: with the gate's refusal return
	// deleted, the server shape would serve until this deadline instead of
	// failing the assertions instantly, so the red stays legible.
	const flowBudget = 5 * time.Second

	t.Run("client conf", func(t *testing.T) {
		dir := t.TempDir()
		ipLog := installRecordingIpShim(t, dir)
		alice := makeTestIdentity(t, dir, "alice")
		sk := makeTestServerKey(t, dir)
		addr := reserveAddr(t, ifaceConfigPortBase) // dead: a client that got past the gate would dial it
		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
		swapConfGovernanceRefusal(t, &conf.ConfGovernanceAudit, confPath)

		stderr := &safeBuffer{}
		ctx, cancel := context.WithTimeout(context.Background(), flowBudget)
		defer cancel()
		err := runUp(ctx, strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, io.Discard, stderr)

		if !errors.Is(err, conf.ErrConfGovernance) {
			t.Fatalf("runUp err = %v, want it to wrap conf.ErrConfGovernance", err)
		}
		if !strings.Contains(err.Error(), "writable outside root; refusing to start") {
			t.Errorf("error = %q, want the injected refusal text", err.Error())
		}
		assertNoIpCommandsApplied(t, ipLog)
		// The client flow got nowhere near the device: no netinfo line, no
		// applied-command echo, and nothing claiming a daemon is serving.
		for _, line := range []string{"daemon serving", "netinfo client="} {
			if strings.Contains(stderr.String(), line) {
				t.Errorf("stderr carries %q after the refusal:\n%s", line, stderr.String())
			}
		}
	})

	t.Run("server conf", func(t *testing.T) {
		dir := t.TempDir()
		ipLog := installRecordingIpShim(t, dir)
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeClientsFile(t, clients, alice)
		sk := makeTestServerKey(t, dir)
		addr := reserveAddr(t, ifaceConfigPortBase)
		confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
		swapConfGovernanceRefusal(t, &conf.ConfGovernanceAudit, confPath)

		stderr := &safeBuffer{}
		ctx, cancel := context.WithTimeout(context.Background(), flowBudget)
		defer cancel()
		err := runUp(ctx, strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, io.Discard, stderr)

		if !errors.Is(err, conf.ErrConfGovernance) {
			t.Fatalf("runUp err = %v, want it to wrap conf.ErrConfGovernance", err)
		}
		if !strings.Contains(err.Error(), "writable outside root; refusing to start") {
			t.Errorf("error = %q, want the injected refusal text", err.Error())
		}
		assertNoIpCommandsApplied(t, ipLog)
		if strings.Contains(stderr.String(), "daemon serving") {
			t.Errorf("the daemon served despite the refusal:\n%s", stderr.String())
		}
		// Post-condition witness: a daemon that started would have bound its
		// Listen address; the gate must have aborted before the bind.
		ln, bindErr := net.Listen("tcp", addr)
		if bindErr != nil {
			t.Errorf("Listen %s still held after the refusal (a daemon started): %v", addr, bindErr)
		} else {
			_ = ln.Close()
		}
	})
}
