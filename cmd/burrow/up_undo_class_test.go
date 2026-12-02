package main

// up_undo_class_test.go — the narrow undo class for physical-egress route
// dels (F13): ESRCH on a `route del` of a route on the physical egress counts
// as achieved (the teardown wanted the route gone); link ops, live-TUN addr
// ops, EPERM and missing binaries still count as failures. Plus the e2e pin:
// a clean session end whose endpoint pin is already gone stays exit 0 with
// no undo-incomplete line. Root-free: a fake runner and a fake device.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	errPhysicalPinGone = errors.New(`netconf: ip exit=2: RTNETLINK answers: No such process`)
)

// physicalPinESRCHRunner fails the endpoint-pin delete with ESRCH: what a
// kernel that has already flushed the route answers. Every other command
// passes through the recorder unchanged. The real session flow only invokes
// it through the apply seam, so nothing here executes a command.
type pinESRCHRunner struct {
	inner *recorderRunner
}

func (r *pinESRCHRunner) apply(argv []string) error {
	joined := strings.Join(argv, " ")
	if strings.Contains(joined, "route del ") && strings.Contains(joined, "127.0.0.1/32") {
		return errPhysicalPinGone
	}
	return r.inner.apply(argv)
}

func (r *pinESRCHRunner) log(argv []string, exitCode int, firstOutputLine string) {
	r.inner.log(argv, exitCode, firstOutputLine)
}

// TestUndoStackPhysicalPinESRCHIsAchieved is the C2 class: the pin delete
// failing ESRCH is counted as benign on a physical-egress pin, while a live
// TUN addr delete failing the same way stays a real failure; and a EPERM on
// the pin delete stays a real failure.
//
// Production mutation: drop the physical-egress tolerance from the walk —
// every ESRCH pin delete counts as failed, the line is emitted, the exit
// cause is set, and this test goes red.
func TestUndoStackPhysicalPinESRCHIsAchieved(t *testing.T) {
	physicalPinDel := []string{"ip", "route", "del", "127.0.0.1/32", "via", "10.99.0.1", "dev", "ep0"}
	tunAddrDel := []string{"ip", "addr", "del", "10.77.0.2/32", "dev", "cli0"}
	tunRouteDel := []string{"ip", "route", "del", "10.77.0.0/24", "dev", "cli0"}

	t.Run("ESRCH on the physical pin is benign", func(t *testing.T) {
		var buf bytes.Buffer
		rec := newRecorderRunner(&buf)
		stack := newUndoStack(rec)
		stack.SetPhysicalEgress("ep0")
		stack.Push(tunAddrDel)
		stack.Push(tunRouteDel)
		stack.Push(physicalPinDel)
		// LIFO: pin(0) -> tunRoute(1) -> addr(2)
		rec.queueErr(0, errPhysicalPinGone)
		failed, benign := stack.Undo()
		if failed != 0 {
			t.Errorf("failed=%d, want 0: the physical pin is gone, the teardown wanted that", failed)
		}
		if benign != 1 {
			t.Errorf("benign=%d, want 1 (the pin)", benign)
		}
	})

	t.Run("ESRCH on a live TUN route del stays a real failure", func(t *testing.T) {
		var buf bytes.Buffer
		rec := newRecorderRunner(&buf)
		stack := newUndoStack(rec)
		stack.SetPhysicalEgress("ep0")
		stack.Push(tunRouteDel)
		// LIFO: tunRoute(0)
		rec.queueErr(0, errPhysicalPinGone)
		failed, benign := stack.Undo()
		if failed != 1 || benign != 0 {
			t.Errorf("failed=%d benign=%d, want failed=1 benign=0", failed, benign)
		}
	})

	t.Run("ESRCH on a live TUN addr del stays a real failure", func(t *testing.T) {
		var buf bytes.Buffer
		rec := newRecorderRunner(&buf)
		stack := newUndoStack(rec)
		stack.SetPhysicalEgress("ep0")
		stack.Push(tunAddrDel)
		rec.queueErr(0, errPhysicalPinGone)
		failed, benign := stack.Undo()
		if failed != 1 || benign != 0 {
			t.Errorf("failed=%d benign=%d, want failed=1 benign=0", failed, benign)
		}
	})

	t.Run("EPERM on the physical pin stays a real failure", func(t *testing.T) {
		var buf bytes.Buffer
		rec := newRecorderRunner(&buf)
		stack := newUndoStack(rec)
		stack.SetPhysicalEgress("ep0")
		stack.Push(physicalPinDel)
		rec.queueErr(0, errEPerm)
		failed, benign := stack.Undo()
		if failed != 1 || benign != 0 {
			t.Errorf("failed=%d benign=%d, want failed=1 benign=0", failed, benign)
		}
	})

	t.Run("no physical egress configured: ESRCH on the pin stays a failure", func(t *testing.T) {
		var buf bytes.Buffer
		rec := newRecorderRunner(&buf)
		stack := newUndoStack(rec)
		stack.Push(physicalPinDel)
		rec.queueErr(0, errPhysicalPinGone)
		failed, benign := stack.Undo()
		if failed != 1 || benign != 0 {
			t.Errorf("failed=%d benign=%d, want failed=1 benign=0", failed, benign)
		}
	})
}

// TestUpClientCleanEndWithPhysicalPinGone pins the F13 e2e: the endpoint pin
// delete fails ESRCH on a clean session end; the teardown reports no failure,
// the run exits 0 and no undo-incomplete line prints.
func TestUpClientCleanEndWithPhysicalPinGone(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	defer daemonCancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
	sk := makeTestServerKey(t, dir)
	daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

	// AllowedIPs must carry the endpoint (127.0.0.1) so the per-session
	// endpoint pin is emitted ahead of the routing entries.
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 127.0.0.0/8")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}

	cmdLog := &bytes.Buffer{}
	rec := newRecorderRunner(cmdLog)
	wrapped := &pinESRCHRunner{inner: rec}
	stderr := &safeBuffer{}
	// The egress is a fake: the recorder runs no real command, and the pin
	// undo is the physical-egress route delete this test instruments.
	fakeEgress := func(context.Context, string) (egressRoute, error) {
		return egressRoute{dev: "ep0", via: "10.99.0.1"}, nil
	}
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	cctx, cancel := context.WithCancel(daemonCtx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- upClient(cctx, cc, io.Discard, stderr, wrapped, op.open, fakeEgress, false)
	}()
	waitFor(t, 5*time.Second, "the netinfo log line", func() bool {
		return strings.Contains(stderr.String(), "netinfo client=alice")
	})
	cancel()
	exit := awaitDone(t, "up client", done)
	daemonCancel()
	if err := waitDaemonExit(t, daemonDone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	if exit != nil {
		t.Errorf("up client exit = %v, want 0: the physical pin is gone, the teardown wanted that\nstderr:\n%s", exit, stderr)
	}
	if strings.Contains(stderr.String(), "undo incomplete") {
		t.Errorf("stderr must not blame a clean teardown:\n%s", stderr.String())
	}
}
