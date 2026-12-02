package main

// up_teardown_failures_test.go — a successful session whose teardown could
// not finish must exit non-zero, and a close error inside the joined end
// must exit non-zero through the classifier. Named against the teardown
// tests next to them: this is the pair-sibling for the up-path cleanup
// exit decision.

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stopIOCloseErrTun models the real device shape: StopIO is a clean no-error
// wake of packet I/O (the destroy is deferred to the session teardown), while
// the final Close — the destroy — fails. The fake must not implement
// ioStoppable at all, or ioStopCloser would return StopIO's nil and the
// Close path below would never be exercised.
type stopIOCloseErrTun struct {
	*fakeTun
	closeErr error
}

func (x *stopIOCloseErrTun) StopIO() error { _ = x.fakeTun.Close(); return nil }

func (x *stopIOCloseErrTun) Close() error { return x.closeErr }

// TestUpClientTeardownFailureExitsNonZero pins the exit-status rule for a
// successful session whose teardown fails: the tun-close error must reach
// the exit status (stageLocal, non-zero), never logged-and-ignored.
//
// Production mutation this test catches: drop the two teardown-failure
// branches in the deferred teardown — the session exits 0 and this
// assertion fails.
func TestUpClientTeardownFailureExitsNonZero(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, stateIdentityPortBase)
	endCmd := make(chan string, 1)
	exitClassServer(t, ctx, addr, clients, sk, endCmd)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}

	sentinel := errors.New("boom-close")
	xdev := &stopIOCloseErrTun{fakeTun: newFakeTun("cli0"), closeErr: sentinel}
	stderr := &safeBuffer{}
	op := &tunOpener{dev: xdev}
	done, clientCancel := runUpClientAsync(ctx, cc, stderr, newRecorderRunner(io.Discard), op)
	defer clientCancel()
	waitFor(t, 5*time.Second, "netinfo (session established)", func() bool {
		return strings.Contains(stderr.String(), "netinfo client=alice")
	})
	endCmd <- "eof"
	exit := awaitDone(t, "up client", done)

	if exit == nil {
		t.Fatalf("successful session with a failing device close exited 0:\n%s", stderr.String())
	}
	if !strings.Contains(exit.Error(), "boom-close") {
		t.Errorf("exit = %v, want it to carry the close error %q", exit, sentinel.Error())
	}
	if !strings.Contains(stderr.String(), "up: tun close: err=boom-close") {
		t.Errorf("stderr must carry the close line:\n%s", stderr.String())
	}
}

// TestUpClientDeviceCloseErrorExitsNonZeroThroughJoinedEnd pins the packet
// layer's joined end through clientSessionEnd: a device without StopIO whose
// Close fails produces a non-nil joined end, and the classifier exits
// non-zero — even with the cancellation the end produced racing in behind it.
//
// Production mutation this test catches: drop the device-close part of
// closeResources (or swallow it in clientSessionEnd) — the joined end is
// nil and this assertion fails.
func TestUpClientDeviceCloseErrorExitsNonZeroThroughJoinedEnd(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, stateIdentityPortBase)
	endCmd := make(chan string, 1)
	exitClassServer(t, ctx, addr, clients, sk, endCmd)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}

	sentinel := errors.New("boom-close-joined")
	xdev := newFakeTun("cli0")
	xdev.closeErr = sentinel
	op := &tunOpener{dev: xdev}
	stderr := &safeBuffer{}
	done, clientCancel := runUpClientAsync(ctx, cc, stderr, newRecorderRunner(io.Discard), op)
	defer clientCancel()
	waitFor(t, 5*time.Second, "netinfo (session established)", func() bool {
		return strings.Contains(stderr.String(), "netinfo client=alice")
	})
	endCmd <- "eof"
	exit := awaitDone(t, "up client", done)

	if exit == nil {
		t.Fatalf("session with a failing device close exited 0:\n%s", stderr.String())
	}
	if !strings.Contains(exit.Error(), "boom-close-joined") {
		t.Errorf("exit = %v, want it to carry the close error %q", exit, sentinel.Error())
	}
}
