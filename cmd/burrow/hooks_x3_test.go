package main

// X3 (L4-9, L3-16): session teardown hook semantics for the `up` client.
//
//   - The --down-cmd hook runs after packet I/O stopped but BEFORE the TUN
//     device is destroyed, so the hook sees a live interface (event order
//     recorded on the fake device around the pinned hook=down line).
//   - A setup that failed partway (the first applied command errored) never
//     reached the up phase, and its teardown must not run --down-cmd.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// x3Tun records, onto the session's stderr in session order, the two device
// events the hook ordering is about: packet I/O stopping (the adapter's
// Close lands here for a device that implements StopIO) and the destroy.
type x3Tun struct {
	*fakeTun
	mu sync.Mutex
	w  io.Writer
}

func (x *x3Tun) mark(ev string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	_, _ = fmt.Fprintf(x.w, "x3ev: %s\n", ev)
}

// StopIO is the wake-the-pumps half. The fake's Close is what unblocks its
// Read/Write, so the wake and the "I/O stopped" marker are the same event.
func (x *x3Tun) StopIO() error {
	x.mark("stopio")
	return x.fakeTun.Close()
}

// Close is the destroy half: after it the interface is gone.
func (x *x3Tun) Close() error {
	x.mark("close")
	return x.fakeTun.Close()
}

// TestX3UpClientDownHookSeesLiveInterface drives the conf-path `up` client
// to each session end (authenticated peer EOF, and a cancel) and asserts the
// teardown order: packet I/O stops first, --down-cmd runs against the still
// existing interface, and the device close destroys it last.
func TestX3UpClientDownHookSeesLiveInterface(t *testing.T) {
	for _, mode := range []string{"eof", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
			sk := makeTestServerKey(t, dir)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := reserveAddr(t, phaseX3Base)
			endCmd := make(chan string, 1)
			exitClassServer(t, ctx, addr, clients, sk, endCmd)

			confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
				"AllowedIPs = 10.77.0.0/24", "DownCmd = /bin/true")
			cc, err := LoadClientConf(confPath)
			if err != nil {
				t.Fatal(err)
			}
			cc.life = &lifecycleFlags{keepalive: 60 * time.Millisecond, keepaliveSet: true, deadTimeout: 200 * time.Millisecond, deadSet: true}

			stderr := &safeBuffer{}
			xdev := &x3Tun{fakeTun: newFakeTun("cli0"), w: stderr}
			rec := newRecorderRunner(io.Discard)
			op := &tunOpener{dev: xdev}
			done, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
			defer clientCancel()
			waitFor(t, 5*time.Second, "netinfo (session established)", func() bool {
				return strings.Contains(stderr.String(), "netinfo client=alice")
			})
			if mode == "eof" {
				endCmd <- "eof"
			} else {
				clientCancel()
			}
			if err := awaitDone(t, "up client", done); err != nil {
				t.Fatalf("up client exit: %v", err)
			}

			log := stderr.String()
			stopAt := strings.Index(log, "x3ev: stopio")
			hookAt := strings.Index(log, "hook=down")
			closeAt := strings.Index(log, "x3ev: close")
			switch {
			case stopAt < 0:
				t.Errorf("packet I/O never stopped through the stop-IO path (device Close ran instead):\n%s", log)
			case hookAt < 0:
				t.Errorf("--down-cmd did not run at session end:\n%s", log)
			case closeAt < 0:
				t.Errorf("device was never destroyed:\n%s", log)
			case stopAt >= hookAt || hookAt >= closeAt:
				t.Errorf("teardown order is stop=%d hook=%d close=%d, want stop < hook < close:\n%s", stopAt, hookAt, closeAt, log)
			}
		})
	}
}

// TestX3UpClientNoDownHookAfterEarlyApplyFailure pins the counterpart rule:
// when the first plan command fails after the session was established, the
// up/setup phase never completed, and running --down-cmd would tear down
// state the operator's script never brought up. The conf configures ONLY
// --down-cmd: with an up hook configured the historic tree already skipped,
// so the no-up-hook shape is the one that regressed.
func TestX3UpClientNoDownHookAfterEarlyApplyFailure(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseX3Base)
	endCmd := make(chan string, 1)
	exitClassServer(t, ctx, addr, clients, sk, endCmd)

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 10.77.0.0/24", "DownCmd = /bin/true")
	cc, err := LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}

	rec := newRecorderRunner(io.Discard)
	rec.queueErr(0, errors.New("boom"))
	stderr := &safeBuffer{}
	op := &tunOpener{dev: newFakeTun("cli0")}
	done, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
	defer clientCancel()

	if err := awaitDone(t, "up client", done); err == nil {
		t.Fatalf("up client exited clean despite the queued apply failure")
	}
	log := stderr.String()
	// The session must have been established and the plan attempted, or the
	// absence of the hook below would prove nothing.
	if !strings.Contains(log, "netinfo client=alice") {
		t.Fatalf("no session was established; test proves nothing:\n%s", log)
	}
	if rec.applyCount() < 1 {
		t.Fatalf("the plan never reached apply; test proves nothing (applies=%d):\n%s", rec.applyCount(), log)
	}
	if strings.Contains(log, "hook=down") {
		t.Errorf("--down-cmd ran for a setup that never completed:\n%s", log)
	}
}
