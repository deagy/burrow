package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/tunnel"
)

// TestDownDistinguishesIpFailure is the U7 down bullet: a teardown command
// that fails for a reason OTHER than a missing device must say so instead of
// mislabelling every failure as "not present". The exit stays 0 either way,
// per the down contract.
func TestDownDistinguishesIpFailure(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	confPath := writeUpClientConf(t, dir, "127.0.0.1:20850", alice.seedPath, sk.pubPath)

	rec := newRecorderRunner(io.Discard)
	rec.queueErr(0, errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted"))
	stderr := &bytes.Buffer{}
	if err := runDown(confPath, stderr, rec); err != nil {
		t.Fatalf("down must still exit 0 when ip fails, got %v", err)
	}
	got := stderr.String()
	if !strings.Contains(got, "down: ip link set cli0 down failed: netconf: ip exit=2: RTNETLINK answers: Operation not permitted\n") {
		t.Errorf("stderr = %q, want the named ip failure", got)
	}
	if strings.Contains(got, "not present") {
		t.Errorf("stderr = %q, must not claim the interface is absent", got)
	}
}

// TestUpServerUndoIncompleteExitsNonZero is the U7 undo bullet: when an undo
// command fails during teardown, `up` prints the counted line and exits
// non-zero instead of reporting a clean run with a half-undone interface.
func TestUpServerUndoIncompleteExitsNonZero(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, phaseQBase)
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
	sc, err := LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	rec := newRecorderRunner(io.Discard)
	// Step order: apply addr add (0), apply link up (1), undo addr del (2),
	// teardown link down (3). Failing the undo walk's only command must be
	// reported and flip the exit status.
	rec.queueErr(2, errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted"))
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- upServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving on "+addr)
	})
	cancel()
	exit := awaitDone(t, "up server", done)

	want := "up: undo incomplete: 1 of 1 commands failed"
	if exit == nil || !strings.Contains(exit.Error(), want) {
		t.Errorf("upServer exit = %v, want it to carry %q", exit, want)
	}
	if !strings.Contains(stderr.String(), want+"\n") {
		t.Errorf("stderr must carry the counted undo line %q:\n%s", want, stderr.String())
	}
}

// TestStatusShortReadIsNotReachability is the U7 status bullet: when the
// document read breaks after the daemon was reached, the error names the
// short read, not the (successful) connect.
func TestStatusShortReadIsNotReachability(t *testing.T) {
	boom := errors.New("connection reset by peer")
	_, err := readDocumentFrom(io.MultiReader(strings.NewReader(`{"version":1,"the-do`), errReader{boom}), "/run/burrow/status.sock")
	if err == nil {
		t.Fatal("readDocumentFrom accepted a truncated document")
	}
	wantPrefix := `status: short read from /run/burrow/status.sock: `
	if !strings.HasPrefix(err.Error(), wantPrefix) {
		t.Errorf("err = %q, want prefix %q", err, wantPrefix)
	}
	if !errors.Is(err, boom) {
		t.Errorf("the read failure must stay wrapped: %v", err)
	}
	if strings.Contains(err.Error(), "cannot reach daemon") {
		t.Errorf("a mid-document failure must not blame reachability: %v", err)
	}
}

// errReader yields its content then fails.
type errReader struct{ err error }

func (r errReader) Read(p []byte) (int, error) { return 0, r.err }

// TestPacketDaemonPlaneCloseErrorLogged covers the two discard layers at the
// daemon's last line of defence: the packet server's Close now returns the
// TUN device's close failure (packet.Server), and the daemon logs it instead
// of dropping it (main.go). A clean close keeps the shutdown byte-identical
// (TestPacketDaemonHealthyPlaneQuiet).
func TestPacketDaemonPlaneCloseErrorLogged(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	srv.closeErr = errors.New("tun close boom")
	installFakeTuns(t, srv)

	addr := planeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)
	time.Sleep(200 * time.Millisecond)
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("a logged close error must not change the exit status: %v", err)
	}
	logged := stderr.String()
	if !strings.Contains(logged, "packet server close: err=") {
		t.Errorf("the daemon must log the packet server close failure:\n%s", logged)
	}
	if !strings.Contains(logged, "tun close boom") {
		t.Errorf("the logged close failure must carry the device's cause:\n%s", logged)
	}
}

// TestRekeyAskFailureLogged is the U7 lifecycle bullet: a rekey ask that
// cannot reach the client names the session instead of vanishing.
func TestRekeyAskFailureLogged(t *testing.T) {
	// A Conn whose transport is already dead: every RekeyAsk write fails.
	p1, p2 := net.Pipe()
	_ = p2.Close()
	c, err := tunnel.NewConnWithPolicy(p1, tunnel.NewPolicy(), "plain", nil, false)
	if err != nil {
		t.Fatalf("new conn: %v", err)
	}

	sctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logged := &safeBuffer{}
	logf := func(format string, args ...any) { _, _ = fmt.Fprintf(logged, format, args...) }
	lf := &lifecycleFlags{rekeyMax: 40 * time.Millisecond}
	m := startSessionMonitor(sctx, cancel, logf, c, "sess1", "alice", lf)
	defer m.stop()

	waitFor(t, 5*time.Second, "the rekey-ask failure line", func() bool {
		return strings.Contains(logged.String(), "rekey-ask: err=")
	})
	if !strings.Contains(logged.String(), "session=sess1 client=alice rekey-ask: err=") {
		t.Errorf("rekey-ask line must name the session and client:\n%s", logged.String())
	}
}

// errGoneDevice and errEPerm are the two undo failure classes as the production
// execRunner words them: the kernel saying the interface is gone (which the
// teardown wanted anyway) and a real failure the operator must act on.
var (
	errGoneDevice = errors.New(`netconf: ip exit=2: Cannot find device "cli0"`)
	errEPerm      = errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted")
)

// TestUndoFailureBenignClassifiesGoneDevice is the U7 follow-up classifier: the
// gone-device class is benign, everything else counts. "No such process" (a
// route that is simply not there) and the missing-ip-binary error are pinned as
// counted on purpose — the exemption is about the device being gone, not about
// any undo command that happens not to work.
func TestUndoFailureBenignClassifiesGoneDevice(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		benign bool
	}{
		{"route del on a deleted link", errGoneDevice, true},
		{"v6 addr del on a deleted link", errors.New(`netconf: ip exit=2: Cannot find device "burrow0"`), true},
		{"addr label already gone", errors.New("netconf: ip exit=2: inet6 label ::2/128 does not exist"), true},
		{"link already gone (netlink)", errors.New("netconf: ip exit=2: No such device"), true},
		{"operation not permitted", errEPerm, false},
		{"route not present", errors.New("netconf: ip exit=2: RTNETLINK answers: No such process"), false},
		{"bad argument", errors.New("netconf: ip exit=2: RTNETLINK answers: Invalid argument"), false},
		{"ip missing from PATH", errors.New(`netconf: "ip" not found on PATH`), false},
		{"empty command", errors.New("netconf: empty command"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := undoFailureBenign(tc.err); got != tc.benign {
				t.Errorf("undoFailureBenign(%v) = %v, want %v", tc.err, got, tc.benign)
			}
		})
	}
}

// TestUndoStackCountsOnlyRealFailures pins the split at the stack itself: a walk
// where two undos hit the gone-device class and one fails for real reports one
// counted failure and two benign, and never stops early.
func TestUndoStackCountsOnlyRealFailures(t *testing.T) {
	var buf bytes.Buffer
	rec := newRecorderRunner(&buf)
	stack := newUndoStack(rec)
	stack.Push([]string{"ip", "addr", "del", "10.0.0.1/32", "dev", "cli0"})
	stack.Push([]string{"ip", "route", "del", "10.0.0.0/24", "dev", "cli0"})
	stack.Push([]string{"ip", "-6", "route", "del", "fd00::/128", "dev", "cli0"})

	// LIFO order: the v6 route del, the route del, the addr del.
	rec.queueErr(0, errGoneDevice)
	rec.queueErr(1, errEPerm)
	rec.queueErr(2, errGoneDevice)

	failed, benign := stack.Undo()
	if failed != 1 || benign != 2 {
		t.Fatalf("Undo() failed,benign = %d,%d, want 1,2", failed, benign)
	}
	if n := rec.applyCount(); n != 3 {
		t.Errorf("applyCount() = %d, want 3 (the walk does not stop on a benign failure)", n)
	}
}

// TestUndoTeardownGoneDeviceIsComplete pins undoTeardown on both halves of the
// U7 rule: a walk whose only failures are gone-device neither prints nor sets an
// exit cause, while one real failure keeps the counted line and the cause, with
// the benign ones named alongside it.
func TestUndoTeardownGoneDeviceIsComplete(t *testing.T) {
	t.Run("benign only exits clean", func(t *testing.T) {
		var buf bytes.Buffer
		rec := newRecorderRunner(&buf)
		stack := newUndoStack(rec)
		stack.Push([]string{"ip", "route", "del", "10.0.0.0/24", "dev", "cli0"})
		stack.Push([]string{"ip", "addr", "del", "10.0.0.1/32", "dev", "cli0"})
		rec.queueErr(0, errGoneDevice)
		rec.queueErr(1, errGoneDevice)

		stderr := &bytes.Buffer{}
		var retErr error
		undoTeardown(stderr, stack, &retErr)
		if retErr != nil {
			t.Errorf("exit cause = %v, want nil: the link died with its routes", retErr)
		}
		if strings.Contains(stderr.String(), "undo incomplete") {
			t.Errorf("stderr = %q, want no undo-incomplete line", stderr.String())
		}
	})

	t.Run("one real failure counts", func(t *testing.T) {
		var buf bytes.Buffer
		rec := newRecorderRunner(&buf)
		stack := newUndoStack(rec)
		stack.Push([]string{"ip", "route", "del", "10.0.0.0/24", "dev", "cli0"})
		stack.Push([]string{"ip", "addr", "del", "10.0.0.1/32", "dev", "cli0"})
		rec.queueErr(0, errGoneDevice)
		rec.queueErr(1, errEPerm)

		stderr := &bytes.Buffer{}
		var retErr error
		undoTeardown(stderr, stack, &retErr)
		want := "up: undo incomplete: 1 of 2 commands failed (1 already gone)"
		if retErr == nil || retErr.Error() != want {
			t.Errorf("exit cause = %v, want %q", retErr, want)
		}
		if !strings.Contains(stderr.String(), want+"\n") {
			t.Errorf("stderr = %q, want the counted line %q", stderr.String(), want)
		}
	})
}

// TestUpClientTeardownAfterDeviceGone is the rooted regression as a root-free
// fake-runner test: the server closed the tunnel, ForwardClient closed the
// device (which deletes the link with its addresses and routes), and every undo
// command that then ran named a device that was already gone. That teardown is
// complete — `up` must exit 0 and print no undo-incomplete line — while the same
// flow with one real undo failure still counts it and exits non-zero.
func TestUpClientTeardownAfterDeviceGone(t *testing.T) {
	// apply order for a v4 client conf with one AllowedIPs entry:
	// 0 addr add, 1 link up, 2 route add, 3 route del, 4 addr del, 5 link down.
	const (
		undoRouteDel = 3
		undoAddrDel  = 4
		linkDown     = 5
	)

	run := func(t *testing.T, undoErrs map[int]error) (string, []string, error) {
		t.Helper()
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

		installFakeTuns(t, newFakeTun("srv0"), newFakeTun("cli0"))
		daemonCtx, daemonCancel := context.WithCancel(context.Background())
		defer daemonCancel()
		addr := reserveAddr(t, phaseQBase)
		sk := makeTestServerKey(t, dir)
		daemonDone := startPacketDaemon(t, daemonCtx, addr, clients, []string{"--server-key-file", sk.seedPath}, &safeBuffer{})

		confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
		cc, err := LoadClientConf(confPath)
		if err != nil {
			t.Fatalf("load client conf: %v", err)
		}

		cmdLog := &bytes.Buffer{}
		rec := newRecorderRunner(cmdLog)
		for step, err := range undoErrs {
			rec.queueErr(step, err)
		}
		op := &tunOpener{dev: openTunFake(t, "cli0")}
		stderr := &safeBuffer{}
		done, cancel := runUpClientAsync(daemonCtx, cc, stderr, rec, op)
		waitFor(t, 5*time.Second, "the netinfo log line", func() bool {
			return strings.Contains(stderr.String(), "netinfo client=alice")
		})
		cancel()
		exit := awaitDone(t, "up client", done)
		daemonCancel()
		if err := waitDaemonExit(t, daemonDone); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
		return stderr.String(), cmdLines(rec.commands()), exit
	}

	t.Run("gone-device undos exit 0", func(t *testing.T) {
		stderr, cmds, exit := run(t, map[int]error{
			undoRouteDel: errGoneDevice,
			undoAddrDel:  errGoneDevice,
			linkDown:     errGoneDevice,
		})
		if exit != nil {
			t.Errorf("up client exit = %v, want 0: the routes died with the link\nstderr:\n%s", exit, stderr)
		}
		if strings.Contains(stderr, "undo incomplete") {
			t.Errorf("stderr must not blame a clean teardown:\n%s", stderr)
		}
		// The undo walk really ran (and really failed) — the fix is in the
		// accounting, not in skipping the commands.
		applied := strings.Join(cmds, "\n")
		for _, want := range []string{"ip route del 10.77.0.0/24 dev cli0", "ip addr del 10.77.0.2/32 dev cli0"} {
			if !strings.Contains(applied, want) {
				t.Errorf("undo command %q never ran:\n%v", want, cmds)
			}
		}
	})

	t.Run("a real undo failure still counts", func(t *testing.T) {
		stderr, _, exit := run(t, map[int]error{
			undoRouteDel: errGoneDevice,
			undoAddrDel:  errEPerm,
		})
		want := "up: undo incomplete: 1 of 2 commands failed (1 already gone)"
		if exit == nil || !strings.Contains(exit.Error(), want) {
			t.Errorf("up client exit = %v, want it to carry %q", exit, want)
		}
		if !strings.Contains(stderr, want+"\n") {
			t.Errorf("stderr must carry the counted undo line %q:\n%s", want, stderr)
		}
	})
}
