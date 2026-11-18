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
	addr := phaseQAddr(t)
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
	logf := func(format string, args ...any) { fmt.Fprintf(logged, format, args...) }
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
