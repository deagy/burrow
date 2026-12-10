//go:build linux

package main

// lifecycle_linux_test.go is the end-to-end proof surface for the daemon
// lifecycle: one termination owner. Every clause is observation-gated — a
// status document, a log line, an exit state — never a bare sleep, and each
// one fails against the pre-fix daemon:
//
//	drain window — an established PACKET client keeps its whole --shutdown-timeout
//	         window: the drain publishes it draining, force-closes it at the
//	         timeout, and the daemon exits clean after the window. At base the
//	         session's context derived from the daemon context, so SIGTERM
//	         killed the packet session at drain START and the daemon exited
//	         immediately.
//	slot release — a client whose transport dies with a terminal failure releases
//	         its registry slot even while the daemon's own stdin is still
//	         open: at base the forwarder stayed parked on the shared
//	         descriptor and held the slot.
//	parked-handshake eviction — evicting a session parked in its tunnel handshake closes the
//	         transport immediately: at base the evictor chose the
//	         authenticated-EOF Close for every registered session and that
//	         close queued behind the parked handshake until the handshake
//	         deadline.
//	wedged-sink revocation — a revocation is enforced even when the log sink is wedged: the
//	         decision, the ring swap and the close dispatch all happen
//	         BEFORE the reload line touches the blocked writer. At base the
//	         success line sat between the swap and the eviction pass, so the
//	         wedge held the revocation.
//	SIGHUP mid-drain — SIGHUP arriving mid-drain is CONSUMED (a reload), never
//	         terminating: at base the reload watcher uninstalled itself when
//	         the daemon context cancelled — at drain start — and the next
//	         SIGHUP killed the process before teardown finished.
//	stdio rekey count — a stdio status row reports the session's real rekey count: at
//	         base the row's epoch accessor was nil and it always read 0.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/runner"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// readWithin reads from r, failing the test if nothing arrives within d. The
// read runs on its own goroutine so a parked read fails the gate instead of
// hanging the test.
func readWithin(t *testing.T, r io.Reader, d time.Duration, what string) string {
	t.Helper()
	type res struct {
		s string
	}
	ch := make(chan res, 1)
	go func() {
		buf := make([]byte, 4096)
		n, err := r.Read(buf)
		if n == 0 && err != nil {
			ch <- res{fmt.Sprintf("err:%v", err)}
			return
		}
		ch <- res{string(buf[:n])}
	}()
	select {
	case got := <-ch:
		return got.s
	case <-time.After(d):
		t.Fatalf("timed out after %s waiting to read %s", d, what)
		return ""
	}
}

// dialAuthConnRaw runs the auth exchange and the tunnel handshake and returns
// BOTH the session Conn and its raw socket, so a test can end the session the
// way a vanished host does — the descriptor dies, no authenticated EOF frame —
// which the tunnel.Conn Close cannot express.

func dialAuthConnRaw(t *testing.T, ctx context.Context, addr string, id testIdentity) (*tunnel.Conn, net.Conn) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("dial %s: %v", addr, err)
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		sess, err := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
			ClientID:       id.id,
			PrivateKeySeed: id.seed,
			Timeout:        10 * time.Second,
		})
		if err != nil {
			_ = nc.Close()
			t.Fatalf("auth as %s: %v", id.id, err)
		}
		c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, true)
		auth.Zeroize(sess)
		if err != nil {
			_ = nc.Close()
			t.Fatalf("new conn: %v", err)
		}
		c.SetHandshakeV4(true)
		if err := c.Handshake(); err != nil {
			_ = c.Close()
			t.Fatalf("handshake: %v", err)
		}
		c.SetSeed(nil)
		return c, nc
	}
}

// TestPacketSessionRidesShutdownWindow is the drain-window proof: a healthy packet
// client gets its whole shutdown window. The drain must PUBLISH the session as
// draining (not delete it), keep serving it, and release it only at the
// timeout's force close, after which the daemon exits clean.
func TestPacketSessionRidesShutdownWindow(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, terminationOwnerPortBase)
	sock := statusSocketPath(t, "drain-window.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--shutdown-timeout", "3s", "--status-socket", sock},
		dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = c.Close() }()
	if _, err := runner.DecodeNetinfo(c); err != nil {
		t.Fatalf("read record: %v", err)
	}
	waitFor(t, 5*time.Second, "alice's active packet row", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Client == "alice" &&
			s.Sessions[0].State == "active" && s.Sessions[0].Plane == "packets"
	})

	cancel()

	// The session RIDES the drain: it is published draining while the daemon
	// stays up with the window unexpired. At base the packet session died the
	// instant SIGTERM landed — no draining row ever existed and the daemon
	// exited without waiting.
	waitFor(t, 2*time.Second, "alice's draining row during the shutdown window", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Client == "alice" && s.Sessions[0].State == "draining"
	})
	select {
	case err := <-done:
		t.Fatalf("the daemon exited before the packet client got its window: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if !strings.Contains(dstderr.String(), "state=draining") {
		t.Fatalf("daemon log never published the drain transition:\n%s", dstderr.String())
	}
	// No `active` row may exist anywhere during the window (the drain
	// transition and the registry Add share one lock, so a late admission can
	// never land active behind the sweep).
	if s := parseStatusDocument(t, dialStatusDocument(t, sock)); len(s.Sessions) != 0 {
		for _, row := range s.Sessions {
			if row.State == "active" {
				t.Fatalf("row %s (%s) is still active during the drain window", row.ID, row.Client)
			}
		}
	}

	// The window is honored, then the leftover is force-closed and reported.
	waitFor(t, 5*time.Second, "the drain timeout to force-close the session", func() bool {
		return strings.Contains(dstderr.String(), "drain: timeout with 1 active session(s); force-closing")
	})
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	if !strings.Contains(dstderr.String(), "plane=packets") {
		t.Fatalf("the packet session never wrote its close line:\n%s", dstderr.String())
	}
}

// TestTerminalPeerEndReleasesSlotWhileStdinOpen is the slot-release proof: a client
// whose transport dies with a terminal failure (the descriptor dies — no
// authenticated EOF frame) releases its registry slot even though the
// daemon's own stdin is still open. At base the session's forwarder stayed
// parked on the shared descriptor and held the slot — and every later
// session's claim on that descriptor — until the next drain or eviction.
func TestTerminalPeerEndReleasesSlotWhileStdinOpen(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, terminationOwnerPortBase)
	sock := statusSocketPath(t, "slot-release.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	dstderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
		blockingReader{done: release}, io.Discard, dstderr)
	defer close(release)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	_, nc := dialAuthConnRaw(t, ctx, addr, alice)
	waitFor(t, 5*time.Second, "alice's active row", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Client == "alice"
	})

	// The host vanishes: the descriptor dies with no EOF frame, so the
	// daemon's peer direction ends in FAILURE, not a clean half-close.
	_ = nc.Close()
	waitFor(t, 5*time.Second, "the dead client's slot to be released while stdin is still open", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 0
	})
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestParkedHandshakeEvictionClosesPromptly is the parked-handshake eviction proof: a session
// admitted but still parked in its tunnel handshake is released by a raw
// transport close that WAKES the parked read, not by an authenticated-EOF
// Close that queues behind it. The daemon's handshake read is bounded only by
// --auth-timeout (30 s here), so the pinned 5 s window is what separates the
// two choices: the base commit's registry-driven evictor misses it.
func TestParkedHandshakeEvictionClosesPromptly(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice, bob)
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, terminationOwnerPortBase)
	sock := statusSocketPath(t, "parked-handshake.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	defer close(release)
	dstderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock, "--auth-timeout", "30s"},
		blockingReader{done: release}, io.Discard, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// Auth completes and the client goes silent BEFORE its handshake: the
	// daemon has admitted the session and is parked reading handshake bytes.
	nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = nc.Close() }()
	sess, err := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
		ClientID:       alice.id,
		PrivateKeySeed: alice.seed,
		Timeout:        10 * time.Second,
	})
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	auth.Zeroize(sess)
	waitFor(t, 5*time.Second, "the admitted-but-unhandshaked row", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Client == "alice"
	})

	// The operator revokes alice and reloads while that handshake is parked.
	writeClientsFile(t, clients, bob)
	fw.fire(t)
	waitFor(t, 5*time.Second, "the parked handshake to be released by the eviction", func() bool {
		return strings.Contains(dstderr.String(), "state=evicted") &&
			strings.Contains(dstderr.String(), "reason=key removed from ring")
	})
	waitFor(t, 5*time.Second, "the dead row to leave the status document", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 0
	})
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestRevocationDispatchedWithWedgedStderr is the wedged-sink revocation proof on a real
// process: the daemon's stderr pipe is filled so the next log write blocks
// forever, THEN a revocation lands. The eviction must still be enforced — the
// revoked client sees its tunnel end — because decide, swap and dispatch all
// precede the reload line. At base the reload wrote the success line between
// the swap and the eviction pass, so the wedge held the revocation and the
// revoked client stayed live.
func TestRevocationDispatchedWithWedgedStderr(t *testing.T) {
	bin := buildBurrowBinary(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice, bob)
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, terminationOwnerPortBase)

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	defer func() { _ = pw.Close() }()
	// The daemon's stdin must stay OPEN: an EOFing stdin would make the
	// daemon half-close every stdio session on its own (a clean authenticated
	// EOF), which would mask whether the eviction was ever enforced.
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	defer func() { _ = inW.Close() }()
	cmd := exec.Command(bin, "serve", "--daemon", "--addr", addr, "--net", "tcp",
		"--client-key-file", clients, "--server-key-file", sk.seedPath, "--shutdown-timeout", "1s")
	cmd.Stdin = inR
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	_ = inR.Close()
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	lines := make(chan string, 512)
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64*1024), 64*1024)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	seen := []string{}
	haveLine := func(what string, cond func(string) bool) string {
		t.Helper()
		deadline := time.After(15 * time.Second)
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("daemon log ended while waiting for %s; seen:\n%s", what, strings.Join(seen, "\n"))
				}
				seen = append(seen, l)
				if cond(l) {
					return l
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %s; seen:\n%s", what, strings.Join(seen, "\n"))
			}
		}
	}

	haveLine("the serving line", func(l string) bool { return strings.Contains(l, "daemon serving on "+addr) })

	ctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	c, err := dialAuthConn(t, ctx, addr, alice)
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = c.Close() }()
	haveLine("alice's active line", func(l string) bool {
		return strings.Contains(l, "client=alice") && strings.Contains(l, "state=active")
	})

	// Wedge the sink: a background writer floods the stderr pipe until the
	// kernel refuses more (capacity is tunable, so "full" is observed, not
	// assumed: occupancy stops growing), then the daemon's NEXT log write
	// parks in the kernel buffer forever — nobody reads it out again.
	fill, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", pw.Fd()), os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("reopen stderr writer for fill: %v", err)
	}
	go func() {
		chunk := make([]byte, 64*1024)
		for {
			if _, werr := fill.Write(chunk); werr != nil {
				return
			}
		}
	}()
	fionread := func() int {
		var b [4]byte
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, pr.Fd(), 0x541B /* FIONREAD */, uintptr(unsafe.Pointer(&b[0]))); errno != 0 {
			t.Fatalf("FIONREAD on stderr pipe: %v", errno)
		}
		return int(b[0]) | int(b[1])<<8 | int(b[2])<<16 | int(b[3])<<24
	}
	last, stable := -1, 0
	deadline := time.Now().Add(10 * time.Second)
	for stable < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		if n := fionread(); n == last && n >= 64*1024 {
			stable++
		} else {
			last, stable = n, 0
		}
	}
	if stable < 3 {
		t.Fatalf("stderr pipe never filled (occupancy last %d bytes)", last)
	}

	// The revocation lands with the sink wedged.
	writeClientsFile(t, clients, bob)
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("SIGHUP: %v", err)
	}

	// The revoked client's tunnel ends anyway: the enforcement happened BEFORE
	// the reload line that is now stuck in the writer.
	got := readWithin(t, c, 5*time.Second, "the revoked session's tunnel to end with the log sink wedged")
	t.Logf("revoked client observed: %s", got)
	// And the daemon never got as far as flushing the reload line (the wedge
	// may hold a log line, never a revocation).
	select {
	case l := <-lines:
		seen = append(seen, l)
		if strings.Contains(l, "daemon keyring reloaded") {
			t.Fatalf("the reload line flushed past the wedge before the eviction was enforced")
		}
	case <-time.After(200 * time.Millisecond):
	}
}

// TestSIGHUPMidDrainCompletesTeardown is the mid-drain reload test on
// a real process: SIGTERM opens a drain window, SIGHUP lands INSIDE it and
// must be consumed as a reload, and the daemon must still finish teardown and
// exit 0. At base the reload watcher had already uninstalled SIGHUP when the
// daemon context cancelled — at drain START — so this signal took its default
// disposition and killed the daemon mid-teardown.
func TestSIGHUPMidDrainCompletesTeardown(t *testing.T) {
	bin := buildBurrowBinary(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, terminationOwnerPortBase)

	// A stdin that never ends: the dialed stdio session's forwarder stays
	// parked, so the session rides the drain window instead of ending early.
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	defer func() { _ = inW.Close() }()

	cmd := exec.Command(bin, "serve", "--daemon", "--addr", addr, "--net", "tcp",
		"--client-key-file", clients, "--server-key-file", sk.seedPath,
		"--shutdown-timeout", "3s")
	cmd.Stdin = inR
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	_ = inR.Close() // the child holds its own descriptor from here on
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	lines := make(chan string, 512)
	go func() {
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 64*1024), 64*1024)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	seen := []string{}
	haveLine := func(what string, cond func(string) bool) string {
		t.Helper()
		deadline := time.After(20 * time.Second)
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("daemon log ended while waiting for %s; seen:\n%s", what, strings.Join(seen, "\n"))
				}
				seen = append(seen, l)
				if cond(l) {
					return l
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %s; seen:\n%s", what, strings.Join(seen, "\n"))
			}
		}
	}

	haveLine("the serving line", func(l string) bool { return strings.Contains(l, "daemon serving on "+addr) })

	// A live session holds the drain window open.
	ctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	c, err := dialAuthConn(t, ctx, addr, alice)
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = c.Close() }()

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	// The drain has begun (the pinned transition line) — the window is open.
	haveLine("the drain transition", func(l string) bool { return strings.HasPrefix(l, "state=draining") })

	// SIGHUP lands INSIDE the window: it must be consumed, never fatal.
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("SIGHUP: %v", err)
	}

	// Teardown completes: the drain timeout is reported, the session's close
	// line is written, and the process exits 0 — not by a signal.
	haveLine("the drain timeout force-close", func(l string) bool {
		return strings.Contains(l, "force-closing")
	})
	haveLine("the session close line", func(l string) bool {
		return strings.HasPrefix(l, "session=") && strings.Contains(l, "client=alice")
	})
	waitErr := cmd.Wait()
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			if st, ok := ee.Sys().(syscall.WaitStatus); ok && st.Signaled() {
				t.Fatalf("daemon was killed by signal %v during teardown: the mid-drain SIGHUP was not consumed", st.Signal())
			}
		}
		t.Fatalf("daemon exited with %v, want a clean 0 after consuming the mid-drain SIGHUP", waitErr)
	}
}

// TestStdioStatusRowReportsRealRekeys is the stdio rekey-count proof: a stdio session
// that rekeys shows its real epoch in its status row — the same number its
// close line reports — instead of the permanent 0 the nil accessor produced.
func TestStdioStatusRowReportsRealRekeys(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, terminationOwnerPortBase)
	sock := statusSocketPath(t, "stdio-rekeys.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
		daemonStdin(ctx), io.Discard, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	dialCtx, dialCancel := context.WithCancel(context.Background())
	defer dialCancel()
	cstderr := &safeBuffer{}
	go func() {
		_ = runContext(dialCtx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath,
			"--server-key", sk.pubPath, "--rekey", "200ms"},
			daemonStdin(dialCtx), io.Discard, cstderr)
	}()
	waitFor(t, 10*time.Second, "a stdio status row reporting a real rekey count", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		for _, row := range s.Sessions {
			if row.Plane == "stdio" && row.Rekeys >= 1 {
				return true
			}
		}
		return false
	})
	dialCancel()
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}
