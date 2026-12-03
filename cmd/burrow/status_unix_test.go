//go:build unix

package main

import (
	"context"
	"fmt"
	"github.com/deagy/burrow/internal/runner"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Status-socket ownership. Overlapping start/stop must never
// unlink a live socket:
//
//   - shutdown removes the path only while the path still names the
//     shutdown's own socket (inode check), so a replacement bound meanwhile
//     survives the old owner's late cleanup;
//   - a startup that finds the path's lock file held by another owner it
//     could not dial refuses with a distinct error and leaves the path
//     alone, instead of deleting a socket that is live or about to be;
//   - a live listener still fails startup with the historic "already in
//     use" line.

func TestStatusShutdownNeverUnlinksReplacedSocket(t *testing.T) {
	path := statusSocketPath(t, "x3swap.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shutdown, err := runner.ServeStatusSocket(ctx, path, cannedStatusSnapshot, nil)
	if err != nil {
		t.Fatalf("first serve: %v", err)
	}
	// Simulate the takeover window: the old listener is closed, a new owner
	// binds the name before the old owner's cleanup runs. Moving the old
	// socket aside is how the new owner could get there (the old file must
	// have left the path first); the old owner still believes the path is
	// its own.
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	lnB, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lnB.Close() }()

	shutdown()

	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("the old owner's shutdown unlinked the replacement socket: %v", err)
	}
	if _, err := os.Lstat(path + ".old"); err != nil {
		t.Errorf("the shutdown removed the moved-aside old socket file instead of leaving it: %v", err)
	}
}

func TestStatusStartupRefusesLockedSocket(t *testing.T) {
	path := statusSocketPath(t, "x3lock.sock")
	lockPath := runner.StatusLockPath(path)
	// Hold the lock the way a live daemon would: an flock on the lock file.
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("test lock: %v", err)
	}
	// The listener goes away but the file stays: the shape of a socket whose
	// owner is mid-lifecycle. A dial gets ECONNREFUSED, so a plain stale-file
	// rule would delete it — while the held lock says somebody still owns it.
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	staleInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shutdown, err := runner.ServeStatusSocket(ctx, path, cannedStatusSnapshot, nil)
	if err == nil {
		shutdown()
		_ = lock.Close()
		t.Fatalf("startup took over a socket still owned by a live lock holder")
	}
	if !strings.Contains(err.Error(), "held by another status-socket owner") {
		t.Errorf("refusal error %q does not name the ownership cause", err)
	}
	nowInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("the refused startup removed the path: %v", err)
	}
	cs, ok1 := staleInfo.Sys().(*syscall.Stat_t)
	ns, ok2 := nowInfo.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 || cs.Ino != ns.Ino {
		t.Errorf("the refused startup replaced the socket inode: %v -> %v", staleInfo, nowInfo)
	}

	// With the lock released, the file is a genuinely unheld stale socket
	// again and startup reclaims it (the historic rule still works).
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	shutdown2, err := runner.ServeStatusSocket(ctx, path, cannedStatusSnapshot, nil)
	if err != nil {
		t.Fatalf("startup after the lock was released: %v", err)
	}
	dialStatusDocument(t, path)
	shutdown2()
}

// TestStatusFlockHolderProcess is the real-process proof: a child process
// holds the lock file's flock, burrow's startup refuses, and once the child
// exits the lock is released and startup succeeds.
func TestStatusFlockHolderProcess(t *testing.T) {
	path := statusSocketPath(t, "x3holder.sock")
	lockPath := runner.StatusLockPath(path)
	releasePath := statusSocketPath(t, "x3holder.release")
	cmd := exec.Command(os.Args[0], "-test.run=TestFlockHolderHelper", "-test.v")
	cmd.Env = append(os.Environ(), "BURROW_FLOCK_HOLDER=1", "BURROW_FLOCK_HOLDER_PATH="+lockPath, "BURROW_FLOCK_HOLDER_RELEASE="+releasePath)
	defer func() {
		// The helper parks on the release file, not a sleep: on any failure
		// path below the parent releases it force-killed, so no child lingers.
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Wait for the helper to print ready (it holds the flock from then on).
	ready := make(chan bool, 1)
	go func() {
		buf := make([]byte, 1)
		var acc strings.Builder
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				acc.WriteByte(buf[0])
				if strings.Contains(acc.String(), "ready") {
					ready <- true
					return
				}
			}
			if err != nil {
				ready <- false
				return
			}
		}
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatalf("helper did not report ready")
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("helper did not report ready in time")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := runner.ServeStatusSocket(ctx, path, cannedStatusSnapshot, nil); err == nil ||
		!strings.Contains(err.Error(), "held by another status-socket owner") {
		t.Fatalf("startup while a real holder lives: %v, want the ownership refusal", err)
	}

	// Release the holder via its release file: the flock releases with
	// the child exiting, and startup succeeds.
	if err := os.WriteFile(releasePath, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitDone := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waitDone) }()
	select {
	case <-waitDone:
	case <-time.After(10 * time.Second):
		t.Fatalf("helper did not exit after release")
	}
	shutdown, err := runner.ServeStatusSocket(ctx, path, cannedStatusSnapshot, nil)
	if err != nil {
		t.Fatalf("startup after the holder died: %v", err)
	}
	dialStatusDocument(t, path)
	shutdown()
}

// TestFlockHolderHelper is the child-process half of TestStatusFlockHolderProcess.
// It is never run directly: the parent sets BURROW_FLOCK_HOLDER=1 and the
// lock path, and this test acquires the flock, prints ready, and sleeps.
func TestFlockHolderHelper(t *testing.T) {
	if os.Getenv("BURROW_FLOCK_HOLDER") != "1" {
		t.Skip("helper process only")
	}
	lockPath := os.Getenv("BURROW_FLOCK_HOLDER_PATH")
	releasePath := os.Getenv("BURROW_FLOCK_HOLDER_RELEASE")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	fmt.Println("ready")
	// Park on the parent's release file, not a fixed sleep: a parent that
	// fails first kills this helper, so no child outlives the test.
	for {
		if _, err := os.Stat(releasePath); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestStatusAbstractBinderNoLongerBlocks is the regression proof pinned to
// the CURRENT behavior: a plain abstract-namespace binder — any name, no
// derived formula — must not block burrow's start. The ownership token is
// an flock on a .lock file now, not an abstract socket.
func TestStatusAbstractBinderNoLongerBlocks(t *testing.T) {
	path := statusSocketPath(t, "x3abstract.sock")
	// Bind a plain abstract-namespace socket at a name that shares nothing
	// with the socket path — the retired pre-flock recipe's derived name is
	// not pinned here; the current contract is name-independent.
	token, err := net.ListenUnix("unix", &net.UnixAddr{Name: "\x00burrow-unrelated-binder", Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = token.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shutdown, err := runner.ServeStatusSocket(ctx, path, cannedStatusSnapshot, nil)
	if err != nil {
		t.Fatalf("startup blocked by a plain abstract-namespace binder: %v", err)
	}
	dialStatusDocument(t, path)
	shutdown()
}
