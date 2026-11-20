//go:build unix

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

// X3 (L3-13): status-socket ownership. Overlapping start/stop must never
// unlink a live socket:
//
//   - shutdown removes the path only while the path still names the
//     shutdown's own socket (inode check), so a replacement bound meanwhile
//     survives the old owner's late cleanup;
//   - a startup that finds the path's abstract ownership token claimed by
//     another owner it could not dial refuses with a distinct error and
//     leaves the path alone, instead of deleting a socket that is live or
//     about to be;
//   - a live listener still fails startup with the historic "already in
//     use" line.

func TestX3StatusShutdownNeverUnlinksReplacedSocket(t *testing.T) {
	path := statusSocketPath(t, "x3swap.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shutdown, err := serveStatusSocket(ctx, path, cannedStatusSnapshot, nil)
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

func TestX3StatusStartupRefusesLockedSocket(t *testing.T) {
	path := statusSocketPath(t, "x3lock.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	// The listener goes away but the file stays: the shape of a socket whose
	// owner is mid-lifecycle. A dial gets ECONNREFUSED, so a plain stale-file
	// rule would delete it — while an abstract-namespace owner token bound
	// under the path's hash says somebody still owns it.
	l.SetUnlinkOnClose(false)
	// The token recipe mirrors statusTokenName: "\x00" + prefix + the
	// path's truncated SHA-256, spelled out here so this file compiles
	// (and runs red) against a tree without the helper.
	sum := sha256.Sum256([]byte(path))
	token, err := net.ListenUnix("unix", &net.UnixAddr{Name: "\x00burrow-status-" + hex.EncodeToString(sum[:])[:16], Net: "unix"})
	if err != nil {
		t.Fatalf("test token bind: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	staleInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shutdown, err := serveStatusSocket(ctx, path, cannedStatusSnapshot, nil)
	if err == nil {
		shutdown()
		_ = token.Close()
		t.Fatalf("startup took over a socket still owned by a live token holder")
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

	// With the token released, the file is a genuinely unheld stale socket
	// again and startup reclaims it (the historic rule still works).
	if err := token.Close(); err != nil {
		t.Fatal(err)
	}
	shutdown2, err := serveStatusSocket(ctx, path, cannedStatusSnapshot, nil)
	if err != nil {
		t.Fatalf("startup after the token was released: %v", err)
	}
	dialStatusDocument(t, path)
	shutdown2()
}

func TestX3StatusLiveListenerStillAlreadyInUse(t *testing.T) {
	path := statusSocketPath(t, "x3live.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shutdown, err := serveStatusSocket(ctx, path, cannedStatusSnapshot, nil)
	if err != nil {
		t.Fatalf("first serve: %v", err)
	}
	defer shutdown()

	if _, err := serveStatusSocket(ctx, path, cannedStatusSnapshot, nil); err == nil ||
		!strings.Contains(err.Error(), "already in use") {
		t.Fatalf("second serve on a live socket: %v, want %q", err, "already in use")
	}
}
