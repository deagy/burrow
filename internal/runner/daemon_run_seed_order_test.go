//go:build unix

package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
)

// serveArgs runs ServeDaemonAuth with no TUN/lifecycle deps and discarded
// stdio: every case here must fail during startup identity loading, long
// before anything binds.
func serveArgs(ctx context.Context, clients, seed string) error {
	err := ServeDaemonAuth(ctx, "127.0.0.1:9", nil, "aesgcm", "tcp", 1420,
		time.Second, time.Second, clients, seed, time.Second, "", 4,
		time.Second, "", nil, "", nil, nil, strings.NewReader(""), io.Discard, io.Discard,
		false, false, nil, nil)
	return err
}

// TestSeedOrderOversizeRingRefusedBeforeSeedWork pins the startup order:
// the ring size check runs inside the audited-read consumer BEFORE any seed
// work, so an oversize ring is refused by name — path, byte count, cap — even
// when the seed path would also refuse. Pre-fix the seed audit ran first and
// its non-regular-file refusal masked the ring refusal the run already knew.
func TestSeedOrderOversizeRingRefusedBeforeSeedWork(t *testing.T) {
	dir := t.TempDir()
	clients := filepath.Join(dir, "clients.json")
	oversize := make([]byte, auth.MaxKeyRingBytes+1)
	if err := os.WriteFile(clients, oversize, 0o600); err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(dir, "server.seed")
	if err := syscall.Mkfifo(seed, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(seed) })

	err := serveArgs(context.Background(), clients, seed)
	if err == nil {
		t.Fatal("oversize ring with a refusing seed must fail startup")
	}
	var oversizeErr *auth.ErrKeyRingOversize
	if !errors.As(err, &oversizeErr) {
		t.Fatalf("the ring refusal must survive the seed axis, got %v", err)
	}
	want := fmt.Sprintf("burrow: key ring %s: %d bytes, cap %d bytes", clients, len(oversize), auth.MaxKeyRingBytes)
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("refusal must name path, count and cap %q, got %v", want, err)
	}
	if strings.Contains(err.Error(), "private seed") {
		t.Fatalf("a seed refusal must not mask the known ring refusal: %v", err)
	}
}

// TestRequiredStartupRingReadFailure pins that the required-ring startup path
// reports the audited read's OWN failure, wrapped and naming the path,
// instead of synthesising fs.ErrNotExist for an unreadable ring.
//
// The failure is produced by naming the ring inside a directory that does not
// exist, so the open fails the same way for root and non-root and the pinned
// text holds on both gate axes. A chmod-0o000 precondition does not: root
// bypasses DAC permission bits, the audited read succeeds, and the test then
// passes for a reason that has nothing to do with what it claims to pin.
func TestRequiredStartupRingReadFailure(t *testing.T) {
	dir := t.TempDir()
	clients := filepath.Join(dir, "absent-dir", "clients.json")
	seed := makeTestIdentity(t, dir, "server")

	err := serveArgs(context.Background(), clients, seed.seedPath)
	if err == nil {
		t.Fatal("unreadable required key ring must fail startup")
	}
	want := fmt.Sprintf("auth: read key ring: open %s: no such file or directory", clients)
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("startup must propagate the audited read's failure %q, got %v", want, err)
	}
	// The synthesised fallback is the failure this pin exists to prevent: it
	// drops the path and the operation.
	if strings.Contains(err.Error(), "file does not exist") {
		t.Fatalf("an open failure must not be reported as the synthesised fallback: %v", err)
	}
}

// TestRequiredStartupSeedReadFailure pins the same propagation for the server
// identity seed: the seed's own read failure, naming the path, never a
// synthesised not-found. Produced by a missing parent directory so the open
// fails identically for root and non-root, for the same reason the ring pin
// above uses that fixture.
func TestRequiredStartupSeedReadFailure(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	seed := filepath.Join(dir, "absent-dir", "server.key")

	err := serveArgs(context.Background(), clients, seed)
	if err == nil {
		t.Fatal("unreadable server key file must fail startup")
	}
	want := fmt.Sprintf("server key file %s: open %s: no such file or directory", seed, seed)
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("startup must propagate the seed read failure %q, got %v", want, err)
	}
	if strings.Contains(err.Error(), "file does not exist") {
		t.Fatalf("a seed open failure must not be reported as the synthesised fallback: %v", err)
	}
}

// TestRequiredStartupRingPermissionDenied pins the cause startup refusals are
// most often reported for in the field: a ring the daemon may stat but not
// read is reported with its own "permission denied" text, never as "file does
// not exist". It runs unprivileged only — root ignores the mode bits, so on the
// rooted gate axis the 0o000 precondition cannot be created at all, and that
// axis is covered by the open-error pin above.
func TestRequiredStartupRingPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses DAC permission bits, so a 0o000 file is readable and the precondition cannot be created")
	}
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	seed := makeTestIdentity(t, dir, "server")

	if err := os.Chmod(clients, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(clients, 0o600) })

	err := serveArgs(context.Background(), clients, seed.seedPath)
	if err == nil {
		t.Fatal("unreadable required key ring must fail startup")
	}
	want := fmt.Sprintf("auth: read key ring: open %s: permission denied", clients)
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("startup must propagate the permission failure %q, got %v", want, err)
	}
	if strings.Contains(err.Error(), "file does not exist") {
		t.Fatalf("a permission failure must not be reported as not-found: %v", err)
	}
}
