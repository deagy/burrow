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
		time.Second, "", nil, nil, strings.NewReader(""), io.Discard, io.Discard,
		false, false)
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
// instead of synthesising fs.ErrNotExist for a permission error.
func TestRequiredStartupRingReadFailure(t *testing.T) {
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

// TestRequiredStartupSeedReadFailure pins the same propagation for the server
// identity seed: the seed's own read failure, naming the path, never a
// synthesised not-found.
func TestRequiredStartupSeedReadFailure(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	server := makeTestIdentity(t, dir, "server")

	if err := os.Chmod(server.seedPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(server.seedPath, 0o600) })

	err := serveArgs(context.Background(), clients, server.seedPath)
	if err == nil {
		t.Fatal("unreadable server key file must fail startup")
	}
	want := fmt.Sprintf("server key file %s: open %s: permission denied", server.seedPath, server.seedPath)
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("startup must propagate the seed permission failure %q, got %v", want, err)
	}
	if strings.Contains(err.Error(), "file does not exist") {
		t.Fatalf("a permission failure must not be reported as not-found: %v", err)
	}
}
