//go:build unix

package iface

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/testutil"
)

// serverConf builds the minimal conf.Server the UpServer failure pins drive:
// an endpoint so the address gate passes, no TUN device (dryRun prints the
// commands), and the two identity paths under test.
func serverConf(dir, clients, seed string) *conf.Server {
	return &conf.Server{
		Path:     filepath.Join(dir, "x.conf"),
		Shared:   &conf.Tunnel{},
		Auth:     &conf.Auth{ClientKeyFile: clients, ServerKeyFile: seed},
		Endpoint: &conf.Endpoint{Addr: "127.0.0.1:5000"},
		Life:     &conf.Lifecycle{},
		Tun:      &conf.Tun{Queue: 256},
		Daemon:   &conf.Daemon{},
		Mtu:      1420,
	}
}

// upServerUp runs UpServer with captured stdio and returns everything written
// to stdout and stderr, plus the caller-visible error last. The failure must
// surface as the returned message alone — no partial device or log output.
func upServerUp(sc *conf.Server) (stdout, stderr string, err error) {
	var outBuf, errBuf strings.Builder
	err = UpServer(context.Background(), strings.NewReader(""), sc, &outBuf, &errBuf,
		NewDryRunRunner(io.Discard), nil, true)
	return outBuf.String(), errBuf.String(), err
}

// TestUpServerReadFailurePropagatesPermission pins the refusal path for the
// conf-path server flow: a permission failure on the required key ring is
// reported from the audited read's own failure — wrapped, naming the path —
// instead of synthesising fs.ErrNotExist ("file does not exist").
func TestUpServerReadFailurePropagatesPermission(t *testing.T) {
	dir := t.TempDir()
	alice := testutil.MakeIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	testutil.WriteClientsFile(t, clients, alice)
	server := testutil.MakeIdentity(t, dir, "server")

	if err := os.Chmod(clients, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(clients, 0o600) })

	out, errs, err := upServerUp(serverConf(dir, clients, server.SeedPath))
	if err == nil {
		t.Fatal("unreadable required key ring must fail up")
	}
	want := "auth: read key ring: open " + clients + ": permission denied"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("up must propagate the permission failure %q, got %v", want, err)
	}
	if strings.Contains(err.Error(), "file does not exist") {
		t.Fatalf("a permission failure must not be reported as not-found: %v", err)
	}
	// Caller side: the operator sees the returned message and nothing else —
	// no dry-run device commands and no stray log lines before the failure.
	if out != "" || errs != "" {
		t.Fatalf("failed up must not emit partial output: stdout=%q stderr=%q", out, errs)
	}
}

// TestUpServerReadFailureSeedPropagatesPermission pins the same propagation
// for the conf-path server identity seed: the seed's own read failure, naming
// the path, never a synthesised not-found. The ring must carry a tun_ip so
// the pre-seed gates pass and the seed read is what fails.
func TestUpServerReadFailureSeedPropagatesPermission(t *testing.T) {
	dir := t.TempDir()
	alice := testutil.MakeIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	testutil.WriteTunClients(t, clients, []testutil.Identity{alice}, []string{"10.0.0.2"})
	server := testutil.MakeIdentity(t, dir, "server")

	if err := os.Chmod(server.SeedPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(server.SeedPath, 0o600) })

	out, errs, err := upServerUp(serverConf(dir, clients, server.SeedPath))
	if err == nil {
		t.Fatal("unreadable server key file must fail up")
	}
	want := "server key file " + server.SeedPath + ": open " + server.SeedPath + ": permission denied"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("up must propagate the seed permission failure %q, got %v", want, err)
	}
	if strings.Contains(err.Error(), "file does not exist") {
		t.Fatalf("a permission failure must not be reported as not-found: %v", err)
	}
	// Caller side: the operator sees the returned message and nothing else —
	// the failure lands before any device command or dry-run output.
	if out != "" || errs != "" {
		t.Fatalf("failed up must not emit partial output: stdout=%q stderr=%q", out, errs)
	}
}
