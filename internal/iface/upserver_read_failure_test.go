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

// TestUpServerReadFailurePropagatesOpenError pins the refusal path for the
// conf-path server flow: when the audited read of the required key ring fails,
// up reports THAT failure — wrapped, naming the path and the operation —
// instead of synthesising fs.ErrNotExist ("file does not exist").
//
// The failure is produced by naming a ring inside a directory that does not
// exist, so the open fails the same way for root and non-root and the pinned
// text holds on both gate axes. A chmod-0o000 precondition does not: root
// bypasses DAC permission bits, the open succeeds, and the same test then
// passes for a reason that has nothing to do with what it claims to pin.
func TestUpServerReadFailurePropagatesOpenError(t *testing.T) {
	dir := t.TempDir()
	server := testutil.MakeIdentity(t, dir, "server")
	clients := filepath.Join(dir, "absent-dir", "clients.json")

	out, errs, err := upServerUp(serverConf(dir, clients, server.SeedPath))
	if err == nil {
		t.Fatal("unreadable required key ring must fail up")
	}
	want := "auth: read key ring: open " + clients + ": no such file or directory"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("up must propagate the audited read's failure %q, got %v", want, err)
	}
	// The synthesised fallback is the failure this pin exists to prevent: it
	// drops both the path and the operation, and it is what a reader of the
	// old code produced for every cause.
	if strings.Contains(err.Error(), "file does not exist") {
		t.Fatalf("open failure must not be reported as the synthesised fallback: %v", err)
	}
	// Caller side: the operator sees the returned message and nothing else —
	// no dry-run device commands and no stray log lines before the failure.
	if out != "" || errs != "" {
		t.Fatalf("failed up must not emit partial output: stdout=%q stderr=%q", out, errs)
	}
}

// TestUpServerReadFailureSeedPropagatesOpenError pins the same propagation for
// the conf-path server identity seed: the seed's own read failure, naming the
// path, never the synthesised not-found. The ring must carry a tun_ip so the
// pre-seed gates pass and the seed read is what fails.
func TestUpServerReadFailureSeedPropagatesOpenError(t *testing.T) {
	dir := t.TempDir()
	alice := testutil.MakeIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	testutil.WriteTunClients(t, clients, []testutil.Identity{alice}, []string{"10.0.0.2"})
	seed := filepath.Join(dir, "absent-dir", "server.key")

	out, errs, err := upServerUp(serverConf(dir, clients, seed))
	if err == nil {
		t.Fatal("unreadable server key file must fail up")
	}
	want := "server key file " + seed + ": open " + seed + ": no such file or directory"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("up must propagate the seed read failure %q, got %v", want, err)
	}
	if strings.Contains(err.Error(), "file does not exist") {
		t.Fatalf("seed open failure must not be reported as the synthesised fallback: %v", err)
	}
	// Caller side: the operator sees the returned message and nothing else —
	// the failure lands before any device command or dry-run output.
	if out != "" || errs != "" {
		t.Fatalf("failed up must not emit partial output: stdout=%q stderr=%q", out, errs)
	}
}

// TestUpServerReadFailurePropagatesPermission pins the privileged-writer case
// the propagation exists for: a ring the process may stat but not read is
// reported with its own cause, never as "file does not exist". It runs
// unprivileged only — root ignores the mode bits, so under the rooted gate axis
// the precondition cannot be created at all, and the rooted axis is covered by
// the two open-error pins above.
func TestUpServerReadFailurePropagatesPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses DAC permission bits, so a 0o000 file is readable and the precondition cannot be created")
	}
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
	if out != "" || errs != "" {
		t.Fatalf("failed up must not emit partial output: stdout=%q stderr=%q", out, errs)
	}
}
