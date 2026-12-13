package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
)

// withFIPSMode forces the FIPS-detection seam for the duration of a test and
// restores the real check afterwards. The refusals below are start-up
// decisions a build has to make before it opens anything, so they must be
// exercisable on a host that is not itself running fips140-only mode.
func withFIPSMode(t *testing.T, enforced bool) {
	t.Helper()
	prev := fipsEnforced
	fipsEnforced = func() bool { return enforced }
	t.Cleanup(func() { fipsEnforced = prev })
}

// TestSuiteFIPSStartupRefusals checks that a FIPS-only build refuses the
// hybrid suite at start-up — naming suite and mode — on every surface that
// can carry the choice: the dial flag, the daemon policy flags, and both up
// conf roles. The controls prove the refusal is tied to the FIPS seam alone:
// an ml-kem posture under the same forced mode starts normally, and a hybrid
// posture on a build that is not FIPS-only starts normally.
func TestSuiteFIPSStartupRefusals(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, packetModePortBase)

	ctx := context.Background()
	dialArgs := []string{"dial", "--addr", addr,
		"--client-id", alice.id, "--identity-file", alice.seedPath,
		"--server-key", sk.pubPath}
	serveArgs := []string{"serve", "--daemon", "--addr", addr,
		"--client-key-file", clientsPath, "--server-key-file", sk.seedPath}

	refusals := []struct {
		name string
		run  func(t *testing.T, ctx context.Context) error
	}{
		{
			name: "dial suite hybrid",
			run: func(t *testing.T, ctx context.Context) error {
				return runContext(ctx, append(dialArgs, "--suite", "hybrid"),
					strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
			},
		},
		{
			name: "daemon allow-suite hybrid",
			run: func(t *testing.T, ctx context.Context) error {
				return runContext(ctx, append(serveArgs, "--allow-suite", "hybrid"),
					strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
			},
		},
		{
			name: "daemon minimum-security hybrid",
			run: func(t *testing.T, ctx context.Context) error {
				return runContext(ctx, append(serveArgs, "--minimum-security", "hybrid"),
					strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
			},
		},
		{
			name: "up client conf suite hybrid",
			run: func(t *testing.T, ctx context.Context) error {
				path := writeSuiteClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Suite = hybrid")
				return runUp(ctx, strings.NewReader(""), path, true, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, &safeBuffer{}, &safeBuffer{})
			},
		},
		{
			name: "up daemon conf allow-suite hybrid",
			run: func(t *testing.T, ctx context.Context) error {
				path := writeUpServerConf(t, dir, addr, clientsPath, sk.seedPath, "AllowedSuites = hybrid")
				return runUp(ctx, strings.NewReader(""), path, true, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, &safeBuffer{}, &safeBuffer{})
			},
		},
		{
			name: "up daemon conf minimum-security hybrid",
			run: func(t *testing.T, ctx context.Context) error {
				path := writeUpServerConf(t, dir, addr, clientsPath, sk.seedPath, "MinimumSecurity = hybrid")
				return runUp(ctx, strings.NewReader(""), path, true, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, &safeBuffer{}, &safeBuffer{})
			},
		},
	}

	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			withFIPSMode(t, true)
			// Bounded: a refusal must arrive before any socket opens, so the
			// gate's own error is immediate. A case that runs past the
			// deadline is a surface that started serving instead of refusing
			// — a daemon with no gate would otherwise run here forever.
			runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			err := tc.run(t, runCtx)
			if err == nil {
				t.Fatal("accepted a hybrid posture under fips140-only mode")
			}
			if !strings.Contains(err.Error(), hybridSuiteRefusal) {
				t.Errorf("error = %v, want %q", err, hybridSuiteRefusal)
			}
		})
	}

	// Controls: the refusal is tied to the FIPS seam alone. An ml-kem
	// posture under the same forced mode, and a hybrid posture on a build
	// that is not FIPS-only, must clear the gate — the run then continues
	// into the real start-up work (bind, dial, ring posture), so the control
	// asserts the specific gate stayed silent rather than a clean exit.
	notRefused := func(t *testing.T, label string, err error) {
		t.Helper()
		if err != nil && strings.Contains(err.Error(), hybridSuiteRefusal) {
			t.Errorf("%s: refused at the FIPS gate: %v", label, err)
		}
	}
	t.Run("controls", func(t *testing.T) {
		withFIPSMode(t, true)
		mlkemClient := writeSuiteClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Suite = ml-kem")
		notRefused(t, "ml-kem client conf under fips140-only",
			runUp(ctx, strings.NewReader(""), mlkemClient, true, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, &safeBuffer{}, &safeBuffer{}))
		mlkemDaemon := writeUpServerConf(t, dir, addr, clientsPath, sk.seedPath,
			"AllowedSuites = ml-kem", "MinimumSecurity = ml-kem")
		notRefused(t, "ml-kem daemon conf under fips140-only",
			runUp(ctx, strings.NewReader(""), mlkemDaemon, true, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, &safeBuffer{}, &safeBuffer{}))

		withFIPSMode(t, false)
		hybridClient := writeSuiteClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "Suite = hybrid")
		notRefused(t, "hybrid client conf without fips140-only",
			runUp(ctx, strings.NewReader(""), hybridClient, true, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, &safeBuffer{}, &safeBuffer{}))
	})
}

// writeSuiteClientConf writes a minimal client conf carrying one extra
// [Server] line (the shared up-conf renderers only hook [Interface] and
// [Daemon] extras) and returns its path.
func writeSuiteClientConf(t *testing.T, dir, addr, identityFile, serverKeyPath string, serverLines ...string) string {
	t.Helper()
	path := filepath.Join(dir, "suite-client.conf")
	var b strings.Builder
	b.WriteString("[Interface]\nTun = cli0\n\n[Server]\n")
	b.WriteString("Endpoint = " + addr + "\n")
	b.WriteString("ClientID = alice\n")
	b.WriteString("IdentityFile = " + identityFile + "\n")
	b.WriteString("ServerKey = " + serverKeyPath + "\n")
	for _, l := range serverLines {
		b.WriteString(l + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
