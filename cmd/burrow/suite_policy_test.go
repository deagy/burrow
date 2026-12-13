package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
)

// TestSuiteFloorWithoutAdmittedHybridRefusedAtStartup checks that the two
// independently valid policy settings that combine into a guaranteed total
// refusal — a minimum-security floor of hybrid with an allowlist that does not
// admit suite 0x02 — are cross-checked at start-up on both surfaces that carry
// a fully reconciled server policy: the daemon's policy flags and the up
// daemon conf. A 0x01 client would be refused by the floor and a 0x02 client by
// the allowlist, so the posture admits no connection at all, and the start-up
// answer names both values. The controls prove the gate keys on the
// combination alone: the same floor with an admitting allowlist clears it.
//
// The FIPS seam is pinned off for every case: under a forced FIPS mode the
// hybrid configuration is refused by the FIPS gate first, and this gate's own
// words would never surface.
func TestSuiteFloorWithoutAdmittedHybridRefusedAtStartup(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, packetModePortBase)

	ctx := context.Background()
	serveArgs := []string{"serve", "--daemon", "--addr", addr,
		"--client-key-file", clientsPath, "--server-key-file", sk.seedPath}

	refusals := []struct {
		name string
		run  func(t *testing.T, ctx context.Context) error
	}{
		{
			name: "daemon minimum-security hybrid without an admitting allowlist",
			run: func(t *testing.T, ctx context.Context) error {
				return runContext(ctx, append(serveArgs, "--minimum-security", "hybrid"),
					strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
			},
		},
		{
			name: "up daemon conf MinimumSecurity hybrid alone",
			run: func(t *testing.T, ctx context.Context) error {
				path := writeUpServerConf(t, dir, addr, clientsPath, sk.seedPath, "MinimumSecurity = hybrid")
				return runUp(ctx, strings.NewReader(""), path, true, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, &safeBuffer{}, &safeBuffer{})
			},
		},
		{
			name: "up daemon conf hybrid floor with an ml-kem-only allowlist",
			run: func(t *testing.T, ctx context.Context) error {
				path := writeUpServerConf(t, dir, addr, clientsPath, sk.seedPath,
					"AllowedSuites = ml-kem", "MinimumSecurity = hybrid")
				return runUp(ctx, strings.NewReader(""), path, true, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, &safeBuffer{}, &safeBuffer{})
			},
		},
	}

	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			withFIPSMode(t, false)
			// Bounded: the combination is a configuration fact, so the gate's
			// error is immediate — before any socket opens. A case that runs
			// past the deadline is a surface that started serving the
			// impossible posture instead of refusing it.
			runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			err := tc.run(t, runCtx)
			if err == nil {
				t.Fatal("accepted a hybrid floor with an allowlist that admits no suite meeting it")
			}
			if !strings.Contains(err.Error(), hybridFloorWithoutHybridRefusal) {
				t.Errorf("error = %v, want %q", err, hybridFloorWithoutHybridRefusal)
			}
		})
	}

	// Controls: the gate keys on the combination, not on either setting
	// alone. The same floor with an allowlist that admits hybrid must clear
	// it, and a plain ml-kem posture must clear it as always. The run then
	// continues into the real start-up work (bind, serve), so the control
	// asserts the specific gate stayed silent rather than a clean exit.
	notRefused := func(t *testing.T, label string, err error) {
		t.Helper()
		if err != nil && strings.Contains(err.Error(), hybridFloorWithoutHybridRefusal) {
			t.Errorf("%s: refused at the floor/allowlist cross-check: %v", label, err)
		}
	}
	t.Run("controls", func(t *testing.T) {
		withFIPSMode(t, false)
		runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		notRefused(t, "daemon hybrid floor with admitting allowlist",
			runContext(runCtx, append(serveArgs, "--minimum-security", "hybrid", "--allow-suite", "hybrid"),
				strings.NewReader(""), &safeBuffer{}, &safeBuffer{}))

		floorWithHybrid := writeUpServerConf(t, dir, addr, clientsPath, sk.seedPath,
			"MinimumSecurity = hybrid", "AllowedSuites = hybrid")
		notRefused(t, "up daemon conf hybrid floor with admitting allowlist",
			runUp(ctx, strings.NewReader(""), floorWithHybrid, true, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, &safeBuffer{}, &safeBuffer{}))

		mlkemDaemon := writeUpServerConf(t, dir, addr, clientsPath, sk.seedPath,
			"AllowedSuites = ml-kem", "MinimumSecurity = ml-kem")
		notRefused(t, "up daemon conf ml-kem posture",
			runUp(ctx, strings.NewReader(""), mlkemDaemon, true, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, &safeBuffer{}, &safeBuffer{}))
	})
}
