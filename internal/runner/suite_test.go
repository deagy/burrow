package runner

import (
	"bytes"
	"context"
	"crypto/fips140"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// newTestTunnelConn builds a client-side tunnel.Conn over one half of a
// net.Pipe for the suite-mapping unit tests: no handshake runs, the tests
// only exercise the pre-handshake setters.
func newTestTunnelConn(t *testing.T) (*tunnel.Conn, net.Conn) {
	t.Helper()
	nc, remote := net.Pipe()
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", make([]byte, 32), false)
	if err != nil {
		t.Fatalf("NewConnWithPolicy: %v", err)
	}
	t.Cleanup(func() {
		_ = c.Close()
		_ = remote.Close()
	})
	return c, remote
}

func TestApplySessionRekeySuite(t *testing.T) {
	cases := []struct {
		name      string
		suite     string
		wantSuite byte
		wantErr   string
	}{
		{name: "unset keeps the default", suite: "", wantSuite: 0x01},
		{name: "ml-kem is the zero posture", suite: "0x01", wantSuite: 0x01},
		{name: "hybrid is accepted", suite: "0x02", wantSuite: 0x02},
		{name: "unknown label refused", suite: "0x99", wantErr: `session suite "0x99"`},
		{name: "non-label refused", suite: "hybrid", wantErr: `session suite "hybrid"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newTestTunnelConn(t)
			err := ApplySessionRekeySuite(c, tc.suite)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ApplySessionRekeySuite(%q) = %v, want nil", tc.suite, err)
				}
				if got := c.RekeySuite(); got != tc.wantSuite {
					t.Fatalf("ApplySessionRekeySuite(%q) left rekey suite 0x%02x, want 0x%02x", tc.suite, got, tc.wantSuite)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ApplySessionRekeySuite(%q) = %v, want error naming %q", tc.suite, err, tc.wantErr)
			}
		})
	}
}

// TestEstablishAuthSessionSuiteNotAllowedAggregates checks that a suite the
// daemon's admission posture refuses — not a suite the build cannot run —
// takes the same aggregated refusal path as the other named pre-key-work
// refusals: the typed error returns to the caller AND the log carries one
// `suite=0x02` line keyed on the source, not a per-connection rejected line.
func TestEstablishAuthSessionSuiteNotAllowedAggregates(t *testing.T) {
	// This cell drives a client that DEMANDS 0x02 so the server's
	// not-admitted refusal is what ends the session. A fips140-only build
	// refuses that demand locally, before any byte moves (the typed local
	// refusal and the start-up refusal are pinned in both modes elsewhere),
	// so the server-refusal aggregation path this test observes cannot
	// exist there.
	if fips140.Enforced() {
		t.Skip("suite 0x02 posture is not operable in fips140-only mode (contract §1)")
	}
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	ringPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, ringPath, alice)
	ring, err := auth.LoadKeyRing(ringPath)
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cSide, sSide := net.Pipe()
	clientErr := make(chan error, 1)
	go func() {
		_, err := auth.ClientEstablish(ctx, cSide, auth.ClientConfig{
			ClientID:       alice.id,
			PrivateKeySeed: alice.seed,
			Suite:          0x02,
			Timeout:        5 * time.Second,
		})
		clientErr <- err
	}()

	var buf bytes.Buffer
	r := &DaemonRunner{
		Policy:        "aesgcm",
		Ctx:           ctx,
		Log:           NewLockedWriter(&buf),
		ServerKeySeed: make([]byte, 32),
		// AllowedSuites unset: the ML-KEM-only posture, so the hybrid
		// request below is an allowlist refusal, not a build incapacity.
	}
	hw := &helloConn{Conn: sSide, window: time.Now().Add(5 * time.Second), authTimeout: 5 * time.Second}
	_, err = r.establishAuthSession(hw, ring, "s1", "198.51.100.7:1234")
	var notAllowed *auth.ErrSuiteNotAllowed
	if !errors.As(err, &notAllowed) {
		t.Fatalf("establishAuthSession error = %v (%T), want *auth.ErrSuiteNotAllowed", err, err)
	}
	if notAllowed.Suite != 0x02 {
		t.Errorf("refused suite = 0x%02x, want 0x02", notAllowed.Suite)
	}
	logged := buf.String()
	if want := "suite=0x02 policy=allowlist refused"; !strings.Contains(logged, want) {
		t.Errorf("log = %q, want an aggregated line containing %q", logged, want)
	}
	if strings.Contains(logged, "state=rejected") {
		t.Errorf("log = %q, want the aggregated line, not a per-connection rejected line", logged)
	}

	_ = sSide.Close()
	select {
	case err := <-clientErr:
		if err == nil {
			t.Error("client establish returned nil after the server refused the suite")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client establish did not unwind after the refusal")
	}
}

// TestNewSessionConnSuiteMapping checks the daemon plane's rekey-suite
// plumbing: the agreed suite labels map onto the transport's rekey identity,
// and a label the tunnel will not derive is a hard session error — transport
// closed, rejected line logged, exactly like the MTU bound.
func TestNewSessionConnSuiteMapping(t *testing.T) {
	cases := []struct {
		name      string
		suite     string
		wantSuite byte
		wantErr   string
	}{
		{name: "unset keeps the default", suite: "", wantSuite: 0x01},
		{name: "ml-kem is the zero posture", suite: "0x01", wantSuite: 0x01},
		{name: "hybrid is applied", suite: "0x02", wantSuite: 0x02},
		{name: "unknown label refused", suite: "0x99", wantErr: `session suite "0x99"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nc, remote := net.Pipe()
			t.Cleanup(func() { _ = remote.Close() })
			var buf bytes.Buffer
			r := &DaemonRunner{Policy: "aesgcm", Log: NewLockedWriter(&buf)}
			sess := &auth.Session{Seed: make([]byte, 32), Suite: tc.suite}
			c, _, err := r.newSessionConn(nc, sess, "s1", "198.51.100.7:1234")
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("newSessionConn: %v, want nil", err)
				}
				if got := c.RekeySuite(); got != tc.wantSuite {
					t.Fatalf("newSessionConn with session suite %q left rekey suite 0x%02x, want 0x%02x", tc.suite, got, tc.wantSuite)
				}
				_ = c.Close()
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("newSessionConn error = %v, want error naming %q", err, tc.wantErr)
			}
			if logged := buf.String(); !strings.Contains(logged, "state=rejected") {
				t.Errorf("log = %q, want the rejected line for the refused suite", logged)
			}
		})
	}
}

// TestSuiteFlagResolution pins the dual-source rules for the suite flags:
// --suite and --minimum-security follow the equal-or-fail rule every other
// reconciled key uses, while --allow-suite unions into the conf list because
// each occurrence admits one more suite rather than naming a single value.
func TestSuiteFlagResolution(t *testing.T) {
	t.Run("ResolveClient", func(t *testing.T) {
		t.Run("flag unset keeps the conf", func(t *testing.T) {
			a := &conf.Auth{Suite: "hybrid"}
			if err := (SuiteFlag{}).ResolveClient("/p.conf", a); err != nil {
				t.Fatal(err)
			}
			if a.Suite != "hybrid" {
				t.Errorf("Suite = %q, want hybrid", a.Suite)
			}
		})
		t.Run("flag-only fills the conf view", func(t *testing.T) {
			a := &conf.Auth{}
			if err := (SuiteFlag{Suite: "hybrid", SuiteSet: true}).ResolveClient("/p.conf", a); err != nil {
				t.Fatal(err)
			}
			if a.Suite != "hybrid" {
				t.Errorf("Suite = %q, want hybrid", a.Suite)
			}
		})
		t.Run("equal values pass", func(t *testing.T) {
			a := &conf.Auth{Suite: "ml-kem"}
			if err := (SuiteFlag{Suite: "ml-kem", SuiteSet: true}).ResolveClient("/p.conf", a); err != nil {
				t.Fatal(err)
			}
		})
		t.Run("disagreement is fatal", func(t *testing.T) {
			a := &conf.Auth{Suite: "ml-kem"}
			err := (SuiteFlag{Suite: "hybrid", SuiteSet: true}).ResolveClient("/p.conf", a)
			if err == nil {
				t.Fatal("accepted a flag/conf disagreement")
			}
			want := `--suite "hybrid" conflicts with [Server] Suite "ml-kem" in /p.conf`
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error = %v, want %q", err, want)
			}
		})
	})

	t.Run("ResolveDaemon", func(t *testing.T) {
		t.Run("allow-suite unions preserving order", func(t *testing.T) {
			a := &conf.Auth{AllowedSuites: []string{"ml-kem"}}
			flag := SuiteFlag{AllowSuites: []string{"hybrid", "ml-kem"}, AllowSet: true}
			if err := flag.ResolveDaemon("/p.conf", a); err != nil {
				t.Fatal(err)
			}
			if strings.Join(a.AllowedSuites, ",") != "ml-kem,hybrid" {
				t.Errorf("AllowedSuites = %v, want [ml-kem hybrid]", a.AllowedSuites)
			}
		})
		t.Run("minimum-security unset keeps the conf", func(t *testing.T) {
			a := &conf.Auth{MinimumSecurity: "ml-kem"}
			if err := (SuiteFlag{}).ResolveDaemon("/p.conf", a); err != nil {
				t.Fatal(err)
			}
			if a.MinimumSecurity != "ml-kem" {
				t.Errorf("MinimumSecurity = %q, want ml-kem", a.MinimumSecurity)
			}
		})
		t.Run("minimum-security disagreement is fatal", func(t *testing.T) {
			a := &conf.Auth{MinimumSecurity: "ml-kem"}
			err := (SuiteFlag{MinSecurity: "hybrid", MinSecSet: true}).ResolveDaemon("/p.conf", a)
			if err == nil {
				t.Fatal("accepted a flag/conf disagreement")
			}
			want := `--minimum-security "hybrid" conflicts with [Daemon] MinimumSecurity "ml-kem" in /p.conf`
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error = %v, want %q", err, want)
			}
		})
	})
}
