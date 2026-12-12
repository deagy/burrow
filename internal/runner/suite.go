package runner

import (
	"fmt"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/tunnel"
)

// ApplySessionRekeySuite pins a tunnel Conn's rekey derivation to the suite the
// authenticated session actually agreed on. Without it a session that agreed
// on the hybrid suite would still rekey under the build's default suite, so
// the long-lived key schedule would silently drift away from what both peers
// negotiated. The session's suite label survives auth.Zeroize precisely because
// the transport needs it after the seed is gone. 0x01 is the Conn's zero
// posture, so an empty or 0x01 label needs no call; anything the tunnel will
// not derive is returned as an error and the caller retires the session.
func ApplySessionRekeySuite(c *tunnel.Conn, suite string) error {
	switch suite {
	case "", "0x01":
		return nil
	case "0x02":
		return c.SetRekeySuite(0x02)
	default:
		return fmt.Errorf("burrow: session suite %q is not a suite this build runs", suite)
	}
}

// SuiteFlag carries the dial/daemon suite flags on the up path, where the same
// values can also arrive as conf keys ([Server] Suite, [Daemon] AllowedSuites
// and MinimumSecurity). Like every dual-sourced key the flag and the conf key
// are reconciled before anything dials: a single source wins on its own, and
// two sources that disagree are fatal rather than silently picked — the run
// fails before the first socket opens.
type SuiteFlag struct {
	Suite       string
	SuiteSet    bool
	AllowSuites []string
	AllowSet    bool
	MinSecurity string
	MinSecSet   bool
}

// ResolveClient applies --suite to a parsed client conf. An unset flag leaves
// the conf's value (or the build default) alone; an equal pair keeps the
// value; a disagreement is fatal. The conf loader has already refused values
// outside ml-kem|hybrid, and the flag path validates its own vocabulary, so
// both sources here are bounded words.
func (r SuiteFlag) ResolveClient(path string, a *conf.Auth) error {
	if !r.SuiteSet {
		return nil
	}
	if a.Suite != "" && a.Suite != r.Suite {
		return fmt.Errorf("burrow: --suite %q conflicts with [Server] Suite %q in %s", r.Suite, a.Suite, path)
	}
	a.Suite = r.Suite
	return nil
}

// ResolveDaemon merges the daemon-side flags into a parsed [Daemon] policy.
// --allow-suite is a union: the flag admits suites the conf did not list, in
// first-seen order with the conf's entries leading, because admitting an extra
// suite never narrows what the conf already admitted. --minimum-security is a
// single floor and follows the equality rule of every other dual-sourced key:
// two sources naming different floors are fatal, because silently picking one
// would change what the daemon admits.
func (r SuiteFlag) ResolveDaemon(path string, a *conf.Auth) error {
	if r.MinSecSet {
		if a.MinimumSecurity != "" && a.MinimumSecurity != r.MinSecurity {
			return fmt.Errorf("burrow: --minimum-security %q conflicts with [Daemon] MinimumSecurity %q in %s", r.MinSecurity, a.MinimumSecurity, path)
		}
		a.MinimumSecurity = r.MinSecurity
	}
	if !r.AllowSet {
		return nil
	}
	seen := make(map[string]bool, len(a.AllowedSuites)+len(r.AllowSuites))
	merged := make([]string, 0, len(a.AllowedSuites)+len(r.AllowSuites))
	for _, list := range [][]string{a.AllowedSuites, r.AllowSuites} {
		for _, name := range list {
			if seen[name] {
				continue
			}
			seen[name] = true
			merged = append(merged, name)
		}
	}
	a.AllowedSuites = merged
	return nil
}
