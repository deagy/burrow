package main

import (
	"crypto/fips140"
	"errors"
	"fmt"

	"github.com/deagy/burrow/internal/conf"
)

// fipsEnforced reports whether this process runs under the FIPS 140 enforced
// mode. Detection is crypto/fips140.Enforced — never a Go version string: the
// enforced mode is a property of the running build, not of its release number,
// and one binary can run either way. Tests override the var to exercise both
// postures on any host; production reads the real check.
var fipsEnforced = fips140.Enforced

// hybridSuiteID is the wire identity of the hybrid suite, named here so the
// start-up gates read as the suite they refuse.
const hybridSuiteID byte = 0x02

// hybridSuiteRefusal is the start-up answer when a FIPS-only build is
// configured for the hybrid suite. It lands at start-up — before any socket
// opens — naming the suite and the mode: a per-connection surprise would tell
// an operator their configuration was wrong only after the first client
// arrives, and a build that can never run the configured suite has nothing to
// serve or dial.
const hybridSuiteRefusal = "burrow: suite 0x02 (hybrid) is not available in fips140-only mode"

// validateSuiteFlags refuses the flag-path suite vocabulary before anything
// opens. The conf path carries the same refusal at load time (its sibling of
// checkPolicyValid); flags bypass conf loading entirely, so the flag path
// needs its own guard with the same words. An unset value stays unset: "" is
// the build default on every one of the three keys.
func validateSuiteFlags(suite string, allowSuites []string, minimumSecurity string) error {
	if suite != "" && !conf.ValidSuiteName(suite) {
		return fmt.Errorf("burrow: --suite %q is not one of ml-kem|hybrid", suite)
	}
	for _, name := range allowSuites {
		if !conf.ValidSuiteName(name) {
			return fmt.Errorf("burrow: --allow-suite %q is not one of ml-kem|hybrid", name)
		}
	}
	if minimumSecurity != "" && !conf.ValidSuiteName(minimumSecurity) {
		return fmt.Errorf("burrow: --minimum-security %q is not one of ml-kem|hybrid", minimumSecurity)
	}
	return nil
}

// suiteFlagIDs maps the validated flag values to their wire identities. It
// cannot fail once validateSuiteFlags has passed, but the mapping is checked
// anyway: a refusal that names the vocabulary beats a silent zero.
func suiteFlagIDs(suite string, allowSuites []string) (suiteID byte, allowedSuites []byte, err error) {
	suiteID, err = conf.SuiteID(suite)
	if err != nil {
		return 0, nil, err
	}
	allowedSuites, err = conf.AllowedSuiteIDs(allowSuites)
	if err != nil {
		return 0, nil, err
	}
	return suiteID, allowedSuites, nil
}

// hybridConfigured reports whether any effective suite setting selects, admits,
// or demands the hybrid suite: the client's own suite, an admitted extra suite,
// or the daemon's minimum-security floor. One check serves both surfaces, so
// dial and daemon refuse a FIPS-only build's hybrid configuration with the
// same text and the same start-up position.
func hybridConfigured(suiteID byte, allowedSuites []byte, minimumSecurity string) bool {
	if suiteID == hybridSuiteID || minimumSecurity == conf.SuiteHybrid {
		return true
	}
	for _, s := range allowedSuites {
		if s == hybridSuiteID {
			return true
		}
	}
	return false
}

// refuseHybridUnderFIPS fails the start-up when a FIPS-only build was
// configured to run, admit, or demand the hybrid suite. A FIPS-only build with
// no hybrid configuration keeps its 0x01 posture and starts normally.
func refuseHybridUnderFIPS(hybrid bool) error {
	if fipsEnforced() && hybrid {
		return errors.New(hybridSuiteRefusal)
	}
	return nil
}

// hybridFloorWithoutHybridRefusal is the start-up answer when the security
// floor demands the hybrid suite but the admission allowlist does not admit it.
// The combination refuses every connection before policy logic runs: a 0x01
// client is refused by the floor and a 0x02 client by the allowlist, so the
// server can only stand up and refuse everyone. Naming both values at start-up
// beats watching a live server reject every hello for two different reasons.
const hybridFloorWithoutHybridRefusal = "burrow: minimum-security hybrid requires the allowlist to admit suite 0x02 (hybrid)"

// refuseHybridFloorWithoutHybrid fails the start-up when the effective policy
// demands the hybrid suite as the minimum while the effective allowlist admits
// only suites below that floor. It is a start-up cross-check of two
// independently valid settings, so it runs only where both are fully
// reconciled; an unset floor or an admitting allowlist keeps the normal
// posture.
func refuseHybridFloorWithoutHybrid(minimumSecurity string, allowedSuites []byte) error {
	if minimumSecurity != conf.SuiteHybrid {
		return nil
	}
	for _, s := range allowedSuites {
		if s == hybridSuiteID {
			return nil
		}
	}
	return errors.New(hybridFloorWithoutHybridRefusal)
}
