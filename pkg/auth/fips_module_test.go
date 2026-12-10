package auth

import (
	"crypto/fips140"
	"runtime/debug"
	"strings"
	"testing"
)

// pinnedFIPSModule is the FIPS 140-3 module iteration burrow builds against.
// The literal is deliberately duplicated between this file and the Makefile so
// the gate has two independent witnesses: a build that drops the module pin
// disagrees with exactly one of them, and the disagreement is what fails.
const pinnedFIPSModule = "v1.26.0"

// buildSetting returns a recorded build setting, as `go version -m` prints it.
// A plain `go test` records no GOFIPS140 entry at all, which is how an unpinned
// build tells itself apart from a pinned one.
func buildSetting(t *testing.T, key string) (string, bool) {
	t.Helper()

	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", false
	}
	for _, s := range info.Settings {
		if s.Key == key {
			return s.Value, true
		}
	}
	return "", false
}

// TestFIPSModuleSelection asserts that a binary built for a FIPS posture names
// the module that posture depends on.
//
// Enforcement and module selection are two different switches. GODEBUG=fips140=only
// only refuses non-approved primitives inside whichever module the binary already
// selected, and upstream documents it as a best-effort mode for testing and
// assessment rather than a production configuration. GOFIPS140 is what selects the
// module, and only v1.26.0 implements ML-DSA: a build that enforces the latest
// snapshot would pass every "is it enforced" question while having no validated
// module, and on this toolchain that snapshot is what the enforcement gate runs by
// default. So the assertion is on the module, not on the enforcement bit.
//
// An unpinned build is still asserted, not skipped, because a skipped step is not
// evidence: the test pins the unpinned shape (Enabled false, Version latest) so a
// future change to Go's default cannot turn a compliance claim into a silent pass.
func TestFIPSModuleSelection(t *testing.T) {
	recorded, present := buildSetting(t, "GOFIPS140")

	if !present {
		if fips140.Enforced() {
			t.Fatalf("fips140.Enforced() is true while the build records no GOFIPS140 "+
				"setting (module %q): enforcement without a selected module is not a "+
				"compliance posture, and the pinned module lives in the Makefile's %s "+
				"recipe and the build that carries it", fips140.Version(), "fips")
		}
		if fips140.Enabled() {
			t.Fatalf("the build records no GOFIPS140 setting, so the FIPS module must not "+
				"be enabled, but fips140.Enabled() is true (module %q)", fips140.Version())
		}
		if v := fips140.Version(); v != "latest" {
			t.Fatalf("unpinned build must report module %q, got %q", "latest", v)
		}
		return
	}

	if !strings.HasPrefix(recorded, pinnedFIPSModule) {
		t.Fatalf("build recorded GOFIPS140=%q, want the pinned module %q (the recorded "+
			"value carries the module hash, e.g. %s-<hash>)", recorded, pinnedFIPSModule, pinnedFIPSModule)
	}
	if v := fips140.Version(); v != pinnedFIPSModule {
		t.Fatalf("fips140.Version() = %q, want %q", v, pinnedFIPSModule)
	}
	if !fips140.Enabled() {
		t.Fatalf("the build pins GOFIPS140=%q but fips140.Enabled() is false", recorded)
	}

	tags, haveTags := buildSetting(t, "-tags")
	if !haveTags || !strings.Contains(tags, "fips140v1.26") {
		t.Fatalf("the module build must record the fips140v1.26 build tag, got -tags=%q (present: %v)", tags, haveTags)
	}
	defaultGODEBUG, haveGODEBUG := buildSetting(t, "DefaultGODEBUG")
	if !haveGODEBUG || !strings.Contains(defaultGODEBUG, "fips140=on") {
		t.Fatalf("the module build must record fips140=on in DefaultGODEBUG, got %q (present: %v)", defaultGODEBUG, haveGODEBUG)
	}
}
