package runner

// compliance_goldens_test.go pins the runner-produced compliance profile as
// goldens under testdata/goldens/. The profile string is produced by
// ComplianceProfile in this package — the daemon's session evidence record and
// the seed-source evidence record both carry it — so the golden binds to the
// emitter here rather than to pkg/seedlayer, which owns the JSON field but not
// the text. Precedent: the refusal goldens in internal/conf (readGolden
// helper, exact comparison). The session profile the daemon actually records is
// pinned separately by cmd/burrow's TestSessionRecordNoSeed, through the real
// admission path; a change to either half reddens one of the two.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readGolden reads a golden file under testdata/goldens/ and returns its exact
// content with trailing whitespace trimmed.
func readGolden(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("testdata", "goldens", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v", path, err)
	}
	return strings.TrimRight(string(data), " \t\r\n")
}

// sessionObservation is the observation of an admitted tunnel session: the
// suite and signature pair the exchange negotiated, the client identity verified
// against the configured ring, and the seed inputs the admission consumed.
func sessionObservation(policy string, pinAsserted bool) ComplianceObservation {
	return ComplianceObservation{
		Operation:             "tunnel-session",
		Policy:                policy,
		Suite:                 "0x01",
		SigAlg:                "ml-dsa-87+ed25519",
		PeerIdentityPresented: true,
		PeerIdentityVerified:  true,
		PeerPinAsserted:       pinAsserted,
		SeedInput:             "ML-KEM-1024 handshake secret, HKDF-SHA-384 session-seed derivation, HMAC-SHA256 tunnel-key expansion",
		ModuleValidated:       false,
	}
}

// TestComplianceProfileGoldens pins every profile shape the runner produces as
// a golden, byte for byte against ComplianceProfile's output. Mutation: change
// any clause of the observed string — suite, policy, pin disclosure, seed
// inputs, or the module clause — and the matching golden reddens.
func TestComplianceProfileGoldens(t *testing.T) {
	cases := []struct {
		name string
		obs  ComplianceObservation
	}{
		{"compliance-session-pinned.txt", sessionObservation("aesgcm", true)},
		{
			"compliance-session-presented-unverified.txt",
			ComplianceObservation{
				Operation:             "tunnel-session",
				Policy:                "aesgcm",
				Suite:                 "0x01",
				SigAlg:                "ml-dsa-87+ed25519",
				PeerIdentityPresented: true,
				// Nothing verified the presented identity against a
				// configured pin: the profile says so instead of
				// papering over it.
				PeerIdentityVerified: false,
				SeedInput:            "ML-KEM-1024 handshake secret, HKDF-SHA-384 session-seed derivation, HMAC-SHA256 tunnel-key expansion",
				ModuleValidated:      false,
			},
		},
		{"compliance-session-plain.txt", sessionObservation("plain", false)},
		{"compliance-session-otp.txt", sessionObservation("otp", false)},
		{
			"compliance-seed-source.txt",
			ComplianceObservation{
				Operation:       "seed-source",
				Policy:          "aesgcm",
				SeedInput:       "source qkd, method qkd",
				ModuleValidated: false,
			},
		},
		{
			"compliance-session-fips-enforced.txt",
			func() ComplianceObservation {
				obs := sessionObservation("aesgcm", true)
				obs.ModuleValidated = true
				return obs
			}(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ComplianceProfile(tc.obs)
			want := readGolden(t, tc.name)
			if got != want {
				t.Errorf("profile for %s =\n  %q\nwant golden\n  %q", tc.name, got, want)
			}
		})
	}
}

// TestComplianceProfileNegativeClauses pins the negative profile shapes the
// runner must never flatten into a positive claim: the plain policy claims no
// CNSA compliance, an identity presented but unverified says so, a standalone
// seed-source run names neither suite nor peer identity, and the module clause
// follows the enforced-module boolean rather than any Go version string.
func TestComplianceProfileNegativeClauses(t *testing.T) {
	plain := ComplianceProfile(sessionObservation("plain", false))
	if strings.Contains(plain, "CNSA") {
		t.Errorf("plain profile claims CNSA compliance: %q", plain)
	}
	if !strings.HasPrefix(plain, "none ") {
		t.Errorf("plain profile = %q, want it to start with the none head", plain)
	}

	unpinned := ComplianceProfile(ComplianceObservation{
		Operation:             "tunnel-session",
		Policy:                "aesgcm",
		Suite:                 "0x01",
		SigAlg:                "ml-dsa-87+ed25519",
		PeerIdentityPresented: true,
		PeerIdentityVerified:  false,
		SeedInput:             "ML-KEM-1024 handshake secret",
	})
	if !strings.Contains(unpinned, "presented, not verified against a configured pin") {
		t.Errorf("unpinned profile does not name the unverified presentation: %q", unpinned)
	}
	if strings.Contains(unpinned, "verified against configured ring") {
		t.Errorf("unpinned profile claims verification it did not observe: %q", unpinned)
	}

	seedSource := ComplianceProfile(ComplianceObservation{
		Operation: "seed-source",
		Policy:    "aesgcm",
		SeedInput: "source qkd, method qkd",
	})
	if !strings.Contains(seedSource, "negotiated suite none") {
		t.Errorf("seed-source profile does not name the absent suite: %q", seedSource)
	}
	if !strings.Contains(seedSource, "no peer identity") {
		t.Errorf("seed-source profile does not name the absent peer identity: %q", seedSource)
	}
	if strings.Contains(seedSource, "ML-DSA") || strings.Contains(seedSource, "Ed25519") {
		t.Errorf("seed-source profile names a signature pair that never ran: %q", seedSource)
	}

	moduleOn := ComplianceProfile(func() ComplianceObservation {
		obs := sessionObservation("aesgcm", true)
		obs.ModuleValidated = true
		return obs
	}())
	moduleOff := ComplianceProfile(sessionObservation("aesgcm", true))
	if !strings.Contains(moduleOn, "FIPS 140-3 module enforced)") {
		t.Errorf("enforced-module profile does not name the enforced module: %q", moduleOn)
	}
	if strings.Contains(moduleOff, "FIPS 140-3 module enforced)") {
		t.Errorf("unenforced-module profile claims an enforced module: %q", moduleOff)
	}
	for _, p := range []string{moduleOn, moduleOff, plain, unpinned, seedSource} {
		if strings.Contains(p, "go1") {
			t.Errorf("profile names a Go version string instead of the module boolean: %q", p)
		}
	}
}
