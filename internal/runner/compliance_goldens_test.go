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
		FIPSModeEnforced:      false,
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
		{"compliance-session-unpinned.txt", sessionObservation("aesgcm", false)},
		{"compliance-session-plain.txt", sessionObservation("plain", false)},
		{"compliance-session-otp.txt", sessionObservation("otp", false)},
		{
			"compliance-seed-source.txt",
			ComplianceObservation{
				Operation:        "seed-source",
				Policy:           "aesgcm",
				SeedInput:        "source qkd, method qkd",
				FIPSModeEnforced: false,
			},
		},
		{
			"compliance-session-fips-enforced.txt",
			func() ComplianceObservation {
				obs := sessionObservation("aesgcm", true)
				obs.FIPSModeEnforced = true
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
// CNSA compliance and no tunnel-key expansion it does not perform, the otp
// policy names its direction pads rather than tunnel keys, presentation
// without a pin assertion reads as disclosure rather than verification, a
// standalone seed-source run names neither suite nor peer identity and claims
// no cipher operation or CNSA key establishment at all, and the module clause
// follows the enforced-mode boolean rather than any Go version string.
func TestComplianceProfileNegativeClauses(t *testing.T) {
	plain := ComplianceProfile(sessionObservation("plain", false))
	if strings.Contains(plain, "CNSA") {
		t.Errorf("plain profile claims CNSA compliance: %q", plain)
	}
	if strings.Contains(plain, "HMAC-SHA256 tunnel-key expansion") {
		t.Errorf("plain profile claims a tunnel-key expansion the plain record layer never performs: %q", plain)
	}
	if !strings.Contains(plain, "record layer derives no keys from the seed") {
		t.Errorf("plain profile does not name the absent record-layer derivation: %q", plain)
	}
	if !strings.HasPrefix(plain, "none ") {
		t.Errorf("plain profile = %q, want it to start with the none head", plain)
	}

	otp := ComplianceProfile(sessionObservation("otp", false))
	if strings.Contains(otp, "HMAC-SHA256 tunnel-key expansion") {
		t.Errorf("otp profile claims tunnel keys it does not derive: %q", otp)
	}
	if !strings.Contains(otp, "HMAC-SHA256 direction OTP pad derivation") {
		t.Errorf("otp profile does not name the pads it actually derives: %q", otp)
	}

	// Presentation without a pin assertion is a disclosure (contract §1),
	// not verification: the reachable unpinned shape is verified-without-
	// pin, and the profile must name the absent pin assertion instead of
	// any unverified presentation. No shipped configuration reaches a
	// presented-but-unverified shape (see peerIdentityClause); the real-path
	// binding of the unpinned clause lives in cmd/burrow's
	// TestSessionRecordNoSeed.
	unpinned := ComplianceProfile(sessionObservation("aesgcm", false))
	if !strings.Contains(unpinned, "client presented without a full-bundle pin assertion") {
		t.Errorf("unpinned profile does not name the absent pin assertion: %q", unpinned)
	}
	if strings.Contains(unpinned, "presented, not verified against a configured pin") {
		t.Errorf("unpinned profile claims an unverified presentation shape no emitter produces: %q", unpinned)
	}

	seedSource := ComplianceProfile(ComplianceObservation{
		Operation: "seed-source",
		Policy:    "aesgcm",
		SeedInput: "source qkd, method qkd",
	})
	if strings.Contains(seedSource, "CNSA") {
		t.Errorf("seed-source profile claims CNSA key establishment a run that performed no cipher never performed: %q", seedSource)
	}
	if strings.HasPrefix(seedSource, "CNSA") {
		t.Errorf("seed-source profile opens with a CNSA claim: %q", seedSource)
	}
	if !strings.HasPrefix(seedSource, "no cipher operation performed ") {
		t.Errorf("seed-source profile = %q, want the no-cipher head", seedSource)
	}
	if !strings.Contains(seedSource, "configured cipher policy aesgcm") {
		t.Errorf("seed-source profile does not name the configured policy as a configuration fact: %q", seedSource)
	}
	if strings.Contains(seedSource, "HMAC-SHA256 tunnel-key expansion") {
		t.Errorf("seed-source profile claims a record-layer derivation no cipher ran: %q", seedSource)
	}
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
		obs.FIPSModeEnforced = true
		return obs
	}())
	moduleOff := ComplianceProfile(sessionObservation("aesgcm", true))
	if !strings.Contains(moduleOn, "FIPS 140-3 mode enforced)") {
		t.Errorf("enforced-mode profile does not name the enforced FIPS mode: %q", moduleOn)
	}
	if strings.Contains(moduleOff, "FIPS 140-3 mode enforced)") {
		t.Errorf("unenforced-mode profile claims an enforced FIPS mode: %q", moduleOff)
	}
	for _, p := range []string{moduleOn, moduleOff, plain, unpinned, seedSource} {
		if strings.Contains(p, "go1") {
			t.Errorf("profile names a Go version string instead of the module boolean: %q", p)
		}
	}
}

// TestComplianceProfileKernelDataPathGolden pins the kernel-observed data path
// clause shape as a golden on a synthetic observation, so it runs everywhere —
// no root, no real kernel, no host claim. The clause carries the kernel's own
// read-back values: the AEAD algorithm name, the decoded key width, the ICV
// truncation length, the configured replay window, the kernel release, and the
// two kernel knobs — inserted after the module FIPS clause and before the
// closing parenthesis. The synthetic kernel release is obviously not a host
// claim, so the golden is stable on any build. Mutation: change any value the
// observation carries — algorithm, key bytes, ICV bits, replay window, release,
// or either knob — and this golden reddens.
func TestComplianceProfileKernelDataPathGolden(t *testing.T) {
	obs := sessionObservation("aesgcm", true)
	// The kernel-observed data path fields ride only on a kernel-ESP session.
	// These synthetic values pin the clause's shape: the AEAD algorithm name,
	// the 36-octet RFC 4106 blob that decodes to a 256-bit key, the 128-bit ICV
	// truncation length, the configured 32 replay window, an obviously synthetic
	// kernel release, and two synthetic knob values. The emitter records them
	// verbatim-whatever-it-is; it never asserts they equal any expected shape.
	obs.KernelSAAlgo = "rfc4106(gcm(aes))"
	obs.KernelSAKeyBytes = 36
	obs.KernelSAICVBits = 128
	obs.KernelSAReplayWindow = 32
	obs.KernelRelease = "0.0.0-synthetic"
	obs.KernelCryptoFIPS = "0"
	obs.KernelLockdown = "none"

	got := ComplianceProfile(obs)
	want := readGolden(t, "compliance-session-kernel-data-path.txt")
	if got != want {
		t.Errorf("kernel data path profile =\n  %q\nwant golden\n  %q", got, want)
	}
}

// TestComplianceProfileUserspaceEmitsNoKernelClause is the userspace witness:
// a session observation carrying no kernel fields emits no kernel data path
// clause at all. The existing goldens pin this shape and pass byte-for-byte
// unedited — that is the standing witness — and this explicit assertion reddens
// if a regression ever leaks a kernel clause into a userspace profile.
func TestComplianceProfileUserspaceEmitsNoKernelClause(t *testing.T) {
	userspace := ComplianceProfile(sessionObservation("aesgcm", true))
	if strings.Contains(userspace, "kernel data path observed") {
		t.Errorf("userspace profile emits a kernel data path clause it never observed: %q", userspace)
	}
	if strings.Contains(userspace, "on kernel ") {
		t.Errorf("userspace profile names a kernel release it never observed: %q", userspace)
	}
}
