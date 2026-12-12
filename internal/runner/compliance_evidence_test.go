package runner

// compliance_evidence_test.go pins the evidence the runner reports for an
// observed hybrid session: the suite clause names both key-establishment
// members, the profile restricts the hybrid claim to that observed session and
// names X25519 for what it is — a guard against a classical break of ML-KEM,
// never a quantum backstop — cites the local x25519_ephemeral fingerprint when
// one was observed, and reports the toolchain and module iteration as facts
// rather than hard-coded versions. The status document carries the same
// evidence under its JSON name for observed 0x02 rows and omits the key
// entirely for every other row: absence is the report for "no X25519 member
// ran". Precedent: compliance_goldens_test.go (golden binding, deliberately
// distinct fingerprint values) and session_truth_status_test.go (snapshot +
// byte-exact journal lines).

import (
	"bytes"
	"crypto/fips140"
	"encoding/json"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/pkg/auth"
)

// evidenceX25519FP is a fourth deliberately distinct 96-character fingerprint:
// the local X25519 public value must land in its own named field, never sharing
// a value with the ephemeral KEM key or either identity bundle.
var evidenceX25519FP = strings.Repeat("d4", 48)

// hybridObservation is the observation of an admitted hybrid tunnel session:
// suite 0x02 negotiated ML-KEM-1024 with the X25519 hedge, both shared inputs
// joined the session-seed derivation (contract §5), and the daemon observed its
// own contributed X25519 public value.
func hybridObservation(pinAsserted bool) ComplianceObservation {
	return ComplianceObservation{
		Operation:             "tunnel-session",
		Policy:                "aesgcm",
		Suite:                 "0x02",
		SigAlg:                "ml-dsa-87+ed25519",
		PeerIdentityPresented: true,
		PeerIdentityVerified:  true,
		PeerPinAsserted:       pinAsserted,
		SeedInput:             sessionSeedInput("0x02"),
		X25519Ephemeral:       evidenceX25519FP,
		FIPSModeEnforced:      false,
	}
}

// TestComplianceProfileHybridGolden pins the hybrid profile shape against its
// golden. The golden carries two placeholders for the toolchain-dependent
// span — the Go toolchain version and the crypto/fips140 module iteration are
// facts of the build that produced the evidence, not constants of the claim,
// so the golden pins the shape of that clause rather than one machine's
// versions; the 0x01 goldens stay static strings because a suite 0x01 profile
// names neither. The remaining text compares byte for byte.
func TestComplianceProfileHybridGolden(t *testing.T) {
	got := ComplianceProfile(hybridObservation(true))
	want := strings.NewReplacer(
		"{{GO_VERSION}}", runtime.Version(),
		"{{FIPS_MODULE}}", fips140.Version(),
	).Replace(readGolden(t, "compliance-session-hybrid.txt"))
	if got != want {
		t.Errorf("hybrid profile =\n  %q\nwant golden\n  %q", got, want)
	}
}

// TestComplianceProfileHybridNegatives pins what the hybrid profile must never
// say: X25519 is named as a guard against a classical break of ML-KEM, not a
// quantum backstop; the hybrid claim covers the observed session only and is
// never restated as a standing capability; a suite 0x01 profile names neither
// member's fingerprint nor any X25519 evidence; and a hybrid observation that
// carried no X25519 public value omits the evidence clause rather than naming
// an empty fingerprint.
func TestComplianceProfileHybridNegatives(t *testing.T) {
	hybrid := ComplianceProfile(hybridObservation(true))

	if !strings.Contains(hybrid, "classical break of ML-KEM") {
		t.Errorf("hybrid profile does not name X25519 as the classical-break guard: %q", hybrid)
	}
	if strings.Contains(hybrid, "quantum backstop") {
		t.Errorf("hybrid profile calls X25519 a quantum backstop; contract §5 names it a hedge against a classical break of ML-KEM: %q", hybrid)
	}
	if !strings.Contains(hybrid, "this observed session only") {
		t.Errorf("hybrid profile does not restrict the hybrid claim to the observed session: %q", hybrid)
	}
	if !strings.Contains(hybrid, "local x25519_ephemeral "+evidenceX25519FP) {
		t.Errorf("hybrid profile does not cite the local x25519_ephemeral fingerprint: %q", hybrid)
	}
	if !strings.Contains(hybrid, "Go toolchain "+runtime.Version()) {
		t.Errorf("hybrid profile does not name the observed toolchain: %q", hybrid)
	}
	if !strings.Contains(hybrid, "crypto/fips140 module iteration "+fips140.Version()) {
		t.Errorf("hybrid profile does not name the module iteration: %q", hybrid)
	}

	// A suite 0x01 profile names no X25519 evidence at all: the exchange has
	// no X25519 member, and the profile must not imply one.
	for _, p := range []string{
		ComplianceProfile(sessionObservation("aesgcm", true)),
		ComplianceProfile(sessionObservation("aesgcm", false)),
		ComplianceProfile(sessionObservation("plain", false)),
		ComplianceProfile(sessionObservation("otp", false)),
	} {
		if strings.Contains(p, "x25519") || strings.Contains(p, "X25519") {
			t.Errorf("suite 0x01 profile names X25519 evidence its exchange never carried: %q", p)
		}
	}

	// A hybrid observation without an observed public value omits the evidence
	// clause rather than naming an empty fingerprint.
	bare := hybridObservation(true)
	bare.X25519Ephemeral = ""
	bareProfile := ComplianceProfile(bare)
	if strings.Contains(bareProfile, "x25519_ephemeral") {
		t.Errorf("hybrid profile without observed evidence still names x25519_ephemeral: %q", bareProfile)
	}
	if !strings.Contains(bareProfile, "classical break of ML-KEM") {
		t.Errorf("hybrid profile without observed evidence dropped the hedge clause: %q", bareProfile)
	}
}

// TestStatusDocumentCarriesX25519EphemeralForObservedHybridOnly pins the
// presence and absence rule on the wire document: an observed 0x02 row emits
// the x25519_ephemeral key after handshake_bytes with the daemon's own
// contributed value, and every other row — suite 0x01 included — omits the key
// entirely. A struct parse cannot distinguish an absent key from an empty
// value, so both checks run against the raw document text.
func TestStatusDocumentCarriesX25519EphemeralForObservedHybridOnly(t *testing.T) {
	// The hybrid row: four deliberately distinct fingerprints, suite 0x02, and
	// the hybrid method label.
	hybridRunner := &DaemonRunner{
		Registry:  daemon.NewRegistry(0),
		Policy:    "aesgcm",
		StartedAt: time.Now(),
	}
	if err := hybridRunner.Registry.Add(&daemon.Session{
		ID:                        "s1",
		ClientID:                  "alice",
		RemoteAddr:                "127.0.0.1:5",
		Policy:                    "aesgcm",
		AuthMethod:                "mlkem-1024+x25519",
		StartedAt:                 time.Now(),
		State:                     daemon.StateActive,
		KemFingerprint:            namingKemFP,
		X25519Ephemeral:           evidenceX25519FP,
		ServerIdentityFingerprint: namingServerFP,
		ClientIdentityFingerprint: namingClientFP,
		Suite:                     "0x02",
		SigAlg:                    "ml-dsa-87+ed25519",
		Pinned:                    true,
		HandshakeBytes:            42,
	}); err != nil {
		t.Fatalf("registry add hybrid: %v", err)
	}
	hybridRunner.TrackSession("s1", "stdio", nil, nil)
	hybridDoc, err := json.Marshal(hybridRunner.BuildStatusSnapshot(StatusMeta{Listening: "127.0.0.1:20600", MaxClients: 0}))
	if err != nil {
		t.Fatalf("marshal hybrid snapshot: %v", err)
	}
	// The key is appended after handshake_bytes; the value is the daemon's
	// LOCAL contributed public value — the same convention kem_fingerprint
	// uses for the server's ephemeral KEM public value on this end.
	wantHybridBlock := `"pinned":true,"handshake_bytes":42,"x25519_ephemeral":"` + evidenceX25519FP + `"`
	if !strings.Contains(string(hybridDoc), wantHybridBlock) {
		t.Errorf("hybrid document lacks the exact appended x25519_ephemeral block:\n got: %s\nwant substring: %s", hybridDoc, wantHybridBlock)
	}

	// The suite 0x01 row: every other key is emitted with its value; the
	// x25519_ephemeral key must be absent from the raw document, not present
	// as an empty string.
	mlkemRunner := &DaemonRunner{
		Registry:  daemon.NewRegistry(0),
		Policy:    "aesgcm",
		StartedAt: time.Now(),
	}
	if err := mlkemRunner.Registry.Add(&daemon.Session{
		ID:                        "s1",
		ClientID:                  "alice",
		RemoteAddr:                "127.0.0.1:5",
		Policy:                    "aesgcm",
		AuthMethod:                "mlkem-1024",
		StartedAt:                 time.Now(),
		State:                     daemon.StateActive,
		KemFingerprint:            namingKemFP,
		ServerIdentityFingerprint: namingServerFP,
		ClientIdentityFingerprint: namingClientFP,
		Suite:                     "0x01",
		SigAlg:                    "ml-dsa-87+ed25519",
		Pinned:                    true,
		HandshakeBytes:            42,
	}); err != nil {
		t.Fatalf("registry add 0x01: %v", err)
	}
	mlkemRunner.TrackSession("s1", "stdio", nil, nil)
	mlkemDoc, err := json.Marshal(mlkemRunner.BuildStatusSnapshot(StatusMeta{Listening: "127.0.0.1:20600", MaxClients: 0}))
	if err != nil {
		t.Fatalf("marshal 0x01 snapshot: %v", err)
	}
	if strings.Contains(string(mlkemDoc), "x25519_ephemeral") {
		t.Errorf("suite 0x01 document carries an x25519_ephemeral key; absence is the report for no X25519 member:\n got: %s", mlkemDoc)
	}
}

// TestEvidenceFieldsEachReportTheirOwnValue populates one session with every
// evidence value deliberately different — the ephemeral KEM fingerprint, the
// local X25519 fingerprint, both identity fingerprints, suite 0x02, the hybrid
// method label — and asserts each output reports its own value in its own
// place: the status document's named JSON keys, the journal line's auth= and
// fingerprint= fields, and the compliance profile's x25519_ephemeral clause.
// A field that borrows another's value reddens this test.
func TestEvidenceFieldsEachReportTheirOwnValue(t *testing.T) {
	r := &DaemonRunner{
		Log:      NewLockedWriter(&bytes.Buffer{}),
		Registry: daemon.NewRegistry(0),
		Policy:   "aesgcm",
	}
	started := time.Now()
	if err := r.Registry.Add(&daemon.Session{
		ID:                        "s1",
		ClientID:                  "alice",
		RemoteAddr:                "127.0.0.1:5",
		Policy:                    "aesgcm",
		AuthMethod:                "mlkem-1024+x25519",
		StartedAt:                 started,
		State:                     daemon.StateActive,
		KemFingerprint:            namingKemFP,
		X25519Ephemeral:           evidenceX25519FP,
		ServerIdentityFingerprint: namingServerFP,
		ClientIdentityFingerprint: namingClientFP,
		Suite:                     "0x02",
		SigAlg:                    "ml-dsa-87+ed25519",
		Pinned:                    true,
		HandshakeBytes:            42,
	}); err != nil {
		t.Fatalf("registry add s1: %v", err)
	}
	r.TrackSession("s1", "stdio", nil, nil)

	doc, err := json.Marshal(r.BuildStatusSnapshot(StatusMeta{Listening: "127.0.0.1:20600", MaxClients: 0}))
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	for _, want := range []string{
		`"auth":"mlkem-1024+x25519"`,
		`"suite":"0x02"`,
		`"sig_alg":"ml-dsa-87+ed25519"`,
		`"kem_fingerprint":"` + namingKemFP + `"`,
		`"x25519_ephemeral":"` + evidenceX25519FP + `"`,
		`"server_identity_fingerprint":"` + namingServerFP + `"`,
		`"client_identity_fingerprint":"` + namingClientFP + `"`,
	} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("status document lacks %s:\n got: %s", want, doc)
		}
	}

	var log bytes.Buffer
	r2 := &DaemonRunner{
		Log:      NewLockedWriter(&log),
		Registry: daemon.NewRegistry(0),
		Conns:    make(map[string]io.Closer),
		Policy:   "aesgcm",
	}
	sess := &auth.Session{
		ClientID:                  "alice",
		Method:                    "mlkem-1024+x25519",
		ServerKeyFingerprint:      namingKemFP,
		X25519Ephemeral:           evidenceX25519FP,
		ServerIdentityFingerprint: namingServerFP,
		ClientIdentityFingerprint: namingClientFP,
		Suite:                     "0x02",
		SigAlg:                    "ml-dsa-87+ed25519",
		Pinned:                    true,
		HandshakeBytes:            42,
	}
	r2.publishActiveSession("s1", "1.2.3.4:5", sess, nil, nil)
	line := log.String()
	if !strings.Contains(line, "auth=mlkem-1024+x25519 ") {
		t.Errorf("startup line does not carry the hybrid method label: %q", line)
	}
	if !strings.Contains(line, "fingerprint="+namingKemFP+" ") {
		t.Errorf("startup line fingerprint= is not the ephemeral KEM fingerprint: %q", line)
	}
	for _, borrowed := range []string{evidenceX25519FP, namingServerFP, namingClientFP} {
		if strings.Contains(line, borrowed) {
			t.Errorf("startup line borrows a value that belongs to another field: %q", line)
		}
	}

	profile := ComplianceProfile(hybridObservation(true))
	if !strings.Contains(profile, "local x25519_ephemeral "+evidenceX25519FP) {
		t.Errorf("profile does not cite its own x25519_ephemeral value: %q", profile)
	}
	for _, borrowed := range []string{namingKemFP, namingServerFP, namingClientFP} {
		if strings.Contains(profile, borrowed) {
			t.Errorf("profile borrows a fingerprint it never observed: %q", profile)
		}
	}
}
