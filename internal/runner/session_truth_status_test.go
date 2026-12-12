package runner

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/pkg/auth"
)

// Three deliberately different 96-character fingerprints: the ephemeral KEM
// key, the server identity bundle, and the client identity bundle must each
// land in their own named field, never sharing a value or a name.
var (
	namingKemFP    = strings.Repeat("a1", 48)
	namingServerFP = strings.Repeat("b2", 48)
	namingClientFP = strings.Repeat("c3", 48)
)

// TestStatusRowsNameTheThreeFingerprintsApart populates one Registry session
// with three distinct fingerprints plus suite, sig_alg, pinned and
// handshake_bytes, and asserts the status document carries each value in its
// own named field. A second session left at zero values must still emit every
// new key with its zero value — the additive block is always emitted, never
// missing, so consumers can rely on the key set alone.
func TestStatusRowsNameTheThreeFingerprintsApart(t *testing.T) {
	r := &DaemonRunner{
		Registry:  daemon.NewRegistry(0),
		Policy:    "aesgcm",
		StartedAt: time.Now(),
	}

	started := time.Now()
	if err := r.Registry.Add(&daemon.Session{
		ID:                        "s1",
		ClientID:                  "alice",
		RemoteAddr:                "127.0.0.1:5",
		Policy:                    "aesgcm",
		AuthMethod:                "mlkem-1024",
		StartedAt:                 started,
		State:                     daemon.StateActive,
		KemFingerprint:            namingKemFP,
		ServerIdentityFingerprint: namingServerFP,
		ClientIdentityFingerprint: namingClientFP,
		Suite:                     "0x01",
		SigAlg:                    "ml-dsa-87+ed25519",
		Pinned:                    true,
		HandshakeBytes:            42,
	}); err != nil {
		t.Fatalf("registry add s1: %v", err)
	}
	// A legacy-shaped row: no post-quantum fields populated at all.
	if err := r.Registry.Add(&daemon.Session{
		ID:         "s2",
		ClientID:   "bob",
		RemoteAddr: "127.0.0.1:6",
		Policy:     "aesgcm",
		AuthMethod: "mlkem-1024",
		StartedAt:  started.Add(time.Second),
		State:      daemon.StateActive,
	}); err != nil {
		t.Fatalf("registry add s2: %v", err)
	}
	r.TrackSession("s1", "stdio", nil, nil)
	r.TrackSession("s2", "stdio", nil, nil)

	snap := r.BuildStatusSnapshot(StatusMeta{Listening: "127.0.0.1:20600", MaxClients: 0})
	if len(snap.Sessions) != 2 {
		t.Fatalf("sessions = %d, want 2", len(snap.Sessions))
	}
	byID := map[string]StatusSession{}
	for _, s := range snap.Sessions {
		byID[s.ID] = s
	}

	s1 := byID["s1"]
	if s1.Suite != "0x01" {
		t.Errorf("s1 suite = %q, want \"0x01\"", s1.Suite)
	}
	if s1.SigAlg != "ml-dsa-87+ed25519" {
		t.Errorf("s1 sig_alg = %q, want \"ml-dsa-87+ed25519\"", s1.SigAlg)
	}
	if s1.KemFingerprint != namingKemFP {
		t.Errorf("s1 kem_fingerprint = %q, want the ephemeral KEM fingerprint", s1.KemFingerprint)
	}
	if s1.ServerIdentityFingerprint != namingServerFP {
		t.Errorf("s1 server_identity_fingerprint = %q, want the server identity fingerprint", s1.ServerIdentityFingerprint)
	}
	if s1.ClientIdentityFingerprint != namingClientFP {
		t.Errorf("s1 client_identity_fingerprint = %q, want the client identity fingerprint", s1.ClientIdentityFingerprint)
	}
	if !s1.Pinned {
		t.Error("s1 pinned = false, want true (the presentation-omission request was observed)")
	}
	if s1.HandshakeBytes != 42 {
		t.Errorf("s1 handshake_bytes = %d, want 42", s1.HandshakeBytes)
	}

	s2 := byID["s2"]
	if s2.Suite != "" || s2.SigAlg != "" || s2.KemFingerprint != "" ||
		s2.ServerIdentityFingerprint != "" || s2.ClientIdentityFingerprint != "" ||
		s2.Pinned || s2.HandshakeBytes != 0 {
		t.Errorf("s2 legacy row = %+v, want every new field at its zero value", s2)
	}

	// The wire document must carry the same values under the exact JSON names,
	// in the appended order, and the legacy row must emit every key with its
	// zero value rather than omitting it.
	doc, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	wantS1Block := `"suite":"0x01","sig_alg":"ml-dsa-87+ed25519","kem_fingerprint":"` + namingKemFP +
		`","server_identity_fingerprint":"` + namingServerFP + `","client_identity_fingerprint":"` + namingClientFP +
		`","pinned":true,"handshake_bytes":42`
	if !strings.Contains(string(doc), wantS1Block) {
		t.Errorf("document lacks the exact appended s1 block:\n got: %s\nwant substring: %s", doc, wantS1Block)
	}
	wantS2Block := `"suite":"","sig_alg":"","kem_fingerprint":"","server_identity_fingerprint":"",` +
		`"client_identity_fingerprint":"","pinned":false,"handshake_bytes":0`
	if !strings.Contains(string(doc), wantS2Block) {
		t.Errorf("document lacks the always-emitted zero-value block for the legacy row:\n got: %s\nwant substring: %s", doc, wantS2Block)
	}
}

// TestActiveSessionStartupLineReportsPinned drives publishActiveSession
// directly and pins the startup line byte-for-byte: the fingerprint= value
// stays the ephemeral KEM fingerprint, and the new pinned= truth lands after
// state=active.
func TestActiveSessionStartupLineReportsPinned(t *testing.T) {
	var log bytes.Buffer
	r := &DaemonRunner{
		Log:      NewLockedWriter(&log),
		Registry: daemon.NewRegistry(0),
		Conns:    make(map[string]io.Closer),
		Policy:   "aesgcm",
	}

	sess := &auth.Session{
		ClientID:                  "alice",
		Method:                    "mlkem-1024",
		ServerKeyFingerprint:      namingKemFP,
		ServerIdentityFingerprint: namingServerFP,
		ClientIdentityFingerprint: namingClientFP,
		Pinned:                    true,
	}
	r.publishActiveSession("s1", "1.2.3.4:5", sess, nil, nil)

	want := "session=s1 client=alice remote=1.2.3.4:5 policy=aesgcm auth=mlkem-1024 fingerprint=" +
		namingKemFP + " state=active pinned=true\n"
	if got := log.String(); got != want {
		t.Fatalf("startup line mismatch:\n got: %q\nwant: %q", got, want)
	}

	var log2 bytes.Buffer
	r2 := &DaemonRunner{Log: NewLockedWriter(&log2), Registry: daemon.NewRegistry(0), Conns: make(map[string]io.Closer), Policy: "aesgcm"}
	sess2 := &auth.Session{ClientID: "bob", Method: "mlkem-1024", ServerKeyFingerprint: namingKemFP, Pinned: false}
	r2.publishActiveSession("s2", "1.2.3.4:6", sess2, nil, nil)
	want2 := "session=s2 client=bob remote=1.2.3.4:6 policy=aesgcm auth=mlkem-1024 fingerprint=" +
		namingKemFP + " state=active pinned=false\n"
	if got := log2.String(); got != want2 {
		t.Fatalf("unpinned startup line mismatch:\n got: %q\nwant: %q", got, want2)
	}

	// The line's fingerprint= value is the ephemeral KEM fingerprint and not
	// any of the identity fingerprints.
	if strings.Contains(want2, namingServerFP) || strings.Contains(want2, namingClientFP) {
		t.Fatalf("startup line carried an identity fingerprint instead of the KEM fingerprint: %q", want2)
	}
}
