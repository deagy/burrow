package seedlayer

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// testComplianceProfile is an observation-based compliance profile string of
// the shape the runner produces (internal/runner.ComplianceProfile). The
// record round-trip tests below use it as an arbitrary field value: the seed
// layer carries the string without interpreting it, and the JSON field name
// and record shape are what these tests pin.
const testComplianceProfile = "CNSA 2.0 key-establishment/symmetric (partial: HMAC-SHA256 tunnel-key expansion and ML-DSA-87/Ed25519 hybrid signatures outside the CNSA 2.0 claim; observed: operation tunnel-session, negotiated suite 0x01 (ML-KEM-1024), cipher policy aesgcm, peer identity verified against configured ring, client asserted a full-bundle pin, seed input ML-KEM-1024 handshake secret, HKDF-SHA-384 session-seed derivation, HMAC-SHA256 tunnel-key expansion, FIPS 140-3 module not enforced)"

// testSuiteString is a suite-string value of the shape the runner's suite
// builder produces (internal/runner.SuiteString). Like the compliance profile,
// the seed layer carries the string without interpreting it; these tests pin
// the field name and record shape, not the builder's prose.
const testSuiteString = "github.com/deagy/burrow v0.0.0-test identity ml-dsa-87+ed25519 suite 0x01 (ML-KEM-1024) Go go1.27.5"

// TestNormalizeSeed pins the seed-length rule: material shorter than 32 bytes
// is rejected, longer material is normalized down to 32 bytes, and the
// normalization is deterministic.
func TestNormalizeSeed(t *testing.T) {
	if _, err := NormalizeSeed(nil, HashSHA384); err == nil {
		t.Error("expected an error for empty material")
	}
	if _, err := NormalizeSeed([]byte{}, HashSHA384); err == nil {
		t.Error("expected an error for empty material")
	}
	if _, err := NormalizeSeed(make([]byte, 16), HashSHA384); err == nil {
		t.Error("expected an error for 16-byte material")
	}
	if _, err := NormalizeSeed(make([]byte, 31), HashSHA512); err == nil {
		t.Error("expected an error for 31-byte material")
	}
	if _, err := NormalizeSeed(make([]byte, SeedLen), HashSHA384); err != nil {
		t.Errorf("32-byte material must be accepted: %v", err)
	}

	out, err := NormalizeSeed(bytes.Repeat([]byte{0x7F}, 64), HashSHA384)
	if err != nil {
		t.Fatalf("NormalizeSeed: %v", err)
	}
	if len(out) != SeedLen {
		t.Errorf("normalized length = %d, want %d", len(out), SeedLen)
	}

	again, err := NormalizeSeed(bytes.Repeat([]byte{0x7F}, 64), HashSHA384)
	if err != nil {
		t.Fatalf("NormalizeSeed: %v", err)
	}
	if !bytes.Equal(out, again) {
		t.Error("normalization must be deterministic")
	}

	other, err := NormalizeSeed(bytes.Repeat([]byte{0x7F}, 64), HashSHA512)
	if err != nil {
		t.Fatalf("NormalizeSeed: %v", err)
	}
	if bytes.Equal(out, other) {
		t.Error("sha384 and sha512 must derive different seeds")
	}
}

// TestZeroize pins that zeroizing a seed clears the material and marks the
// seed consumed, and that it is safe to call twice or on a nil seed.
func TestZeroize(t *testing.T) {
	seed := &Seed{
		Bytes:  bytes.Repeat([]byte{0xAB}, SeedLen),
		KeyID:  "key-1",
		Method: MethodQKD,
	}
	Zeroize(seed)
	if !seed.Consumed {
		t.Error("Zeroize must mark the seed consumed")
	}
	if len(seed.Bytes) != 0 {
		t.Error("Zeroize must clear the seed bytes")
	}
	Zeroize(seed)
	Zeroize(nil)
}

// TestRecordFields pins the evidence record: the exact JSON keys, and the
// values that were put in.
func TestRecordFields(t *testing.T) {
	timestamp := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	rec := Record{
		Source:            "qkd",
		Method:            string(MethodQKD),
		KeyID:             "key-1",
		KeySourceID:       "sae-1",
		SessionID:         "session-1",
		KeyFingerprint:    "fingerprint-1",
		Consumed:          true,
		FallbackUsed:      false,
		ComplianceProfile: testComplianceProfile,
		Timestamp:         timestamp,
		IdentityLifecycle: &IdentityLifecycle{
			ClientID:    "client-1",
			Selector:    "0123456789abcdef",
			Fingerprint: "sha384:fingerprint-1",
			NotBefore:   "unbounded",
			NotAfter:    "2027-01-01T00:00:00Z",
			Revoked:     false,
			State:       "active",
			EnforceMode: "load",
			DaemonClock: "2026-11-16T12:00:00Z",
			PinAsserted: true,
		},
		SuiteString: testSuiteString,
	}

	var buf bytes.Buffer
	if err := WriteRecord(&buf, rec); err != nil {
		t.Fatalf("WriteRecord: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal record: %v", err)
	}
	want := []string{
		"source",
		"method",
		"key_id",
		"key_source_id",
		"session_id",
		"key_fingerprint",
		"consumed",
		"fallback_used",
		"compliance_profile",
		"timestamp",
		"identity_lifecycle",
		"suite_string",
	}
	if len(got) != len(want) {
		t.Fatalf("record has %d fields (%v), want %d", len(got), got, len(want))
	}
	for _, key := range want {
		if _, ok := got[key]; !ok {
			t.Errorf("record is missing the %q field", key)
		}
	}
	if got["source"] != "qkd" {
		t.Errorf("source = %v, want %q", got["source"], "qkd")
	}
	if got["method"] != string(MethodQKD) {
		t.Errorf("method = %v, want %q", got["method"], MethodQKD)
	}
	if got["key_id"] != "key-1" {
		t.Errorf("key_id = %v, want %q", got["key_id"], "key-1")
	}
	if got["key_source_id"] != "sae-1" {
		t.Errorf("key_source_id = %v, want %q", got["key_source_id"], "sae-1")
	}
	if got["session_id"] != "session-1" {
		t.Errorf("session_id = %v, want %q", got["session_id"], "session-1")
	}
	if got["key_fingerprint"] != "fingerprint-1" {
		t.Errorf("key_fingerprint = %v, want %q", got["key_fingerprint"], "fingerprint-1")
	}
	if got["consumed"] != true {
		t.Errorf("consumed = %v, want true", got["consumed"])
	}
	if got["fallback_used"] != false {
		t.Errorf("fallback_used = %v, want false", got["fallback_used"])
	}
	if got["compliance_profile"] != testComplianceProfile {
		t.Errorf("compliance_profile = %v, want %q", got["compliance_profile"], testComplianceProfile)
	}
	if got["timestamp"] != timestamp.Format(time.RFC3339Nano) {
		t.Errorf("timestamp = %v, want %v", got["timestamp"], timestamp.Format(time.RFC3339Nano))
	}
	block, ok := got["identity_lifecycle"].(map[string]any)
	if !ok {
		t.Fatalf("identity_lifecycle is not an object: %v", got["identity_lifecycle"])
	}
	wantBlock := []string{"client_id", "selector", "fingerprint", "not_before", "not_after", "revoked", "state", "enforce_mode", "daemon_clock", "pin_asserted"}
	if len(block) != len(wantBlock) {
		t.Fatalf("identity_lifecycle has %d fields (%v), want %d", len(block), block, len(wantBlock))
	}
	if block["client_id"] != "client-1" || block["selector"] != "0123456789abcdef" || block["fingerprint"] != "sha384:fingerprint-1" {
		t.Errorf("identity_lifecycle identity naming = %v", block)
	}
	if block["not_before"] != "unbounded" || block["not_after"] != "2027-01-01T00:00:00Z" {
		t.Errorf("identity_lifecycle validity window = %v, want the writer's unbounded/RFC3339 words", block)
	}
	if block["revoked"] != false || block["state"] != "active" || block["enforce_mode"] != "load" || block["pin_asserted"] != true {
		t.Errorf("identity_lifecycle state fields = %v", block)
	}
	if block["daemon_clock"] != "2026-11-16T12:00:00Z" {
		t.Errorf("identity_lifecycle daemon_clock = %v, want the deciding clock the verdicts were taken at", block["daemon_clock"])
	}
	if got["suite_string"] != testSuiteString {
		t.Errorf("suite_string = %v, want %q", got["suite_string"], testSuiteString)
	}
	// The identity-lifecycle block carries no seed material either: the
	// fixture's fingerprint value must be the only hex-like string, and no
	// field may be named like seed bytes.
	for key := range block {
		if strings.Contains(key, "seed") || strings.Contains(key, "key_bytes") {
			t.Errorf("identity_lifecycle carries a seed-material field %q", key)
		}
	}
}

// TestRecordNoSeed pins that the evidence record carries no seed material:
// neither the bytes nor their hex form reach the output.
func TestRecordNoSeed(t *testing.T) {
	material := bytes.Repeat([]byte{0xDE, 0xAD, 0xBE, 0xEF}, 8)
	kme := &mockKME{material: material}
	seed, err := NewSession().QKDSeed(context.Background(), QKDConfig{
		KeyID: "record-key-1",
		SAEID: "sae-record-1",
	}, kme)
	if err != nil {
		t.Fatalf("QKDSeed: %v", err)
	}

	rec := Record{
		Source:            "qkd",
		Method:            string(seed.Method),
		KeyID:             seed.KeyID,
		KeySourceID:       seed.KeySourceID,
		SessionID:         "session-1",
		KeyFingerprint:    seed.Fingerprint,
		Consumed:          seed.Consumed,
		FallbackUsed:      false,
		ComplianceProfile: testComplianceProfile,
		Timestamp:         time.Now().UTC(),
	}

	var buf bytes.Buffer
	if err := WriteRecord(&buf, rec); err != nil {
		t.Fatalf("WriteRecord: %v", err)
	}
	out := buf.String()

	if hexMaterial := hex.EncodeToString(material); strings.Contains(out, hexMaterial) {
		t.Error("the record must not contain the seed hex")
	}
	if strings.Contains(out, "deadbeef") {
		t.Error("the record must not contain the seed bytes")
	}

	recordType := reflect.TypeOf(rec)
	for i := 0; i < recordType.NumField(); i++ {
		switch recordType.Field(i).Type.Kind() {
		case reflect.Slice, reflect.Array:
			t.Errorf("record field %q is a %s and could carry seed material", recordType.Field(i).Name, recordType.Field(i).Type.Kind())
		}
	}
}

// TestRecordClientID pins that a session record encodes its client ID and still
// carries no seed field.
func TestRecordClientID(t *testing.T) {
	rec := Record{
		Source:            "session",
		Method:            "mlkem-1024",
		SessionID:         "session-1",
		ClientID:          "alice",
		KeyFingerprint:    "fingerprint-1",
		Consumed:          true,
		FallbackUsed:      false,
		ComplianceProfile: testComplianceProfile,
		Timestamp:         time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC),
	}

	var buf bytes.Buffer
	if err := WriteRecord(&buf, rec); err != nil {
		t.Fatalf("WriteRecord: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal record: %v", err)
	}
	if got["client_id"] != "alice" {
		t.Errorf("client_id = %v, want %q", got["client_id"], "alice")
	}
	if _, ok := got["seed"]; ok {
		t.Error("the record must not carry a seed field")
	}
	if _, ok := got["seed_bytes"]; ok {
		t.Error("the record must not carry a seed_bytes field")
	}
	// The compliance profile prose names the operation's seed inputs by
	// design, so the no-seed guard checks record JSON keys rather than
	// substrings; the seed material itself is guarded by TestRecordNoSeed.
	for key := range got {
		if strings.Contains(key, "seed") {
			t.Errorf("record field %q could carry seed material", key)
		}
	}
}
