package etsi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// TestLocalSAEComesFromTheClientCertificate is the W5c pin for the local
// identity: with no LocalSAE configured, the client takes it from the CN of the
// certificate it authenticates with, so the name in an evidence record is the
// name the KME actually saw.
func TestLocalSAEComesFromTheClientCertificate(t *testing.T) {
	dir := t.TempDir()
	mat := writeTestMaterial(t, dir)

	kme, err := New(Config{
		BaseURL:  "https://kme.invalid",
		PeerSAE:  testPeerSAE,
		CAFile:   mat.caPath,
		CertFile: mat.clientCert,
		KeyFile:  mat.clientKey,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got, want := kme.LocalSAE(), "local-sae-a"; got != want {
		t.Errorf("LocalSAE() = %q, want the client certificate cn %q", got, want)
	}
}

// TestLocalSAEConflictingWithTheCertificateCN pins the other half: an explicit
// ID that contradicts the certificate is a configuration mistake, it fails at
// construction, and the error names both values so the operator can see which
// one is wrong.
func TestLocalSAEConflictingWithTheCertificateCN(t *testing.T) {
	caPath, certPath, keyPath := writeIdentityMaterial(t, "sae-in-the-certificate")

	_, err := New(Config{
		BaseURL:  "https://kme.invalid",
		LocalSAE: "sae-in-the-config",
		PeerSAE:  testPeerSAE,
		CAFile:   caPath,
		CertFile: certPath,
		KeyFile:  keyPath,
	})
	if err == nil {
		t.Fatal("a local sae id that contradicts the client certificate was accepted")
	}
	for _, want := range []string{"sae-in-the-config", "sae-in-the-certificate"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to name %q", err, want)
		}
	}
}

// TestLocalSAEOfACertificateWithNoCommonName pins the one shape that leaves
// this side with no name at all: a certificate whose subject carries no CN and
// no configured ID. It fails at construction rather than recording an empty
// identity, and an explicit ID still works, because that is the only name left.
func TestLocalSAEOfACertificateWithNoCommonName(t *testing.T) {
	caPath, certPath, keyPath := writeIdentityMaterial(t, "")

	_, err := New(Config{
		BaseURL:  "https://kme.invalid",
		PeerSAE:  testPeerSAE,
		CAFile:   caPath,
		CertFile: certPath,
		KeyFile:  keyPath,
	})
	if err == nil {
		t.Fatal("a client with no name at all was accepted")
	}
	if !strings.Contains(err.Error(), "common name") {
		t.Errorf("err = %q, want it to say the certificate carries no common name", err)
	}

	kme, err := New(Config{
		BaseURL:  "https://kme.invalid",
		LocalSAE: "configured-only",
		PeerSAE:  testPeerSAE,
		CAFile:   caPath,
		CertFile: certPath,
		KeyFile:  keyPath,
	})
	if err != nil {
		t.Fatalf("a certificate with no cn and an explicit id: %v", err)
	}
	if got := kme.LocalSAE(); got != "configured-only" {
		t.Errorf("LocalSAE() = %q, want the configured id", got)
	}
}

// TestLocalSAEWithoutACertificateStaysAsGiven covers the lab route: on the
// cleartext transport there is no certificate to derive an identity from, so
// the configured ID is used exactly as the caller wrote it.
func TestLocalSAEWithoutACertificateStaysAsGiven(t *testing.T) {
	kme, err := New(Config{
		BaseURL:      "http://kme.invalid",
		LocalSAE:     "Lab-SAE-A",
		PeerSAE:      testPeerSAE,
		InsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := kme.LocalSAE(); got != "Lab-SAE-A" {
		t.Errorf("LocalSAE() = %q, want the configured id as given", got)
	}
}

// TestRequestCanonicalsTheAssignedKeyID pins that the ID the caller gets back —
// and therefore the ID that lands in a seed and an evidence record — is the
// canonical spelling, whatever case the KME answered in.
func TestRequestCanonicalsTheAssignedKeyID(t *testing.T) {
	material := bytes.Repeat([]byte{0x11}, KeyLen)
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		writeKeys(w, []testKeyEntry{{
			KeyID: strings.ToUpper(testKeyID),
			Key:   base64.StdEncoding.EncodeToString(material),
		}})
	})

	_, keyID, err := kme.RequestKey(context.Background())
	if err != nil {
		t.Fatalf("RequestKey: %v", err)
	}
	if keyID != testKeyID {
		t.Errorf("key id = %q, want the canonical %q", keyID, testKeyID)
	}
}

// TestFetchAcceptsAnyCaseOfTheUUIDItAskedFor pins the fetch comparison: a KME
// that answers in the other case is answering about the same key, because RFC
// 9562 makes the hex fields of a UUID case-insensitive.
func TestFetchAcceptsAnyCaseOfTheUUIDItAskedFor(t *testing.T) {
	material := bytes.Repeat([]byte{0x22}, KeyLen)
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		writeKeys(w, []testKeyEntry{{
			KeyID: testKeyID,
			Key:   base64.StdEncoding.EncodeToString(material),
		}})
	})

	got, err := kme.FetchKey(context.Background(), strings.ToUpper(testKeyID))
	if err != nil {
		t.Fatalf("FetchKey with an upper-case key id: %v", err)
	}
	if !bytes.Equal(got, material) {
		t.Errorf("material = %x, want %x", got, material)
	}
}

// TestCanonicalKeyID pins the rule the identity discipline rests on: a
// UUID-shaped ID is lowercased, anything else is opaque and keeps its case, so
// the two spellings of an opaque ID stay two different IDs.
func TestCanonicalKeyID(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: testKeyID, want: testKeyID},
		{in: strings.ToUpper(testKeyID), want: testKeyID},
		{in: "6F1C2F3E-4a5b-4C6D-8e9f-0A1B2c3d4E5f", want: testKeyID},
		{in: "Key-From-Vendor-A", want: "Key-From-Vendor-A"},
		{in: "key-from-vendor-a", want: "key-from-vendor-a"},
		{in: "6f1c2f3e-4a5b-4c6d-8e9f-0a1b2c3d4e5", want: "6f1c2f3e-4a5b-4c6d-8e9f-0a1b2c3d4e5"},
		{in: "", want: ""},
	}
	for _, tc := range cases {
		if got := canonicalKeyID(tc.in); got != tc.want {
			t.Errorf("canonicalKeyID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// writeIdentityMaterial writes a CA plus one client key pair whose CN is cn,
// and returns the three paths. A test needs this shape — a certificate with a
// name of its own — to pin what the local SAE identity is derived from.
func writeIdentityMaterial(t *testing.T, cn string) (caPath, certPath, keyPath string) {
	t.Helper()
	dir := t.TempDir()
	caKey, ca, caDER := newTestCA(t)
	caPath = filepath.Join(dir, "ca.pem")
	writePEM(t, caPath, "CERTIFICATE", caDER)
	certPath, keyPath = newTestLeaf(t, dir, "client", ca, caKey, cn, x509.ExtKeyUsageClientAuth, false)
	return caPath, certPath, keyPath
}
