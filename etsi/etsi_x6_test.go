package etsi

import (
	"strings"
	"testing"
)

// TestX6HTTPSRequiresPinnedCA pins the three-state CA policy (L2-5): an
// https endpoint either pins its CA (CAFile) or opts into the operating
// system trust store explicitly (SystemRoots). Before this, an empty CAFile
// silently meant system roots, so an on-path attacker holding any system-CA
// certificate for the KME hostname could serve key material while the
// documentation said the CA file pins the KME.
func TestX6HTTPSRequiresPinnedCA(t *testing.T) {
	dir := t.TempDir()
	mat := writeTestMaterial(t, dir)
	const refusal = "etsi: an https base url requires CAFile to pin the KME certificate authority; " +
		"set SystemRoots to trust the operating system trust store"

	t.Run("https without CAFile or SystemRoots is refused", func(t *testing.T) {
		_, err := New(Config{
			BaseURL:  "https://kme.invalid",
			PeerSAE:  testPeerSAE,
			CertFile: mat.clientCert,
			KeyFile:  mat.clientKey,
		})
		if err == nil || err.Error() != refusal {
			t.Fatalf("New without a pinned CA = %v, want exactly %q", err, refusal)
		}
	})

	t.Run("https with CAFile pins", func(t *testing.T) {
		if _, err := New(Config{
			BaseURL:  "https://kme.invalid",
			PeerSAE:  testPeerSAE,
			CAFile:   mat.caPath,
			CertFile: mat.clientCert,
			KeyFile:  mat.clientKey,
		}); err != nil {
			t.Fatalf("New with a pinned CA: %v", err)
		}
	})

	t.Run("https with the SystemRoots opt-in is allowed", func(t *testing.T) {
		if _, err := New(Config{
			BaseURL:     "https://kme.invalid",
			PeerSAE:     testPeerSAE,
			SystemRoots: true,
			CertFile:    mat.clientCert,
			KeyFile:     mat.clientKey,
		}); err != nil {
			t.Fatalf("New with the SystemRoots opt-in: %v", err)
		}
	})

	t.Run("a named CA file is still read even with the opt-in", func(t *testing.T) {
		_, err := New(Config{
			BaseURL:     "https://kme.invalid",
			PeerSAE:     testPeerSAE,
			CAFile:      dir + "/no-such-ca.pem",
			SystemRoots: true,
			CertFile:    mat.clientCert,
			KeyFile:     mat.clientKey,
		})
		if err == nil || !strings.Contains(err.Error(), "read ca file") {
			t.Errorf("New with SystemRoots and a missing CAFile = %v, want the CA read failure", err)
		}
	})

	t.Run("the mutual TLS pair requirement survives the CA gate", func(t *testing.T) {
		_, err := New(Config{
			BaseURL:     "https://kme.invalid",
			PeerSAE:     testPeerSAE,
			SystemRoots: true,
		})
		if err == nil || strings.Contains(err.Error(), "requires CAFile") {
			t.Errorf("https without a client pair under SystemRoots = %v, want the client-pair refusal", err)
		}
	})

	t.Run("cleartext http needs no CA (it needs its own opt-in)", func(t *testing.T) {
		if _, err := New(Config{
			BaseURL:      "http://kme.invalid",
			PeerSAE:      testPeerSAE,
			InsecureHTTP: true,
		}); err != nil {
			t.Fatalf("cleartext with InsecureHTTP: %v", err)
		}
	})
}
