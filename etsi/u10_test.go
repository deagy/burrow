package etsi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestETSIInsecureHTTPGate pins the U10 build-time gate: an http:// base URL
// is refused unless InsecureHTTP says the cleartext key transport is meant,
// while https is unaffected.
func TestETSIInsecureHTTPGate(t *testing.T) {
	if _, err := New(Config{BaseURL: "http://kme.invalid", PeerSAE: testPeerSAE}); err == nil ||
		!strings.Contains(err.Error(), "cleartext") {
		t.Fatalf("New(http) error = %v, want a cleartext refusal", err)
	}
	if _, err := New(Config{BaseURL: "http://kme.invalid", PeerSAE: testPeerSAE, InsecureHTTP: true}); err != nil {
		t.Fatalf("New(http) with InsecureHTTP: %v", err)
	}
	dir := t.TempDir()
	mat := writeTestMaterial(t, dir)
	if _, err := New(Config{
		BaseURL:  "https://kme.invalid",
		PeerSAE:  testPeerSAE,
		CAFile:   mat.caPath,
		CertFile: mat.clientCert,
		KeyFile:  mat.clientKey,
	}); err != nil {
		t.Fatalf("New(https) must not need the flag: %v", err)
	}
}

// TestETSIRedirectPolicy pins the U10 redirect policy on the KME client: a
// redirect that lands on http:// is refused as a cleartext downgrade unless
// InsecureHTTP is set, and a redirect that stays on https:// is followed
// normally.
func TestETSIRedirectPolicy(t *testing.T) {
	dir := t.TempDir()
	mat := writeTestMaterial(t, dir)
	material := bytes.Repeat([]byte{0x8D}, KeyLen)
	pool := x509.NewCertPool()
	pool.AddCert(mat.ca)
	pair, err := tls.LoadX509KeyPair(mat.serverCert, mat.serverKey)
	if err != nil {
		t.Fatalf("load server key pair: %v", err)
	}
	answers := func(w http.ResponseWriter) {
		writeKeys(w, []testKeyEntry{{
			KeyID: testKeyID,
			Key:   base64.StdEncoding.EncodeToString(material),
		}})
	}

	// A cleartext KME that answers key requests over plain http.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		answers(w)
	}))
	t.Cleanup(plain.Close)

	// newTLS starts an https KME driven by handler.
	newTLS := func(t *testing.T, handler http.HandlerFunc) *httptest.Server {
		t.Helper()
		srv := httptest.NewUnstartedServer(handler)
		srv.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{pair},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pool,
		}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("https to http downgrade refused", func(t *testing.T) {
		srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
		})
		kme, err := New(Config{
			BaseURL:  srv.URL,
			LocalSAE: "local-sae-a",
			PeerSAE:  testPeerSAE,
			CAFile:   mat.caPath,
			CertFile: mat.clientCert,
			KeyFile:  mat.clientKey,
			Timeout:  5 * time.Second,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, _, err = kme.RequestKey(context.Background())
		if err == nil || !strings.Contains(err.Error(), "cleartext") {
			t.Fatalf("RequestKey error = %v, want the cleartext redirect refusal", err)
		}
	})

	t.Run("https to http allowed with the flag", func(t *testing.T) {
		srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
		})
		kme, err := New(Config{
			BaseURL:      srv.URL,
			LocalSAE:     "local-sae-a",
			PeerSAE:      testPeerSAE,
			CAFile:       mat.caPath,
			CertFile:     mat.clientCert,
			KeyFile:      mat.clientKey,
			Timeout:      5 * time.Second,
			InsecureHTTP: true,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		got, keyID, err := kme.RequestKey(context.Background())
		if err != nil {
			t.Fatalf("RequestKey with InsecureHTTP: %v", err)
		}
		if keyID != testKeyID || !bytes.Equal(got, material) {
			t.Fatalf("key = %q %x, want %q %x", keyID, got, testKeyID, material)
		}
	})

	t.Run("same-scheme redirect followed", func(t *testing.T) {
		var srvURL string
		srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("hop") == "1" {
				answers(w)
				return
			}
			http.Redirect(w, r, srvURL+r.URL.Path+"?hop=1", http.StatusFound)
		})
		srvURL = srv.URL
		kme, err := New(Config{
			BaseURL:  srv.URL,
			LocalSAE: "local-sae-a",
			PeerSAE:  testPeerSAE,
			CAFile:   mat.caPath,
			CertFile: mat.clientCert,
			KeyFile:  mat.clientKey,
			Timeout:  5 * time.Second,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		got, keyID, err := kme.RequestKey(context.Background())
		if err != nil {
			t.Fatalf("RequestKey across an https-to-https redirect: %v", err)
		}
		if keyID != testKeyID || !bytes.Equal(got, material) {
			t.Fatalf("key = %q %x, want %q %x", keyID, got, testKeyID, material)
		}
	})
}
