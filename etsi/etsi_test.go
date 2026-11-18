package etsi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// testKeyID is the UUID a mock KME assigns to a key.
	testKeyID = "6f1c2f3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f"
	// testPeerSAE is the peer SAE ID that names the URL path.
	testPeerSAE = "peer-sae-b"
)

// The client satisfies the seed layer's two narrow contracts structurally.
// The seed layer does not import this package, so the contracts are restated
// here and checked at compile time.
type fetcherContract interface {
	FetchKey(ctx context.Context, keyID string) ([]byte, error)
}

type requesterContract interface {
	RequestKey(ctx context.Context) ([]byte, string, error)
}

var (
	_ fetcherContract   = (*KME)(nil)
	_ requesterContract = (*KME)(nil)
)

// testKeyEntry is one key in an ETSI GS QKD 014 key response.
type testKeyEntry struct {
	KeyID string `json:"key_ID"`
	Key   string `json:"key"`
}

// testKeyResponse is the ETSI GS QKD 014 key response shape.
type testKeyResponse struct {
	Keys []testKeyEntry `json:"keys"`
}

// testRequestBody is the ETSI GS QKD 014 key request shape.
type testRequestBody struct {
	Number int `json:"number"`
	Size   int `json:"size"`
}

// recorder captures what a mock KME was asked for.
type recorder struct {
	mu     sync.Mutex
	calls  int
	method string
	path   string
	query  url.Values
	body   testRequestBody
}

// record stores the request the mock KME received.
func (r *recorder) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.method = req.Method
	r.path = req.URL.Path
	r.query = req.URL.Query()
	_ = json.NewDecoder(req.Body).Decode(&r.body)
}

// snapshot returns the recorded request.
func (r *recorder) snapshot() (calls int, method, path string, query url.Values, body testRequestBody) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls, r.method, r.path, r.query, r.body
}

// writeKeys writes a KME key response.
func writeKeys(w http.ResponseWriter, entries []testKeyEntry) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(testKeyResponse{Keys: entries})
}

// newMockKME starts a mock KME and returns a client wired to it. The mock is
// plain http, so the client is built with the cleartext opt-in (U10).
func newMockKME(t *testing.T, handler http.HandlerFunc) *KME {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	kme, err := New(Config{
		BaseURL:      srv.URL,
		LocalSAE:     "local-sae-a",
		PeerSAE:      testPeerSAE,
		InsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return kme
}

// TestETSIRequest pins the master path: the client posts one 256-bit key
// request to the standard enc_keys route and gets the material and the
// KME-assigned key ID back.
func TestETSIRequest(t *testing.T) {
	material := bytes.Repeat([]byte{0x5A}, KeyLen)
	rec := &recorder{}
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		writeKeys(w, []testKeyEntry{{
			KeyID: testKeyID,
			Key:   base64.StdEncoding.EncodeToString(material),
		}})
	})

	got, keyID, err := kme.RequestKey(context.Background())
	if err != nil {
		t.Fatalf("RequestKey: %v", err)
	}
	if keyID != testKeyID {
		t.Errorf("key id = %q, want %q", keyID, testKeyID)
	}
	if !bytes.Equal(got, material) {
		t.Errorf("material = %x, want %x", got, material)
	}

	calls, method, path, _, body := rec.snapshot()
	if calls != 1 {
		t.Errorf("kme called %d times, want 1", calls)
	}
	if method != http.MethodPost {
		t.Errorf("method = %q, want %q", method, http.MethodPost)
	}
	if want := "/api/v1/keys/" + testPeerSAE + "/enc_keys"; path != want {
		t.Errorf("path = %q, want %q", path, want)
	}
	if body.Number != 1 {
		t.Errorf("number = %d, want 1", body.Number)
	}
	if body.Size != KeySize {
		t.Errorf("size = %d, want %d", body.Size, KeySize)
	}
}

// TestETSIFetch pins the slave path: the client gets the key by ID from the
// standard dec_keys route and the material round-trips.
func TestETSIFetch(t *testing.T) {
	material := bytes.Repeat([]byte{0x3C}, KeyLen)
	rec := &recorder{}
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if got := r.URL.Query().Get("key_ID"); got != testKeyID {
			t.Errorf("key_ID query = %q, want %q", got, testKeyID)
		}
		writeKeys(w, []testKeyEntry{{
			KeyID: testKeyID,
			Key:   base64.StdEncoding.EncodeToString(material),
		}})
	})

	got, err := kme.FetchKey(context.Background(), testKeyID)
	if err != nil {
		t.Fatalf("FetchKey: %v", err)
	}
	if !bytes.Equal(got, material) {
		t.Errorf("material = %x, want %x", got, material)
	}

	calls, method, path, query, _ := rec.snapshot()
	if calls != 1 {
		t.Errorf("kme called %d times, want 1", calls)
	}
	if method != http.MethodGet {
		t.Errorf("method = %q, want %q", method, http.MethodGet)
	}
	if want := "/api/v1/keys/" + testPeerSAE + "/dec_keys"; path != want {
		t.Errorf("path = %q, want %q", path, want)
	}
	if got := query.Get("key_ID"); got != testKeyID {
		t.Errorf("key_ID query = %q, want %q", got, testKeyID)
	}
}

// TestETSIFetchEmptyKeyID pins that an empty key ID is rejected before the
// KME is contacted.
func TestETSIFetchEmptyKeyID(t *testing.T) {
	rec := &recorder{}
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		writeKeys(w, nil)
	})

	material, err := kme.FetchKey(context.Background(), "")
	if err == nil {
		t.Fatal("expected an error for an empty key id")
	}
	if material != nil {
		t.Errorf("expected no material, got %x", material)
	}
	if calls, _, _, _, _ := rec.snapshot(); calls != 0 {
		t.Errorf("kme called %d times, want 0: an empty key id must be rejected before the kme is contacted", calls)
	}
}

// TestETSIValidation pins the fail-closed rules: a wrong key length, a
// multi-key response, a key ID that is not a UUID, unreadable material, and a
// status other than 200 all fail without handing out material.
func TestETSIValidation(t *testing.T) {
	short := bytes.Repeat([]byte{0x01}, KeyLen-1)
	long := bytes.Repeat([]byte{0x02}, KeyLen+1)
	good := bytes.Repeat([]byte{0x03}, KeyLen)
	enc := base64.StdEncoding.EncodeToString

	cases := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "short key",
			handler: func(w http.ResponseWriter, r *http.Request) {
				writeKeys(w, []testKeyEntry{{KeyID: testKeyID, Key: enc(short)}})
			},
		},
		{
			name: "long key",
			handler: func(w http.ResponseWriter, r *http.Request) {
				writeKeys(w, []testKeyEntry{{KeyID: testKeyID, Key: enc(long)}})
			},
		},
		{
			name: "two keys",
			handler: func(w http.ResponseWriter, r *http.Request) {
				writeKeys(w, []testKeyEntry{
					{KeyID: testKeyID, Key: enc(good)},
					{KeyID: testKeyID, Key: enc(good)},
				})
			},
		},
		{
			name: "no keys",
			handler: func(w http.ResponseWriter, r *http.Request) {
				writeKeys(w, nil)
			},
		},
		{
			name: "non uuid key id",
			handler: func(w http.ResponseWriter, r *http.Request) {
				writeKeys(w, []testKeyEntry{{KeyID: "not-a-uuid", Key: enc(good)}})
			},
		},
		{
			name: "invalid base64",
			handler: func(w http.ResponseWriter, r *http.Request) {
				writeKeys(w, []testKeyEntry{{KeyID: testKeyID, Key: "not base64!!"}})
			},
		},
		{
			name: "not found",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			},
		},
		{
			name: "server error",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
		},
		{
			name: "malformed json",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte("{not json"))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kme := newMockKME(t, tc.handler)

			material, keyID, err := kme.RequestKey(context.Background())
			if err == nil {
				t.Fatalf("expected an error, got material %x and key id %q", material, keyID)
			}
			if material != nil {
				t.Errorf("a failed request must return no material, got %x", material)
			}
			if keyID != "" {
				t.Errorf("a failed request must return no key id, got %q", keyID)
			}
			for _, secret := range []string{enc(good), enc(short), enc(long)} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error must not carry key material: %v", err)
				}
			}
		})
	}
}

// TestETSIFetchMismatchedKeyID pins that the fetched key must be the key that
// was asked for.
func TestETSIFetchMismatchedKeyID(t *testing.T) {
	material := bytes.Repeat([]byte{0x4D}, KeyLen)
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		writeKeys(w, []testKeyEntry{{
			KeyID: testKeyID,
			Key:   base64.StdEncoding.EncodeToString(material),
		}})
	})

	got, err := kme.FetchKey(context.Background(), "11111111-2222-3333-4444-555555555555")
	if err == nil {
		t.Fatal("expected an error when the kme answers with another key id")
	}
	if got != nil {
		t.Errorf("expected no material, got %x", got)
	}
}

// TestETSITLSConfig pins that the TLS material is loaded up front: a broken
// CA, a missing certificate, a missing key, and an https URL without a client
// pair all fail before any request, while a plain http URL builds without TLS
// material.
func TestETSITLSConfig(t *testing.T) {
	dir := t.TempDir()
	mat := writeTestMaterial(t, dir)

	emptyCA := filepath.Join(dir, "empty-ca.pem")
	if err := os.WriteFile(emptyCA, pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: []byte("not a certificate"),
	}), 0o600); err != nil {
		t.Fatalf("write empty ca file: %v", err)
	}

	t.Run("bad ca file", func(t *testing.T) {
		_, err := New(Config{
			BaseURL:  "https://kme.invalid",
			PeerSAE:  testPeerSAE,
			CAFile:   filepath.Join(dir, "missing-ca.pem"),
			CertFile: mat.clientCert,
			KeyFile:  mat.clientKey,
		})
		if err == nil {
			t.Fatal("expected an error for a missing ca file")
		}
	})

	t.Run("ca file without certificates", func(t *testing.T) {
		_, err := New(Config{
			BaseURL:  "https://kme.invalid",
			PeerSAE:  testPeerSAE,
			CAFile:   emptyCA,
			CertFile: mat.clientCert,
			KeyFile:  mat.clientKey,
		})
		if err == nil {
			t.Fatal("expected an error for a ca file that holds no certificates")
		}
	})

	t.Run("missing cert file", func(t *testing.T) {
		_, err := New(Config{
			BaseURL:  "https://kme.invalid",
			PeerSAE:  testPeerSAE,
			CAFile:   mat.caPath,
			CertFile: filepath.Join(dir, "missing-client.crt"),
			KeyFile:  mat.clientKey,
		})
		if err == nil {
			t.Fatal("expected an error for a missing client certificate")
		}
	})

	t.Run("missing key file", func(t *testing.T) {
		_, err := New(Config{
			BaseURL:  "https://kme.invalid",
			PeerSAE:  testPeerSAE,
			CAFile:   mat.caPath,
			CertFile: mat.clientCert,
			KeyFile:  filepath.Join(dir, "missing-client.key"),
		})
		if err == nil {
			t.Fatal("expected an error for a missing client key")
		}
	})

	t.Run("https without client pair", func(t *testing.T) {
		_, err := New(Config{
			BaseURL: "https://kme.invalid",
			PeerSAE: testPeerSAE,
			CAFile:  mat.caPath,
		})
		if err == nil {
			t.Fatal("expected an error for an https url without a client key pair")
		}
	})

	t.Run("http without tls material", func(t *testing.T) {
		// Cleartext needs the explicit InsecureHTTP opt-in (U10); with it,
		// the client builds with no TLS material at all.
		kme, err := New(Config{
			BaseURL:      "http://kme.invalid",
			PeerSAE:      testPeerSAE,
			InsecureHTTP: true,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if kme == nil {
			t.Fatal("New returned no client")
		}
	})

	t.Run("http without the insecure flag", func(t *testing.T) {
		if _, err := New(Config{BaseURL: "http://kme.invalid", PeerSAE: testPeerSAE}); err == nil {
			t.Fatal("expected an error for a cleartext url without InsecureHTTP")
		}
	})

	t.Run("bad scheme", func(t *testing.T) {
		if _, err := New(Config{BaseURL: "ftp://kme.invalid", PeerSAE: testPeerSAE}); err == nil {
			t.Fatal("expected an error for a scheme that is not http or https")
		}
	})

	t.Run("empty base url", func(t *testing.T) {
		if _, err := New(Config{PeerSAE: testPeerSAE}); err == nil {
			t.Fatal("expected an error for an empty base url")
		}
	})

	t.Run("empty peer sae", func(t *testing.T) {
		if _, err := New(Config{BaseURL: "http://kme.invalid"}); err == nil {
			t.Fatal("expected an error for an empty peer sae id")
		}
	})
}

// TestETSIMTLS pins the happy path of mutual TLS: a KME that demands a
// client certificate signed by the pinned CA answers a key request.
func TestETSIMTLS(t *testing.T) {
	dir := t.TempDir()
	mat := writeTestMaterial(t, dir)

	material := bytes.Repeat([]byte{0x7E}, KeyLen)
	pool := x509.NewCertPool()
	pool.AddCert(mat.ca)

	serverPair, err := tls.LoadX509KeyPair(mat.serverCert, mat.serverKey)
	if err != nil {
		t.Fatalf("load server key pair: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeKeys(w, []testKeyEntry{{
			KeyID: testKeyID,
			Key:   base64.StdEncoding.EncodeToString(material),
		}})
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverPair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	srv.StartTLS()
	defer srv.Close()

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
		t.Fatalf("RequestKey: %v", err)
	}
	if keyID != testKeyID {
		t.Errorf("key id = %q, want %q", keyID, testKeyID)
	}
	if !bytes.Equal(got, material) {
		t.Errorf("material = %x, want %x", got, material)
	}
}

// testMaterial is the TLS material a test builds: a CA, a server key pair,
// and a client key pair.
type testMaterial struct {
	ca         *x509.Certificate
	caPath     string
	serverCert string
	serverKey  string
	clientCert string
	clientKey  string
}

// writeTestMaterial writes a CA, a server key pair, and a client key pair
// into dir and returns their paths.
func writeTestMaterial(t *testing.T, dir string) testMaterial {
	t.Helper()
	caKey, ca, caDER := newTestCA(t)
	caPath := filepath.Join(dir, "ca.pem")
	writePEM(t, caPath, "CERTIFICATE", caDER)

	serverCert, serverKey := newTestLeaf(t, dir, "server", ca, caKey, "kme.local", x509.ExtKeyUsageServerAuth, true)
	clientCert, clientKey := newTestLeaf(t, dir, "client", ca, caKey, "local-sae-a", x509.ExtKeyUsageClientAuth, false)

	return testMaterial{
		ca:         ca,
		caPath:     caPath,
		serverCert: serverCert,
		serverKey:  serverKey,
		clientCert: clientCert,
		clientKey:  clientKey,
	}
}

// newTestCA generates a self-signed CA certificate.
func newTestCA(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "burrow test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create ca certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse ca certificate: %v", err)
	}
	return key, cert, der
}

// newTestLeaf generates a leaf certificate signed by the CA.
func newTestLeaf(t *testing.T, dir, name string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, usage x509.ExtKeyUsage, server bool) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate %s key: %v", name, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	if server {
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create %s certificate: %v", name, err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal %s key: %v", name, err)
	}
	certPath = filepath.Join(dir, name+".crt")
	keyPath = filepath.Join(dir, name+".key")
	writePEM(t, certPath, "CERTIFICATE", der)
	writePEM(t, keyPath, "EC PRIVATE KEY", keyDER)
	return certPath, keyPath
}

// writePEM writes one PEM block to path.
func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	block := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if block == nil {
		t.Fatalf("encode %s", path)
	}
	if err := os.WriteFile(path, block, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
