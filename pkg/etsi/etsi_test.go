package etsi

import (
	"bufio"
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
	"errors"
	"io"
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
// plain http, so the client is built with the cleartext opt-in.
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
		// Cleartext needs the explicit InsecureHTTP opt-in; with it,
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

// TestHTTPSRequiresPinnedCA pins the three-state CA policy: an
// https endpoint either pins its CA (CAFile) or opts into the operating
// system trust store explicitly (SystemRoots). Before this, an empty CAFile
// silently meant system roots, so an on-path attacker holding any system-CA
// certificate for the KME hostname could serve key material while the
// documentation said the CA file pins the KME.
func TestHTTPSRequiresPinnedCA(t *testing.T) {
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
}

// TestKMEErrorBodyContributesNoText pins that an error body contributes nothing
// to the error: the earlier behaviour spliced a capped, sanitised slice of the
// KME error body into the error; a hostile body can now contribute nothing at all.
//
// The body here is deliberately 500 bytes of printable text carrying a marker
// that must not appear anywhere in the error. A body that reaches the message
// would put KME-chosen words into a log line, the terminal, and the evidence
// record — the leak this closes.
func TestKMEErrorBodyContributesNoText(t *testing.T) {
	const marker = "SYNTHETIC-SECRET-MARKER"
	hostile := marker + " " + strings.Repeat("x", 500-len(marker)-1)
	if len(hostile) != 500 {
		t.Fatalf("test body is %d bytes, want 500", len(hostile))
	}
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, hostile)
	})

	_, _, err := kme.RequestKey(context.Background())
	if err == nil {
		t.Fatal("RequestKey accepted a 500 from the KME")
	}
	msg := err.Error()
	if want := "etsi: request key: qkd: KME 500 Internal Server Error"; msg != want {
		t.Fatalf("err = %q, want exactly %q", msg, want)
	}
	if strings.Contains(msg, marker) {
		t.Errorf("error quotes the kme body: %q", msg)
	}
	if strings.Contains(msg, "xxxx") {
		t.Errorf("error quotes the kme body: %q", msg)
	}
}

// TestKMEErrorBodyJSONFieldsContributeNoText covers the shape a real KME
// actually answers with: a JSON problem document whose free-text fields are
// KME-controlled, so they contribute nothing either. Only the numeric
// diagnostic code is recognized.
func TestKMEErrorBodyJSONFieldsContributeNoText(t *testing.T) {
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"responseCode":403,"responseDescription":"no key for you","diagnostic":"peer unknown"}`)
	})

	_, err := kme.FetchKey(context.Background(), testKeyID)
	if err == nil {
		t.Fatal("FetchKey accepted a 403 from the KME")
	}
	msg := err.Error()
	if want := "etsi: fetch key: qkd: KME 403 Forbidden: response code 403"; msg != want {
		t.Fatalf("err = %q, want %q", msg, want)
	}
}

// TestKMEErrorDiagnosticCodeIsStrict pins what counts as a recognized code: a
// JSON number in the HTTP status range. Anything else — a string, a number out
// of range, a body that does not parse as the recognized shape, or a body over
// the read cap — contributes no text.
func TestKMEErrorDiagnosticCodeIsStrict(t *testing.T) {
	cases := []struct {
		name string
		body string
		code int
		ok   bool
	}{
		{name: "number in range", body: `{"responseCode":404}`, code: 404, ok: true},
		{name: "other fields ignored", body: `{"responseDescription":"boom","responseCode":429,"diagnostic":"x"}`, code: 429, ok: true},
		{name: "no code", body: `{"responseDescription":"boom"}`},
		{name: "code is a string", body: `{"responseCode":"500"}`},
		{name: "code below the status range", body: `{"responseCode":7}`},
		{name: "code above the status range", body: `{"responseCode":999999}`},
		{name: "code is null", body: `{"responseCode":null}`},
		{name: "code is nested", body: `{"diagnostic":{"code":503}}`},
		{name: "not json", body: "kme says no"},
		{name: "empty", body: ""},
		{name: "truncated by the read cap", body: `{"responseCode":503,"padding":"` + strings.Repeat("y", kmeErrorBodyMax) + `"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := kmeDiagnosticCode(strings.NewReader(tc.body))
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (code %d)", ok, tc.ok, got)
			}
			if ok && got != tc.code {
				t.Errorf("code = %d, want %d", got, tc.code)
			}
		})
	}
}

// TestKMEEmptyErrorBodyStopsAtStatus pins the no-body shape: nothing is
// invented when the KME says nothing.
func TestKMEEmptyErrorBodyStopsAtStatus(t *testing.T) {
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	_, err := kme.FetchKey(context.Background(), testKeyID)
	if err == nil {
		t.Fatal("FetchKey accepted a 503 from the KME")
	}
	if want := "etsi: fetch key: qkd: KME 503 Service Unavailable"; err.Error() != want {
		t.Errorf("err = %q, want %q", err, want)
	}
}

// TestKMEStatusLineIsRenderedNotServerEchoed closes the one field an
// httptest server cannot lie about: WriteHeader always renders Go's own
// reason phrase, so resp.Status here would be clean whatever the test asked
// for. This server is raw TCP and writes a HOSTILE reason phrase — an ANSI
// clear/red sequence and a BEL, the terminal-control bytes HTTP's field
// grammar allows in the phrase — so if the error ever echoed resp.Status
// again, the injected bytes would reach the message. The error must carry
// Go's canonical text for the numeric code and none of the server's bytes.
// Mutation named: reverting kmeStatusError to fmt's of resp.Status makes the
// exact-match assertion fail with the escape bytes inside the message.
func TestKMEStatusLineIsRenderedNotServerEchoed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// Drain the request headers, then answer one raw status line whose
		// reason phrase carries control bytes.
		br := bufio.NewReader(conn)
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil || line == "\r\n" {
				break
			}
		}
		_, _ = conn.Write([]byte("HTTP/1.1 500 \x1b[31mPWNY-PHRASE\x07\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}()

	kme, err := New(Config{
		BaseURL:      "http://" + ln.Addr().String(),
		LocalSAE:     "local-sae-a",
		PeerSAE:      testPeerSAE,
		InsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = kme.FetchKey(context.Background(), testKeyID)
	if err == nil {
		t.Fatal("FetchKey accepted a 500 from the raw KME")
	}
	if want := "etsi: fetch key: qkd: KME 500 Internal Server Error"; err.Error() != want {
		t.Fatalf("err = %q, want exactly %q", err.Error(), want)
	}
	if strings.Contains(err.Error(), "PWNY-PHRASE") || strings.ContainsAny(err.Error(), "\x1b\x07") {
		t.Errorf("error echoed the server's reason phrase: %q", err.Error())
	}
}

// TestNonUUIDKeyIDIsNamedAndDoesNotQuote is the half that covers the key
// ID: a KME that answers with a key ID that is not a UUID fails with a named
// protocol error, and the offending value — a KME-controlled string — is not
// quoted back at the caller.
func TestNonUUIDKeyIDIsNamedAndDoesNotQuote(t *testing.T) {
	const hostileID = `../../etc/passwd fake log line`
	for _, op := range []string{"request", "fetch"} {
		t.Run(op, func(t *testing.T) {
			kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, `{"keys":[{"key_ID":"`+hostileID+`","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}`)
			})
			var err error
			if op == "request" {
				_, _, err = kme.RequestKey(context.Background())
			} else {
				_, err = kme.FetchKey(context.Background(), testKeyID)
			}
			if err == nil {
				t.Fatal("a non-uuid key id was accepted")
			}
			if !errors.Is(err, ErrKeyID) {
				t.Errorf("err = %v, want errors.Is(err, etsi.ErrKeyID)", err)
			}
			if strings.Contains(err.Error(), "passwd") || strings.Contains(err.Error(), "fake log line") {
				t.Errorf("error quotes the offending key id: %q", err.Error())
			}
			if strings.ContainsAny(err.Error(), "\n") {
				t.Errorf("error is not one line: %q", err.Error())
			}
		})
	}
}

// TestETSIInsecureHTTPGate pins the build-time cleartext gate: an http:// base URL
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

// TestETSIRedirectPolicy pins the cleartext redirect policy on the KME client: a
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
		// The flag's job is to permit the cleartext transport, and the redirect
		// policy binds a redirect to the authority the caller configured, so the
		// cleartext route the flag opens is a cleartext client that hops inside its own
		// authority rather than a TLS client dropped onto a different host.
		var plainURL string
		plainHome := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("hop") == "1" {
				answers(w)
				return
			}
			http.Redirect(w, r, plainURL+r.URL.Path+"?hop=1", http.StatusTemporaryRedirect)
		}))
		t.Cleanup(plainHome.Close)
		plainURL = plainHome.URL

		kme, err := New(Config{
			BaseURL:      plainHome.URL,
			LocalSAE:     "local-sae-a",
			PeerSAE:      testPeerSAE,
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

	t.Run("a cleartext redirect on the configured authority honors the same flag", func(t *testing.T) {
		home, err := url.Parse("https://kme.invalid")
		if err != nil {
			t.Fatalf("parse home: %v", err)
		}
		via, err := http.NewRequest(http.MethodPost, "https://kme.invalid/api/v1/keys/peer-sae-b/enc_keys", nil)
		if err != nil {
			t.Fatalf("build via request: %v", err)
		}
		next, err := http.NewRequest(http.MethodPost, "http://kme.invalid/api/v1/keys/peer-sae-b/enc_keys", nil)
		if err != nil {
			t.Fatalf("build redirect request: %v", err)
		}
		if err := redirectPolicy(false, home)(next, []*http.Request{via}); err == nil || !strings.Contains(err.Error(), "cleartext") {
			t.Errorf("a cleartext redirect without the flag: %v, want the cleartext refusal", err)
		}
		if err := redirectPolicy(true, home)(next, []*http.Request{via}); err != nil {
			t.Errorf("a cleartext redirect with the flag: %v, want it allowed", err)
		}
	})

	t.Run("same-scheme redirect followed", func(t *testing.T) {
		var srvURL string
		srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("hop") == "1" {
				answers(w)
				return
			}
			// 307 keeps the method: the mint route is a POST, and the policy refuses a
			// redirect that would quietly turn it into a GET.
			http.Redirect(w, r, srvURL+r.URL.Path+"?hop=1", http.StatusTemporaryRedirect)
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

	t.Run("a 302 on the mint route is refused", func(t *testing.T) {
		var srvURL string
		srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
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
		if _, _, err := kme.RequestKey(context.Background()); err == nil || !strings.Contains(err.Error(), "into a get") {
			t.Fatalf("RequestKey across a POST-to-GET redirect = %v, want the method refusal", err)
		}
	})
}

// TestLocalSAEComesFromTheClientCertificate pins the rule for the local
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

// notATransport stands in for an embedding application that replaced
// http.DefaultTransport with something that is not a *http.Transport. The
// client used to assert the type and panic on the spot.
type notATransport struct{}

func (notATransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

// TestNewSurvivesAnUnclonableDefaultTransport pins the checked assertion: with
// no *http.Transport to clone, the client is still built — with its own
// transport, its pinned CA, and no panic.
func TestNewSurvivesAnUnclonableDefaultTransport(t *testing.T) {
	saved := http.DefaultTransport
	http.DefaultTransport = notATransport{}
	t.Cleanup(func() { http.DefaultTransport = saved })

	kme, err := New(Config{BaseURL: "http://kme.invalid", LocalSAE: "local-sae-a", PeerSAE: testPeerSAE, InsecureHTTP: true})
	if err != nil {
		t.Fatalf("New with an unclonable default transport: %v", err)
	}
	tr, ok := kme.client.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("transport = %T, want the fallback *http.Transport", kme.client.Transport)
	}
	if tr.TLSClientConfig == nil {
		t.Error("the fallback transport lost the pinned tls config")
	}
}

// TestNewRefusesABaseURLWithAQueryOrFragment pins the construction guard: the
// base is a prefix that every route is built from, and the fetch route adds its
// own key_ID query, so a base that already carries a query or a fragment would
// end up mangled into the middle of a request URL.
func TestNewRefusesABaseURLWithAQueryOrFragment(t *testing.T) {
	for _, raw := range []string{
		"http://kme.invalid/?admin=1",
		"http://kme.invalid/api/v1#frag",
		"http://kme.invalid/keys?x=1/",
	} {
		_, err := New(Config{BaseURL: raw, LocalSAE: "local-sae-a", PeerSAE: testPeerSAE, InsecureHTTP: true})
		if err == nil {
			t.Errorf("New(%q) accepted a base url with a query or fragment", raw)
			continue
		}
		if !strings.Contains(err.Error(), "query") && !strings.Contains(err.Error(), "fragment") {
			t.Errorf("New(%q) err = %q, want it to name the query or the fragment", raw, err)
		}
	}

	// A trailing slash and a plain path stay fine: the guard is about a query
	// or fragment, not about shape.
	if _, err := New(Config{BaseURL: "http://kme.invalid/api/v1/", LocalSAE: "local-sae-a", PeerSAE: testPeerSAE, InsecureHTTP: true}); err != nil {
		t.Errorf("New with a path base url: %v", err)
	}
}

// TestFetchRefusesARedirectToAnotherAuthority pins the authority bound over
// the wire: the KME is one named entity pinned by one CA, so a bounce to a
// different host may not carry this client's certificate and key request.
func TestFetchRefusesARedirectToAnotherAuthority(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the client followed a redirect to another authority")
	}))
	t.Cleanup(other.Close)

	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(home.Close)

	kme, err := New(Config{BaseURL: home.URL, LocalSAE: "local-sae-a", PeerSAE: testPeerSAE, InsecureHTTP: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = kme.FetchKey(context.Background(), testKeyID)
	if err == nil || !strings.Contains(err.Error(), "key management entity") {
		t.Fatalf("FetchKey error = %v, want the authority refusal", err)
	}
}

// TestFetchFollowsARedirectWithinTheConfiguredAuthority pins the shape that is
// still allowed: the same host and port, a method-preserving hop.
func TestFetchFollowsARedirectWithinTheConfiguredAuthority(t *testing.T) {
	material := bytes.Repeat([]byte{0x33}, KeyLen)
	var homeURL string
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("hop") == "1" {
			writeKeys(w, []testKeyEntry{{KeyID: testKeyID, Key: base64.StdEncoding.EncodeToString(material)}})
			return
		}
		http.Redirect(w, r, homeURL+r.URL.Path+"&hop=1", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(home.Close)
	homeURL = home.URL + "/api/v1/keys/peer-sae-b/dec_keys?key_ID="

	kme, err := New(Config{BaseURL: home.URL, LocalSAE: "local-sae-a", PeerSAE: testPeerSAE, InsecureHTTP: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := kme.FetchKey(context.Background(), testKeyID)
	if err != nil {
		t.Fatalf("FetchKey across a same-authority redirect: %v", err)
	}
	if len(got) != KeyLen {
		t.Errorf("material is %d bytes, want %d", len(got), KeyLen)
	}
}

// TestRedirectPolicy pins the redirect rules directly, including the two that
// are awkward to drive over the wire: the hop bound and the split between a
// host and the same host on another port.
func TestRedirectPolicy(t *testing.T) {
	home := mustParse(t, "https://kme.invalid")

	post := mustRequest(t, http.MethodPost, "https://kme.invalid/api/v1/keys/p/enc_keys")
	get := mustRequest(t, http.MethodGet, "https://kme.invalid/api/v1/keys/p/dec_keys")

	// A chain of nine hops: the tenth is still allowed, the eleventh is not.
	nine := make([]*http.Request, 0, 10)
	for i := 0; i < 9; i++ {
		nine = append(nine, get)
	}

	cases := []struct {
		name    string
		via     []*http.Request
		target  string
		wantErr string
	}{
		{name: "same authority", via: []*http.Request{get}, target: "https://kme.invalid:443/api/v1/keys/p/dec_keys"},
		{name: "host name case", via: []*http.Request{get}, target: "https://KME.Invalid/api/v1/keys/p/dec_keys"},
		{name: "other host refused", via: []*http.Request{get}, target: "https://elsewhere.invalid/k", wantErr: "key management entity"},
		{name: "other port refused", via: []*http.Request{get}, target: "https://kme.invalid:8443/k", wantErr: "key management entity"},
		{name: "explicit default port is the same server", via: []*http.Request{get}, target: "https://user@kme.invalid:443/k"},
		{name: "tenth hop allowed", via: nine, target: "https://kme.invalid/k"},
		{name: "eleventh hop refused", via: append(nine, get), target: "https://kme.invalid/k", wantErr: "more than"},
		{name: "post to get refused", via: []*http.Request{post}, target: "https://kme.invalid/api/v1/keys/p/enc_keys", wantErr: "into a get"},
		{name: "post with method kept", via: []*http.Request{post}, target: "https://kme.invalid/api/v1/keys/p/enc_keys"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := mustRequest(t, http.MethodGet, tc.target)
			if tc.name == "post with method kept" {
				next = mustRequest(t, http.MethodPost, tc.target)
			}
			err := redirectPolicy(false, home)(next, tc.via)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("policy refused %s: %v", tc.target, err)
			case tc.wantErr != "" && err == nil:
				t.Errorf("policy accepted %s, want an error naming %q", tc.target, tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Errorf("err = %v, want it to name %q", err, tc.wantErr)
			}
		})
	}
}

// mustParse parses a URL or fails the test.
func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

// mustRequest builds a request or fails the test.
func mustRequest(t *testing.T, method, raw string) *http.Request {
	t.Helper()
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader("{}")
	}
	req, err := http.NewRequest(method, raw, body)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, raw, err)
	}
	return req
}

// TestKMEProxyIsNil pins the KME transport honesty: QKD key material must
// never transit an HTTP proxy or any other intermediary the operator did not
// name explicitly. The client is always built with Proxy nil, even when the
// environment sets proxy variables — so a misconfigured environment cannot
// silently route key material through a third party.
func TestKMEProxyIsNil(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://attacker.example:8080")
	t.Setenv("HTTPS_PROXY", "http://attacker.example:8080")
	t.Setenv("http_proxy", "http://attacker.example:8080")
	t.Setenv("https_proxy", "http://attacker.example:8080")

	// Plaintext transport: the proxy is overridden to nil explicitly.
	tr := fallbackTransport()
	if tr == nil {
		t.Fatal("fallbackTransport returned nil")
	}
	if tr.Proxy != nil {
		t.Fatalf("fallback transport proxy is non-nil, want nil")
	}

	// The default-cloned transport (what the real client uses) is also
	// override to nil at construction time: construct a real client and
	// inspect its transport.
	dir := t.TempDir()
	mat := writeTestMaterial(t, dir)
	k, err := New(Config{
		BaseURL:      "http://127.0.0.1:1", // loopback: the client is built, never dials
		PeerSAE:      testPeerSAE,
		CAFile:       mat.caPath,
		CertFile:     mat.clientCert,
		KeyFile:      mat.clientKey,
		InsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if k == nil {
		t.Fatal("New returned nil KME")
	}
	tr2 := k.client.Transport.(*http.Transport)
	if tr2.Proxy != nil {
		t.Fatalf("client transport proxy = non-nil func, want nil")
	}
}
