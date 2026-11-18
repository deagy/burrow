// Package etsi implements a client for an ETSI GS QKD 014 v1.1.1 key
// management entity (KME).
//
// The package speaks the standard's two key routes over HTTP/JSON:
//
//	POST {base}/api/v1/keys/{peer_sae}/enc_keys   {"number":1,"size":256}
//	GET  {base}/api/v1/keys/{peer_sae}/dec_keys?key_ID={key_id}
//
// and both answer with the same shape:
//
//	{"keys":[{"key_ID":"<uuid>","key":"<base64 of 32 bytes>"}]}
//
// Exactly one key is requested and exactly one key must come back: a count
// other than one, a key ID that is not a UUID, material that is not exactly 32
// bytes, and any status other than 200 all fail closed.
//
// Transport security is mutual TLS. The client certificate identifies the
// local secure application entity (its CN is the SAE ID), the CA file pins
// the KME's certificate, and TLS 1.2 is the floor. The TLS material is loaded
// when the client is built, so a missing or broken certificate fails before
// the network is touched. A plain http:// URL is lab-only and needs the
// explicit InsecureHTTP flag; a redirect that would land on http:// is
// refused the same way, so the transport can never be downgraded in flight.
//
// The package is stdlib-only: net/http, crypto/tls, crypto/x509,
// encoding/json, encoding/base64. It does not import the seed layer; the
// seed layer keeps its own narrow interface and this client satisfies it
// structurally.
package etsi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

// KeySize is the key length in bits the adapter requests from the KME.
//
// 256 bits is the 32-byte tunnel seed length.
const KeySize = 256

// KeyLen is the key length in bytes the adapter requires.
const KeyLen = KeySize / 8

// maxBodyBytes bounds the response body read from the KME.
const maxBodyBytes = 1 << 20

// Config configures a key management entity client.
//
// BaseURL is the local KME, for example https://alicekme. LocalSAE is this
// side's SAE ID, the CN of the client certificate; PeerSAE is the other
// side's SAE ID and names the peer in the URL path. CAFile pins the CA that
// signed the KME certificate, CertFile and KeyFile are the client key pair
// for mutual TLS, and Timeout bounds a single request.
type Config struct {
	BaseURL  string
	LocalSAE string
	PeerSAE  string
	CAFile   string
	CertFile string
	KeyFile  string
	Timeout  time.Duration
	// InsecureHTTP allows cleartext http: it permits an http:// base URL in
	// the first place, and it permits a redirect to land on http:// (an
	// https-to-http downgrade otherwise fails closed). Off by default: the
	// standard's transport is mutual TLS, and cleartext is lab-only.
	InsecureHTTP bool
}

// Key is one key the KME holds.
//
// Material is exactly KeyLen bytes. The ID is the KME's key UUID; it is an
// identifier, not secret, and is the only part of a key that may be logged.
type Key struct {
	ID       string
	Material []byte
}

// KME is a key management entity client.
//
// The client is safe for concurrent use: it holds no mutable state beyond
// the immutable configuration.
type KME struct {
	baseURL  string
	localSAE string
	peerSAE  string
	client   *http.Client
}

// New builds a key management entity client.
//
// The URL scheme must be http or https, and the peer SAE ID must be set: the
// peer names the path the KME is asked for. The TLS material is loaded here,
// before any request is made, so a missing or broken CA, certificate, or key
// fails before the network is touched. An https:// URL requires a client key
// pair: the standard's transport is mutual TLS.
//
// A timeout greater than zero bounds every request the client makes.
func New(cfg Config) (*KME, error) {
	if cfg.BaseURL == "" {
		return nil, fmt.Errorf("etsi: base url must not be empty")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("etsi: base url: %w", err)
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return nil, fmt.Errorf("etsi: base url scheme %q: want http or https", u.Scheme)
	}
	if u.Scheme == "http" && !cfg.InsecureHTTP {
		return nil, fmt.Errorf("etsi: base url %q is cleartext; set InsecureHTTP to allow", cfg.BaseURL)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("etsi: base url %q has no host", cfg.BaseURL)
	}
	if cfg.PeerSAE == "" {
		return nil, fmt.Errorf("etsi: peer sae id must not be empty")
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	pool, err := loadCAPool(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	tlsConfig.RootCAs = pool

	pair, err := loadClientPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	switch {
	case pair != nil:
		tlsConfig.Certificates = []tls.Certificate{*pair}
	case u.Scheme == "https":
		return nil, fmt.Errorf("etsi: an https base url requires a client certificate pair")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	client := &http.Client{Transport: transport}
	// A redirect may not drop the connection to cleartext behind the
	// caller's back: landing on http: is a downgrade from the mutual-TLS
	// transport the standard specifies, and it is refused unless
	// InsecureHTTP was set deliberately (U10). Redirects that stay on https
	// are followed normally.
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme == "http" && !cfg.InsecureHTTP {
			return fmt.Errorf("etsi: redirect to %q is cleartext; set InsecureHTTP to allow", req.URL)
		}
		return nil
	}
	if cfg.Timeout > 0 {
		client.Timeout = cfg.Timeout
	}

	return &KME{
		baseURL:  strings.TrimRight(cfg.BaseURL, "/"),
		localSAE: cfg.LocalSAE,
		peerSAE:  cfg.PeerSAE,
		client:   client,
	}, nil
}

// LocalSAE returns the local SAE ID the client was configured with.
func (k *KME) LocalSAE() string {
	if k == nil {
		return ""
	}
	return k.localSAE
}

// PeerSAE returns the peer SAE ID the client was configured with.
func (k *KME) PeerSAE() string {
	if k == nil {
		return ""
	}
	return k.peerSAE
}

// RequestKey mints one 256-bit key for the peer SAE.
//
// The KME assigns the key ID, so the ID comes back with the material: the
// caller learns it only once the request has been answered. The material is
// exactly 32 bytes.
//
// The request fails closed. A transport error, a status other than 200, a
// response that does not hold exactly one key, a key ID that is not a UUID,
// and material that is not exactly 32 bytes all return an error and no
// material. The error never carries key material.
func (k *KME) RequestKey(ctx context.Context) ([]byte, string, error) {
	if err := k.ready(); err != nil {
		return nil, "", err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	body, err := json.Marshal(struct {
		Number int `json:"number"`
		Size   int `json:"size"`
	}{Number: 1, Size: KeySize})
	if err != nil {
		return nil, "", fmt.Errorf("etsi: encode request: %w", err)
	}

	endpoint := k.baseURL + "/api/v1/keys/" + url.PathEscape(k.peerSAE) + "/enc_keys"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, "", fmt.Errorf("etsi: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := k.client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("etsi: request key: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, "", kmeStatusError("request key", resp)
	}

	key, err := decodeKeyResponse(resp.Body)
	if err != nil {
		return nil, "", err
	}
	return key.Material, key.ID, nil
}

// kmeErrorBodyMax bounds how much of a non-200 KME error body is read into
// the returned error (U7): enough to carry a typical JSON problem document,
// small enough that a hostile body cannot inflate an error line.
const kmeErrorBodyMax = 512

// kmeStatusError builds the error for a non-200 KME response. The KME's own
// explanation is worth more than the status line alone, so a capped slice of
// the body is appended, sanitised to a single printable-spaced line (every
// whitespace run and control byte becomes one space) so it can never forge a
// fake log line:
//
//	qkd: KME <status>: <body>
//
// With no body at all the error stops after the status.
func kmeStatusError(op string, resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, kmeErrorBodyMax))
	detail := sanitizeKMEBody(body)
	if detail == "" {
		return fmt.Errorf("etsi: %s: qkd: KME %s", op, resp.Status)
	}
	return fmt.Errorf("etsi: %s: qkd: KME %s: %s", op, resp.Status, detail)
}

// sanitizeKMEBody collapses every whitespace run and non-printable byte of a
// KME error body into single spaces and trims the result to one line.
func sanitizeKMEBody(b []byte) string {
	mapped := make([]rune, 0, len(b))
	for _, r := range string(b) {
		if r == ' ' || unicode.IsSpace(r) || !unicode.IsPrint(r) {
			r = ' '
		}
		mapped = append(mapped, r)
	}
	return strings.Join(strings.Fields(string(mapped)), " ")
}

// FetchKey returns the key material the KME holds for keyID.
//
// The key ID is passed out of band: the caller learned it from the master
// SAE or from an evidence record. An empty key ID is rejected before the KME
// is contacted.
//
// The fetch fails closed. A transport error, a status other than 200, a
// response that does not hold exactly one key, a key ID that is not the one
// asked for, a key ID that is not a UUID, and material that is not exactly 32
// bytes all return an error and no material. The error never carries key
// material.
func (k *KME) FetchKey(ctx context.Context, keyID string) ([]byte, error) {
	if err := k.ready(); err != nil {
		return nil, err
	}
	if keyID == "" {
		return nil, fmt.Errorf("etsi: key id must not be empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	endpoint := k.baseURL + "/api/v1/keys/" + url.PathEscape(k.peerSAE) + "/dec_keys"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("etsi: build request: %w", err)
	}
	query := req.URL.Query()
	query.Set("key_ID", keyID)
	req.URL.RawQuery = query.Encode()
	req.Header.Set("Accept", "application/json")

	resp, err := k.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("etsi: fetch key: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, kmeStatusError("fetch key", resp)
	}

	key, err := decodeKeyResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(key.ID, keyID) {
		return nil, fmt.Errorf("etsi: fetch key: the kme returned key id %q, want %q", key.ID, keyID)
	}
	return key.Material, nil
}

// Request mints one 256-bit key for the peer SAE and returns it as a Key.
//
// It is the keyed form of RequestKey: the same request, the same validation,
// the same fail-closed behavior.
func (k *KME) Request(ctx context.Context) (*Key, error) {
	material, keyID, err := k.RequestKey(ctx)
	if err != nil {
		return nil, err
	}
	return &Key{ID: keyID, Material: material}, nil
}

// Fetch returns the key the peer minted, by ID.
//
// It is the keyed form of FetchKey: the same request, the same validation,
// the same fail-closed behavior.
func (k *KME) Fetch(ctx context.Context, keyID string) (*Key, error) {
	material, err := k.FetchKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	return &Key{ID: keyID, Material: material}, nil
}

// ready reports whether the client is usable.
func (k *KME) ready() error {
	if k == nil || k.client == nil {
		return fmt.Errorf("etsi: key management entity client is not initialized")
	}
	return nil
}

// loadCAPool loads the CA pool from caFile.
//
// An empty caFile leaves the pool nil, which selects the system trust store.
func loadCAPool(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("etsi: read ca file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("etsi: ca file %q holds no certificates", caFile)
	}
	return pool, nil
}

// loadClientPair loads the client key pair.
//
// Both files are required together: a certificate without a key, or a key
// without a certificate, is a configuration error rather than a partial
// handshake.
func loadClientPair(certFile, keyFile string) (*tls.Certificate, error) {
	switch {
	case certFile == "" && keyFile == "":
		return nil, nil
	case certFile == "":
		return nil, fmt.Errorf("etsi: client key file %q must not be empty without a certificate file", keyFile)
	case keyFile == "":
		return nil, fmt.Errorf("etsi: client certificate file %q must not be empty without a key file", certFile)
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("etsi: load client key pair: %w", err)
	}
	return &pair, nil
}

// decodeKeyResponse decodes a KME key response and validates it.
//
// The response must hold exactly one key, the key ID must be a UUID, and the
// decoded material must be exactly KeyLen bytes. The error never carries key
// material.
func decodeKeyResponse(r io.Reader) (*Key, error) {
	var payload struct {
		Keys []struct {
			KeyID string `json:"key_ID"`
			Key   string `json:"key"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(r, maxBodyBytes)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("etsi: decode key response: %w", err)
	}
	if len(payload.Keys) != 1 {
		return nil, fmt.Errorf("etsi: key response holds %d keys, want exactly 1", len(payload.Keys))
	}
	entry := payload.Keys[0]
	if !isUUID(entry.KeyID) {
		return nil, fmt.Errorf("etsi: key response holds key id %q, which is not a uuid", entry.KeyID)
	}
	material, err := base64.StdEncoding.DecodeString(entry.Key)
	if err != nil {
		return nil, fmt.Errorf("etsi: decode key material: %w", err)
	}
	if len(material) != KeyLen {
		return nil, fmt.Errorf("etsi: key material is %d bytes, want %d", len(material), KeyLen)
	}
	return &Key{ID: entry.KeyID, Material: material}, nil
}

// isUUID reports whether s is a UUID in the canonical 8-4-4-4-12 hex form.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !isHex(c) {
				return false
			}
		}
	}
	return true
}

// isHex reports whether c is a hexadecimal digit.
func isHex(c byte) bool {
	switch {
	case c >= '0' && c <= '9':
		return true
	case c >= 'a' && c <= 'f':
		return true
	case c >= 'A' && c <= 'F':
		return true
	default:
		return false
	}
}
