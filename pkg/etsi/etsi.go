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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// KeySize is the key length in bits the adapter requests from the KME.
//
// 256 bits is the 32-byte tunnel seed length.
const KeySize = 256

// KeyLen is the key length in bytes the adapter requires.
const KeyLen = KeySize / 8

// maxBodyBytes bounds the response body read from the KME.
const maxBodyBytes = 1 << 20

// ErrKeyID means a KME key response carried a key ID that is not a UUID, as
// ETSI GS QKD 004 requires. It is a named value so a caller can branch on it
// with errors.Is, and its text describes the shape that failed rather than
// quoting the offending ID: that ID is a KME-controlled string, and an error
// here is written to logs, to the terminal, and into evidence records.
var ErrKeyID = errors.New("etsi: key response holds a key id that is not a uuid")

// ErrKeySize means a KME key response carried key material whose length is
// not the fixed 32 bytes this path admits. The cap is ours, not an ETSI
// limit (the owner's ruling of 2026-12-09), so a KME answering with more —
// or less — material is refused by name. It is a named value so a caller can
// branch on it with errors.Is; the wrapped refusal still names the byte count
// that failed, and the error never carries key material.
var ErrKeySize = errors.New("etsi: key material size is not the fixed length")

// Config configures a key management entity client.
//
// BaseURL is the local KME, for example https://alicekme. LocalSAE is this
// side's SAE ID, the CN of the client certificate; PeerSAE is the other
// side's SAE ID and names the peer in the URL path. CAFile pins the CA that
// signed the KME certificate, CertFile and KeyFile are the client key pair
// for mutual TLS, and Timeout bounds a single request.
//
// LocalSAE is the identity this side operates as. When a client certificate is
// configured it must equal that certificate's CN — the certificate is the
// identity the KME sees, so an ID that disagrees with it is a configuration
// mistake and New refuses it; without a certificate, as on the cleartext lab
// route, LocalSAE is used as given.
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
	// SystemRoots is the explicit opt-in to verify an https KME against the
	// operating system trust store when CAFile is empty. Without
	// it — and without CAFile — New refuses an https URL: an empty CA used to
	// mean system roots silently, so an on-path attacker holding any
	// system-CA certificate for the KME hostname could serve key material
	// while the documentation said the CA file pins the KME.
	SystemRoots bool
}

// Key is one key the KME holds.
//
// Material is exactly KeyLen bytes. The ID is the KME's key UUID in canonical
// form — lowercase, the spelling every comparison and record uses; it is
// an identifier, not secret, and is the only part of a key that may be logged.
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
// pair: the standard's transport is mutual TLS. An https:// URL also requires
// CAFile to pin the KME's certificate authority, unless SystemRoots opts in
// to the operating system trust store explicitly.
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
	// The base is a prefix, not a URL the client requests: every route is built
	// by appending the standard's path, and the fetch route carries its own
	// key_ID query. A base that already has a query or a fragment would end up
	// with a fragment in the middle of the request URL, so it is refused here
	// rather than silently mangled downstream.
	if u.RawQuery != "" || u.ForceQuery {
		return nil, fmt.Errorf("etsi: base url %q carries a query; the client builds the request query itself", cfg.BaseURL)
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("etsi: base url %q carries a fragment; the client builds the request path itself", cfg.BaseURL)
	}
	if cfg.PeerSAE == "" {
		return nil, fmt.Errorf("etsi: peer sae id must not be empty")
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	// An https endpoint must pin its CA (CAFile) or say so with
	// SystemRoots. Empty CAFile used to fall through to the operating system
	// trust store silently, which is not the pin the package documents.
	if u.Scheme == "https" && cfg.CAFile == "" && !cfg.SystemRoots {
		return nil, errors.New("etsi: an https base url requires CAFile to pin the KME certificate authority; set SystemRoots to trust the operating system trust store")
	}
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

	localSAE, err := localSAEID(cfg.LocalSAE, pair)
	if err != nil {
		return nil, err
	}

	// The client needs a *http.Transport of its own so it can pin the TLS
	// config without touching the process-wide default. Cloning
	// http.DefaultTransport keeps whatever the environment configured — HTTP/2,
	// connection pooling — and the type assertion is checked because an
	// embedding application, or a future standard library, may replace the
	// default with something else: an unchecked assertion there panics inside
	// a library. Proxy is always overridden to nil: QKD key material must
	// never transit an HTTP proxy or intermediary the operator did not name,
	// regardless of the environment's proxy settings.
	transport, ok := cloneDefaultTransport()
	if !ok {
		transport = fallbackTransport()
	}
	transport.Proxy = nil
	transport.TLSClientConfig = tlsConfig
	client := &http.Client{Transport: transport}
	client.CheckRedirect = redirectPolicy(cfg.InsecureHTTP, u)
	if cfg.Timeout > 0 {
		client.Timeout = cfg.Timeout
	}

	return &KME{
		baseURL:  strings.TrimRight(cfg.BaseURL, "/"),
		localSAE: localSAE,
		peerSAE:  cfg.PeerSAE,
		client:   client,
	}, nil
}

// maxRedirectHops is the redirect bound the client enforces. The standard
// library applies its own ten-hop limit through the default CheckRedirect, and
// installing a policy replaces that default, so the bound has to be restated
// here or a KME could loop the client forever.
const maxRedirectHops = 10

// cloneDefaultTransport copies http.DefaultTransport so the client keeps what
// the environment configured — HTTP/2, connection pooling — and only the
// caller's TLS config (and the nil Proxy override) is applied. The assertion
// is checked: an embedding application, or a later standard library, may
// replace the default with something that is not a *http.Transport, and an
// unchecked assertion would panic inside a library.
func cloneDefaultTransport() (*http.Transport, bool) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok || base == nil {
		return nil, false
	}
	return base.Clone(), true
}

// fallbackTransport is the transport used when there is no default to clone:
// the shape the standard library's own default uses minus the proxy
// (HTTP/2 attempted, ordinary keep-alives, no environment proxy) with this
// package's idle-connection bound, so the client is still built and still
// pinned to its CA instead of failing or panicking.
func fallbackTransport() *http.Transport {
	return &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// redirectPolicy is the client's redirect rule: the cleartext gate plus
// three more bounds.
//
//   - At most maxRedirectHops hops, restated because installing a policy
//     replaces the standard library's own bound.
//   - The same authority the caller configured. The KME is one named entity
//     pinned by one CA, so a redirect to another host — or to the same host on
//     another port — would hand this client's certificate, and the key request,
//     to a server the operator never named.
//   - Never a mint that changes method. Go rewrites POST to GET for a 301, 302,
//     or 303 answer before this policy runs, and a GET on the enc_keys route is
//     not a key request at all, so only a method-preserving 307 or 308 may move
//     a mint.
//
// A redirect that stays on http://, on the configured authority, is still a
// cleartext transport: the cleartext gate is unchanged and refuses it unless
// InsecureHTTP was set deliberately.
func redirectPolicy(insecureHTTP bool, home *url.URL) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirectHops {
			return fmt.Errorf("etsi: more than %d redirects", maxRedirectHops)
		}
		if req.URL.Scheme == "http" && !insecureHTTP {
			return fmt.Errorf("etsi: redirect to %q is cleartext; set InsecureHTTP to allow", req.URL)
		}
		if !sameEndpoint(home, req.URL) {
			return fmt.Errorf("etsi: redirect to %q leaves the configured key management entity %q", req.URL.Host, home.Host)
		}
		if len(via) > 0 && via[len(via)-1].Method == http.MethodPost && req.Method == http.MethodGet {
			return fmt.Errorf("etsi: redirect turns the key request into a get; only 307 and 308 may move it")
		}
		return nil
	}
}

// sameEndpoint reports whether a redirect target names the server the operator
// configured. The host must match, case aside, and so must the port — with one
// allowance: dropping from https to http moves to the new scheme's default
// port, and that hop is the cleartext route the InsecureHTTP flag governs, so a target
// that spells out no port under a different scheme is the same server seen
// another way. An explicit port that differs is a different service on the same
// host, and a different service is a different KME.
func sameEndpoint(home, next *url.URL) bool {
	if !strings.EqualFold(home.Hostname(), next.Hostname()) {
		return false
	}
	if next.Scheme == home.Scheme {
		return effectivePort(home) == effectivePort(next)
	}
	return next.Port() == ""
}

// effectivePort is the port a URL means: the one it writes, or its scheme's
// default.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch u.Scheme {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// localSAEID settles the name this side uses for itself — in evidence records,
// and anywhere the local SAE has to be named.
//
// There is one authority for it: the CN of the client certificate, because that
// certificate is the identity the KME actually authenticates and ETSI GS QKD
// 004 binds an SAE's name to it. So an explicit Config.LocalSAE has to agree
// with the CN exactly — a configuration that labels evidence with an identity
// the peer never saw is a mistake, not a preference, and it fails at
// construction naming both values.
//
// Without a client certificate there is nothing to derive from: that is the
// cleartext lab route and any point-to-point setup, where the configured ID
// stays authoritative as given.
func localSAEID(explicit string, pair *tls.Certificate) (string, error) {
	if pair == nil || len(pair.Certificate) == 0 {
		return explicit, nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", fmt.Errorf("etsi: parse client certificate: %w", err)
	}
	cn := strings.TrimSpace(leaf.Subject.CommonName)
	if cn == "" {
		// A certificate with no CN carries no name to derive: the configured ID
		// stands, and with none configured the caller has no identity at all.
		if explicit == "" {
			return "", fmt.Errorf("etsi: client certificate carries no common name to identify the local sae, and none is configured")
		}
		return explicit, nil
	}
	if explicit != "" && explicit != cn {
		return "", fmt.Errorf("etsi: local sae id %q does not match the client certificate common name %q", explicit, cn)
	}
	return cn, nil
}

// LocalSAE returns the local SAE ID this client operates as: the CN of the
// client certificate when one is configured, and the configured ID otherwise.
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
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, "", kmeStatusError("request key", resp)
	}

	key, err := decodeKeyResponse(resp.Body)
	if err != nil {
		return nil, "", err
	}
	return key.Material, key.ID, nil
}

// kmeErrorBodyMax bounds how much of a non-200 KME error body is read at all:
// enough to hold a typical JSON problem document, small enough that a hostile
// body cannot inflate an error line or hold the connection.
const kmeErrorBodyMax = 512

// kmeDiagnostic is the only shape the package reads out of a KME error body.
// ETSI GS QKD 014's REST response object carries a numeric responseCode that
// mirrors the HTTP status; that code is the sole field the KME contributes to
// an error message. Every other field — responseDescription, diagnostic, or
// whatever else a KME chooses to put in the body — is free text the KME
// controls, and a KME response body is a hostile input here: none of it is
// repeated back into a log line, terminal output, or an evidence record.
type kmeDiagnostic struct {
	ResponseCode *int `json:"responseCode"`
}

// kmeStatusError builds the error for a non-200 KME response. The status text
// it carries is rendered by Go from the NUMERIC status code — the numeric code
// is the only thing the response contributes to the line. It is deliberately
// NOT resp.Status: that field holds the server's raw reason phrase, which a
// malicious or badly-behaved KME fills with arbitrary bytes (control sequences
// included), and repeating it would put KME-chosen text into a log line, the
// terminal, and the evidence record. The body is read solely to recover a
// recognized diagnostic code:
//
//	qkd: KME <code> <canonical text>[: response code <n>]
//
// A body that is not JSON, is not the recognized shape, does not fit inside
// kmeErrorBodyMax, or carries no code contributes nothing, and the error stops
// after the status.
func kmeStatusError(op string, resp *http.Response) error {
	status := fmt.Sprintf("etsi: %s: qkd: KME %d %s", op, resp.StatusCode, http.StatusText(resp.StatusCode))
	if resp.Body == nil {
		return errors.New(status)
	}
	code, ok := kmeDiagnosticCode(resp.Body)
	if !ok {
		return errors.New(status)
	}
	return fmt.Errorf("%s: response code %d", status, code)
}

// kmeDiagnosticCode reports the diagnostic code a KME error body carries when
// the body is the recognized shape. The code has to be a JSON number inside the
// HTTP status range, so a hostile body can contribute digits and nothing else:
// a string, a nested object, or a number out of range contributes no text at
// all.
func kmeDiagnosticCode(body io.Reader) (int, bool) {
	data, err := io.ReadAll(io.LimitReader(body, kmeErrorBodyMax))
	if err != nil {
		return 0, false
	}
	var d kmeDiagnostic
	if err := json.Unmarshal(data, &d); err != nil || d.ResponseCode == nil {
		return 0, false
	}
	if *d.ResponseCode < 100 || *d.ResponseCode > 599 {
		return 0, false
	}
	return *d.ResponseCode, true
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
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, kmeStatusError("fetch key", resp)
	}

	key, err := decodeKeyResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	// Compared in canonical form: the KME may spell the UUID it was given in
	// either case, and an ID that is not UUID-shaped is opaque, so it has to
	// match byte for byte.
	if key.ID != canonicalKeyID(keyID) {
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
	// A key ID that is not a UUID is a protocol violation, and the offending
	// value is text the KME controls: the named error says which shape failed
	// without quoting it back.
	if !isUUID(entry.KeyID) {
		return nil, ErrKeyID
	}
	material, err := base64.StdEncoding.DecodeString(entry.Key)
	if err != nil {
		return nil, fmt.Errorf("etsi: decode key material: %w", err)
	}
	if len(material) != KeyLen {
		return nil, fmt.Errorf("%w: key material is %d bytes, want %d", ErrKeySize, len(material), KeyLen)
	}
	// The ID is handed back in canonical form, so every consumer — the seed, the
	// reuse guard, the evidence record — sees one spelling of one key.
	return &Key{ID: canonicalKeyID(entry.KeyID), Material: material}, nil
}

// canonicalKeyID is the spelling a key ID is compared and remembered in. A
// UUID-shaped ID is lowercased, because RFC 9562 makes the hex fields
// case-insensitive: two spellings of one key must not look like two different
// keys to the single-use guard, or to the comparison against the ID a fetch
// asked for. Anything that is not UUID-shaped is opaque and keeps its
// case exactly as the caller wrote it.
func canonicalKeyID(id string) string {
	if isUUID(id) {
		return strings.ToLower(id)
	}
	return id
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
