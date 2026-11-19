package seedlayer

import (
	"context"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"sync"
)

// KME is the key management entity client the QKD source fetches from.
//
// Implementations wrap an ETSI GS QKD 014 KME. The transport (net/http,
// crypto/tls) is supplied by the caller, so the seed layer stays testable
// against a mock and the vendor-specific parts stay outside this package.
//
// FetchKey returns the key material for keyID. An empty keyID is rejected by
// the caller before the KME is contacted.
//
// Buffer ownership: the returned slice belongs to the implementation. The seed
// layer copies the bytes it keeps (deriveSeedBytes hands back its own copy), so
// it never clears a buffer it did not allocate, and an implementation that
// holds key material in a reusable buffer stays free to zeroize its own copy
// the moment FetchKey returns (W5d).
type KME interface {
	FetchKey(ctx context.Context, keyID string) ([]byte, error)
}

// Requester is the request half of the key management entity contract.
//
// The KME assigns the key ID, so the caller learns the ID only once the
// request has been answered: there is no key ID to name up front. The
// transport (net/http, crypto/tls) is supplied by the caller, so the seed
// layer stays testable against a mock and the vendor-specific parts stay
// outside this package.
//
// RequestKey returns the key material for the peer SAE together with the key
// ID the KME assigned to it.
type Requester interface {
	RequestKey(ctx context.Context) (material []byte, keyID string, err error)
}

// Session enforces the one-key-per-session rule for a single tunnel session.
//
// A session remembers the key IDs it has already handed out and rejects a
// second fetch of the same key ID before the KME is contacted. One pool
// invocation serves one session; a loop that serves several sessions creates
// one Session per session.
type Session struct {
	mu       sync.Mutex
	usedKeys map[string]struct{}
}

// NewSession returns a session with no keys used yet.
func NewSession() *Session {
	return &Session{usedKeys: make(map[string]struct{})}
}

// defaultSession backs the package-level QKDSeed. It is process-wide, so a
// key ID is fetched at most once per process unless the caller drives its own
// Session.
var defaultSession = NewSession()

// QKDSeed fetches QKD key material for cfg.KeyID from kme and returns the
// seed it produces.
//
// The seed starts un-consumed; the caller zeroizes it once the tunnel seed has
// been derived. The fetch fails closed: a KME error, an empty key ID, a nil
// KME, or key material that is too short all return an error and no seed.
// There is no silent fallback to another source.
//
// The key ID is claimed for the package-level session before the fetch, so a
// failed fetch does not hand the same key ID out twice.
func QKDSeed(ctx context.Context, cfg QKDConfig, kme KME) (*Seed, error) {
	return defaultSession.QKDSeed(ctx, cfg, kme)
}

// QKDSeed fetches QKD key material for cfg.KeyID from kme and returns the
// seed it produces.
//
// It is the session-scoped form of the package-level QKDSeed: the key ID is
// claimed for this session, so fetching it twice is rejected.
func (s *Session) QKDSeed(ctx context.Context, cfg QKDConfig, kme KME) (*Seed, error) {
	// Validate before any network call.
	if err := checkEndpoint(cfg); err != nil {
		return nil, err
	}
	if cfg.KeyID == "" {
		return nil, fmt.Errorf("seedlayer: qkd key id must not be empty")
	}
	if isNilKME(kme) {
		return nil, fmt.Errorf("seedlayer: qkd key management entity client must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil {
		s = defaultSession
	}
	if err := s.claim(cfg.KeyID); err != nil {
		return nil, err
	}
	if cfg.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
	}
	material, err := kme.FetchKey(ctx, cfg.KeyID)
	if err != nil {
		// Fail closed: no seed, and the error never carries key material.
		return nil, fmt.Errorf("seedlayer: qkd fetch key %q: %w", cfg.KeyID, err)
	}
	seedBytes, err := deriveSeedBytes(material, HashSHA384)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: qkd key %q: %w", cfg.KeyID, err)
	}
	return &Seed{
		Bytes: seedBytes,
		// The canonical spelling, so the evidence record and the single-use
		// guard name the key the same way (W5c).
		KeyID:       canonicalKeyID(cfg.KeyID),
		KeySourceID: cfg.SAEID,
		Method:      MethodQKD,
	}, nil
}

// QKDRequest asks the key management entity to mint a key and returns the
// seed it produces.
//
// The KME assigns the key ID, so nothing is claimed before the request: once
// the KME answers, the returned key ID is claimed for the package-level
// session and the material is normalized with deriveSeedBytes (SHA-384),
// which uses exactly-32-byte material as it stands so the request path and
// the fetch path derive the same seed from the same key.
//
// The request fails closed: a nil Requester, a transport error, an empty key
// ID, and key material that is too short all return an error and no seed.
// There is no silent fallback to another source.
func QKDRequest(ctx context.Context, cfg QKDConfig, r Requester) (*Seed, error) {
	return defaultSession.QKDRequest(ctx, cfg, r)
}

// QKDRequest asks the key management entity to mint a key and returns the
// seed it produces.
//
// It is the session-scoped form of the package-level QKDRequest: the key ID
// the KME assigned is claimed for this session, so a second request that
// returns the same ID is rejected.
func (s *Session) QKDRequest(ctx context.Context, cfg QKDConfig, r Requester) (*Seed, error) {
	// Validate before any network call.
	if err := checkEndpoint(cfg); err != nil {
		return nil, err
	}
	if isNilRequester(r) {
		return nil, fmt.Errorf("seedlayer: qkd key management entity client must not be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil {
		s = defaultSession
	}
	if cfg.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
	}
	material, keyID, err := r.RequestKey(ctx)
	if err != nil {
		// Fail closed: no seed, and the error never carries key material.
		return nil, fmt.Errorf("seedlayer: qkd request key: %w", err)
	}
	if keyID == "" {
		return nil, fmt.Errorf("seedlayer: qkd key management entity returned an empty key id")
	}
	// The KME assigned the key ID, so the claim happens after the request.
	if err := s.claim(keyID); err != nil {
		return nil, err
	}
	seedBytes, err := deriveSeedBytes(material, HashSHA384)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: qkd key %q: %w", keyID, err)
	}
	return &Seed{
		Bytes: seedBytes,
		// The canonical spelling of the ID the KME assigned (W5c).
		KeyID:       canonicalKeyID(keyID),
		KeySourceID: cfg.SAEID,
		Method:      MethodQKD,
	}, nil
}

// checkEndpoint honors QKDConfig.InsecureHTTP (U10). The seed layer speaks no
// HTTP itself — the transport is supplied by the caller — so when the config
// names the KME endpoint, this is the layer's own gate: an http:// endpoint is
// refused unless InsecureHTTP says the deployment accepts a cleartext key
// transport. An unparseable URL is left to the transport, which parses it
// strictly anyway.
func checkEndpoint(cfg QKDConfig) error {
	if cfg.KMEURL == "" || cfg.InsecureHTTP {
		return nil
	}
	u, err := url.Parse(cfg.KMEURL)
	if err != nil {
		return nil
	}
	if strings.EqualFold(u.Scheme, "http") {
		return fmt.Errorf("seedlayer: QKD endpoint %q is cleartext; set InsecureHTTP to allow", cfg.KMEURL)
	}
	return nil
}

// claim reserves keyID for this session. A key ID is handed out once: a
// second claim of the same ID is rejected.
//
// The map is keyed by the canonical spelling of the ID (canonicalKeyID), so a
// KME that spells one UUID in two cases cannot slip the same key through the
// single-use guard twice (W5c).
func (s *Session) claim(keyID string) error {
	canonical := canonicalKeyID(keyID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.usedKeys == nil {
		s.usedKeys = make(map[string]struct{})
	}
	if _, used := s.usedKeys[canonical]; used {
		return fmt.Errorf("seedlayer: qkd key id %q already used in this session", canonical)
	}
	s.usedKeys[canonical] = struct{}{}
	return nil
}

// KeyUsed reports whether keyID has already been claimed by the session. The
// comparison is on the canonical spelling, so it answers for every spelling of
// the same key (W5c).
func (s *Session) KeyUsed(keyID string) bool {
	if s == nil {
		return false
	}
	canonical := canonicalKeyID(keyID)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, used := s.usedKeys[canonical]
	return used
}

// canonicalKeyID is the spelling a key ID is remembered and compared in. A
// UUID-shaped ID is lowercased because RFC 9562 makes the hex fields
// case-insensitive; an ID that is not UUID-shaped is opaque and keeps its case
// exactly as written (W5c).
//
// The rules are the etsi package's rules, restated here rather than imported:
// the seed layer keeps its own narrow interface to the key management entity
// and does not depend on a particular client implementation.
func canonicalKeyID(id string) string {
	if isUUID(id) {
		return strings.ToLower(id)
	}
	return id
}

// isUUID reports whether s is a UUID in the canonical 8-4-4-4-12 hex form, with
// either case of hex digit.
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
			switch {
			case c >= '0' && c <= '9':
			case c >= 'a' && c <= 'f':
			case c >= 'A' && c <= 'F':
			default:
				return false
			}
		}
	}
	return true
}

// isNilKME reports whether kme is nil, including a typed nil pointer stored in
// the interface.
func isNilKME(kme KME) bool {
	return isNilValue(kme)
}

// isNilRequester reports whether r is nil, including a typed nil pointer
// stored in the interface.
func isNilRequester(r Requester) bool {
	return isNilValue(r)
}

// isNilValue reports whether v is nil, including a typed nil pointer stored
// in an interface.
func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}
