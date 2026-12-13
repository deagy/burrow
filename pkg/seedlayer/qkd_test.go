package seedlayer

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockKME is a KME that returns canned key material.
type mockKME struct {
	mu       sync.Mutex
	calls    int
	lastID   string
	material []byte
	err      error
}

// FetchKey records the call and returns the canned material or error.
func (m *mockKME) FetchKey(ctx context.Context, keyID string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	m.lastID = keyID
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.err != nil {
		return nil, m.err
	}
	return append([]byte(nil), m.material...), nil
}

// callCount reports how many times the KME was contacted.
func (m *mockKME) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// TestQKDSeedMock pins the happy path: a mock KME hands over a fixed 32-byte
// key and the seed carries the key ID, the key source ID, and the method.
func TestQKDSeedMock(t *testing.T) {
	key := bytes.Repeat([]byte{0xA5}, SeedLen)
	kme := &mockKME{material: key}

	session := NewSession()
	seed, err := session.QKDSeed(context.Background(), QKDConfig{
		KeyID: "kme-key-mock-1",
		SAEID: "sae-mock-1",
	}, kme)
	if err != nil {
		t.Fatalf("QKDSeed: %v", err)
	}
	if seed == nil {
		t.Fatal("QKDSeed returned no seed")
	}
	if seed.KeyID != "kme-key-mock-1" {
		t.Errorf("key id = %q, want %q", seed.KeyID, "kme-key-mock-1")
	}
	if seed.KeySourceID != "sae-mock-1" {
		t.Errorf("key source id = %q, want %q", seed.KeySourceID, "sae-mock-1")
	}
	if seed.Method != MethodQKD {
		t.Errorf("method = %q, want %q", seed.Method, MethodQKD)
	}
	if len(seed.Bytes) != SeedLen {
		t.Errorf("seed length = %d, want %d", len(seed.Bytes), SeedLen)
	}
	if !bytes.Equal(seed.Bytes, key) {
		t.Error("the seed must carry the key material the kme returned")
	}
	if seed.Consumed {
		t.Error("a fresh seed must not be consumed")
	}
	if got := kme.callCount(); got != 1 {
		t.Errorf("kme called %d times, want 1", got)
	}
	if kme.lastID != "kme-key-mock-1" {
		t.Errorf("kme was asked for key %q, want %q", kme.lastID, "kme-key-mock-1")
	}
}

// TestQKDKeyReuse pins the one-key-per-session rule: after the seed is
// zeroized, a second fetch of the same key ID is rejected and never reaches
// the KME.
func TestQKDKeyReuse(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, SeedLen)
	kme := &mockKME{material: key}
	session := NewSession()
	cfg := QKDConfig{KeyID: "reuse-key-1"}

	seed, err := session.QKDSeed(context.Background(), cfg, kme)
	if err != nil {
		t.Fatalf("QKDSeed: %v", err)
	}
	if seed.Consumed {
		t.Fatal("a fresh seed must not be consumed")
	}

	Zeroize(seed)
	if !seed.Consumed {
		t.Error("Zeroize must mark the seed consumed")
	}
	if len(seed.Bytes) != 0 {
		t.Error("Zeroize must clear the seed bytes")
	}

	if _, err := session.QKDSeed(context.Background(), cfg, kme); err == nil {
		t.Fatal("expected an error when a key id is reused in the same session")
	} else if !strings.Contains(err.Error(), "already used") {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := kme.callCount(); got != 1 {
		t.Errorf("kme called %d times, want 1: a reused key id must not reach the kme", got)
	}
	if !session.KeyUsed("reuse-key-1") {
		t.Error("the session must remember the key id it handed out")
	}
}

// TestQKDFetchError pins the fail-closed path: a failing KME yields an error
// and no seed.
func TestQKDFetchError(t *testing.T) {
	kme := &mockKME{err: errors.New("kme pool empty")}

	session := NewSession()
	seed, err := session.QKDSeed(context.Background(), QKDConfig{KeyID: "err-key-1"}, kme)
	if err == nil {
		t.Fatal("expected an error when the kme fails")
	}
	if !strings.Contains(err.Error(), "pool empty") {
		t.Fatalf("the kme failure must reach the caller, not a different rejection: %v", err)
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
}

// TestQKDEmptyKeyID pins that an empty key ID is rejected before the KME is
// contacted.
func TestQKDEmptyKeyID(t *testing.T) {
	kme := &mockKME{material: bytes.Repeat([]byte{0x22}, SeedLen)}

	if _, err := NewSession().QKDSeed(context.Background(), QKDConfig{}, kme); err == nil {
		t.Fatal("expected an error for an empty key id")
	}
	if got := kme.callCount(); got != 0 {
		t.Errorf("kme called %d times, want 0: an empty key id must be rejected before the kme is contacted", got)
	}
}

// TestQKDNilKME pins that a missing KME client is an error.
func TestQKDNilKME(t *testing.T) {
	if _, err := NewSession().QKDSeed(context.Background(), QKDConfig{KeyID: "nil-kme-1"}, nil); err == nil {
		t.Fatal("expected an error for a nil kme")
	}
	var typed *mockKME
	if _, err := NewSession().QKDSeed(context.Background(), QKDConfig{KeyID: "nil-kme-2"}, typed); err == nil {
		t.Fatal("expected an error for a typed nil kme")
	}
}

// TestQKDShortMaterial pins that key material shorter than the seed length is
// rejected.
func TestQKDShortMaterial(t *testing.T) {
	kme := &mockKME{material: bytes.Repeat([]byte{0x33}, 16)}

	seed, err := NewSession().QKDSeed(context.Background(), QKDConfig{KeyID: "short-key-1"}, kme)
	if err == nil {
		t.Fatal("expected an error for key material shorter than 32 bytes")
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
}

// mockRequester is a key management entity that mints a key on request.
type mockRequester struct {
	mu       sync.Mutex
	calls    int
	material []byte
	keyID    string
	err      error
	block    bool
	deadline bool
}

// RequestKey records the call and returns the canned material and key ID.
//
// A blocking requester waits for the context to end, which is how the
// timeout is pinned.
func (m *mockRequester) RequestKey(ctx context.Context) ([]byte, string, error) {
	m.mu.Lock()
	m.calls++
	material := append([]byte(nil), m.material...)
	keyID := m.keyID
	err := m.err
	block := m.block
	if _, ok := ctx.Deadline(); ok {
		m.deadline = true
	}
	m.mu.Unlock()

	if block {
		<-ctx.Done()
		return nil, "", ctx.Err()
	}
	if err != nil {
		return nil, "", err
	}
	return material, keyID, nil
}

// callCount reports how many times the requester was contacted.
func (m *mockRequester) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// hadDeadline reports whether the requester saw a deadline on its context.
func (m *mockRequester) hadDeadline() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deadline
}

// TestQKDRequestMock pins the happy path: a mock requester mints a key and
// the seed carries the KME-assigned key ID, the key source ID, and the
// method.
func TestQKDRequestMock(t *testing.T) {
	material := bytes.Repeat([]byte{0xB1}, SeedLen)
	keyID := "6f1c2f3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f"
	r := &mockRequester{material: material, keyID: keyID}

	seed, err := NewSession().QKDRequest(context.Background(), QKDConfig{SAEID: "sae-mock-a"}, r)
	if err != nil {
		t.Fatalf("QKDRequest: %v", err)
	}
	if seed == nil {
		t.Fatal("QKDRequest returned no seed")
	}
	if seed.KeyID != keyID {
		t.Errorf("key id = %q, want %q", seed.KeyID, keyID)
	}
	if seed.KeySourceID != "sae-mock-a" {
		t.Errorf("key source id = %q, want %q", seed.KeySourceID, "sae-mock-a")
	}
	if seed.Method != MethodQKD {
		t.Errorf("method = %q, want %q", seed.Method, MethodQKD)
	}
	if len(seed.Bytes) != SeedLen {
		t.Errorf("seed length = %d, want %d", len(seed.Bytes), SeedLen)
	}
	if seed.Consumed {
		t.Error("a fresh seed must not be consumed")
	}
	want, err := deriveSeedBytes(material, HashSHA384)
	if err != nil {
		t.Fatalf("deriveSeedBytes: %v", err)
	}
	if !bytes.Equal(seed.Bytes, want) {
		t.Error("the seed must carry the key material the kme returned, normalized the same way as the fetch path")
	}
	if got := r.callCount(); got != 1 {
		t.Errorf("kme called %d times, want 1", got)
	}
}

// TestQKDRequestKeyReuse pins the one-key-per-session rule: a second request
// that returns a key ID the session already handed out is rejected.
func TestQKDRequestKeyReuse(t *testing.T) {
	keyID := "11111111-2222-3333-4444-555555555555"
	r := &mockRequester{material: bytes.Repeat([]byte{0x44}, SeedLen), keyID: keyID}
	session := NewSession()
	cfg := QKDConfig{SAEID: "sae-mock-b"}

	seed, err := session.QKDRequest(context.Background(), cfg, r)
	if err != nil {
		t.Fatalf("QKDRequest: %v", err)
	}
	if seed.Consumed {
		t.Fatal("a fresh seed must not be consumed")
	}
	Zeroize(seed)

	// The KME assigns the key ID, so the second request reaches the KME
	// before the session can reject the key ID it already used.
	if _, err := session.QKDRequest(context.Background(), cfg, r); err == nil {
		t.Fatal("expected an error when the kme returns a key id the session already used")
	} else if !strings.Contains(err.Error(), "already used") {
		t.Fatalf("unexpected error: %v", err)
	}
	if !session.KeyUsed(keyID) {
		t.Error("the session must remember the key id it handed out")
	}
}

// TestQKDSessionsDoNotShareKeyIDs pins the other half of the one-key-per-
// session rule: the guard is scoped to a session, not to the process. The
// same key id claimed by two different sessions is accepted on both paths —
// a QKD pool recycles its key labels across sessions, and a process-wide
// guard (the shape this replaces) made every session after the first fail.
func TestQKDSessionsDoNotShareKeyIDs(t *testing.T) {
	key := bytes.Repeat([]byte{0x77}, SeedLen)
	cfg := QKDConfig{KeyID: "shared-across-sessions-1"}

	if _, err := NewSession().QKDSeed(context.Background(), cfg, &mockKME{material: key}); err != nil {
		t.Fatalf("first session QKDSeed: %v", err)
	}
	second := NewSession()
	if _, err := second.QKDSeed(context.Background(), cfg, &mockKME{material: key}); err != nil {
		t.Fatalf("second session QKDSeed with the same key id: %v", err)
	}
	if _, err := second.QKDSeed(context.Background(), cfg, &mockKME{material: key}); err == nil {
		t.Fatal("the same session must still reject its own reused key id")
	}

	minted := "33333333-4444-5555-6666-777777777777"
	if _, err := NewSession().QKDRequest(context.Background(), QKDConfig{}, &mockRequester{material: key, keyID: minted}); err != nil {
		t.Fatalf("first session QKDRequest: %v", err)
	}
	if _, err := NewSession().QKDRequest(context.Background(), QKDConfig{}, &mockRequester{material: key, keyID: minted}); err != nil {
		t.Fatalf("second session QKDRequest with the same key id: %v", err)
	}
}

// TestQKDRequestNilRequester pins that a missing requester is an error.
func TestQKDRequestNilRequester(t *testing.T) {
	if _, err := NewSession().QKDRequest(context.Background(), QKDConfig{}, nil); err == nil {
		t.Fatal("expected an error for a nil requester")
	}
	var typed *mockRequester
	if _, err := NewSession().QKDRequest(context.Background(), QKDConfig{}, typed); err == nil {
		t.Fatal("expected an error for a typed nil requester")
	}
}

// TestQKDRequestShortMaterial pins that key material shorter than the seed
// length is rejected.
func TestQKDRequestShortMaterial(t *testing.T) {
	r := &mockRequester{material: bytes.Repeat([]byte{0x55}, 16), keyID: "22222222-3333-4444-5555-666666666666"}

	seed, err := NewSession().QKDRequest(context.Background(), QKDConfig{}, r)
	if err == nil {
		t.Fatal("expected an error for key material shorter than 32 bytes")
	}
	if !errors.Is(err, ErrShortMaterial) {
		t.Fatalf("unexpected error: %v", err)
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
}

// TestQKDRequestEmptyKeyID pins that a key ID the KME did not assign is
// rejected.
func TestQKDRequestEmptyKeyID(t *testing.T) {
	r := &mockRequester{material: bytes.Repeat([]byte{0x66}, SeedLen), keyID: ""}

	seed, err := NewSession().QKDRequest(context.Background(), QKDConfig{}, r)
	if err == nil {
		t.Fatal("expected an error for an empty key id")
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
}

// TestQKDRequestTransportError pins the fail-closed path: a failing KME
// yields an error and no seed.
func TestQKDRequestTransportError(t *testing.T) {
	r := &mockRequester{err: errors.New("kme pool empty")}

	seed, err := NewSession().QKDRequest(context.Background(), QKDConfig{}, r)
	if err == nil {
		t.Fatal("expected an error when the kme fails")
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
}

// TestQKDRequestTimeout pins that cfg.Timeout bounds the request.
func TestQKDRequestTimeout(t *testing.T) {
	r := &mockRequester{block: true}

	seed, err := NewSession().QKDRequest(context.Background(), QKDConfig{Timeout: 50 * time.Millisecond}, r)
	if err == nil {
		t.Fatal("expected an error when the request times out")
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
	if !r.hadDeadline() {
		t.Error("the requester must see a deadline on its context")
	}
}

// TestQKDSessionSingleUseIgnoresUUIDCase pins the reuse guard: a
// key is one key whatever case the KME spells its UUID in, because RFC 9562
// makes the hex fields case-insensitive. The second spelling is refused, and it
// is refused by the guard rather than by the KME, so the key is never fetched
// a second time.
func TestQKDSessionSingleUseIgnoresUUIDCase(t *testing.T) {
	const (
		canonical = "6f1c2f3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f"
		variant   = "6F1C2F3E-4A5B-4C6D-8E9F-0A1B2C3D4E5F"
	)
	kme := &mockKME{material: bytes.Repeat([]byte{0x11}, SeedLen)}
	session := NewSession()

	seed, err := session.QKDSeed(context.Background(), QKDConfig{KeyID: variant}, kme)
	if err != nil {
		t.Fatalf("fetch with the upper-case id: %v", err)
	}
	if seed.KeyID != canonical {
		t.Errorf("seed key id = %q, want the canonical %q", seed.KeyID, canonical)
	}
	if !session.KeyUsed(canonical) {
		t.Error("a claim made through the variant spelling does not show in the canonical form")
	}

	if _, err := session.QKDSeed(context.Background(), QKDConfig{KeyID: canonical}, kme); err == nil {
		t.Fatal("the second spelling of one uuid key id was handed out as a new key")
	} else if !strings.Contains(err.Error(), "already used") {
		t.Errorf("err = %v, want the single-use error", err)
	}
	if got := kme.callCount(); got != 1 {
		t.Errorf("kme calls = %d, want 1: the guard must refuse before the fetch", got)
	}
}

// TestQKDSessionKeepsOpaqueKeyIDsCaseSensitive pins the other half of the rule:
// an id that is not UUID-shaped carries no case-insensitivity agreement, so two
// spellings of it stay two ids and each may be handed out.
func TestQKDSessionKeepsOpaqueKeyIDsCaseSensitive(t *testing.T) {
	kme := &mockKME{material: bytes.Repeat([]byte{0x22}, SeedLen)}
	session := NewSession()

	for _, id := range []string{"Vendor-Key-A", "vendor-key-a"} {
		seed, err := session.QKDSeed(context.Background(), QKDConfig{KeyID: id}, kme)
		if err != nil {
			t.Fatalf("fetch %q: %v", id, err)
		}
		if seed.KeyID != id {
			t.Errorf("seed key id = %q, want the opaque id as given %q", seed.KeyID, id)
		}
	}
	if got := kme.callCount(); got != 2 {
		t.Errorf("kme calls = %d, want 2: both spellings are separate keys", got)
	}
	if session.KeyUsed("VENDOR-KEY-A") {
		t.Error("an opaque id never claimed is reported as used")
	}
}

// TestQKDRequestRecordsTheCanonicalKeyID pins the mint path: the id the KME
// assigns is recorded, and looked up, in canonical form, so a session that
// mints twice and is answered with the same uuid in the other case still sees
// one key.
func TestQKDRequestRecordsTheCanonicalKeyID(t *testing.T) {
	const (
		canonical = "1b4e28ba-2fa1-4d1d-883f-8b9f6b3a1f6c"
		variant   = "1B4E28BA-2FA1-4D1D-883F-8B9F6B3A1F6C"
	)
	minted := bytes.Repeat([]byte{0x33}, SeedLen)
	session := NewSession()

	seed, err := session.QKDRequest(context.Background(), QKDConfig{}, &mockRequester{material: minted, keyID: variant})
	if err != nil {
		t.Fatalf("first mint: %v", err)
	}
	if seed.KeyID != canonical {
		t.Errorf("seed key id = %q, want the canonical %q", seed.KeyID, canonical)
	}
	if !session.KeyUsed(canonical) || !session.KeyUsed(variant) {
		t.Error("the minted id must be findable in either spelling")
	}

	if _, err := session.QKDRequest(context.Background(), QKDConfig{}, &mockRequester{material: minted, keyID: canonical}); err == nil {
		t.Fatal("a mint that returned the other spelling of a used id was accepted")
	} else if !strings.Contains(err.Error(), "already used") {
		t.Errorf("err = %v, want the single-use error", err)
	}
}

// TestQKDConfigCleartextEndpoint pins cleartext-endpoint refusal in the seed layer: a QKDConfig that
// names an http:// KME endpoint is refused unless InsecureHTTP is set, before
// the KME is contacted, and the refusal carries the pinned message. An
// https endpoint, and any endpoint with InsecureHTTP set, passes.
func TestQKDConfigCleartextEndpoint(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotImplemented)
	}))
	t.Cleanup(plain.Close)
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotImplemented)
	}))
	t.Cleanup(secure.Close)

	material := bytes.Repeat([]byte{0xB7}, SeedLen)

	t.Run("cleartext refused without the flag", func(t *testing.T) {
		kme := &mockKME{material: material}
		_, err := NewSession().QKDSeed(context.Background(), QKDConfig{
			KMEURL: plain.URL,
			KeyID:  "kme-seed-refused",
			SAEID:  "sae-kme",
		}, kme)
		if err == nil || !strings.Contains(err.Error(), `is cleartext; set InsecureHTTP to allow`) {
			t.Fatalf("QKDSeed error = %v, want the cleartext refusal", err)
		}
		if n := kme.callCount(); n != 0 {
			t.Fatalf("the KME was contacted %d times despite the refused endpoint", n)
		}
	})

	t.Run("cleartext accepted with the flag", func(t *testing.T) {
		kme := &mockKME{material: material}
		seed, err := NewSession().QKDSeed(context.Background(), QKDConfig{
			KMEURL:       plain.URL,
			KeyID:        "kme-seed-allowed",
			SAEID:        "sae-kme",
			InsecureHTTP: true,
		}, kme)
		if err != nil {
			t.Fatalf("QKDSeed with InsecureHTTP: %v", err)
		}
		if seed == nil || seed.KeyID != "kme-seed-allowed" {
			t.Fatalf("seed = %+v, want the fetched seed", seed)
		}
	})

	t.Run("https accepted without the flag", func(t *testing.T) {
		kme := &mockKME{material: material}
		if _, err := NewSession().QKDSeed(context.Background(), QKDConfig{
			KMEURL: secure.URL,
			KeyID:  "kme-seed-https",
			SAEID:  "sae-kme",
		}, kme); err != nil {
			t.Fatalf("QKDSeed over an https endpoint: %v", err)
		}
	})

	t.Run("request path refused without the flag", func(t *testing.T) {
		r := &mockRequester{material: material, keyID: "kme-req-refused"}
		_, err := NewSession().QKDRequest(context.Background(), QKDConfig{
			KMEURL: plain.URL,
			SAEID:  "sae-kme",
		}, r)
		if err == nil || !strings.Contains(err.Error(), `is cleartext; set InsecureHTTP to allow`) {
			t.Fatalf("QKDRequest error = %v, want the cleartext refusal", err)
		}
		if n := r.callCount(); n != 0 {
			t.Fatalf("the requester was contacted %d times despite the refused endpoint", n)
		}
	})

	t.Run("request path accepted with the flag", func(t *testing.T) {
		r := &mockRequester{material: material, keyID: "kme-req-allowed"}
		seed, err := NewSession().QKDRequest(context.Background(), QKDConfig{
			KMEURL:       plain.URL,
			SAEID:        "sae-kme",
			InsecureHTTP: true,
		}, r)
		if err != nil {
			t.Fatalf("QKDRequest with InsecureHTTP: %v", err)
		}
		if seed == nil || seed.KeyID != "kme-req-allowed" {
			t.Fatalf("seed = %+v, want the requested seed", seed)
		}
	})
}

// blockingKME is a KME that never answers until its context ends, which is how
// the fetch deadline is pinned.
type blockingKME struct {
	mu       sync.Mutex
	calls    int
	deadline bool
}

// FetchKey records the call and blocks until the context ends.
func (m *blockingKME) FetchKey(ctx context.Context, keyID string) ([]byte, error) {
	m.mu.Lock()
	m.calls++
	if _, ok := ctx.Deadline(); ok {
		m.deadline = true
	}
	m.mu.Unlock()
	<-ctx.Done()
	return nil, ctx.Err()
}

// callCount reports how many times the KME was contacted.
func (m *blockingKME) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// hadDeadline reports whether the KME saw a deadline on its context.
func (m *blockingKME) hadDeadline() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deadline
}

// TestQKDFetchAfterVerificationZeroFetchesOnUnverifiedSignature pins the
// fetch-after-verification property of the one-key model: a client whose flight-3
// signature did not verify is refused by name before the KME is contacted, so a
// forged key ID costs zero fetches and consumes nothing. A verified signature
// fetches exactly once and consumes the key ID in the daemon's store.
func TestQKDFetchAfterVerificationZeroFetchesOnUnverifiedSignature(t *testing.T) {
	const keyID = "9d2f1c3a-5b6e-4f70-8a1b-2c3d4e5f6a7b"
	kme := &mockKME{material: bytes.Repeat([]byte{0xC1}, SeedLen)}
	store, err := NewConsumedIDStore(filepath.Join(t.TempDir(), "consumed.txt"), 0)
	if err != nil {
		t.Fatalf("NewConsumedIDStore: %v", err)
	}
	session := NewSession()
	cfg := QKDConfig{KeyID: keyID, SAEID: "sae-verified"}

	// The unverified signal is refused by name, before any network work.
	seed, err := session.QKDSeedVerified(context.Background(), cfg, kme, store, false)
	if err == nil {
		t.Fatal("expected the named refusal for an unverified client signature")
	}
	if !errors.Is(err, ErrQKDFetchUnverified) {
		t.Fatalf("err = %v, want ErrQKDFetchUnverified", err)
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
	if got := kme.callCount(); got != 0 {
		t.Errorf("kme called %d times, want 0: a corrupted client signature must cost zero fetches", got)
	}
	if store.Len() != 0 {
		t.Errorf("store holds %d ids, want 0: an unverified refusal must not consume the key id", store.Len())
	}

	// The verified signal fetches once and consumes the id.
	seed, err = session.QKDSeedVerified(context.Background(), cfg, kme, store, true)
	if err != nil {
		t.Fatalf("QKDSeedVerified with a verified signature: %v", err)
	}
	if seed == nil {
		t.Fatal("QKDSeedVerified returned no seed")
	}
	if got := kme.callCount(); got != 1 {
		t.Errorf("kme called %d times, want 1", got)
	}
	if !store.IsConsumed(keyID) {
		t.Error("the verified fetch must consume the key id in the daemon's store")
	}
}

// TestQKDKeyNeverReusedAcrossSessions pins the daemon-scoped consumed-ID store
// of contract §3.6: one key per session, enforced across sessions and across a
// restart. Scope (per daemon), bound, eviction rule, and behaviour after restart
// are each asserted. A consumed ID presented again is refused by name, before
// the KME is contacted.
func TestQKDKeyNeverReusedAcrossSessions(t *testing.T) {
	const (
		canonical = "6f1c2f3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f"
		variant   = "6F1C2F3E-4A5B-4C6D-8E9F-0A1B2C3D4E5F"
	)
	dir := t.TempDir()
	path := filepath.Join(dir, "consumed-ids.txt")

	store, err := NewConsumedIDStore(path, 0)
	if err != nil {
		t.Fatalf("NewConsumedIDStore: %v", err)
	}
	key := bytes.Repeat([]byte{0xD7}, SeedLen)

	// Scope: the first session of the daemon consumes the key.
	kme := &mockKME{material: key}
	if _, err := NewSession().QKDSeedVerified(context.Background(), QKDConfig{KeyID: canonical}, kme, store, true); err != nil {
		t.Fatalf("first session QKDSeedVerified: %v", err)
	}
	if got := kme.callCount(); got != 1 {
		t.Fatalf("kme called %d times, want 1", got)
	}

	// A second session presenting the same consumed ID is refused by name, and
	// the refusal happens before the KME is contacted.
	refused := &mockKME{material: key}
	if _, err := NewSession().QKDSeedVerified(context.Background(), QKDConfig{KeyID: canonical}, refused, store, true); err == nil {
		t.Fatal("expected the consumed key id to be refused across sessions")
	} else if !errors.Is(err, ErrConsumedID) {
		t.Fatalf("err = %v, want the named consumed-id refusal", err)
	}
	if got := refused.callCount(); got != 0 {
		t.Errorf("kme called %d times, want 0: a consumed id must be refused before the fetch", got)
	}

	// The other case of the same UUID is the same key: RFC 9562 makes the hex
	// fields case-insensitive, so the store remembers the canonical spelling.
	variantKME := &mockKME{material: key}
	if _, err := NewSession().QKDSeedVerified(context.Background(), QKDConfig{KeyID: variant}, variantKME, store, true); err == nil {
		t.Fatal("the other spelling of a consumed uuid was accepted as a new key")
	} else if !errors.Is(err, ErrConsumedID) {
		t.Fatalf("err = %v, want the named consumed-id refusal", err)
	}
	if got := variantKME.callCount(); got != 0 {
		t.Errorf("kme called %d times, want 0: the canonical refusal must precede the fetch", got)
	}

	// Behaviour after restart: the store is file-backed, so a restarted daemon
	// loads the consumed IDs and the replay window does not reopen. An empty
	// store after restart would be exactly the replay window §3.6 forbids.
	restarted, err := NewConsumedIDStore(path, 0)
	if err != nil {
		t.Fatalf("NewConsumedIDStore after restart: %v", err)
	}
	if !restarted.IsConsumed(canonical) || !restarted.IsConsumed(variant) {
		t.Error("a restarted store must still hold the consumed id in canonical form")
	}
	restartKME := &mockKME{material: key}
	if _, err := NewSession().QKDSeedVerified(context.Background(), QKDConfig{KeyID: canonical}, restartKME, restarted, true); err == nil {
		t.Fatal("a consumed id was accepted after a restart")
	} else if !errors.Is(err, ErrConsumedID) {
		t.Fatalf("err = %v, want the named consumed-id refusal", err)
	}
	if got := restartKME.callCount(); got != 0 {
		t.Errorf("kme called %d times, want 0: the post-restart refusal must precede the fetch", got)
	}

	// Bound and eviction: the store holds at most Capacity ids; when full, the
	// oldest is evicted to make room for the newest (the stated FIFO rule).
	bounded, err := NewConsumedIDStore(filepath.Join(dir, "bounded.txt"), 2)
	if err != nil {
		t.Fatalf("NewConsumedIDStore with capacity: %v", err)
	}
	if bounded.Capacity() != 2 {
		t.Fatalf("capacity = %d, want 2", bounded.Capacity())
	}
	const (
		id1 = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		id2 = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
		id3 = "cccccccc-cccc-cccc-cccc-cccccccccccc"
	)
	for _, id := range []string{id1, id2, id3} {
		if err := bounded.Consume(id); err != nil {
			t.Fatalf("Consume(%q): %v", id, err)
		}
	}
	if bounded.Len() != 2 {
		t.Errorf("store holds %d ids, want the bound of 2: an unbounded set is a memory leak", bounded.Len())
	}
	if bounded.IsConsumed(id1) {
		t.Error("the oldest id must be evicted when the store is full")
	}
	if !bounded.IsConsumed(id2) || !bounded.IsConsumed(id3) {
		t.Error("the two newest ids must still be held")
	}
	// The eviction rule is stated, not hidden: beyond the bound, an evicted id
	// may be presented again, which is the bounded-memory trade §3.6 accepts.
	if err := bounded.Consume(id1); err != nil {
		t.Errorf("an evicted id presented again must be accepted within the bound: %v", err)
	}
	if bounded.Len() != 2 || !bounded.IsConsumed(id1) {
		t.Errorf("after re-consuming the evicted id: len = %d, id1 held = %v", bounded.Len(), bounded.IsConsumed(id1))
	}
}

// TestQKDConsumedIDStoreLastNamesTheNewestConsumption pins the latest-ID
// accessor the status document's qkd_key_id field reads from: Last reports
// the most recently consumed canonical ID, empty before any consumption, and
// still names an ID whose fetch then failed — recording happens before the
// fetch runs, so the claim survives a refused fetch.
func TestQKDConsumedIDStoreLastNamesTheNewestConsumption(t *testing.T) {
	store, err := NewConsumedIDStore(filepath.Join(t.TempDir(), "last.txt"), 0)
	if err != nil {
		t.Fatalf("NewConsumedIDStore: %v", err)
	}
	if got := store.Last(); got != "" {
		t.Errorf("Last on an empty store = %q, want the empty string", got)
	}
	const first = "dddddddd-dddd-dddd-dddd-dddddddddddd"
	const second = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
	if err := store.Consume(first); err != nil {
		t.Fatalf("Consume(%q): %v", first, err)
	}
	if got := store.Last(); got != first {
		t.Errorf("Last after one consumption = %q, want %q", got, first)
	}
	if err := store.Consume(second); err != nil {
		t.Fatalf("Consume(%q): %v", second, err)
	}
	if got := store.Last(); got != second {
		t.Errorf("Last after two consumptions = %q, want the newest %q", got, second)
	}
	// The canonical spelling: a differently-cased presentation of the same
	// UUID is refused, and Last keeps the canonical form of the newest ID.
	if err := store.Consume(strings.ToUpper(second)); err == nil {
		t.Error("a replayed ID in another spelling must be refused")
	}
	if got := store.Last(); got != second {
		t.Errorf("Last after a refused replay = %q, want the canonical %q", got, second)
	}
}

// TestQKDSessionMixPutsQKDInputLast pins the contract §5 mixing shape: the QKD
// input goes LAST, after the suite's own contributions, through the single
// shared HKDF helper with the §5 label, SHA-384 fixed, and a nil salt. The
// ordering is load-bearing (SP 800-56C: the approved secret stays first), and
// the 32-byte law is unchanged: short material rejected, long material
// normalized.
func TestQKDSessionMixPutsQKDInputLast(t *testing.T) {
	kemSS := bytes.Repeat([]byte{0x11}, 32)
	xSS := bytes.Repeat([]byte{0x22}, 32)
	qkdKey := bytes.Repeat([]byte{0x33}, SeedLen)

	got, err := MixSessionSeed(kemSS, xSS, qkdKey)
	if err != nil {
		t.Fatalf("MixSessionSeed: %v", err)
	}
	if len(got) != SeedLen {
		t.Fatalf("seed length = %d, want %d", len(got), SeedLen)
	}

	// The §5 shape: ikm = kemSS ‖ xSS ‖ qkdKey, label burrow:session:v4:qkd,
	// SHA-384, nil salt — through the shared HKDF helper.
	ikmLast := make([]byte, 0, len(kemSS)+len(xSS)+SeedLen)
	ikmLast = append(ikmLast, kemSS...)
	ikmLast = append(ikmLast, xSS...)
	ikmLast = append(ikmLast, qkdKey...)
	want, err := deriveBytes(HashSHA384, ikmLast, sessionQKDInfo)
	if err != nil {
		t.Fatalf("deriveBytes: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Error("MixSessionSeed must append the qkd input last through the shared hkdf helper with the §5 label")
	}

	// The ordering assertion: QKD first derives different bytes. If the qkd
	// input were mixed first, this equality would hold and the position would
	// be cosmetic rather than load-bearing.
	ikmFirst := make([]byte, 0, len(kemSS)+len(xSS)+SeedLen)
	ikmFirst = append(ikmFirst, qkdKey...)
	ikmFirst = append(ikmFirst, kemSS...)
	ikmFirst = append(ikmFirst, xSS...)
	firstBytes, err := deriveBytes(HashSHA384, ikmFirst, sessionQKDInfo)
	if err != nil {
		t.Fatalf("deriveBytes: %v", err)
	}
	if bytes.Equal(got, firstBytes) {
		t.Error("qkd-first and qkd-last derivations must differ: the ordering pins qkd last")
	}

	// Suite 0x01 carries no X25519 contribution: an empty xSS is the 0x01 shape.
	got01, err := MixSessionSeed(kemSS, nil, qkdKey)
	if err != nil {
		t.Fatalf("MixSessionSeed without xSS: %v", err)
	}
	ikm01 := make([]byte, 0, len(kemSS)+SeedLen)
	ikm01 = append(ikm01, kemSS...)
	ikm01 = append(ikm01, qkdKey...)
	want01, err := deriveBytes(HashSHA384, ikm01, sessionQKDInfo)
	if err != nil {
		t.Fatalf("deriveBytes: %v", err)
	}
	if !bytes.Equal(got01, want01) {
		t.Error("the 0x01 shape must mix kemSS then qkdKey, with no xSS")
	}

	// The 32-byte law is unchanged: short QKD material is rejected.
	if _, err := MixSessionSeed(kemSS, xSS, bytes.Repeat([]byte{0x44}, 16)); err == nil {
		t.Fatal("expected ErrShortMaterial for qkd material shorter than 32 bytes")
	} else if !errors.Is(err, ErrShortMaterial) {
		t.Fatalf("err = %v, want ErrShortMaterial", err)
	}

	// Longer QKD material is normalized down to the 32-byte law before it is
	// appended, so the output stays exactly SeedLen bytes.
	long, err := MixSessionSeed(kemSS, xSS, bytes.Repeat([]byte{0x55}, 64))
	if err != nil {
		t.Fatalf("MixSessionSeed with long qkd material: %v", err)
	}
	if len(long) != SeedLen {
		t.Errorf("seed length = %d, want %d: the 32-byte law is unchanged", len(long), SeedLen)
	}
}

// TestQKDSessionMixNotHybridSeed pins that HybridSeed is not on the session
// path: for identical inputs, the §5 chain derivation and the hybrid
// derivation differ — the hybrid puts the QKD half first and labels with the
// seed-layer label, while the session mix puts the QKD input last under the §5
// label. A session seed produced by the §5 seam is therefore not a hybrid seed.
func TestQKDSessionMixNotHybridSeed(t *testing.T) {
	qkdKey := bytes.Repeat([]byte{0x77}, SeedLen)
	pqcSS := bytes.Repeat([]byte{0x88}, 32)

	qkdSeed := &Seed{Bytes: append([]byte(nil), qkdKey...), Method: MethodQKD, KeyID: "mix-witness-key"}
	pqcSeed := &Seed{Bytes: append([]byte(nil), pqcSS...), Method: MethodPQC}

	hybrid, err := HybridSeed(context.Background(), HybridConfig{}, qkdSeed, pqcSeed)
	if err != nil {
		t.Fatalf("HybridSeed: %v", err)
	}
	sessionMix, err := MixSessionSeed(pqcSS, nil, qkdKey)
	if err != nil {
		t.Fatalf("MixSessionSeed: %v", err)
	}
	if bytes.Equal(sessionMix, hybrid.Bytes) {
		t.Error("the session-path mix must not equal the hybrid derivation: HybridSeed is not on this path")
	}
}

// TestQKDAsymmetricFetchNamedRefusal pins the fail-closed asymmetric path: one
// end's KME down means the fetch fails with the cause named, no seed is
// produced, the KME counter increments (the request reached the KME and was
// refused, not skipped), and the consumed-id store holds the key even when the
// fetch failed — the fail-closed claim semantics of the session guard.
func TestQKDAsymmetricFetchNamedRefusal(t *testing.T) {
	const keyID = "a1b2c3d4-e5f6-4708-9a1b-2c3d4e5f6a7b"
	kme := &mockKME{err: errors.New("kme pool empty")}
	store, err := NewConsumedIDStore(filepath.Join(t.TempDir(), "asym.txt"), 0)
	if err != nil {
		t.Fatalf("NewConsumedIDStore: %v", err)
	}

	seed, err := NewSession().QKDSeedVerified(context.Background(), QKDConfig{KeyID: keyID}, kme, store, true)
	if err == nil {
		t.Fatal("expected the fetch failure to reach the caller")
	}
	if !strings.Contains(err.Error(), "pool empty") {
		t.Fatalf("the kme failure must be named, not swallowed: %v", err)
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
	if got := kme.callCount(); got != 1 {
		t.Errorf("kme called %d times, want 1: the asymmetric fetch must increment the counter", got)
	}
	if !store.IsConsumed(keyID) {
		t.Error("the consumed-id store must hold the key id even when the fetch failed")
	}
}

// TestQKDFetchDeadlineBoundary pins the owner's bounded knobs: the ruled poll
// interval and fetch deadline are shipped as documented defaults, and cfg.Timeout
// bounds a single fetch — a KME that never answers is refused when the deadline
// ends, and the KME saw the deadline on its context.
func TestQKDFetchDeadlineBoundary(t *testing.T) {
	if DefaultQKDPollInterval != 250*time.Millisecond {
		t.Errorf("poll interval = %v, want the ruled 250ms", DefaultQKDPollInterval)
	}
	if DefaultQKDFetchDeadline != 2*time.Second {
		t.Errorf("fetch deadline = %v, want the ruled 2s", DefaultQKDFetchDeadline)
	}

	store, err := NewConsumedIDStore(filepath.Join(t.TempDir(), "deadline.txt"), 0)
	if err != nil {
		t.Fatalf("NewConsumedIDStore: %v", err)
	}
	kme := &blockingKME{}
	seed, err := NewSession().QKDSeedVerified(context.Background(), QKDConfig{
		KeyID:   "deadline-key-1",
		Timeout: 50 * time.Millisecond,
	}, kme, store, true)
	if err == nil {
		t.Fatal("expected the fetch deadline to refuse the fetch")
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
	if !kme.hadDeadline() {
		t.Error("the kme must see a deadline on its context")
	}
	if got := kme.callCount(); got != 1 {
		t.Errorf("kme called %d times, want 1", got)
	}
}

// TestQKDVerifiedRequiresStoreAndSession pins the caller errors of the
// orchestration seam: a nil consumed-id store and a nil session are refused
// before the KME is contacted, because without them the daemon-scoped guard and
// the per-session guard — and with them the replay defence — are absent.
func TestQKDVerifiedRequiresStoreAndSession(t *testing.T) {
	kme := &mockKME{material: bytes.Repeat([]byte{0x99}, SeedLen)}
	cfg := QKDConfig{KeyID: "requires-store-1"}

	if _, err := NewSession().QKDSeedVerified(context.Background(), cfg, kme, nil, true); err == nil {
		t.Fatal("expected an error for a nil consumed-id store")
	}
	if got := kme.callCount(); got != 0 {
		t.Errorf("kme called %d times, want 0: a nil store must be refused before the fetch", got)
	}

	store, err := NewConsumedIDStore(filepath.Join(t.TempDir(), "nil-session.txt"), 0)
	if err != nil {
		t.Fatalf("NewConsumedIDStore: %v", err)
	}
	var nilSession *Session
	if _, err := nilSession.QKDSeedVerified(context.Background(), cfg, kme, store, true); err == nil {
		t.Fatal("expected an error for a nil session")
	}
	if got := kme.callCount(); got != 0 {
		t.Errorf("kme called %d times, want 0: a nil session must be refused before the fetch", got)
	}
	if store.Len() != 0 {
		t.Errorf("store holds %d ids, want 0: a nil session must be refused before the consume", store.Len())
	}
}
