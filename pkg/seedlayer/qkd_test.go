package seedlayer

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
