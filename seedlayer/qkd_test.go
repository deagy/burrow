package seedlayer

import (
	"bytes"
	"context"
	"errors"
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

	seed, err := QKDSeed(context.Background(), QKDConfig{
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

	seed, err := QKDSeed(context.Background(), QKDConfig{KeyID: "err-key-1"}, kme)
	if err == nil {
		t.Fatal("expected an error when the kme fails")
	}
	if seed != nil {
		t.Fatalf("expected no seed, got %+v", seed)
	}
}

// TestQKDEmptyKeyID pins that an empty key ID is rejected before the KME is
// contacted.
func TestQKDEmptyKeyID(t *testing.T) {
	kme := &mockKME{material: bytes.Repeat([]byte{0x22}, SeedLen)}

	if _, err := QKDSeed(context.Background(), QKDConfig{}, kme); err == nil {
		t.Fatal("expected an error for an empty key id")
	}
	if got := kme.callCount(); got != 0 {
		t.Errorf("kme called %d times, want 0: an empty key id must be rejected before the kme is contacted", got)
	}
}

// TestQKDNilKME pins that a missing KME client is an error.
func TestQKDNilKME(t *testing.T) {
	if _, err := QKDSeed(context.Background(), QKDConfig{KeyID: "nil-kme-1"}, nil); err == nil {
		t.Fatal("expected an error for a nil kme")
	}
	var typed *mockKME
	if _, err := QKDSeed(context.Background(), QKDConfig{KeyID: "nil-kme-2"}, typed); err == nil {
		t.Fatal("expected an error for a typed nil kme")
	}
}

// TestQKDShortMaterial pins that key material shorter than the seed length is
// rejected.
func TestQKDShortMaterial(t *testing.T) {
	kme := &mockKME{material: bytes.Repeat([]byte{0x33}, 16)}

	seed, err := QKDSeed(context.Background(), QKDConfig{KeyID: "short-key-1"}, kme)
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

	seed, err := QKDRequest(context.Background(), QKDConfig{SAEID: "sae-mock-a"}, r)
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

// TestQKDRequestNilRequester pins that a missing requester is an error.
func TestQKDRequestNilRequester(t *testing.T) {
	if _, err := QKDRequest(context.Background(), QKDConfig{}, nil); err == nil {
		t.Fatal("expected an error for a nil requester")
	}
	var typed *mockRequester
	if _, err := QKDRequest(context.Background(), QKDConfig{}, typed); err == nil {
		t.Fatal("expected an error for a typed nil requester")
	}
}

// TestQKDRequestShortMaterial pins that key material shorter than the seed
// length is rejected.
func TestQKDRequestShortMaterial(t *testing.T) {
	r := &mockRequester{material: bytes.Repeat([]byte{0x55}, 16), keyID: "22222222-3333-4444-5555-666666666666"}

	seed, err := QKDRequest(context.Background(), QKDConfig{}, r)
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

	seed, err := QKDRequest(context.Background(), QKDConfig{}, r)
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

	seed, err := QKDRequest(context.Background(), QKDConfig{}, r)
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

	seed, err := QKDRequest(context.Background(), QKDConfig{Timeout: 50 * time.Millisecond}, r)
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
