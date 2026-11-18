package seedlayer

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestQKDConfigCleartextEndpoint pins U10 in the seed layer: a QKDConfig that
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
			KeyID:  "u10-seed-refused",
			SAEID:  "sae-u10",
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
			KeyID:        "u10-seed-allowed",
			SAEID:        "sae-u10",
			InsecureHTTP: true,
		}, kme)
		if err != nil {
			t.Fatalf("QKDSeed with InsecureHTTP: %v", err)
		}
		if seed == nil || seed.KeyID != "u10-seed-allowed" {
			t.Fatalf("seed = %+v, want the fetched seed", seed)
		}
	})

	t.Run("https accepted without the flag", func(t *testing.T) {
		kme := &mockKME{material: material}
		if _, err := NewSession().QKDSeed(context.Background(), QKDConfig{
			KMEURL: secure.URL,
			KeyID:  "u10-seed-https",
			SAEID:  "sae-u10",
		}, kme); err != nil {
			t.Fatalf("QKDSeed over an https endpoint: %v", err)
		}
	})

	t.Run("request path refused without the flag", func(t *testing.T) {
		r := &mockRequester{material: material, keyID: "u10-req-refused"}
		_, err := NewSession().QKDRequest(context.Background(), QKDConfig{
			KMEURL: plain.URL,
			SAEID:  "sae-u10",
		}, r)
		if err == nil || !strings.Contains(err.Error(), `is cleartext; set InsecureHTTP to allow`) {
			t.Fatalf("QKDRequest error = %v, want the cleartext refusal", err)
		}
		if n := r.callCount(); n != 0 {
			t.Fatalf("the requester was contacted %d times despite the refused endpoint", n)
		}
	})

	t.Run("request path accepted with the flag", func(t *testing.T) {
		r := &mockRequester{material: material, keyID: "u10-req-allowed"}
		seed, err := NewSession().QKDRequest(context.Background(), QKDConfig{
			KMEURL:       plain.URL,
			SAEID:        "sae-u10",
			InsecureHTTP: true,
		}, r)
		if err != nil {
			t.Fatalf("QKDRequest with InsecureHTTP: %v", err)
		}
		if seed == nil || seed.KeyID != "u10-req-allowed" {
			t.Fatalf("seed = %+v, want the requested seed", seed)
		}
	})
}
