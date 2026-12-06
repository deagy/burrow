package etsi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// FuzzETSIKeyResponse drives decodeKeyResponse over arbitrary response bytes.
// The body is KME-controlled, so two properties must hold for every input:
//
//   - never panic, and on success the Key is fully valid: the ID is a UUID in
//     canonical (lowercased) spelling and the material is exactly KeyLen bytes;
//   - on failure the error never carries key material — the base64 key value the
//     response supplied must not appear in the error text, because the error is
//     surfaced into logs and evidence and a leaked key is a secret disclosure.
//
// Mutation: widening the success contract (e.g. dropping the `len(material) !=
// KeyLen` check, or returning the raw ID instead of canonicalKeyID) lets an
// out-of-contract Key succeed -> the success assertions fail; echoing the key
// value into an error (instead of the bare shape-only sentinel) -> the leak check
// fails -> FuzzETSIKeyResponse red.
func FuzzETSIKeyResponse(f *testing.F) {
	goodKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xa5}, KeyLen))
	f.Add([]byte(`{"keys":[{"key_ID":"11111111-2222-3333-4444-555555555555","key":"` + goodKey + `"}]}`))
	f.Add([]byte(`{"keys":[{"key_ID":"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE","key":"` + goodKey + `"}]}`)) // uppercase UUID -> canonicalized
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`{"keys":[{"key_ID":"not-a-uuid","key":"` + goodKey + `"}]}`))
	f.Add([]byte(`{"keys":[{"key_ID":"11111111-2222-3333-4444-555555555555","key":"AAAA"}]}`))                                                   // short material
	f.Add([]byte(`{"keys":[{"key_ID":"11111111-2222-3333-4444-555555555555","key":"!!!notbase64!!!"}]}`))                                        // bad base64
	f.Add([]byte(`{"keys":[{"key_ID":"11111111-2222-3333-4444-555555555555","key":"` + goodKey + `"},{"key_ID":"2","key":"` + goodKey + `"}]}`)) // two keys
	f.Add([]byte(`{}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := decodeKeyResponse(bytes.NewReader(data))
		if err != nil {
			assertNoKeyMaterialInErr(t, data, err)
			return
		}
		if key == nil {
			t.Fatal("decodeKeyResponse returned a nil key with a nil error")
		}
		if !isUUID(key.ID) {
			t.Fatalf("success returned a non-UUID key ID %q", key.ID)
		}
		if key.ID != strings.ToLower(key.ID) {
			t.Fatalf("success returned a non-canonical key ID %q (must be lowercased)", key.ID)
		}
		if key.ID != canonicalKeyID(key.ID) {
			t.Fatalf("success key ID %q is not in canonical form", key.ID)
		}
		if len(key.Material) != KeyLen {
			t.Fatalf("success key material is %d bytes, want %d", len(key.Material), KeyLen)
		}
	})
}

// assertNoKeyMaterialInErr re-reads the single key value from the response shape
// and fails if a failure error echoes it back. Only applied when exactly one key
// is present and its value is long enough to be a real key encoding, so short
// coincidental substrings never cause a false positive.
func assertNoKeyMaterialInErr(t *testing.T, data []byte, err error) {
	t.Helper()
	var payload struct {
		Keys []struct {
			KeyID string `json:"key_ID"`
			Key   string `json:"key"`
		} `json:"keys"`
	}
	if json.Unmarshal(data, &payload) != nil || len(payload.Keys) != 1 {
		return
	}
	val := payload.Keys[0].Key
	if len(val) < 16 {
		return
	}
	if strings.Contains(err.Error(), val) {
		t.Fatalf("error leaked the key value into %q", err)
	}
	if mat, derr := base64.StdEncoding.DecodeString(val); derr == nil && len(mat) > 0 {
		if strings.Contains(err.Error(), string(mat)) {
			t.Fatalf("error leaked the decoded key material into %q", err)
		}
	}
}
