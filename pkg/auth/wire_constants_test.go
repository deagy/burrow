package auth

import (
	"encoding/hex"
	"testing"
)

// TestTranscriptGoldens pins the exact v2 transcript bytes — both forms —
// over a fixed input set so a domain-tag bump (burrow:auth:v2→v3 or the
// server-specific tag), a clientID field drop, or a field-order change turns
// the test red even when both local sides change the construction together.
//
// Mutation demonstrated red: dropping clientID from both transcripts, or
// bumping either authInfo label, turns this pin red against HEAD.
func TestTranscriptGoldens(t *testing.T) {
	mode := byte(0x01) // stdio
	challenge := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	clientID := "client-42"
	kemPublicKey := make([]byte, 32)
	kemCiphertext := make([]byte, 32)
	for i := 0; i < 32; i++ {
		kemPublicKey[i] = byte(0x10 + i)
		kemCiphertext[i] = byte(0x30 + i)
	}

	wantTranscript := "627572726f773a617574683a76320130313233343536373839616263646566303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566636c69656e742d3432101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"
	wantServerTranscript := "627572726f773a617574683a76323a7365727665720130313233343536373839616263646566303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566636c69656e742d3432101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"

	if out := transcript(mode, challenge, clientID, kemPublicKey, kemCiphertext); hex.EncodeToString(out) != wantTranscript {
		t.Fatalf("transcript hex = %s\nwant %s", hex.EncodeToString(out), wantTranscript)
	}
	if out := serverTranscript(mode, challenge, clientID, kemPublicKey, kemCiphertext); hex.EncodeToString(out) != wantServerTranscript {
		t.Fatalf("serverTranscript hex = %s\nwant %s", hex.EncodeToString(out), wantServerTranscript)
	}
	// Field binding: changing clientID changes the transcript; a field-drop
	// mutant is invisible to a golden that only pinned the first field.
	if hex.EncodeToString(transcript(mode, challenge, "client-43", kemPublicKey, kemCiphertext)) == wantTranscript {
		t.Fatal("transcript did not change when clientID changed")
	}
	if hex.EncodeToString(serverTranscript(mode, challenge, "client-43", kemPublicKey, kemCiphertext)) == wantServerTranscript {
		t.Fatal("serverTranscript did not change when clientID changed")
	}
	if hex.EncodeToString(transcript(mode, challenge, clientID, kemPublicKey, kemCiphertext)) ==
		hex.EncodeToString(serverTranscript(mode, challenge, clientID, kemPublicKey, kemCiphertext)) {
		t.Fatal("transcript and serverTranscript produced identical bytes; the domain tags do not separate")
	}
}

// TestKeyExchangeTranscriptFieldBinding pins that the transcript binds every
// documented field: any one mutated field changes the bytes.
func TestKeyExchangeTranscriptFieldBinding(t *testing.T) {
	mode := byte(0x01)
	challenge := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	clientID := "client-42"
	kemPublicKey := make([]byte, 32)
	kemCiphertext := make([]byte, 32)
	for i := 0; i < 32; i++ {
		kemPublicKey[i] = byte(0x10 + i)
		kemCiphertext[i] = byte(0x30 + i)
	}
	base := hex.EncodeToString(transcript(mode, challenge, clientID, kemPublicKey, kemCiphertext))
	serverBase := hex.EncodeToString(serverTranscript(mode, challenge, clientID, kemPublicKey, kemCiphertext))

	t.Run("mode", func(t *testing.T) {
		if hex.EncodeToString(transcript(mode^0x01, challenge, clientID, kemPublicKey, kemCiphertext)) == base {
			t.Fatal("transcript did not change when the mode byte changed")
		}
	})
	t.Run("challenge", func(t *testing.T) {
		mut := append([]byte(nil), challenge...)
		mut[0] ^= 0xff
		if hex.EncodeToString(transcript(mode, mut, clientID, kemPublicKey, kemCiphertext)) == base {
			t.Fatal("transcript did not change when the challenge changed")
		}
	})
	t.Run("kemPublicKey", func(t *testing.T) {
		mut := append([]byte(nil), kemPublicKey...)
		mut[0] ^= 0xff
		if hex.EncodeToString(transcript(mode, challenge, clientID, mut, kemCiphertext)) == base {
			t.Fatal("transcript did not change when the KEM public key changed")
		}
	})
	t.Run("kemCiphertext", func(t *testing.T) {
		mut := append([]byte(nil), kemCiphertext...)
		mut[0] ^= 0xff
		if hex.EncodeToString(transcript(mode, challenge, clientID, kemPublicKey, mut)) == base {
			t.Fatal("transcript did not change when the KEM ciphertext changed")
		}
	})
	t.Run("server serverTranscript mode", func(t *testing.T) {
		if hex.EncodeToString(serverTranscript(mode^0x01, challenge, clientID, kemPublicKey, kemCiphertext)) == serverBase {
			t.Fatal("serverTranscript did not change when the mode byte changed")
		}
	})
	t.Run("server serverTranscript kemCiphertext", func(t *testing.T) {
		mut := append([]byte(nil), kemCiphertext...)
		mut[0] ^= 0xff
		if hex.EncodeToString(serverTranscript(mode, challenge, clientID, kemPublicKey, mut)) == serverBase {
			t.Fatal("serverTranscript did not change when the KEM ciphertext changed")
		}
	})
}
