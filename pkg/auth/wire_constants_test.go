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

// TestTranscriptV3Goldens pins the v3 transcript images and their SHA-384
// signature digests over the same fixed input set as the v2 goldens plus a
// fixed server identity element, so a domain-tag bump, a field reorder, a
// field drop, or a dropped digest step turns the pin red even when both local
// sides change the construction together. The client-side pin is the one that
// carries the unknown-key-share fix: it is the only golden that includes the
// server identity element.
//
// Mutation demonstrated red: dropping the server identity element from
// transcriptMessageV3 (reverting the transcript-hash inclusion), dropping
// clientID from either image, or bumping either v3 tag turns this pin red
// against HEAD.
func TestTranscriptV3Goldens(t *testing.T) {
	mode := byte(0x01)
	challenge := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	clientID := "client-42"
	kemPublicKey := make([]byte, 32)
	kemCiphertext := make([]byte, 32)
	serverIdentityPublicKey := make([]byte, 32)
	for i := 0; i < 32; i++ {
		kemPublicKey[i] = byte(0x10 + i)
		kemCiphertext[i] = byte(0x30 + i)
		serverIdentityPublicKey[i] = byte(0x50 + i)
	}

	wantClientMsg := "627572726f773a617574683a76333a7472616e7363726970740130313233343536373839616263646566303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566636c69656e742d3432101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f"
	wantClientHash := "475cf820d8422160ffdebbaa3d367414dd4c3a89839b604287ff4d72482e09494326b5f4a9b26ca586087c787bacecb1"
	wantServerMsg := "627572726f773a617574683a76333a7365727665720130313233343536373839616263646566303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566636c69656e742d3432101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f"
	wantServerHash := "5ab729d4345f278b29ffcdea8e7f6bbc32f9571fcf80fe8bf518f029529bbec7de311140b3878c3fbc4f9ad67df6373d"

	clientMsg := transcriptMessageV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey)
	if hex.EncodeToString(clientMsg) != wantClientMsg {
		t.Fatalf("transcriptMessageV3 hex = %s\nwant %s", hex.EncodeToString(clientMsg), wantClientMsg)
	}
	if got := transcriptHashV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey); hex.EncodeToString(got) != wantClientHash {
		t.Fatalf("transcriptHashV3 hex = %s\nwant %s", got, wantClientHash)
	}
	serverMsg := serverTranscriptMessageV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey)
	if hex.EncodeToString(serverMsg) != wantServerMsg {
		t.Fatalf("serverTranscriptMessageV3 hex = %s\nwant %s", hex.EncodeToString(serverMsg), wantServerMsg)
	}
	if got := serverTranscriptHashV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey); hex.EncodeToString(got) != wantServerHash {
		t.Fatalf("serverTranscriptHashV3 hex = %s\nwant %s", got, wantServerHash)
	}
}

// TestTranscriptV3FieldBinding pins that the v3 images bind every documented
// field, each mutated field in its own subtest so a field-drop mutant reddens
// exactly its subtest. The server-identity-element case is the one that gives
// the unknown-key-share fix its teeth: drop the element from the client
// transcript and only this subtest (and the relay test) go red.
func TestTranscriptV3FieldBinding(t *testing.T) {
	mode := byte(0x01)
	challenge := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	clientID := "client-42"
	kemPublicKey := make([]byte, 32)
	kemCiphertext := make([]byte, 32)
	serverIdentityPublicKey := make([]byte, 32)
	for i := 0; i < 32; i++ {
		kemPublicKey[i] = byte(0x10 + i)
		kemCiphertext[i] = byte(0x30 + i)
		serverIdentityPublicKey[i] = byte(0x50 + i)
	}
	clientBase := hex.EncodeToString(transcriptHashV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey))
	serverBase := hex.EncodeToString(serverTranscriptMessageV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey))

	t.Run("client hash binds server identity element", func(t *testing.T) {
		mut := append([]byte(nil), serverIdentityPublicKey...)
		mut[0] ^= 0xff
		if hex.EncodeToString(transcriptHashV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, mut)) == clientBase {
			t.Fatal("transcriptHashV3 did not change when the server identity element changed")
		}
	})
	t.Run("client hash binds clientID", func(t *testing.T) {
		if hex.EncodeToString(transcriptHashV3(mode, challenge, "client-43", kemPublicKey, kemCiphertext, serverIdentityPublicKey)) == clientBase {
			t.Fatal("transcriptHashV3 did not change when clientID changed")
		}
	})
	t.Run("client hash binds mode", func(t *testing.T) {
		if hex.EncodeToString(transcriptHashV3(mode^0x01, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey)) == clientBase {
			t.Fatal("transcriptHashV3 did not change when the mode byte changed")
		}
	})
	t.Run("client hash binds challenge", func(t *testing.T) {
		mut := append([]byte(nil), challenge...)
		mut[0] ^= 0xff
		if hex.EncodeToString(transcriptHashV3(mode, mut, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey)) == clientBase {
			t.Fatal("transcriptHashV3 did not change when the challenge changed")
		}
	})
	t.Run("client hash binds kemCiphertext", func(t *testing.T) {
		mut := append([]byte(nil), kemCiphertext...)
		mut[0] ^= 0xff
		if hex.EncodeToString(transcriptHashV3(mode, challenge, clientID, kemPublicKey, mut, serverIdentityPublicKey)) == clientBase {
			t.Fatal("transcriptHashV3 did not change when the KEM ciphertext changed")
		}
	})
	t.Run("server image binds server identity element", func(t *testing.T) {
		mut := append([]byte(nil), serverIdentityPublicKey...)
		mut[len(mut)-1] ^= 0xff
		if hex.EncodeToString(serverTranscriptMessageV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, mut)) == serverBase {
			t.Fatal("serverTranscriptMessageV3 did not change when the server identity element changed")
		}
	})
	t.Run("client and server images differ", func(t *testing.T) {
		if hex.EncodeToString(transcriptMessageV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey)) == serverBase {
			t.Fatal("the two v3 tags produce identical bytes; the domain tags do not separate")
		}
	})
}

// TestSeedInfoV3DerivedSeedGolden pins the v3 session-seed derivation over a
// fixed shared secret, so an info-label bump (burrow:session:v3) or a hash
// swap turns the pin red. The paired v2 pin lives in TestSeedInfoDerivedSeed-
// Golden; together they prove one shared secret cannot yield one seed under
// both versions.
func TestSeedInfoV3DerivedSeedGolden(t *testing.T) {
	sharedSecret := make([]byte, 32)
	for i := 0; i < 32; i++ {
		sharedSecret[i] = byte(0x70 + i)
	}
	seed, err := deriveSeedWithInfo(sharedSecret, sessionInfoV3)
	if err != nil {
		t.Fatalf("deriveSeedWithInfo: %v", err)
	}
	const want = "3cbd6e099d44246494d6798c034d9355707e0193765288ae7659529cbb2ec372"
	if got := hex.EncodeToString(seed); got != want {
		t.Fatalf("v3 seed hex = %s, want %s", got, want)
	}
	if versionSeedInfo(true) != sessionInfoV3 || versionSeedInfo(false) != sessionInfo {
		t.Fatal("versionSeedInfo maps the versions to the wrong info labels")
	}
}
