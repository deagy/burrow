// Known-answer test for the retained v3 transcript, the byte image the kept
// one-shot v3 path signs (track AGP4). The one-shot stdio peer performs no
// identity exchange and keeps the v3 tunnel hello, so the v3 transcript it signs
// is pinned here as a known answer, following the pinned-hex-literal precedent
// in wire_constants_test.go.
//
// The mode byte is 0x00, the stdio mode wireMode assigns to the one-shot path;
// the existing TestTranscriptV3Goldens pins the packet-mode (0x01) image over
// the same field set, so this pin complements it rather than duplicating it.
//
// Provenance of the pinned bytes: pinned from production code. Every value here
// is what the production transcript builders (transcriptMessageV3,
// transcriptHashV3, serverTranscriptMessageV3, serverTranscriptHashV3) actually
// produce on this toolchain over the fixed input set below — read from the code
// and recorded, not reconstructed from expectation.
package auth

import (
	"encoding/hex"
	"testing"
)

// TestV3StdioTranscriptGoldens pins the retained v3 transcript images and their
// SHA-384 signature digests for the stdio mode byte (0x00) the kept one-shot
// path signs, over the same fixed input set as the packet-mode v3 goldens plus
// the fixed server identity element. A domain-tag bump, a field reorder, a field
// drop, a mode-byte change, or a dropped digest step turns the pin red even when
// both local sides change the construction together.
func TestV3StdioTranscriptGoldens(t *testing.T) {
	mode := byte(0x00) // stdio, the mode wireMode assigns to the one-shot path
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

	wantClientMsg := "627572726f773a617574683a76333a7472616e7363726970740030313233343536373839616263646566303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566636c69656e742d3432101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f"
	wantClientHash := "b850c14f1d0efa8c07f3997be8e2bf8c8951a419a5c7674ef795426184edc428cf28c76a69c0712b7bde46e449884b2f"
	wantServerMsg := "627572726f773a617574683a76333a7365727665720030313233343536373839616263646566303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566636c69656e742d3432101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f"
	wantServerHash := "777f956fd3df982ffd13e39f9de922cc20c20631ad1468f8b5aae83280f51ea31036b3d6263859c383301e2af439d716"

	clientMsg := transcriptMessageV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey)
	if hex.EncodeToString(clientMsg) != wantClientMsg {
		t.Fatalf("transcriptMessageV3 hex = %s\nwant %s", hex.EncodeToString(clientMsg), wantClientMsg)
	}
	if got := transcriptHashV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey); hex.EncodeToString(got) != wantClientHash {
		t.Fatalf("transcriptHashV3 hex = %s\nwant %s", hex.EncodeToString(got), wantClientHash)
	}
	serverMsg := serverTranscriptMessageV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey)
	if hex.EncodeToString(serverMsg) != wantServerMsg {
		t.Fatalf("serverTranscriptMessageV3 hex = %s\nwant %s", hex.EncodeToString(serverMsg), wantServerMsg)
	}
	if got := serverTranscriptHashV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey); hex.EncodeToString(got) != wantServerHash {
		t.Fatalf("serverTranscriptHashV3 hex = %s\nwant %s", hex.EncodeToString(got), wantServerHash)
	}
}

// TestV3StdioTranscriptSensitivity pins that the retained stdio transcript is not
// vacuous: the mode byte binds the image (the stdio 0x00 image differs from the
// packet 0x01 image), the client and server domain tags separate, and mutating
// any bound field changes the digest. A mutation that should matter turns the
// pin red.
func TestV3StdioTranscriptSensitivity(t *testing.T) {
	mode := byte(0x00)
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

	t.Run("mode byte binds the image", func(t *testing.T) {
		// The stdio image must differ from the packet-mode image: the mode byte
		// is bound into the transcript.
		if hex.EncodeToString(transcriptHashV3(mode^0x01, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey)) == clientBase {
			t.Fatal("transcriptHashV3 did not change when the mode byte changed")
		}
	})
	t.Run("clientID binds the digest", func(t *testing.T) {
		if hex.EncodeToString(transcriptHashV3(mode, challenge, "client-43", kemPublicKey, kemCiphertext, serverIdentityPublicKey)) == clientBase {
			t.Fatal("transcriptHashV3 did not change when clientID changed")
		}
	})
	t.Run("server identity element binds the digest", func(t *testing.T) {
		mut := append([]byte(nil), serverIdentityPublicKey...)
		mut[0] ^= 0xff
		if hex.EncodeToString(transcriptHashV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, mut)) == clientBase {
			t.Fatal("transcriptHashV3 did not change when the server identity element changed")
		}
	})
	t.Run("client and server images differ", func(t *testing.T) {
		if hex.EncodeToString(transcriptMessageV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, serverIdentityPublicKey)) == serverBase {
			t.Fatal("the two v3 tags produce identical bytes; the domain tags do not separate")
		}
	})
}
