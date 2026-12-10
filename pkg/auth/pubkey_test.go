package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The literals below come from a scratch probe that ran Go's own
// ed25519.Verify against them.
const (
	// identityKeyHex is the canonical compressed encoding of the Ed25519
	// identity element: 0x01 followed by 31 zero bytes.
	identityKeyHex = "0100000000000000000000000000000000000000000000000000000000000000"
	// forgedSigHex is the universal forgery under that key: R is the identity
	// point encoding, S is zero. [S]B = identity and [k]A = identity for any
	// k, so the verification equation holds for ANY message.
	forgedSigHex = "0100000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000"
	// smallOrderHex is the standard order-8 (small-order) group element.
	smallOrderHex = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
)

// Every encoding Go's verifier decodes to a small-order point, including the
// non-canonical ones the earlier exact-match check let through: the
// identity point with the x sign bit set (01…80) and unreduced as p+1
// (eeff…7f / eeff…ff), y = 0 with the sign bit (00…80) or unreduced as p
// (edff…7f / edff…ff), and the order-2 point y = -1 unreduced as p-1
// (ecff…7f / ecff…ff). All decode to the same small-order points and must
// be refused at intake.
const (
	identitySignHex = "0100000000000000000000000000000000000000000000000000000000000080"
	identityP1AHex  = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
	identityP1BHex  = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	zeroSignHex     = "0000000000000000000000000000000000000000000000000000000000000080"
	zeroPAHex       = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
	zeroPBHex       = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	order2AHex      = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
	order2BHex      = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	// smallOrderSignHex is smallOrderHex with the x sign bit set: the
	// negation of the same order-8 point.
	smallOrderSignHex = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
	// smallOrder2Hex / smallOrder2SignHex are the other order-8 y value
	// (2707385501144840649318225287225658788936804267575313519463743609750303402022)
	// with each sign bit.
	smallOrder2Hex     = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
	smallOrder2SignHex = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
)

// TestSmallOrderVariantsVerify pins the attack that made the exact-match list
// bypassable: the non-canonical small-order encodings are accepted by
// ed25519.Verify itself. The identity encodings verify the R=identity, S=0
// forgery for EVERY message; the order-4 and order-2 encodings verify it for
// about one message in four / two, so the tests below search a fixed set of
// messages and require at least one hit (the expected hit count is ~64 and
// ~128 out of 256; zero hits would be astronomically unlikely).
func TestSmallOrderVariantsVerify(t *testing.T) {
	sig, err := hex.DecodeString(forgedSigHex)
	if err != nil {
		t.Fatalf("decode forged signature: %v", err)
	}
	for _, tc := range []struct {
		name string
		hexs []string
	}{
		{"identity", []string{identityKeyHex, identitySignHex, identityP1AHex, identityP1BHex}},
		{"order-4", []string{zeroSignHex, zeroPAHex, zeroPBHex}},
		{"order-2", []string{order2AHex, order2BHex}},
		{"order-8", []string{smallOrderHex, smallOrderSignHex, smallOrder2Hex, smallOrder2SignHex}},
	} {
		for _, kh := range tc.hexs {
			key := mustHexKey(t, kh)
			t.Run(tc.name+"/"+kh[:8], func(t *testing.T) {
				if err := ValidatePublicKey(key); err == nil {
					t.Fatalf("ValidatePublicKey accepted %s (%s point)", kh, tc.name)
				}
				hits := 0
				for i := 0; i < 256; i++ {
					msg := []byte("burrow forgery probe " + string(rune('A'+i/26)) + string(rune('a'+i%26)))
					if ed25519.Verify(key, msg, sig) {
						hits++
					}
				}
				switch tc.name {
				case "identity":
					if hits != 256 {
						t.Fatalf("identity encoding %s: forged signature verified %d/256, want 256", kh, hits)
					}
				default:
					if hits == 0 {
						t.Fatalf("%s encoding %s: the R=identity,S=0 forgery never verified (expected roughly one hit per message order)", tc.name, kh)
					}
				}
			})
		}
	}
}

func mustHexKey(t *testing.T, s string) ed25519.PublicKey {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %s: %v", s, err)
	}
	return ed25519.PublicKey(raw)
}

// TestIdentityElementForgeryVerifies pins the pre-fix state that made this
// rejection necessary: Go's own ed25519.Verify accepts the universal forgery under the
// identity-element key (and under the all-zero key) for any message. Verify
// itself cannot reject it — only intake can.
func TestIdentityElementForgeryVerifies(t *testing.T) {
	identity := mustHexKey(t, identityKeyHex)
	zero := make(ed25519.PublicKey, ed25519.PublicKeySize)
	sig, err := hex.DecodeString(forgedSigHex)
	if err != nil {
		t.Fatalf("decode forged signature: %v", err)
	}
	msgA := []byte("burrow degenerate key forge probe")
	msgB := []byte("a completely different message")

	if !ed25519.Verify(identity, msgA, sig) || !ed25519.Verify(identity, msgB, sig) {
		t.Fatal("the identity-element key must verify the forged signature for ANY message (the forgery the intake check refuses)")
	}
	if !ed25519.Verify(zero, msgA, sig) {
		t.Fatal("the all-zero key must verify the same forged signature (the forgery the intake check refuses)")
	}
	// A real key rejects it: the forgery is specific to the degenerate keys.
	real := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2A}, ed25519.SeedSize)).
		Public().(ed25519.PublicKey)
	if ed25519.Verify(real, msgA, sig) {
		t.Fatal("a real key must not accept the forged signature")
	}
}

// TestValidatePublicKey is the intake table: every encoding of a small-order
// point — canonical and non-canonical — is refused, real keys pass.
func TestValidatePublicKey(t *testing.T) {
	real := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize)).
		Public().(ed25519.PublicKey)
	cases := []struct {
		name    string
		key     ed25519.PublicKey
		wantErr string
	}{
		{"identity element", mustHexKey(t, identityKeyHex), "identity element"},
		{"identity sign bit", mustHexKey(t, identitySignHex), "identity element"},
		{"identity p+1 (a)", mustHexKey(t, identityP1AHex), "identity element"},
		{"identity p+1 (b)", mustHexKey(t, identityP1BHex), "identity element"},
		{"all zero", make(ed25519.PublicKey, ed25519.PublicKeySize), "all-zero"},
		{"all zero sign bit", mustHexKey(t, zeroSignHex), "all-zero"},
		{"all zero p (a)", mustHexKey(t, zeroPAHex), "order 4"},
		{"all zero p (b)", mustHexKey(t, zeroPBHex), "order 4"},
		{"order 2 (a)", mustHexKey(t, order2AHex), "order 2"},
		{"order 2 (b)", mustHexKey(t, order2BHex), "order 2"},
		{"order 8", mustHexKey(t, smallOrderHex), "order 8"},
		{"order 8 sign bit", mustHexKey(t, smallOrderSignHex), "order 8"},
		{"order 8 second y", mustHexKey(t, smallOrder2Hex), "order 8"},
		{"order 8 second y sign", mustHexKey(t, smallOrder2SignHex), "order 8"},
		{"real key", real, ""},
		{"short", make(ed25519.PublicKey, 31), "32 bytes"},
		{"long", append(mustHexKey(t, identityKeyHex), 0), "32 bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePublicKey(tc.key)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidatePublicKey: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidatePublicKey error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

// TestKeyRingRejectsDegenerateKeys: the ring refuses the forgeable keys at
// intake, naming the client, on both the entry API and the clients.json file.
func TestKeyRingRejectsDegenerateKeys(t *testing.T) {
	real := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, ed25519.SeedSize)).
		Public().(ed25519.PublicKey)
	for name, key := range map[string]ed25519.PublicKey{
		"identity element": mustHexKey(t, identityKeyHex),
		"all zero":         make(ed25519.PublicKey, ed25519.PublicKeySize),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: testBundleOf(key)}})
			if err == nil {
				t.Fatal("NewKeyRing accepted a degenerate key")
			}
			if !strings.Contains(err.Error(), "alice") {
				t.Errorf("NewKeyRing error does not name the client: %v", err)
			}
			path := filepath.Join(t.TempDir(), "clients.json")
			hexKey := hex.EncodeToString(testBundleOf(key))
			body := `{"clients":[{"id":"alice","alg":"` + ringV2Suite + `","public_key":"` + hexKey + `","tun_ip":"10.77.0.2"}]}`
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = LoadKeyRing(path)
			if err == nil {
				t.Fatal("LoadKeyRing accepted a degenerate key")
			}
			if !strings.Contains(err.Error(), "alice") {
				t.Errorf("LoadKeyRing error does not name the client: %v", err)
			}
		})
	}
	// A healthy ring still loads.
	if _, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: testBundleOf(real)}}); err != nil {
		t.Fatalf("NewKeyRing rejected a real key: %v", err)
	}
}

// TestClientEstablishRejectsForgedIdentity drives the wire intake: a
// man-in-the-middle relays a real handshake but replaces the server identity
// element and proof with a small-order identity-point key (canonical and
// non-canonical encodings) and the universal forgery. Before the intake
// check existed the client would have
// accepted it (the forgery verifies against that key for any transcript);
// the intake check must reject every encoding of it instead. In v3 the
// rejection fires at the step-2 element — before the client signs anything.
func TestClientEstablishRejectsForgedIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		keyHex string
	}{
		{"canonical", identityKeyHex},
		{"sign bit", identitySignHex},
		{"unreduced p+1", identityP1AHex},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testForgedIdentity(t, tc.keyHex)
		})
	}
}

func testForgedIdentity(t *testing.T, keyHex string) {
	t.Helper()
	const clientID = "alice"
	clientSeed := bytes.Repeat([]byte{0x44}, ed25519.SeedSize)
	serverSeed := bytes.Repeat([]byte{0x55}, ed25519.SeedSize)
	ring, err := NewKeyRing([]Entry{{ID: clientID, Alg: ringV2Suite, PublicKey: testBundleFromSeed(clientSeed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	clientConn, relayCli := net.Pipe()
	relaySrv, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = relayCli.Close() }()
	defer func() { _ = relaySrv.Close() }()
	defer func() { _ = serverConn.Close() }()

	forgedProof := make([]byte, 0, identityProofSize)
	forgedProof = append(forgedProof, mustHexKey(t, keyHex)...)
	sig, err := hex.DecodeString(forgedSigHex)
	if err != nil {
		t.Fatalf("decode forged signature: %v", err)
	}
	forgedProof = append(forgedProof, sig...)

	// Relay: client -> server verbatim; server -> client verbatim up to the
	// challenge, then the forged key in place of the v3 step-2 identity
	// element (and the forged proof behind it, which the client correctly
	// never reaches). The exchange is lockstep with fixed-size fields, so
	// byte offsets are exact.
	go func() {
		_, _ = io.Copy(relaySrv, relayCli)
	}()
	go func() {
		hdr := make([]byte, kemPublicKeySize+challengeSize)
		if _, err := io.ReadFull(relaySrv, hdr); err != nil {
			return
		}
		if _, err := relayCli.Write(hdr); err != nil {
			return
		}
		// Swallow the real 32-byte element, present the forged key instead.
		real := make([]byte, serverPublicKeySize)
		if _, err := io.ReadFull(relaySrv, real); err != nil {
			return
		}
		if _, err := relayCli.Write(mustHexKey(t, keyHex)); err != nil {
			return
		}
		tail := make([]byte, signatureSize)
		if _, err := io.ReadFull(relaySrv, tail); err != nil {
			return
		}
		_, _ = relayCli.Write(forgedProof[serverPublicKeySize:])
	}()

	clientErr := make(chan error, 1)
	go func() {
		_, err := ClientEstablish(context.Background(), clientConn, ClientConfig{
			ClientID:       clientID,
			PrivateKeySeed: clientSeed,
			// Unpinned: the client verifies against exactly the key the
			// attacker presents, which is where the identity-element forge
			// lands.
		})
		clientErr <- err
	}()
	// The v3 client refuses the forged element in step 2, BEFORE it signs or
	// sends ciphertext, so the server behind the relay never completes; run
	// it in the background and reap it once the pipes close.
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		_, _ = ServerEstablish(context.Background(), serverConn, ServerConfig{
			KeyRing:              ring,
			ServerPrivateKeySeed: serverSeed,
		})
	}()
	err = awaitJoin(t, "ClientEstablish behind the forging relay", clientErr, func() {
		_ = clientConn.Close()
		_ = relayCli.Close()
		_ = relaySrv.Close()
		_ = serverConn.Close()
	})
	if err == nil {
		t.Fatalf("the client accepted the small-order server key %s and its forged signature", keyHex)
	}
	if !strings.Contains(err.Error(), "identity element rejected") {
		t.Errorf("client error = %v, want the presented-element rejection", err)
	}
	// The client is done; nothing else on this relay can move again.
	_ = clientConn.Close()
	_ = relayCli.Close()
	_ = relaySrv.Close()
	_ = serverConn.Close()
	awaitJoin(t, "ServerEstablish behind the forging relay", serverDone, nil)
}
