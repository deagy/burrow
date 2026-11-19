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

// The literals below come from the scratch probe under /tmp/opencode
// (probe-ed25519-u9), which ran Go's own ed25519.Verify against them.
const (
	// identityKeyHex is the compressed encoding of the Ed25519 identity
	// element: 0x01 followed by 31 zero bytes.
	identityKeyHex = "0100000000000000000000000000000000000000000000000000000000000000"
	// forgedSigHex is the universal forgery under that key: R is the identity
	// point encoding, S is zero. [S]B = identity and [k]A = identity for any
	// k, so the verification equation holds for ANY message.
	forgedSigHex = "0100000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000"
	// smallOrderHex is the standard order-8 (small-order) group element.
	smallOrderHex = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
)

func mustHexKey(t *testing.T, s string) ed25519.PublicKey {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %s: %v", s, err)
	}
	return ed25519.PublicKey(raw)
}

// TestIdentityElementForgeryVerifies pins the pre-fix state that makes U9
// necessary: Go's own ed25519.Verify accepts the universal forgery under the
// identity-element key (and under the all-zero key) for any message. Verify
// itself cannot reject it — only intake can.
func TestIdentityElementForgeryVerifies(t *testing.T) {
	identity := mustHexKey(t, identityKeyHex)
	zero := make(ed25519.PublicKey, ed25519.PublicKeySize)
	sig, err := hex.DecodeString(forgedSigHex)
	if err != nil {
		t.Fatalf("decode forged signature: %v", err)
	}
	msgA := []byte("burrow u9 forge probe")
	msgB := []byte("a completely different message")

	if !ed25519.Verify(identity, msgA, sig) || !ed25519.Verify(identity, msgB, sig) {
		t.Fatal("the identity-element key must verify the forged signature for ANY message (the forge U9 refuses)")
	}
	if !ed25519.Verify(zero, msgA, sig) {
		t.Fatal("the all-zero key must verify the same forged signature (the forge U9 refuses)")
	}
	// A real key rejects it: the forgery is specific to the degenerate keys.
	real := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2A}, ed25519.SeedSize)).
		Public().(ed25519.PublicKey)
	if ed25519.Verify(real, msgA, sig) {
		t.Fatal("a real key must not accept the forged signature")
	}
}

// TestValidatePublicKey is the intake table: the degenerate encodings are
// refused, everything else — including small-order points, which the design
// accepts deliberately — passes.
func TestValidatePublicKey(t *testing.T) {
	real := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize)).
		Public().(ed25519.PublicKey)
	cases := []struct {
		name    string
		key     ed25519.PublicKey
		wantErr string
	}{
		{"identity element", mustHexKey(t, identityKeyHex), "identity element"},
		{"all zero", make(ed25519.PublicKey, ed25519.PublicKeySize), "all-zero"},
		{"real key", real, ""},
		{"small order accepted", mustHexKey(t, smallOrderHex), ""},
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
			_, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: key}})
			if err == nil {
				t.Fatal("NewKeyRing accepted a degenerate key")
			}
			if !strings.Contains(err.Error(), "alice") {
				t.Errorf("NewKeyRing error does not name the client: %v", err)
			}
			path := filepath.Join(t.TempDir(), "clients.json")
			hexKey := hex.EncodeToString(key)
			body := `{"clients":[{"id":"alice","public_key":"` + hexKey + `","tun_ip":"10.77.0.2"}]}`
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
	if _, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: real}}); err != nil {
		t.Fatalf("NewKeyRing rejected a real key: %v", err)
	}
}

// TestClientEstablishRejectsForgedIdentity drives the wire intake: a
// man-in-the-middle relays a real handshake but replaces the server identity
// proof with the identity-element key and the universal forgery. Pre-U9 the
// client would have accepted it (the forgery verifies against that key for
// any transcript); the intake check must reject it instead.
func TestClientEstablishRejectsForgedIdentity(t *testing.T) {
	const clientID = "alice"
	clientSeed := bytes.Repeat([]byte{0x44}, ed25519.SeedSize)
	serverSeed := bytes.Repeat([]byte{0x55}, ed25519.SeedSize)
	ring, err := NewKeyRing([]Entry{{ID: clientID, PublicKey: publicFromSeed(clientSeed)}})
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
	forgedProof = append(forgedProof, mustHexKey(t, identityKeyHex)...)
	sig, err := hex.DecodeString(forgedSigHex)
	if err != nil {
		t.Fatalf("decode forged signature: %v", err)
	}
	forgedProof = append(forgedProof, sig...)

	// Relay: client -> server verbatim; server -> client verbatim up to the
	// challenge, then the forged proof in place of the real one. The exchange
	// is lockstep with fixed-size fields, so byte offsets are exact.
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
		real := make([]byte, identityProofSize)
		if _, err := io.ReadFull(relaySrv, real); err != nil {
			return
		}
		_, _ = relayCli.Write(forgedProof)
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
	if _, err := ServerEstablish(context.Background(), serverConn, ServerConfig{
		KeyRing:              ring,
		ServerPrivateKeySeed: serverSeed,
	}); err != nil {
		t.Fatalf("ServerEstablish behind the relay: %v", err)
	}
	err = awaitJoin(t, "ClientEstablish behind the forging relay", clientErr, func() {
		_ = clientConn.Close()
		_ = relayCli.Close()
		_ = relaySrv.Close()
		_ = serverConn.Close()
	})
	if err == nil {
		t.Fatal("the client accepted the identity-element server key and its forged signature")
	}
	if !strings.Contains(err.Error(), "identity key rejected") {
		t.Errorf("client error = %v, want the presented-key rejection", err)
	}
}
