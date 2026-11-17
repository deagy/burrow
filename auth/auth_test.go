package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func publicFromSeed(seed []byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

func fingerprintOf(key []byte) string {
	sum := sha512.Sum384(key)
	return hex.EncodeToString(sum[:])
}

// roundTrip runs one client and server exchange over net.Pipe.
func roundTrip(t *testing.T, ringID string, ringSeed []byte, clientID string, clientSeed []byte) (*Session, *Session, error, error) {
	t.Helper()

	ring, err := NewKeyRing([]Entry{{ID: ringID, PublicKey: publicFromSeed(ringSeed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	var (
		clientSession *Session
		serverSession *Session
		clientErr     error
		serverErr     error
	)

	done := make(chan struct{}, 2)
	go func() {
		clientSession, clientErr = ClientEstablish(context.Background(), clientConn, ClientConfig{
			ClientID:       clientID,
			PrivateKeySeed: clientSeed,
		})
		done <- struct{}{}
	}()
	go func() {
		serverSession, serverErr = ServerEstablish(context.Background(), serverConn, ServerConfig{
			KeyRing: ring,
		})
		done <- struct{}{}
	}()
	<-done
	<-done

	return clientSession, serverSession, clientErr, serverErr
}

// TestAuthRoundTrip pins AC-N1: a valid exchange derives the same 32-byte seed
// on both sides and returns the same client ID.
func TestAuthRoundTrip(t *testing.T) {
	seed := bytes.Repeat([]byte{0x11}, ed25519.SeedSize)

	client, server, clientErr, serverErr := roundTrip(t, "alice", seed, "alice", seed)
	if clientErr != nil {
		t.Fatalf("ClientEstablish: %v", clientErr)
	}
	if serverErr != nil {
		t.Fatalf("ServerEstablish: %v", serverErr)
	}
	if client == nil || server == nil {
		t.Fatal("both sides must return a session")
	}
	if client.ClientID != "alice" || server.ClientID != "alice" {
		t.Errorf("client IDs = %q/%q, want %q", client.ClientID, server.ClientID, "alice")
	}
	if client.Method != "mlkem-1024" || server.Method != "mlkem-1024" {
		t.Errorf("methods = %q/%q, want %q", client.Method, server.Method, "mlkem-1024")
	}
	if len(client.Seed) != 32 || len(server.Seed) != 32 {
		t.Fatalf("seed lengths = %d/%d, want 32", len(client.Seed), len(server.Seed))
	}
	if !bytes.Equal(client.Seed, server.Seed) {
		t.Error("client and server must derive the same seed")
	}
	if client.ServerKeyFingerprint != server.ServerKeyFingerprint {
		t.Errorf("fingerprints differ: %q vs %q", client.ServerKeyFingerprint, server.ServerKeyFingerprint)
	}
	if len(client.ServerKeyFingerprint) != 96 {
		t.Errorf("SHA-384 hex fingerprint length = %d, want 96", len(client.ServerKeyFingerprint))
	}
	if _, err := hex.DecodeString(client.ServerKeyFingerprint); err != nil {
		t.Errorf("fingerprint is not hex: %v", err)
	}
}

// TestAuthFreshSessionSeed pins AC-N3: two exchanges produce different seeds
// and different ephemeral ML-KEM public keys.
func TestAuthFreshSessionSeed(t *testing.T) {
	seed := bytes.Repeat([]byte{0x22}, ed25519.SeedSize)

	client1, server1, err1, serr1 := roundTrip(t, "alice", seed, "alice", seed)
	if err1 != nil || serr1 != nil {
		t.Fatalf("first exchange: client=%v server=%v", err1, serr1)
	}
	client2, server2, err2, serr2 := roundTrip(t, "alice", seed, "alice", seed)
	if err2 != nil || serr2 != nil {
		t.Fatalf("second exchange: client=%v server=%v", err2, serr2)
	}

	if bytes.Equal(client1.Seed, client2.Seed) {
		t.Error("two sessions must not share a seed")
	}
	if bytes.Equal(server1.Seed, server2.Seed) {
		t.Error("two sessions must not share a seed")
	}
	if client1.ServerKeyFingerprint == client2.ServerKeyFingerprint {
		t.Error("two sessions must use different ephemeral server keys")
	}
}

// TestAuthUnknownClient pins AC-N2: an unknown client ID fails with ErrIdentity.
func TestAuthUnknownClient(t *testing.T) {
	seed := bytes.Repeat([]byte{0x33}, ed25519.SeedSize)

	_, server, _, serverErr := roundTrip(t, "alice", seed, "bob", seed)
	if !errors.Is(serverErr, ErrIdentity) {
		t.Fatalf("server error = %v, want ErrIdentity", serverErr)
	}
	if server != nil {
		t.Error("an unknown client must not return a session")
	}
}

// TestAuthBadSignature pins AC-N2: a signature made with an unpinned key fails.
func TestAuthBadSignature(t *testing.T) {
	ringSeed := bytes.Repeat([]byte{0x44}, ed25519.SeedSize)
	clientSeed := bytes.Repeat([]byte{0x55}, ed25519.SeedSize)

	_, server, _, serverErr := roundTrip(t, "alice", ringSeed, "alice", clientSeed)
	if !errors.Is(serverErr, ErrIdentity) {
		t.Fatalf("server error = %v, want ErrIdentity", serverErr)
	}
	if server != nil {
		t.Error("a bad signature must not return a session")
	}
}

// TestAuthTamperedCiphertext pins AC-N2: a ciphertext altered after signing
// fails with ErrIdentity.
func TestAuthTamperedCiphertext(t *testing.T) {
	ringSeed := bytes.Repeat([]byte{0x66}, ed25519.SeedSize)
	clientSeed := bytes.Repeat([]byte{0x77}, ed25519.SeedSize)
	clientID := "alice"

	ring, err := NewKeyRing([]Entry{{ID: clientID, PublicKey: publicFromSeed(ringSeed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	var serverErr error
	done := make(chan struct{}, 1)
	go func() {
		_, serverErr = ServerEstablish(context.Background(), serverConn, ServerConfig{KeyRing: ring})
		done <- struct{}{}
	}()

	if err := writeAll(clientConn, []byte{versionV2, byte(len(clientID))}); err != nil {
		t.Fatalf("write header: %v", err)
	}
	if err := writeAll(clientConn, []byte(clientID)); err != nil {
		t.Fatalf("write client ID: %v", err)
	}
	if err := writeAll(clientConn, []byte{modeStdio}); err != nil {
		t.Fatalf("write mode: %v", err)
	}

	kemPublicKey := make([]byte, kemPublicKeySize)
	if _, err := io.ReadFull(clientConn, kemPublicKey); err != nil {
		t.Fatalf("read server public key: %v", err)
	}
	challenge := make([]byte, challengeSize)
	if _, err := io.ReadFull(clientConn, challenge); err != nil {
		t.Fatalf("read challenge: %v", err)
	}

	ek, err := mlkem.NewEncapsulationKey1024(kemPublicKey)
	if err != nil {
		t.Fatalf("parse server key: %v", err)
	}
	_, ciphertext := ek.Encapsulate()
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(clientSeed),
		transcript(modeStdio, challenge, clientID, kemPublicKey, ciphertext))

	tampered := append([]byte(nil), ciphertext...)
	tampered[len(tampered)-1] ^= 0x01

	if err := writeAll(clientConn, tampered); err != nil {
		t.Fatalf("write tampered ciphertext: %v", err)
	}
	if err := writeAll(clientConn, signature); err != nil {
		t.Fatalf("write signature: %v", err)
	}

	<-done
	if !errors.Is(serverErr, ErrIdentity) {
		t.Fatalf("server error = %v, want ErrIdentity", serverErr)
	}
}

// TestAuthProtocol pins AC-N2: a wrong version or a client ID length outside
// 1..64 fails with ErrProtocol.
func TestAuthProtocol(t *testing.T) {
	ring, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: publicFromSeed(bytes.Repeat([]byte{0x88}, ed25519.SeedSize))}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	cfg := ServerConfig{KeyRing: ring}

	cases := []struct {
		name  string
		input []byte
	}{
		{"wrong version", []byte{0x03, 0x01, 'a'}},
		{"zero ID length", []byte{versionV2, 0x00}},
		{"ID length 65", []byte{versionV2, 0x41}},
	}
	for _, c := range cases {
		_, err := ServerEstablish(context.Background(), bytes.NewBuffer(c.input), cfg)
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: error = %v, want ErrProtocol", c.name, err)
		}
	}
}

// TestAuthNilInputs pins fail-closed validation for nil streams, nil key rings,
// invalid client IDs, and invalid private seeds.
func TestAuthNilInputs(t *testing.T) {
	ctx := context.Background()
	validSeed := bytes.Repeat([]byte{0x99}, ed25519.SeedSize)

	if _, err := ClientEstablish(ctx, nil, ClientConfig{ClientID: "alice", PrivateKeySeed: validSeed}); err == nil {
		t.Error("nil stream must error")
	}
	if _, err := ClientEstablish(ctx, &bytes.Buffer{}, ClientConfig{ClientID: "", PrivateKeySeed: validSeed}); err == nil {
		t.Error("empty client ID must error")
	}
	if _, err := ClientEstablish(ctx, &bytes.Buffer{}, ClientConfig{
		ClientID:       "alice",
		PrivateKeySeed: make([]byte, ed25519.SeedSize-1),
	}); err == nil {
		t.Error("31-byte private seed must error")
	}
	if _, err := ClientEstablish(ctx, &bytes.Buffer{}, ClientConfig{
		ClientID:       "alice",
		PrivateKeySeed: make([]byte, ed25519.SeedSize+1),
	}); err == nil {
		t.Error("33-byte private seed must error")
	}
	if _, err := ClientEstablish(nil, &bytes.Buffer{}, ClientConfig{
		ClientID:       "alice",
		PrivateKeySeed: validSeed,
	}); err == nil {
		t.Error("nil context must error")
	}

	if _, err := ServerEstablish(ctx, &bytes.Buffer{}, ServerConfig{KeyRing: nil}); err == nil {
		t.Error("nil key ring must error")
	}
	if _, err := ServerEstablish(ctx, nil, ServerConfig{KeyRing: &KeyRing{}}); err == nil {
		t.Error("nil stream must error")
	}
}

// TestKeyRingLoad pins AC-N11: valid JSON parses, IDs sort, and duplicates,
// malformed JSON, bad hex, and wrong key lengths all fail.
func TestKeyRingLoad(t *testing.T) {
	dir := t.TempDir()
	pub := publicFromSeed(bytes.Repeat([]byte{0xAA}, ed25519.SeedSize))
	pubHex := hex.EncodeToString(pub)

	valid := `{"clients":[{"id":"bob","public_key":"` + pubHex + `"},{"id":"alice","public_key":"` + pubHex + `"}]}`
	path := filepath.Join(dir, "clients.json")
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatalf("write valid key ring: %v", err)
	}
	ring, err := LoadKeyRing(path)
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}
	ids := ring.IDs()
	if len(ids) != 2 || ids[0] != "alice" || ids[1] != "bob" {
		t.Errorf("IDs() = %v, want sorted [alice bob]", ids)
	}
	if key, ok := ring.Lookup("alice"); !ok || !bytes.Equal(key, pub) {
		t.Error("Lookup(alice) must return the pinned public key")
	}
	if _, ok := ring.Lookup("unknown"); ok {
		t.Error("Lookup(unknown) must not find a key")
	}

	badCases := []struct {
		name string
		body string
	}{
		{"invalid JSON", `not json`},
		{"duplicate IDs", `{"clients":[{"id":"alice","public_key":"` + pubHex + `"},{"id":"alice","public_key":"` + pubHex + `"}]}`},
		{"bad hex", `{"clients":[{"id":"alice","public_key":"zz"}]}`},
		{"short key", `{"clients":[{"id":"alice","public_key":"` + hex.EncodeToString(pub[:31]) + `"}]}`},
		{"empty ID", `{"clients":[{"id":"","public_key":"` + pubHex + `"}]}`},
		{"long ID", `{"clients":[{"id":"` + string(bytes.Repeat([]byte{'a'}, 65)) + `","public_key":"` + pubHex + `"}]}`},
	}
	for _, c := range badCases {
		badPath := filepath.Join(dir, c.name+".json")
		if err := os.WriteFile(badPath, []byte(c.body), 0o600); err != nil {
			t.Fatalf("write %s: %v", c.name, err)
		}
		if _, err := LoadKeyRing(badPath); err == nil {
			t.Errorf("%s: LoadKeyRing must error", c.name)
		}
	}

	if _, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: pub}, {ID: "alice", PublicKey: pub}}); err == nil {
		t.Error("NewKeyRing must reject duplicate IDs")
	}
	if _, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: pub[:31]}}); err == nil {
		t.Error("NewKeyRing must reject a 31-byte public key")
	}
	if _, err := NewKeyRing([]Entry{{ID: "", PublicKey: pub}}); err == nil {
		t.Error("NewKeyRing must reject an empty ID")
	}
}

// TestZeroize pins that a session seed is cleared and set to nil, while the
// session metadata survives.
func TestZeroize(t *testing.T) {
	seed := bytes.Repeat([]byte{0xBB}, ed25519.SeedSize)
	client, _, clientErr, serverErr := roundTrip(t, "alice", seed, "alice", seed)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("exchange: client=%v server=%v", clientErr, serverErr)
	}

	Zeroize(client)
	if client.Seed != nil {
		t.Error("Zeroize must set Seed to nil")
	}
	if client.Method != "mlkem-1024" {
		t.Errorf("method = %q, want mlkem-1024", client.Method)
	}
	if client.ClientID != "alice" {
		t.Errorf("client ID = %q, want alice", client.ClientID)
	}

	Zeroize(nil)
	Zeroize(client)
}

// TestAuthSessionMetadata confirms the session JSON carries no seed bytes.
func TestAuthSessionMetadata(t *testing.T) {
	seed := bytes.Repeat([]byte{0xCC}, ed25519.SeedSize)
	client, server, clientErr, serverErr := roundTrip(t, "alice", seed, "alice", seed)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("exchange: client=%v server=%v", clientErr, serverErr)
	}

	encoded, err := json.Marshal(client)
	if err != nil {
		t.Fatalf("marshal session: %v", err)
	}
	if bytes.Contains(encoded, []byte(hex.EncodeToString(seed))) {
		t.Error("session JSON must not contain the identity seed")
	}
	if bytes.Contains(encoded, []byte("seed")) {
		t.Error("session JSON must not contain a seed field")
	}
	if !bytes.Equal(client.Seed, server.Seed) {
		t.Error("both sides must agree on the seed")
	}
	_ = fingerprintOf
}

// manualExchange runs a manual v2 hello: the client writes wireMode to the stream
// but signs the transcript with signMode, so a test can show the mode byte is bound
// into the signature. serverPlane is passed as ServerConfig.Plane.
func manualExchange(t *testing.T, ring *KeyRing, clientID string, clientSeed []byte, wireMode, signMode byte, serverPlane string) (*Session, *Session, error, error) {
	t.Helper()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	var (
		clientSession, serverSession *Session
		clientErr, serverErr         error
	)
	clientDone := make(chan struct{})
	serverDone := make(chan struct{})
	go func() {
		clientSession, clientErr = clientManual(clientConn, clientID, clientSeed, wireMode, signMode)
		close(clientDone)
	}()
	go func() {
		serverSession, serverErr = ServerEstablish(context.Background(), serverConn, ServerConfig{KeyRing: ring, Plane: serverPlane})
		close(serverDone)
	}()
	<-serverDone
	// Close both ends so the client's pending reads/writes return.
	clientConn.Close()
	serverConn.Close()
	<-clientDone

	return clientSession, serverSession, clientErr, serverErr
}

func clientManual(rw io.ReadWriter, clientID string, clientSeed []byte, wireMode, signMode byte) (*Session, error) {
	if err := writeAll(rw, []byte{versionV2, byte(len(clientID))}); err != nil {
		return nil, err
	}
	if err := writeAll(rw, []byte(clientID)); err != nil {
		return nil, err
	}
	if err := writeAll(rw, []byte{wireMode}); err != nil {
		return nil, err
	}

	kemPublicKey := make([]byte, kemPublicKeySize)
	if _, err := io.ReadFull(rw, kemPublicKey); err != nil {
		return nil, err
	}
	challenge := make([]byte, challengeSize)
	if _, err := io.ReadFull(rw, challenge); err != nil {
		return nil, err
	}

	ek, err := mlkem.NewEncapsulationKey1024(kemPublicKey)
	if err != nil {
		return nil, err
	}
	sharedSecret, kemCiphertext := ek.Encapsulate()

	privateKey := ed25519.NewKeyFromSeed(clientSeed)
	signature := ed25519.Sign(privateKey, transcript(signMode, challenge, clientID, kemPublicKey, kemCiphertext))
	if err := writeAll(rw, kemCiphertext); err != nil {
		return nil, err
	}
	if err := writeAll(rw, signature); err != nil {
		return nil, err
	}

	seed, err := deriveSeed(sharedSecret)
	if err != nil {
		return nil, err
	}

	mode, _ := decodeMode(wireMode)
	return &Session{
		ClientID:             clientID,
		Seed:                 seed,
		Method:               methodMLKEM1024,
		ServerKeyFingerprint: fingerprint(kemPublicKey),
		Mode:                 mode,
	}, nil
}

// TestAuthModeBinding pins AC-O5: the mode byte is bound into the Ed25519
// transcript, so a tampered mode byte fails ErrIdentity.
func TestAuthModeBinding(t *testing.T) {
	seed := bytes.Repeat([]byte{0x51}, ed25519.SeedSize)
	ring, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: publicFromSeed(seed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	// Mode matches: signature verifies and both sides report the plane.
	c, s, ce, se := manualExchange(t, ring, "alice", seed, modeStdio, modeStdio, "stdio")
	if ce != nil || se != nil {
		t.Fatalf("matching mode: client=%v server=%v", ce, se)
	}
	if c == nil || s == nil {
		t.Fatal("both sides must return a session")
	}
	if c.Mode != "stdio" || s.Mode != "stdio" {
		t.Errorf("modes = %q/%q, want stdio", c.Mode, s.Mode)
	}

	// Tampered mode byte: wire stdio, sign packet. The transcript differs, so
	// the server rejects with ErrIdentity.
	_, _, _, se2 := manualExchange(t, ring, "alice", seed, modeStdio, modePacket, "stdio")
	if se2 == nil {
		t.Fatal("server error = nil, want ErrIdentity for tampered mode")
	}
	if !errors.Is(se2, ErrIdentity) {
		t.Errorf("server error = %v, want ErrIdentity", se2)
	}
}

// TestAuthUnknownMode pins AC-O5: a mode byte outside {0x00, 0x01} fails
// ErrProtocol with no seed.
func TestAuthUnknownMode(t *testing.T) {
	seed := bytes.Repeat([]byte{0x53}, ed25519.SeedSize)
	ring, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: publicFromSeed(seed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	_, _, _, se := manualExchange(t, ring, "alice", seed, 0x02, 0x02, "stdio")
	if se == nil {
		t.Fatal("server error = nil, want ErrProtocol for unknown mode")
	}
	if !errors.Is(se, ErrProtocol) {
		t.Errorf("server error = %v, want ErrProtocol", se)
	}
}

// TestAuthPlaneMismatch pins AC-O5: a valid signature but a server plane that
// does not match the client mode fails ErrProtocol after auth (fail-closed).
func TestAuthPlaneMismatch(t *testing.T) {
	seed := bytes.Repeat([]byte{0x55}, ed25519.SeedSize)
	ring, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: publicFromSeed(seed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	// Valid signature, but server plane "packet" != client mode "stdio".
	_, s, ce, se := manualExchange(t, ring, "alice", seed, modeStdio, modeStdio, "packet")
	if ce != nil {
		t.Fatalf("client error = %v, want nil", ce)
	}
	if se == nil {
		t.Fatal("server error = nil, want ErrProtocol for plane mismatch")
	}
	if !errors.Is(se, ErrProtocol) {
		t.Errorf("server error = %v, want ErrProtocol", se)
	}
	if s != nil {
		t.Error("plane mismatch must not return a session")
	}
}

// TestKeyRingTunIP pins the key-ring extension: valid IPv4 assignments load and
// round-trip, absent tun_ip stays zero, and bad values are rejected.
func TestKeyRingTunIP(t *testing.T) {
	dir := t.TempDir()
	pub := publicFromSeed(bytes.Repeat([]byte{0xAA}, ed25519.SeedSize))
	pubHex := hex.EncodeToString(pub)

	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	validPath := write("valid.json", `{"clients":[
		{"id":"alice","public_key":"`+pubHex+`","tun_ip":"10.77.0.2"},
		{"id":"bob","public_key":"`+pubHex+`","tun_ip":"10.77.0.3"}
	]}`)
	ring, err := LoadKeyRing(validPath)
	if err != nil {
		t.Fatalf("LoadKeyRing(valid): %v", err)
	}
	if ip, ok := ring.TunIP("alice"); !ok || ip.Compare(netip.MustParseAddr("10.77.0.2")) != 0 {
		t.Errorf("TunIP(alice) = %v/%v, want 10.77.0.2/true", ip, ok)
	}
	if ip, ok := ring.TunIP("bob"); !ok || ip.Compare(netip.MustParseAddr("10.77.0.3")) != 0 {
		t.Errorf("TunIP(bob) = %v/%v, want 10.77.0.3/true", ip, ok)
	}
	if _, ok := ring.TunIP("carol"); ok {
		t.Error("TunIP(carol) must report not found")
	}

	absentPath := write("absent.json", `{"clients":[
		{"id":"alice","public_key":"`+pubHex+`"},
		{"id":"bob","public_key":"`+pubHex+`","tun_ip":"10.77.0.9"}
	]}`)
	ring, err = LoadKeyRing(absentPath)
	if err != nil {
		t.Fatalf("LoadKeyRing(absent): %v", err)
	}
	if ip, ok := ring.TunIP("alice"); ok {
		t.Errorf("TunIP(alice) = %v/%v, want zero/true", ip, ok)
	}
	if ip, ok := ring.TunIP("bob"); !ok || ip.Compare(netip.MustParseAddr("10.77.0.9")) != 0 {
		t.Errorf("TunIP(bob) = %v/%v, want 10.77.0.9", ip, ok)
	}

	badCases := []struct {
		name string
		body string
	}{
		{"ipv6", `{"clients":[{"id":"a","public_key":"` + pubHex + `","tun_ip":"2001:db8::1"}]}`},
		{"garbage", `{"clients":[{"id":"a","public_key":"` + pubHex + `","tun_ip":"not-an-ip"}]}`},
		{"out_of_range", `{"clients":[{"id":"a","public_key":"` + pubHex + `","tun_ip":"10.77.0.256"}]}`},
		{"non_canonical", `{"clients":[{"id":"a","public_key":"` + pubHex + `","tun_ip":"010.77.0.2"}]}`},
		{"cidr_form", `{"clients":[{"id":"a","public_key":"` + pubHex + `","tun_ip":"10.77.0.2/24"}]}`},
	}
	for _, c := range badCases {
		p := write(c.name+".json", c.body)
		if _, err := LoadKeyRing(p); err == nil {
			t.Errorf("%s: LoadKeyRing must reject %s", c.name, c.name)
		}
	}
}

// TestKeyRingDuplicateTunIP pins duplicate tun_ip rejection within a file, both
// via NewKeyRing and via LoadKeyRing.
func TestKeyRingDuplicateTunIP(t *testing.T) {
	pub := publicFromSeed(bytes.Repeat([]byte{0xAB}, ed25519.SeedSize))
	pubHex := hex.EncodeToString(pub)

	ring, err := NewKeyRing([]Entry{
		{ID: "alice", PublicKey: pub, TunIP: netip.MustParseAddr("10.77.0.2")},
		{ID: "bob", PublicKey: pub, TunIP: netip.MustParseAddr("10.77.0.2")},
	})
	if err == nil {
		t.Fatal("NewKeyRing must reject duplicate tun_ip")
	}
	_ = ring

	dir := t.TempDir()
	p := filepath.Join(dir, "dup.json")
	body := `{"clients":[
		{"id":"alice","public_key":"` + pubHex + `","tun_ip":"10.77.0.2"},
		{"id":"bob","public_key":"` + pubHex + `","tun_ip":"10.77.0.2"}
	]}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadKeyRing(p); err == nil {
		t.Error("LoadKeyRing must reject duplicate tun_ip")
	}
}
