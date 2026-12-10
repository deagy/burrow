package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func publicFromSeed(seed []byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

func fingerprintOf(key []byte) string {
	sum := sha512.Sum384(key)
	return hex.EncodeToString(sum[:])
}

// newServerKeySeed mints an ephemeral server identity seed for a test. The
// mandatory ServerPrivateKeySeed makes every ServerConfig construction carry
// a fresh crypto/rand key.
func newServerKeySeed(t *testing.T) []byte {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("rand server key seed: %v", err)
	}
	return seed
}

// recordingConn records every byte and every individual write that passes
// through it while delegating to the wrapped stream. It is driven by exactly
// one goroutine, so it needs no locking.
type recordingConn struct {
	rw     io.ReadWriter
	out    bytes.Buffer
	writes []int
}

func (c *recordingConn) Read(p []byte) (int, error) { return c.rw.Read(p) }

func (c *recordingConn) Write(p []byte) (int, error) {
	n, err := c.rw.Write(p)
	if n > 0 {
		c.out.Write(p[:n])
		c.writes = append(c.writes, n)
	}
	return n, err
}

// exchangeDeadline bounds every wait for an auth goroutine to report that it
// finished. The exchanges under test are pure crypto over in-memory pipes and
// complete in milliseconds, so anything slower than this is a parked goroutine,
// not a slow machine.
const exchangeDeadline = 10 * time.Second

// unclogGrace is the extra window given to a goroutine after the test has
// already given up and closed the connection: a goroutine that returns then was
// genuinely parked on the pipe, which is worth naming in the failure.
const unclogGrace = 2 * time.Second

// awaitJoin waits for one value from done — the signal that an auth goroutine
// returned — and fails the test instead of blocking forever when it does not
// arrive. It returns the value it received, which is how a caller whose goroutine
// reports its result through the channel (rather than through a captured
// variable) reads that result without a second, unguarded receive.
//
// Every caller here drives a net.Pipe, whose reads block until the peer writes
// and never time out. A protocol-ordering bug (one side waits for a message the
// other side never sends) therefore parks a goroutine indefinitely, and the bare
// `<-done` this replaces turned that bug into a package-wide 10-minute test
// timeout whose only output was a goroutine dump — the mutation was killed
// by an assertion that fired in milliseconds, and the run still took ten minutes
// to report it because the *next* helper in the suite had no deadline.
//
// On timeout awaitJoin calls unclog (close the connection ends), which releases
// a goroutine parked on a read so it cannot outlive the test, and gives it a
// final grace window; a goroutine that only returns after that is reported as
// parked rather than silently rescued.
func awaitJoin[T any](t *testing.T, what string, done <-chan T, unclog func()) T {
	t.Helper()
	var zero T
	select {
	case got := <-done:
		return got
	case <-time.After(exchangeDeadline):
	}
	if unclog != nil {
		unclog()
		select {
		case got := <-done:
			t.Errorf("%s: returned only after the connection was closed — a goroutine was parked on a read the peer never answered", what)
			return got
		case <-time.After(unclogGrace):
		}
	}
	t.Fatalf("%s: no completion within %s — the exchange deadlocked (a goroutine is parked on a net.Pipe read the peer never answers)", what, exchangeDeadline)
	return zero
}

// roundTripIdentity runs one client and server exchange over net.Pipe with
// recording streams on both ends. pin is the client's server identity pin
// (nil = unpinned); serverSeed is the daemon's identity seed.
func roundTripIdentity(t *testing.T, ringID string, ringSeed []byte, clientID string, clientSeed, serverSeed, pin []byte) (*Session, *Session, *recordingConn, *recordingConn, error, error) {
	t.Helper()

	ring, err := NewKeyRing([]Entry{{ID: ringID, Alg: ringV2Suite, PublicKey: testBundleFromSeed(ringSeed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	cRec := &recordingConn{rw: clientConn}
	sRec := &recordingConn{rw: serverConn}

	var (
		clientSession *Session
		serverSession *Session
		clientErr     error
		serverErr     error
	)

	done := make(chan error, 2)
	go func() {
		clientSession, clientErr = ClientEstablish(context.Background(), cRec, ClientConfig{
			ClientID:        clientID,
			PrivateKeySeed:  clientSeed,
			ServerPublicKey: pin,
		})
		done <- clientErr
	}()
	go func() {
		serverSession, serverErr = ServerEstablish(context.Background(), sRec, ServerConfig{
			KeyRing:              ring,
			ServerPrivateKeySeed: serverSeed,
		})
		done <- serverErr
	}()
	// The exchange is lockstep: the first side to return ends the session, and
	// the loser of a rejection (typically the client blocked reading the
	// identity proof the server never wrote) must not hang on the unbuffered
	// pipe. Wait for one completion, close both ends, then wait for both.
	unclog := func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	}
	_ = awaitJoin(t, "auth exchange (client or server establish)", done, unclog)
	unclog()
	_ = awaitJoin(t, "auth exchange (second side)", done, unclog)

	return clientSession, serverSession, cRec, sRec, clientErr, serverErr
}

// roundTrip runs one client and server exchange over net.Pipe with an
// ephemeral server identity key and an unpinned client.
func roundTrip(t *testing.T, ringID string, ringSeed []byte, clientID string, clientSeed []byte) (*Session, *Session, error, error) {
	client, server, _, _, clientErr, serverErr := roundTripIdentity(t, ringID, ringSeed, clientID, clientSeed, newServerKeySeed(t), nil)
	return client, server, clientErr, serverErr
}

// TestAuthRoundTrip pins that a valid exchange derives the same 32-byte seed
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

// TestAuthFreshSessionSeed pins that two exchanges produce different seeds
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

// TestAuthUnknownClient pins that an unknown client ID fails with ErrIdentity.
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

// TestAuthBadSignature pins that a signature made with an unpinned key fails.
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

// TestAuthTamperedCiphertext pins that a ciphertext altered after signing
// fails with ErrIdentity.
func TestAuthTamperedCiphertext(t *testing.T) {
	ringSeed := bytes.Repeat([]byte{0x66}, ed25519.SeedSize)
	clientSeed := bytes.Repeat([]byte{0x77}, ed25519.SeedSize)
	clientID := "alice"

	ring, err := NewKeyRing([]Entry{{ID: clientID, Alg: ringV2Suite, PublicKey: testBundleFromSeed(ringSeed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	var serverErr error
	done := make(chan struct{}, 1)
	go func() {
		_, serverErr = ServerEstablish(context.Background(), serverConn, ServerConfig{
			KeyRing:              ring,
			ServerPrivateKeySeed: newServerKeySeed(t),
		})
		done <- struct{}{}
	}()

	if err := writeAll(clientConn, []byte{versionV3, byte(len(clientID))}); err != nil {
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
	identityElement := make([]byte, serverPublicKeySize)
	if _, err := io.ReadFull(clientConn, identityElement); err != nil {
		t.Fatalf("read server identity element: %v", err)
	}

	ek, err := mlkem.NewEncapsulationKey1024(kemPublicKey)
	if err != nil {
		t.Fatalf("parse server key: %v", err)
	}
	_, ciphertext := ek.Encapsulate()
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(clientSeed),
		transcriptHashV3(modeStdio, challenge, clientID, kemPublicKey, ciphertext, identityElement))

	tampered := append([]byte(nil), ciphertext...)
	tampered[len(tampered)-1] ^= 0x01

	if err := writeAll(clientConn, tampered); err != nil {
		t.Fatalf("write tampered ciphertext: %v", err)
	}
	if err := writeAll(clientConn, signature); err != nil {
		t.Fatalf("write signature: %v", err)
	}

	awaitJoin(t, "ServerEstablish after a tampered KEM ciphertext", done, func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	if !errors.Is(serverErr, ErrIdentity) {
		t.Fatalf("server error = %v, want ErrIdentity", serverErr)
	}
}

// TestAuthProtocol pins that a wrong version or a client ID length outside
// 1..64 fails with ErrProtocol.
func TestAuthProtocol(t *testing.T) {
	ring, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: testBundleFromSeed(bytes.Repeat([]byte{0x88}, ed25519.SeedSize))}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	cfg := ServerConfig{KeyRing: ring, ServerPrivateKeySeed: newServerKeySeed(t)}

	cases := []struct {
		name  string
		input []byte
	}{
		{"version 0x01", []byte{0x01, 0x01, 'a'}},
		{"version 0x04", []byte{0x04, 0x01, 'a'}},
		{"zero ID length", []byte{versionV3, 0x00}},
		{"ID length 65", []byte{versionV3, 0x41}},
	}
	for _, c := range cases {
		_, err := ServerEstablish(context.Background(), bytes.NewBuffer(c.input), cfg)
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: error = %v, want ErrProtocol", c.name, err)
		}
	}
}

// TestAuthNilInputs pins fail-closed validation for nil streams, nil key rings,
// invalid client IDs, invalid private seeds, and missing or malformed server
// identity configuration.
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
	if _, err := ClientEstablish(context.TODO(), &bytes.Buffer{}, ClientConfig{
		ClientID:       "alice",
		PrivateKeySeed: validSeed,
	}); err == nil {
		t.Error("nil context must error")
	}

	if _, err := ClientEstablish(ctx, &bytes.Buffer{}, ClientConfig{
		ClientID:        "alice",
		PrivateKeySeed:  validSeed,
		ServerPublicKey: make([]byte, ed25519.PublicKeySize-1),
	}); !errors.Is(err, ErrConfig) {
		t.Errorf("31-byte server public key pin: error = %v, want ErrConfig", err)
	}
	if _, err := ClientEstablish(ctx, &bytes.Buffer{}, ClientConfig{
		ClientID:        "alice",
		PrivateKeySeed:  validSeed,
		ServerPublicKey: make([]byte, ed25519.PublicKeySize+1),
	}); !errors.Is(err, ErrConfig) {
		t.Errorf("33-byte server public key pin: error = %v, want ErrConfig", err)
	}

	if _, err := ServerEstablish(ctx, &bytes.Buffer{}, ServerConfig{KeyRing: nil}); err == nil {
		t.Error("nil key ring must error")
	}
	if _, err := ServerEstablish(ctx, nil, ServerConfig{KeyRing: &KeyRing{}}); err == nil {
		t.Error("nil stream must error")
	}
	if _, err := ServerEstablish(ctx, &bytes.Buffer{}, ServerConfig{KeyRing: &KeyRing{}}); !errors.Is(err, ErrConfig) {
		t.Errorf("missing server private key seed: error = %v, want ErrConfig", err)
	}
	if _, err := ServerEstablish(ctx, &bytes.Buffer{}, ServerConfig{
		KeyRing:              &KeyRing{},
		ServerPrivateKeySeed: make([]byte, ed25519.SeedSize-1),
	}); !errors.Is(err, ErrConfig) {
		t.Errorf("31-byte server private key seed: error = %v, want ErrConfig", err)
	}
}

// TestKeyRingLoad pins that valid JSON parses, IDs sort, and duplicates,
// malformed JSON, bad hex, and wrong key lengths all fail.
func TestKeyRingLoad(t *testing.T) {
	dir := t.TempDir()
	pub := publicFromSeed(bytes.Repeat([]byte{0xAA}, ed25519.SeedSize))
	pubHex := hex.EncodeToString(testBundleFromSeed(bytes.Repeat([]byte{0xAA}, ed25519.SeedSize)))

	valid := `{"clients":[{"id":"bob","alg":"` + ringV2Suite + `","public_key":"` + pubHex + `"},{"id":"alice","alg":"` + ringV2Suite + `","public_key":"` + pubHex + `"}]}`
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
		{"duplicate IDs", `{"clients":[{"id":"alice","alg":"` + ringV2Suite + `","public_key":"` + pubHex + `"},{"id":"alice","alg":"` + ringV2Suite + `","public_key":"` + pubHex + `"}]}`},
		{"bad hex", `{"clients":[{"id":"alice","alg":"` + ringV2Suite + `","public_key":"zz"}]}`},
		{"short key", `{"clients":[{"id":"alice","alg":"` + ringV2Suite + `","public_key":"` + hex.EncodeToString(pub[:31]) + `"}]}`},
		{"empty ID", `{"clients":[{"id":"","alg":"` + ringV2Suite + `","public_key":"` + pubHex + `"}]}`},
		{"long ID", `{"clients":[{"id":"` + string(bytes.Repeat([]byte{'a'}, 65)) + `","alg":"` + ringV2Suite + `","public_key":"` + pubHex + `"}]}`},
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

	bundle := testBundleFromSeed(bytes.Repeat([]byte{0xAA}, ed25519.SeedSize))
	if _, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: bundle}, {ID: "alice", Alg: ringV2Suite, PublicKey: bundle}}); err == nil {
		t.Error("NewKeyRing must reject duplicate IDs")
	}
	// The intake refusals are pinned byte for byte: they name the client, the
	// rejected value, and the one suite and bundle size this build admits.
	if _, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: bundle[:bundleSize-1]}}); err == nil {
		t.Error("NewKeyRing must reject a short public key bundle")
	} else if want := fmt.Sprintf("auth: key ring public key for %q must be %d bytes", "alice", bundleSize); err.Error() != want {
		t.Errorf("short bundle error = %v, want %q", err, want)
	}
	if _, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: bundle}}); err == nil {
		t.Error("NewKeyRing must reject an entry without an algorithm")
	} else if want := fmt.Sprintf("auth: key ring entry %q: missing required %q; this build admits only %q", "alice", "alg", ringV2Suite); err.Error() != want {
		t.Errorf("missing alg error = %v, want %q", err, want)
	}
	if _, err := NewKeyRing([]Entry{{ID: "alice", Alg: "ed25519", PublicKey: bundle}}); err == nil {
		t.Error("NewKeyRing must reject an unknown algorithm")
	} else if want := fmt.Sprintf("auth: key ring entry %q: unknown algorithm %q; this build admits only %q", "alice", "ed25519", ringV2Suite); err.Error() != want {
		t.Errorf("unknown alg error = %v, want %q", err, want)
	}
	if _, err := NewKeyRing([]Entry{{ID: "", Alg: ringV2Suite, PublicKey: bundle}}); err == nil {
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

// TestAuthSessionMetadata pins what a Session is allowed to carry once it is
// serialized. Two halves, both of which a mutation can slip past a weaker test:
//
//   - No seed material except the derived tunnel seed. `json.Marshal` encodes a
//     []byte as base64, so a test that only looks for the identity seed in hex —
//     which is how the earlier version of this test checked — passes even when a
//     field holding the client's long-term ed25519 seed has been added and
//     serialized as base64. Both encodings are checked here, against the raw
//     JSON and against each decoded string value, and the field set is pinned so
//     a new seed-shaped field fails outright.
//   - The metadata callers depend on is present and correct: client ID, method,
//     mode, the ephemeral key fingerprint, and the server identity fingerprint
//     and verification flag. Those fields are what the daemon logs and what
//     `burrow status` reports; a dropped one is invisible to a test that only
//     looks for things that must NOT be there.
func TestAuthSessionMetadata(t *testing.T) {
	// Distinct bytes, so the seed's hex (64 chars) and base64 (44 chars) forms
	// are long enough that an accidental substring hit inside any Session field
	// would require the field to be the seed itself.
	identitySeed := make([]byte, ed25519.SeedSize)
	for i := range identitySeed {
		identitySeed[i] = byte(i) ^ 0xA5
	}
	serverSeed := bytes.Repeat([]byte{0x99}, ed25519.SeedSize)
	identityPub := publicFromSeed(serverSeed)

	client, server, _, _, clientErr, serverErr := roundTripIdentity(t,
		"alice", identitySeed, "alice", identitySeed, serverSeed, nil)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("exchange: client=%v server=%v", clientErr, serverErr)
	}
	if client == nil || server == nil {
		t.Fatalf("exchange returned nil sessions: client=%v server=%v", client, server)
	}

	// The derived tunnel seed is 32 shared bytes, and it is not the identity
	// seed: the whole point of the KEM exchange is that the tunnel key is fresh.
	if len(client.Seed) != 32 {
		t.Fatalf("client session seed is %d bytes, want 32", len(client.Seed))
	}
	if !bytes.Equal(client.Seed, server.Seed) {
		t.Error("both sides must agree on the derived session seed")
	}
	if bytes.Equal(client.Seed, identitySeed) {
		t.Error("the derived session seed must not be the identity seed")
	}

	seedB64 := base64.StdEncoding.EncodeToString(identitySeed)
	seedHex := hex.EncodeToString(identitySeed)

	// The field set a Session marshals to. Session has no json tags, so the
	// keys are the Go field names; anything new in the struct has to be
	// accounted for here on purpose.
	wantFields := []string{
		"ClientID",
		"Method",
		"Mode",
		"Seed",
		"ServerIdentityFingerprint",
		"ServerIdentityVerified",
		"ServerKeyFingerprint",
		// Version is the exchange version the session completed under
		// (2 behind the LegacyV2 migration switch, 3 otherwise): operator
		// metadata, not secret material.
		"Version",
	}

	for _, side := range []struct {
		name    string
		session *Session
	}{{"client", client}, {"server", server}} {
		raw, err := json.Marshal(side.session)
		if err != nil {
			t.Fatalf("%s: marshal session: %v", side.name, err)
		}

		if bytes.Contains(raw, []byte(seedB64)) {
			t.Errorf("%s session JSON leaks the identity seed as base64: %s", side.name, raw)
		}
		if bytes.Contains(raw, []byte(seedHex)) {
			t.Errorf("%s session JSON leaks the identity seed as hex: %s", side.name, raw)
		}

		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatalf("%s: unmarshal session: %v", side.name, err)
		}
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, wantFields) {
			t.Errorf("%s session JSON fields = %v, want %v", side.name, keys, wantFields)
		}

		for key, value := range fields {
			s, ok := value.(string)
			if !ok {
				continue
			}
			if strings.Contains(s, seedB64) || strings.Contains(s, seedHex) {
				t.Errorf("%s session field %q carries the identity seed: %q", side.name, key, s)
				continue
			}
			// A []byte field arrives as base64; decode every string field and
			// look at the bytes, so a seed hidden inside a longer value cannot
			// slip through the textual check above.
			if decoded, err := base64.StdEncoding.DecodeString(s); err == nil && bytes.Contains(decoded, identitySeed) {
				t.Errorf("%s session field %q decodes to bytes containing the identity seed", side.name, key)
			}
		}

		// Metadata the rest of the program reads.
		if got := fields["ClientID"]; got != "alice" {
			t.Errorf("%s session ClientID = %v, want alice", side.name, got)
		}
		if got := fields["Method"]; got != "mlkem-1024" {
			t.Errorf("%s session Method = %v, want mlkem-1024", side.name, got)
		}
		if got := fields["Mode"]; got != "stdio" {
			t.Errorf("%s session Mode = %v, want stdio", side.name, got)
		}
		if got := fields["ServerIdentityFingerprint"]; got != fingerprintOf(identityPub) {
			t.Errorf("%s session ServerIdentityFingerprint = %v, want %s (SHA-384 of the server identity key)",
				side.name, got, fingerprintOf(identityPub))
		}
		// The ephemeral KEM key is fresh per exchange, so the test cannot name
		// its fingerprint; it must still be a distinct SHA-384 hex digest, not
		// the identity fingerprint and not empty.
		keyFP, _ := fields["ServerKeyFingerprint"].(string)
		if _, err := hex.DecodeString(keyFP); err != nil || len(keyFP) != sha512.Size384*2 || strings.ToLower(keyFP) != keyFP {
			t.Errorf("%s session ServerKeyFingerprint = %q, want a lowercase SHA-384 hex digest", side.name, keyFP)
		}
		if keyFP == fingerprintOf(identityPub) {
			t.Errorf("%s session ServerKeyFingerprint = ServerIdentityFingerprint = %q; the ephemeral KEM key and the long-term identity key are different keys", side.name, keyFP)
		}
	}

	// Only a pinned client can report the identity as verified: this client
	// presented no pin, and the server never claims verification of its own key.
	if client.ServerIdentityVerified {
		t.Error("unpinned client must not report ServerIdentityVerified")
	}
	if server.ServerIdentityVerified {
		t.Error("server session must not report ServerIdentityVerified")
	}

	// Zeroize drops the derived seed and keeps the metadata a log line needs.
	Zeroize(client)
	if client.Seed != nil {
		t.Error("Zeroize must set Seed to nil")
	}
	if client.ClientID != "alice" || client.ServerIdentityFingerprint == "" {
		t.Errorf("Zeroize must keep metadata: ClientID=%q fingerprint=%q", client.ClientID, client.ServerIdentityFingerprint)
	}
}

// manualExchange runs a manual v2 hello: the client writes wireMode to the stream
// but signs the transcript with signMode, so a test can show the mode byte is bound
// into the signature. serverPlane is passed as ServerConfig.Plane.
func manualExchange(t *testing.T, ring *KeyRing, clientID string, clientSeed []byte, wireMode, signMode byte, serverPlane string) (*Session, *Session, error, error) {
	t.Helper()

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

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
		serverSession, serverErr = ServerEstablish(context.Background(), serverConn, ServerConfig{
			KeyRing:              ring,
			Plane:                serverPlane,
			ServerPrivateKeySeed: newServerKeySeed(t),
		})
		close(serverDone)
	}()
	awaitJoin(t, "manualExchange server side", serverDone, func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	// Close both ends so the client's pending reads/writes return.
	_ = clientConn.Close()
	_ = serverConn.Close()
	awaitJoin(t, "manualExchange client side", clientDone, nil)

	return clientSession, serverSession, clientErr, serverErr
}

// clientManual is the manual v3 client half used by manualExchange. wireMode
// is the mode byte actually written; signMode is the mode mixed into the
// signature, so tests can prove the mode is bound by making the two differ.
// The v3 step-2 identity element is consumed from the wire (and re-signed
// over): these tests pin transcript binding, so the proof bytes are read and
// ignored rather than verified.
func clientManual(rw io.ReadWriter, clientID string, clientSeed []byte, wireMode, signMode byte) (*Session, error) {
	if err := writeAll(rw, []byte{versionV3, byte(len(clientID))}); err != nil {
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
	identityElement := make([]byte, serverPublicKeySize)
	if _, err := io.ReadFull(rw, identityElement); err != nil {
		return nil, err
	}

	ek, err := mlkem.NewEncapsulationKey1024(kemPublicKey)
	if err != nil {
		return nil, err
	}
	sharedSecret, kemCiphertext := ek.Encapsulate()

	privateKey := ed25519.NewKeyFromSeed(clientSeed)
	signature := ed25519.Sign(privateKey, transcriptHashV3(signMode, challenge, clientID, kemPublicKey, kemCiphertext, identityElement))
	if err := writeAll(rw, kemCiphertext); err != nil {
		return nil, err
	}
	if err := writeAll(rw, signature); err != nil {
		return nil, err
	}

	// The server proves its identity after verifying the client. These tests
	// focus on the client-side transcript binding, so the proof is consumed
	// and ignored here.
	proof := make([]byte, identityProofSize)
	if _, err := io.ReadFull(rw, proof); err != nil {
		return nil, err
	}

	seed, err := deriveSeedWithInfo(sharedSecret, sessionInfoV3)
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
		Version:              3,
	}, nil
}

// TestAuthModeBinding pins that the mode byte is bound into the Ed25519
// transcript, so a tampered mode byte fails ErrIdentity.
func TestAuthModeBinding(t *testing.T) {
	seed := bytes.Repeat([]byte{0x51}, ed25519.SeedSize)
	ring, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: testBundleFromSeed(seed)}})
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

// TestAuthUnknownMode pins that a mode byte outside {0x00, 0x01} fails
// ErrProtocol with no seed.
func TestAuthUnknownMode(t *testing.T) {
	seed := bytes.Repeat([]byte{0x53}, ed25519.SeedSize)
	ring, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: testBundleFromSeed(seed)}})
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

// TestAuthPlaneMismatch pins that a valid signature but a server plane that
// does not match the client mode fails ErrProtocol after auth (fail-closed).
func TestAuthPlaneMismatch(t *testing.T) {
	seed := bytes.Repeat([]byte{0x55}, ed25519.SeedSize)
	ring, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: testBundleFromSeed(seed)}})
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
	pubHex := hex.EncodeToString(testBundleFromSeed(bytes.Repeat([]byte{0xAA}, ed25519.SeedSize)))

	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	validPath := write("valid.json", `{"clients":[
		{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun_ip":"10.77.0.2"},
		{"id":"bob","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun_ip":"10.77.0.3"}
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
		{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`"},
		{"id":"bob","alg":"ml-dsa-87+ed25519","public_key":"`+pubHex+`","tun_ip":"10.77.0.9"}
	]}`)
	ring, err = LoadKeyRing(absentPath)
	if err != nil {
		t.Fatalf("LoadKeyRing(absent): %v", err)
	}
	if ip, ok := ring.TunIP("alice"); ok {
		t.Errorf("TunIP(alice) = %v/%v, want zero/true", ip, ok)
	}
	if ip, ok := ring.TunIP("bob"); !ok || ip.Compare(netip.MustParseAddr("10.77.0.9")) != 0 {
		t.Errorf("TunIP(bob) = %v/%v, want 10.77.0.9/true", ip, ok)
	}

	badCases := []struct {
		name string
		body string
	}{
		{"ipv6", `{"clients":[{"id":"a","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun_ip":"2001:db8::1"}]}`},
		{"garbage", `{"clients":[{"id":"a","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun_ip":"not-an-ip"}]}`},
		{"out_of_range", `{"clients":[{"id":"a","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun_ip":"10.77.0.256"}]}`},
		{"non_canonical", `{"clients":[{"id":"a","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun_ip":"010.77.0.2"}]}`},
		{"cidr_form", `{"clients":[{"id":"a","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun_ip":"10.77.0.2/24"}]}`},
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
	pub := testBundleFromSeed(bytes.Repeat([]byte{0xAB}, ed25519.SeedSize))
	pubHex := hex.EncodeToString(pub)

	ring, err := NewKeyRing([]Entry{
		{ID: "alice", Alg: ringV2Suite, PublicKey: pub, TunIP: netip.MustParseAddr("10.77.0.2")},
		{ID: "bob", Alg: ringV2Suite, PublicKey: pub, TunIP: netip.MustParseAddr("10.77.0.2")},
	})
	if err == nil {
		t.Fatal("NewKeyRing must reject duplicate tun_ip")
	}
	_ = ring

	dir := t.TempDir()
	p := filepath.Join(dir, "dup.json")
	body := `{"clients":[
		{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun_ip":"10.77.0.2"},
		{"id":"bob","alg":"ml-dsa-87+ed25519","public_key":"` + pubHex + `","tun_ip":"10.77.0.2"}
	]}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadKeyRing(p); err == nil {
		t.Error("LoadKeyRing must reject duplicate tun_ip")
	}
}

// --- Server identity ---

// serverProofBytes builds the canonical 96-byte identity proof
// (public key || signature over the v3 server transcript hash) signed by
// seed. The proof signs for its OWN public key as the identity element: a
// server presents exactly this element in step 2, which is what makes the
// client's proof-key/presented-element equality check pass.
func serverProofBytes(seed []byte, mode byte, challenge []byte, clientID string, kemPublicKey, kemCiphertext []byte) []byte {
	sk := ed25519.NewKeyFromSeed(seed)
	pk := sk.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(sk, serverTranscriptHashV3(mode, challenge, clientID, kemPublicKey, kemCiphertext, pk))
	out := make([]byte, 0, identityProofSize)
	out = append(out, pk...)
	out = append(out, sig...)
	return out
}

// dialProof runs ClientEstablish against a scripted server that completes the
// v3 exchange with a valid client signature — the script presents the fixed
// identity element `present` in step 2 and requires the client signature to
// verify over the v3 transcript hash binding it — then writes exactly the
// bytes returned by build (nil or empty = no proof bytes at all) and closes
// the connection. This lets tests present any proof shape to the client:
// valid, tampered, truncated, or absent, against a chosen presented element.
func dialProof(t *testing.T, clientSeed, pin, present []byte, build func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte) (*Session, error) {
	t.Helper()
	const clientID = "alice"
	if len(present) != serverPublicKeySize {
		t.Fatalf("presented identity element must be %d bytes", serverPublicKeySize)
	}

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	var (
		sess *Session
		cerr error
	)
	done := make(chan struct{})
	go func() {
		sess, cerr = ClientEstablish(context.Background(), clientConn, ClientConfig{
			ClientID:        clientID,
			PrivateKeySeed:  clientSeed,
			ServerPublicKey: pin,
		})
		close(done)
	}()

	// Scripted server: read the hello, send a fresh ephemeral KEM key and
	// challenge, receive and verify ciphertext plus client signature.
	var header [2]byte
	if _, err := io.ReadFull(serverConn, header[:]); err != nil {
		t.Fatalf("scripted server read header: %v", err)
	}
	idBuf := make([]byte, header[1])
	if _, err := io.ReadFull(serverConn, idBuf); err != nil {
		t.Fatalf("scripted server read client ID: %v", err)
	}
	var mb [1]byte
	if _, err := io.ReadFull(serverConn, mb[:]); err != nil {
		t.Fatalf("scripted server read mode: %v", err)
	}
	if string(idBuf) != clientID || mb[0] != modeStdio {
		t.Fatalf("unexpected hello: id %q mode 0x%02x", idBuf, mb[0])
	}

	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatalf("generate scripted KEM key: %v", err)
	}
	kemPublicKey := dk.EncapsulationKey().Bytes()
	challenge := make([]byte, challengeSize)
	if _, err := rand.Read(challenge); err != nil {
		t.Fatalf("generate challenge: %v", err)
	}
	if err := writeAll(serverConn, kemPublicKey); err != nil {
		t.Fatalf("write kem public key: %v", err)
	}
	if err := writeAll(serverConn, challenge); err != nil {
		t.Fatalf("write challenge: %v", err)
	}
	if err := writeAll(serverConn, present); err != nil {
		t.Fatalf("write presented identity element: %v", err)
	}

	// A v3 client that rejects the presented identity element refuses the
	// session BEFORE writing ciphertext or signature (the point of binding:
	// a client never signs for an identity it did not choose). Read the
	// ciphertext and signature only when they are coming, so a mismatch
	// witness does not park the script waiting for bytes the honest client
	// correctly never sent.
	var kemCiphertext []byte
	if len(present) == serverPublicKeySize && (len(pin) == 0 || bytes.Equal(pin, present)) {
		kemCiphertext = make([]byte, kemCiphertextSize)
		if _, err := io.ReadFull(serverConn, kemCiphertext); err != nil {
			t.Fatalf("read ciphertext: %v", err)
		}
		clientSig := make([]byte, signatureSize)
		if _, err := io.ReadFull(serverConn, clientSig); err != nil {
			t.Fatalf("read client signature: %v", err)
		}
		if !ed25519.Verify(publicFromSeed(clientSeed), transcriptHashV3(mb[0], challenge, clientID, kemPublicKey, kemCiphertext, present), clientSig) {
			t.Fatal("scripted server: client signature must verify over the v3 transcript hash")
		}
	}

	out := build(kemPublicKey, challenge, kemCiphertext, present)
	if len(out) > 0 {
		if err := writeAll(serverConn, out); err != nil {
			t.Fatalf("write proof bytes: %v", err)
		}
	}
	_ = serverConn.Close()
	awaitJoin(t, "ClientEstablish against a scripted server", done, func() { _ = clientConn.Close() })
	return sess, cerr
}

// TestServerIdentityProof pins that ServerEstablish writes exactly the
// golden 96-byte proof (serverPK || serverSig over serverTranscript) after
// client verification, on the wire and byte-for-byte.
func TestServerIdentityProof(t *testing.T) {
	const clientID = "alice"
	clientSeed := bytes.Repeat([]byte{0xD1}, ed25519.SeedSize)
	serverSeed := bytes.Repeat([]byte{0xD2}, ed25519.SeedSize)
	serverPK := publicFromSeed(serverSeed)

	ring, err := NewKeyRing([]Entry{{ID: clientID, Alg: ringV2Suite, PublicKey: testBundleFromSeed(clientSeed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	rec := &recordingConn{rw: serverConn}
	var serverErr error
	done := make(chan struct{})
	go func() {
		_, serverErr = ServerEstablish(context.Background(), rec, ServerConfig{
			KeyRing:              ring,
			ServerPrivateKeySeed: serverSeed,
			// This test drives the manual v2 client script below: it pins the
			// legacy v2 proof layout (write trace kem, challenge, proof — no
			// step-2 identity element) as the migration witness. The v3
			// proof trace and golden proof bytes are pinned by
			// TestServerIdentityProofV3.
			AllowLegacyV2: true,
		})
		close(done)
	}()

	// Manual client side of the exchange (v2 layout: the legacy witness).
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
	_, kemCiphertext := ek.Encapsulate()
	if err := writeAll(clientConn, kemCiphertext); err != nil {
		t.Fatalf("write ciphertext: %v", err)
	}
	clientSig := ed25519.Sign(ed25519.NewKeyFromSeed(clientSeed),
		transcript(modeStdio, challenge, clientID, kemPublicKey, kemCiphertext))
	if err := writeAll(clientConn, clientSig); err != nil {
		t.Fatalf("write client signature: %v", err)
	}

	proof := make([]byte, identityProofSize)
	if _, err := io.ReadFull(clientConn, proof); err != nil {
		t.Fatalf("read proof: %v", err)
	}
	awaitJoin(t, "ServerEstablish that must write the identity proof", done, func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	if serverErr != nil {
		t.Fatalf("ServerEstablish: %v", serverErr)
	}

	// The server wrote exactly kemPK, challenge, and the 96-byte proof.
	wantWrites := []int{kemPublicKeySize, challengeSize, identityProofSize}
	if !slices.Equal(rec.writes, wantWrites) {
		t.Fatalf("server write trace = %v, want %v", rec.writes, wantWrites)
	}
	recorded := rec.out.Bytes()

	// Parse kemPK/challenge back out of the recorded transcript and confirm
	// the trailing bytes are the proof the client saw.
	recPK := recorded[:kemPublicKeySize]
	recChallenge := recorded[kemPublicKeySize : kemPublicKeySize+challengeSize]
	recProof := recorded[kemPublicKeySize+challengeSize:]
	if !bytes.Equal(recPK, kemPublicKey) {
		t.Error("recorded kem public key differs from the bytes the client read")
	}
	if !bytes.Equal(recChallenge, challenge) {
		t.Error("recorded challenge differs from the bytes the client read")
	}
	if !bytes.Equal(recProof, proof) {
		t.Error("recorded proof bytes differ from the bytes the client read")
	}

	// Recompute the expected signature from the recorded transcript inputs
	// and pin the golden bytes, including the key prefix and the domain tag.
	expectedSig := ed25519.Sign(ed25519.NewKeyFromSeed(serverSeed),
		serverTranscript(modeStdio, recChallenge, clientID, recPK, kemCiphertext))
	if got := proof[:serverPublicKeySize]; !bytes.Equal(got, serverPK) {
		t.Errorf("proof key prefix = %x, want server identity key %x", got, serverPK)
	}
	want := append(append([]byte(nil), serverPK...), expectedSig...)
	if !bytes.Equal(proof, want) {
		t.Errorf("golden proof bytes mismatch:\n got %x\nwant %x", proof, want)
	}
	if len(proof) != 96 {
		t.Errorf("proof length = %d, want 96", len(proof))
	}
}

// TestServerIdentityProofV3 pins that the v3 ServerEstablish writes exactly
// kemPK || challenge || identity element on the wire before the proof, that
// the proof is the 96-byte serverPK || signature over the v3 server
// transcript HASH (domain tag burrow:auth:v3:server, identity element
// included), and that the client-side exchange completes against that
// element. Together with the v2 witness above it pins both migration-era
// layouts byte-for-byte.
//
// Mutation demonstrated red: dropping the identity element from the step-2
// write, from the proof signature image, or from the client's signature
// image turns this test red.
func TestServerIdentityProofV3(t *testing.T) {
	const clientID = "alice"
	clientSeed := bytes.Repeat([]byte{0xC1}, ed25519.SeedSize)
	serverSeed := bytes.Repeat([]byte{0xC2}, ed25519.SeedSize)
	serverPK := publicFromSeed(serverSeed)

	ring, err := NewKeyRing([]Entry{{ID: clientID, Alg: ringV2Suite, PublicKey: testBundleFromSeed(clientSeed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	rec := &recordingConn{rw: serverConn}
	var serverErr error
	done := make(chan struct{})
	go func() {
		_, serverErr = ServerEstablish(context.Background(), rec, ServerConfig{
			KeyRing:              ring,
			ServerPrivateKeySeed: serverSeed,
		})
		close(done)
	}()

	if err := writeAll(clientConn, []byte{versionV3, byte(len(clientID))}); err != nil {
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
	identityElement := make([]byte, serverPublicKeySize)
	if _, err := io.ReadFull(clientConn, identityElement); err != nil {
		t.Fatalf("read server identity element: %v", err)
	}
	// The presented element is the server's long-lived identity key.
	if !bytes.Equal(identityElement, serverPK) {
		t.Fatalf("presented identity element = %x, want %x", identityElement, serverPK)
	}
	ek, err := mlkem.NewEncapsulationKey1024(kemPublicKey)
	if err != nil {
		t.Fatalf("parse server key: %v", err)
	}
	_, kemCiphertext := ek.Encapsulate()
	if err := writeAll(clientConn, kemCiphertext); err != nil {
		t.Fatalf("write ciphertext: %v", err)
	}
	clientSig := ed25519.Sign(ed25519.NewKeyFromSeed(clientSeed),
		transcriptHashV3(modeStdio, challenge, clientID, kemPublicKey, kemCiphertext, identityElement))
	if err := writeAll(clientConn, clientSig); err != nil {
		t.Fatalf("write client signature: %v", err)
	}

	proof := make([]byte, identityProofSize)
	if _, err := io.ReadFull(clientConn, proof); err != nil {
		t.Fatalf("read proof: %v", err)
	}
	awaitJoin(t, "ServerEstablish that must write the v3 identity proof", done, func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	if serverErr != nil {
		t.Fatalf("ServerEstablish: %v", serverErr)
	}

	// v3 write trace: kemPK, challenge, identity element, proof.
	wantWrites := []int{kemPublicKeySize, challengeSize, serverPublicKeySize, identityProofSize}
	if !slices.Equal(rec.writes, wantWrites) {
		t.Fatalf("server write trace = %v, want %v", rec.writes, wantWrites)
	}
	recorded := rec.out.Bytes()
	recPK := recorded[:kemPublicKeySize]
	recChallenge := recorded[kemPublicKeySize : kemPublicKeySize+challengeSize]
	recElement := recorded[kemPublicKeySize+challengeSize : kemPublicKeySize+challengeSize+serverPublicKeySize]
	recProof := recorded[kemPublicKeySize+challengeSize+serverPublicKeySize:]
	if !bytes.Equal(recPK, kemPublicKey) || !bytes.Equal(recChallenge, challenge) {
		t.Error("recorded kem key/challenge differ from the bytes the client read")
	}
	if !bytes.Equal(recElement, serverPK) {
		t.Error("recorded identity element differs from the server identity key")
	}
	if !bytes.Equal(recProof, proof) {
		t.Error("recorded proof bytes differ from the bytes the client read")
	}

	expectedSig := ed25519.Sign(ed25519.NewKeyFromSeed(serverSeed),
		serverTranscriptHashV3(modeStdio, recChallenge, clientID, recPK, kemCiphertext, serverPK))
	if got := proof[:serverPublicKeySize]; !bytes.Equal(got, serverPK) {
		t.Errorf("proof key prefix = %x, want server identity key %x", got, serverPK)
	}
	want := append(append([]byte(nil), serverPK...), expectedSig...)
	if !bytes.Equal(proof, want) {
		t.Errorf("golden v3 proof bytes mismatch:\n got %x\nwant %x", proof, want)
	}
	if len(proof) != 96 {
		t.Errorf("proof length = %d, want 96", len(proof))
	}
}

// TestServerIdentityNoProofOnReject pins that unknown IDs and bad client
// signatures close with zero proof bytes on the stream.
func TestServerIdentityNoProofOnReject(t *testing.T) {
	ringSeed := bytes.Repeat([]byte{0xDB}, ed25519.SeedSize)
	clientSeed := bytes.Repeat([]byte{0xDC}, ed25519.SeedSize)
	wrongSeed := bytes.Repeat([]byte{0xDD}, ed25519.SeedSize)
	serverSeed := bytes.Repeat([]byte{0xDE}, ed25519.SeedSize)

	cases := []struct {
		name     string
		clientID string
		signSeed []byte
	}{
		{"unknown client ID", "bob", clientSeed},
		{"bad client signature", "alice", wrongSeed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ring, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: testBundleFromSeed(ringSeed)}})
			if err != nil {
				t.Fatalf("NewKeyRing: %v", err)
			}

			clientConn, serverConn := net.Pipe()
			t.Cleanup(func() { _ = clientConn.Close() })
			t.Cleanup(func() { _ = serverConn.Close() })

			rec := &recordingConn{rw: serverConn}
			var serverErr error
			done := make(chan struct{})
			go func() {
				_, serverErr = ServerEstablish(context.Background(), rec, ServerConfig{
					KeyRing:              ring,
					ServerPrivateKeySeed: serverSeed,
				})
				close(done)
			}()

			if err := writeAll(clientConn, []byte{versionV3, byte(len(c.clientID))}); err != nil {
				t.Fatalf("write header: %v", err)
			}
			if err := writeAll(clientConn, []byte(c.clientID)); err != nil {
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
			identityElement := make([]byte, serverPublicKeySize)
			if _, err := io.ReadFull(clientConn, identityElement); err != nil {
				t.Fatalf("read server identity element: %v", err)
			}
			ek, err := mlkem.NewEncapsulationKey1024(kemPublicKey)
			if err != nil {
				t.Fatalf("parse server key: %v", err)
			}
			_, kemCiphertext := ek.Encapsulate()
			if err := writeAll(clientConn, kemCiphertext); err != nil {
				t.Fatalf("write ciphertext: %v", err)
			}
			sig := ed25519.Sign(ed25519.NewKeyFromSeed(c.signSeed),
				transcriptHashV3(modeStdio, challenge, c.clientID, kemPublicKey, kemCiphertext, identityElement))
			if err := writeAll(clientConn, sig); err != nil {
				t.Fatalf("write client signature: %v", err)
			}

			awaitJoin(t, "ServerEstablish that must reject the client", done, func() {
				_ = clientConn.Close()
				_ = serverConn.Close()
			})
			if !errors.Is(serverErr, ErrIdentity) {
				t.Fatalf("server error = %v, want ErrIdentity", serverErr)
			}
			if errors.Is(serverErr, ErrServerIdentity) {
				t.Errorf("client-side rejection must not wrap ErrServerIdentity: %v", serverErr)
			}

			// Zero proof bytes: the server wrote the kem key, the challenge,
			// and the v3 identity element, and nothing else.
			wantWrites := []int{kemPublicKeySize, challengeSize, serverPublicKeySize}
			if !slices.Equal(rec.writes, wantWrites) {
				t.Errorf("server write trace = %v, want %v (zero proof bytes)", rec.writes, wantWrites)
			}
			if n := rec.out.Len(); n != kemPublicKeySize+challengeSize+serverPublicKeySize {
				t.Errorf("server wrote %d bytes, want %d (kem key + challenge + identity element only)", n, kemPublicKeySize+challengeSize+serverPublicKeySize)
			}
		})
	}
}

// TestServerIdentityVerify pins that ClientEstablish verifies the proof
// before returning a Session. Bad signatures, truncations, and EOF-before-
// proof fail closed with the exact protocol messages, all wrapping
// ErrServerIdentity. Valid proofs (pinned and unpinned) return a Session with
// the correct identity fields.
func TestServerIdentityVerify(t *testing.T) {
	clientSeed := bytes.Repeat([]byte{0xE2}, ed25519.SeedSize)
	serverSeed := bytes.Repeat([]byte{0xE1}, ed25519.SeedSize)
	serverPK := publicFromSeed(serverSeed)

	const clientID = "alice"
	fullProof := func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte {
		return serverProofBytes(serverSeed, modeStdio, challenge, clientID, kemPublicKey, kemCiphertext)
	}
	truncate := func(n int) func([]byte, []byte, []byte, []byte) []byte {
		return func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte {
			return fullProof(kemPublicKey, challenge, kemCiphertext, presented)[:n]
		}
	}
	flip := func(idx int) func([]byte, []byte, []byte, []byte) []byte {
		return func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte {
			p := fullProof(kemPublicKey, challenge, kemCiphertext, presented)
			p[idx] ^= 0x01
			return p
		}
	}
	// The v3 client additionally requires the proof key to equal the element
	// it signed for in step 2, so a byte-flipped proof key is refused on that
	// binding even when unpinned verification would otherwise be reachable.
	flippedProofPK := append([]byte(nil), serverPK...)
	flippedProofPK[0] ^= 0x01
	keyBindingErr := "auth: server identity proof key " + fingerprintOf(flippedProofPK) +
		" differs from the presented element " + fingerprintOf(serverPK)

	cases := []struct {
		name    string
		pin     []byte
		present []byte
		build   func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte
		wantErr string // "" means the proof must be accepted
	}{
		{"valid unpinned", nil, serverPK, fullProof, ""},
		{"valid pinned", serverPK, serverPK, fullProof, ""},
		{"clean EOF", nil, serverPK, func([]byte, []byte, []byte, []byte) []byte { return nil }, "auth: server closed before identity proof"},
		{"truncated 0 of 96", nil, serverPK, truncate(0), "auth: server closed before identity proof"},
		{"truncated 1 of 96", nil, serverPK, truncate(1), "auth: server identity proof truncated (got 1 of 96 bytes)"},
		{"truncated 31 of 96", nil, serverPK, truncate(31), "auth: server identity proof truncated (got 31 of 96 bytes)"},
		{"truncated 32 of 96", nil, serverPK, truncate(32), "auth: server identity proof truncated (got 32 of 96 bytes)"},
		{"truncated 95 of 96", nil, serverPK, truncate(95), "auth: server identity proof truncated (got 95 of 96 bytes)"},
		{"flipped signature byte", nil, serverPK, flip(serverPublicKeySize), "auth: server identity signature invalid"},
		{"swapped key byte unpinned", nil, serverPK, flip(0), keyBindingErr},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sess, err := dialProof(t, clientSeed, c.pin, c.present, c.build)

			if c.wantErr == "" {
				if err != nil || sess == nil {
					t.Fatalf("valid proof rejected: sess=%v err=%v", sess, err)
				}
				if sess.ServerIdentityFingerprint != fingerprintOf(serverPK) {
					t.Errorf("fingerprint = %q, want %q", sess.ServerIdentityFingerprint, fingerprintOf(serverPK))
				}
				wantVerified := c.pin != nil
				if sess.ServerIdentityVerified != wantVerified {
					t.Errorf("ServerIdentityVerified = %v, want %v", sess.ServerIdentityVerified, wantVerified)
				}
				return
			}

			if sess != nil {
				t.Error("a failed proof must not return a session")
			}
			if err == nil {
				t.Fatalf("error = nil, want %q", c.wantErr)
			}
			if err.Error() != c.wantErr {
				t.Errorf("error = %q, want %q", err.Error(), c.wantErr)
			}
			if !errors.Is(err, ErrServerIdentity) {
				t.Errorf("error = %v, must wrap ErrServerIdentity", err)
			}
		})
	}

	// A zero-byte truncation and writing nothing are the same wire shape, so
	// both present the clean-EOF spelling: io.ReadFull returns io.EOF, never
	// (0, io.ErrUnexpectedEOF).
}

// TestServerIdentityMismatch pins that pinned mode compares keys before
// signatures, and the message names both fingerprints.
func TestServerIdentityMismatch(t *testing.T) {
	clientSeed := bytes.Repeat([]byte{0xE4}, ed25519.SeedSize)
	serverSeed := bytes.Repeat([]byte{0xE5}, ed25519.SeedSize)
	otherSeed := bytes.Repeat([]byte{0xE6}, ed25519.SeedSize)
	serverPK := publicFromSeed(serverSeed)
	otherPK := publicFromSeed(otherSeed)

	flippedPK := append([]byte(nil), serverPK...)
	flippedPK[0] ^= 0x01

	cases := []struct {
		name            string
		present         []byte
		build           func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte
		wantPresentedFP string
	}{
		{
			// v3 binding makes this a step-2 refusal: the element presented
			// before the client signs already differs from the pin, so the
			// client never signs and never receives a proof — the scripted
			// proof under the foreign key is therefore not sent at all.
			name:            "valid signature under foreign key",
			present:         otherPK,
			build:           func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte { return nil },
			wantPresentedFP: fingerprintOf(otherPK),
		},
		{
			// A byte-flipped presented key: key comparison must fire before
			// any signature is exchanged.
			name:            "swapped key byte pinned",
			present:         flippedPK,
			build:           func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte { return nil },
			wantPresentedFP: fingerprintOf(flippedPK),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sess, err := dialProof(t, clientSeed, serverPK, c.present, c.build)
			if sess != nil {
				t.Error("a pinned mismatch must not return a session")
			}
			if err == nil {
				t.Fatal("error = nil, want identity mismatch")
			}
			want := "auth: server identity mismatch: pinned " + fingerprintOf(serverPK) + ", presented " + c.wantPresentedFP
			if err.Error() != want {
				t.Errorf("error = %q, want %q", err.Error(), want)
			}
			if !errors.Is(err, ErrServerIdentity) {
				t.Errorf("error = %v, must wrap ErrServerIdentity", err)
			}
		})
	}
}

// dialProofRecording is dialProof with the client stream wrapped in a
// recordingConn, so a test can read exactly which bytes the client put on the
// wire before it returned. Same scripted server, same flow.
func dialProofRecording(t *testing.T, clientSeed, pin, present []byte, build func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte) (*Session, []int, int, error) {
	t.Helper()
	const clientID = "alice"
	if len(present) != serverPublicKeySize {
		t.Fatalf("presented identity element must be %d bytes", serverPublicKeySize)
	}

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	rec := &recordingConn{rw: clientConn}
	var (
		sess *Session
		cerr error
	)
	done := make(chan struct{})
	go func() {
		sess, cerr = ClientEstablish(context.Background(), rec, ClientConfig{
			ClientID:        clientID,
			PrivateKeySeed:  clientSeed,
			ServerPublicKey: pin,
		})
		close(done)
	}()

	var header [2]byte
	if _, err := io.ReadFull(serverConn, header[:]); err != nil {
		t.Fatalf("scripted server read header: %v", err)
	}
	idBuf := make([]byte, header[1])
	if _, err := io.ReadFull(serverConn, idBuf); err != nil {
		t.Fatalf("scripted server read client ID: %v", err)
	}
	var mb [1]byte
	if _, err := io.ReadFull(serverConn, mb[:]); err != nil {
		t.Fatalf("scripted server read mode: %v", err)
	}

	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatalf("generate scripted KEM key: %v", err)
	}
	kemPublicKey := dk.EncapsulationKey().Bytes()
	challenge := make([]byte, challengeSize)
	if _, err := rand.Read(challenge); err != nil {
		t.Fatalf("generate challenge: %v", err)
	}
	if err := writeAll(serverConn, kemPublicKey); err != nil {
		t.Fatalf("write kem public key: %v", err)
	}
	if err := writeAll(serverConn, challenge); err != nil {
		t.Fatalf("write challenge: %v", err)
	}
	if err := writeAll(serverConn, present); err != nil {
		t.Fatalf("write presented identity element: %v", err)
	}

	var kemCiphertext []byte
	if len(pin) == 0 || bytes.Equal(pin, present) {
		kemCiphertext = make([]byte, kemCiphertextSize)
		if _, err := io.ReadFull(serverConn, kemCiphertext); err != nil {
			t.Fatalf("read ciphertext: %v", err)
		}
		clientSig := make([]byte, signatureSize)
		if _, err := io.ReadFull(serverConn, clientSig); err != nil {
			t.Fatalf("read client signature: %v", err)
		}
	}

	out := build(kemPublicKey, challenge, kemCiphertext, present)
	if len(out) > 0 {
		if err := writeAll(serverConn, out); err != nil {
			t.Fatalf("write proof bytes: %v", err)
		}
	}
	_ = serverConn.Close()
	awaitJoin(t, "ClientEstablish against a scripted server (recording)", done, func() { _ = clientConn.Close() })
	return sess, slices.Clone(rec.writes), rec.out.Len(), cerr
}

// dialV2Proof drives the test-only legacyV2Client against a scripted v2 server
// (step-2 layout with NO identity element, signature over the unhashed v2
// transcript) and returns the bytes the client wrote before it returned. It is
// the client-side counterpart to TestServerIdentityProof's manual script, with
// the client's own write trace captured and a chosen proof fed back at step 6.
func dialV2Proof(t *testing.T, clientSeed, pin []byte, build func(kemPublicKey, challenge, kemCiphertext []byte) []byte) (*Session, []int, int, error) {
	t.Helper()
	const clientID = "alice"

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	rec := &recordingConn{rw: clientConn}
	var (
		sess *Session
		cerr error
	)
	done := make(chan struct{})
	go func() {
		sess, cerr = ClientEstablish(context.Background(), rec, ClientConfig{
			ClientID:        clientID,
			PrivateKeySeed:  clientSeed,
			ServerPublicKey: pin,
			legacyV2Client:  true,
		})
		close(done)
	}()

	var header [2]byte
	if _, err := io.ReadFull(serverConn, header[:]); err != nil {
		t.Fatalf("scripted v2 server read header: %v", err)
	}
	if header[0] != versionV2 {
		t.Fatalf("legacy v2 client sent version 0x%02x, want 0x%02x", header[0], versionV2)
	}
	idBuf := make([]byte, header[1])
	if _, err := io.ReadFull(serverConn, idBuf); err != nil {
		t.Fatalf("scripted v2 server read client ID: %v", err)
	}
	var mb [1]byte
	if _, err := io.ReadFull(serverConn, mb[:]); err != nil {
		t.Fatalf("scripted v2 server read mode: %v", err)
	}
	if string(idBuf) != clientID || mb[0] != modeStdio {
		t.Fatalf("unexpected v2 hello: id %q mode 0x%02x", idBuf, mb[0])
	}

	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatalf("generate scripted KEM key: %v", err)
	}
	kemPublicKey := dk.EncapsulationKey().Bytes()
	challenge := make([]byte, challengeSize)
	if _, err := rand.Read(challenge); err != nil {
		t.Fatalf("generate challenge: %v", err)
	}
	if err := writeAll(serverConn, kemPublicKey); err != nil {
		t.Fatalf("write kem public key: %v", err)
	}
	if err := writeAll(serverConn, challenge); err != nil {
		t.Fatalf("write challenge: %v", err)
	}

	// A v2 client has no step-2 identity element to reject, so it always signs
	// and always writes the ciphertext before reading the step-6 proof.
	kemCiphertext := make([]byte, kemCiphertextSize)
	if _, err := io.ReadFull(serverConn, kemCiphertext); err != nil {
		t.Fatalf("read ciphertext: %v", err)
	}
	clientSig := make([]byte, signatureSize)
	if _, err := io.ReadFull(serverConn, clientSig); err != nil {
		t.Fatalf("read client signature: %v", err)
	}
	if !ed25519.Verify(publicFromSeed(clientSeed), transcript(mb[0], challenge, clientID, kemPublicKey, kemCiphertext), clientSig) {
		t.Fatal("scripted v2 server: client signature must verify over the v2 transcript")
	}

	out := build(kemPublicKey, challenge, kemCiphertext)
	if len(out) > 0 {
		if err := writeAll(serverConn, out); err != nil {
			t.Fatalf("write proof bytes: %v", err)
		}
	}
	_ = serverConn.Close()
	awaitJoin(t, "legacy v2 ClientEstablish against a scripted server", done, func() { _ = clientConn.Close() })
	return sess, slices.Clone(rec.writes), rec.out.Len(), cerr
}

// v2ProofUnderKey builds the canonical 96-byte v2 identity proof
// (public key || signature over the unhashed v2 server transcript) under seed's
// key. The proof is self-consistent: it verifies under its own key, so on the
// legacy v2 path the only thing standing between it and a completed session is
// the pinned key comparison at step 6.
func v2ProofUnderKey(seed []byte, mode byte, challenge []byte, clientID string, kemPublicKey, kemCiphertext []byte) []byte {
	sk := ed25519.NewKeyFromSeed(seed)
	pk := sk.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(sk, serverTranscript(mode, challenge, clientID, kemPublicKey, kemCiphertext))
	out := make([]byte, 0, identityProofSize)
	out = append(out, pk...)
	out = append(out, sig...)
	return out
}

// TestServerIdentityStep6PinnedWitness closes the mutation gap where the pinned
// key comparison in ClientEstablish step 6 can be deleted with the whole module
// green:
//
//   - v3 pinned: a foreign identity element is refused at step 2 (the v3
//     binding refuses BEFORE the client signs), so the write trace stops at the
//     hello with no signature and no ciphertext. This documents that v3 never
//     signs for an unchosen identity; step 6's pinned compare is shadowed in v3
//     by the step-2 element check.
//   - v2 pinned (the load-bearing case): the v2 client has no step-2 element
//     and no proof-key/presented-element binding, so step 6's pinned compare is
//     the ONLY guard. A VALID confirmation built under a FOREIGN key (self-
//     consistent, would pass signature verification) must be refused with the
//     mismatch message; the client had already written the signature by then.
//   - v2 low-order intake: a non-canonical (identity-element) proof key at step
//     6 is refused at intake, before any comparison against it.
//
// Mutation: deleting the pinned compare at auth.go:383-386 (the
// `if len(cfg.ServerPublicKey) > 0 { if !bytes.Equal(serverPublicKey,
// cfg.ServerPublicKey) { ... } }` guard in ClientEstablish step 6) -> the v2
// foreign-key confirmation verifies self-consistently and returns a Session ->
// subtest v2-pinned-foreign-key red (and v2-low-order-key-red is independent,
// naming the ValidatePublicKey intake at auth.go:365).
func TestServerIdentityStep6PinnedWitness(t *testing.T) {
	clientSeed := bytes.Repeat([]byte{0xF3}, ed25519.SeedSize)
	serverSeed := bytes.Repeat([]byte{0xF4}, ed25519.SeedSize)
	foreignSeed := bytes.Repeat([]byte{0xF5}, ed25519.SeedSize)
	serverPK := publicFromSeed(serverSeed)
	foreignPK := publicFromSeed(foreignSeed)

	t.Run("v3-pinned-foreign-element-writes-no-signature", func(t *testing.T) {
		sess, writes, total, err := dialProofRecording(t, clientSeed, serverPK, foreignPK,
			func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte { return nil })
		if sess != nil {
			t.Error("a pinned mismatch must not return a session")
		}
		if err == nil {
			t.Fatal("error = nil, want identity mismatch")
		}
		want := "auth: server identity mismatch: pinned " + fingerprintOf(serverPK) + ", presented " + fingerprintOf(foreignPK)
		if err.Error() != want {
			t.Errorf("error = %q, want %q", err.Error(), want)
		}
		if !errors.Is(err, ErrServerIdentity) {
			t.Errorf("error = %v, must wrap ErrServerIdentity", err)
		}
		// The client refused at step 2, before step 5's writes: only the hello
		// (version+idLen, id, mode) reached the wire — no ciphertext, no
		// signature.
		wantWrites := []int{2, len("alice"), 1}
		if !slices.Equal(writes, wantWrites) {
			t.Errorf("client write trace = %v, want %v (no ciphertext/signature before refusal)", writes, wantWrites)
		}
		if total != 2+len("alice")+1 {
			t.Errorf("client wrote %d bytes, want %d (signature must not be sent)", total, 2+len("alice")+1)
		}
	})

	t.Run("v2-pinned-foreign-key", func(t *testing.T) {
		const clientID = "alice"
		sess, writes, total, err := dialV2Proof(t, clientSeed, serverPK,
			func(kemPublicKey, challenge, kemCiphertext []byte) []byte {
				return v2ProofUnderKey(foreignSeed, modeStdio, challenge, clientID, kemPublicKey, kemCiphertext)
			})
		if sess != nil {
			t.Error("a pinned foreign-key confirmation must not return a session")
		}
		if err == nil {
			t.Fatal("error = nil, want identity mismatch (step-6 pinned compare is the only guard on the v2 path)")
		}
		want := "auth: server identity mismatch: pinned " + fingerprintOf(serverPK) + ", presented " + fingerprintOf(foreignPK)
		if err.Error() != want {
			t.Errorf("error = %q, want %q", err.Error(), want)
		}
		if !errors.Is(err, ErrServerIdentity) {
			t.Errorf("error = %v, must wrap ErrServerIdentity", err)
		}
		// The v2 client signs before reading the proof, so the signature WAS
		// written; the session dies at step 6 and the trace stops there.
		wantWrites := []int{2, len("alice"), 1, kemCiphertextSize, signatureSize}
		if !slices.Equal(writes, wantWrites) {
			t.Errorf("client write trace = %v, want %v (ciphertext+signature sent, then step-6 refusal)", writes, wantWrites)
		}
		wantTotal := 2 + len("alice") + 1 + kemCiphertextSize + signatureSize
		if total != wantTotal {
			t.Errorf("client wrote %d bytes, want %d", total, wantTotal)
		}
	})

	t.Run("v2-low-order-key-intake", func(t *testing.T) {
		// The identity element (y=1: 0x01 then 31 zero bytes) verifies
		// R=identity, S=0 for any message, so the step-6 intake check refuses it
		// before any comparison is made against it. The signature bytes are
		// irrelevant because the refusal happens at the key check.
		degenerate := make([]byte, serverPublicKeySize)
		degenerate[0] = 0x01
		sess, _, _, err := dialV2Proof(t, clientSeed, serverPK,
			func(kemPublicKey, challenge, kemCiphertext []byte) []byte {
				out := make([]byte, identityProofSize)
				copy(out, degenerate)
				return out
			})
		if sess != nil {
			t.Error("a degenerate step-6 proof key must not return a session")
		}
		if err == nil {
			t.Fatal("error = nil, want degenerate-key refusal")
		}
		if !strings.Contains(err.Error(), "presented server identity key rejected") {
			t.Errorf("error = %q, want the step-6 intake refusal to name the rejected key", err)
		}
		if !errors.Is(err, ErrServerIdentity) {
			t.Errorf("error = %v, must wrap ErrServerIdentity", err)
		}
	})
}

// TestServerIdentityUnpinned pins that unpinned mode verifies
// self-consistency, sets ServerIdentityVerified=false, and produces
// byte-identical wire traffic to pinned mode (same per-field write framing
// and totals; only the random kem key, challenge, and ciphertext differ).
func TestServerIdentityUnpinned(t *testing.T) {
	clientSeed := bytes.Repeat([]byte{0xED}, ed25519.SeedSize)
	serverSeed := newServerKeySeed(t)
	serverPK := publicFromSeed(serverSeed)

	clientP, serverP, cRecP, sRecP, cerrP, serrP := roundTripIdentity(t, "alice", clientSeed, "alice", clientSeed, serverSeed, serverPK)
	if cerrP != nil || serrP != nil {
		t.Fatalf("pinned run: client=%v server=%v", cerrP, serrP)
	}
	clientU, serverU, cRecU, sRecU, cerrU, serrU := roundTripIdentity(t, "alice", clientSeed, "alice", clientSeed, serverSeed, nil)
	if cerrU != nil || serrU != nil {
		t.Fatalf("unpinned run: client=%v server=%v", cerrU, serrU)
	}

	if !clientP.ServerIdentityVerified {
		t.Error("pinned client: ServerIdentityVerified = false, want true")
	}
	if clientU.ServerIdentityVerified {
		t.Error("unpinned client: ServerIdentityVerified = true, want false")
	}
	for _, c := range []*Session{clientP, clientU} {
		if c.ServerIdentityFingerprint != fingerprintOf(serverPK) {
			t.Errorf("client fingerprint = %q, want %q", c.ServerIdentityFingerprint, fingerprintOf(serverPK))
		}
	}
	// The server side has no pin to verify against; it reports its own
	// identity fingerprint with Verified=false.
	for _, s := range []*Session{serverP, serverU} {
		if s.ServerIdentityFingerprint != fingerprintOf(serverPK) {
			t.Errorf("server fingerprint = %q, want %q", s.ServerIdentityFingerprint, fingerprintOf(serverPK))
		}
		if s.ServerIdentityVerified {
			t.Error("server session: ServerIdentityVerified = true, want false")
		}
	}

	// Wire discipline: identical per-field framing in both modes.
	wantClientWrites := []int{2, len("alice"), 1, kemPublicKeySize, signatureSize}
	wantServerWrites := []int{kemPublicKeySize, challengeSize, serverPublicKeySize, identityProofSize}
	if !slices.Equal(cRecP.writes, wantClientWrites) {
		t.Errorf("pinned client write trace = %v, want %v", cRecP.writes, wantClientWrites)
	}
	if !slices.Equal(cRecU.writes, wantClientWrites) {
		t.Errorf("unpinned client write trace = %v, want %v", cRecU.writes, wantClientWrites)
	}
	if !slices.Equal(sRecP.writes, wantServerWrites) {
		t.Errorf("pinned server write trace = %v, want %v", sRecP.writes, wantServerWrites)
	}
	if !slices.Equal(sRecU.writes, wantServerWrites) {
		t.Errorf("unpinned server write trace = %v, want %v", sRecU.writes, wantServerWrites)
	}
	if cRecP.out.Len() != cRecU.out.Len() || sRecP.out.Len() != sRecU.out.Len() {
		t.Errorf("wire totals differ: client %d vs %d, server %d vs %d",
			cRecP.out.Len(), cRecU.out.Len(), sRecP.out.Len(), sRecU.out.Len())
	}
}

// TestServerIdentityDomainTags pins the domain separation: the server proof
// signature must not verify under the client transcript tag, and vice versa.
// The transcripts share field order and differ only in the tag. It also pins
// IdentityFingerprint to the SHA-384 hex convention.
func TestServerIdentityDomainTags(t *testing.T) {
	mode := byte(modePacket)
	challenge := bytes.Repeat([]byte{0x07}, challengeSize)
	const clientID = "alice"
	kemPublicKey := bytes.Repeat([]byte{0x08}, kemPublicKeySize)
	kemCiphertext := bytes.Repeat([]byte{0x09}, kemCiphertextSize)

	clientMsg := transcript(mode, challenge, clientID, kemPublicKey, kemCiphertext)
	serverMsg := serverTranscript(mode, challenge, clientID, kemPublicKey, kemCiphertext)

	if !bytes.HasPrefix(clientMsg, []byte(authInfo)) {
		t.Error("client transcript must carry the client domain tag")
	}
	if !bytes.HasPrefix(serverMsg, []byte(serverAuthInfo)) {
		t.Error("server transcript must carry the server domain tag")
	}
	if bytes.Equal(clientMsg, serverMsg) {
		t.Fatal("transcripts must differ by their domain tags")
	}
	// Identical field order: everything after the tag matches.
	if !bytes.Equal(clientMsg[len(authInfo):], serverMsg[len(serverAuthInfo):]) {
		t.Error("serverTranscript must use the same field order as transcript")
	}

	sk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xF1}, ed25519.SeedSize))
	pk := sk.Public().(ed25519.PublicKey)
	if ed25519.Verify(pk, clientMsg, ed25519.Sign(sk, serverMsg)) {
		t.Error("server signature must NOT verify under the client transcript tag")
	}
	if ed25519.Verify(pk, serverMsg, ed25519.Sign(sk, clientMsg)) {
		t.Error("client signature must NOT verify under the server transcript tag")
	}

	// IdentityFingerprint matches the identity-keygen SHA-384 hex convention.
	fp := IdentityFingerprint(pk)
	if fp != fingerprintOf(pk) {
		t.Errorf("IdentityFingerprint = %q, want %q", fp, fingerprintOf(pk))
	}
	if len(fp) != 96 {
		t.Errorf("fingerprint hex length = %d, want 96", len(fp))
	}
}

func TestZeroizePrivateKey(t *testing.T) {
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, ed25519.SeedSize))
	keeplist := make([]byte, len(k))
	copy(keeplist, k)
	zeroizeKey(k)
	for i, b := range k {
		if b != 0 {
			t.Errorf("private key byte %d = %02x, want zeroized", i, b)
		}
	}
	if subtle.ConstantTimeCompare(k, keeplist) == 1 {
		t.Error("private key was not erased")
	}
}

// exchangeWithKnobs runs one full client/server exchange with the client
// forced to v2 (clientLegacy) and the server's migration switch set
// (serverLegacy). It returns both sessions and both errors; the pipes are
// unclogged after the first side returns so a refusing side never parks.
func exchangeWithKnobs(t *testing.T, clientLegacy, serverLegacy bool) (*Session, *Session, error, error) {
	t.Helper()
	seed := bytes.Repeat([]byte{0x77}, ed25519.SeedSize)
	ring, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: testBundleFromSeed(seed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	var (
		cs, ss *Session
		ce, se error
	)
	done := make(chan error, 2)
	go func() {
		cs, ce = ClientEstablish(context.Background(), clientConn, ClientConfig{
			ClientID:       "alice",
			PrivateKeySeed: seed,
			legacyV2Client: clientLegacy,
		})
		done <- ce
	}()
	go func() {
		ss, se = ServerEstablish(context.Background(), serverConn, ServerConfig{
			KeyRing:              ring,
			ServerPrivateKeySeed: newServerKeySeed(t),
			AllowLegacyV2:        serverLegacy,
		})
		done <- se
	}()
	unclog := func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	}
	_ = awaitJoin(t, "auth exchange (client or server establish)", done, unclog)
	unclog()
	_ = awaitJoin(t, "auth exchange (second side)", done, unclog)
	return cs, ss, ce, se
}

// TestAuthVersionMatrix pins the whole version policy of the auth intake in
// one table: v3 is the default and always works; v2 is admitted only behind
// the migration switch; a v2 hello against a default server is refused with
// a line naming the version byte and the LegacyV2 key; and a v3 client is
// never downgraded by the switch. There is no negotiation — the first wire
// byte declares the version, and each accepted side reports the version it
// actually ran in Session.Version.
func TestAuthVersionMatrix(t *testing.T) {
	cases := []struct {
		name         string
		clientLegacy bool
		serverLegacy bool
		wantOK       bool
		wantVersion  int
	}{
		{"v3 client, default server", false, false, true, 3},
		{"v3 client, LegacyV2 server", false, true, true, 3},
		{"v2 client, LegacyV2 server", true, true, true, 2},
		{"v2 client, default server", true, false, false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cs, ss, ce, se := exchangeWithKnobs(t, c.clientLegacy, c.serverLegacy)
			if !c.wantOK {
				if ce == nil || se == nil {
					t.Fatalf("refusal expected: client=%v server=%v", ce, se)
				}
				// The server-side refusal names the rejected version byte
				// and the exact conf key an operator must set to open the
				// migration window; the client cannot even start (it sees
				// the close), so only the server line carries the guidance.
				if !strings.Contains(se.Error(), "0x02") || !strings.Contains(se.Error(), "LegacyV2") {
					t.Errorf("server refusal = %q, must name version 0x02 and LegacyV2", se)
				}
				if !errors.Is(se, ErrProtocol) {
					t.Errorf("server refusal must wrap ErrProtocol, got %v", se)
				}
				return
			}
			if ce != nil || se != nil {
				t.Fatalf("accepted exchange failed: client=%v server=%v", ce, se)
			}
			if cs.Version != c.wantVersion || ss.Version != c.wantVersion {
				t.Errorf("session versions = %d/%d, want %d/%d", cs.Version, ss.Version, c.wantVersion, c.wantVersion)
			}
			if !bytes.Equal(cs.Seed, ss.Seed) {
				t.Error("client and server must derive the same seed")
			}
		})
	}
}

// manualV2Client is the pre-v3 client oracle half: it reads the v2 step-2
// layout (kemPK || challenge, no identity element), signs the unhashed v2
// transcript, and consumes the 96-byte proof without verifying it. It is the
// honest-but-relayed client of the relay test: it signs whatever fields the
// relay places on its stream.
func manualV2Client(rw io.ReadWriter, clientID string, clientSeed []byte) (*Session, error) {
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
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(clientSeed),
		transcript(modeStdio, challenge, clientID, kemPublicKey, kemCiphertext))
	if err := writeAll(rw, kemCiphertext); err != nil {
		return nil, err
	}
	if err := writeAll(rw, signature); err != nil {
		return nil, err
	}
	proof := make([]byte, identityProofSize)
	if _, err := io.ReadFull(rw, proof); err != nil {
		return nil, err
	}
	seed, err := deriveSeedWithInfo(sharedSecret, sessionInfo)
	if err != nil {
		return nil, err
	}
	return &Session{
		ClientID:                  clientID,
		Seed:                      seed,
		Method:                    methodMLKEM1024,
		ServerKeyFingerprint:      fingerprint(kemPublicKey),
		Mode:                      "stdio",
		ServerIdentityFingerprint: fingerprint(proof[:serverPublicKeySize]),
		Version:                   2,
	}, nil
}

// TestAuthRelayIdentityBinding is the unknown-key-share relay witness.
//
// A man in the middle M sits between an honest client "alice" and a victim
// server S2 with its own identity key. M opens a session to S2 announcing
// alice, and relays S2's ephemeral key and challenge verbatim to alice, so
// her ciphertext and signature are exactly what S2 expects — except that the
// identity she signs FOR is M's, chosen by M alone. In v2 nothing binds it,
// so S2 completes a session bound to alice's key while alice completed one
// bound to M's key: both honest, neither talking to the other. v3 binds the
// server identity element presented before the client signs into the client
// transcript, so S2's verification — over its OWN element — fails.
//
// Mutation demonstrated red: removing the identity element from
// transcriptHashV3 turns the v3 subtest green like the v2 subtest (and the
// v3 goldens red).
func TestAuthRelayIdentityBinding(t *testing.T) {
	aliceSeed := bytes.Repeat([]byte{0xA1}, ed25519.SeedSize)
	s2Seed := bytes.Repeat([]byte{0xB2}, ed25519.SeedSize)
	mSeed := bytes.Repeat([]byte{0xC3}, ed25519.SeedSize)
	s2PK := publicFromSeed(s2Seed)
	mPK := publicFromSeed(mSeed)

	ring, err := NewKeyRing([]Entry{{ID: "alice", Alg: ringV2Suite, PublicKey: testBundleFromSeed(aliceSeed)}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	// v3Client drives the honest client through the real v3 client half;
	// the v2 oracle is the pre-v3 twin. Both sign whatever step-2 fields
	// the relay puts on their stream.
	t.Run("v2 relay: victim server accepts the bound-to-attacker client", func(t *testing.T) {
		clientSide, relayClient := net.Pipe()
		relayServer, serverSide := net.Pipe()
		t.Cleanup(func() { _ = clientSide.Close() })
		t.Cleanup(func() { _ = relayClient.Close() })
		t.Cleanup(func() { _ = relayServer.Close() })
		t.Cleanup(func() { _ = serverSide.Close() })

		go func() {
			// M announces alice to S2 (v2 hello).
			_ = writeAll(relayServer, []byte{versionV2, byte(len("alice"))})
			_ = writeAll(relayServer, []byte("alice"))
			_ = writeAll(relayServer, []byte{modeStdio})
			kemPK := make([]byte, kemPublicKeySize)
			if _, err := io.ReadFull(relayServer, kemPK); err != nil {
				return
			}
			challenge := make([]byte, challengeSize)
			if _, err := io.ReadFull(relayServer, challenge); err != nil {
				return
			}
			// Relay S2's ephemeral material verbatim to alice — v2 has no
			// identity element to choose.
			_ = writeAll(relayClient, kemPK)
			_ = writeAll(relayClient, challenge)
			ct := make([]byte, kemCiphertextSize)
			if _, err := io.ReadFull(relayClient, ct); err != nil {
				return
			}
			sig := make([]byte, signatureSize)
			if _, err := io.ReadFull(relayClient, sig); err != nil {
				return
			}
			_ = writeAll(relayServer, ct)
			_ = writeAll(relayServer, sig)
			proof := make([]byte, identityProofSize)
			if _, err := io.ReadFull(relayServer, proof); err != nil {
				return
			}
			// Even S2's real proof is relays forward: in v2 nothing
			// prevents M from handing alice the victim's own proof, so
			// BOTH ends end up key-confirming each other without alice
			// ever having chosen S2.
			_ = writeAll(relayClient, proof)
		}()

		var ss *Session
		var se error
		done := make(chan struct{})
		go func() {
			ss, se = ServerEstablish(context.Background(), serverSide, ServerConfig{
				KeyRing:              ring,
				ServerPrivateKeySeed: s2Seed,
				AllowLegacyV2:        true,
			})
			close(done)
		}()
		cs, ce := manualV2Client(clientSide, "alice", aliceSeed)
		awaitJoin(t, "relay: victim server", done, func() {
			_ = clientSide.Close()
			_ = relayClient.Close()
			_ = relayServer.Close()
			_ = serverSide.Close()
		})
		if ce != nil {
			t.Fatalf("honest client oracle: %v", ce)
		}
		// The exposure: S2 ACCEPTED a session it believes is bound to
		// alice, while alice signed for M's identity. Both sides are
		// honest; neither ever spoke to the other.
		if se != nil || ss == nil {
			t.Fatalf("v2 relay must complete on the victim server (exposure witness), got %v", se)
		}
		if ss.ClientID != "alice" || ss.Version != 2 {
			t.Errorf("victim session = %s v%d, want alice v2", ss.ClientID, ss.Version)
		}
		if cs.ServerIdentityFingerprint != fingerprintOf(s2PK) {
			t.Errorf("the relayed proof should leave the client confirming S2's key, got %s", cs.ServerIdentityFingerprint)
		}
		// The exposure, stated plainly: alice walked into this exchange
		// intending to talk to M and walks out sharing a session key with
		// S2 — a server she never chose — while S2 records an authenticated
		// session for alice, who never chose S2.
		t.Logf("UKS exposure under v2: victim session client=%s v%d, relayed client confirms fingerprint of S2", ss.ClientID, ss.Version)
		if !bytes.Equal(cs.Seed, ss.Seed) {
			t.Error("relay relays verbatim: both sides derive the same seed (the attack is real, not a key mismatch artifact)")
		}
	})

	t.Run("v3 relay: identity binding makes the victim server refuse", func(t *testing.T) {
		clientSide, relayClient := net.Pipe()
		relayServer, serverSide := net.Pipe()
		t.Cleanup(func() { _ = clientSide.Close() })
		t.Cleanup(func() { _ = relayClient.Close() })
		t.Cleanup(func() { _ = relayServer.Close() })
		t.Cleanup(func() { _ = serverSide.Close() })

		go func() {
			// M announces alice to S2 (v3 hello).
			_ = writeAll(relayServer, []byte{versionV3, byte(len("alice"))})
			_ = writeAll(relayServer, []byte("alice"))
			_ = writeAll(relayServer, []byte{modeStdio})
			kemPK := make([]byte, kemPublicKeySize)
			if _, err := io.ReadFull(relayServer, kemPK); err != nil {
				return
			}
			challenge := make([]byte, challengeSize)
			if _, err := io.ReadFull(relayServer, challenge); err != nil {
				return
			}
			s2Element := make([]byte, serverPublicKeySize)
			if _, err := io.ReadFull(relayServer, s2Element); err != nil {
				return
			}
			// Swallow the oracle's own hello: M announced alice to S2 with
			// M's bytes, so the client's hello is M's to discard. The
			// oracle writes it (2 + 5 + 1 bytes) before reading step 2.
			if _, err := io.CopyN(io.Discard, relayClient, 2+int64(len("alice"))+1); err != nil {
				return
			}
			// The attack: relay everything verbatim EXCEPT the identity
			// element — M presents its own key to alice.
			_ = writeAll(relayClient, kemPK)
			_ = writeAll(relayClient, challenge)
			_ = writeAll(relayClient, mPK)
			ct := make([]byte, kemCiphertextSize)
			if _, err := io.ReadFull(relayClient, ct); err != nil {
				return
			}
			sig := make([]byte, signatureSize)
			if _, err := io.ReadFull(relayClient, sig); err != nil {
				return
			}
			_ = writeAll(relayServer, ct)
			_ = writeAll(relayServer, sig)
			// v3: S2 must fail verification and never write a proof.
		}()

		var ss *Session
		var se error
		done := make(chan struct{})
		go func() {
			ss, se = ServerEstablish(context.Background(), serverSide, ServerConfig{
				KeyRing:              ring,
				ServerPrivateKeySeed: s2Seed,
			})
			close(done)
		}()
		oracle := make(chan error, 1)
		go func() {
			// The honest v3 client: she signs for the element M presents
			// (M's own key) and then waits for a proof from the victim
			// server that the refusal correctly means never comes.
			_, err := clientManual(clientSide, "alice", aliceSeed, modeStdio, modeStdio)
			oracle <- err
		}()
		awaitJoin(t, "relay: victim server (v3)", done, func() {
			_ = clientSide.Close()
			_ = relayClient.Close()
			_ = relayServer.Close()
			_ = serverSide.Close()
		})
		if se == nil {
			t.Fatalf("v3 relay must be refused by the victim server, got session %s v%d", ss.ClientID, ss.Version)
		}
		if !errors.Is(se, ErrIdentity) {
			t.Errorf("victim error = %v, must wrap ErrIdentity (client signature binds M's element, not S2's)", se)
		}
		if ss != nil {
			t.Error("refused relay must not return a session")
		}
		// The victim never wrote a proof, so the honest client's session
		// dies with the closed relay rather than completing on a borrowed
		// signature.
		_ = clientSide.Close()
		_ = relayClient.Close()
		if err := <-oracle; err == nil {
			t.Error("client oracle must not complete behind a refused relay")
		}
	})
}

// TestDeriveSeedWithInfoConsumesSharedSecret pins the consumption rule at the
// single site both establish roles derive through: the ML-KEM shared secret is
// erased IN PLACE (observed through the caller's own slice header) on the
// derivation's way out, while a private copy proves the bytes were live at
// capture — the erase must not have leaked into any other buffer, and the
// derived seed must not alias the erased one.
func TestDeriveSeedWithInfoConsumesSharedSecret(t *testing.T) {
	secret := make([]byte, seedSize)
	if _, err := rand.Read(secret); err != nil {
		t.Fatalf("rand: %v", err)
	}
	alias := secret
	live := append([]byte(nil), secret...)
	seed, err := deriveSeedWithInfo(secret, sessionInfo)
	if err != nil {
		t.Fatalf("deriveSeedWithInfo: %v", err)
	}
	for i, v := range alias {
		if v != 0 {
			t.Fatalf("shared secret byte %d still live through the caller's header after derivation", i)
		}
	}
	if allZero(live) {
		t.Fatal("private copy of the shared secret changed — the erase was not in place on the input buffer")
	}
	if len(seed) != seedSize || allZero(seed) {
		t.Fatal("derived seed missing or zero")
	}
	// Erasing a second time (the idempotent reuse the exchange relies on if
	// another owner also sweeps) must be a no-op, not a panic.
	zeroizeKey(alias)
}

// TestEstablishErasesMLKEMSharedSecret runs one full authenticated exchange
// per role over net.Pipe with the observation trap installed, and pins that
// each role's shared secret is erased in place by the time its establish
// returns: the aliases the trap captured are all zero, the private copies
// prove each secret was live at capture, and the sessions on both sides
// still match — erasure must not have reached past the secret into the
// derived seed.
func TestEstablishErasesMLKEMSharedSecret(t *testing.T) {
	type capture struct {
		alias []byte
		live  []byte
	}
	var mu sync.Mutex
	var captures []*capture
	sharedSecretTrap = func(secret []byte) {
		mu.Lock()
		defer mu.Unlock()
		captures = append(captures, &capture{
			alias: secret,
			live:  append([]byte(nil), secret...),
		})
	}
	t.Cleanup(func() { sharedSecretTrap = nil })

	clientSeed := bytes.Repeat([]byte{0x22}, ed25519.SeedSize)
	client, server, clientErr, serverErr := roundTrip(t, "alice", clientSeed, "alice", clientSeed)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("exchange failed: client=%v server=%v", clientErr, serverErr)
	}
	if client == nil || server == nil {
		t.Fatal("nil session")
	}
	if !bytes.Equal(client.Seed, server.Seed) {
		t.Fatal("sessions derived different seeds")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(captures) != 2 {
		t.Fatalf("trap saw %d shared secrets, want 2 (client and server role)", len(captures))
	}
	for i, c := range captures {
		if !allZero(c.alias) {
			t.Errorf("role %d: shared secret still live through its own header after establish returned", i)
		}
		if allZero(c.live) {
			t.Errorf("role %d: private copy changed — the erase was not in place on the secret buffer", i)
		}
	}
}

// TestEstablishErasesMLKEMSharedSecretOnProofFailure runs the client role
// against a scripted server that rejects the exchange AFTER the client has
// encapsulated, and pins that the shared secret is gone when ClientEstablish
// returns the failure: deriveSeedWithInfo only ever sees the secret on the
// success path, so every proof failure used to return with the client's copy
// of the session secret still live. The alias the trap captured is all zero,
// the private copy proves it was live at capture, and the failure is the exact
// proof error the shape is meant to produce.
//
// Both cases are pinned runs that disagree on the server identity AFTER the
// pin was checked against the presented element, because that is the only way
// an identity disagreement reaches the secret at all: a pin that differs from
// the element presented in step 2 is refused before the client encapsulates,
// where there is no secret to erase (that witness is TestServerIdentityMismatch).
func TestEstablishErasesMLKEMSharedSecretOnProofFailure(t *testing.T) {
	const clientID = "alice" // dialProof's scripted client ID
	clientSeed := bytes.Repeat([]byte{0x22}, ed25519.SeedSize)
	serverSeed := bytes.Repeat([]byte{0x23}, ed25519.SeedSize)
	serverPK := publicFromSeed(serverSeed)

	flippedProofPK := append([]byte(nil), serverPK...)
	flippedProofPK[0] ^= 0x01

	fullProof := func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte {
		return serverProofBytes(serverSeed, modeStdio, challenge, clientID, kemPublicKey, kemCiphertext)
	}
	flip := func(idx int) func([]byte, []byte, []byte, []byte) []byte {
		return func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte {
			p := fullProof(kemPublicKey, challenge, kemCiphertext, presented)
			p[idx] ^= 0x01
			return p
		}
	}

	cases := []struct {
		name    string
		build   func(kemPublicKey, challenge, kemCiphertext, presented []byte) []byte
		wantErr string
	}{
		{
			name:    "pinned identity mismatch",
			build:   flip(0),
			wantErr: "auth: server identity proof key " + fingerprintOf(flippedProofPK) + " differs from the presented element " + fingerprintOf(serverPK),
		},
		{
			name:    "bad signature",
			build:   flip(serverPublicKeySize),
			wantErr: "auth: server identity signature invalid",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var alias, live []byte
			sharedSecretTrap = func(secret []byte) {
				alias = secret
				live = append([]byte(nil), secret...)
			}
			t.Cleanup(func() { sharedSecretTrap = nil })

			sess, err := dialProof(t, clientSeed, serverPK, serverPK, c.build)
			if sess != nil {
				t.Error("a failed proof must not return a session")
			}
			if err == nil {
				t.Fatalf("error = nil, want %q", c.wantErr)
			}
			if err.Error() != c.wantErr {
				t.Errorf("error = %q, want %q", err.Error(), c.wantErr)
			}
			if !errors.Is(err, ErrServerIdentity) {
				t.Errorf("error = %v, must wrap ErrServerIdentity", err)
			}
			if alias == nil {
				t.Fatal("trap never saw the client's shared secret — the run failed before encapsulation")
			}
			if !allZero(alias) {
				t.Error("shared secret still live through its own header after ClientEstablish failed")
			}
			if allZero(live) {
				t.Error("private copy of the shared secret changed — the erase was not in place on the secret buffer")
			}
		})
	}
}

// TestServerEstablishErasesIdentityKeyOnFailure runs the server role to a
// rejection that happens after the identity key has been derived — an unknown
// client ID and a client signature that does not verify — and pins that the
// derived Ed25519 private key is erased on the way out. The eager erase in
// ServerEstablish sits after the proof signature, so a client rejected before
// that point used to leave a full live copy of the daemon's identity private
// key behind on every attempt, which is exactly the copy an attacker who later
// wins a memory read is after.
func TestServerEstablishErasesIdentityKeyOnFailure(t *testing.T) {
	ringSeed := bytes.Repeat([]byte{0x32}, ed25519.SeedSize)
	serverSeed := newServerKeySeed(t)

	cases := []struct {
		name       string
		ringID     string
		clientID   string
		clientSeed []byte
	}{
		{
			// Rejected at the key-ring lookup: the server never signs.
			name:       "unknown client ID",
			ringID:     "bob",
			clientID:   "alice",
			clientSeed: ringSeed,
		},
		{
			// Rejected at signature verification: the server never signs.
			name:       "client signature under another key",
			ringID:     "alice",
			clientID:   "alice",
			clientSeed: bytes.Repeat([]byte{0x33}, ed25519.SeedSize),
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var alias, live []byte
			serverIdentityKeyTrap = func(key []byte) {
				alias = key
				live = append([]byte(nil), key...)
			}
			t.Cleanup(func() { serverIdentityKeyTrap = nil })

			_, _, _, _, clientErr, serverErr := roundTripIdentity(t, c.ringID, ringSeed, c.clientID, c.clientSeed, serverSeed, nil)
			if serverErr == nil {
				t.Fatal("ServerEstablish must reject the client")
			}
			if !errors.Is(serverErr, ErrIdentity) {
				t.Errorf("server error = %v, must wrap ErrIdentity", serverErr)
			}
			if clientErr == nil {
				t.Error("the rejected client must not return a session")
			}
			if alias == nil {
				t.Fatal("trap never saw the server identity private key — the run failed before the key was derived")
			}
			if !allZero(alias) {
				t.Error("identity private key still live through its own header after ServerEstablish failed")
			}
			if allZero(live) {
				t.Error("private copy of the identity key changed — the erase was not in place on the derived key")
			}
		})
	}
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
