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
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

	ring, err := NewKeyRing([]Entry{{ID: ringID, PublicKey: publicFromSeed(ringSeed)}})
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

	ring, err := NewKeyRing([]Entry{{ID: clientID, PublicKey: publicFromSeed(ringSeed)}})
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
	ring, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: publicFromSeed(bytes.Repeat([]byte{0x88}, ed25519.SeedSize))}})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	cfg := ServerConfig{KeyRing: ring, ServerPrivateKeySeed: newServerKeySeed(t)}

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

	// The server proves its identity after verifying the client. These tests
	// focus on the client-side transcript binding, so the proof is consumed
	// and ignored here.
	proof := make([]byte, identityProofSize)
	if _, err := io.ReadFull(rw, proof); err != nil {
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

// TestAuthModeBinding pins that the mode byte is bound into the Ed25519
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

// TestAuthUnknownMode pins that a mode byte outside {0x00, 0x01} fails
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

// TestAuthPlaneMismatch pins that a valid signature but a server plane that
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
		t.Errorf("TunIP(bob) = %v/%v, want 10.77.0.9/true", ip, ok)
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

// --- Server identity ---

// serverProofBytes builds the canonical 96-byte identity proof
// (public key || signature over serverTranscript) signed by seed.
func serverProofBytes(seed []byte, mode byte, challenge []byte, clientID string, kemPublicKey, kemCiphertext []byte) []byte {
	sk := ed25519.NewKeyFromSeed(seed)
	pk := sk.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(sk, serverTranscript(mode, challenge, clientID, kemPublicKey, kemCiphertext))
	out := make([]byte, 0, identityProofSize)
	out = append(out, pk...)
	out = append(out, sig...)
	return out
}

// dialProof runs ClientEstablish against a scripted server that completes the
// v2 exchange with a valid client signature, then writes exactly the bytes
// returned by build (nil or empty = no proof bytes at all) and closes the
// connection. This lets tests present any proof shape to the client: valid,
// tampered, truncated, or absent.
func dialProof(t *testing.T, clientSeed, pin []byte, build func(kemPublicKey, challenge, kemCiphertext []byte) []byte) (*Session, error) {
	t.Helper()
	const clientID = "alice"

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

	kemCiphertext := make([]byte, kemCiphertextSize)
	if _, err := io.ReadFull(serverConn, kemCiphertext); err != nil {
		t.Fatalf("read ciphertext: %v", err)
	}
	clientSig := make([]byte, signatureSize)
	if _, err := io.ReadFull(serverConn, clientSig); err != nil {
		t.Fatalf("read client signature: %v", err)
	}
	if !ed25519.Verify(publicFromSeed(clientSeed), transcript(mb[0], challenge, clientID, kemPublicKey, kemCiphertext), clientSig) {
		t.Fatal("scripted server: client signature must verify")
	}

	out := build(kemPublicKey, challenge, kemCiphertext)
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

	ring, err := NewKeyRing([]Entry{{ID: clientID, PublicKey: publicFromSeed(clientSeed)}})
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

	// Manual client side of the exchange.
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
			ring, err := NewKeyRing([]Entry{{ID: "alice", PublicKey: publicFromSeed(ringSeed)}})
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

			if err := writeAll(clientConn, []byte{versionV2, byte(len(c.clientID))}); err != nil {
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
			ek, err := mlkem.NewEncapsulationKey1024(kemPublicKey)
			if err != nil {
				t.Fatalf("parse server key: %v", err)
			}
			_, kemCiphertext := ek.Encapsulate()
			if err := writeAll(clientConn, kemCiphertext); err != nil {
				t.Fatalf("write ciphertext: %v", err)
			}
			sig := ed25519.Sign(ed25519.NewKeyFromSeed(c.signSeed),
				transcript(modeStdio, challenge, c.clientID, kemPublicKey, kemCiphertext))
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

			// Zero proof bytes: the server wrote the kem key and challenge
			// and nothing else.
			wantWrites := []int{kemPublicKeySize, challengeSize}
			if !slices.Equal(rec.writes, wantWrites) {
				t.Errorf("server write trace = %v, want %v (zero proof bytes)", rec.writes, wantWrites)
			}
			if n := rec.out.Len(); n != kemPublicKeySize+challengeSize {
				t.Errorf("server wrote %d bytes, want %d (kem key + challenge only)", n, kemPublicKeySize+challengeSize)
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
	fullProof := func(kemPublicKey, challenge, kemCiphertext []byte) []byte {
		return serverProofBytes(serverSeed, modeStdio, challenge, clientID, kemPublicKey, kemCiphertext)
	}
	truncate := func(n int) func([]byte, []byte, []byte) []byte {
		return func(kemPublicKey, challenge, kemCiphertext []byte) []byte {
			return fullProof(kemPublicKey, challenge, kemCiphertext)[:n]
		}
	}
	flip := func(idx int) func([]byte, []byte, []byte) []byte {
		return func(kemPublicKey, challenge, kemCiphertext []byte) []byte {
			p := fullProof(kemPublicKey, challenge, kemCiphertext)
			p[idx] ^= 0x01
			return p
		}
	}

	cases := []struct {
		name    string
		pin     []byte
		build   func(kemPublicKey, challenge, kemCiphertext []byte) []byte
		wantErr string // "" means the proof must be accepted
	}{
		{"valid unpinned", nil, fullProof, ""},
		{"valid pinned", serverPK, fullProof, ""},
		{"clean EOF", nil, func([]byte, []byte, []byte) []byte { return nil }, "auth: server closed before identity proof"},
		{"truncated 0 of 96", nil, truncate(0), "auth: server closed before identity proof"},
		{"truncated 1 of 96", nil, truncate(1), "auth: server identity proof truncated (got 1 of 96 bytes)"},
		{"truncated 31 of 96", nil, truncate(31), "auth: server identity proof truncated (got 31 of 96 bytes)"},
		{"truncated 32 of 96", nil, truncate(32), "auth: server identity proof truncated (got 32 of 96 bytes)"},
		{"truncated 95 of 96", nil, truncate(95), "auth: server identity proof truncated (got 95 of 96 bytes)"},
		{"flipped signature byte", nil, flip(serverPublicKeySize), "auth: server identity signature invalid"},
		{"swapped key byte unpinned", nil, flip(0), "auth: server identity signature invalid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sess, err := dialProof(t, clientSeed, c.pin, c.build)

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
	const clientID = "alice"
	clientSeed := bytes.Repeat([]byte{0xE4}, ed25519.SeedSize)
	serverSeed := bytes.Repeat([]byte{0xE5}, ed25519.SeedSize)
	otherSeed := bytes.Repeat([]byte{0xE6}, ed25519.SeedSize)
	serverPK := publicFromSeed(serverSeed)
	otherPK := publicFromSeed(otherSeed)

	tamperKey := func(p []byte) []byte {
		p[0] ^= 0x01
		return p
	}
	flippedPK := append([]byte(nil), serverPK...)
	flippedPK[0] ^= 0x01

	cases := []struct {
		name            string
		build           func(kemPublicKey, challenge, kemCiphertext []byte) []byte
		wantPresentedFP string
	}{
		{
			// A different key with a valid signature is still a mismatch.
			name: "valid signature under foreign key",
			build: func(kemPublicKey, challenge, kemCiphertext []byte) []byte {
				return serverProofBytes(otherSeed, modeStdio, challenge, clientID, kemPublicKey, kemCiphertext)
			},
			wantPresentedFP: fingerprintOf(otherPK),
		},
		{
			// A byte-flipped presented key: key comparison must fire before
			// the signature check.
			name: "swapped key byte pinned",
			build: func(kemPublicKey, challenge, kemCiphertext []byte) []byte {
				return tamperKey(serverProofBytes(serverSeed, modeStdio, challenge, clientID, kemPublicKey, kemCiphertext))
			},
			wantPresentedFP: fingerprintOf(flippedPK),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sess, err := dialProof(t, clientSeed, serverPK, c.build)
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
	wantServerWrites := []int{kemPublicKeySize, challengeSize, identityProofSize}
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
