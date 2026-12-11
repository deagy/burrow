package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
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

	ring := v4RingOf(map[string][]byte{ringID: v4BundleFor(t, ringSeed)})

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
			KeyRing:              emptyRingV1(t),
			KeyRingV2:            ring,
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
// fails with ErrIdentity: the KEM ciphertext is inside the signed transcript,
// so a byte flipped on the wire breaks signature verification even though the
// ciphertext itself still decapsulates.
func TestAuthTamperedCiphertext(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x77)
	serverSeed := v4TestSeed(0x88)
	wire := newV4Wire(t)

	// Flight 3 layout: kemCT[1568] || ml-dsa sig || ed25519 sig. Flip one byte
	// inside the ciphertext region.
	_, _, _, _, clientErr, serverErr := mitmRoundTripV4(t, wire,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)}),
		v4FixtureClientIDStr, clientSeed, serverSeed, v4BundleFor(t, serverSeed),
		nil, []byteFlip{{offset: 5, xor: 0x01}},
		nil, nil, false)

	if !errors.Is(serverErr, ErrIdentity) {
		t.Fatalf("server error = %v, want ErrIdentity", serverErr)
	}
	if !errors.Is(clientErr, ErrProofRefused) {
		t.Errorf("client error = %v, want ErrProofRefused (server closed before any proof)", clientErr)
	}
}

// TestAuthProtocol pins that the v4 hello is validated structurally before any
// key work: a client ID length outside 1..64 fails with ErrProtocol. Version
// refusals have their own golden-bound test; suite-flag refusals live with the
// v4 codec tests.
func TestAuthProtocol(t *testing.T) {
	cfg := ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t)}

	cases := []struct {
		name  string
		input []byte
	}{
		{"zero ID length", []byte{versionV4, suiteIDMLKEM1024, 0x00}},
		{"ID length 65", []byte{versionV4, suiteIDMLKEM1024, 0x41}},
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
	if _, err := ClientEstablish(ctx, &bytes.Buffer{}, ClientConfig{
		ClientID:         "alice",
		PrivateKeySeed:   validSeed,
		ServerPublicKey:  make([]byte, ed25519.PublicKeySize),
		ServerBundlePins: [][]byte{make([]byte, bundleSize)},
	}); !errors.Is(err, ErrConfig) {
		t.Errorf("element pin together with a full-bundle pin: error = %v, want ErrConfig", err)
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
	identityBundle := v4BundleFor(t, serverSeed)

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
		// The three individually-named identity fingerprints and the
		// disclosure fields every session reports: which suite ran, which
		// signature algorithm proved the identities, whether the client held
		// a pin, and how many bytes the handshake moved.
		"ClientIdentityFingerprint",
		"HandshakeBytes",
		"Method",
		"Mode",
		"Pinned",
		"Seed",
		"ServerIdentityFingerprint",
		"ServerIdentityVerified",
		"ServerKeyFingerprint",
		"SigAlg",
		"Suite",
		// Version is the exchange version the session completed under. Every
		// authenticated exchange is a v4 flight now, so both sides always
		// report 4: operator metadata, not secret material.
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
		if got := fields["ServerIdentityFingerprint"]; got != fingerprintOf(identityBundle) {
			t.Errorf("%s session ServerIdentityFingerprint = %v, want %s (SHA-384 of the server identity bundle)",
				side.name, got, fingerprintOf(identityBundle))
		}
		// The ephemeral KEM key is fresh per exchange, so the test cannot name
		// its fingerprint; it must still be a distinct SHA-384 hex digest, not
		// the identity fingerprint and not empty.
		keyFP, _ := fields["ServerKeyFingerprint"].(string)
		if _, err := hex.DecodeString(keyFP); err != nil || len(keyFP) != sha512.Size384*2 || strings.ToLower(keyFP) != keyFP {
			t.Errorf("%s session ServerKeyFingerprint = %q, want a lowercase SHA-384 hex digest", side.name, keyFP)
		}
		if keyFP == fingerprintOf(identityBundle) {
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

// TestAuthModeBinding pins that the mode byte is bound into the signed v4
// transcript: a hello whose wire mode is flipped after the client signed makes
// the server compute a different transcript, so verification fails ErrIdentity.
func TestAuthModeBinding(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x51)
	serverSeed := v4TestSeed(0x52)
	wire := newV4Wire(t)

	// The hello is [version, suite_flags, id_len, id..., mode]; flip the mode
	// byte (the last hello byte) on the wire after signing. stdio (0x00)
	// becomes packet (0x01): still a legal mode byte, so the refusal below can
	// only come from the transcript binding, not from an unknown byte.
	_, _, _, _, clientErr, serverErr := mitmRoundTripV4(t, wire,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)}),
		v4FixtureClientIDStr, clientSeed, serverSeed, nil,
		[]byteFlip{{offset: v4HelloLen() - 1, xor: 0x01}}, nil,
		nil, nil, true)

	if !errors.Is(serverErr, ErrIdentity) {
		t.Fatalf("server error = %v, want ErrIdentity for a tampered mode byte", serverErr)
	}
	if !errors.Is(clientErr, ErrProofRefused) {
		t.Errorf("client error = %v, want ErrProofRefused (server closed before any proof)", clientErr)
	}
}

// TestAuthUnknownMode pins that a hello mode byte outside {0x00, 0x01} fails
// ErrProtocol before any key work; the client's own Mode string is advisory
// (anything but "packet" means stdio), so the wire byte is the authority.
func TestAuthUnknownMode(t *testing.T) {
	cfg := ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t)}

	hello := []byte{versionV4, suiteIDMLKEM1024, byte(len(v4FixtureClientIDStr))}
	hello = append(hello, v4FixtureClientIDStr...)
	hello = append(hello, 0x02) // not a mode byte

	if _, err := ServerEstablish(context.Background(), bytes.NewBuffer(hello), cfg); !errors.Is(err, ErrProtocol) {
		t.Errorf("server error = %v, want ErrProtocol for unknown mode", err)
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

// TestAuthVersionMatrix pins the version policy of the auth intake in one
// table: the server admits the v4 hello and nothing else. Every other first
// byte is refused before any key work with a typed error carrying the observed
// byte (the refusal text is golden-bound in the refusal-link test); the client
// has no version knob left to turn and always speaks v4. There is no
// negotiation — the first wire byte declares the version or ends the session.
func TestAuthVersionMatrix(t *testing.T) {
	cfg := ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t)}

	for _, version := range []byte{0x00, 0x01, 0x02, 0x03, 0x05, 0x07, 0x80, 0xFF} {
		hello := []byte{version, suiteIDMLKEM1024, byte(len(v4FixtureClientIDStr))}
		hello = append(hello, v4FixtureClientIDStr...)
		hello = append(hello, modeStdio)

		_, err := ServerEstablish(context.Background(), bytes.NewBuffer(hello), cfg)
		var versionErr *ErrProtocolVersion
		if !errors.As(err, &versionErr) {
			t.Errorf("version 0x%02x: error = %v, want *ErrProtocolVersion", version, err)
			continue
		}
		if versionErr.Version != version {
			t.Errorf("version 0x%02x: refusal carries 0x%02x", version, versionErr.Version)
		}
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("version 0x%02x: refusal must wrap ErrProtocol, got %v", version, err)
		}
	}

	// The client half: with every knob gone, ClientEstablish's first wire byte
	// is always the v4 version byte.
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })
	go func() {
		_, _ = ClientEstablish(context.Background(), clientConn, ClientConfig{
			ClientID:       v4FixtureClientIDStr,
			PrivateKeySeed: v4TestSeed(0x61),
		})
	}()
	first := make([]byte, 1)
	if _, err := io.ReadFull(serverConn, first); err != nil {
		t.Fatalf("read client hello byte: %v", err)
	}
	if first[0] != versionV4 {
		t.Errorf("client hello version byte = 0x%02x, want 0x%02x", first[0], versionV4)
	}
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

// TestEstablishErasesMLKEMSharedSecretOnProofFailure runs both roles of a v4
// exchange against a corrupted server signature pair on the wire, and pins
// that each role's shared secret is gone when its establish returns:
// deriveSeedWithInfo only ever sees the secret on the success path, so a proof
// failure used to return with that role's copy of the session secret still
// live. The aliases the trap captured are all zero, and the private copies
// prove each secret was live at capture.
func TestEstablishErasesMLKEMSharedSecretOnProofFailure(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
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

	clientSeed := v4TestSeed(0x22)
	serverSeed := v4TestSeed(0x23)
	wire := newV4Wire(t)

	// Presented mode: flight 4 carries the signature pair first, then the
	// server bundle. Corrupt the ML-DSA half of the server signature on the
	// wire; the client refuses, the server has already written its flight.
	clientSession, _, _, _, clientErr, serverErr := mitmRoundTripV4(t, wire,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)}),
		v4FixtureClientIDStr, clientSeed, serverSeed, nil,
		nil, nil,
		nil, []byteFlip{{offset: 10, xor: 0xFF}}, true)
	_ = serverErr

	if clientSession != nil {
		t.Error("a failed proof must not return a client session")
	}
	if clientErr == nil {
		t.Fatal("client accepted a session on a corrupted server signature")
	}
	if !errors.Is(clientErr, ErrServerIdentity) {
		t.Errorf("client error = %v, must wrap ErrServerIdentity", clientErr)
	}
	if !strings.Contains(clientErr.Error(), "ML-DSA-87") {
		t.Errorf("client error = %q, want it to name the ML-DSA-87 scheme that failed", clientErr)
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
