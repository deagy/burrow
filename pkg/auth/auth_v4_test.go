// Flight-path tests for the v4 (post-quantum, suite 0x01) exchange: honest
// round trips under both presentation modes, byte budgets (contract §6), the
// session-seed label (§5), signature corruption per scheme, the membership
// oracle's wire indistinguishability, presentation-bit enforcement (§1/§3),
// and the suite refusal golden (§1).
package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/hkdf"
	"crypto/sha512"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// v4FixtureClientIDStr is the string form of the shared v4 fixture client ID.
var v4FixtureClientIDStr = string(v4FixtureClientID)

// v4TestSeed derives a deterministic 32-byte master seed from b, so every v4
// test identity is reproducible without touching the KAT vectors.
func v4TestSeed(b byte) []byte {
	return bytes.Repeat([]byte{b}, 32)
}

// v4BundleFor exports the public bundle derived from a master seed (§2).
func v4BundleFor(t *testing.T, masterSeed []byte) []byte {
	t.Helper()
	bundle, err := ExportClientBundle(masterSeed)
	if err != nil {
		t.Fatalf("ExportClientBundle: %v", err)
	}
	return bundle
}

// v4RingOf builds an in-memory v2 ring from id→bundle pairs. The fields are
// the same ones ParseKeyRingV2 populates; the server's v4 path only consults
// Bundle().
func v4RingOf(pairs map[string][]byte) *KeyRingV2 {
	kr := &KeyRingV2{byID: make(map[string]ringV2Entry, len(pairs))}
	for id, bundle := range pairs {
		kr.byID[id] = ringV2Entry{alg: ringV2Suite, bundle: bundle}
	}
	ids := make([]string, 0, len(pairs))
	for id := range pairs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	kr.ids = ids
	return kr
}

// emptyRingV1 returns the v1 ring ServerEstablish requires to be non-nil; the
// v4 path never reads it.
func emptyRingV1(t *testing.T) *KeyRing {
	t.Helper()
	ring, err := NewKeyRing(nil)
	if err != nil {
		t.Fatalf("NewKeyRing(nil): %v", err)
	}
	return ring
}

// roundTripV4 runs one v4 client and server exchange over net.Pipe with
// recording streams on both ends. The client is always the v4 knob client;
// pin is its full-bundle server pin (nil = unpinned, presentation expected).
// The v1 ring is empty by design: only KeyRingV2 admits the client, which also
// proves the v4 path never consults the v1 ring.
func roundTripV4(t *testing.T, clientID string, clientSeed, serverSeed, pin []byte) (*Session, *Session, *recordingConn, *recordingConn, error, error) {
	t.Helper()
	return roundTripV4WithRing(t, v4RingOf(map[string][]byte{clientID: v4BundleFor(t, clientSeed)}), clientID, clientSeed, serverSeed, pin)
}

func roundTripV4WithRing(t *testing.T, ring *KeyRingV2, clientID string, clientSeed, serverSeed, pin []byte) (*Session, *Session, *recordingConn, *recordingConn, error, error) {
	t.Helper()

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	cRec := &recordingConn{rw: clientConn}
	sRec := &recordingConn{rw: serverConn}
	unclog := func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	}
	clientSession, serverSession, clientErr, serverErr := runV4Exchange(t, cRec, sRec, unclog, ring, clientID, clientSeed, serverSeed, pin, "")
	return clientSession, serverSession, cRec, sRec, clientErr, serverErr
}

// runV4Exchange drives one client and one server goroutine over the given
// streams and waits for both to finish, unclogging a parked loser via unclog
// (the awaitJoin discipline of the v3 helpers).
func runV4Exchange(t *testing.T, cRec, sRec io.ReadWriter, unclog func(), ring *KeyRingV2, clientID string, clientSeed, serverSeed, pin []byte, serverPlane string) (*Session, *Session, error, error) {
	t.Helper()

	var (
		clientSession *Session
		serverSession *Session
		clientErr     error
		serverErr     error
	)

	done := make(chan error, 2)
	go func() {
		var pins [][]byte
		if pin != nil {
			pins = [][]byte{pin}
		}
		clientSession, clientErr = ClientEstablish(context.Background(), cRec, ClientConfig{
			ClientID:         clientID,
			PrivateKeySeed:   clientSeed,
			ServerBundlePins: pins,
		})
		done <- clientErr
	}()
	go func() {
		serverSession, serverErr = ServerEstablish(context.Background(), sRec, ServerConfig{
			KeyRing:              emptyRingV1(t),
			KeyRingV2:            ring,
			ServerPrivateKeySeed: serverSeed,
			Plane:                serverPlane,
		})
		done <- serverErr
	}()
	firstErr := awaitJoin(t, "v4 auth exchange (client or server establish)", done, unclog)
	// A side that finished WITHOUT an error has completed every read and write
	// it owes; its peer may still be consuming the last flight a pump buffered
	// (net.Pipe's synchronous write completes as soon as the pump absorbs it,
	// before the pump forwards the bytes onward). Closing the wire now would
	// race that forward: the peer's pending read then fails with n==0 and the
	// client reports ErrProofRefused instead of the real proof verdict
	// (DEF-AH2-1). A side that finished WITH an error implies its peer is
	// parked on a message that will never arrive, so unclog releases it right
	// away — the rejection shape the mitm tests assert. When neither applies,
	// awaitJoin's own deadline below releases a genuinely parked peer.
	if firstErr != nil {
		unclog()
	}
	_ = awaitJoin(t, "v4 auth exchange (second side)", done, unclog)

	return clientSession, serverSession, clientErr, serverErr
}

// byteFlip is one XOR mutation applied at an offset inside a buffered flight.
type byteFlip struct {
	offset int
	xor    byte
}

func flipBytes(buf []byte, flips []byteFlip) {
	for _, f := range flips {
		buf[f.offset] ^= f.xor
	}
}

func writeAllPlain(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// pumpFlip is a man-in-the-middle pipe pump: it forwards the first pre bytes
// (after applying preFlips), then buffers the next total bytes as one whole
// flight, applies totalFlips, forwards it, and then copies the rest of the
// stream. A short final flight (ErrUnexpectedEOF) is forwarded unflipped so a
// test that expects truncation still sees the same bytes on the wire.
//
// The pump must forward flight 2 (the pre phase of the server-to-client
// direction) before it starts buffering flight 4, or the lockstep exchange
// deadlocks on the unbuffered net.Pipe.
func pumpFlip(dst io.Writer, src io.Reader, pre, total int, preFlips, totalFlips []byteFlip) {
	preBuf := make([]byte, pre)
	if n, err := io.ReadFull(src, preBuf); err != nil {
		_, _ = dst.Write(preBuf[:n])
		return
	}
	flipBytes(preBuf, preFlips)
	if err := writeAllPlain(dst, preBuf); err != nil {
		return
	}
	buf := make([]byte, total)
	n, err := io.ReadFull(src, buf)
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			_, _ = dst.Write(buf[:n])
		}
		return
	}
	flipBytes(buf, totalFlips)
	if err := writeAllPlain(dst, buf); err != nil {
		return
	}
	_, _ = io.Copy(dst, src)
}

// v4Wire holds the two net.Pipe halves a mitm test splits.
type v4Wire struct {
	clientEnd net.Conn // handed to the client
	toServer  net.Conn // pump reads client bytes here
	fromSrc   net.Conn // pump writes toward the client here
	serverEnd net.Conn // handed to the server
}

func newV4Wire(t *testing.T) v4Wire {
	t.Helper()
	clientEnd, toServer := net.Pipe()
	fromSrc, serverEnd := net.Pipe()
	cleanup := func() {
		_ = clientEnd.Close()
		_ = toServer.Close()
		_ = fromSrc.Close()
		_ = serverEnd.Close()
	}
	t.Cleanup(cleanup)
	return v4Wire{clientEnd: clientEnd, toServer: toServer, fromSrc: fromSrc, serverEnd: serverEnd}
}

// closeAll releases any pump or endpoint parked on a read.
func (w v4Wire) closeAll() {
	_ = w.clientEnd.Close()
	_ = w.toServer.Close()
	_ = w.fromSrc.Close()
	_ = w.serverEnd.Close()
}

// helloLen is the v4 hello size, 4 + n (§3), with n = len(v4FixtureClientIDStr).
func v4HelloLen() int { return 4 + v4FixtureIDLen }

// flight sizes for the fixture client ID under each presentation mode.
func v4Flight2Len(presented bool) int {
	if presented {
		return 1 + kemPublicKeySize + challengeSize + bundleSize
	}
	return 1 + kemPublicKeySize + challengeSize
}

func v4Flight3Len() int { return kemCiphertextSize + sigPairSize }

func v4Flight4Len(presented bool) int {
	if presented {
		return sigPairSize + bundleSize
	}
	return sigPairSize
}

// mitmRoundTripV4 runs a v4 exchange through two pumping goroutines. Either
// direction may carry flips; nil flips forward the flights untouched.
func mitmRoundTripV4(t *testing.T, wire v4Wire, ring *KeyRingV2, clientID string, clientSeed, serverSeed, pin []byte, c2sPre, c2sTotal []byteFlip, s2cPre, s2cTotal []byteFlip, pinPresented bool) (*Session, *Session, *recordingConn, *recordingConn, error, error) {
	t.Helper()

	cRec := &recordingConn{rw: wire.clientEnd}
	sRec := &recordingConn{rw: wire.serverEnd}

	// Pipe topology: clientEnd—pipe1—toServer and serverEnd—pipe2—fromSrc.
	// The client speaks to clientEnd, the server to serverEnd; the c2s pump
	// moves client bytes pipe1→pipe2 (read toServer, write fromSrc) and the
	// s2c pump moves server bytes pipe2→pipe1 (read fromSrc, write toServer).
	go pumpFlip(wire.fromSrc, wire.toServer, v4HelloLen(), v4Flight3Len(), c2sPre, c2sTotal)
	go pumpFlip(wire.toServer, wire.fromSrc, v4Flight2Len(pinPresented), v4Flight4Len(pinPresented), s2cPre, s2cTotal)

	clientSession, serverSession, clientErr, serverErr := runV4Exchange(t, cRec, sRec, wire.closeAll, ring, clientID, clientSeed, serverSeed, pin, "")
	return clientSession, serverSession, cRec, sRec, clientErr, serverErr
}

// readV4Golden returns the exact text of a golden under testdata/goldens/,
// trimmed of trailing whitespace, following the refusal-golden convention of
// the preparation phase.
func readV4Golden(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "goldens", name))
	if err != nil {
		t.Fatalf("read golden %s: %v", name, err)
	}
	return strings.TrimRight(string(data), " \t\r\n")
}

// TestV4RoundTripPinned pins the honest pinned exchange: both sides derive the
// same seed under version 4, the client verifies the full bundle it pinned
// (§2: the pin is the key, the fingerprint is a label), and the §6 pinned byte
// budget holds exactly on the wire.
func TestV4RoundTripPinned(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x11)
	serverSeed := v4TestSeed(0x99)
	serverBundle := v4BundleFor(t, serverSeed)

	client, server, cRec, sRec, clientErr, serverErr := roundTripV4(t, v4FixtureClientIDStr, clientSeed, serverSeed, serverBundle)
	if clientErr != nil {
		t.Fatalf("ClientEstablish: %v", clientErr)
	}
	if serverErr != nil {
		t.Fatalf("ServerEstablish: %v", serverErr)
	}
	if client == nil || server == nil {
		t.Fatal("both sides must return a session")
	}
	if client.Version != 4 || server.Version != 4 {
		t.Errorf("versions = %d/%d, want 4/4", client.Version, server.Version)
	}
	if !bytes.Equal(client.Seed, server.Seed) {
		t.Errorf("seeds differ: client %x, server %x", client.Seed, server.Seed)
	}
	if client.ClientID != v4FixtureClientIDStr || server.ClientID != v4FixtureClientIDStr {
		t.Errorf("client IDs = %q/%q, want %q", client.ClientID, server.ClientID, v4FixtureClientIDStr)
	}
	if !client.ServerIdentityVerified {
		t.Error("pinned client must report ServerIdentityVerified")
	}
	if server.ServerIdentityVerified {
		t.Error("server never self-verifies; want ServerIdentityVerified false")
	}
	if want := IdentityFingerprint(serverBundle); client.ServerIdentityFingerprint != want {
		t.Errorf("client ServerIdentityFingerprint = %q, want %q (fingerprint of the pinned bundle)", client.ServerIdentityFingerprint, want)
	}
	if client.Method != "mlkem-1024" || server.Method != "mlkem-1024" {
		t.Errorf("methods = %q/%q, want %q", client.Method, server.Method, "mlkem-1024")
	}
	// §6: suite 0x01 pinned totals 12,555 + n bytes for the whole exchange.
	clientBytes := cRec.out.Len()
	serverBytes := sRec.out.Len()
	if want := v4HelloLen() + v4Flight3Len(); clientBytes != want {
		t.Errorf("client wrote %d bytes, want %d (hello + flight 3)", clientBytes, want)
	}
	if want := v4Flight2Len(false) + v4Flight4Len(false); serverBytes != want {
		t.Errorf("server wrote %d bytes, want %d (flight 2 + flight 4, no bundle)", serverBytes, want)
	}
	if got, want := clientBytes+serverBytes, v4Suite01PinnedTotal+v4FixtureIDLen; got != want {
		t.Errorf("pinned exchange = %d bytes, want %d (%d + n=%d, contract §6)", got, want, v4Suite01PinnedTotal, v4FixtureIDLen)
	}
}

// TestV4RoundTripPresented pins the honest unpinned exchange: the server
// presents its bundle (echo bit 7 clear, contract §3 †), the client binds the
// presented bundle but does not claim verification, and the §6 presented byte
// budget holds exactly.
func TestV4RoundTripPresented(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x22)
	serverSeed := v4TestSeed(0x88)
	serverBundle := v4BundleFor(t, serverSeed)

	client, server, cRec, sRec, clientErr, serverErr := roundTripV4(t, v4FixtureClientIDStr, clientSeed, serverSeed, nil)
	if clientErr != nil {
		t.Fatalf("ClientEstablish: %v", clientErr)
	}
	if serverErr != nil {
		t.Fatalf("ServerEstablish: %v", serverErr)
	}
	if client == nil || server == nil {
		t.Fatal("both sides must return a session")
	}
	if client.Version != 4 || server.Version != 4 {
		t.Errorf("versions = %d/%d, want 4/4", client.Version, server.Version)
	}
	if !bytes.Equal(client.Seed, server.Seed) {
		t.Error("seeds differ between honest pinned peers")
	}
	if client.ServerIdentityVerified {
		t.Error("unpinned client received a presented bundle it trusts nobody for; want ServerIdentityVerified false")
	}
	if want := IdentityFingerprint(serverBundle); client.ServerIdentityFingerprint != want {
		t.Errorf("client ServerIdentityFingerprint = %q, want %q (fingerprint of the presented bundle)", client.ServerIdentityFingerprint, want)
	}
	clientBytes := cRec.out.Len()
	serverBytes := sRec.out.Len()
	if want := v4HelloLen() + v4Flight3Len(); clientBytes != want {
		t.Errorf("client wrote %d bytes, want %d", clientBytes, want)
	}
	if want := v4Flight2Len(true) + v4Flight4Len(true); serverBytes != want {
		t.Errorf("server wrote %d bytes, want %d (flight 2 + flight 4, both carrying the bundle)", serverBytes, want)
	}
	if got, want := clientBytes+serverBytes, v4Suite01PresentedTotal+v4FixtureIDLen; got != want {
		t.Errorf("presented exchange = %d bytes, want %d (%d + n=%d, contract §6)", got, want, v4Suite01PresentedTotal, v4FixtureIDLen)
	}
}

// TestV4SessionSeedUnderV4Label pins that both sides derive the session seed
// from the ML-KEM secret under the v4 label burrow:session:v4 (§5), so a v3
// and a v4 session over the same KEM secret can never share a key.
func TestV4SessionSeedUnderV4Label(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	var (
		mu       sync.Mutex
		captured [][]byte
	)
	previous := sharedSecretTrap
	sharedSecretTrap = func(secret []byte) {
		mu.Lock()
		defer mu.Unlock()
		captured = append(captured, append([]byte(nil), secret...))
	}
	t.Cleanup(func() { sharedSecretTrap = previous })

	clientSeed := v4TestSeed(0x33)
	serverSeed := v4TestSeed(0x77)
	client, server, _, _, clientErr, serverErr := roundTripV4(t, v4FixtureClientIDStr, clientSeed, serverSeed, nil)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("exchange failed: client %v, server %v", clientErr, serverErr)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 2 {
		t.Fatalf("sharedSecretTrap saw %d secrets, want 2 (one per side)", len(captured))
	}
	if !bytes.Equal(captured[0], captured[1]) {
		t.Fatal("client and server observed different ML-KEM secrets")
	}
	wantSeed, err := hkdf.Key(sha512.New384, captured[0], nil, "burrow:session:v4", 32)
	if err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	v3Seed, err := hkdf.Key(sha512.New384, captured[0], nil, sessionInfoV3, 32)
	if err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	if bytes.Equal(wantSeed, v3Seed) {
		t.Fatal("v3 and v4 labels must not derive the same seed for a fixture secret")
	}
	if !bytes.Equal(client.Seed, wantSeed) {
		t.Errorf("client seed = %x, want %x (hkdf under %q)", client.Seed, wantSeed, "burrow:session:v4")
	}
	if !bytes.Equal(server.Seed, wantSeed) {
		t.Errorf("server seed = %x, want %x (hkdf under %q)", server.Seed, wantSeed, "burrow:session:v4")
	}
}

// TestV4CorruptClientSignatureRefuses corrupts one byte of the client's
// ML-DSA-87 half of flight 3 on the wire. The server must refuse with
// ErrIdentity naming the scheme, write zero flight-4 bytes (the rejected
// client sees a close, not a proof), and the client must surface the refusal.
func TestV4CorruptClientSignatureRefuses(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x44)
	serverSeed := v4TestSeed(0x66)
	serverBundle := v4BundleFor(t, serverSeed)
	wire := newV4Wire(t)

	// Flight 3 layout: kemCT[1568] || ml-dsa sig[4627] || ed25519 sig[64].
	mlOffset := kemCiphertextSize + 10
	_, _, _, sRec, clientErr, serverErr := mitmRoundTripV4(t, wire,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)}),
		v4FixtureClientIDStr, clientSeed, serverSeed, serverBundle,
		nil, []byteFlip{{offset: mlOffset, xor: 0xFF}},
		nil, nil, false)

	if !errors.Is(serverErr, ErrIdentity) {
		t.Fatalf("server error = %v, want ErrIdentity", serverErr)
	}
	if !strings.Contains(serverErr.Error(), "ML-DSA-87") {
		t.Errorf("server error = %q, want it to name the ML-DSA-87 scheme that failed", serverErr)
	}
	if strings.Contains(serverErr.Error(), "Ed25519") {
		t.Errorf("server error = %q, must not blame Ed25519 for an ML-DSA corruption", serverErr)
	}
	if !errors.Is(clientErr, ErrProofRefused) {
		t.Errorf("client error = %v, want ErrProofRefused (server closed before any proof)", clientErr)
	}
	if sRec.out.Len() != v4Flight2Len(false) {
		t.Errorf("server wrote %d bytes, want exactly flight 2 (%d) with zero proof bytes", sRec.out.Len(), v4Flight2Len(false))
	}
}

// TestV4CorruptServerSignatureNamesScheme corrupts each half of the server's
// signature pair on the wire separately. The client must refuse with
// ErrServerIdentity and name exactly the scheme whose half broke — proof that
// neither verify result is discarded (both halves are load-bearing).
func TestV4CorruptServerSignatureNamesScheme(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	cases := []struct {
		name   string
		offset int
		want   string
		must   string
	}{
		{"ml-dsa half", 10, "ML-DSA-87", "Ed25519"},
		{"ed25519 half", 4627 + 5, "Ed25519", "ML-DSA-87"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clientSeed := v4TestSeed(0x55)
			serverSeed := v4TestSeed(0x5A)
			serverBundle := v4BundleFor(t, serverSeed)
			wire := newV4Wire(t)

			client, _, _, _, clientErr, serverErr := mitmRoundTripV4(t, wire,
				v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)}),
				v4FixtureClientIDStr, clientSeed, serverSeed, serverBundle,
				nil, nil,
				nil, []byteFlip{{offset: c.offset, xor: 0xFF}}, false)

			if clientErr == nil {
				t.Fatal("client accepted a session on a corrupted server signature")
			}
			if client != nil {
				t.Error("client must return a nil session on refusal")
			}
			if !errors.Is(clientErr, ErrServerIdentity) {
				t.Errorf("client error = %v, want ErrServerIdentity", clientErr)
			}
			if !strings.Contains(clientErr.Error(), c.want) {
				t.Errorf("client error = %q, want it to name %s", clientErr, c.want)
			}
			if serverErr != nil {
				t.Logf("server completed or failed with: %v", serverErr)
			}
		})
	}
}

// TestV4Flight4BundleMustMatchFlight2 corrupts the bundle the server repeats
// in flight 4 (presented mode). The client must refuse the mismatch instead of
// reporting a different identity than it verified in flight 2.
func TestV4Flight4BundleMustMatchFlight2(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x56)
	serverSeed := v4TestSeed(0x57)
	wire := newV4Wire(t)

	// Presented mode: flight 4 = sigPair[4691] || bundle[2624].
	client, _, _, _, clientErr, _ := mitmRoundTripV4(t, wire,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)}),
		v4FixtureClientIDStr, clientSeed, serverSeed, nil,
		nil, nil,
		nil, []byteFlip{{offset: sigPairSize + 10, xor: 0xFF}}, true)

	if clientErr == nil || !errors.Is(clientErr, ErrServerIdentity) {
		t.Fatalf("client error = %v, want ErrServerIdentity for a flight-4 bundle mismatch", clientErr)
	}
	if !strings.Contains(clientErr.Error(), "differs from the flight 2 presentation") {
		t.Errorf("client error = %q, want it to name the flight-4/flight-2 bundle mismatch", clientErr)
	}
	if client != nil {
		t.Error("client must return a nil session on bundle mismatch")
	}
}

// TestV4PinnedClientRefusesForeignBundle lets a mitm clear the client's
// presentation assertion so the server presents, but the client holds a pin
// for a different server identity. The presented bundle must be refused against
// the pin — the full bundle is compared, and a fingerprint is not a key.
func TestV4PinnedClientRefusesForeignBundle(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x61)
	serverSeed := v4TestSeed(0x62)
	foreignBundle := v4BundleFor(t, v4TestSeed(0x63))
	wire := newV4Wire(t)

	// Flip only bit 7 of the hello's suite-flag byte: the server now presents,
	// and the client compares the presentation against its (foreign) pin.
	client, _, _, _, clientErr, _ := mitmRoundTripV4(t, wire,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)}),
		v4FixtureClientIDStr, clientSeed, serverSeed, foreignBundle,
		[]byteFlip{{offset: 1, xor: suiteFlagPresentationRequest}}, nil,
		nil, nil, true)

	if clientErr == nil || !errors.Is(clientErr, ErrServerIdentity) {
		t.Fatalf("client error = %v, want ErrServerIdentity for a foreign presented bundle", clientErr)
	}
	if !strings.Contains(clientErr.Error(), "server identity mismatch") {
		t.Errorf("client error = %q, want it to name the identity mismatch", clientErr)
	}
	if client != nil {
		t.Error("client must return a nil session on identity mismatch")
	}
}

// TestV4NoPinEchoBit7SetRefused corrupts the client's hello so the server
// omits its bundle, while the client holds no pin. With nothing to bind the
// transcript to, the client must refuse by naming the omission (§2) instead of
// signing against a null identity.
func TestV4NoPinEchoBit7SetRefused(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x71)
	serverSeed := v4TestSeed(0x72)
	wire := newV4Wire(t)

	// Set bit 7 on the client hello: the server omits; the unpinned client sees
	// an echo with bit 7 set and no bundle anywhere.
	client, _, _, _, clientErr, _ := mitmRoundTripV4(t, wire,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)}),
		v4FixtureClientIDStr, clientSeed, serverSeed, nil,
		[]byteFlip{{offset: 1, xor: suiteFlagPresentationRequest}}, nil,
		nil, nil, false)

	if clientErr == nil || !errors.Is(clientErr, ErrServerIdentity) {
		t.Fatalf("client error = %v, want ErrServerIdentity when the bundle is omitted with no pin", clientErr)
	}
	if !strings.Contains(clientErr.Error(), "omitted its identity bundle") {
		t.Errorf("client error = %q, want it to name the omitted identity bundle", clientErr)
	}
	if client != nil {
		t.Error("client must return a nil session when it holds no pin to bind")
	}
}

// TestV4MembershipOracleIndistinguishable runs two rejections that must be
// wire- and sentinel-identical from the client's seat: a client ID absent from
// the ring, and a known ID whose signature pair fails. In both runs the server
// consumes the whole flight before consulting the ring, writes only flight 2,
// closes with zero proof bytes, and reports ErrIdentity (contract §4 oracle:
// membership is not observable).
func TestV4MembershipOracleIndistinguishable(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x81)
	serverSeed := v4TestSeed(0x82)
	serverBundle := v4BundleFor(t, serverSeed)
	ring := v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)})

	// Run A: the ring knows a different ID entirely.
	wireA := newV4Wire(t)
	_, _, _, sRecA, clientErrA, serverErrA := mitmRoundTripV4(t, wireA, ring,
		"client-99", clientSeed, serverSeed, serverBundle,
		nil, nil, nil, nil, false)

	// Run B: the ring knows this ID; one ML-DSA signature byte is corrupt.
	wireB := newV4Wire(t)
	_, _, _, sRecB, clientErrB, serverErrB := mitmRoundTripV4(t, wireB, ring,
		v4FixtureClientIDStr, clientSeed, serverSeed, serverBundle,
		nil, []byteFlip{{offset: kemCiphertextSize + 10, xor: 0xFF}},
		nil, nil, false)

	if !errors.Is(serverErrA, ErrIdentity) {
		t.Fatalf("unknown-ID run: server error = %v, want ErrIdentity", serverErrA)
	}
	if !errors.Is(serverErrB, ErrIdentity) {
		t.Fatalf("bad-signature run: server error = %v, want ErrIdentity", serverErrB)
	}
	if !errors.Is(clientErrA, ErrProofRefused) || !errors.Is(clientErrB, ErrProofRefused) {
		t.Errorf("client errors = %v / %v, want both ErrProofRefused (indistinguishable close)", clientErrA, clientErrB)
	}
	if sRecA.out.Len() != v4Flight2Len(false) || sRecB.out.Len() != sRecA.out.Len() {
		t.Errorf("server wrote %d bytes (unknown ID) vs %d bytes (bad signature); want identical %d-byte flight-2-only responses",
			sRecA.out.Len(), sRecB.out.Len(), v4Flight2Len(false))
	}
}

// TestV4Suite02RefusalGolden pins the exact refusal text for a suite-0x02
// hello against an unconfigured server to the golden file, following the
// refusal-golden convention: the daemon that does not advertise 0x02 behaves
// as the AG build, so the refusal is the operator-allowlist policy naming the
// suite. Under a fips140-only runtime the same request is refused naming the
// mode instead (the FIPS refusal is pinned by
// TestSuiteFIPSRefusalGoldenBoundToEmitter); this arm covers the non-enforced
// runtime where capability is present and policy declines.
func TestV4Suite02RefusalGolden(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("fips140-only runtime refuses 0x02 naming the mode; see TestSuiteFIPSRefusalGoldenBoundToEmitter")
	}
	cfg := ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t)}

	hello := []byte{versionV4, 0x02, byte(v4FixtureIDLen)}
	hello = append(hello, v4FixtureClientIDStr...)
	hello = append(hello, modeStdio)

	_, err := ServerEstablish(context.Background(), bytes.NewBuffer(hello), cfg)
	if err == nil {
		t.Fatal("ServerEstablish accepted suite 0x02, want refusal")
	}
	if !errors.Is(err, ErrProtocol) {
		t.Errorf("error = %v, want ErrProtocol", err)
	}
	var notAllowed *ErrSuiteNotAllowed
	if !errors.As(err, &notAllowed) || notAllowed.Policy != suitePolicyAllowlist {
		t.Errorf("error = %v (%T), want *ErrSuiteNotAllowed with allowlist policy", err, err)
	}
	if got, want := err.Error(), readV4Golden(t, "v4-suite-refusal.txt"); got != want {
		t.Errorf("refusal text =\n%q\nwant golden\n%q", got, want)
	}
}

// TestV4PlaneMismatchRefuses pins that a plane disagreement is refused after
// the identity work (the client's signature still carries the mode byte into
// the transcript, §4), surfacing as ErrProtocol naming both planes.
func TestV4PlaneMismatchRefuses(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x91)
	serverSeed := v4TestSeed(0x92)
	serverBundle := v4BundleFor(t, serverSeed)

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	var (
		clientErr error
		serverErr error
	)
	done := make(chan error, 2)
	go func() {
		_, clientErr = ClientEstablish(context.Background(), clientConn, ClientConfig{
			ClientID:         v4FixtureClientIDStr,
			PrivateKeySeed:   clientSeed,
			ServerBundlePins: [][]byte{serverBundle},
		})
		done <- clientErr
	}()
	go func() {
		_, serverErr = ServerEstablish(context.Background(), serverConn, ServerConfig{
			KeyRing:              emptyRingV1(t),
			KeyRingV2:            v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)}),
			ServerPrivateKeySeed: serverSeed,
			Plane:                "packet",
		})
		done <- serverErr
	}()
	unclog := func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	}
	_ = awaitJoin(t, "v4 plane-mismatch exchange (first side)", done, unclog)
	unclog()
	_ = awaitJoin(t, "v4 plane-mismatch exchange (second side)", done, unclog)

	if !errors.Is(serverErr, ErrProtocol) {
		t.Fatalf("server error = %v, want ErrProtocol for the plane mismatch", serverErr)
	}
	if !strings.Contains(serverErr.Error(), "server plane") || !strings.Contains(serverErr.Error(), "client mode") {
		t.Errorf("server error = %q, want it to name the server plane and client mode", serverErr)
	}
}

// TestV4IsTheOnlyClientPath pins that the client half speaks exactly one wire
// version: a plain ClientEstablish carries version 0x04, the exchange
// completes, and both roles report session version 4. There is no knob left
// that could put an old version byte on the wire.
func TestV4IsTheOnlyClientPath(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	seed := bytes.Repeat([]byte{0xAB}, ed25519.SeedSize)

	client, server, _, _, clientErr, serverErr := roundTripV4(t, v4FixtureClientIDStr, seed, seed, nil)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("v4 round trip failed: client %v, server %v", clientErr, serverErr)
	}
	if client.Version != 4 || server.Version != 4 {
		t.Errorf("versions = %d/%d, want 4/4", client.Version, server.Version)
	}
}

// --- intake pricing: a hostile arrival is refused after a bounded read ---

// scriptedIntakeWire is an in-memory peer wire for the intake-pricing tests.
// The hostile arrival is scripted bytes; every byte the server consumes off
// the stream is tallied in Read, and every byte written back is captured, so
// a refusal's intake can be priced against the contract's fixed widths
// (contract §3) and its reply against the refusal grammar (contract §8).
type scriptedIntakeWire struct {
	r      *bytes.Reader
	w      bytes.Buffer
	reads  int
	writes int
}

func (s *scriptedIntakeWire) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.reads += n
	return n, err
}

func (s *scriptedIntakeWire) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	s.writes += n
	return n, err
}

// intakeServerConfig is a server configuration with empty rings: every client
// is unknown, so scripted arrivals reach the intake grammar without ever
// being admitted.
func intakeServerConfig(t *testing.T) ServerConfig {
	t.Helper()
	return ServerConfig{
		KeyRing:              emptyRingV1(t),
		KeyRingV2:            v4RingOf(nil),
		ServerPrivateKeySeed: newServerKeySeed(t),
	}
}

// TestServerEstablishVersionRefusalIntakePriced prices the pre-v4 version
// refusal: the decision is made on exactly the two header bytes (version +
// the second field — a pre-v4 peer's client-ID length byte), then the server
// drains the refused hello's remainder (client ID + mode byte, width idLen +
// 1, capped at the contract's widest client ID plus one) so its close sends a
// FIN and the reason survives, answers with the bare cleartext reason, and
// leaves every byte past the hello unread. A hostile peer cannot make a
// refusing server read further than the capped remainder.
func TestServerEstablishVersionRefusalIntakePriced(t *testing.T) {
	clientID := bytes.Repeat([]byte{0x61}, 5)
	junk := bytes.Repeat([]byte{0xEE}, 4096)
	arrival := append([]byte{versionV3, byte(len(clientID))}, clientID...)
	arrival = append(arrival, modeStdio)
	arrival = append(arrival, junk...)
	wire := &scriptedIntakeWire{r: bytes.NewReader(arrival)}
	if _, err := ServerEstablish(context.Background(), wire, intakeServerConfig(t)); err == nil {
		t.Fatal("server accepted a pre-v4 header, want refusal")
	} else {
		var versionErr *ErrProtocolVersion
		if !errors.As(err, &versionErr) {
			t.Fatalf("error = %v, want *ErrProtocolVersion", err)
		}
	}
	wantReads := 2 + len(clientID) + 1
	if wire.reads != wantReads {
		t.Errorf("server consumed %d bytes, want exactly %d (the 2-byte header decision + the drained hello remainder: idLen + 1)", wire.reads, wantReads)
	}
	if got := wire.w.String(); got != protocolVersionRefusalText {
		t.Errorf("server wrote %q, want the bare cleartext reason %q", got, protocolVersionRefusalText)
	}
	if wire.r.Len() != len(junk) {
		t.Errorf("%d bytes unread, want all %d trailing bytes left on the wire", wire.r.Len(), len(junk))
	}
}

// TestServerEstablishVersionRefusalDrainBounded pins the refusal drain: an
// honest pre-v4 hello is drained whole (exactly 2 + idLen + 1 bytes consumed,
// nothing past the hello touched); a lying length byte costs at most the
// contract's widest client ID plus the mode byte, never the peer's claimed
// width; and a peer that sends the header and then stalls costs the hello
// deadline, not a hang — the drain is bounded by the same window every other
// read on this stream is. In every case the refusal is written and the
// returned error is still the typed *ErrProtocolVersion.
func TestServerEstablishVersionRefusalDrainBounded(t *testing.T) {
	t.Run("honest hello drained whole", func(t *testing.T) {
		const idLen = 9
		clientID := bytes.Repeat([]byte{0x62}, idLen)
		junk := bytes.Repeat([]byte{0xEE}, 512)
		arrival := append([]byte{versionV3, idLen}, clientID...)
		arrival = append(arrival, modeStdio)
		arrival = append(arrival, junk...)
		wire := &scriptedIntakeWire{r: bytes.NewReader(arrival)}
		if _, err := ServerEstablish(context.Background(), wire, intakeServerConfig(t)); err == nil {
			t.Fatal("server accepted a pre-v4 header, want refusal")
		}
		if want := 2 + idLen + 1; wire.reads != want {
			t.Errorf("server consumed %d bytes, want exactly %d (header + idLen + mode)", wire.reads, want)
		}
		if wire.w.String() != protocolVersionRefusalText {
			t.Errorf("server wrote %q, want the frozen cleartext reason", wire.w.String())
		}
		if wire.r.Len() != len(junk) {
			t.Errorf("%d bytes unread, want all %d bytes past the hello left untouched", wire.r.Len(), len(junk))
		}
	})

	t.Run("lying length byte capped", func(t *testing.T) {
		const lyingIDLen = 255
		junk := bytes.Repeat([]byte{0xEE}, 4096)
		arrival := append([]byte{versionV3, lyingIDLen}, junk...)
		wire := &scriptedIntakeWire{r: bytes.NewReader(arrival)}
		if _, err := ServerEstablish(context.Background(), wire, intakeServerConfig(t)); err == nil {
			t.Fatal("server accepted a pre-v4 header, want refusal")
		}
		if want := 2 + maxClientIDLen + 1; wire.reads != want {
			t.Errorf("server consumed %d bytes, want exactly %d (the cap: maxClientIDLen + 1, not the claimed %d + 1)", wire.reads, want, lyingIDLen)
		}
		if wire.w.String() != protocolVersionRefusalText {
			t.Errorf("server wrote %q, want the frozen cleartext reason", wire.w.String())
		}
		if want := len(junk) - (maxClientIDLen + 1); wire.r.Len() != want {
			t.Errorf("%d bytes unread, want %d (everything past the capped drain)", wire.r.Len(), want)
		}
	})

	t.Run("stalled peer costs the deadline", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = ln.Close() }()
		// A real pre-v4 client that gets its length byte out and then blocks
		// reading — the stall the drain must not die on: it pays the hello
		// deadline the caller armed, never an unbounded wait.
		serverErr := make(chan error, 1)
		start := make(chan struct{})
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				serverErr <- err
				return
			}
			defer func() { _ = conn.Close() }()
			cfg := intakeServerConfig(t)
			cfg.Timeout = 250 * time.Millisecond
			<-start
			_, err = ServerEstablish(context.Background(), conn, cfg)
			serverErr <- err
		}()
		client, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = client.Close() }()
		if _, err := client.Write([]byte{versionV3, maxClientIDLen}); err != nil {
			t.Fatalf("write hello head: %v", err)
		}
		close(start)
		select {
		case err := <-serverErr:
			var versionErr *ErrProtocolVersion
			if !errors.As(err, &versionErr) {
				t.Fatalf("server returned %v, want *ErrProtocolVersion after the bounded drain", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the stalled drain hung past its deadline budget")
		}
	})
}

// TestIdentityFingerprintFamiliesAreDistinct pins the two fingerprint families
// named in contract §2: the BUNDLE fingerprint (SHA-384 over the full
// 2,624-byte bundle — what identity-keygen and the startup line print) and the
// ELEMENT fingerprint (SHA-384 over the raw 32-byte Ed25519 half). The same
// identity carries two different values, and the element-pin mismatch line
// reports the ELEMENT family on both sides — never the bundle family an
// operator might paste from a startup line into a pin comparison.
func TestIdentityFingerprintFamiliesAreDistinct(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x51)
	serverSeed := v4TestSeed(0x52)
	clientBundle := v4BundleFor(t, clientSeed)
	serverBundle := v4BundleFor(t, serverSeed)
	ring := v4RingOf(map[string][]byte{v4FixtureClientIDStr: clientBundle})

	element := serverBundle[bundleSize-32:]
	bundleFP := IdentityFingerprint(serverBundle)
	elementFP := IdentityFingerprint(element)
	if bundleFP == elementFP {
		t.Fatalf("bundle fingerprint %s equals the element fingerprint %s of the same identity: the two families must be distinct", bundleFP, elementFP)
	}

	// A wrong element pin: the refusal line names the element family on both
	// sides (the value is pinned byte-for-byte by cmd/burrow/dial_test.go and
	// USAGE.md's element-pin section — this test pins the FAMILY, not new text).
	wrongElement := v4BundleFor(t, v4TestSeed(0x53))[bundleSize-32:]
	_, _, cerr, _ := runV4ExchangeWithConfig(t, ring,
		ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: clientSeed, ServerPublicKey: wrongElement},
		serverSeed)
	if cerr == nil {
		t.Fatal("client accepted a mismatched element pin")
	}
	want := "auth: server identity element mismatch: pinned " +
		IdentityFingerprint(wrongElement) + ", presented " + elementFP
	if !strings.Contains(cerr.Error(), want) {
		t.Errorf("element mismatch line = %v, want it to contain %q", cerr, want)
	}
	if strings.Contains(cerr.Error(), bundleFP) {
		t.Errorf("element mismatch line %v carries the BUNDLE fingerprint %s: the line must name the element family (contract §2)", cerr, bundleFP)
	}
}

// TestClientEstablishInjectedRefusalRecordEndsTheAttempt pins the availability
// consequence of the refusal slot: the client's FIRST echo byte is the refusal
// slot, read before the server's signature is verified (contract §8), so any
// peer on the path can end a --reconnect attempt with a well-formed refusal
// record. The landed semantics are what this test pins: an understood record —
// whether its reason is one this build names or one beyond its names — ends
// the attempt as a *PeerRefusal (terminal, zero-charged on the client side),
// and trailing bytes after the record are never consumed: the client returns
// at the record, so the framing of the injection cannot change the outcome.
func TestClientEstablishInjectedRefusalRecordEndsTheAttempt(t *testing.T) {
	const unknownReason = "identity revoked"
	for _, tc := range []struct {
		name   string
		reason string
		class  error
	}{
		{"named reason", protocolVersionRefusalText, ErrRefusalVersion},
		{"reason beyond names", unknownReason, ErrPeerRefusal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := append([]byte{refusalRecordMarker, byte(len(tc.reason))}, tc.reason...)
			// (a) the record alone, and (b) the record with trailing bytes a
			// real flight-2 remnant would leave: both end the attempt the same
			// way, and neither consumes past the record.
			for _, trailing := range [][]byte{nil, bytes.Repeat([]byte{0xEE}, 4096)} {
				wire := &scriptedIntakeWire{r: bytes.NewReader(append(rec, trailing...))}
				cfg := ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: v4TestSeed(0x61)}
				_, err := ClientEstablish(context.Background(), wire, cfg)
				var refusal *PeerRefusal
				if !errors.As(err, &refusal) {
					t.Fatalf("injected record ended the attempt with %v, want *PeerRefusal", err)
				}
				if refusal.Reason != tc.reason {
					t.Errorf("refusal reason = %q, want %q", refusal.Reason, tc.reason)
				}
				if !errors.Is(err, ErrPeerRefusal) {
					t.Errorf("refusal %v does not match ErrPeerRefusal", err)
				}
				if !errors.Is(err, tc.class) {
					t.Errorf("refusal %v does not match its class %v", err, tc.class)
				}
				if got := wire.r.Len(); got != len(trailing) {
					t.Errorf("%d bytes left unconsumed, want %d: the client returns at the record and never reads the trailing framing", got, len(trailing))
				}
			}
		})
	}
}

// TestServerEstablishSuiteRefusalIntakePriced prices the suite-field
// refusals: every hostile suite byte — unknown id, reserved bit, chaining
// demand — is refused by name after exactly the two header bytes are
// consumed, before the client ID length is even read (contract §1, §3).
// The QKD demand bit is negotiated grammar rather than a suite-field
// refusal; its one-sided refusal is priced in the QKD negotiation tests.
func TestServerEstablishSuiteRefusalIntakePriced(t *testing.T) {
	cases := []struct {
		name       string
		flags      byte
		wantReason string
	}{
		{"suite 0x02 off the default allowlist", 0x02, "suite 0x02 not admitted by this server's allowlist policy"},
		{"reserved bit", suiteIDMLKEM1024 | suiteFlagReservedMask, "reserved bit 0x20"},
		{"chaining demand", suiteIDMLKEM1024 | suiteFlagChainingRequest, "chaining demand 0x10"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			junk := bytes.Repeat([]byte{0xEE}, 4096)
			wire := &scriptedIntakeWire{r: bytes.NewReader(append([]byte{versionV4, tc.flags}, junk...))}
			_, err := ServerEstablish(context.Background(), wire, intakeServerConfig(t))
			if err == nil {
				t.Fatal("server accepted hostile suite flags, want refusal")
			}
			var suiteErr *ErrSuiteFIPS
			if errors.As(err, &suiteErr) {
				// A FIPS-enforced build refuses 0x02 with the explained
				// record; an ordinary build refuses it as not implemented.
				if !fipsOnlyMode() {
					t.Fatalf("suite 0x02 refused as FIPS-only on a non-enforced build: %v", err)
				}
			} else {
				if !errors.Is(err, ErrProtocol) {
					t.Fatalf("error = %v, want ErrProtocol", err)
				}
				if !strings.Contains(err.Error(), tc.wantReason) {
					t.Errorf("error = %q, want refusal naming %q", err, tc.wantReason)
				}
			}
			if wire.reads != 2 {
				t.Errorf("server consumed %d bytes, want exactly 2: the suite field is validated before any further read (contract §3)", wire.reads)
			}
			if wire.r.Len() != len(junk) {
				t.Errorf("%d bytes unread, want all %d trailing bytes left on the wire", wire.r.Len(), len(junk))
			}
		})
	}
}

// TestServerEstablishClientIDLengthRefusalIntakePriced prices the client-ID
// length bound: both the oversized and the zero length are refused from the
// single length byte, before any identity bytes are consumed (contract §3).
func TestServerEstablishClientIDLengthRefusalIntakePriced(t *testing.T) {
	cases := []struct {
		name  string
		idLen byte
	}{
		{"oversized 65", 65},
		{"zero", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			junk := bytes.Repeat([]byte{0xEE}, 4096)
			wire := &scriptedIntakeWire{r: bytes.NewReader(append([]byte{versionV4, suiteIDMLKEM1024, tc.idLen}, junk...))}
			if _, err := ServerEstablish(context.Background(), wire, intakeServerConfig(t)); err == nil {
				t.Fatal("server accepted a hostile client ID length, want refusal")
			} else {
				if !errors.Is(err, ErrProtocol) {
					t.Fatalf("error = %v, want ErrProtocol", err)
				}
				if want := "client ID length"; !strings.Contains(err.Error(), want) {
					t.Errorf("error = %q, want refusal naming %q", err, want)
				}
			}
			if wire.reads != 3 {
				t.Errorf("server consumed %d bytes, want exactly 3 (header + length byte): the bound is checked before the identity is read (contract §3)", wire.reads)
			}
			if wire.w.Len() != 0 {
				t.Errorf("server wrote %d bytes, want a silent close for a grammar violation", wire.w.Len())
			}
			if wire.r.Len() != len(junk) {
				t.Errorf("%d bytes unread, want all %d trailing bytes left on the wire", wire.r.Len(), len(junk))
			}
		})
	}
}

// TestServerEstablishUnknownClientFlight3IntakePriced prices the widest
// refused arrival: an unknown client with a full-length identity is read
// WHOLE at the contract's fixed flight-3 width (ML-KEM-1024 ciphertext +
// signature pair = 6259 bytes) before the membership lookup refuses it, and
// nothing beyond the fixed width is ever consumed — the server's total intake
// is bounded at 6327 bytes no matter how much junk the peer keeps sending
// (contract §3, §8).
func TestServerEstablishUnknownClientFlight3IntakePriced(t *testing.T) {
	clientID := bytes.Repeat([]byte{0x61}, maxClientIDLen)
	flight3 := bytes.Repeat([]byte{0xAA}, kemCiphertextSize+sigPairSize)
	junk := bytes.Repeat([]byte{0xEE}, 4096)
	arrival := append([]byte{versionV4, suiteIDMLKEM1024, byte(len(clientID))}, clientID...)
	arrival = append(arrival, modeStdio)
	arrival = append(arrival, flight3...)
	arrival = append(arrival, junk...)
	wire := &scriptedIntakeWire{r: bytes.NewReader(arrival)}
	if _, err := ServerEstablish(context.Background(), wire, intakeServerConfig(t)); err == nil {
		t.Fatal("server admitted an unknown client, want the identity sentinel")
	} else if !errors.Is(err, ErrIdentity) {
		t.Fatalf("error = %v, want ErrIdentity", err)
	}
	wantReads := 2 + 1 + len(clientID) + 1 + kemCiphertextSize + sigPairSize
	if wire.reads != wantReads {
		t.Errorf("server consumed %d bytes, want exactly %d (header + length + id + mode + fixed flight-3 width)", wire.reads, wantReads)
	}
	if wire.r.Len() != len(junk) {
		t.Errorf("%d bytes unread, want all %d trailing bytes left on the wire", wire.r.Len(), len(junk))
	}
}

// TestServerEstablishTruncatedFlight3IntakePriced prices the short variant:
// a peer that dies mid-flight is refused after consuming only the bytes it
// actually sent — the fixed-width read never invents intake beyond the wire.
func TestServerEstablishTruncatedFlight3IntakePriced(t *testing.T) {
	short := bytes.Repeat([]byte{0xAA}, 100)
	arrival := append([]byte{versionV4, suiteIDMLKEM1024, 1, 'x', modeStdio}, short...)
	wire := &scriptedIntakeWire{r: bytes.NewReader(arrival)}
	if _, err := ServerEstablish(context.Background(), wire, intakeServerConfig(t)); err == nil {
		t.Fatal("server accepted a truncated flight, want refusal")
	} else if want := "read v4 client reply"; !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want %q", err, want)
	}
	wantReads := 2 + 1 + 1 + 1 + len(short)
	if wire.reads != wantReads {
		t.Errorf("server consumed %d bytes, want exactly %d (everything the peer sent)", wire.reads, wantReads)
	}
	if wire.r.Len() != 0 {
		t.Errorf("%d bytes unread, want the arrival fully consumed", wire.r.Len())
	}
}

// TestServerEstablishHybridFlight3IntakePriced prices the hybrid suite's
// widest refused arrival: an unknown client declaring suite 0x02 is read
// whole at the contract's hybrid flight-3 width (ML-KEM-1024 ciphertext +
// x25519 public value + signature pair = 6291 bytes) before the membership
// lookup refuses it, and nothing beyond the fixed width is ever consumed —
// the server's total intake is bounded at the hybrid width no matter how
// much junk the peer keeps sending (contract §3). The suite must be on the
// server's allowlist for the arrival to reach the flight read at all, and
// the fips-mode gate is pinned open so the intake pricing is deterministic
// under both `go test` and `make fips`.
func TestServerEstablishHybridFlight3IntakePriced(t *testing.T) {
	saved := fipsOnlyMode
	t.Cleanup(func() { fipsOnlyMode = saved })
	fipsOnlyMode = func() bool { return false }
	katSkipIfMLDSAUnavailable(t)
	skipWithoutX25519(t)

	clientID := bytes.Repeat([]byte{0x61}, maxClientIDLen)
	flight3 := bytes.Repeat([]byte{0xAA}, kemCiphertextSize+x25519KeySize+sigPairSize)
	junk := bytes.Repeat([]byte{0xEE}, 4096)
	arrival := append([]byte{versionV4, suiteIDHybrid, byte(len(clientID))}, clientID...)
	arrival = append(arrival, modeStdio)
	arrival = append(arrival, flight3...)
	arrival = append(arrival, junk...)
	wire := &scriptedIntakeWire{r: bytes.NewReader(arrival)}
	cfg := intakeServerConfig(t)
	cfg.AllowedSuites = []byte{suiteIDHybrid}
	if _, err := ServerEstablish(context.Background(), wire, cfg); err == nil {
		t.Fatal("server admitted an unknown hybrid client, want the identity sentinel")
	} else if !errors.Is(err, ErrIdentity) {
		t.Fatalf("error = %v, want ErrIdentity", err)
	}
	wantReads := 2 + 1 + len(clientID) + 1 + kemCiphertextSize + x25519KeySize + sigPairSize
	if wire.reads != wantReads {
		t.Errorf("server consumed %d bytes, want exactly %d (header + length + id + mode + hybrid flight-3 width)", wire.reads, wantReads)
	}
	if wire.r.Len() != len(junk) {
		t.Errorf("%d bytes unread, want all %d trailing bytes left on the wire", wire.r.Len(), len(junk))
	}
}

// TestV4SuiteMethodLabels pins the method label to the observed suite: 0x01
// keeps the historical "mlkem-1024" name byte-for-byte, and 0x02 names both
// shared inputs that joined its session seed (contract §1, §5).
func TestV4SuiteMethodLabels(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	skipWithoutX25519(t)

	plain, plainServer, _, _, clientErr, serverErr := roundTripV4(t, v4FixtureClientIDStr, v4TestSeed(0x11), v4TestSeed(0x99), nil)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("0x01 exchange: client %v, server %v", clientErr, serverErr)
	}
	if plain.Method != "mlkem-1024" || plainServer.Method != "mlkem-1024" {
		t.Errorf("0x01 methods = %q/%q, want %q/%q", plain.Method, plainServer.Method, "mlkem-1024", "mlkem-1024")
	}

	hybrid, hybridServer, _, _, clientErr, serverErr := suiteExchangeV4(t, suiteIDHybrid, []byte{suiteIDHybrid}, "")
	if clientErr != nil || serverErr != nil {
		t.Fatalf("0x02 exchange: client %v, server %v", clientErr, serverErr)
	}
	if hybrid.Method != "mlkem-1024+x25519" || hybridServer.Method != "mlkem-1024+x25519" {
		t.Errorf("0x02 methods = %q/%q, want %q/%q", hybrid.Method, hybridServer.Method, "mlkem-1024+x25519", "mlkem-1024+x25519")
	}
}

// TestV4X25519EphemeralNamesOwnPublicValue pins the evidence field's shape:
// each peer's X25519Ephemeral is the SHA-384 hex fingerprint of the public
// value THAT peer contributed to the signed transcript (contract §4) — read
// back from the recorded wire bytes, not recomputed in-process — so the two
// peers report different values and neither reports a digest of both. The
// field is empty on 0x01, whose exchange carries no X25519 member.
//
// Wire offsets (contract §3): the server's flight 2 is
// echo(1) ‖ KemPublicKey ‖ XServerPublicKey ‖ Challenge ‖ bundle, and the
// client's flight 3 is KemCiphertext ‖ XClientPublicKey ‖ ClientSig, so the
// X25519 public values sit at offset 1+kemPublicKeySize in what the server
// wrote first and at offset v4HelloLen()+kemCiphertextSize in what the client
// wrote after its hello.
func TestV4X25519EphemeralNamesOwnPublicValue(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	skipWithoutX25519(t)

	client, server, cRec, sRec, clientErr, serverErr := suiteExchangeV4(t, suiteIDHybrid, []byte{suiteIDHybrid}, "")
	if clientErr != nil || serverErr != nil {
		t.Fatalf("0x02 exchange: client %v, server %v", clientErr, serverErr)
	}

	sent := sRec.out.Bytes()
	if len(sent) < 1+kemPublicKeySize+x25519KeySize {
		t.Fatalf("server flight 2 is %d bytes, want at least %d", len(sent), 1+kemPublicKeySize+x25519KeySize)
	}
	wantServerFP := fingerprint(sent[1+kemPublicKeySize : 1+kemPublicKeySize+x25519KeySize])

	hello := cRec.out.Bytes()
	if len(hello) < v4HelloLen()+kemCiphertextSize+x25519KeySize {
		t.Fatalf("client hello+flight 3 is %d bytes, want at least %d", len(hello), v4HelloLen()+kemCiphertextSize+x25519KeySize)
	}
	wantClientFP := fingerprint(hello[v4HelloLen()+kemCiphertextSize : v4HelloLen()+kemCiphertextSize+x25519KeySize])

	if client.X25519Ephemeral != wantClientFP {
		t.Errorf("client X25519Ephemeral = %q, want %q (fingerprint of the client's own wire value)", client.X25519Ephemeral, wantClientFP)
	}
	if server.X25519Ephemeral != wantServerFP {
		t.Errorf("server X25519Ephemeral = %q, want %q (fingerprint of the server's own wire value)", server.X25519Ephemeral, wantServerFP)
	}
	if client.X25519Ephemeral == server.X25519Ephemeral {
		t.Errorf("both peers report the same ephemeral fingerprint %q; each must name its OWN contributed value", client.X25519Ephemeral)
	}

	// 0x01 carries no X25519 member: the field is absent-empty, never a
	// fingerprint of nothing.
	plain, plainServer, _, _, clientErr, serverErr := roundTripV4(t, v4FixtureClientIDStr, v4TestSeed(0x11), v4TestSeed(0x99), nil)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("0x01 exchange: client %v, server %v", clientErr, serverErr)
	}
	if plain.X25519Ephemeral != "" || plainServer.X25519Ephemeral != "" {
		t.Errorf("0x01 X25519Ephemeral = %q/%q, want empty on both sides", plain.X25519Ephemeral, plainServer.X25519Ephemeral)
	}
}
