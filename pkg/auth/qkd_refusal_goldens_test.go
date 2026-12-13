// QKD fetch-failure refusal goldens bound to their real emitters, following
// the refusal-golden precedent in this package. Both refusals fire after both
// client signatures verify and before the server's flight 4 is written (the
// owner's ruling of 2026-12-09), so the §8 refusal record is the last thing
// the server writes and no flight-4 byte follows it — a golden edited without
// editing the shipped reason (or a refusal that leaks flight-4 bytes past
// itself) turns this test red.
package auth

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
)

// tailBytes returns the last n bytes of b, for a readable failure message.
func tailBytes(b []byte, n int) []byte {
	if len(b) > n {
		return b[len(b)-n:]
	}
	return b
}

// qkdFetchFailureExchange drives one full v4 exchange over net.Pipe with the
// QKD knobs set on both sides and the server's fetch hook answering with the
// caller's material and error. The exchange runs to completion: the refused
// server ends its stream with the §8 record after flight 2 (the fetch runs
// after flight 2 is written and before flight 4), and the client — already
// past flight 3 — dies on the truncated stream (what the end-to-end daemon
// suites pin at the session layer). Returns both sides with their recorded
// streams and errors.
func qkdFetchFailureExchange(t *testing.T, fetchMaterial []byte, fetchErr error) (*Session, *Session, *recordingConn, *recordingConn, error, error) {
	t.Helper()
	katSkipIfMLDSAUnavailable(t)

	clientSeed := v4TestSeed(0x11)
	serverSeed := v4TestSeed(0x99)
	ring := v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)})

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	cRec := &recordingConn{rw: clientConn}
	sRec := &recordingConn{rw: serverConn}
	unclog := func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	}

	var (
		clientSession *Session
		serverSession *Session
		clientErr     error
		serverErr     error
	)
	done := make(chan error, 2)
	go func() {
		// Grammar-only client (no carried pair): the client mints its flight-3
		// key ID locally; the fetch hook below answers any ID.
		clientSession, clientErr = ClientEstablish(context.Background(), cRec, ClientConfig{
			ClientID:       v4FixtureClientIDStr,
			PrivateKeySeed: clientSeed,
			QKD:            true,
		})
		done <- clientErr
	}()
	go func() {
		serverSession, serverErr = ServerEstablish(context.Background(), sRec, ServerConfig{
			KeyRing:              emptyRingV1(t),
			KeyRingV2:            ring,
			ServerPrivateKeySeed: serverSeed,
			QKD:                  true,
			QKDFetch: func(context.Context, string) ([]byte, error) {
				return fetchMaterial, fetchErr
			},
		})
		done <- serverErr
	}()
	firstErr := awaitJoin(t, "v4 QKD fetch-failure exchange (client or server establish)", done, unclog)
	if firstErr != nil {
		unclog()
	}
	_ = awaitJoin(t, "v4 QKD fetch-failure exchange (second side)", done, unclog)
	return clientSession, serverSession, cRec, sRec, clientErr, serverErr
}

// assertQKDRefusalGoldenRecord binds a golden to a refused exchange: the
// typed error's wire reason equals the golden byte for byte, the golden is
// printable ASCII within the §8 width, the server's stream ENDS with the §8
// record carrying that reason and writes nothing after it — the refusal is the
// last thing on the wire and no flight-4 byte follows — and neither side
// holds a session. The fetch runs after flight 2 is written and before flight
// 4, so the only legitimate bytes ahead of the record are flight 2 itself; the
// width assertion is what proves the refusal did not leak a flight-4 byte.
func assertQKDRefusalGoldenRecord(t *testing.T, golden string, serverSession *Session, sRec *recordingConn, clientErr error) {
	t.Helper()
	assertShortASCIIReason(t, "wire reason", golden)

	written := sRec.out.Bytes()
	record := []byte{refusalRecordMarker, byte(len(golden))}
	record = append(record, golden...)
	if !bytes.HasSuffix(written, record) {
		t.Fatalf("server stream ends with %q, want the §8 record %q", tailBytes(written, 40), record)
	}
	if len(written) != v4Flight2Len(true)+len(record) {
		t.Errorf("server wrote %d bytes, want flight 2 (%d) + the %d-byte record and no flight 4",
			len(written), v4Flight2Len(true), len(record))
	}
	assertShortASCIIReason(t, "wire reason bytes", string(written[len(written)-len(record)+2:]))

	if serverSession != nil {
		t.Errorf("refused server returned session %+v, want nil", serverSession)
	}
	if clientErr == nil {
		t.Error("client completed a session the server refused before flight 4")
	}
}

// TestQKDKeyFetchRefusalGoldenBoundToEmitter binds the key-fetch refusal to
// the shipping emitter: a demanded session whose fetch hook fails is refused
// by the named golden text, and the refusal is the last thing on the wire:
// the fetch failure costs the peer every flight-4 byte.
func TestQKDKeyFetchRefusalGoldenBoundToEmitter(t *testing.T) {
	golden := readV4Golden(t, "qkd-key-fetch-failed-refusal.txt")

	_, serverSession, cRec, sRec, clientErr, serverErr :=
		qkdFetchFailureExchange(t, nil, errors.New("key management entity returned status 500"))

	var fetchErr *ErrQKDKeyFetch
	if !errors.As(serverErr, &fetchErr) {
		t.Fatalf("server error = %v (%T), want *ErrQKDKeyFetch", serverErr, serverErr)
	}
	if fetchErr.WireReason() != golden {
		t.Errorf("wire reason = %q, want golden %q", fetchErr.WireReason(), golden)
	}
	if !errors.Is(serverErr, ErrProtocol) {
		t.Errorf("server error %v does not wrap ErrProtocol", serverErr)
	}
	assertQKDRefusalGoldenRecord(t, golden, serverSession, sRec, clientErr)

	// The client wrote exactly hello + flight 3 (the QKD-width flight) and
	// received no flight 4: the refusal terminated the stream at the server.
	if got, want := cRec.out.Len(), v4HelloLen()+v4Flight3Len()+qkdKeyIDFieldWidth; got != want {
		t.Errorf("client wrote %d bytes, want %d (hello + QKD-width flight 3)", got, want)
	}
}

// TestQKDKeySizeRefusalGoldenBoundToEmitter binds the fetched-key-size
// refusal to the shipping emitter: material of the wrong width is refused by
// the named golden text, and, like the fetch failure, the refusal is the last
// thing on the wire.
func TestQKDKeySizeRefusalGoldenBoundToEmitter(t *testing.T) {
	golden := readV4Golden(t, "qkd-key-size-refusal.txt")

	// 31 bytes: below the 32-byte key width the adapter's law requires.
	_, serverSession, _, sRec, clientErr, serverErr :=
		qkdFetchFailureExchange(t, make([]byte, seedSize-1), nil)

	var sizeErr *ErrQKDKeySize
	if !errors.As(serverErr, &sizeErr) {
		t.Fatalf("server error = %v (%T), want *ErrQKDKeySize", serverErr, serverErr)
	}
	if sizeErr.Got != seedSize-1 {
		t.Errorf("observed size = %d, want %d", sizeErr.Got, seedSize-1)
	}
	if sizeErr.WireReason() != golden {
		t.Errorf("wire reason = %q, want golden %q", sizeErr.WireReason(), golden)
	}
	if !errors.Is(serverErr, ErrProtocol) {
		t.Errorf("server error %v does not wrap ErrProtocol", serverErr)
	}
	assertQKDRefusalGoldenRecord(t, golden, serverSession, sRec, clientErr)
}
