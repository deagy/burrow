// Negotiation tests for the QKD demand bit (contract §1/§3.6/§8): the
// strictly two-ended rule — both sides set bit 6 and the session proceeds; a
// client demand against a server that does not serve QKD is refused by name
// with a contract §8 record, never silently cleared; neither side sets it and
// the plain path is byte-identical to the same negotiation with QKD never
// offered. The flipped echo bit is caught by the signatures, not by a
// parallel check: both flag bits and the qkd_key_id member ride inside the
// signed transcript, so a flip changes T and both schemes refuse it.
package auth

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
)

// qkdExchange drives one v4 exchange with the QKD knobs set on both configs
// over net.Pipe, following the awaitJoin discipline of the v4 helpers.
func qkdExchange(t *testing.T, clientQKD, serverQKD bool, pin []byte) (*Session, *Session, *recordingConn, *recordingConn, error, error) {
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
	var pins [][]byte
	if pin != nil {
		pins = [][]byte{pin}
	}
	done := make(chan error, 2)
	go func() {
		clientSession, clientErr = ClientEstablish(context.Background(), cRec, ClientConfig{
			ClientID:         v4FixtureClientIDStr,
			PrivateKeySeed:   clientSeed,
			ServerBundlePins: pins,
			QKD:              clientQKD,
		})
		done <- clientErr
	}()
	go func() {
		serverSession, serverErr = ServerEstablish(context.Background(), sRec, ServerConfig{
			KeyRing:              emptyRingV1(t),
			KeyRingV2:            ring,
			ServerPrivateKeySeed: serverSeed,
			QKD:                  serverQKD,
		})
		done <- serverErr
	}()
	firstErr := awaitJoin(t, "v4 QKD exchange (client or server establish)", done, unclog)
	if firstErr != nil {
		unclog()
	}
	_ = awaitJoin(t, "v4 QKD exchange (second side)", done, unclog)
	return clientSession, serverSession, cRec, sRec, clientErr, serverErr
}

// qkdMitmExchange drives one v4 exchange through two pumping goroutines with
// the QKD knobs set; the s2c direction may carry flips (nil flips forward the
// flights untouched). Flight 3 is priced for the QKD grammar.
func qkdMitmExchange(t *testing.T, clientQKD, serverQKD bool, pin []byte, s2cPre, s2cTotal []byteFlip) (*Session, *Session, *recordingConn, *recordingConn, error, error) {
	t.Helper()
	katSkipIfMLDSAUnavailable(t)

	wire := newV4Wire(t)
	cRec := &recordingConn{rw: wire.clientEnd}
	sRec := &recordingConn{rw: wire.serverEnd}

	presented := pin == nil
	go pumpFlip(wire.fromSrc, wire.toServer, v4HelloLen(), v4Flight3Len()+qkdKeyIDFieldWidth, nil, nil)
	go pumpFlip(wire.toServer, wire.fromSrc, v4Flight2Len(presented), v4Flight4Len(presented), s2cPre, s2cTotal)

	clientSeed := v4TestSeed(0x11)
	serverSeed := v4TestSeed(0x99)
	ring := v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)})

	var (
		clientSession *Session
		serverSession *Session
		clientErr     error
		serverErr     error
	)
	var pins [][]byte
	if pin != nil {
		pins = [][]byte{pin}
	}
	done := make(chan error, 2)
	go func() {
		clientSession, clientErr = ClientEstablish(context.Background(), cRec, ClientConfig{
			ClientID:         v4FixtureClientIDStr,
			PrivateKeySeed:   clientSeed,
			ServerBundlePins: pins,
			QKD:              clientQKD,
		})
		done <- clientErr
	}()
	go func() {
		serverSession, serverErr = ServerEstablish(context.Background(), sRec, ServerConfig{
			KeyRing:              emptyRingV1(t),
			KeyRingV2:            ring,
			ServerPrivateKeySeed: serverSeed,
			QKD:                  serverQKD,
		})
		done <- serverErr
	}()
	firstErr := awaitJoin(t, "v4 QKD mitm exchange (client or server establish)", done, wire.closeAll)
	if firstErr != nil {
		wire.closeAll()
	}
	_ = awaitJoin(t, "v4 QKD mitm exchange (second side)", done, wire.closeAll)
	return clientSession, serverSession, cRec, sRec, clientErr, serverErr
}

// TestV4QKDNegotiationMatrix pins the strictly two-ended rule (contract
// §3.6): both sides set bit 6 and the session proceeds with the QKD grammar;
// a client demand against a server that does not serve QKD is refused by name
// on both sides of the stream — the server's typed error names the demanded
// bit and the contract §8 record rides the wire, and the client reads it as
// an understood refusal in the family class, charging zero reconnect attempts;
// neither side sets the bit and the plain path completes under the §6 budget.
func TestV4QKDNegotiationMatrix(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)

	t.Run("both sides demand and serve", func(t *testing.T) {
		serverBundle := v4BundleFor(t, v4TestSeed(0x99))
		client, server, cRec, sRec, clientErr, serverErr := qkdExchange(t, true, true, serverBundle)
		if clientErr != nil {
			t.Fatalf("ClientEstablish: %v", clientErr)
		}
		if serverErr != nil {
			t.Fatalf("ServerEstablish: %v", serverErr)
		}
		if client == nil || server == nil {
			t.Fatal("both sides must return a session")
		}
		if !bytes.Equal(client.Seed, server.Seed) {
			t.Errorf("seeds differ between honest QKD peers: %x vs %x", client.Seed, server.Seed)
		}
		// Contract §6: a QKD session adds exactly qkdKeyIDFieldWidth bytes to
		// flight 3 and changes nothing else — the client's count grows by
		// exactly the field width, and the whole exchange equals the §6 pinned
		// literal plus n plus the same field width.
		if want := v4HelloLen() + v4Flight3Len() + qkdKeyIDFieldWidth; cRec.out.Len() != want {
			t.Errorf("client wrote %d bytes, want %d (hello + flight 3 + qkd field)", cRec.out.Len(), want)
		}
		if want := v4Flight2Len(false) + v4Flight4Len(false); sRec.out.Len() != want {
			t.Errorf("server wrote %d bytes, want %d (flight 2 + flight 4, no bundle)", sRec.out.Len(), want)
		}
		if got, want := cRec.out.Len()+sRec.out.Len(), v4Suite01PinnedTotal+v4FixtureIDLen+qkdKeyIDFieldWidth; got != want {
			t.Errorf("QKD exchange = %d bytes, want %d (§6 pinned total + n + qkd field)", got, want)
		}
	})

	t.Run("client demands, server does not serve", func(t *testing.T) {
		// Server arm: the demand is refused by name before any hello body is
		// read — exactly the two header bytes are consumed (contract §1/§8).
		hello := []byte{versionV4, suiteIDMLKEM1024 | suiteFlagQKDRequest, byte(v4FixtureIDLen)}
		hello = append(hello, v4FixtureClientIDStr...)
		hello = append(hello, modeStdio)
		wire := &scriptedWire{r: bytes.NewReader(hello)}
		cfg := ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t)}
		_, err := ServerEstablish(context.Background(), wire, cfg)
		if err == nil {
			t.Fatal("ServerEstablish accepted a QKD demand against a server that does not serve QKD")
		}
		var notServed *ErrQKDNotServed
		if !errors.As(err, &notServed) {
			t.Fatalf("server error = %v (%T), want *ErrQKDNotServed", err, err)
		}
		if notServed.Demanded != suiteFlagQKDRequest {
			t.Errorf("demanded bit = 0x%02x, want 0x%02x", notServed.Demanded, suiteFlagQKDRequest)
		}
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("server refusal %v does not wrap ErrProtocol", err)
		}
		wantRecord := []byte{refusalRecordMarker, byte(len(qkdNotServedRefusalText))}
		wantRecord = append(wantRecord, qkdNotServedRefusalText...)
		if got := wire.w.String(); got != string(wantRecord) {
			t.Errorf("server wrote %q, want the §8 record %q", got, string(wantRecord))
		}
		if got := wire.r.Len(); got != len(hello)-2 {
			t.Errorf("%d bytes left unconsumed, want %d: the refusal prices the two header bytes only", got, len(hello)-2)
		}

		// Client arm: the record ends the attempt as an understood refusal —
		// family class, terminal, zero reconnect charge (contract §8). The
		// suite itself is fine: this is not the suite or version class.
		rec, ok := encodeRefusalRecord(qkdNotServedRefusalText)
		if !ok {
			t.Fatalf("reason %q cannot be framed", qkdNotServedRefusalText)
		}
		trailing := bytes.Repeat([]byte{0xEE}, 4096)
		clientWire := &scriptedWire{r: bytes.NewReader(append(rec, trailing...))}
		_, err = ClientEstablish(context.Background(), clientWire, ClientConfig{
			ClientID:       v4FixtureClientIDStr,
			PrivateKeySeed: refusalTestClientSeed(),
			QKD:            true,
		})
		var refusal *PeerRefusal
		if !errors.As(err, &refusal) {
			t.Fatalf("client error = %v (%T), want a peer refusal", err, err)
		}
		if refusal.Reason != qkdNotServedRefusalText {
			t.Errorf("refusal reason = %q, want %q", refusal.Reason, qkdNotServedRefusalText)
		}
		if !errors.Is(err, ErrPeerRefusal) {
			t.Errorf("refusal %v does not match the refusal family", err)
		}
		if errors.Is(err, ErrRefusalSuite) || errors.Is(err, ErrRefusalVersion) {
			t.Errorf("refusal %v carries the suite or version class for a refused demand", err)
		}
		if got := clientWire.r.Len(); got != len(trailing) {
			t.Errorf("%d bytes left unconsumed, want %d: the client returns at the record", got, len(trailing))
		}
	})

	t.Run("neither side demands", func(t *testing.T) {
		// No pin → presented mode: the server carries its bundle in flights 2
		// and 4, and the client binds the presented bundle.
		client, _, cRec, sRec, clientErr, serverErr := qkdExchange(t, false, false, nil)
		if clientErr != nil || serverErr != nil {
			t.Fatalf("plain exchange failed: client %v, server %v", clientErr, serverErr)
		}
		if client == nil {
			t.Fatal("plain exchange must return a session")
		}
		// The plain path is byte-identical to the same negotiation with QKD
		// never offered: the per-side counts and the §6 presented budget hold
		// exactly, with no field width added anywhere.
		if want := v4HelloLen() + v4Flight3Len(); cRec.out.Len() != want {
			t.Errorf("client wrote %d bytes, want %d (hello + flight 3)", cRec.out.Len(), want)
		}
		if want := v4Flight2Len(true) + v4Flight4Len(true); sRec.out.Len() != want {
			t.Errorf("server wrote %d bytes, want %d (flight 2 + flight 4)", sRec.out.Len(), want)
		}
		if got, want := cRec.out.Len()+sRec.out.Len(), v4Suite01PresentedTotal+v4FixtureIDLen; got != want {
			t.Errorf("plain exchange = %d bytes, want %d (§6 presented total + n)", got, want)
		}
	})
}

// TestV4QKDFlippedEchoBitFailsSignatures proves the contract §1/§4 law: an
// on-path attacker that clears the echoed QKD bit cannot carry the session on
// — there is no parallel echo check beside the signatures, and both flag bits
// plus the qkd_key_id member ride inside the signed transcript, so the flip
// changes T and the server's client-signature verification refuses it. The
// server writes no flight-4 bytes; the client sees the proof-refused close.
func TestV4QKDFlippedEchoBitFailsSignatures(t *testing.T) {
	serverBundle := v4BundleFor(t, v4TestSeed(0x99))
	// Both sides demand and serve; the mitm clears bit 6 on the echoed flight
	// (echo 0x41 → 0x01 at offset 0).
	client, server, cRec, sRec, clientErr, serverErr := qkdMitmExchange(t, true, true, serverBundle,
		[]byteFlip{{offset: 0, xor: suiteFlagQKDRequest}}, nil)

	if serverErr == nil {
		t.Fatal("server accepted a session whose echoed QKD bit was flipped")
	}
	if !errors.Is(serverErr, ErrIdentity) {
		t.Errorf("server error %v does not wrap ErrIdentity", serverErr)
	}
	if !bytes.Contains([]byte(serverErr.Error()), []byte("client signature verification failed")) {
		t.Errorf("server error %q does not name the signature failure", serverErr.Error())
	}
	// The server refused before flight 4: it wrote exactly the pinned flight
	// 2 (the client holds a full-bundle pin, so bit 7 asked for omission) and
	// no proof bytes.
	if got, want := sRec.out.Len(), v4Flight2Len(false); got != want {
		t.Errorf("server wrote %d bytes, want %d (flight 2 only, zero flight-4 bytes)", got, want)
	}
	if clientErr == nil {
		t.Fatal("client completed a session the server refused")
	}
	if !errors.Is(clientErr, ErrProofRefused) {
		t.Errorf("client error %v does not wrap ErrProofRefused", clientErr)
	}
	// The client still wrote its hello and flight 3 (the codec's presence is
	// keyed on the declared flags): the divergence is caught server-side by
	// the signature, not by the client withholding the field.
	if got, want := cRec.out.Len(), v4HelloLen()+v4Flight3Len()+qkdKeyIDFieldWidth; got != want {
		t.Errorf("client wrote %d bytes, want %d (hello + QKD flight 3)", got, want)
	}
	_ = client
	_ = server
}

// TestV4QKDReverseFlipEchoDemandRefusesTranscript pins the refuse-not-omit
// law from the other direction: an attacker that SETS bit 6 on the echo
// against a client that never demanded it pulls the qkd_key_id member into
// T, but the client holds no minted id — the transcript builder refuses the
// missing member by name rather than silently signing a shorter T. The client
// never reaches flight 3.
func TestV4QKDReverseFlipEchoDemandRefusesTranscript(t *testing.T) {
	serverBundle := v4BundleFor(t, v4TestSeed(0x99))
	// Client does not demand; the mitm sets bit 6 on the echo (0x01 → 0x41).
	_, _, cRec, _, clientErr, _ := qkdMitmExchange(t, false, true, serverBundle,
		[]byteFlip{{offset: 0, xor: suiteFlagQKDRequest}}, nil)

	if clientErr == nil {
		t.Fatal("client completed a session whose echo demanded a QKD member it cannot carry")
	}
	if !bytes.Contains([]byte(clientErr.Error()), []byte("qkd key id is missing")) {
		t.Errorf("client error %q does not name the missing transcript member", clientErr.Error())
	}
	if !errors.Is(clientErr, ErrProtocol) {
		t.Errorf("client error %v does not wrap ErrProtocol", clientErr)
	}
	// Refusal before flight 3: the client wrote exactly the hello.
	if got, want := cRec.out.Len(), v4HelloLen(); got != want {
		t.Errorf("client wrote %d bytes, want %d (hello only, no flight 3)", got, want)
	}
}

// TestQKDNotServedRefusalGoldenBoundToEmitter binds the QKD refusal to its
// real emitter, following the refusal-golden precedent: the golden file's text
// equals the reason the shipped server writes on the wire byte for byte, and
// the typed error carries the same reason. Changing one word of the emitted
// refusal without touching its golden makes this test red.
func TestQKDNotServedRefusalGoldenBoundToEmitter(t *testing.T) {
	saved := fipsOnlyMode
	t.Cleanup(func() { fipsOnlyMode = saved })
	fipsOnlyMode = func() bool { return false }

	golden := readV4Golden(t, "qkd-not-served-refusal.txt")

	hello := []byte{versionV4, suiteIDMLKEM1024 | suiteFlagQKDRequest, byte(v4FixtureIDLen)}
	hello = append(hello, v4FixtureClientIDStr...)
	hello = append(hello, modeStdio)

	wire := &scriptedWire{r: bytes.NewReader(hello)}
	cfg := ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t)}
	_, err := ServerEstablish(context.Background(), wire, cfg)

	if err == nil {
		t.Fatal("ServerEstablish accepted a QKD demand against a server that does not serve QKD")
	}
	var notServed *ErrQKDNotServed
	if !errors.As(err, &notServed) {
		t.Fatalf("server error = %v (%T), want *ErrQKDNotServed", err, err)
	}
	if notServed.WireReason() != golden {
		t.Errorf("wire reason = %q, want golden %q", notServed.WireReason(), golden)
	}
	assertShortASCIIReason(t, "wire reason", golden)

	written := wire.w.String()
	want := []byte{refusalRecordMarker, byte(len(golden))}
	want = append(want, golden...)
	if !bytes.Equal([]byte(written), want) {
		t.Errorf("server wrote %q, want the §8 record %q", written, string(want))
	}
	assertShortASCIIReason(t, "wire reason bytes", written[2:])
}
