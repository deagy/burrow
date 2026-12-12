package auth

// Suite-selection tests: the declared-suite path (hello declares, echo
// confirms inside the signed transcript, no negotiation anywhere), the
// operator admission policies (allowlist, minimum security) with their
// client-visible §8 refusal records, and the terminal failure semantics —
// an echo that lies about the suite kills the handshake, and a fips140-only
// build asked for the hybrid suite refuses before its first byte leaves.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

// suiteExchangeV4 runs one v4 handshake with the suite knobs explicit on
// both ends: clientSuite is what the client declares (0 = default),
// allowedSuites and minimumSecurity are the server's operator policies.
// The client is unpinned, so the server presents its bundle.
func suiteExchangeV4(t *testing.T, clientSuite byte, allowedSuites []byte, minimumSecurity string) (*Session, *Session, *recordingConn, *recordingConn, error, error) {
	t.Helper()

	clientSeed := v4TestSeed(0x11)
	serverSeed := v4TestSeed(0x99)
	ring := v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)})

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	cRec := &recordingConn{rw: clientConn}
	sRec := &recordingConn{rw: serverConn}
	unclog := func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	}

	var (
		clientSession, serverSession *Session
		clientErr, serverErr         error
	)
	done := make(chan error, 2)
	go func() {
		clientSession, clientErr = ClientEstablish(context.Background(), cRec, ClientConfig{
			ClientID:       v4FixtureClientIDStr,
			PrivateKeySeed: clientSeed,
			Suite:          clientSuite,
		})
		done <- clientErr
	}()
	go func() {
		serverSession, serverErr = ServerEstablish(context.Background(), sRec, ServerConfig{
			KeyRing:              emptyRingV1(t),
			KeyRingV2:            ring,
			ServerPrivateKeySeed: serverSeed,
			AllowedSuites:        allowedSuites,
			MinimumSecurity:      minimumSecurity,
		})
		done <- serverErr
	}()
	_ = awaitJoin(t, "suite-selected exchange (client or server establish)", done, unclog)
	unclog()
	_ = awaitJoin(t, "suite-selected exchange (second side)", done, unclog)

	return clientSession, serverSession, cRec, sRec, clientErr, serverErr
}

// suiteMitmV4 runs the hybrid-suite exchange through a man-in-the-middle
// pump that XOR-flips s2cPre inside the server's flight 2 before the client
// sees it; offset 0 of that flight is the suite_flags echo byte.
func suiteMitmV4(t *testing.T, s2cPre []byteFlip) (*Session, *recordingConn, error) {
	t.Helper()

	clientSeed := v4TestSeed(0x11)
	serverSeed := v4TestSeed(0x99)
	ring := v4RingOf(map[string][]byte{v4FixtureClientIDStr: v4BundleFor(t, clientSeed)})
	wire := newV4Wire(t)

	cRec := &recordingConn{rw: wire.clientEnd}
	sRec := &recordingConn{rw: wire.serverEnd}

	declared := byte(suiteIDHybrid) | suiteFlagChainingRequest
	go pumpFlip(wire.fromSrc, wire.toServer, v4HelloLen(), v4Flight3Width(declared), nil, nil)
	go pumpFlip(wire.toServer, wire.fromSrc, v4Flight2Width(declared, true), v4Flight4Len(true), s2cPre, nil)

	var (
		clientSession, serverSession *Session
		clientErr, serverErr         error
	)
	done := make(chan error, 2)
	go func() {
		clientSession, clientErr = ClientEstablish(context.Background(), cRec, ClientConfig{
			ClientID:       v4FixtureClientIDStr,
			PrivateKeySeed: clientSeed,
			Suite:          suiteIDHybrid,
		})
		done <- clientErr
	}()
	go func() {
		serverSession, serverErr = ServerEstablish(context.Background(), sRec, ServerConfig{
			KeyRing:              emptyRingV1(t),
			KeyRingV2:            ring,
			ServerPrivateKeySeed: serverSeed,
			AllowedSuites:        []byte{suiteIDHybrid},
		})
		done <- serverErr
	}()
	_ = awaitJoin(t, "suite mitm exchange (client or server establish)", done, wire.closeAll)
	wire.closeAll()
	_ = awaitJoin(t, "suite mitm exchange (second side)", done, wire.closeAll)
	_ = serverSession
	_ = serverErr

	return clientSession, cRec, clientErr
}

// TestSuite02SelectedEndToEnd pins the declared-suite path for 0x02: the
// hello carries suite 0x02 with the demanded chaining bit, the echo carries
// both back, both planes derive the same seed with the X25519 member in the
// transcript, and the per-suite byte budgets hold exactly on the wire.
// suiteRefusalExchangeV4 runs a refusing-server exchange on buffered scripted
// wires: the server refuses from the two header bytes and never consumes the
// rest of the hello, so an unbuffered pipe would deadlock the hello writer
// while production TCP absorbs it. Returns both errors and the exact bytes
// the server wrote (the refusal frame the client then reads).
func suiteRefusalExchangeV4(t *testing.T, clientSuite byte, allowedSuites []byte, minimumSecurity string) (frame []byte, serverErr, clientErr error) {
	t.Helper()

	flags := clientSuite
	if flags == 0 {
		flags = suiteIDMLKEM1024
	}
	if flags&suiteIDMask == suiteIDHybrid {
		flags |= suiteFlagChainingRequest
	}
	hello := append([]byte{versionV4, flags, v4FixtureIDLen}, v4FixtureClientIDStr...)
	hello = append(hello, modeStdio)

	serverWire := &scriptedWire{r: bytes.NewReader(hello)}
	cfg := intakeServerConfig(t)
	cfg.AllowedSuites = allowedSuites
	cfg.MinimumSecurity = minimumSecurity
	_, serverErr = ServerEstablish(context.Background(), serverWire, cfg)
	frame = serverWire.w.Bytes()

	clientWire := &scriptedWire{r: bytes.NewReader(frame)}
	_, clientErr = ClientEstablish(context.Background(), clientWire, ClientConfig{
		ClientID:       v4FixtureClientIDStr,
		PrivateKeySeed: refusalTestClientSeed(),
		Suite:          clientSuite,
	})
	return frame, serverErr, clientErr
}

func TestSuite02SelectedEndToEnd(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	skipWithoutX25519(t)

	client, server, cRec, sRec, clientErr, serverErr := suiteExchangeV4(t, suiteIDHybrid, []byte{suiteIDHybrid}, "")
	if clientErr != nil {
		t.Fatalf("ClientEstablish: %v", clientErr)
	}
	if serverErr != nil {
		t.Fatalf("ServerEstablish: %v", serverErr)
	}
	if !bytes.Equal(client.Seed, server.Seed) {
		t.Errorf("seeds differ: client %x, server %x", client.Seed, server.Seed)
	}
	if client.Suite != "0x02" || server.Suite != "0x02" {
		t.Errorf("observed suites = %q/%q, want 0x02/0x02", client.Suite, server.Suite)
	}
	declared := byte(suiteIDHybrid) | suiteFlagChainingRequest
	hello := cRec.out.Bytes()
	if len(hello) < 2 || hello[1] != declared {
		t.Errorf("client hello suite_flags = %02x, want %02x (0x02 with demanded chaining)", cRec.out.Bytes()[1], declared)
	}
	flight2 := sRec.out.Bytes()
	if len(flight2) < 1 || flight2[0] != declared {
		t.Errorf("server echo suite_flags = %02x, want %02x (suite and demanded bit ride back)", flight2[0], declared)
	}
	if want := v4HelloLen() + v4Flight3Width(declared); cRec.out.Len() != want {
		t.Errorf("client wrote %d bytes, want %d (hello + hybrid flight 3)", cRec.out.Len(), want)
	}
	if want := v4Flight2Width(declared, true) + v4Flight4Len(true); sRec.out.Len() != want {
		t.Errorf("server wrote %d bytes, want %d (hybrid flight 2 + flight 4)", sRec.out.Len(), want)
	}
}

// TestSuite02HelloWithoutChainingDemandIsAdmitted pins the contract §1
// amendment of 2026-12-11: bit 4 is a demand from the demander, never a
// refusal condition, and chaining is inherent to 0x02 (§5). A 0x02 hello that
// omits bit 4 is admitted by an admitting, capable server, echoed back with
// the bit clear, and priced as the hybrid suite on every width — the session
// it would carry is labelled 0x02, and the tunnel chains that suite's rekeys
// regardless of the omitted demand. The exchange is server-side and scripted:
// the offered flight 3 is 0x02-width zero bytes, so signature verification
// ends the exchange at the identity step AFTER the echo is written and every
// hybrid-width byte is consumed — which is exactly what this test observes.
// The client-visible chaining consequence is covered by
// TestSuite02SelectedEndToEnd (the in-tree client always demands) and the
// tunnel rekey goldens; no non-chained 0x02 mode exists to test.
func TestSuite02HelloWithoutChainingDemandIsAdmitted(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	skipWithoutX25519(t) // a fips-only build refuses 0x02 at capability, before any flag semantics

	flags := byte(suiteIDHybrid) // no suiteFlagChainingRequest: the omission under test
	hello := []byte{versionV4, flags, byte(v4FixtureIDLen)}
	hello = append(hello, v4FixtureClientIDStr...)
	hello = append(hello, modeStdio)
	offered := append(append([]byte{}, hello...), make([]byte, v4Flight3Width(flags))...)

	wire := &scriptedWire{r: bytes.NewReader(offered)}
	cfg := intakeServerConfig(t)
	cfg.AllowedSuites = []byte{suiteIDHybrid}
	_, err := ServerEstablish(context.Background(), wire, cfg)

	frame := wire.w.Bytes()
	if len(frame) < 1 || frame[0] != flags {
		t.Fatalf("server echo = % x, want 0x%02x (faithful echo, bit 4 clear), frame % x", frame, flags, frame)
	}
	if frame[0] == refusalRecordMarker {
		t.Fatalf("server wrote a §8 refusal record for an omitted demand: % q", frame)
	}
	if unconsumed := wire.r.Len(); unconsumed != 0 {
		t.Errorf("%d offered bytes unread: the server priced the hybrid flight-3 width from the un-demanded 0x02 hello, want all %d consumed", unconsumed, len(offered))
	}
	var notAllowed *ErrSuiteNotAllowed
	if errors.As(err, &notAllowed) {
		t.Errorf("server refused an omitted demand by policy: %v", err)
	}
	var suiteFIPS *ErrSuiteFIPS
	if errors.As(err, &suiteFIPS) {
		t.Errorf("server refused an omitted demand on capability: %v", err)
	}
	if !errors.Is(err, ErrIdentity) {
		t.Fatalf("server error = %v (%T), want the post-admission identity verdict: the exchange must end after admission and the faithful echo, never at a refusal", err, err)
	}
}

// TestSuite02NeedsServerAllowlist pins that capability is not admission: a
// non-fips build supports 0x02, but a daemon that does not list it refuses
// by policy, the refusal reaches the client as an understood §8 record in
// the suite class, and the refusal frame is the only thing the server wrote.
// The exchange runs on buffered scripted wires: the server refuses before it
// consumes the rest of the hello, which an unbuffered pipe would deadlock —
// production TCP absorbs the same bytes.
func TestSuite02NeedsServerAllowlist(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	skipWithoutX25519(t) // a fips-only build refuses 0x02 at capability, before policy

	frame, serverErr, clientErr := suiteRefusalExchangeV4(t, suiteIDHybrid, nil, "")
	var notAllowed *ErrSuiteNotAllowed
	if !errors.As(serverErr, &notAllowed) {
		t.Fatalf("server error = %v, want *ErrSuiteNotAllowed", serverErr)
	}
	if notAllowed.Suite != suiteIDHybrid || notAllowed.Policy != suitePolicyAllowlist {
		t.Errorf("server refusal = suite 0x%02x policy %q, want suite 0x02 policy allowlist", notAllowed.Suite, notAllowed.Policy)
	}
	if !errors.Is(clientErr, ErrPeerRefusal) || !errors.Is(clientErr, ErrRefusalSuite) {
		t.Fatalf("client error = %v, want peer refusal in the suite class", clientErr)
	}
	want := []byte{refusalRecordMarker, byte(len(suiteNotAllowedRefusalText))}
	want = append(want, suiteNotAllowedRefusalText...)
	if !bytes.Equal(frame, want) {
		t.Errorf("server wrote %q, want the refusal record %q and nothing else", frame, want)
	}
}

// TestMinimumSecurityHybridRefusesMLKEMOnly pins the minimum-security floor:
// a daemon requiring the hybrid class refuses even the mandatory suite 0x01
// with its own frozen reason, client-visible, terminal.
func TestMinimumSecurityHybridRefusesMLKEMOnly(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)

	frame, serverErr, clientErr := suiteRefusalExchangeV4(t, 0, nil, securityLevelHybrid)
	var notAllowed *ErrSuiteNotAllowed
	if !errors.As(serverErr, &notAllowed) {
		t.Fatalf("server error = %v, want *ErrSuiteNotAllowed", serverErr)
	}
	if notAllowed.Suite != suiteIDMLKEM1024 || notAllowed.Policy != suitePolicyMinimumSecurity {
		t.Errorf("server refusal = suite 0x%02x policy %q, want suite 0x01 policy minimum-security", notAllowed.Suite, notAllowed.Policy)
	}
	if !errors.Is(clientErr, ErrRefusalSuite) {
		t.Fatalf("client error = %v, want peer refusal in the suite class", clientErr)
	}
	want := []byte{refusalRecordMarker, byte(len(suiteBelowMinimumRefusalText))}
	want = append(want, suiteBelowMinimumRefusalText...)
	if !bytes.Equal(frame, want) {
		t.Errorf("server wrote %q, want the refusal record %q and nothing else", frame, want)
	}
}

// TestMinimumSecurityHybridAdmitsSuite02 pins the admitted arm of the same
// policy: with hybrid demanded and 0x02 allowed, the hybrid session stands.
func TestMinimumSecurityHybridAdmitsSuite02(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	skipWithoutX25519(t)

	client, server, _, _, clientErr, serverErr := suiteExchangeV4(t, suiteIDHybrid, []byte{suiteIDHybrid}, securityLevelHybrid)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("establish = %v / %v, want success under minimum-security hybrid with 0x02 allowed", clientErr, serverErr)
	}
	if client.Suite != "0x02" || server.Suite != "0x02" {
		t.Errorf("observed suites = %q/%q, want 0x02/0x02", client.Suite, server.Suite)
	}
}

// TestEchoSuiteLieIsProtocolDeath lies about the suite in the echo (0x02
// declared, 0x01 echoed) and pins the no-negotiation rule: the client dies
// with a protocol error naming the condition, and it wrote its hello exactly
// once — no retry, no fallback to the lower suite.
func TestEchoSuiteLieIsProtocolDeath(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	skipWithoutX25519(t)

	_, cRec, clientErr := suiteMitmV4(t, []byteFlip{{offset: 0, xor: 0x03}})
	if !errors.Is(clientErr, ErrProtocol) {
		t.Fatalf("client error = %v, want a protocol violation", clientErr)
	}
	if !errors.Is(clientErr, ErrSuiteEcho) {
		t.Errorf("client error %q does not carry the named echo-death sentinel", clientErr)
	}
	if cRec.out.Len() != v4HelloLen() {
		t.Errorf("client wrote %d bytes, want exactly one hello (%d): no retry at a lower suite", cRec.out.Len(), v4HelloLen())
	}
}

// TestEchoClearedChainingBitIsProtocolDeath clears the demanded chaining bit
// in the echo and pins that a demanded bit is never silently cleared.
func TestEchoClearedChainingBitIsProtocolDeath(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	skipWithoutX25519(t)

	_, _, clientErr := suiteMitmV4(t, []byteFlip{{offset: 0, xor: suiteFlagChainingRequest}})
	if !errors.Is(clientErr, ErrProtocol) {
		t.Fatalf("client error = %v, want a protocol violation", clientErr)
	}
	if !errors.Is(clientErr, ErrSuiteEcho) {
		t.Errorf("client error %q does not carry the named echo-death sentinel", clientErr)
	}
	if !strings.Contains(clientErr.Error(), "chaining") {
		t.Errorf("client error %q does not name the chaining bit", clientErr)
	}
}

// TestFIPSOnlyClientRefusesSuite02BeforeFirstByte pins the local refusal: a
// fips140-only build configured for the hybrid suite never dials — the typed
// refusal arrives with zero bytes written and zero bytes read.
func TestFIPSOnlyClientRefusesSuite02BeforeFirstByte(t *testing.T) {
	saved := fipsOnlyMode
	fipsOnlyMode = func() bool { return true }
	t.Cleanup(func() { fipsOnlyMode = saved })

	wire := &scriptedWire{r: bytes.NewReader(nil)}
	_, err := ClientEstablish(context.Background(), wire, ClientConfig{
		ClientID:       v4FixtureClientIDStr,
		PrivateKeySeed: v4TestSeed(0x11),
		Suite:          suiteIDHybrid,
	})
	var suiteFIPS *ErrSuiteFIPS
	if !errors.As(err, &suiteFIPS) {
		t.Fatalf("ClientEstablish error = %v, want *ErrSuiteFIPS", err)
	}
	if suiteFIPS.Suite != suiteIDHybrid {
		t.Errorf("refusal names suite 0x%02x, want 0x02", suiteFIPS.Suite)
	}
	if !strings.Contains(err.Error(), "fips140-only") {
		t.Errorf("refusal %q does not name the mode", err)
	}
	if wire.w.Len() != 0 {
		t.Errorf("client wrote %d bytes before refusing, want 0 (no dial attempted)", wire.w.Len())
	}
}

// TestSuiteConfigValidationNamesTheValue pins that out-of-set suite knobs
// are configuration errors that name the value, raised before any wire
// activity on either side.
func TestSuiteConfigValidationNamesTheValue(t *testing.T) {
	for _, tc := range []struct {
		name    string
		client  *ClientConfig
		server  *ServerConfig
		wantErr string
	}{
		{
			name:    "client suite outside the registry",
			client:  &ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: v4TestSeed(0x11), Suite: 0x07},
			wantErr: "client suite 0x07",
		},
		{
			name:    "allowed suite outside the registry",
			server:  &ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t), AllowedSuites: []byte{0x05}},
			wantErr: "allowed suite 0x05",
		},
		{
			name:    "minimum security out of set",
			server:  &ServerConfig{KeyRing: emptyRingV1(t), ServerPrivateKeySeed: newServerKeySeed(t), MinimumSecurity: "quantum"},
			wantErr: `minimum security "quantum"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := &scriptedWire{r: bytes.NewReader(nil)}
			var err error
			if tc.client != nil {
				_, err = ClientEstablish(context.Background(), wire, *tc.client)
			} else {
				_, err = ServerEstablish(context.Background(), wire, *tc.server)
			}
			if !errors.Is(err, ErrConfig) {
				t.Fatalf("establish error = %v, want ErrConfig", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not name %q", err, tc.wantErr)
			}
			if wire.w.Len() != 0 {
				t.Errorf("wrote %d bytes with an invalid config, want 0", wire.w.Len())
			}
		})
	}
}

// Interface guard: the scripted wire used by these tests satisfies io.ReadWriter.
var _ io.ReadWriter = (*scriptedWire)(nil)
