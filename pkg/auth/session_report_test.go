// Tests for the session reporting fields the disclosure obligations ride on:
// suite, signature algorithm, the three individually-named identity
// fingerprints, the pinned disclosure on both sides, and the handshake byte
// count. Every assertion here observes the Session both roles return — the
// same material the daemon's startup line and status document report.
package auth

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// runV4ExchangeWithConfig drives one client and one server goroutine over a
// fresh net.Pipe with the caller's exact ClientConfig, so the pin shapes under
// test reach the wire unedited.
func runV4ExchangeWithConfig(t *testing.T, ring *KeyRingV2, clientCfg ClientConfig, serverSeed []byte) (*Session, *Session, error, error) {
	t.Helper()

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	t.Cleanup(func() { _ = serverConn.Close() })

	var (
		clientSession *Session
		serverSession *Session
		clientErr     error
		serverErr     error
	)
	done := make(chan error, 2)
	go func() {
		clientSession, clientErr = ClientEstablish(context.Background(), clientConn, clientCfg)
		done <- clientErr
	}()
	go func() {
		serverSession, serverErr = ServerEstablish(context.Background(), serverConn, ServerConfig{
			KeyRing:              emptyRingV1(t),
			KeyRingV2:            ring,
			ServerPrivateKeySeed: serverSeed,
		})
		done <- serverErr
	}()
	// Bounded join with unclog discipline: a client that refuses at flight 2
	// never writes flight 3, so the server can park forever; closing both ends
	// unlogs it instead of hanging the test. The refusal tests below assert on
	// the client error only, so a parked server rescued by the close is the
	// intended shape here.
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			_ = err // the goroutines record their own errors
		case <-deadline.C:
			_ = clientConn.Close()
			_ = serverConn.Close()
			err := <-done
			_ = err
		}
	}
	return clientSession, serverSession, clientErr, serverErr
}

// TestV4SessionReportsTheThreeDistinctFingerprints pins that each session
// carries the three fingerprints under their own names, with values a naming
// test can tell apart: the ephemeral KEM key, the server identity bundle, and
// the client identity bundle are three different byte strings, so all three
// fields must differ pairwise.
func TestV4SessionReportsTheThreeDistinctFingerprints(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x31)
	serverSeed := v4TestSeed(0x32)
	clientBundle := v4BundleFor(t, clientSeed)
	serverBundle := v4BundleFor(t, serverSeed)

	client, server, clientErr, serverErr := runV4ExchangeWithConfig(t,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: clientBundle}),
		ClientConfig{
			ClientID:         v4FixtureClientIDStr,
			PrivateKeySeed:   clientSeed,
			ServerBundlePins: [][]byte{serverBundle},
		},
		serverSeed)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("pinned round trip failed: client %v, server %v", clientErr, serverErr)
	}

	for _, side := range []struct {
		name string
		sess *Session
	}{
		{"client", client},
		{"server", server},
	} {
		if got := side.sess.Suite; got != "0x01" {
			t.Errorf("%s session Suite = %q, want \"0x01\"", side.name, got)
		}
		if got := side.sess.SigAlg; got != "ml-dsa-87+ed25519" {
			t.Errorf("%s session SigAlg = %q, want \"ml-dsa-87+ed25519\"", side.name, got)
		}
		if got := side.sess.ServerIdentityFingerprint; got != IdentityFingerprint(serverBundle) {
			t.Errorf("%s session ServerIdentityFingerprint = %q, want the server bundle fingerprint", side.name, got)
		}
		if got := side.sess.ClientIdentityFingerprint; got != IdentityFingerprint(clientBundle) {
			t.Errorf("%s session ClientIdentityFingerprint = %q, want the client bundle fingerprint", side.name, got)
		}
		kem := side.sess.ServerKeyFingerprint
		if kem == "" || kem == side.sess.ServerIdentityFingerprint || kem == side.sess.ClientIdentityFingerprint {
			t.Errorf("%s session: the three fingerprints must be pairwise distinct (kem=%q server=%q client=%q)",
				side.name, kem, side.sess.ServerIdentityFingerprint, side.sess.ClientIdentityFingerprint)
		}
		if !side.sess.Pinned {
			t.Errorf("%s session Pinned = false, want true (the client held a full-bundle pin)", side.name)
		}
		if side.sess.HandshakeBytes <= 0 {
			t.Errorf("%s session HandshakeBytes = %d, want a positive observed count", side.name, side.sess.HandshakeBytes)
		}
	}
	if client.HandshakeBytes != server.HandshakeBytes {
		t.Errorf("handshake bytes differ between roles: client=%d server=%d; both ends move the same bytes",
			client.HandshakeBytes, server.HandshakeBytes)
	}
}

// TestV4PinnedDisclosureTracksThePresentationBit pins the honest disclosure:
// a single full-bundle pin asks for omission, so the server observes bit 7 and
// reports pinned=true; an element pin keeps the presentation on, so the server
// cannot observe a pin and reports pinned=false while the client still knows
// it held one.
func TestV4PinnedDisclosureTracksThePresentationBit(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x41)
	serverSeed := v4TestSeed(0x42)
	clientBundle := v4BundleFor(t, clientSeed)
	serverBundle := v4BundleFor(t, serverSeed)
	ring := v4RingOf(map[string][]byte{v4FixtureClientIDStr: clientBundle})

	// Single full-bundle pin: omission requested, server reports pinned=true.
	omittedClient, omittedServer, cerr, serr := runV4ExchangeWithConfig(t, ring,
		ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: clientSeed, ServerBundlePins: [][]byte{serverBundle}},
		serverSeed)
	if cerr != nil || serr != nil {
		t.Fatalf("omitted round trip failed: %v / %v", cerr, serr)
	}
	if !omittedClient.Pinned || !omittedServer.Pinned {
		t.Errorf("omission mode disclosure: client Pinned=%v server Pinned=%v, want both true",
			omittedClient.Pinned, omittedServer.Pinned)
	}

	// Element pin: presentation stays on (the bundle must travel for the
	// element to be checked against it), so the server observes no pin bit.
	elementClient, elementServer, cerr, serr := runV4ExchangeWithConfig(t, ring,
		ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: clientSeed, ServerPublicKey: serverBundle[bundleSize-32:]},
		serverSeed)
	if cerr != nil || serr != nil {
		t.Fatalf("element round trip failed: %v / %v", cerr, serr)
	}
	if !elementClient.Pinned {
		t.Error("element-pin client Pinned = false, want true (the client held a pin)")
	}
	if elementServer.Pinned {
		t.Error("element-pin server Pinned = true, want false: bit 7 is never set for an element pin, so the server cannot observe it")
	}
	if elementClient.HandshakeBytes != elementServer.HandshakeBytes {
		t.Errorf("element mode handshake bytes differ: client=%d server=%d", elementClient.HandshakeBytes, elementServer.HandshakeBytes)
	}

	// Presented byte budget vs omitted: presentation adds the bundle to both
	// flights, exactly two bundles' worth (contract §6).
	if delta := elementClient.HandshakeBytes - omittedClient.HandshakeBytes; delta != 2*bundleSize {
		t.Errorf("presented-vs-omitted handshake byte delta = %d, want %d (two bundle transfers)", delta, 2*bundleSize)
	}
}

// TestV4UnpinnedSessionReportsPinnedFalse pins the unpinned disclosure: with
// no pin anywhere, presentation is expected and neither side reports pinned.
func TestV4UnpinnedSessionReportsPinnedFalse(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x51)
	serverSeed := v4TestSeed(0x52)
	clientBundle := v4BundleFor(t, clientSeed)

	client, server, clientErr, serverErr := runV4ExchangeWithConfig(t,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: clientBundle}),
		ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: clientSeed},
		serverSeed)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("unpinned round trip failed: %v / %v", clientErr, serverErr)
	}
	if client.Pinned || server.Pinned {
		t.Errorf("unpinned disclosure: client Pinned=%v server Pinned=%v, want both false", client.Pinned, server.Pinned)
	}
	if client.Suite != "0x01" || server.Suite != "0x01" {
		t.Errorf("unpinned sessions Suite: client=%q server=%q, want \"0x01\"", client.Suite, server.Suite)
	}
}

// TestV4MultiBundlePinsMatchAnyEntry pins the rotation case: several full-bundle
// pins keep presentation ON and accept a presented bundle equal to ANY entry —
// the server holding the second pin is a successful dial.
func TestV4MultiBundlePinsMatchAnyEntry(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x61)
	serverSeed := v4TestSeed(0x62)
	clientBundle := v4BundleFor(t, clientSeed)
	serverBundle := v4BundleFor(t, serverSeed)
	staleBundle := v4BundleFor(t, v4TestSeed(0x63))

	client, server, clientErr, serverErr := runV4ExchangeWithConfig(t,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: clientBundle}),
		ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: clientSeed, ServerBundlePins: [][]byte{staleBundle, serverBundle}},
		serverSeed)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("multi-pin round trip failed: %v / %v", clientErr, serverErr)
	}
	if !client.Pinned {
		t.Error("multi-pin client Pinned = false, want true (the client held pins)")
	}
	if server.Pinned {
		t.Error("multi-pin server Pinned = true, want false: several pins keep the presentation on, so bit 7 is not set")
	}
	if client.ServerIdentityFingerprint != IdentityFingerprint(serverBundle) {
		t.Errorf("client ServerIdentityFingerprint = %q, want the matched (second) pin's fingerprint", client.ServerIdentityFingerprint)
	}

	// A presented identity that matches NO entry is refused by name.
	_, _, clientErr, _ = runV4ExchangeWithConfig(t,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: clientBundle}),
		ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: clientSeed, ServerBundlePins: [][]byte{staleBundle, v4BundleFor(t, v4TestSeed(0x64))}},
		serverSeed)
	if !errors.Is(clientErr, ErrServerIdentity) {
		t.Errorf("no-entry-matching presented identity: error = %v, want ErrServerIdentity", clientErr)
	}
	if clientErr != nil && !bytes.Contains([]byte(clientErr.Error()), []byte("server identity mismatch")) {
		t.Errorf("error = %q, want it to name the mismatch", clientErr)
	}
}

// TestV4FingerprintPinsMatchPresentedIdentity pins the fingerprint-only trust
// path: presentation stays ON and the presented bundle is accepted when its
// fingerprint equals any listed fingerprint; a mismatch is refused by name.
func TestV4FingerprintPinsMatchPresentedIdentity(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	clientSeed := v4TestSeed(0x71)
	serverSeed := v4TestSeed(0x72)
	clientBundle := v4BundleFor(t, clientSeed)
	serverBundle := v4BundleFor(t, serverSeed)
	_, otherFP := pinFixtureBundle(0x73)

	client, server, clientErr, serverErr := runV4ExchangeWithConfig(t,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: clientBundle}),
		ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: clientSeed, TrustedFingerprintPins: []string{IdentityFingerprint(serverBundle), otherFP}},
		serverSeed)
	if clientErr != nil || serverErr != nil {
		t.Fatalf("fingerprint-pin round trip failed: %v / %v", clientErr, serverErr)
	}
	if !client.Pinned {
		t.Error("fingerprint-pin client Pinned = false, want true (the client held fingerprints)")
	}
	if server.Pinned {
		t.Error("fingerprint-pin server Pinned = true, want false: a fingerprint pin never asks for omission")
	}
	if client.ServerIdentityVerified != true {
		t.Error("fingerprint-pin client ServerIdentityVerified = false, want true after the fingerprint matched")
	}

	_, _, clientErr, _ = runV4ExchangeWithConfig(t,
		v4RingOf(map[string][]byte{v4FixtureClientIDStr: clientBundle}),
		ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: clientSeed, TrustedFingerprintPins: []string{otherFP}},
		serverSeed)
	if !errors.Is(clientErr, ErrServerIdentity) {
		t.Errorf("presented identity outside the fingerprint list: error = %v, want ErrServerIdentity", clientErr)
	}
	if clientErr != nil && !bytes.Contains([]byte(clientErr.Error()), []byte("server identity mismatch")) {
		t.Errorf("error = %q, want it to name the mismatch", clientErr)
	}
}

// TestV4PinConfigMutualExclusions pins that the three pin shapes are pairwise
// exclusive: contradictory pins are a config error before any byte moves.
func TestV4PinConfigMutualExclusions(t *testing.T) {
	validSeed := v4TestSeed(0x81)
	bundle := v4BundleFor(t, validSeed)
	fp := IdentityFingerprint(bundle)

	cases := []struct {
		name string
		cfg  ClientConfig
	}{
		{"element pin with bundle pins", ClientConfig{ServerPublicKey: bundle[bundleSize-32:], ServerBundlePins: [][]byte{bundle}}},
		{"element pin with fingerprint pins", ClientConfig{ServerPublicKey: bundle[bundleSize-32:], TrustedFingerprintPins: []string{fp}}},
		{"bundle pins with fingerprint pins", ClientConfig{ServerBundlePins: [][]byte{bundle}, TrustedFingerprintPins: []string{fp}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.ClientID = v4FixtureClientIDStr
			cfg.PrivateKeySeed = validSeed
			if _, err := ClientEstablish(context.Background(), &bytes.Buffer{}, cfg); !errors.Is(err, ErrConfig) {
				t.Errorf("contradictory pins: error = %v, want ErrConfig", err)
			}
		})
	}

	badSize := ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: validSeed, ServerBundlePins: [][]byte{bundle[:bundleSize-1]}}
	if _, err := ClientEstablish(context.Background(), &bytes.Buffer{}, badSize); err == nil ||
		!bytes.Contains([]byte(err.Error()), []byte("server bundle pin 1 must be")) {
		t.Errorf("short bundle pin: error = %v, want the named size refusal", err)
	}
	badFP := ClientConfig{ClientID: v4FixtureClientIDStr, PrivateKeySeed: validSeed, TrustedFingerprintPins: []string{"AB" + fp[2:]}}
	if _, err := ClientEstablish(context.Background(), &bytes.Buffer{}, badFP); err == nil ||
		!bytes.Contains([]byte(err.Error()), []byte("trusted fingerprint pin 1 must be")) {
		t.Errorf("uppercase fingerprint pin: error = %v, want the named hex refusal", err)
	}
}
