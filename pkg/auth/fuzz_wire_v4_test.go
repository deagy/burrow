package auth

import (
	"bytes"
	"testing"
)

// FuzzWireV4 drives the v4 codec's four parsers over arbitrary bytes. The
// codec is the byte authority for the v4 handshake (PRDs/
// pq-wire-contract-2026-12-09.md §3 flight layouts), so every successful
// parse must satisfy the contract in four directions:
//
//   - No input panics (the parsers read only through the bounded cursor).
//   - A successful parse re-encodes to EXACTLY the input bytes: the grammars
//     are length-exact and field-ordered, so a round trip that disagrees with
//     the input catches field-order and length bugs, and a parse that leaves
//     bytes unread cannot slip past expectExactEnd.
//   - A successful parse implies every length field matched what the parser
//     consumed: the hello's id_len byte equals the parsed ID length, the
//     reply's key/challenge/bundle lengths are the contract figures, and the
//     bundle's presence agrees with the echo's bit7 (or, for flight 4, with
//     the caller-supplied step-2 outcome).
//   - A truncation never reads past the buffer: every proper prefix of a
//     successfully parsed flight must be refused by the same parser, because
//     the grammars are length-exact a shorter buffer can only hit a
//     truncated read.
//
// Mutation: dropping expectExactEnd from a parser lets a flight with trailing
// bytes parse, so the round-trip assertion (the re-encode is shorter than the
// input) and the prefix assertion (a prefix equal to the full flight parses)
// fail -> FuzzWireV4 red. Flipping the bundle-presence rule lets a
// contradiction parse, so the field assertions fail. The seed corpus pins a
// representative of every refusal the grammar makes.
func FuzzWireV4(f *testing.F) {
	kemPub, kemCT, clientSig, serverSig, bundle := v4FuzzFieldPayloads()

	helloPinned := v4FuzzHello(0x81)
	helloPresented := v4FuzzHello(0x01)
	replyPinned := v4FuzzServerReply(0x81, kemPub, nil)
	replyPresented := v4FuzzServerReply(0x01, kemPub, bundle)
	clientReply := append(append([]byte(nil), kemCT...), clientSig...)
	serverFinalOmitted := append([]byte(nil), serverSig...)
	serverFinalPresented := append(append([]byte(nil), serverSig...), bundle...)

	// Flight 1: valid in both presentation modes, plus every refusal the
	// grammar makes (bad version, unknown suite, reserved/chaining/QKD bits,
	// ID length 0, unknown mode, trailing byte, truncated).
	f.Add(helloPinned)
	f.Add(helloPresented)
	f.Add(helloPinned[:len(helloPinned)-1])
	f.Add(append(append([]byte(nil), helloPinned...), 0xAA))
	f.Add([]byte{0x03, 0x01, 0x09, 'c', 0x00})
	f.Add(v4FuzzHello(0x02))
	f.Add(v4FuzzHello(0x21))
	f.Add(v4FuzzHello(0x11))
	f.Add(v4FuzzHello(0x41))
	f.Add([]byte{versionV4, 0x01, 0x00, modeStdio})
	f.Add(append(append([]byte{versionV4, 0x01, byte(v4FixtureIDLen)}, v4FixtureClientID...), 0x02))

	// Flight 2: valid pinned (echo bit7 set, bundle omitted) and valid
	// presented (echo bit7 clear, bundle carried), plus the two echo/bundle
	// contradictions, trailing byte, and truncated.
	f.Add(replyPinned)
	f.Add(replyPresented)
	f.Add(v4FuzzServerReply(0x01, kemPub, nil))
	f.Add(v4FuzzServerReply(0x81, kemPub, bundle))
	f.Add(replyPinned[:len(replyPinned)-1])
	f.Add(append(append([]byte(nil), replyPinned...), 0xAA))

	// Flight 3: valid, trailing byte, truncated.
	f.Add(clientReply)
	f.Add(append(append([]byte(nil), clientReply...), 0xAA))
	f.Add(clientReply[:len(clientReply)-1])

	// Flight 4: valid omitted and valid presented, trailing byte, truncated.
	// The bundle's presence is caller-supplied (contract §3 ‡ ties it to
	// step 2, not to flight-4 bytes), so the target tries both flags.
	f.Add(serverFinalOmitted)
	f.Add(serverFinalPresented)
	f.Add(append(append([]byte(nil), serverFinalOmitted...), 0xAA))
	f.Add(serverFinalOmitted[:len(serverFinalOmitted)-1])

	f.Fuzz(func(t *testing.T, data []byte) {
		if h, err := parseV4Hello(data); err == nil {
			assertV4HelloFields(t, data, h)
			assertV4RoundTrip(t, "flight1", data, func() ([]byte, error) { return encodeV4Hello(h) })
			assertV4PrefixesRefused(t, "flight1", data, func(prefix []byte) error {
				_, err := parseV4Hello(prefix)
				return err
			})
		}
		if r, err := parseV4ServerReply(data); err == nil {
			assertV4ServerReplyFields(t, r)
			assertV4RoundTrip(t, "flight2", data, func() ([]byte, error) { return encodeV4ServerReply(r) })
			assertV4PrefixesRefused(t, "flight2", data, func(prefix []byte) error {
				_, err := parseV4ServerReply(prefix)
				return err
			})
		}
		if cr, err := parseV4ClientReply(data); err == nil {
			assertV4ClientReplyFields(t, cr)
			assertV4RoundTrip(t, "flight3", data, func() ([]byte, error) { return encodeV4ClientReply(cr) })
			assertV4PrefixesRefused(t, "flight3", data, func(prefix []byte) error {
				_, err := parseV4ClientReply(prefix)
				return err
			})
		}
		for _, bundlePresent := range [2]bool{false, true} {
			if fin, err := parseV4ServerFinal(data, bundlePresent); err == nil {
				assertV4ServerFinalFields(t, fin, bundlePresent)
				assertV4RoundTrip(t, "flight4", data, func() ([]byte, error) { return encodeV4ServerFinal(fin, bundlePresent) })
				assertV4PrefixesRefused(t, "flight4", data, func(prefix []byte) error {
					_, err := parseV4ServerFinal(prefix, bundlePresent)
					return err
				})
			}
		}
	})
}

// v4FuzzFieldPayloads builds the deterministic field payloads the seeds and
// the committed corpus share, mirroring the fixture style of wire_v4_test.go.
func v4FuzzFieldPayloads() (kemPub, kemCT, clientSig, serverSig, bundle []byte) {
	return v4Fill(0x10, kemPublicKeySize),
		v4Fill(0x30, kemCiphertextSize),
		v4Fill(0x50, sigPairSize),
		v4Fill(0x70, sigPairSize),
		v4Fill(0x90, bundleSize)
}

// v4FuzzHello builds a flight-1 buffer for the given suite flags:
// version || flags || id_len || id || mode (contract §3).
func v4FuzzHello(flags byte) []byte {
	b := []byte{versionV4, flags, byte(v4FixtureIDLen)}
	b = append(b, v4FixtureClientID...)
	return append(b, modeStdio)
}

// v4FuzzServerReply builds a flight-2 buffer: echo || kemPub || challenge ||
// carriedBundle (contract §3). Whether the carried bundle agrees with the
// echo bit is the shape under test, not a constraint of this builder.
func v4FuzzServerReply(echo byte, kemPub []byte, carriedBundle []byte) []byte {
	b := []byte{echo}
	b = append(b, kemPub...)
	b = append(b, v4FixtureChallenge...)
	b = append(b, carriedBundle...)
	return b
}

// assertV4HelloFields checks that a successful flight-1 parse consumed exactly
// the contract's fields: the id_len byte equals the parsed ID length, the ID
// is within 1..64 bytes, the mode is one the grammar admits, and the suite
// flags carry suite 0x01 with only the presentation bit allowed.
func assertV4HelloFields(t *testing.T, data []byte, h v4Hello) {
	t.Helper()
	if l := len(h.ClientID); l < minClientIDLen || l > maxClientIDLen {
		t.Fatalf("parsed client ID length %d, want %d..%d", l, minClientIDLen, maxClientIDLen)
	}
	if int(data[2]) != len(h.ClientID) {
		t.Fatalf("hello id_len byte %d != parsed client ID length %d", data[2], len(h.ClientID))
	}
	if h.Mode != "stdio" && h.Mode != "packet" {
		t.Fatalf("parsed mode %q, want stdio or packet", h.Mode)
	}
	if h.SuiteFlags&suiteIDMask != suiteIDMLKEM1024 {
		t.Fatalf("parsed suite flags 0x%02x carry suite 0x%02x, want 0x%02x", h.SuiteFlags, h.SuiteFlags&suiteIDMask, suiteIDMLKEM1024)
	}
	if h.SuiteFlags&(suiteFlagReservedMask|suiteFlagChainingRequest|suiteFlagQKDRequest) != 0 {
		t.Fatalf("parsed suite flags 0x%02x carry a refused demand bit", h.SuiteFlags)
	}
}

// assertV4ServerReplyFields checks the flight-2 contract figures: the public
// key is 1568 bytes, the challenge 32, and the bundle present exactly when the
// echo's bit7 is clear (2624 bytes when present, absent otherwise).
func assertV4ServerReplyFields(t *testing.T, r v4ServerReply) {
	t.Helper()
	if len(r.KemPublicKey) != kemPublicKeySize {
		t.Fatalf("parsed server public key is %d bytes, want %d", len(r.KemPublicKey), kemPublicKeySize)
	}
	if len(r.Challenge) != challengeSize {
		t.Fatalf("parsed challenge is %d bytes, want %d", len(r.Challenge), challengeSize)
	}
	bundlePresent := r.SuiteFlagsEcho&suiteFlagPresentationRequest == 0
	switch {
	case bundlePresent && r.ServerBundle == nil:
		t.Fatal("echo bit7 clear demands the server bundle, but the parse omitted it")
	case !bundlePresent && r.ServerBundle != nil:
		t.Fatal("echo bit7 set refuses the server bundle, but the parse carried one")
	case bundlePresent && len(r.ServerBundle) != bundleSize:
		t.Fatalf("parsed server bundle is %d bytes, want %d", len(r.ServerBundle), bundleSize)
	}
	if r.SuiteFlagsEcho&suiteIDMask != suiteIDMLKEM1024 {
		t.Fatalf("parsed echo 0x%02x carries suite 0x%02x, want 0x%02x", r.SuiteFlagsEcho, r.SuiteFlagsEcho&suiteIDMask, suiteIDMLKEM1024)
	}
	if r.SuiteFlagsEcho&(suiteFlagReservedMask|suiteFlagChainingRequest|suiteFlagQKDRequest) != 0 {
		t.Fatalf("parsed echo 0x%02x carries a refused demand bit", r.SuiteFlagsEcho)
	}
}

// assertV4ClientReplyFields checks the flight-3 contract figures: the
// ciphertext is 1568 bytes and the signature pair 4691.
func assertV4ClientReplyFields(t *testing.T, r v4ClientReply) {
	t.Helper()
	if len(r.KemCiphertext) != kemCiphertextSize {
		t.Fatalf("parsed ciphertext is %d bytes, want %d", len(r.KemCiphertext), kemCiphertextSize)
	}
	if len(r.ClientSig) != sigPairSize {
		t.Fatalf("parsed client signature pair is %d bytes, want %d", len(r.ClientSig), sigPairSize)
	}
}

// assertV4ServerFinalFields checks the flight-4 contract figures: the
// signature pair is 4691 bytes, and the bundle's presence agrees with the
// caller-supplied step-2 outcome (2624 bytes when present, absent otherwise).
func assertV4ServerFinalFields(t *testing.T, f v4ServerFinal, bundlePresent bool) {
	t.Helper()
	if len(f.ServerSig) != sigPairSize {
		t.Fatalf("parsed server signature pair is %d bytes, want %d", len(f.ServerSig), sigPairSize)
	}
	switch {
	case bundlePresent && f.ServerBundle == nil:
		t.Fatal("step 2 presented, but the parse omitted the server bundle")
	case !bundlePresent && f.ServerBundle != nil:
		t.Fatal("step 2 omitted the server bundle, but the parse carried one")
	case bundlePresent && len(f.ServerBundle) != bundleSize:
		t.Fatalf("parsed server bundle is %d bytes, want %d", len(f.ServerBundle), bundleSize)
	}
}

// assertV4RoundTrip re-encodes a successfully parsed flight and requires the
// result to be exactly the input bytes: the encoding is the canonical form of
// the grammar, so any disagreement is a field-order or length bug in the
// parser (or unread bytes the parser left behind).
func assertV4RoundTrip(t *testing.T, flight string, input []byte, encode func() ([]byte, error)) {
	t.Helper()
	out, err := encode()
	if err != nil {
		t.Fatalf("%s: canonical re-encode of a parsed flight refused: %v", flight, err)
	}
	if !bytes.Equal(out, input) {
		t.Fatalf("%s: non-canonical round trip: re-encode is %d bytes, input is %d", flight, len(out), len(input))
	}
}

// assertV4PrefixesRefused requires every proper prefix of a successfully
// parsed flight to be refused by the same parser: the grammars are
// length-exact, so a shorter buffer can only hit a truncated read, and a
// prefix that parses means the parser read past the buffer's end or accepted
// a short flight.
func assertV4PrefixesRefused(t *testing.T, flight string, input []byte, parse func([]byte) error) {
	t.Helper()
	for i := 0; i < len(input); i++ {
		if err := parse(input[:i]); err == nil {
			t.Fatalf("%s: truncated prefix (%d of %d bytes) parsed, want refusal", flight, i, len(input))
		}
	}
}
