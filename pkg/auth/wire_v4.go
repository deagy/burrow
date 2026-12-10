// v4 wire codec for handshake version 0x04.
//
// This file implements the byte layouts of the v4 handshake as defined in
// PRDs/pq-wire-contract-2026-12-09.md (§1 suites, §2 key material sizes,
// §3 flight layouts) for suite 0x01 only. Suite 0x02 (hybrid) and the QKD
// demand bit belong to later phases and are refused by name; in a
// fips140-only build the suite 0x02 refusal additionally names the mode
// (contract §1), decided from crypto/fips140.Enforced once per decision.
//
// The codec is the live flight path's parser and encoder (auth_v4.go), and
// the same material the golden-pinned KATs digest.
//
// Conventions mirror auth.go: every structural violation wraps ErrProtocol
// with a named message; field reads take exact-length buffers and refuse
// trailing bytes; parse results are fresh copies so callers cannot alias
// the input buffer.

package auth

import (
	"crypto/fips140"
	"fmt"
)

const (
	// versionV4 is the protocol version byte of the v4 handshake: the only
	// version the flight path admits (contract §8).
	versionV4 = 0x04

	// suiteIDMask covers the suite id in bits 0-3 of the suite_flags byte.
	suiteIDMask = 0x0F

	// suiteIDMLKEM1024 is the only suite v4 admits in this phase:
	// ML-KEM-1024 + ML-DSA-87 & Ed25519 (contract §1).
	suiteIDMLKEM1024 = 0x01

	// suiteIDHybrid is suite 0x02, ML-KEM + X25519 (contract §1). It is not
	// implemented, and a fips140-only build cannot operate it at all (the
	// X25519 half is not an approved algorithm), so its refusal names the
	// mode there.
	suiteIDHybrid = 0x02

	// suiteFlag bits (contract §1):
	//   bit7 0x80 key-presentation-requested — the client asks for the
	//     server's identity bundle in step 2; the server echo may clear it
	//     when it refuses omission, and a clear bit means the bundle was
	//     presented (or the client holds no pin).
	//   bit4 0x10 rekey chaining demand — suite 0x02 only, refused by name
	//     against suite 0x01 because hybrid suites arrive in a later phase.
	//   bit6 0x40 QKD demand — refused by name, not yet implemented.
	//   bit5 0x20 reserved, MUST be zero; a hello carrying it is refused.
	suiteFlagPresentationRequest = 0x80
	suiteFlagChainingRequest     = 0x10
	suiteFlagQKDRequest          = 0x40
	suiteFlagReservedMask        = 0x20

	// bundleSize K: server identity bundle = ML-DSA-87 pubkey[2592] ||
	// Ed25519 pubkey[32] (contract §2).
	bundleSize = 2624

	// sigPairSize S: signature pair = ML-DSA-87 signature[4627] ||
	// Ed25519 signature[64] (contract §2).
	sigPairSize = 4691
)

// fipsOnlyMode reports whether this build runs under GOFIPS140 enforcement
// (crypto/fips140.Enforced). The supported suite set is derived from it, not
// from a Go version string: the same binary refuses suite 0x02 only when the
// process actually enforces FIPS mode. Tests may override it in-package to
// pin both arms of the refusal.
var fipsOnlyMode = fips140.Enforced

// suiteFIPSRefusalText is the wire-visible ≤32-byte reason a v4 server writes
// when a fips140-only build is asked for suite 0x02: the contract §8 shipped
// text, pinned byte for byte by its golden. The typed error's Error carries
// the fuller §1 sentence naming suite and mode.
const suiteFIPSRefusalText = "burrow: suite 0x02 not in fips"

// ErrSuiteFIPS reports suite 0x02 (hybrid ML-KEM + X25519) refused because
// this build enforces FIPS mode: X25519 is not an approved algorithm there,
// so the suite cannot operate and no fallback runs (contract §1). Unwrap ties
// it to ErrProtocol; WireReason carries the exact contract §8 text written on
// the stream.
type ErrSuiteFIPS struct {
	Suite byte
}

func (e *ErrSuiteFIPS) Error() string {
	// Sprintf, not %w: wrapping is carried by Unwrap, and this renders the
	// exact §1 sentence without vet's error-format complaint.
	return fmt.Sprintf("%s: suite 0x%02x unavailable in fips140-only mode", ErrProtocol.Error(), e.Suite)
}

func (e *ErrSuiteFIPS) Unwrap() error { return ErrProtocol }

func (e *ErrSuiteFIPS) WireReason() string { return suiteFIPSRefusalText }

// validateV4SuiteFlags checks a suite_flags byte against the contract's
// suite table. Suite ids other than 0x01, the reserved bit, the chaining
// bit (against suite 0x01), and the QKD bit are all refused by name; the
// presentation-request bit is allowed (it selects the presented mode). In a
// fips140-only build, suite 0x02 is refused by a typed error naming the mode
// before the generic not-implemented refusal.
func validateV4SuiteFlags(flags byte) error {
	switch suite := flags & suiteIDMask; suite {
	case suiteIDMLKEM1024:
	default:
		if suite == suiteIDHybrid && fipsOnlyMode() {
			return &ErrSuiteFIPS{Suite: suite}
		}
		return fmt.Errorf("%w: suite 0x%02x not implemented, want 0x%02x", ErrProtocol, suite, suiteIDMLKEM1024)
	}
	if flags&suiteFlagReservedMask != 0 {
		return fmt.Errorf("%w: suite flags 0x%02x carry reserved bit 0x%02x, must be zero", ErrProtocol, flags, suiteFlagReservedMask)
	}
	if flags&suiteFlagChainingRequest != 0 {
		return fmt.Errorf("%w: suite flags 0x%02x carry chaining demand 0x%02x, suite 0x%02x only", ErrProtocol, flags, suiteFlagChainingRequest, suiteIDMLKEM1024)
	}
	if flags&suiteFlagQKDRequest != 0 {
		return fmt.Errorf("%w: suite flags 0x%02x carry QKD demand 0x%02x, not implemented", ErrProtocol, flags, suiteFlagQKDRequest)
	}
	return nil
}

// v4Hello is the decoded flight 1 (client → server): version byte is
// consumed by the parser, not kept here.
type v4Hello struct {
	SuiteFlags byte
	ClientID   []byte
	Mode       string
}

// v4ServerReply is the decoded flight 2 (server → client). ServerBundle is
// nil when the bundle was omitted (pinned mode); non-nil when presented.
// The presence rule is bidirectional: present exactly when the echo's
// bit7 is clear (contract §3 flight 2, †).
type v4ServerReply struct {
	SuiteFlagsEcho byte
	KemPublicKey   []byte
	Challenge      []byte
	ServerBundle   []byte // nil = omitted
}

// v4ClientReply is the decoded flight 3 (client → server). For suite 0x01
// the layout is kemCT[1568] || clientSig[4691] — no xPub_client field
// (X = 0).
type v4ClientReply struct {
	KemCiphertext []byte
	ClientSig     []byte
}

// v4ServerFinal is the decoded flight 4 (server → client). The bundle's
// presence is NOT derivable from the flight-4 bytes alone: contract §3
// (‡) ties it to step 2 — the bundle travels twice or not at all — so the
// caller supplies it.
type v4ServerFinal struct {
	ServerSig    []byte
	ServerBundle []byte // nil = omitted
}

// v4Cursor is a bounded reader over an exact byte buffer. Every field is
// read at its contract length, and expectExactEnd refuses any trailing
// bytes — the same strictness the v3 path applies to stream alignment.
type v4Cursor struct {
	buf []byte
	pos int
}

func (c *v4Cursor) readByte(name string) (byte, error) {
	if c.pos >= len(c.buf) {
		return 0, fmt.Errorf("%w: v4 flight truncated: %s wants 1 byte at offset %d, only %d remain", ErrProtocol, name, c.pos, len(c.buf)-c.pos)
	}
	b := c.buf[c.pos]
	c.pos++
	return b, nil
}

func (c *v4Cursor) readFixed(name string, n int) ([]byte, error) {
	if c.pos+n > len(c.buf) {
		return nil, fmt.Errorf("%w: v4 flight truncated: %s wants %d bytes at offset %d, only %d remain", ErrProtocol, name, n, c.pos, len(c.buf)-c.pos)
	}
	out := make([]byte, n)
	copy(out, c.buf[c.pos:c.pos+n])
	c.pos += n
	return out, nil
}

func (c *v4Cursor) expectExactEnd() error {
	if c.pos != len(c.buf) {
		return fmt.Errorf("%w: v4 flight has %d trailing bytes", ErrProtocol, len(c.buf)-c.pos)
	}
	return nil
}

// parseV4Hello decodes a flight-1 buffer: version[1] || suite_flags[1] ||
// id_len[1] || id[n] || mode[1] (contract §3). The version byte must be
// 0x04; suite flags, id length, and mode are validated as in the v3 path.
func parseV4Hello(buf []byte) (v4Hello, error) {
	var h v4Hello
	c := &v4Cursor{buf: buf}
	version, err := c.readByte("version")
	if err != nil {
		return h, err
	}
	if version != versionV4 {
		return h, fmt.Errorf("%w: version 0x%02x, want 0x%02x", ErrProtocol, version, versionV4)
	}
	flags, err := c.readByte("suite flags")
	if err != nil {
		return h, err
	}
	if err := validateV4SuiteFlags(flags); err != nil {
		return h, err
	}
	h.SuiteFlags = flags
	idLen, err := c.readByte("client ID length")
	if err != nil {
		return h, err
	}
	if int(idLen) < minClientIDLen || int(idLen) > maxClientIDLen {
		return h, fmt.Errorf("%w: client ID length %d, want 1..64", ErrProtocol, idLen)
	}
	id, err := c.readFixed("client ID", int(idLen))
	if err != nil {
		return h, err
	}
	h.ClientID = id
	modeByte, err := c.readByte("mode")
	if err != nil {
		return h, err
	}
	mode, ok := decodeMode(modeByte)
	if !ok {
		return h, fmt.Errorf("%w: unknown mode byte 0x%02x", ErrProtocol, modeByte)
	}
	h.Mode = mode
	if err := c.expectExactEnd(); err != nil {
		return h, err
	}
	return h, nil
}

// parseV4ServerReply decodes a flight-2 buffer: suite_flags_echo[1] ||
// kemPub[1568] || challenge[32] || serverBundle[K]† (contract §3, suite
// 0x01, X = 0). The bundle is present exactly when the echo's bit7 is
// clear; a buffer that disagrees with the echo bit is refused.
func parseV4ServerReply(buf []byte) (v4ServerReply, error) {
	var r v4ServerReply
	c := &v4Cursor{buf: buf}
	echo, err := c.readByte("suite flags echo")
	if err != nil {
		return r, err
	}
	if err := validateV4SuiteFlags(echo); err != nil {
		return r, err
	}
	r.SuiteFlagsEcho = echo
	bundlePresent := echo&suiteFlagPresentationRequest == 0
	kemPub, err := c.readFixed("server public key", kemPublicKeySize)
	if err != nil {
		return r, err
	}
	r.KemPublicKey = kemPub
	challenge, err := c.readFixed("challenge", challengeSize)
	if err != nil {
		return r, err
	}
	r.Challenge = challenge
	if bundlePresent {
		bundle, err := c.readFixed("server bundle", bundleSize)
		if err != nil {
			return r, err
		}
		r.ServerBundle = bundle
	}
	if err := c.expectExactEnd(); err != nil {
		return r, err
	}
	return r, nil
}

// parseV4ClientReply decodes a flight-3 buffer: kemCT[1568] || clientSig
// [4691] (contract §3, suite 0x01, X = 0).
func parseV4ClientReply(buf []byte) (v4ClientReply, error) {
	var r v4ClientReply
	c := &v4Cursor{buf: buf}
	ct, err := c.readFixed("ML-KEM ciphertext", kemCiphertextSize)
	if err != nil {
		return r, err
	}
	r.KemCiphertext = ct
	sig, err := c.readFixed("client signature pair", sigPairSize)
	if err != nil {
		return r, err
	}
	r.ClientSig = sig
	if err := c.expectExactEnd(); err != nil {
		return r, err
	}
	return r, nil
}

// parseV4ServerFinal decodes a flight-4 buffer: serverSig[4691] ||
// serverBundle[K]‡ (contract §3, suite 0x01). Because ‡ ties the bundle's
// presence to step 2, not to flight 4's bytes, the caller supplies
// bundlePresent.
func parseV4ServerFinal(buf []byte, bundlePresent bool) (v4ServerFinal, error) {
	var f v4ServerFinal
	c := &v4Cursor{buf: buf}
	sig, err := c.readFixed("server signature pair", sigPairSize)
	if err != nil {
		return f, err
	}
	f.ServerSig = sig
	if bundlePresent {
		bundle, err := c.readFixed("server bundle", bundleSize)
		if err != nil {
			return f, err
		}
		f.ServerBundle = bundle
	}
	if err := c.expectExactEnd(); err != nil {
		return f, err
	}
	return f, nil
}

// v4ModeByte maps a mode string to its flight-1 wire byte. Unlike wireMode
// on the v2 path — which defaults anything unrecognized to stdio — the v4
// codec refuses an unknown mode by name: the mode byte is a fixed contract
// field, and guessing would emit bytes the peer reads as a presentation the
// caller never asked for.
func v4ModeByte(mode string) (byte, error) {
	switch mode {
	case "stdio":
		return modeStdio, nil
	case "packet":
		return modePacket, nil
	default:
		return 0, fmt.Errorf("%w: unknown mode %q, want \"stdio\" or \"packet\"", ErrProtocol, mode)
	}
}

// encodeV4Hello emits flight 1 for suite 0x01: version[1] ||
// suite_flags[1] || id_len[1] || id[n] || mode[1]. The mode string is
// validated through v4ModeByte — an unknown mode is refused by name, not
// coerced to stdio; id length through the 1..64 bounds.
func encodeV4Hello(h v4Hello) ([]byte, error) {
	if err := validateV4SuiteFlags(h.SuiteFlags); err != nil {
		return nil, err
	}
	idLen := len(h.ClientID)
	if idLen < minClientIDLen || idLen > maxClientIDLen {
		return nil, fmt.Errorf("%w: client ID length %d, want 1..64", ErrProtocol, idLen)
	}
	modeByte, err := v4ModeByte(h.Mode)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 4+idLen)
	out = append(out, versionV4, h.SuiteFlags, byte(idLen))
	out = append(out, h.ClientID...)
	out = append(out, modeByte)
	return out, nil
}

// encodeV4ServerReply emits flight 2: suite_flags_echo[1] ||
// kemPub[1568] || challenge[32] || serverBundle[K]† (contract §3, suite
// 0x01). The bundle's presence must agree with the echo's bit7: present
// exactly when bit7 is clear. A contradiction is refused, so the encoder
// cannot emit a flight the parser would reject.
func encodeV4ServerReply(r v4ServerReply) ([]byte, error) {
	if err := validateV4SuiteFlags(r.SuiteFlagsEcho); err != nil {
		return nil, err
	}
	if len(r.KemPublicKey) != kemPublicKeySize {
		return nil, fmt.Errorf("%w: server public key must be %d bytes", ErrKey, kemPublicKeySize)
	}
	if len(r.Challenge) != challengeSize {
		return nil, fmt.Errorf("%w: challenge must be %d bytes", ErrKey, challengeSize)
	}
	bundlePresent := r.SuiteFlagsEcho&suiteFlagPresentationRequest == 0
	switch {
	case bundlePresent && r.ServerBundle == nil:
		return nil, fmt.Errorf("%w: echo bit7 clear demands the server bundle, but it is nil", ErrProtocol)
	case !bundlePresent && r.ServerBundle != nil:
		return nil, fmt.Errorf("%w: echo bit7 set refuses the server bundle, but one was supplied", ErrProtocol)
	case bundlePresent && len(r.ServerBundle) != bundleSize:
		return nil, fmt.Errorf("%w: server bundle must be %d bytes", ErrKey, bundleSize)
	}
	out := make([]byte, 0, 1+kemPublicKeySize+challengeSize+bundleSize)
	out = append(out, r.SuiteFlagsEcho)
	out = append(out, r.KemPublicKey...)
	out = append(out, r.Challenge...)
	if bundlePresent {
		out = append(out, r.ServerBundle...)
	}
	return out, nil
}

// encodeV4ClientReply emits flight 3: kemCT[1568] || clientSig[4691]
// (contract §3, suite 0x01).
func encodeV4ClientReply(r v4ClientReply) ([]byte, error) {
	if len(r.KemCiphertext) != kemCiphertextSize {
		return nil, fmt.Errorf("%w: ML-KEM ciphertext must be %d bytes", ErrKey, kemCiphertextSize)
	}
	if len(r.ClientSig) != sigPairSize {
		return nil, fmt.Errorf("%w: client signature pair must be %d bytes", ErrKey, sigPairSize)
	}
	out := make([]byte, 0, kemCiphertextSize+sigPairSize)
	out = append(out, r.KemCiphertext...)
	out = append(out, r.ClientSig...)
	return out, nil
}

// encodeV4ServerFinal emits flight 4: serverSig[4691] || serverBundle[K]‡
// (contract §3, suite 0x01). bundlePresent must match the step-2 outcome
// the bundle rule ties it to; the caller supplies it (see parseV4ServerFinal).
func encodeV4ServerFinal(f v4ServerFinal, bundlePresent bool) ([]byte, error) {
	if len(f.ServerSig) != sigPairSize {
		return nil, fmt.Errorf("%w: server signature pair must be %d bytes", ErrKey, sigPairSize)
	}
	switch {
	case bundlePresent && f.ServerBundle == nil:
		return nil, fmt.Errorf("%w: step 2 presented, flight 4 must carry the server bundle", ErrProtocol)
	case !bundlePresent && f.ServerBundle != nil:
		return nil, fmt.Errorf("%w: step 2 omitted the server bundle, flight 4 must not carry one", ErrProtocol)
	case bundlePresent && len(f.ServerBundle) != bundleSize:
		return nil, fmt.Errorf("%w: server bundle must be %d bytes", ErrKey, bundleSize)
	}
	out := make([]byte, 0, sigPairSize+bundleSize)
	out = append(out, f.ServerSig...)
	if bundlePresent {
		out = append(out, f.ServerBundle...)
	}
	return out, nil
}
