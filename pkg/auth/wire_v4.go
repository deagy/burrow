// v4 wire codec for handshake version 0x04.
//
// This file implements the byte layouts of the v4 handshake as defined in
// PRDs/pq-wire-contract-2026-12-09.md (§1 suites, §2 key material sizes,
// §3 flight layouts). The codec understands the flight grammar of suites
// 0x01 and 0x02 — the per-suite X width in §3 drives every field offset,
// so no call site hard-codes a suite's sizes — while the admission policy
// (validateV4SuiteFlags) still runs sessions on 0x01 only: until suite
// selection lands, a live hello asking for 0x02 is refused by name, and in
// a fips140-only build that refusal additionally names the mode (contract
// §1), decided from crypto/fips140.Enforced once per decision. The QKD
// demand bit is negotiated grammar (contract §3.6): the codec carries it on
// the flights and the key-id field it opens; whether a session RUNS with it
// is the admission path's decision (serverAdmitQKD), and a one-sided demand
// is refused by name, never silently cleared.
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
	"errors"
	"fmt"
)

const (
	// versionV4 is the protocol version byte of the v4 handshake: the only
	// version the flight path admits (contract §8).
	versionV4 = 0x04

	// suiteIDMask covers the suite id in bits 0-3 of the suite_flags byte.
	suiteIDMask = 0x0F

	// suiteIDMLKEM1024 is the suite the live session path runs:
	// ML-KEM-1024 + ML-DSA-87 & Ed25519 (contract §1).
	suiteIDMLKEM1024 = 0x01

	// suiteIDHybrid is suite 0x02, ML-KEM-1024 hedged with X25519
	// (contract §1): the hedge guards against a classical break of ML-KEM,
	// not against a quantum break of the classical half. The codec decodes
	// its flight grammar (X = 32); admission runs on the build-supported set:
	// a fips140-only build cannot operate it at all (the X25519 half is not
	// an approved algorithm), so its refusal names the mode there, and
	// otherwise the operator's allowlist and minimum-security policy decide
	// — a server that does not admit it refuses by name, never downgrading.
	suiteIDHybrid = 0x02

	// suiteFlag bits (contract §1):
	//   bit7 0x80 key-presentation-requested — the client asks for the
	//     server's identity bundle in step 2; the server echo may clear it
	//     when it refuses omission, and a clear bit means the bundle was
	//     presented (or the client holds no pin).
	//   bit4 0x10 rekey chaining demand — legal only with suite 0x02 (the
	//     codec's grammar and the admission policy agree); refused by name
	//     on suite 0x01, and an echo that clears a demanded bit is a
	//     protocol death, never a silent clear.
	//   bit6 0x40 QKD demand — a demand, not a preference (contract §1):
	//     the client sets it on the hello, the server echoes it exactly as
	//     accepted, and both bits ride inside the signed transcript, so an
	//     on-path attacker cannot flip either without breaking both
	//     signatures. A peer that does not serve QKD refuses the hello by
	//     name; it does not clear the bit and carry on.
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

	// x25519KeySize X: one x25519 public value, carried by suite 0x02's
	// flights 2 and 3 and by neither flight of suite 0x01 (contract §2/§3).
	x25519KeySize = 32

	// qkdKeyIDLenByte is the qkd_key_id field's length byte: the field is
	// id_len[1] || id[36] = 37 bytes wide (contract §3.6), and the length
	// byte is always 0x24 — a peer that sends anything else is refused by
	// name before the id bytes are consumed.
	qkdKeyIDLenByte = 0x24

	// qkdKeyIDLen is the key-id width: 36 bytes of lowercase UUID ASCII with
	// hyphens, the same form pkg/etsi validates (contract §3.6).
	qkdKeyIDLen = 36

	// qkdKeyIDFieldWidth is the whole field's width on flight 3: the length
	// byte plus the id (contract §3.6/§6 — a QKD session adds exactly these
	// 37 bytes to flight 3).
	qkdKeyIDFieldWidth = 1 + qkdKeyIDLen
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

// ErrSuiteEcho marks the no-negotiation deaths: the server's echo carried a
// suite this client never declared, or silently cleared a demanded chaining
// bit (contract §1). There is no fallback, so the exchange ends here — but
// the end has a NAME, and a caller downstream (the runner's reconnect
// classifier) can tell "the server's answer was not an answer we could read"
// apart from an unexplained stream death, without parsing prose.
var ErrSuiteEcho = errors.New("no negotiation, no fallback")

// The two operator-policy refusal texts are wire-visible reasons this build
// ships (contract §8): a server that does not admit the requested suite, or
// admits only suites at or above a minimum security level the requested suite
// does not meet, writes one of these ≤32-byte reasons in a refusal record
// before closing. Each is pinned byte for byte by its own golden, exactly as
// the version and fips-mode texts are.
const (
	suiteNotAllowedRefusalText   = "burrow: suite not on allowlist"
	suiteBelowMinimumRefusalText = "burrow: below minimum security"
)

// Policy names carried by ErrSuiteNotAllowed, matching the operator-facing
// conf key names so a refusal line maps 1:1 to the setting that caused it.
const (
	suitePolicyAllowlist       = "allowlist"
	suitePolicyMinimumSecurity = "minimum-security"
)

// Operator minimum-security levels (contract §1 has no dedicated section; the
// PRD's rollback surface names these two floors).
const (
	securityLevelMLKEM  = "ml-kem"
	securityLevelHybrid = "hybrid"
)

// ErrSuiteNotAllowed reports a suite the build COULD run but this server's
// operator policy refuses: the suite is outside the configured allowlist, or
// it sits below the configured minimum security level. There is no fallback
// and no lower-suite retry (contract §1): the refusal is terminal. Unwrap
// ties it to ErrProtocol; WireReason carries the exact contract §8 text
// written on the stream, which the client classifies as a suite refusal so an
// understood refusal charges zero reconnect attempts (contract §8).
type ErrSuiteNotAllowed struct {
	Suite  byte
	Policy string // suitePolicyAllowlist or suitePolicyMinimumSecurity
}

func (e *ErrSuiteNotAllowed) Error() string {
	// Sprintf, not %w: wrapping is carried by Unwrap, and this names the
	// suite and the policy that refused it without vet's complaint.
	return fmt.Sprintf("%s: suite 0x%02x not admitted by this server's %s policy", ErrProtocol.Error(), e.Suite, e.Policy)
}

func (e *ErrSuiteNotAllowed) Unwrap() error { return ErrProtocol }

func (e *ErrSuiteNotAllowed) WireReason() string {
	switch e.Policy {
	case suitePolicyMinimumSecurity:
		return suiteBelowMinimumRefusalText
	default:
		return suiteNotAllowedRefusalText
	}
}

// qkdNotServedRefusalText is the wire-visible ≤32-byte reason a v4 server
// writes when a hello demands the QKD bit against a server that does not
// serve QKD (contract §1/§8): the demand is refused by name, never cleared
// and carried on. Pinned byte for byte by its golden, exactly as the version
// and suite texts are.
const qkdNotServedRefusalText = "burrow: QKD not served"

// ErrQKDNotServed reports a hello carrying the QKD demand bit against a
// server that does not serve QKD (contract §1/§3.6): there is no downgrade
// and no silent clear — the demand is terminal. Unwrap ties it to
// ErrProtocol; WireReason carries the exact contract §8 text written on the
// stream, which the client reads as an understood refusal that charges zero
// reconnect attempts (contract §8).
type ErrQKDNotServed struct {
	Demanded byte // the demanded bit (suiteFlagQKDRequest)
}

func (e *ErrQKDNotServed) Error() string {
	// Sprintf, not %w: wrapping is carried by Unwrap, and this names the
	// demanded bit without vet's complaint.
	return fmt.Sprintf("%s: hello demanded QKD bit 0x%02x, this server does not serve QKD", ErrProtocol.Error(), e.Demanded)
}

func (e *ErrQKDNotServed) Unwrap() error { return ErrProtocol }

func (e *ErrQKDNotServed) WireReason() string { return qkdNotServedRefusalText }

// qkdKeyFetchRefusalText is the wire-visible ≤32-byte reason a v4 server
// writes when the fetch of a demanded QKD key fails at the key management
// entity (contract §8): the session refuses by name, never degrades silently.
const qkdKeyFetchRefusalText = "burrow: QKD key fetch failed"

// ErrQKDKeyFetch reports a demanded QKD session whose key material could not
// be fetched from the server's key management entity. The fetch runs only
// after the client's flight-3 signature verifies, so a corrupt signature costs
// zero KME requests; a verified signature with an unfetchable key refuses the
// session with this named error and a contract §8 record, never a downgrade.
type ErrQKDKeyFetch struct {
	KeyID string // the key ID the client carried on flight 3
	Err   error  // the underlying fetch failure
}

func (e *ErrQKDKeyFetch) Error() string {
	return fmt.Sprintf("%s: QKD key %q fetch failed: %v", ErrProtocol.Error(), e.KeyID, e.Err)
}

func (e *ErrQKDKeyFetch) Unwrap() error { return ErrProtocol }

func (e *ErrQKDKeyFetch) WireReason() string { return qkdKeyFetchRefusalText }

// qkdKeySizeRefusalText is the wire-visible ≤32-byte reason a v4 server writes
// when the fetched QKD key material is not exactly the session seed width.
const qkdKeySizeRefusalText = "burrow: QKD key size"

// ErrQKDKeySize reports a demanded QKD session whose fetched key material is
// not exactly seedSize bytes. The width is refused, never truncated or padded:
// a peer that agreed on one width and derived with another would otherwise
// derive a seed nobody authenticated.
type ErrQKDKeySize struct {
	Got int // the width the fetch returned
}

func (e *ErrQKDKeySize) Error() string {
	return fmt.Sprintf("%s: QKD key material must be %d bytes, got %d", ErrProtocol.Error(), seedSize, e.Got)
}

func (e *ErrQKDKeySize) Unwrap() error { return ErrProtocol }

func (e *ErrQKDKeySize) WireReason() string { return qkdKeySizeRefusalText }

// serverAdmitQKD applies the two-ended rule to the QKD demand bit (contract
// §3.6): a hello that demands it against a server that does not serve QKD is
// refused by name — the bit is never silently cleared and carried on, because
// both bits ride inside the signed transcript and a cleared demand would open
// a divergent session. A server that does serve QKD echoes the bit exactly as
// accepted. The fetch of the key material itself rides on ServerConfig.QKDFetch
// and runs only after the client's signature verifies.
func serverAdmitQKD(cfg ServerConfig, suiteFlags byte) error {
	if suiteFlags&suiteFlagQKDRequest != 0 && !cfg.QKD {
		return &ErrQKDNotServed{Demanded: suiteFlagQKDRequest}
	}
	return nil
}

// serverAdmitSuite applies the operator's admission policy to a suite the
// build already supports: the configured allowlist admits suite 0x01 always
// (an allowlist can never lock out the mandatory suite) plus any listed
// extras, and the minimum-security floor refuses every admitted suite below
// it. Refusals are typed and name the policy; nothing here falls back.
func serverAdmitSuite(cfg ServerConfig, suite byte) error {
	admitted := suite == suiteIDMLKEM1024
	for _, allowed := range cfg.AllowedSuites {
		if allowed == suite {
			admitted = true
		}
	}
	if !admitted {
		return &ErrSuiteNotAllowed{Suite: suite, Policy: suitePolicyAllowlist}
	}
	if cfg.MinimumSecurity == securityLevelHybrid && suite != suiteIDHybrid {
		return &ErrSuiteNotAllowed{Suite: suite, Policy: suitePolicyMinimumSecurity}
	}
	return nil
}

// validateV4SuiteFlags checks a suite_flags byte against the contract's
// suite table and this build's supported set. Unknown suite ids, the
// reserved bit, and the chaining bit outside suite 0x02 are all refused by
// name; the presentation-request bit is allowed (it selects the presented
// mode), and the QKD bit is allowed here too — whether a session RUNS with
// it is the admission path's decision (serverAdmitQKD), not the codec's.
// Suite 0x02 passes here when the build supports it —
// whether this server ADMITS it is the operator policy layer's decision
// (serverAdmitSuite), and a fips140-only build refuses it with a typed error
// naming the mode before any policy runs.
func validateV4SuiteFlags(flags byte) error {
	switch suite := flags & suiteIDMask; suite {
	case suiteIDMLKEM1024:
	case suiteIDHybrid:
		if fipsOnlyMode() {
			return &ErrSuiteFIPS{Suite: suite}
		}
	default:
		return fmt.Errorf("%w: suite 0x%02x not implemented, want 0x%02x", ErrProtocol, suite, suiteIDMLKEM1024)
	}
	if flags&suiteFlagReservedMask != 0 {
		return fmt.Errorf("%w: suite flags 0x%02x carry reserved bit 0x%02x, must be zero", ErrProtocol, flags, suiteFlagReservedMask)
	}
	if flags&suiteFlagChainingRequest != 0 && flags&suiteIDMask != suiteIDHybrid {
		return fmt.Errorf("%w: suite flags 0x%02x carry chaining demand 0x%02x, suite 0x%02x only", ErrProtocol, flags, suiteFlagChainingRequest, suiteIDHybrid)
	}
	return nil
}

// validateV4SuiteFlagsCodec is the codec's structural check on a
// suite_flags byte: it decides which flights the codec can parse, not which
// sessions this process runs. It accepts the two suite ids whose layouts it
// understands — 0x01 (X = 0) and 0x02 (X = 32) — and refuses everything
// else by name: unknown suite ids, the reserved bit, and the chaining bit on
// suite 0x01 (chaining is a suite 0x02 property). The QKD bit is grammar the
// codec carries (contract §3.6); whether a session runs with it is the
// admission path's decision. It never
// consults the FIPS mode: whether suite 0x02 may RUN is the admission
// policy's decision, and a mode-dependent parser would make codec bytes
// mode-dependent.
func validateV4SuiteFlagsCodec(flags byte) error {
	switch suite := flags & suiteIDMask; suite {
	case suiteIDMLKEM1024, suiteIDHybrid:
	default:
		return fmt.Errorf("%w: suite 0x%02x outside the codec suite set, want 0x%02x or 0x%02x", ErrProtocol, suite, suiteIDMLKEM1024, suiteIDHybrid)
	}
	if flags&suiteFlagReservedMask != 0 {
		return fmt.Errorf("%w: suite flags 0x%02x carry reserved bit 0x%02x, must be zero", ErrProtocol, flags, suiteFlagReservedMask)
	}
	if flags&suiteFlagChainingRequest != 0 && flags&suiteIDMask == suiteIDMLKEM1024 {
		return fmt.Errorf("%w: suite flags 0x%02x carry chaining demand 0x%02x, suite 0x%02x only", ErrProtocol, flags, suiteFlagChainingRequest, suiteIDHybrid)
	}
	return nil
}

// suiteXWidth returns the width of one suite x25519 field: 32 bytes for
// suite 0x02, zero for suite 0x01 (contract §2, §3). It is the single
// source for that width — no call site prices an x25519 field itself.
func suiteXWidth(flags byte) int {
	if flags&suiteIDMask == suiteIDHybrid {
		return x25519KeySize
	}
	return 0
}

// v4Flight2Width is the flight-2 width for a suite and bundle presence:
// suite_flags_echo[1] || kemPub[1568] || xPub_server[X] || challenge[32] ||
// serverBundle[K]† (contract §3).
func v4Flight2Width(flags byte, bundlePresent bool) int {
	n := 1 + kemPublicKeySize + suiteXWidth(flags) + challengeSize
	if bundlePresent {
		n += bundleSize
	}
	return n
}

// v4Flight3Width is the flight-3 width for a suite: kemCT[1568] ||
// xPub_client[X] || qkd_key_id[37]† || clientSig[4691] (contract §3,
// §3.6). The key-id field rides exactly when bit 6 is set in the flags, so
// a QKD session adds exactly these 37 bytes to flight 3 (contract §6).
func v4Flight3Width(flags byte) int {
	n := kemCiphertextSize + suiteXWidth(flags) + sigPairSize
	if flags&suiteFlagQKDRequest != 0 {
		n += qkdKeyIDFieldWidth
	}
	return n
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
// bit7 is clear (contract §3 flight 2, †). XServerPublicKey is nil for
// suite 0x01 and exactly 32 bytes for suite 0x02, positioned between the
// KEM public key and the challenge (contract §3).
type v4ServerReply struct {
	SuiteFlagsEcho   byte
	KemPublicKey     []byte
	XServerPublicKey []byte // nil for suite 0x01 (X = 0)
	Challenge        []byte
	ServerBundle     []byte // nil = omitted
}

// v4ClientReply is the decoded flight 3 (client → server). For suite 0x01
// the layout is kemCT[1568] || clientSig[4691] — no xPub_client field
// (X = 0); for suite 0x02 it is kemCT[1568] || xPub_client[32] ||
// clientSig[4691] (contract §3). When bit 6 is set in the suite flags, the
// qkd_key_id field — id_len[1] || id[36], exactly 37 bytes — rides between
// the x25519 field and the signature pair (contract §3.6), present exactly
// when the bit is set. Flight 3 carries no suite byte, so the caller
// supplies the suite flags to the codec.
type v4ClientReply struct {
	KemCiphertext    []byte
	XClientPublicKey []byte // nil for suite 0x01 (X = 0)
	QKDKeyID         []byte // nil when bit 6 clear; canonical lowercase UUID when set
	ClientSig        []byte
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
	if err := validateV4SuiteFlagsCodec(flags); err != nil {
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
// kemPub[1568] || xPub_server[X] || challenge[32] || serverBundle[K]†
// (contract §3; X = 0 for suite 0x01, X = 32 for suite 0x02). The bundle is
// present exactly when the echo's bit7 is clear; a buffer that disagrees
// with the echo bit is refused.
func parseV4ServerReply(buf []byte) (v4ServerReply, error) {
	var r v4ServerReply
	c := &v4Cursor{buf: buf}
	echo, err := c.readByte("suite flags echo")
	if err != nil {
		return r, err
	}
	if err := validateV4SuiteFlagsCodec(echo); err != nil {
		return r, err
	}
	r.SuiteFlagsEcho = echo
	bundlePresent := echo&suiteFlagPresentationRequest == 0
	kemPub, err := c.readFixed("server public key", kemPublicKeySize)
	if err != nil {
		return r, err
	}
	r.KemPublicKey = kemPub
	if xw := suiteXWidth(echo); xw > 0 {
		xPub, err := c.readFixed("server x25519 public key", xw)
		if err != nil {
			return r, err
		}
		r.XServerPublicKey = xPub
	}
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

// parseV4ClientReply decodes a flight-3 buffer: kemCT[1568] ||
// xPub_client[X] || qkd_key_id[37]† || clientSig[4691] (contract §3, §3.6;
// X = 0 for suite 0x01, X = 32 for suite 0x02; † present exactly when bit
// 6 is set in the flags). Flight 3 carries no suite byte — the caller
// supplies the negotiated suite flags, as it supplies flight 4's bundle
// presence for the same reason: the layout was fixed at step 2.
func parseV4ClientReply(buf []byte, suiteFlags byte) (v4ClientReply, error) {
	var r v4ClientReply
	if err := validateV4SuiteFlagsCodec(suiteFlags); err != nil {
		return r, err
	}
	c := &v4Cursor{buf: buf}
	ct, err := c.readFixed("ML-KEM ciphertext", kemCiphertextSize)
	if err != nil {
		return r, err
	}
	r.KemCiphertext = ct
	if xw := suiteXWidth(suiteFlags); xw > 0 {
		xPub, err := c.readFixed("client x25519 public key", xw)
		if err != nil {
			return r, err
		}
		r.XClientPublicKey = xPub
	}
	if suiteFlags&suiteFlagQKDRequest != 0 {
		// The length byte is refused BEFORE the id bytes are read, so a
		// hostile length cannot make the reader consume unbounded bytes.
		// The flight buffer itself is priced whole by the caller, so the
		// consumed-count evidence stays bounded (contract §3.6).
		lenByte, err := c.readByte("qkd key id length")
		if err != nil {
			return r, err
		}
		if lenByte != qkdKeyIDLenByte {
			return r, fmt.Errorf("%w: qkd key id length byte 0x%02x, want 0x%02x", ErrProtocol, lenByte, qkdKeyIDLenByte)
		}
		id, err := c.readFixed("qkd key id", qkdKeyIDLen)
		if err != nil {
			return r, err
		}
		if err := validateCanonicalQKDKeyID(id); err != nil {
			return r, err
		}
		r.QKDKeyID = id
	}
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

// validateCanonicalQKDKeyID checks a qkd_key_id field's shape (contract
// §3.6): exactly 36 bytes, hyphens at positions 8/13/18/23, lowercase hex
// elsewhere — the canonical UUID form pkg/etsi's dec_keys?key_ID= grammar
// carries. Uppercase hex is refused rather than folded: the field ships
// exactly as minted, and a validator that accepted both cases would let a
// peer re-encode a width the minting side never produced. The refusal names
// the offending value (the field is the client's own mint, so quoting it
// identifies nothing private).
func validateCanonicalQKDKeyID(id []byte) error {
	if len(id) != qkdKeyIDLen {
		return fmt.Errorf("%w: qkd key id %q must be %d bytes", ErrProtocol, string(id), qkdKeyIDLen)
	}
	for i, c := range id {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return fmt.Errorf("%w: qkd key id %q carries no hyphen at position %d", ErrProtocol, string(id), i)
			}
		default:
			if !isLowerHexByte(c) {
				return fmt.Errorf("%w: qkd key id %q carries non-lowercase-hex byte 0x%02x at position %d", ErrProtocol, string(id), c, i)
			}
		}
	}
	return nil
}

func isLowerHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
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

// encodeV4Hello emits flight 1: version[1] || suite_flags[1] || id_len[1]
// || id[n] || mode[1] (contract §3; the layout is suite-independent). The
// mode string is validated through v4ModeByte — an unknown mode is refused
// by name, not coerced to stdio; id length through the 1..64 bounds.
func encodeV4Hello(h v4Hello) ([]byte, error) {
	if err := validateV4SuiteFlagsCodec(h.SuiteFlags); err != nil {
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

// encodeV4ServerReply emits flight 2: suite_flags_echo[1] || kemPub[1568]
// || xPub_server[X] || challenge[32] || serverBundle[K]† (contract §3).
// The bundle's presence must agree with the echo's bit7: present exactly
// when bit7 is clear, and the x25519 public key must be present exactly
// when the suite carries one. A contradiction is refused, so the encoder
// cannot emit a flight the parser would reject.
func encodeV4ServerReply(r v4ServerReply) ([]byte, error) {
	if err := validateV4SuiteFlagsCodec(r.SuiteFlagsEcho); err != nil {
		return nil, err
	}
	if len(r.KemPublicKey) != kemPublicKeySize {
		return nil, fmt.Errorf("%w: server public key must be %d bytes", ErrKey, kemPublicKeySize)
	}
	xw := suiteXWidth(r.SuiteFlagsEcho)
	switch {
	case xw > 0 && r.XServerPublicKey == nil:
		return nil, fmt.Errorf("%w: suite 0x%02x demands the server x25519 public key, but it is nil", ErrProtocol, r.SuiteFlagsEcho&suiteIDMask)
	case xw == 0 && r.XServerPublicKey != nil:
		return nil, fmt.Errorf("%w: suite 0x%02x refuses the server x25519 public key, but one was supplied", ErrProtocol, r.SuiteFlagsEcho&suiteIDMask)
	case xw > 0 && len(r.XServerPublicKey) != xw:
		return nil, fmt.Errorf("%w: server x25519 public key must be %d bytes", ErrKey, xw)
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
	out := make([]byte, 0, v4Flight2Width(r.SuiteFlagsEcho, bundlePresent))
	out = append(out, r.SuiteFlagsEcho)
	out = append(out, r.KemPublicKey...)
	if xw > 0 {
		out = append(out, r.XServerPublicKey...)
	}
	out = append(out, r.Challenge...)
	if bundlePresent {
		out = append(out, r.ServerBundle...)
	}
	return out, nil
}

// encodeV4ClientReply emits flight 3: kemCT[1568] || xPub_client[X] ||
// clientSig[4691] (contract §3). Flight 3 carries no suite byte; the caller
// supplies the negotiated suite flags, and the x25519 public key and the
// qkd key id must each be present exactly when the suite flags demand them.
func encodeV4ClientReply(r v4ClientReply, suiteFlags byte) ([]byte, error) {
	if err := validateV4SuiteFlagsCodec(suiteFlags); err != nil {
		return nil, err
	}
	if len(r.KemCiphertext) != kemCiphertextSize {
		return nil, fmt.Errorf("%w: ML-KEM ciphertext must be %d bytes", ErrKey, kemCiphertextSize)
	}
	xw := suiteXWidth(suiteFlags)
	switch {
	case xw > 0 && r.XClientPublicKey == nil:
		return nil, fmt.Errorf("%w: suite 0x%02x demands the client x25519 public key, but it is nil", ErrProtocol, suiteFlags&suiteIDMask)
	case xw == 0 && r.XClientPublicKey != nil:
		return nil, fmt.Errorf("%w: suite 0x%02x refuses the client x25519 public key, but one was supplied", ErrProtocol, suiteFlags&suiteIDMask)
	case xw > 0 && len(r.XClientPublicKey) != xw:
		return nil, fmt.Errorf("%w: client x25519 public key must be %d bytes", ErrKey, xw)
	}
	qkdPresent := suiteFlags&suiteFlagQKDRequest != 0
	switch {
	case qkdPresent && r.QKDKeyID == nil:
		return nil, fmt.Errorf("%w: suite flags 0x%02x demand the qkd key id, but it is nil", ErrProtocol, suiteFlags&suiteIDMask)
	case !qkdPresent && r.QKDKeyID != nil:
		return nil, fmt.Errorf("%w: suite flags 0x%02x refuse the qkd key id, but one was supplied", ErrProtocol, suiteFlags&suiteIDMask)
	case qkdPresent && len(r.QKDKeyID) != qkdKeyIDLen:
		return nil, fmt.Errorf("%w: qkd key id must be %d bytes", ErrKey, qkdKeyIDLen)
	}
	if qkdPresent {
		if err := validateCanonicalQKDKeyID(r.QKDKeyID); err != nil {
			return nil, err
		}
	}
	if len(r.ClientSig) != sigPairSize {
		return nil, fmt.Errorf("%w: client signature pair must be %d bytes", ErrKey, sigPairSize)
	}
	out := make([]byte, 0, v4Flight3Width(suiteFlags))
	out = append(out, r.KemCiphertext...)
	if xw > 0 {
		out = append(out, r.XClientPublicKey...)
	}
	if qkdPresent {
		out = append(out, qkdKeyIDLenByte)
		out = append(out, r.QKDKeyID...)
	}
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
