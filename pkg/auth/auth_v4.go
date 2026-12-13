// auth_v4.go wires the post-quantum v4 handshake into the live flight path,
// suites 0x01 (ML-KEM-1024 + ML-DSA-87 & Ed25519) and 0x02 (the same with the
// X25519 hedge, contract §1). The byte
// layouts ride the codec in wire_v4.go untouched; this file adds the flight
// drivers, the signature pair over the contract §4 transcript, the v4 identity
// derivation under the contract §2 split labels, and the v4 session-seed label.
//
// The client half is the only client half: ClientEstablish always drives the
// v4 flights. The server half admits version byte 0x04 and looks each client
// up in the v2-schema ring (KeyRingV2), whose entries carry the full
// 2,624-byte identity bundle.
//
// Ordering follows contract §3's normative flight order and the §4 rule that a
// signature covers only bytes already transmitted: flight 3 is read whole
// before any ring lookup or algorithm validation (the membership-oracle
// posture the v3 path already has), so an unknown client ID and a bad
// signature are indistinguishable on the wire — one sentinel, zero flight-4
// bytes either way.
//
// Presentation (contract §1, §3 †/‡): suite_flags bit 7 on the hello asserts
// the client holds a full pinned bundle and asks for omission; the echo may
// clear bit 7 only when it refused the omission or the client held no pin. A
// pinned client verifies with the FULL bundle, never with its fingerprint —
// the fingerprint is a label (contract §2). The signed transcript binds the
// presentation discriminator twice: suite_flags and suite_flags_echo both ride
// T, and serverIdentityBinding is the full bundle when presented or
// SHA-384(bundle) when omitted (contract §4).
package auth

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"

	"github.com/deagy/burrow/internal/hybrid"
)

// The v4 domain-separation labels (contract §4/§5). Both signatures cover one
// identical transcript string under one of the first two tags; the session
// seed derives under the third, so a shared secret never yields the same seed
// under the v3 and v4 labels alike.
const (
	authInfoV4Client = "burrow:auth:v4:client"
	authInfoV4Server = "burrow:auth:v4:server"
	sessionInfoV4    = "burrow:session:v4"
	// sessionQKDInfoV4 is the label a QKD-sourced session derives under: the
	// QKD contribution is appended LAST to the suite's shared material and the
	// whole runs under this label instead of the plain v4 one (contract §5,
	// owner's ruling of 2026-12-09), so removing the QKD key changes every
	// derived key.
	sessionQKDInfoV4 = "burrow:session:v4:qkd"
	// qkdMaterialNormInfo is the label the >seedSize QKD material is
	// normalized under before it is appended. It mirrors the seed layer's
	// normalization (same sha512.New384, nil salt, same label), so both sides
	// of an exchange normalize a longer key identically.
	qkdMaterialNormInfo = "burrow:seed-layer:v1"
)

// v4Identity is one party's derived v4 signing material: the two identity
// keys under the contract §2 split labels, and the public bundle their public
// halves form (contract §2: ML-DSA-87 pubkey[2592] || Ed25519 pubkey[32]).
type v4Identity struct {
	mlDSA   *mldsa.PrivateKey
	ed25519 ed25519.PrivateKey
	bundle  []byte
}

// deriveV4Identity splits one 32-byte identity master seed into the ML-DSA-87
// and Ed25519 identity seeds under the contract §2 labels (the same labels the
// offline export in load.go uses), derives both private keys, and returns the
// public bundle. The derived seeds are zeroed in place before it returns; the
// caller owns the private key objects' lifetime (the Ed25519 private key is a
// slice the caller can erase; crypto/mldsa keeps an internal copy of its seed
// that it does not expose for zeroing — unreachable after the holder drops it).
func deriveV4Identity(masterSeed []byte) (*v4Identity, error) {
	mlSeed, err := hkdf.Key(sha512.New384, masterSeed, nil, identityMLDSASplitLabel, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: derive ML-DSA identity seed: %v", ErrKey, err)
	}
	defer zeroizeKey(mlSeed)
	edSeed, err := hkdf.Key(sha512.New384, masterSeed, nil, identityEd25519SplitLabel, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: derive Ed25519 identity seed: %v", ErrKey, err)
	}
	defer zeroizeKey(edSeed)

	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mlSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: derive ML-DSA-87 private key: %v", ErrKey, err)
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)

	bundle := make([]byte, 0, bundleSize)
	bundle = append(bundle, mlPriv.Public().(*mldsa.PublicKey).Bytes()...)
	bundle = append(bundle, edPriv.Public().(ed25519.PublicKey)...)
	if len(bundle) != bundleSize {
		return nil, fmt.Errorf("%w: v4 identity bundle is %d bytes, want %d", ErrKey, len(bundle), bundleSize)
	}
	return &v4Identity{mlDSA: mlPriv, ed25519: edPriv, bundle: bundle}, nil
}

// signPair signs one message with both identity keys and concatenates the
// signature pair in the contract §2 order: ML-DSA-87 sig[4627] || Ed25519
// sig[64]. Production signatures are randomized (contract §7).
func (id *v4Identity) signPair(message []byte) ([]byte, error) {
	mlSig, err := id.mlDSA.Sign(rand.Reader, message, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA-87 signature: %v", ErrKey, err)
	}
	if len(mlSig) != mldsa.MLDSA87().SignatureSize() {
		return nil, fmt.Errorf("%w: ML-DSA-87 signature is %d bytes, want %d", ErrKey, len(mlSig), mldsa.MLDSA87().SignatureSize())
	}
	edSig := ed25519.Sign(id.ed25519, message)
	out := make([]byte, 0, sigPairSize)
	out = append(out, mlSig...)
	out = append(out, edSig...)
	return out, nil
}

// validateV4MLDSAPub proves one 2,624-byte bundle's ML-DSA-87 half is usable
// key material. The stdlib constructor only length-checks its input — it
// accepts the all-zero encoding and hands it back unchanged — so the
// degenerate encoding is refused here before the constructor runs; anything
// the constructor does accept must round-trip through Bytes() unchanged. This
// mirrors the ring loader's validateV2MLDSAPub policy for wire-supplied and
// caller-supplied bundles alike.
func validateV4MLDSAPub(bundle []byte) error {
	mlPart := bundle[:mlDSAPubKeySize]
	allZero := true
	for _, b := range mlPart {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return errors.New("ML-DSA-87 component is the all-zero encoding; a degenerate key is not usable identity material")
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mlPart)
	if err != nil {
		return fmt.Errorf("ML-DSA-87 component: %w", err)
	}
	if !bytes.Equal(pk.Bytes(), mlPart) {
		return errors.New("ML-DSA-87 component does not round-trip through the constructor")
	}
	return nil
}

// parseV4BundleKeys decodes one 2,624-byte identity bundle into its two public
// verification keys: the ML-DSA-87 half through the stdlib constructor (after
// the degenerate-encoding refusal above) and the Ed25519 half through
// ValidatePublicKey, which refuses the small-order encodings an on-path
// attacker can forge signatures under. Errors carry no sentinel: callers wrap
// them in whichever sentinel the failure's audience needs (client-side refusal
// vs server-side identity refusal).
func parseV4BundleKeys(bundle []byte) (*mldsa.PublicKey, ed25519.PublicKey, error) {
	if len(bundle) != bundleSize {
		return nil, nil, fmt.Errorf("identity bundle is %d bytes, want %d", len(bundle), bundleSize)
	}
	if err := validateV4MLDSAPub(bundle); err != nil {
		return nil, nil, err
	}
	mlPub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), bundle[:mlDSAPubKeySize])
	if err != nil {
		return nil, nil, fmt.Errorf("ML-DSA-87 public key: %w", err)
	}
	edPub := ed25519.PublicKey(bundle[mlDSAPubKeySize:])
	if err := ValidatePublicKey(edPub); err != nil {
		return nil, nil, fmt.Errorf("Ed25519 public key: %w", err)
	}
	return mlPub, edPub, nil
}

// verifyV4SignaturePair checks one signature pair against both verification
// keys over one message. It reports EACH scheme's verdict separately and never
// short-circuits: contract §2 admits no either-or mode, so a build
// that discards one verdict is caught by callers that require both, and by
// tests that assert each scheme's verdict independently. The pair length is
// the only structural failure; a wrong length is an error rather than a
// verdict.
func verifyV4SignaturePair(mlPub *mldsa.PublicKey, edPub ed25519.PublicKey, message, pair []byte) (mlDSAOK, edOK bool, err error) {
	if len(pair) != sigPairSize {
		return false, false, fmt.Errorf("%w: signature pair is %d bytes, want %d", ErrKey, len(pair), sigPairSize)
	}
	mlErr := mldsa.Verify(mlPub, message, pair[:mldsa.MLDSA87().SignatureSize()], nil)
	edOK = ed25519.Verify(edPub, message, pair[mldsa.MLDSA87().SignatureSize():])
	return mlErr == nil, edOK, nil
}

// v4TranscriptMessage builds the contract §4 transcript T:
//
//	T = suite_flags ‖ suite_flags_echo ‖ mode ‖ clientID ‖ challenge
//	  ‖ kemPub_server ‖ kemCT_client ‖ xPub_server ‖ xPub_client
//	  ‖ qkd_key_id† ‖ serverIdentityBinding
//
// The two x25519 public values are members for exactly the suites that carry
// them on the wire: the function takes the negotiated flags and refuses,
// rather than silently omitting, a suite-0x02 call missing either value and a
// suite-0x01 call that supplies one, because a call site that forgot the
// argument would otherwise shorten T unnoticed and both peers would still
// agree. The qkd_key_id member (†) rides exactly when the ECHO carries the
// QKD demand bit: the builder refuses an echo that demands the member without
// the value and one that clears the bit with a value supplied, so neither a
// forgotten argument nor a flipped echo bit can shorten or extend T silently
// (contract §4). Explicitly not the tunnel nonces, the session seed, or
// anything derived from either. The presentation discriminator rides twice:
// suite_flags and suite_flags_echo are both members, so an on-path attacker
// cannot flip any bit without breaking both signatures (contract §1).
func v4TranscriptMessage(suiteFlags, echo, mode byte, clientID string, challenge, kemPublicKey, kemCiphertext, xServerPublicKey, xClientPublicKey, qkdKeyID, serverIdentityBinding []byte) ([]byte, error) {
	xWidth := suiteXWidth(suiteFlags)
	for _, f := range []struct {
		name string
		b    []byte
	}{{"server x25519 public key", xServerPublicKey}, {"client x25519 public key", xClientPublicKey}} {
		if len(f.b) != xWidth {
			return nil, fmt.Errorf("%w: transcript %s is %d bytes, suite 0x%02x carries %d",
				ErrProtocol, f.name, len(f.b), suiteFlags&suiteIDMask, xWidth)
		}
	}
	qkdPresent := echo&suiteFlagQKDRequest != 0
	switch {
	case qkdPresent && len(qkdKeyID) == 0:
		return nil, fmt.Errorf("%w: transcript qkd key id is missing, echo 0x%02x carries the QKD demand bit 0x%02x", ErrProtocol, echo, suiteFlagQKDRequest)
	case !qkdPresent && len(qkdKeyID) != 0:
		return nil, fmt.Errorf("%w: transcript qkd key id is %d bytes, echo 0x%02x clears the QKD demand bit 0x%02x", ErrProtocol, len(qkdKeyID), echo, suiteFlagQKDRequest)
	case qkdPresent:
		if err := validateCanonicalQKDKeyID(qkdKeyID); err != nil {
			return nil, err
		}
	}
	n := 3 + len(clientID) + len(challenge) + len(kemPublicKey) + len(kemCiphertext) + 2*xWidth + len(serverIdentityBinding)
	if qkdPresent {
		n += qkdKeyIDLen
	}
	msg := make([]byte, 0, n)
	msg = append(msg, suiteFlags, echo, mode)
	msg = append(msg, clientID...)
	msg = append(msg, challenge...)
	msg = append(msg, kemPublicKey...)
	msg = append(msg, kemCiphertext...)
	msg = append(msg, xServerPublicKey...)
	msg = append(msg, xClientPublicKey...)
	if qkdPresent {
		msg = append(msg, qkdKeyID...)
	}
	msg = append(msg, serverIdentityBinding...)
	return msg, nil
}

// deriveV4SessionSeed derives the 32-byte session seed from the handshake
// shared material under the v4 label (contract §5): suite 0x01 uses the
// ML-KEM shared secret alone, suite 0x02 the fixed-order concatenation
// kem_shared_secret ‖ x25519_shared_secret with no separators, salt and
// length unchanged. When qkdKey is non-nil the QKD contribution is appended
// LAST (owner's ruling of 2026-12-09) and the whole derives under the QKD
// label instead: material shorter than the seed width is refused, exactly the
// width is appended as-is, and longer material is HKDF-normalized first so
// both sides of an exchange agree byte for byte. Nothing else may be folded in
// here, and no test may claim that substituting one contribution proves the
// contributions are independent — only that both change the output. The input
// widths must match what the negotiated suite carries on the wire: 0x01 takes
// no x25519 secret and 0x02 takes exactly 32 bytes, and a mismatch is refused
// rather than truncated, because a peer that negotiated one suite and derived
// with another's material would otherwise agree on a seed nobody authenticated.
// Every input is zeroized on every path that consumes it.
func deriveV4SessionSeed(suiteFlags byte, kemSharedSecret, xSharedSecret, qkdKey []byte) ([]byte, error) {
	if len(kemSharedSecret) != seedSize {
		return nil, fmt.Errorf("%w: KEM shared secret must be %d bytes, got %d", ErrKey, seedSize, len(kemSharedSecret))
	}
	xWidth := suiteXWidth(suiteFlags)
	if len(xSharedSecret) != xWidth {
		return nil, fmt.Errorf("%w: x25519 shared secret is %d bytes, suite 0x%02x carries %d",
			ErrKey, len(xSharedSecret), suiteFlags, xWidth)
	}
	if qkdKey != nil {
		normalized, err := normalizeQKDKey(qkdKey)
		if err != nil {
			return nil, err
		}
		ikm := make([]byte, 0, len(kemSharedSecret)+len(xSharedSecret)+len(normalized))
		ikm = append(ikm, kemSharedSecret...)
		ikm = append(ikm, xSharedSecret...)
		ikm = append(ikm, normalized...)
		zeroizeKey(kemSharedSecret)
		zeroizeKey(xSharedSecret)
		// The QKD material itself is the caller's: deriveSeedWithInfo erases
		// the assembled ikm (which carries the normalized contribution), so
		// the caller's slice is left for its owner to decide about.
		return deriveSeedWithInfo(ikm, sessionQKDInfoV4)
	}
	ikm := make([]byte, 0, len(kemSharedSecret)+len(xSharedSecret))
	ikm = append(ikm, kemSharedSecret...)
	ikm = append(ikm, xSharedSecret...)
	zeroizeKey(kemSharedSecret)
	zeroizeKey(xSharedSecret)
	return deriveSeedWithInfo(ikm, sessionInfoV4)
}

// normalizeQKDKey brings QKD key material to the session seed width before it
// is appended last: exactly seedSize bytes pass through as a copy, longer
// material is HKDF-normalized under the seed layer's own label (the same
// sha512.New384 hash, nil salt, same info string, so both sides normalize
// identically), and shorter material is refused by name rather than padded —
// a padded key would agree on a seed nobody authenticated.
func normalizeQKDKey(qkdKey []byte) ([]byte, error) {
	switch {
	case len(qkdKey) < seedSize:
		return nil, fmt.Errorf("%w: QKD key material must be at least %d bytes, got %d", ErrKey, seedSize, len(qkdKey))
	case len(qkdKey) == seedSize:
		out := make([]byte, seedSize)
		copy(out, qkdKey)
		return out, nil
	default:
		normalized, err := hybrid.Derive(qkdKey, nil, qkdMaterialNormInfo, nil)
		if err != nil {
			return nil, fmt.Errorf("%w: hkdf: %v", ErrKey, err)
		}
		return normalized, nil
	}
}

// v4SignedMessage prefixes T with the role's domain tag (contract §4): both
// peers sign one byte string, and the tags keep a client signature from
// standing in for a server signature.
func v4SignedMessage(tag string, transcript []byte) []byte {
	msg := make([]byte, 0, len(tag)+len(transcript))
	msg = append(msg, tag...)
	return append(msg, transcript...)
}

// v4IdentityBinding is the transcript's serverIdentityBinding member
// (contract §4): the full bundle when presentation is on, SHA-384(bundle)
// when it is omitted. Binding the digest is what makes the pinned omission
// safe — the client computes the digest from its own pin file, so a flipped
// bit 7 cannot substitute a key without failing both signatures.
func v4IdentityBinding(bundle []byte, presented bool) []byte {
	if presented {
		return bundle
	}
	sum := sha512.Sum384(bundle)
	return sum[:]
}

// mintV4QKDKeyID mints the session's qkd_key_id: 16 random bytes shaped into
// the canonical UUID form (version 4, variant bits set) and rendered as
// lowercase hex with hyphens — the encoding contract §3.6 rules and pkg/etsi's
// key-id grammar carries. It is the fallback for a QKD demand with no
// configured key ID: the negotiated grammar alone. A client that holds a real
// key (QKDKeyID set) carries that ID instead, because the server fetches the
// material by it and a locally minted ID would not exist at the server's key
// management entity. The result always satisfies validateCanonicalQKDKeyID.
func mintV4QKDKeyID() ([]byte, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("%w: generate qkd key id: %v", ErrKey, err)
	}
	raw[6] = (raw[6] & 0x0f) | 0x40 // version 4
	raw[8] = (raw[8] & 0x3f) | 0x80 // variant
	id := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
	return []byte(id), nil
}

// clientEstablishV4 performs the v4 client half for the suite named by
// cfg.Suite (default 0x01; 0x02 the hybrid suite). The caller
// (ClientEstablish) has already validated the config and applied the deadline.
func clientEstablishV4(rw io.ReadWriter, cfg ClientConfig, modeByte byte, mode string) (*Session, error) {
	fullPin := len(cfg.ServerBundlePins) > 0
	elementPin := len(cfg.ServerPublicKey) > 0
	fingerprintPin := len(cfg.TrustedFingerprintPins) > 0

	// Step 1: hello. The declared suite is the configured one (0 = the
	// default 0x01); a suite the build cannot operate was refused by
	// ClientEstablish before any byte was written. Suite 0x02 always rides
	// the chaining demand: this build's hybrid sessions chain (bit 4,
	// contract §1). Bit 7 rides the hello exactly when the client holds a
	// FULL-bundle pin and asks for omission (contract §1). A client holding
	// several bundle pins keeps the presentation ON: omission binds the
	// exchange to ONE digest, and a multi-entry pin set has no way to say
	// which entry it meant — any-match is only observable in presented mode.
	// An element pin or a fingerprint pin never asks for omission: the bundle
	// must travel for the element (or fingerprint) to be checked against it.
	offered := cfg.Suite
	if offered == 0 {
		offered = suiteIDMLKEM1024
	}
	suiteFlags := offered
	if offered == suiteIDHybrid {
		suiteFlags |= suiteFlagChainingRequest
	}
	if fullPin && len(cfg.ServerBundlePins) == 1 {
		suiteFlags |= suiteFlagPresentationRequest
	}
	// The QKD demand bit rides the hello exactly when the client asks for a
	// QKD-sourced session key (contract §3.6). A server that does not serve
	// QKD refuses the demand by name rather than clearing it, and the key id
	// rides flight 3 under the client signature. A configured key ID is
	// carried as-is — it names a real key at the server's key management
	// entity; with none configured the client mints a fresh random ID.
	var qkdKeyID []byte
	if cfg.QKD {
		suiteFlags |= suiteFlagQKDRequest
		if cfg.QKDKeyID != "" {
			qkdKeyID = []byte(cfg.QKDKeyID)
		} else {
			minted, err := mintV4QKDKeyID()
			if err != nil {
				return nil, fmt.Errorf("auth: mint v4 qkd key id: %w", err)
			}
			qkdKeyID = minted
		}
	}
	flight1, err := encodeV4Hello(v4Hello{SuiteFlags: suiteFlags, ClientID: []byte(cfg.ClientID), Mode: mode})
	if err != nil {
		return nil, fmt.Errorf("auth: encode v4 hello: %w", err)
	}
	if err := writeAll(rw, flight1); err != nil {
		return nil, fmt.Errorf("auth: write v4 hello: %w", err)
	}

	// Step 2: read the reply. The echo's bit 7 decides whether the bundle
	// travels (contract §3 †), so the echo byte is read first and the rest
	// of the flight is sized from it; the assembled buffer goes to the codec
	// parser untouched.
	echo := make([]byte, 1)
	if _, err := io.ReadFull(rw, echo); err != nil {
		return nil, fmt.Errorf("auth: read v4 suite flags echo: %w", err)
	}
	// A refusal record occupies this slot: the server that refused this client
	// never sent a flight 2, and 0x00 is the record marker no valid suite-flags
	// echo can carry (suite id 0x00 is unassigned). Reading it here is what
	// makes the refusal CLASSIFIABLE rather than just an early stream end — the
	// reason names itself, and the client's reconnect accounting turns on the
	// difference between this and a bare close (contract §8).
	if echo[0] == refusalRecordMarker {
		if reason, ok := readRefusalRecord(rw); ok {
			return nil, &PeerRefusal{Reason: reason, Class: classifyRefusalReason(reason)}
		}
	}
	// There is no negotiation (contract §1): the echo must carry the suite
	// this client declared, and it may not silently clear a demanded
	// chaining bit. A mismatch is a protocol death, never a reason to retry
	// at a lower suite — and because the flight-2 width is priced from the
	// echoed suite, this must be refused BEFORE the rest of the flight is
	// read, or a lied-about echo misaligns the stream.
	if echo[0]&suiteIDMask != suiteFlags&suiteIDMask {
		return nil, fmt.Errorf("%w: v4 server echoed suite 0x%02x for a hello declaring 0x%02x: %w", ErrProtocol, echo[0]&suiteIDMask, suiteFlags&suiteIDMask, ErrSuiteEcho)
	}
	if suiteFlags&suiteFlagChainingRequest != 0 && echo[0]&suiteFlagChainingRequest == 0 {
		return nil, fmt.Errorf("%w: v4 server echo 0x%02x cleared the demanded chaining bit 0x%02x: %w", ErrProtocol, echo[0], suiteFlagChainingRequest, ErrSuiteEcho)
	}
	// The rest of flight 2 is priced from the suite table, not from
	// field constants at this call site: suite 0x02 carries its
	// x25519 public key inside this span (between the server's
	// ML-KEM key and the challenge, contract §3), and the codec reads
	// the same table, so the read and the parse cannot disagree on
	// width. For suite 0x01 this is the kemPub+challenge width exactly.
	rest := make([]byte, v4Flight2Width(echo[0], false)-1)
	if _, err := io.ReadFull(rw, rest); err != nil {
		return nil, fmt.Errorf("auth: read v4 server reply: %w", err)
	}
	flight2 := append(echo, rest...)
	if echo[0]&suiteFlagPresentationRequest == 0 {
		bundle := make([]byte, bundleSize)
		if _, err := io.ReadFull(rw, bundle); err != nil {
			return nil, fmt.Errorf("auth: read v4 server bundle: %w", err)
		}
		flight2 = append(flight2, bundle...)
	}
	reply, err := parseV4ServerReply(flight2)
	if err != nil {
		return nil, err
	}
	presented := reply.SuiteFlagsEcho&suiteFlagPresentationRequest == 0

	// The echo may clear bit 7 only when it refused the omission or the
	// client held no pin. An omitted bundle leaves nothing to verify against
	// for any client that holds a pin — full-bundle, element, or fingerprint —
	// and for an unpinned client there is nothing to bind at all, so every
	// combination is refused here, before the client ever spends a signature
	// on them (contract §1).
	if !presented && !fullPin && !elementPin && !fingerprintPin {
		return nil, proofErrorf("auth: v4 server omitted its identity bundle (echo 0x%02x) but this client holds no pin to bind", reply.SuiteFlagsEcho)
	}
	if !presented && elementPin {
		return nil, proofErrorf("auth: v4 server omitted its identity bundle (echo 0x%02x) but this client pinned an Ed25519 element the presentation must be checked against", reply.SuiteFlagsEcho)
	}
	if !presented && fingerprintPin {
		return nil, proofErrorf("auth: v4 server omitted its identity bundle (echo 0x%02x) but this client pinned trusted fingerprints the presentation must be checked against", reply.SuiteFlagsEcho)
	}

	// The identity the client binds is the presented bundle in presented mode
	// and its own pin in omitted mode. A pinned client verifies with the FULL
	// bundle, never with the fingerprint — the fingerprint is a label (contract
	// §2). The presented bundle is the one intake an on-path attacker controls
	// outright, so it is compared to the pin and then validated as key material
	// before anything is verified against it. A full-bundle pin set matches if
	// the presented bundle equals ANY entry (the rotation case: a presented
	// identity is valid when it equals any valid pinned entry). A fingerprint
	// pin set matches when the presented bundle's fingerprint equals ANY
	// listed fingerprint — the fingerprint confirms WHICH identity presented
	// itself, and the presented bundle remains the verification key. An element
	// pin checks the presented bundle's Ed25519 half — the key a pre-v4
	// fingerprint pin named — and binds the full presented bundle for
	// verification either way.
	var identityBundle []byte
	if fullPin {
		// Omitted mode only exists when exactly one bundle pin was held (bit 7
		// was asserted), so this index is safe.
		identityBundle = cfg.ServerBundlePins[0]
	}
	if presented {
		if fullPin && !pinSetMatches(cfg.ServerBundlePins, reply.ServerBundle) {
			return nil, proofErrorf("auth: server identity mismatch: pinned %s, presented %s",
				IdentityFingerprint(cfg.ServerBundlePins[0]), IdentityFingerprint(reply.ServerBundle))
		}
		if fingerprintPin && !fingerprintSetMatches(cfg.TrustedFingerprintPins, reply.ServerBundle) {
			return nil, proofErrorf("auth: server identity mismatch: pinned %s, presented %s",
				cfg.TrustedFingerprintPins[0], IdentityFingerprint(reply.ServerBundle))
		}
		if elementPin && !bytes.Equal(reply.ServerBundle[mlDSAPubKeySize:], cfg.ServerPublicKey) {
			// The element family, named in the wording and in both values: the
			// mismatch line reports the ELEMENT fingerprints (SHA-384 of the
			// 32-byte halves, contract §2), never the bundle fingerprints that
			// keygen and the startup line print — an operator comparing this
			// line against a startup fingerprint is comparing the wrong family,
			// which is why the wording says "element".
			return nil, proofErrorf("auth: server identity element mismatch: pinned %s, presented %s",
				IdentityFingerprint(cfg.ServerPublicKey), IdentityFingerprint(reply.ServerBundle[mlDSAPubKeySize:]))
		}
		identityBundle = reply.ServerBundle
	}
	mlPub, edPub, err := parseV4BundleKeys(identityBundle)
	if err != nil {
		return nil, proofErrorf("auth: server identity bundle rejected: %v", err)
	}

	// Step 3: encapsulate to the server's ephemeral key. The deferred sweep
	// owns the secret on every path below, exactly as the v3 client does;
	// deriveSeedWithInfo consumes it on the way to a session.
	ek, err := mlkem.NewEncapsulationKey1024(reply.KemPublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: parse server public key: %v", ErrKey, err)
	}
	sharedSecret, kemCiphertext := ek.Encapsulate()
	defer zeroizeKey(sharedSecret)
	if len(sharedSecret) != seedSize {
		return nil, fmt.Errorf("%w: shared secret must be %d bytes", ErrKey, seedSize)
	}
	if len(kemCiphertext) != kemCiphertextSize {
		return nil, fmt.Errorf("%w: ciphertext must be %d bytes", ErrKey, kemCiphertextSize)
	}
	observeSharedSecret(sharedSecret)

	// Step 4: sign the transcript with BOTH identity keys. The message is the
	// client-tagged contract §4 string over the same T both peers build; the
	// binding is the full bundle when presented, SHA-384 of the pin when
	// omitted.
	identity, err := deriveV4Identity(cfg.PrivateKeySeed)
	if err != nil {
		return nil, err
	}
	defer zeroizeKey(identity.ed25519)
	// Suite 0x02 adds the X25519 hedge (contract §1/§4): an ephemeral
	// generated now — after flight 2, so the server's public value is known —
	// whose shared secret joins the session seed and whose two public values
	// join the transcript. The derived shared secret is erased exactly as the
	// KEM shared secret is; the ecdh scalar itself is beyond the zeroization
	// API's reach (crypto/ecdh exposes no Zero), the same posture the rekey
	// path already holds. Suite 0x01 has no x25519
	// member at all; the transcript builder enforces that pairing.
	var (
		xPriv   *ecdh.PrivateKey
		xSS     []byte
		xPubCli []byte
	)
	if suiteFlags&suiteIDMask == suiteIDHybrid {
		xPriv, err = newV4X25519Ephemeral()
		if err != nil {
			return nil, err
		}
		xSS, err = v4X25519SharedSecret(xPriv, reply.XServerPublicKey)
		if err != nil {
			return nil, err
		}
		defer zeroizeKey(xSS)
		xPubCli = xPriv.PublicKey().Bytes()
	}
	// The transcript's qkd_key_id member rides exactly when the ECHO carries
	// the demand bit (contract §4): the client keys the member on what it
	// RECEIVED, not on what it declared, so a flipped echo bit changes T and
	// both signatures catch it — there is no parallel echo check beside the
	// signature. A server that accepted the demand echoes the bit exactly
	// (admission refuses rather than clears), so in an honest exchange the
	// echo equals the declared flags and the member rides as minted.
	transcriptQKDKeyID := qkdKeyID
	if reply.SuiteFlagsEcho&suiteFlagQKDRequest == 0 {
		transcriptQKDKeyID = nil
	}
	transcript, err := v4TranscriptMessage(suiteFlags, reply.SuiteFlagsEcho, modeByte, cfg.ClientID, reply.Challenge, reply.KemPublicKey, kemCiphertext, reply.XServerPublicKey, xPubCli, transcriptQKDKeyID, v4IdentityBinding(identityBundle, presented))
	if err != nil {
		return nil, err
	}
	clientSig, err := identity.signPair(v4SignedMessage(authInfoV4Client, transcript))
	zeroizeKey(identity.ed25519)
	if err != nil {
		return nil, err
	}

	// Step 5: send ciphertext and signature flight as one flight. Flight 3
	// carries no suite byte of its own, so the caller supplies the declared
	// flags that decide whether the x25519 public field and the qkd key id
	// field are present (contract §3, §3.6); the codec refuses a
	// width/policy mismatch rather than guessing.
	flight3, err := encodeV4ClientReply(v4ClientReply{KemCiphertext: kemCiphertext, XClientPublicKey: xPubCli, QKDKeyID: qkdKeyID, ClientSig: clientSig}, suiteFlags)
	if err != nil {
		return nil, fmt.Errorf("auth: encode v4 client reply: %w", err)
	}
	if err := writeAll(rw, flight3); err != nil {
		return nil, fmt.Errorf("auth: write v4 client reply: %w", err)
	}

	// Step 6: read and verify the server's flight-4 signature before any
	// session state exists. ‡ ties the bundle's presence to step 2: it travels
	// twice or not at all, so the repeated bundle must equal the flight-2 one.
	finalLen := sigPairSize
	if presented {
		finalLen += bundleSize
	}
	buffer := make([]byte, finalLen)
	n, err := io.ReadFull(rw, buffer)
	switch {
	case err == nil:
	case n == 0:
		// Zero proof bytes arrived before the stream ended (clean EOF, or a
		// closed pipe — the shape a rejection takes on net.Pipe and in the
		// tunnel's teardown): the server refused without writing a proof.
		return nil, proofErrorfWith([]error{ErrProofRefused}, "auth: server closed before identity proof")
	default:
		return nil, proofErrorfWith([]error{ErrProofTruncated}, "auth: server identity proof truncated (got %d of %d bytes)", n, finalLen)
	}
	final, err := parseV4ServerFinal(buffer, presented)
	if err != nil {
		return nil, err
	}
	if presented && !bytes.Equal(final.ServerBundle, reply.ServerBundle) {
		return nil, proofErrorf("auth: server bundle repeated in flight 4 differs from the flight 2 presentation")
	}

	// Both signatures are load-bearing (contract §2): a session in
	// which either scheme fails is refused, and the refusal names WHICH scheme
	// failed.
	serverMLOK, serverEdOK, err := verifyV4SignaturePair(mlPub, edPub, v4SignedMessage(authInfoV4Server, transcript), final.ServerSig)
	if err != nil {
		return nil, proofErrorf("auth: v4 server signature pair: %v", err)
	}
	if !serverMLOK {
		return nil, proofErrorf("auth: server identity signature invalid (ML-DSA-87)")
	}
	if !serverEdOK {
		return nil, proofErrorf("auth: server identity signature invalid (Ed25519)")
	}

	// Step 7: derive the session seed under the v4 label, so a shared secret
	// never yields the same seed under v2, v3, or v4 (contract §5). The
	// declared flags decide whether the x25519 secret joins the input: it
	// does for suite 0x02, and the derivation refuses any other pairing. The
	// QKD key rides LAST and only when the server's echo carries the QKD
	// demand bit: the client keys its contribution on what it RECEIVED, the
	// same rule the transcript member above follows, so a server that refused
	// the demand leaves this client deriving plain.
	qkdKey := cfg.QKDKey
	if reply.SuiteFlagsEcho&suiteFlagQKDRequest == 0 {
		qkdKey = nil
	}
	seed, err := deriveV4SessionSeed(suiteFlags, sharedSecret, xSS, qkdKey)
	if err != nil {
		return nil, err
	}

	return &Session{
		ClientID:                  cfg.ClientID,
		Seed:                      seed,
		Method:                    methodLabel(reply.SuiteFlagsEcho),
		ServerKeyFingerprint:      fingerprint(reply.KemPublicKey),
		Mode:                      mode,
		ServerIdentityFingerprint: IdentityFingerprint(identityBundle),
		ServerIdentityVerified:    fullPin || elementPin || fingerprintPin,
		ClientIdentityFingerprint: IdentityFingerprint(identity.bundle),
		X25519Ephemeral:           ephemeralLabel(xPubCli),
		Suite:                     suiteLabel(reply.SuiteFlagsEcho),
		SigAlg:                    ringV2Suite,
		// The client knows its own pin possession exactly: any pin kind counts.
		Pinned:  fullPin || elementPin || fingerprintPin,
		Version: 4,
	}, nil
}

// suiteLabel renders an observed suite-flags byte's suite identifier the way
// status and logs report it ("0x01"). Only the low nibble is the suite; the
// flags above it are not part of the identifier.
func suiteLabel(suiteFlags byte) string {
	return fmt.Sprintf("0x%02x", suiteFlags&suiteIDMask)
}

// methodLabel names the key-establishment method the negotiated suite ran:
// suite 0x01 is the ML-KEM-1024 exchange alone; suite 0x02 is ML-KEM-1024
// with the X25519 hedge, whose shared secret also joined the session seed,
// so the label names both inputs (contract §1, §5).
func methodLabel(suiteFlags byte) string {
	if suiteFlags&suiteIDMask == suiteIDHybrid {
		return methodMLKEM1024X25519
	}
	return methodMLKEM1024
}

// ephemeralLabel fingerprints the local X25519 public value this peer
// contributed to the signed transcript (contract §4). Suite 0x01 carries no
// X25519 member, so its local value is nil and the label is empty — absence,
// never a fingerprint of nothing.
func ephemeralLabel(localPublic []byte) string {
	if len(localPublic) == 0 {
		return ""
	}
	return fingerprint(localPublic)
}

// pinSetMatches reports whether the presented bundle equals ANY pinned bundle
// — a presented identity is valid when it equals any valid pinned entry.
func pinSetMatches(pins [][]byte, presented []byte) bool {
	for _, pin := range pins {
		if bytes.Equal(pin, presented) {
			return true
		}
	}
	return false
}

// fingerprintSetMatches reports whether the presented bundle's identity
// fingerprint equals ANY listed fingerprint. The fingerprint labels; the
// presented bundle remains the verification key.
func fingerprintSetMatches(fingerprints []string, presented []byte) bool {
	got := IdentityFingerprint(presented)
	for _, fp := range fingerprints {
		if fp == got {
			return true
		}
	}
	return false
}

// serverEstablishV4 performs the v4 server half for the admitted suite —
// 0x01, or 0x02 when the build supports it and operator policy admits it. The
// caller (ServerEstablish) has already validated the config, consumed the
// version byte, and applied the deadline; rw starts at the hello's second byte.
// The caller's context bounds the exchange, including a QKD fetch
// (cfg.QKDFetch) that runs after the client signature verifies.
func serverEstablishV4(ctx context.Context, rw io.ReadWriter, cfg ServerConfig, suiteFlags byte) (*Session, error) {
	// The suite field, not the version byte, is what a suite refusal names.
	// Validate it before reading the rest of the hello or doing any key work:
	// a fips140-only build asked for suite 0x02 writes the contract §8
	// refusal record on the stream first, then the caller closes (contract §1,
	// §8). The audience here is a v4 peer — it announced version byte 0x04 and
	// this server read its hello's second byte — so the record is the framed
	// one (marker, length, reason), not the bare cleartext a pre-v4 peer gets.
	if err := validateV4SuiteFlags(suiteFlags); err != nil {
		var suiteFIPS *ErrSuiteFIPS
		if errors.As(err, &suiteFIPS) {
			writeRefusalRecord(rw, suiteFIPS.WireReason())
		}
		return nil, err
	}

	// Operator policy runs after build capability (contract §1): a suite this
	// build COULD run is still refused when it is outside the configured
	// allowlist or below the minimum-security floor. The refusal rides the
	// same contract §8 record path as the fips-mode refusal — same slot, same
	// framing — so the v4 client reads it, classifies it as a suite refusal,
	// and an understood refusal charges zero reconnect attempts (contract §8).
	if err := serverAdmitSuite(cfg, suiteFlags&suiteIDMask); err != nil {
		var notAllowed *ErrSuiteNotAllowed
		if errors.As(err, &notAllowed) {
			writeRefusalRecord(rw, notAllowed.WireReason())
		}
		return nil, err
	}

	// The QKD demand is refused by name against a server that does not serve
	// QKD (contract §1/§3.6): the demand is refused, never cleared and carried
	// on, and the refusal rides the same contract §8 record path — the v4
	// client reads it as an understood refusal, charging zero reconnect
	// attempts. This runs before any hello byte is read: the decision rides
	// the header's suite-flag byte alone.
	if err := serverAdmitQKD(cfg, suiteFlags); err != nil {
		var notServed *ErrQKDNotServed
		if errors.As(err, &notServed) {
			writeRefusalRecord(rw, notServed.WireReason())
		}
		return nil, err
	}

	// Step 1: assemble the hello starting from the suite-flag byte the
	// version dispatch already consumed, then read the ID length, the ID, and
	// the mode. The suite field, not the version byte, is what a refusal
	// names: suite 0x02, the reserved bit, the chaining demand, and the QKD
	// demand are refused by validateV4SuiteFlags before any key material is
	// generated (contract §1).
	flight1 := append([]byte{versionV4}, suiteFlags)
	var idLenByte [1]byte
	if _, err := io.ReadFull(rw, idLenByte[:]); err != nil {
		return nil, fmt.Errorf("auth: read v4 client ID length: %w", err)
	}
	idLen := idLenByte[0]
	flight1 = append(flight1, idLen)
	// The ID length bound is checked before the ID bytes are read, so a
	// hostile length byte cannot make the server park on a long read; the
	// codec re-checks it on the assembled buffer.
	if int(idLen) < minClientIDLen || int(idLen) > maxClientIDLen {
		return nil, fmt.Errorf("%w: client ID length %d, want 1..64", ErrProtocol, idLen)
	}
	clientID := make([]byte, idLen)
	if _, err := io.ReadFull(rw, clientID); err != nil {
		return nil, fmt.Errorf("auth: read client ID: %w", err)
	}
	var modeByte [1]byte
	if _, err := io.ReadFull(rw, modeByte[:]); err != nil {
		return nil, fmt.Errorf("auth: read mode: %w", err)
	}
	flight1 = append(flight1, clientID...)
	flight1 = append(flight1, modeByte[0])
	hello, err := parseV4Hello(flight1)
	if err != nil {
		return nil, err
	}

	// The server's identity is the contract §2 split of its master seed: both
	// keys sign, and their public halves form the bundle the client binds.
	identity, err := deriveV4Identity(cfg.ServerPrivateKeySeed)
	if err != nil {
		return nil, err
	}
	defer zeroizeKey(identity.ed25519)
	observeServerIdentityKey(identity.ed25519)

	// Step 2: presentation (contract §3 †). The bundle travels exactly when
	// the client did not assert a pin; the echo keeps bit 7 as the hello
	// carried it (bit 5 was refused by admission, and bits 4 and 6 ride back
	// exactly as demanded when this server serves them — a demanded bit is
	// echoed, never cleared, because a client treats a silent clear as a
	// protocol death; clearing bit 7 here would refuse an omission the build
	// has no reason to refuse).
	presented := hello.SuiteFlags&suiteFlagPresentationRequest == 0
	echo := hello.SuiteFlags

	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("%w: generate ephemeral key: %v", ErrKey, err)
	}
	kemPublicKey := dk.EncapsulationKey().Bytes()
	if len(kemPublicKey) != kemPublicKeySize {
		return nil, fmt.Errorf("%w: server public key must be %d bytes", ErrKey, kemPublicKeySize)
	}
	challenge := make([]byte, challengeSize)
	if _, err := rand.Read(challenge); err != nil {
		return nil, fmt.Errorf("%w: generate challenge: %v", ErrKey, err)
	}
	var replyBundle []byte
	if presented {
		replyBundle = identity.bundle
	}
	// Suite 0x02 adds the X25519 hedge: the server's ephemeral public value
	// rides flight 2 and the shared secret joins the session seed (contract
	// §1/§4/§5). The derived shared secret is erased exactly as the ML-KEM
	// secret is; the ecdh scalar is beyond the zeroization API's reach, the
	// same posture the rekey path holds. Suite 0x01 has no x25519 member at all.
	var (
		xPriv   *ecdh.PrivateKey
		xPubSrv []byte
		xSS     []byte
	)
	if suiteFlags&suiteIDMask == suiteIDHybrid {
		xPriv, err = newV4X25519Ephemeral()
		if err != nil {
			return nil, err
		}
		xPubSrv = xPriv.PublicKey().Bytes()
	}
	flight2, err := encodeV4ServerReply(v4ServerReply{SuiteFlagsEcho: echo, KemPublicKey: kemPublicKey, XServerPublicKey: xPubSrv, Challenge: challenge, ServerBundle: replyBundle})
	if err != nil {
		return nil, fmt.Errorf("auth: encode v4 server reply: %w", err)
	}
	if err := writeAll(rw, flight2); err != nil {
		return nil, fmt.Errorf("auth: write v4 server reply: %w", err)
	}

	// Step 3: read the client's signature flight WHOLE before any ring lookup
	// or algorithm validation. An early ring check would tell an
	// unauthenticated peer which client IDs exist; reading first makes an
	// unknown ID and a bad signature indistinguishable on the wire — one
	// sentinel, zero flight-4 bytes either way (contract §8; v3 precedent).
	buffer := make([]byte, v4Flight3Width(suiteFlags))
	if _, err := io.ReadFull(rw, buffer); err != nil {
		return nil, fmt.Errorf("auth: read v4 client reply: %w", err)
	}
	clientReply, err := parseV4ClientReply(buffer, suiteFlags)
	if err != nil {
		return nil, err
	}

	// Membership: the v2-schema ring carries each client's full bundle. A miss
	// and a failed verification share the ErrIdentity sentinel and the same
	// close shape. The stored bundle's keys are parsed and validated here —
	// after the flight read — so no unauthenticated byte can make the server
	// do key work.
	clientBundle, ok := cfg.KeyRingV2.Bundle(string(hello.ClientID))
	if !ok {
		return nil, fmt.Errorf("%w: unknown client ID %q", ErrIdentity, string(hello.ClientID))
	}
	clientMLPub, clientEdPub, err := parseV4BundleKeys(clientBundle)
	if err != nil {
		return nil, fmt.Errorf("%w: stored client identity bundle: %v", ErrIdentity, err)
	}

	// Step 4: verify BOTH signatures over the client-tagged transcript. The
	// binding is this server's own bundle or its digest, exactly as the client
	// built it (contract §4). Each scheme's verdict is checked independently:
	// discarding one would pass a session where that signature is broken
	// (contract §2), and the refusal names WHICH scheme failed.
	serverBinding := v4IdentityBinding(identity.bundle, presented)
	transcript, err := v4TranscriptMessage(hello.SuiteFlags, echo, wireMode(hello.Mode), string(hello.ClientID), challenge, kemPublicKey, clientReply.KemCiphertext, xPubSrv, clientReply.XClientPublicKey, clientReply.QKDKeyID, serverBinding)
	if err != nil {
		return nil, err
	}
	clientMLOK, clientEdOK, err := verifyV4SignaturePair(clientMLPub, clientEdPub, v4SignedMessage(authInfoV4Client, transcript), clientReply.ClientSig)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIdentity, err)
	}
	switch {
	case !clientMLOK && !clientEdOK:
		return nil, fmt.Errorf("%w: client signature verification failed (ML-DSA-87, Ed25519)", ErrIdentity)
	case !clientMLOK:
		return nil, fmt.Errorf("%w: client signature verification failed (ML-DSA-87)", ErrIdentity)
	case !clientEdOK:
		return nil, fmt.Errorf("%w: client signature verification failed (Ed25519)", ErrIdentity)
	}

	// Step 4-QKD: fetch the demanded key material AFTER both client
	// signatures verify and BEFORE the server's flight 4 is written
	// (owner's ruling of 2026-12-09). Fetch-after-verification is the
	// security property of the one-key model: a client that can forge a key
	// ID but not a signature must not be able to make this server spend key
	// management entity requests, so a corrupt signature costs zero fetches
	// and the fetch itself runs only here. A fetch failure refuses the
	// session with the named contract §8 record and no flight 4 — never a
	// silent downgrade, because the client holds the same material and a
	// divergent derivation would fail the tunnel handshake anyway. With no
	// fetch hook configured, an echoed demand still negotiates without
	// fetched material (the negotiation grammar alone).
	var qkdMaterial []byte
	if echo&suiteFlagQKDRequest != 0 && cfg.QKDFetch != nil {
		qkdMaterial, err = cfg.QKDFetch(ctx, string(clientReply.QKDKeyID))
		if err != nil {
			refusal := &ErrQKDKeyFetch{KeyID: string(clientReply.QKDKeyID), Err: err}
			writeRefusalRecord(rw, refusal.WireReason())
			return nil, refusal
		}
		if len(qkdMaterial) != seedSize {
			refusal := &ErrQKDKeySize{Got: len(qkdMaterial)}
			writeRefusalRecord(rw, refusal.WireReason())
			return nil, refusal
		}
	}

	// Step 4a: prove the server's identity to the client: the signature pair
	// over the server-tagged transcript, then — per ‡ — the same bundle step 2
	// presented, written only after both client signatures verified.
	serverSig, err := identity.signPair(v4SignedMessage(authInfoV4Server, transcript))
	if err != nil {
		return nil, err
	}
	zeroizeKey(identity.ed25519)
	flight4, err := encodeV4ServerFinal(v4ServerFinal{ServerSig: serverSig, ServerBundle: replyBundle}, presented)
	if err != nil {
		return nil, fmt.Errorf("auth: encode v4 server final: %w", err)
	}
	if err := writeAll(rw, flight4); err != nil {
		return nil, fmt.Errorf("auth: write v4 server final: %w", err)
	}

	// Step 4b: enforce the server plane, checked after verification so an
	// unknown key cannot probe it (the v3 ordering).
	plane := cfg.Plane
	if plane == "" {
		plane = "stdio"
	}
	if plane != hello.Mode {
		return nil, fmt.Errorf("%w: server plane %q, client mode %q", ErrProtocol, plane, hello.Mode)
	}

	// Step 5: decapsulate and derive the seed under the v4 label. The length
	// checks and the x25519 guard below can all leave before the derivation,
	// so the deferred sweep owns the secret on every path, exactly as the
	// client side owns its encapsulated secret: the derivation is the secret's
	// last USE, not its last exit.
	sharedSecret, err := dk.Decapsulate(clientReply.KemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: decapsulate: %v", ErrKey, err)
	}
	defer zeroizeKey(sharedSecret)
	if len(sharedSecret) != seedSize {
		return nil, fmt.Errorf("%w: shared secret must be %d bytes", ErrKey, seedSize)
	}
	observeSharedSecret(sharedSecret)
	// The suite decides whether the x25519 secret joins the session seed;
	// the derivation refuses any other pairing (contract §5).
	if xPubSrv != nil {
		xSS, err = v4X25519SharedSecret(xPriv, clientReply.XClientPublicKey)
		if err != nil {
			return nil, err
		}
		defer zeroizeKey(xSS)
	}
	// The fetched QKD material rides LAST under the QKD label when it was
	// fetched after signature verification above.
	seed, err := deriveV4SessionSeed(hello.SuiteFlags, sharedSecret, xSS, qkdMaterial)
	if err != nil {
		return nil, err
	}

	return &Session{
		ClientID:             string(hello.ClientID),
		Seed:                 seed,
		Method:               methodLabel(hello.SuiteFlags),
		ServerKeyFingerprint: fingerprint(kemPublicKey),
		Mode:                 hello.Mode,
		Version:              4,
		// The server has no pin to compare against; it reports its own
		// bundle's fingerprint for logging. Verification is a client-side
		// notion only.
		ServerIdentityFingerprint: IdentityFingerprint(identity.bundle),
		ServerIdentityVerified:    false,
		// The client identity is the stored ring bundle's fingerprint: the
		// label naming WHO connected, distinct from the server identity
		// fingerprint above (WHICH server the client bonded to).
		ClientIdentityFingerprint: IdentityFingerprint(clientBundle),
		X25519Ephemeral:           ephemeralLabel(xPubSrv),
		Suite:                     suiteLabel(hello.SuiteFlags),
		SigAlg:                    ringV2Suite,
		// Server-side disclosure is what the daemon can actually observe: the
		// client asserted the presentation-omission bit, so it holds a
		// full-bundle pin. A client pinning only an element or a fingerprint
		// cannot be observed as pinned here — its bundle still travels.
		Pinned: hello.SuiteFlags&suiteFlagPresentationRequest != 0,
	}, nil
}
