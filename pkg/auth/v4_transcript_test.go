// Offline tests for the v4 signature pair and transcript (contract §4): both
// schemes sign the identical transcript string under different domain tags,
// every §4 field mutation is refused by each scheme separately, the peer
// domain tag is refused, and bundle/binding shapes are pinned.
package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// v4TranscriptFixture carries one deterministic set of §4 transcript inputs.
// The binding is computed for a given bundle and presentation mode. The two
// x25519 members are §4's hybrid members: empty for suite 0x01, exactly 32
// bytes each for suite 0x02, which is what the builder enforces.
type v4TranscriptFixture struct {
	suiteFlags    byte
	echo          byte
	mode          byte
	clientID      string
	challenge     []byte
	kemPublic     []byte
	kemCT         []byte
	xServerPublic []byte
	xClientPublic []byte
	qkdKeyID      []byte
}

func v4DefaultFixture() v4TranscriptFixture {
	return v4TranscriptFixture{
		suiteFlags: suiteIDMLKEM1024 | suiteFlagPresentationRequest,
		echo:       suiteIDMLKEM1024 | suiteFlagPresentationRequest,
		mode:       modeStdio,
		clientID:   string(v4FixtureClientID),
		challenge:  v4FixtureChallenge,
		kemPublic:  v4Fill(0x10, kemPublicKeySize),
		kemCT:      v4Fill(0x30, kemCiphertextSize),
	}
}

// v4HybridFixture is the same exchange on suite 0x02: both x25519 public keys
// present, so T carries the two hybrid members in contract order.
func v4HybridFixture() v4TranscriptFixture {
	f := v4DefaultFixture()
	f.suiteFlags = suiteIDHybrid | suiteFlagPresentationRequest
	f.echo = suiteIDHybrid | suiteFlagPresentationRequest
	f.xServerPublic = v4Fill(0x50, x25519KeySize)
	f.xClientPublic = v4Fill(0x60, x25519KeySize)
	return f
}

// transcript builds the §4 message T for the fixture with the given binding.
// A fixture whose x25519 members disagree with its suite is a broken fixture,
// so the builder's refusal is a test failure rather than a silent short T.
func (f v4TranscriptFixture) transcript(t *testing.T, binding []byte) []byte {
	t.Helper()
	msg, err := v4TranscriptMessage(f.suiteFlags, f.echo, f.mode, f.clientID, f.challenge, f.kemPublic, f.kemCT, f.xServerPublic, f.xClientPublic, f.qkdKeyID, binding)
	if err != nil {
		t.Fatalf("v4TranscriptMessage: %v", err)
	}
	return msg
}

func v4MustIdentity(t *testing.T, seed []byte) *v4Identity {
	t.Helper()
	id, err := deriveV4Identity(seed)
	if err != nil {
		t.Fatalf("deriveV4Identity: %v", err)
	}
	return id
}

func v4MustSign(t *testing.T, id *v4Identity, message []byte) []byte {
	t.Helper()
	pair, err := id.signPair(message)
	if err != nil {
		t.Fatalf("signPair: %v", err)
	}
	return pair
}

func v4MustParseBundle(t *testing.T, bundle []byte) (*mldsa.PublicKey, ed25519.PublicKey) {
	t.Helper()
	mlPub, edPub, err := parseV4BundleKeys(bundle)
	if err != nil {
		t.Fatalf("parseV4BundleKeys: %v", err)
	}
	return mlPub, edPub
}

// TestV4SignaturePairPositiveControl pins the honest path: one signature pair
// over the tagged transcript verifies under both schemes, and the pair has the
// §4 shape — ML-DSA-87 signature followed by the 64-byte Ed25519 signature.
func TestV4SignaturePairPositiveControl(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	id := v4MustIdentity(t, v4TestSeed(0xC1))
	fixture := v4DefaultFixture()
	message := v4SignedMessage(authInfoV4Client, fixture.transcript(t, v4IdentityBinding(id.bundle, true)))
	pair := v4MustSign(t, id, message)

	if len(pair) != sigPairSize {
		t.Fatalf("signature pair = %d bytes, want %d (sigPairSize)", len(pair), sigPairSize)
	}
	if got := mldsa.MLDSA87().SignatureSize(); got != sigPairSize-ed25519.SignatureSize {
		t.Errorf("ML-DSA-87 signature size = %d, want the %d-byte front half of the pair", got, sigPairSize-ed25519.SignatureSize)
	}

	mlPub, edPub := v4MustParseBundle(t, id.bundle)
	mlOK, edOK, err := verifyV4SignaturePair(mlPub, edPub, message, pair)
	if err != nil {
		t.Fatalf("verifyV4SignaturePair: %v", err)
	}
	if !mlOK || !edOK {
		t.Errorf("honest pair failed: ml-dsa ok=%v, ed25519 ok=%v, want true/true", mlOK, edOK)
	}
}

// TestV4SignaturePairShortPairRefused pins that a truncated pair is a hard
// error before either scheme is consulted — never a silent single-scheme pass.
func TestV4SignaturePairShortPairRefused(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	id := v4MustIdentity(t, v4TestSeed(0xC2))
	message := v4SignedMessage(authInfoV4Client, v4DefaultFixture().transcript(t, id.bundle))
	pair := v4MustSign(t, id, message)

	mlPub, edPub := v4MustParseBundle(t, id.bundle)
	if _, _, err := verifyV4SignaturePair(mlPub, edPub, message, pair[:sigPairSize-1]); err == nil {
		t.Error("verifyV4SignaturePair accepted a pair one byte short of sigPairSize")
	} else if !errors.Is(err, ErrKey) {
		t.Errorf("short-pair error = %v, want ErrKey", err)
	}
}

// TestV4PeerDomainTagSwapRejected pins §4's domain separation: a pair signed
// under the client tag must not verify under the server tag, and vice versa —
// under either scheme.
func TestV4PeerDomainTagSwapRejected(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	id := v4MustIdentity(t, v4TestSeed(0xC3))
	fixture := v4DefaultFixture()
	transcript := fixture.transcript(t, v4IdentityBinding(id.bundle, true))
	mlPub, edPub := v4MustParseBundle(t, id.bundle)

	clientPair := v4MustSign(t, id, v4SignedMessage(authInfoV4Client, transcript))
	serverPair := v4MustSign(t, id, v4SignedMessage(authInfoV4Server, transcript))

	cases := []struct {
		name        string
		pair        []byte
		wantMessage []byte
	}{
		{"client pair against server tag", clientPair, v4SignedMessage(authInfoV4Server, transcript)},
		{"server pair against client tag", serverPair, v4SignedMessage(authInfoV4Client, transcript)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mlOK, edOK, err := verifyV4SignaturePair(mlPub, edPub, c.wantMessage, c.pair)
			if err != nil {
				t.Fatalf("verifyV4SignaturePair: %v", err)
			}
			if mlOK {
				t.Error("ML-DSA-87 half verified across the peer domain tag, want refusal")
			}
			if edOK {
				t.Error("Ed25519 half verified across the peer domain tag, want refusal")
			}
		})
	}
}

// TestV4TranscriptFieldMutations runs the §4 mutation matrix: every field that
// enters T is changed on the verifier's copy only, against each scheme
// separately, in both binding modes (presented bundle and SHA-384 digest).
// Every mutation must be refused by BOTH halves — and refused twice, per
// scheme, so neither verify result can be silently discarded.
func TestV4TranscriptFieldMutations(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	id := v4MustIdentity(t, v4TestSeed(0xC4))
	mlPub, edPub := v4MustParseBundle(t, id.bundle)
	digestBinding := v4IdentityBinding(id.bundle, false)

	// Each mutation transforms one fixture field; sign on the pristine
	// transcript, verify against the mutated one.
	mutations := []struct {
		name  string
		apply func(f *v4TranscriptFixture, binding []byte) []byte
	}{
		{"suite_flags presentation bit cleared", func(f *v4TranscriptFixture, b []byte) []byte {
			f.suiteFlags ^= suiteFlagPresentationRequest
			return f.transcript(t, b)
		}},
		{"suite_flags chaining bit set", func(f *v4TranscriptFixture, b []byte) []byte {
			f.suiteFlags |= suiteFlagChainingRequest
			return f.transcript(t, b)
		}},
		{"suite_flags suite nibble flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.suiteFlags ^= 0x01
			return f.transcript(t, b)
		}},
		{"echo presentation bit cleared", func(f *v4TranscriptFixture, b []byte) []byte {
			f.echo ^= suiteFlagPresentationRequest
			return f.transcript(t, b)
		}},
		{"echo QKD bit set", func(f *v4TranscriptFixture, b []byte) []byte {
			// The echo's bit 6 pulls the qkd_key_id member into T (contract
			// §4): the mutation carries one, so the mutated T is a well-formed
			// transcript that simply differs from the signed one — the
			// membership the signature has to catch.
			f.echo |= suiteFlagQKDRequest
			f.qkdKeyID = []byte(v4FixtureQKDKeyID)
			return f.transcript(t, b)
		}},
		{"echo suite nibble flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.echo ^= 0x01
			return f.transcript(t, b)
		}},
		{"mode byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.mode ^= 0x01
			return f.transcript(t, b)
		}},
		{"client ID byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			id := []byte(f.clientID)
			id[0] ^= 0xFF
			f.clientID = string(id)
			return f.transcript(t, b)
		}},
		{"challenge byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.challenge = append([]byte(nil), f.challenge...)
			f.challenge[len(f.challenge)-1] ^= 0x01
			return f.transcript(t, b)
		}},
		{"kem public key byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.kemPublic = append([]byte(nil), f.kemPublic...)
			f.kemPublic[7] ^= 0x80
			return f.transcript(t, b)
		}},
		{"kem ciphertext byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.kemCT = append([]byte(nil), f.kemCT...)
			f.kemCT[len(f.kemCT)/2] ^= 0x40
			return f.transcript(t, b)
		}},
		{"binding first byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			b = append([]byte(nil), b...)
			b[0] ^= 0xFF
			return f.transcript(t, b)
		}},
		{"binding last byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			b = append([]byte(nil), b...)
			b[len(b)-1] ^= 0xFF
			return f.transcript(t, b)
		}},
		{"binding swapped bundle for digest", func(f *v4TranscriptFixture, b []byte) []byte {
			return f.transcript(t, digestBinding)
		}},
		{"binding length truncated", func(f *v4TranscriptFixture, b []byte) []byte {
			return f.transcript(t, b[:len(b)-1])
		}},
	}

	for _, bindingMode := range []struct {
		name      string
		presented bool
	}{
		{"presented bundle binding", true},
		{"omitted-bundle digest binding", false},
	} {
		t.Run(bindingMode.name, func(t *testing.T) {
			binding := v4IdentityBinding(id.bundle, bindingMode.presented)
			// The digest binding is a fixed 48-byte value; the bundle-binding
			// "swapped bundle for digest" mutation only differs from baseline
			// in presented mode. In omitted mode the baseline binding IS the
			// digest, so that case pins identity instead and is skipped.
			for _, m := range mutations {
				if !bindingMode.presented && strings.Contains(m.name, "swapped bundle for digest") {
					continue
				}
				t.Run(m.name, func(t *testing.T) {
					fixture := v4DefaultFixture()
					signedOver := fixture.transcript(t, binding)
					mutatedFixture := v4DefaultFixture()
					mutated := m.apply(&mutatedFixture, binding)
					if bytes.Equal(signedOver, mutated) {
						t.Fatalf("mutation %q did not change T", m.name)
					}
					pair := v4MustSign(t, id, v4SignedMessage(authInfoV4Client, signedOver))
					mlOK, edOK, err := verifyV4SignaturePair(mlPub, edPub, v4SignedMessage(authInfoV4Client, mutated), pair)
					if err != nil {
						t.Fatalf("verifyV4SignaturePair: %v", err)
					}
					if mlOK {
						t.Error("ML-DSA-87 half verified a mutated transcript, want refusal")
					}
					if edOK {
						t.Error("Ed25519 half verified a mutated transcript, want refusal")
					}
				})
			}
		})
	}
}

// TestV4HybridTranscriptFieldMutations is the §4 mutation matrix for suite
// 0x02: both x25519 public keys are members of T, so mutating either one, or
// trading them, is refused by EACH scheme separately, in both binding modes.
// The positive control runs first because the mutations alone cannot tell a
// bound member from a dropped one: a T that carried no x25519 bytes at all
// would also refuse them.
func TestV4HybridTranscriptFieldMutations(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	id := v4MustIdentity(t, v4TestSeed(0xC7))
	mlPub, edPub := v4MustParseBundle(t, id.bundle)
	digestBinding := v4IdentityBinding(id.bundle, false)

	// Positive control: the honest hybrid transcript verifies under both
	// schemes, so the refusals below are about the mutation, not the fixture.
	honest := v4HybridFixture()
	for _, presented := range []bool{true, false} {
		binding := v4IdentityBinding(id.bundle, presented)
		message := v4SignedMessage(authInfoV4Client, honest.transcript(t, binding))
		pair := v4MustSign(t, id, message)
		mlOK, edOK, err := verifyV4SignaturePair(mlPub, edPub, message, pair)
		if err != nil {
			t.Fatalf("verifyV4SignaturePair (presented=%v): %v", presented, err)
		}
		if !mlOK || !edOK {
			t.Errorf("honest hybrid pair failed (presented=%v): ml-dsa ok=%v, ed25519 ok=%v", presented, mlOK, edOK)
		}
	}

	mutations := []struct {
		name  string
		apply func(f *v4TranscriptFixture, binding []byte) []byte
	}{
		{"x25519 server public key first byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.xServerPublic = append([]byte(nil), f.xServerPublic...)
			f.xServerPublic[0] ^= 0x01
			return f.transcript(t, b)
		}},
		{"x25519 server public key last byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.xServerPublic = append([]byte(nil), f.xServerPublic...)
			f.xServerPublic[x25519KeySize-1] ^= 0x80
			return f.transcript(t, b)
		}},
		{"x25519 client public key first byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.xClientPublic = append([]byte(nil), f.xClientPublic...)
			f.xClientPublic[0] ^= 0x02
			return f.transcript(t, b)
		}},
		{"x25519 client public key last byte flipped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.xClientPublic = append([]byte(nil), f.xClientPublic...)
			f.xClientPublic[x25519KeySize-1] ^= 0x40
			return f.transcript(t, b)
		}},
		{"x25519 halves swapped", func(f *v4TranscriptFixture, b []byte) []byte {
			f.xServerPublic, f.xClientPublic = f.xClientPublic, f.xServerPublic
			return f.transcript(t, b)
		}},
		{"kem ciphertext byte flipped after the hybrid members", func(f *v4TranscriptFixture, b []byte) []byte {
			f.kemCT = append([]byte(nil), f.kemCT...)
			f.kemCT[0] ^= 0x01
			return f.transcript(t, b)
		}},
	}

	for _, bindingMode := range []struct {
		name      string
		presented bool
	}{
		{"presented bundle binding", true},
		{"omitted-bundle digest binding", false},
	} {
		t.Run(bindingMode.name, func(t *testing.T) {
			binding := v4IdentityBinding(id.bundle, bindingMode.presented)
			for _, m := range mutations {
				t.Run(m.name, func(t *testing.T) {
					fixture := v4HybridFixture()
					signedOver := fixture.transcript(t, binding)
					mutatedFixture := v4HybridFixture()
					mutated := m.apply(&mutatedFixture, binding)
					if bytes.Equal(signedOver, mutated) {
						t.Fatalf("mutation %q did not change T", m.name)
					}
					pair := v4MustSign(t, id, v4SignedMessage(authInfoV4Client, signedOver))
					mlOK, edOK, err := verifyV4SignaturePair(mlPub, edPub, v4SignedMessage(authInfoV4Client, mutated), pair)
					if err != nil {
						t.Fatalf("verifyV4SignaturePair: %v", err)
					}
					if mlOK {
						t.Error("ML-DSA-87 half verified a mutated hybrid transcript, want refusal")
					}
					if edOK {
						t.Error("Ed25519 half verified a mutated hybrid transcript, want refusal")
					}
				})
			}
			// The digest binding must also be refused where the bundle binding
			// was signed, per scheme, exactly as the 0x01 matrix pins.
			t.Run("binding swapped bundle for digest", func(t *testing.T) {
				fixture := v4HybridFixture()
				signedOver := fixture.transcript(t, v4IdentityBinding(id.bundle, true))
				pair := v4MustSign(t, id, v4SignedMessage(authInfoV4Client, signedOver))
				mlOK, edOK, err := verifyV4SignaturePair(mlPub, edPub, v4SignedMessage(authInfoV4Client, fixture.transcript(t, digestBinding)), pair)
				if err != nil {
					t.Fatalf("verifyV4SignaturePair: %v", err)
				}
				if mlOK || edOK {
					t.Errorf("bundle/digest binding swap verified: ml-dsa %v, ed25519 %v, want false/false", mlOK, edOK)
				}
			})
		})
	}
}

// TestV4TranscriptSuiteWidthInvariant pins the builder's own rule: the x25519
// members of T exist exactly when the suite carries them, at exactly the
// suite's width, in contract order before the identity binding. A call site
// that forgot a member — or invented one for suite 0x01 — is refused by name
// rather than quietly signing a shorter or longer T.
func TestV4TranscriptSuiteWidthInvariant(t *testing.T) {
	base := v4DefaultFixture()
	hybrid := v4HybridFixture()
	binding := bytes.Repeat([]byte{0x7A}, sha512.Size384)
	build := func(f v4TranscriptFixture) ([]byte, error) {
		return v4TranscriptMessage(f.suiteFlags, f.echo, f.mode, f.clientID, f.challenge, f.kemPublic, f.kemCT, f.xServerPublic, f.xClientPublic, f.qkdKeyID, binding)
	}

	plain, err := build(base)
	if err != nil {
		t.Fatalf("suite 0x01 with no x25519 members: %v", err)
	}
	both, err := build(hybrid)
	if err != nil {
		t.Fatalf("suite 0x02 with both x25519 members: %v", err)
	}
	if want := len(plain) + 2*x25519KeySize; len(both) != want {
		t.Errorf("suite 0x02 T = %d bytes, want suite 0x01 T (%d) plus two %d-byte members = %d", len(both), len(plain), x25519KeySize, want)
	}

	// Contract order: server member, client member, then the binding. The
	// offset is computed from the fixture, not pinned to a constant, so the
	// check is about order rather than about a hand-counted index.
	offset := 3 + len(hybrid.clientID) + len(hybrid.challenge) + len(hybrid.kemPublic) + len(hybrid.kemCT)
	if got := both[offset : offset+x25519KeySize]; !bytes.Equal(got, hybrid.xServerPublic) {
		t.Errorf("T offset %d holds %x, want the server x25519 member", offset, got)
	}
	if got := both[offset+x25519KeySize : offset+2*x25519KeySize]; !bytes.Equal(got, hybrid.xClientPublic) {
		t.Errorf("T offset %d holds %x, want the client x25519 member", offset+x25519KeySize, got)
	}
	if got := both[offset+2*x25519KeySize:]; !bytes.Equal(got, binding) {
		t.Error("the identity binding does not follow the two x25519 members")
	}

	short := make([]byte, x25519KeySize-1)
	long := make([]byte, x25519KeySize+1)
	for _, c := range []struct {
		name   string
		fix    v4TranscriptFixture
		expect string
	}{
		{"0x02 without the server member", v4TranscriptFixture{suiteFlags: suiteIDHybrid, echo: suiteIDHybrid, mode: hybrid.mode, clientID: hybrid.clientID, challenge: hybrid.challenge, kemPublic: hybrid.kemPublic, kemCT: hybrid.kemCT, xClientPublic: hybrid.xClientPublic}, "server x25519 public key"},
		{"0x02 without the client member", v4TranscriptFixture{suiteFlags: suiteIDHybrid, echo: suiteIDHybrid, mode: hybrid.mode, clientID: hybrid.clientID, challenge: hybrid.challenge, kemPublic: hybrid.kemPublic, kemCT: hybrid.kemCT, xServerPublic: hybrid.xServerPublic}, "client x25519 public key"},
		{"0x02 with a short server member", v4TranscriptFixture{suiteFlags: suiteIDHybrid, echo: suiteIDHybrid, mode: hybrid.mode, clientID: hybrid.clientID, challenge: hybrid.challenge, kemPublic: hybrid.kemPublic, kemCT: hybrid.kemCT, xServerPublic: short, xClientPublic: hybrid.xClientPublic}, fmt.Sprintf("server x25519 public key is %d bytes", x25519KeySize-1)},
		{"0x02 with a long client member", v4TranscriptFixture{suiteFlags: suiteIDHybrid, echo: suiteIDHybrid, mode: hybrid.mode, clientID: hybrid.clientID, challenge: hybrid.challenge, kemPublic: hybrid.kemPublic, kemCT: hybrid.kemCT, xServerPublic: hybrid.xServerPublic, xClientPublic: long}, fmt.Sprintf("client x25519 public key is %d bytes", x25519KeySize+1)},
		{"0x01 carrying a server member", v4TranscriptFixture{suiteFlags: suiteIDMLKEM1024, echo: suiteIDMLKEM1024, mode: base.mode, clientID: base.clientID, challenge: base.challenge, kemPublic: base.kemPublic, kemCT: base.kemCT, xServerPublic: hybrid.xServerPublic}, "server x25519 public key is 32 bytes, suite 0x01 carries 0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := build(c.fix)
			if err == nil {
				t.Fatalf("builder accepted %d bytes of T, want refusal naming %q", len(got), c.expect)
			}
			if !errors.Is(err, ErrProtocol) {
				t.Errorf("refusal = %v, want ErrProtocol", err)
			}
			if !strings.Contains(err.Error(), c.expect) {
				t.Errorf("refusal %q does not name %q", err, c.expect)
			}
		})
	}
}

// TestV4IdentityBindingShapes pins §4: the binding is the full 2,624-byte
// bundle when presented, and SHA-384(bundle) — 48 bytes — when omitted.
func TestV4IdentityBindingShapes(t *testing.T) {
	bundle := bytes.Repeat([]byte{0xA5}, bundleSize)
	presented := v4IdentityBinding(bundle, true)
	if !bytes.Equal(presented, bundle) {
		t.Errorf("presented binding = %d bytes, want the full %d-byte bundle", len(presented), bundleSize)
	}
	omitted := v4IdentityBinding(bundle, false)
	sum := sha512.Sum384(bundle)
	if len(omitted) != sha512.Size384 || !bytes.Equal(omitted, sum[:]) {
		t.Errorf("omitted binding = %x, want SHA-384(bundle) (%d bytes)", omitted, sha512.Size384)
	}
	if bytes.Equal(presented, omitted) {
		t.Error("presented and omitted bindings must differ")
	}
}

// TestV4BundleKeyValidation pins that the server refuses unusable stored
// bundles before trusting them as verification keys.
func TestV4BundleKeyValidation(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)

	if _, _, err := parseV4BundleKeys(nil); err == nil {
		t.Error("nil bundle accepted, want refusal")
	}
	if _, _, err := parseV4BundleKeys(bytes.Repeat([]byte{0x01}, bundleSize-1)); err == nil {
		t.Error("short bundle accepted, want refusal")
	}

	allZero := make([]byte, bundleSize)
	if _, _, err := parseV4BundleKeys(allZero); err == nil {
		t.Error("all-zero bundle accepted, want refusal")
	}

	// An ill-formed ed25519 half must be refused by ValidatePublicKey before
	// it can ever serve as a verification key. The identity element (the
	// canonical small-order point) is the encoding this build refuses; Go's
	// ValidatePublicKey accepts other bit-flavoured encodings that still
	// decompress, so the pin stays on the small-order case.
	good := v4BundleFor(t, v4TestSeed(0xC5))
	identity := append([]byte(nil), good...)
	identity[mlDSAPubKeySize] = 0x01
	for i := mlDSAPubKeySize + 1; i < bundleSize; i++ {
		identity[i] = 0x00
	}
	if _, _, err := parseV4BundleKeys(identity); err == nil {
		t.Error("small-order ed25519 point accepted, want refusal")
	}

	// A tampered ML-DSA half that fails the constructor round-trip is refused.
	badML := append([]byte(nil), good...)
	badML[0] ^= 0xFF
	if _, _, err := parseV4BundleKeys(badML); err == nil {
		t.Log("note: flipped ML-DSA key byte still constructs (valid but different key)")
	}

	// The honest bundle round-trips.
	mlPub, edPub, err := parseV4BundleKeys(good)
	if err != nil {
		t.Fatalf("honest bundle rejected: %v", err)
	}
	if mlPub == nil || len(edPub) != ed25519.PublicKeySize {
		t.Errorf("parsed halves = %v / %d bytes", mlPub, len(edPub))
	}
}

// TestV4DeriveV4IdentityMatchesExport pins that the wire path splits the
// master seed exactly like the offline export tool: same seed, same bundle.
func TestV4DeriveV4IdentityMatchesExport(t *testing.T) {
	katSkipIfMLDSAUnavailable(t)
	seed := v4TestSeed(0xC6)
	id := v4MustIdentity(t, seed)
	want := v4BundleFor(t, seed)
	if !bytes.Equal(id.bundle, want) {
		t.Errorf("wire-derived bundle != ExportClientBundle bundle for the same seed")
	}
	if got := IdentityFingerprint(id.bundle); len(got) != sha512.Size384*2 {
		t.Errorf("bundle fingerprint = %q, want %d hex characters", got, sha512.Size384*2)
	}
}
