package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"net"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/expand"
)

// fixedV3DataKeyInputs returns the fixed, reproducible inputs the v3
// data-key goldens pin: a 32-byte seed and two 32-byte handshake nonces built
// from disjoint low-byte ranges, so the salt order is visible in the
// concatenation itself (client range 0x10..0x2F, server range 0x90..0xAF).
// No rand, no time — the goldens are pure functions of these literals.
func fixedV3DataKeyInputs() (seed, clientNonce, serverNonce []byte) {
	seed = make([]byte, 32)
	clientNonce = make([]byte, nonceSize)
	serverNonce = make([]byte, nonceSize)
	for i := 0; i < 32; i++ {
		seed[i] = byte(i + 1)
	}
	for i := 0; i < nonceSize; i++ {
		clientNonce[i] = byte(0x10 + i)
		serverNonce[i] = byte(0x90 + i)
	}
	return seed, clientNonce, serverNonce
}

// TestV3DataKeyDerivationGoldens pins the exact v3 data-key derivation to
// literal hex (owner ruling 2026-12-06, closing paladin M-1):
//
//	root  = HKDF-Extract(salt = clientNonce || serverNonce, IKM = seed)
//	keys  = expand.ExpandWithInfo(root, "tunnel:aesgcm:c2s"/"s2c", 32)
//	pads  = expand keystreams rooted at root, info "tunnel:otp:c2s"/"s2c"
//
// The pins freeze the salt ORDER (client first), the salt-as-HMAC-key
// construction, the per-direction infos, and the SHA-256 choice together:
//
//   - Mutation: dropping the salt (root = extract with nil salt), swapping
//     the nonce order (server first), hashing seed under the raw seed instead
//     of the salted root, or bumping either direction info turns a pin red.
//   - Mutation: swapping the C2S/S2C infos turns their two pins red
//     simultaneously.
func TestV3DataKeyDerivationGoldens(t *testing.T) {
	seed, clientNonce, serverNonce := fixedV3DataKeyInputs()

	root, err := dataKeySeedV3(seed, clientNonce, serverNonce)
	if err != nil {
		t.Fatalf("dataKeySeedV3: %v", err)
	}
	kc2s, err := expand.ExpandWithInfo(root, []byte(aeadC2SInfo), aeadKeySize)
	if err != nil {
		t.Fatalf("expand c2s: %v", err)
	}
	ks2c, err := expand.ExpandWithInfo(root, []byte(aeadS2CInfo), aeadKeySize)
	if err != nil {
		t.Fatalf("expand s2c: %v", err)
	}
	pc2s, err := expand.ExpandWithInfo(root, []byte(otpC2SInfo), 32)
	if err != nil {
		t.Fatalf("otp c2s pad: %v", err)
	}
	ps2c, err := expand.ExpandWithInfo(root, []byte(otpS2CInfo), 32)
	if err != nil {
		t.Fatalf("otp s2c pad: %v", err)
	}

	cases := []struct {
		name string
		got  []byte
		want string
	}{
		{"root = HKDF-Extract(salt=clientNonce||serverNonce, seed)", root,
			"dd40f0b2c8998c2009e4ef3b90605eece5ca17396a2ae6988b8f85f37efef223"},
		{"aesgcm c2s key", kc2s,
			"8243c4585db3988003f201a0e1599b4b41be0b16399e78049205c6cc81653f09"},
		{"aesgcm s2c key", ks2c,
			"8cda3879cea8f7f9bc88df1acc91d00df990bd72bb32f13ea2a6054fdb0ae19e"},
		{"otp c2s pad prefix", pc2s,
			"143dbc95c7e28c7f0f617989d515215ca5472c49245e9a31148fb126b3285792"},
		{"otp s2c pad prefix", ps2c,
			"3fdc7587ebbb0cf838a6f71f2103f8e42c8a8f98cc42677c65f1e5fad4d449df"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hex.EncodeToString(tc.got); got != tc.want {
				t.Fatalf("%s hex = %s, want %s", tc.name, got, tc.want)
			}
		})
	}

	// The salted root must not equal the seed it salts: this is the domain
	// separation from every seed-only derivation (v2 data keys, the
	// handshake MAC key), so no v3 data key can ever collide with a v2 one
	// on the same seed.
	if hex.EncodeToString(root) == hex.EncodeToString(seed) {
		t.Fatal("v3 root equals the raw seed: no salt binding")
	}

	// Salt order is protocol: the reversed concatenation is a different key.
	swapped, err := dataKeySeedV3(seed, serverNonce, clientNonce)
	if err != nil {
		t.Fatalf("dataKeySeedV3 swapped: %v", err)
	}
	if hex.EncodeToString(swapped) == hex.EncodeToString(root) {
		t.Fatal("swapping the salt order did not change the root")
	}
}

// TestV3DataKeyConstructorsMatchGoldens ties the exported v3 constructors to
// the goldens above: the AEAD NewAESGCMV3 builds must open a frame sealed
// under the golden c2s key with the golden AAD discipline, and the pads
// NewOTPV3 builds must be the golden pads. A constructor that expands from
// anything other than the golden root turns its subtest red.
func TestV3DataKeyConstructorsMatchGoldens(t *testing.T) {
	seed, clientNonce, serverNonce := fixedV3DataKeyInputs()
	root, err := dataKeySeedV3(seed, clientNonce, serverNonce)
	if err != nil {
		t.Fatalf("dataKeySeedV3: %v", err)
	}
	kc2s, err := expand.ExpandWithInfo(root, []byte(aeadC2SInfo), aeadKeySize)
	if err != nil {
		t.Fatalf("expand c2s: %v", err)
	}

	t.Run("aesgcm", func(t *testing.T) {
		// Seal independently under the golden c2s key (same construction the
		// policy uses: NewGCMWithRandomNonce, AAD = nil here is enough to pin
		// the KEY, since a wrong key fails Open).
		block, err := aes.NewCipher(kc2s)
		if err != nil {
			t.Fatalf("aes: %v", err)
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			t.Fatalf("gcm: %v", err)
		}
		pt := []byte("golden binding witness")
		ct := aead.Seal(nil, nil, pt, []byte("aad"))
		// The server role opens c2s traffic, so the instance under test is the
		// server side of the same nonces.
		srv, err := NewAESGCMV3(seed, false, clientNonce, serverNonce)
		if err != nil {
			t.Fatalf("NewAESGCMV3: %v", err)
		}
		got, err := srv.Decrypt(ct, []byte("aad"))
		if err != nil {
			t.Fatalf("Decrypt under golden c2s key: %v", err)
		}
		if string(got) != string(pt) {
			t.Fatalf("plaintext = %q, want %q", got, pt)
		}
		// And a seed-only (v2) instance must NOT open it on this seed.
		v2, err := NewAESGCMWithRole(seed, false)
		if err != nil {
			t.Fatalf("NewAESGCMWithRole: %v", err)
		}
		if _, err := v2.Decrypt(ct, []byte("aad")); err == nil {
			t.Fatal("v2 seed-only key opened a v3-bound frame: derivations collided")
		}
	})

	t.Run("otp", func(t *testing.T) {
		pad, err := expand.ExpandWithInfo(root, []byte(otpC2SInfo), 32)
		if err != nil {
			t.Fatalf("expand pad: %v", err)
		}
		cl, err := NewOTPV3(seed, true, clientNonce, serverNonce)
		if err != nil {
			t.Fatalf("NewOTPV3: %v", err)
		}
		// Sealing zeros under the client instance yields the outgoing (c2s)
		// pad prefix itself, which must be the golden pad.
		got, err := cl.Encrypt(make([]byte, 32), nil)
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		if hex.EncodeToString(got) != hex.EncodeToString(pad) {
			t.Fatalf("otp c2s pad = %x, want golden %x", got, pad)
		}
	})
}

// shadowAEAD is a caller-supplied cipher of its OWN type that ADVERTISES the
// built-in "aesgcm" name: Name() reports the name the registry knows, while
// the underlying implementation belongs to the caller. A low-level NewConn
// wraps it as the epoch-0 cipher, so the session carries no captured
// constructor and no built-in type identity: rebuilding it through its NAME
// would silently substitute the registry built-in for the caller's cipher.
type shadowAEAD struct{ inner *aesGCMCipher }

func (s *shadowAEAD) Name() string { return "aesgcm" }

func (s *shadowAEAD) Encrypt(pt, aad []byte) ([]byte, error) { return s.inner.Encrypt(pt, aad) }

func (s *shadowAEAD) Decrypt(ct, aad []byte) ([]byte, error) { return s.inner.Decrypt(ct, aad) }

func (s *shadowAEAD) Overhead() int { return s.inner.Overhead() }

// TestV3BindingRefusesNameOnlySubstitution pins the v3 data-key binding's
// refusal of name-only substitution: both ends are low-level NewConn sessions
// whose epoch-0 cipher is a caller-supplied type advertising "aesgcm". The
// registry resolves that name, so a name-only rebuild would silently
// substitute the built-in implementation for the caller's cipher; the binding
// must refuse that shape with a clear error on BOTH ends instead of swapping
// the ciphers behind the caller's back. The skip for a name the registry does
// NOT know (no substitution possible) and the binding of genuine built-ins
// are covered by the existing suite and stay untouched.
//
// Mutation demonstrated red: restoring the pre-fix rebuildable() (any name the
// registry resolves counts as rebuildable) makes both ends bind through
// MakeFor("aesgcm"), substituting the built-in cipher for the caller-supplied
// one: the handshake SUCCEEDS and this test goes red on the nil-error
// assertion.
func TestV3BindingRefusesNameOnlySubstitution(t *testing.T) {
	seed := []byte("name-only-substitution-seed")
	l, r := net.Pipe()
	defer func() { _ = l.Close(); _ = r.Close() }()
	cipherL, err := NewAESGCMWithRole(seed, true)
	if err != nil {
		t.Fatalf("NewAESGCMWithRole client: %v", err)
	}
	innerL, ok := cipherL.(*aesGCMCipher)
	if !ok {
		t.Fatalf("client built-in cipher is %T, want *aesGCMCipher", cipherL)
	}
	cipherR, err := NewAESGCMWithRole(seed, false)
	if err != nil {
		t.Fatalf("NewAESGCMWithRole server: %v", err)
	}
	innerR, ok := cipherR.(*aesGCMCipher)
	if !ok {
		t.Fatalf("server built-in cipher is %T, want *aesGCMCipher", cipherR)
	}
	c1, err := NewConn(l, &shadowAEAD{inner: innerL}, true)
	if err != nil {
		t.Fatalf("NewConn client: %v", err)
	}
	c1.SetSeed(seed)
	c2, err := NewConn(r, &shadowAEAD{inner: innerR}, false)
	if err != nil {
		t.Fatalf("NewConn server: %v", err)
	}
	c2.SetSeed(seed)

	// Both ends run the full wire exchange, then refuse the binding locally:
	// neither handshake may succeed.
	errs := make(chan error, 2)
	go func() { errs <- c1.Handshake() }()
	go func() { errs <- c2.Handshake() }()
	clientErr := <-errs
	serverErr := <-errs
	if clientErr == nil || serverErr == nil {
		t.Fatalf("v3 handshake succeeded despite caller-supplied ciphers advertising a "+
			"registry name: client=%v server=%v", clientErr, serverErr)
	}
	if !strings.Contains(clientErr.Error(), "substitute") {
		t.Fatalf("client handshake error = %v, want the binding's substitution refusal", clientErr)
	}
	if !strings.Contains(serverErr.Error(), "substitute") {
		t.Fatalf("server handshake error = %v, want the binding's substitution refusal", serverErr)
	}
}
