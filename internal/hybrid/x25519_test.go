// Tests for the X25519 guard both suites reach the curve through: a valid
// exchange is accepted and agrees both ways, an invalid exchange is refused, and
// every low-order peer encoding is refused by name with the x25519
// implementation's own reason still reachable in the error chain. Contract §5 is
// the authority for the refusal posture; the enumeration below is the fourteen
// encodings it names.
package hybrid

import (
	"bytes"
	"crypto/ecdh"
	"crypto/fips140"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
)

// testSuiteFlags is the suite these tests name in a refusal. The guard takes it
// only to report, so 0x02 is used because that is the suite that reaches the
// curve in production.
const testSuiteFlags = byte(0x02)

// lowOrderPeerEncodings are the fourteen hostile X25519 peer encodings: the
// order-2 u-coordinate, the two order-4 u-coordinates and the two order-8
// u-coordinates, each written once with bit 255 clear and once with bit 255
// set, plus the non-canonical field encodings p and p+1 in both bit-255
// variants. Bit 255 is discarded by key decoding and the field element is
// reduced, so p and p+1 land on 0 and 1 — which is why they are hostile on the
// same footing as the values they encode. The list is a literal list because
// the criterion is that burrow refuses THIS enumeration: a stdlib that stopped
// refusing must be caught by burrow's own table, not by Go's behaviour.
var lowOrderPeerEncodings = []string{
	// 0 (order 2), with and without bit 255.
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0000000000000000000000000000000000000000000000000000000000000080",
	// 1 (order 4), with and without bit 255.
	"0100000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000080",
	// p-1 (order 4), with and without bit 255.
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	// first order-8 u-coordinate, with and without bit 255.
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
	// second order-8 u-coordinate, with and without bit 255.
	"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
	"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
	// p, the non-canonical encoding of 0, with and without bit 255.
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	// p+1, the non-canonical encoding of 1, with and without bit 255.
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
}

// errorChain flattens an error tree: both single-error and multi-%w wrappers,
// so an assertion can talk about WHICH links burrow's error actually carries.
func errorChain(t *testing.T, err error) []error {
	t.Helper()
	var chain []error
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		chain = append(chain, e)
		switch u := e.(type) {
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		case interface{ Unwrap() []error }:
			for _, inner := range u.Unwrap() {
				walk(inner)
			}
		default:
			// An error that names no inner error ends this branch.
		}
	}
	walk(err)
	return chain
}

// skipWithoutX25519 skips a test that needs X25519 key agreement, with the
// reason printed: under fips140-only the x25519 implementation refuses to
// generate a key at all, and the suite that carries it is refused there.
// The skip must be visible — a silent skip is how an untested path looks.
func skipWithoutX25519(t *testing.T) {
	t.Helper()
	if fips140.Enforced() {
		t.Skip("x25519 is not available in fips140-only mode; the suite that carries it is refused there")
	}
}

// allZero reports whether every byte is zero.
func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// TestValidExchangeIsAccepted is the acceptance half, kept separate from every
// known-answer test: two fresh ephemeral pairs derive the same 32-byte non-zero
// secret from each other's public keys, in both directions. A refused peer is
// the same function refusing, and that is a different test.
func TestValidExchangeIsAccepted(t *testing.T) {
	skipWithoutX25519(t)

	client, err := GenerateKey()
	if err != nil {
		t.Fatalf("client ephemeral key: %v", err)
	}
	server, err := GenerateKey()
	if err != nil {
		t.Fatalf("server ephemeral key: %v", err)
	}
	if len(client.PublicKey().Bytes()) != KeySize {
		t.Fatalf("ephemeral public key width = %d, want %d", len(client.PublicKey().Bytes()), KeySize)
	}

	clientSide, err := SharedSecret(client, server.PublicKey().Bytes(), testSuiteFlags)
	if err != nil {
		t.Fatalf("client-side agreement with a valid peer key: %v", err)
	}
	serverSide, err := SharedSecret(server, client.PublicKey().Bytes(), testSuiteFlags)
	if err != nil {
		t.Fatalf("server-side agreement with a valid peer key: %v", err)
	}
	if len(clientSide) != SeedSize || len(serverSide) != SeedSize {
		t.Fatalf("shared secret widths = %d/%d, want %d/%d", len(clientSide), len(serverSide), SeedSize, SeedSize)
	}
	if !bytes.Equal(clientSide, serverSide) {
		t.Fatalf("the two halves derived different x25519 secrets: %x vs %x", clientSide, serverSide)
	}
	if allZero(clientSide) {
		t.Fatal("a valid exchange produced the all-zero shared secret — the value a low-order peer forces")
	}
	// A freshly generated peer key is not one of the hostile encodings, so the
	// defence-in-depth enumeration stays silent on the honest path.
	if PeerKeyIsLowOrder(server.PublicKey().Bytes()) {
		t.Fatal("the enumeration flagged a freshly generated peer public key as low order")
	}
}

// TestInvalidExchangeIsRefused pins the refusals that are not about order at
// all: a peer encoding that cannot be a 32-byte u-coordinate never reaches a
// shared secret, and the refusal is burrow's own named error.
func TestInvalidExchangeIsRefused(t *testing.T) {
	skipWithoutX25519(t)

	local, err := GenerateKey()
	if err != nil {
		t.Fatalf("ephemeral key: %v", err)
	}
	for _, test := range []struct {
		name  string
		peer  []byte
		wants string
	}{
		{"empty", nil, "wants 32 bytes, got 0"},
		{"one byte", []byte{0x42}, "wants 32 bytes, got 1"},
		{"truncated", make([]byte, KeySize-1), "wants 32 bytes, got 31"},
		{"one byte long", make([]byte, KeySize+1), "wants 32 bytes, got 33"},
	} {
		t.Run(test.name, func(t *testing.T) {
			shared, err := SharedSecret(local, test.peer, testSuiteFlags)
			if err == nil {
				t.Fatalf("accepted a %d-byte peer encoding, secret %x", len(test.peer), shared)
			}
			if !errors.Is(err, ErrPeerKey) {
				t.Fatalf("error = %v, want it to be ErrPeerKey", err)
			}
			if !strings.Contains(err.Error(), test.wants) {
				t.Errorf("error %q does not state %q", err, test.wants)
			}
			if !strings.Contains(err.Error(), "0x02") {
				t.Errorf("error %q does not name the suite", err)
			}
		})
	}
}

// TestX25519LowOrderPeerKeysRefused is the refusal enumeration: all fourteen
// low-order encodings, listed as literals with the length of the list itself
// asserted, each refused by burrow's named error that names the suite and the
// offending value, and each still carrying the x25519 implementation's own
// reason as a wrapped cause. The wrap assertion is what keeps the refusal
// honest: burrow reports its own reason without erasing why the implementation
// objected, and a formatting change from %w to %v turns this red.
func TestX25519LowOrderPeerKeysRefused(t *testing.T) {
	skipWithoutX25519(t)

	if len(lowOrderPeerEncodings) != 14 {
		t.Fatalf("low-order enumeration has %d encodings, want 14: %v", len(lowOrderPeerEncodings), lowOrderPeerEncodings)
	}
	local, err := GenerateKey()
	if err != nil {
		t.Fatalf("ephemeral key: %v", err)
	}

	for _, encoding := range lowOrderPeerEncodings {
		t.Run(encoding, func(t *testing.T) {
			peer, err := hex.DecodeString(encoding)
			if err != nil {
				t.Fatalf("literal is not hex: %v", err)
			}
			if len(peer) != KeySize {
				t.Fatalf("literal is %d bytes, want %d", len(peer), KeySize)
			}

			shared, err := SharedSecret(local, peer, testSuiteFlags)
			if err == nil {
				t.Fatalf("a low-order peer encoding produced a shared secret %x", shared)
			}
			if !errors.Is(err, ErrPeerKey) {
				t.Fatalf("error = %v, want it to be ErrPeerKey", err)
			}
			if !strings.Contains(err.Error(), "0x02") {
				t.Errorf("error %q does not name suite 0x02", err)
			}
			if !strings.Contains(err.Error(), encoding) {
				t.Errorf("error %q does not name the offending value %s", err, encoding)
			}

			// The implementation's own refusal must still be reachable: it is
			// a link in the chain, not a substring of burrow's message. A
			// %v format leaves this chain holding only burrow's error.
			chain := errorChain(t, err)
			var foreign []string
			for _, link := range chain {
				if errors.Is(link, ErrPeerKey) || errors.Is(link, ErrSharedSecret) {
					continue
				}
				foreign = append(foreign, link.Error())
			}
			if len(foreign) != 1 {
				t.Fatalf("error chain carries %d non-burrow causes (%v), want exactly the one x25519 refusal", len(foreign), foreign)
			}
			if want := directX25519RefusalReason(t, local, peer); foreign[0] != want {
				t.Errorf("wrapped cause = %q, want the x25519 implementation's own refusal %q", foreign[0], want)
			}

			// Defence in depth: the same encodings are in burrow's table, so
			// an implementation that stopped refusing is still refused.
			if !PeerKeyIsLowOrder(peer) {
				t.Errorf("burrow's enumeration does not list %s", encoding)
			}
		})
	}
}

// directX25519RefusalReason performs the same multiplication straight through
// the x25519 implementation, bypassing burrow's wrapper, so the test can name
// the reason the implementation itself gives. It is a test-local mirror of one
// call, not a second policy: the refusal under test is still the one the
// production function returns.
func directX25519RefusalReason(t *testing.T, local *ecdh.PrivateKey, peer []byte) string {
	t.Helper()
	key, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return err.Error()
	}
	if _, err := local.ECDH(key); err != nil {
		return err.Error()
	}
	return ""
}

// TestX25519LowOrderTableCoversItsOwnEnumeration ties burrow's production
// table to the fourteen encodings: every one of them is recognised after bit
// 255 is discarded and the value is reduced into the field, and the table holds
// no entry that the enumeration contradicts. Without this, the table could
// quietly lose an entry while the refusal test still passed on the
// implementation's behaviour.
func TestX25519LowOrderTableCoversItsOwnEnumeration(t *testing.T) {
	seen := map[string]int{}
	for _, encoding := range lowOrderPeerEncodings {
		peer, err := hex.DecodeString(encoding)
		if err != nil {
			t.Fatalf("literal is not hex: %v", err)
		}
		if !PeerKeyIsLowOrder(peer) {
			t.Errorf("enumerated encoding %s is not in burrow's low-order table", encoding)
			continue
		}
		seen[FieldElement(peer).String()]++
	}
	// Fourteen encodings, seven distinct byte patterns once bit 255 is
	// discarded, FIVE distinct field elements once the value is reduced: 0, 1,
	// p-1 and the two order-8 u-coordinates. p and p+1 are the non-canonical
	// twins of 0 and 1 — only residues below 19 have a second encoding — so
	// their landing on 0 and 1 is the evidence that the enumeration's
	// non-canonical rows are real reductions and not extra points, and the
	// table needs no entry for them.
	if len(seen) != 5 {
		t.Errorf("fourteen encodings reduce to %d distinct field elements, want 5: %v", len(seen), seen)
	}
	if len(lowOrderPeerPublicKeys) != 5 {
		t.Errorf("low-order table has %d canonical entries, want 5", len(lowOrderPeerPublicKeys))
	}
	for _, entry := range lowOrderPeerPublicKeys {
		if len(entry) != KeySize {
			t.Errorf("table entry %x is %d bytes, want %d", entry, len(entry), KeySize)
		}
		if entry[KeySize-1]&0x80 != 0 {
			t.Errorf("table entry %x is not canonical (bit 255 set)", entry)
		}
		if !PeerKeyIsLowOrder(entry) {
			t.Errorf("table entry %x is not recognised by its own matcher", entry)
		}
	}
	// The matcher must not be a "refuse everything" function: a wrong-width
	// encoding is not low order (it is refused for width elsewhere), and a
	// table entry altered by one bit is not either.
	if PeerKeyIsLowOrder([]byte{0x00}) {
		t.Error("a 1-byte encoding reported as low order rather than a width failure")
	}
	mutated := make([]byte, KeySize)
	copy(mutated, lowOrderPeerPublicKeys[3])
	mutated[0] ^= 0x01
	if PeerKeyIsLowOrder(mutated) {
		t.Errorf("a one-bit mutation of an order-8 encoding %x reported as low order", mutated)
	}
}

// TestX25519FieldPrimeIsTheCurvePrime pins the prime burrow reduces peer
// encodings by. The production value is computed as 2^255-19 rather than typed
// as a decimal literal because a typo in a 78-digit literal is invisible in
// review and its damage is selective: every canonical low-order encoding still
// classifies correctly against a near-miss prime, while the two non-canonical
// encodings — p and p+1, which only match because reduction sends them to 0 and
// 1 — silently stop matching. These assertions name that failure directly.
func TestX25519FieldPrimeIsTheCurvePrime(t *testing.T) {
	const decimal = "57896044618658097711785492504343953926634992332820282019728792003956564819949"
	literal, ok := new(big.Int).SetString(decimal, 10)
	if !ok {
		t.Fatalf("field prime decimal literal %q does not parse", decimal)
	}
	if computed := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19)); literal.Cmp(computed) != 0 {
		t.Fatalf("the test's own decimal literal is not 2^255-19: %s", literal)
	}
	if fieldPrime.Cmp(literal) != 0 {
		t.Errorf("burrow reduces by %s, want the curve prime 2^255-19 = %s", fieldPrime, literal)
	}
	for _, tc := range []struct{ encoding, want string }{
		{"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0"},
		{"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "1"},
	} {
		peer, err := hex.DecodeString(tc.encoding)
		if err != nil {
			t.Fatalf("literal is not hex: %v", err)
		}
		if got := FieldElement(peer).String(); got != tc.want {
			t.Errorf("field element of %s = %s, want %s (a wrong prime leaves the non-canonical encodings unmatched)", tc.encoding, got, tc.want)
		}
	}
	residues := map[string]bool{}
	for _, entry := range lowOrderPeerPublicKeys {
		residues[FieldElement(entry).String()] = true
	}
	if len(residues) != len(lowOrderPeerPublicKeys) {
		t.Errorf("low-order table holds %d distinct residues for %d entries: two entries name the same field element", len(residues), len(lowOrderPeerPublicKeys))
	}
}
