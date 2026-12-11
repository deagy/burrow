// Tests for the handshake's x25519 adapter: the code path suite 0x02 actually
// calls accepts a valid exchange and refuses hostile peer keys, reporting them
// under the error name the handshake uses. These tests prove the delegation —
// that calling through this file reaches the shared guard — not the guard's
// own completeness, which the shared package's tests enumerate exhaustively.
package auth

import (
	"bytes"
	"crypto/fips140"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/deagy/burrow/internal/hybrid"
)

// skipWithoutX25519 skips a test that needs x25519 key agreement, with the
// reason printed: under fips140-only the x25519 implementation refuses to
// generate a key at all, and the suite that carries it is refused there.
// The skip must be visible — a silent skip is how an untested path looks.
func skipWithoutX25519(t *testing.T) {
	t.Helper()
	if fips140.Enforced() {
		t.Skip("x25519 is not available in fips140-only mode; the suite that carries it is refused there")
	}
}

// TestV4X25519SentinelIsTheSharedOne pins the alias. A refusal raised on this
// plane and one raised at rekey are the same condition, so a caller that
// branches on ErrX25519PeerKey must see the shared guard's sentinel, not a
// look-alike that only matches this package's own errors. A wrapped refusal
// from the guard must answer to this package's name for it — that is the
// caller-visible property, tested rather than asserted on the variables.
func TestV4X25519SentinelIsTheSharedOne(t *testing.T) {
	sharedRefusal := fmt.Errorf("suite 0x%02x peer: %w", suiteIDHybrid, hybrid.ErrPeerKey)
	if !errors.Is(sharedRefusal, ErrX25519PeerKey) {
		t.Fatalf("a refusal carrying the shared sentinel is not reported by %v", ErrX25519PeerKey)
	}
	if ErrX25519PeerKey != hybrid.ErrPeerKey {
		t.Fatalf("ErrX25519PeerKey %q is a copy, not the shared sentinel %q", ErrX25519PeerKey, hybrid.ErrPeerKey)
	}
}

// TestV4X25519ValidExchangeIsAccepted is the acceptance half through the
// adapter: two fresh handshakes derive the same 32-byte non-zero secret from
// each other's public keys, in both directions.
func TestV4X25519ValidExchangeIsAccepted(t *testing.T) {
	skipWithoutX25519(t)

	client, err := newV4X25519Ephemeral()
	if err != nil {
		t.Fatalf("client ephemeral key: %v", err)
	}
	server, err := newV4X25519Ephemeral()
	if err != nil {
		t.Fatalf("server ephemeral key: %v", err)
	}
	if len(client.PublicKey().Bytes()) != x25519KeySize {
		t.Fatalf("ephemeral public key width = %d, want %d", len(client.PublicKey().Bytes()), x25519KeySize)
	}

	clientSide, err := v4X25519SharedSecret(client, server.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("client-side agreement with a valid peer key: %v", err)
	}
	serverSide, err := v4X25519SharedSecret(server, client.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("server-side agreement with a valid peer key: %v", err)
	}
	if len(clientSide) != seedSize || len(serverSide) != seedSize {
		t.Fatalf("shared secret widths = %d/%d, want %d/%d", len(clientSide), len(serverSide), seedSize, seedSize)
	}
	if !bytes.Equal(clientSide, serverSide) {
		t.Fatalf("the two halves derived different x25519 secrets: %x vs %x", clientSide, serverSide)
	}
	if allZero(clientSide) {
		t.Fatal("a valid exchange produced the all-zero shared secret — the value a low-order peer forces")
	}
}

// TestV4X25519InvalidExchangeIsRefused pins the refusals that are not about
// order at all: a peer encoding that cannot be a 32-byte u-coordinate never
// reaches a shared secret, and the refusal is named, names the suite, and
// states the widths involved.
func TestV4X25519InvalidExchangeIsRefused(t *testing.T) {
	skipWithoutX25519(t)

	local, err := newV4X25519Ephemeral()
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
		{"truncated", make([]byte, x25519KeySize-1), "wants 32 bytes, got 31"},
		{"one byte long", make([]byte, x25519KeySize+1), "wants 32 bytes, got 33"},
	} {
		t.Run(test.name, func(t *testing.T) {
			shared, err := v4X25519SharedSecret(local, test.peer)
			if err == nil {
				t.Fatalf("accepted a %d-byte peer encoding, secret %x", len(test.peer), shared)
			}
			if !errors.Is(err, ErrX25519PeerKey) {
				t.Fatalf("error = %v, want it to be ErrX25519PeerKey", err)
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

// TestV4X25519LowOrderPeerKeysRefused drives a subset of the hostile
// encodings through the handshake's own function — one representative of each
// refusal shape: the order-2 and order-4 coordinates, both order-8
// coordinates, the bit-255 twins, and the non-canonical p and p+1. Each is
// refused under the handshake's error name, naming the suite and the offending
// value. Completeness of the fourteen-encoding enumeration, and the wrapped
// x25519 cause, are asserted where the guard itself lives; what this test owns
// is that suite 0x02's code path reaches that guard.
func TestV4X25519LowOrderPeerKeysRefused(t *testing.T) {
	skipWithoutX25519(t)

	local, err := newV4X25519Ephemeral()
	if err != nil {
		t.Fatalf("ephemeral key: %v", err)
	}
	for _, encoding := range []string{
		// 0 (order 2), both bit-255 variants.
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		// 1 (order 4).
		"0100000000000000000000000000000000000000000000000000000000000000",
		// p-1 (order 4), bit 255 set.
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		// both order-8 u-coordinates.
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		// p and p+1, the non-canonical twins of 0 and 1.
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		t.Run(encoding, func(t *testing.T) {
			peer, err := hex.DecodeString(encoding)
			if err != nil {
				t.Fatalf("literal is not hex: %v", err)
			}
			if len(peer) != x25519KeySize {
				t.Fatalf("literal is %d bytes, want %d", len(peer), x25519KeySize)
			}
			shared, err := v4X25519SharedSecret(local, peer)
			if err == nil {
				t.Fatalf("a low-order peer encoding produced a shared secret %x", shared)
			}
			if !errors.Is(err, ErrX25519PeerKey) {
				t.Fatalf("error = %v, want it to be ErrX25519PeerKey", err)
			}
			if !strings.Contains(err.Error(), "0x02") {
				t.Errorf("error %q does not name suite 0x02", err)
			}
			if !strings.Contains(err.Error(), encoding) {
				t.Errorf("error %q does not name the offending value %s", err, encoding)
			}
		})
	}
}

// TestV4X25519EphemeralRefusalNamesTheSuite pins that a failure to generate
// the handshake's ephemeral reports suite 0x02 and burrow's key error, not a
// bare library error — the one wrapper this file still owns outright.
func TestV4X25519EphemeralRefusalNamesTheSuite(t *testing.T) {
	if !fips140.Enforced() {
		t.Skip("generation succeeds outside fips140-only mode; the refusal under test only fires there")
	}
	_, err := newV4X25519Ephemeral()
	if err == nil {
		t.Fatal("x25519 ephemeral generation succeeded in fips140-only mode")
	}
	if !errors.Is(err, ErrKey) {
		t.Fatalf("error = %v, want it to be ErrKey", err)
	}
	if !strings.Contains(err.Error(), "0x02") {
		t.Errorf("error %q does not name suite 0x02", err)
	}
}
