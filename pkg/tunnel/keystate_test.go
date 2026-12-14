package tunnel

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/auth"
)

// keystate_test.go pins the KeyState seam the ESP rekey watcher rides: the
// accessor publishes the epoch and the chain seed of the CURRENTLY ACTIVE
// epoch under one lock hold, hands out a caller-owned copy, and — the
// invariant the rekey reprogramming depends on — under the chained hybrid
// mode the seed it returns at epoch N+1 is exactly the seed the next
// derivation chains from and the ESP data-key derivation consumes for that
// epoch. If the surviving chain seed were not the epoch-N+1 derivation
// input, the ESP rekey would derive from material the tunnel never used.

// TestESPKeyStateSeedMatchesEpochChain runs two chained hybrid rekeys over a
// real pair and pins the invariant through the derivation's own IKM seam: the
// chain contribution the second derivation consumes (the last rekeySeedSize
// bytes of kemSS || xSS || prevSeed) must be byte-identical to the seed
// KeyState handed out at epoch 1 on both sides — the same value
// "burrow:rekey:v1" chains from. It also derives the ESP SA keys from the
// accessor's seed at a committed epoch, proving the returned seed is a valid
// epoch-seed input for the data-key derivation.
func TestESPKeyStateSeedMatchesEpochChain(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("x25519 is not available in fips140-only mode")
	}
	c1, c2 := newPair(t, "aesgcm")
	// The wire-plane session seed is the derivation's fixed width — 32 bytes
	// — and it is also the chain root of a session's first chained epoch, so
	// the pair carries a realistic seed before the suite is pinned: production
	// installs the seed at construction and pins the suite while the seed is
	// still alive, and SetRekeySuite publishes the epoch-0 root into the chain
	// slot from whatever seed it finds (publishEpochZeroChainRoot).
	seed := make([]byte, rekeySeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	c1.SetSeed(seed)
	c2.SetSeed(seed)
	if err := c1.SetRekeySuite(rekeySuiteIDHybrid); err != nil {
		t.Fatalf("client SetRekeySuite: %v", err)
	}
	if err := c2.SetRekeySuite(rekeySuiteIDHybrid); err != nil {
		t.Fatalf("server SetRekeySuite: %v", err)
	}
	handshake(t, c1, c2)
	// net.Pipe is synchronous: the rekey exchange needs a reader pump on
	// both sides, and the responder's commit happens on its reader goroutine
	// (the same shape the chained-round-trip test rides).
	echo := echoServe(t, c2)
	clientOut := make(chan pumpResult, 1)
	pumpReads(c1, clientOut)

	// Pre-first-commit: the epoch is 0. The chain slot holds the published
	// epoch-0 root (SetRekeySuite published the session seed at pin time), so
	// the accessor hands out the root itself at epoch 0 — the same bytes the
	// caller's handshake seed carries. The ESP plane at epoch 0 may ride
	// either; both hold identical material.
	ep0, seed0 := c1.KeyState()
	if ep0 != 0 {
		t.Fatalf("pre-first-commit KeyState epoch = %d, want 0", ep0)
	}
	if len(seed0) != rekeySeedSize || allZero(seed0) {
		t.Fatalf("pre-first-commit KeyState seed = %d bytes, want the published %d-byte epoch-0 root",
			len(seed0), rekeySeedSize)
	}

	// Epoch 1: the initiator commits synchronously; the responder commits on
	// its reader goroutine, so both epochs are polled to a bounded deadline
	// rather than assumed.
	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatalf("rekey to epoch 1: %v", err)
	}
	waitFor(t, rawPeerWait, "client epoch 1", func() bool { return c1.KeyEpoch() == 1 })
	waitFor(t, rawPeerWait, "server epoch 1", func() bool { return c2.KeyEpoch() == 1 })

	ep1c, seed1c := c1.KeyState()
	ep1s, seed1s := c2.KeyState()
	if ep1c != 1 || ep1s != 1 {
		t.Fatalf("epochs at KeyState = %d/%d, want 1/1", ep1c, ep1s)
	}
	if len(seed1c) != rekeySeedSize || len(seed1s) != rekeySeedSize {
		t.Fatalf("epoch-1 seeds = %d/%d bytes, want %d/%d", len(seed1c), len(seed1s), rekeySeedSize, rekeySeedSize)
	}
	if allZero(seed1c) || allZero(seed1s) {
		t.Fatal("epoch-1 chain seed is zero on one side")
	}
	// Both ends derive the same epoch seed from the same exchange material:
	// the ESP rekey derivation needs exactly this agreement, and it is what
	// lets each end install the mirrored pair.
	if !bytes.Equal(seed1c, seed1s) {
		t.Fatal("sides disagree on the epoch-1 seed KeyState publishes")
	}

	// The accessor's seed is a valid input for the ESP data-key derivation at
	// the committed epoch, in both directions.
	for _, dir := range []xfrm.Direction{xfrm.DirectionC2S, xfrm.DirectionS2C} {
		mat, err := auth.DeriveESPSAKey(seed1c, ep1c, 0x12345678, dir)
		if err != nil {
			t.Fatalf("DeriveESPSAKey from the epoch-1 KeyState seed (dir %d): %v", dir, err)
		}
		if len(mat.KeyMaterial) != 36 {
			t.Fatalf("SA key material width = %d, want 36 (AES-256 key + 4-octet salt)", len(mat.KeyMaterial))
		}
	}

	// Copy semantics: the returned slice is fresh bytes the caller owns;
	// mutating it must not reach Conn's own slot.
	probeEpoch, probeSeed := c1.KeyState()
	if probeEpoch != 1 || len(probeSeed) != rekeySeedSize {
		t.Fatalf("probe KeyState = (%d, %d bytes), want (1, %d)", probeEpoch, len(probeSeed), rekeySeedSize)
	}
	probeSeed[0] ^= 0xff
	c1.rekeyMu.Lock()
	slot := append([]byte(nil), c1.rekeyChainSeed...)
	c1.rekeyMu.Unlock()
	if bytes.Equal(slot, probeSeed) {
		t.Fatal("KeyState returned Conn's backing array, not a caller-owned copy")
	}

	// Epoch 2 through the derivation's own seam: capture the hybrid IKMs of
	// the second derivation on both sides and pin that the chain contribution
	// each one consumed is exactly the seed KeyState handed out at epoch 1.
	ikms := make(chan []byte, 4)
	deriveIKMTrap = func(b []byte) { ikms <- append([]byte(nil), b...) }
	t.Cleanup(func() { deriveIKMTrap = nil })

	if err := c1.Rekey(context.Background()); err != nil {
		t.Fatalf("rekey to epoch 2: %v", err)
	}
	waitFor(t, rawPeerWait, "client epoch 2", func() bool { return c1.KeyEpoch() == 2 })
	waitFor(t, rawPeerWait, "server epoch 2", func() bool { return c2.KeyEpoch() == 2 })

	for i := 0; i < 2; i++ {
		var ikm []byte
		select {
		case ikm = <-ikms:
		case <-time.After(rawPeerWait):
			t.Fatalf("only %d of 2 hybrid derivations reached the IKM seam within %s", i, rawPeerWait)
		}
		if len(ikm) < rekeySeedSize {
			t.Fatalf("hybrid IKM width = %d, too narrow to carry the chain contribution", len(ikm))
		}
		prev := ikm[len(ikm)-rekeySeedSize:]
		if !bytes.Equal(prev, seed1c) || !bytes.Equal(prev, seed1s) {
			t.Fatal("the chain contribution a second derivation consumed is not the epoch-1 seed KeyState publishes")
		}
	}

	ep2c, seed2c := c1.KeyState()
	ep2s, seed2s := c2.KeyState()
	if ep2c != 2 || ep2s != 2 {
		t.Fatalf("epochs at KeyState = %d/%d, want 2/2", ep2c, ep2s)
	}
	if len(seed2c) != rekeySeedSize || len(seed2s) != rekeySeedSize {
		t.Fatalf("epoch-2 seeds = %d/%d bytes, want %d/%d", len(seed2c), len(seed2s), rekeySeedSize, rekeySeedSize)
	}
	if bytes.Equal(seed1c, seed2c) || bytes.Equal(seed1s, seed2s) {
		t.Fatal("the epoch-2 seed equals the epoch-1 seed: the chain did not advance")
	}
	if !bytes.Equal(seed2c, seed2s) {
		t.Fatal("sides disagree on the epoch-2 seed KeyState publishes")
	}

	// Teardown drains both pumps exactly like the chained-round-trip test.
	if err := c1.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}
	res := <-echo
	if len(res.buf) != 0 {
		t.Fatalf("echo server received %d bytes, want none: this test writes no payload", len(res.buf))
	}
	if err := c2.Close(); err != nil {
		t.Errorf("server close: %v", err)
	}
	cres := <-clientOut
	if cres.err != nil &&
		!errors.Is(cres.err, io.ErrClosedPipe) &&
		!errors.Is(cres.err, ErrTransportClosed) {
		t.Fatalf("client read: %v", cres.err)
	}

	// Caller-owned-copy discipline: the ESP consumer erases what it derived
	// from. The held copies are erased here exactly like that consumer would,
	// including the epoch-0 root the accessor published pre-commit.
	zeroize(probeSeed, seed0, seed1c, seed1s, seed2c, seed2s)
}
