//go:build unix

package runner

// identity_holder_test.go pins the signing-identity generation discipline:
// one generation (seed + path + accepted-bytes hash + fingerprint) swapped as
// ONE unit, readers always seeing a consistent pair, a bad reload refused
// with its reason while the previous generation keeps serving, and the status
// document following the holder.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestAI3IdentityHolderAtomicSwap hammers Snapshot against alternating
// replace calls: every observed snapshot must be a WHOLE generation — seed,
// hash and fingerprint from the same swap. Splitting the swap into per-field
// assignments makes this fail naming the mixed pair.
func TestAI3IdentityHolderAtomicSwap(t *testing.T) {
	dir := t.TempDir()
	a := ai3LoadGen(t, dir, "gen-a")
	b := ai3LoadGen(t, dir, "gen-b")
	bySeed := map[string]struct{ sha, fp, path string }{
		hex.EncodeToString(a.seed): {hexSHA(a.accepted), a.fp, a.path},
		hex.EncodeToString(b.seed): {hexSHA(b.accepted), b.fp, b.path},
	}
	h := NewServerIdentityHolder(a.seed, a.bundle, a.path, a.accepted)

	stop := make(chan struct{})
	var torn atomic.Value
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				seed, path, sha, fp := h.Snapshot()
				want, ok := bySeed[hex.EncodeToString(seed)]
				if !ok {
					torn.Store("snapshot seed matches no generation")
					return
				}
				if sha != want.sha || fp != want.fp || path != want.path {
					torn.Store("torn generation: seed fingerprint=" + fp + " but sha256=" + sha + " path=" + path)
					return
				}
			}
		}()
	}
	for i := 0; i < 300; i++ {
		if i%2 == 0 {
			h.replace(b.seed, b.bundle, b.path, b.accepted)
		} else {
			h.replace(a.seed, a.bundle, a.path, a.accepted)
		}
	}
	close(stop)
	wg.Wait()
	if msg, ok := torn.Load().(string); ok && msg != "" {
		t.Fatalf("generation swap is not atomic: %s", msg)
	}
}

// TestAI3SignerReloadKeepsServing drives the reload-keeps-serving rule: a
// malformed new generation is refused with a reason line while the previously
// accepted generation stays live (sessions keep signing handshakes with it,
// the status document keeps reporting it); a good file then swaps the whole
// generation and the status document follows.
func TestAI3SignerReloadKeepsServing(t *testing.T) {
	d := ai3Start(t, "load", 0)
	if _, err := ai3Dial(t, d, d.alice, d.genA.pin); err != nil {
		t.Fatalf("session on generation A: %v", err)
	}

	// A malformed candidate: right path, wrong bytes. Refused with its
	// reason; generation A stays the live one.
	if err := os.WriteFile(d.keyFile, []byte("not-a-32-byte-seed"), 0o600); err != nil {
		t.Fatalf("write bad seed: %v", err)
	}
	d.r.ReloadServerIdentity()
	waitForLog(t, 5*time.Second, "refusal line for the malformed signer", d.log,
		func(s string) bool { return strings.Contains(s, "daemon server-key reload failed path="+d.keyFile) })
	_, _, sha, fp := d.r.ServerIdentity.Snapshot()
	if fp != d.genA.fp || sha != hexSHA(d.genA.accepted) {
		t.Fatalf("refused reload changed the live generation: fingerprint=%s sha256=%s", fp, sha)
	}
	if got := ai3StatusFingerprint(d); got != d.genA.fp {
		t.Fatalf("status document moved off the refused generation: %s", got)
	}

	// A good candidate: the whole generation moves together.
	d.ai3InstallGen(t, d.genB)
	d.r.ReloadServerIdentity()
	waitForLog(t, 5*time.Second, "success line naming the new fingerprint", d.log,
		func(s string) bool {
			return strings.Contains(s, "daemon server-key reloaded path="+d.keyFile) &&
				strings.Contains(s, "fingerprint="+d.genB.fp) &&
				strings.Contains(s, "sha256="+hexSHA(d.genB.accepted))
		})
	if _, _, sha, fp := d.r.ServerIdentity.Snapshot(); fp != d.genB.fp || sha != hexSHA(d.genB.accepted) {
		t.Fatalf("accepted reload did not publish the whole generation: fingerprint=%s sha256=%s", fp, sha)
	}
	if got := ai3StatusFingerprint(d); got != d.genB.fp {
		t.Fatalf("status document did not follow the swap: %s", got)
	}

	// An empty path (hand-built runner) is a no-op, not a crash.
	hand := &DaemonRunner{Ctx: context.Background(), Log: NewLockedWriter(&safeBuffer{})}
	hand.ReloadServerIdentity()
}

// hexSHA renders the holder's accepted-bytes hash form.
func hexSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
