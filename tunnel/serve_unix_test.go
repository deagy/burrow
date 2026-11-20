//go:build unix

package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// X4 (SPEC-X, REVIEW-X-2026-11-19 lane L1): tunnel-core hardening pins.
//
// Every test here is observation-gated — bounded waits on real state, never
// naked sleeps as correctness devices — and was red against base b6bf714
// before its fix landed. One test per AC-X4 line.

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// x4DialRetry dials with bounded retries: the listener binds asynchronously,
// so the first attempts may be refused; success is the observation.
func x4DialRetry(t *testing.T, addr string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(rawPeerWait)
	for {
		nc, err := net.Dial("tcp", addr)
		if err == nil {
			return nc
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s never succeeded: %v", addr, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// L1-1 / AC-X4: fixed-seed otp on a shared listener is refused at config time
// ---------------------------------------------------------------------------

func TestX4ServeRefusesFixedSeedOTP(t *testing.T) {
	addr := serveFreeAddress(t)
	seed := []byte("shared-pad-seed")
	handler := func(*Conn) error { return nil }

	// The refusal happens at CONFIG time: before bind, before a handshake
	// byte. The address was reserved and is never bound; proving that is the
	// difference between "refused" and "accepted and broken per session".
	err := ServeContext(context.Background(), "tcp", addr, "otp", seed, handler)
	if err == nil {
		t.Fatal("ServeContext accepted fixed-seed otp on a shared listener")
	}
	if !errors.Is(err, ErrServePolicyRefused) {
		t.Fatalf("refusal = %v, want ErrServePolicyRefused in the chain", err)
	}
	if !strings.Contains(err.Error(), `refusing policy "otp" with a fixed seed`) ||
		!strings.Contains(err.Error(), "keystream reuse across sessions") {
		t.Fatalf("refusal message = %q", err.Error())
	}
	// The listener never bound: dialing the address is refused.
	if nc, derr := net.Dial("tcp", addr); derr == nil {
		_ = nc.Close()
		t.Fatal("refused listener had bound its address")
	}

	// The same refusal applies to serve pools.
	if err := ServePoolContext(context.Background(), "tcp", []string{addr}, "otp", seed, handler); !errors.Is(err, ErrServePolicyRefused) {
		t.Fatalf("ServePoolContext = %v, want ErrServePolicyRefused", err)
	}

	// The configurations that ARE safe must pass the gate: no seed (fresh
	// per session) and a fixed seed under nonce-carrying policies. The gate
	// passing must not break serving: a dialed session must be ACCEPTED
	// (the listener bound and handed the conn off) and the serve loop must
	// still be alive afterwards (cancellation returns nil). A session-level
	// failure inside a handler is irrelevant here — what is refused is the
	// CONFIG, and its signature is ErrServePolicyRefused / a never-bound
	// address.
	for _, tc := range []struct {
		policy string
		seed   []byte
	}{
		{"otp", nil},
		{"aesgcm", []byte("fixed-seed")},
		{"plain", []byte("fixed-seed")},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- ServeContext(ctx, "tcp", addr, tc.policy, tc.seed, func(c *Conn) error {
				_, err := io.Copy(io.Discard, c)
				_ = c.CloseTransport()
				return err
			})
		}()
		nc := x4DialRetry(t, addr) // dial success == the config passed the gate and bound
		_ = nc.Close()
		time.Sleep(20 * time.Millisecond) // let the session goroutine surface any refusal
		cancel()
		select {
		case err := <-done:
			if errors.Is(err, ErrServePolicyRefused) {
				t.Fatalf("policy %q seed=%v refused at config time: %v", tc.policy, tc.seed, err)
			}
			if err != nil {
				t.Fatalf("policy %q seed=%v: serve = %v", tc.policy, tc.seed, err)
			}
		case <-time.After(rawPeerWait):
			t.Fatalf("policy %q seed=%v: serve never returned after cancellation", tc.policy, tc.seed)
		}
	}

	// Single-session constructors keep their fixed-seed otp: exactly one
	// session ever expands the pads, so there is no cross-session reuse.
	{
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		listenErr := make(chan error, 1)
		go func() {
			_, err := ListenContext(ctx, "tcp", addr, "otp", seed)
			// One session accepted, then the listener closed: whatever the
			// session outcome, it must NOT be the config refusal.
			listenErr <- err
		}()
		nc := x4DialRetry(t, addr)
		_ = nc.Close()
		select {
		case err := <-listenErr:
			if errors.Is(err, ErrServePolicyRefused) {
				t.Fatalf("single-session Listen refused fixed-seed otp: %v", err)
			}
		case <-time.After(rawPeerWait):
			t.Fatal("single-session fixed-seed otp Listen never returned")
		}
	}
}
