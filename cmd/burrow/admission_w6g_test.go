package main

// admission_w6g_test.go is the SPEC-W D-W5 / AC-W6 pin for the pre-auth
// admission budget: (a) the handshakeAdmission semaphore and its
// max(2*maxClients,64) sizing, (b) a live daemon that refuses pre-auth
// connections past the cap with a counted overloaded= line while in-cap
// connections are unaffected, and (c) the CLI refusal of --auth-timeout 0 in
// daemon mode (one-shot stdio keeps 0 legal).

import (
	"context"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestW6gHandshakeAdmissionBudget pins the semaphore sizing formula and its
// non-blocking acquire/release/idempotency semantics.
func TestW6gHandshakeAdmissionBudget(t *testing.T) {
	t.Run("sizing is max(2*maxClients,64)", func(t *testing.T) {
		cases := []struct {
			maxClients int
			want       int
		}{
			{0, 64},   // unlimited registry -> floor
			{1, 64},   // 2 < 64 -> floor
			{40, 80},  // 80 > 64 -> 2x
			{64, 128}, //
			{1000, 2000},
		}
		for _, tc := range cases {
			if got := newHandshakeAdmission(tc.maxClients).limit; got != tc.want {
				t.Errorf("newHandshakeAdmission(%d).limit = %d, want %d", tc.maxClients, got, tc.want)
			}
		}
	})

	t.Run("acquire is non-blocking and release frees a slot", func(t *testing.T) {
		h := newHandshakeAdmission(1) // limit 64
		var releases []func()
		for i := 0; i < 64; i++ {
			rel, ok := h.acquire()
			if !ok {
				t.Fatalf("acquire %d failed with cap 64", i)
			}
			releases = append(releases, rel)
		}
		if h.held.Load() != 64 {
			t.Fatalf("held = %d, want 64", h.held.Load())
		}
		// Budget full: the next acquire must refuse, not block.
		if _, ok := h.acquire(); ok {
			t.Fatal("acquire succeeded past the cap (it must refuse)")
		}
		// Release one; the next now succeeds.
		releases[0]()
		if _, ok := h.acquire(); !ok {
			t.Fatal("acquire failed after a slot was released")
		}
	})

	t.Run("release is idempotent", func(t *testing.T) {
		h := newHandshakeAdmission(1)
		rel, ok := h.acquire()
		if !ok {
			t.Fatal("first acquire failed")
		}
		rel()
		rel() // second call must not over-free
		if h.held.Load() != 0 {
			t.Errorf("held = %d after double release, want 0", h.held.Load())
		}
		// The single slot is still fully available.
		if _, ok := h.acquire(); !ok {
			t.Fatal("slot not reusable after idempotent release")
		}
	})
}

// w6gOverloadedLine pins the exact shape of the counted refusal line (D-W5):
// a rejected session close line naming the overloaded= budget with pending and
// limit counts.
var w6gOverloadedLine = regexp.MustCompile(
	`session=\S+ remote=\S+ policy=\S+ state=rejected overloaded=pre-auth handshake budget pending=(\d+) limit=(\d+)`)

// countOverloaded returns the number of overloaded= refusal lines in a daemon
// log, and reports the pending/limit pair seen on each (all must agree).
func countOverloaded(t *testing.T, log string) (n int, pend, lim string) {
	t.Helper()
	n = 0
	for _, m := range w6gOverloadedLine.FindAllStringSubmatch(log, -1) {
		n++
		if pend == "" {
			pend, lim = m[1], m[2]
		} else if m[1] != pend || m[2] != lim {
			t.Errorf("overloaded line disagrees: pending=%s limit=%s, earlier pending=%s limit=%s", m[1], m[2], pend, lim)
		}
	}
	return n, pend, lim
}

// TestW6gDaemonRefusesExcessPreAuth drives a real daemon with raw TCP
// connections that connect and stay silent mid-handshake (so they occupy a
// pre-auth slot without ever authenticating). With the floor cap of 64, the
// first 64 park; every additional connection is refused with exactly one
// counted overloaded= line naming pending=64. In-cap connections are never
// refused.
func TestW6gDaemonRefusesExcessPreAuth(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := dir + "/clients.json"
	writeClientsFile(t, clients, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := reserveAddr(t, phaseWBase)
	var logw safeBuffer
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--max-clients", "0"}, strings.NewReader(""), io.Discard, &logw)

	const cap = 64
	const extra = 20

	// Hold `cap` sockets parked in their handshakes first.
	conns := make([]net.Conn, 0, cap+extra)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	// dialHeld connects and keeps the socket open without writing (the daemon
	// parks it in auth.ServerEstablish). It returns false on a dial error so the
	// expected-refusal count can be derived from what actually connected.
	dialHeld := func() bool {
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			return false
		}
		conns = append(conns, c)
		return true
	}
	connected := 0
	for i := 0; i < cap; i++ {
		if dialHeld() {
			connected++
		}
	}
	// Let the first `cap` connections be accepted and park before any excess
	// arrives, so the in-cap ones cannot be starved by the excess.
	deadlinePark := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadlinePark) {
		if n, _, _ := countOverloaded(t, logw.String()); n == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n, _, _ := countOverloaded(t, logw.String()); n != 0 {
		t.Fatalf("in-cap connections were refused before the budget filled: %d overloaded lines with %d parked conns", n, connected)
	}
	inCap := connected

	// Now push `extra` more past the cap.
	for i := 0; i < extra; i++ {
		dialHeld()
	}
	want := len(conns) - inCap // every connection beyond the parked in-cap set is refused

	// Poll for the refusals to settle.
	var got int
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		got, _, _ = countOverloaded(t, logw.String())
		if got >= want {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	log := logw.String()
	if got != want {
		t.Fatalf("overloaded refusals = %d, want %d (connected=%d, in-cap parked=%d)\nlog tail:\n%s",
			got, want, len(conns), inCap, tail(log, 1500))
	}
	// A little settle time: nothing more should have been refused, proving the
	// 64 in-cap connections were held, not turned away.
	time.Sleep(200 * time.Millisecond)
	if got2, pend, lim := countOverloaded(t, logw.String()); got2 != want {
		t.Errorf("overloaded refusals drifted to %d, want %d (in-cap connections must not be refused)", got2, want)
	} else if want > 0 && (pend != "64" || lim != "64") {
		t.Errorf("overloaded line counts pending=%s limit=%s, want 64/64", pend, lim)
	}
	if !strings.Contains(log, "daemon serving") {
		t.Errorf("daemon did not start cleanly; log:\n%s", tail(log, 1500))
	}

	// Close every parked socket BEFORE cancelling so the handlers blocked in
	// auth.ServerEstablish see EOF and return at once; otherwise the daemon's
	// drain waits for each parked handshake to hit its (10s) auth timeout.
	for _, c := range conns {
		_ = c.Close()
	}
	cancel()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Errorf("daemon did not exit after closing sockets and cancelling")
	}
}

// TestW6gAuthTimeoutZeroInDaemon pins the CLI contract: a daemon refuses
// --auth-timeout 0 by name, while a one-shot stdio serve keeps 0 legal (proved
// by reaching a later, unrelated validation failure rather than the
// auth-timeout refusal).
func TestW6gAuthTimeoutZeroInDaemon(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := dir + "/clients.json"
	writeClientsFile(t, clients, alice)

	t.Run("daemon refuses auth-timeout 0", func(t *testing.T) {
		addr := reserveAddr(t, phaseWBase)
		err := runContext(context.Background(), []string{
			"serve", "--daemon", "--addr", addr,
			"--client-key-file", clients, "--auth-timeout", "0",
		}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil || !strings.Contains(err.Error(), authTimeoutZeroDaemonMsg) {
			t.Fatalf("daemon + --auth-timeout 0: err = %v, want the named refusal %q", err, authTimeoutZeroDaemonMsg)
		}
	})

	t.Run("one-shot stdio serve keeps auth-timeout 0 legal", func(t *testing.T) {
		// A one-shot stdio serve with --auth-timeout 0 and no seed must fail on
		// the later seed requirement, proving it was NOT refused for auth-timeout.
		addr := reserveAddr(t, phaseWBase)
		err := runContext(context.Background(), []string{
			"serve", "--addr", addr, "--auth-timeout", "0",
		}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil {
			t.Fatal("expected the seed-required refusal, got nil (would hang otherwise)")
		}
		if strings.Contains(err.Error(), "auth-timeout") {
			t.Fatalf("one-shot serve refused --auth-timeout 0 (must stay legal): err = %v", err)
		}
		if !strings.Contains(err.Error(), "seed required") {
			t.Fatalf("err = %v, want the later 'seed required' validation to win", err)
		}
	})
}

// tail returns the last n bytes of s (for failure messages).
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
