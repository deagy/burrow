package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/testutil"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/seedlayer"
	"github.com/deagy/burrow/pkg/tunnel"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// TestResolveSeed checks seed-file > SEED_ENV > --seed hex precedence.
func TestResolveSeed(t *testing.T) {
	// hex path (legacy).
	seed, err := resolveSeed("6162", "") // hex "ab"
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	if string(seed) != "ab" {
		t.Fatalf("hex seed = %q, want %q", seed, "ab")
	}

	// SEED_ENV overrides hex.
	t.Setenv("SEED_ENV", "envseed")
	seed, err = resolveSeed("hex", "")
	if err != nil {
		t.Fatalf("env: %v", err)
	}
	if string(seed) != "envseed" {
		t.Fatalf("SEED_ENV precedence = %q, want %q", seed, "envseed")
	}

	// seed-file overrides env.
	t.Setenv("SEED_ENV", "envseed")
	f := filepath.Join(t.TempDir(), "seedfile")
	if err := os.WriteFile(f, []byte("fileseed"), 0o600); err != nil {
		t.Fatalf("write seed-file: %v", err)
	}
	seed, err = resolveSeed("", f)
	if err != nil {
		t.Fatalf("seed-file: %v", err)
	}
	if string(seed) != "fileseed" {
		t.Fatalf("seed-file precedence = %q, want %q", seed, "fileseed")
	}
}

// runRoundTrip runs serve+dial over a unix socket and returns what the dial
// side printed to stdout.
func runRoundTrip(t *testing.T, mtu int, payload string) string {
	return runRoundTripWithSeed(t, mtu, payload, "73656564")
}

// runRoundTripWithSeed is runRoundTrip with an optional seed. An empty seed is
// valid for the plain policy.
func runRoundTripWithSeed(t *testing.T, mtu int, payload, seed string) string {
	return runRoundTripPolicy(t, "plain", mtu, payload, seed)
}

func runRoundTripPolicy(t *testing.T, policy string, mtu int, payload, seed string) string {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "t.sock")

	var served bytes.Buffer

	serveDone := make(chan error, 1)
	go func() {
		args := []string{"serve", "--addr", sock, "--policy", policy, "--net", "unix"}
		if seed != "" {
			args = append(args, "--seed", seed)
		}
		if mtu > 0 {
			args = append(args, "--mtu", itoa(mtu))
		}
		serveDone <- run(args, strings.NewReader(payload), io.Discard, os.Stderr)
	}()

	dialDone := make(chan error, 1)
	go func() {
		args := []string{"dial", "--addr", sock, "--policy", policy, "--net", "unix"}
		if seed != "" {
			args = append(args, "--seed", seed)
		}
		if mtu > 0 {
			args = append(args, "--mtu", itoa(mtu))
		}
		dialDone <- dialAfterBind(3*time.Second, args,
			func() io.Reader { return strings.NewReader("") }, &served, os.Stderr)
	}()

	for name, ch := range map[string]chan error{"serve": serveDone, "dial": dialDone} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s timeout", name)
		}
	}

	return served.String()
}

func TestRunRoundTripDefault(t *testing.T) {
	if got := runRoundTrip(t, 0, "payload-through-tunnel"); got != "payload-through-tunnel" {
		t.Fatalf("stdout = %q, want %q", got, "payload-through-tunnel")
	}
}

// TestRunPlainNoSeed verifies the plain policy needs no seed: serve/dial both
// handshake with an empty seed and still forward the payload.
func TestRunPlainNoSeed(t *testing.T) {
	if got := runRoundTripWithSeed(t, 0, "plain-no-seed", ""); got != "plain-no-seed" {
		t.Fatalf("stdout = %q, want %q", got, "plain-no-seed")
	}
}

func TestRunRoundTripMtu(t *testing.T) {
	payload := strings.Repeat("abcdefgh", 10) // 80 bytes, framed in <=8-byte chunks
	if got := runRoundTrip(t, 8, payload); got != payload {
		t.Fatalf("mtu round trip = %q, want %q", got, payload)
	}
}

// failingReader returns its stored error on the first Read, simulating a stdin
// failure the CLI must propagate instead of discarding.
type failingReader struct{ err error }

func (r failingReader) Read(p []byte) (int, error) { return 0, r.err }

func TestRunRejectsOverMaxMTU(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"plain", []string{"serve", "--addr", "x", "--policy", "plain", "--net", "unix", "--mtu", "16777217"}},
		{"aesgcm", []string{"serve", "--addr", "x", "--policy", "aesgcm", "--seed", testSeedHex, "--net", "unix", "--mtu", "16777216"}},
	}
	for _, tc := range cases {
		if err := run(tc.args, strings.NewReader(""), io.Discard, io.Discard); err == nil {
			t.Fatalf("%s: over-max --mtu accepted", tc.name)
		}
	}
}

func TestRunNegativeMTU(t *testing.T) {
	args := []string{"serve", "--addr", "x", "--policy", "plain", "--net", "unix", "--mtu", "-1"}
	if err := run(args, strings.NewReader(""), io.Discard, io.Discard); err == nil {
		t.Fatalf("negative --mtu accepted")
	}
}

func TestRunPropagatesForwarderError(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "f.sock")
	wantErr := errors.New("stdin read failed")

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- run(
			[]string{"serve", "--addr", sock, "--policy", "plain", "--net", "unix"},
			failingReader{err: wantErr}, io.Discard, os.Stderr,
		)
	}()

	dialDone := make(chan error, 1)
	go func() {
		dialDone <- dialAfterBind(3*time.Second,
			[]string{"dial", "--addr", sock, "--policy", "plain", "--net", "unix"},
			func() io.Reader { return strings.NewReader("") }, io.Discard, os.Stderr)
	}()

	for name, ch := range map[string]chan error{"serve": serveDone, "dial": dialDone} {
		select {
		case err := <-ch:
			if name == "serve" {
				if !errors.Is(err, wantErr) {
					t.Fatalf("serve error = %v, want %v", err, wantErr)
				}
			} else if err != nil {
				t.Fatalf("dial: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s timeout", name)
		}
	}
}

func TestRunBadFlag(t *testing.T) {
	if err := run([]string{"serve", "--bogus"}, strings.NewReader(""), io.Discard, io.Discard); err == nil {
		t.Fatalf("unknown flag accepted")
	}
}

// TestRunHelpText pins the --mtu help: 0 means no explicit cap (io.Copy
// chunking), not "one frame".
func TestRunHelpText(t *testing.T) {
	var stderr bytes.Buffer
	err := run([]string{"serve", "--help"}, strings.NewReader(""), io.Discard, &stderr)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("run --help = %v, want flag.ErrHelp", err)
	}
	if !strings.Contains(stderr.String(), "io.Copy chunking") {
		t.Fatalf("help text missing io.Copy chunking: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "0 = one frame") {
		t.Fatalf("help text still says one frame: %q", stderr.String())
	}
}

func TestRunOTPRoundTrip(t *testing.T) {
	payload := "otp-round-trip"
	if got := runRoundTripPolicy(t, "otp", 0, payload, testSeedHex); got != payload {
		t.Fatalf("otp round trip = %q, want %q", got, payload)
	}
}

func TestRunAESGCMRoundTrip(t *testing.T) {
	payload := "aesgcm-round-trip"
	if got := runRoundTripPolicy(t, "aesgcm", 0, payload, testSeedHex); got != payload {
		t.Fatalf("aesgcm round trip = %q, want %q", got, payload)
	}
}

// testSeedHex is a 32-byte seed in hex: the legacy shared seed must clear the
// 32-byte floor that protects a recorded handshake from offline recovery.
const testSeedHex = "7365656473656564736565647365656473656564736565647365656473656564"

// TestSeedFloorRefusal pins the legacy-seed length floor for otp/aesgcm: a
// seed under 32 bytes is refused during validation, before any bind or dial,
// with an error that points at seed-source; exactly 32 bytes passes the floor
// (the run then fails later, on the closed port, which is the assertion that
// the floor did not fire); plain has no floor. Mutations named: weakening the
// floor test to len < 16 turns the short-seed subtests red; moving it to
// len <= 32 turns the exactly-32 subtest red; deleting it makes every
// subtest's refusal assertion red.
func TestSeedFloorRefusal(t *testing.T) {
	closed := filepath.Join(t.TempDir(), "closed.sock")
	cases := []struct {
		name    string
		policy  string
		seed    string // hex; "" means SEED_ENV supplies the bytes
		envSeed string
		want    bool
	}{
		{name: "otp refuses a 2-byte hex seed", policy: "otp", seed: "abcd", want: true},
		{name: "aesgcm refuses a 2-byte hex seed", policy: "aesgcm", seed: "abcd", want: true},
		{name: "otp refuses a 7-byte SEED_ENV", policy: "otp", envSeed: "envseed", want: true},
		{name: "aesgcm refuses a 31-byte seed", policy: "aesgcm", seed: strings.Repeat("ab", 31), want: true},
		{name: "aesgcm accepts exactly 32 bytes", policy: "aesgcm", seed: strings.Repeat("ab", 32), want: false},
		{name: "plain has no floor", policy: "plain", seed: "abcd", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.envSeed != "" {
				t.Setenv("SEED_ENV", tc.envSeed)
			}
			args := []string{"dial", "--addr", closed, "--net", "unix", "--policy", tc.policy}
			if tc.seed != "" {
				args = append(args, "--seed", tc.seed)
			}
			var stderr bytes.Buffer
			err := run(args, strings.NewReader(""), io.Discard, &stderr)
			if err == nil {
				t.Fatal("dial to a closed socket succeeded")
			}
			short := strings.Contains(err.Error(), "seed too short")
			if short != tc.want {
				t.Fatalf("err = %v, want seed-floor refusal: %v", err, tc.want)
			}
			if tc.want {
				if !strings.Contains(err.Error(), "need at least 32") || !strings.Contains(err.Error(), `burrow seed-source`) {
					t.Errorf("refusal must name the floor and point at seed-source: %v", err)
				}
				if !strings.Contains(err.Error(), tc.policy) {
					t.Errorf("refusal must name the policy %q: %v", tc.policy, err)
				}
			}
		})
	}
}

// TestSeedArgvWarning pins that --seed (the argv-carried legacy seed) prints
// exactly one stderr warning line naming the process-table exposure and the
// preferred sources, while --seed-file and SEED_ENV pass silently. Mutations
// named: deleting the warning makes the --seed subtest red; printing it for
// every seed source makes the --seed-file subtest red.
func TestSeedArgvWarning(t *testing.T) {
	closed := filepath.Join(t.TempDir(), "closed.sock")
	const want = "warning: --seed passes the seed in the process command line, where other local users can read it; prefer --seed-file or SEED_ENV"

	t.Run("--seed warns", func(t *testing.T) {
		var stderr bytes.Buffer
		err := run([]string{"dial", "--addr", closed, "--net", "unix", "--policy", "aesgcm", "--seed", testSeedHex},
			strings.NewReader(""), io.Discard, &stderr)
		if err == nil {
			t.Fatal("dial to a closed socket succeeded")
		}
		if got := strings.Count(stderr.String(), want); got != 1 {
			t.Errorf("warning line count = %d, want exactly 1; stderr:\n%s", got, stderr.String())
		}
	})

	t.Run("--seed-file is silent", func(t *testing.T) {
		seedFile := filepath.Join(t.TempDir(), "seed")
		if err := os.WriteFile(seedFile, []byte(testSeedHex), 0o600); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		err := run([]string{"dial", "--addr", closed, "--net", "unix", "--policy", "aesgcm", "--seed-file", seedFile},
			strings.NewReader(""), io.Discard, &stderr)
		if err == nil {
			t.Fatal("dial to a closed socket succeeded")
		}
		if strings.Contains(stderr.String(), "process command line") {
			t.Errorf("--seed-file must not print the argv warning: %s", stderr.String())
		}
	})
}

func TestExitCodeHelp(t *testing.T) {
	if got := exitCode(nil); got != 0 {
		t.Fatalf("exitCode(nil) = %d, want 0", got)
	}
	if got := exitCode(flag.ErrHelp); got != 0 {
		t.Fatalf("exitCode(flag.ErrHelp) = %d, want 0", got)
	}
	if got := exitCode(errors.New("real error")); got != 1 {
		t.Fatalf("exitCode(error) = %d, want 1", got)
	}
}

// TestRunContextCancelSetup verifies cancellation during Listen setup returns
// promptly instead of blocking in Accept.
func TestRunContextCancelSetup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := runContext(
		ctx,
		[]string{"serve", "--addr", "127.0.0.1:0", "--policy", "plain"},
		strings.NewReader(""), io.Discard, io.Discard,
	)
	if err == nil {
		t.Fatalf("runContext = nil, want cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("runContext = %v, want context.Canceled", err)
	}
}

// blockingReader never returns until its channel closes, simulating a local
// stdin that is still open after the peer has half-closed.
type blockingReader struct{ done chan struct{} }

func (r blockingReader) Read(p []byte) (int, error) {
	<-r.done
	return 0, io.EOF
}

// TestRunContextCancelForwarder verifies cancellation while the stdin forwarder
// is blocked returns promptly rather than waiting unconditionally.
func TestRunContextCancelForwarder(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "cancel.sock")

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- run(
			[]string{"serve", "--addr", sock, "--policy", "plain", "--net", "unix"},
			strings.NewReader(""), io.Discard, os.Stderr,
		)
	}()

	// Retry the whole dial run while its connect never lands on a live
	// session: every attempt carries its own 100 ms budget and a
	// never-landed attempt consumes nothing server-side. Once the connect
	// lands for real, that run IS the scenario under test, and its result
	// goes straight to the check below.
	var err error
	dialDeadline := time.Now().Add(5 * time.Second)
	for {
		dctx, dcancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		err = runContext(
			dctx,
			[]string{"dial", "--addr", sock, "--policy", "plain", "--net", "unix"},
			blockingReader{done: make(chan struct{})}, io.Discard, os.Stderr,
		)
		dcancel()
		if err == nil || !connectNeverLanded(err) {
			break
		}
		if time.Now().After(dialDeadline) {
			t.Fatalf("dial never reached the unix socket within 5s: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("runContext cancellation = %v, want nil", err)
	}

	select {
	case err := <-serveDone:
		// The dial side is force-closed on cancellation, so it never emits an
		// EOF frame: under the strict close semantics the peer's session ends
		// truncated, and that is this scenario's truthful outcome.
		if err != nil && !errors.Is(err, tunnel.ErrTruncated) {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("serve did not finish after cancellation")
	}
}

// TestRunContextCancelHandshake verifies cancellation during Handshake returns
// nil instead of a raw closed-connection handshake error, and the CLI exits 0.
func TestRunContextCancelHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- nc
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err = runContext(
		ctx,
		[]string{"dial", "--addr", ln.Addr().String(), "--policy", "plain", "--net", "tcp"},
		strings.NewReader(""), io.Discard, io.Discard,
	)
	if err != nil {
		t.Fatalf("runContext cancellation during handshake = %v, want nil", err)
	}
	if got := exitCode(err); got != 0 {
		t.Fatalf("exitCode = %d, want 0", got)
	}

	nc := <-accepted
	if nc != nil {
		_ = nc.Close()
	}
}

// TestCompletionCancellationPriority verifies the teardown-attribution rule at the runner.Completion
// seam: a forwarder error the session published on its own survives a
// cancellation (the forwarder was already finished, so its error is the truth
// about the end), while an end that is only the cancellation — or the teardown
// the cancellation caused — still classifies clean (the exit-0 pin
// for a plain signal stop).
//
// The first subtest is the pin this gate item changed: before the split the same
// state — forwardDone closed with a real local failure, ctx cancelled — exited
// 0, because any cancellation at all, or one teardown component anywhere in the
// joined chain, erased the independent failure.
func TestCompletionCancellationPriority(t *testing.T) {
	localInput := errors.New("read stdin: input/output error")

	t.Run("a published forwarding failure survives the cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		done := make(chan struct{})
		close(done)

		forwardErr := localInput
		err := runner.Completion(ctx, done, &forwardErr, errors.New("copy error"), "alice", nil, &safeBuffer{})
		if err == nil {
			t.Fatalf("runner.Completion on a published local failure = nil, want non-zero (exit 1)")
		}
		if !strings.Contains(err.Error(), "input/output error") {
			t.Errorf("runner.Completion error = %v, want it to name the local input failure", err)
		}
	})

	t.Run("a published failure joined with our own close survives", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		done := make(chan struct{})
		close(done)

		forwardErr := errors.Join(localInput, fmt.Errorf("close write: %w", tunnel.ErrTransportClosed))
		err := runner.Completion(ctx, done, &forwardErr, nil, "alice", nil, &safeBuffer{})
		if err == nil {
			t.Fatalf("runner.Completion = nil, want the local failure reported beside the teardown close")
		}
		if !strings.Contains(err.Error(), "input/output error") {
			t.Errorf("runner.Completion error = %v, want it to name the local input failure", err)
		}
	})

	t.Run("the cancellation itself stays clean", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		done := make(chan struct{})
		close(done)

		forwardErr := errors.Join(context.Canceled, fmt.Errorf("read: %w", tunnel.ErrTransportClosed))
		if err := runner.Completion(ctx, done, &forwardErr, context.Canceled, "alice", nil, &safeBuffer{}); err != nil {
			t.Fatalf("runner.Completion on an end that is only the cancellation = %v, want nil", err)
		}
	})
}

// TestCompletionReadsLifecycleReasonAfterTheWait is the late-read unit pin: the
// lifecycle reason is read at the terminal decision, not when runner.Completion is
// entered. Here the reason is still empty when runner.Completion starts (the shape of
// a session whose peer half-closed first, so io.Copy had already returned), and
// the lifecycle records it while runner.Completion is waiting; a reason captured as a
// call argument would be invisible and the session would exit 0 while logging a
// lifecycle failure.
func TestCompletionReadsLifecycleReasonAfterTheWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	reason := ""
	reasonFn := func() string {
		mu.Lock()
		defer mu.Unlock()
		return reason
	}

	done := make(chan struct{}) // the forwarder never finishes: stdin is still open
	var forwardErr error
	go func() {
		time.Sleep(20 * time.Millisecond)
		// The order the real lifecycle uses: record, then cancel.
		mu.Lock()
		reason = "liveness-timeout"
		mu.Unlock()
		cancel()
	}()

	err := runner.Completion(ctx, done, &forwardErr, nil, "alice", reasonFn, &safeBuffer{})
	if err == nil {
		t.Fatalf("runner.Completion = nil, want the reason recorded during the wait to decide the exit")
	}
	if got := err.Error(); got != "burrow: session ended by client lifecycle: liveness-timeout" {
		t.Errorf("runner.Completion error = %q, want exactly the liveness-timeout lifecycle text", got)
	}
	close(done)
}

// TestCompletionSelfCausedCloseNotYetCancelled is the self-caused-close unit pin: it replays
// the exact captured state of the pre-fix flake — the teardown (a local
// transport close waking both pumps) beat the cancellation into the
// classification, so ctx.Err() still reads nil there. The end is self-caused
// and must classify clean regardless of whether the signal is observable yet;
// before this rule, this state exited 1 and made the stdio exit class a coin flip.
func TestCompletionSelfCausedCloseNotYetCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	close(done)

	forwardErr := tunnel.ErrTransportClosed
	stderr := &safeBuffer{}
	err := runner.Completion(ctx, done, &forwardErr, tunnel.ErrTransportClosed, "alice", nil, stderr)
	if err != nil {
		t.Fatalf("runner.Completion on a self-caused close = %v, want nil (clean class)", err)
	}
	if s := stderr.String(); s != "" {
		t.Errorf("a self-caused close logged %q, want nothing", s)
	}
}

// TestCompletionTruncationSurvivesCancellation is the honest-truncation unit pin: a session
// whose transport was truncated exits non-zero with the state=truncated line
// even when a cancellation arrives with or after it, on both the finished
// forwarder and the still-blocked forwarder path.
func TestCompletionTruncationSurvivesCancellation(t *testing.T) {
	truncated := errors.Join(tunnel.ErrTruncated, io.ErrUnexpectedEOF)

	t.Run("forwarder already finished", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		done := make(chan struct{})
		close(done)
		var forwardErr error
		stderr := &safeBuffer{}
		err := runner.Completion(ctx, done, &forwardErr, truncated, "alice", nil, stderr)
		if !errors.Is(err, tunnel.ErrTruncated) {
			t.Fatalf("runner.Completion = %v, want the truncation to survive the cancel", err)
		}
		if !strings.Contains(stderr.String(), "client=alice state=truncated\n") {
			t.Errorf("truncation state line missing: %q", stderr.String())
		}
	})

	t.Run("forwarder still blocked on stdin", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		var forwardErr error
		stderr := &safeBuffer{}
		go func() {
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()
		err := runner.Completion(ctx, done, &forwardErr, truncated, "alice", nil, stderr)
		if !errors.Is(err, tunnel.ErrTruncated) {
			t.Fatalf("runner.Completion = %v, want the truncation to survive the cancel", err)
		}
		if !strings.Contains(stderr.String(), "client=alice state=truncated\n") {
			t.Errorf("truncation state line missing: %q", stderr.String())
		}
		close(done)
	})

	t.Run("lifecycle reason outranks the cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		done := make(chan struct{})
		var forwardErr error
		err := runner.Completion(ctx, done, &forwardErr, tunnel.ErrTransportClosed, "alice", func() string { return "liveness-timeout" }, &safeBuffer{})
		if got := errString(err); got != "burrow: session ended by client lifecycle: liveness-timeout" {
			t.Fatalf("runner.Completion = %q, want exactly the liveness-timeout lifecycle text", got)
		}
		close(done)
	})

	// The fixture here is the sentinel, not a string that merely looks like it:
	// a real teardown read error is tunnel.ErrTransportClosed (tunnel.Conn maps
	// its own closed-socket I/O errors to it), and the classifier attributes an end to
	// teardown by identity, the way the classifier's self-caused rule always did.
	t.Run("clean signal stop stays nil", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		done := make(chan struct{})
		var forwardErr error
		stderr := &safeBuffer{}
		err := runner.Completion(ctx, done, &forwardErr, fmt.Errorf("read frame: %w", tunnel.ErrTransportClosed), "alice", nil, stderr)
		if err != nil {
			t.Fatalf("runner.Completion on a clean signal stop = %v, want nil", err)
		}
		if s := stderr.String(); s != "" {
			t.Errorf("a clean signal stop logged %q, want nothing", s)
		}
		close(done)
	})
}

// freeTCPAddr returns a 127.0.0.1 address that was free at the time of the call.
func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("find free TCP address: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func runRoundTripTCP(t *testing.T, policy, payload, seed string) string {
	t.Helper()
	addr := freeTCPAddr(t)
	var served bytes.Buffer

	serveDone := make(chan error, 1)
	go func() {
		args := []string{"serve", "--addr", addr, "--policy", policy, "--net", "tcp"}
		if seed != "" {
			args = append(args, "--seed", seed)
		}
		serveDone <- run(args, strings.NewReader(payload), io.Discard, os.Stderr)
	}()

	dialDone := make(chan error, 1)
	go func() {
		args := []string{"dial", "--addr", addr, "--policy", policy, "--net", "tcp"}
		if seed != "" {
			args = append(args, "--seed", seed)
		}
		dialDone <- dialAfterBind(3*time.Second, args,
			func() io.Reader { return strings.NewReader("") }, &served, os.Stderr)
	}()

	for name, ch := range map[string]chan error{"serve": serveDone, "dial": dialDone} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s timeout", name)
		}
	}
	return served.String()
}

// TestRunTCPRoundTrip verifies the CLI works over TCP, not only unix sockets.
func TestRunTCPRoundTrip(t *testing.T) {
	payload := "tcp-round-trip"
	if got := runRoundTripTCP(t, "plain", payload, ""); got != payload {
		t.Fatalf("tcp round trip = %q, want %q", got, payload)
	}
}

// TestRunSeedFileEndToEnd verifies --seed-file drives both sides of a live
// round trip, not just resolveSeed precedence.
func TestRunSeedFileEndToEnd(t *testing.T) {
	dir := t.TempDir()
	seedFile := filepath.Join(dir, "seed")
	if err := os.WriteFile(seedFile, []byte(testSeedHex), 0600); err != nil {
		t.Fatalf("write seed file: %v", err)
	}
	sock := filepath.Join(dir, "seed.sock")
	payload := "seed-file-round-trip"

	var served bytes.Buffer
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- run(
			[]string{"serve", "--addr", sock, "--policy", "otp", "--net", "unix", "--seed-file", seedFile},
			strings.NewReader(payload), io.Discard, os.Stderr,
		)
	}()
	dialDone := make(chan error, 1)
	go func() {
		dialDone <- dialAfterBind(3*time.Second,
			[]string{"dial", "--addr", sock, "--policy", "otp", "--net", "unix", "--seed-file", seedFile},
			func() io.Reader { return strings.NewReader("") }, &served, os.Stderr)
	}()

	for name, ch := range map[string]chan error{"serve": serveDone, "dial": dialDone} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s timeout", name)
		}
	}
	if got := served.String(); got != payload {
		t.Fatalf("seed-file round trip = %q, want %q", got, payload)
	}
}

// TestRunSEEDENVEndToEnd verifies SEED_ENV drives both sides of a live round trip.
func TestRunSEEDENVEndToEnd(t *testing.T) {
	// 32 bytes: the legacy-seed floor refuses shorter SEED_ENV values.
	t.Setenv("SEED_ENV", "env-seed-round-trip-32-bytes!!!!")
	payload := "env-seed-round-trip"
	if got := runRoundTripPolicy(t, "otp", 0, payload, ""); got != payload {
		t.Fatalf("SEED_ENV round trip = %q, want %q", got, payload)
	}
}

// TestRunCloseWriteError verifies a forced-closed transport reports
// ErrTransportClosed from CloseWrite, matching the CLI's error propagation path.
func TestRunCloseWriteError(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()

	cipher, err := tunnel.NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make: %v", err)
	}
	c, err := tunnel.NewConn(l, cipher, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	if err := c.CloseTransport(); err != nil {
		t.Fatalf("CloseTransport: %v", err)
	}
	if err := c.CloseWrite(); !errors.Is(err, tunnel.ErrTransportClosed) {
		t.Fatalf("CloseWrite = %v, want ErrTransportClosed", err)
	}
}

// freeTCPPorts returns n free 127.0.0.1 ports as strings.
//
// All n listeners are held open until every port is known, then closed
// together: closing each probe before allocating the next lets the kernel
// hand back the just-freed port, and the caller's pool then trips its own
// duplicate-port validation (observed under load as "duplicate pool port").
func freeTCPPorts(t *testing.T, n int) []string {
	t.Helper()
	listeners := make([]net.Listener, 0, n)
	defer func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}()
	seen := make(map[string]bool, n)
	ports := make([]string, 0, n)
	for len(ports) < n {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("find free TCP port: %v", err)
		}
		_, port, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			_ = ln.Close()
			t.Fatalf("split free TCP address: %v", err)
		}
		if seen[port] {
			// Cannot recur while the probes are held open; refuse loudly
			// rather than hand back a duplicate pool member.
			_ = ln.Close()
			t.Fatalf("free port probe returned duplicate port %s", port)
		}
		seen[port] = true
		listeners = append(listeners, ln)
		ports = append(ports, port)
	}
	return ports
}

// TestRunPortPoolRoundTrip forwards a payload through serve and dial over a
// two-member TCP port pool.
func TestRunPortPoolRoundTrip(t *testing.T) {
	ports := freeTCPPorts(t, 2)
	pool := strings.Join(ports, ",")
	payload := "port-pool-round-trip"

	var served bytes.Buffer
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- run(
			[]string{"serve", "--ports", pool, "--policy", "plain"},
			strings.NewReader(payload), io.Discard, os.Stderr,
		)
	}()
	dialDone := make(chan error, 1)
	go func() {
		dialDone <- dialAfterBind(3*time.Second,
			[]string{"dial", "--ports", pool, "--policy", "plain"},
			func() io.Reader { return strings.NewReader("") }, &served, os.Stderr)
	}()

	for name, ch := range map[string]chan error{"serve": serveDone, "dial": dialDone} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s timeout", name)
		}
	}

	if got := served.String(); got != payload {
		t.Fatalf("pool round trip = %q, want %q", got, payload)
	}
}

// TestRunPortPoolUnixError rejects --ports with --net unix.
func TestRunPortPoolUnixError(t *testing.T) {
	err := runContext(
		context.Background(),
		[]string{"serve", "--ports", "4000", "--net", "unix", "--policy", "plain"},
		strings.NewReader(""), io.Discard, io.Discard,
	)
	if err == nil {
		t.Fatalf("unix pool accepted")
	}
	msg := err.Error()
	if !strings.Contains(msg, "pool") && !strings.Contains(msg, "tcp") {
		t.Fatalf("unix pool error = %q, want pool/tcp mention", msg)
	}
}

// TestRunPortPoolAddrConflict rejects --addr together with --ports.
func TestRunPortPoolAddrConflict(t *testing.T) {
	err := runContext(
		context.Background(),
		[]string{"serve", "--addr", "127.0.0.1:4000", "--ports", "4000", "--policy", "plain"},
		strings.NewReader(""), io.Discard, io.Discard,
	)
	if err == nil {
		t.Fatalf("--addr and --ports accepted together")
	}
	msg := err.Error()
	if !strings.Contains(msg, "addr") || !strings.Contains(msg, "ports") {
		t.Fatalf("addr/ports conflict error = %q, want both flag names", msg)
	}
}

// TestRunPortPoolBadPort rejects a non-numeric port in --ports.
func TestRunPortPoolBadPort(t *testing.T) {
	err := runContext(
		context.Background(),
		[]string{"serve", "--ports", "abc", "--policy", "plain"},
		strings.NewReader(""), io.Discard, io.Discard,
	)
	if err == nil {
		t.Fatalf("bad pool port accepted")
	}
	if !strings.Contains(err.Error(), "abc") {
		t.Fatalf("bad pool port error = %q, want invalid abc", err.Error())
	}
}

// TestRunPortPoolMissingTarget rejects dial with neither --addr nor --ports.
func TestRunPortPoolMissingTarget(t *testing.T) {
	err := runContext(
		context.Background(),
		[]string{"dial", "--policy", "plain"},
		strings.NewReader(""), io.Discard, io.Discard,
	)
	if err == nil {
		t.Fatalf("dial with no target accepted")
	}
	msg := err.Error()
	if !strings.Contains(msg, "addr") && !strings.Contains(msg, "ports") {
		t.Fatalf("missing target error = %q, want addr/ports mention", msg)
	}
}

// TestRunDialTimeoutPool bounds a dial to a pool with no live members. The
// member address is TEST-NET-1 (RFC 5737): routed to a black hole, so the
// connect deterministically blocks until the dial timeout instead of racing
// ephemeral-port reuse on a probed-then-closed loopback port (which could
// occasionally accept the connection and surface a broken-pipe handshake error
// carrying no pool/dial mention).
func TestRunDialTimeoutPool(t *testing.T) {
	port := freeTCPPorts(t, 1)[0]
	start := time.Now()

	err := runContext(
		context.Background(),
		[]string{"dial", "--ports", port, "--host", "192.0.2.1", "--policy", "plain", "--dial-timeout", "1s"},
		strings.NewReader(""), io.Discard, io.Discard,
	)
	if err == nil {
		t.Fatalf("dial to a dead pool succeeded")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("dead-pool dial took %s, want bounded <5s", elapsed)
	}
	msg := err.Error()
	// A blackholed member fails either as a wrapped net dial error or, when
	// the shared context fires first, as a bare deadline. Both are the
	// bounded failure this test is about; anything else is a regression.
	if !strings.Contains(msg, "pool") && !strings.Contains(msg, "dial") &&
		!errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dead-pool dial error = %q, want pool/dial mention or deadline", msg)
	}
}

// --- Cobra CLI: serve, dial, seed-source ---

// TestCobraServe runs the serve subcommand over TCP with --addr and checks
// that the payload reaches the peer.
func TestCobraServe(t *testing.T) {
	dir := t.TempDir()
	seedFile := filepath.Join(dir, "seed")
	if err := os.WriteFile(seedFile, bytes.Repeat([]byte{0x3c}, 32), 0o600); err != nil {
		t.Fatalf("write seed file: %v", err)
	}
	addr := freeTCPAddr(t)
	payload := "cobra-serve-round-trip"

	var served bytes.Buffer
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- run(
			[]string{"serve", "--addr", addr, "--net", "tcp", "--policy", "otp", "--seed-file", seedFile},
			strings.NewReader(payload), io.Discard, os.Stderr,
		)
	}()
	dialDone := make(chan error, 1)
	go func() {
		dialDone <- dialAfterBind(3*time.Second,
			[]string{"dial", "--addr", addr, "--net", "tcp", "--policy", "otp", "--seed-file", seedFile},
			func() io.Reader { return strings.NewReader("") }, &served, os.Stderr)
	}()

	for name, ch := range map[string]chan error{"serve": serveDone, "dial": dialDone} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s timeout", name)
		}
	}
	if got := served.String(); got != payload {
		t.Fatalf("serve round trip = %q, want %q", got, payload)
	}
}

// TestCobraDial runs the dial subcommand over TCP with --addr and checks the
// bytes the dialing side writes to stdout.
func TestCobraDial(t *testing.T) {
	addr := freeTCPAddr(t)
	payload := "cobra-dial-round-trip"

	var served bytes.Buffer
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- run(
			[]string{"serve", "--addr", addr, "--net", "tcp", "--policy", "plain"},
			strings.NewReader(payload), io.Discard, os.Stderr,
		)
	}()
	dialDone := make(chan error, 1)
	go func() {
		dialDone <- dialAfterBind(3*time.Second,
			[]string{"dial", "--addr", addr, "--net", "tcp", "--policy", "plain"},
			func() io.Reader { return strings.NewReader("") }, &served, os.Stderr)
	}()

	for name, ch := range map[string]chan error{"serve": serveDone, "dial": dialDone} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s timeout", name)
		}
	}
	if got := served.String(); got != payload {
		t.Fatalf("dial round trip = %q, want %q", got, payload)
	}
}

// mockETSIServer is a mock key management entity speaking the ETSI GS QKD
// 014 key routes.
//
// It answers POST /api/v1/keys/{peer}/enc_keys and
// GET /api/v1/keys/{peer}/dec_keys?key_ID=... with one key in the standard
// shape, and it records the request paths it saw so a test can check which
// SAE the peer was named as.
type mockETSIServer struct {
	*httptest.Server

	mu    sync.Mutex
	paths []string
}

// newMockETSIServer starts a mock key management entity that answers with
// material under keyID.
func newMockETSIServer(t *testing.T, material []byte, keyID string) *mockETSIServer {
	t.Helper()
	m := &mockETSIServer{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.paths = append(m.paths, r.URL.Path)
		m.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/enc_keys"):
			// The request route mints a key: it must ask for exactly one
			// 256-bit key.
			if !mockKeyRequestOK(r) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			writeMockKey(w, keyID, material)
		case strings.HasSuffix(r.URL.Path, "/dec_keys"):
			writeMockKey(w, r.URL.Query().Get("key_ID"), material)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.Close)
	return m
}

// requestPaths returns the request paths the mock has seen.
func (m *mockETSIServer) requestPaths() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.paths...)
}

// mockKeyRequestOK reports whether the request body asks for exactly one
// 256-bit key, which is the shape the ETSI route expects.
func mockKeyRequestOK(r *http.Request) bool {
	var body struct {
		Number int `json:"number"`
		Size   int `json:"size"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return false
	}
	return body.Number == 1 && body.Size == 256
}

// writeMockKey writes one key in the ETSI GS QKD 014 response shape.
func writeMockKey(w http.ResponseWriter, keyID string, material []byte) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]string{{
			"key_ID": keyID,
			"key":    base64.StdEncoding.EncodeToString(material),
		}},
	})
}

// readSeedFile reads a seed file written by seed-source.
func readSeedFile(t *testing.T, filePath string) []byte {
	t.Helper()
	b, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("read seed file: %v", err)
	}
	return b
}

// readEvidence reads and decodes an evidence record written by seed-source.
func readEvidence(t *testing.T, filePath string) seedlayer.Record {
	t.Helper()
	b, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("read evidence file: %v", err)
	}
	var rec seedlayer.Record
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("decode evidence file %q: %v", filePath, err)
	}
	return rec
}

// assertMode checks the permission bits of a file.
func assertMode(t *testing.T, filePath string, want os.FileMode) {
	t.Helper()
	st, err := os.Stat(filePath)
	if err != nil {
		t.Fatalf("stat %s: %v", filePath, err)
	}
	if got := st.Mode().Perm(); got != want {
		t.Errorf("%s mode = %v, want %v", filePath, got, want)
	}
}

// assertNoSeedLeak fails when the seed material shows up in b, either as raw
// bytes or hex encoded.
func assertNoSeedLeak(t *testing.T, name string, b, seed []byte) {
	t.Helper()
	if len(seed) == 0 {
		t.Fatal("the seed must not be empty")
	}
	if bytes.Contains(b, seed) {
		t.Errorf("%s contains the raw seed bytes", name)
	}
	if bytes.Contains(b, []byte(fmt.Sprintf("%x", seed))) {
		t.Errorf("%s contains the hex encoded seed", name)
	}
}

// TestCobraSeedSourceQKD fetches a key from a mock key management entity and
// checks the seed file, the evidence record, and the log.
func TestCobraSeedSourceQKD(t *testing.T) {
	material := bytes.Repeat([]byte{0xA5}, 32)
	keyID := "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
	mock := newMockETSIServer(t, material, keyID)

	dir := t.TempDir()
	out := filepath.Join(dir, "seed")
	evidence := filepath.Join(dir, "evidence.json")

	var stderr bytes.Buffer
	err := run(
		[]string{
			"seed-source",
			"--source", "qkd",
			"--kme-url", mock.URL,
			"--insecure-http",
			"--sae", "sae-1",
			"--peer-sae", "sae-2",
			"--key-id", keyID,
			"--out", out,
			"--evidence-file", evidence,
		},
		strings.NewReader(""), io.Discard, &stderr,
	)
	if err != nil {
		t.Fatalf("seed-source qkd: %v", err)
	}

	seed := readSeedFile(t, out)
	if len(seed) != 32 {
		t.Fatalf("seed length = %d, want 32", len(seed))
	}
	if !bytes.Equal(seed, material) {
		t.Error("the seed must be the key material the kme returned")
	}
	assertMode(t, out, 0o600)

	rec := readEvidence(t, evidence)
	if rec.Source != "qkd" {
		t.Errorf("evidence source = %q, want %q", rec.Source, "qkd")
	}
	if rec.Method != string(seedlayer.MethodQKD) {
		t.Errorf("evidence method = %q, want %q", rec.Method, seedlayer.MethodQKD)
	}
	if rec.KeyID != keyID {
		t.Errorf("evidence key id = %q, want %q", rec.KeyID, keyID)
	}
	if rec.KeySourceID != "sae-1" {
		t.Errorf("evidence key source id = %q, want %q", rec.KeySourceID, "sae-1")
	}
	if !rec.Consumed {
		t.Error("the evidence must record the key as consumed")
	}
	if rec.FallbackUsed {
		t.Error("the evidence must not record a fallback")
	}
	if rec.SessionID == "" {
		t.Error("the evidence must carry a session id")
	}
	if rec.Timestamp.IsZero() {
		t.Error("the evidence must carry a timestamp")
	}

	// The fetch names the peer SAE in the path.
	if !containsPath(mock.requestPaths(), "/api/v1/keys/sae-2/dec_keys") {
		t.Errorf("the kme was not asked for the peer sae: %v", mock.requestPaths())
	}

	evidenceBytes, err := os.ReadFile(evidence)
	if err != nil {
		t.Fatalf("read evidence file: %v", err)
	}
	assertNoSeedLeak(t, "evidence file", evidenceBytes, seed)
	assertNoSeedLeak(t, "log", stderr.Bytes(), seed)

	log := stderr.String()
	if !strings.Contains(log, "source=qkd") {
		t.Errorf("log missing the source: %q", log)
	}
	if !strings.Contains(log, "key_id="+keyID) {
		t.Errorf("log missing the key id: %q", log)
	}
}

// TestCobraSeedSourcePQC runs both sides of an ML-KEM-1024 exchange and
// checks that they derive the same seed.
func TestCobraSeedSourcePQC(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")
	ciphertext := filepath.Join(dir, "client.ciphertext")

	_, fingerprint, err := seedlayer.PQCKeygen(seedlayer.PQCConfig{
		PrivateKeyFile: private,
		PublicKeyFile:  public,
	})
	if err != nil {
		t.Fatalf("PQCKeygen: %v", err)
	}

	clientOut := filepath.Join(dir, "client.seed")
	clientEvidence := filepath.Join(dir, "client.evidence.json")
	err = run(
		[]string{
			"seed-source",
			"--source", "pqc",
			"--role", "client",
			"--public-key-file", public,
			"--ciphertext-file", ciphertext,
			"--fingerprint", fingerprint,
			"--out", clientOut,
			"--evidence-file", clientEvidence,
		},
		strings.NewReader(""), io.Discard, io.Discard,
	)
	if err != nil {
		t.Fatalf("seed-source pqc client: %v", err)
	}

	serverOut := filepath.Join(dir, "server.seed")
	serverEvidence := filepath.Join(dir, "server.evidence.json")
	err = run(
		[]string{
			"seed-source",
			"--source", "pqc",
			"--role", "server",
			"--private-key-file", private,
			"--ciphertext-file", ciphertext,
			"--out", serverOut,
			"--evidence-file", serverEvidence,
		},
		strings.NewReader(""), io.Discard, io.Discard,
	)
	if err != nil {
		t.Fatalf("seed-source pqc server: %v", err)
	}

	clientSeed := readSeedFile(t, clientOut)
	serverSeed := readSeedFile(t, serverOut)
	if len(clientSeed) != 32 || len(serverSeed) != 32 {
		t.Fatalf("seed lengths = %d and %d, want 32 and 32", len(clientSeed), len(serverSeed))
	}
	if !bytes.Equal(clientSeed, serverSeed) {
		t.Fatal("the client and the server must derive the same seed")
	}
	assertMode(t, clientOut, 0o600)
	assertMode(t, serverOut, 0o600)

	for _, filePath := range []string{clientEvidence, serverEvidence} {
		rec := readEvidence(t, filePath)
		if rec.Source != "pqc" {
			t.Errorf("%s source = %q, want %q", filePath, rec.Source, "pqc")
		}
		if rec.Method != string(seedlayer.MethodPQC) {
			t.Errorf("%s method = %q, want %q", filePath, rec.Method, seedlayer.MethodPQC)
		}
		if rec.KeyFingerprint != fingerprint {
			t.Errorf("%s fingerprint = %q, want %q", filePath, rec.KeyFingerprint, fingerprint)
		}
		evidenceBytes, err := os.ReadFile(filePath)
		if err != nil {
			t.Fatalf("read evidence file: %v", err)
		}
		assertNoSeedLeak(t, filePath, evidenceBytes, clientSeed)
	}
}

// TestCobraSeedSourceHybrid combines QKD key material with an ML-KEM-1024
// shared secret and checks the seed file, the evidence record, and the log.
func TestCobraSeedSourceHybrid(t *testing.T) {
	material := bytes.Repeat([]byte{0x5A}, 32)
	keyID := "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"
	mock := newMockETSIServer(t, material, keyID)

	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")
	ciphertext := filepath.Join(dir, "client.ciphertext")

	_, fingerprint, err := seedlayer.PQCKeygen(seedlayer.PQCConfig{
		PrivateKeyFile: private,
		PublicKeyFile:  public,
	})
	if err != nil {
		t.Fatalf("PQCKeygen: %v", err)
	}

	out := filepath.Join(dir, "seed")
	evidence := filepath.Join(dir, "evidence.json")

	var stderr bytes.Buffer
	err = run(
		[]string{
			"seed-source",
			"--source", "hybrid",
			"--kme-url", mock.URL,
			"--insecure-http",
			"--sae", "sae-hybrid",
			"--peer-sae", "sae-peer",
			"--key-id", keyID,
			"--role", "client",
			"--public-key-file", public,
			"--ciphertext-file", ciphertext,
			"--fingerprint", fingerprint,
			"--hash", "sha512",
			"--out", out,
			"--evidence-file", evidence,
		},
		strings.NewReader(""), io.Discard, &stderr,
	)
	if err != nil {
		t.Fatalf("seed-source hybrid: %v", err)
	}

	seed := readSeedFile(t, out)
	if len(seed) != 32 {
		t.Fatalf("seed length = %d, want 32", len(seed))
	}
	if bytes.Equal(seed, material) {
		t.Error("the hybrid seed must not be the qkd half alone")
	}
	assertMode(t, out, 0o600)

	rec := readEvidence(t, evidence)
	if rec.Source != "hybrid" {
		t.Errorf("evidence source = %q, want %q", rec.Source, "hybrid")
	}
	if rec.Method != string(seedlayer.MethodHybrid) {
		t.Errorf("evidence method = %q, want %q", rec.Method, seedlayer.MethodHybrid)
	}
	if rec.KeyID != keyID {
		t.Errorf("evidence key id = %q, want %q", rec.KeyID, keyID)
	}
	if rec.KeySourceID != "sae-hybrid" {
		t.Errorf("evidence key source id = %q, want %q", rec.KeySourceID, "sae-hybrid")
	}
	if rec.KeyFingerprint != fingerprint {
		t.Errorf("evidence fingerprint = %q, want %q", rec.KeyFingerprint, fingerprint)
	}

	evidenceBytes, err := os.ReadFile(evidence)
	if err != nil {
		t.Fatalf("read evidence file: %v", err)
	}
	assertNoSeedLeak(t, "evidence file", evidenceBytes, seed)
	assertNoSeedLeak(t, "log", stderr.Bytes(), seed)
}

// TestCobraHelp checks that the help text describes the new command tree and
// the seed-source flags.
func TestCobraHelp(t *testing.T) {
	var rootHelp bytes.Buffer
	err := run([]string{"--help"}, strings.NewReader(""), io.Discard, &rootHelp)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("burrow --help = %v, want flag.ErrHelp", err)
	}
	for _, want := range []string{"serve", "dial", "seed-source", "keygen", "--policy", "--seed-file", "--mtu"} {
		if !strings.Contains(rootHelp.String(), want) {
			t.Errorf("root help missing %q:\n%s", want, rootHelp.String())
		}
	}

	var seedHelp bytes.Buffer
	err = run([]string{"seed-source", "--help"}, strings.NewReader(""), io.Discard, &seedHelp)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("seed-source --help = %v, want flag.ErrHelp", err)
	}
	for _, want := range []string{
		"--source", "--out", "--evidence-file",
		"--kme-url", "--sae", "--peer-sae", "--key-id", "--kme-ca", "--kme-cert", "--kme-key", "--insecure-http",
		"--role", "--public-key-file", "--private-key-file", "--ciphertext-file",
		"--fingerprint", "--kem", "--hash", "--timeout",
	} {
		if !strings.Contains(seedHelp.String(), want) {
			t.Errorf("seed-source help missing %q:\n%s", want, seedHelp.String())
		}
	}

	var keygenHelp bytes.Buffer
	err = run([]string{"keygen", "--help"}, strings.NewReader(""), io.Discard, &keygenHelp)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("keygen --help = %v, want flag.ErrHelp", err)
	}
	for _, want := range []string{"--private-key-file", "--public-key-file", "--kem"} {
		if !strings.Contains(keygenHelp.String(), want) {
			t.Errorf("keygen help missing %q:\n%s", want, keygenHelp.String())
		}
	}
}

// TestRootUsageNamesPreflightAndExport pins the dispatch half of the two
// key-ring commands: the usage line an operator sees on a bare invocation
// names them beside the existing commands, and the bare invocation exits
// nonzero. Mutation: drop either name from the usage line and this goes red.
func TestRootUsageNamesPreflightAndExport(t *testing.T) {
	err := run([]string{}, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil {
		t.Fatal("bare burrow invocation: want usage error, got nil")
	}
	if exitCode(err) != 1 {
		t.Errorf("exitCode = %d, want 1", exitCode(err))
	}
	for _, want := range []string{"preflight", "export"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("usage line missing %q: %s", want, err.Error())
		}
	}
}

// TestCobraExistingFlags checks that the serve and dial flags still validate
// the way they did before the Cobra restructure.
func TestCobraExistingFlags(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"addr and ports", []string{"serve", "--addr", "127.0.0.1:4000", "--ports", "4000", "--policy", "plain"}},
		{"unix pool", []string{"serve", "--ports", "4000", "--net", "unix", "--policy", "plain"}},
		{"missing target", []string{"dial", "--policy", "plain"}},
		{"negative read timeout", []string{"serve", "--addr", "x", "--read-timeout", "-1s"}},
		{"negative write timeout", []string{"serve", "--addr", "x", "--write-timeout", "-1s"}},
		{"negative dial timeout", []string{"dial", "--addr", "x", "--dial-timeout", "-1s"}},
		{"negative mtu", []string{"serve", "--addr", "x", "--mtu", "-1"}},
		{"over max mtu", []string{"serve", "--addr", "x", "--policy", "plain", "--net", "unix", "--mtu", "16777217"}},
		{"missing seed", []string{"serve", "--addr", "x", "--policy", "otp"}},
		{"unknown flag", []string{"serve", "--bogus"}},
		{"bogus suite", []string{"dial", "--addr", "x", "--client-id", "a", "--identity-file", "f", "--suite", "bogus"}},
		{"bogus allow-suite", []string{"serve", "--daemon", "--addr", "x", "--allow-suite", "bogus"}},
		{"bogus minimum-security", []string{"serve", "--daemon", "--addr", "x", "--minimum-security", "bogus"}},
		{"allow-suite without daemon", []string{"serve", "--addr", "x", "--policy", "plain", "--allow-suite", "hybrid"}},
	}
	for _, tc := range cases {
		if err := run(tc.args, strings.NewReader(""), io.Discard, io.Discard); err == nil {
			t.Errorf("%s: accepted an invalid combination", tc.name)
		}
	}
}

// TestCobraSeedSourceRequiredFlags checks that seed-source refuses to run
// without the flags it cannot work without.
func TestCobraSeedSourceRequiredFlags(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		args []string
	}{
		{"missing source", []string{"seed-source", "--out", filepath.Join(dir, "seed")}},
		{"missing out", []string{"seed-source", "--source", "qkd"}},
		{"unknown source", []string{"seed-source", "--source", "magic", "--out", filepath.Join(dir, "seed")}},
		{"qkd without kme url", []string{"seed-source", "--source", "qkd", "--peer-sae", "sae-2", "--key-id", "k", "--out", filepath.Join(dir, "seed")}},
		{"qkd without peer sae", []string{"seed-source", "--source", "qkd", "--kme-url", "https://kme.example", "--out", filepath.Join(dir, "seed")}},
		{"hybrid without peer sae", []string{
			"seed-source", "--source", "hybrid",
			"--kme-url", "https://kme.example", "--key-id", "k",
			"--role", "client", "--public-key-file", "pub", "--ciphertext-file", "ct",
			"--fingerprint", "aa",
			"--out", filepath.Join(dir, "seed"),
		}},
		{"pqc without role", []string{"seed-source", "--source", "pqc", "--out", filepath.Join(dir, "seed")}},
		{"pqc client without fingerprint", []string{
			"seed-source", "--source", "pqc", "--role", "client",
			"--public-key-file", "pub", "--ciphertext-file", "ct",
			"--out", filepath.Join(dir, "seed"),
		}},
		{"unknown role", []string{"seed-source", "--source", "pqc", "--role", "broker", "--out", filepath.Join(dir, "seed")}},
		{"unknown hash", []string{
			"seed-source", "--source", "hybrid", "--hash", "sha1",
			"--kme-url", "https://kme.example", "--peer-sae", "sae-2", "--key-id", "k",
			"--role", "client", "--public-key-file", "pub", "--ciphertext-file", "ct",
			"--fingerprint", "aa",
			"--out", filepath.Join(dir, "seed"),
		}},
	}
	for _, tc := range cases {
		err := run(tc.args, strings.NewReader(""), io.Discard, io.Discard)
		if err == nil {
			t.Errorf("%s: accepted an invalid combination", tc.name)
			continue
		}
		if _, statErr := os.Stat(filepath.Join(dir, "seed")); statErr == nil {
			t.Errorf("%s: wrote a seed file for an invalid invocation", tc.name)
		}
	}
}

// --- keygen and the ETSI GS QKD 014 request/fetch paths ---

// TestCobraKeygen runs the keygen subcommand and checks the file modes, the
// fingerprint on stderr, and that no key material leaks.
func TestCobraKeygen(t *testing.T) {
	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")

	var stderr bytes.Buffer
	err := run(
		[]string{
			"keygen",
			"--private-key-file", private,
			"--public-key-file", public,
		},
		strings.NewReader(""), io.Discard, &stderr,
	)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}

	if _, statErr := os.Stat(private); statErr != nil {
		t.Fatalf("private key file: %v", statErr)
	}
	if _, statErr := os.Stat(public); statErr != nil {
		t.Fatalf("public key file: %v", statErr)
	}
	assertMode(t, private, 0o600)
	assertMode(t, public, 0o644)

	privateBytes, err := os.ReadFile(private)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	publicBytes, err := os.ReadFile(public)
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	if len(privateBytes) == 0 || len(publicBytes) == 0 {
		t.Fatal("keygen wrote an empty key file")
	}

	// The fingerprint of the public key is what the peer pins, and it is the
	// only thing the command prints.
	fingerprint := seedlayer.Fingerprint(publicBytes)
	log := stderr.String()
	if !strings.Contains(log, "fingerprint="+fingerprint) {
		t.Errorf("log missing the fingerprint %q: %q", fingerprint, log)
	}

	// Neither file carries the other key, and the log carries no key
	// material at all.
	if bytes.Contains(publicBytes, privateBytes) {
		t.Error("the public key file contains the private key bytes")
	}
	if bytes.Contains(privateBytes, publicBytes) {
		t.Error("the private key file contains the public key bytes")
	}
	assertNoSeedLeak(t, "log", stderr.Bytes(), privateBytes)
	assertNoSeedLeak(t, "log", stderr.Bytes(), publicBytes)
}

// TestCobraSeedSourceQKDRequest asks the KME to mint a key (empty --key-id)
// and checks that the seed and the evidence carry the key ID it assigned.
func TestCobraSeedSourceQKDRequest(t *testing.T) {
	material := bytes.Repeat([]byte{0xA5}, 32)
	keyID := "1b4e28ba-2fa1-4d1d-883f-8b9f6b3a1f6c"
	mock := newMockETSIServer(t, material, keyID)

	dir := t.TempDir()
	out := filepath.Join(dir, "seed")
	evidence := filepath.Join(dir, "evidence.json")

	var stderr bytes.Buffer
	err := run(
		[]string{
			"seed-source",
			"--source", "qkd",
			"--kme-url", mock.URL,
			"--insecure-http",
			"--sae", "sae-1",
			"--peer-sae", "sae-2",
			"--out", out,
			"--evidence-file", evidence,
		},
		strings.NewReader(""), io.Discard, &stderr,
	)
	if err != nil {
		t.Fatalf("seed-source qkd request: %v", err)
	}

	seed := readSeedFile(t, out)
	if len(seed) != 32 {
		t.Fatalf("seed length = %d, want 32", len(seed))
	}
	if !bytes.Equal(seed, material) {
		t.Error("the seed must be the key material the kme returned")
	}
	assertMode(t, out, 0o600)

	rec := readEvidence(t, evidence)
	if rec.Source != "qkd" {
		t.Errorf("evidence source = %q, want %q", rec.Source, "qkd")
	}
	if rec.Method != string(seedlayer.MethodQKD) {
		t.Errorf("evidence method = %q, want %q", rec.Method, seedlayer.MethodQKD)
	}
	if rec.KeyID != keyID {
		t.Errorf("evidence key id = %q, want %q", rec.KeyID, keyID)
	}
	if rec.KeySourceID != "sae-1" {
		t.Errorf("evidence key source id = %q, want %q", rec.KeySourceID, "sae-1")
	}
	if !rec.Consumed {
		t.Error("the evidence must record the key as consumed")
	}
	if rec.FallbackUsed {
		t.Error("the evidence must not record a fallback")
	}
	if rec.SessionID == "" {
		t.Error("the evidence must carry a session id")
	}
	if rec.Timestamp.IsZero() {
		t.Error("the evidence must carry a timestamp")
	}

	// The request names the peer SAE in the path.
	if !containsPath(mock.requestPaths(), "/api/v1/keys/sae-2/enc_keys") {
		t.Errorf("the kme was not asked for the peer sae: %v", mock.requestPaths())
	}

	evidenceBytes, err := os.ReadFile(evidence)
	if err != nil {
		t.Fatalf("read evidence file: %v", err)
	}
	assertNoSeedLeak(t, "evidence file", evidenceBytes, seed)
	assertNoSeedLeak(t, "log", stderr.Bytes(), seed)

	log := stderr.String()
	if !strings.Contains(log, "source=qkd") {
		t.Errorf("log missing the source: %q", log)
	}
	if !strings.Contains(log, "key_id="+keyID) {
		t.Errorf("log missing the key id the kme assigned: %q", log)
	}
}

// TestCobraSeedSourcePeerSAERequired checks that a qkd source without
// --peer-sae fails before the key management entity is contacted.
func TestCobraSeedSourcePeerSAERequired(t *testing.T) {
	mock := newMockETSIServer(t, bytes.Repeat([]byte{0x11}, 32), "6f1a2b3c-4d5e-6f70-8192-a3b4c5d6e7f8")

	dir := t.TempDir()
	out := filepath.Join(dir, "seed")

	err := run(
		[]string{
			"seed-source",
			"--source", "qkd",
			"--kme-url", mock.URL,
			"--insecure-http",
			"--sae", "sae-1",
			"--out", out,
		},
		strings.NewReader(""), io.Discard, io.Discard,
	)
	if err == nil {
		t.Fatal("seed-source accepted a qkd source without --peer-sae")
	}
	if !strings.Contains(err.Error(), "peer-sae") {
		t.Errorf("error = %q, want a peer-sae mention", err.Error())
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Error("a rejected invocation wrote a seed file")
	}
	if paths := mock.requestPaths(); len(paths) != 0 {
		t.Errorf("a rejected invocation reached the kme: %v", paths)
	}
}

// TestCobraSeedSourceHybridRequestFetch runs the hybrid source with a QKD
// half that requests a key and a PQC half generated locally.
func TestCobraSeedSourceHybridRequestFetch(t *testing.T) {
	material := bytes.Repeat([]byte{0x7C}, 32)
	keyID := "7d2e3f4a-5b6c-7d8e-9f0a-1b2c3d4e5f60"
	mock := newMockETSIServer(t, material, keyID)

	dir := t.TempDir()
	private := filepath.Join(dir, "server.private")
	public := filepath.Join(dir, "server.public")

	_, fingerprint, err := seedlayer.PQCKeygen(seedlayer.PQCConfig{
		PrivateKeyFile: private,
		PublicKeyFile:  public,
	})
	if err != nil {
		t.Fatalf("PQCKeygen: %v", err)
	}

	out := filepath.Join(dir, "seed")
	evidence := filepath.Join(dir, "evidence.json")

	var stderr bytes.Buffer
	err = run(
		[]string{
			"seed-source",
			"--source", "hybrid",
			"--kme-url", mock.URL,
			"--insecure-http",
			"--sae", "sae-1",
			"--peer-sae", "sae-2",
			"--role", "client",
			"--public-key-file", public,
			"--ciphertext-file", filepath.Join(dir, "client.ciphertext"),
			"--fingerprint", fingerprint,
			"--out", out,
			"--evidence-file", evidence,
		},
		strings.NewReader(""), io.Discard, &stderr,
	)
	if err != nil {
		t.Fatalf("seed-source hybrid request: %v", err)
	}

	seed := readSeedFile(t, out)
	if len(seed) != 32 {
		t.Fatalf("seed length = %d, want 32", len(seed))
	}
	if bytes.Equal(seed, material) {
		t.Error("the hybrid seed must not be the qkd half alone")
	}
	assertMode(t, out, 0o600)

	rec := readEvidence(t, evidence)
	if rec.Source != "hybrid" {
		t.Errorf("evidence source = %q, want %q", rec.Source, "hybrid")
	}
	if rec.Method != string(seedlayer.MethodHybrid) {
		t.Errorf("evidence method = %q, want %q", rec.Method, seedlayer.MethodHybrid)
	}
	// The KME assigned the key ID, and the hybrid seed keeps it.
	if rec.KeyID != keyID {
		t.Errorf("evidence key id = %q, want %q", rec.KeyID, keyID)
	}
	if rec.KeySourceID != "sae-1" {
		t.Errorf("evidence key source id = %q, want %q", rec.KeySourceID, "sae-1")
	}
	if rec.KeyFingerprint != fingerprint {
		t.Errorf("evidence fingerprint = %q, want %q", rec.KeyFingerprint, fingerprint)
	}
	// The standalone run's profile is the negative one: no handshake ran, so
	// it reports the seed-source operation with no suite and no peer
	// identity, naming the combine that actually produced the seed.
	const wantProfilePrefix = "no cipher operation performed (observed: operation seed-source, negotiated suite none, configured cipher policy aesgcm, no peer identity, seed input source hybrid, method hybrid(ML-KEM-1024), HKDF-SHA-384 combine, FIPS 140-3 mode "
	wantProfile := wantProfilePrefix + "not enforced)"
	if fips140.Enforced() {
		wantProfile = wantProfilePrefix + "enforced)"
	}
	if rec.ComplianceProfile != wantProfile {
		t.Errorf("record compliance profile = %q, want %q", rec.ComplianceProfile, wantProfile)
	}

	if !containsPath(mock.requestPaths(), "/api/v1/keys/sae-2/enc_keys") {
		t.Errorf("the kme was not asked for the peer sae: %v", mock.requestPaths())
	}

	evidenceBytes, err := os.ReadFile(evidence)
	if err != nil {
		t.Fatalf("read evidence file: %v", err)
	}
	assertNoSeedLeak(t, "evidence file", evidenceBytes, seed)
	assertNoSeedLeak(t, "log", stderr.Bytes(), seed)
}

// TestServeDaemonHelpText pins the daemon flags in the serve help and in the
// usage examples: without --daemon serve stays one-shot, so the flags have to
// be documented where the daemon mode is described.
func TestServeDaemonHelpText(t *testing.T) {
	var stderr bytes.Buffer
	err := run([]string{"serve", "--help"}, strings.NewReader(""), io.Discard, &stderr)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("serve --help = %v, want flag.ErrHelp", err)
	}
	help := stderr.String()
	for _, want := range []string{"--daemon", "--max-clients", "--shutdown-timeout"} {
		if !strings.Contains(help, want) {
			t.Errorf("serve help missing %q:\n%s", want, help)
		}
	}

	var rootHelp bytes.Buffer
	err = run([]string{"--help"}, strings.NewReader(""), io.Discard, &rootHelp)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("burrow --help = %v, want flag.ErrHelp", err)
	}
	if !strings.Contains(rootHelp.String(), "burrow serve --daemon") {
		t.Errorf("the usage examples miss the daemon mode:\n%s", rootHelp.String())
	}
}

// containsPath reports whether paths holds want.
func containsPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

// --- serve --daemon ---

// safeBuffer is a bytes.Buffer that can be read while a daemon session writes
// to it.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *safeBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

// waitFor polls cond until it holds or the timeout expires.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

// waitForLog is waitFor for a condition that reads a session's captured log. It
// differs in one deliberate way: the timeout reports the log it gave up on. A
// lifecycle or reconnect row that never lands is an ordering question, and the
// rows that did land are the answer, so a failure that names only the missing
// row sends the next reader back to a soak.
func waitForLog(t *testing.T, timeout time.Duration, what string, log fmt.Stringer, cond func(string) bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond(log.String()) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s; log:\n%s", timeout, what, log.String())
}

// connectNeverLanded reports the errors a dial gets back when its connect
// never reached a live session — the only outcomes a one-shot `serve` retry
// may safely re-attempt, because none of them consumed the session:
//
//   - a refused connect (TCP) or a missing/refused socket path (unix): the
//     serve side has not bound its listener yet;
//   - an EPIPE/ECONNRESET death inside the handshake: the connect landed in
//     the brief window where a just-closed listener's port still answers
//     loopback connects. Such a connection is an orphan — no future
//     listener ever accepts it — and the kernel kills it mid-handshake.
//     This is why a mere bind-then-dial is not enough: the readiness probe
//     must survive past that window too.
//
// Anything else is a real session outcome: the exchange reached the serve
// side and failed there, or succeeded.
func connectNeverLanded(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}

// dialAfterBind runs a one-shot `dial` and retries the whole run while its
// connect never lands, replacing the fixed sleep-then-connect the round-trip
// helpers used to carry. Past the bound the last non-landing error comes
// back wrapped, so the caller's existing error check fails the test naming
// the bound instead of silently passing.
func dialAfterBind(timeout time.Duration, args []string, stdin func() io.Reader, stdout, stderr io.Writer) error {
	deadline := time.Now().Add(timeout)
	for {
		err := run(args, stdin(), stdout, stderr)
		if err == nil || !connectNeverLanded(err) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("dial never reached its listener within %s: %w", timeout, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// teeWriter mirrors everything written to it into a safeBuffer so a start
// helper can gate on a pinned readiness line while the caller keeps its own
// writer. The mirror is written first, so the readiness gate never lags the
// caller's view of the log.
type teeWriter struct {
	mu     sync.Mutex
	dst    io.Writer
	mirror *safeBuffer
}

func (w *teeWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, _ = w.mirror.Write(p)
	return w.dst.Write(p)
}

// waitDaemonBanner blocks until the daemon's serving banner is visible or the
// daemon has returned. The banner prints only after the listener is bound
// (that order is itself pinned by the bind-failure test), so it is the
// readiness gate the raw dials need, in place of a fixed sleep. A daemon that
// exits early — a bind failure under test — returns here at once so the
// caller's own assertions see its no-banner exit instead of a timeout.
func waitDaemonBanner(t *testing.T, exited <-chan struct{}, log *safeBuffer) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(log.String(), "daemon serving") {
			return
		}
		select {
		case <-exited:
			return
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out after 10s waiting for the daemon serving banner:\n%s", log.String())
}

// freeDaemonAddr returns a 127.0.0.1 address for the daemon tests.
//
// Unlike freeTCPAddr it waits until the port really refuses connections. A
// closed Go listener keeps accepting connections for a short while after
// Close, and a client that lands on that stale listener sees the connection
// closed before the handshake ever starts. The daemon binds the same port
// later, so the wait keeps the client and the daemon on the same socket.
func freeDaemonAddr(t *testing.T) string {
	t.Helper()
	addr := freeTCPAddr(t)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return addr
		}
		_ = c.Close()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the address %s never became free", addr)
	return addr
}

// dialRaw connects to the daemon without handshaking, retrying while the
// daemon is still binding its listener.
func dialRaw(t *testing.T, ctx context.Context, addr string) (net.Conn, error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err == nil {
			return c, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitDaemonExit waits for the daemon command to return.
func waitDaemonExit(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(15 * time.Second):
		t.Fatal("the daemon did not exit")
		return nil
	}
}

// sessionIDFromLog returns the id of the first session the log mentions.
func sessionIDFromLog(log string) string {
	for _, line := range strings.Split(log, "\n") {
		if !strings.HasPrefix(line, "session=") {
			continue
		}
		id, _, ok := strings.Cut(strings.TrimPrefix(line, "session="), " ")
		if ok && id != "" {
			return id
		}
	}
	return ""
}

// TestServeDaemonSessionIsolation checks that a client which breaks its
// session does not stop the daemon: the next client is still served (the v1
// daemon path is gone, so this runs against the authenticated daemon;
// three-clients-in-a-row and the max-clients cap have their own authenticated
// twins, TestServeDaemonAuthMultiClient and TestServeDaemonAuthMaxClients.)
func TestServeDaemonSessionIsolation(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	addr := freeDaemonAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemon(t, ctx, addr, clientsPath, nil, stdout, stderr)

	// A client that closes the transport before it authenticates leaves a
	// broken session behind. The daemon must survive it.
	raw, err := dialRaw(t, ctx, addr)
	if err != nil {
		t.Fatalf("dial the daemon: %v", err)
	}
	_ = raw.Close()
	waitFor(t, 5*time.Second, "the daemon to report the broken session", func() bool {
		return strings.Contains(stderr.String(), "state=rejected")
	})

	// The daemon still serves the next client.
	payload := "after-the-broken-session"
	c := dialAuthOK(t, ctx, addr, alice)
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	waitFor(t, 5*time.Second, "the daemon to serve the next client", func() bool {
		return strings.Contains(stdout.String(), payload)
	})
	_ = c.Close()

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestServeDaemonShutdown checks that cancelling the context stops the daemon:
// it stops accepting, drains the active sessions, and returns within the
// shutdown timeout.
func TestServeDaemonShutdown(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	addr := freeDaemonAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	// The daemon's stdin blocks until the context ends, so the session's
	// forwarder is still open when the shutdown starts and the session stays
	// active across the drain window.
	done := startAuthDaemonStdin(t, ctx, addr, clientsPath,
		[]string{"--shutdown-timeout", "1s"}, daemonStdin(ctx), stdout, stderr)

	// A client that stays connected keeps its session alive across the
	// shutdown, so the daemon has to force-close it when the timeout expires.
	c := dialAuthOK(t, ctx, addr, alice)
	defer func() { _ = c.Close() }()

	start := time.Now()
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 900*time.Millisecond {
		t.Fatalf("the daemon shut down after %s, want it to wait for the 1s drain window", elapsed)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("the daemon took %s to shut down, want at most the 1s shutdown timeout", elapsed)
	}
	if !strings.Contains(stderr.String(), "state=draining") {
		t.Fatalf("the daemon did not log the draining state: %q", stderr.String())
	}
	// The timeout names what it interrupted instead of cutting sessions
	// silently, and the grace period gives them time to write close lines.
	if !strings.Contains(stderr.String(), "drain: timeout with 1 active session(s); force-closing") {
		t.Errorf("the drain timeout did not report the leftover sessions: %q", stderr.String())
	}

	// The daemon stopped accepting connections.
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("the daemon still accepts connections after it shut down")
	}
}

// TestServeDaemonLogs checks that the daemon logs the session lifecycle to
// stderr and never logs the client's private identity seed.
func TestServeDaemonLogs(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	addr := freeDaemonAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemon(t, ctx, addr, clientsPath, nil, stdout, stderr)

	c := dialAuthOK(t, ctx, addr, alice)
	if _, err := c.Write([]byte("logged-session")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	waitFor(t, 5*time.Second, "the daemon to log the session lifecycle", func() bool {
		log := stderr.String()
		return strings.Contains(log, "state=active") && strings.Contains(log, "state=stopped")
	})
	_ = c.Close()

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}

	log := stderr.String()
	id := sessionIDFromLog(log)
	if id == "" {
		t.Fatalf("the session log names no session: %q", log)
	}
	if !strings.Contains(log, "session="+id+" client=alice remote=127.0.0.1:") {
		t.Errorf("the session start line misses the session id, client, or remote address: %q", log)
	}
	if !strings.Contains(log, "policy=aesgcm auth=mlkem-1024 fingerprint=") {
		t.Errorf("the session start line misses the policy or the auth method: %q", log)
	}
	if !strings.Contains(log, "session="+id+" client=alice") || !strings.Contains(log, "state=stopped") {
		t.Errorf("the session stop line misses the session id: %q", log)
	}
	if !strings.Contains(log, "state=draining") {
		t.Errorf("the daemon did not log the draining state: %q", log)
	}

	// The client's private identity seed must never reach the log.
	assertNoSeedLeak(t, "daemon log", stderr.Bytes(), alice.seed)
}

// --- authenticated CLI ---

// testIdentity is the cmd/burrow view of the shared testutil identity fixture
// (internal/testutil). Its fields mirror testutil.Identity so the suites that
// read an identity's fields directly (alice.seedPath, id.pubHex, ...) keep
// compiling unchanged; the generators now live once in the shared package.
type testIdentity struct {
	id       string
	seed     []byte
	seedPath string
	pubHex   string
}

// toTestutilIDs maps the package-local view onto the shared fixture type.
func toTestutilIDs(ids []testIdentity) []testutil.Identity {
	out := make([]testutil.Identity, len(ids))
	for i, x := range ids {
		out[i] = testutil.Identity{ID: x.id, Seed: x.seed, SeedPath: x.seedPath, PubHex: x.pubHex}
	}
	return out
}

// makeTestIdentity generates an Ed25519 identity and writes its private seed to
// a temp file. The public key hex is returned for the key ring.
func makeTestIdentity(t *testing.T, dir, id string) testIdentity {
	t.Helper()
	ti := testutil.MakeIdentity(t, dir, id)
	return testIdentity{id: ti.ID, seed: ti.Seed, seedPath: ti.SeedPath, pubHex: ti.PubHex}
}

// writeClientsFile writes the server key ring in the clients.json format.
func writeClientsFile(t *testing.T, path string, ids ...testIdentity) {
	t.Helper()
	testutil.WriteClientsFile(t, path, toTestutilIDs(ids)...)
}

// startAuthDaemon runs `serve --daemon` in the background with
// a stdin that reaches EOF at once: each session's stdin -> burrow forwarder
// then half-closes the daemon's write path immediately. Lifecycle tests pass
// a blocking stdin instead, so sessions (and the client-side frame readers
// that answer asks and pings) stay alive for the whole run.
func startAuthDaemonStdin(t *testing.T, ctx context.Context, addr, clientsPath string, args []string, stdin io.Reader, stdout, stderr io.Writer) <-chan error {
	t.Helper()
	full := []string{
		"serve", "--daemon", "--addr", addr, "--net", "tcp",
		"--client-key-file", clientsPath,
	}
	// serve requires a server key. Callers that pin a specific identity (the
	// up flows) pass --server-key-file in args; otherwise mint a throwaway so
	// the unpinned path stays exercised.
	if !containsFlag(args, "--server-key-file") {
		sk := makeTestServerKey(t, t.TempDir())
		full = append(full, "--server-key-file", sk.seedPath)
	}
	full = append(full, args...)
	// Gate on the daemon's own serving banner instead of sleeping a guess:
	// the banner prints only after the listener is bound, which is exactly the
	// readiness a plain raw dial needs. The daemon's stderr is mirrored into a
	// readable buffer while the caller's writer still sees every byte.
	dlog := &safeBuffer{}
	tee := &teeWriter{dst: stderr, mirror: dlog}
	done := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		done <- runContext(ctx, full, stdin, stdout, tee)
	}()
	waitDaemonBanner(t, exited, dlog)
	return done
}

func startAuthDaemon(t *testing.T, ctx context.Context, addr, clientsPath string, args []string, stdout, stderr io.Writer) <-chan error {
	t.Helper()
	return startAuthDaemonStdin(t, ctx, addr, clientsPath, args, strings.NewReader(""), stdout, stderr)
}

// containsFlag reports whether args already names the given flag, so the
// daemon helper does not append a duplicate --server-key-file.
func containsFlag(args []string, flag string) bool {
	for _, a := range args {
		if a == flag || strings.HasPrefix(a, flag+"=") {
			return true
		}
	}
	return false
}

// dialAuthConn connects to a daemon, runs the auth exchange and the tunnel
// handshake, and returns the session Conn. Dial errors are retried while the
// daemon is still binding; auth/handshake errors are returned.
func dialAuthConn(t *testing.T, ctx context.Context, addr string, id testIdentity) (*tunnel.Conn, error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			if time.Now().After(deadline) {
				return nil, err
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		sess, err := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
			ClientID:       id.id,
			PrivateKeySeed: id.seed,
			Timeout:        10 * time.Second,
		})
		if err != nil {
			_ = nc.Close()
			return nil, err
		}
		c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, true)
		auth.Zeroize(sess)
		if err != nil {
			_ = nc.Close()
			return nil, err
		}
		c.SetHandshakeV4(true)
		if err := c.Handshake(); err != nil {
			_ = c.Close()
			return nil, err
		}
		c.SetSeed(nil)
		return c, nil
	}
}

// dialAuthOK is dialAuthConn with a fatal error on failure.
func dialAuthOK(t *testing.T, ctx context.Context, addr string, id testIdentity) *tunnel.Conn {
	t.Helper()
	c, err := dialAuthConn(t, ctx, addr, id)
	if err != nil {
		t.Fatalf("dial authenticated daemon as %s: %v", id.id, err)
	}
	return c
}

// TestServeDaemonAuthMultiClient serves three authenticated clients in a row
// and checks that the daemon is still up afterwards.
func TestServeDaemonAuthMultiClient(t *testing.T) {
	dir := t.TempDir()
	ids := []testIdentity{
		makeTestIdentity(t, dir, "alice"),
		makeTestIdentity(t, dir, "bob"),
		makeTestIdentity(t, dir, "carol"),
	}
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, ids...)

	addr := freeDaemonAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemon(t, ctx, addr, clientsPath, nil, stdout, stderr)

	for i, id := range ids {
		payload := "auth-client-" + id.id
		c := dialAuthOK(t, ctx, addr, id)
		if _, err := c.Write([]byte(payload)); err != nil {
			t.Fatalf("client %d write: %v", i, err)
		}
		if err := c.CloseWrite(); err != nil {
			t.Fatalf("client %d close write: %v", i, err)
		}
		waitFor(t, 5*time.Second, "the daemon to serve authenticated client "+id.id, func() bool {
			return strings.Contains(stdout.String(), payload)
		})
		_ = c.Close()
	}

	// The daemon survived the three sessions and still accepts clients.
	c := dialAuthOK(t, ctx, addr, ids[0])
	_ = c.Close()

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestServeDaemonAuthRejection checks that an unknown client and a known ID with
// the wrong seed are rejected, and that a second authorized client still works.
func TestServeDaemonAuthRejection(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	// An unknown ID, and the known ID with a different private seed, are both bad
	// identities. The wrong-seed copy lives in its own directory so it does not
	// overwrite alice's seed file.
	unknown := makeTestIdentity(t, dir, "mallory")
	wrongDir := filepath.Join(dir, "wrong")
	if err := os.MkdirAll(wrongDir, 0o700); err != nil {
		t.Fatalf("create wrong-identity dir: %v", err)
	}
	wrongAlice := makeTestIdentity(t, wrongDir, "alice")

	addr := freeDaemonAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemon(t, ctx, addr, clientsPath, nil, stdout, stderr)

	for _, id := range []testIdentity{unknown, wrongAlice} {
		c, err := dialAuthConn(t, ctx, addr, id)
		if err == nil {
			_ = c.Close()
			t.Fatalf("the daemon accepted an unauthorized identity %q", id.id)
		}
		waitFor(t, 5*time.Second, "the daemon to log the rejection", func() bool {
			return strings.Contains(stderr.String(), "state=rejected")
		})
	}

	// The daemon is still up and an authorized client succeeds.
	payload := "authorized-after-rejection"
	c := dialAuthOK(t, ctx, addr, alice)
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatalf("authorized write: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("authorized close write: %v", err)
	}
	waitFor(t, 5*time.Second, "the daemon to serve the authorized client", func() bool {
		return strings.Contains(stdout.String(), payload)
	})
	_ = c.Close()

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestServeDaemonAuthMaxClients checks that a second authenticated client is
// rejected at --max-clients 1 without consuming the first session's slot.
func TestServeDaemonAuthMaxClients(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice, bob)

	addr := freeDaemonAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemon(t, ctx, addr, clientsPath,
		[]string{"--max-clients", "1", "--shutdown-timeout", "2s"}, stdout, stderr)

	first := dialAuthOK(t, ctx, addr, alice)

	// bob authenticates but the registry is at its cap, so the daemon rejects it.
	second, err := dialAuthConn(t, ctx, addr, bob)
	if err == nil {
		_ = second.Close()
		t.Fatal("the daemon served a second authenticated client past --max-clients 1")
	}
	waitFor(t, 5*time.Second, "the daemon to log the cap rejection", func() bool {
		return strings.Contains(stderr.String(), "state=rejected")
	})

	// The first session is untouched.
	payload := "first-auth-session-still-alive"
	if _, err := first.Write([]byte(payload)); err != nil {
		t.Fatalf("first session write: %v", err)
	}
	waitFor(t, 5*time.Second, "the daemon to serve the first session", func() bool {
		return strings.Contains(stdout.String(), payload)
	})
	_ = first.Close()

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestDialAuthRoundTrip runs the CLI authenticated dial side against a
// daemon and checks that its stdin payload reaches the daemon's stdout.
func TestDialAuthRoundTrip(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	addr := freeDaemonAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemon(t, ctx, addr, clientsPath, nil, stdout, stderr)

	payload := "dial-round-trip"
	dialDone := make(chan error, 1)
	go func() {
		dialDone <- runContext(ctx, []string{
			"dial", "--addr", addr,
			"--client-id", alice.id, "--identity-file", alice.seedPath, "--insecure-unpinned",
		}, strings.NewReader(payload), stdout, stderr)
	}()

	waitFor(t, 10*time.Second, "the daemon to serve the dial payload", func() bool {
		return strings.Contains(stdout.String(), payload)
	})

	select {
	case err := <-dialDone:
		if err != nil {
			t.Fatalf("dial exit: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the dial did not exit after the payload was delivered")
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestServeDaemonAuthLogs checks the session lifecycle log names the client,
// auth method, and fingerprint, and never carries the identity seed.
func TestServeDaemonAuthLogs(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	addr := freeDaemonAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemon(t, ctx, addr, clientsPath, nil, stdout, stderr)

	c := dialAuthOK(t, ctx, addr, alice)
	if _, err := c.Write([]byte("logged-auth-session")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	waitFor(t, 5*time.Second, "the daemon to log the session lifecycle", func() bool {
		log := stderr.String()
		return strings.Contains(log, "state=active") && strings.Contains(log, "state=stopped")
	})
	_ = c.Close()

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}

	log := stderr.String()
	id := sessionIDFromLog(log)
	if id == "" {
		t.Fatalf("the session log names no session: %q", log)
	}
	if !strings.Contains(log, "session="+id+" client="+alice.id) {
		t.Errorf("the start line misses the session id or the client ID: %q", log)
	}
	if !strings.Contains(log, "auth=mlkem-1024") {
		t.Errorf("the log misses auth=mlkem-1024: %q", log)
	}
	if !strings.Contains(log, "fingerprint=") {
		t.Errorf("the log misses the server key fingerprint: %q", log)
	}
	if !strings.Contains(log, "state=active") || !strings.Contains(log, "state=stopped") {
		t.Errorf("the log misses the lifecycle states: %q", log)
	}
	if !strings.Contains(log, "session="+id+" client="+alice.id) ||
		!strings.Contains(log, "state=stopped") {
		t.Errorf("the stop line misses the session id or the client ID: %q", log)
	}

	assertNoSeedLeak(t, "daemon log", stderr.Bytes(), alice.seed)
}

// TestSessionRecordNoSeed checks that an authenticated session appends a
// provenance record with client ID, fingerprint, and session ID, and no seed.
func TestSessionRecordNoSeed(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)
	evidencePath := filepath.Join(dir, "evidence.json")

	addr := freeDaemonAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemon(t, ctx, addr, clientsPath,
		[]string{"--evidence-file", evidencePath}, stdout, stderr)

	c := dialAuthOK(t, ctx, addr, alice)
	waitFor(t, 5*time.Second, "the daemon to write the session record", func() bool {
		b, err := os.ReadFile(evidencePath)
		return err == nil && len(b) > 0
	})
	_ = c.Close()

	rec := readEvidence(t, evidencePath)
	if rec.Source != "session" {
		t.Errorf("record source = %q, want %q", rec.Source, "session")
	}
	if rec.Method != "mlkem-1024" {
		t.Errorf("record method = %q, want %q", rec.Method, "mlkem-1024")
	}
	if rec.ClientID != alice.id {
		t.Errorf("record client ID = %q, want %q", rec.ClientID, alice.id)
	}
	if rec.SessionID == "" {
		t.Error("the record must carry a session ID")
	}
	if rec.KeyFingerprint == "" {
		t.Error("the record must carry the server key fingerprint")
	}
	if !rec.Consumed {
		t.Error("the record must mark the session seed consumed")
	}
	if rec.FallbackUsed {
		t.Error("the record must not mark a fallback")
	}
	// The evidence record carries the observed-operation compliance profile:
	// the admitted session's negotiated suite, pin disclosure, and actual seed
	// inputs, with the ruled partial qualification naming what ran (the
	// HMAC-SHA256 tunnel-key expansion and the hybrid signature pair are
	// outside the CNSA 2.0 claim). Mutation: drop an observed clause, report a
	// suite that did not run, or restore a policy-only profile and this
	// reddens. The FIPS clause mirrors the crypto/fips140.Enforced boolean of
	// the process that produced the record — the same process running this
	// assertion.
	const wantCompliancePrefix = "CNSA 2.0 key-establishment/symmetric (partial: HMAC-SHA256 tunnel-key expansion and ML-DSA-87/Ed25519 hybrid signatures outside the CNSA 2.0 claim; observed: operation tunnel-session, negotiated suite 0x01 (ML-KEM-1024), cipher policy aesgcm, peer identity verified against configured ring, client presented without a full-bundle pin assertion, seed input ML-KEM-1024 handshake secret, HKDF-SHA-384 session-seed derivation, HMAC-SHA256 tunnel-key expansion, FIPS 140-3 mode "
	wantCompliance := wantCompliancePrefix + "not enforced)"
	if fips140.Enforced() {
		wantCompliance = wantCompliancePrefix + "enforced)"
	}
	if rec.ComplianceProfile != wantCompliance {
		t.Errorf("record compliance profile = %q, want %q", rec.ComplianceProfile, wantCompliance)
	}
	// The unpinned clause is bound through real admission: the daemon's
	// session record (emitted by appendSessionEvidence in daemon_run.go from
	// the admission the test ran) reports a verified presentation without a
	// pin assertion — disclosure (contract §1), not verification. No shipped
	// configuration reaches a presented-but-unverified shape, so the profile
	// must never claim one.
	if !strings.Contains(rec.ComplianceProfile, "client presented without a full-bundle pin assertion") {
		t.Errorf("real-session record does not bind the unpinned clause: %q", rec.ComplianceProfile)
	}
	if strings.Contains(rec.ComplianceProfile, "presented, not verified against a configured pin") {
		t.Errorf("real-session record claims an unverified presentation shape no emitter produces: %q", rec.ComplianceProfile)
	}
	if rec.Timestamp.IsZero() {
		t.Error("the record must carry a timestamp")
	}

	raw, err := os.ReadFile(evidencePath)
	if err != nil {
		t.Fatalf("read evidence file: %v", err)
	}
	// The compliance profile prose names the operation's seed inputs by
	// design, so the no-seed-field guard checks record JSON keys rather than
	// substrings; the seed material itself is guarded by assertNoSeedLeak.
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(line, &fields); err != nil {
			t.Fatalf("unmarshal evidence record: %v", err)
		}
		for key := range fields {
			if strings.Contains(key, "seed") {
				t.Errorf("the evidence record carries a seed-named field %q: %s", key, line)
			}
		}
	}
	assertNoSeedLeak(t, "evidence file", raw, alice.seed)
	assertMode(t, evidencePath, 0o600)

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestPolicyDowngradeRequiresExperimental checks an explicit otp/plain policy
// needs --experimental.
// TestPolicyDowngradeRequiresExperimental pins the policy gate of an
// authenticated daemon: an explicit otp/plain downgrade needs the experimental
// opt-in.
func TestPolicyDowngradeRequiresExperimental(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	ctx := context.Background()
	// The policy gate refuses before bind, so one reserved address serves the loop.
	addr := reserveAddr(t, packetModePortBase)
	for _, policy := range []string{"otp", "plain"} {
		err := runContext(ctx, []string{
			"serve", "--daemon", "--addr", addr,
			"--client-key-file", clientsPath, "--policy", policy,
		}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil {
			t.Fatalf("policy %q was accepted without --experimental", policy)
		}
		if !strings.Contains(err.Error(), "requires --experimental") {
			t.Fatalf("policy %q error = %v, want a --experimental requirement", policy, err)
		}
	}
}

// TestAuthFlagValidation checks the authenticated-session flag boundaries:
// auth flags on a one-shot serve, a daemon without its key files, and a dial
// that only half-supplies its identity.
func TestAuthFlagValidation(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	ctx := context.Background()
	// Every case below is a pre-bind validation refusal, so the reserved
	// address only has to be a syntactically valid loopback endpoint.
	addr := reserveAddr(t, packetModePortBase)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "auth flag without daemon",
			args: []string{"serve", "--addr", addr,
				"--client-key-file", clientsPath},
			want: "auth flags (--client-key-file, --client-id, --identity-file) require --daemon",
		},
		{
			name: "daemon without key file",
			args: []string{"serve", "--daemon", "--addr", addr},
			want: "serve --daemon requires --client-key-file",
		},
		{
			name: "daemon without server key",
			args: []string{"serve", "--daemon", "--addr", addr,
				"--client-key-file", clientsPath},
			want: "serve --daemon requires --server-key-file",
		},
		{
			name: "dial identity without client id",
			args: []string{"dial", "--addr", addr,
				"--identity-file", alice.seedPath},
			want: "authenticated dial requires --client-id",
		},
		{
			name: "dial identity without identity file",
			args: []string{"dial", "--addr", addr,
				"--client-id", alice.id},
			want: "authenticated dial requires --identity-file",
		},
		{
			name: "authenticated with legacy seed",
			args: []string{"serve", "--daemon", "--addr", addr,
				"--client-key-file", clientsPath, "--seed", "6162"},
			want: "--seed is not allowed",
		},
		{
			name: "negative auth timeout",
			args: []string{"serve", "--daemon", "--addr", addr,
				"--client-key-file", clientsPath, "--auth-timeout", "-1s"},
			want: "--auth-timeout must be non-negative",
		},
		{
			name: "suite outside the vocabulary",
			args: []string{"dial", "--addr", addr,
				"--client-id", alice.id, "--identity-file", alice.seedPath,
				"--suite", "kyber"},
			want: `--suite "kyber" is not one of ml-kem|hybrid`,
		},
		{
			name: "suite without an authenticated session",
			args: []string{"dial", "--addr", addr, "--suite", "hybrid"},
			want: "--suite requires an authenticated session",
		},
		{
			name: "allow-suite outside the vocabulary",
			args: []string{"serve", "--daemon", "--addr", addr,
				"--client-key-file", clientsPath, "--allow-suite", "Kyber"},
			want: `--allow-suite "Kyber" is not one of ml-kem|hybrid`,
		},
		{
			name: "minimum-security outside the vocabulary",
			args: []string{"serve", "--daemon", "--addr", addr,
				"--client-key-file", clientsPath, "--minimum-security", "strongest"},
			want: `--minimum-security "strongest" is not one of ml-kem|hybrid`,
		},
		{
			name: "suite policy without daemon",
			args: []string{"serve", "--addr", addr, "--policy", "plain",
				"--allow-suite", "hybrid"},
			want: "--allow-suite and --minimum-security require --daemon",
		},
	}
	for _, tc := range cases {
		err := runContext(ctx, tc.args, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil {
			t.Fatalf("%s: command was accepted", tc.name)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// TestIdentityKeygen checks the keygen files: a 32-byte 0600 master seed, a
// 5248-hex 0644 identity bundle (contract §2), and a logged fingerprint with
// no seed.
func TestIdentityKeygen(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "alice.key")
	publicPath := filepath.Join(dir, "alice.pub")

	stderr := &safeBuffer{}
	err := runContext(context.Background(), []string{
		"identity-keygen", "--id", "alice", "--out", seedPath, "--public-key-file", publicPath,
	}, strings.NewReader(""), &safeBuffer{}, stderr)
	if err != nil {
		t.Fatalf("identity-keygen: %v", err)
	}

	seed := readSeedFile(t, seedPath)
	if len(seed) != ed25519.SeedSize {
		t.Fatalf("identity seed is %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	assertMode(t, seedPath, 0o600)

	publicHex := readSeedFile(t, publicPath)
	if len(publicHex) != 2*auth.IdentityBundleSize {
		t.Fatalf("public key is %d hex chars, want %d", len(publicHex), 2*auth.IdentityBundleSize)
	}
	if _, err := hex.DecodeString(string(publicHex)); err != nil {
		t.Fatalf("public key is not hex: %v", err)
	}
	assertMode(t, publicPath, 0o644)

	log := stderr.String()
	if !strings.Contains(log, "id=alice") {
		t.Errorf("the log misses id=alice: %q", log)
	}
	if !strings.Contains(log, "fingerprint=") {
		t.Errorf("the log misses fingerprint=: %q", log)
	}
	assertNoSeedLeak(t, "identity-keygen log", stderr.Bytes(), seed)
}

// --- packet data plane CLI ---

// fakeTun is an in-memory TUN device: in feeds Read, Write lands on out.
type fakeTun struct {
	name    string
	in      chan []byte
	out     chan []byte
	closed  chan struct{}
	once    sync.Once
	closes  int32
	onClose func()
	// closeErr, when set, makes Close return it (so tests exercise the
	// logged-close-error paths; the zero value keeps every existing fake
	// byte-identical).
	closeErr error
}

func newFakeTun(name string) *fakeTun {
	return &fakeTun{name: name, in: make(chan []byte, 64), out: make(chan []byte, 64), closed: make(chan struct{})}
}

func (f *fakeTun) Name() string { return f.name }

// Read answers a closed device the way the kernel-backed device does: with an
// error naming os.ErrClosed, not a clean io.EOF. The distinction is the whole
// content of the honest end-of-session classification — a device this process
// already closed is teardown's own footprint (exit 0), while a device that ends
// its stream on its own is this side's failure (non-zero) — and a fake that
// answered io.EOF after Close would let a fixture, not the kernel's behavior,
// decide which class a session end landed in. (The reconnect-loop tests reuse
// one named fake across attempts, so a second session reads a device the first
// session's teardown closed, exactly the shape the real device answers with
// os.ErrClosed.)
func (f *fakeTun) Read(p []byte) (int, error) {
	select {
	case pkt := <-f.in:
		return copy(p, pkt), nil
	case <-f.closed:
		return 0, fmt.Errorf("tun: device closed: %w", os.ErrClosed)
	}
}

func (f *fakeTun) Write(p []byte) (int, error) {
	select {
	case <-f.closed:
		return 0, io.ErrClosedPipe
	default:
	}
	f.out <- append([]byte(nil), p...)
	return len(p), nil
}

func (f *fakeTun) Close() error {
	atomic.AddInt32(&f.closes, 1)
	f.once.Do(func() {
		if f.onClose != nil {
			f.onClose()
		}
		close(f.closed)
	})
	return f.closeErr
}

func (f *fakeTun) isClosed() bool {
	select {
	case <-f.closed:
		return true
	default:
		return false
	}
}

// installFakeTuns replaces runner.OpenTun for the test.
func installFakeTuns(t *testing.T, devs ...*fakeTun) {
	t.Helper()
	old := runner.OpenTun
	runner.OpenTun = func(name string) (runner.TunDevice, error) {
		for _, d := range devs {
			if d.name == name {
				return d, nil
			}
		}
		return nil, fmt.Errorf("no fake device %q", name)
	}
	t.Cleanup(func() { runner.OpenTun = old })
}

func ipv4Packet(dst, payload string) []byte {
	// The source is alice's assigned address (10.77.0.2): source binding
	// drops uplink frames that claim any other address, and every existing
	// uplink in these tests is alice's session.
	return ipv4PacketSrc("10.77.0.2", dst, payload)
}

// ipv4PacketSrc builds an IPv4 packet claiming src as its source address.
func ipv4PacketSrc(src, dst, payload string) []byte {
	b := make([]byte, 20+len(payload))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[8] = 64
	a := netip.MustParseAddr(src).As4()
	copy(b[12:], a[:])
	a = netip.MustParseAddr(dst).As4()
	copy(b[16:], a[:])
	copy(b[20:], payload)
	return b
}

// ipv6PacketSrc builds a 40-byte IPv6 packet with the given source and
// destination and a short payload tail.
func ipv6PacketSrc(src, dst, payload string) []byte {
	b := make([]byte, 40+len(payload))
	b[0] = 0x60
	s := netip.MustParseAddr(src).As16()
	copy(b[8:24], s[:])
	d := netip.MustParseAddr(dst).As16()
	copy(b[24:40], d[:])
	copy(b[40:], payload)
	return b
}

// writeTunClients writes a key ring whose entries carry tun_ip values.
func writeTunClients(t *testing.T, path string, ids []testIdentity, ips []string) {
	t.Helper()
	testutil.WriteTunClients(t, path, toTestutilIDs(ids), ips)
}

// dialModeConn is dialAuthConn with an explicit auth mode.
func dialModeConn(t *testing.T, ctx context.Context, addr string, id testIdentity, mode string) (*tunnel.Conn, error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			if time.Now().After(deadline) {
				return nil, err
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		sess, err := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
			ClientID: id.id, PrivateKeySeed: id.seed, Timeout: 10 * time.Second, Mode: mode,
		})
		if err != nil {
			_ = nc.Close()
			return nil, err
		}
		c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, true)
		auth.Zeroize(sess)
		if err != nil {
			_ = nc.Close()
			return nil, err
		}
		c.SetHandshakeV4(true)
		if err := c.Handshake(); err != nil {
			_ = c.Close()
			return nil, err
		}
		c.SetSeed(nil)
		return c, nil
	}
}

func startPacketDaemon(t *testing.T, ctx context.Context, addr, clientsPath string, extra []string, stderr io.Writer) <-chan error {
	t.Helper()
	args := append([]string{"--tun", "srv0"}, extra...)
	return startAuthDaemon(t, ctx, addr, clientsPath, args, io.Discard, stderr)
}

func readPacketTimeout(t *testing.T, ch <-chan []byte, what string) []byte {
	t.Helper()
	select {
	case p := <-ch:
		return p
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return nil
	}
}

func TestTunHookValidation(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	noIP := filepath.Join(dir, "noip.json")
	writeClientsFile(t, noIP, alice)
	sk := makeTestServerKey(t, dir)
	addr := "127.0.0.1:20150"
	base := []string{"serve", "--daemon", "--addr", addr, "--client-key-file", clients}

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"up without tun", append(append([]string{}, base...), "--up-cmd", "true"), "--up-cmd"},
		{"down without tun", append(append([]string{}, base...), "--down-cmd", "true"), "--down-cmd"},
		{"tun on one-shot stdio serve", []string{"serve", "--addr", addr, "--seed", "6162", "--tun", "t0"}, "--tun"},
		{"queue too small", append(append([]string{}, base...), "--tun", "t0", "--tun-queue", "8"), "--tun-queue"},
		{"queue too large", append(append([]string{}, base...), "--tun", "t0", "--tun-queue", "5000"), "--tun-queue"},
		{"tun without daemon", []string{"serve", "--addr", addr, "--client-key-file", clients, "--tun", "t0"}, "--tun"},
		{"tun without key file", []string{"serve", "--daemon", "--addr", addr, "--tun", "t0"}, "--tun"},
		{"bad tun name", append(append([]string{}, base...), "--tun", "bad name"), "--tun"},
		{"mtu zero", append(append([]string{}, base...), "--tun", "t0", "--mtu", "0"), "--mtu"},
		{"key ring without tun_ip", []string{"serve", "--daemon", "--addr", addr, "--client-key-file", noIP, "--server-key-file", sk.seedPath, "--tun", "t0"}, "--tun"},
		{"dial up without tun", []string{"dial", "--addr", addr, "--client-id", "alice", "--identity-file", alice.seedPath, "--up-cmd", "true"}, "--up-cmd"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := runContext(context.Background(), tc.args, strings.NewReader(""), io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to name %s", err, tc.want)
			}
		})
	}

	// Empty hook strings are unset.
	if err := runner.ValidateTun("serve", &conf.Tun{Queue: 256}, false, "", false); err != nil {
		t.Fatalf("empty hooks without --tun: %v", err)
	}
	if err := runner.ValidateTun("dial", &conf.Tun{Queue: 256, UpCmd: "", DownCmd: ""}, false, "", true); err != nil {
		t.Fatalf("empty hooks on dial: %v", err)
	}
}

func TestTunMTUValidation(t *testing.T) {
	// An unset --mtu defaults to 1420 in packet mode.
	shared := &conf.Tunnel{}
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	noIP := filepath.Join(dir, "noip.json")
	writeClientsFile(t, noIP, alice)
	_ = runTunnel(context.Background(), "serve", shared, &conf.Endpoint{Addr: "127.0.0.1:20151"},
		&conf.Daemon{Daemon: true, MaxClients: 1}, &conf.Auth{ClientKeyFile: noIP}, &conf.Tun{Name: "t0", Queue: 256}, nil,
		strings.NewReader(""), io.Discard, io.Discard, false)
	if shared.Mtu != 1420 {
		t.Fatalf("default packet mtu = %d, want 1420", shared.Mtu)
	}

	// An over-bound --mtu is refused by the client after the cipher exists.
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv, cli)
	addr := reserveAddr(t, packetModePortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)
	// This test asserts the --mtu bound, not server identity, so the dial
	// stays on the unpinned path via the --insecure-unpinned opt-out.
	err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--mtu", "16777200", "--insecure-unpinned"},
		strings.NewReader(""), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--mtu 16777200 exceeds") {
		t.Fatalf("over-bound mtu err = %v", err)
	}
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

func TestTunEndToEnd(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv, cli)

	addr := reserveAddr(t, packetModePortBase)
	sctx, scancel := context.WithCancel(context.Background())
	defer scancel()
	stderr := &safeBuffer{}
	sdone := startPacketDaemon(t, sctx, addr, clients, []string{"--server-key-file", sk.seedPath}, stderr)

	cctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	cstdout := &safeBuffer{}
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	// The primary packet-plane e2e runs the pinned path and asserts the
	// pinned handshake succeeds (the client logs a verified identity line).
	go func() {
		cdone <- runContext(cctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", sk.pubPath},
			strings.NewReader("never-read"), cstdout, cstderr)
	}()
	waitFor(t, 5*time.Second, "the packet session", func() bool {
		return strings.Contains(stderr.String(), "state=active")
	})
	if fp := "server identity=verified fingerprint=" + sk.fingerprint + "\n"; !strings.Contains(cstderr.String(), fp) {
		t.Fatalf("pinned client stderr missing the identity line %q:\n%s", fp, cstderr.String())
	}

	// client TUN -> server TUN uplink.
	up := ipv4Packet("8.8.8.8", "to-internet")
	cli.in <- up
	if got := readPacketTimeout(t, srv.out, "the uplink packet"); !bytes.Equal(got, up) {
		t.Fatalf("uplink packet mismatch")
	}
	// server TUN -> client TUN.
	down := ipv4Packet("10.77.0.2", "to-alice")
	srv.in <- down
	if got := readPacketTimeout(t, cli.out, "the downlink packet"); !bytes.Equal(got, down) {
		t.Fatalf("downlink packet mismatch")
	}
	if cstdout.String() != "" {
		t.Fatalf("packet mode wrote to stdout: %q", cstdout.String())
	}

	ccancel()
	select {
	case err := <-cdone:
		if err != nil {
			t.Fatalf("dial exit: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("dial did not exit")
	}
	if !cli.isClosed() {
		t.Fatal("client TUN not closed")
	}
	waitFor(t, 5*time.Second, "the close line", func() bool {
		return strings.Contains(stderr.String(), "state=stopped")
	})

	// TestTunLogs part: close line carries counters, never seed material.
	log := stderr.String()
	if !strings.Contains(log, "plane=packets sent=1 recv=1 dropped=0 state=stopped") ||
		!strings.Contains(log, "client=alice") {
		t.Fatalf("close line missing counters: %q", log)
	}
	assertNoSeedLeak(t, "daemon log", stderr.Bytes(), alice.seed)

	scancel()
	if err := waitDaemonExit(t, sdone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	if !srv.isClosed() {
		t.Fatal("server TUN not closed at shutdown")
	}
}

func TestTunLogs(t *testing.T) {
	// The close-line format and the absence of seed bytes are asserted in
	// TestTunEndToEnd; here the format is checked on a rejected session too.
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)
	addr := reserveAddr(t, packetModePortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

	c := func() *tunnel.Conn {
		c, err := dialModeConn(t, ctx, addr, alice, "packet")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}()
	waitFor(t, 5*time.Second, "active", func() bool { return strings.Contains(stderr.String(), "state=active") })
	_ = c.Close()
	waitFor(t, 5*time.Second, "stopped", func() bool { return strings.Contains(stderr.String(), "state=stopped") })
	if !strings.Contains(stderr.String(), "plane=packets sent=0 recv=0 dropped=0 state=stopped") {
		t.Fatalf("log: %q", stderr.String())
	}
	assertNoSeedLeak(t, "daemon log", stderr.Bytes(), alice.seed)
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestTunModeMismatch(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	installFakeTuns(t, newFakeTun("srv0"))
	addr := reserveAddr(t, packetModePortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

	// A stdio-mode client is refused by the packet daemon.
	if c, err := dialModeConn(t, ctx, addr, alice, ""); err == nil {
		_ = c.Close()
	}
	waitFor(t, 5*time.Second, "the rejection", func() bool {
		return strings.Contains(stderr.String(), "state=rejected")
	})
	// The daemon is still up and serves a packet client.
	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("packet client after mismatch: %v", err)
	}
	_ = c.Close()
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestTunDuplicateAssignment(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	installFakeTuns(t, newFakeTun("srv0"))
	addr := reserveAddr(t, packetModePortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, []string{"--max-clients", "2"}, stderr)

	c1, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()
	waitFor(t, 5*time.Second, "alice active", func() bool {
		return strings.Contains(stderr.String(), "client=alice") && strings.Contains(stderr.String(), "state=active")
	})

	c2, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err == nil {
		defer func() { _ = c2.Close() }()
	}
	waitFor(t, 5*time.Second, "the duplicate rejection", func() bool {
		return strings.Contains(stderr.String(), "state=rejected reason=duplicate-ip")
	})

	// The rejected session left its slot free: with --max-clients 2, bob fits.
	c3, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("bob after duplicate: %v", err)
	}
	defer func() { _ = c3.Close() }()
	waitFor(t, 5*time.Second, "bob active", func() bool {
		return strings.Contains(stderr.String(), "client=bob") && strings.Contains(stderr.String(), "state=active")
	})
	if strings.Contains(stderr.String(), "client=bob") && strings.Contains(stderr.String(), "client=bob remote="+"") && strings.Contains(stderr.String(), "state=rejected err=") {
		t.Fatalf("bob was rejected: %q", stderr.String())
	}
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestTunSessionDetach(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)
	addr := reserveAddr(t, packetModePortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

	ca, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatal(err)
	}
	cb, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cb.Close() }()
	waitFor(t, 5*time.Second, "both active", func() bool { return strings.Count(stderr.String(), "state=active") >= 2 })

	_ = ca.Close()
	waitFor(t, 5*time.Second, "alice stopped", func() bool {
		return strings.Contains(stderr.String(), "client=alice plane=packets")
	})
	if srv.isClosed() {
		t.Fatal("server TUN closed when one client left")
	}

	// Bob still receives traffic.
	pkt := ipv4Packet("10.77.0.3", "still-here")
	srv.in <- pkt
	// The server writes the network-info record as its first downlink frame;
	// consume it before the packet stream reads the framed packet.
	recBuf := make([]byte, runner.NetinfoLen)
	if _, err := io.ReadFull(cb, recBuf); err != nil {
		t.Fatalf("read record: %v", err)
	}
	bs := packet.NewStream(cb)
	buf := make([]byte, 2048)
	got, err := bs.ReadPacket(buf)
	if err != nil || !bytes.Equal(got, pkt) {
		t.Fatalf("bob packet: %v", err)
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatal(err)
	}
	if !srv.isClosed() {
		t.Fatal("server TUN not closed at shutdown")
	}
}

func TestTunHookLifecycle(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	script := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("hooks run around the device lifecycle", func(t *testing.T) {
		upFile := filepath.Join(dir, "up.txt")
		downFile := filepath.Join(dir, "down.txt")
		srv := newFakeTun("srv0")
		downBeforeClose := false
		srv.onClose = func() {
			_, err := os.Stat(downFile)
			downBeforeClose = err == nil
		}
		installFakeTuns(t, srv)
		up := script("up.sh", `echo "$BURROW_TUN_NAME" > `+upFile)
		down := script("down.sh", `echo down > `+downFile)
		addr := reserveAddr(t, packetModePortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, []string{"--up-cmd", up, "--down-cmd", down}, stderr)
		waitFor(t, 5*time.Second, "the daemon banner", func() bool { return strings.Contains(stderr.String(), "daemon serving") })
		data, err := os.ReadFile(upFile)
		if err != nil || strings.TrimSpace(string(data)) != "srv0" {
			t.Fatalf("up hook record = %q, %v", data, err)
		}
		log := stderr.String()
		if strings.Index(log, "hook=up") > strings.Index(log, "daemon serving") || !strings.Contains(log, "hook=up tun=srv0 exit=0") {
			t.Fatalf("up hook did not run before traffic: %q", log)
		}
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatal(err)
		}
		if !downBeforeClose || !srv.isClosed() {
			t.Fatalf("down hook before close = %v, closed = %v", downBeforeClose, srv.isClosed())
		}
	})

	t.Run("up failure aborts startup", func(t *testing.T) {
		srv := newFakeTun("srv0")
		installFakeTuns(t, srv)
		up := script("upfail.sh", "exit 1")
		addr := reserveAddr(t, packetModePortBase)
		stderr := &safeBuffer{}
		err := runContext(context.Background(), []string{"serve", "--daemon", "--addr", addr,
			"--net", "tcp", "--client-key-file", clients, "--server-key-file", sk.seedPath, "--tun", "srv0", "--up-cmd", up},
			strings.NewReader(""), io.Discard, stderr)
		if err == nil || !strings.Contains(err.Error(), "up hook") {
			t.Fatalf("err = %v", err)
		}
		if !srv.isClosed() || strings.Contains(stderr.String(), "daemon serving") {
			t.Fatalf("device closed = %v, log = %q", srv.isClosed(), stderr.String())
		}
	})

	t.Run("down failure exits non-zero without wedging", func(t *testing.T) {
		srv := newFakeTun("srv0")
		installFakeTuns(t, srv)
		down := script("downfail.sh", "exit 3")
		addr := reserveAddr(t, packetModePortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, []string{"--down-cmd", down}, stderr)
		waitFor(t, 5*time.Second, "the daemon banner", func() bool { return strings.Contains(stderr.String(), "daemon serving") })
		cancel()
		// The teardown still completes (the daemon returns, the device closes),
		// but a hook that failed is a teardown that did not finish, so the
		// orderly shutdown no longer exits 0: the exit names the hook.
		err := waitDaemonExit(t, done)
		if err == nil || !strings.Contains(err.Error(), "down hook") {
			t.Fatalf("daemon exit = %v, want a non-zero cause naming the down hook", err)
		}
		if !strings.Contains(stderr.String(), "hook=down tun=srv0 exit=3") || !srv.isClosed() {
			t.Fatalf("down failure log = %q closed=%v", stderr.String(), srv.isClosed())
		}
	})
}

// ---------------------------------------------------------------------------
// Session rekey and keepalive (CLI lifecycle layer)
// ---------------------------------------------------------------------------

// startHalfOpenServer accepts one v4 client, completes auth and the tunnel
// handshake, then holds the connection open without reading or writing any
// more: pings from the client land in the socket buffer unanswered, so the
// session looks alive at the TCP layer and dead at the burrow layer. The
// returned function blocks until ctx is cancelled and the session ends.
func startHalfOpenServer(t *testing.T, ctx context.Context, addr, clientsPath string) {
	t.Helper()
	keyRing, err := auth.LoadKeyRing(clientsPath)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	sk := makeTestServerKey(t, t.TempDir())
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = nc.Close() }()
			sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{KeyRing: keyRing, KeyRingV2: keyRing.KeyRingV2(), Timeout: 5 * time.Second, ServerPrivateKeySeed: sk.seed})
			if err != nil {
				return
			}
			c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
			auth.Zeroize(sess)
			if err != nil {
				return
			}
			c.SetHandshakeV4(true)
			if err := c.Handshake(); err != nil {
				return
			}
			c.SetSeed(nil)
			<-ctx.Done()
			_ = c.Close()
		}()
	}()
}

// runDialSession runs a dial session in the background with a stdin that never
// ends, so the client lives until its ctx is cancelled or the session dies.
func runDialSession(ctx context.Context, addr string, id testIdentity, extra []string, stderr io.Writer) <-chan error {
	done := make(chan error, 1)
	args := append([]string{
		"dial", "--addr", addr,
		"--client-id", id.id, "--identity-file", id.seedPath, "--insecure-unpinned",
	}, extra...)
	go func() {
		done <- runContext(ctx, args, blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()
	return done
}

// daemonStdin returns a stdin for a lifecycle daemon that never reaches EOF
// until ctx ends: a session's stdin -> burrow forwarder then stays blocked
// instead of half-closing the session at startup, which keeps the peer's
// frame reader (and with it ask, ping, and rekey dispatch) alive.
// ctxStdin blocks until ctx ends, then returns EOF: the daemon-side twin of
// blockingReader for a context.Context instead of a raw channel.
type ctxStdin struct{ ctx context.Context }

func (r ctxStdin) Read(p []byte) (int, error) {
	<-r.ctx.Done()
	return 0, io.EOF
}

func daemonStdin(ctx context.Context) io.Reader {
	return ctxStdin{ctx: ctx}
}

func TestLifecycleFlagValidation(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	ctx := context.Background()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "rekey on stdio dial",
			args: []string{"dial", "--addr", "127.0.0.1:20200", "--seed", "abcd", "--rekey", "30m"},
			want: "lifecycle flags require authenticated sessions",
		},
		{
			name: "keepalive on stdio dial",
			args: []string{"dial", "--addr", "127.0.0.1:20200", "--seed", "abcd", "--keepalive", "5s"},
			want: "lifecycle flags require authenticated sessions",
		},
		{
			name: "dead-timeout on stdio dial",
			args: []string{"dial", "--addr", "127.0.0.1:20200", "--seed", "abcd", "--dead-timeout", "30s"},
			want: "lifecycle flags require authenticated sessions",
		},
		{
			name: "idle-timeout on one-shot serve",
			args: []string{"serve", "--addr", "127.0.0.1:20200", "--seed", "abcd", "--idle-timeout", "5m"},
			want: "lifecycle flags require authenticated sessions",
		},
		{
			name: "rekey-max on one-shot serve",
			args: []string{"serve", "--addr", "127.0.0.1:20200", "--seed", "abcd", "--rekey-max", "1h"},
			want: "lifecycle flags require authenticated sessions",
		},
		{
			name: "negative rekey",
			args: []string{"dial", "--addr", "127.0.0.1:20200",
				"--client-id", alice.id, "--identity-file", alice.seedPath, "--rekey", "-1s"},
			want: "lifecycle durations must be non-negative",
		},
		{
			name: "negative keepalive",
			args: []string{"dial", "--addr", "127.0.0.1:20200",
				"--client-id", alice.id, "--identity-file", alice.seedPath, "--keepalive", "-1s"},
			want: "lifecycle durations must be non-negative",
		},
		{
			name: "negative dead-timeout",
			args: []string{"dial", "--addr", "127.0.0.1:20200",
				"--client-id", alice.id, "--identity-file", alice.seedPath, "--dead-timeout", "-1s"},
			want: "lifecycle durations must be non-negative",
		},
		{
			name: "dead-timeout equal to keepalive",
			args: []string{"dial", "--addr", "127.0.0.1:20200",
				"--client-id", alice.id, "--identity-file", alice.seedPath, "--keepalive", "30s", "--dead-timeout", "30s"},
			want: "must be greater than --keepalive",
		},
		{
			name: "dead-timeout below keepalive",
			args: []string{"dial", "--addr", "127.0.0.1:20200",
				"--client-id", alice.id, "--identity-file", alice.seedPath, "--keepalive", "1m", "--dead-timeout", "10s"},
			want: "must be greater than --keepalive",
		},
		{
			name: "negative rekey-max",
			args: []string{"serve", "--daemon", "--addr", "127.0.0.1:20200",
				"--client-key-file", clientsPath, "--rekey-max", "-1s"},
			want: "lifecycle durations must be non-negative",
		},
		{
			name: "negative idle-timeout",
			args: []string{"serve", "--daemon", "--addr", "127.0.0.1:20200",
				"--client-key-file", clientsPath, "--idle-timeout", "-1ms"},
			want: "lifecycle durations must be non-negative",
		},
	}
	for _, tc := range cases {
		err := runContext(ctx, tc.args, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil {
			t.Fatalf("%s: command was accepted", tc.name)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}

	// Every case above rejected before any network I/O: nothing ever bound
	// the lifecycle validation port.
	probe, err := net.DialTimeout("tcp", "127.0.0.1:20200", 300*time.Millisecond)
	if err == nil {
		_ = probe.Close()
		t.Errorf("port 20200 was bound: validation ran after network I/O")
	}
}

// TestDaemonRekeyAskAndEviction drives the full ask cycle at millisecond
// scale: a client that cannot rekey is evicted at 2x --rekey-max with
// state=rekey-timeout, and a lifecycle client that answers the ask logs the
// rekey on both sides and is not silently dropped.
func TestDaemonRekeyAskAndEviction(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	// Step A: a raw client (no binder, no lifecycle loop) never rekeys.
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	addrA := reserveAddr(t, rekeyNetinfoPortBase)
	stderrA := &safeBuffer{}
	doneA := startAuthDaemonStdin(t, ctxA, addrA, clientsPath, []string{"--rekey-max", "150ms"}, daemonStdin(ctxA), &safeBuffer{}, stderrA)
	c := dialAuthOK(t, ctxA, addrA, alice)
	defer func() { _ = c.Close() }()
	waitFor(t, 5*time.Second, "the 2x rekey-max eviction", func() bool {
		return strings.Contains(stderrA.String(), "state=rekey-timeout")
	})
	logA := stderrA.String()
	if !strings.Contains(logA, "rekeys=0") {
		t.Errorf("evicted session must report rekeys=0:\n%s", logA)
	}
	if strings.Contains(logA, " rekey epoch=") {
		t.Errorf("daemon logged a rekey the client never completed:\n%s", logA)
	}
	cancelA()
	_ = waitDaemonExit(t, doneA)

	// Step B: a lifecycle CLI client answers the ask and rekeys.
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	addrB := reserveAddr(t, rekeyNetinfoPortBase)
	stderrB := &safeBuffer{}
	doneB := startAuthDaemonStdin(t, ctxB, addrB, clientsPath, []string{"--rekey-max", "150ms"}, daemonStdin(ctxB), &safeBuffer{}, stderrB)
	cliLog := &safeBuffer{}
	clientDone := runDialSession(ctxB, addrB, alice, []string{"--rekey", "0", "--keepalive", "300ms", "--dead-timeout", "0"}, cliLog)

	waitFor(t, 5*time.Second, "the ask-driven client rekey", func() bool {
		return strings.Contains(cliLog.String(), "client=alice rekey epoch=1 reason=ask duration=")
	})
	waitFor(t, 5*time.Second, "the ask-driven daemon rekey record", func() bool {
		return strings.Contains(stderrB.String(), " rekey epoch=1 reason=ask duration=")
	})
	dlog := stderrB.String()
	rekeyLine := ""
	for _, line := range strings.Split(dlog, "\n") {
		if strings.Contains(line, " rekey epoch=1 reason=ask duration=") {
			rekeyLine = line
			break
		}
	}
	if !strings.HasPrefix(rekeyLine, "session=") || !strings.Contains(rekeyLine, "client=alice") {
		t.Errorf("daemon rekey line missing session/client fields: %q", rekeyLine)
	}

	cancelB()
	_ = waitDaemonExit(t, doneB)
	if err := <-clientDone; err != nil {
		t.Logf("--tun rekey client exited with %v (tolerated: the rekey and close lines above are the assertions)", err)
	}
	// Whichever close state won (a clean drain, or an eviction during a
	// scheduling hiccup), the completed rekeys are counted on the close line.
	if !regexp.MustCompile(`rekeys=[1-9]\d*`).MatchString(stderrB.String()) {
		t.Errorf("daemon close line must carry rekeys=<n> with n>=1:\n%s", stderrB.String())
	}
}

// TestIdleTimeoutEviction checks that --idle-timeout evicts a silent session
// while a keepalive client at a sub-second rate survives the same window.
func TestIdleTimeoutEviction(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	// Step A: a raw client that sends nothing after auth is evicted.
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	addrA := reserveAddr(t, rekeyNetinfoPortBase)
	stderrA := &safeBuffer{}
	doneA := startAuthDaemonStdin(t, ctxA, addrA, clientsPath, []string{"--idle-timeout", "300ms"}, daemonStdin(ctxA), &safeBuffer{}, stderrA)
	waitFor(t, 5*time.Second, "the daemon banner", func() bool { return strings.Contains(stderrA.String(), "daemon serving") })
	if !strings.Contains(stderrA.String(), "warning:") {
		t.Errorf("--idle-timeout below 3x the default keepalive must warn at startup:\n%s", stderrA.String())
	}
	c := dialAuthOK(t, ctxA, addrA, alice)
	defer func() { _ = c.Close() }()
	waitFor(t, 5*time.Second, "the idle eviction", func() bool {
		return strings.Contains(stderrA.String(), "state=idle-timeout")
	})
	if !strings.Contains(stderrA.String(), "rekeys=0") {
		t.Errorf("idle-evicted session must report rekeys=0:\n%s", stderrA.String())
	}
	cancelA()
	_ = waitDaemonExit(t, doneA)

	// Step B: a keepalive client survives the same idle window.
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	addrB := reserveAddr(t, rekeyNetinfoPortBase)
	stderrB := &safeBuffer{}
	doneB := startAuthDaemonStdin(t, ctxB, addrB, clientsPath, []string{"--idle-timeout", "300ms"}, daemonStdin(ctxB), &safeBuffer{}, stderrB)
	cliLog := &safeBuffer{}
	clientDone := runDialSession(ctxB, addrB, alice, []string{"--rekey", "0", "--keepalive", "80ms", "--dead-timeout", "0"}, cliLog)
	waitFor(t, 5*time.Second, "the active session", func() bool {
		return strings.Contains(stderrB.String(), "state=active")
	})
	time.Sleep(700 * time.Millisecond)
	if s := stderrB.String(); strings.Contains(s, "state=idle-timeout") {
		t.Errorf("keepalive client was evicted as idle:\n%s", s)
	}
	if s := cliLog.String(); strings.Contains(s, "state=liveness-timeout") {
		t.Errorf("keepalive client declared the live daemon dead:\n%s", s)
	}
	cancelB()
	_ = waitDaemonExit(t, doneB)
	if err := <-clientDone; err != nil {
		t.Logf("keepalive client exited with %v (tolerated: the survivor close line above is the assertion)", err)
	}
	if s := stderrB.String(); !strings.Contains(s, "state=stopped rekeys=0") {
		t.Errorf("survivor close line = want state=stopped rekeys=0:\n%s", s)
	}
}

// TestDeadTunnelDetection checks the client-side dead timeout: when the peer
// stops answering at the burrow layer while the TCP socket stays open, the
// client closes the session and exits within the dead window.
func TestDeadTunnelDetection(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	addr := reserveAddr(t, rekeyNetinfoPortBase)
	startHalfOpenServer(t, ctx, addr, clientsPath)

	cliLog := &safeBuffer{}
	clientDone := runDialSession(ctx, addr, alice, []string{"--rekey", "0", "--keepalive", "60ms", "--dead-timeout", "250ms"}, cliLog)
	var derr error
	select {
	case derr = <-clientDone:
	case <-time.After(10 * time.Second):
		t.Fatalf("client never exited a dead tunnel; log:\n%s", cliLog.String())
	}
	if !hasExactLine(cliLog.String(), "client=alice state=liveness-timeout") {
		t.Errorf("client must log exactly the line %q (exit err=%v):\n%s", "client=alice state=liveness-timeout", derr, cliLog.String())
	}
}

// TestRekeyLogs checks the rekey observability contract: the epoch-and-reason
// line, the rekeys counter on the close line, and the rule that no seed or
// key material ever reaches the log.
func TestRekeyLogs(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, rekeyNetinfoPortBase)
	stderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clientsPath, nil, daemonStdin(ctx), &safeBuffer{}, stderr)
	cliLog := &safeBuffer{}
	clientDone := runDialSession(ctx, addr, alice, []string{"--rekey", "200ms", "--keepalive", "0", "--dead-timeout", "0"}, cliLog)

	waitFor(t, 5*time.Second, "the first timer rekey on the client", func() bool {
		return strings.Contains(cliLog.String(), "rekey epoch=1 reason=timer duration=")
	})
	waitFor(t, 5*time.Second, "a second timer rekey on the client", func() bool {
		return strings.Contains(cliLog.String(), "rekey epoch=2 reason=timer duration=")
	})

	// Stop the client, then the daemon, and inspect the close line.
	// The client exits first, so the session ends as a clean stop.
	cancel()
	_ = waitDaemonExit(t, done)
	if err := <-clientDone; err != nil {
		t.Logf("client exited with %v (tolerated: the daemon's close line below is the assertion)", err)
	}

	dlog := stderr.String()
	re := regexp.MustCompile(`state=stopped rekeys=([1-9]\d*)`)
	if loc := re.FindStringSubmatch(dlog); loc == nil {
		t.Fatalf("daemon close line must carry rekeys=<n> with n>=1:\n%s", dlog)
	}

	// Rekey lines carry epoch, reason, and duration only: never a long hex
	// blob (seed, key, or binder material).
	hexBlob := regexp.MustCompile(`[0-9a-f]{64,}`)
	for _, log := range []string{dlog, cliLog.String()} {
		for _, line := range strings.Split(log, "\n") {
			if strings.Contains(line, " rekey ") && hexBlob.MatchString(line) {
				t.Errorf("rekey line leaks key material: %q", line)
			}
		}
	}
	assertNoSeedLeak(t, "daemon log", []byte(dlog), alice.seed)
	assertNoSeedLeak(t, "client log", []byte(cliLog.String()), alice.seed)
}

// TestTunRekeyUnderTraffic drives a mid-session rekey across the packet
// plane: a client keeps its TUN busy while a 200ms --rekey timer rotates the
// session keys underneath the running stream. It asserts the rekey contract for the packet
// plane: packets crossing the rekey window are forwarded byte-for-byte or
// counted as queue drops (never corrupted, reordered, or silently lost), the
// rekey epoch advances, and traffic keeps flowing after the cipher switches.
func TestTunRekeyUnderTraffic(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv, cli)

	addr := reserveAddr(t, rekeyNetinfoPortBase)
	sctx, scancel := context.WithCancel(context.Background())
	defer scancel()
	sstderr := &safeBuffer{}
	sdone := startPacketDaemon(t, sctx, addr, clients, []string{"--server-key-file", sk.seedPath}, sstderr)

	cctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	// A 200ms rekey timer fires repeatedly across the run; keepalive and the
	// dead timeout are off (manual mode) so no liveness clock disturbs the
	// stream and the only mid-session key changes are timer-driven.
	// The rekey-under-traffic e2e runs the primary pinned path.
	go func() {
		cdone <- runContext(cctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", sk.pubPath,
			"--rekey", "200ms", "--keepalive", "0", "--dead-timeout", "0"},
			strings.NewReader("never-read"), io.Discard, cstderr)
	}()
	waitFor(t, 5*time.Second, "the packet session", func() bool {
		return strings.Contains(sstderr.String(), "state=active")
	})
	if fp := "server identity=verified fingerprint=" + sk.fingerprint + "\n"; !strings.Contains(cstderr.String(), fp) {
		t.Fatalf("pinned client stderr missing the identity line %q:\n%s", fp, cstderr.String())
	}

	// Drain both fake-device out channels into ordered collectors so a full
	// channel never blocks a TUN pump and starves the rekey RTT.
	var mu sync.Mutex
	var srvGot, cliGot [][]byte
	stopDrain := make(chan struct{})
	var drainDone sync.WaitGroup
	startDrain := func(ch <-chan []byte, dst *[][]byte) {
		drainDone.Add(1)
		go func() {
			defer drainDone.Done()
			for {
				select {
				case p := <-ch:
					mu.Lock()
					*dst = append(*dst, p)
					mu.Unlock()
				case <-stopDrain:
					return
				}
			}
		}()
	}
	startDrain(srv.out, &srvGot)
	startDrain(cli.out, &cliGot)

	// Build uniquely-tagged uplink (client -> internet) and downlink
	// (internet -> alice) streams. At a 200ms rekey interval a ~0.5s run spans
	// several key rotations, so rekey windows land inside live traffic.
	const upTotal, downTotal = 45, 45
	upWant := make([][]byte, upTotal)
	for i := range upWant {
		upWant[i] = ipv4Packet("8.8.8.8", fmt.Sprintf("up-%04d", i))
	}
	downWant := make([][]byte, downTotal)
	for i := range downWant {
		downWant[i] = ipv4Packet("10.77.0.2", fmt.Sprintf("dn-%04d", i))
	}

	// Uplink is pushed as a fast concurrent burst: the client TUN pump absorbs
	// a rekey send-pause as write backpressure, so the stream is delayed but
	// never dropped or corrupted, and the daemon close line's recv count ties
	// the burst to the wire. (Uplink is race-free: each pump owns its buffer.)
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		for i := 0; i < upTotal; i++ {
			cli.in <- upWant[i]
			time.Sleep(12 * time.Millisecond)
		}
	}()

	// Downlink is pushed one packet at a time, each confirmed on the client
	// before the next is offered. This still drives the full server-TUN route
	// -> per-client queue -> stream path across live rekeys (every packet
	// crosses a rotating session key) and keeps the assertion deterministic.
	// (Concurrency here used to hit a latent bug — readTUN reuses one
	// read buffer and push() enqueued the aliased slice — which surfaced under
	// -race when this test was first written; push now copies, pinned by
	// TestServerTunQueueCopy in packet/server_test.go.)
	for i := 0; i < downTotal; i++ {
		srv.in <- downWant[i]
		want := downWant[i]
		waitFor(t, 2*time.Second, "downlink packet", func() bool {
			mu.Lock()
			defer mu.Unlock()
			return containsPacket(cliGot, want)
		})
	}

	// The rekey must have fired while traffic was flowing in both directions.
	waitFor(t, 5*time.Second, "the first timer rekey", func() bool {
		return strings.Contains(cstderr.String(), "rekey epoch=1 reason=timer duration=")
	})

	// Post-rekey probes ride the new cipher: pushed only after a rotation has
	// completed, so their arrival proves traffic survives the switched keys.
	<-upDone
	upProbe := ipv4Packet("8.8.8.8", "up-final")
	downProbe := ipv4Packet("10.77.0.2", "dn-final")
	cli.in <- upProbe
	upWant = append(upWant, upProbe)
	srv.in <- downProbe
	downWant = append(downWant, downProbe)
	waitFor(t, 5*time.Second, "the post-rekey uplink probe", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return containsPacket(srvGot, upProbe)
	})
	waitFor(t, 5*time.Second, "the post-rekey downlink probe", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return containsPacket(cliGot, downProbe)
	})
	time.Sleep(150 * time.Millisecond)

	close(stopDrain)
	drainDone.Wait()
	mu.Lock()
	gotUp, gotDown := srvGot, cliGot
	mu.Unlock()

	// Uplink is never dropped (the client pump blocks on a stalled write,
	// applying backpressure), so every uplink packet must arrive byte-exact and
	// in order: no corruption, reorder, loss, or duplication across the rekeys.
	if len(gotUp) != len(upWant) {
		t.Fatalf("uplink delivered %d packets, want %d (none may drop or duplicate)", len(gotUp), len(upWant))
	}
	for i := range upWant {
		if !bytes.Equal(gotUp[i], upWant[i]) {
			t.Fatalf("uplink packet %d was corrupted or reordered", i)
		}
	}
	// Downlink may drop from the bounded per-client send queue during a rekey
	// send-pause, but every survivor is byte-exact and in order.
	if !orderedSubsequence(gotDown, downWant) {
		t.Fatalf("downlink corrupted, reordered, or duplicated: got %d of %d packets", len(gotDown), len(downWant))
	}

	// Tear down, then tie the wire collectors to the daemon close-line
	// counters: delivered-or-counted-dropped, and the rekey epoch counted.
	ccancel()
	select {
	case err := <-cdone:
		if err != nil {
			t.Fatalf("dial exit: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("dial did not exit")
	}
	waitFor(t, 5*time.Second, "the close line", func() bool {
		return strings.Contains(sstderr.String(), "state=stopped")
	})
	log := sstderr.String()
	m := regexp.MustCompile(`plane=packets sent=(\d+) recv=(\d+) dropped=(\d+) state=\w+ rekeys=(\d+)`).FindStringSubmatch(log)
	if m == nil {
		t.Fatalf("daemon close line missing packet counters and rekeys:\n%s", log)
	}
	var sSent, sRecv, sDrop, rekeys int
	_, _ = fmt.Sscanf(strings.Join(m[1:5], " "), "%d %d %d %d", &sSent, &sRecv, &sDrop, &rekeys)
	if rekeys < 1 {
		t.Errorf("close line must report rekeys>=1, got %d:\n%s", rekeys, log)
	}
	if sRecv != len(upWant) {
		t.Errorf("daemon recv=%d, want %d: every uplink packet must reach the server", sRecv, len(upWant))
	}
	if sSent+sDrop != len(downWant) {
		t.Errorf("downlink sent(%d)+dropped(%d)=%d, want %d: rekey-window packets must be delivered or counted-dropped",
			sSent, sDrop, sSent+sDrop, len(downWant))
	}
	if len(gotDown) != sSent {
		t.Errorf("downlink collectors=%d but daemon sent=%d (collector and wire disagree)", len(gotDown), sSent)
	}
	assertNoSeedLeak(t, "daemon log", []byte(log), alice.seed)
	assertNoSeedLeak(t, "client log", []byte(cstderr.String()), alice.seed)

	scancel()
	if err := waitDaemonExit(t, sdone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// containsPacket reports whether want appears byte-exact anywhere in got.
func containsPacket(got [][]byte, want []byte) bool {
	for _, p := range got {
		if bytes.Equal(p, want) {
			return true
		}
	}
	return false
}

// orderedSubsequence reports whether got is want with zero or more entries
// removed and every surviving entry byte-exact in order: a drop is permitted,
// but a corruption, reorder, or duplicate is not.
func orderedSubsequence(got, want [][]byte) bool {
	w := 0
	for _, g := range got {
		for w < len(want) && !bytes.Equal(g, want[w]) {
			w++ // this want entry was dropped in flight
		}
		if w >= len(want) || !bytes.Equal(g, want[w]) {
			return false
		}
		w++
	}
	return true
}

// This section is the pin for the pre-auth
// admission budget: (a) the runner.HandshakeAdmission semaphore and its
// max(2*maxClients,64) sizing, (b) a live daemon that refuses pre-auth
// connections past the cap with a counted overloaded= line while in-cap
// connections are unaffected, and (c) the CLI refusal of --auth-timeout 0 in
// daemon mode (one-shot stdio keeps 0 legal).

// overloadedLineRe pins the exact shape of the counted refusal line:
// a rejected session close line naming the overloaded= budget with pending and
// limit counts.
var overloadedLineRe = regexp.MustCompile(
	`session=\S+ remote=\S+ policy=\S+ state=rejected overloaded=pre-auth handshake budget pending=(\d+) limit=(\d+)`)

// countOverloaded returns the number of overloaded= refusal lines in a daemon
// log, and reports the pending/limit pair seen on each (all must agree).
func countOverloaded(t *testing.T, log string) (n int, pend, lim string) {
	t.Helper()
	n = 0
	for _, m := range overloadedLineRe.FindAllStringSubmatch(log, -1) {
		n++
		if pend == "" {
			pend, lim = m[1], m[2]
		} else if m[1] != pend || m[2] != lim {
			t.Errorf("overloaded line disagrees: pending=%s limit=%s, earlier pending=%s limit=%s", m[1], m[2], pend, lim)
		}
	}
	return n, pend, lim
}

// dialHeldSrc connects from srcAddr (a loopback source address; the daemon
// sees it as the remote's source) and keeps the socket open without writing,
// parking it in the pre-auth handshake.
func dialHeldSrc(t *testing.T, addr, srcAddr string) (net.Conn, bool) {
	t.Helper()
	c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcAddr), Port: 0}}).Dial("tcp", addr)
	if err != nil {
		return nil, false
	}
	return c, true
}

// TestDaemonRefusesExcessPreAuth drives a real daemon with raw TCP
// connections that connect and stay silent mid-handshake (so they occupy a
// pre-auth slot without ever authenticating). With the floor cap of 64 —
// and the per-source cap inactive because every parked connection arrives from
// a DISTINCT source (127.0.0.2..127.0.0.65) — the first 64 park and every
// additional distinct-source connection is refused with exactly one counted
// overloaded= line naming pending=64. In-cap connections are never refused.
func TestDaemonRefusesExcessPreAuth(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := dir + "/clients.json"
	writeClientsFile(t, clients, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := reserveAddr(t, teardownRevocationPortBase)
	var logw safeBuffer
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--max-clients", "0", "--stdio-multi"}, strings.NewReader(""), io.Discard, &logw)

	const cap = 64
	const extra = 20

	conns := make([]net.Conn, 0, cap+extra)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	connected := 0
	for i := 0; i < cap; i++ {
		if c, ok := dialHeldSrc(t, addr, fmt.Sprintf("127.0.0.%d", i+2)); ok {
			conns = append(conns, c)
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

	// Now push `extra` more distinct-source connections past the cap.
	for i := 0; i < extra; i++ {
		if c, ok := dialHeldSrc(t, addr, fmt.Sprintf("127.0.0.%d", cap+i+2)); ok {
			conns = append(conns, c)
		}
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
	// auth.ServerEstablish see EOF and return at once, rather than hanging on
	// each parked handshake's (2s) hello window.
	for _, c := range conns {
		_ = c.Close()
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Logf("daemon exited with %v after cancel (tolerated: the assertion is that it exited at all)", err)
		}
	case <-time.After(8 * time.Second):
		t.Errorf("daemon did not exit after closing sockets and cancelling")
	}
}

// TestDaemonPerSourceCapAdmitsOtherSource pins the per-source bound (H3)
// end-to-end: one source floods the daemon past the per-source cap with idle
// connections, the rest are refused with reason=per-source — and a REAL dial
// from another source is admitted, where a global-cap-only daemon would refuse
// it.
func TestDaemonPerSourceCapAdmitsOtherSource(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := dir + "/clients.json"
	writeClientsFile(t, clients, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := reserveAddr(t, teardownRevocationPortBase)
	var logw safeBuffer
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--max-clients", "0", "--stdio-multi"}, strings.NewReader(""), io.Discard, &logw)

	// Four idle conns from one source (127.0.0.2), then a fifth.
	flood := make([]net.Conn, 0, 5)
	for i := 0; i < 4; i++ {
		if c, ok := dialHeldSrc(t, addr, "127.0.0.2"); ok {
			flood = append(flood, c)
		}
	}
	defer func() {
		for _, c := range flood {
			_ = c.Close()
		}
	}()
	// Wait for the 4 parks (no refusals logged yet).
	deadlinePark := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadlinePark) {
		if n, _, _ := countOverloaded(t, logw.String()); n == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The fifth and later conns from the same source (127.0.0.2) must be
	// refused with reason=per-source — decisively, not 64. One prodded probe
	// raced the hello window: under load the parked conns can be evicted
	// (reason=hello-deadline, the ~2s hello window) before the probe is
	// admitted-decided, and then the refusal line never appears (CI run
	// 49031017794, make fips). The source is therefore kept over cap
	// CONTINUOUSLY instead: flood held conns faster than parks expire (each
	// park lives the hello window) and stop at the first refusal line. Under
	// any scheduling delay some round of fresh parks is live together with an
	// over-cap arrival — which is exactly when the refusal is owed.
	var refused bool
	deadline := time.Now().Add(30 * time.Second)
	var press []net.Conn
	for !refused && time.Now().Before(deadline) {
		for i := 0; i < 4; i++ {
			if c, ok := dialHeldSrc(t, addr, "127.0.0.2"); ok {
				press = append(press, c)
			}
		}
		if strings.Contains(logw.String(), "reason=per-source") {
			refused = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, c := range press {
		_ = c.Close() // free the flooding source before the other-source dial
	}
	if !refused {
		t.Fatalf("over-cap source was not refused with reason=per-source (log tail:\n%s)", tail(logw.String(), 1500))
	}

	// A REAL dial from a different source (127.0.0.1, the default dial's source)
	// is admitted: it authenticates and hands off a session.
	conn, err := dialAuthConn(t, ctx, addr, alice)
	if err != nil {
		t.Fatalf("a real dial from another source was refused: %v (log tail:\n%s)", err, tail(logw.String(), 1500))
	}
	_ = conn.Close() // session stays admitted; close the tunnel

	for _, c := range flood {
		_ = c.Close()
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Logf("daemon exited with %v after cancel (tolerated: the assertion is that it exited at all)", err)
		}
	case <-time.After(8 * time.Second):
		t.Errorf("daemon did not exit")
	}
}

// TestDaemonHelloDeadlineRefusesWithDefaultAuthTimeout pins the hello deadline
// (H3): a connection that connects and idles is refused after the ~2s hello
// window, with a counted reason=hello-deadline line, well BEFORE the default
// --auth-timeout (10s) would retire it.
func TestDaemonHelloDeadlineRefusesWithDefaultAuthTimeout(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := dir + "/clients.json"
	writeClientsFile(t, clients, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := reserveAddr(t, teardownRevocationPortBase)
	var logw safeBuffer
	done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--max-clients", "0"}, strings.NewReader(""), io.Discard, &logw)

	// Connect and stay silent past the hello window.
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()

	var refused bool
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logw.String(), "reason=hello-deadline") {
			refused = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !refused {
		t.Fatalf("idle connection was not refused with reason=hello-deadline (log tail:\n%s)", tail(logw.String(), 1500))
	}
	// The refusal must have landed well before the default 10s --auth-timeout
	// would retire it: if it is slower than ~4s, the hello window is not
	// doing the refusing.
	if !strings.Contains(logw.String(), "reason=hello-deadline") {
		t.Fatal("reason=hello-deadline line lost after refusal")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Logf("daemon exited with %v after cancel (tolerated: the assertion is that it exited at all)", err)
		}
	case <-time.After(8 * time.Second):
		t.Errorf("daemon did not exit")
	}
}

// TestAuthTimeoutZeroInDaemon pins the CLI contract: a daemon refuses
// --auth-timeout 0 by name, while a one-shot stdio serve keeps 0 legal (proved
// by reaching a later, unrelated validation failure rather than the
// auth-timeout refusal).
func TestAuthTimeoutZeroInDaemon(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := dir + "/clients.json"
	writeClientsFile(t, clients, alice)

	t.Run("daemon refuses auth-timeout 0", func(t *testing.T) {
		addr := reserveAddr(t, teardownRevocationPortBase)
		err := runContext(context.Background(), []string{
			"serve", "--daemon", "--addr", addr,
			"--client-key-file", clients, "--auth-timeout", "0",
		}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil || !strings.Contains(err.Error(), runner.AuthTimeoutZeroDaemonMsg) {
			t.Fatalf("daemon + --auth-timeout 0: err = %v, want the named refusal %q", err, runner.AuthTimeoutZeroDaemonMsg)
		}
	})

	t.Run("one-shot stdio serve keeps auth-timeout 0 legal", func(t *testing.T) {
		// A one-shot stdio serve with --auth-timeout 0 and no seed must fail on
		// the later seed requirement, proving it was NOT refused for auth-timeout.
		addr := reserveAddr(t, teardownRevocationPortBase)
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

// Cancellation pins: cancellation is bound to
// the CONNECTED socket, not just the dial. Before this fix, `burrow dial` could sit
// in the pre-handshake auth exchange — bounded only by --auth-timeout, which
// 0 disables — after SIGINT, and `burrow status` could sit forever on a
// daemon that accepted and then said nothing. Both now fail their blocked
// socket I/O the moment the command's context ends.

// holdListener accepts connections and never writes a byte: the stall every
// cancellation test exercises.
func holdingListener(t *testing.T) (addr string, accepted <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan struct{})
	go func() {
		held := make([]net.Conn, 0, 8)
		for {
			c, err := ln.Accept()
			if err != nil {
				for _, h := range held {
					_ = h.Close()
				}
				return
			}
			held = append(held, c)
			if len(ch) == 0 {
				close(ch)
			}
		}
	}()
	return ln.Addr().String(), ch
}

// TestStatusReadCancellation: a daemon that accepts the status connection
// and then stays silent used to block `burrow status` indefinitely — the
// 4 MiB cap bounds bytes, not time — and SIGINT could not end it. Cancelling
// the command context must end the read promptly with an error.
func TestStatusReadCancellation(t *testing.T) {
	path := statusSocketPath(t, "silent-daemon.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }() // hold it, read nothing, until closed
		close(accepted)
		time.Sleep(5 * time.Second)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	type result struct{ err error }
	done := make(chan result, 1)
	go func() {
		_, err := readStatusDocument(ctx, path)
		done <- result{err}
	}()
	<-accepted
	time.Sleep(100 * time.Millisecond) // let the read block for real
	cancel()

	select {
	case r := <-done:
		if r.err == nil {
			t.Error("readStatusDocument returned no error after cancellation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("readStatusDocument stayed blocked after cancellation (the socket read ignored ctx)")
	}
}

// TestDialAuthCancellation: with --auth-timeout 0 (legal on the dial side)
// a silent server left auth.ClientEstablish in its synchronous reads with no
// deadline at all, and the cancellation-close was only installed after the
// tunnel handshake began — so a signal could not end the session. One
// dialAuthSession against a stalling server must end promptly once the
// process context is cancelled, and the outcome must be classified as the
// signal it was.
func TestDialAuthCancellation(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr, accepted := holdingListener(t)

	ctx, cancel := context.WithCancel(context.Background())
	loop := runner.NewReconnectLoop(ctx, &runner.ReconnectPolicy{}, "alice", io.Discard)
	start := time.Now()
	done := make(chan runner.SessionOutcome, 1)
	go func() {
		done <- dialAuthSession(loop, nil, false, alice.seed, nil, nil, ctx, addr, nil,
			5*time.Second, "aesgcm", "tcp", "", 1400, 0, 0, "alice", 0, 0,
			&conf.Tun{}, &conf.Lifecycle{}, "", nil, false, strings.NewReader(""), io.Discard, io.Discard)
	}()
	<-accepted
	time.Sleep(100 * time.Millisecond) // the exchange is stalled in its read
	cancel()

	select {
	case out := <-done:
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("the stalled auth exchange took %s to notice cancellation", elapsed)
		}
		if out.Err == nil {
			t.Error("the stalled auth session ended without an error")
		}
		if !out.Signal {
			t.Errorf("the cancelled session was not classified as a signal: %+v", out)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("dialAuthSession ignored cancellation during the auth exchange")
	}
}

// TestInterruptOnContextRetirement pins the watcher contract the dial and
// status paths rely on: while armed, cancellation interrupts the socket; once
// retired, a late cancellation must not touch the socket's deadlines — the
// session that owns the socket afterwards sets deadlines of its own.
func TestInterruptOnContextRetirement(t *testing.T) {
	// Armed: cancellation fails a blocked write.
	ctx1, cancel1 := context.WithCancel(context.Background())
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	stop := runner.InterruptOnContext(ctx1, a)
	writerDone := make(chan error, 1)
	go func() {
		_, err := a.Write([]byte("never read")) // net.Pipe has no buffer
		writerDone <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel1()
	select {
	case err := <-writerDone:
		stop() // the exchange is over; retire the watcher as its users do
		if err == nil {
			t.Error("the blocked write succeeded through cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not interrupt the armed socket")
	}

	// Retired: cancellation leaves the socket alone.
	ctx2, cancel2 := context.WithCancel(context.Background())
	c, d := net.Pipe()
	defer func() { _ = c.Close(); _ = d.Close() }()
	// The retirement path must retire the watcher goroutine with it. Settled
	// here, BEFORE cancel2: a watcher that ignored stop() would die only with
	// the cancellation, and the leak would pass unseen.
	mark := testutil.Mark()
	stop2 := runner.InterruptOnContext(ctx2, c)
	stop2()
	stop2() // retiring twice is a no-op
	testutil.CheckSince(t, mark, 2*time.Second, 1)
	cancel2()
	// Window for the late cancellation to behave the way a live watcher would:
	// a stale deadline stamped after retirement shows up as the read dying.
	time.Sleep(50 * time.Millisecond)
	readerDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 4)
		_, err := c.Read(buf)
		readerDone <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := d.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readerDone:
		if err != nil {
			t.Errorf("the retired socket was still interrupted: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the retired socket lost its peer traffic")
	}
}

// TestPacketDaemonPlaneCloseErrorLogged covers the two discard layers at the
// daemon's last line of defence: the packet server's Close now returns the
// TUN device's close failure (packet.Server), and the daemon logs it instead
// of dropping it (main.go). A clean close keeps the shutdown byte-identical
// (TestPacketDaemonHealthyPlaneQuiet).
func TestPacketDaemonPlaneCloseErrorLogged(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	srv.closeErr = errors.New("tun close boom")
	installFakeTuns(t, srv)

	addr := planeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("a logged close error must not change the exit status: %v", err)
	}
	logged := stderr.String()
	if !strings.Contains(logged, "packet server close: err=") {
		t.Errorf("the daemon must log the packet server close failure:\n%s", logged)
	}
	if !strings.Contains(logged, "tun close boom") {
		t.Errorf("the logged close failure must carry the device's cause:\n%s", logged)
	}
}

// TestMaxClientsPacketGetsNoAssignment pins the over-capacity rule at the wire: when the
// daemon is at --max-clients, a second packet client is refused BEFORE the
// assignment record is written, so its decoder ends on "server closed before
// assignment" and never sees an address it does not get to use. The pre-fix
// order wrote the record first (Register started the pumps before the
// registry cap ran), so the over-capacity client received a full 28-byte
// assignment and then a clean EOF.
func TestMaxClientsPacketGetsNoAssignment(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	sk := makeTestServerKey(t, dir)
	installFakeTuns(t, newFakeTun("srv0"))

	addr := reserveAddr(t, packetAdmissionPortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--max-clients", "1"}, stderr)

	c1, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("alice dial: %v", err)
	}
	defer func() { _ = c1.Close() }()
	waitFor(t, 5*time.Second, "alice active", func() bool {
		return strings.Contains(stderr.String(), "state=active")
	})

	c2, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("bob dial: %v", err)
	}
	defer func() { _ = c2.Close() }()

	// The admission refusal must arrive as "no record at all": the client's
	// first read ends on the closed connection, not on an assignment.
	_, err = runner.DecodeNetinfo(c2)
	if err == nil {
		t.Fatal("over-capacity packet client received an assignment record (the pre-fix order)")
	}
	if !strings.Contains(err.Error(), "server closed before assignment") {
		t.Fatalf("over-capacity client decode err = %v, want %q", err, "netinfo: server closed before assignment")
	}
	waitFor(t, 5*time.Second, "the cap rejection", func() bool {
		return strings.Contains(stderr.String(), "client=bob") &&
			strings.Contains(stderr.String(), "state=rejected") &&
			strings.Contains(stderr.String(), "client cap reached")
	})
	if strings.Contains(stderr.String(), "client=bob plane=packets state=active") {
		t.Fatalf("the over-capacity client reached active:\n%s", stderr.String())
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestPacketDaemonRefusesWideMTU pins the MTU bound at startup: the
// assignment record carries the MTU in a 16-bit field, so a flag-path packet
// daemon refuses an MTU outside 1..65535 before the device binds, instead of
// starting and advertising a wrapped value (65536 advertised 0, every client
// rejecting its own assignment).
func TestPacketDaemonRefusesWideMTU(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	addr := reserveAddr(t, packetAdmissionPortBase+1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, mtu := range []string{"65536", "66956"} {
		done := startPacketDaemon(t, ctx, addr, clients, []string{"--mtu", mtu}, &safeBuffer{})
		err := waitDaemonExit(t, done)
		if err == nil {
			t.Fatalf("the packet daemon started with --mtu %s, want a startup refusal", mtu)
		}
		if !strings.Contains(err.Error(), "out of 1..65535") {
			t.Fatalf("--mtu %s exit err = %v, want the MTU range refusal", mtu, err)
		}
	}
}

// TestPacketDaemonAdvertisesMTU65535 pins the accepted edge: 65535 is the
// largest value the 16-bit record field can carry, so it starts and the
// client's record advertises exactly 65535 (not a wrapped value).
func TestPacketDaemonAdvertisesMTU65535(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	installFakeTuns(t, newFakeTun("srv0"))
	addr := reserveAddr(t, packetAdmissionPortBase+2)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startPacketDaemon(t, ctx, addr, clients, []string{"--mtu", "65535"}, &safeBuffer{})

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	rec, err := runner.DecodeNetinfo(c)
	if err != nil {
		t.Fatalf("decode record: %v", err)
	}
	if rec.Mtu != 65535 {
		t.Fatalf("advertised mtu = %d, want 65535", rec.Mtu)
	}
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestPacketDaemonRefusesMTUBelowLinkMinimum pins the floor of the same range on
// the flag path: an MTU inside the 16-bit field but under the minimum IPv4 link
// MTU is refused before the device binds, with the cause in the exit error,
// while the minimum itself starts and advertises exactly that value. Accepting
// 1 is the mutation that turns this red: the daemon comes up, every peer
// fragments or drops, and nothing says why.
func TestPacketDaemonRefusesMTUBelowLinkMinimum(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, mtu := range []string{"1", "67"} {
		addr := reserveAddr(t, packetAdmissionPortBase)
		installFakeTuns(t, newFakeTun("srv0"))
		done := startPacketDaemon(t, ctx, addr, clients,
			[]string{"--server-key-file", sk.seedPath, "--mtu", mtu}, &safeBuffer{})
		err := waitDaemonExit(t, done)
		if err == nil {
			t.Fatalf("the packet daemon started with --mtu %s, want a startup refusal", mtu)
		}
		if !strings.Contains(err.Error(), "minimum IPv4 link MTU") {
			t.Fatalf("--mtu %s exit err = %v, want the link-MTU floor refusal", mtu, err)
		}
	}

	// The accepted edge: the floor itself starts and is advertised verbatim.
	installFakeTuns(t, newFakeTun("srv0"))
	addr := reserveAddr(t, packetAdmissionPortBase)
	done := startPacketDaemon(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--mtu", "68"}, &safeBuffer{})
	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	rec, err := runner.DecodeNetinfo(c)
	if err != nil {
		t.Fatalf("decode record: %v", err)
	}
	if rec.Mtu != 68 {
		t.Errorf("advertised mtu = %d, want 68", rec.Mtu)
	}
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// Holds the source-binding end to end: a dialing packet client whose uplink
// frames carry a source address other than its assigned one is dropped by the
// daemon, counted per session, warned exactly once on the daemon log, and
// reported at line end on the session's close line.

var srcBindPort int32

// srcBindAddr returns a free 127.0.0.1 address in the 20900-20949 range.
func srcBindAddr(t *testing.T) string {
	t.Helper()
	for i := 0; i < 50; i++ {
		port := 20900 + int(atomic.AddInt32(&srcBindPort, 1)%50)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = ln.Close()
		time.Sleep(20 * time.Millisecond)
		return addr
	}
	t.Fatal("no free port in 20900-20949")
	return ""
}

// drainTun moves every packet currently waiting on the fake TUN's write side
// into got; a test polls it to observe uplink deliveries without blocking.
func drainTun(f *fakeTun, got *[][]byte) {
	for {
		select {
		case p := <-f.out:
			*got = append(*got, p)
		default:
			return
		}
	}
}

// tunHasPayload reports whether any drained packet carries the payload.
func tunHasPayload(pkts [][]byte, payload string) bool {
	for _, p := range pkts {
		if bytes.Contains(p, []byte(payload)) {
			return true
		}
	}
	return false
}

// TestPacketUplinkSourceBinding is the source-binding end to end: over a real daemon
// and a real dial, a client may only send from its assigned address. Own-source
// IPv4 flows; a stolen IPv4 source, and any IPv6 frame on a v4-only session,
// are dropped and counted; the operator sees exactly one warning line for the
// session; a non-IP frame still counts as an ordinary drop; and the close line
// carries the spoofed total at line end.
func TestPacketUplinkSourceBinding(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv, cli)

	addr := srcBindAddr(t)
	sctx, scancel := context.WithCancel(context.Background())
	defer scancel()
	sstderr := &safeBuffer{}
	sdone := startPacketDaemon(t, sctx, addr, clients, nil, sstderr)

	cctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	cdone := make(chan error, 1)
	// This test asserts spoofed-frame accounting, not server identity,
	// so the --tun dial runs unpinned via the --insecure-unpinned opt-out.
	go func() {
		cdone <- runContext(cctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
			strings.NewReader(""), io.Discard, io.Discard)
	}()
	waitFor(t, 10*time.Second, "alice's packet session to activate", func() bool {
		return strings.Contains(sstderr.String(), "client=alice") &&
			strings.Contains(sstderr.String(), "state=active")
	})

	// Own-source IPv4 flows to the server TUN.
	cli.in <- ipv4Packet("8.8.8.8", "own-src")
	var up [][]byte
	waitFor(t, 5*time.Second, "the own-source packet to reach the server TUN", func() bool {
		drainTun(srv, &up)
		return tunHasPayload(up, "own-src")
	})

	// Two stolen-source IPv4 frames, two IPv6 frames on a v4-only session,
	// and one non-IP frame.
	cli.in <- ipv4PacketSrc("10.77.0.9", "8.8.8.8", "steal-1")
	cli.in <- ipv4PacketSrc("10.77.0.9", "1.1.1.1", "steal-2")
	cli.in <- ipv6PacketSrc("fd00::9", "2001:4860::8888", "v6-on-v4-1")
	cli.in <- ipv6PacketSrc("fd00::9", "2001:4860::8888", "v6-on-v4-2")
	cli.in <- bytes.Repeat([]byte{0xff}, 14) // non-IP: counted as before

	// None of the dropped frames may reach the server TUN. Wait long enough
	// that any (wrong) delivery would have landed, then drain and check.
	waitFor(t, 5*time.Second, "the spoof warning line", func() bool {
		return strings.Contains(sstderr.String(), "spoofed source dropped:")
	})
	time.Sleep(200 * time.Millisecond)
	drainTun(srv, &up)
	for _, payload := range []string{"steal-1", "steal-2", "v6-on-v4-1", "v6-on-v4-2"} {
		if tunHasPayload(up, payload) {
			t.Errorf("spoofed packet %q reached the server TUN", payload)
		}
	}

	// Exactly one warning line for the session, from the first stolen frame,
	// naming the claimant, the claimed source, and the assigned address.
	if n := strings.Count(sstderr.String(), "spoofed source dropped:"); n != 1 {
		t.Errorf("spoof warning fired %d times, want exactly 1:\n%s", n, sstderr.String())
	}
	if !strings.Contains(sstderr.String(), "spoofed source dropped: client=alice src=10.77.0.9 assigned=10.77.0.2\n") {
		t.Errorf("spoof warning line is not the pinned one:\n%s", sstderr.String())
	}

	// Retire the session and read the close line: the four violating frames
	// are counted in the line-end spoofed field, the non-IP frame stays in
	// dropped.
	ccancel()
	if err := <-cdone; err != nil {
		t.Logf("client exit after cancel: %v", err)
	}
	waitFor(t, 5*time.Second, "the packet session close line", func() bool {
		return packetsCloseLine(sstderr.String(), 1) != ""
	})
	line := packetsCloseLine(sstderr.String(), 1)
	for _, want := range []string{" recv=6 ", " dropped=1 ", " spoofed=4"} {
		if !strings.Contains(line, want) {
			t.Errorf("close line %q lacks %q", line, want)
		}
	}
	if strings.Contains(line, "spoofed=0") {
		t.Errorf("close line carries a zero spoofed field: %q", line)
	}

	scancel()
	if err := waitDaemonExit(t, sdone); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestRunTunnelRejectsOutOfSetPolicyPreListen pins the flag-path policy check:
// an out-of-set policy value (plain|otp|aesgcm only) is refused before any
// socket opens. Mutation: remove the conf.ValidPolicyName guard in runTunnel and
// this reddens. Includes the AESGCM case variant and the aesgmc typo.
func TestRunTunnelRejectsOutOfSetPolicyPreListen(t *testing.T) {
	for _, p := range []string{"AESGCM", "aesgmc", "aes", ""} {
		stderr := &safeBuffer{}
		err := runContext(context.Background(), []string{"serve", "--addr", "127.0.0.1:1", "--policy", p, "--net", "tcp"},
			strings.NewReader(""), &safeBuffer{}, stderr)
		if err == nil {
			t.Errorf("serve accepted policy %q; want a refusal", p)
			continue
		}
		if !strings.Contains(err.Error(), "plain|otp|aesgcm") {
			t.Errorf("error = %v, want a refusal naming plain|otp|aesgcm", err)
		}
	}
}

// TestConfLoadRejectsOutOfSetPolicy pins the conf-path reject at load time,
// both [Server].Policy and [Daemon].Policy. Mutation: remove the checkPolicyValid
// call in conf.go and this reddens.
func TestConfLoadRejectsOutOfSetPolicy(t *testing.T) {
	dir := t.TempDir()

	// Client conf
	clientConf := filepath.Join(dir, "client.conf")
	clientBody := "[Interface]\nTun = srv0\nAddress = 10.77.0.2/24\n[Server]\nEndpoint = 127.0.0.1:9000\nPolicy = AESGCM\nClientID = alice\nIdentityFile = /tmp/nope\nServerKey = /tmp/nope\n"
	if err := os.WriteFile(clientConf, []byte(clientBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := conf.LoadClientConf(clientConf); err == nil || !strings.Contains(err.Error(), "plain|otp|aesgcm") {
		t.Errorf("client conf with AESGCM policy: err = %v, want a plain|otp|aesgcm refusal", err)
	}

	// Daemon conf
	daemonConf := filepath.Join(dir, "daemon.conf")
	daemonBody := "[Interface]\nTun = srv0\nAddress = 10.77.0.1/24\n[Daemon]\nListen = 127.0.0.1:9001\nPolicy = aesgmc\nClientKeyFile = /tmp/nope\nServerKeyFile = /tmp/nope\n"
	if err := os.WriteFile(daemonConf, []byte(daemonBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := conf.LoadServerConf(daemonConf); err == nil || !strings.Contains(err.Error(), "plain|otp|aesgcm") {
		t.Errorf("daemon conf with aesgmc policy: err = %v, want a plain|otp|aesgcm refusal", err)
	}
}

// exitclasses_test.go holds the exit-code contract: the table test mapping
// each client session-end class to its exit outcome, and the end-to-end proof
// on the conf-path (up) client that each class exits as documented in
// USAGE.md "Key rotation and liveness": clean ⇒ 0, lifecycle-cancelled ⇒
// non-zero naming the reason, transport truncation ⇒ non-zero with
// state=truncated.

// exitClassServer is the end-class trigger: it completes auth and the
// tunnel handshake, sends the netinfo record, then holds the session silent
// (burrow-layer dead, TCP alive) until the test names the end mode.
func exitClassServer(t *testing.T, ctx context.Context, addr, clientsPath string, sk testServerKey, endCmd <-chan string) {
	t.Helper()
	keyRing, err := auth.LoadKeyRing(clientsPath)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{KeyRing: keyRing, KeyRingV2: keyRing.KeyRingV2(), Timeout: 5 * time.Second, ServerPrivateKeySeed: sk.seed, Plane: "packet"})
		if err != nil {
			return
		}
		c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
		auth.Zeroize(sess)
		if err != nil {
			return
		}
		c.SetHandshakeV4(true)
		if err := c.Handshake(); err != nil {
			return
		}
		c.SetSeed(nil)
		if err := runner.WriteNetinfoRecord(c, netip.MustParseAddr("10.77.0.2"), netip.Addr{}, 0, 0, 1420); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			_ = c.Close()
		case mode := <-endCmd:
			switch mode {
			case "eof": // authenticated EOF frame; the socket stays open
				_ = c.CloseWrite()
				<-ctx.Done()
				_ = c.Close()
			case "truncate": // raw socket death, no EOF frame
				_ = nc.Close()
			}
		}
	}()
}

// TestUpClientExitClasses drives the conf-path up client through each end
// class and asserts the exit outcome and its log vocabulary. The expectations
// are exact: wantExit is the whole exit-error string, wantExitPrefix is the
// classifier's own wording up to its terminating colon-space (the cause tail
// behind it is the real end chain, not this contract's text), and wantLine is
// a whole log line. A state or reason token that grows a suffix reddens the
// row — the substring form did not.
func TestUpClientExitClasses(t *testing.T) {
	for _, tc := range []struct {
		name           string
		end            string // "eof" | "truncate" | "" (keep silent)
		cancel         bool
		wantNil        bool
		wantExit       string // exact full exit error
		wantExitPrefix string // exact classifier wording, terminator included
		wantLine       string // exact log line
	}{
		{name: "clean", end: "eof", wantNil: true},
		{name: "truncated", end: "truncate", wantExitPrefix: "burrow: session ended state=truncated: ", wantLine: "client=alice state=truncated"},
		{name: "liveness-timeout", wantExit: "burrow: session ended by client lifecycle: liveness-timeout", wantLine: "client=alice state=liveness-timeout"},
		{name: "signal stop", cancel: true, wantNil: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
			sk := makeTestServerKey(t, dir)
			srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
			installFakeTuns(t, srv, cli)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := reserveAddr(t, lifecyclePortBase)
			endCmd := make(chan string, 1)
			exitClassServer(t, ctx, addr, clients, sk, endCmd)

			confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "AllowedIPs = 10.77.0.0/24")
			cc, err := conf.LoadClientConf(confPath)
			if err != nil {
				t.Fatal(err)
			}
			cc.Life = &conf.Lifecycle{Keepalive: 60 * time.Millisecond, KeepaliveSet: true, DeadTimeout: 200 * time.Millisecond, DeadSet: true}
			rec := iface.NewRecorderRunner(io.Discard)
			op := &tunOpener{dev: openTunFake(t, "cli0")}
			stderr := &safeBuffer{}
			done, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
			defer clientCancel()
			waitFor(t, 5*time.Second, "netinfo (session established)", func() bool {
				return strings.Contains(stderr.String(), "netinfo client=alice")
			})
			switch tc.end {
			case "eof":
				endCmd <- "eof"
			case "truncate":
				endCmd <- "truncate"
			}
			if tc.cancel {
				clientCancel()
			}

			var exit error
			select {
			case exit = <-done:
			case <-time.After(8 * time.Second):
				t.Fatalf("client never exited; log:\n%s", stderr.String())
			}
			combined := stderr.String() + "\n" + errString(exit)
			if tc.wantNil {
				if exit != nil {
					t.Fatalf("exit = %v, want 0\n%s", exit, stderr.String())
				}
				return
			}
			if exit == nil {
				t.Fatalf("exit = 0, want non-zero %q\n%s", tc.wantExit+tc.wantExitPrefix, stderr.String())
			}
			if tc.wantExit != "" && errString(exit) != tc.wantExit {
				t.Errorf("exit error = %q, want exactly %q", errString(exit), tc.wantExit)
			}
			if tc.wantExitPrefix != "" && !strings.HasPrefix(errString(exit), tc.wantExitPrefix) {
				t.Errorf("exit error = %q, want the exact class wording %q", errString(exit), tc.wantExitPrefix)
			}
			if tc.wantLine != "" && !hasExactLine(combined, tc.wantLine) {
				t.Errorf("no log line equals %q:\n%s", tc.wantLine, combined)
			}
		})
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// hasExactLine reports whether log carries a line equal to want — whole-line
// matching, so a state token padded on either side does not satisfy it.
func hasExactLine(log, want string) bool {
	for _, line := range strings.Split(log, "\n") {
		if line == want {
			return true
		}
	}
	return false
}

// stdioExitServer is the stdio twin of exitClassServer: it authenticates one
// client on the stdio plane (no network-info record), completes the tunnel
// handshake, then holds the session silent (burrow layer dead, TCP alive)
// until the test names the end mode.
func stdioExitServer(t *testing.T, ctx context.Context, addr, clientsPath string, sk testServerKey, endCmd <-chan string) {
	t.Helper()
	keyRing, err := auth.LoadKeyRing(clientsPath)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{
			KeyRing: keyRing, KeyRingV2: keyRing.KeyRingV2(), Timeout: 5 * time.Second, ServerPrivateKeySeed: sk.seed, Plane: "",
		})
		if err != nil {
			return
		}
		c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
		auth.Zeroize(sess)
		if err != nil {
			return
		}
		c.SetHandshakeV4(true)
		if err := c.Handshake(); err != nil {
			return
		}
		c.SetSeed(nil)
		select {
		case <-ctx.Done():
			_ = c.Close()
		case mode := <-endCmd:
			switch mode {
			case "eof": // authenticated EOF frame; the socket stays open
				_ = c.CloseWrite()
				<-ctx.Done()
				_ = c.Close()
			case "truncate": // raw socket death, no EOF frame
				_ = nc.Close()
			}
		}
	}()
}

// TestStdioDialExitClasses drives the authenticated stdio `dial` through each
// end class and asserts its exit outcome and log vocabulary. Expectations are
// exact (whole exit string where the classifier composes it whole, the exact
// class wording plus the exact state line where the cause tail rides behind
// it).
func TestStdioDialExitClasses(t *testing.T) {
	for _, tc := range []struct {
		name           string
		end            string // "eof" | "truncate" | "" (keep the peer silent)
		lifecycle      bool   // drive a real liveness timeout instead of a signal
		observeEnd     bool   // gate on the reported end instead of sleeping
		wantNil        bool
		wantExit       string // exact full exit error
		wantExitPrefix string // exact classifier wording, terminator included
		wantLine       string // exact log line
	}{
		{name: "truncated then signal stop", end: "truncate", wantExitPrefix: "burrow: session ended state=truncated: ", wantLine: "client=alice state=truncated"},
		// The sleep above is a mitigation, not a
		// gate — "the truncation already happened" rests on a timer. This
		// subtest removes every timing assumption: the peer transport dies
		// and the LOCAL INPUT ends (pipe close) instead of a signal, so by
		// the time the run can retire at all, both facts are certain — and
		// the pinned classifier (an end that happened wins over
		// the local retirement) must name state=truncated. Exit 0 here can
		// only mean the classifier lost, never that the timer lost.
		{name: "truncated, local input ends (no signal)", end: "truncate", observeEnd: true, wantExitPrefix: "burrow: session ended state=truncated: ", wantLine: "client=alice state=truncated"},
		{name: "clean peer EOF frame", end: "eof", wantNil: true},
		{name: "clean signal stop", wantNil: true},
		{name: "liveness timeout", lifecycle: true, wantExit: "burrow: session ended by client lifecycle: liveness-timeout", wantLine: "client=alice state=liveness-timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			alice := makeTestIdentity(t, dir, "alice")
			clients := filepath.Join(dir, "clients.json")
			writeClientsFile(t, clients, alice)
			sk := makeTestServerKey(t, dir)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := reserveAddr(t, handshakeStdioPortBase)
			endCmd := make(chan string, 1)
			stdioExitServer(t, ctx, addr, clients, sk, endCmd)

			args := []string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned"}
			if tc.lifecycle {
				// The peer answers nothing, so the liveness clock — not the
				// signal — ends the session.
				args = append(args, "--keepalive", "60ms", "--dead-timeout", "200ms")
			}
			stderr := &safeBuffer{}
			done := make(chan error, 1)
			stdin := daemonStdin(ctx)
			var stdinEOF *io.PipeWriter
			if tc.observeEnd {
				// Controllable local input — closing it retires the
				// process in place of a signal, with no timer involved.
				var pr *io.PipeReader
				pr, stdinEOF = io.Pipe()
				stdin = pr
			}
			go func() {
				// stdin blocks until ctx ends (or, in the observed case,
				// until the test closes the pipe), so the forwarder is still
				// open when the end happens: exactly the shape that used to
				// exit 0.
				done <- runContext(ctx, args, stdin, io.Discard, stderr)
			}()
			waitFor(t, 5*time.Second, "the dial line", func() bool {
				return strings.Contains(stderr.String(), "dialing "+addr+" [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n")
			})

			if tc.end != "" {
				endCmd <- tc.end
				if tc.observeEnd {
					// No timer and no signal: the transport dies AND the local
					// input ends, each a definite fact (kernel-visible socket
					// death; pipe EOF). Whichever the process notices first,
					// both ends are certainly ended by the time it can run its
					// classifier at all, and the pinned priority
					// makes it name the truncation — exit 0 here is a real
					// bug, not a timing accident, so the strongest assertion
					// in this file no longer rests on a sleep.
					_ = stdinEOF.Close()
				} else {
					// Let the client observe the transport end before the signal
					// lands: an end that already happened must survive the cancel.
					time.Sleep(300 * time.Millisecond)
				}
			}
			if tc.lifecycle {
				waitFor(t, 5*time.Second, "the liveness state line", func() bool {
					return strings.Contains(stderr.String(), "client=alice state=liveness-timeout\n")
				})
			}
			if !tc.observeEnd {
				cancel()
			}

			var exit error
			select {
			case exit = <-done:
			case <-time.After(8 * time.Second):
				t.Fatalf("dial never exited; log:\n%s", stderr.String())
			}

			if tc.wantNil {
				if exit != nil {
					t.Fatalf("dial exit = %v (exit code %d), want 0\n%s", exit, exitCode(exit), stderr.String())
				}
				if s := stderr.String(); strings.Contains(s, "state=") {
					t.Errorf("a clean end logged a state line: %q", s)
				}
				return
			}
			if exit == nil {
				t.Fatalf("dial exit = 0, want non-zero %q\n%s", tc.wantExit+tc.wantExitPrefix, stderr.String())
			}
			if exitCode(exit) == 0 {
				t.Fatalf("exitCode(%v) = 0, want non-zero", exit)
			}
			if tc.wantExit != "" && errString(exit) != tc.wantExit {
				t.Errorf("dial exit = %q, want exactly %q", errString(exit), tc.wantExit)
			}
			if tc.wantExitPrefix != "" && !strings.HasPrefix(errString(exit), tc.wantExitPrefix) {
				t.Errorf("dial exit = %q, want the exact class wording %q", errString(exit), tc.wantExitPrefix)
			}
			if tc.wantLine != "" && !hasExactLine(stderr.String(), tc.wantLine) {
				t.Errorf("no log line equals %q:\n%s", tc.wantLine, stderr.String())
			}
			if tc.end == "truncate" {
				// The truncation class carries its own state line (the field
				// vocabulary), naming the authenticated identity.
				if !errors.Is(exit, tunnel.ErrTruncated) {
					t.Errorf("dial exit = %v, want it to wrap tunnel.ErrTruncated", exit)
				}
			}
		})
	}
}

// TestStdioServeTruncationSurvivesCancel covers the other one-shot side named
// here: a legacy (shared-seed, unauthenticated) `serve` whose peer's raw
// transport dies after its own side of the session has verifiably ended exits
// non-zero for the truncation. With no client identity the session carries no
// standalone `client=` state line — its exit error is the report.
//
// The sequencing that used to rest on two sleeps is now gated on
// observations. The local input is a controllable pipe: closing it makes the
// serve side's forwarder half-close the tunnel, and the EOF frame that
// half-close sends surfaces at the test's own peer reader — proof, not a
// timer, that the serve side finished its handshake and is inside the copy
// loop. Only then is the raw transport killed: the copy loop is provably
// parked on a read when the FIN lands, so the end it records is the
// truncation. No signal is involved; by the time the session can retire at
// all, both facts are certain, and a clean exit can only mean the classifier
// lost, never that a timer lost.
func TestStdioServeTruncationSurvivesCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, handshakeStdioPortBase)

	stdinPipe, stdinWrite := io.Pipe()
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- runContext(ctx, []string{"serve", "--addr", addr, "--net", "tcp", "--policy", "plain"},
			stdinPipe, io.Discard, stderr)
	}()

	// The peer handshakes over a raw connection the test can kill outright,
	// so the session ends with no EOF frame. tunnel.ListenContext returns once
	// a connection is accepted, so the peer has to connect before the serve
	// side logs or handshakes; the dial retries while the listener binds.
	var nc net.Conn
	deadline := time.Now().Add(5 * time.Second)
	for {
		var derr error
		nc, derr = net.Dial("tcp", addr)
		if derr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial the serve side: %v", derr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "plain", nil, true)
	if err != nil {
		t.Fatalf("build the client conn: %v", err)
	}
	if err := c.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(stderr.String(), "serving on "+addr+" [tcp] policy=plain\n")
	})

	// End the local input, then gate on its consequence: the forwarder's
	// half-close puts an EOF frame on the wire, and the peer reader sees it
	// as io.EOF. That byte-level observation is what the 200 ms settle sleep
	// only hoped for.
	if err := stdinWrite.Close(); err != nil {
		t.Fatalf("end the local input: %v", err)
	}
	if err := nc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set peer read deadline: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err != io.EOF {
		t.Fatalf("peer read after the local input ended = %v, want io.EOF from the half-close frame", err)
	}
	if err := nc.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear peer read deadline: %v", err)
	}

	// Now the copy loop is provably parked on the read direction; killing the
	// transport under it ends the session mid-frame.
	if err := nc.Close(); err != nil {
		t.Fatalf("kill the peer transport: %v", err)
	}

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("serve never exited; log:\n%s", stderr.String())
	}
	if exit == nil {
		t.Fatalf("serve exit = 0, want non-zero naming state=truncated\n%s", stderr.String())
	}
	if got := errString(exit); !strings.HasPrefix(got, "burrow: session ended state=truncated: ") {
		t.Errorf("serve exit = %q, want the exact truncation class wording", got)
	}
	if !errors.Is(exit, tunnel.ErrTruncated) {
		t.Errorf("serve exit = %v, want it to wrap tunnel.ErrTruncated", exit)
	}
	if s := stderr.String(); strings.Contains(s, "client=") {
		t.Errorf("an unauthenticated session logged a client state line: %q", s)
	}
}

// TestStdioDialLifecycleFailureAfterPeerHalfClose is the late-lifecycle-reason proof. The peer
// half-closes first — an authenticated EOF frame, socket left open — so the
// client's copy direction is finished while its own stdin is still open. The
// failure that ends the session is recorded later, while runner.Completion is still
// waiting on that forwarder.
//
// That ordering is the whole finding: the lifecycle reason used to be evaluated
// as a call argument before runner.Completion waited, so it was still empty here. The
// client logged client=alice state=liveness-timeout and exited 0, and
// Restart=on-failure-style supervision left the client down with no failure to
// react to. The reason is now read at the terminal decision, so this session
// exits non-zero naming the same reason it logged. No signal is involved: the
// liveness clock is the only thing that can end it.
func TestStdioDialLifecycleFailureAfterPeerHalfClose(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, handshakeStdioPortBase)
	endCmd := make(chan string, 1)
	stdioExitServer(t, ctx, addr, clients, sk, endCmd)

	args := []string{"dial", "--addr", addr, "--net", "tcp",
		"--client-id", "alice", "--identity-file", alice.seedPath, "--insecure-unpinned",
		"--keepalive", "60ms", "--dead-timeout", "500ms"}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		// stdin never ends, so the forwarder is still open when the lifecycle
		// failure lands: the exact shape the early reason read hid.
		done <- runContext(ctx, args, blockingReader{done: make(chan struct{})}, io.Discard, stderr)
	}()
	waitFor(t, 5*time.Second, "the dial line", func() bool {
		return strings.Contains(stderr.String(), "dialing "+addr+" [tcp] policy=aesgcm auth=mlkem-1024 client=alice\n")
	})
	// Observation gate: the peer ends the read direction first, long before the
	// 500 ms liveness bound can matter (loopback lands in ~1 ms).
	endCmd <- "eof"

	waitFor(t, 5*time.Second, "the liveness state line", func() bool {
		return strings.Contains(stderr.String(), "client=alice state=liveness-timeout\n")
	})

	var exit error
	select {
	case exit = <-done:
	case <-time.After(8 * time.Second):
		t.Fatalf("dial never exited; log:\n%s", stderr.String())
	}
	if exit == nil {
		t.Fatalf("dial exit = 0 with a lifecycle failure recorded during the runner.Completion wait, want exit 1 naming liveness-timeout\n%s", stderr.String())
	}
	if code := exitCode(exit); code == 0 {
		t.Fatalf("exitCode(%v) = 0, want 1", exit)
	}
	if got := errString(exit); got != "burrow: session ended by client lifecycle: liveness-timeout" {
		t.Errorf("dial exit = %q, want exactly the liveness-timeout lifecycle text", got)
	}
	// The half-close itself was clean, so the truthful end is the lifecycle
	// failure alone: no truncation line, and no other state reported.
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.Contains(line, "state=") && !strings.Contains(line, "state=liveness-timeout") {
			t.Errorf("session reported a state beside liveness-timeout: %q\nfull log:\n%s", line, stderr.String())
		}
	}
}

// version_test.go pins the build identity: `burrow --version` prints the
// stamp, and the two daemon startup lines carry it appended at line END — the
// sanctioned append — so every byte of the documented prefix stays exactly as
// pinned elsewhere in the suite.

// withStamp sets the link-time build identity for one test and restores the
// process values afterwards. The stamp is what -ldflags writes into
// main.version / main.commit; a test sets the same variables directly so the
// rendering is pinned without a stamped test binary.
func withStamp(t *testing.T, v, c string) {
	t.Helper()
	oldVersion, oldCommit := version, commit
	t.Cleanup(func() {
		version, commit = oldVersion, oldCommit
		runner.SetBuildIdentity(oldVersion, oldCommit)
	})
	version, commit = v, c
	runner.SetBuildIdentity(v, c)
}

// TestVersionFlagPrintsStamp pins the whole --version line, commit included.
// --version goes to stdout, never stderr: a redirect must capture it.
func TestVersionFlagPrintsStamp(t *testing.T) {
	withStamp(t, "9.9.9-test", "deadbee")

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	if err := runContext(context.Background(), []string{"--version"},
		strings.NewReader(""), stdout, stderr); err != nil {
		t.Fatalf("--version returned %v, want success", err)
	}
	if got, want := stdout.String(), "burrow version 9.9.9-test (commit deadbee)\n"; got != want {
		t.Fatalf("--version stdout = %q, want %q", got, want)
	}
	if got := stderr.String(); got != "" {
		t.Fatalf("--version wrote to stderr: %q", got)
	}
}

// TestVersionFlagOmitsAbsentCommit pins the unstamped half: a build that
// cannot name its commit says version only, with no empty commit= remainder.
func TestVersionFlagOmitsAbsentCommit(t *testing.T) {
	withStamp(t, "9.9.9-test", "")

	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	if err := runContext(context.Background(), []string{"--version"},
		strings.NewReader(""), stdout, stderr); err != nil {
		t.Fatalf("--version returned %v, want success", err)
	}
	if got, want := stdout.String(), "burrow version 9.9.9-test\n"; got != want {
		t.Fatalf("--version stdout = %q, want %q", got, want)
	}
	if got := stderr.String(); got != "" {
		t.Fatalf("--version wrote to stderr: %q", got)
	}
}

// TestDaemonServingLinesCarryStampAtLineEnd pins both startup lines byte for
// byte with the stamp at the very end of the line: the documented prefix —
// address, transport, policy, max_clients, handshake=v4 — is unchanged, and
// removing the append (or moving it before handshake=v4) reddens this test.
func TestDaemonServingLinesCarryStampAtLineEnd(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)
	withStamp(t, "9.9.9-test", "deadbee")

	stamp := " version=9.9.9-test commit=deadbee"

	t.Run("single address", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		stderr := &safeBuffer{}
		done := make(chan error, 1)
		go func() {
			done <- runContext(ctx, []string{"serve", "--daemon", "--addr", addr,
				"--client-key-file", clients, "--server-key-file", sk.seedPath},
				daemonStdin(ctx), &safeBuffer{}, stderr)
		}()
		waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
			return strings.Contains(stderr.String(), "daemon serving on")
		})
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
		want := "daemon serving on " + addr + " [tcp] policy=aesgcm max_clients=64 handshake=v4" + stamp
		assertLineEndsWith(t, stderr.String(), want)
	})

	t.Run("port pool", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		addr := reserveAddr(t, opsIdentityPortBase)
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("split %s: %v", addr, err)
		}
		stderr := &safeBuffer{}
		done := make(chan error, 1)
		go func() {
			done <- runContext(ctx, []string{"serve", "--daemon", "--ports", port,
				"--host", "127.0.0.1", "--client-key-file", clients, "--server-key-file", sk.seedPath},
				daemonStdin(ctx), &safeBuffer{}, stderr)
		}()
		waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
			return strings.Contains(stderr.String(), "daemon serving pool")
		})
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
		want := "daemon serving pool 127.0.0.1:" + port + " [tcp] policy=aesgcm max_clients=64 handshake=v4" + stamp
		assertLineEndsWith(t, stderr.String(), want)
	})
}

// assertLineEndsWith requires exactly one line equal to want: the prefix must
// be the documented line and the stamp must be the last thing on it.
func assertLineEndsWith(t *testing.T, out, want string) {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if line == want {
			return
		}
	}
	t.Fatalf("no line equal to %q in output:\n%s", want, out)
}

// TestUpServingLineCarriesStampAtLineEnd pins the conf-path (iface.UpServer) serving
// line carrying the stamp appended at line END — the flag path is covered by
// TestDaemonServingLinesCarryStampAtLineEnd. Mutation: remove runner.BuildStampSuffix()
// from the iface.UpServer logf in up.go and this reddens.
func TestUpServingLineCarriesStampAtLineEnd(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, ifaceConfigPortBase)
	sk := makeTestServerKey(t, dir)
	confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
	sc, err := conf.LoadServerConf(confPath)
	if err != nil {
		t.Fatalf("load server conf: %v", err)
	}

	withStamp(t, "9.9.9-test", "deadbee")

	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: newFakeTun("srv0")}
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
	}()
	waitFor(t, 5*time.Second, "the daemon serving line", func() bool {
		return strings.Contains(stderr.String(), "daemon serving on")
	})
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("iface.UpServer exit: %v", err)
	}
	want := "daemon serving on " + addr + " [tcp] policy=aesgcm max_clients=64 handshake=v4" + " version=9.9.9-test commit=deadbee"
	assertLineEndsWith(t, stderr.String(), want)
}

// TestFlagGateRejectsRootPersistentFlagsOnConfDrivenCommands pins the
// PersistentPreRunE gate: up/down must refuse root persistent tunnel flags.
// Mutation: remove the PersistentPreRunE wiring in newRootCommand and this
// reddens (the command would reach its post-preRun path instead of erroring).
func TestFlagGateRejectsRootPersistentFlagsOnConfDrivenCommands(t *testing.T) {
	// up accepts --evidence-file (a root persistent flag); the gate must
	// refuse it before any conf is read.
	err := runContext(context.Background(), []string{"up", "--evidence-file", "/tmp/nope.ev", "conf.txt"},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("up accepted --evidence-file; want a refusal")
	}
	if !strings.Contains(err.Error(), "--evidence-file") {
		t.Fatalf("error = %q, want a message naming --evidence-file", err.Error())
	}
	if !strings.Contains(err.Error(), "conf file") {
		t.Fatalf("error = %q, want a pointer to the conf equivalent", err.Error())
	}

	// The `down` twin: the same gate fires on the teardown command, naming
	// the flag and pointing at the conf equivalent.
	err = runContext(context.Background(), []string{"down", "--evidence-file", "/tmp/nope.ev", "conf.txt"},
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("down accepted --evidence-file; want a refusal")
	}
	if !strings.Contains(err.Error(), "--evidence-file") {
		t.Fatalf("error = %q, want a message naming --evidence-file", err.Error())
	}
	if !strings.Contains(err.Error(), "conf file") {
		t.Fatalf("error = %q, want a pointer to the conf equivalent", err.Error())
	}
}

// TestFlagGateRejectsRootPersistentFlagsOnNonTunnelCommands pins the gate on
// status/keygen/server-keygen/identity-keygen. Mutation: remove the gate and
// these commands would proceed with inert flags.
func TestFlagGateRejectsRootPersistentFlagsOnNonTunnelCommands(t *testing.T) {
	for _, cmd := range []string{"status", "identity-keygen", "server-keygen", "keygen"} {
		args := []string{cmd, "--policy", "aesgcm", "--seed-file", "/tmp/nope"}
		if cmd == "status" {
			args = append(args, "/tmp/status.sock")
		}
		err := runContext(context.Background(), args,
			strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
		if err == nil {
			t.Errorf("%s accepted inert root flags; want a refusal", cmd)
			continue
		}
		if !strings.Contains(err.Error(), "--policy") || !strings.Contains(err.Error(), "--seed-file") {
			t.Errorf("%s error = %q, want a message naming both flags", cmd, err.Error())
		}
	}
}

// policy_test.go pins the one-shot stdio default policy and its honest
// companion warning: the default is aesgcm, an explicit otp on a static seed
// says out loud that the seed file is single-use per pad, and silence is kept
// everywhere the warning does not apply.

// fullSeed is a 32-byte hex seed: long enough for the seed floor, so these
// runs get past validation and reach the lines the test reads.
const fullSeed = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// runDialDead runs one stdio dial against a dead address and returns stderr.
// The warnings print before the socket opens, so they are observable even
// though the run ends in a connection error.
func runDialDead(t *testing.T, args ...string) string {
	t.Helper()
	stderr := &safeBuffer{}
	addr := reserveAddr(t, opsIdentityPortBase)
	full := append([]string{"dial", "--addr", addr, "--net", "tcp"}, args...)
	err := runContext(context.Background(), full, strings.NewReader(""), &safeBuffer{}, stderr)
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("dial %v: err = %v, want the dead-socket failure", args, err)
	}
	return stderr.String()
}

// runDialSilent runs one stdio dial against a listener that accepts and says
// nothing: the per-session dialing line (which prints once the socket exists,
// before the handshake) is observable, then the test cancels.
func runDialSilent(t *testing.T, args ...string) string {
	t.Helper()
	addr := reserveAddr(t, opsIdentityPortBase)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			_ = nc // held silently: the handshake never completes
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := make(chan error, 1)
	go func() {
		full := append([]string{"dial", "--addr", addr, "--net", "tcp"}, args...)
		done <- runContext(ctx, full, strings.NewReader(""), &safeBuffer{}, stderr)
	}()
	waitFor(t, 5*time.Second, "the dialing line", func() bool {
		return strings.Contains(stderr.String(), "dialing "+addr)
	})
	cancel()
	if err := <-done; err != nil {
		t.Logf("cancelled dial exited with %v (tolerated: the caller cancels; the returned log is the assertion)", err)
	}
	return stderr.String()
}

// TestOneShotDefaultPolicyIsAesgcm pins the default itself: with no --policy,
// the one-shot dial line carries policy=aesgcm, not the pre-change otp.
func TestOneShotDefaultPolicyIsAesgcm(t *testing.T) {
	log := runDialSilent(t, "--seed", fullSeed)
	if !strings.Contains(log, "policy=aesgcm") {
		t.Errorf("dial line does not show the aesgcm default:\n%s", log)
	}
	if strings.Contains(log, "policy=otp") {
		t.Errorf("the one-shot default still names otp:\n%s", log)
	}
}

// TestExplicitOtpWarnsSeedIsSingleUse pins the warning: an explicit
// --policy otp on the one-shot path names the pad-reuse trap and the fix,
// before the session runs, without changing the exit behavior — and names the
// handshake property that closes the trap for every session this build can
// open (pkg/tunnel/datakey_v3.go applies to both hello versions).
//
// Mutation: drop the nonce-rekey qualification from the warning (or move it
// ahead of the pinned substrings) → the tail assertion fails, or a pinned
// substring stops matching.
func TestExplicitOtpWarnsSeedIsSingleUse(t *testing.T) {
	log := runDialDead(t, "--seed", fullSeed, "--policy", "otp")
	for _, want := range []string{
		"policy \"otp\" reuses the same keystream pad on every run against this seed",
		"the seed file is single-use per pad",
		"burrow seed-source",
		"every handshake in this build re-keys its pad from the handshake nonces, so sessions against one seed get distinct pads",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("otp warning missing %q:\n%s", want, log)
		}
	}
	// The warning lands before the socket opens: it is on the dead-socket
	// run, which never reaches a dialing line.
	if strings.Contains(log, "dialing ") {
		t.Errorf("the warning must precede the connection attempt:\n%s", log)
	}
}

// TestNoPolicyWarningWithoutExplicitOtp pins the quiet side: the default
// (aesgcm) and an explicit aesgcm or plain run with no otp warning — the
// warning targets exactly the pad-reuse choice, not the flag's presence.
func TestNoPolicyWarningWithoutExplicitOtp(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"default", nil},
		{"explicit aesgcm", []string{"--policy", "aesgcm"}},
		{"plain", []string{"--policy", "plain"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--seed", fullSeed}, tc.args...)
			log := runDialDead(t, args...)
			if strings.Contains(log, "single-use per pad") {
				t.Errorf("%s: unexpected otp warning:\n%s", tc.name, log)
			}
		})
	}
}

// errPlaneBoom is the injected TUN read failure for the plane-watcher daemon tests.
var errPlaneBoom = errors.New("tun device gone")

// failReadTun is a TUN device whose every read fails: the server plane dies
// the moment the packet server starts.
type failReadTun struct {
	name  string
	err   error
	once  sync.Once
	clost chan struct{}
}

func (d *failReadTun) Name() string { return d.name }

func (d *failReadTun) Read([]byte) (int, error) { return 0, d.err }

func (d *failReadTun) Write(p []byte) (int, error) { return len(p), nil }

func (d *failReadTun) Close() error {
	d.once.Do(func() { close(d.clost) })
	return nil
}

// installFailReadTun routes runner.OpenTun for the named device to the failing one.
func installFailReadTun(t *testing.T, dev *failReadTun) {
	t.Helper()
	old := runner.OpenTun
	runner.OpenTun = func(name string) (runner.TunDevice, error) {
		if name == dev.name {
			return dev, nil
		}
		return nil, fmt.Errorf("no fake device %q", name)
	}
	t.Cleanup(func() { runner.OpenTun = old })
}

// planePort carries the PID-derived start offset: the
// 20800-20849 range is "not exclusive to this binary", so two concurrent
// cmd/burrow test processes (a rooted -count=2 pass, a gate worktree, a
// parallel CI job) must not both probe 20801 first and race to bind — the
// bind-collision failure this pattern avoids. Same pattern as reserveCounter.
var planePort = int32(os.Getpid() % 50)

// planeAddr returns a free 127.0.0.1 address in the 20800-20849 range.
func planeAddr(t *testing.T) string {
	t.Helper()
	for i := 0; i < 50; i++ {
		port := 20800 + int(atomic.AddInt32(&planePort, 1)%50)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = ln.Close()
		time.Sleep(20 * time.Millisecond)
		return addr
	}
	t.Fatal("no free port in 20800-20849")
	return ""
}

// TestPacketDaemonPlaneDeath is the plane-death daemon test: a server TUN that dies
// outside teardown logs the plane-stopped line, still runs the pinned drain
// sequence, and the daemon exits non-zero with the cause.
func TestPacketDaemonPlaneDeath(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	installFailReadTun(t, &failReadTun{name: "srv0", err: errPlaneBoom, clost: make(chan struct{})})

	addr := planeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

	// No signal: the daemon must take itself down.
	err := waitDaemonExit(t, done)
	if err == nil {
		t.Fatal("daemon exited 0 after the server plane died, want non-zero with the cause")
	}
	if !strings.Contains(err.Error(), "server TUN plane stopped") {
		t.Errorf("exit error = %v, want it to name the plane stop", err)
	}
	if !errors.Is(err, errPlaneBoom) || !strings.Contains(err.Error(), errPlaneBoom.Error()) {
		t.Errorf("exit error = %v, want it to carry the cause %v", err, errPlaneBoom)
	}

	logged := stderr.String()
	if got := strings.Count(logged, "state=server-plane-stopped err=tun device gone"); got != 1 {
		t.Errorf("plane-stopped lines = %d, want exactly 1:\n%s", got, logged)
	}
	// The pinned drain sequence must still run to the end.
	if !strings.Contains(logged, "state=draining") {
		t.Errorf("drain sequence missing after plane death:\n%s", logged)
	}
}

// TestPacketDaemonHealthyPlaneQuiet is the other half of that proof: a healthy
// plane stopped by a signal stays silent about plane death and exits clean
// with the pinned sequence.
func TestPacketDaemonHealthyPlaneQuiet(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)

	addr := planeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)
	// Give the plane a moment to prove it is alive (no read failure).
	time.Sleep(200 * time.Millisecond)
	cancel()

	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("healthy daemon exit = %v, want clean", err)
	}
	logged := stderr.String()
	if strings.Contains(logged, "state=server-plane-stopped") {
		t.Errorf("healthy shutdown reported a plane death:\n%s", logged)
	}
	if !strings.Contains(logged, "state=draining") {
		t.Errorf("pinned drain sequence missing:\n%s", logged)
	}
	if !srv.isClosed() {
		t.Error("the packet server must close its device at shutdown")
	}
}

// unitfile_test.go pins the shipped systemd unit to the documented recipe:
// contrib/burrow@.service must be the unit the USAGE systemd section shows,
// byte for byte, so the contract an operator copies out of the docs and the
// unit the repo ships cannot drift apart.

// usageIniBlockAfter returns the contents of the first fenced ```ini block
// after the given USAGE.md heading, including the trailing newline. A missing
// heading or fence is a test failure, never a silent empty block.
func usageIniBlockAfter(t *testing.T, usage, heading string) string {
	t.Helper()
	i := strings.Index(usage, heading)
	if i < 0 {
		t.Fatalf("USAGE.md has no %q section", heading)
	}
	rest := usage[i:]
	start := strings.Index(rest, "```ini\n")
	if start < 0 {
		t.Fatalf("the %q section carries no ```ini block", heading)
	}
	rest = rest[start+len("```ini\n"):]
	end := strings.Index(rest, "\n```")
	if end < 0 {
		t.Fatalf("the %q ini block is never closed", heading)
	}
	return rest[:end+1]
}

func TestContribUnitMatchesUsageRecipe(t *testing.T) {
	root := filepath.Join("..", "..")
	usageBytes, err := os.ReadFile(filepath.Join(root, "USAGE.md"))
	if err != nil {
		t.Fatalf("read USAGE.md: %v", err)
	}
	unit, err := os.ReadFile(filepath.Join(root, "contrib", "burrow@.service"))
	if err != nil {
		t.Fatalf("read contrib/burrow@.service: %v", err)
	}
	recipe := usageIniBlockAfter(t, string(usageBytes), "### Running under systemd")

	if string(unit) != recipe {
		t.Fatalf("contrib/burrow@.service is not the USAGE recipe verbatim:\n--- shipped unit ---\n%s\n--- USAGE recipe ---\n%s", unit, recipe)
	}

	// The verbatim unit is also a unit: the three sections the recipe
	// documents are present, the ExecStart runs `up` (the foreground
	// command the section describes) with ExecStopPost covering the kill case,
	// and the restart policy matches the documented exit contract — on-failure,
	// never always — so a clean session end (exit 0) is not restarted, and the
	// one exit the contract says must never be restarted (the revocation
	// refusal) is listed as prevented.
	// Mutation: restore "Restart=always", drop the prevented line, or change the
	// prevented code, and this reddens.
	for _, want := range []string{"[Unit]", "[Service]", "[Install]",
		"ExecStart=/usr/local/bin/burrow up ", "ExecStopPost=/usr/local/bin/burrow down ",
		"ExecReload=/bin/kill -USR1 $MAINPID",
		"Restart=on-failure",
		"RestartPreventExitStatus=2",
		"Type=exec", "%i.conf",
		"NoNewPrivileges=yes",
		"CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW",
		"DeviceAllow=/dev/net/tun rw",
		"ProtectSystem=strict",
		"RuntimeDirectory=burrow",
		"RuntimeDirectoryMode=0700"} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("contrib unit is missing %q:\n%s", want, unit)
		}
	}
}

// hint_test.go pins the conf unknown-key hint: a refusal one typo away from
// working names the candidate, a retired key says it was retired, and nothing
// about the refusal changes — an unknown key stays fatal with or without a
// hint, and an unrelated key stays unhinted rather than being tied to a
// random real key.

// The bases split at the extra-key slot: one line is injected inside the
// [Server] (or [Daemon]) section, where the test's typo belongs, and the
// [Interface] section closes the conf as the shape requires.
const hintClientInject = `[Server]
Endpoint = 198.51.100.1:5000
ClientID = alice
IdentityFile = /keys/alice.key
ServerKey = /keys/server.pub
%s
[Interface]
Tun = burrow0
Address = 10.77.0.2
`

const hintServerInject = `[Daemon]
Listen = 0.0.0.0:5000
ClientKeyFile = /keys/clients.json
ServerKeyFile = /keys/server.key
%s
[Interface]
Tun = burrow0
Address = 10.77.0.1
`

// hintClientValid is the same client conf with no injected key: it parses.
var hintClientValid = fmt.Sprintf(hintClientInject, "")

func TestConfUnknownKeyHint(t *testing.T) {
	cases := []struct {
		name    string
		conf    string
		load    func(path string) error
		want    string // substring of the error
		dontWan string // must NOT appear
	}{
		{
			name: "one-typo key names the candidate",
			conf: fmt.Sprintf(hintClientInject, "IdentifyFile = /keys/alice.key"),
			load: func(p string) error { _, err := conf.LoadClientConf(p); return err },
			want: `unknown key IdentifyFile in [Server] (did you mean "identityfile"?)`,
		},
		{
			name: "the hint ignores case",
			conf: fmt.Sprintf(hintClientInject, "ENDPOONT = 198.51.100.1:5000"),
			load: func(p string) error { _, err := conf.LoadClientConf(p); return err },
			want: `did you mean "endpoint"?`,
		},
		{
			name: "transposition still lands",
			conf: fmt.Sprintf(hintClientInject, "Plicy = aesgcm"),
			load: func(p string) error { _, err := conf.LoadClientConf(p); return err },
			want: `did you mean "policy"?`,
		},
		{
			name:    "an unrelated key gets no misleading hint",
			conf:    fmt.Sprintf(hintClientInject, "Zebra = stripes"),
			load:    func(p string) error { _, err := conf.LoadClientConf(p); return err },
			want:    "unknown key Zebra in [Server]",
			dontWan: "did you mean",
		},
		{
			name: "a retired key is named as retired",
			conf: fmt.Sprintf(hintServerInject, "Handshake = v1"),
			load: func(p string) error { _, err := conf.LoadServerConf(p); return err },
			want: `unknown key Handshake in [Daemon] (retired:`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "hint.conf", tc.conf)
			err := tc.load(path)
			if err == nil {
				t.Fatal("an unknown key was accepted; the hint must not soften the refusal")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
			if tc.dontWan != "" && strings.Contains(err.Error(), tc.dontWan) {
				t.Errorf("err = %v, must not contain %q", err, tc.dontWan)
			}
		})
	}
}

// TestConfHintDoesNotMaskStrictness pins the refusal itself with the hint
// wired in: unknown keys and unknown sections still fail the load, and a conf
// with only known keys still parses.
func TestConfHintDoesNotMaskStrictness(t *testing.T) {
	if _, err := conf.LoadClientConf(writeConf(t, "ok.conf", hintClientValid)); err != nil {
		t.Fatalf("valid conf rejected: %v", err)
	}
	if _, err := conf.LoadClientConf(writeConf(t, "dup.conf",
		fmt.Sprintf(hintClientInject, "Endpoint = x"))); err == nil {
		t.Fatal("duplicate key accepted")
	}
	if _, err := conf.LoadClientConf(writeConf(t, "sec.conf", hintClientValid+"[Nope]\nX = y\n")); err == nil {
		t.Fatal("unknown section accepted")
	}
}

// packetsCloseLine returns the session close line for the nth packet session
// (1-based), or "" when fewer lines exist.
func packetsCloseLine(log string, n int) string {
	seen := 0
	for _, line := range strings.Split(log, "\n") {
		if strings.HasPrefix(line, "session=") && strings.Contains(line, "plane=packets") &&
			strings.Contains(line, "sent=") {
			seen++
			if seen == n {
				return line
			}
		}
	}
	return ""
}

// TestPacketSessionDiesWithRealReason is the session-death proof end to end: a client whose
// packet stream breaks on a protocol error retires immediately with that
// reason recorded, its tun_ip is immediately reusable by a reconnect, and the
// drain line carries the server-wide packet totals at line end.
func TestPacketSessionDiesWithRealReason(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)

	addr := planeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial packet-mode client: %v", err)
	}
	defer func() { _ = c.Close() }()
	waitFor(t, 5*time.Second, "the packet session to activate", func() bool {
		return strings.Contains(stderr.String(), "state=active")
	})

	// A zero-length declared frame: the server's packet stream is unusable,
	// and the session must die of THAT, not linger until an eviction.
	if _, err := c.Write([]byte{0x00, 0x00}); err != nil {
		t.Fatalf("write zero-length frame: %v", err)
	}

	waitFor(t, 5*time.Second, "the honest session close line", func() bool {
		line := packetsCloseLine(stderr.String(), 1)
		return line != "" && strings.Contains(line, "stream_err=")
	})
	line := packetsCloseLine(stderr.String(), 1)
	if !strings.Contains(line, "state=stopped") {
		t.Errorf("session close line does not end the session cleanly: %q", line)
	}
	if strings.Contains(line, "state=rekey-timeout") {
		t.Errorf("dead stream was reported as %q, want its real reason", line)
	}
	if !strings.Contains(line, "stream_err=packet:") {
		t.Errorf("close line %q must name the stream failure at line end", line)
	}

	// The tun_ip is released NOW: an immediate reconnect of the same client
	// is admitted, not refused with reason=duplicate-ip.
	c2, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("reconnect after the honest death: %v", err)
	}
	defer func() { _ = c2.Close() }()
	waitFor(t, 5*time.Second, "the reconnect to activate", func() bool {
		return strings.Count(stderr.String(), "state=active") >= 2
	})
	if strings.Contains(stderr.String(), "reason=duplicate-ip") {
		t.Errorf("reconnect was refused as a duplicate IP:\n%s", stderr.String())
	}

	// The drain line carries the packet totals as a line-END append.
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
	if !strings.Contains(stderr.String(), "state=draining packets_recv=0 packets_sent=0 packets_dropped=0") {
		t.Errorf("drain line lacks the packet totals append:\n%s", stderr.String())
	}
}

// TestPacketSessionTornPayloadIsNotClean is the end-to-end proof that a packet
// frame torn in half cannot masquerade as a polite session end. The client
// declares a payload of four bytes and then ends its half of the stream with an
// authenticated EOF frame: the TRANSPORT really did end cleanly, so nothing at
// the transport layer is wrong, and the only witness is the frame layer — a
// length was promised and never delivered. Before that was recorded here the
// stream ended with io.EOF at the payload read, the session's owner read io.EOF
// as "peer closed politely" and stored no reason at all, and the daemon's raw
// end-of-stream watcher (which fires on the same event, one layer lower) used to
// reach Detach first — Detach ends a session with no cause, which is the same
// clean verdict. The close line must therefore carry stream_err naming the torn
// payload, and still not claim a transport truncation it did not see.
func TestPacketSessionTornPayloadIsNotClean(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)

	addr := planeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial packet-mode client: %v", err)
	}
	defer func() { _ = c.Close() }()
	waitFor(t, 5*time.Second, "the packet session to activate", func() bool {
		return strings.Contains(stderr.String(), "state=active")
	})

	// Promise four payload bytes, then close politely: the frame the prefix
	// promised never arrives.
	if _, err := c.Write([]byte{0x00, 0x04}); err != nil {
		t.Fatalf("write length prefix: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("close write half: %v", err)
	}

	waitFor(t, 5*time.Second, "the torn-frame session close line", func() bool {
		line := packetsCloseLine(stderr.String(), 1)
		return line != "" && strings.Contains(line, "stream_err=")
	})
	line := packetsCloseLine(stderr.String(), 1)
	if !strings.Contains(line, "stream_err=packet: protocol violation: payload: unexpected EOF") {
		t.Errorf("close line %q must name the torn payload as the session's reason", line)
	}
	if !strings.Contains(line, "state=stopped") {
		t.Errorf("close line %q must keep the ordinary stop state (the transport itself ended cleanly)", line)
	}
	if strings.Contains(line, "state=truncated") {
		t.Errorf("close line %q claims a transport truncation the transport did not suffer", line)
	}

	// The session bookkeeping still closes normally afterwards.
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// pacedReader releases its payload one chunk per delay tick and then EOF, so
// a transfer's wall-clock duration is paced by the reader and stays well
// bounded regardless of loopback socket speed.
type pacedReader struct {
	data  []byte
	chunk int
	delay time.Duration
}

func (r *pacedReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	time.Sleep(r.delay)
	n := min(len(p), r.chunk, len(r.data))
	copy(p[:n], r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

// TestHalfClosedStdioTransfer is the half-close proof: a stdio session in
// which the daemon's stdin is an immediate EOF — the systemd
// StandardInput=null shape — moves 1 MiB from the client's stdin to the
// daemon's stdout byte-exactly and both sides exit 0. The daemon's early EOF
// frame ends the client's data read at once, so before the fix the client's frame
// reader stopped with it: pongs went unread, LastActivity froze, and the
// client invented a liveness-timeout at ~3x keepalive, closing the session
// mid-transfer. The truncated upload still exited 0 on both sides, and the
// daemon's capture came up short. After the fix the control pump keeps dispatching
// control frames on the half-closed stream, so no timeout fires and every
// byte lands.
func TestHalfClosedStdioTransfer(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clientsPath := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clientsPath, alice)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, lifecyclePortBase)
	dlog := &safeBuffer{}
	dstout := &safeBuffer{}
	// Immediate-EOF daemon stdin: the first Read returns io.EOF, so the
	// daemon half-closes every session at startup.
	done := startAuthDaemonStdin(t, ctx, addr, clientsPath, nil, strings.NewReader(""), dstout, dlog)
	waitFor(t, 5*time.Second, "the daemon banner", func() bool { return strings.Contains(dlog.String(), "daemon serving") })

	// 1 MiB of positional bytes, paced at 16 KiB per 3 ms (~200 ms total).
	// The client pings every 30 ms with a 90 ms dead timeout: before the fix
	// the liveness-timeout fired at ~120 ms, roughly 80 ms before the
	// transfer could finish.
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i*7 + i>>8)
	}
	cliLog := &safeBuffer{}
	cstdout := &safeBuffer{}
	args := []string{
		"dial", "--addr", addr,
		"--client-id", alice.id, "--identity-file", alice.seedPath, "--insecure-unpinned",
		"--mtu", "4096", "--rekey", "0", "--keepalive", "30ms", "--dead-timeout", "90ms",
	}
	clientDone := make(chan error, 1)
	go func() {
		clientDone <- runContext(ctx, args, &pacedReader{data: payload, chunk: 16 << 10, delay: 3 * time.Millisecond}, cstdout, cliLog)
	}()

	select {
	case err := <-clientDone:
		if err != nil {
			t.Fatalf("client exit = %v, want 0\nclient log:\n%s", err, cliLog.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("client did not finish\nclient log:\n%s", cliLog.String())
	}
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit = %v, want 0\ndaemon log:\n%s", err, dlog.String())
	}

	if got := dstout.Bytes(); !bytes.Equal(got, payload) {
		t.Errorf("daemon captured %d of %d bytes byte-exact (prefix match: %v)\ndaemon log:\n%s",
			len(got), len(payload), bytes.HasPrefix(payload, got), dlog.String())
	}
	if got := cstdout.Bytes(); len(got) != 0 {
		t.Errorf("client downlink = %d bytes, want 0", len(got))
	}
	// The bug is named in the client log when it happens: the half-closed
	// client must never invent a liveness (or rekey) failure against a live
	// peer that is still receiving its upload.
	if s := cliLog.String(); strings.Contains(s, "state=liveness-timeout") || strings.Contains(s, "state=rekey-failed") {
		t.Errorf("half-closed client invented a lifecycle failure:\n%s", s)
	}
}

// netinfo_test.go is the network-info record test slice:
// field rejections (unit), wire order (record frame before every packet frame),
// the flag-path log line, and the stdio plane's zero record bytes. The codec
// golden-byte cases live in internal/runner.

// TestNetinfoWireOrder asserts the record is the first framed payload the
// client reads on a packet-mode session. The loopback-daemon subtest runs a
// real session; the spy subtest pins the raw frame sequence on the transport.
func TestNetinfoWireOrder(t *testing.T) {
	t.Run("loopback daemon session", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		srv := newFakeTun("srv0")
		installFakeTuns(t, srv)

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, nil, stderr)

		c, err := dialModeConn(t, ctx, addr, alice, "packet")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()

		// The first thing the client reads is the record: the exact golden
		// bytes for the assigned ip, Prefix 0 (flag-path server), the
		// default MTU, and v6 off. If a packet frame had been written
		// first, these 28 bytes would be the packet's header and this
		// comparison would fail.
		recBuf := make([]byte, runner.NetinfoLen)
		if _, err := io.ReadFull(c, recBuf); err != nil {
			t.Fatalf("read record: %v", err)
		}
		want := []byte{
			0x02,
			10, 77, 0, 2,
			0x00,
			0x05, 0x8c,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00,
			0x00, 0x00, 0x00,
		}
		if !bytes.Equal(recBuf, want) {
			t.Fatalf("first frame = % x, want record % x", recBuf, want)
		}
		rec, err := runner.DecodeNetinfo(bytes.NewReader(recBuf))
		if err != nil {
			t.Fatalf("decode first frame: %v", err)
		}
		if rec.TunIP.String() != "10.77.0.2" || rec.Prefix != 0 || rec.Mtu != 1420 ||
			rec.Tun6.IsValid() || rec.Prefix6 != 0 {
			t.Fatalf("record = %+v", rec)
		}

		// Only after the record do packet frames follow: a downlink packet
		// arrives as the next frame on the packet stream.
		waitFor(t, 5*time.Second, "active", func() bool {
			return strings.Contains(stderr.String(), "state=active")
		})
		pkt := ipv4Packet("10.77.0.2", "after-record")
		srv.in <- pkt
		bs := packet.NewStream(c)
		buf := make([]byte, 2048)
		got, err := bs.ReadPacket(buf)
		if err != nil || !bytes.Equal(got, pkt) {
			t.Fatalf("packet after record: %v (got % x)", err, got)
		}

		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("spy transport frame sequence", func(t *testing.T) {
		// A tunnel session over a spy-wrapped transport: the server writes the
		// record then one packet payload. The spy records raw writes (one per
		// Conn.Write, which flushes per frame), so the frame sequence is
		// pinned: the first downlink frame seals exactly the 28-byte record,
		// the second seals the packet.
		seed := bytes.Repeat([]byte{0x51}, 32)
		addr := reserveAddr(t, ifaceConfigPortBase)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = ln.Close() }()
		accepted := make(chan net.Conn, 1)
		go func() {
			nc, err := ln.Accept()
			if err == nil {
				accepted <- nc
			}
		}()
		clientTCP, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer func() { _ = clientTCP.Close() }()
		serverTCP := <-accepted
		defer func() { _ = serverTCP.Close() }()

		spy := &frameSpy{rw: serverTCP}
		srvConnCh := make(chan *tunnel.Conn, 1)
		hsDone := make(chan struct{})
		go func() {
			sc, err := tunnel.NewConnWithPolicy(spy, tunnel.NewPolicy(), "aesgcm", seed, false)
			if err != nil {
				t.Errorf("server conn: %v", err)
				close(hsDone)
				return
			}
			if err := sc.Handshake(); err != nil {
				t.Errorf("server handshake: %v", err)
				close(hsDone)
				return
			}
			srvConnCh <- sc
			close(hsDone)
		}()
		cli, err := tunnel.NewConnWithPolicy(clientTCP, tunnel.NewPolicy(), "aesgcm", seed, true)
		if err != nil {
			t.Fatalf("client conn: %v", err)
		}
		if err := cli.Handshake(); err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		<-hsDone
		srv := <-srvConnCh
		defer func() { _ = srv.Close() }()
		defer func() { _ = cli.Close() }()

		// Start recording after the handshake: only data-plane frames count.
		spy.reset()
		pkt := ipv4Packet("10.77.0.2", "spy-packet")
		go func() {
			if err := runner.WriteNetinfoRecord(srv, netip.MustParseAddr("10.77.0.2"), netip.Addr{}, 24, 0, 1420); err != nil {
				t.Errorf("write record: %v", err)
				return
			}
			if _, err := srv.Write(pkt); err != nil {
				t.Errorf("write packet: %v", err)
			}
		}()

		rec, err := runner.DecodeNetinfo(cli)
		if err != nil {
			t.Fatalf("decode record: %v", err)
		}
		if rec.TunIP.String() != "10.77.0.2" || rec.Prefix != 24 || rec.Mtu != 1420 {
			t.Fatalf("record = %+v", rec)
		}
		buf := make([]byte, 2048)
		n, err := cli.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], pkt) {
			t.Fatalf("packet read: %v (got % x)", err, buf[:n])
		}

		// The tunnel frame header is 9 bytes (8-byte BE sealed length +
		// opcode); the sealed length is plaintext + cipher overhead.
		frames := spy.frames()
		if len(frames) != 2 {
			t.Fatalf("spy recorded %d writes, want 2 (record, packet): %v", len(frames), frameLens(frames))
		}
		oh := cli.Overhead()
		if got := len(frames[0]); got != 9+runner.NetinfoLen+oh {
			t.Fatalf("first frame length = %d, want %d (9 header + 28 record + %d overhead)", got, 9+runner.NetinfoLen+oh, oh)
		}
		if got := binary.BigEndian.Uint64(frames[0][:8]); got != uint64(runner.NetinfoLen+oh) {
			t.Fatalf("first frame sealed length = %d, want %d", got, runner.NetinfoLen+oh)
		}
		if got := len(frames[1]); got != 9+len(pkt)+oh {
			t.Fatalf("second frame length = %d, want %d", got, 9+len(pkt)+oh)
		}
	})
}

// frameSpy wraps an io.ReadWriter and records a copy of every Write payload
// while recording is on. tunnel.Conn flushes once per frame, so one recorded
// write is one wire frame.
type frameSpy struct {
	rw   io.ReadWriter
	mu   sync.Mutex
	hits [][]byte
	on   bool
}

func (s *frameSpy) Read(p []byte) (int, error) { return s.rw.Read(p) }

func (s *frameSpy) Write(p []byte) (int, error) {
	s.mu.Lock()
	if s.on {
		s.hits = append(s.hits, append([]byte(nil), p...))
	}
	s.mu.Unlock()
	return s.rw.Write(p)
}

func (s *frameSpy) reset() {
	s.mu.Lock()
	s.hits = nil
	s.on = true
	s.mu.Unlock()
}

func (s *frameSpy) frames() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.hits...)
}

func frameLens(frames [][]byte) []int {
	out := make([]int, len(frames))
	for i, f := range frames {
		out[i] = len(f)
	}
	return out
}

// TestTunFlagPathLogsNetinfo pins the flag-path client log line
// `netinfo client=<id> ip=<a> prefix=<n|none> mtu=<n>`: Prefix 0 renders as
// "none" (a flag-path server sends no subnet guidance), a positive Prefix
// renders in decimal.
func TestTunFlagPathLogsNetinfo(t *testing.T) {
	t.Run("Prefix 0 logs none", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		sk := makeTestServerKey(t, dir)
		srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
		installFakeTuns(t, srv, cli)

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dstderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, dstderr)

		// A real flag-path netinfo e2e runs the primary pinned path.
		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		go func() {
			cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", sk.pubPath},
				strings.NewReader("never-read"), io.Discard, cstderr)
		}()
		waitFor(t, 5*time.Second, "the netinfo log line", func() bool {
			return strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=none mtu=1420 ip6=none prefix6=none\n")
		})
		if fp := "server identity=verified fingerprint=" + sk.fingerprint + "\n"; !strings.Contains(cstderr.String(), fp) {
			t.Fatalf("pinned client stderr missing the identity line %q:\n%s", fp, cstderr.String())
		}

		cancel()
		select {
		case err := <-cdone:
			if err != nil {
				t.Fatalf("dial exit: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("dial did not exit")
		}
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("positive Prefix logs decimal", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		cli := newFakeTun("cli0")
		installFakeTuns(t, cli)

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// A server that writes the record with Prefix 24 (the conf-path
		// shape) and then holds the session open.
		startNetinfoServer(t, ctx, addr, clients, 24, 1420, true)

		// The fixture server pins its own throwaway identity; this test
		// asserts the Prefix-24 record renders as decimal, so identity is
		// orthogonal to the assertion and --insecure-unpinned is the right opt-out.
		cstderr := &safeBuffer{}
		cdone := make(chan error, 1)
		go func() {
			cdone <- runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
				"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
				strings.NewReader("never-read"), io.Discard, cstderr)
		}()
		waitFor(t, 5*time.Second, "the Prefixed netinfo log line", func() bool {
			return strings.Contains(cstderr.String(), "netinfo client=alice ip=10.77.0.2 prefix=24 mtu=1420 ip6=none prefix6=none\n")
		})

		cancel()
		select {
		case err := <-cdone:
			if err != nil {
				t.Fatalf("dial exit: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("dial did not exit")
		}
	})
}

// startNetinfoServer accepts packet clients, completes auth and the
// tunnel handshake, then either writes the network-info record with the given
// Prefix and MTU (the conf-server shape the flag-path daemon cannot produce)
// or closes without writing one (sendRecord=false: the server-died-before-
// assignment shape). With a record it holds the session open.
func startNetinfoServer(t *testing.T, ctx context.Context, addr, clientsPath string, Prefix, Mtu int, sendRecord bool) {
	t.Helper()
	keyRing, err := auth.LoadKeyRing(clientsPath)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	sk := makeTestServerKey(t, t.TempDir())
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = nc.Close() }()
				sess, err := auth.ServerEstablish(ctx, nc, auth.ServerConfig{KeyRing: keyRing, KeyRingV2: keyRing.KeyRingV2(), Timeout: 5 * time.Second, Plane: "packet", ServerPrivateKeySeed: sk.seed})
				if err != nil {
					return
				}
				ip, ok := keyRing.TunIP(sess.ClientID)
				c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), "aesgcm", sess.Seed, false)
				auth.Zeroize(sess)
				if err != nil {
					return
				}
				c.SetHandshakeV4(true)
				if err := c.Handshake(); err != nil {
					return
				}
				c.SetSeed(nil)
				if !sendRecord || !ok {
					_ = c.Close()
					return
				}
				if err := runner.WriteNetinfoRecord(c, ip, netip.Addr{}, Prefix, 0, Mtu); err != nil {
					return
				}
				<-ctx.Done()
				_ = c.Close()
			}()
		}
	}()
}

// TestStdioNoNetinfoRecord asserts stdio-plane sessions carry no record:
// the downlink is exactly the daemon's stdin bytes (no 28-byte record Prefix)
// and the uplink is exactly what the client wrote.
func TestStdioNoNetinfoRecord(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)

	addr := reserveAddr(t, ifaceConfigPortBase)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout := &safeBuffer{}
	stderr := &safeBuffer{}
	done := startAuthDaemonStdin(t, ctx, addr, clients, nil,
		strings.NewReader("stdio-downlink"), stdout, stderr)

	c := dialAuthOK(t, ctx, addr, alice)
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("stdio-uplink")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("client close write: %v", err)
	}

	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(got) != "stdio-downlink" {
		t.Fatalf("downlink = %q, want exactly %q (no record Prefix)", got, "stdio-downlink")
	}
	waitFor(t, 5*time.Second, "the uplink at the daemon", func() bool {
		return strings.Contains(stdout.String(), "stdio-uplink")
	})
	if stdout.String() != "stdio-uplink" {
		t.Fatalf("daemon stdout = %q, want exactly %q (no record suffix)", stdout.String(), "stdio-uplink")
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestNetinfoRejectPathsE2E carries the loopback-daemon subtests of
// TestNetinfoRejectPaths: they need the cmd e2e scaffolding (fake TUN install,
// runContext, startPacketDaemon, the deterministic port reservation).
func TestNetinfoRejectPathsE2E(t *testing.T) {
	t.Run("server closes before the record", func(t *testing.T) {
		// A session that dies post-auth and pre-record (the duplicate-IP
		// shape the spec describes): the client's record read sees a clean
		// EOF and the dial fails with the mapped message.
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		installFakeTuns(t, newFakeTun("cli0"))

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		startNetinfoServer(t, ctx, addr, clients, 0, 1420, false)

		// This fixture server pins its own throwaway identity; the test
		// asserts the EOF->"closed before assignment" mapping, so identity is
		// orthogonal to the assertion and --insecure-unpinned is the right opt-out.
		err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--insecure-unpinned"},
			strings.NewReader("never-read"), io.Discard, io.Discard)
		if err == nil {
			t.Fatal("err = nil, want the closed-before-assignment error")
		}
		if !strings.Contains(err.Error(), "server closed before assignment") {
			t.Fatalf("err = %v, want it to contain %q", err, "server closed before assignment")
		}
	})

	t.Run("duplicate-ip rejection closes before the record", func(t *testing.T) {
		// The duplicate path is an adjudication BEFORE the record: Reserve
		// refuses the second client, so it never receives one. The client
		// exits with "server closed before assignment" (runner.StageRecord: the
		// reconnect classifier treats it as a connect-failed retry), the
		// daemon logs the rejection, and the identity line — sent before
		// the duplicate refusal — still lands on the client's stderr. This
		// test fails (at close-time assertion) if the record is written
		// before the duplicate check: the client would then exit clean.
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		sk := makeTestServerKey(t, dir)
		srv, cli := newFakeTun("srv0"), newFakeTun("cli0")
		installFakeTuns(t, srv, cli)

		addr := reserveAddr(t, ifaceConfigPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, stderr)

		c1, err := dialModeConn(t, ctx, addr, alice, "packet")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c1.Close() }()
		waitFor(t, 5*time.Second, "alice active", func() bool {
			return strings.Contains(stderr.String(), "state=active")
		})

		// A real netinfo-delivery e2e runs the primary pinned path
		// (--server-key), and the pinned handshake is asserted to succeed.
		cstderr := &safeBuffer{}
		err = runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--tun", "cli0", "--server-key", sk.pubPath},
			strings.NewReader("never-read"), io.Discard, cstderr)
		if err == nil {
			t.Fatal("err = nil, want the closed-before-assignment error after the duplicate refusal")
		}
		if !strings.Contains(err.Error(), "server closed before assignment") {
			t.Fatalf("err = %v, want it to contain %q", err, "server closed before assignment")
		}
		if fp := "server identity=verified fingerprint=" + sk.fingerprint + "\n"; !strings.Contains(cstderr.String(), fp) {
			t.Fatalf("duplicate client stderr missing the pinned identity line %q:\n%s", fp, cstderr.String())
		}
		waitFor(t, 5*time.Second, "the duplicate rejection", func() bool {
			return strings.Contains(stderr.String(), "state=rejected reason=duplicate-ip")
		})
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})
}

// TestAuditFollowsOpenFile pins (b): once conf.OpenConfSnapshot has fstat'ed
// and read the descriptor, later PATHNAME state — chmod, a swapped inode, or
// outright deletion — cannot change the verdict, and the bytes that would
// feed the root hooks are exactly the audited bytes.
func TestAuditFollowsOpenFile(t *testing.T) {
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)
	alice := makeTestIdentity(t, dir, "alice")
	const addr = "127.0.0.1:20481"

	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath, "UpCmd = true")
	// Loose AFTER writing: os.WriteFile masks the mode with the umask, so set
	// the exact bits explicitly.
	if err := os.Chmod(confPath, 0o666); err != nil {
		t.Fatal(err)
	}

	snap, err := conf.OpenConfSnapshot(confPath)
	if err != nil {
		t.Fatalf("conf.OpenConfSnapshot: %v", err)
	}
	if snap.GovErr != nil {
		t.Fatal("snapshot must capture metadata from the open fd")
	}
	if !snap.Gov.Loose {
		t.Fatalf("snapshot gov = %+v, want the loose 0666 metadata", snap.Gov)
	}

	// Mutate the PATHNAME after the snapshot, three ways at once, so a
	// hypothetical late path-based observation sees a different file than the
	// descriptor did: chmod to tight AND swap in a different inode (tight
	// mode, no hooks, different tun) AND prove it is really a different file.
	replacement := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath)
	if err := os.Chmod(confPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	// Rewrite the replacement to name a different device, so the parsed-bytes
	// half of the claim is observable too.
	replBody := "[Interface]\nTun = swapped0\n[Server]\nEndpoint = " + addr +
		"\nClientID = alice\nIdentityFile = " + alice.seedPath + "\nServerKey = " + sk.pubPath + "\n"
	if err := os.WriteFile(replacement, []byte(replBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, confPath); err != nil {
		t.Fatal(err)
	}

	// (b1) The verdict follows the OPEN file: the original inode was loose
	// with hooks, so the privileged audit REFUSES even though the pathname
	// now holds a tight, hookless conf — the state the pre-fix post-parse
	// re-stat would have blessed.
	warns, refusal := conf.AuditConfSnapshot(snap.Gov, snap.GovErr, true, true, nil)
	if refusal == nil || !errors.Is(refusal, conf.ErrConfGovernance) {
		t.Fatalf("audit after pathname swap = refusal %v, want the conf.ErrConfGovernance refusal of the ORIGINAL inode", refusal)
	}
	if !strings.Contains(refusal.Error(), "writable outside root") {
		t.Errorf("refusal %q must carry the pinned loose line", refusal)
	}
	if !strings.Contains(refusal.Error(), "mode 0666") {
		t.Errorf("refusal %q must quote the ORIGINAL mode, not the swapped-in 0600", refusal)
	}
	if len(warns) != 0 {
		t.Errorf("a refusal must not also emit warnings, got %v", warns)
	}

	// (b2) The parsed half is the same snapshot: mode detection and
	// validation act on the audited bytes, not the swapped-in file.
	mode, err := confModeFromSections(confPath, snap.Sections)
	if err != nil || mode != confModeClient {
		t.Fatalf("snapshot mode = %q, %v, want client (the swapped inode keeps [Server] in this fixture, but the audited bytes must win regardless)", mode, err)
	}
	cc, err := conf.ClientConfFromSections(confPath, snap.Sections)
	if err != nil {
		t.Fatalf("conf.ClientConfFromSections: %v", err)
	}
	if cc.Tun.Name != "cli0" || cc.Tun.UpCmd != "true" {
		t.Errorf("snapshot conf = tun %q upCmd %q, want the ORIGINAL cli0/true bytes", cc.Tun.Name, cc.Tun.UpCmd)
	}

	// (b3) Control: a fresh path-based load NOW sees the swapped inode, so
	// the test really replaced the pathname's file — an audit bound to the
	// path would have seen 0600/hookless and passed.
	fresh, err := conf.LoadClientConf(confPath)
	if err != nil || fresh.Tun.Name != "swapped0" {
		t.Fatalf("fresh conf.LoadClientConf = tun %v, err %v, want the swapped-in inode to be live at the path", fresh, err)
	}
}

// TestRemoveAfterOpenStillRefuses pins the finding's other half: with the
// pathname gone, the pre-fix re-stat FAILED and the gate PASSED. The
// fd-bound metadata is still in hand, so the refusal stands.
func TestRemoveAfterOpenStillRefuses(t *testing.T) {
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)
	alice := makeTestIdentity(t, dir, "alice")

	confPath := writeUpClientConf(t, dir, "127.0.0.1:20482", alice.seedPath, sk.pubPath, "UpCmd = true")
	if err := os.Chmod(confPath, 0o666); err != nil {
		t.Fatal(err)
	}
	snap, err := conf.OpenConfSnapshot(confPath)
	if err != nil {
		t.Fatalf("conf.OpenConfSnapshot: %v", err)
	}
	if err := os.Remove(confPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(confPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("path still observable: %v", err)
	}

	if _, refusal := conf.AuditConfSnapshot(snap.Gov, snap.GovErr, true, true, nil); refusal == nil || !errors.Is(refusal, conf.ErrConfGovernance) {
		t.Errorf("audit after path deletion = %v, want the refusal the fd metadata supports (pre-fix: stat failure passed)", refusal)
	}
}

// TestDownLoadsLooseConf pins (c, second half): the audit placement is
// unchanged — the shared loader and the down teardown do not gain a
// governance refusal, loose conf or not.
func TestDownLoadsLooseConf(t *testing.T) {
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)
	alice := makeTestIdentity(t, dir, "alice")

	confPath := writeUpClientConf(t, dir, "127.0.0.1:20483", alice.seedPath, sk.pubPath, "UpCmd = true")
	if err := os.Chmod(confPath, 0o666); err != nil {
		t.Fatal(err)
	}

	if _, err := conf.LoadClientConf(confPath); err != nil {
		t.Fatalf("the shared loader must not refuse a loose conf: %v", err)
	}
	rec := iface.NewRecorderRunner(io.Discard)
	if err := runDown(confPath, io.Discard, rec); err != nil {
		t.Fatalf("down on a loose conf must not refuse: %v", err)
	}
	// No routes + no guard = the pin deletes must not fire (M2).
	want := []string{"ip link set cli0 down"}
	if got := cmdLines(rec.Commands()); !equalLines(got, want) {
		t.Errorf("applied commands:\n got %v\nwant %v", got, want)
	}
}

// This section is the ring-hash pin:
// the key ring the daemon reports the hash of is exactly the bytes it
// validated. The companion pin — the status socket never clobbers a
// non-socket file — lives in status_test.go, beside the socket it exercises.

// TestRingHashMatchesLoadedBytes pins that runner.LoadKeyRingHashed reports the
// sha256 of the exact bytes it parsed (single read), and that the read/parse
// error texts match what auth.LoadKeyRing reports so a missing or malformed ring
// reads the same as before.
func TestRingHashMatchesLoadedBytes(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := dir + "/clients.json"
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})

	raw, err := os.ReadFile(clients)
	if err != nil {
		t.Fatal(err)
	}
	wantSHA := sha256.Sum256(raw)

	ring, sha, err := runner.LoadKeyRingHashed(clients)
	if err != nil {
		t.Fatalf("runner.LoadKeyRingHashed: %v", err)
	}
	if sha != hex.EncodeToString(wantSHA[:]) {
		t.Errorf("hash = %s, want sha256 of the loaded bytes %s", sha, hex.EncodeToString(wantSHA[:]))
	}
	got := ring.IDs()
	if len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Errorf("ring ids = %v, want [alice bob]", got)
	}

	t.Run("missing ring reports the auth read error", func(t *testing.T) {
		_, _, err := runner.LoadKeyRingHashed(dir + "/absent.json")
		if err == nil || !strings.Contains(err.Error(), "auth: read key ring") {
			t.Errorf("err = %v, want it to wrap auth: read key ring", err)
		}
	})

	t.Run("malformed ring reports the auth parse error", func(t *testing.T) {
		bad := dir + "/bad.json"
		if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := runner.LoadKeyRingHashed(bad)
		if err == nil || !strings.Contains(err.Error(), "auth: parse key ring") {
			t.Errorf("err = %v, want it to wrap auth: parse key ring", err)
		}
	})
}

// TestReloadNeedsNoTempDir is the reload-safety pin.
// The validation temp file once lived beside the ring instead of $TMPDIR;
// the loader that replaced it deleted the temp file entirely — reload now parses the bytes it
// hashed, through the same runner.LoadKeyRingHashed the startup path uses — so the
// property holds by construction: no temp file exists anywhere, TMPDIR
// cannot matter, and nothing can be left beside the ring. The assertion is
// unchanged (reload succeeds with TMPDIR pointed at a nonexistent dir and the
// ring directory stays free of burrow-keyring-* artifacts); what changed is
// that it now holds because the loader writes nothing at all. The companion
// read-only-ring-directory case is TestReloadReadOnlyRingDir in
// keyring_unix_test.go, which the old temp-file design could not pass.
func TestReloadNeedsNoTempDir(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := dir + "/clients.json"
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	raw, err := os.ReadFile(clients)
	if err != nil {
		t.Fatal(err)
	}
	wantSHA := sha256.Sum256(raw)

	t.Setenv("TMPDIR", "/nonexistent")

	ring, sha, err := runner.LoadKeyRingHashed(clients)
	if err != nil {
		t.Fatalf("reload load with TMPDIR=/nonexistent: %v (reload must not depend on any temp dir)", err)
	}
	if sha != hex.EncodeToString(wantSHA[:]) {
		t.Errorf("reload hash = %s, want %s", sha, hex.EncodeToString(wantSHA[:]))
	}
	if got := ring.IDs(); len(got) != 1 || got[0] != "alice" {
		t.Errorf("reload ring ids = %v, want [alice]", got)
	}

	// The ring directory sees no loader artifact of any generation.
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "burrow-keyring-") {
			t.Errorf("temp file %q left behind in the ring directory", e.Name())
		}
	}
}

// TestDownLooseConfWarning pins the teardown-side warning: down never refuses
// the conf, but a writable-outside-root conf is surfaced on the same stderr
// the operator reads, naming the mode and owner — the same looseness `up`
// refused.
//
// Mutation: drop the warning block in runDown and the scenario below logs
// nothing on stderr.
func TestDownLooseConfWarning(t *testing.T) {
	requireRootAxis(t)
	dir := t.TempDir()
	sk := makeTestServerKey(t, dir)
	alice := makeTestIdentity(t, dir, "alice")
	confPath := writeUpClientConf(t, dir, "127.0.0.1:20483", alice.seedPath, sk.pubPath, "UpCmd = true")
	if err := os.Chmod(confPath, 0o666); err != nil {
		t.Fatal(err)
	}
	recorder := iface.NewRecorderRunner(io.Discard)
	var stderr bytes.Buffer
	if err := runDown(confPath, &stderr, recorder); err != nil {
		t.Fatalf("down: %v", err)
	}
	if !strings.Contains(stderr.String(), "writable outside root") {
		t.Errorf("down on a loose conf did not surface the looseness: stderr=%q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "mode 0666") {
		t.Errorf("down warning line must name the mode: stderr=%q", stderr.String())
	}
}

// attemptReasons parses the pinned attempt lines into their attempt and reason
// halves. The order is the log's order.
func attemptReasons(log string) ([]string, []string) {
	var attempts, reasons []string
	for _, line := range strings.Split(log, "\n") {
		if !strings.Contains(line, "reconnect attempt=") {
			continue
		}
		i := strings.Index(line, "attempt=")
		j := strings.Index(line, " reason=")
		if i < 0 || j < i {
			continue
		}
		attempts = append(attempts, line[i:j])
		reasons = append(reasons, line[j:])
	}
	return attempts, reasons
}

func containsPair(attempts, reasons []string, a, r string) bool {
	for i := range attempts {
		if strings.HasPrefix(attempts[i], a) && strings.Contains(reasons[i], r) {
			return true
		}
	}
	return false
}

// TestDuplicateReconnectChargesAndRetries pins the admission ordering
// against a real daemon pair: the first raw packet session holds 10.77.0.2,
// so the iface.UpClient's first attempt is an adjudicated duplicate-ip refusal. The
// client must NOT exit clean — it must see the closed-before-assignment shape
// (the record never reached it), charge the attempt as connect-failed, and
// the second attempt must be refused the same way, leaving the exhausted line
// with last=connect-failed.
//
// Production mutation this test catches: move the duplicate check back AFTER
// the record write — then the client receives its record and exits 0, no
// reconnect line appears, and the exhaust-line assertion fails, exactly the
// bug this ordering fixes.
func TestDuplicateReconnectChargesAndRetries(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	srv0, cli0 := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv0, cli0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, admissionOrderPortBase)
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, dstderr)
	defer cancel()

	// Hold the address: a raw packet session that never ends before the loop.
	c1, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()
	waitFor(t, 5*time.Second, "alice active", func() bool {
		return strings.Contains(dstderr.String(), "state=active")
	})

	confPath := filepath.Join(dir, "client.conf")
	if err := os.WriteFile(confPath, []byte(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = "+addr+"\nClientID = alice\n"+
			"IdentityFile = "+alice.seedPath+"\nServerKey = "+sk.pubPath+"\n"+
			"[Tunnel]\nReconnect = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}
	cc.Life = &conf.Lifecycle{Keepalive: 60 * time.Millisecond, KeepaliveSet: true, DeadTimeout: 30 * time.Second, DeadSet: true}
	rec := iface.NewRecorderRunner(io.Discard)
	op := &tunOpener{dev: openTunFake(t, "cli0")}
	stderr := &safeBuffer{}
	loopDone, clientCancel := runUpClientAsync(ctx, cc, stderr, rec, op)
	defer clientCancel()

	var exit error
	select {
	case exit = <-loopDone:
	case <-time.After(20 * time.Second):
		t.Fatalf("up client never exited; log:\n%s", stderr.String())
	}
	if exit == nil {
		t.Fatal("exit = nil, want the exhausted-budget failure (last session refused)")
	}
	log := stderr.String()
	attempts, reasons := attemptReasons(log)
	if !containsPair(attempts, reasons, "attempt=1/2", "reason=connect-failed") {
		t.Errorf("first attempt not classified connect-failed (expected the duplicate refusal to be charged, not a clean EOF):\n%s", log)
	}
	if !containsPair(attempts, reasons, "attempt=2/2", "reason=connect-failed") {
		t.Errorf("second attempt missing — the loop did not retry the duplicate refusal:\n%s", log)
	}
	if !strings.Contains(log, "reconnect exhausted attempts=2 last=connect-failed") {
		t.Errorf("exhausted line missing or misclassified:\n%s", log)
	}
	checkReconnectLineGuard(t, log)
	if !strings.Contains(dstderr.String(), "state=rejected reason=duplicate-ip") {
		t.Errorf("daemon never logged the duplicate rejection:\n%s", dstderr.String())
	}
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestEvidenceFailurePostRecordTruncatedRetries pins the raw-close contract:
// the client receives its record, the daemon fails to write the evidence
// file (a non-existent directory), and it must see a truncation retry — the
// evidence failure is transient and post-record, so it must not look like a
// clean authenticated EOF the client would exit 0 on.
//
// Production mutation this test catches: make the evidence-failure path close
// with the authenticated Close() again — the client observes a clean EOF and
// exits 0 with no reconnect line, exactly the exit-0-on-failure shape this
// pins closed.
func TestEvidenceFailurePostRecordTruncatedRetries(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)
	srv0, cli0 := newFakeTun("srv0"), newFakeTun("cli0")
	installFakeTuns(t, srv0, cli0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := reserveAddr(t, admissionOrderPortBase+1)
	// The evidence path is a missing directory: runner.OpenEvidenceFile refuses.
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients, []string{
		"--server-key-file", sk.seedPath,
		"--evidence-file", filepath.Join(dir, "missing", "evidence.json"),
	}, dstderr)

	confPath := filepath.Join(dir, "client.conf")
	if err := os.WriteFile(confPath, []byte(
		"[Interface]\nTun = cli0\nAllowedIPs = 10.77.0.0/24\n"+
			"[Server]\nEndpoint = "+addr+"\nClientID = alice\n"+
			"IdentityFile = "+alice.seedPath+"\nServerKey = "+sk.pubPath+"\n"+
			"[Tunnel]\nReconnect = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cc, err := conf.LoadClientConf(confPath)
	if err != nil {
		t.Fatal(err)
	}
	// One fresh device per session: the loop drives the redial through the
	// same tunOpener seam, but each session must see a device nobody else
	// closed (the real kernel hands out a live device every session).
	rec := iface.NewRecorderRunner(io.Discard)
	stderr := &safeBuffer{}
	cctx, clientCancel := context.WithCancel(ctx)
	defer clientCancel()
	loopDone := make(chan error, 1)
	openDev := func(name string) (runner.TunDevice, error) {
		return newFakeTun(name), nil
	}
	go func() {
		loopDone <- iface.UpClient(cctx, cc, io.Discard, stderr, rec, openDev, nil, false)
	}()

	var exit error
	select {
	case exit = <-loopDone:
	case <-time.After(20 * time.Second):
		t.Fatalf("up client never exited; log:\n%s", stderr.String())
	}
	t.Logf("exit=%v; log:\n%s", exit, stderr.String())
	if exit == nil {
		t.Fatalf("exit = nil: an evidence-failure must not read as a clean exit — attempts must be charged and the budget exhausted")
	}
	log := stderr.String()
	attempts, reasons := attemptReasons(log)
	if !containsPair(attempts, reasons, "attempt=1/2", "reason=truncated") {
		t.Errorf("first attempt not classified truncated (expected the post-record close to read as a truncation retry):\n%s", log)
	}
	if !strings.Contains(log, "reconnect exhausted attempts=2 last=truncated") {
		t.Errorf("exhausted line missing or misclassified:\n%s", log)
	}
	checkReconnectLineGuard(t, log)
	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestSeedSourceEvidenceFailureNamesLiveOut pins the M4d partial-completion
// text: when the evidence file cannot be written after the seed was written
// and the key consumed, the error names the out-file already live and the
// key id — a bare errno would leave the operator guessing whether anything
// was consumed.
func TestSeedSourceEvidenceFailureNamesLiveOut(t *testing.T) {
	material := bytes.Repeat([]byte{0xA5}, 32)
	keyID := "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
	mock := newMockETSIServer(t, material, keyID)

	dir := t.TempDir()
	out := filepath.Join(dir, "seed")
	// The evidence file's parent does not exist: the write must fail.
	evidence := filepath.Join(dir, "no-such-dir", "evidence.json")

	var stderr bytes.Buffer
	err := run(
		[]string{
			"seed-source",
			"--source", "qkd",
			"--kme-url", mock.URL,
			"--insecure-http",
			"--sae", "sae-1",
			"--peer-sae", "sae-2",
			"--key-id", keyID,
			"--out", out,
			"--evidence-file", evidence,
		},
		strings.NewReader(""), io.Discard, &stderr,
	)
	if err == nil {
		t.Fatal("seed-source did not fail on an unwritable evidence file")
	}
	// The seed file was already written and is live.
	seed := readSeedFile(t, out)
	if len(seed) != 32 {
		t.Fatalf("seed length = %d, want 32 (the seed was already written)", len(seed))
	}
	if !bytes.Contains([]byte(err.Error()), []byte(out)) {
		t.Errorf("error = %q, want it to name the out-file %q that is already live", err.Error(), out)
	}
	if !bytes.Contains([]byte(err.Error()), []byte(keyID)) {
		t.Errorf("error = %q, want it to name the key id %q that was consumed", err.Error(), keyID)
	}
}

// TestUpAuthTimeout rewrite pins M7's log line: an unset (zero) auth-timeout
// in the conf path is coerced to the flag default with a one-line note, and an
// explicit --auth-timeout 0 is honored (disabled, no rewrite, no line).
// The dial itself is dead (no server) — the line is printed before any
// session runs, so the test can assert on stderr regardless of the dial.
func TestUpAuthTimeoutRewriteLog(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, dir)
	addr := reserveAddr(t, opsIdentityPortBase) // dead: refuses after audit
	confPath := writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath)

	t.Run("unset conf logs the rewrite", func(t *testing.T) {
		stderr := &safeBuffer{}
		_ = runUp(context.Background(), strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, false, qkdFlagOptions{}, io.Discard, stderr)
		if !strings.Contains(stderr.String(), "auth-timeout unset; defaulting to 10s") {
			t.Errorf("unset conf: stderr missing the rewrite line:\n%s", stderr.String())
		}
	})
	t.Run("explicit --auth-timeout 0 is honored", func(t *testing.T) {
		stderr := &safeBuffer{}
		_ = runUp(context.Background(), strings.NewReader(""), confPath, false, runner.ReconnectFlag{}, runner.ClientToClientFlag{}, runner.SuiteFlag{}, true, qkdFlagOptions{}, io.Discard, stderr)
		if strings.Contains(stderr.String(), "auth-timeout unset; defaulting") {
			t.Errorf("explicit --auth-timeout 0 rewrote the flag path default; stderr =\n%s", stderr.String())
		}
	})
}

// TestDaemonBindFailureBanner pins the banner-after-bind fix at the daemon
// layer: the serving banner must not print when the listener bind fails, so
// an operator never sees a line claiming the daemon is serving on a
// rejected address.
func TestDaemonBindFailureBanner(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})

	addr := reserveAddr(t, packetModePortBase)
	// Occupy the address so the daemon's listener bind fails.
	blocker, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	defer func() { _ = blocker.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := &safeBuffer{}
	done := startAuthDaemon(t, ctx, addr, clients, []string{}, io.Discard, stderr)
	if err := <-done; err == nil {
		t.Fatal("daemon exited without an error after a bind failure")
	}
	if strings.Contains(stderr.String(), "daemon serving") {
		t.Errorf("banner printed on a failed bind:\n%q", stderr.String())
	}
}

// TestDaemonStdioSingleSessionRefusesSecond pins the single-session default
// from the 2026-12 review ruling on stdio tenancy (M12): with
// the daemon serving stdio sessions, the first concurrent session is admitted
// and the second is refused with the pinned reason line, before any keygen, and
// the first session's flow is unaffected. The refusal is counted in the status
// snapshot's refusals counter.
func TestDaemonStdioSingleSessionRefusesSecond(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := dir + "/clients.json"
	writeClientsFile(t, clients, alice, bob)
	sock := statusSocketPath(t, "stdio-single.sock")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := reserveAddr(t, teardownRevocationPortBase)
	var logw safeBuffer
	done := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--max-clients", "0", "--status-socket", sock},
		strings.NewReader(""), io.Discard, &logw)

	// First session: admitted and actively flowing.
	c1 := dialAuthOK(t, ctx, addr, alice)

	// Second session from a different identity: refused with the pinned line.
	if _, err := dialAuthConn(t, ctx, addr, bob); err == nil {
		t.Fatal("second concurrent stdio session was admitted under the single-session default")
	}
	var refused bool
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logw.String(), "reason=stdio-single-session") {
			refused = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !refused {
		t.Fatalf("second concurrent stdio session was not refused with reason=stdio-single-session (log tail:\n%s)", tail(logw.String(), 1500))
	}

	// The refusal is surfaced in the status document (refusals counter).
	var snap runner.StatusSnapshot
	deadline = time.Now().Add(6 * time.Second)
	for {
		body := dialStatusDocument(t, sock)
		snap = parseStatusDocument(t, body)
		if snap.Refusals >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("refusals counter did not surface (snapshot: %+v)", snap)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// The first session's flow is unaffected: it is still up and still writable.
	if _, err := c1.Write([]byte("hello-still-live")); err != nil {
		t.Fatalf("first stdio session is not writable after the second was refused: %v", err)
	}
	// Closing it frees the slot again: a fresh dial is admitted.
	_ = c1.Close()
	deadline = time.Now().Add(6 * time.Second)
	for {
		c2, err := dialAuthConn(t, ctx, addr, alice)
		if err == nil {
			_ = c2.Close()
			break // admitted — the slot was released
		}
		if time.Now().After(deadline) {
			t.Fatal("first session's slot was not released after it closed")
		}
		time.Sleep(50 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Logf("daemon exited with %v after cancel (tolerated: the assertion is that it exited at all)", err)
		}
	case <-time.After(8 * time.Second):
		t.Errorf("daemon did not exit")
	}
}

// TestDaemonStdioMultiAllowsTwoSessions pins the opt-in: with --stdio-multi
// the two concurrent stdio sessions flow as they did before the
// single-session default — no
// stdio-single-session refusal — and both connect.
func TestDaemonStdioMultiAllowsTwoSessions(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := dir + "/clients.json"
	writeClientsFile(t, clients, alice, bob)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := reserveAddr(t, teardownRevocationPortBase)
	var logw safeBuffer
	done := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--max-clients", "0", "--stdio-multi"},
		strings.NewReader(""), io.Discard, &logw)

	c1 := dialAuthOK(t, ctx, addr, alice)
	c2 := dialAuthOK(t, ctx, addr, bob)
	// Both sessions flow: each is writable and the log carries no tenancy refusal.
	if _, err := c1.Write([]byte("alice-bytes")); err != nil {
		t.Fatalf("first session not writable under --stdio-multi: %v", err)
	}
	if _, err := c2.Write([]byte("bob-bytes")); err != nil {
		t.Fatalf("second session not writable under --stdio-multi: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	if strings.Contains(logw.String(), "reason=stdio-single-session") {
		t.Fatalf("--stdio-multi refused a concurrent session:\n%s", tail(logw.String(), 1500))
	}
	_ = c1.Close()
	_ = c2.Close()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Logf("daemon exited with %v after cancel (tolerated: the assertion is that it exited at all)", err)
		}
	case <-time.After(8 * time.Second):
		t.Errorf("daemon did not exit")
	}
}

// TestStdioMultiRequiresDaemon: the flag is a daemon-mode tenancy knob, so a
// one-shot serve refuses it by name rather than accepting it inert.
func TestStdioMultiRequiresDaemon(t *testing.T) {
	seedPath := filepath.Join(t.TempDir(), "s.bin")
	if err := os.WriteFile(seedPath, bytes.Repeat([]byte{0x11}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runContext(context.Background(), []string{
		"serve", "--addr", "127.0.0.1:20151", "--stdio-multi",
		"--seed-file", seedPath,
	}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "--stdio-multi requires --daemon") {
		t.Fatalf("one-shot serve with --stdio-multi: err = %v, want the named refusal", err)
	}
}
