package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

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
	<-done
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
// before the session runs, without changing the exit behavior.
func TestExplicitOtpWarnsSeedIsSingleUse(t *testing.T) {
	log := runDialDead(t, "--seed", fullSeed, "--policy", "otp")
	for _, want := range []string{
		"policy \"otp\" reuses the same keystream pad on every run against this seed",
		"the seed file is single-use per pad",
		"burrow seed-source",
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
