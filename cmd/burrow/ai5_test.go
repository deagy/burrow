//go:build unix

package main

// ai5_test.go pins the client end of the two close classes: the answer a
// revoked peer gets is terminal at the process level — a non-zero exit a
// supervisor is told not to restart, with no reconnect attempt spent on it —
// while retirement, which ends sessions on purpose, counts them out loud before
// it closes them and closes them in the class the client comes back from.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
)

// ai5RefusalText is the reason the daemon writes for a revoked identity
// (PRDs/pq-wire-contract-2026-12-09.md §8). The test spells it out rather than
// reaching into the runner package for it, because the point of the string is
// that a client written independently can read it.
const ai5RefusalText = "identity revoked"

// TestRevokedFailOpenChainClosesTerminalAI5 walks the whole chain a revoked
// client used to fall through, leg by leg, and asserts the new answer at every
// one of them.
//
// The chain this replaces: a revoked client's session was closed the same way a
// healthy peer closes one, so the client read a clean end and exited 0; exit 0
// is not a failure, so Restart=on-failure did nothing; and with no tunnel up the
// host's traffic went out over the physical default route — cleartext, with a
// unit that looked healthy. Every leg of that is now refused:
//
//  1. the peer reads a NAMED refusal record, not a silent end;
//  2. that end exits non-zero through the one existing error-to-exit mapping;
//  3. the reconnect engine, switched on with five attempts, spends none of them;
//  4. the shipped unit lists the code, so the supervisor leaves it down.
//
// Restore the clean close on the server side and leg 1 reddens; let the client
// treat this end as resumable and leg 3 reddens; drop the prevented line from the
// unit and leg 4 reddens.
func TestRevokedFailOpenChainClosesTerminalAI5(t *testing.T) {
	srv := ai4MintKey(t)
	clientSeed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(clientSeed); err != nil {
		t.Fatalf("mint client seed: %v", err)
	}

	ln, err := net.Listen("tcp", reserveAddr(t, ai4PortBase))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		peer, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = peer.Close() }()
		// Stand in for a daemon that judges the identity before it spends a key
		// operation on it: read the flight-1 prefix, answer with the reason
		// record, then let the transport die (record first, close second).
		head := make([]byte, 3)
		if _, err := io.ReadFull(peer, head); err != nil {
			return
		}
		if int(head[2]) > 0 {
			id := make([]byte, int(head[2]))
			if _, err := io.ReadFull(peer, id); err != nil {
				return
			}
		}
		_, _ = io.ReadFull(peer, make([]byte, 1))
		record := append([]byte{0x00, byte(len(ai5RefusalText))}, ai5RefusalText...)
		_, _ = peer.Write(record)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = nc.Close() }()
	_, dialErr := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
		ClientID:        "alice",
		PrivateKeySeed:  clientSeed,
		ServerPublicKey: srv.pub,
		Timeout:         10 * time.Second,
	})
	if dialErr == nil {
		t.Fatal("a refused peer left the client without an error to classify")
	}

	// Leg 1: the reason is visible to the client, not inferred from silence.
	var refusal *auth.PeerRefusal
	if !errors.As(dialErr, &refusal) {
		t.Fatalf("client end = %v, want a refusal record the client read", dialErr)
	}
	if refusal.Reason != ai5RefusalText {
		t.Errorf("refusal reason = %q, want %q", refusal.Reason, ai5RefusalText)
	}

	// Leg 2: the exit code. A clean end is the exit that used to open the
	// fail-open window, so the old leg is asserted here too: it is 0, and it is
	// not what this end produces.
	if got := exitCode(nil); got != 0 {
		t.Fatalf("a clean session end exits %d, want 0 (the leg the fail-open rode)", got)
	}
	if got := exitCode(dialErr); got != exitTerminalRefusal {
		t.Errorf("exit code for the revoked end = %d, want %d", got, exitTerminalRefusal)
	}

	// Leg 3: reconnect switched on cannot resurrect it, and it spends no attempt.
	var log bytes.Buffer
	loop := runner.NewReconnectLoop(ctx, runner.NewReconnectPolicy(5, &log), "alice", &log)
	retErr, retry := loop.AfterSession(runner.SessionOutcome{Stage: runner.StageAuth, Err: dialErr})
	if retry {
		t.Errorf("the reconnect engine scheduled another attempt after a revoked identity: %s", log.String())
	}
	if retErr == nil || !runner.IsTerminalRefusal(retErr) {
		t.Errorf("terminal end returned %v, want the revoked-identity refusal the caller exits with", retErr)
	}
	if strings.Contains(log.String(), "reconnect attempt=") {
		t.Errorf("a revoked identity charged a reconnect attempt: %s", log.String())
	}
	if !strings.Contains(log.String(), "state=refused") {
		t.Errorf("the end was not reported in the named refusal state: %s", log.String())
	}

	// Leg 4: the supervisor is told. The unit names exactly this exit code.
	unit, err := os.ReadFile(filepath.Join("..", "..", "contrib", "burrow@.service"))
	if err != nil {
		t.Fatalf("read shipped unit: %v", err)
	}
	if !strings.Contains(string(unit), "RestartPreventExitStatus="+strconv.Itoa(exitTerminalRefusal)) {
		t.Errorf("shipped unit does not prevent restart on exit %d:\n%s", exitTerminalRefusal, unit)
	}
}

// TestRetireCountsLiveSessionsBeforeItClosesThem pins the order and the class of
// the retirement action: the count of sessions about to close is printed before
// the ring is touched, the retired key is the only thing removed, and the id is
// never left without a key — an id with no keys is a removed client, and a
// removed client is not the reconnectable answer retirement owes.
func TestRetireCountsLiveSessionsBeforeItClosesThem(t *testing.T) {
	dir := t.TempDir()
	retired, kept := ai4MintKey(t), ai4MintKey(t)
	ring := `{"clients":[{"id":"alice","keys":[{"alg":"ml-dsa-87-ed25519","public_key":"` +
		hex.EncodeToString(retired.bundle) + `"},{"alg":"ml-dsa-87-ed25519","public_key":"` +
		hex.EncodeToString(kept.bundle) + `"}]}]}`
	ringPath := filepath.Join(dir, "ring.json")
	if err := os.WriteFile(ringPath, []byte(ring), 0o600); err != nil {
		t.Fatalf("write ring: %v", err)
	}

	// The daemon's control socket, standing in for a running daemon with two of
	// this id's sessions live.
	sock := filepath.Join(dir, "status.sock")
	sln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen status: %v", err)
	}
	defer func() { _ = sln.Close() }()
	go func() {
		for {
			conn, err := sln.Accept()
			if err != nil {
				return
			}
			snap := runner.StatusSnapshot{
				Version: runner.StatusVersion,
				Sessions: []runner.StatusSession{
					{Client: "alice", ID: "s1"}, {Client: "alice", ID: "s2"}, {Client: "bob", ID: "s3"},
				},
			}
			body, err := json.Marshal(snap)
			if err == nil {
				_, _ = conn.Write(append(body, '\n'))
			}
			_ = conn.Close()
		}
	}()

	var stdout bytes.Buffer
	err = runRetire(context.Background(), &retireOptions{
		id:           "alice",
		clientsFile:  ringPath,
		fingerprint:  hex.EncodeToString(retired.bundle),
		statusSocket: sock,
	}, &stdout)
	if err != nil {
		t.Fatalf("retire: %v", err)
	}
	out := stdout.String()
	if first := strings.SplitN(out, "\n", 2)[0]; first != "retire: id=alice live_sessions=2" {
		t.Errorf("first line of the retirement output = %q, want the live-session count first", first)
	}
	if strings.Contains(out, "key revoked") {
		t.Errorf("retirement spoke of the revocation class: %s", out)
	}
	if !strings.Contains(out, "key rotated") {
		t.Errorf("retirement did not name the class it closes in: %s", out)
	}

	edited, err := os.ReadFile(ringPath)
	if err != nil {
		t.Fatalf("read edited ring: %v", err)
	}
	if strings.Contains(string(edited), hex.EncodeToString(retired.bundle)) {
		t.Error("the retired key is still in the ring")
	}
	if !strings.Contains(string(edited), hex.EncodeToString(kept.bundle)) {
		t.Error("the id's remaining key did not survive the edit")
	}

	// Retiring the last key of an id would remove the client, and that is the
	// other class: refused, with the reason named.
	err = runRetire(context.Background(), &retireOptions{
		id:           "alice",
		clientsFile:  ringPath,
		fingerprint:  hex.EncodeToString(kept.bundle),
		statusSocket: sock,
	}, &stdout)
	if err == nil || !strings.Contains(err.Error(), "rotated") {
		t.Fatalf("retiring an id's last key = %v, want a refusal naming the rotation class", err)
	}
}
