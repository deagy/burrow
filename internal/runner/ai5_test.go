//go:build unix

package runner

// ai5_test.go pins the two session-close classes the enforcement path can
// produce and the rule that they never collapse into one another: an identity
// that has been REVOKED is turned away or closed in a way the client cannot
// mistake for a session worth resuming, while a key that merely passed its
// expiry date closes in the class the client resumes from, on whichever of its
// id's keys is still usable.
//
// The classes are separate all the way down: a different word in the close line,
// a different shape of close on the wire, and a different answer from the client
// that sees it.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
)

// TestAI5RevokedRefusedBeforeAuthenticationWithNamedRecord is the leg that turns
// a revoked client's exit code from a lie into an answer: the daemon refuses the
// revoked identity BEFORE the handshake completes and writes the reason record
// first, so the client reads a reason it can act on instead of a bare close.
// Reverting the pre-authentication gate to a plain close reddens this: the
// client then sees an exchange that died mid-flight, which is a charged,
// retryable end rather than a named refusal.
func TestAI5RevokedRefusedBeforeAuthenticationWithNamedRecord(t *testing.T) {
	d := ai3Start(t, "next-rekey", time.Hour)
	ai3Live(t, d)
	d.ai3RevokeRing(t)

	_, err := ai3Dial(t, d, d.alice, d.genA.pin)
	if err == nil {
		t.Fatal("a revoked identity completed authentication")
	}
	var refusal *auth.PeerRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("revoked dial = %v, want a refusal record the client read", err)
	}
	if refusal.Reason != identityRevokedRefusalText {
		t.Errorf("refusal reason = %q, want %q", refusal.Reason, identityRevokedRefusalText)
	}
	if !IsTerminalRefusal(err) {
		t.Error("the revoked-identity refusal is not classified terminal for the identity")
	}
	// The daemon also counted it: the refusal is a turned-away connection, not a
	// session that started and ended.
	waitFor(t, 5*time.Second, "refusal counted on the status document", func() bool {
		return d.r.BuildStatusSnapshot(StatusMeta{}).Refusals >= 1
	})
}

// TestAI5AgedOutIdentityStillAuthenticates is the other half of the same gate: a
// key past its not_after is routine lifecycle, not a revocation, so a fresh
// session on the id's remaining usable key must authenticate. Refusing every
// inactive key here (the tempting shortcut) reddens this test.
func TestAI5AgedOutIdentityStillAuthenticates(t *testing.T) {
	d := ai3Start(t, "next-rekey", time.Hour)
	ai3Live(t, d)
	d.ai3ExpireRing(t)

	// The expired key alone refuses nothing at the gate: the id is still
	// present, so the session is judged on its own merits, and the id gains a
	// usable second key below. The usable key comes FIRST in document order:
	// the v4 exchange verifies the id's first listed key.
	alt := makeTestIdentity(t, t.TempDir(), d.alice.id)
	d.ai3WriteRing(t, v3EntryJSON(d.alice.id, "",
		v3KeyJSON(t, identityBundle(t, alt), ""),
		v3KeyJSON(t, identityBundle(t, d.alice), `,"not_after":"2020-01-01T00:00:00Z"`),
	))
	cli, err := ai3Dial(t, d, alt, d.genA.pin)
	if err != nil {
		t.Fatalf("session on the id's remaining usable key: %v", err)
	}
	cli.startPump()
	ai3Row(t, d, d.alice.id, 10*time.Second)
}

// TestAI5RevokedLiveSessionClosesRawWithItsOwnReason is the live-session half of
// the revoked class: the reload that revokes a key force-closes the session that
// authenticated on it, in its own close class, and the close is the raw kind, so
// the client's end is an observed truncation rather than a clean end it would
// report as success. Restore the clean authenticated close for this class and
// the client exits 0 on a session the server threw away.
func TestAI5RevokedLiveSessionClosesRawWithItsOwnReason(t *testing.T) {
	d := ai3Start(t, "load", time.Hour)
	cli, row := ai3Live(t, d)

	d.ai3RevokeRing(t)

	waitForLog(t, 10*time.Second, "close line naming the revoked class", d.log,
		func(s string) bool {
			return strings.Contains(s, "session="+row.ID) &&
				strings.Contains(s, "state=evicted") &&
				strings.Contains(s, "reason="+evictCloseReasonRevoked)
		})
	ai3RowGone(t, d, d.alice.id, 10*time.Second)
	if _, err := cli.c.Read(make([]byte, 1)); err == nil {
		t.Fatal("revoked session's close left the client readable")
	}
}

// TestAI5AgedOutLiveSessionClosesReconnectably is the same reload against an
// identity that merely expired: the close keeps the rotation class, the peer is
// told nothing terminal, and the id re-authenticates on its remaining key inside
// the same daemon lifetime.
func TestAI5AgedOutLiveSessionClosesReconnectably(t *testing.T) {
	d := ai3Start(t, "load", time.Hour)
	cli, row := ai3Live(t, d)

	d.ai3ExpireRing(t)

	waitForLog(t, 10*time.Second, "close line naming the rotation class", d.log,
		func(s string) bool {
			return strings.Contains(s, "session="+row.ID) &&
				strings.Contains(s, "state=evicted") &&
				strings.Contains(s, "reason="+evictCloseReasonRotated)
		})
	ai3RowGone(t, d, d.alice.id, 10*time.Second)
	// The client's end carries no answer: it is an end without a refusal, which
	// is the whole difference from the revoked class, where the peer is told to
	// stay down.
	if _, err := cli.c.Read(make([]byte, 1)); err != nil && IsTerminalRefusal(err) {
		t.Errorf("rotation-class close was read as a terminal refusal: %v", err)
	}

	// Come back on the new key: the same id, a second key inside its window,
	// authenticated by the daemon that just closed the old session.
	alt := makeTestIdentity(t, t.TempDir(), d.alice.id)
	d.ai3WriteRing(t, v3EntryJSON(d.alice.id, "",
		v3KeyJSON(t, identityBundle(t, alt), ""),
		v3KeyJSON(t, identityBundle(t, d.alice), `,"not_after":"2020-01-01T00:00:00Z"`),
	))
	fresh, err := ai3Dial(t, d, alt, d.genA.pin)
	if err != nil {
		t.Fatalf("re-authentication on the id's remaining key: %v", err)
	}
	fresh.startPump()
	ai3Row(t, d, d.alice.id, 10*time.Second)
}

// TestAI5CloseClassesDoNotCollapse is the vocabulary rule in one place: the two
// ends of the lifecycle get different words, and the client's answer to each is
// read from a different table row. Merging them — one reason word for both, or
// one client classification for both — fails here, which is the point: the word
// is what tells a supervisor whether to bring the client back.
func TestAI5CloseClassesDoNotCollapse(t *testing.T) {
	if evictCloseReasonRevoked == evictCloseReasonRotated {
		t.Fatalf("revoked and rotated share the close word %q", evictCloseReasonRevoked)
	}
	if got := identityCloseReason(auth.ErrKeyRevoked); got != evictCloseReasonRevoked {
		t.Errorf("revoked close reason = %q, want %q", got, evictCloseReasonRevoked)
	}
	if got := identityCloseReason(auth.ErrKeyExpired); got != evictCloseReasonRotated {
		t.Errorf("expired close reason = %q, want %q", got, evictCloseReasonRotated)
	}
	if got := identityCloseReason(auth.ErrKeyNotYetValid); got != evictCloseReasonRotated {
		t.Errorf("not-yet-valid close reason = %q, want %q", got, evictCloseReasonRotated)
	}

	// The client's answers differ too: the revoked refusal is terminal for the
	// identity, and nothing else in the refusal family is.
	revoked := &auth.PeerRefusal{Reason: identityRevokedRefusalText, Class: auth.ErrPeerRefusal}
	if !IsTerminalRefusal(revoked) {
		t.Error("revoked-identity refusal not terminal for the identity")
	}
	if state, retry := reconnectEnd(SessionOutcome{Stage: StageAuth, Err: revoked}); state != "refused" || retry {
		t.Errorf("revoked end = (%q, retry %v), want (\"refused\", retry false)", state, retry)
	}
	if IsTerminalRefusal(&auth.PeerRefusal{Reason: "unsupported suite", Class: auth.ErrPeerRefusal}) {
		t.Error("an unnamed refusal reason was classified terminal for the identity")
	}
	// The rotation class stays a session end the client resumes from, and it is
	// never the terminal identity answer. An end the client's own lifecycle
	// recorded as an eviction is reconnectable; the revoked refusal is not.
	rotated := SessionOutcome{Stage: StageSession, Err: errors.New("burrow: session closed"), Reason: "evicted"}
	if state, retry := reconnectEnd(rotated); state != "evicted" || !retry {
		t.Errorf("rotation-class end = (%q, retry %v), want (\"evicted\", retry true)", state, retry)
	}
	if IsTerminalRefusal(rotated.Err) {
		t.Error("a rotation-class end was classified terminal for the identity")
	}
	if IsTerminalRefusal(errors.New("burrow: some other end")) {
		t.Error("an unrelated error was classified terminal for the identity")
	}
}

// TestAI5RevokedCloseCarriesItsReasonOnTheTransport is the shape of the revoked
// close on the wire, read by the peer: the reason record goes out on the
// transport, ahead of the close, so the peer turned away mid-exchange reads an
// answer rather than a silence it has to guess at. The rotation class, which is
// a session the client is meant to resume, writes nothing: it has nothing to
// explain, and a word on the transport there would be read as a refusal.
// Restore the clean close for the revoked class, or let the rotation class
// speak, and this reddens.
func TestAI5RevokedCloseCarriesItsReasonOnTheTransport(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	ringPath := filepath.Join(dir, "ring.json")
	writeClientsFile(t, ringPath, alice, bob)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := handWiredRunner(t, ctx, ringPath)

	closeAndRead := func(id, client string, bundle []byte, reason string) []byte {
		t.Helper()
		peer, raw := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		got := make(chan []byte, 1)
		go func() { b, _ := io.ReadAll(peer); got <- b }()
		r.track(id, raw)
		r.trackEvictable(id, client, bundle, func() {})
		r.evictSession(id, r.evictables[id], reason)
		select {
		case b := <-got:
			return b
		case <-time.After(5 * time.Second):
			t.Fatalf("session %s was never closed", id)
			return nil
		}
	}

	want := []byte{0x00, byte(len(identityRevokedRefusalText))}
	want = append(want, identityRevokedRefusalText...)
	if got := closeAndRead("sr", "alice", identityBundle(t, alice), evictCloseReasonRevoked); !bytes.Equal(got, want) {
		t.Errorf("revoked close wrote %x on the transport, want the reason record %x", got, want)
	}
	if got := closeAndRead("st", "bob", identityBundle(t, bob), evictCloseReasonRotated); len(got) != 0 {
		t.Errorf("rotation-class close wrote %x; only the revoked class speaks on the transport", got)
	}
}
