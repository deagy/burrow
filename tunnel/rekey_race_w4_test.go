package tunnel

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// W4b (SPEC-W, H12/M7): the rekey exchange and its epoch are one reservation,
// and exactly one synchronized owner touches the staged proof key.

// TestRekeyRacingInitiators pins the M7 fix: two Rekey calls racing on one
// Conn must never corrupt the epoch or kill the session. The loser takes the
// soft "already in progress" reject (cmd/burrow's softRekeyErr matches that
// substring and keeps the session alive), no error in the race may be
// protocol-fatal, and the epoch must equal the number of completed exchanges.
// Before the reservation fix a call could read c.rekeyEpoch before a
// completing exchange published it, then send INIT at the stale epoch — the
// peer answered that with a protocol kill, turning a benign local race into a
// dead session.
func TestRekeyRacingInitiators(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)
	pumpReads(c1, make(chan pumpResult, 1))
	pumpReads(c2, make(chan pumpResult, 1))

	const rounds = 200
	var completed int
	for i := 0; i < rounds; i++ {
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for k := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// The production caller always bounds Rekey (cmd/burrow's
				// lifecycle passes a 10s REPLY-wait deadline), so a stalled
				// exchange must surface as an error, never as a hang here.
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				errs[k] = c1.Rekey(ctx)
			}()
		}
		wg.Wait()

		var wins int
		for _, err := range errs {
			switch {
			case err == nil:
				wins++
			case strings.Contains(err.Error(), "already in progress"):
				// Soft reject: the exchange belongs to the other caller, and
				// the session is untouched. Same substring cmd/burrow's
				// softRekeyErr classifies as survivable.
			default:
				t.Fatalf("round %d: Rekey = %v, want success or the soft in-progress reject", i, err)
			}
		}
		if wins == 0 {
			t.Fatalf("round %d: both racing Rekey calls failed", i)
		}
		// Two callers either serialize (both complete, epoch advances twice)
		// or one reserves and the other takes the soft reject. What must never
		// happen is an exchange that publishes the epoch it read before the
		// race: the epoch always equals the number of completed exchanges.
		completed += wins
		if ep := c1.KeyEpoch(); ep != uint32(completed) {
			t.Fatalf("round %d: epoch = %d, want %d (one publish per completed exchange)", i, ep, completed)
		}
	}
	// The peer adopts the last CONFIRM asynchronously; both ends must agree
	// on the epoch the initiator published.
	for i := 0; i < 100 && c2.KeyEpoch() != uint32(completed); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if ep := c2.KeyEpoch(); ep != uint32(completed) {
		t.Fatalf("peer epoch = %d, want %d", ep, completed)
	}
	// The session survived the race: user traffic and a further rekey work.
	if _, err := c1.Write([]byte("alive")); err != nil {
		t.Fatalf("write after racing rekeys: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c1.Rekey(ctx); err != nil {
		t.Fatalf("rekey after racing rekeys: %v", err)
	}
}

// TestRekeyResponderWriteFailureRace drives the responder's one-shot REPLY
// writer against a CONFIRM that is already in flight: the fake initiator
// sends INIT and a CONFIRM it cannot have derived correctly (it never read a
// REPLY), then tears the transport down. The REPLY write fails — nobody is
// reading the raw side and the kill closes it — while the same reader
// dispatches CONFIRM on the staged exchange, so the writer and the reader
// reach the same rekeySt at once. The exchange must die fail-closed with the
// transport, publish no epoch, and never race on the staged proof key.
func TestRekeyResponderWriteFailureRace(t *testing.T) {
	const rounds = 200
	seed := []byte("test-seed-42")
	// A CONFIRM with the right shape and size but a proof nobody derived:
	// sealed under the old key, so the responder opens it and then rejects it.
	confirmPayload := make([]byte, rekeyMsgConfirmSize)
	confirmPayload[0] = rekeySubConfirm
	confirmPayload[4] = 1 // claims the next epoch
	confirm, err := craftControlFrame(opRekey, confirmPayload, seed)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < rounds; i++ {
		c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
		initFrame, _, _, err := craftRekeyInit(0, seed)
		if err != nil {
			cleanup()
			t.Fatal(err)
		}
		// net.Pipe is synchronous: each Write returns once the responder's
		// reader has consumed the frame, so INIT is dispatched before CONFIRM
		// is even queued, and the REPLY write is parked (nothing reads the
		// raw side) while CONFIRM is dispatched.
		if _, err := w.Write(initFrame); err != nil {
			cleanup()
			t.Fatalf("round %d: write INIT: %v", i, err)
		}
		if _, err := w.Write(confirm); err != nil && !fatalEnded(err) {
			cleanup()
			t.Fatalf("round %d: write CONFIRM: %v", i, err)
		}
		_ = w.Close()

		select {
		case res := <-frames:
			if !fatalEnded(res.err) {
				cleanup()
				t.Fatalf("round %d: session end = %v, want fail-closed death", i, res.err)
			}
		case <-time.After(rawPeerWait):
			cleanup()
			t.Fatalf("round %d: responder did not die on a failed REPLY write", i)
		}
		if ep := c2.KeyEpoch(); ep != 0 {
			cleanup()
			t.Fatalf("round %d: epoch = %d, want 0 (a failed exchange publishes nothing)", i, ep)
		}
		cleanup()
	}
}

// TestRekeyResponderWrongProofAfterWriteFailure pins the ownership outcome the
// race resolves to: when the REPLY write has already failed, a later CONFIRM —
// even one the responder can open — must not resurrect the exchange. The
// staged state is claimed exactly once, under rekeyMu, by whoever gets there
// first.
func TestRekeyResponderWrongProofAfterWriteFailure(t *testing.T) {
	seed := []byte("test-seed-42")
	c2, frames, w, cleanup := serverFacingFakeInitiator(t, seed)
	defer cleanup()

	initFrame, _, _, err := craftRekeyInit(0, seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(initFrame); err != nil {
		t.Fatal(err)
	}
	// Nothing reads the raw side, so the REPLY write parks; a CONFIRM that
	// the responder cannot verify follows it, then the transport dies.
	confirmPayload := bytes.Repeat([]byte{0x7f}, rekeyMsgConfirmSize)
	confirmPayload[0] = rekeySubConfirm
	confirm, err := craftControlFrame(opRekey, confirmPayload, seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(confirm); err != nil && !fatalEnded(err) {
		t.Fatalf("write CONFIRM: %v", err)
	}
	_ = w.Close()

	select {
	case res := <-frames:
		if !fatalEnded(res.err) {
			t.Fatalf("session end = %v, want fail-closed death", res.err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("responder hung with a parked REPLY write")
	}
	if ep := c2.KeyEpoch(); ep != 0 {
		t.Fatalf("epoch = %d, want 0", ep)
	}
}
