package tunnel

import (
	"context"
	"testing"
	"time"
)

// A repeat Handshake on a session whose handshake already completed is a
// defined no-op. The no-op decision must be made BEFORE the handshake takes
// any locks: the exchange takes handshakeMu, readMu and the send slot, and
// a no-op call that still blocks on the send slot (or holds handshakeMu
// while it waits) wedges every writer queued behind it.
func TestRepeatHandshakeDoesNotParkBehindSendPath(t *testing.T) {
	c1, c2 := newPair(t, "aesgcm")
	handshake(t, c1, c2)

	// Park the send slot the way a long send does: held, with no writer
	// left to release it.
	if !c1.acquireSendSlot(context.Background(), 0) {
		t.Fatal("send slot never became free")
	}
	defer c1.releaseSendSlot()

	// The repeat Handshake must return promptly without taking the slot.
	hsDone := make(chan error, 1)
	go func() { hsDone <- c1.Handshake() }()
	select {
	case err := <-hsDone:
		if err != nil {
			t.Fatalf("repeat Handshake = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("repeat Handshake parked behind the held send path")
	}

	// Admission for a writer must pass promptly once the handshake is a no-op.
	admitDone := make(chan struct{})
	go func() {
		c1.handshakeAdmit()
		close(admitDone)
	}()
	select {
	case <-admitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("writer admission wedged on the repeat handshake's handshakeMu")
	}
}
