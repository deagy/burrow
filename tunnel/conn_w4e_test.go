//go:build unix

package tunnel

import (
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"
)

// W4e (SPEC-W, H9): handshake admission must never hold handshakeMu while
// blocked on a direction mutex. The historic order in Handshake was
// handshakeMu → readMu → writeMu, while Read/Write/CloseWrite took their
// direction lock first and handshakeMu second — a textbook inversion. A Read
// holding readMu parks on handshakeMu exactly when a Handshake holding
// handshakeMu parks on readMu, and the session is dead forever. The rounds
// below drive that interleaving deterministically on both directions.

func TestHandshakeAdmissionReadSideNeverDeadlocks(t *testing.T) {
	for round := 0; round < 50; round++ {
		t.Run(fmt.Sprintf("round-%02d", round), func(t *testing.T) {
			admissionReadRound(t)
		})
	}
}

func TestHandshakeAdmissionWriteSideNeverDeadlocks(t *testing.T) {
	for round := 0; round < 50; round++ {
		t.Run(fmt.Sprintf("round-%02d", round), func(t *testing.T) {
			admissionWriteRound(t)
		})
	}
}

// admissionReadRound drives the read-side cycle:
//
//	opA holds readMu, parked on the socket read (no peer bytes yet).
//	opB queues on readMu behind it.
//	Handshake takes handshakeMu, then queues on readMu (behind opB).
//	opA's frame arrives; opA releases readMu, and the starvation-mode mutex
//	hands it to opB (queued first).
//
// If a data op takes handshakeMu while holding a direction lock, opB now
// parks on handshakeMu while Handshake parks on readMu: permanent deadlock.
// With the single order handshakeMu → direction, opB waits for handshakeMu
// holding nothing, Handshake completes, and the round finishes.
func admissionReadRound(t *testing.T) {
	t.Helper()

	seed := []byte("test-seed-42")
	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	c1, err := NewConnWithPolicy(r, NewPolicy(), "aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}

	// The far side plays the server half of the wire handshake; it is idle
	// until Handshake starts writing its name message.
	hsErr := make(chan error, 1)
	go func() { hsErr <- rawHandshakeResponder(l, seed) }()

	type opRes struct {
		n   int
		err error
	}
	opA := make(chan opRes, 1)
	opB := make(chan opRes, 1)

	// opA: parked on the pipe holding readMu.
	go func() {
		n, err := c1.Read(make([]byte, 16))
		opA <- opRes{n, err}
	}()
	time.Sleep(20 * time.Millisecond) // opA is parked on the socket read

	// opB queues on readMu strictly before Handshake queues behind it, so the
	// handoff hands readMu to opB when opA releases it.
	go func() {
		n, err := c1.Read(make([]byte, 16))
		opB <- opRes{n, err}
	}()
	time.Sleep(5 * time.Millisecond) // > starvation threshold: handoff is FIFO

	// Handshake takes handshakeMu, then queues on readMu behind opB.
	hsDone := make(chan error, 1)
	go func() { hsDone <- c1.Handshake() }()
	waitHoldingHandshakeMu(t, c1)

	// Release opA with one complete DATA frame under the session keys.
	frame, err := craftControlFrame(opData, []byte("lock-order"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(frame); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-opA:
		if res.err != nil || res.n != len("lock-order") {
			t.Fatalf("opA read (%d, %v), want %d bytes", res.n, res.err, len("lock-order"))
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "opA never completed after its frame arrived")
	}

	// opB now owns readMu (it queued ahead of Handshake, and a handshake
	// legitimately queues behind an in-flight frame). Feed it a frame so it
	// can release the read side: with the inversion opB never gets there — it
	// parks on handshakeMu holding readMu while Handshake parks on readMu
	// holding handshakeMu — so this write must be bounded (net.Pipe is
	// synchronous) and the verdict comes from the watchdogs below.
	if dlErr := l.SetWriteDeadline(time.Now().Add(rawPeerWait)); dlErr != nil {
		t.Fatal(dlErr)
	}
	frame2, err := craftControlFrame(opData, []byte("after"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(frame2); err != nil {
		t.Fatalf("second frame never reached the parked Read (it is stuck holding readMu): %v", err)
	}
	select {
	case res := <-opB:
		if res.err != nil || res.n != len("after") {
			t.Fatalf("opB read (%d, %v), want %d bytes", res.n, res.err, len("after"))
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "opB parked while Handshake ran: a Read holding readMu waits handshakeMu (lock-order inversion)")
	}

	// The read side is free again, so the queued handshake proceeds.
	select {
	case err := <-hsDone:
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "Handshake never completed after the parked Read finished (lock-order inversion)")
	}

	select {
	case err := <-hsErr:
		if err != nil {
			t.Fatalf("raw handshake responder: %v", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("raw handshake responder never finished")
	}
}

// admissionWriteRound drives the write-side cycle:
//
//	Handshake holds handshakeMu and queues on readMu (opA holds it).
//	W takes writeMu, then parks on handshakeMu (held by Handshake).
//	opA is released; Handshake gets readMu and now wants writeMu.
//
// With the inversion W holds writeMu while waiting handshakeMu, and
// Handshake holds handshakeMu while waiting writeMu: cycle closed, forever.
// With the single order W parks on handshakeMu holding nothing, the exchange
// runs, and W's frame goes out afterwards. The far side only reads during
// the exchange, so W's frame must be drained strictly after the responder
// finishes, or the two would race for the pipe.
func admissionWriteRound(t *testing.T) {
	t.Helper()

	seed := []byte("test-seed-42")
	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	c1, err := NewConnWithPolicy(r, NewPolicy(), "aesgcm", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	hsErr := make(chan error, 1)
	go func() { hsErr <- rawHandshakeResponder(l, seed) }()

	opA := make(chan struct{}, 1)
	go func() {
		_, _ = c1.Read(make([]byte, 16))
		opA <- struct{}{}
	}()
	time.Sleep(20 * time.Millisecond) // opA parked on readMu

	hsDone := make(chan error, 1)
	go func() { hsDone <- c1.Handshake() }()
	waitHoldingHandshakeMu(t, c1)

	W := make(chan error, 1)
	go func() {
		_, err := c1.Write([]byte("parked-frame"))
		W <- err
	}()
	time.Sleep(5 * time.Millisecond) // W parked on handshakeMu (holding writeMu in red)

	// Release opA: with the inversion, Handshake then reaches writeMu and
	// finds it held by W, which waits on handshakeMu — cycle closed.
	frame, err := craftControlFrame(opData, []byte("release"), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write(frame); err != nil {
		t.Fatal(err)
	}
	select {
	case <-opA:
	case <-time.After(rawPeerWait):
		dumpStacks(t, "opA never completed after its frame arrived")
	}

	select {
	case err := <-hsDone:
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "Handshake and a parked Write hold handshakeMu/writeMu against each other (lock-order inversion)")
	}

	select {
	case err := <-hsErr:
		if err != nil {
			t.Fatalf("raw handshake responder: %v", err)
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "raw handshake responder never finished")
	}

	// The responder went silent, so the test owns the pipe now: drain W's
	// frame, which only goes out after the handshake released writeMu.
	go func() {
		buf := make([]byte, 128)
		for {
			if _, err := l.Read(buf); err != nil {
				return
			}
		}
	}()
	select {
	case err := <-W:
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
	case <-time.After(rawPeerWait):
		dumpStacks(t, "Write never completed after the handshake finished")
	}
}

// waitHoldingHandshakeMu blocks until Handshake is known to hold handshakeMu:
// the probe lock fails while the exchange owns it.
func waitHoldingHandshakeMu(t *testing.T, c *Conn) {
	t.Helper()
	deadline := time.Now().Add(rawPeerWait)
	for c.handshakeMu.TryLock() {
		c.handshakeMu.Unlock()
		if time.Now().After(deadline) {
			dumpStacks(t, "Handshake never held handshakeMu")
		}
		time.Sleep(time.Millisecond)
	}
}

func dumpStacks(t *testing.T, msg string) {
	t.Helper()
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	t.Fatalf("%s\n%s", msg, buf[:n])
}
