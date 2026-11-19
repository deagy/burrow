package tunnel

import (
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// W4e (SPEC-W, M6/M8): the per-key frame window is counted per DIRECTION and
// reset at each direction's own cipher switch, and a rekey rebuilds the
// session cipher through the registry key captured at construction — not
// through whatever name the epoch-0 cipher happens to report.

// TestRekeyFrameCountsSurviveDirectionSwitches proves the responder keeps a
// frame it sealed under the NEW key between its own REPLY (send switch) and
// the CONFIRM (recv switch): the shared counter reset at CONFIRM used to
// erase exactly that traffic, lying to the volume-rotation policy about how
// much of the new key was already spent.
func TestRekeyFrameCountsSurviveDirectionSwitches(t *testing.T) {
	seed := []byte("test-seed-42")
	c2, _, l, cleanup := serverFacingFakeInitiator(t, seed)

	replyRead := make(chan struct{})
	driveErr := make(chan error, 1)
	go func() { driveErr <- driveGapInitiator(l, seed, replyRead) }()

	select {
	case <-replyRead:
	case err := <-driveErr:
		t.Fatalf("fake initiator died before REPLY: %v", err)
	case <-time.After(rawPeerWait):
		t.Fatal("fake initiator never read REPLY")
	}

	// The REPLY writer goroutine holds writeMu across the frame write AND the
	// send switch, so this Write queues behind the switch: the gap frame is
	// provably the first frame sealed under the new key.
	if _, err := c2.Write([]byte("gap-frame")); err != nil {
		t.Fatalf("responder write between REPLY and CONFIRM: %v", err)
	}

	// CONFIRM now completes the exchange (the fake sends it once it has read
	// and verified the gap frame under the new key).
	deadline := time.Now().Add(rawPeerWait)
	for c2.KeyEpoch() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("exchange never completed")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Red baseline for this test is the aggregate line: before the split the
	// gap frame's count was erased at CONFIRM, so FramesSinceKey() answered 0
	// while a new-key frame had already been spent. The per-direction
	// breakdown below is the same fact attributed to the right window, and
	// needs the split counters to exist at all.
	if got := c2.FramesSinceKey(); got != 1 {
		t.Fatalf("FramesSinceKey = %d, want 1: the frame sealed between REPLY and CONFIRM was erased by the CONFIRM-time reset", got)
	}
	if got := c2.FramesSealedSinceKey(); got != 1 {
		t.Fatalf("sealed frames under the new key = %d, want 1", got)
	}
	if got := c2.FramesOpenedSinceKey(); got != 0 {
		t.Fatalf("opened frames under the new key = %d, want 0: INIT and CONFIRM opened under the OLD key must not be billed to the new window", got)
	}

	// The EOF frame seals under the live key too and counts exactly once
	// (CloseWrite is idempotent, Close reuses its classification).
	if err := c2.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if got := c2.FramesSinceKey(); got != 2 {
		t.Fatalf("FramesSinceKey after CloseWrite = %d, want 2: the EOF frame must count once", got)
	}
	if got := c2.FramesSealedSinceKey(); got != 2 {
		t.Fatalf("sealed frames after CloseWrite = %d, want 2", got)
	}

	cleanup() // the fake drains until the transport ends
	if err := <-driveErr; err != nil {
		t.Fatalf("fake initiator: %v", err)
	}
}

// driveGapInitiator is driveFakeRekeyInitiator with a gap: after REPLY it
// waits for replyRead, then reads one frame the responder must have sealed
// under the NEW key, verifies it, and only then sends CONFIRM. This pins the
// window M6 describes to exact wire order.
func driveGapInitiator(rw net.Conn, seed []byte, replyRead chan struct{}) error {
	p := NewPolicy()
	cipher, err := p.MakeFor("aesgcm", seed, true)
	if err != nil {
		return err
	}
	initFrame, dk, initPT, err := craftRekeyInit(0, seed)
	if err != nil {
		return err
	}
	nonceI := append([]byte(nil), initPT[1+4+kem1024KeySize:rekeyMsgInitSize]...)
	kemPub := dk.EncapsulationKey().Bytes()
	if _, err := rw.Write(initFrame); err != nil {
		return err
	}

	var hdr [9]byte
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return err
	}
	body := make([]byte, int(binary.BigEndian.Uint64(hdr[:8])))
	if _, err := io.ReadFull(rw, body); err != nil {
		return err
	}
	replyPT, err := cipher.Decrypt(body, hdr[:])
	if err != nil {
		return err
	}
	if len(replyPT) != rekeyMsgReplySize || replyPT[0] != rekeySubReply {
		return errors.New("gap initiator: REPLY malformed")
	}
	kemCT := append([]byte(nil), replyPT[5:5+kem1024CiphertextSize]...)
	nonceR := append([]byte(nil), replyPT[5+kem1024CiphertextSize:5+kem1024CiphertextSize+rekeyNonceSize]...)
	proofR := replyPT[rekeyMsgReplySize-rekeyProofSize:]

	shared, err := dk.Decapsulate(kemCT)
	if err != nil {
		return err
	}
	var binder [rekeyBinderSize]byte
	newSeed, err := deriveRekeySeed(shared, nonceI, nonceR, 1, binder)
	if err != nil {
		return err
	}
	proofKey, err := rekeyProofKey(newSeed)
	if err != nil {
		return err
	}
	if want := rekeyProof(proofKey, rekeyRoleResponder, 1, nonceI, nonceR, kemPub, kemCT); !hmac.Equal(want, proofR) {
		return errors.New("gap initiator: REPLY proof mismatch")
	}
	newCipher, err := p.MakeFor("aesgcm", newSeed, true)
	if err != nil {
		return err
	}

	close(replyRead)

	// The gap frame: sealed under the new key, before CONFIRM.
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return err
	}
	gapLen := int(binary.BigEndian.Uint64(hdr[:8]))
	gapBody := make([]byte, gapLen)
	if _, err := io.ReadFull(rw, gapBody); err != nil {
		return err
	}
	gapPT, err := newCipher.Decrypt(gapBody, hdr[:])
	if err != nil {
		return fmt.Errorf("gap frame does not open under the new key: %w", err)
	}
	if string(gapPT) != "gap-frame" {
		return fmt.Errorf("gap frame = %q, want %q", gapPT, "gap-frame")
	}

	// CONFIRM: last frame under the old key.
	proofI := rekeyProof(proofKey, rekeyRoleInitiator, 1, nonceI, nonceR, kemPub, kemCT)
	confirm := make([]byte, 0, rekeyMsgConfirmSize)
	confirm = append(confirm, rekeySubConfirm)
	var eb [4]byte
	binary.BigEndian.PutUint32(eb[:], 1)
	confirm = append(confirm, eb[:]...)
	confirm = append(confirm, proofI...)
	chdrLen := len(confirm) + cipher.Overhead()
	var chdr [9]byte
	binary.BigEndian.PutUint64(chdr[:8], uint64(chdrLen))
	chdr[8] = opRekey
	ct, err := cipher.Encrypt(confirm, chdr[:])
	if err != nil {
		return err
	}
	if _, err := rw.Write(append(chdr[:], ct...)); err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, rw)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
		return nil
	}
	return err
}

// pinnedCipher reports the built-in name while a DIFFERENT constructor builds
// it: exactly the alias a registry allows, and exactly what rekey must not
// resolve through cipher.Name().
type pinnedCipher struct {
	Cipher
}

func (*pinnedCipher) Name() string { return "aesgcm" }

// TestRekeyUsesPinnedRegistryKey registers "quantum" — a custom constructor
// whose cipher advertises the built-in name "aesgcm" — and runs a full rekey.
// Rekey must rebuild through the pinned registry key "quantum", so every
// post-rekey cipher is still the custom one; resolving through Name() instead
// silently swaps the implementation under the session.
func TestRekeyUsesPinnedRegistryKey(t *testing.T) {
	seed := []byte("test-seed-42")
	p := NewPolicy()
	var built atomic.Int64
	if err := p.Register("quantum", func(sd []byte) (Cipher, error) {
		c, err := NewAESGCM(sd)
		if err != nil {
			return nil, err
		}
		built.Add(1)
		return &pinnedCipher{Cipher: c}, nil
	}); err != nil {
		t.Fatal(err)
	}

	l, r := net.Pipe()
	t.Cleanup(func() {
		_ = l.Close()
		_ = r.Close()
	})
	c1, err := NewConnWithPolicy(l, p, "quantum", seed, true)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := NewConnWithPolicy(r, p, "quantum", seed, false)
	if err != nil {
		t.Fatal(err)
	}
	handshake(t, c1, c2)
	if got := built.Load(); got != 2 {
		t.Fatalf("constructor calls after construction = %d, want 2", got)
	}

	pumpReads(c1, make(chan pumpResult, 1))
	afterRead := make(chan pumpResult, 1)
	pumpReads(c2, afterRead)
	rekeyDone := make(chan error, 1)
	go func() { rekeyDone <- c1.Rekey(context.Background()) }()
	afterWrite := make(chan error, 1)
	go func() {
		_, err := c1.Write([]byte("after"))
		afterWrite <- err
	}()
	select {
	case err := <-rekeyDone:
		if err != nil {
			t.Fatalf("Rekey: %v", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("Rekey hung")
	}
	// Join the writer before CloseWrite: the frame still queues behind
	// Rekey's send window, but racing our own EOF frame against a starved
	// writer goroutine would turn a scheduling delay into "write after EOF".
	select {
	case err := <-afterWrite:
		if err != nil {
			t.Fatalf("write after rekey: %v", err)
		}
	case <-time.After(rawPeerWait):
		t.Fatal("post-rekey write never completed")
	}
	if err := c1.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}
	var res pumpResult
	select {
	case res = <-afterRead:
	case <-time.After(rawPeerWait):
		t.Fatal("server pump never delivered the post-rekey frame")
	}
	if res.err != nil || string(res.buf) != "after" {
		t.Fatalf("server read post-rekey (%q, %v), want %q", res.buf, res.err, "after")
	}
	deadline := time.Now().Add(rawPeerWait)
	for c2.KeyEpoch() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("server never adopted the rekey")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Join the responder's one-shot REPLY writer before touching its send
	// cipher. That writer performs the send switch INSIDE writeMu and AFTER
	// the REPLY flush, on its own goroutine: wire causality orders the
	// switch before CONFIRM on the wire, but the CONFIRM path that publishes
	// the epoch runs on the reader goroutine and never waits for it, so the
	// epoch says nothing about the switch having completed. The writer's
	// resetSendKeyStats is its last act under statsMu, so a zeroed sealed
	// window is the observable proof it finished — and it gives the field
	// read below its happens-before chain (reading the live field directly
	// is the data race -race caught in the gate's count=100 soak).
	deadline = time.Now().Add(rawPeerWait)
	for c2.FramesSealedSinceKey() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("responder REPLY writer never completed its send switch")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Read the server's send cipher under writeMu: the production invariant
	// is that sendCipher is only ever touched while writeMu is held, and a
	// test reading it must honour the same discipline.
	c2.writeMu.Lock()
	serverSend := c2.sendCipher
	c2.writeMu.Unlock()

	// Every cipher that survived the rekey must still be the pinned custom
	// constructor's product. Resolving the policy by cipher.Name() builds a
	// plain built-in aesgcm here — a silent implementation swap.
	for _, tc := range []struct {
		side   string
		cipher Cipher
	}{
		{"client send", c1.sendCipher},
		{"client recv", c1.recvCipher},
		{"server send", serverSend},
		{"server recv", c2.recvCipher},
	} {
		if _, ok := tc.cipher.(*pinnedCipher); !ok {
			t.Fatalf("%s cipher after rekey is %T, want *pinnedCipher: rekey resolved the policy through cipher.Name() instead of the pinned registry key", tc.side, tc.cipher)
		}
	}
	// Six constructions total: two at construction (one per Conn) and four
	// through the pinned key during the exchange (the initiator derives its
	// recv and send ciphers, the responder derives both when it seals REPLY).
	if got := built.Load(); got != 6 {
		t.Fatalf("constructor calls after rekey = %d, want 6 (two constructions + four rebuilds, all through the pinned key)", got)
	}
}
