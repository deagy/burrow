package expand

import (
	"bytes"
	"testing"
)

// TestSnapshotPendingSurvivesLiveMutation pins the independent-copy rule of
// Snapshot/Restore: after a mid-block snapshot, mutating the live keystream's
// pending tail must never corrupt the snapshot or its Restore behaviour —
// an aliased pending buffer survives otherwise, and a zero-progress write
// would silently roll a stream back to bytes the peer never saw or
// invented from the scratch state.
func TestSnapshotPendingSurvivesLiveMutation(t *testing.T) {
	seed := []byte("github.com/deagy/burrow")

	ks, err := NewKeystream(seed)
	if err != nil {
		t.Fatalf("NewKeystream: %v", err)
	}
	// Advance >= one full block and into the tail: 33 bytes leaves a
	// non-empty pending tail (the snapshot is not at offset 0).
	if _, err := ks.Next(BlockSize + 1); err != nil {
		t.Fatalf("Next: %v", err)
	}
	snap := ks.Snapshot()
	if snap == nil {
		t.Fatal("Snapshot returned nil")
	}

	// Corrupt the live keystream's pending tail in place. If the snapshot
	// aliased that buffer, this is invisible to the snapshot check.
	if len(ks.pending) == 0 {
		t.Fatal("expected a non-empty pending tail after >=1 block")
	}
	ks.pending[0] ^= 0xff
	ks.pending[len(ks.pending)-1] ^= 0xff

	if len(snap.pending) == 0 {
		t.Fatal("snapshot has no pending tail")
	}
	// The snapshot's pending must equal the bytes a pristine stream would
	// produce from this exact position (the block chain at the same counter,
	// same seed, same prior consumption).
	pristine, err := NewKeystream(seed)
	if err != nil {
		t.Fatalf("NewKeystream: %v", err)
	}
	if _, err := pristine.Next(BlockSize + 1); err != nil {
		t.Fatalf("Next: %v", err)
	}
	if !bytes.Equal(snap.pending, pristine.pending) {
		t.Fatalf("snapshot pending diverged from the pristine stream after live mutation")
	}

	// Restore on the corrupted stream gets back the pristine position:
	ks.Restore(snap)
	got, err := ks.Next(100)
	if err != nil {
		t.Fatalf("Next after Restore: %v", err)
	}
	want, err := pristine.Next(100)
	if err != nil {
		t.Fatalf("Next on pristine: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("restored stream diverged from the pristine stream (%d bytes)", len(want))
	}
}

// TestSnapshotCounterRestored pins the counter half of Snapshot/Restore: the
// counter captured at snapshot time is restored exactly, so a rollback
// resumes the stream mid-block rather than restarting the block chain.
func TestSnapshotCounterRestored(t *testing.T) {
	seed := []byte("github.com/deagy/burrow")
	ks, err := NewKeystream(seed)
	if err != nil {
		t.Fatalf("NewKeystream: %v", err)
	}
	if _, err := ks.Next(BlockSize + 1); err != nil {
		t.Fatalf("Next: %v", err)
	}
	preSnapshotCounter := ks.counter
	snap := ks.Snapshot()
	if snap.counter != preSnapshotCounter {
		t.Fatalf("snapshot counter = %d, want %d (a rollback to 0 survives here)", snap.counter, preSnapshotCounter)
	}

	// Advance, then roll back; the bytes must equal the pristine stream.
	if _, err := ks.Next(50); err != nil {
		t.Fatalf("Next: %v", err)
	}
	ks.Restore(snap)
	got, err := ks.Next(50)
	if err != nil {
		t.Fatalf("Next after Restore: %v", err)
	}
	pristine, err := NewKeystream(seed)
	if err != nil {
		t.Fatalf("NewKeystream: %v", err)
	}
	if _, err := pristine.Next(BlockSize + 1); err != nil {
		t.Fatalf("Next: %v", err)
	}
	want, err := pristine.Next(50)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("restored stream diverged from the pristine stream (%d bytes)", len(want))
	}
}
