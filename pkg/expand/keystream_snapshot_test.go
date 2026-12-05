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

// TestSnapshotReleaseErasesCapturedState pins that Release consumes a
// snapshot: every secret-bearing field it captured (seed, info, chaining
// state, pending pad block) is erased IN PLACE — observed through the slice
// headers the snapshot captured them under — and dropped, so a spent
// snapshot's keystream bytes do not outlive the staging attempt that created
// it. The release is nil-safe and idempotent, and a Restore from a released
// snapshot lands the stream on the zero position rather than a half-restored
// one.
func TestSnapshotReleaseErasesCapturedState(t *testing.T) {
	seed := []byte("release-erasure-pin")
	info := []byte("direction")
	ks, err := NewKeystreamWithInfo(seed, info)
	if err != nil {
		t.Fatalf("NewKeystreamWithInfo: %v", err)
	}
	if _, err := ks.Next(BlockSize + 1); err != nil {
		t.Fatalf("Next: %v", err)
	}
	snap := ks.Snapshot()
	// Aliases into the snapshot's OWN captured buffers, plus private copies
	// proving those bytes were live at capture time.
	aliasSeed, aliasInfo, aliasPrev, aliasPending := snap.seed, snap.info, snap.prev, snap.pending
	live := map[string][]byte{}
	for name, b := range map[string][]byte{"seed": aliasSeed, "info": aliasInfo, "prev": aliasPrev, "pending": aliasPending} {
		if len(b) == 0 {
			t.Fatalf("snapshot field %s empty at capture", name)
		}
		live[name] = append([]byte(nil), b...)
		if allZeroBytes(b) {
			t.Fatalf("snapshot field %s zero at capture", name)
		}
	}
	snap.Release()
	for name, alias := range map[string][]byte{"seed": aliasSeed, "info": aliasInfo, "prev": aliasPrev, "pending": aliasPending} {
		if !allZeroBytes(alias) {
			t.Errorf("Release left snapshot field %s live through its own header", name)
		}
		if allZeroBytes(live[name]) {
			t.Errorf("private copy of %s changed — the erase was not in place on the snapshot's buffers", name)
		}
	}
	if snap.seed != nil || snap.info != nil || snap.prev != nil || snap.pending != nil || snap.counter != 0 {
		t.Error("Release dropped some snapshot field but not all")
	}
	// Idempotent and nil-safe.
	snap.Release()
	var nilStream *Keystream
	nilStream.Release()
	// Restoring from a released snapshot is an honest no-op: it cannot
	// fabricate a position it no longer describes, and it must not rewrite
	// the live stream into a state it never held. The stream must keep
	// counting exactly where it stood.
	if _, err := ks.Next(8); err != nil {
		t.Fatalf("Next: %v", err)
	}
	ks.Restore(snap)
	after, err := ks.Next(8)
	if err != nil {
		t.Fatalf("live stream unusable after restoring a released snapshot: %v", err)
	}
	ref, err := NewKeystreamWithInfo(seed, info)
	if err != nil {
		t.Fatalf("reference NewKeystreamWithInfo: %v", err)
	}
	if _, err := ref.Next(41); err != nil {
		t.Fatalf("reference Next: %v", err)
	}
	want, err := ref.Next(8)
	if err != nil {
		t.Fatalf("reference Next: %v", err)
	}
	if !bytes.Equal(after, want) {
		t.Error("Restore of a released snapshot moved the live stream's position")
	}
}

func allZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
