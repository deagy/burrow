package runner

// Unit witnesses for the ESP data-plane rekey lane (owner's ruling of
// 2026-12-13): the sequence gating (no OUT-policy switch before the peer's
// confirm), the EEXIST refusal (never success), the SPI flip-flop across two
// rekeys, the wrong-kind refusal, and the selector-scoped teardown that still
// reaches everything after a rekey. The installer seam is the fake from
// espsession_test.go; the sealed control stream is a fake that mirrors the
// caller-owned-copy KeyState contract.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/tunnel"
)

// fakeRekeyConn is the sealed control stream surface for the rekey unit tests:
// KeyState hands out a FRESH copy of the seed on every call (the caller-owned
// copy contract — the watcher zeroizes what it got), and Write decodes and
// captures the keying records so a test can witness the send-first order.
type fakeRekeyConn struct {
	mu     sync.Mutex
	epoch  uint32
	seed   []byte
	writes []tunnel.ESPKeyRecord
}

func (f *fakeRekeyConn) setKeyState(epoch uint32, seed []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.epoch = epoch
	f.seed = append([]byte(nil), seed...)
}

// KeyState returns a fresh copy each call, mirroring the production contract:
// the caller owns the copy and zeroizes it after deriving the ESP SA keys.
func (f *fakeRekeyConn) KeyState() (uint32, []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]byte, len(f.seed))
	copy(out, f.seed)
	return f.epoch, out
}

func (f *fakeRekeyConn) Write(p []byte) (int, error) {
	rec, err := tunnel.DecodeESPKeyRecord(p)
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, rec)
	return len(p), nil
}

func (f *fakeRekeyConn) written() []tunnel.ESPKeyRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]tunnel.ESPKeyRecord(nil), f.writes...)
}

// espRekeyTestSpec is the shared rekey spec for the unit tests: the same dummy
// outer/inner geometry as the session tests, a 32-octet seed, one ownership
// range with room for both SA reqid pairs, and fast timing overrides so the
// grace window and the peer waits do not stretch the tests.
func espRekeyTestSpec(role ESPRole, conn espKeyStateConn, inst ESPInstaller, recs <-chan tunnel.ESPKeyRecord) espRekeySpec {
	return espRekeySpec{
		Ctx:                 context.Background(),
		Conn:                conn,
		Recs:                recs,
		Installer:           inst,
		Role:                role,
		OuterLocal:          netip.MustParseAddr("10.98.0.1"),
		OuterRemote:         netip.MustParseAddr("10.98.0.2"),
		ClientInnerV4:       netip.MustParseAddr("10.98.1.1"),
		ServerInnerV4:       netip.MustParseAddr("10.98.1.2"),
		Attach:              xfrm.AttachSpec{IFID: 1234},
		Selector:            xfrm.Selector{Lo: 100, Hi: 150, IfID: 1234},
		EncapSport:          4500,
		EncapDstPort:        4500,
		SoftLifetimeSeconds: 3600,
		HardLifetimeSeconds: 7200,
		OwnSPI:              0x11110001,
		PeerSPI:             0x22220002,
		GraceWindow:         50 * time.Millisecond,
		PeerSyncTimeout:     2 * time.Second,
		SwitchedTimeout:     2 * time.Second,
	}
}

// newRekeyTestWatcher builds a watcher directly (no goroutine) so the tests
// drive reprogram synchronously or observe it mid-exchange.
func newRekeyTestWatcher(spec espRekeySpec) *espRekeyWatcher {
	return &espRekeyWatcher{
		spec:      spec,
		done:      make(chan struct{}),
		finished:  make(chan struct{}),
		liveIdx:   0,
		lastEpoch: 0,
	}
}

// espRekeyWaitFor polls cond until it holds or the deadline expires. The
// condition decides when to proceed — never a fixed sleep before asserting.
func espRekeyWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func espRekeySeed(fill byte) []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = fill + byte(i)
	}
	return seed
}

// TestESPRekeySwitchGatedOnPeerConfirm witnesses the peer-sync gating: the OUT
// policy template never moves before the peer's confirm record arrives. The
// exchange is parked mid-run on the confirm read; at that point the new SA
// pair is installed and the confirm has gone out, but the OUT switch must not
// have happened yet. Delivering the confirm releases the gate. A mutation that
// switches before the confirm read turns this test red.
func TestESPRekeySwitchGatedOnPeerConfirm(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)
	w := newRekeyTestWatcher(spec)
	defer close(w.done)

	seed := espRekeySeed(7)
	peerSPI := uint32(0xABCD0002)
	oldOwnSPI, oldPeerSPI := spec.OwnSPI, spec.PeerSPI

	errCh := make(chan error, 1)
	go func() { errCh <- w.reprogram(1, seed) }()

	// Deliver the peer's announce: the exchange installs the new pair (IN
	// first, then OUT) and writes its confirm, then parks on the peer's
	// confirm read.
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: peerSPI}

	espRekeyWaitFor(t, "new SA pair installed and confirm sent", func() bool {
		fake.mu.Lock()
		nSas := len(fake.sas)
		fake.mu.Unlock()
		return nSas == 2 && len(conn.written()) >= 2
	})

	// Gating witness: at this point the exchange is parked on the peer's
	// confirm — the OUT policy must not have moved yet.
	fake.mu.Lock()
	updates := append([]int(nil), fake.outUpdates...)
	fake.mu.Unlock()
	if len(updates) != 0 {
		t.Fatalf("OUT policy switched before the peer's confirm arrived: updates=%v", updates)
	}

	// The send-first order: announce, then confirm — both carrying the new
	// own SPI.
	writes := conn.written()
	if writes[0].Kind != tunnel.ESPKeyKindAnnounce {
		t.Errorf("first record kind = %d, want announce", writes[0].Kind)
	}
	if writes[1].Kind != tunnel.ESPKeyKindConfirm {
		t.Errorf("second record kind = %d, want confirm", writes[1].Kind)
	}
	newOwnSPI := writes[0].SPI
	if writes[1].SPI != newOwnSPI {
		t.Errorf("confirm SPI = %#08x, want the announced SPI %#08x", writes[1].SPI, newOwnSPI)
	}

	// The IN SA installs FIRST (peer direction), the OUT SA second (own
	// direction): server role owns s2c, peer owns c2s.
	fake.mu.Lock()
	inSA, outSA := fake.sas[0], fake.sas[1]
	fake.mu.Unlock()
	if inSA.ReqID != spec.Selector.Lo+3 {
		t.Errorf("IN SA reqid = %d, want %d (installed first)", inSA.ReqID, spec.Selector.Lo+3)
	}
	if inSA.SPI != peerSPI {
		t.Errorf("IN SA SPI = %#08x, want the peer's announced SPI %#08x", inSA.SPI, peerSPI)
	}
	if inSA.Direction != xfrm.DirectionC2S {
		t.Errorf("IN SA direction = %d, want c2s (%d): the peer's direction", inSA.Direction, xfrm.DirectionC2S)
	}
	if outSA.ReqID != spec.Selector.Lo+2 {
		t.Errorf("OUT SA reqid = %d, want %d", outSA.ReqID, spec.Selector.Lo+2)
	}
	if outSA.SPI != newOwnSPI {
		t.Errorf("OUT SA SPI = %#08x, want the fresh random SPI %#08x", outSA.SPI, newOwnSPI)
	}

	// Deliver the peer's confirm (releases the gate) and the peer's switched
	// record (the both-ends acknowledgement), pre-buffered so the exchange
	// picks them up as it advances.
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: peerSPI}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("reprogram: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("rekey exchange never completed")
	}

	// After the confirm: the OUT template switched to the new reqid, the
	// switched record went out, and the old pair was deleted by exact
	// identity after the grace window.
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.outUpdates) != 1 || fake.outUpdates[0] != spec.Selector.Lo+2 {
		t.Errorf("outUpdates = %v, want exactly [%d]", fake.outUpdates, spec.Selector.Lo+2)
	}
	wantDeletes := []recordedSAOneDelete{
		{reqid: spec.Selector.Lo, spi: oldOwnSPI},
		{reqid: spec.Selector.Lo + 1, spi: oldPeerSPI},
	}
	if len(fake.saOneDeletes) != 2 {
		t.Fatalf("saOneDeletes = %v, want the two old-pair deletions", fake.saOneDeletes)
	}
	for i, want := range wantDeletes {
		got := fake.saOneDeletes[i]
		if got.reqid != want.reqid || got.spi != want.spi {
			t.Errorf("delete[%d] = %+v, want %+v", i, got, want)
		}
	}
	writes = conn.written()
	if len(writes) != 3 || writes[2].Kind != tunnel.ESPKeyKindSwitched {
		t.Fatalf("record order = %v, want announce/confirm/switched", writes)
	}
	if w.liveIdx != 1 {
		t.Errorf("liveIdx = %d, want 1 (the new pair is live)", w.liveIdx)
	}
	if w.spec.OwnSPI != newOwnSPI {
		t.Errorf("OwnSPI = %#08x, want the new SPI %#08x", w.spec.OwnSPI, newOwnSPI)
	}
	if w.spec.PeerSPI != peerSPI {
		t.Errorf("PeerSPI = %#08x, want the peer's SPI %#08x", w.spec.PeerSPI, peerSPI)
	}
}

// eexistESPInstaller refuses every SA install with an EEXIST-wrapped error,
// mirroring the kernel's NLM_F_EXCL answer: EEXIST is NEVER success.
type eexistESPInstaller struct {
	*fakeESPInstaller
}

func (e *eexistESPInstaller) InstallSA(mat xfrm.SAMaterial) error {
	return fmt.Errorf("fake: state update refused: %w", syscall.EEXIST)
}

// TestESPRekeyEEXISTRefusal witnesses that an EEXIST install answer is named as
// an install failure rather than treated as "already there": the watcher logs
// the `rekey-failed` class naming EEXIST, the old pair stays untouched, and no
// OUT switch happens.
func TestESPRekeyEEXISTRefusal(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &eexistESPInstaller{fakeESPInstaller: &fakeESPInstaller{}}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)

	var logMu sync.Mutex
	var logs []string
	spec.Logf = func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		logs = append(logs, fmt.Sprintf(format, args...))
	}

	w := newRekeyTestWatcher(spec)
	defer w.stop()
	go w.run()

	seed := espRekeySeed(11)
	conn.setKeyState(1, seed)
	peerSPI := uint32(0xABCD0003)
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: peerSPI}

	espRekeyWaitFor(t, "named rekey-failed log carrying EEXIST", func() bool {
		logMu.Lock()
		defer logMu.Unlock()
		for _, line := range logs {
			if strings.Contains(line, "state=rekey-failed") && strings.Contains(line, "EEXIST") {
				return true
			}
		}
		return false
	})

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.sas) != 0 {
		t.Errorf("installed SAs = %d, want 0 (the refusal came on the first install)", len(fake.sas))
	}
	if len(fake.outUpdates) != 0 {
		t.Errorf("outUpdates = %v, want empty (no switch on a refused install)", fake.outUpdates)
	}
	if len(fake.saOneDeletes) != 0 {
		t.Errorf("saOneDeletes = %v, want empty (nothing was installed to remove)", fake.saOneDeletes)
	}
}

// TestESPRekeySPIFlipFlopAcrossTwoRekeys witnesses the rollover flip-flop: two
// successive rekeys draw fresh random SPIs (unrelated values, no derivable
// ordering, zero refused) and the reqid pairs alternate between the two carried
// indices, so the old pair of each exchange is deleted by exact identity.
func TestESPRekeySPIFlipFlopAcrossTwoRekeys(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 16)
	spec := espRekeyTestSpec(ESPRoleClient, conn, fake, recs)
	w := newRekeyTestWatcher(spec)
	defer close(w.done)

	seed := espRekeySeed(3)
	oldOwnSPI, oldPeerSPI := spec.OwnSPI, spec.PeerSPI
	peerSPI1, peerSPI2 := uint32(0xAAAA0001), uint32(0xBBBB0002)

	// First rekey (epoch 1): live pair at index 0, new pair at index 1.
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: peerSPI1}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: peerSPI1}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: peerSPI1}
	if err := w.reprogram(1, seed); err != nil {
		t.Fatalf("first reprogram: %v", err)
	}

	firstWrites := conn.written()
	firstOwnSPI := firstWrites[0].SPI

	// Second rekey (epoch 2): flip-flop back to index 0.
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: peerSPI2}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: peerSPI2}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: peerSPI2}
	if err := w.reprogram(2, seed); err != nil {
		t.Fatalf("second reprogram: %v", err)
	}

	allWrites := conn.written()
	secondOwnSPI := allWrites[3].SPI

	fake.mu.Lock()
	defer fake.mu.Unlock()

	// The reqid pairs alternate: first exchange installs OUT at Lo+2 / IN at
	// Lo+3 (client role: OUT carries c2s), second installs OUT at Lo+0 / IN at
	// Lo+1.
	if len(fake.sas) != 4 {
		t.Fatalf("installed SAs = %d, want 4 (two pairs)", len(fake.sas))
	}
	wantReqIDs := []int{
		spec.Selector.Lo + 3, // first IN
		spec.Selector.Lo + 2, // first OUT
		spec.Selector.Lo + 1, // second IN
		spec.Selector.Lo + 0, // second OUT
	}
	for i, want := range wantReqIDs {
		if fake.sas[i].ReqID != want {
			t.Errorf("SA[%d] reqid = %d, want %d", i, fake.sas[i].ReqID, want)
		}
	}

	// The SPIs are fresh random draws: non-zero, distinct across the two
	// rekeys, with no derivable ordering between them.
	if firstOwnSPI == 0 || secondOwnSPI == 0 {
		t.Errorf("SPIs = %#08x / %#08x, want both non-zero", firstOwnSPI, secondOwnSPI)
	}
	if firstOwnSPI == secondOwnSPI {
		t.Errorf("SPIs repeated across rekeys: %#08x — each rekey must draw a fresh SPI", firstOwnSPI)
	}
	if fake.sas[1].SPI != firstOwnSPI || fake.sas[3].SPI != secondOwnSPI {
		t.Errorf("OUT SA SPIs = %#08x / %#08x, want the announced SPIs", fake.sas[1].SPI, fake.sas[3].SPI)
	}

	// Each exchange deleted exactly the OLD pair by exact identity.
	wantDeletes := []recordedSAOneDelete{
		{reqid: spec.Selector.Lo, spi: oldOwnSPI},
		{reqid: spec.Selector.Lo + 1, spi: oldPeerSPI},
		{reqid: spec.Selector.Lo + 2, spi: firstOwnSPI},
		{reqid: spec.Selector.Lo + 3, spi: peerSPI1},
	}
	if len(fake.saOneDeletes) != len(wantDeletes) {
		t.Fatalf("saOneDeletes = %v, want %v", fake.saOneDeletes, wantDeletes)
	}
	for i, want := range wantDeletes {
		if fake.saOneDeletes[i] != want {
			t.Errorf("delete[%d] = %+v, want %+v", i, fake.saOneDeletes[i], want)
		}
	}

	// The live index flipped back: after two rekeys the session rides the
	// original reqid pair again.
	if w.liveIdx != 0 {
		t.Errorf("liveIdx = %d, want 0 (flipped back after two rekeys)", w.liveIdx)
	}
}

// TestESPRekeyWrongKindRefusal witnesses the kind gate on the confirm read: a
// peer that answers with the wrong kind fails the exchange by name — no OUT
// switch, the new pair removed, the old keys kept.
func TestESPRekeyWrongKindRefusal(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)
	w := newRekeyTestWatcher(spec)
	defer close(w.done)

	seed := espRekeySeed(5)
	peerSPI := uint32(0xCCCC0004)

	// The peer's announce is correct; its "confirm" answer carries the switched
	// kind instead — the gate refuses by name.
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: peerSPI}

	err := w.reprogram(1, seed)
	if err == nil {
		t.Fatal("reprogram succeeded on a wrong-kind confirm, want a named refusal")
	}
	if !strings.Contains(err.Error(), "want confirm") || !strings.Contains(err.Error(), "switched") {
		t.Errorf("error = %v, want it to name the wrong kind and the expected kind", err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.outUpdates) != 0 {
		t.Errorf("outUpdates = %v, want empty (no switch on a refused confirm)", fake.outUpdates)
	}
	newOwnSPI := conn.written()[0].SPI
	wantDeletes := []recordedSAOneDelete{
		{reqid: spec.Selector.Lo + 2, spi: newOwnSPI},
		{reqid: spec.Selector.Lo + 3, spi: peerSPI},
	}
	if len(fake.saOneDeletes) != len(wantDeletes) {
		t.Fatalf("saOneDeletes = %v, want the new-pair removal %v", fake.saOneDeletes, wantDeletes)
	}
	for i, want := range wantDeletes {
		if fake.saOneDeletes[i] != want {
			t.Errorf("delete[%d] = %+v, want %+v", i, fake.saOneDeletes[i], want)
		}
	}
	// The old keys are kept: the live pair and the old SPIs are untouched.
	if w.liveIdx != 0 {
		t.Errorf("liveIdx = %d, want 0 (the old pair stays live)", w.liveIdx)
	}
	if w.spec.OwnSPI != 0x11110001 || w.spec.PeerSPI != 0x22220002 {
		t.Errorf("SPIs = %#08x / %#08x, want the old pair kept", w.spec.OwnSPI, w.spec.PeerSPI)
	}
}

// TestESPRekeyTeardownDeletesBySelectorAfterRekey witnesses that after a
// rekey, the selector-scoped teardown still reaches everything: the rollback
// deletes by selector alone, and every SA the rekey installed falls inside the
// ownership range with the xfrm-interface binding.
func TestESPRekeyTeardownDeletesBySelectorAfterRekey(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleClient, conn, fake, recs)
	w := newRekeyTestWatcher(spec)
	defer close(w.done)

	seed := espRekeySeed(9)
	peerSPI := uint32(0xDDDD0005)
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: peerSPI}
	if err := w.reprogram(1, seed); err != nil {
		t.Fatalf("reprogram: %v", err)
	}

	// The selector-scoped teardown after the rekey.
	rollbackESPInstall(fake, w.spec.Selector)

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deleteSACalls != 1 || fake.deletePolicyCalls != 1 {
		t.Errorf("teardown calls: DeleteSA=%d DeletePolicy=%d, want 1/1", fake.deleteSACalls, fake.deletePolicyCalls)
	}
	for i, sa := range fake.sas {
		if sa.ReqID < spec.Selector.Lo || sa.ReqID > spec.Selector.Hi {
			t.Errorf("SA[%d] reqid %d outside the ownership range [%d, %d]", i, sa.ReqID, spec.Selector.Lo, spec.Selector.Hi)
		}
		if sa.Ifid != uint32(spec.Attach.IFID) {
			t.Errorf("SA[%d] if_id = %d, want %d", i, sa.Ifid, spec.Attach.IFID)
		}
	}
	// The outer geometry: OUT SA carries the outer pair as-is, the IN SA
	// swapped.
	out := fake.sas[1]
	if out.Src != spec.OuterLocal || out.Dst != spec.OuterRemote {
		t.Errorf("OUT SA outer pair = %v -> %v, want %v -> %v", out.Src, out.Dst, spec.OuterLocal, spec.OuterRemote)
	}
	in := fake.sas[0]
	if in.Src != spec.OuterRemote || in.Dst != spec.OuterLocal {
		t.Errorf("IN SA outer pair = %v -> %v, want the swapped %v -> %v", in.Src, in.Dst, spec.OuterRemote, spec.OuterLocal)
	}
}

// TestESPRekeyGraceWindowKeepsOldPairAlive witnesses the grace window at the
// unit level: after the OUT switch lands and the switched record went out, the
// old pair stays alive until the grace window elapses, then is deleted by
// exact identity. The exchange parks on the grace timer with the old pair
// still under the selector; a mutation that deletes the old pair at switch
// time has already deleted here and turns this test red by name. (The root
// witness carries the kernel-level twin of this witness; this unit twin is the
// demonstration vehicle while the root witness is blocked by a pre-existing
// pkg/tunnel derivation bug outside this lane's scope.)
func TestESPRekeyGraceWindowKeepsOldPairAlive(t *testing.T) {
	conn := &fakeRekeyConn{}
	fake := &fakeESPInstaller{}
	recs := make(chan tunnel.ESPKeyRecord, 8)
	spec := espRekeyTestSpec(ESPRoleServer, conn, fake, recs)
	// A long grace window keeps the parked exchange observable mid-window.
	spec.GraceWindow = 2 * time.Second
	w := newRekeyTestWatcher(spec)
	defer close(w.done)

	seed := espRekeySeed(9)
	peerSPI := uint32(0xABCD0003)
	oldOwnSPI, oldPeerSPI := spec.OwnSPI, spec.PeerSPI

	errCh := make(chan error, 1)
	go func() { errCh <- w.reprogram(1, seed) }()

	// Deliver the peer's announce: the exchange installs the new pair and
	// writes its confirm, then parks on the peer's confirm read.
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: peerSPI}

	espRekeyWaitFor(t, "new SA pair installed and confirm sent", func() bool {
		fake.mu.Lock()
		nSas := len(fake.sas)
		fake.mu.Unlock()
		return nSas == 2 && len(conn.written()) >= 2
	})

	// Deliver the peer's confirm (releases the gate) and the peer's switched
	// record, pre-buffered so the exchange picks them up as it advances.
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: peerSPI}
	recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: peerSPI}

	// Wait for the switch to land: the switched record went out third.
	espRekeyWaitFor(t, "the switch landed (switched record sent)", func() bool {
		return len(conn.written()) >= 3
	})

	// Grace witness: the old pair must still be alive while the grace window
	// runs — inbound traffic on the old SPI drains before the deletion.
	fake.mu.Lock()
	deletes := append([]recordedSAOneDelete(nil), fake.saOneDeletes...)
	fake.mu.Unlock()
	if len(deletes) != 0 {
		t.Fatalf("old pair deleted before the grace window elapsed: saOneDeletes=%v", deletes)
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("reprogram: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("rekey exchange never completed")
	}

	// After the grace window: the old pair was deleted by exact identity.
	fake.mu.Lock()
	defer fake.mu.Unlock()
	wantDeletes := []recordedSAOneDelete{
		{reqid: spec.Selector.Lo, spi: oldOwnSPI},
		{reqid: spec.Selector.Lo + 1, spi: oldPeerSPI},
	}
	if len(fake.saOneDeletes) != 2 {
		t.Fatalf("saOneDeletes = %v, want the two old-pair deletions after grace", fake.saOneDeletes)
	}
	for i, want := range wantDeletes {
		got := fake.saOneDeletes[i]
		if got.reqid != want.reqid || got.spi != want.spi {
			t.Errorf("delete[%d] = %+v, want %+v", i, got, want)
		}
	}
}

// TestESPRekeyFlagSetDuringReprogramAndClearedOnEveryExitPath witnesses the
// rekey-in-progress signal (owner's ruling of 2026-12-14 follow-up) across
// every reprogram exit path: the flag is set for the whole cycle — observable
// mid-exchange, while the pair is parked on the peer's confirm — and the defer
// clears it on success, on a named failure (EEXIST refusal, wrong-kind
// refusal), and when the grace window is interrupted by stop or context
// cancellation. A mutation that drops the set or the defer turns these red.
func TestESPRekeyFlagSetDuringReprogramAndClearedOnEveryExitPath(t *testing.T) {
	t.Run("set during the cycle and cleared on success", func(t *testing.T) {
		conn := &fakeRekeyConn{}
		fake := &fakeESPInstaller{}
		recs := make(chan tunnel.ESPKeyRecord, 8)
		spec := espRekeyTestSpec(ESPRoleClient, conn, fake, recs)
		w := newRekeyTestWatcher(spec)
		defer close(w.done)

		if w.rekeyInProgress() {
			t.Fatal("flag must start down before any rekey cycle")
		}
		errCh := make(chan error, 1)
		go func() { errCh <- w.reprogram(1, espRekeySeed(3)) }()
		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: uint32(0xAAAA0001)}

		// Mid-exchange: the new pair is installed and the exchange is parked
		// on the peer's confirm read — the flag must be UP.
		espRekeyWaitFor(t, "new SA pair installed and confirm sent", func() bool {
			fake.mu.Lock()
			nSas := len(fake.sas)
			fake.mu.Unlock()
			return nSas == 2 && len(conn.written()) >= 2
		})
		if !w.rekeyInProgress() {
			t.Fatal("flag must be up while a reprogram cycle is running")
		}

		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: uint32(0xAAAA0001)}
		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: uint32(0xAAAA0001)}
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("reprogram: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("reprogram did not complete")
		}
		if w.rekeyInProgress() {
			t.Fatal("flag must be cleared when the cycle finishes successfully")
		}
	})

	t.Run("cleared on EEXIST refusal", func(t *testing.T) {
		conn := &fakeRekeyConn{}
		fake := &fakeESPInstaller{}
		recs := make(chan tunnel.ESPKeyRecord, 8)
		spec := espRekeyTestSpec(ESPRoleClient, conn, &eexistESPInstaller{fake}, recs)
		w := newRekeyTestWatcher(spec)
		defer close(w.done)

		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: uint32(0xAAAA0001)}
		err := w.reprogram(1, espRekeySeed(3))
		if err == nil {
			t.Fatal("EEXIST refusal must fail the cycle")
		}
		if !errors.Is(err, syscall.EEXIST) {
			t.Fatalf("error = %v, want it to name EEXIST", err)
		}
		if w.rekeyInProgress() {
			t.Fatal("flag must be cleared when the cycle fails")
		}
	})

	t.Run("cleared on wrong-kind refusal", func(t *testing.T) {
		conn := &fakeRekeyConn{}
		fake := &fakeESPInstaller{}
		recs := make(chan tunnel.ESPKeyRecord, 8)
		spec := espRekeyTestSpec(ESPRoleClient, conn, fake, recs)
		w := newRekeyTestWatcher(spec)
		defer close(w.done)

		// The peer's confirm slot carries a switched record: the kind gate
		// refuses the cycle.
		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: uint32(0xAAAA0001)}
		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: uint32(0xAAAA0001)}
		err := w.reprogram(1, espRekeySeed(3))
		if err == nil {
			t.Fatal("wrong-kind confirm must fail the cycle")
		}
		if w.rekeyInProgress() {
			t.Fatal("flag must be cleared when the cycle fails")
		}
	})

	t.Run("cleared when the cycle is interrupted by stop", func(t *testing.T) {
		conn := &fakeRekeyConn{}
		fake := &fakeESPInstaller{}
		recs := make(chan tunnel.ESPKeyRecord, 8)
		spec := espRekeyTestSpec(ESPRoleClient, conn, fake, recs)
		spec.GraceWindow = 2 * time.Second // the grace window stays open for the interrupt
		w := newRekeyTestWatcher(spec)

		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: uint32(0xAAAA0001)}
		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: uint32(0xAAAA0001)}
		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: uint32(0xAAAA0001)}
		errCh := make(chan error, 1)
		go func() { errCh <- w.reprogram(1, espRekeySeed(3)) }()

		// Let the cycle run until the switched record has gone out and the OUT
		// policy moved — the exchange is in its final stretch (peer-switched
		// read, then the grace window) — then stop the session mid-cycle.
		espRekeyWaitFor(t, "switched record sent and OUT policy moved", func() bool {
			fake.mu.Lock()
			nUpdates := len(fake.outUpdates)
			fake.mu.Unlock()
			return nUpdates >= 1 && len(conn.written()) >= 3
		})
		close(w.done)
		select {
		case err := <-errCh:
			_ = err
		case <-time.After(10 * time.Second):
			t.Fatal("reprogram did not exit after stop")
		}
		if w.rekeyInProgress() {
			t.Fatal("flag must be cleared when the cycle exits on stop — every exit path clears it")
		}
	})

	t.Run("cleared when the cycle is interrupted by context cancellation", func(t *testing.T) {
		conn := &fakeRekeyConn{}
		fake := &fakeESPInstaller{}
		recs := make(chan tunnel.ESPKeyRecord, 8)
		spec := espRekeyTestSpec(ESPRoleClient, conn, fake, recs)
		spec.GraceWindow = 2 * time.Second // the grace window stays open for the interrupt
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		spec.Ctx = ctx
		w := newRekeyTestWatcher(spec)

		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: uint32(0xAAAA0001)}
		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: uint32(0xAAAA0001)}
		recs <- tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: uint32(0xAAAA0001)}
		errCh := make(chan error, 1)
		go func() { errCh <- w.reprogram(1, espRekeySeed(3)) }()

		espRekeyWaitFor(t, "switched record sent and OUT policy moved", func() bool {
			fake.mu.Lock()
			nUpdates := len(fake.outUpdates)
			fake.mu.Unlock()
			return nUpdates >= 1 && len(conn.written()) >= 3
		})
		cancel() // the context dies mid-cycle
		select {
		case err := <-errCh:
			_ = err
		case <-time.After(10 * time.Second):
			t.Fatal("reprogram did not exit after context cancellation")
		}
		if w.rekeyInProgress() {
			t.Fatal("flag must be cleared when the cycle exits on context cancellation — every exit path clears it")
		}
	})
}

// TestESPRekeyAskFlagLifecycle witnesses the ask-side of the signal: a
// successful ask raises the flag (the cycle that follows clears it), the benign
// ErrRekeyInProgress keeps it up (the in-flight cycle owns the clear), a failed
// ask lowers it again (no planned churn is underway), and an end without an ask
// lane leaves it untouched.
func TestESPRekeyAskFlagLifecycle(t *testing.T) {
	newAskWatcher := func(ask func(context.Context) error) *espRekeyWatcher {
		conn := &fakeRekeyConn{}
		fake := &fakeESPInstaller{}
		recs := make(chan tunnel.ESPKeyRecord, 8)
		spec := espRekeyTestSpec(ESPRoleClient, conn, fake, recs)
		spec.AskRekey = ask
		w := newRekeyTestWatcher(spec)
		return w
	}

	t.Run("successful ask raises the flag", func(t *testing.T) {
		w := newAskWatcher(func(context.Context) error { return nil })
		w.askRekey("soft-expiry")
		if !w.rekeyInProgress() {
			t.Fatal("a successful ask must raise the rekey-in-progress flag")
		}
	})

	t.Run("benign in-progress ask keeps the flag up", func(t *testing.T) {
		w := newAskWatcher(func(context.Context) error { return tunnel.ErrRekeyInProgress })
		w.askRekey("expire-hint-soft")
		if !w.rekeyInProgress() {
			t.Fatal("ErrRekeyInProgress is benign: the in-flight cycle owns the clear, the flag stays up")
		}
	})

	t.Run("failed ask lowers the flag", func(t *testing.T) {
		w := newAskWatcher(func(context.Context) error { return errors.New("ask failed") })
		w.askRekey("hard-expiry-rescue")
		if w.rekeyInProgress() {
			t.Fatal("a failed ask means no planned churn is underway: the flag must go down")
		}
	})

	t.Run("no ask lane leaves the flag untouched", func(t *testing.T) {
		w := newAskWatcher(nil)
		w.askRekey("soft-expiry")
		if w.rekeyInProgress() {
			t.Fatal("an end without an ask lane never raises the flag")
		}
	})
}
