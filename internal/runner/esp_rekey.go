package runner

// ESP data-plane rekey reprogramming (AK3a): the kernel SA pair behind an ESP
// session is reprogrammed losslessly when the sealed tunnel commits a new
// rekey epoch. The ruling (owner's ruling of 2026-12-13) pins the sequence:
//
//  1. Derive the new SA pair from the CURRENT epoch's chain seed with a fresh
//     random SPI (SPI 0 is reserved-invalid and refused; each rekey draws a new
//     SPI, so successive rekeys carry unrelated SPI values — the rollover
//     flip-flop between the two carried values).
//  2. Install the new inbound SA FIRST, then the new outbound SA. The old SA
//     pair stays live and untouched during the exchange.
//  3. Exchange keying records over the sealed control channel (announce → peer
//     announce → confirm → peer confirm → switched → peer switched), reusing
//     the WriteESPKeyRecord/ReadESPKeyRecord discipline of the initial exchange.
//  4. Switch the OUT policy template to the new outbound reqid ONLY after the
//     peer confirms the new-SPI install (peer-sync gating). A peer-sync timeout
//     means: do NOT switch, DELSA the new pair, keep the old keys, and name the
//     failure `rekey-failed` in the logs.
//  5. Grace window: inbound keeps BOTH SPIs (inbound ESP decapsulation selects
//     the SA by SPI, so both the old and the new inbound SAs stay acceptable).
//     The old pair is deleted only after the peer's switched acknowledgement
//     plus a local timer backstop.
//
// Both ends run symmetric watchers: each side reacts to its own Conn epoch
// commit and sends its announce first, exactly like the initial exchange. The
// userspace data plane is byte-identical — no adapter, no watcher, rekey path
// unchanged — and the stdio path is untouched.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// Timing constants for the ESP rekey lane. The spec pins no numbers, so these
// are interpretations anchored on the house precedents: rekeyRequestTimeout=10s
// (lifecycle.go), InnerAddrPeekDeadline=1s (espclient.go). The peer-sync and
// switched waits bound a peer that never answers; the grace window keeps the
// old pair alive long enough for in-flight packets to drain.
const (
	// espRekeyPollInterval is how often the watcher polls the Conn's key state.
	espRekeyPollInterval = 500 * time.Millisecond
	// espRekeyPeerSyncTimeout bounds waiting for the peer's announce and
	// confirm: a peer that never answers fails the exchange by name.
	espRekeyPeerSyncTimeout = 10 * time.Second
	// espRekeySwitchedTimeout bounds waiting for the peer's switched record
	// (the both-ends-switched acknowledgement).
	espRekeySwitchedTimeout = 10 * time.Second
	// espRekeyGraceWindow keeps the old SA pair alive after the switch, so
	// in-flight packets on the old SPI can drain before the old pair is deleted.
	espRekeyGraceWindow = 5 * time.Second
	// espRekeyRecsCap is the record channel capacity: serialized exchanges with
	// at most three records each, so a cap of 32 never overflows in practice.
	espRekeyRecsCap = 32
	// espAcquireWindow bounds one ACQUIRE rate-limiting window: XFRM_MSG_ACQUIRE
	// bursts are counted per window and reported as ONE named summary line with
	// the suppressed count, so a storm neither floods the log nor spins CPU.
	// EXPIRE events are NOT rate-limited — each one is actionable.
	espAcquireWindow = time.Second
	// espExpiryRescueTimeout bounds the wait for an epoch advance after a hard
	// expiry found the SA gone: the ask goes out, and if the peer commits a new
	// epoch within this bound the reprogram rescues the session; past the bound
	// the session ends by the named sa-expired class.
	espExpiryRescueTimeout = 10 * time.Second
)

// espKeyStateConn is the surface the rekey watcher needs from the sealed
// control stream: the key-state snapshot (epoch + chain seed) and the write
// path the keying records ride. *tunnel.Conn satisfies it directly.
type espKeyStateConn interface {
	KeyState() (epoch uint32, seed []byte)
	Write(p []byte) (int, error)
}

// espRekeySpec is everything one side's rekey watcher needs: the sealed control
// stream, the record channel the peer's keying records arrive on, the installer
// seam, the role, the outer/inner geometry, the ownership selector, the encap
// ports and lifetimes, and the CURRENT (old) SPI pair the exchange replaces.
type espRekeySpec struct {
	// Ctx bounds the watcher; cancellation ends it cleanly.
	Ctx context.Context
	// Conn is the sealed control stream: key-state snapshot + record writes.
	Conn espKeyStateConn
	// Recs carries the peer's keying records (dispatched by the daemon adapter
	// or the client drain interception). The watcher never reads Conn directly.
	Recs <-chan tunnel.ESPKeyRecord
	// Installer is the install seam the exchange installs through.
	Installer ESPInstaller
	// Role decides which announced SPI is the C2S one (direction pairing).
	Role ESPRole
	// OuterLocal and OuterRemote are the outer peer addresses the SAs ride
	// between: the outbound SA carries them as-is, the inbound SA swapped.
	OuterLocal  netip.Addr
	OuterRemote netip.Addr
	// ClientInnerV4/ClientInnerV6 are this side's assigned inner addresses;
	// ServerInnerV4/ServerInnerV6 are the peer's inner endpoints.
	ClientInnerV4 netip.Addr
	ClientInnerV6 netip.Addr
	ServerInnerV4 netip.Addr
	ServerInnerV6 netip.Addr
	// Attach is the xfrm-interface binding every policy pair carries.
	Attach xfrm.AttachSpec
	// Selector is the ownership range the SA reqids fall inside; deletion works
	// through it alone, never a flush.
	Selector xfrm.Selector
	// EncapSport and EncapDstPort are the UDP ports the espinudp encap rides.
	EncapSport   uint16
	EncapDstPort uint16
	// SoftLifetimeSeconds and HardLifetimeSeconds are the SA lifetimes.
	SoftLifetimeSeconds uint32
	HardLifetimeSeconds uint32
	// OwnSPI and PeerSPI are the CURRENT (old) outbound SPI pair the exchange
	// replaces: OwnSPI is this side's outbound SPI, PeerSPI is the peer's.
	OwnSPI  uint32
	PeerSPI uint32
	// GraceWindow, PeerSyncTimeout and SwitchedTimeout override the production
	// timing constants for tests; zero means use the default. Production code
	// leaves them unset.
	GraceWindow     time.Duration
	PeerSyncTimeout time.Duration
	SwitchedTimeout time.Duration
	// Session is the installed ESP session the watcher serves: its delete sites
	// record each deleted SA's cumulative kernel counters before the delete, so
	// deleting an SA never loses the counts. Nil in unit tests and in any
	// caller that keeps no cumulative counters.
	Session *ESPSession
	// Events carries the kernel XFRM multicast hints (EXPIRE and ACQUIRE) the
	// watcher reconciles against GETSA. Nil means timer-only operation; a
	// closed channel is treated as nil so the select never spins.
	Events <-chan xfrm.Event
	// AskRekey triggers the peer-side rekey: the daemon sends the rekey ask
	// frame (tunnel.Conn.RekeyAsk), the client runs its own sealed exchange
	// (tunnel.Conn.Rekey). The watcher calls it on soft expiry, EXPIRE hints,
	// and hard expiry; ErrRekeyInProgress is benign (a rekey is already in
	// flight). Nil means no ask path: the timers still fire and are named.
	AskRekey func(ctx context.Context) error
	// SaExpired, when non-nil, is called once when the session ends because the
	// ESP state expired and reprogramming could not rescue it. The caller names
	// the sa-expired class; the watcher itself never tears the session down.
	SaExpired func()
	// ExpiryRescueTimeout overrides espExpiryRescueTimeout for tests; zero means
	// use the default. Production code leaves it unset.
	ExpiryRescueTimeout time.Duration
	// Logf, when non-nil, receives best-effort rekey failure notes.
	Logf func(format string, args ...any)
}

// validate refuses a spec before the watcher starts any I/O.
func (s espRekeySpec) validate() error {
	switch s.Role {
	case ESPRoleClient, ESPRoleServer:
	default:
		return fmt.Errorf("esp rekey: role %d outside the session roles", s.Role)
	}
	if s.Conn == nil {
		return errors.New("esp rekey: sealed control stream is required")
	}
	if s.Recs == nil {
		return errors.New("esp rekey: record channel is required")
	}
	if s.Installer == nil {
		return errors.New("esp rekey: installer seam is required")
	}
	if !s.OuterLocal.IsValid() || !s.OuterRemote.IsValid() {
		return fmt.Errorf("esp rekey: outer addresses must be valid: local %v remote %v", s.OuterLocal, s.OuterRemote)
	}
	if s.OuterLocal.Is4() != s.OuterRemote.Is4() {
		return fmt.Errorf("esp rekey: outer address families differ: local %v remote %v", s.OuterLocal, s.OuterRemote)
	}
	if !innerEndpointOK(s.ClientInnerV4) || !innerEndpointOK(s.ServerInnerV4) {
		return fmt.Errorf("esp rekey: inner v4 endpoints must be valid non-loopback addresses: client %v server %v", s.ClientInnerV4, s.ServerInnerV4)
	}
	clientV6 := s.ClientInnerV6.IsValid()
	serverV6 := s.ServerInnerV6.IsValid()
	if clientV6 != serverV6 {
		return fmt.Errorf("esp rekey: v6 inner endpoints must both be set or both unset: client %v server %v", s.ClientInnerV6, s.ServerInnerV6)
	}
	if clientV6 && (!innerEndpointOK(s.ClientInnerV6) || !innerEndpointOK(s.ServerInnerV6)) {
		return fmt.Errorf("esp rekey: inner v6 endpoints must be valid non-loopback addresses: client %v server %v", s.ClientInnerV6, s.ServerInnerV6)
	}
	if s.Selector.Lo > s.Selector.Hi {
		return fmt.Errorf("esp rekey: selector range [%d, %d] is empty", s.Selector.Lo, s.Selector.Hi)
	}
	// The two SA reqid pairs (old and new) must both fall inside the ownership
	// range, so deletion by selector reaches every token.
	if s.Selector.Lo+3 > s.Selector.Hi {
		return fmt.Errorf("esp rekey: selector range [%d, %d] cannot carry the two SA reqid pairs", s.Selector.Lo, s.Selector.Hi)
	}
	if (s.EncapSport == 0) != (s.EncapDstPort == 0) {
		return fmt.Errorf("esp rekey: encap ports must both be set or both unset: sport %d dport %d", s.EncapSport, s.EncapDstPort)
	}
	if s.SoftLifetimeSeconds == 0 || s.HardLifetimeSeconds == 0 {
		return fmt.Errorf("esp rekey: lifetimes must be non-zero: soft %d hard %d", s.SoftLifetimeSeconds, s.HardLifetimeSeconds)
	}
	return nil
}

// espRekeyWatcher reprograms the kernel SA pair behind one ESP session whenever
// the sealed tunnel commits a new rekey epoch. It is a single goroutine: polls
// the Conn's key state, and on each epoch advance runs one serialized exchange.
//
// Local expiry timers are PRIMARY (owner's ruling of 2026-12-13): each ESP
// session arms soft and hard timers from the installed SAs' lifetimes, so a
// missed EXPIRE multicast never leaves a silent hard-expiry blackhole. The
// EXPIRE multicast is a hint reconciled with GETSA; the ACQUIRE multicast is
// rate-limited per window and named as one summary line.
type espRekeyWatcher struct {
	spec espRekeySpec
	// done is closed by stop; the watcher selects on it so cleanup can end the
	// watcher before teardown deletes the kernel objects.
	done chan struct{}
	// finished is closed when the watcher goroutine exits; cleanup waits on it
	// so no install can race with the teardown deletion.
	finished chan struct{}
	// liveIdx is the reqid pair index (0 or 1) currently carrying traffic. The
	// exchange installs the OTHER index and, after the grace window, deletes
	// this one — the flip-flop between the two carried reqid pairs.
	liveIdx int
	// lastEpoch is the last epoch the watcher reprogrammed for.
	lastEpoch uint32
	// rescueDeadline is the bounded wait for an epoch advance after a hard
	// expiry found the SA gone; zero means no rescue is pending. A successful
	// reprogram clears it; past the deadline the session ends sa-expired.
	rescueDeadline time.Time
	// acquireSeen counts the ACQUIRE events seen in the current rate-limiting
	// window; the window ticker reports them as one named summary line.
	acquireSeen int
	// rekeyActive is the shared "rekey in progress" signal (owner's ruling of
	// 2026-12-14 follow-up): set when the ask goes out or a reprogram cycle
	// starts, cleared when the cycle finishes on EVERY exit path (defer in
	// reprogram). A planned rekey reprogramming can leave echo replies absent
	// for seconds around the SA switch — routine churn, not death — so the
	// client-side data-path liveness probe consults it (via the accessor
	// below, wired in espclient.go) and suppresses miss-counting while it is
	// set. The watcher owns the flag because the watcher owns the rekey
	// lifecycle; the daemon side runs no probe and never reads it.
	rekeyActive atomic.Bool
	// specMu guards the spec seams run() mutates (nil-ing the event source
	// after a closed subscription) against observers reading them.
	specMu sync.Mutex
}

// startESPRekeyWatcher starts the rekey watcher for one ESP session and returns
// it, so the caller can stop it at cleanup. The watcher runs on its own
// goroutine until ctx is done or stop is called.
func startESPRekeyWatcher(spec espRekeySpec) (*espRekeyWatcher, error) {
	if err := spec.validate(); err != nil {
		return nil, err
	}
	w := &espRekeyWatcher{
		spec:      spec,
		done:      make(chan struct{}),
		finished:  make(chan struct{}),
		liveIdx:   0,
		lastEpoch: 0, // the initial install is epoch 0 until the first rekey
	}
	go w.run()
	return w, nil
}

// stop ends the watcher and waits for its goroutine to exit, so the caller can
// safely teardown the kernel objects afterward. Idempotent.
func (w *espRekeyWatcher) stop() {
	select {
	case <-w.done:
		// already closed
	default:
		close(w.done)
	}
	<-w.finished
}

// rekeyInProgress reports whether a planned rekey is underway on this end: the
// ask has gone out or a reprogram cycle is running. The data-path liveness
// probe (esp_path.go) consults it so planned churn never false-positives the
// dead decision; espclient.go wires this accessor into the probe as the seam
// between the watcher that owns the rekey lifecycle and the probe that must not
// count churn misses.
func (w *espRekeyWatcher) rekeyInProgress() bool {
	return w.rekeyActive.Load()
}

// run is the watcher goroutine: poll the key state, reprogram on each epoch
// advance, and act on the local expiry timers and kernel multicast hints. A
// named failure (peer-sync timeout, empty seed, wrong kind) is logged and the
// watcher keeps polling — it never tears the session down itself.
func (w *espRekeyWatcher) run() {
	defer close(w.finished)
	tick := time.NewTicker(espRekeyPollInterval)
	defer tick.Stop()
	// Local expiry timers are PRIMARY: each ESP session arms soft and hard
	// timers from the installed SAs' lifetimes, so a missed EXPIRE multicast
	// never leaves a silent hard-expiry blackhole. They re-arm after a
	// successful reprogram so they track the NEW pair's kernel lifetimes.
	softLifetime := time.Duration(w.spec.SoftLifetimeSeconds) * time.Second
	hardLifetime := time.Duration(w.spec.HardLifetimeSeconds) * time.Second
	softTimer := time.NewTimer(softLifetime)
	hardTimer := time.NewTimer(hardLifetime)
	defer func() { softTimer.Stop(); hardTimer.Stop() }()
	// The ACQUIRE rate-limiting window: one named summary line per window with
	// the suppressed count, so a storm neither floods the log nor spins CPU.
	acquireTick := time.NewTicker(espAcquireWindow)
	defer acquireTick.Stop()
	for {
		select {
		case <-w.done:
			return
		case <-w.spec.Ctx.Done():
			return
		case <-softTimer.C:
			// Soft expiry: act on it BEFORE hard expiry — an early rekey,
			// never a teardown. Re-arm for the next soft-lifetime cycle.
			w.askRekey("soft-expiry")
			softTimer.Reset(softLifetime)
		case <-hardTimer.C:
			// Hard expiry: reconcile with GETSA before the kernel blackholes
			// traffic. Re-arm for the next hard-lifetime cycle.
			w.reconcileHardExpiry()
			hardTimer.Reset(hardLifetime)
		case ev, ok := <-w.spec.Events:
			if !ok {
				// Closed subscription: stop selecting on it so the loop
				// never spins on a closed channel.
				w.specMu.Lock()
				w.spec.Events = nil
				w.specMu.Unlock()
				continue
			}
			if !w.ownsEvent(ev) {
				continue
			}
			switch ev.Kind {
			case xfrm.EventExpire:
				if ev.Hard {
					w.reconcileHardExpiry()
				} else {
					// Soft expiry hint: early rekey, never teardown.
					w.askRekey("expire-hint-soft")
				}
			case xfrm.EventAcquire:
				// Rate-limited: counted per window, one named summary line.
				w.acquireSeen++
			}
		case <-acquireTick.C:
			if w.acquireSeen > 0 {
				if w.spec.Logf != nil {
					w.spec.Logf("esp rekey: state=acquire-storm suppressed=%d\n", w.acquireSeen)
				}
				w.acquireSeen = 0
			}
		case <-tick.C:
			// A pending rescue deadline that passed means the peer never
			// committed a new epoch after the hard expiry: the session ends
			// by the named sa-expired class.
			if !w.rescueDeadline.IsZero() && !time.Now().Before(w.rescueDeadline) {
				w.rescueDeadline = time.Time{}
				w.saExpired(fmt.Errorf("esp rekey: SA hard-expired and no rekey epoch arrived within %s", w.expiryRescueTimeout()))
			}
			epoch, seed := w.spec.Conn.KeyState()
			if epoch <= w.lastEpoch {
				continue
			}
			if len(seed) == 0 {
				// An empty seed with a nonzero epoch is reachable only
				// pre-first-commit or on a mode without the chained seed; the
				// caller must treat that as a named failure, never fall back.
				w.lastEpoch = epoch
				w.note("seed absent", errors.New("esp rekey: chain seed absent for epoch"))
				continue
			}
			err := w.reprogram(epoch, seed)
			// Zeroize the caller-owned seed copy once the exchange consumed it
			// (derived or refused): the clear seed ends here.
			for i := range seed {
				seed[i] = 0
			}
			if err != nil {
				w.note("reprogram", err)
			} else {
				// A successful reprogram rescued the session: clear any
				// pending rescue deadline and re-arm the expiry timers so
				// they track the NEW pair's kernel lifetimes.
				w.rescueDeadline = time.Time{}
				softTimer.Reset(softLifetime)
				hardTimer.Reset(hardLifetime)
			}
			w.lastEpoch = epoch
		}
	}
}

// note logs a named rekey failure. The `rekey-failed` class is named here, not
// in the reconnect vocabulary (AK3b owns that naming).
func (w *espRekeyWatcher) note(step string, err error) {
	if w.spec.Logf != nil {
		w.spec.Logf("esp rekey: state=rekey-failed step=%s err=%v\n", step, err)
	}
}

// askRekey triggers the peer-side rekey on the given step. ErrRekeyInProgress
// is benign: a rekey is already in flight and the sealed exchange will commit
// the epoch anyway. Other errors are named as non-class lines (the watcher
// never tears the session down itself).
func (w *espRekeyWatcher) askRekey(step string) {
	if w.spec.AskRekey == nil {
		return
	}
	// The rekey-in-progress signal goes up with the ask: from here until the
	// reprogram cycle finishes, planned churn may leave echo replies absent,
	// so the data-path liveness probe suppresses miss-counting (esp_path.go).
	w.rekeyActive.Store(true)
	if err := w.spec.AskRekey(w.spec.Ctx); err != nil {
		if errors.Is(err, tunnel.ErrRekeyInProgress) {
			return // benign: already rekeying; the in-flight cycle clears the flag
		}
		// The ask did not take: no planned churn is underway, so the flag goes
		// back down and the probe counts misses again.
		w.rekeyActive.Store(false)
		if w.spec.Logf != nil {
			w.spec.Logf("esp rekey: step=%s ask rekey: err=%v\n", step, err)
		}
	}
}

// reconcileHardExpiry reconciles a hard expiry — the local hard timer or an
// EXPIRE(hard) multicast hint — with GETSA before the kernel blackholes
// traffic (owner's ruling of 2026-12-13): the SA alive means the peer rekeys
// now; the SA gone means the kernel hard-expired and deleted it, so an ask
// goes out plus a bounded wait for the epoch advance — past the bound the
// session ends by the named sa-expired class. A read fault is named and asks
// anyway (fail-safe toward a rekey), without a rescue deadline.
func (w *espRekeyWatcher) reconcileHardExpiry() {
	outReqID := w.spec.Selector.Lo + 2*w.liveIdx
	_, err := w.spec.Installer.StateGetOne(w.spec.Selector, outReqID, w.spec.OwnSPI)
	switch {
	case err == nil:
		// SA alive: the peer rekeys now (a missed multicast, or an early hint).
		w.askRekey("hard-expiry-reconcile")
	case errors.Is(err, xfrm.ErrStateNotFound):
		// SA gone: hard expiry deleted it. Ask + bounded wait for the epoch
		// advance; past the bound the session ends sa-expired.
		w.askRekey("hard-expiry-rescue")
		w.rescueDeadline = time.Now().Add(w.expiryRescueTimeout())
	default:
		// Read fault: named non-class line, ask anyway, no rescue deadline.
		if w.spec.Logf != nil {
			w.spec.Logf("esp rekey: step=hard-expiry-reconcile state read: err=%v\n", err)
		}
		w.askRekey("hard-expiry-reconcile")
	}
}

// ownsEvent reports whether a kernel event identifies one of this session's
// SAs: the reqid falls inside the ownership range and the SPI matches the
// current own or peer SPI. Events carry no if_id, so reqid+SPI is the best
// identification available; foreign events are ignored.
func (w *espRekeyWatcher) ownsEvent(ev xfrm.Event) bool {
	if ev.ReqID < w.spec.Selector.Lo || ev.ReqID > w.spec.Selector.Hi {
		return false
	}
	return ev.SPI == w.spec.OwnSPI || ev.SPI == w.spec.PeerSPI
}

// saExpired names the session end caused by ESP state expiry that
// reprogramming could not rescue, and calls the SaExpired seam. The watcher
// never tears the session down itself; the caller owns the session end.
func (w *espRekeyWatcher) saExpired(err error) {
	if w.spec.Logf != nil {
		w.spec.Logf("esp rekey: state=sa-expired err=%v\n", err)
	}
	if w.spec.SaExpired != nil {
		w.spec.SaExpired()
	}
}

// expiryRescueTimeout returns the bound for waiting on an epoch advance after
// a hard expiry found the SA gone: the override when a test set one, the
// production constant otherwise.
func (w *espRekeyWatcher) expiryRescueTimeout() time.Duration {
	if w.spec.ExpiryRescueTimeout > 0 {
		return w.spec.ExpiryRescueTimeout
	}
	return espExpiryRescueTimeout
}

// eventsNil reports whether the watcher has nilled its event source because
// the multicast subscription closed: the select no longer reads from it, so
// the loop never spins on a closed channel.
func (w *espRekeyWatcher) eventsNil() bool {
	w.specMu.Lock()
	defer w.specMu.Unlock()
	return w.spec.Events == nil
}

// recordDeletedStats reads one SA's cumulative kernel counters before a delete
// and accumulates them into the session, so deleting an SA does not lose the
// counts (owner's ruling of 2026-12-13). Not-found is silent (nothing to
// record); a read fault is a named non-class line and never fails the rekey.
func (w *espRekeyWatcher) recordDeletedStats(reqid int, spi uint32, step string) {
	if w.spec.Session == nil {
		return
	}
	stats, err := w.spec.Installer.StateGetOne(w.spec.Selector, reqid, spi)
	if err != nil {
		if errors.Is(err, xfrm.ErrStateNotFound) {
			return // nothing to record
		}
		if w.spec.Logf != nil {
			w.spec.Logf("esp rekey: step=%s stats read: err=%v\n", step, err)
		}
		return
	}
	w.spec.Session.RecordSAStats(stats)
}

// peerSyncTimeout returns the bound for waiting on the peer's announce/confirm:
// the override when a test set one, the production constant otherwise.
func (w *espRekeyWatcher) peerSyncTimeout() time.Duration {
	if w.spec.PeerSyncTimeout > 0 {
		return w.spec.PeerSyncTimeout
	}
	return espRekeyPeerSyncTimeout
}

// switchedTimeout returns the bound for waiting on the peer's switched record:
// the override when a test set one, the production constant otherwise.
func (w *espRekeyWatcher) switchedTimeout() time.Duration {
	if w.spec.SwitchedTimeout > 0 {
		return w.spec.SwitchedTimeout
	}
	return espRekeySwitchedTimeout
}

// graceWindow returns the grace window length: the override when a test set
// one, the production constant otherwise.
func (w *espRekeyWatcher) graceWindow() time.Duration {
	if w.spec.GraceWindow > 0 {
		return w.spec.GraceWindow
	}
	return espRekeyGraceWindow
}

// reprogram runs one lossless rekey exchange for the given epoch and seed. It
// returns nil on success (old pair deleted, OUT policy switched) or a named
// error on failure (old pair kept, new pair removed).
func (w *espRekeyWatcher) reprogram(epoch uint32, seed []byte) error {
	// The rekey-in-progress signal covers the whole cycle: every exit path
	// below — success, named failure, grace interrupted by stop or ctx —
	// clears it via defer, so planned churn never leaks into the data-path
	// liveness decision (esp_path.go).
	w.rekeyActive.Store(true)
	defer w.rekeyActive.Store(false)

	// 1. Fresh random SPI for the new outbound SA; SPI 0 is refused.
	newOwnSPI, err := generateESPSPI()
	if err != nil {
		return fmt.Errorf("esp rekey: spi: %w", err)
	}

	// 2. Announce the new outbound SPI (send first, like the initial exchange).
	if err := WriteESPKeyRecord(w.spec.Conn, tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindAnnounce, SPI: newOwnSPI}); err != nil {
		return fmt.Errorf("esp rekey: announce-send: %w", err)
	}

	// 3. Read the peer's announce (peer-sync gate begins here).
	peerRec, err := w.readRec(w.peerSyncTimeout(), "announce")
	if err != nil {
		return fmt.Errorf("esp rekey: announce-read: %w", err)
	}
	if peerRec.Kind != tunnel.ESPKeyKindAnnounce {
		return fmt.Errorf("esp rekey: announce-read: peer record carries kind %s, want announce", espKeyName(peerRec.Kind))
	}
	peerSPI := peerRec.SPI

	// 4. Derive both direction keys from the CURRENT epoch's chain seed.
	ownDir, peerDir := espDirectionPairing(w.spec.Role)
	ownMat, err := auth.DeriveESPSAKey(seed, epoch, newOwnSPI, ownDir)
	if err != nil {
		return fmt.Errorf("esp rekey: derive own: %w", err)
	}
	peerMat, err := auth.DeriveESPSAKey(seed, epoch, peerSPI, peerDir)
	if err != nil {
		return fmt.Errorf("esp rekey: derive peer: %w", err)
	}

	// 5. Install the new pair: inbound SA FIRST, then outbound SA. The old pair
	// stays live and untouched. The new reqid pair is the flip-flop partner of
	// the live one.
	newIdx := 1 - w.liveIdx
	outReqID := w.spec.Selector.Lo + 2*newIdx
	inReqID := w.spec.Selector.Lo + 2*newIdx + 1
	out := w.shapeSAMaterial(ownMat, outReqID, w.spec.OuterLocal, w.spec.OuterRemote)
	in := w.shapeSAMaterial(peerMat, inReqID, w.spec.OuterRemote, w.spec.OuterLocal)
	if err := w.spec.Installer.InstallSA(in); err != nil {
		return w.nameInstall("install IN SA", err)
	}
	if err := w.spec.Installer.InstallSA(out); err != nil {
		// The IN SA is already installed; remove both new SAs before refusing.
		_ = w.spec.Installer.DeleteSAOne(w.spec.Selector, inReqID, peerSPI)
		return w.nameInstall("install OUT SA", err)
	}

	// 6. Confirm the new-SPI install (send first).
	if err := WriteESPKeyRecord(w.spec.Conn, tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindConfirm, SPI: newOwnSPI}); err != nil {
		w.removeNewPair(outReqID, inReqID, newOwnSPI, peerSPI)
		return fmt.Errorf("esp rekey: confirm-send: %w", err)
	}

	// 7. Peer-sync gating: read the peer's confirm. ONLY after the peer confirms
	// does the OUT policy switch. A timeout or wrong kind means: do NOT switch,
	// DELSA the new pair, keep the old keys, name `rekey-failed`.
	peerConfirm, err := w.readRec(w.peerSyncTimeout(), "confirm")
	if err != nil {
		w.removeNewPair(outReqID, inReqID, newOwnSPI, peerSPI)
		return fmt.Errorf("esp rekey: confirm-read: %w", err)
	}
	if peerConfirm.Kind != tunnel.ESPKeyKindConfirm {
		w.removeNewPair(outReqID, inReqID, newOwnSPI, peerSPI)
		return fmt.Errorf("esp rekey: confirm-read: peer confirm carries kind %s, want confirm", espKeyName(peerConfirm.Kind))
	}

	// 8. Switch the OUT policy template to the new outbound reqid (in place).
	// The IN policy is untouched: inbound ESP decapsulation selects the SA by
	// SPI, so both the old and the new inbound SAs stay acceptable during grace.
	if err := w.switchOutPolicy(outReqID); err != nil {
		w.removeNewPair(outReqID, inReqID, newOwnSPI, peerSPI)
		return fmt.Errorf("esp rekey: switch OUT policy: %w", err)
	}

	// 9. Announce the switch (send first): this end has flipped its OUT policy.
	if err := WriteESPKeyRecord(w.spec.Conn, tunnel.ESPKeyRecord{Version: tunnel.ESPKeyVersion, Kind: tunnel.ESPKeyKindSwitched, SPI: newOwnSPI}); err != nil {
		// The switch already happened; the new pair is live. Proceed to grace.
		w.note("switched-send", err)
	}

	// 10. Read the peer's switched record (both-ends-switched acknowledgement).
	peerSwitched, switchErr := w.readRec(w.switchedTimeout(), "switched")
	bothSwitched := switchErr == nil && peerSwitched.Kind == tunnel.ESPKeyKindSwitched
	if !bothSwitched {
		// Interpretation (flagged): the new pair is live and functional even
		// without the peer's switched ack, so the old pair is deleted after the
		// grace backstop anyway — keeping it would leak kernel state. The named
		// note records why the both-ends signal was absent. A timeout names the
		// wait itself; a wrong kind names the kind the peer sent.
		if switchErr != nil {
			w.note("switched-read", fmt.Errorf("esp rekey: peer switched absent: %w", switchErr))
		} else {
			w.note("switched-read", fmt.Errorf("esp rekey: peer switched carries kind %s, want switched", espKeyName(peerSwitched.Kind)))
		}
	}

	// 11. Grace window: keep the old pair alive so in-flight packets on the old
	// SPI drain, then delete the old pair (both-ends-switched ack + timer).
	grace := time.NewTimer(w.graceWindow())
	defer grace.Stop()
	select {
	case <-grace.C:
	case <-w.done:
		return nil // session stopping; cleanup teardowns by selector
	case <-w.spec.Ctx.Done():
		return nil
	}

	// Delete the old pair by exact identity (reqid + spi + if_id), not by
	// selector: a selector-scoped delete would remove BOTH pairs during grace.
	// Read each old SA's cumulative kernel counters BEFORE the delete, so the
	// delete does not lose the counts (owner's ruling of 2026-12-13).
	oldOutReqID := w.spec.Selector.Lo + 2*w.liveIdx
	oldInReqID := w.spec.Selector.Lo + 2*w.liveIdx + 1
	w.recordDeletedStats(oldOutReqID, w.spec.OwnSPI, "old OUT SA")
	w.recordDeletedStats(oldInReqID, w.spec.PeerSPI, "old IN SA")
	if err := w.spec.Installer.DeleteSAOne(w.spec.Selector, oldOutReqID, w.spec.OwnSPI); err != nil {
		w.note("delete old OUT SA", err)
	}
	if err := w.spec.Installer.DeleteSAOne(w.spec.Selector, oldInReqID, w.spec.PeerSPI); err != nil {
		w.note("delete old IN SA", err)
	}

	// The new pair is now the live one; the next exchange flip-flops back.
	w.liveIdx = newIdx
	w.spec.OwnSPI = newOwnSPI
	w.spec.PeerSPI = peerSPI
	return nil
}

// readRec reads one keying record from the record channel, bounded by timeout
// and ended cleanly by watcher stop or ctx cancellation.
func (w *espRekeyWatcher) readRec(timeout time.Duration, step string) (tunnel.ESPKeyRecord, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rec := <-w.spec.Recs:
		return rec, nil
	case <-timer.C:
		return tunnel.ESPKeyRecord{}, fmt.Errorf("esp rekey: %s: peer record not received within %s", step, timeout)
	case <-w.done:
		return tunnel.ESPKeyRecord{}, errors.New("esp rekey: watcher stopped")
	case <-w.spec.Ctx.Done():
		return tunnel.ESPKeyRecord{}, errors.New("esp rekey: context cancelled")
	}
}

// shapeSAMaterial fills one SA material's geometry (outer pair, reqid, if_id,
// encap ports, lifetimes) for install. The derivation fills SPI/direction/keys.
func (w *espRekeyWatcher) shapeSAMaterial(mat xfrm.SAMaterial, reqID int, src, dst netip.Addr) xfrm.SAMaterial {
	mat.Src = src
	mat.Dst = dst
	mat.ReqID = reqID
	mat.Ifid = uint32(w.spec.Attach.IFID)
	mat.EncapSport = w.spec.EncapSport
	mat.EncapDstPort = w.spec.EncapDstPort
	mat.SoftLifetimeSeconds = w.spec.SoftLifetimeSeconds
	mat.HardLifetimeSeconds = w.spec.HardLifetimeSeconds
	return mat
}

// switchOutPolicy switches the OUT policy template to the new outbound reqid,
// in place. The v4 and v6 pairs ride separately when both ends carry v6.
func (w *espRekeyWatcher) switchOutPolicy(outReqID int) error {
	ownV4, peerV4 := espInnerPair(ESPSessionSpec{Role: w.spec.Role, ClientInnerV4: w.spec.ClientInnerV4, ClientInnerV6: w.spec.ClientInnerV6, ServerInnerV4: w.spec.ServerInnerV4, ServerInnerV6: w.spec.ServerInnerV6}, false)
	v4 := xfrm.PolicySpec{
		Src:         innerIPNet(ownV4),
		Dst:         innerIPNet(peerV4),
		ReqID:       outReqID,
		OuterLocal:  w.spec.OuterLocal,
		OuterRemote: w.spec.OuterRemote,
		Attach:      w.spec.Attach,
	}
	if err := w.spec.Installer.UpdateOutPolicy(v4); err != nil {
		return err
	}
	if w.spec.ClientInnerV6.IsValid() && w.spec.ServerInnerV6.IsValid() {
		ownV6, peerV6 := espInnerPair(ESPSessionSpec{Role: w.spec.Role, ClientInnerV4: w.spec.ClientInnerV4, ClientInnerV6: w.spec.ClientInnerV6, ServerInnerV4: w.spec.ServerInnerV4, ServerInnerV6: w.spec.ServerInnerV6}, true)
		v6 := xfrm.PolicySpec{
			Src:         innerIPNet(ownV6),
			Dst:         innerIPNet(peerV6),
			ReqID:       outReqID,
			OuterLocal:  w.spec.OuterLocal,
			OuterRemote: w.spec.OuterRemote,
			Attach:      w.spec.Attach,
		}
		if err := w.spec.Installer.UpdateOutPolicy(v6); err != nil {
			return err
		}
	}
	return nil
}

// removeNewPair deletes the new SA pair by exact identity after a failed
// exchange: the old pair stays live, the new pair is removed, so the session
// keeps serving on the old keys. Best-effort: complaints are logged, not raised.
func (w *espRekeyWatcher) removeNewPair(outReqID, inReqID int, ownSPI, peerSPI uint32) {
	if err := w.spec.Installer.DeleteSAOne(w.spec.Selector, outReqID, ownSPI); err != nil {
		w.note("remove new OUT SA", err)
	}
	if err := w.spec.Installer.DeleteSAOne(w.spec.Selector, inReqID, peerSPI); err != nil {
		w.note("remove new IN SA", err)
	}
}

// nameInstall names an install failure. EEXIST is NEVER success: it is named as
// an install failure rather than treated as "already there". The installer wraps
// netlink errors with %w, so errors.As reaches the underlying errno.
func (w *espRekeyWatcher) nameInstall(step string, err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == unix.EEXIST {
		return fmt.Errorf("esp rekey: %s: EEXIST (object already exists): %w", step, err)
	}
	return fmt.Errorf("esp rekey: %s: %w", step, err)
}

// espRecordReader adapts the sealed control stream for the ESP data plane's
// rekey lane: it sits between the tunnel.Conn and the packet stream's endRW,
// intercepting ESP keying records so the rekey watcher can consume them. In ESP
// mode the kernel carries all data, so the userspace stream is control-only:
// every frame the adapter reads is a keying record, and a non-record frame is a
// fail-closed named error (pass-through would misparse it as packet data).
type espRecordReader struct {
	conn *tunnel.Conn
	recs chan tunnel.ESPKeyRecord
	logf func(format string, args ...any)
	// mu guards recs so the non-blocking dispatch and the watcher's reads stay
	// race-free if both ever touch the channel concurrently.
	mu sync.Mutex
}

// newESPRecordReader builds the adapter over a sealed Conn. logf receives
// best-effort drop complaints; nil disables logging.
func newESPRecordReader(conn *tunnel.Conn, logf func(format string, args ...any)) *espRecordReader {
	return &espRecordReader{conn: conn, recs: make(chan tunnel.ESPKeyRecord, espRekeyRecsCap), logf: logf}
}

// Read implements io.Reader: it loops on the Conn's reads, decodes each frame as
// one ESP keying record, and dispatches it to the record channel with a
// NON-BLOCKING send (drop on full or dead watcher). It never returns packet
// bytes to the caller — in ESP mode there are none — so the packet read pump
// parks here until the stream dies. A non-record frame is a fail-closed named
// error, because pass-through would misparse it.
//
// The decode reads from a record-sized internal buffer, never from the caller's
// p: the packet stream reads its two-byte length prefix through this adapter,
// and Conn.Read copies only what fits into the buffer it is handed (the rest
// stays buffered in the Conn for the next read), so decoding from a small
// caller buffer would truncate an eight-byte record mid-decode and trip the
// fail-closed width error on a legitimate record. Reading into the adapter's
// own ESPKeyLen buffer lets every record arrive whole; the caller still never
// receives bytes, so the park is unchanged.
func (r *espRecordReader) Read(p []byte) (int, error) {
	var rec [tunnel.ESPKeyLen]byte
	for {
		n, err := r.conn.Read(rec[:])
		if err != nil {
			return 0, err
		}
		key, derr := tunnel.DecodeESPKeyRecord(rec[:n])
		if derr != nil {
			return 0, fmt.Errorf("burrow: esp rekey: control stream carried a non-record frame: %w", derr)
		}
		r.dispatch(key)
	}
}

// dispatch sends one record to the watcher with a non-blocking send. A blocking
// send would park the read pump and deadlock servePacketSession's pump join, so
// the send drops on a full or dead channel: records only matter while the
// watcher is alive, and a dropped record after watcher death is moot (the
// session is ending).
func (r *espRecordReader) dispatch(rec tunnel.ESPKeyRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	select {
	case r.recs <- rec:
	default:
		if r.logf != nil {
			r.logf("esp rekey: record dropped (watcher full or gone): kind=%d spi=%#08x\n", rec.Kind, rec.SPI)
		}
	}
}

// Write implements io.Writer: it passes the write straight through to the Conn.
func (r *espRecordReader) Write(p []byte) (int, error) {
	return r.conn.Write(p)
}

// DispatchESPKeyRecord sends one decoded keying record to a client plane's
// record channel with a NON-BLOCKING send, the same drop-on-full discipline as
// the daemon adapter: a blocking send would park the drain loop and deadlock
// the session's pump join. Exported because cmd/burrow is package main and
// cannot reach the unexported watcher internals; the client drains intercept
// records inline and hand them here. A dropped record after watcher death is
// moot (the session is ending).
func DispatchESPKeyRecord(recs chan tunnel.ESPKeyRecord, rec tunnel.ESPKeyRecord) {
	select {
	case recs <- rec:
	default:
	}
}
