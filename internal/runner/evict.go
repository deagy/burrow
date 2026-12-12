package runner

// evict.go is the daemon's revocation-execution surface: the evictable-session
// registry the key-ring reload diff drives, the (id, key)-keyed eviction pass,
// and the force-close seam that releases a session's transport. The project
// ruled that "ring removal evicts" and pinned the evicted close line; the
// mechanism it sits on was then hardened: the hook registers at auth
// success rather than admission, the diff extends to key rotation,
// and the force-closes are dispatched so one backpressured victim
// can never delay another eviction or park the SIGHUP watcher. The block was
// lifted out of daemon_run.go here as a sanctioned layout move; the
// semantic changes are described at their sites.

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// flatErr renders err on a single physical log line. errors.Join puts a
// newline between joined members, and the eviction path reliably produces
// a joined error on the packet rejection line (a handshake failure plus the
// transport already killed by the eviction's CloseTransport) — a daemon log
// line is one event per line. The shape only reaches the evicted
// rejection line; ordinary rejections log their single error byte-identically.
func flatErr(err error) string {
	if err == nil {
		return "<nil>"
	}
	return strings.ReplaceAll(err.Error(), "\n", "; ")
}

// evictCloseState is the state= value an evicted session's close line carries,
// and evictCloseReason the reason= value appended at line end:
// key-ring removal is the operator's "cut this client off" gesture, so the
// close line names it. Both appear only on evicted close lines; every other
// close line stays byte-identical (the line-end append idiom).
//
// evictCloseReasonRotated is the second sanctioned reason: the
// retained id's public_key was replaced (the stolen-device response). The
// close-line shape is identical to the removal line's, only the reason value
// differs, so operators and tests can tell the two gestures apart.
//
// evictCloseReasonRevoked is the terminal class: the id's key set is flagged
// revoked, so no reconnect under any key of that identity can succeed. It is
// deliberately NOT the same reason value as the rotated class — the two read
// alike on the close line and mean opposite things to the client, one "do not
// come back", the other "come back on the new key".
const (
	evictCloseState            = "evicted"
	evictCloseReason           = "key removed from ring"
	evictCloseReasonRotated    = "key rotated"
	evictCloseReasonAssignment = "assignment changed"
	evictCloseReasonRevoked    = "key revoked"
)

// identityRevokedRefusalText is the reason a revoked identity is turned away
// with: the record payload is the frozen shape of PRDs/pq-wire-contract-2026-12-09.md
// §8 (marker byte, length, at most 32 bytes of printable ASCII), so this text
// is a wire fact and not prose. It is deliberately short and
// human-printable because a pre-v4 peer reads it as bare cleartext.
const identityRevokedRefusalText = "identity revoked"

// writeRefusalRecord writes the §8 refusal record for reason ahead of the
// caller's raw close, in one write, and reports whether the peer can be
// expected to have received it. The bytes are re-implemented here rather than
// borrowed: the auth package's own writer is unexported, and the close path
// must not grow a reason-framing dependency it cannot see. A reason that
// cannot be framed, or a stream that will not take the bytes, is not an error
// the refusing side can act on — the refusal already happened — so the outcome
// is reported, never propagated, exactly as the auth package's writer does.
func writeRefusalRecord(w io.Writer, reason string) bool {
	if len(reason) == 0 || len(reason) > 32 {
		return false
	}
	for i := 0; i < len(reason); i++ {
		if reason[i] < 0x20 || reason[i] > 0x7e {
			return false
		}
	}
	rec := make([]byte, 0, 2+len(reason))
	rec = append(rec, 0x00, byte(len(reason)))
	rec = append(rec, reason...)
	_, err := w.Write(rec)
	return err == nil
}

// identityCloseReason maps an identity-lifecycle refusal from the key ring to
// the close class the session dies with. A revoked identity — every key of the
// id flagged revoked — is the terminal class: the daemon refuses it again on
// the next attempt, so the close must say so (raw transport death, and the §8
// reason record wherever a cleartext slot is still open). Every other refusal
// is routine lifecycle — the key passed not_after, or has not reached
// not_before while another attempt may succeed — and keeps the reconnectable
// rotated class, so the client comes back on a key the ring still considers
// usable rather than dying.
func identityCloseReason(err error) string {
	if errors.Is(err, auth.ErrKeyRevoked) {
		return evictCloseReasonRevoked
	}
	return evictCloseReasonRotated
}

// evictableSession is one registered session's eviction hook: the client it
// authenticated as, the FULL identity-bundle bytes the auth exchange verified
// that client's signature against (the reload diff compares bundles, not just
// ids — admission verifies the whole bundle, so a rotation of either half is a
// new identity), the session-context cancel the reloader fires, and the
// eviction reason the reloader records before releasing the transport so the
// handler's close line can name it. reason is written once by the reload
// goroutine and read once by the session goroutine after its session ends.
type evictableSession struct {
	client     string
	authBundle []byte
	cancel     func()

	mu     sync.Mutex
	reason string
	// tunIP and tun6 are the session's assigned v4/v6 addresses, captured from
	// the ring snapshot openPacketSession used. They are zero for a session
	// that never reached the packet plane (stdio), which is how the
	// assignment-change check distinguishes a packet session from a stdio one.
	tunIP netip.Addr
	tun6  netip.Addr
	// detach is the packet session's ServerSession.Detach, wired the instant
	// the session Activates (so it exists exactly while the session can hold
	// an address claim). An assignment-change eviction calls it in the
	// dispatcher goroutine, immediately after the raw transport close: the
	// address must be reusable long before the woken client's redial can
	// complete a handshake and register, and the release must never wait on
	// the descheduled handler goroutine's own end path. Detach is idempotent,
	// so the session's own end-of-handler call remains as before.
	detach func()
}

// setDetach records the activated packet session's claim-release seam.
func (e *evictableSession) setDetach(detach func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.detach = detach
}

// setAssignments records the session's assigned v4/v6 addresses. Called once
// by openPacketSession after the ring lookups, before the session is admitted.
func (e *evictableSession) setAssignments(tunIP, tun6 netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.tunIP, e.tun6 = tunIP, tun6
}

// assignments returns the captured v4/v6 addresses.
func (e *evictableSession) assignments() (netip.Addr, netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tunIP, e.tun6
}

func (e *evictableSession) setReason(reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.reason == "" {
		e.reason = reason
	}
}

func (e *evictableSession) closeReason() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reason
}

// trackEvictable registers a session's eviction hook, and untrackEvictable
// removes it when the session's handler returns. Registration runs immediately
// after auth.ServerEstablish succeeds, not
// at admission: a session that authenticated against the previous ring
// generation and is admitted only after a reload lands was previously
// invisible to the eviction pass forever. The old comment asserted the wrong
// assumption — that a connection still handshaking "is by construction one the
// session authenticated against, and a client dropped from the ring cannot
// start a NEW session on the reloaded ring anyway" — but a session keeps
// running against the ring it authenticated with, so the snapshot, not the
// live ring, decided its identity, and the eviction pass scanned only
// fully-admitted sessions. The hook now covers the whole registered life: the
// conns seam tracks the raw connection from accept, so forceCloseSession
// reaches a transport that is still authenticating or handshaking. Entries
// live exactly as long as the registered session.
func (r *DaemonRunner) trackEvictable(id, clientID string, authBundle []byte, cancel func()) {
	r.evictMu.Lock()
	defer r.evictMu.Unlock()
	if r.evictables == nil {
		r.evictables = make(map[string]*evictableSession)
	}
	r.evictables[id] = &evictableSession{client: clientID, authBundle: authBundle, cancel: cancel}
}

func (r *DaemonRunner) untrackEvictable(id string) {
	r.evictMu.Lock()
	defer r.evictMu.Unlock()
	delete(r.evictables, id)
}

// evictReason returns the eviction reason recorded for a session (empty when
// the session was not evicted). The handler calls it while its own evictable
// entry is still registered — the untrack runs in a defer after the close
// line is written — so an evicted session's reason can never be missed.
func (r *DaemonRunner) evictReason(id string) string {
	r.evictMu.Lock()
	e := r.evictables[id]
	r.evictMu.Unlock()
	if e == nil {
		return ""
	}
	return e.closeReason()
}

// ringEvictReason reports the eviction reason a session identified by its
// authenticated (client, authBundle) pair deserves under the given ring
// generation, or "" when the session is retained unchanged: the id
// vanished ⇒ evictCloseReason; the id still present but the bundle it
// authenticated with none of that id's listed keys ⇒
// evictCloseReasonRotated; the same id and bundle with a moved tun_ip/tun6_ip ⇒
// evictCloseReasonAssignment; retained with the same bundle and addresses ⇒ "".
// The comparison is the FULL bundle against the id's KEY SET — a v3 ring lists
// several keys per identity during a rekey overlap, and a session that
// authenticated with ANY listed key is retained. Matching the id's first
// listed key only would disconnect a session authenticated on the overlap's
// other key the moment the ring reloads: the anti-disconnection feature
// disconnecting clients. Admission verifies the whole bundle, so a bundle that
// is none of the id's keys means either the ML-DSA-87 or the Ed25519 half
// turned into an identity the ring does not list — a rotation, and it evicts.
// A nil ring (a hand-built runner with no holder) retains
// everything, and a hook with no captured bundle matches any bundle — the
// comparison only fires when both sides hold bytes, so no daemon path (where
// the ring is a hard requirement) ever false-evicts on an unset key. The
// captured addresses are the session's own assignments; a session that never
// reached the packet plane captured none and is never judged on assignments.
func ringEvictReason(ring *auth.KeyRing, client string, authBundle []byte, tunIP, tun6 netip.Addr) string {
	bundle, ok := ring.Bundle(client)
	switch {
	case !ok:
		return evictCloseReason
	case len(authBundle) > 0 && !ringHoldsKey(ring, client, bundle, authBundle):
		return evictCloseReasonRotated
	}
	// Assignment change: the retained id's pinned addresses moved. Only a
	// packet session (captured non-zero addresses) is judged — a stdio
	// session has no assignment to change.
	if tunIP.IsValid() {
		if a, ok := ring.TunIP(client); !ok || a != tunIP {
			return evictCloseReasonAssignment
		}
	}
	if tun6.IsValid() {
		if a, ok := ring.Tun6IP(client); !ok || a != tun6 {
			return evictCloseReasonAssignment
		}
	}
	return ""
}

// ringHoldsKey reports whether authBundle is one of client's keys in the ring,
// comparing the FULL bundle bytes. Membership is PRESENCE, not validity: a key
// that is revoked or outside its validity window but still listed in the ring
// retains the session — expiry and revocation are enforced at the
// authentication and rekey seams, not by the eviction diff, which answers only
// "did the operator cut this identity's key list under the session's feet".
// The check is scoped to the client's own key set: the same bundle listed
// under a DIFFERENT id is not a retention — what the session authenticated is
// this id's key, and a key that moved to another identity is a rotation. The
// fallback to the caller's single-bundle view exists so a ring generation
// that reports the id with no key list can never false-evict; every current
// loader keeps the single-bundle view and the key list in step (a v1/v2 ring
// yields exactly one key per id), so the fallback is a guard, not a path.
func ringHoldsKey(ring *auth.KeyRing, client string, bundle, authBundle []byte) bool {
	keys := ring.Keys(client)
	if len(keys) == 0 {
		return bytes.Equal(bundle, authBundle)
	}
	for _, k := range keys {
		if bytes.Equal(k.Bundle, authBundle) {
			return true
		}
	}
	return false
}

// recheckRingAfterRegister is the admission-window closure: every session
// re-reads the live ring exactly once, right after its hook has made it
// visible to the eviction pass. The ordering is the entire proof: register
// first, then snapshot. A reload whose swap lands BEFORE this snapshot reads
// the new generation here and is refused/evicted on the spot; a reload whose
// swap lands AFTER the registration is caught by evictRemovedClients, which
// already sees this hook. No reload can slip between the two observations
// unobserved.
//
// The two observations compose with the reload's fenced window: reloadKeyRing
// holds evictMu from the eviction scan through the holder swap and the
// generation bump, so a session that completes auth while the reload holds
// the lock registers only AFTER the swap has landed — its snapshot here then
// necessarily describes the generation the daemon serves now, and a revoked
// (id,key) pair is refused on the spot instead of slipping between the scan
// and the swap. The gen check is kept for the remaining interleaving: a
// second reload landing across the snapshot itself changes the generation
// under the loop, which re-takes the snapshot against the generation the
// daemon actually serves. A non-empty reason means the session was evicted
// through the same primitive the reload pass uses (reason first, then cancel,
// then the dispatched transport release), and the session's ordinary
// handshake-failure path writes its state=evicted close line naming the
// reason.
func (r *DaemonRunner) RecheckRingAfterRegister(id, client string, authBundle []byte) string {
	var tunIP, tun6 netip.Addr
	r.evictMu.Lock()
	if e := r.evictables[id]; e != nil {
		tunIP, tun6 = e.assignments()
	}
	r.evictMu.Unlock()
	var reason string
	for {
		gen := r.reloadGen.Load()
		live, _, _ := r.KeyRing.Snapshot()
		reason = ringEvictReason(live, client, authBundle, tunIP, tun6)
		if r.reloadGen.Load() == gen {
			break
		}
	}
	if reason == "" {
		return ""
	}
	r.evictMu.Lock()
	e := r.evictables[id]
	r.evictMu.Unlock()
	if e != nil {
		r.evictSession(id, e, reason)
	}
	return reason
}

// evictSession releases one registered session under the given reason. The
// reason rides first: the handler reads it when it writes its close line,
// which happens after the dispatched close wakes it. The cancel runs inline
// (cheap; it is what releases the session's pumps). The force-close is
// DISPATCHED (part of the blast-radius containment): the eviction
// pass never runs a transport Close inline, so one victim parked behind a
// backpressured writer can never delay the next victim, and the SIGHUP
// watcher returns to Wait without waiting on any transport. The dispatch is
// bounded on both axes: at most one goroutine per registered session (the
// evictables map, capped by --max-clients) and each tunnel.Conn.Close is
// bounded end-to-end by the close deadline, so the goroutines drain on their
// own. Even if
// that Close bound ever regressed, the pass stays concurrent — which is the
// guarantee the dispatch rule states on its own.
func (r *DaemonRunner) evictSession(id string, e *evictableSession, reason string) {
	e.setReason(reason)
	e.cancel()
	go r.forceCloseSession(id)
}

// pendingEviction is one victim recorded by the decision phase, waiting for
// its release to be dispatched.
type pendingEviction struct {
	id     string
	hook   *evictableSession
	reason string
}

// decideEvictions is the decision phase in its locked form (direct callers
// like tests and single-pass evictors): it takes evictMu, runs the scan, and
// releases. The reload path does NOT use it — reloadKeyRing holds evictMu
// across the scan AND the holder swap, which is what closes the late-
// registration window.
func (r *DaemonRunner) decideEvictions(newRing *auth.KeyRing) []pendingEviction {
	if newRing == nil {
		return nil
	}
	r.evictMu.Lock()
	victims := r.scanEvictions(newRing)
	r.evictMu.Unlock()
	return victims
}

// scanEvictions is the decision phase itself: it scans every registered
// session's authenticated (id, identity bundle) pair against newRing and RECORDS each
// victim's reason, returning the victims in id order (the sort fixes the
// dispatch order, so a multi-victim reload dispatches deterministically).
// The caller must hold evictMu. Recording the reasons IS the dispatch
// decision: the reload path runs this before publishing the new ring, so the
// SHA the status document advertises is never ahead of the revocation it
// implies. Cancels and closes happen only in dispatchEvictions.
func (r *DaemonRunner) scanEvictions(newRing *auth.KeyRing) []pendingEviction {
	if newRing == nil {
		return nil
	}
	var victims []pendingEviction
	for id, e := range r.evictables {
		tunIP, tun6 := e.assignments()
		if reason := ringEvictReason(newRing, e.client, e.authBundle, tunIP, tun6); reason != "" {
			e.setReason(reason)
			victims = append(victims, pendingEviction{id: id, hook: e, reason: reason})
		}
	}
	sort.Slice(victims, func(i, j int) bool { return victims[i].id < victims[j].id })
	return victims
}

// dispatchEvictions releases every decided victim: the session-context cancel
// runs inline (cheap; it releases the pumps) and the transport close is
// DISPATCHED so one backpressured victim can never delay the next,
// the reload pass, or the SIGHUP watcher. A reload that evicts nobody does
// nothing here and logs nothing (failure-only semantics).
func (r *DaemonRunner) dispatchEvictions(victims []pendingEviction) {
	for _, v := range victims {
		v.hook.cancel()
		go r.forceCloseSession(v.id)
	}
}

// evictRemovedClients is the eviction pass in its single-call form: decide,
// then dispatch. The reload path splits the two around its holder swap
// (reloadKeyRing); direct callers (tests, and anything that judges
// against an already-published ring) use this.
func (r *DaemonRunner) evictRemovedClients(newRing *auth.KeyRing) {
	r.dispatchEvictions(r.decideEvictions(newRing))
}

// forceCloseSession releases one session's tracked transport through the conns
// seam. Unlike forceCloseAll's CloseTransport, an eviction of a session whose
// tunnel handshake COMPLETED closes its tunnel Conn with Close, which sends the
// authenticated EOF frame first: eviction is an operator action, not a
// deadline, so the evicted client observes a clean tunnel end (exit class:
// clean, like every other peer EOF) instead of a truncation. A session whose
// handshake has NOT completed — Close would queue behind that handshake on
// writeMu and could not release the transport until the handshake's own
// deadline fires — is killed directly with tunnel.Conn.CloseTransport (the same
// primitive the drain uses), which wakes the parked handshake immediately. The
// handshake failure path then writes the evicted rejection line. A raw
// net.Conn — still authenticating — is closed directly, and for the revoked
// class only, it is given the §8 reason record in the same breath, which is the
// last cleartext the peer will read. An already-untracked id is a no-op.
//
// The signal for that choice is the runner's explicit handshake-completion
// marker, read under the same lock as the tracked transport: the
// evictor's decision and the transport it describes retire together. Registry
// membership is the WRONG signal — on the stdio plane a session registers
// before its handshake runs, so an eviction landing while the handler is parked
// in Handshake used to pick the authenticated EOF Close, queue behind the
// parked handshake on writeMu, and leave the session alive until the handshake
// deadline fired. The marker is set the instant Handshake returns nil on either
// plane and cleared with the tracked conn in untrack.
func (r *DaemonRunner) forceCloseSession(id string) {
	r.mu.Lock()
	c := r.Conns[id]
	_, done := r.handshakes[id]
	r.mu.Unlock()
	if c == nil {
		return
	}
	r.evictMu.Lock()
	reason := ""
	var detach func()
	if e := r.evictables[id]; e != nil {
		reason = e.closeReason()
		e.mu.Lock()
		detach = e.detach
		e.mu.Unlock()
	}
	r.evictMu.Unlock()
	// Two reasons close raw — no authenticated EOF frame — because for both of
	// them a clean EOF would be a lie the client acts on wrongly. An
	// assignment-change eviction is recoverable by reconnecting at the new
	// address, so the client must not exit 0. A revoked identity is the mirror
	// case: it must not exit 0 EITHER, because exit 0 on a cut session reads as
	// "the operator was finished with me", the supervisor does not restart it,
	// and traffic resumes un tunnelled. Every other reason keeps the
	// authenticated EOF (exit-0 contract unchanged), including the rotated and
	// expired classes, which are routine lifecycle the client returns from.
	//
	// The revoked class additionally writes the refusal record of
	// PRDs/pq-wire-contract-2026-12-09.md §8 when the tracked transport is
	// still a cleartext net.Conn — the peer then reads its reason instead of
	// guessing from a truncation. Once the tunnel handshake is complete there
	// is no cleartext slot left to write to (the frame grammar is the only
	// thing on the socket), so an established session's revoked close is the
	// transport death alone, and the reason reaches the client at its next
	// authentication, where the refusing daemon writes the record.
	raw := reason == evictCloseReasonAssignment || reason == evictCloseReasonRevoked
	// The raw close comes FIRST, then the claim release: the truncation the
	// client must observe is produced by the transport death, and every
	// wake-up path (this close, and the inline hook cancel that reaches the
	// handler's own end path) is now EOF-free for this reason, so no ordering
	// can hand the client a clean exit. Detach still runs synchronously in
	// this dispatcher goroutine — the address claim is released microseconds
	// after the client wakes, long before a redial can complete its handshake
	// and register — so the reconnect never races the retired session.
	// Called outside the locks: Detach fences on in-flight forwards.
	if tc, ok := c.(*tunnel.Conn); ok {
		if !done || raw {
			_ = tc.CloseTransport()
			if raw && detach != nil {
				detach()
			}
			return
		}
		_ = tc.Close()
		return
	}
	if reason == evictCloseReasonRevoked {
		// Record first, close second: the record is the last thing the peer
		// reads before the raw death (§8 ordering law). The seam is typed as a
		// closer, so the write happens only when the tracked transport really
		// is a stream — which is exactly the still-authenticating case the
		// record is for.
		if w, ok := c.(io.Writer); ok {
			_ = writeRefusalRecord(w, identityRevokedRefusalText)
		}
	}
	if raw {
		_ = c.Close()
		if detach != nil {
			detach()
		}
		return
	}
	_ = c.Close()
}
