package runner

// status_server.go is the daemon's operability surface: the daemon's Unix
// status control socket and the status document it answers with. The `burrow status`
// client stays in cmd/burrow.
//
// The protocol is one-shot and request-free: the daemon binds a Unix stream
// socket, every connection receives exactly one newline-terminated JSON
// document, then EOF. Nothing on the socket mutates the daemon, so a status
// client cannot disturb a running session; the write deadline and the silent
// drop of a failed write keep a stalled or curious reader from becoming a
// daemon event.
//
// The document joins the frozen daemon.Registry (identity, state, timing) with
// the runner-local live-session tracker (plane, packet counters, rekey epoch),
// which is why the join and the tracker live here rather than in daemon.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/deagy/burrow/internal/plat"
	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
)

const (
	// StatusVersion is the status document schema version. The schema grows
	// additively: readers tolerate unknown fields, so a new version is only
	// required when a field changes meaning or is removed. Version 2 adds
	// refusals / refusals_dropped (the 2026-12 review ruling on status
	// counters) after sessions, and later additive growth (the per-session
	// post-quantum truth block on session rows) keeps version 2 because no
	// existing field changes meaning.
	StatusVersion = 2
	// StatusSocketPathMax is Linux's sun_path limit: a Unix socket address
	// longer than this cannot be bound, and the raw syscall message is not
	// something an operator should have to decode.
	StatusSocketPathMax = 108
	// statusWriteDeadline bounds one status response write.
	statusWriteDeadline = 5 * time.Second
	// StatusResponseMax caps what `burrow status` reads from a socket: a
	// daemon that never closes must not pin the client's memory.
	StatusResponseMax = 4 << 20
)

// StatusKeyRing is the key-ring block of the status document: the path the
// daemon loaded from, how many clients it holds, and the sha256 hex of the
// exact bytes it accepted. It is null in the document when no ring is
// configured.
type StatusKeyRing struct {
	Path    string `json:"path"`
	Clients int    `json:"clients"`
	SHA256  string `json:"sha256"`
	// Bytes is the length of the accepted document currently in service.
	// Scope: daemon — it describes the loaded generation, not a session,
	// so it is non-zero with zero live sessions. Absence: it is absent only
	// with the whole keyring block (a daemon serving without a ring), never
	// alone; a block with no bytes figure predates the field. Bound: the
	// ring intake ceiling (auth.MaxKeyRingBytes) is enforced on the read, so
	// this figure can never exceed it. Order position: last in the keyring
	// object, after sha256. Version policy: additive at StatusVersion 2.
	Bytes int `json:"keyring_bytes"`
}

// StatusSession is one session row. sent/recv/dropped are pointers so a stdio
// row omits the keys entirely: an stdio session has no packet counters, and
// omitting beats zero-filling. The fields appended after dropped (suite,
// sig_alg, the three individually named fingerprints, pinned, handshake_bytes)
// are always emitted: an empty string or zero reports "not observed for this
// session" (a legacy v1 row), never a missing key, so a consumer can bind to
// their presence. x25519_ephemeral is the one exception, appended after
// handshake_bytes: it names the daemon's local X25519 contribution and is
// observed only under suite 0x02, so the key is absent — not empty — on every
// other row, and absence is the report for "no X25519 member ran".
type StatusSession struct {
	ID         string `json:"id"`
	Client     string `json:"client"`
	Remote     string `json:"remote"`
	Plane      string `json:"plane"`
	Policy     string `json:"policy"`
	State      string `json:"state"`
	Auth       string `json:"auth"`
	StartedAt  string `json:"startedAt"`
	AgeSeconds int64  `json:"ageSeconds"`
	Rekeys     int    `json:"rekeys"`
	Sent       *int64 `json:"sent,omitempty"`
	Recv       *int64 `json:"recv,omitempty"`
	Dropped    *int64 `json:"dropped,omitempty"`
	// Suite is the cipher suite the negotiated handshake ran under, as the
	// daemon observed it ("0x01"). "" when the session predates reporting.
	Suite string `json:"suite"`
	// SigAlg is the signature algorithm pair the identity ring admits
	// ("ml-dsa-87+ed25519"). "" when the session predates reporting.
	SigAlg string `json:"sig_alg"`
	// KemFingerprint is the SHA-384 hex of the ephemeral post-quantum KEM
	// public key this session's handshake carried. It changes every handshake.
	KemFingerprint string `json:"kem_fingerprint"`
	// ServerIdentityFingerprint is the SHA-384 hex of the daemon's own
	// long-lived identity bundle — the fingerprint clients pin.
	ServerIdentityFingerprint string `json:"server_identity_fingerprint"`
	// ClientIdentityFingerprint is the SHA-384 hex of the admitted client's
	// identity bundle as held in the key ring.
	ClientIdentityFingerprint string `json:"client_identity_fingerprint"`
	// Pinned reports whether the client asked the daemon to omit presenting
	// its identity bundle, which only a client holding a full-bundle pin
	// does. It is disclosure of what the server observed, not an
	// enforcement: a client that pins in any other way (or not at all) is
	// reported false because the server cannot observe what it verified.
	Pinned bool `json:"pinned"`
	// HandshakeBytes is the total number of bytes the authenticated handshake
	// moved in both directions on this session's transport.
	HandshakeBytes int `json:"handshake_bytes"`
	// X25519Ephemeral is the SHA-384 hex fingerprint of the daemon's own
	// ephemeral X25519 public value for this session — the value it
	// contributed to the signed transcript under suite 0x02 (contract §4).
	// It is evidence, not secret material. Emitted only for an observed 0x02
	// session: on 0x01 rows the key is absent, not empty, so the 0x01 row
	// field set is unchanged.
	X25519Ephemeral string `json:"x25519_ephemeral,omitempty"`
	// EnforceAfter is the per-session countdown, as a Go duration string,
	// until a pending next-rekey enforcement lands: the moment the session's
	// next rekey is authorized-refused (the LATER of that rekey and the
	// reload that scheduled it). Scope: per session. Absence semantics: the
	// key is absent (never empty) while no enforcement is pending — identity
	// active, load policy (enforcement was immediate eviction), or the gate
	// predates scheduling; a session whose next rekey the daemon cannot name
	// logs enforce_after=never on its one enforcement line and carries no
	// countdown here, because no duration exists to count. Bound: a Go
	// duration string, under 24 characters.
	EnforceAfter string `json:"enforce_after,omitempty"`
	// The ESP per-SA counters are the kernel XFRM statistics of this session's
	// data plane (owner's ruling of 2026-12-14), sourced from the kernel rather
	// than from userspace packet.Stats — so sent/recv/dropped keep their
	// userspace source and StatusVersion stays 2. Two sources are surfaced:
	//
	//   - the live counters (esp_bytes … esp_failed) are the sum of the kernel's
	//     currently-installed owned SA pair, read at snapshot time via
	//     StateGetOwned; they move with live traffic and reset when the SA pair
	//     is rekeyed or torn down;
	//   - the cumulative counters (esp_cum_bytes … esp_cum_failed) accumulate
	//     across every SA this session deleted, the stats-loss mitigation the
	//     session records before each delete (espsession.go), so deleting an SA
	//     never loses its accumulated counts.
	//
	// Replay-window naming is faithful to the kernel's meaning: esp_replay_window
	// counts frames seen inside the replay window and moves per data packet, not
	// per loss event. All ten keys are absent on non-ESP rows (omitempty) and
	// present — even at zero — on ESP rows. Field order here is the wire order
	// encoding/json emits, so these are appended after enforce_after.
	ESPBytes        *uint64 `json:"esp_bytes,omitempty"`
	ESPPackets      *uint64 `json:"esp_packets,omitempty"`
	ESPReplayWindow *uint32 `json:"esp_replay_window,omitempty"`
	ESPReplay       *uint32 `json:"esp_replay,omitempty"`
	ESPFailed       *uint32 `json:"esp_failed,omitempty"`
	ESPCumBytes     *uint64 `json:"esp_cum_bytes,omitempty"`
	ESPCumPackets   *uint64 `json:"esp_cum_packets,omitempty"`
	ESPCumReplayWin *uint32 `json:"esp_cum_replay_window,omitempty"`
	ESPCumReplay    *uint32 `json:"esp_cum_replay,omitempty"`
	ESPCumFailed    *uint32 `json:"esp_cum_failed,omitempty"`
}

// StatusSnapshot is the schema document. The field order here is the
// wire order encoding/json emits, so it is part of the pinned contract.
// Version 1 fields are byte-identical; version 2 appends the refusal counters
// after sessions.
type StatusSnapshot struct {
	Version       int             `json:"version"`
	Fingerprint   string          `json:"fingerprint"`
	Listening     string          `json:"listening"`
	Handshake     string          `json:"handshake"`
	Policy        string          `json:"policy"`
	MaxClients    int             `json:"maxClients"`
	Clients       int             `json:"clients"`
	StartedAt     string          `json:"startedAt"`
	UptimeSeconds int64           `json:"uptimeSeconds"`
	KeyRing       *StatusKeyRing  `json:"keyring"`
	Sessions      []StatusSession `json:"sessions"`
	// Refusals counts every connection the daemon turned away: pre-auth budget
	// refusals and hello-deadline refusals (the 2026-12 review ruling
	// on status counters).
	Refusals int64 `json:"refusals"`
	// RefusalsDropped counts refusal lines that did not reach the refuse
	// queue (drained or bounded) — the silent-drop count the review ruling
	// on status counters asked to surface. Operator meaning: refusals stays
	// exact either way, because it is counted when the connection is turned
	// away, not when the line drains — so a non-zero value here means the
	// per-peer refusal detail (who, when, why) was under-reported in the
	// refuse log while the totals remained authoritative. Nothing to
	// remediate on the peer side; sustained growth across polls says the
	// refuse queue's bound is worth revisiting.
	RefusalsDropped int64 `json:"refusals_dropped"`
	// AcceptRetries counts temporary accept retries across every tunnel
	// serve loop since process start (the review ruling on status counters,
	// added by the operator-truth batch).
	AcceptRetries int64 `json:"accept_retries"`
	// DaemonClock is the daemon's own deciding clock — the single instant
	// every identity verdict in this document was judged against — as RFC
	// 3339 UTC. Scope: daemon. Absence semantics: the key is always present;
	// a daemon that has not yet made a verdict reports the clock it is
	// holding now, so there is no "unset". Rendering: shown as the daemon
	// clock on the status header line and verbatim in JSON. Bound: 20
	// characters. Order position: appended after accept_retries. Version
	// policy: additive at StatusVersion 2, the version is NOT bumped.
	DaemonClock string `json:"daemon_clock"`
	// MaxSeenClock is the furthest instant the daemon's clock authority has
	// ever handed out, as RFC 3339 UTC. Scope: daemon. Absence semantics: the
	// key is always present; it equals DaemonClock unless the clock has been
	// corrected backward, in which case it is later and names a window already
	// passed. Rendering: the max-seen clock on the status header line, verbatim
	// in JSON. Bound: 20 characters. Order position: after daemon_clock.
	// Version policy: additive at StatusVersion 2.
	MaxSeenClock string `json:"max_seen_clock"`
	// ClockBackwardSteps counts how many times the deciding clock stepped
	// backward past the identity tolerance (five minutes) — a snapshot restore
	// or a large NTP correction. Scope: daemon. Absence semantics: the key is
	// always present; zero is the normal value. Rendering: the backward-steps
	// count on the status header line, verbatim in JSON. Bound: a count. Order
	// position: after max_seen_clock. Version policy: additive at
	// StatusVersion 2. A non-zero count with zero live sessions is exactly the
	// case that must be visible: the clock moved, nothing was re-admitted
	// silently, and the operator can see which verdicts predate the step.
	ClockBackwardSteps int64 `json:"clock_backward_steps"`
	// RevocationEnforce names the enforcement mode the daemon is running:
	// "load" or "next-rekey". Scope: daemon. Absence semantics: the key is
	// always present; it reports the normalised mode (an unset or unknown
	// value reads "load", the fail-closed default). Rendering: the enforce
	// mode on the status header line, verbatim in JSON. Bound: a short word.
	// Order position: after clock_backward_steps. Version policy: additive at
	// StatusVersion 2.
	RevocationEnforce string `json:"revocation_enforce"`
	// ExpiryWarnSeconds is the expiry-warning window in force, in seconds:
	// a key the daemon will refuse within this many seconds earns a warning at
	// load and reload. Scope: daemon. Absence semantics: the key is always
	// present; zero means the warning is switched off, never "unknown".
	// Rendering: the window as a Go duration on the status header line, the
	// raw second count here. Bound: a count. Order position: after
	// revocation_enforce. Version policy: additive at StatusVersion 2.
	ExpiryWarnSeconds int64 `json:"expiry_warn_seconds"`
	// ExpiringSoon is how many keys of the loaded ring fall inside the
	// expiry-warning window. Scope: daemon — it is non-zero with zero live
	// sessions, the fact a status poll must surface before anything breaks.
	// Absence semantics: the key is always present; zero means nothing is
	// expiring within the window. Rendering: the expiring count on the status
	// header line, verbatim in JSON. Bound: at most the ring's key count.
	// Order position: after expiry_warn_seconds. Version policy: additive at
	// StatusVersion 2.
	ExpiringSoon int `json:"expiring_within_30d"`
	// KeyRingLoadError carries the last key-ring load or reload refusal text
	// verbatim (the ceiling refusal naming byte count and cap, or a parse
	// error). Scope: daemon. Absence semantics: the key is absent (never
	// empty) while the last load succeeded; a non-empty value means the
	// document still in service is the PREVIOUS generation, and the text is
	// exactly why. Rendering: appended to the keyring line when set. Bound:
	// one error string. Order position: after expiring_within_30d. Version
	// policy: additive at StatusVersion 2, emitted with omitempty so a healthy
	// daemon's document does not grow a stray empty key.
	KeyRingLoadError string `json:"keyring_load_error,omitempty"`
	// Keys reports every key of the loaded ring the way the daemon judges it
	// right now — algorithm, selector, fingerprint, not_before/not_after,
	// revoked, and the verdict — so a daemon with zero live sessions still
	// shows per-key state. Scope: daemon. Absence semantics: the list is
	// absent (nil, not empty) when no ring is installed at all; a loaded ring
	// always reports its full key list, including a ring with zero clients.
	// Rendering: one table row per key beneath the daemon line, verbatim as a
	// JSON array here. Bound: the ring's own size ceiling bounds the count, so
	// the document stays inside StatusResponseMax. Order position: after the
	// daemon counters, before the session rows are marshalled (it is the last
	// field declared, hence last in the object). Version policy: additive at
	// StatusVersion 2.
	Keys []StatusRingKey `json:"keys,omitempty"`
	// QKDChannel names the configured QKD source the daemon's posture was
	// resolved from (the off|file|api|channel vocabulary of the conf
	// surface). Scope: daemon — a posture fact, present with zero live
	// sessions. Absence semantics: absent (never empty) when the QKD posture
	// is off; a daemon that serves QKD always names its source. Rendering:
	// the channel on the status header's qkd line, verbatim here. Bound: one
	// source name. Order position: after keys. Version policy: additive at
	// StatusVersion 2, which stays 2. Consumer contract (the owner's ruling
	// of 2026-12-09): a reader of an older build meets this document at the
	// version it already knows — table mode reads the fields it knows and
	// ignores the rest; --json passes the bytes through verbatim, so an old
	// consumer sees the new fields as unknown keys and never rejects the
	// document. Only a version the reader does not know trips the table
	// mode's refusal with its unreadable-document wording; additive fields
	// at a known version do not.
	QKDChannel string `json:"qkd_channel,omitempty"`
	// QKDKeyID names the most recently consumed QKD key ID, in canonical
	// form. Scope: daemon — it outlives every session the daemon served and
	// persists across a restart through the store's backing file. Absence
	// semantics: absent (never empty) before the first consumption and while
	// the QKD posture is off; a daemon that has consumed at least one ID
	// always names the latest. Consumption precedes the fetch, so an ID
	// whose fetch was then refused is still named here — the claim is the
	// fact this field reports, not a success signal. Rendering: the key ID
	// on the status header's qkd line, verbatim here. Bound: one canonical
	// key ID. Order position: after qkd_channel. Version policy: additive at
	// StatusVersion 2, which stays 2; the same consumer contract as
	// qkd_channel applies.
	QKDKeyID string `json:"qkd_key_id,omitempty"`
	// QKDFailures counts the daemon-side QKD session refusals the fetch step
	// produced: a failed fetch, a consumed-ID reuse, or wrong key material
	// width. Scope: daemon — cumulative across every session served, present
	// with zero live sessions; zero is the honest count of a daemon that has
	// served QKD without a single refusal. Absence semantics: absent (nil)
	// when the QKD posture is off; on a QKD-serving daemon the pointer is
	// present even at zero, so presence itself is unambiguous. Rendering:
	// the failure count on the status header's qkd line, verbatim here.
	// Bound: a counter. Order position: after qkd_key_id — the last field
	// declared, hence last in the object. Version policy: additive at
	// StatusVersion 2, which stays 2; the same consumer contract as
	// qkd_channel applies.
	QKDFailures *int64 `json:"qkd_failures,omitempty"`
	// ESPRefusals counts the daemon-side ESP session refusals the data plane
	// produced: a named refusal at the keying exchange or an ownership-range
	// exhaustion (the owner's ruling of 2026-12-13). Scope: daemon —
	// cumulative across every session served, present with zero live
	// sessions; zero is the honest count of an ESP daemon that engaged
	// without a single refusal. Absence semantics: absent (nil) when the
	// daemon never engaged the ESP data plane (the userspace posture); on an
	// ESP-serving daemon the pointer is present even at zero, so presence
	// itself is unambiguous. Rendering: the refusal count on the status
	// header's esp line, verbatim here. Bound: a counter. Order position:
	// after qkd_failures. Version policy: additive at StatusVersion 2, which
	// stays 2; the same consumer contract as qkd_channel applies.
	ESPRefusals *uint64 `json:"esp_refusals,omitempty"`
	// ESPInstallFailures counts the kernel install failures the ESP data plane
	// produced: a refused SA or policy install at the keying exchange. Same
	// scope, absence semantics, rendering, and version policy as
	// ESPRefusals; order position: after esp_refusals.
	ESPInstallFailures *uint64 `json:"esp_install_failures,omitempty"`
	// ESPOversizeDrops is the live oversize-drop delta since the previous
	// status snapshot: outbound packets whose post-encapsulation size exceeds
	// the outer path MTU, observed through the netns-scoped /proc/net/xfrm_stat
	// oversize counter (the owner's ruling of 2026-12-15). The sampler in
	// daemon_lifecycle.go computes it from the daemon's own netns readings on
	// every snapshot; a read error publishes nothing new and the value keeps
	// its previous state. Same scope, absence semantics, rendering, and version
	// policy as ESPRefusals; order position: after esp_install_failures.
	ESPOversizeDrops *uint64 `json:"esp_oversize_drops,omitempty"`
	// ESPCumOversizeDrops is the cumulative oversize-drop total since the
	// sampler's first observation of the daemon's netns counter — the running
	// total behind ESPOversizeDrops, restarting from the reset reading when
	// the netns counter resets. Same scope, absence semantics, rendering, and
	// version policy as ESPRefusals; order position: after esp_oversize_drops
	// — the last field declared, hence last in the object.
	ESPCumOversizeDrops *uint64 `json:"esp_cum_oversize_drops,omitempty"`
}

// StatusMeta carries the daemon-level facts the status document reports
// verbatim. They are decided when the daemon starts (what it listens on, which
// handshake it speaks, its server-key fingerprint, its client cap) and passed
// into the snapshot builder, so the DaemonRunner itself keeps no duplicates of
// them.
type StatusMeta struct {
	// Listening is the listen address as the daemon logged it at serve time:
	// the single --addr, or the port pool joined the same way the serving Log
	// line joins it.
	Listening string
	// Fingerprint is the server identity fingerprint, "" when the daemon has
	// no identity key.
	Fingerprint string
	MaxClients  int
}

// liveSession is one entry of the cmd-local live-session tracker: the per-plane
// data the Registry does not carry. stats and epoch are nil for a session with
// no packet plane (epoch is also nil when a plane has no rekey counter to
// report).
type liveSession struct {
	ID    string
	Plane string
	Stats func() packet.Stats
	Epoch func() int
}

// TrackSession registers a live session's plane and its counter accessors
// alongside the existing track/untrack lifecycle. The accessor closures are
// captured from locals by the caller, so reading them at snapshot time cannot
// race with the session goroutine that owns them.
func (r *DaemonRunner) TrackSession(id, plane string, stats func() packet.Stats, epoch func() int) {
	r.liveMu.Lock()
	defer r.liveMu.Unlock()
	if r.live == nil {
		r.live = make(map[string]liveSession)
	}
	r.live[id] = liveSession{ID: id, Plane: plane, Stats: stats, Epoch: epoch}
}

// unTrackSession forgets a finished session. It runs in the same exit paths
// that untrack the connection and remove the Registry entry.
func (r *DaemonRunner) UntrackSession(id string) {
	r.liveMu.Lock()
	defer r.liveMu.Unlock()
	delete(r.live, id)
}

// ESPSessionStats is one session's kernel XFRM per-SA counters, both sources
// folded into one value for the status row: the live counters of the installed
// owned SA pair and the cumulative counters across every deleted SA. The field
// names keep the kernel's own counter names (xfrm.SAStats).
type ESPSessionStats struct {
	LiveBytes        uint64
	LivePackets      uint64
	LiveReplayWindow uint32
	LiveReplay       uint32
	LiveFailed       uint32
	CumBytes         uint64
	CumPackets       uint64
	CumReplayWindow  uint32
	CumReplay        uint32
	CumFailed        uint32
}

// espStatsView folds the two kernel sources into one ESPSessionStats: the live
// counters are the sum of every SA the selector currently carries (StateGetOwned),
// and the cumulative counters come from the session's stats-loss mitigation
// (CumulativeSAStats). It is best-effort observation: a kernel read fault leaves
// the live counters at zero, never failing the snapshot itself.
func espStatsView(installer ESPInstaller, sel xfrm.Selector, sess *ESPSession) ESPSessionStats {
	var view ESPSessionStats
	if installer != nil {
		if stats, err := installer.StateGetOwned(sel); err == nil {
			for _, st := range stats {
				view.LiveBytes += st.Bytes
				view.LivePackets += st.Packets
				view.LiveReplayWindow += st.ReplayWindow
				view.LiveReplay += st.Replay
				view.LiveFailed += st.Failed
			}
		}
	}
	if sess != nil {
		cum := sess.CumulativeSAStats()
		view.CumBytes = cum.Bytes
		view.CumPackets = cum.Packets
		view.CumReplayWindow = cum.ReplayWindow
		view.CumReplay = cum.Replay
		view.CumFailed = cum.Failed
	}
	return view
}

// TrackESPStats registers a live session's kernel per-SA counter accessor
// alongside the track/untrack lifecycle. The accessor closure is captured from
// locals by the caller, so reading it at snapshot time cannot race with the
// session goroutine that owns the installer and session. This is a NEW seam:
// TrackSession's four-argument signature is untouched, so the existing pinned
// tests keep passing.
func (r *DaemonRunner) TrackESPStats(id string, read func() ESPSessionStats) {
	r.espStatsMu.Lock()
	defer r.espStatsMu.Unlock()
	if r.espStats == nil {
		r.espStats = make(map[string]func() ESPSessionStats)
	}
	r.espStats[id] = read
}

// UntrackESPStats forgets a finished session's kernel counter accessor. It runs
// in the same exit paths that untrack the connection and remove the Registry
// entry.
func (r *DaemonRunner) UntrackESPStats(id string) {
	r.espStatsMu.Lock()
	defer r.espStatsMu.Unlock()
	delete(r.espStats, id)
}

// BuildStatusSnapshot joins the Registry with the live-session tracker. Only
// sessions the tracker knows about are listed, and each one reads its identity,
// state and timing from the Registry, so a draining session is visible during
// the drain window and a session that has already left is gone from the next
// document. Rows are ordered by StartedAt ascending, tie-broken by id.
func (r *DaemonRunner) BuildStatusSnapshot(meta StatusMeta) StatusSnapshot {
	now := r.identityNow()
	snap := StatusSnapshot{
		Version:     StatusVersion,
		Fingerprint: meta.Fingerprint,
		Listening:   meta.Listening,
		// Every daemon is an authenticated one now; the field stays in
		// the document as a constant so consumers keep parsing it. The
		// value "v4" names the current authenticated handshake plane,
		// not a document schema version: the document's own version is
		// StatusVersion (2), and this field moved with the plane rather
		// than with the schema.
		Handshake:     "v4",
		Policy:        r.Policy,
		MaxClients:    meta.MaxClients,
		Clients:       r.Registry.Count(),
		StartedAt:     r.StartedAt.UTC().Format(time.RFC3339),
		UptimeSeconds: int64(now.Sub(r.StartedAt).Seconds()),
	}
	// The clock facts, read from the same authority every verdict used: the
	// deciding instant (this snapshot's own "now"), the furthest instant the
	// daemon ever handed out, and how many times the wall clock stepped
	// backward past the tolerance since start-up. A restored snapshot shows
	// up here as max_seen_clock ahead of daemon_clock with a non-zero step
	// count — the reader can tell which verdicts fall inside a window that
	// had already passed.
	snap.DaemonClock = now.UTC().Format(time.RFC3339)
	_, maxSeen, steps, _ := r.clockAuthority().report()
	if !maxSeen.IsZero() {
		snap.MaxSeenClock = maxSeen.UTC().Format(time.RFC3339)
	}
	snap.ClockBackwardSteps = steps
	snap.RevocationEnforce = r.revocationPolicy()
	snap.ExpiryWarnSeconds = int64(r.expiryWarn().Seconds())
	snap.ExpiringSoon = int(r.expiringSoon.Load())
	snap.KeyRingLoadError = r.keyringLoadError()
	// The keyring block reads the holder's current unit: path, client count,
	// and hash always come from the same accepted generation, and the block
	// is null for a daemon with no ring.
	if ring, ringPath, ringSHA := r.KeyRing.Snapshot(); ring != nil {
		snap.KeyRing = &StatusKeyRing{
			Path:    ringPath,
			Clients: len(ring.IDs()),
			SHA256:  ringSHA,
			Bytes:   int(r.keyringBytes.Load()),
		}
		// Daemon-scope per-key lifecycle rows, judged by the same reporter
		// an offline check runs — present with zero live sessions, absent
		// only when there is no ring at all.
		snap.Keys = RingKeyVerdicts(ring, now, r.expiryWarn())
	}
	// The QKD posture fields are daemon-scope facts of the posture itself:
	// present with zero live sessions, absent only when QKD is off. The
	// failure count rides the daemon's own counter, which every refused
	// demanded session bumps at the fetch step; the latest key ID comes from
	// the store, which names the newest consumption even when that
	// consumption's fetch was refused.
	if r.QKD != nil {
		snap.QKDChannel = r.QKD.Source
		if r.qkdStore != nil {
			if id := r.qkdStore.Last(); id != "" {
				snap.QKDKeyID = id
			}
		}
		failures := r.QKDFetchFailures.Load()
		snap.QKDFailures = &failures
	}
	// The ESP counters are daemon-scope facts of the data-plane posture
	// itself: present with zero live sessions, absent only when the daemon
	// never engaged the ESP data plane (the userspace posture). Both ride the
	// daemon's own atomics; zero is the honest count of an ESP daemon that
	// engaged without a refusal or an install failure.
	if r.ESPMode {
		// Sample the daemon's own netns oversize counter before publishing:
		// the live delta and cumulative total are computed from the last two
		// raw readings (sampleESPOversize in daemon_lifecycle.go). A read
		// error publishes nothing new and leaves the atomics untouched, so
		// the document keeps its previous values — honest zeros until the
		// first successful sample.
		r.sampleESPOversize()
		refusals := r.ESPRefusals.Load()
		installFailures := r.ESPInstallFailures.Load()
		oversizeDrops := r.ESPOversizeDrops.Load()
		cumOversizeDrops := r.ESPCumOversizeDrops.Load()
		snap.ESPRefusals = &refusals
		snap.ESPInstallFailures = &installFailures
		snap.ESPOversizeDrops = &oversizeDrops
		snap.ESPCumOversizeDrops = &cumOversizeDrops
	}
	// The daemon-scope fingerprint is the CURRENT signing generation, not
	// the startup one: after a hot swap the holder is the truth operators
	// audit, so its fingerprint overwrites the boot metadata (the holder is
	// installed on every real daemon path; hand-built and v1 runners keep
	// the metadata value).
	if _, _, _, fp := r.ServerIdentity.Snapshot(); fp != "" {
		snap.Fingerprint = fp
	}

	r.liveMu.Lock()
	entries := make([]liveSession, 0, len(r.live))
	for _, e := range r.live {
		entries = append(entries, e)
	}
	r.liveMu.Unlock()

	type timedRow struct {
		row   StatusSession
		start time.Time
	}
	rows := make([]timedRow, 0, len(entries))
	for _, e := range entries {
		sess, ok := r.Registry.Get(e.ID)
		if !ok {
			// Registered by the tracker but not (or no longer) in the
			// Registry: not a session an operator can act on yet.
			continue
		}
		row := StatusSession{
			ID:         sess.ID,
			Client:     sess.ClientID,
			Remote:     sess.RemoteAddr,
			Plane:      e.Plane,
			Policy:     sess.Policy,
			State:      string(sess.State),
			Auth:       sess.AuthMethod,
			StartedAt:  sess.StartedAt.UTC().Format(time.RFC3339),
			AgeSeconds: int64(now.Sub(sess.StartedAt).Seconds()),
			// Post-quantum session truth, joined from the Registry row. The
			// three fingerprints are distinct values with distinct meanings;
			// a legacy row reports the zero values, never a missing key.
			Suite:                     sess.Suite,
			SigAlg:                    sess.SigAlg,
			KemFingerprint:            sess.KemFingerprint,
			ServerIdentityFingerprint: sess.ServerIdentityFingerprint,
			ClientIdentityFingerprint: sess.ClientIdentityFingerprint,
			Pinned:                    sess.Pinned,
			HandshakeBytes:            sess.HandshakeBytes,
			// The hybrid-only evidence field: the daemon's LOCAL X25519
			// contribution for an observed 0x02 session, same convention as
			// KemFingerprint (this daemon's ephemeral value). Empty for 0x01
			// and legacy rows, where omitempty keeps the key absent.
			X25519Ephemeral: sess.X25519Ephemeral,
		}
		if e.Epoch != nil {
			row.Rekeys = e.Epoch()
		}
		if e.Stats != nil {
			st := e.Stats()
			sent, recv, dropped := st.Sent, st.Recv, st.Dropped
			row.Sent, row.Recv, row.Dropped = &sent, &recv, &dropped
		}
		// Per-session enforcement countdown (rekey_gate.go): absent unless
		// this session's identity has a pending next-rekey enforcement.
		row.EnforceAfter = r.gateFor(e.ID).status(now)
		// The ESP per-SA counters ride the kernel XFRM statistics of this
		// session's data plane (status_server.go espStatsView): present on ESP
		// rows — even at zero — and absent on non-ESP rows, where no accessor
		// was registered. sent/recv/dropped above keep their userspace source,
		// so StatusVersion stays 2.
		r.espStatsMu.Lock()
		read := r.espStats[e.ID]
		r.espStatsMu.Unlock()
		if read != nil {
			v := read()
			row.ESPBytes = &v.LiveBytes
			row.ESPPackets = &v.LivePackets
			row.ESPReplayWindow = &v.LiveReplayWindow
			row.ESPReplay = &v.LiveReplay
			row.ESPFailed = &v.LiveFailed
			row.ESPCumBytes = &v.CumBytes
			row.ESPCumPackets = &v.CumPackets
			row.ESPCumReplayWin = &v.CumReplayWindow
			row.ESPCumReplay = &v.CumReplay
			row.ESPCumFailed = &v.CumFailed
		}
		rows = append(rows, timedRow{row: row, start: sess.StartedAt})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].start.Equal(rows[j].start) {
			return rows[i].start.Before(rows[j].start)
		}
		return rows[i].row.ID < rows[j].row.ID
	})
	snap.Sessions = make([]StatusSession, 0, len(rows))
	for _, tr := range rows {
		snap.Sessions = append(snap.Sessions, tr.row)
	}
	snap.Refusals = r.refusals.Load()
	snap.RefusalsDropped = r.refusalsDropped.Load()
	snap.AcceptRetries = tunnel.AcceptRetryCount()
	return snap
}

// LoadKeyRingHashed loads the client key ring at path and reports the sha256
// hex of the raw bytes it loaded, so the status document and the startup Log can
// name the exact bytes the daemon is running. This is
// a SINGLE read: the bytes are read once under the byte cap, hashed, and the
// SAME buffer is parsed through auth.ParseKeyRing, so the reported hash can
// never describe bytes other than the ring the daemon validated (a concurrent
// editor between a read-for-parse and a read-for-hash used to make that
// possible). A ring at or over auth.MaxKeyRingBytes is refused by name — path,
// byte count, cap — before any parser sees bytes; other read failures are
// wrapped exactly as auth.LoadKeyRing wraps its own, so a missing or unreadable
// file reads the same here as on reload.
func LoadKeyRingHashed(path string) (*auth.KeyRing, string, error) {
	raw, err := auth.ReadKeyRingBounded(path)
	if err != nil {
		var oversize *auth.ErrKeyRingOversize
		if errors.As(err, &oversize) {
			// The bounded read's refusal already names path, byte count and
			// cap; wrapping it would bury the figures behind the read wording.
			return nil, "", err
		}
		return nil, "", fmt.Errorf("auth: read key ring: %w", err)
	}
	return LoadKeyRingHashedBytes(path, raw)
}

// LoadKeyRingHashedBytes parses exactly the audited bytes and reports the
// sha256 hex of those same bytes — the load the daemon consumes after
// trustAnchorAudit, so the reported hash can never describe bytes other than
// the ring the daemon validated. The byte cap is enforced here too, before the
// parser sees the bytes: the audited bytes arrive from a cap-plus-one read that
// sizes nothing, so this is where an audited ring at or over the cap is named
// and refused rather than parsed or truncated.
func LoadKeyRingHashedBytes(path string, raw []byte) (*auth.KeyRing, string, error) {
	if err := auth.CheckKeyRingBytes(path, raw); err != nil {
		return nil, "", err
	}
	ring, err := auth.ParseKeyRing(raw)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return ring, hex.EncodeToString(sum[:]), nil
}

// StartStatusSocket binds the daemon's status socket when one is configured and
// starts serving it. It runs before the listener serves, so the socket exists
// exactly when sessions can exist, and a bind failure fails daemon startup. The
// returned shutdown function closes the listener and removes the socket file,
// and returns once that is done; it is safe to call more than once.
//
// The socket runs on its own context rather than the daemon's: the daemon
// context is cancelled the moment shutdown begins, and an operator has to be
// able to ask who is still draining throughout the drain window. The daemon
// calls the returned shutdown when its serve loop returns, after the drain, so
// the socket lives exactly as long as the daemon process does.
func (r *DaemonRunner) StartStatusSocket(meta StatusMeta) (func(), error) {
	if r.StatusSocket == "" {
		return func() {}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	shutdown, err := ServeStatusSocket(ctx, r.StatusSocket, func() StatusSnapshot {
		return r.BuildStatusSnapshot(meta)
	}, r.Logf)
	if err != nil {
		cancel()
		return nil, err
	}
	return func() {
		shutdown()
		cancel()
	}, nil
}

// ErrStatusSocketNotSocket is returned when the configured status-socket path
// exists but is not a Unix socket. ServeStatusSocket only ever removes a
// stale SOCKET a dead daemon left behind, because it knows how to recreate one;
// a regular file, directory, or any other object at that path is not its to
// delete, so it refuses and names it and the operator clears the path.
var ErrStatusSocketNotSocket = errors.New("status socket path exists and is not a socket")

// ServeStatusSocket binds path and answers every connection with one status
// document. The path is checked against sun_path before it is touched, an
// existing path is probed by dialing (a live listener means another daemon owns
// the socket and startup fails; a stale socket file is removed; any other
// existing object is refused rather than deleted), and the bound socket is
// chmod'ed to 0600. On ctx cancellation, or when the returned shutdown function
// runs, the listener is closed and the file removed.
//
// Ownership: every removal of the path is ownership-aware and
// serialized. Socket inodes cannot be open(2)ed (ENXIO), so ownership is
// tokened by an flock on a root-owned 0600 lock file adjacent to the socket
// path: ServeStatusSocket opens the lock file and holds the flock for its
// whole life. A startup that finds the lock held refuses with a distinct
// error instead of deleting a socket another owner is mid-lifecycle over,
// and a shutdown removes the path only while the path still names its own
// socket. A live daemon's socket therefore survives a concurrent, overlapping
// start or stop, even when the dial probe failed to see the listener.
func ServeStatusSocket(ctx context.Context, path string, snapshot func() StatusSnapshot, logf func(string, ...any)) (func(), error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}

	if len(path) > StatusSocketPathMax {
		return nil, fmt.Errorf("status socket path %q too long (%d bytes, max %d)", path, len(path), StatusSocketPathMax)
	}
	// Stale-file rule: dial before touching. A successful dial is a live daemon,
	// and taking its socket would silently split status traffic. A failed dial
	// over an existing path is either a stale socket (ours to remove) or some
	// other object (not ours to remove).
	stale := false
	if c, err := net.Dial("unix", path); err == nil {
		_ = c.Close()
		return nil, fmt.Errorf("status socket %q already in use", path)
	} else {
		info, lerr := os.Lstat(path)
		if lerr != nil {
			// A Lstat failure other than "not there" (EACCES, a directory
			// we cannot read, resource pressure) is not silently swallowed:
			// the bind that follows would state a setup problem without
			// telling the operator what is at the path.
			if !errors.Is(lerr, fs.ErrNotExist) {
				logf("status socket %q: Lstat: %v (continuing with the bind)\n", path, lerr)
			}
		} else if info.Mode().Type()&fs.ModeSocket == 0 {
			// Not a socket: the dial could not have reached a daemon, and this
			// is not a file ServeStatusSocket created, so leave it alone.
			return nil, fmt.Errorf("%w: %s", ErrStatusSocketNotSocket, path)
		} else {
			// Only "nobody is listening" (ECONNREFUSED) makes a socket file stale:
			// another dial error — EACCES, resource pressure — can
			// come from a LIVE daemon we merely failed to reach, and removing its
			// socket would silently split status traffic.
			if !plat.IsConnectionRefused(err) {
				return nil, fmt.Errorf("status socket %q: %w", path, err)
			}
			stale = true
		}
	}

	// Claim ownership BEFORE the path is touched. The flock is atomic:
	// exactly one startup at a time can hold it, and it is held from here to
	// the end of cleanup, so no other burrow owner can bind, unbind, or
	// reclaim this path while we do.
	lock, lerr := acquireStatusLock(path)
	if lerr != nil {
		return nil, lerr
	}
	if stale {
		// A stale socket file from a daemon that is no longer listening — and
		// no owner holds the lock, so this file is truly orphaned.
		if err := os.Remove(path); err != nil {
			if cerr := lock.Close(); cerr != nil {
				logf("status socket %q: lock close: %v", path, cerr)
			}
			return nil, fmt.Errorf("status socket %q: %w", path, err)
		}
	}

	// Bind under umask 077: the socket file is only mode-chmod'ed to 0600
	// after bind, and the mode is what operators observe — the default
	// umask window between net.Listen and Chmod exposed the socket to
	// group/other for the length of that window. The mask itself is unix-only;
	// off unix the helpers are documented no-ops (see status_umask_other.go)
	// and the explicit Chmod below is the only mode control there.
	oldUmask := hideSocketMode()
	ln, err := net.Listen("unix", path)
	restoreSocketMode(oldUmask)
	if err != nil {
		// A bind failure with a live object at the path says nothing about
		// what is there; log the Lstat so the operator can see that a stale
		// socket (or a directory) was left behind, not just the errno.
		if info, lerr := os.Lstat(path); lerr == nil {
			logf("status socket %q: bind failed (%v); Lstat: type=%s mode=%o size=%d\n", path, err, info.Mode().Type(), info.Mode().Perm(), info.Size())
		} else if !errors.Is(lerr, fs.ErrNotExist) {
			logf("status socket %q: bind failed (%v); Lstat: %v\n", path, err, lerr)
		}
		if cerr := lock.Close(); cerr != nil {
			logf("status socket %q: lock close: %v", path, cerr)
		}
		return nil, fmt.Errorf("status socket %q: %w", path, err)
	}
	// The default-mode window between bind and chmod is a known risk;
	// the mode is what an operator observes and tests assert.
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		if rerr := os.Remove(path); rerr != nil {
			logf("status socket %q: remove path: %v", path, rerr)
		}
		if cerr := lock.Close(); cerr != nil {
			logf("status socket %q: lock close: %v", path, cerr)
		}
		return nil, fmt.Errorf("status socket %q: %w", path, err)
	}
	// Go's own unlink-on-close is turned off: the single ownership-aware
	// cleanup at shutdown is the only thing that ever removes this path.
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	// owner is the identity of the socket this serve bound. The lock makes
	// it impossible for another burrow owner to rebind the path meanwhile,
	// so a lstat now captures exactly our inode for the cleanup compare.
	owner, oerr := os.Lstat(path)
	if oerr != nil {
		_ = ln.Close()
		if rerr := os.Remove(path); rerr != nil {
			logf("status socket %q: remove path: %v", path, rerr)
		}
		if cerr := lock.Close(); cerr != nil {
			logf("status socket %q: lock close: %v", path, cerr)
		}
		return nil, fmt.Errorf("status socket %q: %w", path, oerr)
	}

	stop := make(chan struct{})
	loopDone := make(chan struct{})
	watcherDone := make(chan struct{})

	// The watcher owns closing the listener, so both shutdown paths (ctx done
	// and the explicit shutdown) take one code path and the accept loop always
	// unblocks on a closed listener.
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
		case <-stop:
		}
		_ = ln.Close()
	}()

	go func() {
		defer close(loopDone)
		acceptLoop(ctx, ln, snapshot, logf)
	}()

	var once sync.Once
	return func() {
		once.Do(func() { close(stop) })
		<-loopDone
		<-watcherDone
		// The one ownership-aware cleanup: remove the path only
		// while it still names THIS socket. Anything already replaced by
		// someone outside this protocol is left alone.
		if err := removeSocketPathIfOurs(path, owner, logf); err != nil {
			logf("status socket %q: remove path: %v", path, err)
		}
		if err := lock.Close(); err != nil { // releases ownership for the next claimant
			logf("status socket %q: lock close: %v", path, err)
		}
	}, nil
}

// acceptRetryStart/Cap bound the backoff between retries of a non-shutdown
// accept error: a transient accept failure (descriptor pressure, an aborted
// connection mid-accept) must not take the status plane down.
const (
	acceptRetryStart = 5 * time.Millisecond
	acceptRetryCap   = 1 * time.Second
)

// acceptLoop accepts connections until the listener is closed (net.ErrClosed)
// or the context is cancelled — the two shutdown paths. Any other accept
// error is logged once per distinct reason and retried with capped
// exponential backoff; recovery serves exactly like the healthy path.
func acceptLoop(ctx context.Context, ln net.Listener, snapshot func() StatusSnapshot, logf func(string, ...any)) {
	backoff := acceptRetryStart
	seen := map[string]bool{}
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			reason := acceptReason(err)
			if !seen[reason] {
				seen[reason] = true
				logf("state=status-accept reason=%s err=%v (retrying)\n", reason, err)
			}
			t := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			if backoff *= 2; backoff > acceptRetryCap {
				backoff = acceptRetryCap
			}
			continue
		}
		backoff = acceptRetryStart
		go writeStatus(conn, snapshot)
	}
}

// acceptReason classifies an accept error structurally (never prose-matched)
// so distinct reasons log distinct lines.
func acceptReason(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	return fmt.Sprintf("%T", err)
}

// StatusLockPath is the lock file adjacent to the socket path: the same
// directory, the socket's name plus a ".lock" suffix. The lock file is
// root-owned 0600 and is never removed by the daemon — it is a stable
// identity the flock rides on, not a socket.
func StatusLockPath(path string) string {
	return path + ".lock"
}

// acquireStatusLock opens the lock file adjacent to path with O_NOFOLLOW,
// fchmod's it 0600, and flock's it LOCK_EX|LOCK_NB. The returned file is held
// for the daemon's whole life; closing it releases the lock. A held lock
// refuses with the pinned "held by another status-socket owner" error.
func acquireStatusLock(path string) (*os.File, error) {
	lockPath := StatusLockPath(path)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|plat.NoFollow, 0o600)
	if err != nil {
		return nil, fmt.Errorf("status socket %q: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("status socket %q: %w", path, err)
	}
	if err := tryFlockExclusive(f); err != nil {
		_ = f.Close()
		if errors.Is(err, errFlockHeld) {
			return nil, fmt.Errorf("status socket %q is held by another status-socket owner: %w", path, err)
		}
		return nil, fmt.Errorf("status socket %q: %w", path, err)
	}
	return f, nil
}

// removeSocketPathIfOurs removes path only when it still names the same
// object owner was captured for (same st_dev/st_ino). Anything else —
// already gone, already replaced — is left alone.
func removeSocketPathIfOurs(path string, owner os.FileInfo, logf func(string, ...any)) error {
	cur, err := os.Lstat(path)
	if err != nil {
		return nil // already gone: the ownership-aware cleanup does nothing
	}
	// Identity compare (st_dev/st_ino) is platform metadata: plat's unix
	// seam proves it; its non-unix seam can never prove it and leaves the path.
	same, err := plat.SameFileIdentity(cur, owner)
	if err != nil {
		logf("status socket %q: %v; leaving path alone\n", path, err)
		return nil
	}
	if same {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

// writeStatus answers one status connection: exactly one newline-terminated
// JSON document, then close. A failed write is not an error anyone can act on,
// so it is dropped.
func writeStatus(conn net.Conn, snapshot func() StatusSnapshot) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(statusWriteDeadline))
	enc := json.NewEncoder(conn)
	_ = enc.Encode(snapshot())
}
