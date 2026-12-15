package runner

// daemon_lifecycle.go holds the daemon's own lifecycle: the runner state and
// its counters (sessions, handshakes, client-slot reservations), the plane
// watcher that turns a TUN plane death into an orderly non-zero stop, the
// single SIGHUP-watcher install site (startDaemonServices), and the single
// serve-loop/drain implementation (runDaemonLifecycle) every daemon entry
// point calls.

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/seedlayer"
	"github.com/deagy/burrow/pkg/tunnel"
)

// planeWatch turns a server TUN plane death into an orderly-looking shutdown
// with a dishonest exit code fixed. It is the wiring between
// packet.Server's OnPlaneDeath hook and the daemon loop: the first non-teardown
// TUN read error logs the plane-stopped line once, records the cause, and
// cancels the daemon's own context so the pinned drain sequence still runs;
// the daemon then returns the cause and exits non-zero with it. A death that
// arrives after the first is ignored — the first cause is the truth.
//
// A nil *planeWatch is usable (every method is a no-op) so a daemon without a
// packet plane needs no special case.
type planeWatch struct {
	mu     sync.Mutex
	cause  error
	cancel context.CancelFunc
	logf   func(format string, args ...any)
}

func NewPlaneWatch(cancel context.CancelFunc, logf func(format string, args ...any)) *planeWatch {
	return &planeWatch{cancel: cancel, logf: logf}
}

// onPlaneDeath matches packet.ServerOptions.OnPlaneDeath. packet.Server only
// reports an error that is not its own Close, so anything reaching here is a
// real plane failure.
func (p *planeWatch) OnPlaneDeath(err error) {
	if p == nil || err == nil {
		return
	}
	p.mu.Lock()
	first := p.cause == nil
	if first {
		p.cause = err
	}
	p.mu.Unlock()
	if !first {
		return
	}
	p.logf("state=server-plane-stopped err=%v\n", err)
	p.cancel()
}

// err returns the recorded plane-death cause, or nil when the plane died
// healthy (or was never watched).
func (p *planeWatch) Err() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cause
}

// daemonRunner holds the state of one daemon process: the session registry,
// the live connections, and the sinks the sessions share.
type DaemonRunner struct {
	Registry *daemon.Registry
	// maxClients mirrors the registry's session cap (0 = unlimited) so the
	// packet admission path can reserve a slot BEFORE writing the client's
	// assignment record: an over-capacity client gets no assignment at all.
	// Both daemon paths set it — the flag path from --max-clients, the conf
	// path from [Daemon].MaxClients — because the record is the client's
	// signal to configure its device: writing it to a client the registry then
	// refuses leaves that client holding addresses, routes and hooks for a
	// session that never forwards a packet. The registry's Add stays the
	// authoritative admission decision; the reservation is what makes the
	// pre-record answer and the post-record decision agree instead of racing.
	MaxClients int

	// deviceAddr and deviceAddr6 are the addresses the daemon's own TUN device
	// answers to: the conf path's [Interface].Address and [Interface].Address6
	// hosts. The flag path leaves them zero because it does not own the device
	// network, and a zero address collides with nothing. They are what the
	// assignment gate refuses a client assignment against.
	DeviceAddr  netip.Addr
	DeviceAddr6 netip.Addr

	mu sync.Mutex
	// conns tracks the closable transport of every session. v1 sessions track a
	// *tunnel.Conn; sessions track the raw net.Conn during auth and replace it
	// with the session Conn once auth succeeds. The interface lets the drain path
	// force-close a connection blocked in the auth exchange.
	Conns map[string]io.Closer
	// handshakes records the ids whose tunnel handshake has COMPLETED. The
	// evictor reads it to choose the right release for a session it is killing:
	// a completed handshake gets the authenticated-EOF Close, a still-parked
	// handshake gets the raw CloseTransport that wakes it — registry
	// membership misread this because stdio registers before its handshake).
	// Entries live exactly as long as a tracked conn: set after Handshake
	// succeeds, cleared with the conn in untrack.
	handshakes map[string]struct{}
	// reservations holds one entry per authenticated packet session that has a
	// reserved admission slot but is not in the registry yet — the window
	// between the slot being taken and the assignment record being written,
	// plus the rest of the admission decisions. Without it the pre-record
	// answer was a read of the live count and two clients that both read "one
	// slot left" could both be handed a record. Entries live exactly as long
	// as that window: taken in openPacketSession, dropped by releaseClientSlot
	// when the session reaches the registry or its handler returns.
	reservations map[string]struct{}
	inflight     int
	stopping     bool

	Policy string
	Mtu    int
	// The suite admission posture handed to auth.ServerEstablish: extra
	// suites beyond the one every build admits (0x01), and the minimum-
	// security floor ("", ml-kem, or hybrid). Both empty is the ML-KEM-only
	// posture; the CLI validator refuses a hybrid configuration at start-up
	// on a fips140-only build, so what reaches here is a posture this build
	// can honor.
	AllowedSuites   []byte
	MinimumSecurity string

	// QKD is the daemon's QKD server posture: nil is off (no QKD demand is
	// served; a demanding hello is refused by name at admission), non-nil
	// serves the demand and fetches each demanded key by the client's signed
	// ID after the client signature verifies. Set by the composition layer
	// from the QKD conf/flags surface; nothing here parses configuration.
	QKD *QKDServerOptions
	// qkdStore is the daemon-scoped consumed-ID store, built once at startup
	// when QKD is set: every key ID the daemon has consumed persists across a
	// restart, so a replayed ID is refused by name before the KME is
	// contacted. nil when QKD is off.
	qkdStore *seedlayer.ConsumedIDStore
	// qkdSession is the daemon-scoped seed-layer session: one claim per key
	// ID for the life of the daemon, the in-memory half of the single-use
	// guard (the store above is the durable half). nil when QKD is off.
	qkdSession *seedlayer.Session
	// qkdFetch is the fetch hook handed to auth.ServerEstablish when QKD is
	// set (qkd_server.go's newQKDFetch); nil otherwise.
	qkdFetch func(ctx context.Context, keyID string) ([]byte, error)
	// QKDFetchFailures counts every demanded-QKD session this daemon refused
	// at the fetch step: a fetch failure or fetched material of the wrong
	// width. It is a daemon-scope fact — true with zero live sessions — and
	// exists for the later status landing; nothing renders it yet.
	QKDFetchFailures atomic.Int64

	// ESPMode records that this daemon serves the kernel ESP data plane (the
	// owner's ruling of 2026-12-13): set by the composition layer from the
	// [Tunnel] DataPlane conf surface; nothing here parses configuration.
	// False is the userspace posture, and while it is false the status
	// document carries no ESP fields at all.
	ESPMode bool
	// ESPOuterMTU and ESPOuterMTUSet carry the configured esp_outer_mtu
	// override for the per-session ESP budget rule (owner's ruling of
	// 2026-12-15): set by the composition layer from the [Tunnel] conf
	// surface; nothing here parses configuration. Unset leaves each ESP
	// session's budget to the live outer route lookup to its outer peer.
	ESPOuterMTU    int
	ESPOuterMTUSet bool
	// ESPRefusals counts every session this daemon refused on the ESP data
	// plane: a named refusal at the keying exchange or an ownership-range
	// exhaustion. It is a daemon-scope fact — cumulative across every session
	// served, true with zero live sessions — and rides the status snapshot
	// builder (status_server.go), present only while ESPMode is set.
	ESPRefusals atomic.Uint64
	// ESPInstallFailures counts every kernel install failure the ESP data
	// plane produced: a refused SA or policy install at the keying exchange.
	// Same scope and posture as ESPRefusals.
	ESPInstallFailures atomic.Uint64
	// ESPOversizeDrops is the live oversize-drop delta since the previous
	// status snapshot: outbound packets whose post-encapsulation size exceeds
	// the outer path MTU, observed through the netns-scoped /proc/net/xfrm_stat
	// oversize counter (owner's ruling of 2026-12-15). The published value is
	// what the status sampler (sampleESPOversize below) computed from the last
	// two raw readings; a read error publishes nothing new, so the field keeps
	// its previous value — zero until the first successful sample. Same scope
	// and posture as ESPRefusals.
	ESPOversizeDrops atomic.Uint64
	// ESPCumOversizeDrops is the cumulative oversize-drop total since the
	// sampler's first observation of the daemon's netns counter: the running
	// total behind ESPOversizeDrops. When the netns counter resets (a new
	// namespace or a kernel reload), the cumulative restarts from the reset
	// reading rather than carrying a stale baseline. Same scope and posture as
	// ESPRefusals.
	ESPCumOversizeDrops atomic.Uint64
	// The sampler state guarding the two published atomics above: the raw
	// counter readings behind them, under one mutex so concurrent snapshots
	// cannot interleave a seed with a delta. espFirstSampled records whether
	// the daemon has observed the counter at all; until then the published
	// values stay zero and honest.
	espStatMu       sync.Mutex
	espStartRaw     uint64
	espLastRaw      uint64
	espFirstSampled bool
	// esp is the daemon's ESP data-plane runtime instance (esp_runtime.go):
	// the ownership range, the xfrm interface, and the encap socket. Set by
	// StartESP at daemon startup, cleared by StopESP; nil is the userspace
	// posture and every ESP session refuses by name against it.
	esp *espInstance

	ReadTimeout  time.Duration
	WriteTimeout time.Duration

	// daemon state: the pinned key-ring holder (ring, path, and
	// accepted-bytes hash as one swap unit, see keyring_holder.go), the
	// auth-exchange timeout, and the optional per-session evidence file.
	// Every read of the ring goes through the holder's Snapshot, so a reload
	// cannot split a session between two rings.
	KeyRing *keyRingHolder
	// serverKeySeed is the 32-byte Ed25519 seed of the daemon's server identity
	// key, loaded once at startup and used to sign every session's identity
	// proof. It is secret and never logged (only its fingerprint is).
	ServerKeySeed []byte
	// ServerIdentity is the daemon's OWN signing identity behind the same
	// one-generation swap discipline as the key ring (identity_holder.go):
	// seed, path, accepted-bytes hash, and fingerprint as ONE unit, read once
	// per authentication handshake. nil on a hand-built runner, which then
	// signs with ServerKeySeed directly.
	ServerIdentity *ServerIdentityHolder
	// ServerKeyFile is the path ReloadServerIdentity re-reads on SIGHUP (via
	// ReloadKeyRing's success tail). "" leaves signer reload disabled; the
	// holder still serves its startup generation.
	ServerKeyFile string
	// RevocationEnforce selects when an identity the live ring no longer
	// accepts is taken away from a LIVE session: "load" (the default, and any
	// unrecognised value — fail closed) evicts at the reload that makes the
	// identity inactive; "next-rekey" lets the session keep flowing until its
	// next rekey, which is then refused. New authentications are refused
	// under both policies. Membership eviction (evict.go) is a separate,
	// unchanged mechanism. This field is set by the composition layer from
	// [Daemon].RevocationEnforce; nothing here parses configuration.
	RevocationEnforce string
	// RekeyPeriod is the daemon's view of the client rekey interval, used to
	// compute a session's enforce_after under "next-rekey". Zero means the
	// daemon cannot name a next rekey (periodic rekey disabled, e.g. --rekey
	// 0, or not configured) and renders as enforce_after=never — an honest
	// statement, not a timer. Set by the composition layer; never parsed here.
	RekeyPeriod time.Duration
	// ExpiryWarn is how far ahead of a key's refusal instant the daemon warns
	// that the key is about to stop working: the warning fires at startup and
	// at every reload for a key the daemon will refuse within this window. It
	// is a warning only — nothing here can fail a load, and a ring with
	// nothing expiring produces no line at all. Zero selects DefaultExpiryWarn;
	// a negative value switches the warning off. Set by the composition layer
	// from [Daemon].ExpiryWarn; nothing here parses configuration.
	ExpiryWarn time.Duration
	// Clock is the source of the time every identity validity verdict is
	// decided against. nil is the wall clock. It exists so a test can ask the
	// daemon what it decides at a named instant instead of waiting for the
	// world clock to arrive there; in production there is exactly one answer
	// to "what time is it", and it is the daemon's.
	Clock       func() time.Time
	AuthTimeout time.Duration
	// admission bounds the number of concurrent pre-auth (pre-registry-
	// admission) handshakes a daemon runs: past its cap a fresh
	// connection is refused before its keygen, so an unauthenticated flood
	// cannot spend a goroutine + fd + ML-KEM keygen per accept beyond the bound.
	Admission *handshakeAdmission
	// refuseCh carries the counted overload-refusal lines off the handler
	// goroutines: with a blocked stderr the refusal used to park
	// every rejected handler on the shared log writer. A single drainer
	// goroutine writes the lines; the queue is bounded and a full queue drops
	// (refusal evidence must never become a new unbounded resource). nil on a
	// hand-built runner, which then logs inline as before.
	refuseCh chan string
	// refusalEvents carries the counted by-name version/suite refusals (a
	// pre-v4 hello, a suite this build will not run) to the same single
	// drainer as refuseCh. The drainer aggregates the events and emits one
	// summary line per (source, reason) when the daemon retires, so a
	// retrying stale peer costs one line, not one line per retry. nil on a
	// hand-built runner, which then logs inline as before.
	refusalEvents chan refusalEvent
	// refusalFlushInterval overrides defaultRefusalAggregateFlushInterval
	// for this runner (zero selects the default). It is read once, at drainer
	// start, through the goroutine-creation edge — a test lowers it on its own
	// runner instead of writing shared state another runner's drainer may be
	// reading, which is what a package-level hook raced under -race.
	refusalFlushInterval time.Duration
	// clockMu guards the lazily built clock authority; clock is the ONE place
	// identity validity gets its "now" from (clock.go). It also remembers the
	// largest clock it has ever believed, which is what makes a step backward
	// visible instead of silently re-admitting a key that already expired.
	clockMu sync.Mutex
	clock   *clockAuthority
	// expiringSoon is how many ring keys the last load found inside the
	// expiry-warning window, keyringBytes the size of those bytes, and
	// keyringLoadErr the last load refusal text. All three are daemon-scope
	// facts: they are true with zero live sessions.
	expiringSoon   atomic.Int64
	keyringBytes   atomic.Int64
	keyringLoadMu  sync.Mutex
	keyringLoadErr string
	// refusals counts every connection this daemon turned away: the
	// pre-auth budget refusals and the hello-deadline refusals. The counts
	// are surfaced in the status document (refusals / refusals_dropped),
	// bumped 1->2 by the 2026-12 review ruling that surfaced the counters.
	refusals        atomic.Int64
	refusalsDropped atomic.Int64
	EvidenceFile    string
	// StdioMulti opts into more than one concurrent stdio session (the
	// 2026-12 review ruling on stdio tenancy). The default is one: a second
	// concurrent stdio session is refused
	// with reason=stdio-single-session before any keygen or handshake work,
	// because every concurrent stdio session reads the same stdin and writes
	// the same stdout — a stated-contract single-writer line, not ambient
	// sharing. Packet sessions never reach the gate.
	StdioMulti bool
	// stdioActive counts live stdio sessions: the single-session gate takes
	// one slot per admitted stdio session in handlerAuth and releases it when
	// the session returns.
	stdioActive atomic.Int32
	// lf carries the lifecycle policy (--rekey-max, --idle-timeout).
	// Every daemon session monitor reads it; v1 sessions never see it.
	Lf *conf.Lifecycle
	// prefix is the interface prefix the session's network-info record
	// carries: the conf path's [Interface].Address prefix on a `up`-started
	// daemon, and 0 (no guidance) on the flag path, which does not own the
	// device network.
	Prefix int
	// tun6 reports whether the daemon's IPv6 device is enabled: true only when
	// the conf path's server [Interface].Address6 was set. When true, each
	// session's record carries the client's ring-assigned tun6_ip (and the
	// record's prefix6), and the packet server routes both families; a ring
	// entry without tun6_ip still produces a v6-off record (dual-stack is
	// opt-in per client). The flag path never sets it, so its records say
	// "v6 off" exactly as before the v6 surface existed.
	Tun6 bool
	// prefix6 is the v6 interface prefix carried in a v6-bearing record: the
	// conf [Interface].Address6 prefix on a `up`-started daemon, 0 on the flag
	// path. It is written only for a session whose ring entry has tun6_ip (a
	// record with a zero tun6_ip must carry prefix6 0 to stay valid).
	Prefix6 int
	// evidenceMu serializes concurrent session appends so records never interleave.
	evidenceMu sync.Mutex

	// --- operability state (status socket, key-ring reload) ---

	// statusSocket is the path of the status control socket ("" = disabled).
	// The socket is bound before the listener serves and removed on shutdown.
	StatusSocket string
	// startedAt is the daemon start instant; the status document reports it and
	// derives uptime from it.
	StartedAt time.Time
	// The key ring's path and accepted-bytes hash that the status document
	// reports live on the keyRing holder: the holder is the one unit that a
	// SIGHUP reload swaps (ring, path, and hash together, keyring_holder.go).
	//
	// reloadMu serialises reloads so back-to-back SIGHUPs cannot interleave
	// their read/swap of the holder.
	reloadMu sync.Mutex
	// reloadGen counts holder swaps. A session's live-ring recheck wraps its
	// snapshot in a gen-read / snapshot / gen-recheck loop: the
	// eviction pass now decides and dispatches BEFORE the swap publishes the
	// new SHA, so a session that registered just before the pass scanned could
	// otherwise snapshot the old ring and slip through unjudged. A gen change
	// across the snapshot means a swap landed mid-decision and the snapshot is
	// re-taken against the ring the daemon actually serves.
	reloadGen atomic.Uint64
	// evictMu guards evictables: the per-session cancel hooks registered for
	// every admitted session so a key-ring reload that removes the session's
	// client can evict it. Entries live exactly as long as
	// the admitted session: registered after the session is admitted,
	// removed when its handler returns.
	evictMu    sync.Mutex
	evictables map[string]*evictableSession
	// gateMu guards gates: the per-session rekey authorization gates
	// (rekey_gate.go). A gate lives exactly as long as the session's eviction
	// hook. gateMu and each gate's own mutex are leaves: nothing takes
	// evictMu under either.
	gateMu sync.Mutex
	gates  map[string]*rekeyGate
	// liveMu guards the cmd-local live-session tracker: the per-session plane
	// and counter accessors the frozen registry does not carry.
	liveMu sync.Mutex
	live   map[string]liveSession
	// espStatsMu guards the cmd-local ESP per-SA counter tracker: the
	// per-session kernel XFRM statistics accessors the status row joins
	// (status_server.go). It is a leaf, like liveMu and gateMu.
	espStatsMu sync.Mutex
	espStats   map[string]func() ESPSessionStats

	// packetSrv is non-nil in packet mode (--tun); sessions then use the packet
	// data plane instead of stdio.
	PacketSrv *packet.Server

	Ctx    context.Context
	Stdin  *lockedReader
	Stdout *lockedWriter
	Log    *lockedWriter

	// --- termination-owner state (one owner: record cause → interrupt I/O →
	// join workers) ---
	//
	// forceCtx is the session WORK base: it stays live across the whole drain
	// window and is cancelled only when the drain force-closes the remaining
	// sessions (or when runDaemonLifecycle finishes teardown). Session contexts
	// derive from it, not from ctx, so a packet client keeps its shutdown-timeout
	// window instead of dying at drain START, and the stdin hub's
	// per-session reads release only at force-close/eviction — never at drain
	// start, which would cut a healthy stdio forwarder short. forceCtx is nil on
	// a hand-built runner (a unit test with no daemon services), in which case
	// sessions fall back to ctx.
	forceCtx    context.Context
	forceCancel context.CancelFunc
	// termCtx bounds the SIGHUP reload watcher's lifetime so SIGHUP keeps being
	// CONSUMED (not terminating) through the whole teardown, not just to drain
	// start. It is cancelled by runDaemonLifecycle as its last act.
	termCtx    context.Context
	termCancel context.CancelFunc
	// hub is the daemon-owned single reader of stdin. nil on a
	// hand-built runner; runSession then falls back to the raw shared stdin.
	hub *stdinHub
}

// espOversizeSample is the pure sampler step of the oversize-counter
// observation (owner's ruling of 2026-12-15): given the sampler's prior state
// and one fresh raw counter reading, it returns the values to publish — the
// live delta since the previous snapshot and the cumulative total since the
// first observation — plus the next state. The first sample seeds both raw
// baselines from the reading and publishes zeros: nothing has been observed
// since daemon start yet. A reading below the last baseline is a netns counter
// reset (a new namespace or a kernel reload): the live delta saturates at zero
// and the cumulative restarts from the reset reading, so a stale baseline can
// never inflate the total.
func espOversizeSample(firstSampled bool, startRaw, lastRaw, raw uint64) (live, cum uint64, nextStart, nextLast uint64, nextFirst bool) {
	if !firstSampled {
		return 0, 0, raw, raw, true
	}
	if raw < lastRaw {
		// The netns counter reset: restart both baselines from the reset
		// reading and publish zeros for this window.
		return 0, 0, raw, raw, true
	}
	live = raw - lastRaw
	cum = raw - startRaw // startRaw <= raw holds: the reset above restarts it
	return live, cum, startRaw, raw, true
}

// sampleESPOversize reads the daemon's own netns xfrm_stat oversize counter and
// publishes the ruled delta/cumulative pair onto the two atomics. The plain
// /proc/net/xfrm_stat path is correct here: the shipped ESP runtime lives in
// the daemon's own network namespace, so the daemon reads its own counters.
// Read errors — a non-root dev host, an odd kernel without the pinned counter
// — publish nothing new and leave the atomics untouched: the status document
// keeps its previous values, which stay honest because the fields mean
// burrow-observed drops. The snapshot never fails on a read error, and nothing
// here logs per snapshot.
func (r *DaemonRunner) sampleESPOversize() {
	stats, err := xfrm.ReadXfrmStatOversize("/proc/net/xfrm_stat")
	if err != nil {
		return
	}
	raw := stats.Total()
	r.espStatMu.Lock()
	defer r.espStatMu.Unlock()
	live, cum, nextStart, nextLast, nextFirst := espOversizeSample(r.espFirstSampled, r.espStartRaw, r.espLastRaw, raw)
	r.espStartRaw = nextStart
	r.espLastRaw = nextLast
	r.espFirstSampled = nextFirst
	r.ESPOversizeDrops.Store(live)
	r.ESPCumOversizeDrops.Store(cum)
}

// startDaemonServices is the shared daemon-startup constructor every daemon
// entry point calls between building the runner and announcing the serving
// banner (the review called the pre-split state a verbatim triplication).
// It runs exactly the three steps that were identical at all three sites:
//
//   - the daemon-mode-only SIGHUP key-ring watcher: this is
//     the one install site, and non-daemon commands never reach it and keep
//     Go's default SIGHUP disposition. It stops when ctx is cancelled.
//   - the one startup warning when --idle-timeout sits below the window a
//     default client keeps alive with: pings at the default 30s interval
//     refresh LastActivity every 30s, so any idle-timeout under 3x that
//     margin can evict a client that is only following the defaults. A v1
//     daemon has no lifecycle policy and passes a nil lf.
//   - the status socket bind (CLI contract): the socket exists exactly
//     when sessions can exist, and a bind failure is a startup failure. The
//     shutdown closure is returned so each caller keeps its own defer
//     ordering relative to its other teardown defers.
//
// meta is the mode-specific status metadata: a v1 daemon has no identity key
// and no key ring, so its document reports an empty fingerprint and a null
// keyring; the v2 paths carry the server key fingerprint.
func StartDaemonServices(ctx context.Context, rd *DaemonRunner, lf *conf.Lifecycle, meta StatusMeta) (func(), error) {
	// Termination-owner wiring. The session-work context (forceCtx) and the
	// reload-watcher lifetime (termCtx) are created here, where every daemon
	// path passes, so neither up.go nor the flag path needs to know about them;
	// runDaemonLifecycle cancels them. Both derive from a Background base, NOT
	// the daemon ctx: they must survive drain START and end only at force-close
	// (forceCtx) / final teardown (termCtx).
	rd.forceCtx, rd.forceCancel = context.WithCancel(context.Background())
	rd.termCtx, rd.termCancel = context.WithCancel(context.Background())
	// The single daemon-owned stdin reader. It reads rd.stdin and
	// hands chunks to cancellable per-session subscribers, so an ended session
	// neither parks on the shared descriptor nor steals the next session's
	// bytes. Its lifetime is the daemon's: it retires when stdin reaches EOF or
	// the process exits.
	if rd.Stdin != nil {
		rd.hub = newStdinHub(rd.Stdin)
		go rd.hub.run(ctx)
	}
	// The bounded overload-refusal log queue: handlers never block
	// on the shared log writer for a refusal line; one drainer writes them, and
	// a full queue drops rather than growing.
	rd.refuseCh = make(chan string, refusalLogQueue)
	rd.refusalEvents = make(chan refusalEvent, refusalLogQueue)
	go drainRefusalLogs(ctx, rd)
	// The ring facts that are true from the first byte served, decided once
	// here because every daemon path passes: the accepted document's size (the
	// figure the ceiling is judged against — measured by stat of the same path
	// the daemon just loaded, a microsecond after the load), the enforcement
	// mode and warning window in force, and the keys that will age out inside
	// that window, named before anything breaks. Warnings never fail a start.
	if ring, ringPath, _ := rd.KeyRing.Snapshot(); ring != nil {
		if st, err := os.Stat(ringPath); err == nil {
			rd.noteKeyringLoad(int(st.Size()), nil)
		}
		rd.Logf("daemon identity enforce=%s expiry_warn=%s\n", rd.revocationPolicy(), rd.expiryWarn())
		rd.warnExpiring(ring, "load")
	}
	// The SIGHUP reload watcher (reloads from the ring path, swaps the holder on
	// success, keeps the running ring on any failure). Its lifetime is the
	// teardown context, not the daemon context: a SIGHUP that lands during the
	// drain window is consumed, never terminating.
	rd.watchKeyRingReload(rd.termCtx)
	if lf != nil && lf.IdleSet && lf.IdleTimeout > 0 && lf.IdleTimeout < 3*defaultClientKeepalive {
		rd.Logf("warning: --idle-timeout=%s is below 3x the default client --keepalive (30s); a default-rate keepalive client can be evicted as idle\n",
			lf.IdleTimeout)
	}
	statusShutdown, err := rd.StartStatusSocket(meta)
	if err != nil {
		// The status bind is the last startup step: a failure must not orphan
		// the SIGHUP watcher (termCtx) or the session-work context (forceCtx)
		// the startup just installed. Cancel both before propagating.
		if rd.termCancel != nil {
			rd.termCancel()
		}
		if rd.forceCancel != nil {
			rd.forceCancel()
		}
		return nil, err
	}
	return statusShutdown, nil
}

// runDaemonLifecycle owns the serve-loop and drain half of every daemon's
// life, verbatim: spawn the serve loop, wait for it or for ctx
// cancellation, stop accepting, mark the registry draining and log the
// pinned drain line, drain within shutdownTimeout, wait bounded for the serve
// loop to return, then assemble the terminal error. Everything mode-specific
// stays with the caller: which serve loop runs (v1 seed handlers, v2 raw
// auth handlers), the packet plane and its watcher, the status socket, and
// each path's own deferred teardown ordering.
//
// serve is the blocking serve loop, run on the goroutine this function
// spawns; it must return when ctx is cancelled.
//
// planeCause is the optional terminal-cause hook: a daemon
// with a packet plane passes its planeWatch err so a dead server plane
// outranks the swallowed serve error, because the plane death is what brought
// the daemon down even though the cancellation made the shutdown look
// orderly. The v1 path has no plane and passes nil.
func RunDaemonLifecycle(ctx context.Context, rd *DaemonRunner, shutdownTimeout time.Duration, serve func() error, planeCause func() error) error {
	// Termination-owner teardown: forceCtx and termCtx were created in
	// startDaemonServices and are released here as the very last act of the
	// lifecycle. forceCancel is also fired earlier (by drain, at force-close) to
	// release session I/O that a transport close cannot reach — the stdin hub's
	// parked reads — but this defer guarantees both contexts are gone even on the
	// paths that never drain (the serve loop returned on its own). termCtx is
	// cancelled last-of-the-defers so SIGHUP stays consumed until teardown is
	// genuinely over.
	if rd.termCancel != nil {
		defer rd.termCancel()
	}
	if rd.forceCancel != nil {
		defer rd.forceCancel()
	}

	// The serve loop owns the listeners and returns when the context is
	// cancelled. The daemon watches it in the background so the shutdown
	// sequence (stop accepting, drain, force-close) runs on this goroutine.
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- serve()
	}()

	var serveErr error
	served := false
	select {
	case serveErr = <-serveErrCh:
		served = true
	case <-ctx.Done():
	}

	// Stop accepting new sessions: a connection that arrives after the
	// shutdown started is refused instead of opening a session that would
	// never be drained. The active sessions are not cut short here: a client
	// that is still talking gets the whole shutdown window to finish.
	rd.stopAccepting()
	if ctx.Err() != nil {
		// The shutdown path: mark the sessions draining and wait for them.
		rd.Registry.SetDraining()
		rd.logDraining()
		rd.drain(shutdownTimeout)
	}

	if !served {
		select {
		case serveErr = <-serveErrCh:
		case <-time.After(serveReturnWait):
			// The serve loop never reported back: say so on the daemon log
			// instead of leaving the shutdown silent (the exit code is
			// unchanged — this is the visibility, not the verdict).
			rd.Logf("daemon: serve loop did not return within %s\n", serveReturnWait)
		}
	}
	if serveErr != nil && ctx.Err() != nil {
		// A serve error concurrent with the shutdown used to be dropped with
		// no trace: the orderly cancellation made the run look clean. Report
		// it (flat, one line) while keeping the shutdown's exit verdict.
		rd.Logf("daemon: serve error during shutdown: err=%s\n", flatErr(serveErr))
	}
	if planeCause != nil {
		if pe := planeCause(); pe != nil {
			return fmt.Errorf("server TUN plane stopped: %w", pe)
		}
	}
	if serveErr != nil && ctx.Err() == nil {
		return serveErr
	}
	return nil
}

// acquireStdioSession takes one stdio slot. Only one session may hold it in
// the default (single-session) mode; --stdio-multi bypasses the gate entirely.
func (r *DaemonRunner) acquireStdioSession() bool {
	for {
		n := r.stdioActive.Load()
		if n >= 1 {
			return false
		}
		if r.stdioActive.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// releaseStdioSession gives one stdio slot back. Called exactly once per
// admitted stdio session (handlerAuth's deferred release).
func (r *DaemonRunner) releaseStdioSession() {
	r.stdioActive.Add(-1)
}

// logf writes one structured log line to the daemon log.
func (r *DaemonRunner) Logf(format string, args ...any) {
	_, _ = fmt.Fprintf(r.Log, format, args...)
}

// begin registers a session goroutine. It reports false once the daemon is
// draining, which is how a connection that arrives after the shutdown started
// is refused.
func (r *DaemonRunner) begin() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return false
	}
	r.inflight++
	return true
}

// end unregisters a session goroutine.
func (r *DaemonRunner) end() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inflight > 0 {
		r.inflight--
	}
}

// inflightCount returns the number of running session goroutines.
func (r *DaemonRunner) inflightCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inflight
}

// track records the closable transport of a session so it can be force-closed.
func (r *DaemonRunner) track(id string, c io.Closer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Conns[id] = c
}

// untrack forgets the connection of a finished session. It also clears the
// session's handshake-completion marker, so the evictor's choice (raw close vs
// authenticated EOF) and the tracked transport retire together — the marker can
// never outlive the transport it describes (the right close is decided
// before untracking).
func (r *DaemonRunner) untrack(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.Conns, id)
	if r.handshakes != nil {
		delete(r.handshakes, id)
	}
}

// trackHandshake marks a session's tunnel handshake COMPLETED, switching the
// evictor's release choice for that id from a raw CloseTransport to the
// authenticated-EOF Close. It is called the instant Handshake returns nil on
// either plane. The map is created lazily so hand-built runners (no daemon
// services) stay valid.
func (r *DaemonRunner) trackHandshake(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.handshakes == nil {
		r.handshakes = make(map[string]struct{})
	}
	r.handshakes[id] = struct{}{}
}

// handshakeDone reports whether a tracked session's tunnel handshake has
// completed. The evictor reads it (under the same lock, together with the
// tracked transport) to pick the right close.
func (r *DaemonRunner) handshakeDone(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.handshakes[id]
	return ok
}

// sessionBaseCtx is the base every session-scoped context derives from: the
// force-close context when the daemon services are wired (so the session keeps
// its full drain window and is cut only at force-close), and the daemon
// context on a hand-built runner that never installed forceCtx.
func (r *DaemonRunner) sessionBaseCtx() context.Context {
	if r.forceCtx != nil {
		return r.forceCtx
	}
	if r.Ctx != nil {
		return r.Ctx
	}
	return context.Background()
}

// admitSession adds a session to the registry under the runner lock, stamping
// its state against the drain transition: a session that wins the race to admit
// AFTER the daemon has begun draining is admitted as draining, never active,
// so the status document cannot show an `active` row created after the
// SetDraining sweep. The single lock across the stopping-read and the
// Add is the whole proof: stopAccepting takes the same lock, so an admission
// that saw stopping==false happened before stopAccepting and is therefore swept
// by the SetDraining that follows it, while one that saw stopping==true lands
// draining.
func (r *DaemonRunner) admitSession(id string, s *daemon.Session) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		s.State = daemon.StateDraining
	} else {
		s.State = daemon.StateActive
	}
	if err := r.Registry.Add(s); err != nil {
		return err
	}
	// The registry now bounds this session (maxClients): the pre-admission
	// reservation it used to hold is the slot it now occupies. Delete it in
	// the SAME critical section as the Add — between Add and a release here
	// the session counted twice against maxClients, spuriously refusing the
	// legitimate next arrival at the boundary.
	delete(r.reservations, id)
	return nil
}

// reserveClientSlot takes one of maxClients admission slots for a session that
// has authenticated but is not in the registry yet, so the count the cap is
// judged against includes every session already promised a record. It reports
// false when the daemon is at capacity, counting live sessions AND outstanding
// reservations. An unlimited daemon (maxClients 0) still records the
// reservation so releaseClientSlot stays symmetric.
func (r *DaemonRunner) reserveClientSlot(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.MaxClients > 0 && r.Registry.Count()+len(r.reservations) >= r.MaxClients {
		return false
	}
	if r.reservations == nil {
		r.reservations = make(map[string]struct{})
	}
	r.reservations[id] = struct{}{}
	return true
}

// releaseClientSlot gives back the reservation id holds, if any. It is
// idempotent (a session that never reserved, or already released, is a no-op)
// so a handler can defer it once and cover every exit path. Once the session is
// in the registry the slot it reserved is the slot it occupies, and releasing
// the reservation is exactly the hand-over from "promised" to "live".
func (r *DaemonRunner) releaseClientSlot(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.reservations, id)
}

// stoppingNow reports whether the daemon has begun its shutdown (stopAccepting
// has run). The packet admission path consults it so a session that is still
// mid-handshake when the drain starts refuses to activate into it
// (decide set: cap / duplicate-IP / stopping / eviction re-check).
func (r *DaemonRunner) stoppingNow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopping
}

// stopAccepting marks the daemon as draining so a connection that arrives
// after the shutdown started is refused instead of starting a new session.
func (r *DaemonRunner) stopAccepting() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopping = true
}

// logDraining writes the pinned drain-started line. A daemon with a packet
// plane appends the server-wide packet totals at line end (pinned
// fields never move, new fields only ever append), so shutdown reports what
// the shared TUN demux did over the daemon's whole life; a daemon without a
// packet plane keeps the line byte-identical.
func (r *DaemonRunner) logDraining() {
	if r.PacketSrv != nil {
		st := r.PacketSrv.Stats()
		r.Logf("state=draining packets_recv=%d packets_sent=%d packets_dropped=%d\n",
			st.Recv, st.Sent, st.Dropped)
		return
	}
	r.Logf("state=draining\n")
}

// drain waits for the active sessions to finish, up to timeout. When the
// timeout expires the remaining sessions are force-closed.
func (r *DaemonRunner) drain(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	// Two consecutive empty observations are needed: a session goroutine that
	// the serve loop spawned but that has not started yet would otherwise be
	// missed by a single empty reading.
	empty := 0
	for {
		if r.inflightCount() == 0 && r.Registry.Count() == 0 {
			empty++
			if empty >= 2 {
				return
			}
		} else {
			empty = 0
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(drainPoll)
	}

	// The timeout expired: cut the remaining sessions short, loudly. The
	// leftover count names what is being interrupted, and a short bounded
	// grace after the force-close gives the session goroutines time to write
	// their close lines before the daemon exits, so they are not silently
	// dropped.
	r.Logf("drain: timeout with %d active session(s); force-closing\n", r.Registry.Count())
	// Termination-owner order: record cause (the line above) → interrupt I/O
	// (force-close every transport, then release the reads a transport close
	// cannot reach — a stdio forwarder parked on the daemon's shared stdin) →
	// join workers (the bounded grace below). forceCancel ends every session's
	// work context, so a forwarder parked on idle stdin returns and its handler
	// can retire within the grace window.
	r.forceCloseAll()
	if r.forceCancel != nil {
		r.forceCancel()
	}
	grace := time.Now().Add(forceCloseGrace)
	for r.inflightCount() > 0 && time.Now().Before(grace) {
		time.Sleep(drainPoll)
	}
	if still := r.inflightCount(); still > 0 {
		r.Logf("drain: %d session(s) still closing after grace; their close lines may not appear\n", still)
	}
}

// forceCloseAll closes the transport of every live session. A tunnel Conn is
// closed with CloseTransport so it does not wait on handshakeMu; a raw net.Conn
// (a v2 connection still blocked in auth) is closed directly.
func (r *DaemonRunner) forceCloseAll() {
	r.mu.Lock()
	conns := make([]io.Closer, 0, len(r.Conns))
	for _, c := range r.Conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()
	for _, c := range conns {
		if tc, ok := c.(*tunnel.Conn); ok {
			_ = tc.CloseTransport()
		} else {
			_ = c.Close()
		}
	}
}

// newDaemonSessionID returns a unique id for a daemon session. It reuses the
// seed-source session id: 16 random bytes from the crypto/rand source, hex
// encoded, carrying no key material.
func newDaemonSessionID() string {
	return NewSessionID()
}
