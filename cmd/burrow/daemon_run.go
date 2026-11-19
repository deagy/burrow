package main

// daemon_run.go is the daemon runtime, split out of main.go by U11 (file
// move only, same package). It holds everything only the long-lived daemon
// paths use: the daemonRunner state and its session handler (handlerAuth;
// Phase V removed the v1 handler with the v1 daemon), the drain machinery,
// planeWatch, the locked stdio wrappers, and the two shared lifecycle pieces
// every daemon entry point calls — startDaemonServices (the single AC-T9
// SIGHUP-watcher install site) and runDaemonLifecycle (the single
// serve-loop/drain implementation). The serve-daemon entry point lives here;
// the conf-path daemon entry point upServer stays in up.go and calls into
// these.
//
// The "--- daemon mode ---" section marker below is the moved region's
// original heading from main.go.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/deagy/burrow/auth"
	"github.com/deagy/burrow/daemon"
	"github.com/deagy/burrow/packet"
	"github.com/deagy/burrow/seedlayer"
	"github.com/deagy/burrow/tunnel"
)

// --- daemon mode: burrow serve --daemon ---

const (
	// forceCloseGrace bounds how long the daemon waits for the force-closed
	// sessions to unwind before it returns anyway.
	forceCloseGrace = 2 * time.Second
	// serveReturnWait bounds how long the daemon waits for the serve loop to
	// report that it stopped accepting.
	serveReturnWait = 5 * time.Second
	// drainPoll is the interval between two drain observations.
	drainPoll = 5 * time.Millisecond
)

// errDaemonStopping is returned by a session handler that is refused because
// the daemon is already draining.
var errDaemonStopping = errors.New("burrow: daemon is shutting down")

// planeWatch turns a server TUN plane death into an orderly-looking shutdown
// with a dishonest exit code fixed (U5, ruling D4). It is the wiring between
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

func newPlaneWatch(cancel context.CancelFunc, logf func(format string, args ...any)) *planeWatch {
	return &planeWatch{cancel: cancel, logf: logf}
}

// onPlaneDeath matches packet.ServerOptions.OnPlaneDeath. packet.Server only
// reports an error that is not its own Close, so anything reaching here is a
// real plane failure.
func (p *planeWatch) onPlaneDeath(err error) {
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
func (p *planeWatch) err() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cause
}

// lockedReader serializes the reads of a shared source. Every daemon session
// forwards the same stdin, so the reads must not race.
type lockedReader struct {
	mu sync.Mutex
	r  io.Reader
}

func (l *lockedReader) Read(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.r.Read(p)
}

// lockedWriter serializes the writes of a shared sink. Every daemon session
// writes to the same stdout and stderr, so the writes must not race.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// daemonRunner holds the state of one daemon process: the session registry,
// the live connections, and the sinks the sessions share.
type daemonRunner struct {
	registry *daemon.Registry
	// maxClients mirrors the registry's session cap (0 = unlimited) so the
	// packet admission path can refuse a full daemon BEFORE writing the
	// client's assignment record (X1/L3-3: an over-capacity client gets no
	// assignment at all). The registry's Add stays the authoritative
	// admission decision; this is the pre-record pre-check. The conf-path
	// constructor in up.go leaves it 0 (pre-check off) — the registry still
	// enforces the cap there.
	maxClients int

	mu sync.Mutex
	// conns tracks the closable transport of every session. v1 sessions track a
	// *tunnel.Conn; v2 sessions track the raw net.Conn during auth and replace it
	// with the session Conn once auth succeeds. The interface lets the drain path
	// force-close a connection blocked in the v2 auth exchange.
	conns    map[string]io.Closer
	inflight int
	stopping bool

	policy       string
	mtu          int
	readTimeout  time.Duration
	writeTimeout time.Duration

	// v2 daemon state: the pinned key-ring holder (Phase T: ring, path, and
	// accepted-bytes hash as one swap unit, see keyring_holder.go), the
	// auth-exchange timeout, and the optional per-session evidence file.
	// Every read of the ring goes through the holder's Snapshot, so a reload
	// cannot split a session between two rings.
	keyRing *keyRingHolder
	// serverKeySeed is the 32-byte Ed25519 seed of the daemon's server identity
	// key, loaded once at startup and used to sign every session's identity
	// proof. It is secret and never logged (only its fingerprint is).
	serverKeySeed []byte
	authTimeout   time.Duration
	// admission bounds the number of concurrent pre-auth (pre-registry-
	// admission) handshakes a daemon runs (SPEC-W D-W5): past its cap a fresh
	// connection is refused before its keygen, so an unauthenticated flood
	// cannot spend a goroutine + fd + ML-KEM keygen per accept beyond the bound.
	admission    *handshakeAdmission
	evidenceFile string
	// lf carries the v2 lifecycle policy (--rekey-max, --idle-timeout).
	// Every v2 session monitor reads it; v1 sessions never see it.
	lf *lifecycleFlags
	// prefix is the interface prefix the session's network-info record
	// carries: the conf path's [Interface].Address prefix on a `up`-started
	// daemon, and 0 (no guidance) on the flag path, which does not own the
	// device network.
	prefix int
	// tun6 reports whether the daemon's IPv6 device is enabled: true only when
	// the conf path's server [Interface].Address6 was set. When true, each
	// session's record carries the client's ring-assigned tun6_ip (and the
	// record's prefix6), and the packet server routes both families; a ring
	// entry without tun6_ip still produces a v6-off record (dual-stack is
	// opt-in per client). The flag path never sets it, so its records say
	// "v6 off" exactly as before Phase S.
	tun6 bool
	// prefix6 is the v6 interface prefix carried in a v6-bearing record: the
	// conf [Interface].Address6 prefix on a `up`-started daemon, 0 on the flag
	// path. It is written only for a session whose ring entry has tun6_ip (a
	// record with a zero tun6_ip must carry prefix6 0 to stay valid).
	prefix6 int
	// evidenceMu serializes concurrent session appends so records never interleave.
	evidenceMu sync.Mutex

	// --- Phase T operability state ---

	// statusSocket is the path of the status control socket ("" = disabled).
	// The socket is bound before the listener serves and removed on shutdown.
	statusSocket string
	// startedAt is the daemon start instant; the status document reports it and
	// derives uptime from it.
	startedAt time.Time
	// The key ring's path and accepted-bytes hash that the status document
	// reports live on the keyRing holder: the holder is the one unit that a
	// SIGHUP reload swaps (ring, path, and hash together, keyring_holder.go).
	//
	// reloadMu serialises reloads so back-to-back SIGHUPs cannot interleave
	// their read/swap of the holder.
	reloadMu sync.Mutex
	// evictMu guards evictables: the per-session cancel hooks registered for
	// every admitted session so a key-ring reload that removes the session's
	// client can evict it (Phase V, D-V4). Entries live exactly as long as
	// the admitted session: registered after the session is admitted,
	// removed when its handler returns.
	evictMu    sync.Mutex
	evictables map[string]*evictableSession
	// liveMu guards the cmd-local live-session tracker: the per-session plane
	// and counter accessors the frozen registry does not carry.
	liveMu sync.Mutex
	live   map[string]liveSession

	// packetSrv is non-nil in packet mode (--tun); sessions then use the packet
	// data plane instead of stdio.
	packetSrv *packet.Server

	ctx    context.Context
	stdin  *lockedReader
	stdout *lockedWriter
	log    *lockedWriter
}

// requireRingTunIPs is the pre-bind tun_ip completeness check shared by the
// two v2 daemon paths (U11): packet mode cannot route a client without an
// assigned tun_ip, so every key-ring entry must carry one before anything
// binds or mutates. what names the mode in the error ("--tun" on the flag
// path, "up" on the conf path), keeping both messages byte-identical to
// their pre-U11 text.
func requireRingTunIPs(keyRing *auth.KeyRing, what string) error {
	for _, id := range keyRing.IDs() {
		if _, ok := keyRing.TunIP(id); !ok {
			return fmt.Errorf("burrow: %s requires a tun_ip for every key ring entry; %q has none", what, id)
		}
	}
	return nil
}

// startDaemonServices is the shared daemon-startup constructor every daemon
// entry point calls between building the runner and announcing the serving
// banner (U11; the review called the pre-U11 state a verbatim triplication).
// It runs exactly the three steps that were identical at all three sites:
//
//   - the daemon-mode-only SIGHUP key-ring watcher (SPEC-T AC-T9): this is
//     the one install site, and non-daemon commands never reach it and keep
//     Go's default SIGHUP disposition. It stops when ctx is cancelled.
//   - the one startup warning when --idle-timeout sits below the window a
//     default client keeps alive with: pings at the default 30s interval
//     refresh LastActivity every 30s, so any idle-timeout under 3x that
//     margin can evict a client that is only following the defaults. A v1
//     daemon has no lifecycle policy and passes a nil lf.
//   - the status socket bind (SPEC-T CLI contract): the socket exists exactly
//     when sessions can exist, and a bind failure is a startup failure. The
//     shutdown closure is returned so each caller keeps its own defer
//     ordering relative to its other teardown defers.
//
// meta is the mode-specific status metadata: a v1 daemon has no identity key
// and no key ring, so its document reports an empty fingerprint and a null
// keyring; the v2 paths carry the server key fingerprint.
func startDaemonServices(ctx context.Context, runner *daemonRunner, lf *lifecycleFlags, meta statusMeta) (func(), error) {
	runner.watchKeyRingReload(ctx)
	if lf != nil && lf.idleSet && lf.idleTimeout > 0 && lf.idleTimeout < 3*defaultClientKeepalive {
		runner.logf("warning: --idle-timeout=%s is below 3x the default client --keepalive (30s); a default-rate keepalive client can be evicted as idle\n",
			lf.idleTimeout)
	}
	statusShutdown, err := runner.startStatusSocket(meta)
	if err != nil {
		return nil, err
	}
	return statusShutdown, nil
}

// runDaemonLifecycle owns the serve-loop and drain half of every daemon's
// life, verbatim (U11): spawn the serve loop, wait for it or for ctx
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
// planeCause is the optional terminal-cause hook (U5, ruling D4): a daemon
// with a packet plane passes its planeWatch err so a dead server plane
// outranks the swallowed serve error, because the plane death is what brought
// the daemon down even though the cancellation made the shutdown look
// orderly. The v1 path has no plane and passes nil.
func runDaemonLifecycle(ctx context.Context, runner *daemonRunner, shutdownTimeout time.Duration, serve func() error, planeCause func() error) error {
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
	runner.stopAccepting()
	if ctx.Err() != nil {
		// The shutdown path: mark the sessions draining and wait for them.
		runner.registry.SetDraining()
		runner.logDraining()
		runner.drain(shutdownTimeout)
	}

	if !served {
		select {
		case serveErr = <-serveErrCh:
		case <-time.After(serveReturnWait):
		}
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

// serveDaemonAuth runs the authenticated daemon: it loads the pinned key
// ring, accepts raw connections, authenticates each one, then wraps the
// authenticated stream in the tunnel Conn and serves it like a daemon session.
func serveDaemonAuth(ctx context.Context, addr string, pool []string, policy, netName string, mtu int,
	readTimeout, writeTimeout time.Duration, clientKeyFile, serverKeyFile string, authTimeout time.Duration,
	evidenceFile string, maxClients int, shutdownTimeout time.Duration, statusSocket string, tf *tunFlags, lf *lifecycleFlags, stdin io.Reader, stdout, stderr io.Writer) error {
	// The daemon owns a cancellation of its own (U5): a server plane death
	// cancels this context so the normal drain sequence runs, while signals
	// cancel the parent and take the same path.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// D-W5 backstop: a daemon with --auth-timeout 0 has no bound on a stalled
	// pre-auth handshake. The CLI validator already refuses the flag path; this
	// also covers the conf path and any future caller. (The conf `up` path
	// coerces 0 to a default before reaching here, so it never trips.)
	if authTimeout == 0 {
		return errors.New(authTimeoutZeroDaemonMsg)
	}
	keyRing, ringSHA, err := loadKeyRingHashed(clientKeyFile)
	if err != nil {
		return err
	}
	// Load the server identity seed before anything binds: a missing or
	// malformed key is a startup failure, never a half-bound listener. The
	// fingerprint is identity, not secret, so it is logged once here.
	serverKeySeed, serverPub, err := loadServerKeySeed(serverKeyFile)
	if err != nil {
		return err
	}
	serverKeyFingerprint := auth.IdentityFingerprint(serverPub)
	_, _ = fmt.Fprintf(stderr, "daemon server-key fingerprint=%s\n", serverKeyFingerprint)
	packetMode := tf != nil && tf.name != ""
	if packetMode {
		// Step 1: every client needs a tun_ip, checked before anything binds.
		if err := requireRingTunIPs(keyRing, "--tun"); err != nil {
			return err
		}
	}
	if len(pool) == 0 {
		switch netName {
		case "tcp", "unix":
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", netName)
		}
	}

	runner := &daemonRunner{
		registry:      daemon.NewRegistry(maxClients),
		maxClients:    maxClients,
		conns:         make(map[string]io.Closer),
		policy:        policy,
		mtu:           mtu,
		readTimeout:   readTimeout,
		writeTimeout:  writeTimeout,
		keyRing:       newKeyRingHolder(keyRing, clientKeyFile, ringSHA),
		serverKeySeed: serverKeySeed,
		authTimeout:   authTimeout,
		admission:     newHandshakeAdmission(maxClients),
		evidenceFile:  evidenceFile,
		lf:            lf,
		statusSocket:  statusSocket,
		startedAt:     time.Now(),
		ctx:           ctx,
		stdin:         &lockedReader{r: stdin},
		stdout:        &lockedWriter{w: stdout},
		log:           &lockedWriter{w: stderr},
	}

	// pw records a server TUN plane death (U5, ruling D4). Non-packet modes
	// have no plane and leave it nil.
	var pw *planeWatch
	if packetMode {
		// X1 (L4-7 + L3-17-MTU): the assignment record carries the MTU in a
		// 16-bit field, so packet mode refuses an MTU outside 1..65535 here,
		// before the device binds: a flag-path server at 65536 used to
		// advertise 0 (every client rejects) and at 66956 to advertise 1420
		// while the local stream cap was 65535. The per-session transport-cap
		// check below still bounds MTU against MaxFrame and overhead.
		if mtu < 1 || mtu > 65535 {
			return fmt.Errorf("burrow: --mtu %d out of 1..65535 for --tun (the netinfo MTU field is 16-bit)", mtu)
		}
		// Steps 2-4: open the device, run --up-cmd, build the packet server.
		dev, err := openTunDevice(tf.name)
		if err != nil {
			return err
		}
		if tf.upCmd != "" {
			if err := runHook(runner.log, "up", tf.upCmd, dev.Name()); err != nil {
				if cerr := dev.Close(); cerr != nil { // U7: log, never drop
					runner.logf("tun close: err=%v\n", cerr)
				}
				return err
			}
		}
		pw = newPlaneWatch(cancel, runner.logf)
		runner.packetSrv = packet.NewServer(dev, packet.ServerOptions{
			QueueSize:    tf.queue,
			OnPlaneDeath: pw.onPlaneDeath,
			OnSpoofed: func(clientID, src, assigned string) {
				runner.logf("spoofed source dropped: client=%s src=%s assigned=%s\n", clientID, src, assigned)
			},
		})
		// Step 9 tail: after the sessions drain, run --down-cmd, then close
		// the server, which closes the TUN. A down-hook failure is logged and
		// never blocks shutdown.
		defer func() {
			if tf.downCmd != "" {
				_ = runHook(runner.log, "down", tf.downCmd, dev.Name())
			}
			if cerr := runner.packetSrv.Close(); cerr != nil { // U7: the plane's close errors surface here
				runner.logf("packet server close: err=%v\n", cerr)
			}
		}()
	}

	listening := addr
	if len(pool) > 0 {
		listening = strings.Join(pool, ",")
	}
	// The shared daemon-startup constructor installs the SIGHUP key-ring
	// watcher (reloads from clientKeyFile, swaps the holder unit on success,
	// keeps the running ring on any failure, stops when ctx is cancelled),
	// emits the idle-timeout startup warning, and binds the status socket
	// before the listener serves (SPEC-T CLI contract).
	statusShutdown, err := startDaemonServices(ctx, runner, lf, statusMeta{
		listening:   listening,
		fingerprint: serverKeyFingerprint,
		maxClients:  maxClients,
	})
	if err != nil {
		return err
	}
	defer statusShutdown()

	if len(pool) > 0 {
		runner.logf("daemon serving pool %s [tcp] policy=%s max_clients=%d handshake=v2\n",
			strings.Join(pool, ","), policy, maxClients)
	} else {
		runner.logf("daemon serving on %s [%s] policy=%s max_clients=%d handshake=v2\n",
			addr, netName, policy, maxClients)
	}

	serve := func() error {
		if len(pool) > 0 {
			return tunnel.ServeRawPoolContext(ctx, "tcp", pool, runner.handlerAuth)
		}
		return tunnel.ServeRawContext(ctx, netName, addr, runner.handlerAuth)
	}
	// Ruling D4: pw.err is the terminal-cause hook, so a dead server plane
	// still returns its cause after the orderly-looking drain.
	return runDaemonLifecycle(ctx, runner, shutdownTimeout, serve, pw.err)
}

// handlerAuth runs one v2 session on a raw connection. The raw connection is
// tracked before auth so a drain can force-close a connection blocked in the
// exchange; after auth the tracked closer is replaced by the session Conn.
func (r *daemonRunner) handlerAuth(nc net.Conn) error {
	if !r.begin() {
		_ = nc.Close()
		return errDaemonStopping
	}
	defer r.end()

	// started anchors the close line's duration: the handler lifetime, hand-
	// shake and auth exchange included, as SPEC-T decision T7 defines it.
	started := time.Now()

	id := newDaemonSessionID()
	remote := ""
	if ra := nc.RemoteAddr(); ra != nil {
		remote = ra.String()
	}
	// D-W5 pre-auth admission gate: take a handshake slot BEFORE any keygen
	// (auth.ServerEstablish below). If the budget is full, refuse now — log the
	// counted overloaded= line, close, and return without spending a keygen.
	// The slot is released the moment the session is admitted to the registry
	// (maxClients then bounds it); every early return path releases via the
	// deferred call.
	releaseHandshake, ok := r.admission.acquire()
	if !ok {
		_ = nc.Close()
		r.logOverloaded(id, remote)
		return nil
	}
	defer releaseHandshake()
	r.track(id, nc)

	plane := ""
	if r.packetSrv != nil {
		plane = "packet"
	}
	// One key-ring snapshot for this session's whole life: the auth exchange
	// and the tun_ip/tun6_ip lookups in openPacketSession below read the same
	// generation, so a reload landing mid-session cannot split the session
	// between two rings, and the session keeps running against the ring it
	// authenticated with (SPEC-T decision T5).
	ring, _, _ := r.keyRing.Snapshot()
	sess, err := auth.ServerEstablish(r.ctx, nc, auth.ServerConfig{
		KeyRing:              ring,
		Timeout:              r.authTimeout,
		Plane:                plane,
		ServerPrivateKeySeed: r.serverKeySeed,
	})
	if err != nil {
		r.untrack(id)
		r.logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.policy, err)
		return err
	}

	// W2a (SPEC-W, REVIEW-W H1): the eviction hook registers NOW, at auth
	// success, not at admission. A session that authenticated against this
	// ring snapshot and is admitted only after a reload lands was previously
	// invisible to the eviction pass forever (T5 keeps it running on the ring
	// it authenticated with). The conns seam already tracks the raw conn from
	// accept, so forceCloseSession reaches a transport that is still
	// handshaking. The session-scoped context is created here too — the hook
	// needs its cancel — and bounds the session body below exactly as before.
	//
	// The authenticated key is the ring's key for the id the exchange
	// verified the signature against: auth.ServerEstablish checks against
	// exactly KeyRing.Lookup(sess.ClientID) of this snapshot (auth.go), so
	// these bytes are the identity the session proved, and the W2b diff
	// compares them against the live ring.
	sctx, cancelSession := context.WithCancel(r.ctx)
	defer cancelSession()
	var authKey []byte
	if ring != nil {
		authKey, _ = ring.Lookup(sess.ClientID)
	}
	r.trackEvictable(id, sess.ClientID, authKey, cancelSession)
	defer r.untrackEvictable(id)
	// Register first, then snapshot the live ring: a reload that swapped
	// BEFORE this snapshot is caught here, and one that lands AFTER the
	// registration is caught by evictRemovedClients, which already sees this
	// hook — no reload slips between the two observations. On a hit the hook
	// records the reason and releases the transport now; the handshake or
	// admission path below then fails against the closed transport and its
	// ordinary close path writes the state=evicted line naming the reason.
	r.recheckRingAfterRegister(id, sess.ClientID, authKey)

	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), r.policy, sess.Seed, false)
	// Copy the seed into the cipher before zeroizing the auth session.
	auth.Zeroize(sess)
	if err != nil {
		r.untrack(id)
		r.logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.policy, err)
		return err
	}

	maxMTU := tunnel.MaxFrame - c.Overhead()
	if r.packetSrv != nil {
		maxMTU -= 2 // the packet codec's 2-byte length prefix
	}
	if r.mtu > maxMTU {
		err := fmt.Errorf("burrow: --mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
			r.mtu, maxMTU, r.policy, tunnel.MaxFrame, c.Overhead())
		err = errors.Join(err, c.Close()) // U2: a failed close is logged, not dropped
		r.untrack(id)
		r.logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.policy, err)
		return err
	}

	var ss *packet.ServerSession
	var stream *packet.Stream
	var ew *endRW
	// Both ends compose the same rekey binder from the authenticated session
	// identity: pinned server key fingerprint, client id, and plane mode. The
	// binder is key material and is never logged. It is set on the Conn after
	// the handshake, inside openPacketSession and runSession.
	binder := composeRekeyBinder(sess.ServerKeyFingerprint, sess.ClientID, sess.Mode)
	if r.packetSrv != nil {
		// Returns the session with its address claim RESERVED (no pumps
		// running yet): activation waits for the admission decisions below
		// (X1/L3-3/L4-5).
		ss, stream, ew, err = r.openPacketSession(c, id, remote, sess.ClientID, binder, ring)
		if err != nil {
			return err
		}
	}

	session := &daemon.Session{
		ID:         id,
		RemoteAddr: remote,
		Policy:     r.policy,
		ClientID:   sess.ClientID,
		AuthMethod: "mlkem-1024",
		StartedAt:  time.Now(),
		State:      daemon.StateActive,
	}
	if err := r.registry.Add(session); err != nil {
		if ss != nil {
			// Admission failed: give up the address claim. No pumps ever
			// ran, so there is nothing to drain — Release, not Detach.
			ss.Release()
		}
		err = errors.Join(err, c.Close()) // U2: a failed close is logged, not dropped
		r.untrack(id)
		r.logf("session=%s client=%s remote=%s policy=%s auth=mlkem-1024 fingerprint=%s state=rejected err=%v\n",
			id, sess.ClientID, remote, r.policy, sess.ServerKeyFingerprint, err)
		return err
	}
	// Admitted: the registry now bounds this session (maxClients), so it no
	// longer needs a pre-auth handshake slot. Releasing here (idempotent with
	// the deferred call) frees the budget for the next flood arrival the moment
	// a handshake graduates to an active session.
	releaseHandshake()

	// Record the admitted v2 session. The record carries provenance only and
	// never the derived seed.
	if err := r.appendSessionEvidence(seedlayer.Record{
		Source:            "session",
		Method:            "mlkem-1024",
		SessionID:         id,
		ClientID:          sess.ClientID,
		KeyFingerprint:    sess.ServerKeyFingerprint,
		Consumed:          true,
		FallbackUsed:      false,
		ComplianceProfile: complianceProfile(r.policy),
		Timestamp:         time.Now().UTC(),
	}); err != nil {
		r.registry.Remove(id)
		if ss != nil {
			// Evidence failure ends the admission: the claim is given up,
			// the pumps never started.
			ss.Release()
		}
		// Fold the Close outcome into the logged error (U2): a clean close
		// changes nothing; a failed one stops vanishing.
		err = errors.Join(err, c.Close())
		r.untrack(id)
		r.logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=stopped err=%v\n",
			id, sess.ClientID, r.policy, sess.ServerKeyFingerprint, err)
		return err
	}

	// X1 (L3-3/L4-5): every admission decision has passed — capacity holds
	// the registry slot, the address claim survived, the evidence is
	// written — so the session Activates NOW, as the last step before it is
	// published active. Before this point the session could not have
	// forwarded a single packet; activation failure (the plane closed under
	// it) is disposed of exactly like the admission failures above.
	if ss != nil {
		// X1 (L4-5): the last revocation decision lands here — after
		// admission, before the plane starts. A key-ring reload that removed
		// or rotated this client between the auth-time re-check and now would
		// otherwise hand a revoked client a live session. The re-check
		// records the reason and releases the transport; the session is given
		// up without ever forwarding a packet, with the same evicted line a
		// pre-admission eviction writes.
		r.recheckRingAfterRegister(id, sess.ClientID, authKey)
		if reason := r.evictReason(id); reason != "" {
			aerr := errors.Join(errors.New("burrow: evicted before activation"), c.Close()) // U2
			r.registry.Remove(id)
			ss.Release()
			r.untrack(id)
			r.logf("session=%s client=%s remote=%s plane=packets state=evicted err=%s reason=%s\n",
				id, sess.ClientID, remote, flatErr(aerr), reason)
			return aerr
		}
		if aerr := ss.Activate(stream); aerr != nil {
			r.registry.Remove(id)
			ss.Release()
			aerr = errors.Join(aerr, c.Close()) // U2: a failed close is logged, not dropped
			r.untrack(id)
			r.logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=stopped err=%v\n",
				id, sess.ClientID, r.policy, sess.ServerKeyFingerprint, aerr)
			return aerr
		}
	}

	// The tracked raw connection is now owned by the session Conn.
	r.track(id, c)
	// The status tracker pairs this id with its plane and live counters: a
	// packet session reports sent/recv/dropped and the rekey epoch, a stdio
	// session reports neither (its rows omit the counters). The accessor
	// closures capture these locals, not the loop state.
	if ss != nil {
		r.trackSession(id, "packets", ss.Stats, func() int { return int(c.KeyEpoch()) })
	} else {
		r.trackSession(id, "stdio", nil, nil)
	}
	r.logf("session=%s client=%s remote=%s policy=%s auth=mlkem-1024 fingerprint=%s state=active\n",
		id, sess.ClientID, remote, r.policy, sess.ServerKeyFingerprint)

	// The lifecycle monitor runs for v2 daemon sessions only, and only when a
	// policy is configured. It owns the session-scoped context: an eviction
	// cancels it and closes the Conn, and the close line carries the eviction
	// state. It joins at session end like the other per-session goroutines;
	// a plain v1 session never starts one. The eviction hook (Phase V D-V4,
	// W2a) already registered at auth success and its untrack defer was
	// registered there, still after every close line below.
	var mon *sessionMonitor
	if r.lf != nil && (r.lf.rekeyMax > 0 || r.lf.idleTimeout > 0) {
		mon = startSessionMonitor(sctx, cancelSession, r.logf, c, id, sess.ClientID, r.lf)
	}

	if ss != nil {
		// Step 8: block until the stream ends, the packet session dies with
		// its own reason (a dead stream closes ss.Done, U6), ctx is cancelled,
		// drain force-closes the Conn, or the monitor evicts the session; then
		// detach and log the counters.
		select {
		case <-ew.done:
		case <-ss.Done():
		case <-sctx.Done():
		}
		state := "stopped"
		if mon != nil {
			mon.stop()
			if s := mon.stopReason(); s != "" {
				state = s
			}
		}
		// Phase V (D-V4): a key-ring eviction overrides the close state (the
		// operator's removal is the truthful reason when both fire in the
		// same window) and appends its reason at line end; a session that was
		// not evicted keeps this line byte-identical (T7 append idiom).
		evict := r.evictReason(id)
		if evict != "" {
			state = evictCloseState
		}
		ss.Detach()
		// The session-end Close reports the FIRST close-path error (U2),
		// including one remembered from an earlier eviction or drain Close,
		// so a close failure can no longer vanish; it appends at line end.
		cerr := c.Close()
		// X1 (L4-6): the completion point. Detach revoked routing and stopped
		// the pumps; the Close above is what unblocks a read pump parked on
		// the stream. Wait joins both pumps, behind which the send queue was
		// retired — every accepted push has reached its one final
		// disposition (sent or dropped) — so the snapshot below is the final
		// one and the close line cannot omit a late disposition.
		ss.Wait()
		st := ss.Stats()
		r.untrackSession(id)
		r.untrack(id)
		r.registry.Remove(id)
		r.logf("session=%s client=%s plane=packets sent=%d recv=%d dropped=%d state=%s rekeys=%d duration=%ds%s%s%s%s%s\n",
			id, sess.ClientID, st.Sent, st.Recv, st.Dropped, state, c.KeyEpoch(), int64(time.Since(started).Seconds()), truncatedField(ew.ReadErr()), closeErrField(cerr), streamErrField(ss.Err()), spoofedField(st.Spoofed), evictField(evict))
		return nil
	}

	err = r.runSession(c, binder, sctx)
	state := "stopped"
	if mon != nil {
		mon.stop()
		if s := mon.stopReason(); s != "" {
			state = s
		}
	}
	// Phase V (D-V4): the eviction override and line-end reason, as on the
	// packet branch above.
	evict := r.evictReason(id)
	if evict != "" {
		state = evictCloseState
	}
	r.untrackSession(id)
	r.untrack(id)
	r.registry.Remove(id)
	if err != nil {
		r.logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=%s rekeys=%d err=%v duration=%ds%s%s\n",
			id, sess.ClientID, r.policy, sess.ServerKeyFingerprint, state, c.KeyEpoch(), err, int64(time.Since(started).Seconds()), truncatedField(err), evictField(evict))
	} else {
		r.logf("session=%s client=%s policy=%s auth=mlkem-1024 fingerprint=%s state=%s rekeys=%d duration=%ds%s\n",
			id, sess.ClientID, r.policy, sess.ServerKeyFingerprint, state, c.KeyEpoch(), int64(time.Since(started).Seconds()), evictField(evict))
	}
	return err
}

// openPacketSession runs the tunnel handshake of a packet session, applies the
// admission decisions observable before activation, claims (Reserve) the
// client's tun_ip, and returns the session WITHOUT starting its pumps: the
// caller (handlerAuth) Activates only after the authoritative admission
// decisions land — registry cap, evidence write — so a rejected client never
// forwards a packet and an over-capacity client never even receives its
// assignment record (X1/L3-3/L4-5, the reserve → decide → activate order).
// A duplicate IP is rejected by Reserve, before the --max-clients slot is
// taken, so a rejected session never consumes a slot. A non-nil binder is the
// v2 rekey binder, set right after the handshake and before any user traffic.
// The ring is the session's key-ring snapshot, threaded in from handlerAuth so
// the tun_ip/tun6_ip lookups read the same generation the session
// authenticated against, not whatever the holder holds now.
func (r *daemonRunner) openPacketSession(c *tunnel.Conn, id, remote, clientID string, binder []byte, ring *auth.KeyRing) (*packet.ServerSession, *packet.Stream, *endRW, error) {
	fail := func(err error, extra string) (*packet.ServerSession, *packet.Stream, *endRW, error) {
		err = errors.Join(err, c.Close()) // U2: a failed close is logged, not dropped
		r.untrack(id)
		// W2a (SPEC-W): a session rejected before admission because an
		// eviction released its transport (key-ring removal or rotation under
		// D-V4/D-W2, including one caught at auth by the re-check) reports the
		// evicted close line, not a plain rejection: the operator's
		// revocation is the truthful cause, and the reason appends at line end
		// exactly like the admitted sessions' evicted lines. Rejections that
		// were not evicted keep this line byte-identical (T7 append idiom).
		if evict := r.evictReason(id); evict != "" {
			r.logf("session=%s client=%s remote=%s plane=packets state=evicted%s err=%s reason=%s\n", id, clientID, remote, extra, flatErr(err), evict)
		} else {
			r.logf("session=%s client=%s remote=%s plane=packets state=rejected%s err=%v\n", id, clientID, remote, extra, err)
		}
		return nil, nil, nil, err
	}
	tunIP, ok := ring.TunIP(clientID)
	if !ok {
		return fail(fmt.Errorf("burrow: client %q has no tun_ip", clientID), "")
	}
	// Track the Conn now so a drain can force-close it during the handshake.
	r.track(id, c)
	// W2a (SPEC-W, REVIEW-W H1): the post-auth tunnel handshake runs under
	// the auth-exchange window. Handshake bounds its socket with the Conn's
	// handshake-timeout knob (tunnel-internal default 10 s; the per-frame
	// readTimeout does NOT gate it, and auth.ServerEstablish clears its
	// deadline on return), so the daemon arms the configured authTimeout as
	// that bound and restores the default the moment the handshake
	// completes — a client that authenticated and then stopped talking
	// dies inside the operator's auth window instead of holding a handler
	// and a socket for the tunnel default. An authTimeout of 0 keeps the
	// tunnel default, exactly as before this item.
	r.armAuthWindowHandshake(c)
	c.SetReadTimeout(r.readTimeout)
	c.SetWriteTimeout(r.writeTimeout)
	if err := c.Handshake(); err != nil {
		r.restoreHandshakeTimeout(c)
		return fail(fmt.Errorf("handshake: %w", err), "")
	}
	r.restoreHandshakeTimeout(c)
	c.SetSeed(nil)
	if binder != nil {
		if err := c.SetRekeyBinder(binder); err != nil {
			return fail(fmt.Errorf("rekey binder: %w", err), "")
		}
	}

	// X1 (L3-3/L4-5): the capacity decision lands BEFORE the assignment
	// record is written — an over-capacity client gets no assignment and its
	// session never reaches the plane. This probe mirrors the registry's own
	// gate (both read the live-session count against the same cap); the
	// registry's Add below stays the authoritative admission decision, so a
	// probe that passes and then loses the race still ends with no packet
	// delivery — the activation, not the record, is what opens the plane.
	if r.maxClients > 0 && r.registry.Count() >= r.maxClients {
		return fail(fmt.Errorf("%w (%d)", daemon.ErrMaxClients, r.maxClients), "")
	}
	// X1 (L3-3): a stopping daemon refuses new packet sessions here too —
	// the drain has begun, and a session that activates into it can only be
	// force-closed. (stdio sessions keep their existing accept-time gate.)
	if r.stoppingNow() {
		return fail(errors.New("burrow: daemon is stopping"), "")
	}

	// The network-info record is the server's first downlink write: the
	// client's assigned tun_ip, the interface prefix, and the effective MTU.
	// It is one sealed data frame, written before the session's pumps can
	// start (the pumps begin at Activate, after admission) so no downlink
	// packet can precede it. A flag-path server (no conf Address) sends
	// prefix = 0 (no subnet guidance); a `up`-started daemon sends the prefix
	// of its conf [Interface].Address. IPv6 is opt-in per client: the record
	// carries the client's ring tun6_ip (and the daemon's conf prefix6) only
	// when the daemon's v6 device is enabled AND this client's ring entry
	// pinned a tun6_ip — otherwise the record stays v6-off (zero tun6_ip
	// forces prefix6 to 0 so the record is valid). A write failure ends the
	// session, since it precedes any recoverable state.
	var tun6 netip.Addr
	var prefix6 int
	if r.tun6 {
		if a, ok := ring.Tun6IP(clientID); ok {
			tun6 = a
			prefix6 = r.prefix6
		}
	}
	if err := writeNetinfoRecord(c, tunIP, tun6, r.prefix, prefix6, r.mtu); err != nil {
		return fail(fmt.Errorf("netinfo record: %w", err), "")
	}

	ew := newEndRW(c)
	stream := packet.NewStream(ew)
	stream.SetMTU(r.mtu)
	// Claim the addresses without activating: the duplicate-IP decision
	// lives here (the pinned shape: the client has received the record by
	// now, and its dial sees the close after it). The caller Activates once
	// admission completes.
	ss, err := r.packetSrv.Reserve(clientID, tunIP, tun6)
	if err != nil {
		if errors.Is(err, packet.ErrDuplicate) {
			return fail(err, " reason=duplicate-ip")
		}
		return fail(err, "")
	}
	return ss, stream, ew, nil
}

// runSession runs the per-connection stdio logic of a daemon session:
// handshake, forward stdio in both directions, then close. The binder is the
// rekey binder composed from the authenticated session identity, set right
// after the handshake and before any user traffic. sctx is the context that
// bounds the session: a plain session runs on the daemon context, while a
// policy-monitored session gets a session-scoped cancel so an eviction can end
// the session promptly.
func (r *daemonRunner) runSession(c *tunnel.Conn, binder []byte, sctx context.Context) error {
	// W2a (SPEC-W, REVIEW-W H1): same auth-window bound on the post-auth
	// handshake as openPacketSession applies on the packet plane.
	r.armAuthWindowHandshake(c)
	c.SetReadTimeout(r.readTimeout)
	c.SetWriteTimeout(r.writeTimeout)

	if err := c.Handshake(); err != nil {
		r.restoreHandshakeTimeout(c)
		return fmt.Errorf("handshake: %w", err)
	}
	r.restoreHandshakeTimeout(c)
	// An authenticated Conn holds a copy of the session seed only for the
	// handshake. Clear it once the handshake has derived its MAC key; the
	// cipher key remains.
	c.SetSeed(nil)
	if binder != nil {
		if err := c.SetRekeyBinder(binder); err != nil {
			return fmt.Errorf("rekey binder: %w", err)
		}
	}

	// stdin -> burrow: framed in <= mtu-byte chunks when mtu > 0, half-closing
	// once stdin is drained so the peer's reader sees EOF promptly.
	var forwardErr error
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		_, ferr := tunnel.ForwardChunked(c, r.stdin, r.mtu)
		forwardErr = ferr
		if cerr := c.CloseWrite(); cerr != nil {
			if forwardErr == nil {
				forwardErr = cerr
			} else {
				forwardErr = errors.Join(forwardErr, cerr)
			}
		}
	}()

	// The peer -> stdout direction runs until the peer closes its side.
	_, copyErr := io.Copy(r.stdout, c)
	// The daemon names the end in its own close line (state, err=, and the
	// truncated field), so the session reports no client identity or lifecycle
	// reason here: it only needs the classifier's verdict, which keeps a plain
	// drain-time force close a clean (nil) end and makes a truncation truthful
	// even when it races the shutdown cancel (Phase V, D-V3).
	return completion(sctx, forwardDone, &forwardErr, copyErr, "", nil, r.log)
}

// logf writes one structured log line to the daemon log.
func (r *daemonRunner) logf(format string, args ...any) {
	_, _ = fmt.Fprintf(r.log, format, args...)
}

// tunnelDefaultHandshakeTimeout mirrors tunnel's unexported
// defaultHandshakeTimeout — the socket bound Handshake installs when nothing
// else has been armed. The daemon restores it after the post-auth handshake so
// the Conn keeps the library default.
const tunnelDefaultHandshakeTimeout = 10 * time.Second

// armAuthWindowHandshake bounds the next tunnel handshake with the daemon's
// authTimeout window (W2a, SPEC-W). Handshake gates its socket on this knob —
// the per-frame readTimeout does not reach it — so this is the seam that turns
// "post-auth handshake bounded by the auth window" into a socket deadline.
// An authTimeout of 0 leaves the tunnel default in place.
func (r *daemonRunner) armAuthWindowHandshake(c *tunnel.Conn) {
	if r.authTimeout > 0 {
		c.SetHandshakeTimeout(r.authTimeout)
	}
}

// restoreHandshakeTimeout puts the tunnel default back after the post-auth
// handshake, on success and on failure alike.
func (r *daemonRunner) restoreHandshakeTimeout(c *tunnel.Conn) {
	c.SetHandshakeTimeout(tunnelDefaultHandshakeTimeout)
}

// appendSessionEvidence appends one provenance record to the evidence file.
// The append mode keeps records from prior sessions, and the mutex serializes
// concurrent writes so records never interleave. The record carries no seed.
func (r *daemonRunner) appendSessionEvidence(rec seedlayer.Record) error {
	if r.evidenceFile == "" {
		return nil
	}
	r.evidenceMu.Lock()
	defer r.evidenceMu.Unlock()

	f, err := os.OpenFile(r.evidenceFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("burrow: open evidence file: %w", err)
	}
	if err := seedlayer.WriteRecord(f, rec); err != nil {
		_ = f.Close()
		return fmt.Errorf("burrow: write evidence file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("burrow: write evidence file: %w", err)
	}
	return nil
}

// begin registers a session goroutine. It reports false once the daemon is
// draining, which is how a connection that arrives after the shutdown started
// is refused.
func (r *daemonRunner) begin() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return false
	}
	r.inflight++
	return true
}

// end unregisters a session goroutine.
func (r *daemonRunner) end() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inflight > 0 {
		r.inflight--
	}
}

// inflightCount returns the number of running session goroutines.
func (r *daemonRunner) inflightCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inflight
}

// track records the closable transport of a session so it can be force-closed.
func (r *daemonRunner) track(id string, c io.Closer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns[id] = c
}

// untrack forgets the connection of a finished session.
func (r *daemonRunner) untrack(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, id)
}

// stoppingNow reports whether the daemon has begun its shutdown (stopAccepting
// has run). The packet admission path consults it so a session that is still
// mid-handshake when the drain starts refuses to activate into it (X1/L3-3
// decide set: cap / duplicate-IP / stopping / eviction re-check).
func (r *daemonRunner) stoppingNow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopping
}

// stopAccepting marks the daemon as draining so a connection that arrives
// after the shutdown started is refused instead of starting a new session.
func (r *daemonRunner) stopAccepting() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopping = true
}

// logDraining writes the pinned drain-started line. A daemon with a packet
// plane appends the server-wide packet totals at line end (T7 idiom: pinned
// fields never move, new fields only ever append), so shutdown reports what
// the shared TUN demux did over the daemon's whole life; a daemon without a
// packet plane keeps the line byte-identical (U6).
func (r *daemonRunner) logDraining() {
	if r.packetSrv != nil {
		st := r.packetSrv.Stats()
		r.logf("state=draining packets_recv=%d packets_sent=%d packets_dropped=%d\n",
			st.Recv, st.Sent, st.Dropped)
		return
	}
	r.logf("state=draining\n")
}

// drain waits for the active sessions to finish, up to timeout. When the
// timeout expires the remaining sessions are force-closed.
func (r *daemonRunner) drain(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	// Two consecutive empty observations are needed: a session goroutine that
	// the serve loop spawned but that has not started yet would otherwise be
	// missed by a single empty reading.
	empty := 0
	for {
		if r.inflightCount() == 0 && r.registry.Count() == 0 {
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

	// The timeout expired: cut the remaining sessions short, loudly (U7). The
	// leftover count names what is being interrupted, and a short bounded
	// grace after the force-close gives the session goroutines time to write
	// their close lines before the daemon exits, so they are not silently
	// dropped.
	r.logf("drain: timeout with %d active session(s); force-closing\n", r.registry.Count())
	r.forceCloseAll()
	grace := time.Now().Add(forceCloseGrace)
	for r.inflightCount() > 0 && time.Now().Before(grace) {
		time.Sleep(drainPoll)
	}
	if still := r.inflightCount(); still > 0 {
		r.logf("drain: %d session(s) still closing after grace; their close lines may not appear\n", still)
	}
}

// forceCloseAll closes the transport of every live session. A tunnel Conn is
// closed with CloseTransport so it does not wait on handshakeMu; a raw net.Conn
// (a v2 connection still blocked in auth) is closed directly.
func (r *daemonRunner) forceCloseAll() {
	r.mu.Lock()
	conns := make([]io.Closer, 0, len(r.conns))
	for _, c := range r.conns {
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

// The eviction surface (evictable-session registry, the D-V4/D-W2 reload
// diff, and forceCloseSession) lives in evict.go — the Phase W sanctioned
// layout move (SPEC-W W2c/W7a).

// newDaemonSessionID returns a unique id for a daemon session. It reuses the
// seed-source session id: 16 random bytes from the crypto/rand source, hex
// encoded, carrying no key material.
func newDaemonSessionID() string {
	return newSessionID()
}
