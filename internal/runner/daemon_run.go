package runner

// daemon_run.go is the daemon runtime, split out of main.go (file
// move only, same package). It holds the daemon serve entry point and the
// session handlers it drives: serveDaemonAuth, handlerAuth (the v1 handler is
// gone with the v1 daemon), the packet/stdio session plumbing, hook-assignment
// capture, and session evidence. The runner state, the plane watcher, the
// drain machinery, and the two shared lifecycle pieces every daemon entry
// point calls — startDaemonServices (the single SIGHUP-watcher install site)
// and runDaemonLifecycle (the single serve-loop/drain implementation) — live
// in daemon_lifecycle.go; the locked stdio wrappers, the stdin hub, and the
// hello-window connection wrapper live in streams.go. The conf-path daemon
// entry point upServer stays in up.go and calls into these.
//
// The "--- daemon mode ---" section marker below is the moved region's
// original heading from main.go.

import (
	"context"
	"crypto/fips140"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/internal/xfrm"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/etsi"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/seedlayer"
	"github.com/deagy/burrow/pkg/tunnel"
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
	// endReasonGrace bounds how long the packet-session handler waits, after the
	// raw stream end wakes it, for the packet pump to record the session's own end
	// reason. A healthy pump records within a scheduler hop; the bound only
	// elapses for a pump parked routing one last packet, and then the handler
	// proceeds exactly as it did before the wait existed.
	endReasonGrace = 200 * time.Millisecond
)

// errDaemonStopping is returned by a session handler that is refused because
// the daemon is already draining.
var errDaemonStopping = errors.New("burrow: daemon is shutting down")

// requireRingTunIPs is the pre-bind tun_ip completeness check shared by the
// two v2 daemon paths: packet mode cannot route a client without an
// assigned tun_ip, so every key-ring entry must carry one before anything
// binds or mutates. what names the mode in the error ("--tun" on the flag
// path, "up" on the conf path), keeping both messages byte-identical to
// their original text.
func RequireRingTunIPs(keyRing *auth.KeyRing, what string) error {
	for _, id := range keyRing.IDs() {
		if _, ok := keyRing.TunIP(id); !ok {
			return fmt.Errorf("burrow: %s requires a tun_ip for every key ring entry; %q has none", what, id)
		}
	}
	return nil
}

// serveDaemonAuth runs the authenticated daemon: it loads the pinned key
// ring, accepts raw connections, authenticates each one, then wraps the
// authenticated stream in the tunnel Conn and serves it like a daemon session.
func ServeDaemonAuth(ctx context.Context, addr string, pool []string, policy, netName string, mtu int,
	readTimeout, writeTimeout time.Duration, clientKeyFile, serverKeyFile string, authTimeout time.Duration,
	evidenceFile string, maxClients int, shutdownTimeout time.Duration, statusSocket string, allowedSuites []byte, minimumSecurity string, tf *conf.Tun, lf *conf.Lifecycle, stdin io.Reader, stdout, stderr io.Writer, clientToClient, stdioMulti bool, qkd *QKDServerOptions, esp *ESPDaemonOptions) (retErr error) {
	// The daemon owns a cancellation of its own: a server plane death
	// cancels this context so the normal drain sequence runs, while signals
	// cancel the parent and take the same path.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Backstop: a daemon with --auth-timeout 0 has no bound on a stalled
	// pre-auth handshake. The CLI validator already refuses the flag path; this
	// also covers the conf path and any future caller. (The conf `up` path
	// coerces 0 to a default before reaching here, so it never trips.)
	if authTimeout == 0 {
		return errors.New(AuthTimeoutZeroDaemonMsg)
	}
	// Trust-anchor governance at the point of use: the daemon authenticates
	// every client against this ring (a public anchor: writable outside root
	// refuses, loose read warns) and proves itself with this seed (a private
	// seed: group/other-readable refuses). A non-root daemon leaves the audit
	// to the owner's discretion and is silent.
	auditedRing, err := conf.AuditAnchorsForRunBytes(stderr, clientKeyFile)
	if err != nil {
		return err
	}
	var keyRing *auth.KeyRing
	var ringSHA string
	ringBytes, ok := auditedRing[clientKeyFile]
	if !ok {
		// The audit skips a path it could not read, so an absent verdict
		// means the audited read failed (or, for a synthetic verdict, simply
		// skipped). Report the audited read's OWN failure — wrapped, naming
		// the path — instead of synthesising fs.ErrNotExist, which would tell
		// the operator "file does not exist" for a permission or I/O error.
		// Re-loading by name here would let a file
		// planted between the audit and the load through the owner/mode/
		// parent-dir checks, governed by nothing. When no failure was
		// recorded (a synthetic verdict that skipped without reading), fall
		// back to fs.ErrNotExist, keeping the fail-closed posture exactly as
		// the conf-path up does (engine.go).
		cause := conf.AuditReadFailure(clientKeyFile)
		if cause == nil {
			cause = fs.ErrNotExist
		}
		return fmt.Errorf("auth: read key ring: %w", cause)
	}
	// The ring size is checked inside the audited-read consumer BEFORE any
	// seed work: an oversize ring the audit read is refused by name here, so
	// a seed refusal can never mask a ring refusal that is already known at
	// this point. The refusal text and behaviour are
	// auth.CheckKeyRingBytes' own — path, byte count, cap — unchanged.
	if err := auth.CheckKeyRingBytes(clientKeyFile, ringBytes); err != nil {
		return err
	}
	// The audited bytes are the exact bytes the daemon parses.
	keyRing, ringSHA, err = LoadKeyRingHashedBytes(clientKeyFile, ringBytes)
	if err != nil {
		return err
	}
	// Load the server identity seed AFTER the ring is accepted: a missing or
	// malformed key is a startup failure, never a half-bound listener, and
	// the ring's own refusals land first so neither failure can mask the
	// other. The fingerprint is identity, not secret, so it is logged once
	// here.
	auditedSeed, err := conf.AuditPrivateSeedsForRunBytes(stderr, serverKeyFile)
	if err != nil {
		return err
	}
	var serverKeySeed, serverBundle []byte
	seedBytes, ok := auditedSeed[serverKeyFile]
	if !ok {
		// Same fail-closed rule and same propagation as the ring above: an
		// absent verdict reports the audited read's own failure, falling back
		// to fs.ErrNotExist only when no failure was recorded.
		cause := conf.AuditReadFailure(serverKeyFile)
		if cause == nil {
			cause = fs.ErrNotExist
		}
		return fmt.Errorf("server key file %s: %w", serverKeyFile, cause)
	}
	serverKeySeed, serverBundle, err = LoadServerKeySeedBytes(serverKeyFile, seedBytes)
	if err != nil {
		return err
	}
	serverKeyFingerprint := auth.IdentityFingerprint(serverBundle)
	_, _ = fmt.Fprintf(stderr, "daemon server-key fingerprint=%s\n", serverKeyFingerprint)
	// The signing identity lives behind a generation holder from the first
	// byte it serves: the same unit discipline as the key ring, so a SIGHUP
	// swap (identity_holder.go) is atomic against every reader — handshakes,
	// the status document — and a live session's authenticated identity is
	// fixed at its handshake no matter what the holder becomes afterwards.
	serverIdentity := NewServerIdentityHolder(serverKeySeed, serverBundle, serverKeyFile, seedBytes)
	// The QKD server posture resolves at startup, before anything binds: a
	// malformed posture (no adapter, no backing file, an out-of-set failure
	// answer) is a named startup refusal, and the consumed-ID store loads its
	// persisted IDs here — an unreadable store file refuses the daemon rather
	// than silently reopening the replay window. Nil options leave the posture
	// off, exactly as before this surface.
	var qkdStore *seedlayer.ConsumedIDStore
	var qkdSession *seedlayer.Session
	var qkdFetch func(ctx context.Context, keyID string) ([]byte, error)
	if qkd != nil {
		if err := qkd.validate(); err != nil {
			return err
		}
		qkdStore, err = seedlayer.NewConsumedIDStore(qkd.ConsumedIDFile, qkd.Capacity)
		if err != nil {
			return err
		}
		qkdSession = seedlayer.NewSession()
		qkdFetch = newQKDFetch(qkd, qkdSession, qkdStore)
	}
	// The ESP data-plane posture resolves at startup too, before anything
	// binds: an esp daemon probes the kernel once and refuses by name when
	// the kernel cannot carry the plane (the owner's ruling of 2026-12-13).
	// Nil options leave the userspace posture off, exactly as before this
	// surface.
	if err := espStartupGate(esp, stderr); err != nil {
		return err
	}
	packetMode := tf != nil && tf.Name != ""
	if packetMode {
		// Step 1: every client needs a tun_ip, checked before anything binds.
		if err := RequireRingTunIPs(keyRing, "--tun"); err != nil {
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

	r := &DaemonRunner{
		Registry:   daemon.NewRegistry(maxClients),
		MaxClients: maxClients,
		Conns:      make(map[string]io.Closer),
		handshakes: make(map[string]struct{}),
		Policy:     policy,
		Mtu:        mtu,
		// The suite admission posture: the extra suites this daemon admits
		// beyond the one every build runs (0x01 is always admitted, so an
		// empty list here is the ML-KEM-only posture), and the minimum
		// security floor ("", ml-kem, or hybrid) sessions must meet. Both
		// are refused at startup by the CLI validator when the build is
		// fips140-only and hybrid is configured, so by this point they are
		// values this build can honor.
		AllowedSuites:   allowedSuites,
		MinimumSecurity: minimumSecurity,
		// The QKD server posture resolved at startup above: nil options leave
		// it off; the store, session, and fetch hook exist only when set.
		QKD:        qkd,
		qkdStore:   qkdStore,
		qkdSession: qkdSession,
		qkdFetch:   qkdFetch,
		// The ESP data-plane posture resolved at startup above: nil options
		// leave the userspace posture off, and while it is off the status
		// document carries no ESP fields at all.
		ESPMode:        esp != nil,
		ReadTimeout:    readTimeout,
		WriteTimeout:   writeTimeout,
		KeyRing:        NewKeyRingHolder(keyRing, clientKeyFile, ringSHA),
		ServerKeySeed:  serverKeySeed,
		ServerIdentity: serverIdentity,
		ServerKeyFile:  serverKeyFile,
		AuthTimeout:    authTimeout,
		Admission:      NewHandshakeAdmission(maxClients),
		StdioMulti:     stdioMulti,
		EvidenceFile:   evidenceFile,
		Lf:             lf,
		StatusSocket:   statusSocket,
		StartedAt:      time.Now(),
		Ctx:            ctx,
		Stdin:          &lockedReader{r: stdin},
		Stdout:         &lockedWriter{w: stdout},
		Log:            &lockedWriter{w: stderr},
	}

	// The ESP outer-MTU override reaches the per-session budget rule (owner's
	// ruling of 2026-12-15): nil options leave it unset, and each ESP session's
	// budget then falls back to the live outer route lookup to its outer peer.
	if esp != nil {
		r.ESPOuterMTU = esp.ESPOuterMTU
		r.ESPOuterMTUSet = esp.ESPOuterMTUSet
	}

	// pw records a server TUN plane death. Non-packet modes
	// have no plane and leave it nil.
	var pw *planeWatch
	if packetMode {
		// The assignment record carries the MTU in a
		// 16-bit field, so packet mode refuses an unusable MTU here, before the
		// device binds: a flag-path server at 65536 used to advertise 0 (every
		// client rejects) and at 66956 to advertise 1420 while the local stream
		// cap was 65535. The decision is the shared device-MTU gate (see
		// assignment.go); the wording stays the flag path's own because it names
		// the flag the operator typed. The per-session transport-cap check below
		// still bounds MTU against MaxFrame and overhead.
		if err := conf.ValidateDeviceMTU(mtu, false); err != nil {
			if errors.Is(err, conf.ErrMTURange) {
				return fmt.Errorf("burrow: --mtu %d out of 1..65535 for --tun (the netinfo MTU field is 16-bit)", mtu)
			}
			return fmt.Errorf("burrow: --mtu %d is unusable for --tun: %w", mtu, err)
		}
		// The same gate every daemon path and every key-ring reload runs: every
		// pinned assignment must be deliverable before the device opens.
		if err := r.CheckAssignments(keyRing); err != nil {
			return err
		}
		// Steps 2-4: open the device, run --up-cmd, build the packet server.
		dev, err := OpenTunDevice(tf.Name)
		if err != nil {
			return err
		}
		if tf.UpCmd != "" {
			if err := RunHook(r.Log, "up", tf.UpCmd, dev.Name()); err != nil {
				if cerr := dev.Close(); cerr != nil { // log, never drop
					r.Logf("tun close: err=%v\n", cerr)
				}
				return err
			}
		}
		pw = NewPlaneWatch(cancel, r.Logf)
		r.PacketSrv = packet.NewServer(dev, packet.ServerOptions{
			QueueSize:    tf.Queue,
			OnPlaneDeath: pw.OnPlaneDeath,
			OnSpoofed: func(clientID, src, assigned string) {
				r.Logf("spoofed source dropped: client=%s src=%s assigned=%s\n", clientID, src, assigned)
			},
			ClientToClient: clientToClient,
		})
		// Step 9 tail: after the sessions drain, run --down-cmd, then close
		// the server, which closes the TUN. A down-hook failure never delays or
		// blocks the shutdown — the close below always runs — but it is a
		// teardown that did not finish, so on a plane that otherwise ended clean
		// it becomes the daemon's exit cause, exactly like the conf-path up
		// server's down hook (engine.go). It never masks a real plane cause:
		// with a cause already recorded, the hook's own pinned line is all the
		// operator gets, and that cause is what the process exits with.
		defer func() {
			if tf.DownCmd != "" {
				if herr := RunHook(r.Log, "down", tf.DownCmd, dev.Name()); herr != nil && retErr == nil {
					retErr = fmt.Errorf("burrow: down hook: %w", herr)
				}
			}
			if cerr := r.PacketSrv.Close(); cerr != nil { // the plane's close errors surface here
				r.Logf("packet server close: err=%v\n", cerr)
			}
		}()
	}

	listening := addr
	if len(pool) > 0 {
		listening = strings.Join(pool, ",")
	}
	// The ESP instance starts after the listening address resolves and
	// before the services bind: the capability probe already ran above, this
	// builds the ownership range, the startup reconciliation, the xfrm
	// interface, and the encap socket — fail-closed, so any step failure
	// refuses the daemon by name instead of serving a half-built plane. The
	// pool case derives the instance from the primary address (owner's ruling
	// of 2026-12-13). A unix listener is refused by the port law: the ESP data
	// plane requires a TCP transport whose 4-tuple becomes the SA outer pair.
	if esp != nil {
		first := addr
		if len(pool) > 0 {
			first = pool[0]
		}
		if err := r.StartESP(ctx, first); err != nil {
			return err
		}
		defer r.StopESP()
	}
	// The shared daemon-startup constructor installs the SIGHUP key-ring
	// watcher (reloads from clientKeyFile, swaps the holder unit on success,
	// keeps the running ring on any failure, stops when ctx is cancelled),
	// emits the idle-timeout startup warning, and binds the status socket
	// before the listener serves (CLI contract).
	statusShutdown, err := StartDaemonServices(ctx, r, lf, StatusMeta{
		Listening:   listening,
		Fingerprint: serverKeyFingerprint,
		MaxClients:  maxClients,
	})
	if err != nil {
		return err
	}
	defer statusShutdown()

	// The banner is emitted by the OnListening hook, after the listener is
	// actually bound: a bind failure must not print a line that claims the
	// daemon is serving.
	serve := func() error {
		banner := func(_ string) {
			if len(pool) > 0 {
				r.Logf("daemon serving pool %s [tcp] policy=%s max_clients=%d handshake=v4%s\n",
					strings.Join(pool, ","), policy, maxClients, BuildStampSuffix())
			} else {
				r.Logf("daemon serving on %s [%s] policy=%s max_clients=%d handshake=v4%s\n",
					addr, netName, policy, maxClients, BuildStampSuffix())
			}
		}
		if len(pool) > 0 {
			return tunnel.ServeRawPoolContext(ctx, "tcp", pool, r.HandlerAuth, banner)
		}
		return tunnel.ServeRawContext(ctx, netName, addr, r.HandlerAuth, banner)
	}
	// pw.err is the terminal-cause hook, so a dead server plane
	// still returns its cause after the orderly-looking drain.
	return RunDaemonLifecycle(ctx, r, shutdownTimeout, serve, pw.Err)
}

// reasonHelloDeadline is the per-connection refusal reason logged when the
// hello window expired before the client sent a complete hello.
const reasonHelloDeadline = "hello-deadline"

// reasonStdioSingle is the per-connection refusal reason logged when a second
// concurrent stdio session arrives while the daemon is not in --stdio-multi
// mode (the 2026-12 review ruling on stdio tenancy, M12).
const reasonStdioSingle = "stdio-single-session"

// handlerAuth runs one v2 session on a raw connection. The raw connection is
// tracked before auth so a drain can force-close a connection blocked in the
// exchange; after auth the tracked closer is replaced by the session Conn.
//
// What follows is the session's phase ladder: each phase is a named method on
// this receiver, in the order the phases have always run — admission and
// reservation (acquireAdmission), the authenticated exchange with its
// by-name version/suite refusal accounting (establishAuthSession), the tunnel
// Conn and its transport bounds
// (newSessionConn), the packet plane's reserve-before-decide open
// (openPacketSession), registry admission with the evidence record
// (admitAndRecordSession), activation (activatePacketSession), publishing the
// session active (publishActiveSession), and the serve handoff that owns the
// close line (servePacketSession / serveStdioSession). Only the eviction-hook
// registration between the exchange and the Conn stays inline here: its
// defers — the session-context cancel and the hook untrack — must be
// registered at this scope, and the untrack is pinned to run after every
// close line the serve handoff writes.
func (r *DaemonRunner) HandlerAuth(nc net.Conn) error {
	if !r.begin() {
		_ = nc.Close()
		return errDaemonStopping
	}
	defer r.end()

	// started anchors the close line's duration: the handler lifetime, hand-
	// shake and auth exchange included, as the close-line contract defines it.
	started := time.Now()

	// Admission phase: the session id, the pre-auth handshake slot, and the
	// stdio tenancy gate. A refusal closes its own socket and logs its own
	// reason inside the phase; the handler retires without spending a keygen.
	// The handshake slot is released by the deferred call on every early path,
	// and early by admitAndRecordSession once the registry bounds the session.
	id, remote, releaseHandshake, releaseStdio, ok := r.acquireAdmission(nc)
	defer releaseHandshake()
	if !ok {
		return nil
	}
	if releaseStdio != nil {
		defer releaseStdio()
	}

	// One key-ring snapshot for this session's whole life: the auth exchange
	// and the tun_ip/tun6_ip lookups in openPacketSession below read the same
	// generation, so a reload landing mid-session cannot split the session
	// between two rings, and the session keeps running against the ring it
	// authenticated with.
	ring, _, _ := r.KeyRing.Snapshot()
	// The hello window bounds only the client's hello; the rest of the
	// exchange runs on the operator's auth timeout (distinct from the hello
	// window, by design).
	hw := &helloConn{Conn: nc, window: time.Now().Add(helloWindow), authTimeout: r.AuthTimeout}
	defer hw.clear()
	sess, err := r.establishAuthSession(hw, ring, id, remote)
	if err != nil {
		return err
	}

	// The ESP epoch seed is the authenticated session's fresh per-session
	// seed, captured NOW: newSessionConn below zeroizes the session (the
	// seed dies with it), so the copy must precede that call (owner's
	// ruling of 2026-12-13). Epoch stays 0 until the rekey track lands.
	var espSeed []byte
	if r.ESPMode {
		espSeed = append([]byte(nil), sess.Seed...)
	}

	// The eviction hook registers NOW, at auth
	// success, not at admission. A session that authenticated against this
	// ring snapshot and is admitted only after a reload lands was previously
	// invisible to the eviction pass forever (a session keeps running on the ring
	// it authenticated with). The conns seam already tracks the raw conn from
	// accept, so forceCloseSession reaches a transport that is still
	// handshaking. The session-scoped context is created here too — the hook
	// needs its cancel — and bounds the session body below exactly as before.
	//
	// The authenticated identity is the ring's FULL identity bundle for the
	// id the exchange verified the signature against: admission reads the
	// whole bundle through KeyRing.Bundle(sess.ClientID) of this snapshot
	// (auth.go), so these bytes are the identity the session proved — both
	// halves — and the reload compares them against the live ring's bundles.
	// Comparing only the Ed25519 half (KeyRing.Lookup) would miss a rotation
	// of the ML-DSA half, handing a rotated client a session that proves a
	// different identity than the ring now pins.
	sctx, cancelSession := context.WithCancel(r.sessionBaseCtx())
	defer cancelSession()
	var authBundle []byte
	if ring != nil {
		authBundle, _ = ring.Bundle(sess.ClientID)
	}
	r.trackEvictable(id, sess.ClientID, authBundle, cancelSession)
	defer r.untrackEvictable(id)
	// Capture the session's assigned v4/v6 addresses on the eviction hook
	// from the auth-time ring snapshot right now: a reload landing during
	// the handshake must judge the session on the addresses it authenticated
	// with, not on a re-read that would hand the client a stale address.
	if ring != nil && r.PacketSrv != nil {
		r.captureHookAssignments(id, sess.ClientID, ring)
	}
	// Register first, then snapshot the live ring: a reload that swapped
	// BEFORE this snapshot is caught here, and one that lands AFTER the
	// registration is caught by evictRemovedClients, which already sees this
	// hook — no reload slips between the two observations. On a hit the hook
	// records the reason and releases the transport now; the handshake or
	// admission path below then fails against the closed transport and its
	// ordinary close path writes the state=evicted line naming the reason.
	r.RecheckRingAfterRegister(id, sess.ClientID, authBundle)
	// Authentication-time enforcement (rekey_gate.go): an identity this
	// session's ring generation refuses outright — every key revoked or
	// expired — is turned away here even though the handshake verified a
	// signature on one of its keys. The eviction diff judges membership
	// (presence) only; validity is judged here and at every rekey. The
	// refusal routes through the eviction primitive so the close line names
	// the reason; the ordinary paths below then fail against the released
	// transport and retire the handler, exactly as a register-window
	// recheck hit does — the handler never suppresses its own close line.
	r.checkIdentityAtAuth(id, sess.ClientID, ring)

	c, effectiveMTU, err := r.newSessionConn(nc, sess, id, remote)
	if err != nil {
		return err
	}

	// Rekey-time authorization gate (rekey_gate.go): consulted by the
	// transport at the top of every rekey INIT this session answers,
	// re-judging the authenticated identity against the CURRENT ring
	// generation. The rekey ask/reply timeout (lifecycle.go) stays a pure
	// transport timeout — it bounds waiting and never decides authorization;
	// this seam is the authorization. A session whose identity is refused
	// loses that rekey and dies; no session-killer timer exists anywhere.
	gate := r.registerRekeyGate(id, sess.ClientID, c.KeyEpoch)
	defer r.unregisterRekeyGate(id)
	c.SetRekeyAuthorize(gate.authorize)

	var ss *packet.ServerSession
	var stream *packet.Stream
	var ew *endRW
	var recReader *espRecordReader
	// Both ends compose the same rekey binder from the authenticated session
	// identity: pinned server key fingerprint, client id, and plane mode. The
	// binder is key material and is never logged. It is set on the Conn after
	// the handshake, inside openPacketSession and runSession.
	binder := ComposeRekeyBinder(sess.ServerKeyFingerprint, sess.ClientID, sess.Mode)
	if r.PacketSrv != nil {
		// Returns the session with its address claim RESERVED (no pumps
		// running yet): activation waits for the admission decisions below
		// The admission contract.
		ss, stream, ew, recReader, err = r.openPacketSession(c, id, remote, sess.ClientID, binder, ring, effectiveMTU)
		if err != nil {
			return err
		}
	}

	// The ESP data-plane handoff (owner's ruling of 2026-12-13): after the
	// handshake succeeds and the packet session reserves its claim, but
	// before admission — race-free. The sealed TCP conn stays the control
	// channel; DATA forwarding moves to the kernel via the installed SAs and
	// policies. The cleanup defers here so every session-end class (EOF,
	// revoke, truncation, SIGTERM, eviction) unwinds the kernel objects:
	// HandlerAuth returns on every one of them, so the defer runs on every
	// one of them. ESP applies only to the packet plane; stdio sessions have
	// no TUN plane to hand off.
	// The kernel-observed data path snapshot, nil unless this session ran on
	// the kernel ESP plane and its read-back succeeded. It rides into the
	// admission record below.
	var kdp *kernelDataPath
	if r.ESPMode && ss != nil {
		// The ESP-mode adapter was built inside openPacketSession (the packet
		// plane always runs when ESP applies), so its record channel carries
		// the peer's future keying records to the rekey watcher. The second
		// return is the kernel-observed data path snapshot for this session,
		// read from the kernel at record time; it rides into the admission
		// record below, and a nil snapshot (a degraded read-back) leaves the
		// compliance record without a kernel clause.
		espCleanup, espKdp, espErr := r.espHandoff(nc, c, sctx, id, sess.ClientID, ring, espSeed, recReader.recs)
		if espErr != nil {
			// Mirror the admission failure disposal exactly: the reserved slot
			// goes back, the address claim is released, the transport closes
			// RAW (no authenticated EOF — the client has not received its
			// announce yet, so a clean-end frame would read as a
			// server-instructed terminal end), the session untracks, and the
			// rejected line names the refusal. An ESP-mode daemon never
			// silently runs a userspace plane for this client: the refusal is
			// named and the daemon-scope counters took the hit inside the
			// handoff.
			r.releaseClientSlot(id)
			ss.Release()
			espErr = errors.Join(espErr, c.CloseTransport())
			r.untrack(id)
			r.Logf("session=%s client=%s remote=%s policy=%s auth=%s fingerprint=%s state=esp-refused err=%v\n",
				id, sess.ClientID, remote, r.Policy, sess.Method, sess.ServerKeyFingerprint, espErr)
			return espErr
		}
		kdp = espKdp
		defer espCleanup()
	}

	if err := r.admitAndRecordSession(id, remote, sess, c, ss, releaseHandshake, kdp); err != nil {
		return err
	}

	// Every admission decision has passed — capacity holds
	// the registry slot, the address claim survived, the evidence is
	// written — so the session Activates NOW, as the last step before it is
	// published active. Before this point the session could not have
	// forwarded a single packet; activation failure (the plane closed under
	// it) is disposed of exactly like the admission failures above.
	if ss != nil {
		if err := r.activatePacketSession(ss, stream, c, id, remote, sess, authBundle); err != nil {
			return err
		}
	}

	r.publishActiveSession(id, remote, sess, c, ss)

	// The lifecycle monitor runs for v2 daemon sessions only, and only when a
	// policy is configured. It owns the session-scoped context: an eviction
	// cancels it and closes the Conn, and the close line carries the eviction
	// state. It joins at session end like the other per-session goroutines;
	// a plain v1 session never starts one. The eviction hook already registered
	// at auth success and its untrack defer was registered there, still after
	// every close line below.
	var mon *sessionMonitor
	if r.Lf != nil && (r.Lf.RekeyMax > 0 || r.Lf.IdleTimeout > 0) {
		mon = startSessionMonitor(sctx, cancelSession, r.Logf, c, id, sess.ClientID, r.Lf)
	}

	if ss != nil {
		return r.servePacketSession(ss, stream, ew, c, mon, sctx, sess, id, started)
	}
	return r.serveStdioSession(c, binder, sctx, mon, sess, id, started)
}

// acquireAdmission is the handler's admission phase: the session identity and
// the two gates that refuse a connection before any keygen is spent. It
// reports ok=false after closing and logging the refusal — the counted
// overloaded= line for a full handshake budget, the stated reason for a second
// concurrent stdio session — and the caller retires nil.
//
// On success it returns the session id, the peer string, and the two releases
// the caller defers for the handler's whole life: releaseHandshake is the
// pre-auth handshake slot (released early once the registry admits the
// session, idempotent with the deferred call), and releaseStdio, when non-nil,
// is the stdio tenancy claim. The raw connection is tracked here, before auth,
// so a drain can force-close a connection blocked in the exchange.
func (r *DaemonRunner) acquireAdmission(nc net.Conn) (id, remote string, releaseHandshake func(), releaseStdio func(), ok bool) {
	id = newDaemonSessionID()
	if ra := nc.RemoteAddr(); ra != nil {
		remote = ra.String()
	}
	// Pre-auth admission gate: take a handshake slot BEFORE any keygen
	// (auth.ServerEstablish below). If the budget is full, refuse now — log the
	// counted overloaded= line, close, and return without spending a keygen.
	// The slot is released the moment the session is admitted to the registry
	// (maxClients then bounds it); every early return path releases via the
	// deferred call.
	releaseHandshake, ok, pending, reason := r.Admission.acquireMeasured(remote)
	if !ok {
		_ = nc.Close()
		r.logOverloaded(id, remote, pending, r.Admission.Limit(), reason)
		// No slot was taken, so there is nothing for the caller to release.
		return id, remote, func() {}, nil, false
	}
	// Stdio single-session gate (per the 2026-12 review ruling on stdio
	// tenancy): with --stdio-multi unset, a
	// second concurrent stdio session is refused with a stated reason
	// BEFORE the keygen/handshake below, so a flooding second client costs
	// no keygen and no session slot. Track is deliberately NOT taken — a
	// refused connection retires as a plain closed socket. Packet sessions
	// never reach the gate.
	if r.PacketSrv == nil && !r.StdioMulti {
		if !r.acquireStdioSession() {
			_ = nc.Close()
			r.logRefusal(id, remote, reasonStdioSingle)
			return id, remote, releaseHandshake, nil, false
		}
		releaseStdio = r.releaseStdioSession
	}
	r.track(id, nc)
	return id, remote, releaseHandshake, releaseStdio, true
}

// establishAuthSession is the authenticated exchange: the ML-KEM server side
// of the v4 session over the hello-windowed connection, reading the session's
// key-ring snapshot. A failure is reported and logged here — the hello-deadline
// refusal when the window expired before a complete hello, one aggregated line
// per (source, reason) for the by-name version/suite refusals (a stale peer
// retries on its whole reconnect budget: repetition is the normal case), the
// rejected line for every other exchange failure — and the caller retires the
// same error.
func (r *DaemonRunner) establishAuthSession(hw *helloConn, ring *auth.KeyRing, id, remote string) (*auth.Session, error) {
	plane := ""
	if r.PacketSrv != nil {
		plane = "packet"
	}
	// The signing identity is resolved ONCE per exchange from one holder
	// Snapshot: the whole handshake signs under a single generation, so a hot
	// swap landing mid-exchange cannot split one exchange across two
	// generations. A hand-built runner with no holder falls back to the
	// startup seed, unchanged.
	signerSeed := r.ServerKeySeed
	if r.ServerIdentity != nil {
		signerSeed, _, _, _ = r.ServerIdentity.Snapshot()
	}
	// The identity gate reads the declared ID out of the hello before the
	// exchange commits to it, so a revoked identity is refused while a
	// cleartext refusal record still reaches the peer. Everything else — every
	// hello the gate cannot judge, and every identity it judges usable —
	// continues on the same stream with the peeked bytes replayed first.
	stream, refused := r.identityAuthGate(hw, ring, id, remote)
	if refused {
		r.untrack(id)
		return nil, errIdentityRevoked
	}
	// The ESP data plane's rekey track derives every chained epoch through
	// the sealed hybrid suite, so this daemon admits hybrid even when the
	// operator's [Suite] posture does not list it (the owner's ruling of
	// 2026-12-14). The copy keeps the runner's own slice untouched. A client
	// that does not offer hybrid still negotiates ml-kem, and that session's
	// ESP rekey hits the named fail-closed path; a fips-only build refuses
	// hybrid by name in validateV4SuiteFlags before admission ever runs.
	allowedSuites := append([]byte(nil), r.AllowedSuites...)
	if r.ESPMode {
		espHybrid := byte(0x02) // the sealed hybrid suite byte (conf.SuiteHybrid)
		seen := false
		for _, allowed := range allowedSuites {
			if allowed == espHybrid {
				seen = true
				break
			}
		}
		if !seen {
			allowedSuites = append(allowedSuites, espHybrid)
		}
	}
	cfg := auth.ServerConfig{
		KeyRing:              ring,
		KeyRingV2:            ring.KeyRingV2(),
		Timeout:              0, // the deadlines are the helloConn's concern
		Plane:                plane,
		ServerPrivateKeySeed: signerSeed,
		// The daemon's suite admission posture: extra suites beyond the one
		// every build runs, and the minimum-security floor. An empty list and
		// an empty floor are the ML-KEM-only posture, unchanged.
		AllowedSuites:   allowedSuites,
		MinimumSecurity: r.MinimumSecurity,
	}
	// The QKD server posture rides into the exchange when set: the daemon
	// serves the demand bit and fetches each demanded key by the client's
	// signed ID after the client signature verifies. Nil options leave the
	// posture off: a demanding hello is refused by name at admission, exactly
	// as before this surface.
	if r.QKD != nil {
		cfg.QKD = true
		cfg.QKDFetch = r.qkdFetch
	}
	sess, err := auth.ServerEstablish(r.Ctx, stream, cfg)
	if err != nil {
		r.untrack(id)
		if hw.timedOut {
			// The hello window expired: a client that sent nothing (or
			// nothing valid) inside the window. Refused with its reason.
			r.logRefusal(id, remote, reasonHelloDeadline)
			return nil, err
		}
		// The named pre-key-work refusals (a hello whose version byte
		// is not v4, a suite this build will not run, a suite the daemon's
		// admission posture refuses): aggregate them by
		// (source bucket, refusal subject) instead of one line per retry —
		// a stale peer retries on its whole reconnect budget, and repetition
		// is the normal case. Every other exchange failure keeps its
		// per-connection rejected line: those carry per-session detail.
		var versionErr *auth.ErrProtocolVersion
		var suiteErr *auth.ErrSuiteFIPS
		var notAllowed *auth.ErrSuiteNotAllowed
		// The QKD fetch-step refusals are counted at daemon scope: every
		// demanded session the fetch step refused (fetch failure, consumed-ID
		// reuse, or wrong material width) bumps the counter that the status
		// document reports as qkd_failures. They aggregate through the same
		// bounded queue as the version/suite refusals below — one line per
		// (source, reason), never one line per retry — so a stale peer's
		// reconnect budget cannot flood the log with per-retry lines. A corrupt
		// client signature never reaches this step at all — pkg/auth refuses
		// it before the fetch hook runs, so it costs zero KME requests.
		var fetchErr *auth.ErrQKDKeyFetch
		var sizeErr *auth.ErrQKDKeySize
		if errors.As(err, &fetchErr) || errors.As(err, &sizeErr) {
			r.QKDFetchFailures.Add(1)
		}
		switch {
		case errors.As(err, &versionErr):
			r.noteVersionedRefusal(remote, fmt.Sprintf("version=%d", versionErr.Version))
		case errors.As(err, &suiteErr):
			r.noteVersionedRefusal(remote, fmt.Sprintf("suite=0x%02x policy=fips140-mode", suiteErr.Suite))
		case errors.As(err, &notAllowed):
			r.noteVersionedRefusal(remote, fmt.Sprintf("suite=0x%02x policy=%s", notAllowed.Suite, notAllowed.Policy))
		case fetchErr != nil:
			// The fetch hook's error rides inside ErrQKDKeyFetch.Err, and the
			// wrapper unwraps to the protocol error only, so the reason is read
			// off the inner error directly. Each reason names its own subject so
			// a flood of one reason aggregates under one bucket; the wrapper's
			// KeyID is deliberately NOT part of the subject — per-key subjects
			// would grow the aggregate map with every distinct key.
			switch {
			case errors.Is(fetchErr.Err, seedlayer.ErrConsumedID):
				r.noteQKDRefusal(remote, "qkd reason=consumed-id")
			case errors.Is(fetchErr.Err, seedlayer.ErrShortMaterial),
				errors.Is(fetchErr.Err, etsi.ErrKeySize):
				// The adapter enforces the fixed width before seedlayer sees
				// the material, so the production wrong-width refusal is the
				// adapter's named size error; a KME implementation that lets
				// short material through reaches deriveSeedBytes instead.
				r.noteQKDRefusal(remote, "qkd reason=key-size")
			default:
				r.noteQKDRefusal(remote, "qkd reason=fetch-failure")
			}
		case sizeErr != nil:
			r.noteQKDRefusal(remote, "qkd reason=key-size")
		default:
			r.Logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.Policy, err)
		}
		return nil, err
	}
	return sess, nil
}

// The two named daemon-side ESP-budget floor refusals (owner's ruling of
// 2026-12-15): an ESP session whose locally computed budget lands under the
// device floor refuses — never clamps — and the named error tells which
// source produced the budget: the live outer route lookup to the session's
// outer peer, or the configured esp_outer_mtu override. They are the daemon
// counterparts of the client's two (internal/iface), and the floor itself is
// arbitrated by conf.ValidateDeviceMTU, whose sentinel text quotes the
// breached floor.
var (
	// ErrDaemonESPBudgetBelowFloorLive names a refusal where the ESP budget
	// computed from the live outer route lookup to the session's outer peer is
	// below the device floor: the outer path is genuinely too small for the
	// ESP overhead.
	ErrDaemonESPBudgetBelowFloorLive = errors.New("ESP budget from the live outer route is below the device floor")
	// ErrDaemonESPBudgetBelowFloorOverride names a refusal where the configured
	// esp_outer_mtu override yields an ESP budget below the device floor: the
	// operator named an outer path the kernel cannot carry the session on.
	ErrDaemonESPBudgetBelowFloorOverride = errors.New("configured esp_outer_mtu yields an ESP budget below the device floor")
)

// espSessionBudget resolves the ESP outer-MTU budget for one session (owner's
// ruling of 2026-12-15): the configured esp_outer_mtu override when set, else
// the live outer route lookup to the session's outer peer. The outer peer is
// the TCP remote's host — the ESP data plane requires a TCP transport whose
// 4-tuple becomes the SA outer pair — so remote is always present at this
// seam. UDP-encap is on by default, so the budget is the encap tuple. Errors
// are named refusals; the caller rejects the session with them. The override
// path is pure computation and unit-testable without a kernel; the live path
// reads the routing table and is witnessed on the root axis.
func (r *DaemonRunner) espSessionBudget(remote string) (budget, outerMTU int, outerIP net.IP, override bool, err error) {
	host, _, herr := net.SplitHostPort(remote)
	if herr != nil {
		return 0, 0, nil, false, fmt.Errorf("ESP outer peer address %q is unusable: %w", remote, herr)
	}
	outerIP = net.ParseIP(host)
	if outerIP == nil {
		return 0, 0, nil, false, fmt.Errorf("ESP outer peer address %q is unusable", host)
	}
	if r.ESPOuterMTUSet {
		override = true
		outerMTU = r.ESPOuterMTU
	} else {
		routeMTU, rerr := xfrm.OuterRouteMTU(outerIP)
		if rerr != nil {
			return 0, 0, nil, false, fmt.Errorf("ESP outer route lookup to %s failed: %w", outerIP, rerr)
		}
		outerMTU = routeMTU
	}
	budget = xfrm.MTUBudget(outerMTU, outerIP.To4() == nil, true)
	return budget, outerMTU, outerIP, override, nil
}

// newSessionConn is the tunnel transport of an authenticated session: the Conn
// built from the session seed, the v4 hello byte that declares the session kind
// on the wire, the MTU bound the transport's actual overhead imposes, and the
// effective per-session assignment MTU: the configured --mtu in the userspace
// posture, or — under the kernel ESP data plane — min(configured --mtu, the
// ESP outer-MTU budget) (owner's ruling of 2026-12-15). The auth session is
// zeroized as soon as the seed is in the cipher. A failure closes the
// transport and logs the rejected line here; the caller retires the error.
func (r *DaemonRunner) newSessionConn(nc net.Conn, sess *auth.Session, id, remote string) (*tunnel.Conn, int, error) {
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), r.Policy, sess.Seed, false)
	// Copy the seed into the cipher before zeroizing the auth session.
	auth.Zeroize(sess)
	if err != nil {
		r.untrack(id)
		r.Logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.Policy, err)
		return nil, 0, err
	}
	// Every authenticated daemon session speaks the v4 tunnel hello in both
	// directions (the data-key derivation is unchanged); the one-shot stdio
	// pair never traverses this path and keeps its own hello.
	c.SetHandshakeV4(true)

	// Rekey under the suite the session agreed on, not the build default: a
	// hybrid session must keep rekeying hybrid. A label the tunnel will not
	// derive is a hard session error — the transport closes and the rejected
	// line carries it, exactly like the MTU bound below.
	if serr := ApplySessionRekeySuite(c, sess.Suite); serr != nil {
		serr = errors.Join(serr, c.Close()) // a failed close is logged, not dropped
		r.untrack(id)
		r.Logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.Policy, serr)
		return nil, 0, serr
	}

	maxMTU := tunnel.MaxFrame - c.Overhead()
	if r.PacketSrv != nil {
		maxMTU -= 2 // the packet codec's 2-byte length prefix
	}
	if r.Mtu > maxMTU {
		err := fmt.Errorf("burrow: --mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
			r.Mtu, maxMTU, r.Policy, tunnel.MaxFrame, c.Overhead())
		err = errors.Join(err, c.Close()) // a failed close is logged, not dropped
		r.untrack(id)
		r.Logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.Policy, err)
		return nil, 0, err
	}

	// The ESP outer-MTU budget (owner's ruling of 2026-12-15): under the
	// kernel ESP data plane the session's assignment MTU is bounded by the
	// ESP overhead on the outer path to this session's peer — the same
	// local-budget rule the client applies (internal/iface). The effective
	// assignment MTU handed to the packet session is min(configured --mtu,
	// budget): the daemon never applies a device MTU itself, so the clamp
	// lands on the per-session assignment (the netinfo record and the
	// userspace stream cap), not on a device. A budget under the device floor
	// refuses by name — never clamps — and the session-log line names the
	// budget's source, mirroring the client's lines. The userspace posture is
	// untouched: the effective MTU stays the configured --mtu, byte for byte.
	effectiveMTU := r.Mtu
	if r.ESPMode {
		budget, outerMTU, outerIP, override, berr := r.espSessionBudget(remote)
		if berr != nil {
			err = errors.Join(berr, c.Close()) // a failed close is logged, not dropped
			r.untrack(id)
			r.Logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.Policy, err)
			return nil, 0, err
		}
		sentinel := ErrDaemonESPBudgetBelowFloorLive
		source := "the live outer route"
		if override {
			sentinel = ErrDaemonESPBudgetBelowFloorOverride
			source = fmt.Sprintf("the configured esp_outer_mtu override (%d)", outerMTU)
		}
		if ferr := conf.ValidateDeviceMTU(budget, false); ferr != nil {
			err = fmt.Errorf("burrow: ESP budget %d from %s breaches the device floor: %w: %w", budget, source, sentinel, ferr)
			err = errors.Join(err, c.Close()) // a failed close is logged, not dropped
			r.untrack(id)
			r.Logf("session=%s remote=%s policy=%s state=rejected err=%v\n", id, remote, r.Policy, err)
			return nil, 0, err
		}
		if override {
			r.Logf("session=%s remote=%s policy=%s esp budget %d computed from configured esp_outer_mtu %d\n",
				id, remote, r.Policy, budget, outerMTU)
		} else {
			r.Logf("session=%s remote=%s policy=%s esp budget %d computed from the live outer route to %s (route MTU %d)\n",
				id, remote, r.Policy, budget, outerIP, outerMTU)
		}
		if budget < effectiveMTU {
			effectiveMTU = budget
		}
	}
	return c, effectiveMTU, nil
}

// sessionSeedInput names the seed inputs the admission consumed for the
// observed suite: suite 0x01 consumed the ML-KEM secret alone; suite 0x02
// consumed the ML-KEM secret AND the X25519 shared secret, assembled into the
// session-seed derivation exactly as the wire contract's §5 prescribes (a
// concept citation, no byte figures). The record-layer claim is appended by
// the profile renderer from the policy in force.
func sessionSeedInput(suite string) string {
	if suite == "0x02" {
		return "ML-KEM-1024 handshake secret plus X25519 shared secret, HKDF-SHA-384 session-seed derivation, " +
			"HMAC-SHA256 tunnel-key expansion"
	}
	return "ML-KEM-1024 handshake secret, HKDF-SHA-384 session-seed derivation, " +
		"HMAC-SHA256 tunnel-key expansion"
}

// admitAndRecordSession is the authoritative admission decision and its
// provenance record: the registry slot the reservation was holding, the
// hand-over that frees the pre-auth handshake slot, and the session evidence
// line. Every refusal is disposed of here — the reservation given back, the
// address claim released, the transport closed RAW so a client holding its
// assignment record sees a truncation and retries — and the caller retires the
// error. It returns nil once the session is admitted and recorded. The kernel
// data path snapshot is the kernel-observed data path of a kernel-ESP session
// (nil for every other session class); it populates the compliance record's
// kernel observation fields, and a nil snapshot leaves them empty so the
// profile carries no kernel clause.
func (r *DaemonRunner) admitAndRecordSession(id, remote string, sess *auth.Session, c *tunnel.Conn, ss *packet.ServerSession, releaseHandshake func(), kdp *kernelDataPath) error {
	session := &daemon.Session{
		ID:         id,
		RemoteAddr: remote,
		Policy:     r.Policy,
		ClientID:   sess.ClientID,
		AuthMethod: sess.Method,
		StartedAt:  time.Now(),
		State:      daemon.StateActive,
		// Session truth for the status document: every field the exchange
		// observed, carried verbatim from the auth session. The pinned flag is
		// disclosure, not enforcement: it reports the presentation-omission
		// request the client made (a full-bundle pin), which is all the server
		// can observe about whether the client verified anything.
		KemFingerprint:            sess.ServerKeyFingerprint,
		ServerIdentityFingerprint: sess.ServerIdentityFingerprint,
		ClientIdentityFingerprint: sess.ClientIdentityFingerprint,
		X25519Ephemeral:           sess.X25519Ephemeral,
		Suite:                     sess.Suite,
		SigAlg:                    sess.SigAlg,
		Pinned:                    sess.Pinned,
		HandshakeBytes:            sess.HandshakeBytes,
	}
	if err := r.admitSession(id, session); err != nil {
		// The reserved admission slot goes back to the daemon: this session is
		// not in the registry, so it never occupies the capacity it asked for.
		r.releaseClientSlot(id)
		if ss != nil {
			// Admission failed: give up the address claim. No pumps ever
			// ran, so there is nothing to drain — Release, not Detach.
			ss.Release()
		}
		// A transient post-record refusal closes the transport RAW (no
		// authenticated EOF frame). The client already holds its assignment
		// record, so an authenticated EOF is read as a server-instructed clean
		// end — exit 0, terminal — and a reconnecting client stays down with a
		// slot that will free itself seconds later. Without the EOF frame the
		// same end is a truncated stream, which the trigger table retries.
		err = errors.Join(err, c.CloseTransport()) // a failed close is logged, not dropped
		r.untrack(id)
		r.Logf("session=%s client=%s remote=%s policy=%s auth=%s fingerprint=%s state=rejected err=%v\n",
			id, sess.ClientID, remote, r.Policy, sess.Method, sess.ServerKeyFingerprint, err)
		return err
	}
	// Admitted: the registry now bounds this session (maxClients), so it no
	// longer needs a pre-auth handshake slot. Releasing here (idempotent with
	// the deferred call) frees the budget for the next flood arrival the moment
	// a handshake graduates to an active session. The admission-slot hand-over
	// (reservation -> registry) happened inside admitSession's critical
	// section, so no interleaving can double-count this session.
	releaseHandshake()

	// Record the admitted v2 session. The record carries provenance only and
	// never the derived seed. The identity-lifecycle block and the suite
	// string name what this instant can itself observe: the ring's own
	// verdict for the accepted key at the deciding clock, and the full suite
	// the handshake negotiated, with the module version.
	obs := ComplianceObservation{
		Operation: "tunnel-session",
		Policy:    r.Policy,
		Suite:     sess.Suite,
		SigAlg:    sess.SigAlg,
		// Admission verified the client's signature pair against
		// the configured ring; the pin flag is the presentation
		// omission the client asserted, reported as disclosure.
		PeerIdentityPresented: true,
		PeerIdentityVerified:  true,
		PeerPinAsserted:       sess.Pinned,
		// The X25519 contribution evidence: empty for suite 0x01, whose
		// exchange carries no X25519 member, and the profile omits it
		// there.
		X25519Ephemeral:  sess.X25519Ephemeral,
		SeedInput:        sessionSeedInput(sess.Suite),
		FIPSModeEnforced: fips140.Enforced(),
	}
	// The kernel data path observation rides only on a kernel-ESP session:
	// the snapshot espHandoff read from the kernel at record time — the
	// installed SA's configured fields, the kernel release, and the two kernel
	// knobs. A nil snapshot (a userspace session, a seed-source run, or a
	// degraded read-back) leaves every kernel field empty, and the profile
	// carries no kernel clause. The module FIPS mode above and the kernel FIPS
	// knob below stay two separate observations.
	if kdp != nil {
		obs.KernelSAAlgo = kdp.SAAlgo
		obs.KernelSAKeyBytes = kdp.SAKeyBytes
		obs.KernelSAICVBits = kdp.SAICVBits
		obs.KernelSAReplayWindow = kdp.SAReplayWindow
		obs.KernelRelease = kdp.Release
		obs.KernelCryptoFIPS = kdp.CryptoFIPS
		obs.KernelLockdown = kdp.Lockdown
	}
	if err := r.appendSessionEvidence(seedlayer.Record{
		Source:            "session",
		Method:            sess.Method,
		SessionID:         id,
		ClientID:          sess.ClientID,
		KeyFingerprint:    sess.ServerKeyFingerprint,
		Consumed:          true,
		FallbackUsed:      false,
		ComplianceProfile: ComplianceProfile(obs),
		IdentityLifecycle: r.identityLifecycle(sess),
		SuiteString:       SuiteString(obs),
		Timestamp:         time.Now().UTC(),
	}); err != nil {
		r.Registry.Remove(id)
		if ss != nil {
			// Evidence failure ends the admission: the claim is given up,
			// the pumps never started.
			ss.Release()
		}
		// Fold the CloseTransport outcome into the logged error: a clean close
		// changes nothing; a failed one stops vanishing. The transport dies
		// RAW — no authenticated EOF frame — because an evidence-write failure
		// (a full disk, a read-only path) is transient and the client that
		// already holds its record must see a truncation and retry, not a
		// server-instructed clean end it would exit 0 on.
		err = errors.Join(err, c.CloseTransport())
		r.untrack(id)
		r.Logf("session=%s client=%s policy=%s auth=%s fingerprint=%s state=stopped err=%v\n",
			id, sess.ClientID, r.Policy, sess.Method, sess.ServerKeyFingerprint, err)
		return err
	}
	return nil
}

// activatePacketSession is the packet plane's last gate and its start: the
// final revocation re-check (after admission, before the plane runs) and the
// Activate that begins the pumps. A session given up here never forwarded a
// packet, and is disposed of with the same close lines an admitted session's
// eviction or stop writes; the caller retires the error.
func (r *DaemonRunner) activatePacketSession(ss *packet.ServerSession, stream *packet.Stream, c *tunnel.Conn, id, remote string, sess *auth.Session, authBundle []byte) error {
	// The last revocation decision lands here — after
	// admission, before the plane starts. A key-ring reload that removed
	// or rotated this client between the auth-time re-check and now would
	// otherwise hand a revoked client a live session. The re-check
	// records the reason and releases the transport; the session is given
	// up without ever forwarding a packet, with the same evicted line a
	// pre-admission eviction writes.
	r.RecheckRingAfterRegister(id, sess.ClientID, authBundle)
	if reason := r.evictReason(id); reason != "" {
		// An assignment-change eviction closes raw: the client is still
		// authorized and must see a truncation and reconnect at the new
		// address, not an authenticated EOF it would exit 0 on. Removal and
		// rotation keep the authenticated EOF.
		if reason == evictCloseReasonAssignment {
			aerr := errors.Join(errors.New("burrow: evicted before activation"), c.CloseTransport())
			r.Registry.Remove(id)
			ss.Release()
			r.untrack(id)
			r.Logf("session=%s client=%s remote=%s plane=packets state=evicted err=%s reason=%s\n",
				id, sess.ClientID, remote, flatErr(aerr), reason)
			return aerr
		}
		aerr := errors.Join(errors.New("burrow: evicted before activation"), c.Close()) // a failed close is logged, not dropped
		r.Registry.Remove(id)
		ss.Release()
		r.untrack(id)
		r.Logf("session=%s client=%s remote=%s plane=packets state=evicted err=%s reason=%s\n",
			id, sess.ClientID, remote, flatErr(aerr), reason)
		return aerr
	}
	if aerr := ss.Activate(stream); aerr != nil {
		r.Registry.Remove(id)
		ss.Release()
		// Raw close, as for the evidence failure above: an Activate
		// failure (the plane closed under the session) is transient and
		// post-record, so the client must see a truncation and retry
		// rather than an authenticated EOF it would exit 0 on.
		aerr = errors.Join(aerr, c.CloseTransport()) // a failed close is logged, not dropped
		r.untrack(id)
		r.Logf("session=%s client=%s policy=%s auth=%s fingerprint=%s state=stopped err=%v\n",
			id, sess.ClientID, r.Policy, sess.Method, sess.ServerKeyFingerprint, aerr)
		return aerr
	}
	return nil
}

// publishActiveSession hands the admitted session over to the operator-visible
// surface: the tracked raw connection becomes the session Conn, the eviction
// hook learns how to release the address claims, the status tracker pairs the
// id with its plane and live counters, and the active line is written.
func (r *DaemonRunner) publishActiveSession(id, remote string, sess *auth.Session, c *tunnel.Conn, ss *packet.ServerSession) {
	// The tracked raw connection is now owned by the session Conn.
	r.track(id, c)
	// Wire the eviction hook's claim-release seam the instant the packet
	// session owns its address claims: an assignment-change eviction then
	// releases the address before the raw close, so the client's reconnect
	// never races the retired session for it.
	if ss != nil {
		r.evictMu.Lock()
		if e := r.evictables[id]; e != nil {
			e.setDetach(ss.Detach)
		}
		r.evictMu.Unlock()
	}
	// The status tracker pairs this id with its plane and live counters: a
	// packet session reports sent/recv/dropped and the rekey epoch, a stdio
	// session reports neither (its rows omit the counters). The accessor
	// closures capture these locals, not the loop state.
	if ss != nil {
		r.TrackSession(id, "packets", ss.Stats, func() int { return int(c.KeyEpoch()) })
	} else {
		// Stdio rows must report the session's real rekey count. The
		// same Conn's KeyEpoch drives the close line's rekeys=, so wiring the
		// accessor here keeps the status row and the close line agreeing instead
		// of both a rekeys=0 row and a non-zero close line.
		r.TrackSession(id, "stdio", nil, func() int { return int(c.KeyEpoch()) })
	}
	r.Logf("session=%s client=%s remote=%s policy=%s auth=%s fingerprint=%s state=active pinned=%t\n",
		id, sess.ClientID, remote, r.Policy, sess.Method, sess.ServerKeyFingerprint, sess.Pinned)
}

// servePacketSession is the packet plane's serve handoff: it blocks until the
// stream ends, the session dies with its own reason, the context is cancelled,
// the drain force-closes the Conn, or the monitor evicts the session; then it
// retires the session and writes the close line with the final counters. It
// always returns nil: the close line is the per-session contract, so the serve
// loop must not double-report the end as a raw session failure.
func (r *DaemonRunner) servePacketSession(ss *packet.ServerSession, stream *packet.Stream, ew *endRW, c *tunnel.Conn, mon *sessionMonitor, sctx context.Context, sess *auth.Session, id string, started time.Time) error {
	// Step 8: block until the stream ends, the packet session dies with
	// its own reason (a dead stream closes ss.Done), ctx is cancelled,
	// drain force-closes the Conn, or the monitor evicts the session; then
	// detach and log the counters.
	select {
	case <-ew.done:
		// The raw read ending and the session recording why it ended are the
		// same event observed at two layers, and this handler can win the
		// race. Detach ends the session, and an end recorded without a cause
		// is a CLEAN end — so a stream that died mid-frame would reach its
		// close line as an unremarkable stop. The decoded session owns the
		// end reason, so the raw end does not get to close the book first:
		// wait for the pump to record the truth. The wait is bounded because
		// a pump parked routing one last packet (a device write that will not
		// return) must not hold the session open past its own end.
		select {
		case <-ss.Done():
		case <-time.After(endReasonGrace):
		}
	case <-ss.Done():
	case <-sctx.Done():
	}
	state := "stopped"
	if mon != nil {
		// The monitor may be parked in a blocking rekey-ask (a
		// control write on a backpressured peer that observes no context),
		// which would deadlock this join. stop() interrupts the transport
		// first ONLY when the monitor is actually parked, then joins.
		mon.stopWithInterrupt(c.CloseTransport)
		if s := mon.stopReason(); s != "" {
			state = s
		}
	}
	// A key-ring eviction overrides the close state (the
	// operator's removal is the truthful reason when both fire in the
	// same window) and appends its reason at line end; a session that was
	// evicted keeps this line byte-identical (the append idiom).
	evict := r.evictReason(id)
	if evict != "" {
		state = evictCloseState
	}
	// An assignment-change eviction's contract is the raw-close class on
	// BOTH retire paths: the client must observe truncation and redial at
	// its new address, never a clean EOF it would exit 0 on. The inline
	// hook cancel wakes THIS handler while the dispatched force-close is
	// still queued, so under load the handler used to win and its
	// authenticated Close reached the wire first — the client exited 0
	// and never redialed. Interrupting the transport here (idempotent
	// against the dispatcher's) retires the EOF for this reason on every
	// path; Close then reports the remembered first close error as usual.
	if evict == evictCloseReasonAssignment {
		_ = c.CloseTransport()
	}
	ss.Detach()
	// The session-end Close reports the FIRST close-path error,
	// including one remembered from an earlier eviction or drain Close,
	// so a close failure can no longer vanish; it appends at line end.
	cerr := c.Close()
	// The completion point. Detach revoked routing and stopped
	// the pumps; the Close above is what unblocks a read pump parked on
	// the stream. Wait joins both pumps, behind which the send queue was
	// retired — every accepted push has reached its one final
	// disposition (sent or dropped) — so the snapshot below is the final
	// one and the close line cannot omit a late disposition.
	ss.Wait()
	st := ss.Stats()
	r.UntrackSession(id)
	r.untrack(id)
	r.Registry.Remove(id)
	r.Logf("session=%s client=%s plane=packets sent=%d recv=%d dropped=%d state=%s rekeys=%d duration=%ds%s%s%s%s%s\n",
		id, sess.ClientID, st.Sent, st.Recv, st.Dropped, state, c.KeyEpoch(), int64(time.Since(started).Seconds()), truncatedField(ew.ReadErr()), closeErrField(cerr), streamErrField(ss.Err()), spoofedField(st.Spoofed), evictField(evict))
	// The pinned close line is the one per-session contract on both planes;
	// the handler has already reported the end, so the serve loop must not
	// double-report it as a raw session failure.
	return nil
}

// serveStdioSession is the stdio plane's serve handoff: run the session, join
// the lifecycle monitor, and write the close line. It always returns nil for
// the same reason servePacketSession does.
func (r *DaemonRunner) serveStdioSession(c *tunnel.Conn, binder []byte, sctx context.Context, mon *sessionMonitor, sess *auth.Session, id string, started time.Time) error {
	err := r.runSession(c, binder, sctx, id)
	state := "stopped"
	if mon != nil {
		// Same bounded join as the packet path — a monitor parked in a
		// blocking rekey-ask is released by interrupting the transport, but only
		// when it is actually parked, so a normal end keeps its graceful close.
		mon.stopWithInterrupt(c.CloseTransport)
		if s := mon.stopReason(); s != "" {
			state = s
		}
	}
	// The eviction override and line-end reason, as on the
	// packet branch above.
	evict := r.evictReason(id)
	if evict != "" {
		state = evictCloseState
	}
	r.UntrackSession(id)
	r.untrack(id)
	r.Registry.Remove(id)
	if err != nil {
		r.Logf("session=%s client=%s policy=%s auth=%s fingerprint=%s state=%s rekeys=%d err=%v duration=%ds%s%s\n",
			id, sess.ClientID, r.Policy, sess.Method, sess.ServerKeyFingerprint, state, c.KeyEpoch(), err, int64(time.Since(started).Seconds()), truncatedField(err), evictField(evict))
	} else {
		r.Logf("session=%s client=%s policy=%s auth=%s fingerprint=%s state=%s rekeys=%d duration=%ds%s\n",
			id, sess.ClientID, r.Policy, sess.Method, sess.ServerKeyFingerprint, state, c.KeyEpoch(), int64(time.Since(started).Seconds()), evictField(evict))
	}
	// The pinned close line is the one per-session contract on both planes;
	// the handler has already reported the end, so the serve loop must not
	// double-report it as a raw session failure.
	return nil
}

// captureHookAssignments records the session's assigned v4/v6 addresses on
// its eviction hook, from the auth-time ring snapshot. Captured once, right
// after registration: a reload inside the handshake is judged against the
// addresses the session authenticated with, not a re-read of the live ring.
func (r *DaemonRunner) captureHookAssignments(id, clientID string, ring *auth.KeyRing) {
	tunIP, ok := ring.TunIP(clientID)
	if !ok {
		tunIP = netip.Addr{}
	}
	var tun6 netip.Addr
	if r.Tun6 {
		if a, ok := ring.Tun6IP(clientID); ok {
			tun6 = a
		}
	}
	r.evictMu.Lock()
	if e := r.evictables[id]; e != nil {
		e.setAssignments(tunIP, tun6)
	}
	r.evictMu.Unlock()
}

// openPacketSession runs the tunnel handshake of a packet session, applies the
// admission decisions observable before activation, claims (Reserve) the
// client's tun_ip, and returns the session WITHOUT starting its pumps: the
// caller (handlerAuth) Activates only after the authoritative admission
// decisions land — registry cap, evidence write — so a rejected client never
// forwards a packet and an over-capacity client never even receives its
// assignment record (the reserve → decide → activate order).
// A duplicate IP is rejected by Reserve, before the --max-clients slot is
// taken AND before the assignment record is written, so a rejected session
// never consumes a slot and never learns an address it will not get. Every
// refusal raised here therefore reaches the client as a close with no record
// behind it. A non-nil binder is the v2 rekey binder, set right after the
// handshake and before any user traffic.
// The ring is the session's key-ring snapshot, threaded in from handlerAuth so
// the tun_ip/tun6_ip lookups read the same generation the session
// authenticated against, not whatever the holder holds now.
// effectiveMTU is the per-session assignment MTU newSessionConn resolved: the
// configured --mtu in the userspace posture, or min(configured --mtu, the ESP
// outer-MTU budget) under the kernel ESP data plane (owner's ruling of
// 2026-12-15) — the assignment record and the userspace stream cap carry it.
func (r *DaemonRunner) openPacketSession(c *tunnel.Conn, id, remote, clientID string, binder []byte, ring *auth.KeyRing, effectiveMTU int) (*packet.ServerSession, *packet.Stream, *endRW, *espRecordReader, error) {
	fail := func(err error, extra string) (*packet.ServerSession, *packet.Stream, *endRW, *espRecordReader, error) {
		// Every exit from here is a session that never reaches the registry, so
		// the admission slot it reserved (if it got that far) goes back to the
		// daemon. Idempotent: the pre-reservation failures below release
		// nothing.
		r.releaseClientSlot(id)
		err = errors.Join(err, c.Close()) // a failed close is logged, not dropped
		r.untrack(id)
		// A session rejected before admission because an
		// eviction released its transport (key-ring removal or rotation under
		// eviction rules, including one caught at auth by the re-check) reports the
		// evicted close line, not a plain rejection: the operator's
		// revocation is the truthful cause, and the reason appends at line end
		// exactly like the admitted sessions' evicted lines. Rejections that
		// sessions that were not evicted keep this line byte-identical (the append idiom).
		if evict := r.evictReason(id); evict != "" {
			r.Logf("session=%s client=%s remote=%s plane=packets state=evicted%s err=%s reason=%s\n", id, clientID, remote, extra, flatErr(err), evict)
		} else {
			r.Logf("session=%s client=%s remote=%s plane=packets state=rejected%s err=%v\n", id, clientID, remote, extra, err)
		}
		return nil, nil, nil, nil, err
	}
	tunIP, ok := ring.TunIP(clientID)
	if !ok {
		return fail(fmt.Errorf("burrow: client %q has no tun_ip", clientID), "")
	}
	// Track the Conn now so a drain can force-close it during the handshake.
	r.track(id, c)
	// The post-auth tunnel handshake runs under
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
	c.SetReadTimeout(r.ReadTimeout)
	c.SetWriteTimeout(r.WriteTimeout)
	if err := c.Handshake(); err != nil {
		r.restoreHandshakeTimeout(c)
		return fail(fmt.Errorf("handshake: %w", err), "")
	}
	r.restoreHandshakeTimeout(c)
	// From this point the evictor may use the authenticated-EOF Close;
	// before it, a parked handshake must be released with the raw CloseTransport.
	r.trackHandshake(id)
	c.SetSeed(nil)
	if binder != nil {
		if err := c.SetRekeyBinder(binder); err != nil {
			return fail(fmt.Errorf("rekey binder: %w", err), "")
		}
	}

	// The admission slot is reserved BEFORE the assignment record is written
	// and held until this session reaches the registry — an over-capacity
	// client gets no assignment and its session never reaches the plane. This
	// is a reservation, not a read of the live count: two clients that both
	// see "one slot left" used to both be handed a record and only then learn
	// that the registry admits one of them, and the loser had already been
	// told which address to configure. The registry's Add below stays the
	// authoritative admission decision; the release is deferred by handlerAuth
	// so every path after the reservation — a failed record write, a duplicate
	// IP, a refused admission, the evidence write — gives the slot back.
	if !r.reserveClientSlot(id) {
		return fail(fmt.Errorf("%w (%d)", daemon.ErrMaxClients, r.MaxClients), "")
	}
	// A stopping daemon refuses new packet sessions here too —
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
	if r.Tun6 {
		if a, ok := ring.Tun6IP(clientID); ok {
			tun6 = a
			prefix6 = r.Prefix6
		}
	}
	if err := validateClientAssignment(clientID, tunIP, tun6, r.DeviceAddr, r.DeviceAddr6); err != nil {
		return fail(err, "")
	}
	// Final revocation gate: a reload that landed across the auth/handshake
	// window must stop this session before anything reaches the client —
	// no stale address, no duplicate-IP refusal for the legitimate holder.
	if evict := r.evictReason(id); evict != "" {
		return fail(fmt.Errorf("burrow: evicted before admission"), "")
	}
	// Claim the addresses BEFORE the assignment record is written, so the
	// duplicate-IP decision is taken while the client still has nothing: the
	// refusal reaches it as a close before any record, which the client's own
	// classifier reads as a failed connection (stageRecord → connect-failed)
	// and a reconnecting client charges the attempt and retries. Written after
	// the record, the same refusal arrived as a clean authenticated EOF on a
	// client that had already been told its address, which the trigger table
	// reads as a server-instructed clean end: exit 0, no retry, offline until
	// the stale session dies on its own. The claim is given back on every path
	// that does not reach the caller (a refusal leaves no assignment side effect). The caller Activates once admission completes.
	ss, err := r.PacketSrv.Reserve(clientID, tunIP, tun6)
	if err != nil {
		if errors.Is(err, packet.ErrDuplicate) {
			return fail(err, " reason=duplicate-ip")
		}
		return fail(err, "")
	}
	if err := WriteNetinfoRecord(c, tunIP, tun6, r.Prefix, prefix6, effectiveMTU); err != nil {
		// The record never reached the client, so the claim it was written for
		// is given back before the close: no pumps ever ran — Release, not
		// Detach.
		ss.Release()
		return fail(fmt.Errorf("netinfo record: %w", err), "")
	}

	// The ESP data plane's rekey lane intercepts the sealed control stream:
	// the kernel carries all packets, so every frame on the userspace stream
	// is a keying record, and the adapter dispatches them to the watcher's
	// record channel (owner's ruling of 2026-12-13). The userspace plane is
	// byte-identical: endRW wraps the Conn directly, no adapter, no watcher.
	var recReader *espRecordReader
	var rw io.ReadWriter = c
	if r.ESPMode {
		recReader = newESPRecordReader(c, func(format string, args ...any) { r.Logf(format, args...) })
		rw = recReader
	}

	ew := newEndRW(rw)
	stream := packet.NewStream(ew)
	stream.SetMTU(effectiveMTU)
	return ss, stream, ew, recReader, nil
}

// runSession runs the per-connection stdio logic of a daemon session:
// handshake, forward stdio in both directions, then close. The binder is the
// rekey binder composed from the authenticated session identity, set right
// after the handshake and before any user traffic. sctx is the context that
// bounds the session: a plain session runs on the daemon context, while a
// policy-monitored session gets a session-scoped cancel so an eviction can end
// the session promptly.
func (r *DaemonRunner) runSession(c *tunnel.Conn, binder []byte, sctx context.Context, id string) error {
	// Same auth-window bound on the post-auth
	// handshake as openPacketSession applies on the packet plane.
	r.armAuthWindowHandshake(c)
	c.SetReadTimeout(r.ReadTimeout)
	c.SetWriteTimeout(r.WriteTimeout)

	if err := c.Handshake(); err != nil {
		r.restoreHandshakeTimeout(c)
		return fmt.Errorf("handshake: %w", err)
	}
	r.restoreHandshakeTimeout(c)
	// Stdio registers BEFORE this handshake, so an eviction landing
	// while the handler is parked here must use the raw CloseTransport (which
	// wakes the parked read), not the authenticated-EOF Close that would queue
	// behind it on writeMu. The completion marker switches the evictor's choice
	// the instant the handshake succeeds.
	r.trackHandshake(id)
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
	// once stdin is drained so the peer's reader sees EOF promptly. The bytes
	// come from the daemon-owned stdin hub: the forwarder reads a
	// cancellable subscriber, not the shared descriptor, so this session neither
	// parks forever on a blocking stdin read (retaining its slot past a terminal
	// peer end and blocking completion) nor steals the next session's bytes. A
	// hand-built runner with no hub falls back to the raw shared stdin, behaving
	// exactly as before.
	var forwardErr error
	forwardDone := make(chan struct{})
	var sub *stdinHubSub
	var unsub func()
	var src io.Reader = r.Stdin
	if r.hub != nil {
		sub, unsub = r.hub.subscribe(sctx)
		src = sub
	}
	go func() {
		defer close(forwardDone)
		if unsub != nil {
			defer unsub()
		}
		_, ferr := tunnel.ForwardChunked(c, src, r.Mtu)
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
	_, cerr := io.Copy(r.Stdout, c)
	copyErr := WrapStdoutCopyErr(cerr)
	// After a TERMINAL peer failure the session must not keep waiting
	// on local input — release the forwarder parked on the shared stdin so the
	// slot retires now instead of whenever stdin next moves. A clean EOF is NOT
	// terminal: the documented (and pinned) shape is that a half-closed peer
	// leaves the session living while its local input lives, so the forwarder
	// stays attached and only the session's own teardown (its ctx, the drain's
	// force-cancel, or an eviction) releases it.
	if copyErr != nil {
		sub.markEOF()
	}
	// The daemon names the end in its own close line (state, err=, and the
	// truncated field), so the session reports no client identity or lifecycle
	// reason here: it only needs the classifier's verdict, which keeps a plain
	// drain-time force close a clean (nil) end and makes a truncation truthful
	// even when it races the shutdown cancel.
	return Completion(sctx, forwardDone, &forwardErr, copyErr, "", nil, r.Log)
}

// tunnelDefaultHandshakeTimeout mirrors tunnel's unexported
// defaultHandshakeTimeout — the socket bound Handshake installs when nothing
// else has been armed. The daemon restores it after the post-auth handshake so
// the Conn keeps the library default.
const tunnelDefaultHandshakeTimeout = 10 * time.Second

// armAuthWindowHandshake bounds the next tunnel handshake with the daemon's
// authTimeout window. Handshake gates its socket on this knob —
// the per-frame readTimeout does not reach it — so this is the seam that turns
// "post-auth handshake bounded by the auth window" into a socket deadline.
// An authTimeout of 0 leaves the tunnel default in place.
func (r *DaemonRunner) armAuthWindowHandshake(c *tunnel.Conn) {
	if r.AuthTimeout > 0 {
		c.SetHandshakeTimeout(r.AuthTimeout)
	}
}

// restoreHandshakeTimeout puts the tunnel default back after the post-auth
// handshake, on success and on failure alike.
func (r *DaemonRunner) restoreHandshakeTimeout(c *tunnel.Conn) {
	c.SetHandshakeTimeout(tunnelDefaultHandshakeTimeout)
}

// appendSessionEvidence appends one provenance record to the evidence file.
// The append mode keeps records from prior sessions, and the mutex serializes
// concurrent writes so records never interleave. The record carries no seed.
func (r *DaemonRunner) appendSessionEvidence(rec seedlayer.Record) error {
	if r.EvidenceFile == "" {
		return nil
	}
	r.evidenceMu.Lock()
	defer r.evidenceMu.Unlock()

	// Same no-follow + regular-file guard as the seed-source evidence
	// write — a per-session append through a planted symlink used to let a
	// directory writer aim a root daemon's appends at any file on the box.
	f, err := OpenEvidenceFile(r.EvidenceFile, true)
	if err != nil {
		return err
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

// The eviction surface (evictable-session registry, the reload
// diff, and forceCloseSession) lives in evict.go — a deliberate
// layout move.
