package main

// dial.go is the connecting side of the tunnel, split out of main.go
// (file move only, same package): the v1 one-shot dial, the authenticated
// dial, and the client packet plane. iface.ClientIdentityLog and
// iface.FormatNetinfoLine live here too because the flag-path dial is their
// primary user and the conf-path `up` client (up.go) calls the same two
// helpers, so both client paths emit byte-identical lines.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/runner"
	"io"
	"io/fs"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/plat"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/packet"
	"github.com/deagy/burrow/pkg/tunnel"
)

// dialAuth runs the authenticated connecting side: raw dial, Ed25519/ML-KEM auth exchange,
// then the existing tunnel handshake and stdio forwarding over the derived seed.
//
// reconnect is the bounded-reconnect budget (--reconnect, 0 = off).
// With it on, the session body runs inside the reconnect loop: an end the
// trigger table calls reconnectable tears the session down and re-establishes a
// full fresh one (dial, auth, handshake, record, pumps) within the attempt
// budget. With it off — the default — the loop runs exactly one session and
// returns its error unchanged, byte-identically to every run without the
// feature: the loop is consulted only after that session ends, and a disabled
// engine adds no line and changes no exit.
func dialAuth(ctx context.Context, addr string, pool []string, dialTimeout time.Duration, policy, netName, dataPlane string, mtu int,
	readTimeout, writeTimeout time.Duration, clientID, identityFile, serverKeyFile string, insecureUnpinned bool, suite byte, authTimeout time.Duration, tf *conf.Tun,
	lf *conf.Lifecycle, qkd *conf.QKD, reconnect int, stdin io.Reader, stdout, stderr io.Writer) error {
	packetMode := tf != nil && tf.Name != ""
	// The connecting side's QKD source: the key file carries the ID and the
	// material together (an ID minted here would not exist at the server's
	// key management entity). Fail-closed — the default — refuses the dial
	// locally before any byte leaves; degrade, the explicit opt-out, proceeds
	// plain and records the fact on the session outcome. The source is
	// resolved once for the process: every attempt carries the same pair.
	var qkdKeyID string
	var qkdKey []byte
	qkdDegraded := false
	if qkd != nil {
		switch qkd.Source {
		case conf.QKDSourceOff, "":
			// The plain posture: no demand bit, no material.
		case conf.QKDSourceFile:
			id, key, err := loadQKDClientFile(qkd.File)
			if err != nil {
				if qkd.FailMode == conf.QKDFailDegrade {
					_, _ = fmt.Fprintf(stderr, "burrow: QKD degrade: %v; proceeding without a QKD-sourced session key\n", err)
					qkdDegraded = true
				} else {
					return fmt.Errorf("burrow: QKD fail-closed: %v", err)
				}
			} else {
				qkdKeyID, qkdKey = id, key
			}
		default:
			return fmt.Errorf("burrow: QKD source %q is not a connecting-side source; the dial carries its key from a file", qkd.Source)
		}
	}
	rp := runner.NewReconnectPolicy(reconnect, stderr)
	loop := runner.NewReconnectLoop(ctx, rp, clientID, stderr)
	// An authenticated dial verifies the server's identity but, without a pin,
	// verifies it against nothing: anyone on the path can pose as the server,
	// and on the packet plane that stranger assigns the client's addresses and
	// carries all of its traffic. So every authenticated dial — stdio or
	// --tun — requires a pin. Both ways out are named in the refusal below:
	// --insecure-unpinned for a one-off dial, and the client conf key
	// [Server] InsecureUnpinned for a standing decision. The line is
	// byte-bound to a golden, so changing its text without the golden fails
	// the link test.
	if serverKeyFile == "" && !insecureUnpinned {
		return fmt.Errorf("burrow: an authenticated dial requires a pinned server identity: pass --server-key PATH, or --insecure-unpinned, or set [Server] InsecureUnpinned = true in the client conf")
	}
	// The private-seed audit runs on the identity file with the root axis
	// (the same class up's flag and conf paths audit: 0644/0640 and similar
	// are refused as root), and the loader parses exactly those bytes.
	_, auditedIdentity, refusal := conf.PrivateSeedAuditBytes(os.Geteuid() == 0, identityFile)
	if refusal != nil {
		return refusal
	}
	var err error
	identitySeed, ok := auditedIdentity[identityFile]
	if !ok {
		return fmt.Errorf("read identity-file: %w", fs.ErrNotExist)
	}
	if len(identitySeed) != ed25519.SeedSize {
		return fmt.Errorf("burrow: --identity-file must hold exactly %d bytes, got %d", ed25519.SeedSize, len(identitySeed))
	}
	// The client's own identity, derived from this seed, is the key the
	// server verifies against the ring. A degenerate identity (identity
	// element / all-zero) accepts forged signatures, so it is refused here at
	// load, before any session, rather than trusted at verify time.
	identityProofKey := ed25519.NewKeyFromSeed(identitySeed)
	if err := auth.ValidatePublicKey(identityProofKey.Public().(ed25519.PublicKey)); err != nil {
		runner.ZeroizePrivateKey(identityProofKey)
		return fmt.Errorf("burrow: --identity-file %s: %w", identityFile, err)
	}
	runner.ZeroizePrivateKey(identityProofKey)
	// The pinned server identity is required for an authenticated dial (the
	// gate above unless --insecure-unpinned). It is loaded before the socket
	// opens so a malformed pin fails like a malformed identity — and audited as
	// the trust anchor it is: as root, a pin writable outside root is refused
	// before a single byte of it authenticates anything. The audited bytes form
	// ONE generation held by the holder; SIGUSR1 reloads that generation under
	// the same audit, and each reconnect attempt authorizes against the current
	// generation (the live session keeps its captured one).
	var pinHolder *iface.ServerKeyPinHolder
	if serverKeyFile != "" {
		pinHolder, err = loadServerPinGeneration(stderr, serverKeyFile)
		if err != nil {
			return err
		}
	}

	// Reconnect on, stdio plane: one goroutine owns stdin and hands chunks to
	// each session's forwarder in turn. Reconnect off: nil, and
	// the forwarder reads stdin directly like every run without the feature.
	var relay *runner.StdioRelay
	if !packetMode && rp.Enabled() {
		relay = runner.NewStdioRelay(stdin, stderr, clientID)
		defer relay.Close()
	}

	// The identity the FIRST session verifies is the pin for every later
	// attempt of this process: an attempt that presents a different server
	// identity ends the client instead of tunnelling onto a different machine.
	// With --server-key the proof cannot mismatch without failing auth outright,
	// so this is the trust-on-first-use rule for --insecure-unpinned, where the
	// process otherwise has nothing tying attempt N+1 to attempt 1.
	//
	// A SIGUSR1 reload resets this baseline: the reloaded generation authorizes
	// the NEXT reconnect, and the identity that session verifies becomes the
	// new first-use baseline. The baseline and the reload counter are guarded
	// together so a reload landing mid-session cannot resurrect a stale
	// baseline afterwards.
	var baselineMu sync.Mutex
	var seenFingerprint string
	var reloadSeq atomic.Int64

	// SIGUSR1 is the client reload signal (the systemd unit's ExecReload): it
	// re-reads the pin source under governance and swaps the generation as one
	// unit. A refusal keeps the previous generation and logs why; a successful
	// reload resets the first-use baseline and logs one line naming the path,
	// sha256, and old/new fingerprints. SIGHUP keeps its full-teardown meaning;
	// this handler is installed only on the flag-path dial and changes no other
	// signal's disposition. Off unix the signal does not exist, so the watch
	// reports it and this client says so once rather than waiting for a signal
	// that can never arrive: the generation loaded at start stays in force
	// until a restart.
	if pinHolder.Reloadable() {
		reloadCh := make(chan os.Signal, 1)
		stopReload, watched := plat.WatchIdentityReload(reloadCh)
		defer func() {
			stopReload()
			close(reloadCh)
		}()
		if watched {
			go func() {
				for range reloadCh {
					if err := pinHolder.Reload(); err != nil {
						// The refusal is already logged by the holder; the
						// previous generation stays in force.
						continue
					}
					baselineMu.Lock()
					seenFingerprint = ""
					baselineMu.Unlock()
					reloadSeq.Add(1)
				}
			}()
		} else {
			_, _ = fmt.Fprintln(stderr, "burrow: identity reload signal unavailable on this platform; restart to load a changed pin")
		}
	}

	for {
		// Every attempt authorizes against the CURRENT generation: a SIGUSR1
		// reload swaps what the next handshake verifies against, while the live
		// session keeps its captured generation untouched.
		gen := pinHolder.Snapshot()
		seq := reloadSeq.Load()
		baselineMu.Lock()
		local := seenFingerprint
		baselineMu.Unlock()
		out := dialAuthSession(loop, relay, packetMode, identitySeed, gen.Element, &local,
			ctx, addr, pool, dialTimeout, policy, netName, dataPlane, mtu, readTimeout, writeTimeout,
			clientID, suite, authTimeout, tf, lf, qkdKeyID, qkdKey, qkdDegraded, stdin, stdout, stderr)
		// Publish the session's first-use write-back only when no reload landed
		// during it: a mid-session reload reset the baseline, and the stale
		// write-back must not resurrect it.
		if local != "" && reloadSeq.Load() == seq {
			baselineMu.Lock()
			seenFingerprint = local
			baselineMu.Unlock()
		}
		retErr, retry := loop.AfterSession(out)
		if !retry {
			return retErr
		}
		// The loop already logged the scheduled attempt and waited out its
		// ctx-bounded delay; this iteration runs the full fresh session.
	}
}

// dialAuthSession runs exactly one authenticated session — dial, auth, tunnel
// handshake, network-info record, one plane of pumps — and reports how it ended
// in the terms the reconnect trigger table reads. Every log line and error is
// what the same code produced before the reconnect loop existed: the
// runner.SessionOutcome records the
// stage as the steps run (rather than deriving it from error text), so no
// message here is re-worded and every pre-existing exit and line survives.
func dialAuthSession(loop *runner.ReconnectLoop, relay *runner.StdioRelay, packetMode bool,
	identitySeed, serverPublicKey []byte, seenFingerprint *string, ctx context.Context,
	addr string, pool []string, dialTimeout time.Duration,
	policy, netName, dataPlane string, mtu int, readTimeout, writeTimeout time.Duration,
	clientID string, suite byte, authTimeout time.Duration, tf *conf.Tun, lf *conf.Lifecycle,
	qkdKeyID string, qkdKey []byte, qkdDegraded bool,
	stdin io.Reader, stdout, stderr io.Writer) (out runner.SessionOutcome) {
	// An operator signal outranks every other end observation:
	// this path's process context is cancelled only by SIGINT/SIGTERM.
	defer func() { out.Signal = ctx.Err() != nil }()

	// The degrade fact rides on this session's outcome: the caller resolved
	// the source and chose to proceed plain under the explicit degrade, so
	// the session records that it ran without a QKD-sourced key.
	out.QKDDegraded = qkdDegraded

	// --net is validated before anything dials, exactly as the inline switch
	// refused it: a local refusal, zero bytes on the wire.
	if len(pool) == 0 && netName != "tcp" && netName != "unix" {
		out.Stage = runner.StageLocal
		out.Err = fmt.Errorf("burrow: --net %q (want tcp or unix)", netName)
		return out
	}

	// Dial, auth, identity log, cross-session pin, tunnel handshake, and the
	// rekey binder are the shared establish sequence (iface.EstablishClientSession),
	// consumed here with the flag path's shape: the auth-cancel binding and the
	// cross-session fingerprint pin are flag-path-only (the asymmetry is
	// intentional — the up path pins per-attempt through [Server].ServerKey, so
	// a changed identity fails auth outright there and needs no in-process pin).
	// The epoch seed for the ESP data-plane handoff is captured from the
	// established session before zeroization (owner's ruling of 2026-12-13);
	// only the packet plane consumes it.
	var espSeed []byte
	// The ESP data plane pins the sealed hybrid suite at establishment (the
	// owner's ruling of 2026-12-14): the ESP rekey track derives every
	// chained epoch through the hybrid chain, so this hello declares hybrid
	// regardless of the operator's suite selection. The daemon admits it and
	// the negotiated session records 0x02; a daemon that does not admit
	// hybrid refuses the session by name (fail closed). The userspace plane
	// never reaches this line: its dataPlane value is not conf.DataPlaneESP.
	if dataPlane == conf.DataPlaneESP {
		suite = 0x02 // the sealed hybrid suite byte (conf.SuiteHybrid)
	}
	c, stopCancel, sessClientID, ok := iface.EstablishClientSession(iface.EstablishSpec{
		Ctx: ctx,
		Dial: func(dctx context.Context) (net.Conn, error) {
			if len(pool) > 0 {
				// Bound the pool attempt only; the session itself keeps the caller's
				// context, so --dial-timeout cannot tear down the tunnel mid-stream.
				pctx := dctx
				var cancel context.CancelFunc
				if dialTimeout > 0 {
					pctx, cancel = context.WithTimeout(dctx, dialTimeout)
					defer cancel()
				}
				return tunnel.DialRawPoolContext(pctx, "tcp", pool, dialTimeout)
			}
			return tunnel.DialRawContext(dctx, netName, addr, dialTimeout)
		},
		// Bind cancellation to the raw socket for the FULL auth exchange:
		// a stalled or silent server must not leave auth.ClientEstablish in
		// its synchronous reads bounded only by --auth-timeout (which 0
		// disables), and SIGINT must be able to end the process.
		InterruptAuth:   true,
		ClientID:        clientID,
		IdentitySeed:    identitySeed,
		ServerPublicKey: serverPublicKey,
		// The suite the operator selected for this dial (0 = the build's
		// ml-kem default); the exchange offers it and the session records
		// what both peers agreed on.
		Suite: suite,
		// The QKD source pair the caller loaded: empty is the plain posture,
		// the pair rides the demand bit and the material mixed into the
		// session seed LAST.
		QKDKeyID:     qkdKeyID,
		QKDKey:       qkdKey,
		AuthTimeout:  authTimeout,
		Mode:         map[bool]string{true: "packet", false: ""}[packetMode],
		Policy:       policy,
		Net:          netName,
		Addr:         addr,
		Pool:         pool,
		ReadTimeout:  readTimeout,
		WriteTimeout: writeTimeout,
		// The epoch seed seam: the packet plane captures it for the ESP client
		// handoff before the session zeroizes it; every other mode leaves it
		// unset (owner's ruling of 2026-12-13).
		SeedCapture: func(seed []byte) {
			if packetMode {
				espSeed = seed
			}
		},
		ValidateConn: func(c *tunnel.Conn) error {
			maxMTU := tunnel.MaxFrame - c.Overhead()
			if packetMode {
				maxMTU -= 2 // the packet codec's 2-byte length prefix
			}
			if mtu > maxMTU {
				return fmt.Errorf("burrow: --mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
					mtu, maxMTU, policy, tunnel.MaxFrame, c.Overhead())
			}
			return nil
		},
		// The identity the FIRST session verifies is this process's pin for
		// every later attempt; see dialAuth for why it is TOFU for
		// --insecure-unpinned.
		SeenFingerprint:     seenFingerprint,
		SignalHandshakeLine: "dial: stopped by signal; last session error: ",
		Stderr:              stderr,
	}, &out)
	if !ok {
		return out
	}
	// The session's own close, in the same position the pre-reconnect
	// function-level defer held: after the pumps and the end classification,
	// once per session. The cancellation watcher is deferred after it, so it
	// retires first at session end, exactly as the inline defers ordered them.
	defer iface.CloseLogged(c, stderr)
	defer stopCancel()

	// The client lifecycle goroutine (pings, timer/ask/frame rekeys, dead
	// timeout) now owns every tunnel control call for this session. A
	// policy-driven death cancels the session context and closes the Conn,
	// releasing a forwarder that is blocked on a still-open local stdin.
	// The server writes the network-info record as its first downlink frame.
	// Read it before the lifecycle monitor and the packet forwarder start so
	// the packet stream sees only framed packets. A decode error ends the dial.
	// Reconnect: every session consumes the record its own server just wrote —
	// the addresses of a rebuilt session always come from the NEW record.
	var rec runner.NetinfoRecord
	// stream is what the packet plane reads from and writes to: the Conn
	// itself in every posture — a userspace session streams its frames
	// straight from the Conn, and an esp-mode session has already consumed
	// the inner-address record before the pumps start. innerRec is the
	// daemon's inner-address record when the client's conf declared the ESP
	// plane; espPlane is the installed client kernel plane.
	var stream io.ReadWriter
	var innerRec *runner.InnerAddrRecord
	var espPlane *runner.ESPClientPlane
	if packetMode {
		out.Stage = runner.StageRecord
		var rerr error
		rec, rerr = runner.DecodeNetinfo(c)
		if rerr != nil {
			out.Err = rerr
			return out
		}
		_, _ = fmt.Fprint(stderr, iface.FormatNetinfoLine(clientID, rec))

		// The client's data-plane posture is the one its own conf declares
		// (owner's ruling of 2026-12-13): [Tunnel].DataPlane = esp demands the
		// inner-address record — an ESP-data-plane daemon writes it right after
		// netinfo — and every deviation ends the dial with a named error and
		// zero kernel objects, never a silent userspace fallback. The
		// userspace posture (the default: no conf, or DataPlane = userspace)
		// does not read a record byte at all — the stream is the Conn itself
		// and the dial pays no startup latency from the record deadline.
		stream = c
		if dataPlane == conf.DataPlaneESP {
			// Collision note (esp mode only): the packet codec's 2-byte length
			// prefix carries 0x03 as its high byte for 768..1023-byte frames,
			// so a first byte of 0x03 could also be a data frame's prefix; the
			// record body then fails to decode and the dial ends with the named
			// invalid-record failure rather than misrouting traffic.
			var perr error
			innerRec, perr = runner.RequireInnerAddrRecord(c, readTimeout)
			if perr != nil {
				out.Err = perr
				return out
			}
		}
		if innerRec != nil {
			// The handoff runs BEFORE the session context exists: the keying
			// exchange rides the raw ctx, and the cleanup defer below covers
			// every exit path — cancellation, EOF, errors (owner's ruling of
			// 2026-12-13).
			// The lifetime invariant is checked against this client's conf
			// cadence before any kernel object is installed (owner's ruling
			// of 2026-12-13); a zero cadence means the default cadence.
			cadence := conf.DefaultRekey
			if lf != nil && lf.Rekey > 0 {
				cadence = lf.Rekey
			}
			plane, herr := runner.ESPClientHandoff(ctx, runner.ESPClientHandoffSpec{
				Ctx:           ctx,
				Conn:          c,
				ClientInnerV4: rec.TunIP,
				ClientInnerV6: rec.Tun6,
				ServerInnerV4: innerRec.ServerV4,
				ServerInnerV6: innerRec.ServerV6,
				EpochSeed:     espSeed,
				RekeyCadence:  cadence,
				// The watcher's ask path is the client's own sealed rekey
				// exchange (rekeyMu-serialized; ErrRekeyInProgress is benign).
				AskRekey: func(ctx context.Context) error { return c.Rekey(ctx) },
				Logf: func(format string, args ...any) {
					_, _ = fmt.Fprintf(stderr, format, args...)
				},
			})
			if herr != nil {
				out.Err = herr
				return out
			}
			defer func() { _ = plane.Cleanup() }()
			espPlane = plane
		}
	}
	sctx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	lc := &runner.ClientLifecycle{}
	if lf != nil {
		lc = runner.StartClientLifecycle(sctx, cancelSession, c, lf, sessClientID, stderr)
	}
	defer lc.Stop()

	if packetMode {
		// The session is active the moment its record is consumed and its
		// plane is about to run: that is what the pinned ok line reports.
		loop.Active(rec)
		out.Stage = runner.StageSession
		if espPlane != nil {
			// ESP mode: the kernel data plane carries packets through the
			// client's xfrm objects; the userspace pumps go inert and the
			// sealed control stream is drained for control dispatch only.
			out.Err = runPacketClientESP(sctx, c, tf, stderr, sessClientID, lc, espPlane)
		} else {
			out.Err = runPacketClient(sctx, c, stream, mtu, tf, stderr, sessClientID, lc)
		}
		out.Reason = lc.Reason()
		// A --down-cmd that failed while the session itself ended clean is a
		// local teardown fault, not something a redial can repair: it is
		// terminal and exits 1. When the lifecycle recorded its own reason (a
		// rekey or liveness death), that reason stays the classification and the
		// hook failure only rides inside the error.
		if out.Reason == "" && errors.Is(out.Err, errDownHook) {
			out.Stage = runner.StageLocal
		}
		return out
	}

	// stdin -> burrow: framed in <= mtu-byte chunks when mtu > 0, half-closing
	// once stdin is drained so the peer's reader sees EOF promptly. With the
	// relay (reconnect on) the forwarder reads a pipe the relay feeds and
	// suspends between sessions; without it, stdin directly.
	var forwardErr error
	forwardDone := make(chan struct{})
	upSrc := stdin
	var upPipe *io.PipeWriter
	if relay != nil {
		pr, pw := io.Pipe()
		relay.Attach(pw)
		upPipe = pw
		defer func() { _ = pr.Close() }() // unblocks a forwarder parked on a dead session's pipe
		upSrc = pr
	}
	loop.Active(runner.NetinfoRecord{})
	out.Stage = runner.StageSession
	go func() {
		defer close(forwardDone)
		_, ferr := tunnel.ForwardChunked(c, upSrc, mtu)
		forwardErr = ferr
		if cerr := c.CloseWrite(); cerr != nil {
			if forwardErr == nil {
				forwardErr = cerr
			} else {
				forwardErr = errors.Join(forwardErr, cerr)
			}
		}
	}()

	var copyErr error
	if loop.RP.Enabled() {
		// Reconnect on: the down pump runs on its own goroutine, and when it
		// ends the session ends even while local stdin is still parked — that
		// is what makes a truncated or cleanly-closed session end promptly
		// enough to reconnect. The forwarder is released by detaching
		// the relay's pipe, NOT by cancelling the session: a lifecycle failure
		// records its reason before its own cancel, so leaving the cancel to
		// the lifecycle keeps runner.Completion's decision order — the
		// forwarder that published stays the truer witness, and a reason that
		// exists still outranks the truncation the same teardown caused.
		copyDone := make(chan error, 1)
		go func() {
			_, cerr := io.Copy(stdout, c)
			copyDone <- runner.WrapStdoutCopyErr(cerr)
		}()
		copyErr = <-copyDone
		if upPipe != nil {
			relay.Detach(upPipe) // release a forwarder parked on this session's pipe
		}
	} else {
		_, cerr := io.Copy(stdout, c)
		copyErr = runner.WrapStdoutCopyErr(cerr)
	}

	// The lifecycle's own end reason and the client identity ride
	// into the end classification, so a stdio session that died of truncation or
	// a liveness/rekey failure exits non-zero even when a signal cancels it too.
	// The reason rides as a thunk so runner.Completion reads it after its wait
	// wakes — a lifecycle failure recorded while the peer had already
	// half-closed must still decide the exit, not just the log line.
	out.Err = runner.Completion(sctx, forwardDone, &forwardErr, copyErr, sessClientID, lc.Reason, stderr)
	out.Reason = lc.Reason()
	return out
}

func dial(ctx context.Context, addr string, pool []string, dialTimeout time.Duration, policy, net string, mtu int, readTimeout, writeTimeout time.Duration, seed []byte, stdin io.Reader, stdout, stderr io.Writer) error {
	var (
		c   *tunnel.Conn
		err error
	)
	if len(pool) > 0 {
		// Bound the pool attempt only; the session itself keeps the caller's
		// context, so --dial-timeout cannot tear down the tunnel mid-stream.
		dctx := ctx
		var cancel context.CancelFunc
		if dialTimeout > 0 {
			dctx, cancel = context.WithTimeout(ctx, dialTimeout)
			defer cancel()
		}
		c, err = tunnel.DialPoolContext(dctx, "tcp", pool, policy, seed)
	} else {
		switch net {
		case "tcp", "unix":
			c, err = tunnel.DialContext(ctx, net, addr, policy, seed)
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", net)
		}
	}
	if err != nil {
		return err
	}
	defer iface.CloseLogged(c, stderr)
	c.SetReadTimeout(readTimeout)
	c.SetWriteTimeout(writeTimeout)

	// Start the cancellation path before Handshake so a signal can force-close
	// the transport and unblock a stuck handshake. stop is deferred alongside
	// the session's own teardown: the watcher then lives exactly as long as the
	// session that owns the transport, instead of parking on a process context
	// that a reconnect loop never cancels until the process itself ends.
	stopCancel := runner.CloseTransportOnContext(ctx, c)
	defer stopCancel()

	if len(pool) > 0 {
		selected := ""
		if ra := c.RemoteAddr(); ra != nil {
			selected = ra.String()
		}
		_, _ = fmt.Fprintf(stderr, "dialing pool %s [tcp] selected %s policy=%s\n",
			strings.Join(pool, ","), selected, policy)
	} else {
		_, _ = fmt.Fprintf(stderr, "dialing %s [%s] policy=%s\n", addr, net, policy)
	}
	if err := c.Handshake(); err != nil {
		if ctx.Err() != nil {
			// A signal racing a handshake failure is a clean local close —
			// but the cause must not vanish: name it on stderr and still
			// exit 0, exactly as the engine path's signal row does.
			_, _ = fmt.Fprintf(stderr, "dial: stopped by signal; last session error: %s\n", err)
			return nil
		}
		return fmt.Errorf("handshake: %w", err)
	}

	// stdin -> burrow: framed in <= mtu-byte chunks when mtu > 0, half-closing
	// once stdin is drained so the peer's reader sees EOF promptly.
	var forwardErr error
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		_, ferr := tunnel.ForwardChunked(c, stdin, mtu)
		forwardErr = ferr
		if cerr := c.CloseWrite(); cerr != nil {
			if forwardErr == nil {
				forwardErr = cerr
			} else {
				forwardErr = errors.Join(forwardErr, cerr)
			}
		}
	}()

	// On signal/ctx cancellation, force-close the transport so io.Copy returns
	// promptly. The cancellation goroutine is already running and may have
	// closed the transport before this point.
	_, cerr := io.Copy(stdout, c)
	copyErr := runner.WrapStdoutCopyErr(cerr)
	// Wait for the forwarder to finish flushing every frame before the deferred
	// Close runs: io.Copy returns as soon as we read the peer's EOF, which for
	// an empty peer happens almost immediately, so a plain defer c.Close() can
	// truncate in-flight writes and drop frames. A blocked local stdin must not
	// keep the process alive after cancellation.
	// A legacy stdio session has no client identity and no lifecycle, so it
	// classifies on the transport end alone.
	return runner.Completion(ctx, forwardDone, &forwardErr, copyErr, "", nil, stderr)
}

// errDownHook marks a session whose own end was clean but whose --down-cmd
// failed. The fault is local teardown, not a transport event, so the reconnect
// trigger table must read it as a terminal local end (exit 1) rather than
// classifying a clean close with a broken cleanup as a server refusal or a
// truncation and burning a budget attempt on it.
var errDownHook = errors.New("down hook")

// runPacketClient is the client packet plane: open the TUN, run --up-cmd, move
// packets until the session ends, run --down-cmd, then close both ends. It
// never touches stdin or stdout. The lifecycle carries the end
// classification (lifecycle reason vs truncation vs clean). stream is the
// packet plane's read/write end: the Conn itself, or a pushback wrapper
// holding one peeked byte so the userspace stream is byte-identical.
func runPacketClient(ctx context.Context, c *tunnel.Conn, stream io.ReadWriter, mtu int, tf *conf.Tun, stderr io.Writer, clientID string, lc *runner.ClientLifecycle) error {
	dev, err := runner.OpenTunDevice(tf.Name)
	if err != nil {
		return err
	}
	if tf.UpCmd != "" {
		if err := runner.RunHook(stderr, "up", tf.UpCmd, dev.Name()); err != nil {
			if cerr := dev.Close(); cerr != nil { // log, never drop (idempotent re-close after ForwardClient)
				_, _ = fmt.Fprintf(stderr, "burrow: tun close: err=%v\n", cerr)
			}
			return err
		}
	}
	st := packet.NewStream(stream)
	st.SetMTU(mtu)
	// The forwarder's close stops packet I/O but keeps the link
	// (runner.IoStopCloser), so --down-cmd runs while the interface still exists and
	// the device close below is the destroy.
	ferr := packet.ForwardClient(ctx, runner.IoStopCloser{TunDevice: dev}, st)
	// A failing down hook is a teardown that did not finish: the state the
	// operator's script owns was never cleaned. Its pinned line keeps its
	// bytes and the failure joins the session's end, so it reaches the exit
	// instead of vanishing into a `_ =`.
	var hookErr error
	if tf.DownCmd != "" {
		if err := runner.RunHook(stderr, "down", tf.DownCmd, dev.Name()); err != nil {
			hookErr = fmt.Errorf("burrow: %w: %w", errDownHook, err)
		}
	}
	if cerr := dev.Close(); cerr != nil { // log, never drop (idempotent re-close after ForwardClient)
		_, _ = fmt.Fprintf(stderr, "burrow: tun close: err=%v\n", cerr)
	}
	iface.CloseLogged(c, stderr)
	end := runner.ClientSessionEnd(clientID, lc.Reason(), ctx.Err(), ferr, stderr)
	if hookErr != nil {
		return errors.Join(end, hookErr)
	}
	return end
}

// runPacketClientESP is the client packet plane under the ESP data plane: the
// kernel carries packets through the client's xfrm objects, so no packet bytes
// are pumped through the conn and the TUN stays configured as today. The
// sealed control stream is still drained — tunnel.Conn dispatches control
// frames only inside Read, so the lifecycle's pings get their pongs and rekey
// replies dispatch, and liveness rides LastActivity — and the drain's end is
// the session's end. The peer's future keying records ride the same sealed
// stream: each DATA frame is decoded as one ESP key record and dispatched to
// the plane's rekey watcher (owner's ruling of 2026-12-13); anything else is
// discarded defensively. Everything else mirrors runPacketClient's tail exactly.
func runPacketClientESP(ctx context.Context, c *tunnel.Conn, tf *conf.Tun, stderr io.Writer, clientID string, lc *runner.ClientLifecycle, espPlane *runner.ESPClientPlane) error {
	dev, err := runner.OpenTunDevice(tf.Name)
	if err != nil {
		return err
	}
	if tf.UpCmd != "" {
		if err := runner.RunHook(stderr, "up", tf.UpCmd, dev.Name()); err != nil {
			if cerr := dev.Close(); cerr != nil { // log, never drop
				_, _ = fmt.Fprintf(stderr, "burrow: tun close: err=%v\n", cerr)
			}
			return err
		}
	}
	var drainErr error
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		buf := make([]byte, 2048)
		for {
			n, rerr := c.Read(buf)
			if rerr != nil {
				drainErr = rerr
				return
			}
			// The ESP rekey lane: the daemon's keying records ride the sealed
			// stream as DATA frames; decode each frame and dispatch valid
			// records to the plane's watcher. A frame that is not a record is
			// discarded defensively (the kernel carries data, so no lawful
			// packet frame can arrive here).
			if rec, derr := tunnel.DecodeESPKeyRecord(buf[:n]); derr == nil {
				runner.DispatchESPKeyRecord(espPlane.Recs(), rec)
			}
		}
	}()
	var ferr error
	select {
	case <-drainDone:
		// The close happens-after the drain's write, so reading drainErr here
		// is race-free: the drain's end is the session's transport end.
		ferr = drainErr
	case <-espPlane.SaExpired():
		// The kernel ESP state expired and reprogramming could not rescue it:
		// the session ends by the named sa-expired class, recorded on the
		// lifecycle so the reconnect engine charges and retries it. The
		// drain ends when CloseLogged below closes the conn; the reason wins
		// the classification in ClientSessionEnd.
		_, _ = fmt.Fprintf(stderr, "burrow: ESP session ended by sa-expired: kernel SA state expired and reprogramming could not rescue it\n")
		lc.RecordEnd("sa-expired")
	case <-espPlane.EspPathDead():
		// The in-band echo probe declared the ESP data path dead (three
		// consecutive misses): the session ends by the named esp-path-dead
		// class, recorded on the lifecycle so the reconnect engine charges and
		// retries it. The drain ends when CloseLogged below closes the conn;
		// the reason wins the classification in ClientSessionEnd.
		_, _ = fmt.Fprintf(stderr, "burrow: ESP session ended by esp-path-dead: the ESP data path stopped answering the inner-address echo probe\n")
		lc.RecordEnd("esp-path-dead")
	case <-ctx.Done():
		// Cancellation ends the session clean, mirroring ForwardClient's
		// post-cancel end; the lifecycle reason carries the classification.
		// The drain goroutine outlives this function only until CloseLogged
		// below closes the conn, which wakes its blocked read.
	}
	var hookErr error
	if tf.DownCmd != "" {
		if err := runner.RunHook(stderr, "down", tf.DownCmd, dev.Name()); err != nil {
			hookErr = fmt.Errorf("burrow: %w: %w", errDownHook, err)
		}
	}
	if cerr := dev.Close(); cerr != nil { // log, never drop
		_, _ = fmt.Fprintf(stderr, "burrow: tun close: err=%v\n", cerr)
	}
	iface.CloseLogged(c, stderr)
	end := runner.ClientSessionEnd(clientID, lc.Reason(), ctx.Err(), ferr, stderr)
	if hookErr != nil {
		return errors.Join(end, hookErr)
	}
	return end
}
