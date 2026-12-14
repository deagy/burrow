package iface

// session_establish.go holds the client-session establish sequence the two v2
// client paths share: the flag-path dial (cmd/burrow/dial.go) and the conf-path
// up client (upclient.go) both dial the raw socket, run the auth exchange,
// write the one server-identity line, build the tunnel Conn, write the dial
// line, run the tunnel handshake, and install the rekey binder — in this order,
// with byte-identical operator-visible lines. Extracting the sequence once
// means a session-lifecycle fix (auth logging, handshake teardown, binder
// wiring) lands once instead of twice. It lives here rather than in
// internal/runner because runner is imported by this package (the identity and
// close-logging helpers live here too), and cmd/burrow already imports iface —
// the seam adds no new import anywhere.
//
// What stays per-path on purpose: the dial mechanism itself (the conf path
// dials through the gap guard's last-known-good rewrite and takes the conf's
// dial-timeout default; the flag path honours --net), the auth-cancel binding
// (flag path only), the cross-session fingerprint pin (flag path only — see
// EstablishSpec.SeenFingerprint), the --mtu budget validation (flag path only,
// via ValidateConn), the handshake-signal notice (flag path only), and every
// stage after establish (record handling, netconf, pumps, close
// classification).

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// EstablishSpec configures one client-session establish sequence.
type EstablishSpec struct {
	// Ctx is the session's process context (cancelled only by SIGINT/SIGTERM).
	Ctx context.Context
	// Dial opens the raw control socket. Pool attempts bound themselves (the
	// session itself keeps Ctx, so a dial timeout cannot tear down the tunnel
	// mid-stream); the returned conn is owned by the establish sequence from
	// here on and is closed on every failure path.
	Dial func(ctx context.Context) (net.Conn, error)
	// InterruptAuth binds Ctx cancellation to the raw socket for the FULL auth
	// exchange (the flag path's behavior; before it existed, a stalled or
	// silent server left ClientEstablish in its synchronous reads bounded only
	// by AuthTimeout, which 0 disables, and SIGINT could not end the process
	// until the exchange timed out on its own). The watcher is retired the
	// moment the exchange ends, so the session's own deadline management is
	// never overwritten by a late cancellation. The conf path does not set it.
	InterruptAuth bool
	ClientID      string
	IdentitySeed  []byte
	// ServerPublicKey is the legacy 32-byte Ed25519 element pin (nil when no
	// pin source is set: the flag path's --insecure-unpinned opt-out, or a
	// conf path running [Server] InsecureUnpinned). The element pin keeps
	// the server identity presentation on the wire; the client checks its
	// Ed25519 half against it.
	ServerPublicKey []byte
	// ServerBundlePins are full 2,624-byte server identity bundles from a v2
	// pin file ([Server] Pin), live entries only. Exactly one bundle asks
	// the server to omit the presentation and binds verification to that
	// bundle; several bundles keep the presentation on and match against any
	// entry. Nil when no bundle pin is held.
	ServerBundlePins [][]byte
	// TrustedFingerprintPins are 96-lowercase-hex SHA-384 fingerprints of
	// server identity bundles ([Server] TrustedFingerprints). The client
	// holds no bundle bytes, so the presentation must arrive and its
	// fingerprint must equal one of these. Nil when not set.
	TrustedFingerprintPins []string
	AuthTimeout            time.Duration
	// Mode is the auth plane: "packet" or "" for stdio.
	Mode   string
	Policy string
	// Net and Addr fill the non-pool dial line; Pool fills the pool dial line.
	// The dial line prints the configured endpoint, not the dial address the
	// conf path actually used (the gap guard's rewrite is not an operator-
	// visible dial-line change).
	Net          string
	Addr         string
	Pool         []string
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	// ValidateConn runs against the fresh Conn after the timeouts are set and
	// before the dial line prints and the handshake starts, so a refusal never
	// prints a dial line and never completes a handshake. A failure ends the
	// session as a local (terminal) stage. The flag path uses it for the
	// --mtu budget; nil means nothing to validate.
	ValidateConn func(c *tunnel.Conn) error
	// SeedCapture, when non-nil, receives a copy of the authenticated session's
	// fresh per-session seed BEFORE auth.Zeroize consumes it (owner's ruling of
	// 2026-12-13): the seed dies with the Zeroize call, so a caller that needs
	// it after establishment — the ESP epoch seed of the packet-plane clients —
	// must take its copy at this seam. Both packet-plane clients set it: the
	// flag-path dial and the conf up path. Sessions on any other plane leave it
	// unset and their behavior is unchanged.
	SeedCapture func(seed []byte)
	// SeenFingerprint is the flag path's cross-session pin: the identity the
	// FIRST session verifies is the pin for every later attempt of the process,
	// and an attempt presenting a different server ends the client instead of
	// tunnelling onto a different machine. It is the trust-on-first-use rule
	// for --insecure-unpinned, where the process otherwise has nothing tying
	// attempt N+1 to attempt 1.
	//
	// The conf path passes nil, and the asymmetry is INTENTIONAL (owner
	// ruling): every conf-path attempt already pins and verifies through the
	// required [Server].ServerKey, so a changed identity fails auth outright
	// there and no in-process pin is needed. Do not "symmetrise" this by
	// passing a non-nil pointer from the up path.
	SeenFingerprint *string
	// SignalHandshakeLine, when non-empty, is the prefix of the stderr line
	// naming the last session error when a signal races the tunnel handshake
	// (the flag path's "dial: stopped by signal; last session error: "). The
	// end is a clean local close either way; the conf path prints nothing.
	SignalHandshakeLine string
	Stderr              io.Writer
	// Suite is the key-agreement suite this dial asks for: 0 takes the auth
	// default (ML-KEM-1024), 0x02 asks for the hybrid suite. A server that
	// will not run the asked suite refuses the session, so the suite the
	// session actually agreed on (sess.Suite) is what pins the tunnel's
	// rekey derivation below — never this field.
	Suite byte
	// QKDKeyID and QKDKey are the client's QKD source pair, loaded from its
	// configured file before the dial: the ID names the key at the server's
	// key management entity and the material is mixed into the session seed
	// LAST (contract §5). Both are set exactly together when the dial asks for
	// a QKD-sourced session; nil/empty is the plain posture. The caller has
	// already resolved the conf's fail-closed/degrade answer at this point —
	// this seam carries the loaded pair, nothing else.
	QKDKeyID string
	QKDKey   []byte
}

// EstablishClientSession runs the shared establish sequence and records the
// session's end into out (stage plus error) when it fails. ok=false means the
// caller returns its outcome immediately: out.Err names the failure, or out.Err
// is nil for the signal-stopped handshake (a clean local close). ok=true hands
// back the established Conn plus its cancellation watcher and the identity the
// server echoed; the caller owns closing the Conn and calling stopCancel.
// Every log line, error string, and close ordering is what the two call sites
// produced inline before this seam existed.
func EstablishClientSession(spec EstablishSpec, out *runner.SessionOutcome) (c *tunnel.Conn, stopCancel func(), clientID string, ok bool) {
	out.Stage = runner.StageDial
	nc, err := spec.Dial(spec.Ctx)
	if err != nil {
		out.Err = err
		return nil, nil, "", false
	}

	out.Stage = runner.StageAuth
	var stopAuthCancel func()
	if spec.InterruptAuth {
		stopAuthCancel = runner.InterruptOnContext(spec.Ctx, nc)
	}
	sess, err := auth.ClientEstablish(spec.Ctx, nc, auth.ClientConfig{
		ClientID:               spec.ClientID,
		PrivateKeySeed:         spec.IdentitySeed,
		Timeout:                spec.AuthTimeout,
		Mode:                   spec.Mode,
		ServerPublicKey:        spec.ServerPublicKey,
		ServerBundlePins:       spec.ServerBundlePins,
		TrustedFingerprintPins: spec.TrustedFingerprintPins,
		Suite:                  spec.Suite,
		// The QKD demand rides exactly when the caller loaded a source pair;
		// an empty pair is the plain posture (no demand bit, no material).
		QKD:      spec.QKDKeyID != "",
		QKDKeyID: spec.QKDKeyID,
		QKDKey:   spec.QKDKey,
	})
	if stopAuthCancel != nil {
		stopAuthCancel()
	}
	if err != nil {
		_ = nc.Close()
		out.Err = fmt.Errorf("auth: %w", err)
		return nil, nil, "", false
	}
	// One session line, exactly, on every v2 client path: the proof was
	// verified before the tunnel handshake. The fingerprint is identity; no raw
	// key or seed is ever logged.
	ClientIdentityLog(spec.Stderr, sess)

	// The session's identity is now this process's pin as well (flag path
	// only). A later attempt that presents a different server is refused here,
	// before the tunnel handshake, as a local (terminal) end: the operator's
	// config did not change between attempts, so a new identity means the
	// endpoint is not the machine the first session talked to, and reconnecting
	// onto it would send the client's whole traffic to a stranger.
	if spec.SeenFingerprint != nil {
		if *spec.SeenFingerprint != "" && sess.ServerIdentityFingerprint != *spec.SeenFingerprint {
			first := *spec.SeenFingerprint
			_ = nc.Close()
			out.Stage = runner.StageLocal
			out.Err = fmt.Errorf("burrow: server identity changed between sessions: first session saw %s, this attempt presented %s",
				first, sess.ServerIdentityFingerprint)
			return nil, nil, "", false
		}
		*spec.SeenFingerprint = sess.ServerIdentityFingerprint
	}

	out.Stage = runner.StageDial
	c, err = tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), spec.Policy, sess.Seed, true)
	// An authenticated session established over the v4 flights is a v4 session
	// end to end: its tunnel hello carries the v4 byte, which the daemon's
	// tunnel server requires and the one-shot stdio server (v3 hello only)
	// refuses. The data keys are unchanged from v3 (contract §5).
	c.SetHandshakeV4(true)
	if spec.SeedCapture != nil && sess != nil {
		spec.SeedCapture(append([]byte(nil), sess.Seed...))
	}
	auth.Zeroize(sess)
	if err != nil {
		_ = nc.Close()
		out.Err = err
		return nil, nil, "", false
	}
	// Rekey under the suite the session agreed on, not the build default (the
	// label survives Zeroize for exactly this). A label the tunnel will not
	// derive is terminal here: the agreed key schedule is not this build's to
	// improvise, so the transport closes and the error surfaces as a local end,
	// the same shape as the MTU refusal below.
	if serr := runner.ApplySessionRekeySuite(c, sess.Suite); serr != nil {
		CloseLogged(c, spec.Stderr)
		out.Stage = runner.StageLocal
		out.Err = serr
		return nil, nil, "", false
	}
	clientID = sess.ClientID
	c.SetReadTimeout(spec.ReadTimeout)
	c.SetWriteTimeout(spec.WriteTimeout)

	if spec.ValidateConn != nil {
		if verr := spec.ValidateConn(c); verr != nil {
			// The watcher below is not installed yet: the close is the only
			// teardown this early refusal needs, exactly as the inline code
			// deferred only the session close at this point.
			CloseLogged(c, spec.Stderr)
			out.Stage = runner.StageLocal
			out.Err = verr
			return nil, nil, "", false
		}
	}

	// Start the cancellation path before Handshake so a signal can force-close
	// the transport and unblock a stuck handshake. The stop is owned by the
	// caller's session teardown: the watcher must live exactly as long as the
	// session that owns the transport, instead of parking on a process context
	// that a reconnect loop never cancels until the process itself ends.
	stopCancel = runner.CloseTransportOnContext(spec.Ctx, c)

	if len(spec.Pool) > 0 {
		selected := ""
		if ra := c.RemoteAddr(); ra != nil {
			selected = ra.String()
		}
		// The auth label is the session's own Method, which survives Zeroize
		// like the suite label above: "mlkem-1024" for 0x01 (the byte-exact
		// historical line), "mlkem-1024+x25519" for the hybrid suite.
		_, _ = fmt.Fprintf(spec.Stderr, "dialing pool %s [tcp] selected %s policy=%s auth=%s client=%s\n",
			strings.Join(spec.Pool, ","), selected, spec.Policy, sess.Method, spec.ClientID)
	} else {
		_, _ = fmt.Fprintf(spec.Stderr, "dialing %s [%s] policy=%s auth=%s client=%s\n",
			spec.Addr, spec.Net, spec.Policy, sess.Method, spec.ClientID)
	}
	if herr := c.Handshake(); herr != nil {
		// A signal racing a handshake failure is a clean local close: the
		// process must exit 0 and the socket the signal tore down must not
		// surface as a session error. The flag path names the cause on stderr
		// instead, exactly as the engine's signal row prints it, so an
		// operator with the engine off still sees what was in flight.
		if spec.Ctx.Err() != nil {
			if spec.SignalHandshakeLine != "" {
				_, _ = fmt.Fprintf(spec.Stderr, "%s%s\n", spec.SignalHandshakeLine, herr)
			}
			stopCancel()
			CloseLogged(c, spec.Stderr)
			return nil, nil, "", false // out.Err stays nil: clean local close
		}
		stopCancel()
		CloseLogged(c, spec.Stderr)
		out.Err = fmt.Errorf("handshake: %w", herr)
		return nil, nil, "", false
	}
	c.SetSeed(nil)

	// The client composes the same rekey binder as the daemon from the auth
	// session fields, and sets it before any user traffic.
	if berr := c.SetRekeyBinder(runner.ComposeRekeyBinder(sess.ServerKeyFingerprint, sess.ClientID, sess.Mode)); berr != nil {
		stopCancel()
		CloseLogged(c, spec.Stderr)
		out.Stage = runner.StageLocal
		out.Err = fmt.Errorf("rekey binder: %w", berr)
		return nil, nil, "", false
	}
	return c, stopCancel, clientID, true
}
