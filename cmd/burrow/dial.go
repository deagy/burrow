package main

// dial.go is the connecting side of the tunnel, split out of main.go by
// U11 (file move only, same package): the v1 one-shot dial, the v2
// authenticated dial, and the client packet plane. clientIdentityLog and
// formatNetinfoLine live here too because the flag-path dial is their
// primary user and the conf-path `up` client (up.go) calls the same two
// helpers, so both client paths emit byte-identical lines.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/deagy/burrow/auth"
	"github.com/deagy/burrow/packet"
	"github.com/deagy/burrow/tunnel"
)

// clientIdentityLog writes the single per-session server-identity line that
// both v2 client paths emit after the server proof verifies (before the tunnel
// handshake). The form is pinned exactly: verified when a configured pin
// matched, unpinned when no pin was configured. Only the fingerprint appears;
// no raw key or seed material is ever logged.
func clientIdentityLog(w io.Writer, sess *auth.Session) {
	state := "unpinned"
	if sess.ServerIdentityVerified {
		state = "verified"
	}
	_, _ = fmt.Fprintf(w, "server identity=%s fingerprint=%s\n", state, sess.ServerIdentityFingerprint)
}

// formatNetinfoLine renders the shared client-side network-info log line for a
// decoded record, used identically by the flag-path dial and the conf-path up
// client:
//
//	netinfo client=<id> ip=<a> prefix=<n|none> mtu=<n> ip6=<a|none> prefix6=<n|none>
//
// The two v4 fields are unchanged from Phase Q; the v6 fields were added by
// Phase S and render "none" for a zero assignment / zero prefix, exactly like
// the prefix field already does for absent subnet guidance.
func formatNetinfoLine(clientID string, rec netinfoRecord) string {
	prefix := "none"
	if rec.prefix > 0 {
		prefix = strconv.Itoa(rec.prefix)
	}
	ip6 := "none"
	if rec.tun6.IsValid() {
		ip6 = rec.tun6.String()
	}
	prefix6 := "none"
	if rec.prefix6 > 0 {
		prefix6 = strconv.Itoa(rec.prefix6)
	}
	return fmt.Sprintf("netinfo client=%s ip=%s prefix=%s mtu=%d ip6=%s prefix6=%s\n",
		clientID, rec.tunIP.String(), prefix, rec.mtu, ip6, prefix6)
}

// dialAuth runs the v2 connecting side: raw dial, Ed25519/ML-KEM auth exchange,
// then the existing tunnel handshake and stdio forwarding over the derived seed.
func dialAuth(ctx context.Context, addr string, pool []string, dialTimeout time.Duration, policy, netName string, mtu int,
	readTimeout, writeTimeout time.Duration, clientID, identityFile, serverKeyFile string, insecureUnpinned bool, authTimeout time.Duration, tf *tunFlags,
	lf *lifecycleFlags, stdin io.Reader, stdout, stderr io.Writer) error {
	packetMode := tf != nil && tf.name != ""
	// D-W3: an authenticated --tun client lets the server assign its addresses
	// and carries all of its traffic, so an unpinned --tun dial is refused:
	// anyone on the path could pose as the server. --insecure-unpinned restores
	// the pre-D-W3 behavior (one unpinned identity line). The stdio dial path
	// (no --tun) is unchanged and stays unpinned when no pin is given.
	if packetMode && serverKeyFile == "" && !insecureUnpinned {
		return fmt.Errorf("burrow: --tun requires a pinned server identity: pass --server-key PATH, or --insecure-unpinned to dial without a pin")
	}
	identitySeed, err := os.ReadFile(identityFile)
	if err != nil {
		return fmt.Errorf("read identity-file: %w", err)
	}
	if len(identitySeed) != ed25519.SeedSize {
		return fmt.Errorf("burrow: --identity-file must hold exactly %d bytes, got %d", ed25519.SeedSize, len(identitySeed))
	}
	// U9: the client's own identity, derived from this seed, is the key the
	// server verifies against the ring. A degenerate identity (identity
	// element / all-zero) accepts forged signatures, so it is refused here at
	// load, before any session, rather than trusted at verify time.
	if err := auth.ValidatePublicKey(ed25519.NewKeyFromSeed(identitySeed).Public().(ed25519.PublicKey)); err != nil {
		return fmt.Errorf("burrow: --identity-file %s: %w", identityFile, err)
	}
	// The pinned server public key is optional on the flag path. It is loaded
	// before the socket opens so a malformed pin fails like a malformed identity.
	var serverPublicKey []byte
	if serverKeyFile != "" {
		serverPublicKey, err = loadServerPublicKey(serverKeyFile)
		if err != nil {
			return err
		}
	}

	var nc net.Conn
	if len(pool) > 0 {
		// Bound the pool attempt only; the session itself keeps the caller's
		// context, so --dial-timeout cannot tear down the tunnel mid-stream.
		dctx := ctx
		var cancel context.CancelFunc
		if dialTimeout > 0 {
			dctx, cancel = context.WithTimeout(ctx, dialTimeout)
			defer cancel()
		}
		nc, err = tunnel.DialRawPoolContext(dctx, "tcp", pool, dialTimeout)
	} else {
		switch netName {
		case "tcp", "unix":
			nc, err = tunnel.DialRawContext(ctx, netName, addr, dialTimeout)
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", netName)
		}
	}
	if err != nil {
		return err
	}

	sess, err := auth.ClientEstablish(ctx, nc, auth.ClientConfig{
		ClientID:        clientID,
		PrivateKeySeed:  identitySeed,
		Timeout:         authTimeout,
		Mode:            map[bool]string{true: "packet", false: ""}[packetMode],
		ServerPublicKey: serverPublicKey,
	})
	if err != nil {
		_ = nc.Close()
		return fmt.Errorf("auth: %w", err)
	}
	// One session line, exactly, on every v2 client path: the proof was
	// verified before the tunnel handshake. The fingerprint is identity; no raw
	// key or seed is ever logged.
	clientIdentityLog(stderr, sess)

	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), policy, sess.Seed, true)
	auth.Zeroize(sess)
	if err != nil {
		_ = nc.Close()
		return err
	}
	defer closeLogged(c, stderr)
	c.SetReadTimeout(readTimeout)
	c.SetWriteTimeout(writeTimeout)

	maxMTU := tunnel.MaxFrame - c.Overhead()
	if packetMode {
		maxMTU -= 2 // the packet codec's 2-byte length prefix
	}
	if mtu > maxMTU {
		return fmt.Errorf("burrow: --mtu %d exceeds %d for policy %q (MaxFrame %d - overhead %d)",
			mtu, maxMTU, policy, tunnel.MaxFrame, c.Overhead())
	}

	// Start the cancellation path before Handshake so a signal can force-close
	// the transport and unblock a stuck handshake.
	go func() {
		<-ctx.Done()
		_ = c.CloseTransport()
	}()

	if len(pool) > 0 {
		selected := ""
		if ra := c.RemoteAddr(); ra != nil {
			selected = ra.String()
		}
		_, _ = fmt.Fprintf(stderr, "dialing pool %s [tcp] selected %s policy=%s auth=mlkem-1024 client=%s\n",
			strings.Join(pool, ","), selected, policy, clientID)
	} else {
		_, _ = fmt.Fprintf(stderr, "dialing %s [%s] policy=%s auth=mlkem-1024 client=%s\n", addr, netName, policy, clientID)
	}
	if err := c.Handshake(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("handshake: %w", err)
	}
	c.SetSeed(nil)

	// The client composes the same rekey binder as the daemon from the auth
	// session fields, and sets it before any user traffic. The client
	// lifecycle goroutine (pings, timer/ask/frame rekeys, dead timeout) then
	// owns every tunnel control call for this session. A policy-driven death
	// cancels the session context and closes the Conn, releasing a forwarder
	// that is blocked on a still-open local stdin.
	if err := c.SetRekeyBinder(composeRekeyBinder(sess.ServerKeyFingerprint, sess.ClientID, sess.Mode)); err != nil {
		return fmt.Errorf("rekey binder: %w", err)
	}
	// The server writes the network-info record as its first downlink frame.
	// Read it before the lifecycle monitor and the packet forwarder start so
	// the packet stream sees only framed packets. A decode error ends the dial.
	if packetMode {
		rec, err := decodeNetinfo(c)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprint(stderr, formatNetinfoLine(clientID, rec))
	}
	sctx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	lc := &clientLifecycle{}
	if lf != nil {
		lc = startClientLifecycle(sctx, cancelSession, c, lf, sess.ClientID, stderr)
	}
	defer lc.Stop()

	if packetMode {
		return runPacketClient(sctx, c, mtu, tf, stderr, sess.ClientID, lc)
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

	_, copyErr := io.Copy(stdout, c)
	// Phase V (D-V3): the lifecycle's own end reason and the client identity ride
	// into the end classification, so a stdio session that died of truncation or
	// a liveness/rekey failure exits non-zero even when a signal cancels it too.
	return completion(sctx, forwardDone, &forwardErr, copyErr, sess.ClientID, lc.Reason(), stderr)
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
	defer closeLogged(c, stderr)
	c.SetReadTimeout(readTimeout)
	c.SetWriteTimeout(writeTimeout)

	// Start the cancellation path before Handshake so a signal can force-close
	// the transport and unblock a stuck handshake.
	go func() {
		<-ctx.Done()
		_ = c.CloseTransport()
	}()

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
	_, copyErr := io.Copy(stdout, c)
	// Wait for the forwarder to finish flushing every frame before the deferred
	// Close runs: io.Copy returns as soon as we read the peer's EOF, which for
	// an empty peer happens almost immediately, so a plain defer c.Close() can
	// truncate in-flight writes and drop frames. A blocked local stdin must not
	// keep the process alive after cancellation.
	// A legacy stdio session has no client identity and no lifecycle, so it
	// classifies on the transport end alone (Phase V, D-V3).
	return completion(ctx, forwardDone, &forwardErr, copyErr, "", "", stderr)
}

// runPacketClient is the client packet plane: open the TUN, run --up-cmd, move
// packets until the session ends, run --down-cmd, then close both ends. It
// never touches stdin or stdout. The lifecycle carries the U3 end
// classification (lifecycle reason vs truncation vs clean).
func runPacketClient(ctx context.Context, c *tunnel.Conn, mtu int, tf *tunFlags, stderr io.Writer, clientID string, lc *clientLifecycle) error {
	dev, err := openTunDevice(tf.name)
	if err != nil {
		return err
	}
	if tf.upCmd != "" {
		if err := runHook(stderr, "up", tf.upCmd, dev.Name()); err != nil {
			if cerr := dev.Close(); cerr != nil { // U7: log, never drop
				_, _ = fmt.Fprintf(stderr, "burrow: tun close: err=%v\n", cerr)
			}
			return err
		}
	}
	st := packet.NewStream(c)
	st.SetMTU(mtu)
	ferr := packet.ForwardClient(ctx, dev, st)
	if tf.downCmd != "" {
		_ = runHook(stderr, "down", tf.downCmd, dev.Name())
	}
	if cerr := dev.Close(); cerr != nil { // U7: log, never drop (idempotent re-close after ForwardClient)
		_, _ = fmt.Fprintf(stderr, "burrow: tun close: err=%v\n", cerr)
	}
	closeLogged(c, stderr)
	return clientSessionEnd(clientID, lc.Reason(), ctx.Err(), ferr, stderr)
}
