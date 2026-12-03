package iface

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"strconv"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// ClientIdentityLog writes the single per-session server-identity line that
// both v2 client paths emit after the server proof verifies (before the tunnel
// handshake). The form is pinned exactly: verified when a configured pin
// matched, unpinned when no pin was configured. Only the fingerprint appears;
// no raw key or seed material is ever logged.
func ClientIdentityLog(w io.Writer, sess *auth.Session) {
	state := "unpinned"
	if sess.ServerIdentityVerified {
		state = "verified"
	}
	_, _ = fmt.Fprintf(w, "server identity=%s fingerprint=%s\n", state, sess.ServerIdentityFingerprint)
}

// FormatNetinfoLine renders the shared client-side network-info log line for a
// decoded record, used identically by the flag-path dial and the conf-path up
// client:
//
//	netinfo client=<id> ip=<a> prefix=<n|none> mtu=<n> ip6=<a|none> prefix6=<n|none>
//
// The two v4 fields are unchanged; the v6 fields were added later
// and render "none" for a zero assignment / zero prefix, exactly like
// the prefix field already does for absent subnet guidance.
func FormatNetinfoLine(clientID string, rec runner.NetinfoRecord) string {
	prefix := "none"
	if rec.Prefix > 0 {
		prefix = strconv.Itoa(rec.Prefix)
	}
	ip6 := "none"
	if rec.Tun6.IsValid() {
		ip6 = rec.Tun6.String()
	}
	prefix6 := "none"
	if rec.Prefix6 > 0 {
		prefix6 = strconv.Itoa(rec.Prefix6)
	}
	return fmt.Sprintf("netinfo client=%s ip=%s prefix=%s mtu=%d ip6=%s prefix6=%s\n",
		clientID, rec.TunIP.String(), prefix, rec.Mtu, ip6, prefix6)
}

// CloseLogged closes the session Conn and reports a non-nil close error on
// stderr: the client paths have no structured close lines, so a failing
// Close() (half-closed or not) surfaces as one dedicated stderr line only
// when it actually fails.
func CloseLogged(c *tunnel.Conn, stderr io.Writer) {
	if err := c.Close(); err != nil {
		_, _ = fmt.Fprintf(stderr, "burrow: session close: err=%v\n", err)
	}
}

// LoadServerPublicKeyBytes validates exactly the audited pinned bytes and
// returns them, so the pin consumed names the bytes governed.
func LoadServerPublicKeyBytes(path string, pub []byte) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("server public key file %s: expected %d bytes, got %d", path, ed25519.PublicKeySize, len(pub))
	}
	// The pinned server key is the client's trust anchor; the identity
	// element under it accepts any signature, so a pinned degenerate key is
	// refused at load.
	if err := auth.ValidatePublicKey(ed25519.PublicKey(pub)); err != nil {
		return nil, fmt.Errorf("server public key file %s: %w", path, err)
	}
	return pub, nil
}
