package main

// pin_generation.go is the flag-path glue between the --server-key element
// file and the client pin holder (AI4): one audited generation built from the
// audited element bytes, reloaded on SIGUSR1 under the same governance. The
// intake keeps dial's exact construction behavior — the trust-anchor audit
// runs before any byte is trusted, governance warnings render to stderr, and
// a missing or malformed pin fails before the socket opens.

import (
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/iface"
)

// loadServerPinGeneration audits the element file and builds the holder from
// the audited bytes. Warnings render exactly where the flag path rendered
// them before; the holder's Reload re-audits before trusting bytes on every
// reload.
func loadServerPinGeneration(stderr io.Writer, serverKeyFile string) (*iface.ServerKeyPinHolder, error) {
	warns, auditedPin, refusal := conf.TrustAnchorAuditBytes(os.Geteuid() == 0, serverKeyFile)
	if refusal != nil {
		return nil, refusal
	}
	conf.RenderAuditWarnings(stderr, warns)
	pinBytes, ok := auditedPin[serverKeyFile]
	if !ok {
		return nil, fmt.Errorf("server public key file %s: %w", serverKeyFile, fs.ErrNotExist)
	}
	return iface.NewServerKeyPinHolderElement(stderr, serverKeyFile, pinBytes)
}
