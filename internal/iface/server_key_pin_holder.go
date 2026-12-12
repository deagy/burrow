package iface

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/auth"
)

// server_key_pin_holder.go holds the client-side server-pin generation holder
// (AI4): one audited pin generation — the element file, the multi-entry pin
// file, or the inline fingerprint list — swapped as ONE unit under a
// sync.RWMutex, reloaded on SIGUSR1 without touching any live session.
//
// The live-session rationale is the one the wire contract states: a loaded
// generation authorizes the NEXT handshake, so swapping the holder while a
// session is live changes nothing about that session's already-verified
// identity; the rekey gate never re-checks pin expiry (PRDs/pq-wire-contract-
// 2026-12-09.md §5, §7). Reload governance mirrors the daemon-side holder:
// the audit runs BEFORE the bytes are trusted on every load, including
// reloads, and a refusal keeps the previous generation.

// ServerKeyPinKind says which pin intake produced a generation.
type ServerKeyPinKind int

const (
	// PinKindNone is the empty generation (no pins configured).
	PinKindNone ServerKeyPinKind = iota
	// PinKindElement is the [Server].ServerKey element file (legacy form).
	PinKindElement
	// PinKindBundle is the v2 pin file of fingerprint+bundle entries.
	PinKindBundle
	// PinKindFingerprint is the inline trusted-fingerprint list.
	PinKindFingerprint
)

func (k ServerKeyPinKind) String() string {
	switch k {
	case PinKindNone:
		return "none"
	case PinKindElement:
		return "element"
	case PinKindBundle:
		return "bundle"
	case PinKindFingerprint:
		return "fingerprint"
	default:
		return fmt.Sprintf("pin-kind(%d)", int(k))
	}
}

// ServerKeyPinGeneration is one audited pin generation: the bytes a session
// handshake verifies against, with the fingerprints the handshake reports.
// Published generations are immutable; Snapshot hands out copies.
type ServerKeyPinGeneration struct {
	Kind         ServerKeyPinKind
	Element      []byte   // PinKindElement: the 32-byte public key element
	Bundles      [][]byte // PinKindBundle: admitted pin-file bundles
	Fingerprints []string // PinKindFingerprint: inline fingerprint list
	// Entries carries the pin-file entries (expiry included) behind Bundles.
	// Expiry is judged once at load; the entries ride along as data so a
	// session's captured generation can name what it admitted — nothing in
	// the session or rekey path re-judges them.
	Entries []auth.PinEntry // PinKindBundle: the parsed entries behind Bundles
	Path    string          // pin file or element path ("" for inline lists)
	SHA     string          // sha256 of the audited bytes that formed this generation
}

// fingerprints renders the generation's reported fingerprints as one comma-
// joined string ("none" when the generation carries none).
func (g ServerKeyPinGeneration) fingerprints() string {
	switch g.Kind {
	case PinKindElement:
		return auth.IdentityFingerprint(g.Element)
	case PinKindBundle:
		fps := make([]string, len(g.Bundles))
		for i, b := range g.Bundles {
			fps[i] = auth.IdentityFingerprint(b)
		}
		if len(fps) == 0 {
			return "none"
		}
		return joinComma(fps)
	case PinKindFingerprint:
		if len(g.Fingerprints) == 0 {
			return "none"
		}
		return joinComma(g.Fingerprints)
	default:
		return "none"
	}
}

func joinComma(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ","
		}
		out += p
	}
	return out
}

// clone copies the slices so callers never alias a published generation.
func (g ServerKeyPinGeneration) clone() ServerKeyPinGeneration {
	c := ServerKeyPinGeneration{Kind: g.Kind, Path: g.Path, SHA: g.SHA}
	if g.Element != nil {
		c.Element = make([]byte, len(g.Element))
		copy(c.Element, g.Element)
	}
	if g.Bundles != nil {
		c.Bundles = make([][]byte, len(g.Bundles))
		for i, b := range g.Bundles {
			cp := make([]byte, len(b))
			copy(cp, b)
			c.Bundles[i] = cp
		}
	}
	if g.Entries != nil {
		c.Entries = make([]auth.PinEntry, len(g.Entries))
		for i, e := range g.Entries {
			cp := make([]byte, len(e.Bundle))
			copy(cp, e.Bundle)
			e.Bundle = cp
			c.Entries[i] = e
		}
	}
	if g.Fingerprints != nil {
		c.Fingerprints = make([]string, len(g.Fingerprints))
		copy(c.Fingerprints, g.Fingerprints)
	}
	return c
}

// ServerKeyPinHolder holds the client pin generation and swaps it on reload.
// Readers (Snapshot) take an immutable copy under RLock; the reload path
// audits before trusting bytes and replaces the whole generation as one unit.
type ServerKeyPinHolder struct {
	mu     sync.RWMutex
	gen    ServerKeyPinGeneration
	path   string
	stderr io.Writer // reload log and audit warnings land here
}

// NewServerKeyPinHolderElement builds the holder from an already-audited
// [Server].ServerKey element file. The caller runs the trust-anchor audit
// first (mirroring the intake call sites) so warning rendering stays where it
// was; accepted holds the audited element bytes.
func NewServerKeyPinHolderElement(stderr io.Writer, path string, accepted []byte) (*ServerKeyPinHolder, error) {
	pub, err := LoadServerPublicKeyBytes(path, accepted)
	if err != nil {
		return nil, err
	}
	gen := ServerKeyPinGeneration{Kind: PinKindElement, Element: pub, Path: path, SHA: sha256Hex(accepted)}
	return &ServerKeyPinHolder{gen: gen, path: path, stderr: stderr}, nil
}

// NewServerKeyPinHolderPinFile builds the holder from an already-audited v2
// pin file. The caller runs the trust-anchor audit first; accepted holds the
// audited pin-file bytes. Entries are parsed and expiry-judged once at load
// (handshake-time judging, per the wire contract): admitted bundles are held
// for the whole run, and a live session's already-admitted generation is never
// re-checked at rekey.
func NewServerKeyPinHolderPinFile(stderr io.Writer, path string, accepted []byte) (*ServerKeyPinHolder, error) {
	entries, err := auth.ParsePinFileBytes(path, accepted)
	if err != nil {
		return nil, err
	}
	bundles, kept, verr := auth.ValidPinBundles(path, entries, time.Now())
	if verr != nil {
		return nil, verr
	}
	gen := ServerKeyPinGeneration{Kind: PinKindBundle, Bundles: bundles, Fingerprints: kept, Entries: entries, Path: path, SHA: sha256Hex(accepted)}
	return &ServerKeyPinHolder{gen: gen, path: path, stderr: stderr}, nil
}

// NewServerKeyPinHolderFingerprints builds the holder from the inline
// trusted-fingerprint list. Inline lists have no file, so Reload is a no-op.
func NewServerKeyPinHolderFingerprints(fingerprints []string) *ServerKeyPinHolder {
	fps := make([]string, len(fingerprints))
	copy(fps, fingerprints)
	gen := ServerKeyPinGeneration{Kind: PinKindFingerprint, Fingerprints: fps}
	return &ServerKeyPinHolder{gen: gen, path: "", stderr: io.Discard}
}

// Snapshot hands out an immutable copy of the current generation.
func (h *ServerKeyPinHolder) Snapshot() ServerKeyPinGeneration {
	if h == nil {
		return ServerKeyPinGeneration{}
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.gen.clone()
}

// Reloadable reports whether the holder has a file source SIGUSR1 can reload.
func (h *ServerKeyPinHolder) Reloadable() bool {
	return h != nil && h.path != ""
}

// Reload re-reads the pin source under governance and swaps the generation as
// one unit. A refusal (audit failure, unreadable file, malformed line, empty
// or all-expired set) keeps the previous generation and logs why. Fingerprint
// and empty kinds have no file, so Reload is a no-op. The live session keeps
// flowing on its already-captured generation; only the NEXT handshake sees the
// swap (PRDs/pq-wire-contract-2026-12-09.md §5).
func (h *ServerKeyPinHolder) Reload() error {
	if h == nil || h.path == "" {
		return nil
	}
	old := h.Snapshot()
	warns, auditedPin, err := conf.TrustAnchorAuditBytes(os.Geteuid() == 0, h.path)
	if err != nil {
		h.logf("burrow: server pin reload failed path=%s: %v\n", h.path, err)
		return err
	}
	pinBytes, ok := auditedPin[h.path]
	if !ok {
		fallback := conf.AuditReadFailure(h.path)
		if fallback == nil {
			fallback = os.ErrNotExist
		}
		h.logf("burrow: server pin reload failed path=%s: %v\n", h.path, fallback)
		return fallback
	}
	conf.RenderAuditWarnings(h.stderr, warns)
	gen, err := h.parse(pinBytes)
	if err != nil {
		h.logf("burrow: server pin reload failed path=%s: %v\n", h.path, err)
		return err
	}
	gen.SHA = sha256Hex(pinBytes)
	h.mu.Lock()
	h.gen = gen
	h.mu.Unlock()
	h.logf("burrow: server pin reloaded path=%s entries=%d sha256=%s old=%s new=%s\n",
		h.path, gen.entryCount(), gen.SHA, old.fingerprints(), gen.fingerprints())
	return nil
}

// parse rebuilds a generation from audited bytes, keeping the holder's kind.
func (h *ServerKeyPinHolder) parse(pinBytes []byte) (ServerKeyPinGeneration, error) {
	switch h.gen.Kind {
	case PinKindElement:
		pub, err := LoadServerPublicKeyBytes(h.path, pinBytes)
		if err != nil {
			return ServerKeyPinGeneration{}, err
		}
		return ServerKeyPinGeneration{Kind: PinKindElement, Element: pub, Path: h.path}, nil
	case PinKindBundle:
		entries, err := auth.ParsePinFileBytes(h.path, pinBytes)
		if err != nil {
			return ServerKeyPinGeneration{}, err
		}
		bundles, kept, verr := auth.ValidPinBundles(h.path, entries, time.Now())
		if verr != nil {
			return ServerKeyPinGeneration{}, verr
		}
		return ServerKeyPinGeneration{Kind: PinKindBundle, Bundles: bundles, Fingerprints: kept, Entries: entries, Path: h.path}, nil
	default:
		return ServerKeyPinGeneration{}, fmt.Errorf("pin file %s: holder kind %s has no reload parse", h.path, h.gen.Kind)
	}
}

func (g ServerKeyPinGeneration) entryCount() int {
	switch g.Kind {
	case PinKindElement:
		return 1
	case PinKindBundle:
		return len(g.Bundles)
	case PinKindFingerprint:
		return len(g.Fingerprints)
	default:
		return 0
	}
}

func (h *ServerKeyPinHolder) logf(format string, args ...any) {
	if h.stderr == nil {
		return
	}
	_, _ = fmt.Fprintf(h.stderr, format, args...)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
