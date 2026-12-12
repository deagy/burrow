package runner

// identity_holder.go is the daemon's OWN signing-identity lifecycle: the
// generation holder behind the server identity key and the reload entry the
// SIGHUP path drives next to the key-ring reload.
//
// It copies the discipline of keyring_holder.go exactly: the seed material
// and everything that identifies it (the path it was accepted from, the
// sha256 hex of the accepted bytes, the public fingerprint) are ONE
// generation swapped under a sync.RWMutex. Readers take a Snapshot and keep
// it; a published generation is never mutated. A generation is therefore
// never torn: no exchange can observe the seed of generation A with the
// fingerprint of generation B, which is what lets a hot swap land with zero
// wire change and zero dropped session.
//
// A swap cannot disturb a LIVE session, because the signing key participates
// only in the authentication handshake (auth.ServerEstablish's
// ServerPrivateKeySeed, read once per session from one Snapshot). Rekey
// flights carry no identity signature: every rekey proof is keyed by the
// per-epoch seed derived inside the flight mixed with the session binder —
// pkg/tunnel/rekey.go handleRekeyInit's proof derivation (line 1252) and
// deriveRekeySeed (line 1665), proofs via rekeyProof (line 1769) — never by
// the daemon's long-lived signing key. So a rotated signing key neither
// re-authenticates nor re-keys a running session, adds no wire bytes, and
// forces no re-handshake (PRDs/pq-wire-contract-2026-12-09.md §5).

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"sync"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/auth"
)

// ServerIdentityHolder is the daemon's current signing generation: the seed,
// the path it was loaded from, the sha256 hex of the exact accepted bytes,
// and the public fingerprint, read and swapped as one unit.
type ServerIdentityHolder struct {
	mu          sync.RWMutex
	seed        []byte
	path        string
	sha         string
	fingerprint string
}

// NewServerIdentityHolder builds a holder for an already-validated signing
// generation. seed and bundle are the values LoadServerKeySeedBytes returned
// for exactly the accepted bytes (the daemon validates before it serves, on
// both startup and reload, so the holder never re-validates); accepted is the
// exact byte buffer those bytes came from, hashed for the audit trail; path
// is where it was read from.
func NewServerIdentityHolder(seed, bundle []byte, path string, accepted []byte) *ServerIdentityHolder {
	sum := sha256.Sum256(accepted)
	return &ServerIdentityHolder{
		seed:        append([]byte(nil), seed...),
		path:        path,
		sha:         hex.EncodeToString(sum[:]),
		fingerprint: auth.IdentityFingerprint(bundle),
	}
}

// Snapshot returns the current generation's seed (a copy, so a reader can
// never mutate published material), path, accepted-bytes hash, and
// fingerprint together: all four always describe the same bytes. A nil
// holder reads as a daemon with no installed signing identity, so hand-built
// runners stay valid without one.
func (h *ServerIdentityHolder) Snapshot() (seed []byte, path, sha, fingerprint string) {
	if h == nil {
		return nil, "", "", ""
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return append([]byte(nil), h.seed...), h.path, h.sha, h.fingerprint
}

// replace swaps the whole generation under the write lock, so a concurrent
// Snapshot sees either the old unit or the new one, never a mix. The caller
// has already validated the material (ReloadServerIdentity does).
func (h *ServerIdentityHolder) replace(seed, bundle []byte, path string, accepted []byte) {
	sum := sha256.Sum256(accepted)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seed = append([]byte(nil), seed...)
	h.path = path
	h.sha = hex.EncodeToString(sum[:])
	h.fingerprint = auth.IdentityFingerprint(bundle)
}

// ReloadServerIdentity re-reads the daemon's own signing key from the path it
// was loaded at startup and, on success, swaps the holder's generation as
// ONE unit. Any failure — governance refusal, unreadable file, malformed
// seed — keeps the previous generation live and is a log line, never fatal:
// a bad new signer can never take a serving daemon down. It is the exact work
// one SIGHUP does for the signer, callable without a signal so tests drive it
// directly, and ReloadKeyRing calls it after a SUCCESSFUL ring reload so one
// signal rotates ring and signer together while a ring refusal (which returns
// before) leaves both untouched.
//
// Live sessions are not touched: the holder is read once per authentication
// handshake, and rekeys carry no identity signature (see the file header), so
// the swap takes effect for the NEXT handshake and for the status document
// only. There is deliberately no drain, rekey, or re-handshake here.
func (r *DaemonRunner) ReloadServerIdentity() {
	if r.ServerIdentity == nil {
		return
	}
	_, path, _, _ := r.ServerIdentity.Snapshot()
	if path == "" {
		return
	}
	// Governance runs before the bytes are trusted, exactly as the ring
	// reload demands: a reload must not publish a signing key a non-root
	// writer could have swapped in behind the daemon's back. The refusal
	// keeps the running generation in service and rides the pinned
	// reload-failure line so operators see exactly which path failed.
	warns, audited, refusal := conf.PrivateSeedAuditBytes(os.Geteuid() == 0, path)
	if refusal != nil {
		r.Logf("daemon server-key reload failed path=%s: %v\n", path, refusal)
		return
	}
	seedBytes, ok := audited[path]
	if !ok {
		// Same rule as the ring reload: report the audited read's OWN
		// failure, never a re-opened second observation, and fall back to
		// fs.ErrNotExist only when no failure was recorded.
		err := conf.AuditReadFailure(path)
		if err == nil {
			err = os.ErrNotExist
		}
		r.Logf("daemon server-key reload failed path=%s: %v\n", path, err)
		return
	}
	for _, w := range warns {
		r.Logf("%s\n", w)
	}
	seed, bundle, err := LoadServerKeySeedBytes(path, seedBytes)
	if err != nil {
		r.Logf("daemon server-key reload failed path=%s: %v\n", path, err)
		return
	}
	r.ServerIdentity.replace(seed, bundle, path, seedBytes)
	sum := sha256.Sum256(seedBytes)
	r.Logf("daemon server-key reloaded path=%s fingerprint=%s sha256=%s\n",
		path, auth.IdentityFingerprint(bundle), hex.EncodeToString(sum[:]))
}
