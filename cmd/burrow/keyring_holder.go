package main

// keyring_holder.go is the Phase T (T-T03) key-ring lifecycle: the holder the
// daemon's client key ring lives behind, the reload entry point the SIGHUP
// handler drives, and the daemon-mode-only signal wiring.
//
// The holder owns the ring, the path it was loaded from, and the sha256 hex of
// the accepted bytes as ONE unit under a sync.RWMutex: a Snapshot can never
// mix ring generation A with hash generation B, so the status document's
// keyring block and the auth path always describe the same bytes (SPEC-T
// decision T6, AC-T8). The ring itself is immutable after construction
// (auth.LoadKeyRing validates it), so swapping a generation is swapping the
// three fields together under the write lock; sessions keep the ring they
// authenticated with because they hold the Snapshot, not the holder (T5).
//
// The SIGHUP handler is installed only by daemon-mode code (AC-T9): every
// other command keeps Go's default disposition, where SIGHUP terminates.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/deagy/burrow/auth"
)

// keyRingHolder is the daemon's current key-ring generation: the ring, the
// path it was loaded from, and the sha256 hex of the exact bytes that were
// accepted, read and swapped as one unit.
type keyRingHolder struct {
	mu   sync.RWMutex
	ring *auth.KeyRing
	path string
	sha  string
}

// newKeyRingHolder builds a holder for an already-loaded generation. Every
// daemon path loads a ring before it serves (Phase V made the key ring a hard
// requirement on both), so a daemon holder always carries a ring, a path, and
// a hash; the status document reports a null keyring only for hand-built
// runners that never installed one.
func newKeyRingHolder(ring *auth.KeyRing, path, sha string) *keyRingHolder {
	return &keyRingHolder{ring: ring, path: path, sha: sha}
}

// Snapshot returns the current generation's ring, path, and hash together:
// all three always describe the same bytes. A nil holder reads as a daemon
// with no key ring, so hand-built runners stay valid without one.
func (h *keyRingHolder) Snapshot() (*auth.KeyRing, string, string) {
	if h == nil {
		return nil, "", ""
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.ring, h.path, h.sha
}

// replace swaps the whole generation under the write lock, so a concurrent
// Snapshot sees either the old unit or the new one, never a mix.
func (h *keyRingHolder) replace(ring *auth.KeyRing, path, sha string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ring, h.path, h.sha = ring, path, sha
}

// reloadKeyRing is the key-ring reload entry point: the exact work a SIGHUP
// performs, callable without a real signal so the tests drive it directly.
// It reads the file the daemon loaded at start once, hashes the bytes it read,
// validates those exact bytes, and only on success swaps the holder unit. Any
// failure keeps the running ring untouched and is a log line, never fatal
// (SPEC-T decisions T5 and T6). reloadMu serialises reloads so back-to-back
// SIGHUPs cannot interleave their read/swap.
//
// A successful reload records the eviction decisions (evict.go) BEFORE the
// swap and dispatches the closes immediately after it, so the new SHA is never
// published to auth and status before its revocation has been decided, and no
// log write sits between the decision and its enforcement (X2/L3-12). Every
// registered session whose authenticated (id, key) pair no longer matches the
// new ring loses its live session — the id removed evicts with the pinned
// D-V4 line, and a retained id whose public_key was replaced evicts with
// `reason=key rotated` (Phase W, ruling D-W2; sessions keep the ring they
// authenticated with otherwise, T5). The pass DISPATCHES its force-closes
// (W2c): reloadKeyRing returns without waiting on any victim's transport, and
// the dispatched closes never run under reloadMu, so a stalled peer can
// neither park the SIGHUP watcher nor delay another eviction. A successful
// reload that evicts nobody logs nothing beyond the pinned reload line. The
// skipped-for-no-ring branch is gone with Phase V: both daemon paths require
// their key ring (the flag path demands --client-key-file, the conf path
// [Daemon].ClientKeyFile), so a live daemon always has a ring and a path to
// reload from.
func (r *daemonRunner) reloadKeyRing() {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	_, path, _ := r.keyRing.Snapshot()
	newRing, newSHA, err := loadKeyRingBytes(path)
	if err != nil {
		r.logf("daemon keyring reload failed path=%s: %v\n", path, err)
		return
	}
	// X2/L3-12 — no sink I/O between a security decision and its enforcement.
	// The order is: judge (record every victim's reason — the dispatch
	// decision), swap (publish the new SHA to auth and status), dispatch the
	// closes, and only THEN write the reload line. Before this, the success
	// line was written between the swap and the eviction pass, so a blocked
	// stderr parked reloadMu with removed sessions still running and the
	// status document advertising a SHA whose revocation had not even been
	// decided. With the decision recorded before the swap, the new SHA is
	// never visible while its eviction pass is still undecided; and the swap
	// + dispatch precede every write, so a wedged sink can delay a log line
	// but never revocation. The gen bump rides the swap: a session's live-ring
	// recheck (evict.go) retries when a swap lands across its snapshot, which
	// is the window the old swap-first order used to close by itself.
	victims := r.decideEvictions(newRing)
	r.keyRing.replace(newRing, path, newSHA)
	r.reloadGen.Add(1)
	r.dispatchEvictions(victims)
	// The spec pins this line as sha256=%x over the raw accepted bytes; the
	// holder's hex string is the same 64 lowercase hex characters.
	r.logf("daemon keyring reloaded path=%s clients=%d sha256=%s\n", path, len(newRing.IDs()), newSHA)
}

// loadKeyRingBytes reads path exactly once and hashes the bytes it read, so a
// concurrent editor cannot make the daemon run ring generation A while
// reporting hash generation B (the "hash that never was on disk" tear AC-T8
// rules out). The single read is then validated through the frozen auth
// loader.
func loadKeyRingBytes(path string) (*auth.KeyRing, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		// Wrapped exactly as auth.LoadKeyRing wraps its own read failure, so
		// the same missing or unreadable file reads the same at startup and
		// on reload.
		return nil, "", fmt.Errorf("auth: read key ring: %w", err)
	}
	sum := sha256.Sum256(raw)
	ring, err := validateKeyRingBytes(raw, filepath.Dir(path))
	if err != nil {
		return nil, "", err
	}
	return ring, hex.EncodeToString(sum[:]), nil
}

// validateKeyRingBytes runs the frozen auth.LoadKeyRing validation over raw
// bytes by way of a 0600 temp file the loader can read. The temp file is created
// in dir — the directory of the ring being reloaded, passed by the caller — NOT
// in $TMPDIR, so a reload keeps working when the system temp dir is unwritable
// or gone (W6c). Parse and validation error texts pass through byte-identical,
// which keeps a reload's failure line consistent with the startup line for the
// same bytes. The temp file is removed before returning.
func validateKeyRingBytes(raw []byte, dir string) (*auth.KeyRing, error) {
	tmp, err := os.CreateTemp(dir, "burrow-keyring-*.json")
	if err != nil {
		return nil, fmt.Errorf("burrow: validate key ring: %w", err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("burrow: validate key ring: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("burrow: validate key ring: %w", err)
	}
	return auth.LoadKeyRing(name)
}

// signalWatcher is the seam the daemon-mode SIGHUP wiring installs through.
// Keeping it an interface lets a test drive the full watcher loop (install,
// signal, reload, stop) without signalling the test process; the real-signal
// test wires the default implementation.
type signalWatcher interface {
	Watch(c chan<- os.Signal, sig ...os.Signal)
	Stop(c chan<- os.Signal)
}

// osSignalWatcher is the process watcher: plain signal.Notify and signal.Stop,
// separate from the SIGINT/SIGTERM NotifyContext the CLI keeps untouched.
type osSignalWatcher struct{}

func (osSignalWatcher) Watch(c chan<- os.Signal, sig ...os.Signal) { signal.Notify(c, sig...) }
func (osSignalWatcher) Stop(c chan<- os.Signal)                    { signal.Stop(c) }

// daemonSignalWatcher is the watcher daemon-mode code installs through. Tests
// swap it to observe and fire the wiring; production keeps osSignalWatcher.
var daemonSignalWatcher signalWatcher = osSignalWatcher{}

// watchKeyRingReload installs the daemon-mode key-ring reload watcher on ctx:
// every SIGHUP reloads the key ring, and cancellation stops watching so the
// daemon never leaves a signal handler installed behind it. The install
// sites are exactly the daemon-mode paths (serveDaemon, serveDaemonAuth, and
// the conf-path server) and nothing else: AC-T9 pins that set, and a
// non-daemon command never reaches this function, so it keeps Go's default
// disposition where SIGHUP terminates.
func (r *daemonRunner) watchKeyRingReload(ctx context.Context) {
	r.watchKeyRingReloadWith(ctx, daemonSignalWatcher)
}

// watchKeyRingReloadWith is the injectable form. The returned channel closes
// after the loop returns and Stop has run, which is how a test confirms the
// handler was uninstalled.
func (r *daemonRunner) watchKeyRingReloadWith(ctx context.Context, w signalWatcher) <-chan struct{} {
	ch := make(chan os.Signal, 1)
	w.Watch(ch, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer w.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				// Drain-and-reload: a signal that arrives while a reload is
				// in flight lands in the buffered channel instead of being
				// dropped, and is consumed here. Each pass reads the file
				// fresh, so a burst of edits and signals converges on the
				// bytes on disk at the last read.
			drain:
				for {
					r.reloadKeyRing()
					select {
					case <-ch:
					default:
						break drain
					}
				}
			}
		}
	}()
	return done
}
