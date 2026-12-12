package runner

// keyring_holder.go is the key-ring lifecycle: the holder the
// daemon's client key ring lives behind, the reload entry point the SIGHUP
// handler drives, and the daemon-mode-only signal wiring.
//
// The holder owns the ring, the path it was loaded from, and the sha256 hex of
// the accepted bytes as ONE unit under a sync.RWMutex: a Snapshot can never
// mix ring generation A with hash generation B, so the status document's
// keyring block and the auth path always describe the same bytes.
// The ring itself is immutable after construction
// (auth.ParseKeyRing validates it), so swapping a generation is swapping the
// three fields together under the write lock; sessions keep the ring they
// authenticated with because they hold the Snapshot, not the holder.
//
// The SIGHUP handler is installed only by daemon-mode code: every
// other command keeps Go's default disposition, where SIGHUP terminates.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/auth"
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
// daemon path loads a ring before it serves (the key ring is a hard
// requirement on both), so a daemon holder always carries a ring, a path, and
// a hash; the status document reports a null keyring only for hand-built
// runners that never installed one.
func NewKeyRingHolder(ring *auth.KeyRing, path, sha string) *keyRingHolder {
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
// failure keeps the running ring untouched and is a log line, never fatal.
// reloadMu serialises reloads so back-to-back
// SIGHUPs cannot interleave their read/swap.
//
// A successful reload records the eviction decisions (evict.go) BEFORE the
// swap and dispatches the closes immediately after it, so the new SHA is never
// published to auth and status before its revocation has been decided, and no
// log write sits between the decision and its enforcement. Every
// registered session whose authenticated (id, key) pair no longer matches the
// new ring loses its live session — the id removed evicts with the pinned
// eviction line, and a retained id whose public_key was replaced evicts with
// `reason=key rotated` (sessions keep the ring they
// authenticated with otherwise). The pass DISPATCHES its force-closes:
// reloadKeyRing returns without waiting on any victim's transport, and
// the dispatched closes never run under reloadMu, so a stalled peer can
// neither park the SIGHUP watcher nor delay another eviction. A successful
// reload that evicts nobody logs nothing beyond the pinned reload line. The
// skipped-for-no-ring branch is gone: both daemon paths require
// their key ring (the flag path demands --client-key-file, the conf path
// [Daemon].ClientKeyFile), so a live daemon always has a ring and a path to
// reload from.
func (r *DaemonRunner) ReloadKeyRing() {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	_, path, _ := r.KeyRing.Snapshot()
	// Governance runs before the bytes are trusted: a reload must not
	// publish a ring that a non-root user could have rewritten between the
	// startup audit and now. The refusal keeps the running ring in service —
	// the same posture as every other reload failure — and rides the pinned
	// reload-failure line so operators see exactly which path failed.
	warns, audited, refusal := conf.TrustAnchorAuditBytes(os.Geteuid() == 0, path)
	if refusal != nil {
		// The refusal is what the operator would otherwise infer from the
		// document still being the old one: the status document reports the
		// outcome of the last load attempt beside the generation in service.
		r.noteKeyringLoad(0, refusal)
		r.Logf("daemon keyring reload failed path=%s: %v\n", path, refusal)
		return
	}
	// The audit SKIPS a path it could not read; the key ring may not. A
	// reload of a failed ring reports the audited read's OWN failure — the
	// error the audit hit on this very path — instead of reopening the path
	// unaudited to produce a diagnostic: a reopen can observe a second,
	// different file state than the failure that actually happened. The
	// wrapped text stays exactly the way auth.LoadKeyRing
	// wraps its read, so a vanished ring names the same open/no-such-file
	// text on reload as everywhere else, and an oversize refusal passes
	// through unwrapped so the failure line names path, byte count, and cap.
	// When no failure was recorded for the path — a synthetic audit verdict
	// that skipped without reading — the consumer fails closed with
	// fs.ErrNotExist rather than reopening.
	data, ok := audited[path]
	if !ok {
		err := conf.AuditReadFailure(path)
		if err == nil {
			err = os.ErrNotExist
		}
		var oversize *auth.ErrKeyRingOversize
		if !errors.As(err, &oversize) {
			// Wrapped exactly as auth.LoadKeyRing (and the retired
			// loadKeyRingHashed) wrap their read, so a vanished ring names the
			// same open/no-such-file text on reload as everywhere else.
			err = fmt.Errorf("auth: read key ring: %w", err)
		}
		r.Logf("daemon keyring reload failed path=%s: %v\n", path, err)
		return
	}
	for _, w := range warns {
		r.Logf("%s\n", w)
	}
	// Startup and reload share ONE byte-based loader. The old
	// reload validated through a temp file in the ring directory, so a
	// read-only ring mount (ProtectSystem=strict) made every reload — every
	// revocation — fail, and the parsed file was not the hashed bytes. Parsing
	// the buffer that was just read and hashed restores the sha≡ring invariant
	// and needs no write anywhere.
	newRing, newSHA, err := LoadKeyRingHashedBytes(path, data)
	if err != nil {
		// The ceiling and every parse refusal land here: the retained
		// generation stays in service, and the status document says so.
		r.noteKeyringLoad(len(data), err)
		r.Logf("daemon keyring reload failed path=%s: %v\n", path, err)
		return
	}
	// Reload re-runs startup's mode-specific validation before
	// publication. The flag and conf paths refuse a packet-mode ring whose
	// entries lack tun_ip before binding; without the same check here a reload
	// could publish such a ring and serve a generation that fails per client
	// only later. A refusal keeps the running ring in service.
	if r.PacketSrv != nil {
		if err := RequireRingTunIPs(newRing, "reload"); err != nil {
			r.Logf("daemon keyring reload failed path=%s: %v\n", path, err)
			return
		}
		// A reload publishes a new assignment generation, so it runs the same
		// pre-device gate the daemon ran before it first served: every entry's
		// addresses must be deliverable and none may be an address the daemon's
		// own device answers to. Without it a startup that passed the gate
		// could be followed by a reload that hands out the device's own address
		// or a loopback assignment, and every session against that entry would
		// configure itself into a black hole. A refusal keeps the running ring
		// in service, exactly like the completeness check above.
		if err := r.CheckAssignments(newRing); err != nil {
			r.Logf("daemon keyring reload failed path=%s: %v\n", path, err)
			return
		}
	}
	// No sink I/O between a security decision and its enforcement.
	// The order is: judge (record every victim's reason — the dispatch
	// decision), swap (publish the new SHA to auth and status), dispatch the
	// closes, and only THEN write the reload line. Before this, the success
	// line was written between the swap and the eviction pass, so a blocked
	// stderr parked reloadMu with removed sessions still running and the
	// status document advertising a SHA whose revocation had not even been
	// decided. With the decision recorded before the swap, the new SHA is
	// never visible while its eviction pass is still undecided; and the swap
	// + dispatch precede every write, so a wedged sink can delay a log line
	// but never revocation.
	//
	// The scan, the swap, and the generation bump run as ONE evictMu critical
	// section, which is what closes the late-registration window: a session
	// that authenticates against the previous generation while the reload
	// holds the lock parks in trackEvictable and registers only AFTER the
	// swap has landed, so its own live-ring re-check (evict.go) necessarily
	// judges against the ring the daemon now serves — a revoked pair cannot
	// register between the scan and the swap and then judge itself retained
	// against the old one. The re-check's generation loop still guards a
	// reload landing across the snapshot itself. Dispatch and the log line
	// stay OUTSIDE the critical section: a backpressured victim's close and
	// a wedged sink must never park evictMu, or they would also stall
	// (un)registration for every other session.
	r.evictMu.Lock()
	victims := r.scanEvictions(newRing)
	if ReloadSwapHook != nil {
		ReloadSwapHook()
	}
	r.KeyRing.replace(newRing, path, newSHA)
	r.reloadGen.Add(1)
	// Identity-truth enforcement pass (rekey_gate.go), inside the SAME
	// critical section: the generation it judges is the one just published,
	// and no session can register between its judgement and its swap.
	// Membership victims (scanEvictions, presence) and enforcement victims
	// (validity, load policy) dispatch together; next-rekey markings return
	// their one log lines for emission after the window, never inside it.
	enforceVictims, enforceLines := r.enforceIdentityTruth(newRing, r.identityNow())
	victims = append(victims, enforceVictims...)
	r.evictMu.Unlock()
	r.dispatchEvictions(victims)
	// The log line is pinned as sha256=%x over the raw accepted bytes; the
	// holder's hex string is the same 64 lowercase hex characters.
	r.Logf("daemon keyring reloaded path=%s clients=%d sha256=%s\n", path, len(newRing.IDs()), newSHA)
	for _, line := range enforceLines {
		r.Logf("%s\n", line)
	}
	// The accepted document's size is the figure the ceiling is judged
	// against, and the keys that are about to age out are named here — at
	// startup and at every reload — so the answer exists before anything
	// breaks. Warnings never fail a load.
	r.noteKeyringLoad(len(data), nil)
	r.warnExpiring(newRing, "reload")
	// One SIGHUP rotates ring AND the daemon's own signing identity: the
	// signer is re-read only after the ring accepted, so a ring refusal (all
	// failure paths return above) never leaves the daemon signing with a key
	// the operator believes rotated. A signer refusal keeps the previous
	// signing generation live, names itself on its own line, and never
	// unloads the accepted ring (identity_holder.go).
	r.ReloadServerIdentity()
}

// ReloadSwapHook is the test seam for the reload window: when non-nil it
// runs inside reloadKeyRing after the eviction scan and before the holder
// swap, UNDER evictMu, so a registration attempted from the hook provably
// lands inside that window and must block until the swap and the generation
// bump have completed. Production leaves it nil; tests install and restore
// it around a direct reloadKeyRing call.
var ReloadSwapHook func()

// SignalWatcher is the seam the daemon-mode SIGHUP wiring installs through.
// Keeping it an interface lets a test drive the full watcher loop (install,
// signal, reload, stop) without signalling the test process; the real-signal
// test wires the default implementation.
type SignalWatcher interface {
	Watch(c chan<- os.Signal, sig ...os.Signal)
	Stop(c chan<- os.Signal)
}

// osSignalWatcher is the process watcher: plain signal.Notify and signal.Stop,
// separate from the SIGINT/SIGTERM NotifyContext the CLI keeps untouched.
type osSignalWatcher struct{}

func (osSignalWatcher) Watch(c chan<- os.Signal, sig ...os.Signal) { signal.Notify(c, sig...) }
func (osSignalWatcher) Stop(c chan<- os.Signal)                    { signal.Stop(c) }

// DaemonSignalWatcher is the watcher daemon-mode code installs through. Tests
// swap it to observe and fire the wiring; production keeps osSignalWatcher.
var DaemonSignalWatcher SignalWatcher = osSignalWatcher{}

// watchKeyRingReload installs the daemon-mode key-ring reload watcher on ctx:
// every SIGHUP reloads the key ring, and cancellation stops watching so the
// daemon never leaves a signal handler installed behind it. The install
// sites are exactly the daemon-mode paths (serveDaemon, serveDaemonAuth, and
// the conf-path server) and nothing else: that set is pinned, and a
// non-daemon command never reaches this function, so it keeps Go's default
// disposition where SIGHUP terminates.
func (r *DaemonRunner) watchKeyRingReload(ctx context.Context) {
	r.watchKeyRingReloadWith(ctx, DaemonSignalWatcher)
}

// watchKeyRingReloadWith is the injectable form. The returned channel closes
// after the loop returns and Stop has run, which is how a test confirms the
// handler was uninstalled.
func (r *DaemonRunner) watchKeyRingReloadWith(ctx context.Context, w SignalWatcher) <-chan struct{} {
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
					r.ReloadKeyRing()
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
