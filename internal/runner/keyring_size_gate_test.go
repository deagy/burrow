//go:build unix

package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/pkg/auth"
)

// writeRingPadded writes doc to path padded with trailing JSON whitespace to
// exactly n bytes. encoding/json tolerates trailing whitespace, so the document
// still parses: the size gate must be what refuses, not the parser.
func writeRingPadded(t *testing.T, path string, doc []byte, n int) {
	t.Helper()
	if n < len(doc) {
		t.Fatalf("pad target %d bytes is smaller than the document's %d bytes", n, len(doc))
	}
	padded := append([]byte(nil), doc...)
	padded = append(padded, bytes.Repeat([]byte{' '}, n-len(doc))...)
	if err := os.WriteFile(path, padded, 0o600); err != nil {
		t.Fatalf("write padded ring %s: %v", path, err)
	}
}

// oversizeRefusalLine is the exact daemon log line for a ring at path refused
// as oversize after a bounded read saw observed bytes. The refusal text is
// unwrapped on every reload path: the pass-throughs keep the named error's own
// wording (path, byte count, cap) intact instead of burying it behind the
// generic read wording.
func oversizeRefusalLine(path string, observed int) string {
	return fmt.Sprintf("daemon keyring reload failed path=%s: %v", path,
		&auth.ErrKeyRingOversize{Path: path, Bytes: observed, Cap: auth.MaxKeyRingBytes})
}

// TestKeyRingSizeGateEnforcedAtBothLiveBoundaries pins the size gate on the
// live daemon path at both boundaries: a ring one byte under the cap is
// accepted and served, a ring at the cap is refused before any listener binds,
// with the named refusal (path, byte count, cap) unwrapped. The bounded-loader
// arm pins the errors.As pass-through in LoadKeyRingHashed: an oversize refusal
// reaches the caller exactly as auth.ReadKeyRingBounded wrote it, never behind
// the generic read wording.
func TestKeyRingSizeGateEnforcedAtBothLiveBoundaries(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	doc, err := os.ReadFile(clients)
	if err != nil {
		t.Fatalf("read clients doc: %v", err)
	}
	server := makeTestIdentity(t, dir, "server")
	serverKeyFile := server.seedPath

	// The private-seed audit is the seam: it hands the daemon the server's real
	// 32-byte seed. The ring side runs the REAL trust-anchor audit, so the size
	// gate is exercised through production audit code, not a synthetic map.
	oldSeedAudit := conf.PrivateSeedAuditBytes
	conf.PrivateSeedAuditBytes = func(bool, ...string) ([]string, map[string][]byte, error) {
		return nil, map[string][]byte{serverKeyFile: server.seed}, nil
	}
	t.Cleanup(func() { conf.PrivateSeedAuditBytes = oldSeedAudit })

	serve := func(ctx context.Context) (<-chan error, *safeBuffer) {
		errCh := make(chan error, 1)
		stderr := &safeBuffer{}
		go func() {
			errCh <- ServeDaemonAuth(ctx, "127.0.0.1:0", nil, "aesgcm", "tcp", 1420,
				time.Second, time.Second, clients, serverKeyFile, time.Second, "", 4,
				500*time.Millisecond, "", nil, "", nil, nil, strings.NewReader(""), io.Discard, stderr,
				false, false, nil, nil)
		}()
		return errCh, stderr
	}

	t.Run("cap-1 accepted", func(t *testing.T) {
		writeRingPadded(t, clients, doc, auth.MaxKeyRingBytes-1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh, stderr := serve(ctx)
		waitFor(t, 10*time.Second, "the cap-minus-one daemon to serve", func() bool {
			return strings.Contains(stderr.String(), "daemon serving on 127.0.0.1:0")
		})
		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("cap-minus-one ring refused at the live boundary: %v", err)
		}
	})

	t.Run("cap refused", func(t *testing.T) {
		writeRingPadded(t, clients, doc, auth.MaxKeyRingBytes)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh, stderr := serve(ctx)
		select {
		case err := <-errCh:
			if err == nil {
				t.Fatal("cap-sized ring was accepted at the live boundary; the size gate must refuse it")
			}
			var oversize *auth.ErrKeyRingOversize
			if !errors.As(err, &oversize) {
				t.Fatalf("cap refusal is not ErrKeyRingOversize: %v", err)
			}
			want := (&auth.ErrKeyRingOversize{
				Path: clients, Bytes: auth.MaxKeyRingBytes, Cap: auth.MaxKeyRingBytes,
			}).Error()
			if got := err.Error(); got != want {
				t.Fatalf("cap refusal text = %q, want %q", got, want)
			}
			if strings.Contains(stderr.String(), "daemon serving") {
				t.Fatalf("cap refusal reached the serving banner: %s", stderr.String())
			}
		case <-time.After(5 * time.Second):
			// With the CheckKeyRingBytes gate removed the daemon serves instead
			// of refusing: cancel, join the daemon, and fail with the named
			// message rather than hang.
			cancel()
			// Join the daemon before failing so the goroutine cannot outlive the
			// test; its exit reason is logged because on this path the daemon
			// served, so whatever it returned explains what happened instead.
			if serr := <-errCh; serr != nil {
				t.Logf("daemon exited after cancel with: %v", serr)
			}
			t.Fatal("cap-sized ring was never refused within 5s; the daemon served instead of refusing")
		}
	})

	t.Run("bounded loader names the oversize refusal unwrapped", func(t *testing.T) {
		writeRingPadded(t, clients, doc, auth.MaxKeyRingBytes)
		ring, sha, err := LoadKeyRingHashed(clients)
		if err == nil {
			t.Fatal("oversize ring loaded by the bounded loader; it must refuse")
		}
		if ring != nil || sha != "" {
			t.Fatalf("oversize load returned ring=%v sha=%q, want none", ring, sha)
		}
		var oversize *auth.ErrKeyRingOversize
		if !errors.As(err, &oversize) {
			t.Fatalf("oversize refusal is not ErrKeyRingOversize: %v", err)
		}
		want := (&auth.ErrKeyRingOversize{
			Path: clients, Bytes: auth.MaxKeyRingBytes, Cap: auth.MaxKeyRingBytes,
		}).Error()
		if got := err.Error(); got != want {
			t.Fatalf("bounded loader altered the refusal: got %q, want the unwrapped %q", got, want)
		}
	})
}

// TestOversizeReloadRefusedAndPreviousGenerationRetained pins retention after a
// refused oversize reload at both sizes, through the package's real
// reload entry point (ReloadKeyRing — the exact work a SIGHUP performs): the
// refusal is logged with the operator-visible text (path, observed byte count,
// cap — unwrapped), and the previous generation stays live: the holder still
// reports the old sha, the old path, and the original client, and the retained
// ring still carries alice's pinned public key, so a fresh authentication
// against the retained generation succeeds. Every arm also pins the typed
// identity of the refusal itself: the production bounded read on the same
// bytes yields auth.ErrKeyRingOversize with the exact figures the reload names
// (errors.As is the distinction mechanism pkg/auth documents for this typed
// error; errors.Is against a freshly built struct of equal fields is always
// false for distinct pointers, so the identity check is typed + field-exact).
// The audit-skip arm pins the fail-closed posture of the audit-skip branch:
// when the audit verdict skips the path without reading and records no failure
// for it, the reload refuses with the audited read's own failure (never a
// reopened, unaudited observation of the oversize bytes) and the previous
// generation stays live.
func TestOversizeReloadRefusedAndPreviousGenerationRetained(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	doc, err := os.ReadFile(clients)
	if err != nil {
		t.Fatalf("read clients doc: %v", err)
	}
	oldRing, oldSHA, err := LoadKeyRingHashed(clients)
	if err != nil {
		t.Fatalf("load starting ring: %v", err)
	}

	newRunner := func(log *safeBuffer) *DaemonRunner {
		return &DaemonRunner{
			Registry:   daemon.NewRegistry(0),
			Conns:      make(map[string]io.Closer),
			evictables: make(map[string]*evictableSession),
			Policy:     "aesgcm",
			KeyRing:    NewKeyRingHolder(oldRing, clients, oldSHA),
			Log:        NewLockedWriter(log),
		}
	}
	checkRetained := func(t *testing.T, r *DaemonRunner, what string) {
		t.Helper()
		ring, path, sha := r.KeyRing.Snapshot()
		if sha != oldSHA {
			t.Fatalf("%s: retained sha = %q, want the old generation %q", what, sha, oldSHA)
		}
		if path != clients {
			t.Fatalf("%s: retained path = %q, want %q", what, path, clients)
		}
		if ring == nil {
			t.Fatalf("%s: retained ring is nil", what)
		}
		if ids := ring.IDs(); len(ids) != 1 || ids[0] != alice.id {
			t.Fatalf("%s: retained ring clients = %v, want just %q", what, ids, alice.id)
		}
		// The retained generation still authenticates: alice's pinned public
		// key is intact, so a fresh authentication against the retained ring
		// succeeds against it.
		if pub, ok := ring.Lookup(alice.id); !ok || !bytes.Equal(pub, identityPub(t, alice)) {
			t.Fatalf("%s: retained ring no longer carries %q's pinned public key; a fresh authentication against the retained generation would fail", what, alice.id)
		}
		if gen := r.reloadGen.Load(); gen != 0 {
			t.Fatalf("%s: refused reload bumped the reload generation to %d; the previous generation must stay", what, gen)
		}
	}
	checkRefusal := func(t *testing.T, log *safeBuffer, what, wantLine string) {
		t.Helper()
		if !logHasLine(log.String(), wantLine) {
			t.Fatalf("%s: expected log line %q, log was:\n%s", what, wantLine, log.String())
		}
	}
	// checkOversizeIdentity pins the typed identity of the refusal the
	// production bounded read gives for the exact bytes now on disk: the
	// error must BE auth.ErrKeyRingOversize (errors.As), carrying the path,
	// the byte count that read saw, and the cap — the same figures the reload
	// failure line names.
	checkOversizeIdentity := func(t *testing.T, what string, observed int) {
		t.Helper()
		_, capErr := auth.ReadKeyRingBounded(clients)
		var oversize *auth.ErrKeyRingOversize
		if !errors.As(capErr, &oversize) {
			t.Fatalf("%s: production bounded-read refusal = %v (%T), want auth.ErrKeyRingOversize for %s at %d bytes, cap %d",
				what, capErr, capErr, clients, observed, auth.MaxKeyRingBytes)
		}
		if oversize.Path != clients || oversize.Bytes != observed || oversize.Cap != auth.MaxKeyRingBytes {
			t.Fatalf("%s: refusal figures = %+v, want Path=%s Bytes=%d Cap=%d",
				what, *oversize, clients, observed, auth.MaxKeyRingBytes)
		}
	}

	t.Run("cap refused and previous generation retained", func(t *testing.T) {
		log := &safeBuffer{}
		r := newRunner(log)
		writeRingPadded(t, clients, doc, auth.MaxKeyRingBytes)
		checkOversizeIdentity(t, "cap reload", auth.MaxKeyRingBytes)
		r.ReloadKeyRing()
		checkRefusal(t, log, "cap reload", oversizeRefusalLine(clients, auth.MaxKeyRingBytes))
		checkRetained(t, r, "cap reload")
	})

	t.Run("cap+2 refused and previous generation retained", func(t *testing.T) {
		log := &safeBuffer{}
		r := newRunner(log)
		writeRingPadded(t, clients, doc, auth.MaxKeyRingBytes+2)
		checkOversizeIdentity(t, "cap+2 reload", auth.MaxKeyRingBytes+1)
		r.ReloadKeyRing()
		// The reload audit reads at most cap+1 bytes, so a cap+2 file is
		// refused naming the cap+1 figure.
		checkRefusal(t, log, "cap+2 reload", oversizeRefusalLine(clients, auth.MaxKeyRingBytes+1))
		checkRetained(t, r, "cap+2 reload")
	})

	t.Run("audit-skip reload fails closed and retains generation", func(t *testing.T) {
		log := &safeBuffer{}
		r := newRunner(log)
		// The seam skips the path without reading and records no failure for
		// it: the reload must not reopen the oversize ring unaudited, so it
		// fails closed with fs.ErrNotExist and the previous generation
		// stays in service.
		oldAudit := conf.TrustAnchorAuditBytes
		conf.TrustAnchorAuditBytes = func(bool, ...string) ([]string, map[string][]byte, error) {
			return nil, map[string][]byte{}, nil
		}
		t.Cleanup(func() { conf.TrustAnchorAuditBytes = oldAudit })
		writeRingPadded(t, clients, doc, auth.MaxKeyRingBytes)
		if prior := conf.AuditReadFailure(clients); prior != nil {
			t.Fatalf("audit-skip reload: stale recorded audit failure for %s: %v", clients, prior)
		}
		r.ReloadKeyRing()
		checkRefusal(t, log, "audit-skip reload",
			fmt.Sprintf("daemon keyring reload failed path=%s: auth: read key ring: file does not exist", clients))
		checkRetained(t, r, "audit-skip reload")
	})
}
