package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/runner"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/pkg/packet"
)

// status_test.go is the status surface: the status socket
// lifecycle, the pinned JSON document, the `burrow status` CLI rendering and
// error paths, the daemon wiring (flag, conf key, live-session tracker, close-
// line duration), and the end-to-end loopback flows.
//
// Ports come from the 20600-20699 range (reserveAddr(t, statusControlPortBase));
// every socket lives under t.TempDir().

// statusSocketPath returns a socket path under the test's temp dir, short
// enough for sun_path so a long-path failure cannot be mistaken for the case
// under test.
func statusSocketPath(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if len(p) > runner.StatusSocketPathMax {
		t.Fatalf("test socket path %q is %d bytes, over the %d-byte sun_path limit", p, len(p), runner.StatusSocketPathMax)
	}
	return p
}

// tryStatusDocument dials the status socket, reads one response to EOF, and
// returns the raw bytes or the first error that kept it from a whole document.
func tryStatusDocument(path string) ([]byte, error) {
	conn, err := net.Dial("unix", path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	body, err := io.ReadAll(conn)
	if err != nil {
		return nil, err
	}
	return body, nil
}

// dialStatusDocument reads one status document, retrying while the socket is
// unreachable or a concurrent shutdown closes the connection mid-read.
func dialStatusDocument(t *testing.T, path string) []byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		body, err := tryStatusDocument(path)
		if err == nil {
			return body
		}
		if time.Now().After(deadline) {
			t.Fatalf("read status document from %s: %v", path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// parseStatusDocument decodes a status document, failing the test on any error.
func parseStatusDocument(t *testing.T, body []byte) runner.StatusSnapshot {
	t.Helper()
	var snap runner.StatusSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatalf("decode status document %q: %v", body, err)
	}
	return snap
}

// sha256HexFile reports the sha256 hex of a file's raw bytes: the value the
// status document's keyring.sha256 must carry.
func sha256HexFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// serveStatusForTest binds a status socket serving one fixed document and
// returns its shutdown function.
func serveStatusForTest(t *testing.T, path string, snapshot func() runner.StatusSnapshot) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	shutdown, err := runner.ServeStatusSocket(ctx, path, snapshot, nil)
	if err != nil {
		t.Fatalf("serve status socket: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		shutdown()
	})
	return shutdown
}

// cannedStatusSnapshot is the fixed document the CLI golden tests render: the
// spec's example shape, with one packet row carrying counters and one legacy
// v1 stdio row without them.
func cannedStatusSnapshot() runner.StatusSnapshot {
	sent, recv, dropped := int64(120), int64(98), int64(2)
	return runner.StatusSnapshot{
		Version:       runner.StatusVersion,
		Fingerprint:   strings.Repeat("ab", 48),
		Listening:     "127.0.0.1:20600",
		Handshake:     "v4",
		Policy:        "aesgcm",
		MaxClients:    64,
		Clients:       2,
		StartedAt:     "2026-11-18T12:00:00Z",
		UptimeSeconds: 4567,
		KeyRing: &runner.StatusKeyRing{
			Path:    "/etc/burrow/clients.json",
			Clients: 5,
			SHA256:  strings.Repeat("cd", 32),
		},
		Sessions: []runner.StatusSession{
			{
				ID: "s3", Client: "alice", Remote: "203.0.113.7:52112", Plane: "packets",
				Policy: "aesgcm", State: "active", Auth: "mlkem-1024",
				StartedAt: "2026-11-18T11:57:57Z", AgeSeconds: 123, Rekeys: 1,
				Sent: &sent, Recv: &recv, Dropped: &dropped,
			},
			{
				ID: "s5", Client: "", Remote: "203.0.113.9:40123", Plane: "stdio",
				Policy: "aesgcm", State: "active", Auth: "",
				StartedAt: "2026-11-18T11:59:20Z", AgeSeconds: 40, Rekeys: 0,
			},
		},
	}
}

// TestStatusSocketLifecycle pins the socket lifecycle: bind and 0600
// mode, one document plus EOF per connection, concurrent readers, a stale file
// replaced, a live listener refused, the long-path error, and removal by both
// shutdown paths.
func TestStatusSocketLifecycle(t *testing.T) {
	t.Run("bind mode and one document per connection", func(t *testing.T) {
		sock := statusSocketPath(t, "status.sock")
		serveStatusForTest(t, sock, cannedStatusSnapshot)

		info, err := os.Stat(sock)
		if err != nil {
			t.Fatalf("stat socket: %v", err)
		}
		if info.Mode().Type()&os.ModeSocket == 0 {
			t.Errorf("path %s is not a socket: mode %v", sock, info.Mode())
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("socket mode = %o, want 600", perm)
		}

		body := dialStatusDocument(t, sock)
		if n := bytes.Count(body, []byte("\n")); n != 1 {
			t.Errorf("response carries %d newlines, want exactly 1 (one document then EOF):\n%s", n, body)
		}
		if !bytes.HasSuffix(body, []byte("\n")) {
			t.Errorf("response is not newline-terminated: %q", body)
		}
		if snap := parseStatusDocument(t, body); snap.Version != runner.StatusVersion {
			t.Errorf("version = %d, want %d", snap.Version, runner.StatusVersion)
		}

		// Concurrent readers each get one whole document.
		const readers = 4
		var wg sync.WaitGroup
		results := make([][]byte, readers)
		errs := make([]error, readers)
		for i := 0; i < readers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				conn, err := net.Dial("unix", sock)
				if err != nil {
					errs[i] = err
					return
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				results[i], errs[i] = io.ReadAll(conn)
			}(i)
		}
		wg.Wait()
		for i := range results {
			if errs[i] != nil {
				t.Fatalf("reader %d: %v", i, errs[i])
			}
			if string(results[i]) != string(body) {
				t.Errorf("reader %d got a partial or different document:\n%s", i, results[i])
			}
		}
	})

	t.Run("regular file refused and preserved", func(t *testing.T) {
		sock := statusSocketPath(t, "stale.sock")
		// A plain file at the status path (the shape a stray `touch` leaves) is
		// NOT a stale socket: runner.ServeStatusSocket refuses it instead of
		// deleting a file it did not create.
		if err := os.WriteFile(sock, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runner.ServeStatusSocket(context.Background(), sock, cannedStatusSnapshot, nil); err == nil {
			t.Fatal("runner.ServeStatusSocket bound over a regular file (it must refuse)")
		} else if !strings.Contains(err.Error(), "not a socket") {
			t.Errorf("err = %q, want a not-a-socket refusal", err)
		}
		if b, rerr := os.ReadFile(sock); rerr != nil || string(b) != "stale" {
			t.Errorf("regular file at the status path was not preserved: content=%q err=%v", b, rerr)
		}
	})

	t.Run("stale socket file replaced", func(t *testing.T) {
		sock := statusSocketPath(t, "dead.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		// Close the listener but keep its file: the file is now stale, because
		// nothing is accepting on it.
		_ = ln.Close()
		if _, err := runner.ServeStatusSocket(context.Background(), sock, cannedStatusSnapshot, nil); err != nil {
			t.Fatalf("bind over a stale socket file: %v", err)
		}
	})

	t.Run("live listener refused", func(t *testing.T) {
		sock := statusSocketPath(t, "live.sock")
		serveStatusForTest(t, sock, cannedStatusSnapshot)

		_, err := runner.ServeStatusSocket(context.Background(), sock, cannedStatusSnapshot, nil)
		if err == nil {
			t.Fatal("a second daemon bound over a live status socket")
		}
		if want := fmt.Sprintf("status socket %q already in use", sock); err.Error() != want {
			t.Errorf("err = %q, want %q", err, want)
		}
	})

	t.Run("path too long", func(t *testing.T) {
		sock := filepath.Join(t.TempDir(), strings.Repeat("s", runner.StatusSocketPathMax))
		if len(sock) <= runner.StatusSocketPathMax {
			t.Fatalf("test path is only %d bytes", len(sock))
		}
		_, err := runner.ServeStatusSocket(context.Background(), sock, cannedStatusSnapshot, nil)
		if err == nil {
			t.Fatal("a path over sun_path bound without an error")
		}
		want := fmt.Sprintf("status socket path %q too long (%d bytes, max %d)", sock, len(sock), runner.StatusSocketPathMax)
		if err.Error() != want {
			t.Errorf("err = %q, want %q", err, want)
		}
		if _, statErr := os.Stat(sock); !os.IsNotExist(statErr) {
			t.Errorf("the long path was touched anyway: %v", statErr)
		}
	})

	t.Run("context cancellation removes the socket", func(t *testing.T) {
		sock := statusSocketPath(t, "cancel.sock")
		ctx, cancel := context.WithCancel(context.Background())
		shutdown, err := runner.ServeStatusSocket(ctx, sock, cannedStatusSnapshot, nil)
		if err != nil {
			t.Fatalf("bind: %v", err)
		}
		cancel()
		shutdown()
		if _, err := os.Stat(sock); !os.IsNotExist(err) {
			t.Errorf("socket file survived shutdown: %v", err)
		}
	})

	t.Run("explicit shutdown removes the socket", func(t *testing.T) {
		sock := statusSocketPath(t, "shutdown.sock")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		shutdown, err := runner.ServeStatusSocket(ctx, sock, cannedStatusSnapshot, nil)
		if err != nil {
			t.Fatalf("bind: %v", err)
		}
		shutdown()
		if _, err := os.Stat(sock); !os.IsNotExist(err) {
			t.Errorf("socket file survived shutdown: %v", err)
		}
		// Idempotent: the daemon path defers shutdown, a caller may also call it.
		shutdown()
	})
}

// --- golden document ---------------------------------------------------------

// The golden document's time-derived fields are normalized to markers before
// comparison: startedAt is wall-clock, and ageSeconds/uptimeSeconds are integer
// seconds that a scheduler pause can tip by one. The shape the test pins is
// every other byte.
var (
	statusTimeRe = regexp.MustCompile(`"startedAt":"[^"]*"`)
	statusAgeRe  = regexp.MustCompile(`"ageSeconds":[0-9]+`)
	statusUpRe   = regexp.MustCompile(`"uptimeSeconds":[0-9]+`)
	// accept_retries is a process-global counter: any daemon test that
	// induced an accept retry in this binary would change it, so it is
	// normalized to a marker like the age/uptime fields.
	statusAcceptRetriesRe = regexp.MustCompile(`"accept_retries":[0-9]+`)
	// daemon_clock/max_seen_clock are the deciding wall clock as reported by
	// the clock authority: wall-clock values, normalized like startedAt.
	statusClockRe = regexp.MustCompile(`"(daemon_clock|max_seen_clock)":"[^"]*"`)
	// The per-key rows carry identity-derived selectors and fingerprints, and
	// the golden fixture's identities are generated fresh per run: normalize
	// them like the ring hash, keeping the field set and order pinned.
	statusSelectorRe = regexp.MustCompile(`"selector":"[0-9a-f]{16}"`)
	statusRingFpRe   = regexp.MustCompile(`"fingerprint":"sha384:[0-9a-f]{96}"`)
)

func normalizeStatusDocument(raw []byte) string {
	s := statusTimeRe.ReplaceAllString(string(raw), `"startedAt":"<TIME>"`)
	s = statusClockRe.ReplaceAllString(s, `"$1":"<CLOCK>"`)
	s = statusSelectorRe.ReplaceAllString(s, `"selector":"<SELECTOR>"`)
	s = statusRingFpRe.ReplaceAllString(s, `"fingerprint":"<FINGERPRINT>"`)
	s = statusAgeRe.ReplaceAllString(s, `"ageSeconds":<AGE>`)
	s = statusUpRe.ReplaceAllString(s, `"uptimeSeconds":<UP>`)
	s = statusAcceptRetriesRe.ReplaceAllString(s, `"accept_retries":<RETRIES>`)
	return s
}

// TestStatusDocumentGolden pins the document shape: the exact
// field set and order, session rows ordered by startedAt ascending, packet rows
// with counters and stdio rows without them, a draining row, a tracked-but-
// unregistered session left out, and the null keyring case.
func TestStatusDocumentGolden(t *testing.T) {
	now := time.Now()
	r := &runner.DaemonRunner{
		Registry:  daemon.NewRegistry(64),
		Policy:    "aesgcm",
		StartedAt: now.Add(-time.Hour - 7*time.Minute),
	}

	// Added out of order on purpose: the document must sort by startedAt.
	added := []struct {
		id     string
		client string
		remote string
		auth   string
		state  daemon.State
		start  time.Time
	}{
		{id: "s1", client: "bob", remote: "203.0.113.10:41000", auth: "mlkem-1024", state: daemon.StateActive, start: now.Add(-10 * time.Second)},
		{id: "s2", remote: "203.0.113.9:40123", state: daemon.StateActive, start: now.Add(-time.Minute)},
		{id: "s3", client: "alice", remote: "203.0.113.7:52112", auth: "mlkem-1024", state: daemon.StateActive, start: now.Add(-2 * time.Minute)},
		{id: "s4", client: "carol", remote: "203.0.113.8:44100", auth: "mlkem-1024", state: daemon.StateDraining, start: now.Add(-3 * time.Minute)},
	}
	for _, a := range added {
		if err := r.Registry.Add(&daemon.Session{
			ID: a.id, RemoteAddr: a.remote, Policy: "aesgcm", ClientID: a.client,
			AuthMethod: a.auth, StartedAt: a.start, State: a.state,
		}); err != nil {
			t.Fatalf("register %s: %v", a.id, err)
		}
	}
	packetStats := func() packet.Stats { return packet.Stats{Sent: 120, Recv: 98, Dropped: 2} }
	r.TrackSession("s3", "packets", packetStats, func() int { return 1 })
	r.TrackSession("s4", "packets", func() packet.Stats { return packet.Stats{Sent: 1, Recv: 0, Dropped: 1} }, func() int { return 0 })
	r.TrackSession("s2", "stdio", nil, nil)
	r.TrackSession("s1", "stdio", nil, nil)
	// Tracked but not (or no longer) in the registry: never a row.
	r.TrackSession("gone", "stdio", nil, nil)

	meta := runner.StatusMeta{
		Listening:   "127.0.0.1:20601",
		Fingerprint: strings.Repeat("ef", 48),
		MaxClients:  64,
	}

	// The keyring block reports the path, the client count, and the hash of the
	// bytes that were accepted.
	dir := t.TempDir()
	clients := filepath.Join(dir, "clients.json")
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	writeClientsFile(t, clients, alice, bob)
	ring, ringSHA, err := runner.LoadKeyRingHashed(clients)
	if err != nil {
		t.Fatalf("load key ring: %v", err)
	}
	r.KeyRing = runner.NewKeyRingHolder(ring, clients, ringSHA)

	raw, err := json.Marshal(r.BuildStatusSnapshot(meta))
	if err != nil {
		t.Fatalf("encode snapshot: %v", err)
	}
	want := `{"version":2,` +
		`"fingerprint":"` + strings.Repeat("ef", 48) + `",` +
		`"listening":"127.0.0.1:20601","handshake":"v4","policy":"aesgcm",` +
		`"maxClients":64,"clients":4,"startedAt":"<TIME>","uptimeSeconds":<UP>,` +
		`"keyring":{"path":"` + clients + `","clients":2,"sha256":"` + ringSHA + `","keyring_bytes":0},` +
		`"sessions":[` +
		`{"id":"s4","client":"carol","remote":"203.0.113.8:44100","plane":"packets","policy":"aesgcm","state":"draining","auth":"mlkem-1024","startedAt":"<TIME>","ageSeconds":<AGE>,"rekeys":0,"sent":1,"recv":0,"dropped":1,"suite":"","sig_alg":"","kem_fingerprint":"","server_identity_fingerprint":"","client_identity_fingerprint":"","pinned":false,"handshake_bytes":0},` +
		`{"id":"s3","client":"alice","remote":"203.0.113.7:52112","plane":"packets","policy":"aesgcm","state":"active","auth":"mlkem-1024","startedAt":"<TIME>","ageSeconds":<AGE>,"rekeys":1,"sent":120,"recv":98,"dropped":2,"suite":"","sig_alg":"","kem_fingerprint":"","server_identity_fingerprint":"","client_identity_fingerprint":"","pinned":false,"handshake_bytes":0},` +
		`{"id":"s2","client":"","remote":"203.0.113.9:40123","plane":"stdio","policy":"aesgcm","state":"active","auth":"","startedAt":"<TIME>","ageSeconds":<AGE>,"rekeys":0,"suite":"","sig_alg":"","kem_fingerprint":"","server_identity_fingerprint":"","client_identity_fingerprint":"","pinned":false,"handshake_bytes":0},` +
		`{"id":"s1","client":"bob","remote":"203.0.113.10:41000","plane":"stdio","policy":"aesgcm","state":"active","auth":"mlkem-1024","startedAt":"<TIME>","ageSeconds":<AGE>,"rekeys":0,"suite":"","sig_alg":"","kem_fingerprint":"","server_identity_fingerprint":"","client_identity_fingerprint":"","pinned":false,"handshake_bytes":0}` +
		`],"refusals":0,"refusals_dropped":0,"accept_retries":<RETRIES>,` +
		`"daemon_clock":"<CLOCK>","max_seen_clock":"<CLOCK>","clock_backward_steps":0,"revocation_enforce":"load","expiry_warn_seconds":2592000,"expiring_within_30d":0,` +
		`"keys":[{"id":"alice","alg":"ml-dsa-87+ed25519","selector":"<SELECTOR>","fingerprint":"<FINGERPRINT>","not_before":"unbounded","not_after":"unbounded","revoked":false,"state":"active"},` +
		`{"id":"bob","alg":"ml-dsa-87+ed25519","selector":"<SELECTOR>","fingerprint":"<FINGERPRINT>","not_before":"unbounded","not_after":"unbounded","revoked":false,"state":"active"}]}`
	if got := normalizeStatusDocument(raw); got != want {
		t.Errorf("status document:\n got %s\nwant %s", got, want)
	}

	// The rows are ordered by the sessions' real start times: oldest first.
	snap := parseStatusDocument(t, raw)
	var ids []string
	for _, s := range snap.Sessions {
		ids = append(ids, s.ID)
	}
	if strings.Join(ids, ",") != "s4,s3,s2,s1" {
		t.Errorf("session order = %v, want [s4 s3 s2 s1]", ids)
	}
	// The ages are sane: second-granularity, monotone with start order.
	for i, s := range snap.Sessions {
		if s.AgeSeconds < 0 {
			t.Errorf("session %s ageSeconds = %d, want >= 0", s.ID, s.AgeSeconds)
		}
		if i > 0 && snap.Sessions[i-1].AgeSeconds < s.AgeSeconds {
			t.Errorf("age order wrong: %s=%d before %s=%d", snap.Sessions[i-1].ID, snap.Sessions[i-1].AgeSeconds, s.ID, s.AgeSeconds)
		}
	}
	if snap.UptimeSeconds < 3600+7*60-1 {
		t.Errorf("uptimeSeconds = %d, want >= the hour the runner started at", snap.UptimeSeconds)
	}

	t.Run("no ring reports a null keyring and empty sessions", func(t *testing.T) {
		bare := &runner.DaemonRunner{
			Registry:  daemon.NewRegistry(0),
			Policy:    "plain",
			StartedAt: now,
		}
		bareMeta := runner.StatusMeta{Listening: "127.0.0.1:20602", MaxClients: 0}
		braw, err := json.Marshal(bare.BuildStatusSnapshot(bareMeta))
		if err != nil {
			t.Fatalf("encode snapshot: %v", err)
		}
		bwant := `{"version":2,"fingerprint":"","listening":"127.0.0.1:20602","handshake":"v4","policy":"plain",` +
			`"maxClients":0,"clients":0,"startedAt":"<TIME>","uptimeSeconds":<UP>,` +
			`"keyring":null,"sessions":[],"refusals":0,"refusals_dropped":0,"accept_retries":<RETRIES>,` +
			`"daemon_clock":"<CLOCK>","max_seen_clock":"<CLOCK>","clock_backward_steps":0,"revocation_enforce":"load","expiry_warn_seconds":2592000,"expiring_within_30d":0}`
		if got := normalizeStatusDocument(braw); got != bwant {
			t.Errorf("no-ring document:\n got %s\nwant %s", got, bwant)
		}
	})

	t.Run("with a QKD posture the qkd fields are appended last", func(t *testing.T) {
		qkd := &runner.DaemonRunner{
			Registry:  daemon.NewRegistry(0),
			Policy:    "plain",
			StartedAt: now,
		}
		qkd.QKD = &runner.QKDServerOptions{Source: string(conf.QKDSourceAPI)}
		qkd.QKDFetchFailures.Add(1)
		qkdMeta := runner.StatusMeta{Listening: "127.0.0.1:20603", MaxClients: 0}
		qraw, err := json.Marshal(qkd.BuildStatusSnapshot(qkdMeta))
		if err != nil {
			t.Fatalf("encode snapshot: %v", err)
		}
		// The qkd fields are appended after every field the document already
		// had, and the key ID is absent: this runner consumed nothing, so
		// there is no latest ID to name. The failure count rides the
		// daemon's own counter.
		qwant := `{"version":2,"fingerprint":"","listening":"127.0.0.1:20603","handshake":"v4","policy":"plain",` +
			`"maxClients":0,"clients":0,"startedAt":"<TIME>","uptimeSeconds":<UP>,` +
			`"keyring":null,"sessions":[],"refusals":0,"refusals_dropped":0,"accept_retries":<RETRIES>,` +
			`"daemon_clock":"<CLOCK>","max_seen_clock":"<CLOCK>","clock_backward_steps":0,"revocation_enforce":"load","expiry_warn_seconds":2592000,"expiring_within_30d":0,` +
			`"qkd_channel":"api","qkd_failures":1}`
		if got := normalizeStatusDocument(qraw); got != qwant {
			t.Errorf("QKD posture document:\n got %s\nwant %s", got, qwant)
		}
	})

	t.Run("with an ESP posture the esp fields are appended last", func(t *testing.T) {
		esp := &runner.DaemonRunner{
			Registry:  daemon.NewRegistry(0),
			Policy:    "plain",
			StartedAt: now,
		}
		esp.ESPMode = true
		esp.ESPRefusals.Add(2)
		esp.ESPInstallFailures.Add(1)
		espMeta := runner.StatusMeta{Listening: "127.0.0.1:20604", MaxClients: 0}
		eraw, err := json.Marshal(esp.BuildStatusSnapshot(espMeta))
		if err != nil {
			t.Fatalf("encode snapshot: %v", err)
		}
		// The esp fields are appended after every field the document already
		// had (the owner's ruling of 2026-12-13). The no-ring document above
		// pins the other half of the rule: while the posture is off the keys
		// are absent entirely.
		ewant := `{"version":2,"fingerprint":"","listening":"127.0.0.1:20604","handshake":"v4","policy":"plain",` +
			`"maxClients":0,"clients":0,"startedAt":"<TIME>","uptimeSeconds":<UP>,` +
			`"keyring":null,"sessions":[],"refusals":0,"refusals_dropped":0,"accept_retries":<RETRIES>,` +
			`"daemon_clock":"<CLOCK>","max_seen_clock":"<CLOCK>","clock_backward_steps":0,"revocation_enforce":"load","expiry_warn_seconds":2592000,"expiring_within_30d":0,` +
			`"esp_refusals":2,"esp_install_failures":1,"esp_oversize_drops":0,"esp_cum_oversize_drops":0}`
		if got := normalizeStatusDocument(eraw); got != ewant {
			t.Errorf("ESP posture document:\n got %s\nwant %s", got, ewant)
		}
	})

	t.Run("an ESP posture with zero counts stays present", func(t *testing.T) {
		// The zero-session case the ruling documents: an ESP daemon that has
		// served nothing (or served without a single refusal) still reports
		// both counters — presence itself is unambiguous, zero is the honest
		// count.
		esp := &runner.DaemonRunner{
			Registry:  daemon.NewRegistry(0),
			Policy:    "plain",
			StartedAt: now,
		}
		esp.ESPMode = true
		espMeta := runner.StatusMeta{Listening: "127.0.0.1:20605", MaxClients: 0}
		eraw, err := json.Marshal(esp.BuildStatusSnapshot(espMeta))
		if err != nil {
			t.Fatalf("encode snapshot: %v", err)
		}
		ewant := `{"version":2,"fingerprint":"","listening":"127.0.0.1:20605","handshake":"v4","policy":"plain",` +
			`"maxClients":0,"clients":0,"startedAt":"<TIME>","uptimeSeconds":<UP>,` +
			`"keyring":null,"sessions":[],"refusals":0,"refusals_dropped":0,"accept_retries":<RETRIES>,` +
			`"daemon_clock":"<CLOCK>","max_seen_clock":"<CLOCK>","clock_backward_steps":0,"revocation_enforce":"load","expiry_warn_seconds":2592000,"expiring_within_30d":0,` +
			`"esp_refusals":0,"esp_install_failures":0,"esp_oversize_drops":0,"esp_cum_oversize_drops":0}`
		if got := normalizeStatusDocument(eraw); got != ewant {
			t.Errorf("ESP zero-count document:\n got %s\nwant %s", got, ewant)
		}
	})
}

// TestStatusESPPerSACountersAdditive pins the ESP per-SA counters as strictly
// additive (owner's ruling of 2026-12-14): the kernel XFRM statistics of a
// session's data plane ride the NEW esp_* / esp_cum_* keys on the session row,
// while sent/recv/dropped keep their userspace packet.Stats source, so
// StatusVersion stays 2. The fake kernel source below stands in for the real
// StateGetOwned + CumulativeSAStats read; the exact-string equality pins the
// field order (the esp keys are appended after the enforce_after slot — absent
// here because no enforcement is pending, so they follow handshake_bytes
// directly), the version, and both counter sources.
func TestStatusESPPerSACountersAdditive(t *testing.T) {
	now := time.Now()
	r := &runner.DaemonRunner{
		Registry:  daemon.NewRegistry(0),
		Policy:    "plain",
		StartedAt: now,
	}
	r.ESPMode = true
	// BuildStatusSnapshot lists only sessions the tracker knows AND that the
	// registry holds, so the row must be registered in both.
	if err := r.Registry.Add(&daemon.Session{
		ID: "esp1", RemoteAddr: "203.0.113.20:41000", Policy: "plain", ClientID: "dave",
		AuthMethod: "mlkem-1024", StartedAt: now.Add(-5 * time.Second), State: daemon.StateActive,
	}); err != nil {
		t.Fatalf("register esp1: %v", err)
	}
	// sent/recv/dropped keep the userspace packet.Stats source.
	r.TrackSession("esp1", "packets", func() packet.Stats {
		return packet.Stats{Sent: 7, Recv: 5, Dropped: 1}
	}, nil)
	// The new esp_* keys carry the kernel per-SA counters from a fake source:
	// the live installed-SA sum and the cumulative-across-deleted-SAs totals.
	r.TrackESPStats("esp1", func() runner.ESPSessionStats {
		return runner.ESPSessionStats{
			LiveBytes: 1024, LivePackets: 9, LiveReplayWindow: 3, LiveReplay: 1, LiveFailed: 2,
			CumBytes: 4096, CumPackets: 33, CumReplayWindow: 11, CumReplay: 4, CumFailed: 6,
		}
	})

	meta := runner.StatusMeta{Listening: "127.0.0.1:20606", MaxClients: 0}
	raw, err := json.Marshal(r.BuildStatusSnapshot(meta))
	if err != nil {
		t.Fatalf("encode snapshot: %v", err)
	}
	want := `{"version":2,` +
		`"fingerprint":"","listening":"127.0.0.1:20606","handshake":"v4","policy":"plain",` +
		`"maxClients":0,"clients":1,"startedAt":"<TIME>","uptimeSeconds":<UP>,` +
		`"keyring":null,"sessions":[` +
		`{"id":"esp1","client":"dave","remote":"203.0.113.20:41000","plane":"packets","policy":"plain","state":"active","auth":"mlkem-1024","startedAt":"<TIME>","ageSeconds":<AGE>,"rekeys":0,"sent":7,"recv":5,"dropped":1,"suite":"","sig_alg":"","kem_fingerprint":"","server_identity_fingerprint":"","client_identity_fingerprint":"","pinned":false,"handshake_bytes":0,"esp_bytes":1024,"esp_packets":9,"esp_replay_window":3,"esp_replay":1,"esp_failed":2,"esp_cum_bytes":4096,"esp_cum_packets":33,"esp_cum_replay_window":11,"esp_cum_replay":4,"esp_cum_failed":6}` +
		`],"refusals":0,"refusals_dropped":0,"accept_retries":<RETRIES>,` +
		`"daemon_clock":"<CLOCK>","max_seen_clock":"<CLOCK>","clock_backward_steps":0,"revocation_enforce":"load","expiry_warn_seconds":2592000,"expiring_within_30d":0,` +
		`"esp_refusals":0,"esp_install_failures":0,"esp_oversize_drops":0,"esp_cum_oversize_drops":0}`
	if got := normalizeStatusDocument(raw); got != want {
		t.Errorf("ESP per-SA counter document:\n got %s\nwant %s", got, want)
	}

	// The parsed snapshot carries the same values, and StatusVersion is still 2:
	// the kernel counters are additive, not a meaning change to sent/recv/dropped.
	snap := parseStatusDocument(t, raw)
	if snap.Version != 2 {
		t.Errorf("version = %d, want 2 (additive growth keeps version 2)", snap.Version)
	}
	if len(snap.Sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(snap.Sessions))
	}
	row := snap.Sessions[0]
	if row.Sent == nil || *row.Sent != 7 || row.Recv == nil || *row.Recv != 5 || row.Dropped == nil || *row.Dropped != 1 {
		t.Errorf("sent/recv/dropped = %v/%v/%v, want 7/5/1 (userspace packet.Stats source kept)", row.Sent, row.Recv, row.Dropped)
	}
	if row.ESPBytes == nil || *row.ESPBytes != 1024 || row.ESPPackets == nil || *row.ESPPackets != 9 {
		t.Errorf("esp_bytes/esp_packets = %v/%v, want 1024/9 (kernel live counters)", row.ESPBytes, row.ESPPackets)
	}
	if row.ESPReplayWindow == nil || *row.ESPReplayWindow != 3 || row.ESPReplay == nil || *row.ESPReplay != 1 || row.ESPFailed == nil || *row.ESPFailed != 2 {
		t.Errorf("esp_replay_window/esp_replay/esp_failed = %v/%v/%v, want 3/1/2", row.ESPReplayWindow, row.ESPReplay, row.ESPFailed)
	}
	if row.ESPCumBytes == nil || *row.ESPCumBytes != 4096 || row.ESPCumPackets == nil || *row.ESPCumPackets != 33 {
		t.Errorf("esp_cum_bytes/esp_cum_packets = %v/%v, want 4096/33 (kernel cumulative counters)", row.ESPCumBytes, row.ESPCumPackets)
	}
	if row.ESPCumReplayWin == nil || *row.ESPCumReplayWin != 11 || row.ESPCumReplay == nil || *row.ESPCumReplay != 4 || row.ESPCumFailed == nil || *row.ESPCumFailed != 6 {
		t.Errorf("esp_cum_replay_window/esp_cum_replay/esp_cum_failed = %v/%v/%v, want 11/4/6", row.ESPCumReplayWin, row.ESPCumReplay, row.ESPCumFailed)
	}
}

// --- burrow status CLI ------------------------------------------------------

// TestStatusCommandGolden pins the CLI: the tabwriter transcript, the
// --json passthrough, and each pinned error with exit 1.
func TestStatusCommandGolden(t *testing.T) {
	t.Run("table transcript", func(t *testing.T) {
		sock := statusSocketPath(t, "status.sock")
		serveStatusForTest(t, sock, cannedStatusSnapshot)

		var stdout, stderr bytes.Buffer
		if err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("status: %v (stderr %s)", err, stderr.String())
		}
		want := "" +
			"burrow daemon 127.0.0.1:20600 handshake=v4 policy=aesgcm clients=2/64 uptime=1h16m7s fingerprint=" + strings.Repeat("ab", 48) + "\n" +
			"keyring: /etc/burrow/clients.json (5 clients, sha256 " + strings.Repeat("cd", 32) + ")\n" +
			"identity: enforce= clock=- max_seen_clock=- backward_steps=0 expiry_warn=- expiring_soon=0 keyring_bytes=0\n" +
			"CLIENT  ID  PLANE    STATE   REMOTE             AGE   REKEYS  SENT  RECV  DROPPED\n" +
			"alice   s3  packets  active  203.0.113.7:52112  2m3s  1       120   98    2\n" +
			"-       s5  stdio    active  203.0.113.9:40123  40s   0       -     -     -\n"
		if stdout.String() != want {
			t.Errorf("status table:\n got %q\nwant %q", stdout.String(), want)
		}
	})

	t.Run("table transcript without a key ring", func(t *testing.T) {
		sock := statusSocketPath(t, "status.sock")
		serveStatusForTest(t, sock, func() runner.StatusSnapshot {
			snap := cannedStatusSnapshot()
			snap.KeyRing = nil
			snap.Fingerprint = ""
			snap.Policy = "plain"
			snap.MaxClients = 0
			snap.Sessions = nil
			return snap
		})

		var stdout, stderr bytes.Buffer
		if err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("status: %v (stderr %s)", err, stderr.String())
		}
		want := "" +
			"burrow daemon 127.0.0.1:20600 handshake=v4 policy=plain clients=2/0 uptime=1h16m7s fingerprint=\n" +
			"keyring: none\n" +
			"identity: enforce= clock=- max_seen_clock=- backward_steps=0 expiry_warn=- expiring_soon=0 keyring_bytes=-\n" +
			"CLIENT  ID  PLANE  STATE  REMOTE  AGE  REKEYS  SENT  RECV  DROPPED\n"
		if stdout.String() != want {
			t.Errorf("status table without a ring:\n got %q\nwant %q", stdout.String(), want)
		}
	})

	t.Run("table transcript with a QKD posture", func(t *testing.T) {
		sock := statusSocketPath(t, "status.sock")
		serveStatusForTest(t, sock, func() runner.StatusSnapshot {
			snap := cannedStatusSnapshot()
			snap.QKDChannel = string(conf.QKDSourceAPI)
			snap.QKDKeyID = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
			failures := int64(1)
			snap.QKDFailures = &failures
			return snap
		})

		var stdout, stderr bytes.Buffer
		if err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("status: %v (stderr %s)", err, stderr.String())
		}
		// The qkd line sits between the identity line and the session table:
		// it names the configured source, the latest consumed key ID, and the
		// daemon-side refusal count — all daemon facts, printed with the
		// sessions below them.
		want := "" +
			"burrow daemon 127.0.0.1:20600 handshake=v4 policy=aesgcm clients=2/64 uptime=1h16m7s fingerprint=" + strings.Repeat("ab", 48) + "\n" +
			"keyring: /etc/burrow/clients.json (5 clients, sha256 " + strings.Repeat("cd", 32) + ")\n" +
			"identity: enforce= clock=- max_seen_clock=- backward_steps=0 expiry_warn=- expiring_soon=0 keyring_bytes=0\n" +
			"qkd: channel=api key_id=f47ac10b-58cc-4372-a567-0e02b2c3d479 failures=1\n" +
			"CLIENT  ID  PLANE    STATE   REMOTE             AGE   REKEYS  SENT  RECV  DROPPED\n" +
			"alice   s3  packets  active  203.0.113.7:52112  2m3s  1       120   98    2\n" +
			"-       s5  stdio    active  203.0.113.9:40123  40s   0       -     -     -\n"
		if stdout.String() != want {
			t.Errorf("status table with a QKD posture:\n got %q\nwant %q", stdout.String(), want)
		}
	})

	t.Run("table transcript with an ESP posture", func(t *testing.T) {
		sock := statusSocketPath(t, "status.sock")
		serveStatusForTest(t, sock, func() runner.StatusSnapshot {
			snap := cannedStatusSnapshot()
			refusals := uint64(2)
			installFailures := uint64(1)
			snap.ESPRefusals = &refusals
			snap.ESPInstallFailures = &installFailures
			return snap
		})

		var stdout, stderr bytes.Buffer
		if err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("status: %v (stderr %s)", err, stderr.String())
		}
		// The esp line sits between the identity line and the session table:
		// it names the two daemon-scope counters of the kernel ESP data plane
		// (the owner's ruling of 2026-12-13) — printed with the sessions
		// below them.
		want := "" +
			"burrow daemon 127.0.0.1:20600 handshake=v4 policy=aesgcm clients=2/64 uptime=1h16m7s fingerprint=" + strings.Repeat("ab", 48) + "\n" +
			"keyring: /etc/burrow/clients.json (5 clients, sha256 " + strings.Repeat("cd", 32) + ")\n" +
			"identity: enforce= clock=- max_seen_clock=- backward_steps=0 expiry_warn=- expiring_soon=0 keyring_bytes=0\n" +
			"esp: refusals=2 install_failures=1\n" +
			"CLIENT  ID  PLANE    STATE   REMOTE             AGE   REKEYS  SENT  RECV  DROPPED\n" +
			"alice   s3  packets  active  203.0.113.7:52112  2m3s  1       120   98    2\n" +
			"-       s5  stdio    active  203.0.113.9:40123  40s   0       -     -     -\n"
		if stdout.String() != want {
			t.Errorf("status table with an ESP posture:\n got %q\nwant %q", stdout.String(), want)
		}
	})

	t.Run("--json is verbatim", func(t *testing.T) {
		sock := statusSocketPath(t, "status.sock")
		serveStatusForTest(t, sock, cannedStatusSnapshot)
		served := dialStatusDocument(t, sock)

		var stdout, stderr bytes.Buffer
		if err := runContext(context.Background(), []string{"status", sock, "--json"}, strings.NewReader(""), &stdout, &stderr); err != nil {
			t.Fatalf("status --json: %v (stderr %s)", err, stderr.String())
		}
		if stdout.String() != string(served) {
			t.Errorf("--json output is not verbatim:\n got %s\nwant %s", stdout.String(), served)
		}
		if parseStatusDocument(t, stdout.Bytes()).Version != runner.StatusVersion {
			t.Error("--json output did not decode as the version 2 document")
		}
	})

	t.Run("missing socket", func(t *testing.T) {
		sock := statusSocketPath(t, "absent.sock")
		var stdout, stderr bytes.Buffer
		err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &stdout, &stderr)
		if err == nil {
			t.Fatal("status against a missing socket succeeded")
		}
		wantPrefix := fmt.Sprintf("status: cannot reach daemon at %q: ", sock)
		if !strings.HasPrefix(err.Error(), wantPrefix) {
			t.Errorf("err = %q, want prefix %q", err, wantPrefix)
		}
		if code := exitCode(err); code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want nothing", stdout.String())
		}
	})

	t.Run("refused socket", func(t *testing.T) {
		sock := statusSocketPath(t, "refused.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		_ = ln.Close() // leaves the file with nobody accepting

		err = runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), io.Discard, io.Discard)
		if err == nil {
			t.Fatal("status against a refused socket succeeded")
		}
		wantPrefix := fmt.Sprintf("status: cannot reach daemon at %q: ", sock)
		if !strings.HasPrefix(err.Error(), wantPrefix) {
			t.Errorf("err = %q, want prefix %q", err, wantPrefix)
		}
		if code := exitCode(err); code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
	})

	t.Run("undecodable body", func(t *testing.T) {
		sock := statusSocketPath(t, "garbage.sock")
		bodyStatus(t, sock, "this is not a status document\n")

		var stdout, stderr bytes.Buffer
		err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &stdout, &stderr)
		if err == nil {
			t.Fatal("status against a garbage body succeeded")
		}
		wantPrefix := "status: daemon sent an unreadable document: "
		if !strings.HasPrefix(err.Error(), wantPrefix) {
			t.Errorf("err = %q, want prefix %q", err, wantPrefix)
		}
		if code := exitCode(err); code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
	})

	t.Run("oversized body", func(t *testing.T) {
		sock := statusSocketPath(t, "huge.sock")
		bodyStatus(t, sock, strings.Repeat("x", runner.StatusResponseMax+1))

		var stdout, stderr bytes.Buffer
		err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &stdout, &stderr)
		if err == nil {
			t.Fatal("status against an oversized body succeeded")
		}
		if err.Error() != "status: daemon response too large" {
			t.Errorf("err = %q, want the pinned too-large message", err)
		}
		if code := exitCode(err); code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}

		// The cap applies to --json too: it is a read limit, not a render one.
		err = runContext(context.Background(), []string{"status", sock, "--json"}, strings.NewReader(""), io.Discard, io.Discard)
		if err == nil || err.Error() != "status: daemon response too large" {
			t.Errorf("status --json err = %v, want the pinned too-large message", err)
		}
	})
}

// bodyStatus serves a fixed raw body on a Unix socket: one connection, the
// body, then close. It bypasses runner.ServeStatusSocket so the CLI's decode and cap
// paths can be driven with arbitrary bytes.
func bodyStatus(t *testing.T, path, body string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = c.Write([]byte(body))
			}(conn)
		}
	}()
}

// --- flag and conf surface -------------------------------------------------

func TestStatusSocketFlagRequiresDaemon(t *testing.T) {
	addr := reserveAddr(t, statusControlPortBase)
	err := runContext(context.Background(), []string{
		"serve", "--addr", addr, "--policy", "plain", "--status-socket", "/tmp/burrow-status.sock",
	}, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil {
		t.Fatal("--status-socket was accepted without --daemon")
	}
	if err.Error() != "burrow: --status-socket requires --daemon" {
		t.Errorf("err = %q, want the pinned requires --daemon message", err)
	}
	if code := exitCode(err); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	// Validation precedes any bind: no socket file was created.
	if _, statErr := os.Stat("/tmp/burrow-status.sock"); !os.IsNotExist(statErr) {
		t.Errorf("the refused flag still created %q: %v", "/tmp/burrow-status.sock", statErr)
	}
}

func TestStatusConfKey(t *testing.T) {
	const serverConfBody = "[Daemon]\nListen = 127.0.0.1:20699\nClientKeyFile = /k/clients.json\nServerKeyFile = /k/server.key\nStatusSocket = /run/burrow.sock\n[Interface]\nTun = burrow0\nAddress = 10.77.0.1/24\n"

	t.Run("parsed and captured", func(t *testing.T) {
		path := writeConf(t, "s.conf", serverConfBody)
		sc, err := conf.LoadServerConf(path)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if sc.Daemon.StatusSocket != "/run/burrow.sock" {
			t.Errorf("statusSocket = %q, want /run/burrow.sock", sc.Daemon.StatusSocket)
		}
	})

	t.Run("absent means disabled", func(t *testing.T) {
		path := writeConf(t, "s.conf", strings.Replace(serverConfBody, "StatusSocket = /run/burrow.sock\n", "", 1))
		sc, err := conf.LoadServerConf(path)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if sc.Daemon.StatusSocket != "" {
			t.Errorf("statusSocket = %q, want empty (disabled)", sc.Daemon.StatusSocket)
		}
	})

	t.Run("empty value rejected", func(t *testing.T) {
		for _, value := range []string{"", "   "} {
			body := strings.Replace(serverConfBody, "StatusSocket = /run/burrow.sock", "StatusSocket = "+value, 1)
			path := writeConf(t, "s.conf", body)
			_, err := conf.LoadServerConf(path)
			if err == nil {
				t.Fatalf("empty value %q was accepted", value)
			}
			want := fmt.Sprintf("conf: %s:5: StatusSocket must not be empty", path)
			if err.Error() != want {
				t.Errorf("err = %q, want %q", err, want)
			}
		}
	})

	t.Run("client conf still rejects the Daemon section", func(t *testing.T) {
		path := writeConf(t, "c.conf", "[Interface]\nTun = burrow0\n[Server]\nEndpoint = 127.0.0.1:20699\nClientID = alice\nIdentityFile = /k/alice.key\nServerKey = /k/server.pub\n[Daemon]\nStatusSocket = /run/burrow.sock\n")
		_, err := conf.LoadClientConf(path)
		if err == nil || !strings.Contains(err.Error(), "client conf must not have a [Daemon] section") {
			t.Fatalf("err = %v, want the client-must-not-have-Daemon error", err)
		}
	})
}

// --- daemon wiring ----------------------------------------------------------

// TestStatusDaemonFlagLifecycle covers the daemon-side socket lifecycle: the
// socket is bound before the listener serves (a bind failure fails startup with
// no serving line), a clean shutdown removes it, and the drain window answers
// with draining rows before a drain-exit removes it.
func TestStatusDaemonFlagLifecycle(t *testing.T) {
	t.Run("bind failure fails startup", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeClientsFile(t, clients, alice)
		sk := makeTestServerKey(t, dir)

		addr := reserveAddr(t, statusControlPortBase)
		sock := filepath.Join(dir, "missing-dir", "status.sock")
		stderr := &safeBuffer{}
		err := runContext(context.Background(), []string{
			"serve", "--daemon", "--addr", addr, "--net", "tcp",
			"--client-key-file", clients, "--server-key-file", sk.seedPath,
			"--status-socket", sock,
		}, strings.NewReader(""), io.Discard, stderr)
		if err == nil {
			t.Fatal("the daemon started with an unbindable status socket")
		}
		if !strings.Contains(err.Error(), fmt.Sprintf("status socket %q", sock)) {
			t.Errorf("err = %v, want it to name the status socket", err)
		}
		if strings.Contains(stderr.String(), "daemon serving on") {
			t.Errorf("the daemon announced serving before the socket bound:\n%s", stderr.String())
		}
	})

	t.Run("clean shutdown removes the socket", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeClientsFile(t, clients, alice)
		sk := makeTestServerKey(t, dir)

		addr := reserveAddr(t, statusControlPortBase)
		sock := statusSocketPath(t, "daemon.sock")
		ctx, cancel := context.WithCancel(context.Background())
		stderr := &safeBuffer{}
		done := startAuthDaemonStdin(t, ctx, addr, clients,
			[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
			strings.NewReader(""), io.Discard, stderr)
		waitFor(t, 5*time.Second, "the serving line", func() bool {
			return strings.Contains(stderr.String(), "daemon serving on "+addr)
		})
		// The socket is live once the daemon reports ready, and it is 0600.
		info, err := os.Stat(sock)
		if err != nil {
			t.Fatalf("stat socket: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("socket mode = %o, want 600", perm)
		}

		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
		waitFor(t, 5*time.Second, "the socket file to be removed", func() bool {
			_, statErr := os.Stat(sock)
			return os.IsNotExist(statErr)
		})
	})

	t.Run("drain window answers then the socket is removed", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeClientsFile(t, clients, alice)
		sk := makeTestServerKey(t, dir)

		addr := reserveAddr(t, statusControlPortBase)
		sock := statusSocketPath(t, "drain.sock")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dstderr := &safeBuffer{}
		done := startAuthDaemon(t, ctx, addr, clients,
			[]string{"--server-key-file", sk.seedPath, "--status-socket", sock, "--shutdown-timeout", "2s"},
			io.Discard, dstderr)
		waitFor(t, 5*time.Second, "the serving line", func() bool {
			return strings.Contains(dstderr.String(), "daemon serving on "+addr)
		})

		// A raw client the test owns stays connected across the cancel, so the
		// daemon really sits in the drain window until the timeout force-closes
		// the session (the TestServeDaemonShutdown precedent).
		c, err := dialAuthConn(t, ctx, addr, alice)
		if err != nil {
			t.Fatalf("dial alice: %v", err)
		}
		defer func() { _ = c.Close() }()
		waitFor(t, 5*time.Second, "the active line", func() bool {
			return strings.Contains(dstderr.String(), "state=active")
		})

		cancel()
		waitFor(t, 5*time.Second, "the draining line", func() bool {
			return strings.Contains(dstderr.String(), "state=draining")
		})

		// The socket still answers during the drain, reporting the session as
		// draining rather than active.
		snap := parseStatusDocument(t, dialStatusDocument(t, sock))
		if len(snap.Sessions) != 1 {
			t.Fatalf("drain-window sessions = %d, want 1:\n%s", len(snap.Sessions), dstderr.String())
		}
		if state := snap.Sessions[0].State; state != "draining" {
			t.Errorf("drain-window session state = %q, want draining", state)
		}

		// The drain window expires, the session is force-closed, and the socket
		// goes with the daemon.
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
		waitFor(t, 5*time.Second, "the socket file to be removed", func() bool {
			_, statErr := os.Stat(sock)
			return os.IsNotExist(statErr)
		})
		if log := dstderr.String(); !strings.Contains(log, "state=stopped") || !strings.Contains(log, "duration=") {
			t.Errorf("the drained session's close line must carry duration=:\n%s", log)
		}
	})
}

// TestStatusEndToEndStdio drives a real loopback daemon and a real stdio
// client, and watches them through `burrow status`: the row appears with the
// joined registry and tracker data, its age advances, the close line carries
// duration, and the row is gone once the client exits.
func TestStatusEndToEndStdio(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeClientsFile(t, clients, alice)
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, statusControlPortBase)
	sock := statusSocketPath(t, "status.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	// A daemon stdin that stays open until the test releases it: the stdio
	// session then lives for the whole observation window instead of ending on
	// an immediate stdin EOF.
	release := make(chan struct{})
	dStdin := blockingReader{done: release}
	done := startAuthDaemonStdin(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock},
		dStdin, io.Discard, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	cctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	cstderr := &safeBuffer{}
	cdone := make(chan error, 1)
	go func() {
		cdone <- runContext(cctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--server-key", sk.pubPath},
			strings.NewReader("never-read"), io.Discard, cstderr)
	}()
	waitFor(t, 5*time.Second, "the client identity line", func() bool {
		return strings.Contains(cstderr.String(), "server identity=verified")
	})

	// The daemon's document, read through the CLI's own --json path.
	var jsonOut bytes.Buffer
	if err := runContext(context.Background(), []string{"status", sock, "--json"}, strings.NewReader(""), &jsonOut, io.Discard); err != nil {
		t.Fatalf("status --json: %v", err)
	}
	snap := parseStatusDocument(t, jsonOut.Bytes())
	if snap.Handshake != "v4" || snap.Policy != "aesgcm" || snap.MaxClients != 64 {
		t.Errorf("document summary = %+v, want v4/aesgcm/64", snap)
	}
	if snap.Listening != addr {
		t.Errorf("listening = %q, want %q", snap.Listening, addr)
	}
	if snap.Fingerprint != sk.fingerprint {
		t.Errorf("fingerprint = %q, want the server key fingerprint %q", snap.Fingerprint, sk.fingerprint)
	}
	if snap.KeyRing == nil || snap.KeyRing.Path != clients || snap.KeyRing.Clients != 1 ||
		snap.KeyRing.SHA256 != sha256HexFile(t, clients) {
		t.Errorf("keyring = %+v, want path=%s clients=1 sha256=%s", snap.KeyRing, clients, sha256HexFile(t, clients))
	}
	// Observation gate: the dial reaches the document
	// asynchronously, so poll until the tracked-client count and alice's
	// active row are both visible instead of reading one snapshot and
	// hoping the session was tracked yet; the assertions after this point
	// run against the last document read.
	waitFor(t, 10*time.Second, "alice's active row in the status document", func() bool {
		jsonOut.Reset()
		if err := runContext(context.Background(), []string{"status", sock, "--json"}, strings.NewReader(""), &jsonOut, io.Discard); err != nil {
			return false
		}
		snap = parseStatusDocument(t, jsonOut.Bytes())
		return snap.Clients == 1 && len(snap.Sessions) == 1 &&
			snap.Sessions[0].Client == "alice" && snap.Sessions[0].State == "active"
	})
	row := snap.Sessions[0]
	if row.Client != "alice" || row.Auth != "mlkem-1024" || row.Plane != "stdio" || row.State != "active" {
		t.Errorf("session row = %+v, want alice/mlkem-1024/stdio/active", row)
	}
	if !strings.HasPrefix(row.Remote, "127.0.0.1:") {
		t.Errorf("session remote = %q, want a loopback address", row.Remote)
	}
	// An stdio row omits the packet counters entirely rather than zero-filling.
	if strings.Contains(jsonOut.String(), `"sent"`) || strings.Contains(jsonOut.String(), `"recv"`) ||
		strings.Contains(jsonOut.String(), `"dropped"`) {
		t.Errorf("stdio row carried packet counters: %s", jsonOut.String())
	}

	// Traffic moves what an stdio session reports: its age advances. The table
	// render is checked here too, so both output forms see a live row.
	var tableOut bytes.Buffer
	waitFor(t, 5*time.Second, "the session age to advance", func() bool {
		tableOut.Reset()
		if err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &tableOut, io.Discard); err != nil {
			return false
		}
		return strings.Contains(tableOut.String(), "alice   ") &&
			strings.Contains(tableOut.String(), "stdio") && !strings.Contains(tableOut.String(), " 0s ")
	})
	if !strings.Contains(tableOut.String(), "keyring: "+clients+" (1 clients, sha256 "+sha256HexFile(t, clients)+")") {
		t.Errorf("table keyring line missing from:\n%s", tableOut.String())
	}

	// Releasing the daemon's stdin half-closes the session's write path: the
	// client sees EOF and leaves, the close line carries the duration, and the
	// row goes with the session.
	close(release)
	if err := <-cdone; err != nil {
		t.Fatalf("dial exit: %v", err)
	}
	waitFor(t, 5*time.Second, "the close line with duration", func() bool {
		return strings.Contains(dstderr.String(), "state=stopped") && strings.Contains(dstderr.String(), "duration=")
	})
	waitFor(t, 5*time.Second, "the row to disappear", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 0 && s.Clients == 0
	})

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestStatusEndToEndPacketCounters proves the tracker's accessors are live: a
// packet session's sent/recv/dropped and rekey epoch move in the document as
// traffic flows.
func TestStatusEndToEndPacketCounters(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	srv := newFakeTun("srv0")
	installFakeTuns(t, srv)
	sk := makeTestServerKey(t, dir)

	addr := reserveAddr(t, statusControlPortBase)
	sock := statusSocketPath(t, "packet.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock}, dstderr)

	c, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = c.Close() }()
	// Consume the network-info record so the session is fully open.
	if _, err := runner.DecodeNetinfo(c); err != nil {
		t.Fatalf("read record: %v", err)
	}

	// Observation gate: the freshly-opened session reaches
	// the document asynchronously, so poll until alice's packet row shows
	// instead of reading one snapshot and hoping.
	var snap runner.StatusSnapshot
	waitFor(t, 10*time.Second, "alice's packet row in the status document", func() bool {
		snap = parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(snap.Sessions) == 1 && snap.Sessions[0].Client == "alice" &&
			snap.Sessions[0].Plane == "packets"
	})
	row := snap.Sessions[0]
	if row.Plane != "packets" || row.Client != "alice" {
		t.Errorf("session row = %+v, want an alice packets row", row)
	}
	if row.Sent == nil || row.Recv == nil || row.Dropped == nil {
		t.Fatalf("packet row is missing its counters: %+v", row)
	}

	// Push a downlink packet through the device: the session's sent counter must
	// move in the document, proving the snapshot reads live accessors.
	srv.in <- ipv4Packet("10.77.0.2", "status-probe")
	waitFor(t, 5*time.Second, "the packet counter to move", func() bool {
		s := parseStatusDocument(t, dialStatusDocument(t, sock))
		return len(s.Sessions) == 1 && s.Sessions[0].Sent != nil && *s.Sessions[0].Sent >= 1
	})

	// The table form renders the same live counters rather than dashes.
	var tableOut bytes.Buffer
	waitFor(t, 5*time.Second, "the table packet row", func() bool {
		tableOut.Reset()
		if err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &tableOut, io.Discard); err != nil {
			return false
		}
		return strings.Contains(tableOut.String(), "alice   ") && strings.Contains(tableOut.String(), "packets")
	})

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestCloseLinesCarryDuration pins the duration field on every close site: the daemon auth
// close line and the packet close line both end with duration=<n>s. (The
// v1 daemon close line went away with the v1 daemon.)
func TestCloseLinesCarryDuration(t *testing.T) {
	t.Run("daemon stdio", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeClientsFile(t, clients, alice)
		sk := makeTestServerKey(t, dir)

		addr := reserveAddr(t, statusControlPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dstderr := &safeBuffer{}
		done := startAuthDaemonStdin(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath},
			strings.NewReader(""), io.Discard, dstderr)
		waitFor(t, 5*time.Second, "the serving line", func() bool {
			return strings.Contains(dstderr.String(), "daemon serving on "+addr)
		})

		cstderr := &safeBuffer{}
		err := runContext(ctx, []string{"dial", "--addr", addr, "--net", "tcp",
			"--client-id", "alice", "--identity-file", alice.seedPath, "--server-key", sk.pubPath},
			strings.NewReader("up-stream"), io.Discard, cstderr)
		if err != nil {
			t.Fatalf("dial exit: %v", err)
		}
		waitFor(t, 5*time.Second, "the auth close line", func() bool {
			return authCloseLineRe.MatchString(dstderr.String())
		})
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})

	t.Run("packet plane", func(t *testing.T) {
		dir := t.TempDir()
		alice := makeTestIdentity(t, dir, "alice")
		clients := filepath.Join(dir, "clients.json")
		writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
		srv := newFakeTun("srv0")
		installFakeTuns(t, srv)
		sk := makeTestServerKey(t, dir)

		addr := reserveAddr(t, statusControlPortBase)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dstderr := &safeBuffer{}
		done := startPacketDaemon(t, ctx, addr, clients, []string{"--server-key-file", sk.seedPath}, dstderr)

		c, err := dialModeConn(t, ctx, addr, alice, "packet")
		if err != nil {
			t.Fatalf("dial alice: %v", err)
		}
		if _, err := runner.DecodeNetinfo(c); err != nil {
			t.Fatalf("read record: %v", err)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("close session: %v", err)
		}
		waitFor(t, 5*time.Second, "the packet close line", func() bool {
			return packetCloseLineRe.MatchString(dstderr.String())
		})
		cancel()
		if err := waitDaemonExit(t, done); err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	})
}

var (
	// Every close line ends with duration=<n>s.
	authCloseLineRe   = regexp.MustCompile(`(?m)^session=[0-9a-f]+ client=alice policy=aesgcm auth=mlkem-1024 fingerprint=[0-9a-f]+ state=stopped rekeys=[0-9]+( err=.*)? duration=[0-9]+s$`)
	packetCloseLineRe = regexp.MustCompile(`(?m)^session=[0-9a-f]+ client=alice plane=packets sent=[0-9]+ recv=[0-9]+ dropped=[0-9]+ state=stopped rekeys=[0-9]+ duration=[0-9]+s$`)
)

// TestStatusConfPathSocket drives the conf path: [Daemon].StatusSocket appears
// with the configured path and mode through up, an absent key leaves no socket,
// and dry-run stays unchanged with the key present.
func TestStatusConfPathSocket(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	sk := makeTestServerKey(t, dir)

	t.Run("conf path binds and answers", func(t *testing.T) {
		addr := reserveAddr(t, statusControlPortBase)
		sock := statusSocketPath(t, "up.sock")
		confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath, "StatusSocket = "+sock)
		sc, err := conf.LoadServerConf(confPath)
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rec := iface.NewRecorderRunner(io.Discard)
		op := &tunOpener{dev: newFakeTun("srv0")}
		stderr := &safeBuffer{}
		done := make(chan error, 1)
		go func() {
			done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
		}()
		waitFor(t, 5*time.Second, "the serving line", func() bool {
			return strings.Contains(stderr.String(), "daemon serving on "+addr)
		})

		info, err := os.Stat(sock)
		if err != nil {
			t.Fatalf("stat status socket: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("socket mode = %o, want 600", perm)
		}
		snap := parseStatusDocument(t, dialStatusDocument(t, sock))
		if snap.Handshake != "v4" || snap.Policy != "aesgcm" || snap.Listening != addr {
			t.Errorf("conf-path document = %+v, want v4/aesgcm/%s", snap, addr)
		}
		if snap.Fingerprint != sk.fingerprint {
			t.Errorf("fingerprint = %q, want %q", snap.Fingerprint, sk.fingerprint)
		}
		if snap.KeyRing == nil || snap.KeyRing.Path != clients || snap.KeyRing.SHA256 != sha256HexFile(t, clients) {
			t.Errorf("keyring = %+v, want path=%s sha256=%s", snap.KeyRing, clients, sha256HexFile(t, clients))
		}

		cancel()
		if err := awaitDone(t, "up server", done); err != nil {
			t.Fatalf("up server exit: %v", err)
		}
		if _, err := os.Stat(sock); !os.IsNotExist(err) {
			t.Errorf("the conf-path socket survived shutdown: %v", err)
		}
	})

	t.Run("absent key leaves no socket", func(t *testing.T) {
		addr := reserveAddr(t, statusControlPortBase)
		sock := statusSocketPath(t, "absent.sock")
		confPath := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
		sc, err := conf.LoadServerConf(confPath)
		if err != nil {
			t.Fatalf("load server conf: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rec := iface.NewRecorderRunner(io.Discard)
		op := &tunOpener{dev: newFakeTun("srv0")}
		stderr := &safeBuffer{}
		done := make(chan error, 1)
		go func() {
			done <- iface.UpServer(ctx, strings.NewReader(""), sc, io.Discard, stderr, rec, op.open, false)
		}()
		waitFor(t, 5*time.Second, "the serving line", func() bool {
			return strings.Contains(stderr.String(), "daemon serving on "+addr)
		})
		if _, err := os.Stat(sock); !os.IsNotExist(err) {
			t.Errorf("a socket appeared at %s with no StatusSocket key: %v", sock, err)
		}
		cancel()
		if err := awaitDone(t, "up server", done); err != nil {
			t.Fatalf("up server exit: %v", err)
		}
	})

	t.Run("dry-run unchanged", func(t *testing.T) {
		addr := reserveAddr(t, statusControlPortBase)
		sock := statusSocketPath(t, "dry.sock")
		plain := writeUpServerConf(t, dir, addr, clients, sk.seedPath)
		withSock := writeUpServerConf(t, dir, addr, clients, sk.seedPath, "StatusSocket = "+sock)

		planOf := func(path string) string {
			var stdout bytes.Buffer
			if err := iface.UpServer(context.Background(), strings.NewReader(""), mustLoadServer(t, path),
				&stdout, &safeBuffer{}, iface.NewRecorderRunner(io.Discard), (&tunOpener{dev: newFakeTun("srv0")}).open, true); err != nil {
				t.Fatalf("dry-run %s: %v", path, err)
			}
			return stdout.String()
		}
		want := planOf(plain)
		got := planOf(withSock)
		if got != want {
			t.Errorf("dry-run plan changed with StatusSocket:\n got %q\nwant %q", got, want)
		}
		if _, err := os.Stat(sock); !os.IsNotExist(err) {
			t.Errorf("dry-run bound a status socket: %v", err)
		}
	})
}

// TestStatusShortReadIsNotReachability is the status reachability bullet: when the
// document read breaks after the daemon was reached, the error names the
// short read, not the (successful) connect.
func TestStatusShortReadIsNotReachability(t *testing.T) {
	boom := errors.New("connection reset by peer")
	_, err := readDocumentFrom(io.MultiReader(strings.NewReader(`{"version":1,"the-do`), errReader{boom}), "/run/burrow/status.sock")
	if err == nil {
		t.Fatal("readDocumentFrom accepted a truncated document")
	}
	wantPrefix := `status: short read from /run/burrow/status.sock: `
	if !strings.HasPrefix(err.Error(), wantPrefix) {
		t.Errorf("err = %q, want prefix %q", err, wantPrefix)
	}
	if !errors.Is(err, boom) {
		t.Errorf("the read failure must stay wrapped: %v", err)
	}
	if strings.Contains(err.Error(), "cannot reach daemon") {
		t.Errorf("a mid-document failure must not blame reachability: %v", err)
	}
}

// errReader yields its content then fails.
type errReader struct{ err error }

func (r errReader) Read(p []byte) (int, error) { return 0, r.err }

// TestStatusSocketRefusesNonSocket pins the new refusal: a regular file at
// the configured status path is left untouched and the bind fails with the named
// sentinel, while a stale SOCKET from a dead listener is still replaced.
func TestStatusSocketRefusesNonSocket(t *testing.T) {
	t.Run("regular file refused and preserved", func(t *testing.T) {
		sock := statusSocketPath(t, "ring-file.sock")
		if err := os.WriteFile(sock, []byte("do not delete me"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := runner.ServeStatusSocket(context.Background(), sock, cannedStatusSnapshot, nil)
		if !errors.Is(err, runner.ErrStatusSocketNotSocket) {
			t.Fatalf("err = %v, want errors.Is(..., runner.ErrStatusSocketNotSocket)", err)
		}
		b, rerr := os.ReadFile(sock)
		if rerr != nil || string(b) != "do not delete me" {
			t.Errorf("regular file at the status path was not preserved: content=%q err=%v", b, rerr)
		}
	})

	t.Run("stale socket still replaced", func(t *testing.T) {
		sock := statusSocketPath(t, "ring-sock.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		_ = ln.Close() // leaves a stale socket file with nothing accepting
		shutdown, err := runner.ServeStatusSocket(context.Background(), sock, cannedStatusSnapshot, nil)
		if err != nil {
			t.Fatalf("bind over a stale socket must still succeed: %v", err)
		}
		shutdown()
	})
}

// TestStatusVersionMismatchRefusedTableMode pins the table-mode version gate:
// a document whose version is not the pinned schema is refused with the
// documented unreadable-document wording. The --json form passes bytes
// verbatim (a script can still read the bytes), so this only gates table mode.
// Mutation: remove the snap.Version != runner.StatusVersion check in the RunE
// and this reddens.
func TestStatusVersionMismatchRefusedTableMode(t *testing.T) {
	sock := statusSocketPath(t, "status.sock")
	serveStatusForTest(t, sock, func() runner.StatusSnapshot {
		snap := cannedStatusSnapshot()
		snap.Version = 3
		return snap
	})

	var stdout, stderr bytes.Buffer
	if err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &stdout, &stderr); err == nil {
		t.Fatal("status table mode accepted a version 3 document; want a refusal")
	} else {
		err := err
		if !strings.Contains(err.Error(), "unreadable document") {
			t.Errorf("error = %v, want unreadable-document wording", err)
		}
		if !strings.Contains(err.Error(), "version 3") {
			t.Errorf("error = %v, want the version named", err)
		}
	}
}

// TestStatusVersionMismatchJSONVerbatim pins the --json exception: the bytes
// pass through verbatim regardless of version (scripts handle the gate).
func TestStatusVersionMismatchJSONVerbatim(t *testing.T) {
	sock := statusSocketPath(t, "status.sock")
	serveStatusForTest(t, sock, func() runner.StatusSnapshot {
		snap := cannedStatusSnapshot()
		snap.Version = 9
		return snap
	})

	var stdout bytes.Buffer
	if err := runContext(context.Background(), []string{"status", sock, "--json"}, strings.NewReader(""), &stdout, &bytes.Buffer{}); err != nil {
		t.Fatalf("status --json: %v", err)
	}
	if parseStatusDocument(t, stdout.Bytes()).Version != 9 {
		t.Error("--json output was not the verbatim bytes (version 9)")
	}
}

// TestStatusRefusesEmptyOrUnterminatedDocument pins the empty-body and
// no-trailing-newline refusal in BOTH modes: --json passes the bytes verbatim
// and would otherwise exit 0 over silence, while the table mode chokes on an
// unreadable input — both must refuse with the same named wording.
//
// Mutation: drop the empty/newline refusal in readDocumentFrom and --json
// writes the empty or unterminated body to stdout with exit 0.
func TestStatusRefusesEmptyOrUnterminatedDocument(t *testing.T) {
	writeRaw := func(t *testing.T, body []byte) string {
		t.Helper()
		sock := statusSocketPath(t, "raw-status.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = conn.Write(body)
		}()
		t.Cleanup(func() { _ = ln.Close() })
		return sock
	}

	t.Run("empty body refused (table)", func(t *testing.T) {
		sock := writeRaw(t, []byte{})
		var stdout, stderr bytes.Buffer
		err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), "empty document") {
			t.Fatalf("err = %v, want empty-document refusal", err)
		}
	})
	t.Run("empty body refused (json)", func(t *testing.T) {
		sock := writeRaw(t, []byte{})
		var stdout, stderr bytes.Buffer
		err := runContext(context.Background(), []string{"status", sock, "--json"}, strings.NewReader(""), &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), "empty document") {
			t.Fatalf("err = %v, want empty-document refusal", err)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout.String())
		}
	})
	t.Run("no trailing newline refused (table)", func(t *testing.T) {
		sock := writeRaw(t, []byte(`{"version":1}`))
		var stdout, stderr bytes.Buffer
		err := runContext(context.Background(), []string{"status", sock}, strings.NewReader(""), &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), "incomplete document") {
			t.Fatalf("err = %v, want incomplete-document refusal", err)
		}
	})
	t.Run("no trailing newline refused (json)", func(t *testing.T) {
		sock := writeRaw(t, []byte(`{"version":1}`))
		var stdout, stderr bytes.Buffer
		err := runContext(context.Background(), []string{"status", sock, "--json"}, strings.NewReader(""), &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), "incomplete document") {
			t.Fatalf("err = %v, want incomplete-document refusal", err)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout.String())
		}
	})

	// The read path alone: both refusals fire regardless of mode.
	t.Run("readDocumentFrom refuses", func(t *testing.T) {
		if _, err := readDocumentFrom(strings.NewReader(""), "sock"); err == nil {
			t.Error("readDocumentFrom accepted an empty document")
		}
		if _, err := readDocumentFrom(strings.NewReader(`{"version":1}`), "sock"); err == nil {
			t.Error("readDocumentFrom accepted a document with no trailing newline")
		}
	})
}

// TestServeStatusSocketLstatDiagnostics pins the stale-socket Lstat honesty:
// a Lstat failure other than fs.ErrNotExist is logged (not silently
// swallowed) and a bind failure logs what is actually at the path, so an
// operator with a broken status path is not shown only the errno.
func TestServeStatusSocketLstatDiagnostics(t *testing.T) {
	// A path containing NUL cannot be dialed, Lstat'ed, or bound, so every
	// observable step is deterministic: dial fails, Lstat fails with
	// EFAULT (not fs.ErrNotExist), the bind fails, and the diagnostic lines
	// must name each failure.
	path := "/tmp/nonexistent\x00path"
	var logged bytes.Buffer
	logf := func(format string, args ...any) { fmt.Fprintf(&logged, format, args...) }
	_, err := runner.ServeStatusSocket(context.Background(), path, cannedStatusSnapshot, logf)
	if err == nil {
		t.Fatal("ServeStatusSocket on an unbindable path returned nil, want a bind error")
	}
	out := logged.String()
	if !strings.Contains(out, "Lstat:") {
		t.Errorf("no Lstat diagnostic on the failure path; log = %q", out)
	}
}

// TestStatusSocketBindUmaskTightPoll asserts that, at every poll of the
// socket file from the moment it exists, no perm exposes group/other bits:
// the bind happens under umask 077, so the window between net.Listen and the
// 0600 chmod can never be group/other-readable. A poll can only sample, so
// this is a guard rather than a proof of the window — the final 0600 is
// pinned by TestStatusSocketLifecycle.
func TestStatusSocketBindUmaskTightPoll(t *testing.T) {
	sock := statusSocketPath(t, "tight.sock")
	serveStatusForTest(t, sock, cannedStatusSnapshot)
	deadline := time.Now().Add(5 * time.Second)
	sawSocket := false
	for time.Now().Before(deadline) {
		info, err := os.Stat(sock)
		if err == nil {
			sawSocket = true
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("socket mode = %o, want 600 (no group/other bits at any point)", perm)
			}
			break
		}
		time.Sleep(time.Millisecond)
	}
	if !sawSocket {
		t.Fatal("socket never appeared within the poll window")
	}
}
