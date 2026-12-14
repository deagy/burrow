package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/etsi"
	"github.com/deagy/burrow/pkg/seedlayer"
)

// qkd_session_test.go is the live-session QKD suite: a real daemon (the
// runner's authenticated daemon path, in-process), a real client (the dial
// path carrying a file-mode QKD source), and a mock key management entity
// that observes every fetch. The witnesses are artifacts, not summaries: the
// evidence record an established session writes, the mock's fetch counter and
// the IDs it was asked for, and the daemon's own refusal lines.
//
// Provenance: the owner's ruling of 2026-12-09 — the fetch runs only after
// the client's signature verifies, one key per session (a consumed ID is
// refused across sessions and across a daemon restart), fail-closed by
// default, and degrade is only an explicit named value that keeps the session
// plain.

const qkdSessionPortBase = 23700

// qkdFixtureKeyID is the canonical UUID the fixture key carries: the client's
// file names it and the mock KME serves it under it.
const qkdFixtureKeyID = "f47ac10b-58cc-4372-a567-0e02b2c3d479"

// qkdFixtureMaterial is the 32-byte key material both ends agree on: the
// client holds it in its file, the mock KME serves it by ID. Divergent
// material would fail the tunnel handshake as a confirmation failure, so the
// fixture keeps one agreed value.
func qkdFixtureMaterial() []byte {
	m := make([]byte, 32)
	for i := range m {
		m[i] = byte(i + 1)
	}
	return m
}

// mockKME is the mock key management entity: it serves the dec_keys route the
// ETSI adapter fetches from, counts every fetch, and records the IDs it was
// asked for. failStatus > 0 answers that status instead of a key, which is
// the unreachable-KME failure the fail-closed posture must refuse by name.
// keyWidth > 0 serves the fixture material truncated to that width, the
// short-material refusal the fail-closed posture must refuse by name.
type mockKME struct {
	mu         sync.Mutex
	fetches    int
	requested  []string
	failStatus int
	keyWidth   int
}

func (m *mockKME) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("key_ID")
		m.mu.Lock()
		m.fetches++
		m.requested = append(m.requested, id)
		fail := m.failStatus
		width := m.keyWidth
		m.mu.Unlock()
		if fail > 0 {
			http.Error(w, "mock KME failure", fail)
			return
		}
		material := qkdFixtureMaterial()
		if width > 0 && width < len(material) {
			material = material[:width]
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"keys":[{"key_ID":%q,"key":%q}]}`, id,
			base64.StdEncoding.EncodeToString(material))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (m *mockKME) counts() (int, []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fetches, append([]string(nil), m.requested...)
}

// qkdTestAdapter is the ETSI adapter against the mock: the same adapter the
// production wiring builds, with the cleartext gate opened on purpose for the
// mock's http:// endpoint.
func qkdTestAdapter(t *testing.T, baseURL string) *etsi.KME {
	t.Helper()
	kme, err := etsi.New(etsi.Config{
		BaseURL:      baseURL,
		PeerSAE:      "test-peer",
		InsecureHTTP: true,
		Timeout:      2 * time.Second,
	})
	if err != nil {
		t.Fatalf("etsi.New against the mock KME: %v", err)
	}
	return kme
}

// writeQKDClientFile writes the client's QKD source file: the id length byte,
// the 36-byte UUID, and the 32-byte material together (one file carries both
// because the server fetches by the ID the client signed).
func writeQKDClientFile(t *testing.T, dir, keyID string, material []byte) string {
	t.Helper()
	path := filepath.Join(dir, "qkd.key")
	buf := make([]byte, 0, qkdFileKeyLen)
	buf = append(buf, 36)
	buf = append(buf, []byte(keyID)...)
	buf = append(buf, material...)
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatalf("write QKD client file: %v", err)
	}
	return path
}

// qkdEvidenceRecords reads the daemon's evidence file as the records it wrote.
// A missing file is the empty record set: no admitted session wrote anything.
func qkdEvidenceRecords(t *testing.T, path string) []seedlayer.Record {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("read evidence file: %v", err)
	}
	var recs []seedlayer.Record
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec seedlayer.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("parse evidence line %q: %v", line, err)
		}
		recs = append(recs, rec)
	}
	return recs
}

// qkdDaemon is one in-process authenticated daemon and its observation
// points: the address it serves on, its stderr log buffer, its evidence file
// path, and the exit channel (the runner returns after the drain sequence).
type qkdDaemon struct {
	addr         string
	evidenceFile string
	log          *safeBuffer
	done         chan error
	exited       chan struct{}
	cancel       context.CancelFunc
}

// startQKDDaemon runs the runner's authenticated daemon in-process on the
// given reserved address and gates on its serving banner. A daemon that exits
// before the banner is a start-up failure, reported here rather than as a
// confusing client-side error later. statusSocket names the status socket the
// daemon serves the document on ("" leaves the status surface off); the
// callers that observe the document pass a path under t.TempDir().
func startQKDDaemon(t *testing.T, addr, ringPath, serverKeyFile string, qkdOpts *runner.QKDServerOptions, statusSocket string) *qkdDaemon {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	dlog := &safeBuffer{}
	done := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		done <- runner.ServeDaemonAuth(ctx, addr, nil, "aesgcm", "tcp", 1400,
			2*time.Second, 2*time.Second, ringPath, serverKeyFile, 10*time.Second,
			filepath.Join(filepath.Dir(ringPath), "evidence.jsonl"), 4, 5*time.Second, statusSocket, nil, "",
			nil, nil, strings.NewReader(""), io.Discard, dlog, false, false, qkdOpts, nil)
		close(exited)
	}()
	waitDaemonBanner(t, exited, dlog)
	select {
	case err := <-done:
		t.Fatalf("daemon exited before serving: %v\n%s", err, dlog.String())
	default:
	}
	d := &qkdDaemon{addr: addr, evidenceFile: filepath.Join(filepath.Dir(ringPath), "evidence.jsonl"),
		log: dlog, done: done, exited: exited, cancel: cancel}
	t.Cleanup(func() {
		cancel()
		if err := waitDaemonExit(t, d.done); err != nil {
			t.Errorf("daemon exit: %v", err)
		}
	})
	return d
}

// dialQKDClient runs one authenticated dial through the real CLI path with
// the given QKD source conf. The client's own stderr is captured separately
// from the daemon's log buffer, so a refusal line names its side.
func dialQKDClient(t *testing.T, addr string, alice testIdentity, sk testServerKey, qkd *conf.QKD) (*safeBuffer, error) {
	t.Helper()
	clog := &safeBuffer{}
	err := dialAuth(context.Background(), addr, nil, 5*time.Second, "aesgcm", "tcp", "", 1400,
		2*time.Second, 2*time.Second, "alice", alice.seedPath, sk.pubPath, false, 0,
		10*time.Second, nil, nil, qkd, 0, strings.NewReader(""), io.Discard, clog)
	return clog, err
}

// qkdServerOptionsFor builds the runner's server options against the mock:
// the cleartext endpoint the mock serves, fail-closed (the default posture),
// the ruled fetch deadline, and the file-backed consumed-ID store.
func qkdServerOptionsFor(baseURL string, kme seedlayer.KME, consumedIDFile string) *runner.QKDServerOptions {
	return &runner.QKDServerOptions{
		Endpoint:       baseURL,
		InsecureHTTP:   true,
		FailMode:       conf.QKDFailClosed,
		FetchDeadline:  seedlayer.DefaultQKDFetchDeadline,
		PollInterval:   seedlayer.DefaultQKDPollInterval,
		ConsumedIDFile: consumedIDFile,
		KME:            kme,
		Source:         string(conf.QKDSourceAPI),
	}
}

// TestQKDSessionEstablishesAndFetchObserved is the happy-path witness: a real
// daemon serving the QKD posture, a real client carrying a file-mode QKD
// source, and the mock KME observing exactly one fetch for the ID the client
// signed. The established tunnel is observed through the evidence record the
// admission writes — not through the client's exit code alone.
func TestQKDSessionEstablishesAndFetchObserved(t *testing.T) {
	mock := &mockKME{}
	kmeSrv := mock.serve(t)
	kme := qkdTestAdapter(t, kmeSrv.URL)

	dir := t.TempDir()
	ringPath := filepath.Join(dir, "clients.json")
	alice := makeTestIdentity(t, dir, "alice")
	writeClientsFile(t, ringPath, alice)
	sk := makeTestServerKey(t, filepath.Join(dir, "server"))

	keyPath := writeQKDClientFile(t, dir, qkdFixtureKeyID, qkdFixtureMaterial())
	consumedPath := filepath.Join(dir, "qkd-consumed.ids")
	d := startQKDDaemon(t, reserveAddr(t, qkdSessionPortBase), ringPath, sk.seedPath,
		qkdServerOptionsFor(kmeSrv.URL, kme, consumedPath), "")

	clog, err := dialQKDClient(t, d.addr, alice, sk, &conf.QKD{
		Source:   conf.QKDSourceFile,
		File:     keyPath,
		FailMode: conf.QKDFailClosed,
	})
	if err != nil {
		t.Fatalf("dialAuth = %v, want a nil exit (established session)\n%s", err, clog.String())
	}

	// The established tunnel, observed: the admission record for alice.
	recs := qkdEvidenceRecords(t, d.evidenceFile)
	if len(recs) != 1 || recs[0].ClientID != "alice" {
		t.Fatalf("evidence records = %+v, want exactly one record for alice", recs)
	}

	// The fetch, observed: one KME request, for the ID the client's file named.
	fetches, requested := mock.counts()
	if fetches != 1 {
		t.Fatalf("KME fetches = %d, want 1", fetches)
	}
	if len(requested) != 1 || requested[0] != qkdFixtureKeyID {
		t.Fatalf("requested key IDs = %v, want [%s]", requested, qkdFixtureKeyID)
	}

	// The consumed-ID store, observed: the ID persisted to its backing file.
	consumed, err := os.ReadFile(consumedPath)
	if err != nil {
		t.Fatalf("read consumed-id file: %v", err)
	}
	if !strings.Contains(string(consumed), qkdFixtureKeyID) {
		t.Fatalf("consumed-id file = %q, want it to name %s", consumed, qkdFixtureKeyID)
	}
}

// TestQKDSessionCorruptSignatureCostsZeroFetches is the fetch-after-
// verification witness: a client that presents a ring identity's ID but signs
// with a different identity's seed. The daemon refuses the signature before
// the fetch hook can run, so the mock KME sees zero requests — a forged ID
// cannot spend key management entity requests.
func TestQKDSessionCorruptSignatureCostsZeroFetches(t *testing.T) {
	mock := &mockKME{}
	kmeSrv := mock.serve(t)
	kme := qkdTestAdapter(t, kmeSrv.URL)

	dir := t.TempDir()
	ringPath := filepath.Join(dir, "clients.json")
	alice := makeTestIdentity(t, dir, "alice")
	writeClientsFile(t, ringPath, alice)
	// The impostor: a second identity whose seed is NOT in the ring.
	impostorDir := t.TempDir()
	impostor := makeTestIdentity(t, impostorDir, "impostor")
	sk := makeTestServerKey(t, filepath.Join(dir, "server"))

	keyPath := writeQKDClientFile(t, dir, qkdFixtureKeyID, qkdFixtureMaterial())
	consumedPath := filepath.Join(dir, "qkd-consumed.ids")
	d := startQKDDaemon(t, reserveAddr(t, qkdSessionPortBase), ringPath, sk.seedPath,
		qkdServerOptionsFor(kmeSrv.URL, kme, consumedPath), "")

	// The dial presents alice's ID but signs with the impostor's seed.
	clog := &safeBuffer{}
	err := dialAuth(context.Background(), d.addr, nil, 5*time.Second, "aesgcm", "tcp", "", 1400,
		2*time.Second, 2*time.Second, "alice", impostor.seedPath, sk.pubPath, false, 0,
		10*time.Second, nil, nil, &conf.QKD{Source: conf.QKDSourceFile, File: keyPath, FailMode: conf.QKDFailClosed},
		0, strings.NewReader(""), io.Discard, clog)
	if err == nil {
		t.Fatal("dialAuth = nil, want a signature-verification refusal")
	}

	// Zero fetches, observed: the mock was never contacted.
	fetches, _ := mock.counts()
	if fetches != 0 {
		t.Fatalf("KME fetches = %d, want 0 (fetch runs only after the signature verifies)", fetches)
	}

	// No admitted session, observed: the evidence file carries no record.
	if recs := qkdEvidenceRecords(t, d.evidenceFile); len(recs) != 0 {
		t.Fatalf("evidence records = %+v, want none", recs)
	}
}

// TestQKDSessionConsumedIDReuseRefused is the one-key-per-session witness on
// the live path: the first dial consumes the fixture ID; a second dial
// carrying the same ID is refused by name BEFORE the KME is contacted again
// (the fetch counter stays at one), and a restarted daemon sharing the same
// backing file refuses it too — the consumed-ID store is file-backed, so the
// replay window does not reopen across a restart.
func TestQKDSessionConsumedIDReuseRefused(t *testing.T) {
	mock := &mockKME{}
	kmeSrv := mock.serve(t)
	kme := qkdTestAdapter(t, kmeSrv.URL)

	dir := t.TempDir()
	ringPath := filepath.Join(dir, "clients.json")
	alice := makeTestIdentity(t, dir, "alice")
	writeClientsFile(t, ringPath, alice)
	sk := makeTestServerKey(t, filepath.Join(dir, "server"))

	keyPath := writeQKDClientFile(t, dir, qkdFixtureKeyID, qkdFixtureMaterial())
	consumedPath := filepath.Join(dir, "qkd-consumed.ids")

	// The first daemon: the first dial establishes and consumes the ID.
	d1 := startQKDDaemon(t, reserveAddr(t, qkdSessionPortBase), ringPath, sk.seedPath,
		qkdServerOptionsFor(kmeSrv.URL, kme, consumedPath), "")
	if clog, err := dialQKDClient(t, d1.addr, alice, sk, &conf.QKD{Source: conf.QKDSourceFile, File: keyPath, FailMode: conf.QKDFailClosed}); err != nil {
		t.Fatalf("first dialAuth = %v, want established\n%s", err, clog.String())
	}
	if fetches, _ := mock.counts(); fetches != 1 {
		t.Fatalf("KME fetches after first dial = %d, want 1", fetches)
	}

	// The replay: the same ID on the same daemon is refused by name.
	_, err := dialQKDClient(t, d1.addr, alice, sk, &conf.QKD{Source: conf.QKDSourceFile, File: keyPath, FailMode: conf.QKDFailClosed})
	if err == nil {
		t.Fatal("replay dialAuth = nil, want a consumed-ID refusal")
	}
	if fetches, _ := mock.counts(); fetches != 1 {
		t.Fatalf("KME fetches after replay = %d, want 1 (refusal runs before the KME)", fetches)
	}
	if recs := qkdEvidenceRecords(t, d1.evidenceFile); len(recs) != 1 {
		t.Fatalf("evidence records = %+v, want only the first dial's record", recs)
	}
	// The refusal aggregates through the bounded queue: one line per
	// (source, reason), written at retirement. Cancel and wait for the
	// aggregate line rather than racing the 30 s periodic prune.
	d1.cancel()
	waitForLog(t, 5*time.Second, "the consumed-ID aggregate refusal line", d1.log, func(s string) bool {
		return strings.Contains(s, "qkd reason=consumed-id refused x1")
	})

	// The restart: a second daemon sharing the same backing file refuses the
	// replayed ID too — the store persisted it before the first session ran.
	d2 := startQKDDaemon(t, reserveAddr(t, qkdSessionPortBase), ringPath, sk.seedPath,
		qkdServerOptionsFor(kmeSrv.URL, kme, consumedPath), "")
	_, err = dialQKDClient(t, d2.addr, alice, sk, &conf.QKD{Source: conf.QKDSourceFile, File: keyPath, FailMode: conf.QKDFailClosed})
	if err == nil {
		t.Fatal("post-restart dialAuth = nil, want a consumed-ID refusal")
	}
	if fetches, _ := mock.counts(); fetches != 1 {
		t.Fatalf("KME fetches after restart replay = %d, want 1", fetches)
	}
	d2.cancel()
	waitForLog(t, 5*time.Second, "the restarted daemon's consumed-ID aggregate refusal line", d2.log, func(s string) bool {
		return strings.Contains(s, "qkd reason=consumed-id refused x1")
	})
}

// TestQKDSessionFailClosedFetchErrorRefusesSession is the fail-closed witness:
// the KME answers a failure status, the verified client's demanded session is
// refused by name with no flight 4, and no session is admitted. The refusal
// never degrades silently — the client holds the same material and a divergent
// derivation would kill the tunnel handshake anyway.
func TestQKDSessionFailClosedFetchErrorRefusesSession(t *testing.T) {
	mock := &mockKME{failStatus: http.StatusInternalServerError}
	kmeSrv := mock.serve(t)
	kme := qkdTestAdapter(t, kmeSrv.URL)

	dir := t.TempDir()
	ringPath := filepath.Join(dir, "clients.json")
	alice := makeTestIdentity(t, dir, "alice")
	writeClientsFile(t, ringPath, alice)
	sk := makeTestServerKey(t, filepath.Join(dir, "server"))

	keyPath := writeQKDClientFile(t, dir, qkdFixtureKeyID, qkdFixtureMaterial())
	consumedPath := filepath.Join(dir, "qkd-consumed.ids")
	d := startQKDDaemon(t, reserveAddr(t, qkdSessionPortBase), ringPath, sk.seedPath,
		qkdServerOptionsFor(kmeSrv.URL, kme, consumedPath), "")

	_, err := dialQKDClient(t, d.addr, alice, sk, &conf.QKD{Source: conf.QKDSourceFile, File: keyPath, FailMode: conf.QKDFailClosed})
	if err == nil {
		t.Fatal("dialAuth = nil, want a fetch-failure refusal")
	}

	// The fetch counter shows the KME WAS contacted (the signature verified
	// first). The daemon's refusal aggregates through the bounded queue: one
	// line per (source, reason), written at retirement — cancel and wait for
	// the aggregate line rather than racing the 30 s periodic prune.
	if fetches, _ := mock.counts(); fetches != 1 {
		t.Fatalf("KME fetches = %d, want 1 (signature verified before the fetch)", fetches)
	}
	d.cancel()
	waitForLog(t, 5*time.Second, "the fetch-failure aggregate refusal line", d.log, func(s string) bool {
		return strings.Contains(s, "qkd reason=fetch-failure refused x1")
	})

	// No admitted session, observed: no evidence record for the refused dial.
	if recs := qkdEvidenceRecords(t, d.evidenceFile); len(recs) != 0 {
		t.Fatalf("evidence records = %+v, want none", recs)
	}
}

// TestQKDSessionDegradeKeepsPlainSessionAndRecords is the degrade witness: an
// explicit degrade with an unreadable key file proceeds plain — the session
// establishes against a plain daemon — and the fact rides on the named runner
// field SessionOutcome.QKDDegraded, with the client's stderr naming the degrade.
// No status-document field is added anywhere.
func TestQKDSessionDegradeKeepsPlainSessionAndRecords(t *testing.T) {
	dir := t.TempDir()
	ringPath := filepath.Join(dir, "clients.json")
	alice := makeTestIdentity(t, dir, "alice")
	writeClientsFile(t, ringPath, alice)
	sk := makeTestServerKey(t, filepath.Join(dir, "server"))

	// A plain daemon: no QKD posture at all.
	d := startQKDDaemon(t, reserveAddr(t, qkdSessionPortBase), ringPath, sk.seedPath, nil, "")

	// The degrade client: file source, explicit degrade, missing key file.
	// The preflight cannot load the source, and the explicit degrade keeps
	// the dial: the session establishes plain and the client's stderr names
	// the degrade. No status-document field is added anywhere.
	missing := filepath.Join(dir, "missing-qkd.key")
	clog, err := dialQKDClient(t, d.addr, alice, sk, &conf.QKD{
		Source:   conf.QKDSourceFile,
		File:     missing,
		FailMode: conf.QKDFailDegrade,
	})
	if err != nil {
		t.Fatalf("degrade dial returned %v, want the plain session kept: %s", err, clog.String())
	}
	// The client's stderr names the degrade.
	if !strings.Contains(clog.String(), "burrow: QKD degrade") {
		t.Fatalf("client stderr lacks the degrade line:\n%s", clog.String())
	}
	// The session kept, observed: the plain daemon admitted it and wrote the
	// evidence record.
	recs := qkdEvidenceRecords(t, d.evidenceFile)
	if len(recs) != 1 || recs[0].ClientID != "alice" {
		t.Fatalf("evidence records = %+v, want exactly one record for alice (plain session kept)", recs)
	}

	// The named runner field records the fact: pinned directly on a session
	// outcome, since the field rides on every outcome the degrade path
	// produces regardless of how the session ended.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	loop := runner.NewReconnectLoop(ctx, &runner.ReconnectPolicy{}, "alice", io.Discard)
	out := dialAuthSession(loop, nil, false, alice.seed, sk.pub, nil, ctx, "127.0.0.1:9", nil,
		5*time.Second, "aesgcm", "tcp", "", 1400, 2*time.Second, 2*time.Second,
		"alice", 0, 10*time.Second, nil, nil, "", nil, true,
		strings.NewReader(""), io.Discard, io.Discard)
	if !out.QKDDegraded {
		t.Fatal("SessionOutcome.QKDDegraded = false, want true under explicit degrade")
	}
}

// TestQKDSessionFailClosedMissingFileRefusesBeforeSocket is the client-side
// fail-closed witness: a missing key file under the default posture refuses
// the dial locally, before any byte leaves — no daemon is involved at all.
func TestQKDSessionFailClosedMissingFileRefusesBeforeSocket(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	sk := makeTestServerKey(t, filepath.Join(dir, "server"))
	missing := filepath.Join(dir, "missing-qkd.key")

	_, err := dialQKDClient(t, "127.0.0.1:9", alice, sk, &conf.QKD{
		Source:   conf.QKDSourceFile,
		File:     missing,
		FailMode: conf.QKDFailClosed,
	})
	if err == nil {
		t.Fatal("dialAuth = nil, want a local fail-closed refusal")
	}
	if !strings.Contains(err.Error(), "QKD fail-closed") || !strings.Contains(err.Error(), missing) {
		t.Fatalf("dialAuth = %v, want the named fail-closed refusal carrying the file path", err)
	}
}

// TestQKDClientFileShapeRefusals pins the loader's named shape errors: a wrong
// width, a wrong id length byte, and an unreadable file each refuse by name.
// The UUID grammar itself is checked by the auth layer before any byte leaves.
func TestQKDClientFileShapeRefusals(t *testing.T) {
	dir := t.TempDir()

	// Wrong width: one byte short of the wire width.
	short := filepath.Join(dir, "short.key")
	buf := make([]byte, qkdFileKeyLen-1)
	buf[0] = 36
	copy(buf[1:], []byte(qkdFixtureKeyID))
	if err := os.WriteFile(short, buf, 0o600); err != nil {
		t.Fatalf("write short file: %v", err)
	}
	_, _, err := loadQKDClientFile(short)
	if err == nil || !strings.Contains(err.Error(), "must be") {
		t.Fatalf("loadQKDClientFile(short) = %v, want the width refusal", err)
	}

	// Wrong id length byte: 35 instead of 36.
	wrongLen := filepath.Join(dir, "wronglen.key")
	buf = make([]byte, qkdFileKeyLen)
	buf[0] = 35
	copy(buf[1:], []byte(qkdFixtureKeyID))
	copy(buf[37:], qkdFixtureMaterial())
	if err := os.WriteFile(wrongLen, buf, 0o600); err != nil {
		t.Fatalf("write wrong-length file: %v", err)
	}
	_, _, err = loadQKDClientFile(wrongLen)
	if err == nil || !strings.Contains(err.Error(), "id length byte") {
		t.Fatalf("loadQKDClientFile(wronglen) = %v, want the length-byte refusal", err)
	}

	// Missing file: the read refusal names the path.
	missing := filepath.Join(dir, "nope.key")
	_, _, err = loadQKDClientFile(missing)
	if err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("loadQKDClientFile(missing) = %v, want a read refusal naming the path", err)
	}

	// The well-formed file: the ID and material come back exactly.
	good := writeQKDClientFile(t, dir, qkdFixtureKeyID, qkdFixtureMaterial())
	id, key, err := loadQKDClientFile(good)
	if err != nil {
		t.Fatalf("loadQKDClientFile(good) = %v", err)
	}
	if id != qkdFixtureKeyID {
		t.Fatalf("id = %q, want %q", id, qkdFixtureKeyID)
	}
	if string(key) != string(qkdFixtureMaterial()) {
		t.Fatal("key material mismatch")
	}
}

// TestQKDPlainPairUnaffectedAgainstQKDDaemon pins the no-QKD pair's posture
// on the live path: a plain client (no demand bit, no material) against a
// QKD-serving daemon establishes exactly as before — zero KME fetches — and
// the evidence record carries no QKD trace. QKD rides only when demanded.
func TestQKDPlainPairUnaffectedAgainstQKDDaemon(t *testing.T) {
	mock := &mockKME{}
	kmeSrv := mock.serve(t)
	kme := qkdTestAdapter(t, kmeSrv.URL)

	dir := t.TempDir()
	ringPath := filepath.Join(dir, "clients.json")
	alice := makeTestIdentity(t, dir, "alice")
	writeClientsFile(t, ringPath, alice)
	sk := makeTestServerKey(t, filepath.Join(dir, "server"))

	consumedPath := filepath.Join(dir, "qkd-consumed.ids")
	d := startQKDDaemon(t, reserveAddr(t, qkdSessionPortBase), ringPath, sk.seedPath,
		qkdServerOptionsFor(kmeSrv.URL, kme, consumedPath), "")

	// The plain dial: nil QKD source — the posture before this surface.
	clog, err := dialQKDClient(t, d.addr, alice, sk, nil)
	if err != nil {
		t.Fatalf("plain dialAuth = %v, want established\n%s", err, clog.String())
	}

	if fetches, _ := mock.counts(); fetches != 0 {
		t.Fatalf("KME fetches = %d, want 0 (no demand bit, no fetch)", fetches)
	}
	recs := qkdEvidenceRecords(t, d.evidenceFile)
	if len(recs) != 1 || recs[0].ClientID != "alice" {
		t.Fatalf("evidence records = %+v, want exactly one record for alice", recs)
	}
}
