package main

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
)

// qkd_status_test.go is the status-surface QKD suite: the daemon's status
// document carries the QKD posture (configured source, latest consumed key ID,
// cumulative fetch failures) with zero admitted sessions, and the refusals
// themselves aggregate through the bounded queue — exactly one line per
// (source, reason), the summed count trusted only while the line reports
// refusals_dropped=0.
//
// Provenance: the owner's ruling of 2026-12-09 — the status fields are
// additive at the document's current schema version, daemon-scoped rather than
// per-session, and the QKD refusal lines follow the same aggregation law as
// every other refusal class.

// qkdStatusPortBase is this suite's TCP base. AJ5a owns 23700-23799 and the
// ai3/ai4 suites own 23800-23899, so this suite reserves from 23900.
const qkdStatusPortBase = 23900

// qkdRefusalLine matches the aggregate QKD refusal line shape (one per
// (source, reason) bucket), capturing the source, reason, count and drop
// counter.
var qkdRefusalLine = regexp.MustCompile(`peer source=(\S+) qkd reason=(\S+) refused x(\d+), first=(\S+), last=(\S+), refusals_dropped=(\d+)`)

// TestQKDStatusZeroSessionsRefusalVisible is the zero-session witness: a
// refused demanded session (the KME answers a failure status) with NO admitted
// session still shows up in the status document — the QKD posture and the
// failure count are daemon-scoped, not per-session, so the document reports
// them while the session table stays empty. The consumed key ID is present too:
// consumption precedes the fetch, so a refused fetch still names its ID.
func TestQKDStatusZeroSessionsRefusalVisible(t *testing.T) {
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
	statusPath := statusSocketPath(t, "qkd-status.json")
	d := startQKDDaemon(t, reserveAddr(t, qkdStatusPortBase), ringPath, sk.seedPath,
		qkdServerOptionsFor(kmeSrv.URL, kme, consumedPath), statusPath)

	if _, err := dialQKDClient(t, d.addr, alice, sk, &conf.QKD{Source: conf.QKDSourceFile, File: keyPath, FailMode: conf.QKDFailClosed}); err == nil {
		t.Fatal("dialAuth = nil, want a fetch-failure refusal")
	}

	snap := parseStatusDocument(t, dialStatusDocument(t, statusPath))
	if snap.Version != 2 {
		t.Fatalf("status document version = %d, want 2", snap.Version)
	}
	if snap.QKDChannel != string(conf.QKDSourceAPI) {
		t.Fatalf("qkd_channel = %q, want %q", snap.QKDChannel, conf.QKDSourceAPI)
	}
	if snap.QKDFailures == nil {
		t.Fatal("qkd_failures absent; the posture is on, so the field must be present")
	}
	if *snap.QKDFailures != 1 {
		t.Fatalf("qkd_failures = %d, want 1", *snap.QKDFailures)
	}
	if snap.QKDKeyID != qkdFixtureKeyID {
		t.Fatalf("qkd_key_id = %q, want %q (consumption precedes the fetch, so the refused dial still names its ID)", snap.QKDKeyID, qkdFixtureKeyID)
	}
	if len(snap.Sessions) != 0 {
		t.Fatalf("sessions = %+v, want none: the refusal admitted no session", snap.Sessions)
	}
	if recs := qkdEvidenceRecords(t, d.evidenceFile); len(recs) != 0 {
		t.Fatalf("evidence records = %+v, want none", recs)
	}
}

// TestQKDStatusCountsFetchFailures pins the failure counter across all three
// refusal classes: a fetch failure, a short-material key-size refusal, and a
// consumed-ID replay each count once, the latest consumed ID names the newest
// consumption, and the refusals aggregate into exactly one line per reason —
// the count is trusted only while nothing was dropped. The KME is contacted
// exactly twice: the consumed-ID replay is refused before any fetch.
func TestQKDStatusCountsFetchFailures(t *testing.T) {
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
	statusPath := statusSocketPath(t, "qkd-status.json")
	d := startQKDDaemon(t, reserveAddr(t, qkdStatusPortBase), ringPath, sk.seedPath,
		qkdServerOptionsFor(kmeSrv.URL, kme, consumedPath), statusPath)

	// Refusal 1: the KME answers a failure status — a fetch failure.
	if _, err := dialQKDClient(t, d.addr, alice, sk, &conf.QKD{Source: conf.QKDSourceFile, File: keyPath, FailMode: conf.QKDFailClosed}); err == nil {
		t.Fatal("dial 1 = nil, want a fetch-failure refusal")
	}

	// Refusal 2: the KME answers with truncated material — the short-material
	// refusal, under a second client file carrying a second ID. The client's
	// own file width is fixed, so the short width can only come from the KME
	// side.
	const secondKeyID = "6f1e2d3c-4b5a-4987-8765-4321fedcba09"
	secondPath := filepath.Join(dir, "qkd-short.key")
	buf := make([]byte, 0, qkdFileKeyLen)
	buf = append(buf, 36)
	buf = append(buf, []byte(secondKeyID)...)
	buf = append(buf, qkdFixtureMaterial()...)
	if err := os.WriteFile(secondPath, buf, 0o600); err != nil {
		t.Fatalf("write second QKD client file: %v", err)
	}
	mock.mu.Lock()
	mock.failStatus = 0
	mock.keyWidth = 31
	mock.mu.Unlock()
	if _, err := dialQKDClient(t, d.addr, alice, sk, &conf.QKD{Source: conf.QKDSourceFile, File: secondPath, FailMode: conf.QKDFailClosed}); err == nil {
		t.Fatal("dial 2 = nil, want a key-size refusal")
	}

	// Refusal 3: replaying the first ID is refused before any fetch — the KME
	// is never contacted for it.
	if _, err := dialQKDClient(t, d.addr, alice, sk, &conf.QKD{Source: conf.QKDSourceFile, File: keyPath, FailMode: conf.QKDFailClosed}); err == nil {
		t.Fatal("dial 3 = nil, want a consumed-ID refusal")
	}
	if fetches, _ := mock.counts(); fetches != 2 {
		t.Fatalf("KME fetches = %d, want 2 (the consumed-ID replay is refused before the fetch)", fetches)
	}

	snap := parseStatusDocument(t, dialStatusDocument(t, statusPath))
	if snap.RefusalsDropped != 0 {
		t.Fatalf("refusals_dropped = %d; the aggregate counts below cannot be trusted while events are being dropped", snap.RefusalsDropped)
	}
	if snap.QKDFailures == nil || *snap.QKDFailures != 3 {
		t.Fatalf("qkd_failures = %v, want 3 (fetch-failure + key-size + consumed-id)", snap.QKDFailures)
	}
	if snap.QKDKeyID != secondKeyID {
		t.Fatalf("qkd_key_id = %q, want %q (the latest consumption)", snap.QKDKeyID, secondKeyID)
	}
	if len(snap.Sessions) != 0 {
		t.Fatalf("sessions = %+v, want none", snap.Sessions)
	}

	// Retirement drains the queue and flushes the aggregates: exactly one line
	// per reason, each carrying its own integrity field.
	d.cancel()
	waitForLog(t, 5*time.Second, "the three QKD aggregate refusal lines", d.log, func(s string) bool {
		return len(qkdRefusalLine.FindAllStringSubmatch(s, -1)) == 3
	})
	hits := qkdRefusalLine.FindAllStringSubmatch(d.log.String(), -1)
	if len(hits) != 3 {
		t.Fatalf("aggregate lines = %d, want exactly one per (source, reason); log:\n%s", len(hits), d.log.String())
	}
	counts := map[string]int{}
	for _, m := range hits {
		dropped, err := strconv.Atoi(m[6])
		if err != nil {
			t.Fatalf("refusals_dropped not a number in %q: %v", m[0], err)
		}
		if dropped != 0 {
			t.Fatalf("aggregate line reports refusals_dropped=%d: the sum cannot be trusted", dropped)
		}
		if m[1] != "v4:127.0.0.1" {
			t.Fatalf("aggregate line names source %s, want v4:127.0.0.1", m[1])
		}
		counts[m[2]]++
	}
	if counts["fetch-failure"] != 1 || counts["key-size"] != 1 || counts["consumed-id"] != 1 {
		t.Fatalf("aggregate reasons = %v, want one line each for fetch-failure, key-size and consumed-id", counts)
	}
}

// TestQKDRefusalStormAggregatesOneLinePerSourceAndReason is the journal-flood
// rule for the QKD refusal class: a fleet of consumed-ID replays from one
// source increments the failure counter every time but writes exactly ONE
// aggregate line for that (source, reason) — the condition of the count claim
// is that nothing was dropped, asserted from the document before the count is
// trusted and again from the line itself. The pre-written consumed file makes
// every replay refused before any KME contact.
func TestQKDRefusalStormAggregatesOneLinePerSourceAndReason(t *testing.T) {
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
	// The fixture ID is consumed before the daemon starts: the file-backed
	// store loads it, so every replay below is refused without a fetch.
	if err := os.WriteFile(consumedPath, []byte(qkdFixtureKeyID+"\n"), 0o600); err != nil {
		t.Fatalf("pre-write consumed-ID file: %v", err)
	}
	statusPath := statusSocketPath(t, "qkd-status.json")
	d := startQKDDaemon(t, reserveAddr(t, qkdStatusPortBase), ringPath, sk.seedPath,
		qkdServerOptionsFor(kmeSrv.URL, kme, consumedPath), statusPath)

	const fleet = 40
	for i := 0; i < fleet; i++ {
		if _, err := dialQKDClient(t, d.addr, alice, sk, &conf.QKD{Source: conf.QKDSourceFile, File: keyPath, FailMode: conf.QKDFailClosed}); err == nil {
			t.Fatalf("dial %d to a consumed ID authenticated", i)
		}
	}
	if fetches, _ := mock.counts(); fetches != 0 {
		t.Fatalf("KME fetches = %d, want 0 (every replay is refused before the fetch)", fetches)
	}

	snap := parseStatusDocument(t, dialStatusDocument(t, statusPath))
	if snap.RefusalsDropped != 0 {
		t.Fatalf("refusals_dropped = %d; the aggregate count below cannot be trusted while events are being dropped", snap.RefusalsDropped)
	}
	if snap.QKDFailures == nil || *snap.QKDFailures != fleet {
		t.Fatalf("qkd_failures = %v, want %d", snap.QKDFailures, fleet)
	}
	if snap.QKDKeyID != qkdFixtureKeyID {
		t.Fatalf("qkd_key_id = %q, want %q (the pre-written consumption)", snap.QKDKeyID, qkdFixtureKeyID)
	}
	if len(snap.Sessions) != 0 {
		t.Fatalf("sessions = %+v, want none", snap.Sessions)
	}

	d.cancel()
	waitForLog(t, 5*time.Second, "the one aggregate QKD refusal line", d.log, func(s string) bool {
		return strings.Contains(s, "peer source=v4:127.0.0.1 qkd reason=consumed-id refused x")
	})

	log := d.log.String()
	hits := qkdRefusalLine.FindAllStringSubmatch(log, -1)
	if len(hits) != 1 {
		t.Fatalf("aggregate lines for the storm = %d, want exactly one per (source, reason); log:\n%s", len(hits), log)
	}
	m := hits[0]
	if m[2] != "consumed-id" {
		t.Fatalf("aggregate line names reason %s, want consumed-id", m[2])
	}
	// The integrity field is read off the line and asserted, never assumed:
	// the x-count may only be trusted as a sum while dropped reads zero.
	dropped, err := strconv.Atoi(m[6])
	if err != nil {
		t.Fatalf("refusals_dropped not a number in %q: %v", m[0], err)
	}
	if dropped != 0 {
		t.Fatalf("aggregate line reports refusals_dropped=%d: the sum belies the count claim", dropped)
	}
	count, err := strconv.Atoi(m[3])
	if err != nil {
		t.Fatalf("refused x-count not a number in %q: %v", m[0], err)
	}
	if count != fleet {
		t.Fatalf("aggregate x-count = %d, want %d (only valid while dropped = 0)", count, fleet)
	}
	// The storm leaves no per-connection QKD refusal lines behind.
	if strings.Contains(log, "qkd reason=consumed-id refused x1,") {
		t.Fatalf("per-connection QKD refusal line remains in the log:\n%s", log)
	}
}
