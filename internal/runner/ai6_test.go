//go:build unix

package runner

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/seedlayer"
)

// ai6BoundedRing writes a one-client ring whose single key carries the named
// validity window and loads it through the daemon's own loader, so every
// verdict in these tests comes from the same reader the daemon serves from.
func ai6BoundedRing(t *testing.T, id string, notBefore, notAfter string) *auth.KeyRing {
	t.Helper()
	dir := t.TempDir()
	ident := makeTestIdentity(t, dir, id)
	var opts string
	if notBefore != "" {
		opts += fmt.Sprintf(`,"not_before":%q`, notBefore)
	}
	if notAfter != "" {
		opts += fmt.Sprintf(`,"not_after":%q`, notAfter)
	}
	doc := `{"clients":[` + v3EntryJSON(id, "", v3KeyJSON(t, identityBundle(t, ident), opts)) + `]}`
	path := filepath.Join(dir, "ring.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write ring: %v", err)
	}
	ring, _, err := LoadKeyRingHashed(path)
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	return ring
}

// TestAI6ClockPositionTable pins one verdict per clock position for the ring
// and for a pin file at not_before/not_after and each five-minute edge. The
// tolerance is applied OUTWARD on both ends of the ring window: a key is
// refused only once the clock is more than the tolerance past not_after, and a
// key is admitted no earlier than the tolerance before not_before. The pin
// law is the opposite shape on purpose: a pin expires exactly at its
// not_after, with no tolerance, because the pin is the client's own trust
// boundary and not a lease the daemon polices. Mutating either side's edge
// reddens exactly the rows that name it.
func TestAI6ClockPositionTable(t *testing.T) {
	nb := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	na := time.Date(2030, 1, 8, 0, 0, 0, 0, time.UTC)
	ring := ai6BoundedRing(t, "carol", nb.Format(time.RFC3339), na.Format(time.RFC3339))

	positions := []struct {
		name string
		now  time.Time
		want string
	}{
		{"just-before-tolerated-not-before", nb.Add(-auth.IdentityClockSkew - time.Nanosecond), KeyStateNotYetValid},
		{"exactly-tolerated-not-before", nb.Add(-auth.IdentityClockSkew), KeyStateActive},
		{"inside-window", nb.Add(time.Hour), KeyStateActive},
		{"exactly-not-after", na, KeyStateActive},
		{"one-nanosecond-inside-tolerance", na.Add(auth.IdentityClockSkew - time.Nanosecond), KeyStateActive},
		{"refusal-instant-not-after-plus-tolerance", na.Add(auth.IdentityClockSkew), KeyStateExpired},
		{"just-after-tolerated-not-after", na.Add(auth.IdentityClockSkew + time.Nanosecond), KeyStateExpired},
	}
	for _, tc := range positions {
		rows := RingKeyVerdicts(ring, tc.now, 0)
		if len(rows) != 1 {
			t.Fatalf("%s: %d rows, want 1", tc.name, len(rows))
		}
		if rows[0].State != tc.want {
			t.Errorf("ring verdict at %s = %s, want %s", tc.name, rows[0].State, tc.want)
		}
	}
	// The refusal instant the reporter names is not_after plus the outward
	// tolerance — the moment the daemon actually stops accepting the key.
	rows := RingKeyVerdicts(ring, nb, 0)
	if want := na.Add(auth.IdentityClockSkew).UTC().Format(time.RFC3339); rows[0].RefusesAt != want {
		t.Errorf("refusal instant = %s, want %s (not_after shifted by the same tolerance the verdict uses)", rows[0].RefusesAt, want)
	}

	// The pin half: same window, pin law (no tolerance either side).
	dir := t.TempDir()
	ident := makeTestIdentity(t, dir, "carol")
	bundle := identityBundle(t, ident)
	sum := sha512.Sum384(bundle)
	pinDoc := hex.EncodeToString(sum[:]) + " " + hex.EncodeToString(bundle) +
		" not_after=" + na.Format(time.RFC3339) + "\n"
	pinPath := filepath.Join(dir, "pin")
	if err := os.WriteFile(pinPath, []byte(pinDoc), 0o600); err != nil {
		t.Fatalf("write pin: %v", err)
	}
	entries, err := auth.ParsePinFileBytes(pinPath, []byte(pinDoc))
	if err != nil {
		t.Fatalf("parse pin: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("%d pin entries, want 1", len(entries))
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"pin-exactly-not-after", na, true},
		{"pin-one-nanosecond-past", na.Add(time.Nanosecond), false},
		{"pin-five-minutes-past", na.Add(auth.IdentityClockSkew), false},
	} {
		if got := entries[0].ValidAt(tc.now); got != tc.want {
			t.Errorf("pin valid at %s = %t, want %t", tc.name, got, tc.want)
		}
	}
}

// TestAI6ClockBackwardStepWarnsAndReports simulates the VM-snapshot case: the
// daemon judges a key at a late instant, then the clock is restored to an
// earlier one. A step larger than the tolerance is announced once per step
// with both instants, the status document carries the counters, and a step
// INSIDE the tolerance — what a normal correction looks like — stays quiet
// and changes no verdict.
func TestAI6ClockBackwardStepWarnsAndReports(t *testing.T) {
	var log safeBuffer
	r := &DaemonRunner{Registry: daemon.NewRegistry(0), Log: NewLockedWriter(&log)}
	t0 := time.Date(2031, 3, 1, 12, 0, 0, 0, time.UTC)
	now := t0
	r.setIdentityClock(func() time.Time { return now })

	if got := r.identityNow(); !got.Equal(t0) {
		t.Fatalf("deciding clock = %v, want the wall instant %v", got, t0)
	}
	t1 := t0.Add(time.Hour)
	now = t1
	r.identityNow()

	// Snapshot restore: the wall clock returns to t0, one hour behind the
	// furthest instant the daemon ever handed out.
	now = t0
	if got := r.identityNow(); !got.Equal(t0) {
		t.Errorf("after the step the deciding clock = %v, want the wall instant %v (the memory reports, it never overrules)", got, t0)
	}
	logged := log.String()
	if !strings.Contains(logged, "daemon clock stepped backward") {
		t.Fatalf("no backward-step warning after a one-hour step:\n%s", logged)
	}
	if !strings.Contains(logged, "max_seen_clock="+t1.UTC().Format(time.RFC3339)) {
		t.Errorf("step warning does not name the furthest instant ever seen:\n%s", logged)
	}
	snap := r.BuildStatusSnapshot(StatusMeta{})
	if snap.ClockBackwardSteps < 1 {
		t.Fatalf("clock_backward_steps = %d, want at least 1 — every verdict made under the restored clock is reported, none silently", snap.ClockBackwardSteps)
	}
	if want := t1.UTC().Format(time.RFC3339); snap.MaxSeenClock != want {
		t.Errorf("max_seen_clock = %s, want %s", snap.MaxSeenClock, want)
	}

	// Inside the tolerance: a three-minute correction adds no line and no
	// count. (Max seen is still t1, so step from t1+3m back to t1... use a
	// fresh position: advance to t1+3m then back to t1, a 3m step.)
	before := r.BuildStatusSnapshot(StatusMeta{}).ClockBackwardSteps
	warnBefore := strings.Count(log.String(), "daemon clock stepped backward")
	now = t1.Add(3 * time.Minute)
	r.identityNow()
	now = t1
	r.identityNow()
	if got := r.BuildStatusSnapshot(StatusMeta{}).ClockBackwardSteps; got != before {
		t.Errorf("a three-minute correction added a step (%d -> %d); the tolerance the window rules already grant must stay quiet", before, got)
	}
	if n := strings.Count(log.String(), "daemon clock stepped backward"); n != warnBefore {
		t.Errorf("a three-minute correction added a warning line (%d -> %d)", warnBefore, n)
	}
}

// TestAI6StatusDaemonScopeWithZeroSessions is the field-ownership test the
// status contract demands: every identity-lifecycle field these tests add is
// answered at DAEMON scope by a daemon with no live sessions at all, with the
// per-key rows naming algorithm, selector, fingerprint and window, so the
// document is useful before the first client ever connects.
func TestAI6StatusDaemonScopeWithZeroSessions(t *testing.T) {
	dir := t.TempDir()
	ident := makeTestIdentity(t, dir, "dora")
	notAfter := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	// earl's key ends 48h minus 2 minutes out: its refusal instant (not_after
	// plus the outward tolerance) is 2 minutes PAST the 48h window, so it is
	// not expiring yet. A warning that compared the raw not_after instead of
	// the refusal instant would count it — the off-by-the-tolerance error.
	earl := makeTestIdentity(t, dir, "earl")
	earlAfter := time.Now().UTC().Add(48*time.Hour - 2*time.Minute).Format(time.RFC3339)
	doc := `{"clients":[` + v3EntryJSON("dora", "", v3KeyJSON(t, identityBundle(t, ident), fmt.Sprintf(`,"not_after":%q`, notAfter))) + `,` + v3EntryJSON("earl", "", v3KeyJSON(t, identityBundle(t, earl), fmt.Sprintf(`,"not_after":%q`, earlAfter))) + `]}`
	ringPath := filepath.Join(dir, "ring.json")
	if err := os.WriteFile(ringPath, []byte(doc), 0o600); err != nil {
		t.Fatalf("write ring: %v", err)
	}
	ring, sha, err := LoadKeyRingHashed(ringPath)
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	var log safeBuffer
	r := &DaemonRunner{Registry: daemon.NewRegistry(0), Log: NewLockedWriter(&log), ExpiryWarn: 48 * time.Hour}
	r.KeyRing = NewKeyRingHolder(ring, ringPath, sha)
	r.noteKeyringLoad(len(doc), nil)
	if n := r.warnExpiring(ring, "load"); n != 1 {
		t.Fatalf("warnExpiring found %d keys inside a 48h window, want 1 (key refuses in 24h+5m)", n)
	}

	snap := r.BuildStatusSnapshot(StatusMeta{})
	if snap.DaemonClock == "" {
		t.Error("daemon_clock empty on a daemon that has judged validity")
	}
	if snap.RevocationEnforce != "load" {
		t.Errorf("revocation_enforce = %q, want the normalised default load", snap.RevocationEnforce)
	}
	if want := int64((48 * time.Hour).Seconds()); snap.ExpiryWarnSeconds != want {
		t.Errorf("expiry_warn_seconds = %d, want %d", snap.ExpiryWarnSeconds, want)
	}
	if snap.ExpiringSoon != 1 {
		t.Errorf("expiring_within_30d = %d, want 1 (the warning and the counter are the same answer)", snap.ExpiringSoon)
	}
	if snap.KeyRing == nil || snap.KeyRing.Bytes != len(doc) {
		t.Errorf("keyring_bytes = %+v, want %d (the accepted document's own size)", snap.KeyRing, len(doc))
	}
	if len(snap.Keys) != 2 {
		t.Fatalf("%d per-key rows with zero live sessions, want 2", len(snap.Keys))
	}
	row := snap.Keys[0]
	if row.ID != "dora" || row.Alg != auth.RingV2Algorithm || row.NotAfter != notAfter || row.Revoked {
		t.Errorf("key row = %+v", row)
	}
	for _, k := range snap.Keys {
		if k.ID == "earl" && k.Expiring {
			t.Errorf("earl counted as expiring: its refusal instant is past the window (not_after %s + tolerance)", earlAfter)
		}
	}
	if len(row.Selector) != 16 || strings.ToLower(row.Selector) != row.Selector {
		t.Errorf("selector = %q, want 16 lowercase hex", row.Selector)
	}
	if !strings.HasPrefix(row.Fingerprint, "sha384:") {
		t.Errorf("fingerprint = %q, want the sha384: form", row.Fingerprint)
	}
	if row.State != KeyStateActive || !row.Expiring {
		t.Errorf("state/expiring = %s/%t, want active/true", row.State, row.Expiring)
	}
	if got := log.String(); !strings.Contains(got, "warning: identity dora") || !strings.Contains(got, "daemon refuses at=") || !strings.Contains(got, "daemon_clock=") {
		t.Errorf("expiring warning line incomplete:\n%s", got)
	}

	// A clean ring produces no warning at all: the absence is the answer.
	clean := ai6BoundedRing(t, "dora", "", time.Now().UTC().Add(365*24*time.Hour).Format(time.RFC3339))
	var quiet safeBuffer
	r2 := &DaemonRunner{Registry: daemon.NewRegistry(0), Log: NewLockedWriter(&quiet), ExpiryWarn: 48 * time.Hour}
	if n := r2.warnExpiring(clean, "load"); n != 0 || quiet.String() != "" {
		t.Errorf("clean ring warned (%d lines %q), want silence", n, quiet.String())
	}
}

// TestAI6IdentityRefusalNamesRejectedBytes is the error-text rule for the new
// refusal class: the identity, the computed selector of the rejected key, its
// fingerprint in the same sha384 form every other surface prints, and the
// deciding clock — and NOT a truncated public-key prefix, which is the one
// form an operator cannot grep back to a ring entry.
func TestAI6IdentityRefusalNamesRejectedBytes(t *testing.T) {
	ring := ai6BoundedRing(t, "erin", "", "2020-01-01T00:00:00Z")
	now := time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
	rows := RingKeyVerdicts(ring, now, 0)
	if rows[0].State != KeyStateExpired {
		t.Fatalf("fixture key state = %s, want expired", rows[0].State)
	}
	_, err := ring.CheckKey("erin", ring.Keys("erin")[0].Selector, now)
	subject := identityRefusalSubject(ring, "erin", err, now)
	if !strings.Contains(subject, "computed_selector="+rows[0].Selector) {
		t.Errorf("refusal does not name the computed selector:\n%s", subject)
	}
	if !strings.Contains(subject, "fingerprint="+rows[0].Fingerprint) || !strings.Contains(subject, "fingerprint=sha384:") {
		t.Errorf("refusal does not name the rejected key's fingerprint:\n%s", subject)
	}
	if !strings.HasSuffix(subject, "daemon_clock="+now.UTC().Format(time.RFC3339)) {
		t.Errorf("refusal does not end with the deciding clock:\n%s", subject)
	}
	// No truncated public-key prefix anywhere: 16 hex characters of the
	// bundle are far longer than the selector and must not leak in.
	if idx := strings.Index(subject, "public_key"); idx >= 0 {
		t.Errorf("refusal quotes key material directly:\n%s", subject[idx:])
	}
}

// TestAI6RevokedFloodAggregatesOneLinePerSourceAndReason is the journal-flood
// rule for the new refusal class: a fleet of revoked dials from one source
// increments the refusal counter every time but writes exactly ONE aggregate
// line for that (source, reason) — the condition of the count claim is that
// nothing was dropped, asserted before the count is trusted. Sending the
// refusal inline instead of through the bounded queue reddens this test.
func TestAI6RevokedFloodAggregatesOneLinePerSourceAndReason(t *testing.T) {
	d := ai3Start(t, "load", time.Hour)
	ai3Live(t, d)
	d.ai3RevokeRing(t)

	const fleet = 3
	for i := 0; i < fleet; i++ {
		if _, err := ai3Dial(t, d, d.alice, d.genA.pin); err == nil {
			t.Fatalf("dial %d to a revoked identity authenticated", i)
		}
	}
	snap := d.r.BuildStatusSnapshot(StatusMeta{})
	if snap.RefusalsDropped != 0 {
		t.Fatalf("refusals_dropped = %d; the aggregate count below cannot be trusted while events are being dropped", snap.RefusalsDropped)
	}
	if snap.Refusals < fleet {
		t.Fatalf("refusals = %d, want at least %d", snap.Refusals, fleet)
	}
	// Retirement drains the queue and flushes the aggregates (the drainer's
	// drain-then-flush law), which is the deterministic way to observe the
	// one-line-per-(source, reason) claim without waiting on the 30s window.
	d.cancel()
	waitFor(t, 10*time.Second, "the aggregate refusal line", func() bool {
		return strings.Contains(d.log.String(), fmt.Sprintf("refused x%d", fleet))
	})
	if n := ai3Count(d, "peer source="); n != 1 {
		t.Errorf("%d refusal lines for %d refusals from one source and one reason, want exactly 1 aggregate line:\n%s",
			n, fleet, d.log.String())
	}
	line := d.log.String()
	if !strings.Contains(line, "computed_selector=") || !strings.Contains(line, "daemon_clock=") {
		t.Errorf("aggregate line lost the named-key refusal text:\n%s", line)
	}
}

// TestAI6FiveLifecycleNamesStayDistinct guards the name-collision failure: the
// ephemeral KEM fingerprint, the server identity fingerprint, the client
// identity fingerprint, the ring selector, and the QKD key ID are five
// different things that all render as identifier-shaped strings. One live
// session plus one ring supplies four real values; the QKD posture supplies
// the fifth, the most recently consumed key ID. They must be pairwise
// distinct and each must appear only under its own name. The QKD key ID has
// its own slot in the status document — qkd_key_id — per the owner's ruling
// of 2026-12-09, so the guard is now the explicit own-name rendering check
// below plus the bare key_id ban: a second, unnamed home for the key ID is
// how the names collide.
func TestAI6FiveLifecycleNamesStayDistinct(t *testing.T) {
	d := ai3Start(t, "load", time.Hour)
	_, row := ai3Live(t, d)
	// The QKD posture with one consumed ID: the document reports the channel
	// and the latest consumed key ID. The fixture ID is a dashed UUID, so it
	// is pairwise distinct from the hex fingerprints and the hex selector.
	const qkdFixtureKeyID = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	d.r.QKD = &QKDServerOptions{Source: string(conf.QKDSourceAPI)}
	store, err := seedlayer.NewConsumedIDStore(filepath.Join(filepath.Dir(d.ringPath), "qkd-consumed.ids"), 0)
	if err != nil {
		t.Fatalf("consumed-id store: %v", err)
	}
	if err := store.Consume(qkdFixtureKeyID); err != nil {
		t.Fatalf("consume fixture key id: %v", err)
	}
	d.r.qkdStore = store
	snap := d.r.BuildStatusSnapshot(StatusMeta{})
	if len(snap.Keys) == 0 {
		t.Fatal("no per-key rows in the snapshot")
	}
	if snap.QKDChannel != string(conf.QKDSourceAPI) {
		t.Fatalf("qkd_channel = %q, want the configured source", snap.QKDChannel)
	}
	if snap.QKDKeyID != qkdFixtureKeyID {
		t.Fatalf("qkd_key_id = %q, want the latest consumed ID", snap.QKDKeyID)
	}
	names := map[string]string{
		"kem_fingerprint":             row.KemFingerprint,
		"server_identity_fingerprint": row.ServerIdentityFingerprint,
		"client_identity_fingerprint": row.ClientIdentityFingerprint,
		"selector":                    snap.Keys[0].Selector,
		"qkd_key_id":                  qkdFixtureKeyID,
	}
	for name, v := range names {
		if v == "" {
			t.Errorf("%s is empty", name)
		}
	}
	for n1, v1 := range names {
		for n2, v2 := range names {
			if n1 < n2 && v1 == v2 {
				t.Errorf("%s and %s carry the same value %s", n1, n2, v1)
			}
		}
	}
	body, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// The bare key_id slot stays forbidden: the ruled field is qkd_key_id,
	// under its own name, and an unnamed key_id slot is the collision this
	// test exists to prevent. ("qkd_key_id" does not contain the quoted bare
	// token, so the ban still holds with the ruled field present.)
	for _, forbidden := range []string{`"key_id"`, `"keyid"`} {
		if strings.Contains(strings.ToLower(string(body)), forbidden) {
			t.Errorf("status document grew a bare key ID slot (%s): the QKD key ID belongs under its own name, qkd_key_id", forbidden)
		}
	}
	// And each value appears under exactly its own name in the document.
	for name, v := range names {
		if name == "selector" {
			continue // selector appears in the per-key row and the warning lines by design
		}
		if !strings.Contains(string(body), `"`+name+`":"`+v+`"`) {
			t.Errorf("%s value %s not rendered under its own name", name, v)
		}
	}
}
