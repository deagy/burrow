//go:build unix

package conf

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestAuditReadFailureRecordsOrdinaryError pins the audited-read registry on
// trust-anchor axis: an ordinary open failure that is neither not-found nor a
// non-regular-file case must not be dropped. A path whose parent is a regular
// file makes os.OpenFile yield ENOTDIR deterministically (and the failure is
// reproducible whether root=true or false, because the failure happens before
// the root/non-root branching). The audit still skips the path without a
// refusal, but AuditReadFailure must surface the recorded cause.
func TestAuditReadFailureRecordsOrdinaryError(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	ringPath := filepath.Join(blocker, "clients.json")

	warnings, audited, refusal := AuditTrustAnchorsBytes(false, ringPath)
	if refusal != nil {
		t.Fatalf("ordinary read failure must not refuse: %v", refusal)
	}
	if len(warnings) != 0 {
		t.Fatalf("ordinary read failure must not warn: %v", warnings)
	}
	if len(audited) != 0 {
		t.Fatalf("failed path must not appear in audited map: %v", audited)
	}

	cause := AuditReadFailure(ringPath)
	if cause == nil {
		t.Fatal("AuditReadFailure must record the ordinary open failure, got nil")
	}
	if !errors.Is(cause, syscall.ENOTDIR) {
		t.Fatalf("recorded cause must wrap ENOTDIR, got %v", cause)
	}
	if errors.Is(cause, fs.ErrNotExist) {
		// ENOTDIR is not not-found; the recorded failure must keep its own
		// identity instead of being conflated with fs.ErrNotExist.
		t.Fatalf("recorded cause must not masquerade as fs.ErrNotExist: %v", cause)
	}
}

// TestAuditReadFailureRecordsNotFound pins that the genuine not-found case
// keeps reporting not-found: the recorded failure is the audited read's own
// ENOENT, named with the path, so callers can report it without reopening.
func TestAuditReadFailureRecordsNotFound(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "gone.json")

	_, _, refusal := AuditTrustAnchorsBytes(false, missing)
	if refusal != nil {
		t.Fatalf("not-found must not refuse: %v", refusal)
	}

	cause := AuditReadFailure(missing)
	if cause == nil {
		t.Fatal("AuditReadFailure must record the not-found failure, got nil")
	}
	if !errors.Is(cause, fs.ErrNotExist) {
		t.Fatalf("recorded cause must wrap fs.ErrNotExist, got %v", cause)
	}
}

// TestAuditReadFailureClearedOnSuccess pins that a path that audits cleanly
// leaves no stale failure record: the registry is overwritten on failure and
// cleared on success, so a later successful audit is reported as healthy.
func TestAuditReadFailureClearedOnSuccess(t *testing.T) {
	dir := t.TempDir()
	ringPath := filepath.Join(dir, "clients.json")

	// First audit: file missing, failure recorded.
	if _, _, refusal := AuditTrustAnchorsBytes(false, ringPath); refusal != nil {
		t.Fatalf("not-found must not refuse: %v", refusal)
	}
	if AuditReadFailure(ringPath) == nil {
		t.Fatal("missing path must record a failure")
	}

	// Second audit: file present and clean, record must be cleared.
	if err := os.WriteFile(ringPath, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, refusal := AuditTrustAnchorsBytes(false, ringPath); refusal != nil {
		t.Fatalf("clean file must not refuse: %v", refusal)
	}
	if cause := AuditReadFailure(ringPath); cause != nil {
		t.Fatalf("successful audit must clear the failure record, got %v", cause)
	}
}

// TestAuditReadFailurePrivateSeedRecords pins the private-seed axis: the same
// ordinary-failure recording applies, so the seed audit cannot drop a
// permission or I/O error either.
func TestAuditReadFailurePrivateSeedRecords(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	seedPath := filepath.Join(blocker, "server.seed")

	warnings, audited, refusal := AuditPrivateSeedsBytes(false, seedPath)
	if refusal != nil {
		t.Fatalf("ordinary read failure must not refuse: %v", refusal)
	}
	if len(warnings) != 0 {
		t.Fatalf("ordinary read failure must not warn: %v", warnings)
	}
	if len(audited) != 0 {
		t.Fatalf("failed path must not appear in audited map: %v", audited)
	}

	cause := AuditReadFailure(seedPath)
	if cause == nil {
		t.Fatal("AuditReadFailure must record the ordinary open failure, got nil")
	}
	if !errors.Is(cause, syscall.ENOTDIR) {
		t.Fatalf("recorded cause must wrap ENOTDIR, got %v", cause)
	}
}
