//go:build linux

package xfrm

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// writeXfrmStatFile writes a minimal xfrm_stat-style file containing the given
// "name value" lines and returns its path.
func writeXfrmStatFile(t *testing.T, lines ...string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "xfrm_stat")
	content := ""
	for _, l := range lines {
		content += l + "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write xfrm_stat fixture: %v", err)
	}
	return path
}

// TestReadXfrmStatOversizeHappy pins that the pinned counter is read when
// present and that Total reports it.
func TestReadXfrmStatOversizeHappy(t *testing.T) {
	path := writeXfrmStatFile(t,
		"XfrmInError 3",
		"XfrmOutStateModeError 7",
		"XfrmOutNoStates 2",
	)
	got, err := ReadXfrmStatOversize(path)
	if err != nil {
		t.Fatalf("ReadXfrmStatOversize: %v", err)
	}
	if got.ModeError != 7 {
		t.Fatalf("counters = %+v, want ModeError 7", got)
	}
	if got.Total() != 7 {
		t.Fatalf("Total = %d, want 7", got.Total())
	}
}

// TestReadXfrmStatOversizeMissingModeError pins the fail-loud behavior when
// the pinned counter is absent — a kernel whose name set differs, or a typo.
// A missing counter must never silently read zero.
func TestReadXfrmStatOversizeMissingModeError(t *testing.T) {
	path := writeXfrmStatFile(t,
		"XfrmOutError 4",
		"XfrmInError 0",
	)
	_, err := ReadXfrmStatOversize(path)
	if err == nil {
		t.Fatal("expected error for missing XfrmOutStateModeError, got nil")
	}
	if !errors.Is(err, ErrXfrmStatCounterMissing) {
		t.Fatalf("error %v does not wrap ErrXfrmStatCounterMissing", err)
	}
}

// TestReadXfrmStatOversizeBadValue pins that a non-numeric counter value is a
// wrapped parse error, not a silent zero.
func TestReadXfrmStatOversizeBadValue(t *testing.T) {
	path := writeXfrmStatFile(t,
		"XfrmOutStateModeError notanumber",
		"XfrmOutNoStates 2",
	)
	_, err := ReadXfrmStatOversize(path)
	if err == nil {
		t.Fatal("expected parse error for non-numeric value, got nil")
	}
}

// TestReadXfrmStatOversizeMissingFile pins that an absent file is a wrapped
// error.
func TestReadXfrmStatOversizeMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "no-such-file")
	_, err := ReadXfrmStatOversize(path)
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}
