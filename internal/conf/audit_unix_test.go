//go:build unix

package conf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestConfGovernanceAudit exercises auditConfGovernance directly so the
// ruled verdicts (refuse conf-with-hooks, warn the rest, no-op off-root) are
// pinned without needing the test process to be uid 0: the function's `root`
// argument is what gates the audit, not the live euid.
func TestConfGovernanceAudit(t *testing.T) {
	dir := t.TempDir()
	// os.WriteFile masks the mode with the process umask, so set the exact
	// permission bits explicitly afterwards.
	writeMode := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A group/other-writable file (loose) regardless of owner.
	looseConf := writeMode("loose.conf", 0o666)
	// Tight: owner is the running (non-root) user and 0600, so neither loose
	// nor leaky.
	tightConf := writeMode("tight.conf", 0o600)
	// Group-readable secret (leaky).
	leakyKey := writeMode("id.key", 0o644)
	tightKey := writeMode("id.tight", 0o600)

	t.Run("loose conf with hooks refuses", func(t *testing.T) {
		warns, refusal := auditConfGovernance(looseConf, true, true, nil)
		if refusal == nil {
			t.Fatal("loose conf with hooks must refuse")
		}
		if !errors.Is(refusal, ErrConfGovernance) {
			t.Errorf("refusal %v does not wrap ErrConfGovernance", refusal)
		}
		if !strings.Contains(refusal.Error(), "writable outside root; refusing to run root hooks") {
			t.Errorf("refusal line = %q, want the pinned governance refusal text", refusal)
		}
		if len(warns) != 0 {
			t.Errorf("a refusal must not also emit warnings, got %v", warns)
		}
	})

	t.Run("loose conf without hooks refuses", func(t *testing.T) {
		warns, refusal := auditConfGovernance(looseConf, true, false, nil)
		if refusal == nil {
			t.Fatal("loose conf without hooks must refuse")
		}
		if !errors.Is(refusal, ErrConfGovernance) {
			t.Errorf("refusal %v does not wrap ErrConfGovernance", refusal)
		}
		if !strings.Contains(refusal.Error(), "writable outside root; refusing to start") {
			t.Errorf("refusal line = %q, want the pinned governance refusal text", refusal)
		}
		if len(warns) != 0 {
			t.Errorf("a refusal must not also emit warnings, got %v", warns)
		}
	})

	t.Run("group-readable secret warns", func(t *testing.T) {
		warns, refusal := auditConfGovernance(tightConf, true, false, []string{leakyKey})
		if refusal != nil {
			t.Fatalf("tight conf must not refuse: %v", refusal)
		}
		if len(warns) != 1 || !strings.Contains(warns[0], "readable by group or other") {
			t.Errorf("warnings = %v, want one secret-readable warning", warns)
		}
	})

	t.Run("tight conf and tight secret is silent", func(t *testing.T) {
		warns, refusal := auditConfGovernance(tightConf, true, true, []string{tightKey})
		if refusal != nil || len(warns) != 0 {
			t.Errorf("tight everything: refusal=%v warns=%v, want none", refusal, warns)
		}
	})

	t.Run("off-root is a no-op", func(t *testing.T) {
		warns, refusal := auditConfGovernance(looseConf, false, true, []string{leakyKey})
		if refusal != nil || len(warns) != 0 {
			t.Errorf("root=false must no-op: refusal=%v warns=%v", refusal, warns)
		}
	})
}

// TestTrustAnchorGovernance exercises auditTrustAnchors — the extension of the
// governance ruling to the key ring JSON and the pinned server key, the two
// files that decide WHO the privileged flow authenticates against. The ruled
// verdicts: root refuses a loose anchor (a non-root writer gets its own chosen
// key trusted), warns any anchor looser than 0600, skips absent anchors (their
// own reader reports the absence), and no-ops off-root. Like the conf audit,
// the function's `root` argument gates the ruling, so the root axis is pinned
// without needing uid 0.
func TestTrustAnchorGovernance(t *testing.T) {
	dir := t.TempDir()
	writeMode := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(`{"keys":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	groupWritableRing := writeMode("ring.group.json", 0o664)
	otherWritablePin := writeMode("pin.other.pub", 0o646)
	leakyRing := writeMode("ring.leaky.json", 0o644)
	tightPin := writeMode("pin.tight.pub", 0o600)

	t.Run("group-writable ring refuses as root", func(t *testing.T) {
		warns, refusal := auditTrustAnchors(true, groupWritableRing)
		if refusal == nil {
			t.Fatal("root must refuse a group-writable ring")
		}
		if !errors.Is(refusal, errAnchorGovernance) {
			t.Errorf("refusal %v does not wrap errAnchorGovernance", refusal)
		}
		if !strings.Contains(refusal.Error(), "writable outside root; refusing to authenticate against it") {
			t.Errorf("refusal line = %q, want the pinned governance refusal text", refusal)
		}
		if !strings.Contains(refusal.Error(), groupWritableRing) {
			t.Errorf("refusal does not name the path: %v", refusal)
		}
		if len(warns) != 0 {
			t.Errorf("a refusal must not also emit warnings, got %v", warns)
		}
	})

	t.Run("other-writable pin refuses as root", func(t *testing.T) {
		_, refusal := auditTrustAnchors(true, otherWritablePin)
		if !errors.Is(refusal, errAnchorGovernance) {
			t.Fatalf("root must refuse an other-writable pin, got %v", refusal)
		}
	})

	t.Run("group-readable anchor warns, never passes silently", func(t *testing.T) {
		warns, refusal := auditTrustAnchors(true, leakyRing, tightPin)
		if refusal != nil {
			t.Fatalf("a readable-but-not-writable anchor must only warn: %v", refusal)
		}
		if len(warns) != 1 || !strings.Contains(warns[0], "is looser than 0600") || !strings.Contains(warns[0], leakyRing) {
			t.Errorf("warnings = %v, want exactly one looser-than-0600 line naming %s", warns, leakyRing)
		}
	})

	t.Run("tight anchors are silent", func(t *testing.T) {
		warns, refusal := auditTrustAnchors(true, tightPin)
		if refusal != nil || len(warns) != 0 {
			t.Errorf("tight anchor: refusal=%v warns=%v, want none", refusal, warns)
		}
	})

	t.Run("empty and absent paths are skipped", func(t *testing.T) {
		warns, refusal := auditTrustAnchors(true, "", filepath.Join(dir, "gone.pub"))
		if refusal != nil || len(warns) != 0 {
			t.Errorf("absent/empty anchors: refusal=%v warns=%v, want none (the reader reports absence)", refusal, warns)
		}
	})

	t.Run("off-root is a no-op", func(t *testing.T) {
		warns, refusal := auditTrustAnchors(false, groupWritableRing, otherWritablePin, leakyRing)
		if refusal != nil || len(warns) != 0 {
			t.Errorf("root=false must no-op: refusal=%v warns=%v", refusal, warns)
		}
	})

	t.Run("refusal wins over queued warnings", func(t *testing.T) {
		// The leaky anchor is audited first and only warns; the loose anchor
		// after it refuses, and the run must surface the refusal ALONE,
		// matching the conf audit's shape.
		warns, refusal := auditTrustAnchors(true, leakyRing, groupWritableRing)
		if refusal == nil {
			t.Fatal("a loose anchor later in the list must still refuse")
		}
		if len(warns) != 0 {
			t.Errorf("refusing run emitted warnings: %v", warns)
		}
	})
}

// TestAnchorSymlinkRefused pins the O_NOFOLLOW refusal: an anchor planted as
// a symlink is refused by the audit, never followed.
func TestAnchorSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.pub")
	if err := os.WriteFile(real, []byte("public-key-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.pub")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, refusal := auditTrustAnchors(true, link); refusal == nil {
		t.Errorf("auditTrustAnchors followed a symlink anchor; want a refusal")
	}
	if _, refusal := auditPrivateSeeds(true, link); refusal == nil {
		t.Errorf("auditPrivateSeeds followed a symlink anchor; want a refusal")
	}
}

func TestPrivateSeedAuditModeTable(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		mode os.FileMode
		want bool
	}{
		{0o600, false},
		{0o640, true},
		{0o604, true},
		{0o620, true},
		{0o666, true},
	}
	for _, tc := range cases {
		path := filepath.Join(dir, fmt.Sprintf("seed-%04o", tc.mode))
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		t.Run(fmt.Sprintf("%04o", tc.mode), func(t *testing.T) {
			_, refusal := auditPrivateSeeds(true, path)
			if tc.want && refusal == nil {
				t.Fatalf("auditPrivateSeeds(%s, %04o) returned nil refusal, want refuse", path, tc.mode)
			}
			if !tc.want && refusal != nil {
				t.Fatalf("auditPrivateSeeds(%s, %04o) = %v, want accept", path, tc.mode, refusal)
			}
			if tc.want {
				if !errors.Is(refusal, errAnchorGovernance) {
					t.Errorf("refusal %v does not wrap errAnchorGovernance", refusal)
				}
				if !strings.Contains(refusal.Error(), path) || !strings.Contains(refusal.Error(), "mode") {
					t.Errorf("refusal %q does not name path+mode", refusal)
				}
			}
		})
	}
}

func TestTrustAnchorAuditModeTable(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		mode os.FileMode
		want bool // true = warn-class (no refusal)
	}{
		{0o600, true},  // silent
		{0o644, true},  // other-read -> warn
		{0o640, true},  // group-read -> warn
		{0o620, false}, // group-write -> refuse
		{0o660, false}, // group-write -> refuse
		{0o666, false}, // group+other writable -> refuse
	}
	for _, tc := range cases {
		path := filepath.Join(dir, fmt.Sprintf("pin-%04o", tc.mode))
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		t.Run(fmt.Sprintf("%04o", tc.mode), func(t *testing.T) {
			warns, refusal := auditTrustAnchors(true, path)
			if tc.want && refusal != nil {
				t.Fatalf("auditTrustAnchors(%s, %04o) = %v, want warn-class (no refusal)", path, tc.mode, refusal)
			}
			if !tc.want && refusal == nil {
				t.Fatalf("auditTrustAnchors(%s, %04o) returned nil refusal, want refuse", path, tc.mode)
			}
			if tc.want && tc.mode != 0o600 {
				if len(warns) == 0 {
					t.Fatalf("auditTrustAnchors(%s, %04o) returned no warnings, want a warn-class line", path, tc.mode)
				}
				if !strings.Contains(warns[0], path) {
					t.Errorf("warning %q does not name the path", warns[0])
				}
			}
		})
	}
}

// TestConfGovernanceWritabilityMatrix pins (AC-AD7): a root-owned loose conf
// refuses at the audit (root axis) with the verbatim refusal text, regardless
// of hooks; a non-root caller is a no-op; a tight conf does not refuse.
