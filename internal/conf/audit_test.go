package conf

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeFileInfo is an fs.FileInfo whose Sys carries no platform metadata: the
// seam that produces govOK=false without racing the kernel, mirroring what
// f.Stat can yield on a filesystem without unix ownership semantics.
type fakeFileInfo struct{}

func (fakeFileInfo) Name() string       { return "x.conf" }
func (fakeFileInfo) Size() int64        { return 1 }
func (fakeFileInfo) Mode() fs.FileMode  { return 0o600 }
func (fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (fakeFileInfo) IsDir() bool        { return false }
func (fakeFileInfo) Sys() any           { return nil }

// TestMetadataMissingRefuses pins (a): the governance view is built from
// metadata that the audit can actually rule on, and when it cannot, a
// privileged caller REFUSES instead of passing.
func TestMetadataMissingRefuses(t *testing.T) {
	// Metadata without platform stat maps to not-ok, it does not silently
	// rule "tight".
	if _, ok := governanceFromInfo("/x.conf", fakeFileInfo{}); ok {
		t.Fatal("Sys()-less metadata must map to govOK=false")
	}

	gov := governanceFile{Path: "/gone/absent.conf"}
	warns, refusal := AuditConfSnapshot(gov, errors.New("governance metadata unavailable"), true, true, nil)
	if refusal == nil {
		t.Fatal("missing metadata must REFUSE a privileged caller (it used to pass)")
	}
	if !errors.Is(refusal, ErrConfGovernance) {
		t.Errorf("refusal %v does not wrap ErrConfGovernance", refusal)
	}
	if !strings.Contains(refusal.Error(), "metadata") {
		t.Errorf("refusal %q must name the metadata failure", refusal)
	}
	if len(warns) != 0 {
		t.Errorf("a refusal must not also emit warnings, got %v", warns)
	}

	// Fail closed even with no hooks configured: with no metadata no verdict
	// (warn-vs-refuse) can be computed at all.
	if _, refusal := AuditConfSnapshot(gov, errors.New("governance metadata unavailable"), true, false, nil); refusal == nil {
		t.Error("missing metadata must refuse even without hooks (fail closed)")
	}

	// Root-only semantics survive: off-root the audit stays a no-op.
	if warns, refusal := AuditConfSnapshot(gov, errors.New("governance metadata unavailable"), false, true, nil); refusal != nil || len(warns) != 0 {
		t.Errorf("root=false must no-op: refusal=%v warns=%v", refusal, warns)
	}

	// The pathname-based wrapper: a conf path that cannot be stat'ed used to
	// PASS the gate; it now refuses.
	absent := filepath.Join(t.TempDir(), "absent.conf")
	if _, refusal := auditConfGovernance(absent, true, true, nil); refusal == nil || !errors.Is(refusal, ErrConfGovernance) {
		t.Errorf("auditConfGovernance on an unstat-able path = %v, want an ErrConfGovernance refusal", refusal)
	}

	// The snapshot loader surfaces a failed open as the same read error the
	// legacy loader used, and the flow itself does not invent a second one.
	if _, err := OpenConfSnapshot(absent); err == nil || !strings.Contains(err.Error(), "read") {
		t.Errorf("OpenConfSnapshot on a missing file = %v, want a read error", err)
	}
}

// TestRuledShapesUnchanged pins (c, first half): the loose refusal and
// leaky warning keep their ruled shapes through the fd-bound core, with the
// conf verdict taken from the open descriptor's metadata.
func TestRuledShapesUnchanged(t *testing.T) {
	dir := t.TempDir()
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
	looseConf := writeMode("loose.conf", 0o666)
	tightConf := writeMode("tight.conf", 0o600)
	leakyKey := writeMode("id.key", 0o644)

	looseGov, err := InspectGovernanceFile(looseConf)
	if err != nil {
		t.Fatal(err)
	}
	warns, refusal := AuditConfSnapshot(looseGov, nil, true, true, nil)
	if refusal == nil || !errors.Is(refusal, ErrConfGovernance) {
		t.Fatalf("loose conf with hooks must still refuse, got %v", refusal)
	}
	if !strings.Contains(refusal.Error(), "writable outside root; refusing to run root hooks") || len(warns) != 0 {
		t.Errorf("refusal shape changed: %q / warns %v", refusal, warns)
	}

	warns, refusal = AuditConfSnapshot(looseGov, nil, true, false, nil)
	if refusal == nil || !errors.Is(refusal, ErrConfGovernance) {
		t.Errorf("loose conf without hooks must refuses with ErrConfGovernance, got %v", refusal)
	}
	if !strings.Contains(refusal.Error(), "writable outside root; refusing to start") || len(warns) != 0 {
		t.Errorf("no-hook loose refusal shape changed: %q / warns %v", refusal, warns)
	}

	tightGov, err := InspectGovernanceFile(tightConf)
	if err != nil {
		t.Fatal(err)
	}
	warns, refusal = AuditConfSnapshot(tightGov, nil, true, true, []string{leakyKey})
	if refusal != nil {
		t.Fatalf("tight conf must not refuse: %v", refusal)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "readable by group or other") {
		t.Errorf("leaky secret warning changed: %v", warns)
	}
}

// TestSnapshotStaysBounded pins that the fd-bound read keeps the
// maxConfBytes ceiling: the bound is enforced by the LimitReader, not only
// by the advisory stat.
func TestSnapshotStaysBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.conf")
	data := bytes.Repeat([]byte("# x\n"), maxConfBytes/4+16) // > maxConfBytes
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenConfSnapshot(p); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("oversized snapshot = %v, want a too-large refusal", err)
	}
	// The legacy loader keeps its identical cap.
	if _, err := ParseINI(p); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("oversized ParseINI = %v, want a too-large refusal", err)
	}
}

// TestMetadataUnavailableWrapsUnderlyingError pins the ELOOP/errno wrap: a
// conf path that cannot be stat'ed (a symlink loop) refuses with the
// underlying error named, not a bare "metadata unavailable".
func TestMetadataUnavailableWrapsUnderlyingError(t *testing.T) {
	dir := t.TempDir()
	loop := filepath.Join(dir, "loop.conf")
	if err := os.Symlink("loop.conf", loop); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, refusal := auditConfGovernance(loop, true, true, nil)
	if refusal == nil {
		t.Fatal("a symlink loop at the conf path must REFUSE")
	}
	if !errors.Is(refusal, ErrConfGovernance) {
		t.Errorf("refusal %v does not wrap ErrConfGovernance", refusal)
	}
	if !strings.Contains(refusal.Error(), "too many levels") {
		t.Errorf("refusal %q must name the underlying ELOOP error, got: %v", refusal, refusal)
	}
}

// TestTrustAnchorParentDirWritableRefused
func TestTrustAnchorParentDirWritableRefused(t *testing.T) {
	dir := t.TempDir()
	defer func() { _ = os.Chmod(dir, 0o700) }()
	anchor := filepath.Join(dir, "anchor.pem")
	if err := os.WriteFile(anchor, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	_, _, refusal := AuditTrustAnchorsBytes(true, anchor)
	if refusal == nil {
		t.Fatalf("AuditTrustAnchorsBytes accepted an anchor under a world-writable parent; want refusal")
	}
	if !strings.Contains(refusal.Error(), "parent directory") {
		t.Errorf("refusal %q does not name the parent-directory cause", refusal)
	}
	_, _, refusal = AuditPrivateSeedsBytes(true, anchor)
	if refusal == nil {
		t.Fatalf("AuditPrivateSeedsBytes accepted an anchor under a world-writable parent; want refusal")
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
func TestConfGovernanceWritabilityMatrix(t *testing.T) {
	dir := t.TempDir()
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
	groupWritable := writeMode("group-writable.conf", 0o664)
	tight := writeMode("tight.conf", 0o600)

	gwGov, err := InspectGovernanceFile(groupWritable)
	if err != nil {
		t.Fatal(err)
	}
	tightGov, err := InspectGovernanceFile(tight)
	if err != nil {
		t.Fatal(err)
	}
	if !gwGov.Loose {
		t.Fatal("group-writable conf must be loose")
	}
	if tightGov.Loose {
		t.Fatal("tight conf must not be loose")
	}

	t.Run("root + hooks + group-writable refuses", func(t *testing.T) {
		warns, refusal := AuditConfSnapshot(gwGov, nil, true, true, nil)
		if refusal == nil || !errors.Is(refusal, ErrConfGovernance) {
			t.Fatalf("got refusal %v, want ErrConfGovernance", refusal)
		}
		if !strings.Contains(refusal.Error(), "writable outside root; refusing to run root hooks") {
			t.Errorf("refusal = %q", refusal)
		}
		if len(warns) != 0 {
			t.Errorf("refusal must not also warn: %v", warns)
		}
	})

	t.Run("root + no hooks + group-writable refuses", func(t *testing.T) {
		warns, refusal := AuditConfSnapshot(gwGov, nil, true, false, nil)
		if refusal == nil || !errors.Is(refusal, ErrConfGovernance) {
			t.Fatalf("got refusal %v, want ErrConfGovernance", refusal)
		}
		want := "burrow: conf " + gwGov.Path + ": mode 0664 owned by uid " + fmt.Sprintf("%d", gwGov.Owner) + ", writable outside root; refusing to start"
		if !strings.Contains(refusal.Error(), want) {
			t.Errorf("refusal = %q, want substring %q", refusal, want)
		}
		if len(warns) != 0 {
			t.Errorf("refusal must not also warn: %v", warns)
		}
	})

	t.Run("non-root + group-writable: no-op", func(t *testing.T) {
		warns, refusal := AuditConfSnapshot(gwGov, nil, false, true, nil)
		if refusal != nil {
			t.Errorf("non-root must not refuse: %v", refusal)
		}
		if len(warns) != 0 {
			t.Errorf("non-root must not warn: %v", warns)
		}
	})

	t.Run("root + tight conf: no refusal", func(t *testing.T) {
		warns, refusal := AuditConfSnapshot(tightGov, nil, true, true, nil)
		if refusal != nil {
			t.Errorf("tight conf must not refuse: %v", refusal)
		}
		if len(warns) != 0 {
			t.Errorf("tight conf must not warn: %v", warns)
		}
	})
}
