package expand

// inventory_test.go is the pin that the documented package inventory matches the
// tree: every directory with non-test Go files — the library packages under pkg/,
// the internal support packages under internal/, and the CLI under cmd/burrow —
// must be named in both README.md and PROJECT-OVERVIEW.md, and no moved package
// (pkg/daemon) may be named anywhere. The drift this guards is the same class the
// fuzz-count pin guards: docs keep a hand-written package list that rots silently
// when the tree moves.

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestPackageInventoryMatchesDocs(t *testing.T) {
	root := repoRoot(t)

	// 1. The tree: every directory holding non-test Go files is a package.
	packages := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "dist", "testdata":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if d := filepath.Dir(path); d != root {
			rel, err := filepath.Rel(root, d)
			if err != nil {
				return err
			}
			if rel != "." {
				packages[rel] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan tree for packages: %v", err)
	}

	// 2. Sorted list for stable error messages.
	var sorted []string
	for p := range packages {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)

	// 3. The docs: every package path must appear in both, as a substring
	// (docs name packages either as `pkg/auth` or as `pkg/auth/*.go`).
	for _, doc := range []string{"README.md", "PROJECT-OVERVIEW.md"} {
		data, err := os.ReadFile(filepath.Join(root, doc))
		if err != nil {
			t.Fatalf("read %s: %v", doc, err)
		}
		text := string(data)
		for _, pkg := range sorted {
			if !strings.Contains(text, pkg) {
				t.Errorf("%s does not name package %s", doc, pkg)
			}
		}
	}

	// 4. The moved package: no doc may name pkg/daemon (it moved to
	// internal/daemon), and both docs must name the new location.
	for _, doc := range []string{"README.md", "PROJECT-OVERVIEW.md"} {
		data, err := os.ReadFile(filepath.Join(root, doc))
		if err != nil {
			t.Fatalf("read %s: %v", doc, err)
		}
		text := string(data)
		if strings.Contains(text, "pkg/daemon") {
			t.Errorf("%s still names the moved package pkg/daemon (moved to internal/daemon)", doc)
		}
		if !strings.Contains(text, "internal/daemon") {
			t.Errorf("%s does not name the moved package at its new location internal/daemon", doc)
		}
	}

	t.Logf("inventory: %d packages %v", len(sorted), sorted)
}
