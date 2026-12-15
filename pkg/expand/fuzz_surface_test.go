package expand

// fuzz_surface_test.go is the mechanism that makes
// the fuzz-count and corpus-size claims GENERATED rather than hand-written:
// one test reads the Makefile, the tree, the committed seed corpora and the
// two docs, and fails if any of the four disagree. TestSIGHUPRegistrationSites
// established the style (it pins the SIGHUP wiring claim the same way); the
// drift this guards is real: "four fuzz targets" was stated in four places,
// the Makefile ran five, and the documented "385-file corpus" had drifted to
// 395 with nothing checking either.

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// englishOnes maps the counts a fuzz-target census can plausibly reach to the
// words the docs use, so the doc sentence is derived from the measured count.
var englishOnes = map[int]string{
	1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven",
	8: "eight", 9: "nine", 10: "ten", 11: "eleven", 12: "twelve", 13: "thirteen",
}

// repoRoot returns the module root (the directory holding go.mod). This test
// runs with its working directory at pkg/expand, while the Makefile, the docs,
// the tree walk, and the committed corpora below are all addressed from the
// module root.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod found at or above the test's working directory")
		}
		dir = parent
	}
}

func TestFuzzSurface(t *testing.T) {
	root := repoRoot(t)

	// 1. The Makefile's fuzz command list.
	makefile, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	fuzzLine := regexp.MustCompile(`go test -fuzz=(Fuzz\w+)`)
	var makeTargets []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(makefile), "\n") {
		// Recipe lines only: the header comment block restates the command
		// list and must not double-count.
		if !strings.HasPrefix(line, "\t") {
			continue
		}
		if m := fuzzLine.FindStringSubmatch(line); m != nil {
			if seen[m[1]] {
				t.Errorf("Makefile runs %s more than once", m[1])
			}
			seen[m[1]] = true
			makeTargets = append(makeTargets, m[1])
		}
	}

	// 2. Every func Fuzz declaration in the module tree.
	declRe := regexp.MustCompile(`^func (Fuzz\w+)\(`)
	declDirs := map[string]string{} // target -> package dir, relative to the module root
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "testdata", ".git":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			if m := declRe.FindStringSubmatch(line); m != nil {
				dir, err := filepath.Rel(root, filepath.Dir(path))
				if err != nil {
					return err
				}
				if dir == "." {
					dir = ""
				}
				if prev, dup := declDirs[m[1]]; dup {
					return fmt.Errorf("%s declared twice: %s and %s", m[1], prev, dir)
				}
				declDirs[m[1]] = dir
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan tree for fuzz targets: %v", err)
	}

	// 3. Makefile set == declaration set, both directions: every target the
	// Makefile runs is real, and no declared target hides from `make fuzz`.
	if len(makeTargets) != len(declDirs) {
		t.Errorf("Makefile runs %d fuzz targets, the tree declares %d", len(makeTargets), len(declDirs))
	}
	for _, tgt := range makeTargets {
		if _, ok := declDirs[tgt]; !ok {
			t.Errorf("Makefile runs %s, which no longer exists in the tree", tgt)
		}
	}
	var undeclared []string
	for tgt := range declDirs {
		if !seen[tgt] {
			undeclared = append(undeclared, tgt)
		}
	}
	sort.Strings(undeclared)
	if len(undeclared) > 0 {
		t.Errorf("fuzz targets declared but not run by `make fuzz`: %v", undeclared)
	}
	if len(makeTargets) == 0 {
		t.Fatal("no fuzz targets found in the Makefile")
	}

	// 4. Committed seed corpora: every target has one, and the total is the
	// corpus size the docs state.
	total := 0
	corpus := map[string]int{}
	for _, tgt := range makeTargets {
		dir := declDirs[tgt]
		path := filepath.Join(root, dir, "testdata", "fuzz", tgt)
		entries, err := os.ReadDir(path)
		if err != nil {
			t.Errorf("target %s has no committed seed corpus at %s: %v", tgt, path, err)
			continue
		}
		n := 0
		for _, e := range entries {
			if !e.IsDir() {
				n++
			}
		}
		corpus[tgt] = n
		total += n
	}

	// 5. The docs. README.md and PROJECT-OVERVIEW.md must (a) name every
	// target, (b) state the derived count in words, and (c) state the exact
	// corpus total in the generated line:
	//   "seed corpus of <N> files (pinned by TestFuzzSurface)"
	word, ok := englishOnes[len(makeTargets)]
	if !ok {
		t.Fatalf("extend englishOnes for %d targets", len(makeTargets))
	}
	countClaim := word + " fuzz targets"
	corpusClaim := fmt.Sprintf("seed corpus of %d files (pinned by TestFuzzSurface)", total)
	for _, doc := range []string{"README.md", "PROJECT-OVERVIEW.md"} {
		data, err := os.ReadFile(filepath.Join(root, doc))
		if err != nil {
			t.Fatalf("read %s: %v", doc, err)
		}
		text := string(data)
		for _, tgt := range makeTargets {
			if !strings.Contains(text, tgt) {
				t.Errorf("%s does not name fuzz target %s", doc, tgt)
			}
		}
		if !strings.Contains(text, countClaim) {
			t.Errorf("%s does not state %q (the Makefile runs %d targets — update the doc, the docs are not the source)", doc, countClaim, len(makeTargets))
		}
		if !strings.Contains(text, corpusClaim) {
			t.Errorf("%s does not state %q (the committed corpora hold %d files across %v)", doc, corpusClaim, total, corpusKeys(corpus))
		}
	}
	t.Logf("fuzz surface: %d targets %v, corpus %d files %v", len(makeTargets), makeTargets, total, corpus)
}

func corpusKeys(m map[string]int) []string {
	var keys []string
	for k := range m {
		keys = append(keys, fmt.Sprintf("%s=%d", k, m[k]))
	}
	sort.Strings(keys)
	return keys
}

// TestFuzzCorpusPinsSeedSubtests pins the naming invariant that makes the
// corpora assertions, not just seeds: `go test -run Fuzz<Target>` replays
// every testdata/fuzz/<Target> file as a seed subtest, so the committed count
// is the number of byte inputs the normal suite runs as regression tests. That
// replay mechanism addresses a corpus only by the Fuzz<Target> directory name,
// so this test fails if any corpus dir ever loses that exact prefix.
func TestFuzzCorpusPinsSeedSubtests(t *testing.T) {
	repo := repoRoot(t)
	// Corpus directories live at most two package levels below the module
	// root since the pkg/ move (cmd/<cli>/ and pkg/<pkg>/); the root-level
	// and one-level patterns keep the invariant if a package ever sits
	// closer to the root again.
	var entries []string
	for _, pattern := range []string{
		filepath.Join(repo, "testdata", "fuzz", "*"),
		filepath.Join(repo, "*", "testdata", "fuzz", "*"),
		filepath.Join(repo, "*", "*", "testdata", "fuzz", "*"),
	} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, matches...)
	}
	if len(entries) == 0 {
		t.Fatal("no fuzz corpus directories found")
	}
	for _, e := range entries {
		name := filepath.Base(e)
		if !strings.HasPrefix(name, "Fuzz") {
			t.Errorf("corpus dir %s is named %q, must be Fuzz<Target> for go test to replay it", e, name)
		}
	}
}
