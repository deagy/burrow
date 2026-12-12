package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ai8DrillFence extracts the fenced runbook block that follows a drill
// heading in USAGE.md. The fences are the operator's copy-paste source, so
// everything they name — flags, durations, status fields — must be real in
// the shipped binary. These gates read the document, never a copy of it.
func ai8DrillFence(t *testing.T, usage, heading string) string {
	t.Helper()
	i := strings.Index(usage, heading)
	if i < 0 {
		t.Fatalf("USAGE.md has no drill heading %q", heading)
	}
	rest := usage[i+len(heading):]
	open := strings.Index(rest, "```\n")
	if open < 0 {
		t.Fatalf("no fenced block after %q", heading)
	}
	rest = rest[open+len("```\n"):]
	end := strings.Index(rest, "```")
	if end < 0 {
		t.Fatalf("unterminated fenced block after %q", heading)
	}
	return rest[:end]
}

// ai8StepOneCommand extracts the step-1 command line of a drill fence:
// "1. burrow <command> <flags...>  → description". It is the line the
// operator runs first, and the line that once named flags the binary did
// not have.
func ai8StepOneCommand(t *testing.T, fence string) []string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^1\. burrow (\S+) (.+?)\s+→`).FindStringSubmatch(fence)
	if m == nil {
		t.Fatalf("fence names no step-1 burrow command:\n%s", fence)
	}
	return append([]string{m[1]}, strings.Fields(m[2])...)
}

// TestAI8CliSurfaceAcceptsDrillCommands runs the step-1 command of both
// rotation drills, exactly as fenced, against the real command tree. Only
// the flags the fence cannot know (output paths, the id) are added; every
// flag the fence itself types is passed verbatim. A fence that names a flag
// the command lacks, or a duration the duration grammar refuses, reddens
// here — the exact divergence class this change closes.
func TestAI8CliSurfaceAcceptsDrillCommands(t *testing.T) {
	usage, err := ai8ReadFile(filepath.Join("..", "..", "USAGE.md"))
	if err != nil {
		t.Fatalf("read USAGE.md: %v", err)
	}
	cases := []struct {
		heading string
		extra   func(dir string) []string
	}{
		{"### Rotating a client identity with overlap", func(dir string) []string {
			return []string{"--id", "gate", "--out", filepath.Join(dir, "seed"), "--public-key-file", filepath.Join(dir, "pub")}
		}},
		{"### Rotating a server identity with overlap", func(dir string) []string {
			return []string{"--out", filepath.Join(dir, "seed")}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.heading, func(t *testing.T) {
			dir := t.TempDir()
			args := append(ai8StepOneCommand(t, ai8DrillFence(t, usage, tc.heading)), tc.extra(dir)...)
			stderr, err := ai8Run(t, args...)
			if err != nil {
				t.Fatalf("the fenced step-1 command %v was refused by the real CLI: %v\n%s", args, err, stderr)
			}
			for _, want := range []string{"fingerprint=sha384:", "selector=", "not_after="} {
				if !strings.Contains(stderr, want) {
					t.Errorf("fenced step-1 output lacks %q:\n%s", want, stderr)
				}
			}
		})
	}
}

// TestAI8DrillFencesNameRealStatusFields asserts every status-document field
// name the drill fences mention exists in the shipped status document. The
// known set is extracted from the json tags across the daemon's status
// report sources (internal/runner/*.go — the document is assembled from more
// than one struct file) at test time, never hand-copied, so the gate tracks
// the daemon, and a drill that invents a field (the live_sessions_on_old_key
// failure this closes) reddens here at authoring time.
func TestAI8DrillFencesNameRealStatusFields(t *testing.T) {
	sources, err := filepath.Glob(filepath.Join("..", "..", "internal", "runner", "*.go"))
	if err != nil || len(sources) == 0 {
		t.Fatalf("locate internal/runner sources: %v", err)
	}
	fields := map[string]bool{}
	for _, path := range sources {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := ai8ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for _, m := range regexp.MustCompile(`json:"([^",]+)`).FindAllStringSubmatch(src, -1) {
			fields[m[1]] = true
		}
	}
	if len(fields) == 0 {
		t.Fatal("no json field tags found in internal/runner: the field set was not extracted")
	}

	usage, err := ai8ReadFile(filepath.Join("..", "..", "USAGE.md"))
	if err != nil {
		t.Fatalf("read USAGE.md: %v", err)
	}
	fences := []string{
		ai8DrillFence(t, usage, "### Rotating a client identity with overlap"),
		ai8DrillFence(t, usage, "### Rotating a server identity with overlap"),
	}
	// Field names in the status document are snake_case; fence prose carries
	// no other snake_case identifiers, so every such token inside a drill
	// fence claims to be a status field and must be one.
	names := regexp.MustCompile(`[a-z][a-z0-9]*(?:_[a-z0-90-9]+)+`)
	checked := 0
	for _, fence := range fences {
		for _, name := range names.FindAllString(fence, -1) {
			checked++
			if !fields[name] {
				t.Errorf("drill fence names %q, which the shipped status document does not print (no such json field in internal/runner)", name)
			}
		}
	}
	// The derivation the drills teach must survive: both identity
	// fingerprints the drills filter on must still be named in the fences.
	for _, want := range []string{"client_identity_fingerprint", "server_identity_fingerprint"} {
		if !strings.Contains(fences[0]+fences[1], want) {
			t.Errorf("drill fences no longer name %s; the live-session derivation lost its field", want)
		}
		if !fields[want] {
			t.Errorf("status document no longer prints %s", want)
		}
	}
	if checked == 0 {
		t.Error("drill fences mention no status field names: this gate silently checks nothing")
	}
}

// ai8ReadFile reads a repository file relative to the package directory.
func ai8ReadFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}
