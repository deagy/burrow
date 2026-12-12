package runner

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The doc gate for the rotation drills and the shipped revocation contract. It reads
// the operator docs and the shipped unit file from disk — it never copies drill prose
// into itself — so what it pins is the documents, not a memory of them. Deleting a
// drill, adding a restart step back, sliding a key removal into the routine runbook,
// or letting the revocation row drift from the unit file each redden one test here.

const (
	ai7ClientDrill = "### Rotating a client identity with overlap"
	ai7ServerDrill = "### Rotating a server identity with overlap"
)

func ai7ReadDoc(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatalf("read %s: %v (the gate asserts against the shipped file, not a copy)", name, err)
	}
	return string(body)
}

// ai7Section returns the text from a heading up to the next markdown heading.
func ai7Section(t *testing.T, doc, heading string) string {
	t.Helper()
	i := strings.Index(doc, heading)
	if i < 0 {
		t.Fatalf("the doc does not contain the heading %q — the drill section was deleted", heading)
	}
	rest := doc[i+len(heading):]
	if j := strings.Index(rest, "\n#"); j >= 0 {
		return rest[:j]
	}
	return rest
}

// ai7Fence returns the first fenced code block inside a section.
func ai7Fence(t *testing.T, section, heading string) string {
	t.Helper()
	i := strings.Index(section, "```")
	if i < 0 {
		t.Fatalf("section %q carries no fenced runbook", heading)
	}
	rest := section[i+3:]
	if j := strings.Index(rest, "```"); j >= 0 {
		return rest[:j]
	}
	t.Fatalf("section %q leaves its fence unterminated", heading)
	return ""
}

// TestAI7DrillsCarryNoRestartStep is the no-restart law: inside each drill's fenced
// runbook no restart command may appear — the procedures reload (SIGHUP on the
// daemon, SIGUSR1 on the client), they never restart either end. The bare word
// "restart" is allowed because the fences legitimately say "no restart"; what is
// forbidden is a restart COMMAND. Adding `systemctl restart burrow@<iface>` back
// into a fence reddens this test, as does deleting a fence's reload signal.
func TestAI7DrillsCarryNoRestartStep(t *testing.T) {
	doc := ai7ReadDoc(t, "USAGE.md")
	forbidden := []struct {
		what string
		re   *regexp.Regexp
	}{
		{"systemctl restart/stop/try-restart", regexp.MustCompile(`systemctl\s+(restart|stop|try-restart|reload-or-restart|restart-or-reload)`)},
		{"service stop/restart idiom", regexp.MustCompile(`service\s+\S+\s+(restart|stop)`)},
		{"reboot", regexp.MustCompile(`\breboot`)},
		{"kill -TERM / kill -9 (teardown, not reload)", regexp.MustCompile(`kill\s+-(TERM|KILL|9|15)\b`)},
		{"init.d stop idiom", regexp.MustCompile(`/etc/init\.d/\S+\s+(restart|stop)`)},
	}
	for _, drill := range []string{ai7ClientDrill, ai7ServerDrill} {
		section := ai7Section(t, doc, drill)
		fence := ai7Fence(t, section, drill)
		for _, f := range forbidden {
			if hit := f.re.FindString(fence); hit != "" {
				t.Errorf("drill %q names restart command %q inside its runbook — the drill reloads, it never restarts:\n%s",
					drill, hit, fence)
			}
		}
		// Each end must be named with the reload signal it actually takes.
		for _, want := range []string{"systemctl reload", "kill -USR1"} {
			if !strings.Contains(fence, want) {
				t.Errorf("drill %q never names %q — a runbook that does not name the reload signal of each end is how a restart creeps back in:\n%s",
					drill, want, fence)
			}
		}
		for _, want := range []string{"SIGHUP", "SIGUSR1"} {
			if !strings.Contains(section, want) {
				t.Errorf("drill %q never names %s as the reload signal it uses", drill, want)
			}
		}
	}
}

// TestAI7RoutineRunbookNamesNoRemoval pins the ruling that retirement is NOT a
// rotation step: the routine runbook's steps 1-5 name no removal and no retirement,
// and the fence itself carries the "(no step)" retirement marker saying retirement
// is not part of the runbook. Writing "remove the old key" back into step 2 reddens
// this test.
func TestAI7RoutineRunbookNamesNoRemoval(t *testing.T) {
	doc := ai7ReadDoc(t, "USAGE.md")
	fence := ai7Fence(t, ai7Section(t, doc, ai7ClientDrill), ai7ClientDrill)
	lines := strings.Split(fence, "\n")
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "6.") {
			break
		}
		for _, banned := range []string{"remov", "delete", "--retire"} {
			if strings.Contains(strings.ToLower(line), banned) {
				t.Errorf("routine runbook step names %q before the retirement step — removal is a compromise-response action, not a rotation step:\n%s", banned, line)
			}
		}
	}
	for _, want := range []string{"6. (no step)", "NOT part of this runbook"} {
		if !strings.Contains(fence, want) {
			t.Errorf("client drill fence lost %q — the runbook must say retirement is not a step of it", want)
		}
	}
}

// TestAI7RevocationRowMatchesUnit pins the reconnect/revocation documentation against
// what ships: the USAGE failure-class row for a revoked identity says terminal exit 2
// and names the unit's RestartPreventExitStatus — and the shipped unit really carries
// RestartPreventExitStatus=2. Editing either side to disagree reddens this test.
func TestAI7RevocationRowMatchesUnit(t *testing.T) {
	doc := ai7ReadDoc(t, "USAGE.md")
	var row string
	for _, line := range strings.Split(doc, "\n") {
		if strings.Contains(line, "naming a **revoked identity**") {
			row = line
			break
		}
	}
	if row == "" {
		t.Fatal("USAGE.md lost the revoked-identity row of the reconnect failure-class table")
	}
	for _, want := range []string{"identity revoked", "terminal, exit **2**", "RestartPreventExitStatus"} {
		if !strings.Contains(row, want) {
			t.Errorf("revoked-identity row no longer states %q:\n%s", want, row)
		}
	}
	unit := ai7ReadDoc(t, filepath.Join("contrib", "burrow@.service"))
	if !strings.Contains(unit, "RestartPreventExitStatus=2") {
		t.Errorf("the shipped unit no longer carries RestartPreventExitStatus=2 — the doc row promises it:\n%s", unit)
	}
}

// TestAI7DocsCarryNoSpecTokens keeps the program's identifiers out of the operator
// documentation: an operator reading USAGE.md should never meet a criterion id.
// The tokens are assembled from halves so this file does not itself carry them —
// the citation gate that enforces this law scans the module's Go sources too.
func TestAI7DocsCarryNoSpecTokens(t *testing.T) {
	tokens := []string{
		"AC" + "-AI",
		"AC" + "-PQ",
		"PQR" + "-",
		"Phase" + " AI",
		"D-" + "LC",
		"D-" + "PQ",
	}
	for _, name := range []string{"USAGE.md", "SECURITY.md", "README.md", "UPGRADING.md"} {
		doc := ai7ReadDoc(t, name)
		for _, token := range tokens {
			if i := strings.Index(doc, token); i >= 0 {
				line := strings.Count(doc[:i], "\n") + 1
				t.Errorf("%s:%d carries spec identifier %q — operator docs speak product words", name, line, token)
			}
		}
	}
}
