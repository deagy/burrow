//go:build unix

package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/auth"
)

// TestAI7EvidenceRecordCarriesIdentityLifecycle runs a real admission through
// the live daemon with an evidence file and reads the record back from disk.
// It asserts what the identity-lifecycle contract promises about that block:
// every field is a value the writer observed at record time — the ring's own
// verdict for the accepted key, the enforcement mode in force, and the single
// deciding clock — and the suite string names the module, its version, and the
// identity algorithm. Deleting the producer or blanking a field reddens this
// test; so does changing the suite string without moving the pinned words.
func TestAI7EvidenceRecordCarriesIdentityLifecycle(t *testing.T) {
	d := ai3Start(t, "load", time.Hour)
	evidence := filepath.Join(t.TempDir(), "evidence.jsonl")
	d.r.EvidenceFile = evidence

	_, row := ai3Live(t, d)

	data, err := os.ReadFile(evidence)
	if err != nil {
		t.Fatalf("evidence file: %v", err)
	}
	var rec map[string]any
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("evidence file is empty after a live admission")
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &rec); err != nil {
		t.Fatalf("parse evidence record: %v", err)
	}
	if rec["client_id"] != d.alice.id {
		t.Errorf("record client_id = %v, want %q", rec["client_id"], d.alice.id)
	}
	if rec["session_id"] != row.ID {
		t.Errorf("record session_id = %v, want %q", rec["session_id"], row.ID)
	}

	block, ok := rec["identity_lifecycle"].(map[string]any)
	if !ok {
		t.Fatalf("record carries no identity_lifecycle block: %v", rec["identity_lifecycle"])
	}
	// The block carries every field, no seed material, and only observed values.
	for _, key := range []string{"client_id", "selector", "fingerprint", "not_before",
		"not_after", "revoked", "state", "enforce_mode", "daemon_clock", "pin_asserted"} {
		if _, ok := block[key]; !ok {
			t.Errorf("identity_lifecycle missing observed field %q: %v", key, block)
		}
	}
	if block["client_id"] != d.alice.id {
		t.Errorf("identity_lifecycle.client_id = %v, want %q", block["client_id"], d.alice.id)
	}
	sel, _ := block["selector"].(string)
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(sel) {
		t.Errorf("identity_lifecycle.selector = %q, want the 16-hex selector of the accepted key", sel)
	}
	fp, _ := block["fingerprint"].(string)
	if !strings.HasPrefix(fp, "sha384:") {
		t.Errorf("identity_lifecycle.fingerprint = %q, want the sha384-prefixed bundle fingerprint", fp)
	}
	if block["revoked"] != false {
		t.Errorf("identity_lifecycle.revoked = %v for a freshly admitted key", block["revoked"])
	}
	if block["state"] != "active" {
		t.Errorf("identity_lifecycle.state = %v, want the observed verdict %q", block["state"], "active")
	}
	if block["enforce_mode"] != "load" {
		t.Errorf("identity_lifecycle.enforce_mode = %v, want the mode the daemon runs: %q", block["enforce_mode"], "load")
	}
	clock, _ := block["daemon_clock"].(string)
	if _, err := time.Parse(time.RFC3339, clock); err != nil {
		t.Errorf("identity_lifecycle.daemon_clock = %q, want RFC3339 from the one deciding clock: %v", clock, err)
	}
	if _, ok := block["pin_asserted"].(bool); !ok {
		t.Errorf("identity_lifecycle.pin_asserted = %v, want the bool the client asserted", block["pin_asserted"])
	}
	// The window renders in the verdict reporter's own words: RFC3339 or the
	// explicit unbounded word, never an empty string that reads as "no data".
	for _, key := range []string{"not_before", "not_after"} {
		v, _ := block[key].(string)
		if v == "" {
			t.Errorf("identity_lifecycle.%s is empty; unbounded windows render as %q", key, "unbounded")
		}
		if v != "unbounded" {
			if _, err := time.Parse(time.RFC3339, v); err != nil {
				t.Errorf("identity_lifecycle.%s = %q, want RFC3339 or %q", key, v, "unbounded")
			}
		}
	}
	// No seed material may ride in the block, per the record's own contract.
	for key := range block {
		if strings.Contains(key, "seed") || strings.Contains(key, "key_bytes") {
			t.Errorf("identity_lifecycle carries seed-material field %q", key)
		}
	}

	suite, _ := rec["suite_string"].(string)
	for _, want := range []string{"github.com/deagy/burrow", auth.RingV2Algorithm, "suite 0x", "Go "} {
		if !strings.Contains(suite, want) {
			t.Errorf("suite_string %q does not name %q — the record must name the exact stack that produced it", suite, want)
		}
	}
}
