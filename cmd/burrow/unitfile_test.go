package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unitfile_test.go pins the shipped systemd unit to the documented recipe:
// contrib/burrow@.service must be the unit the USAGE systemd section shows,
// byte for byte, so the contract an operator copies out of the docs and the
// unit the repo ships cannot drift apart.

// usageIniBlockAfter returns the contents of the first fenced ```ini block
// after the given USAGE.md heading, including the trailing newline. A missing
// heading or fence is a test failure, never a silent empty block.
func usageIniBlockAfter(t *testing.T, usage, heading string) string {
	t.Helper()
	i := strings.Index(usage, heading)
	if i < 0 {
		t.Fatalf("USAGE.md has no %q section", heading)
	}
	rest := usage[i:]
	start := strings.Index(rest, "```ini\n")
	if start < 0 {
		t.Fatalf("the %q section carries no ```ini block", heading)
	}
	rest = rest[start+len("```ini\n"):]
	end := strings.Index(rest, "\n```")
	if end < 0 {
		t.Fatalf("the %q ini block is never closed", heading)
	}
	return rest[:end+1]
}

func TestContribUnitMatchesUsageRecipe(t *testing.T) {
	root := filepath.Join("..", "..")
	usageBytes, err := os.ReadFile(filepath.Join(root, "USAGE.md"))
	if err != nil {
		t.Fatalf("read USAGE.md: %v", err)
	}
	unit, err := os.ReadFile(filepath.Join(root, "contrib", "burrow@.service"))
	if err != nil {
		t.Fatalf("read contrib/burrow@.service: %v", err)
	}
	recipe := usageIniBlockAfter(t, string(usageBytes), "### Running under systemd")

	if string(unit) != recipe {
		t.Fatalf("contrib/burrow@.service is not the USAGE recipe verbatim:\n--- shipped unit ---\n%s\n--- USAGE recipe ---\n%s", unit, recipe)
	}

	// The verbatim unit is also a unit: the three sections the recipe
	// documents are present, the ExecStart runs `up` (the foreground
	// command the section describes) with ExecStopPost covering the kill case,
	// and the restart policy matches the documented exit contract — on-failure,
	// never always — so a clean session end (exit 0) is not restarted.
	// AC-AA-F2: mutation — restore "Restart=always" and this reddens.
	for _, want := range []string{"[Unit]", "[Service]", "[Install]",
		"ExecStart=/usr/local/bin/burrow up ", "ExecStopPost=/usr/local/bin/burrow down ",
		"Restart=on-failure",
		"Type=exec", "%i.conf",
		"NoNewPrivileges=yes",
		"CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW",
		"DeviceAllow=/dev/net/tun rw",
		"ProtectSystem=strict",
		"RuntimeDirectory=burrow",
		"RuntimeDirectoryMode=0700"} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("contrib unit is missing %q:\n%s", want, unit)
		}
	}
}
