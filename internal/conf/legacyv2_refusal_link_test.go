package conf

// legacyv2_refusal_link_test.go binds the stale-LegacyV2 key refusal golden to
// the emitter, following the precedent of refusal_emitter_link_test.go: one
// real load of a [Daemon] conf that still carries the retired key, then the
// produced refusal with its concrete path and line substituted into the
// golden's placeholders must equal the golden byte for byte. Rewording either
// side — the retiredKeys note or the unknown-key format — reddens this test.

import (
	"fmt"
	"strings"
	"testing"
)

// legacyV2KeyRefusal drives one real server-conf load with the retired
// [Daemon] key and returns the produced refusal text plus the concrete path
// and line the golden's placeholders stand for.
func legacyV2KeyRefusal(t *testing.T) (produced, path string, line int) {
	t.Helper()
	path = writeConf(t, "stale-legacyv2.conf",
		"[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\nLegacyV2 = true\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n")
	if _, err := LoadServerConf(path); err == nil {
		t.Fatal("LoadServerConf with the retired LegacyV2 key = nil, want refusal")
	} else {
		produced = err.Error()
	}
	return produced, path, 5
}

// TestLegacyV2KeyRefusalGoldenBoundToEmitter links the golden to the emitter:
// the refusal the loader produces for a stale LegacyV2 key, with its path and
// line substituted into the golden's placeholders, must equal the golden byte
// for byte.
func TestLegacyV2KeyRefusalGoldenBoundToEmitter(t *testing.T) {
	produced, path, line := legacyV2KeyRefusal(t)
	golden := readGolden(t, "stale-legacyv2-key.txt")
	substituted := strings.ReplaceAll(produced, path, "<path>")
	substituted = strings.ReplaceAll(substituted, fmt.Sprintf(":%d:", line), ":<line>:")
	if substituted != golden {
		t.Errorf("produced refusal after substitution =\n  %q\nwant golden\n  %q", substituted, golden)
	}
}
