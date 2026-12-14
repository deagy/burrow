package main

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
)

// readUnpinnedDialGolden reads the refusal golden and trims trailing
// whitespace exactly like the internal/conf golden readers do, so the
// golden file may carry a conventional trailing newline without the
// emitter having to produce one.
func readUnpinnedDialGolden(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/goldens/unpinned-dial-refusal.txt")
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	return strings.TrimRight(string(raw), " \t\r\n")
}

// TestUnpinnedDialRefusalGoldenBindsTheEmitter runs the real dial gate —
// dialAuth with no server key and no opt-out — and compares its refusal
// byte-for-byte against the golden. The refusal names both ways out: the
// --insecure-unpinned flag for a one-off dial, and the [Server]
// InsecureUnpinned client conf key for a standing decision. Changing the
// emitted text without updating the golden reddens this test; changing
// the golden without the emitter does too.
func TestUnpinnedDialRefusalGoldenBindsTheEmitter(t *testing.T) {
	golden := readUnpinnedDialGolden(t)

	// The gate is the first statement of dialAuth, before any dereference of
	// the tunnel or lifecycle config, so the zero-value call below reaches it
	// and stops there.
	err := dialAuth(context.Background(), "", nil, 0, "aesgcm", "tcp", "", 0, 0, 0,
		"alice", "", "", false, 0, 0, nil, nil, nil, 0, nil, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("unpinned dial: dialAuth returned no error, want the pinned-identity refusal")
	}
	if got := err.Error(); got != golden {
		t.Fatalf("emitted refusal does not match the golden:\n got: %q\nwant: %q", got, golden)
	}

	// The golden must carry both escape hatches, not just one.
	for _, want := range []string{"--server-key", "--insecure-unpinned", "[Server] InsecureUnpinned"} {
		if !strings.Contains(golden, want) {
			t.Errorf("golden refusal lacks %q", want)
		}
	}
}
