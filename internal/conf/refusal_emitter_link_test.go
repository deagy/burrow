package conf

// refusal_emitter_link_test.go links the committed oversize-ring refusal golden
// to the refusal text the bounded reader actually produces. The golden and the
// emitter's message were previously pinned as two independent literals, so
// rewording either one stayed green. This file drives one real oversize read
// through the bounded reader, substitutes the path and byte count the read saw
// into the produced refusal, and compares it against the golden byte for byte.

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/auth"
)

// oversizeRefusal drives one real oversize read through the bounded reader and
// returns the typed refusal plus its produced text. The file is one byte over
// the cap, so the read refuses before the parser sees any bytes.
func oversizeRefusal(t *testing.T) (*auth.ErrKeyRingOversize, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.json")
	if err := os.WriteFile(path, make([]byte, auth.MaxKeyRingBytes+1), 0o600); err != nil {
		t.Fatalf("write oversize ring file: %v", err)
	}
	_, err := auth.ReadKeyRingBounded(path)
	if err == nil {
		t.Fatal("ReadKeyRingBounded on an oversize ring = nil, want refusal")
	}
	var oversize *auth.ErrKeyRingOversize
	if !errors.As(err, &oversize) {
		t.Fatalf("ReadKeyRingBounded error = %v (%T), want *auth.ErrKeyRingOversize", err, err)
	}
	if oversize.Path != path {
		t.Errorf("refusal Path = %q, want %q", oversize.Path, path)
	}
	if oversize.Bytes != auth.MaxKeyRingBytes+1 {
		t.Errorf("refusal Bytes = %d, want %d (cap + 1)", oversize.Bytes, auth.MaxKeyRingBytes+1)
	}
	if oversize.Cap != auth.MaxKeyRingBytes {
		t.Errorf("refusal Cap = %d, want %d", oversize.Cap, auth.MaxKeyRingBytes)
	}
	return oversize, oversize.Error()
}

// substituteGoldenPlaceholders replaces the refusal's concrete path and byte
// count with the golden's placeholders, so the produced text can be compared
// against the committed wording.
func substituteGoldenPlaceholders(produced string, oversize *auth.ErrKeyRingOversize) string {
	produced = strings.ReplaceAll(produced, oversize.Path, "<path>")
	produced = strings.Replace(produced, strconv.Itoa(oversize.Bytes), "<size>", 1)
	return produced
}

// TestOversizeRefusalGoldenBoundToEmitter links the golden to the emitter: the
// refusal text the bounded reader produces, with the read's path and byte count
// substituted into the golden's placeholders, must equal the golden byte for
// byte. Rewording either side reddens this test.
func TestOversizeRefusalGoldenBoundToEmitter(t *testing.T) {
	oversize, produced := oversizeRefusal(t)
	got := readGolden(t, "oversize-ring-refusal.txt")
	if substituted := substituteGoldenPlaceholders(produced, oversize); substituted != got {
		t.Errorf("produced refusal after substitution =\n  %q\nwant golden\n  %q", substituted, got)
	}
}
