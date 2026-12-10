package conf

// refusal_emitter_link_test.go links the committed ring-refusal goldens to the
// refusal text the production loaders actually produce. The goldens and the
// emitters' messages were previously pinned as independent literals, so
// rewording either one stayed green. Each arm drives one real load — an
// oversize read through the bounded reader, a v1 ring through the daemon's own
// loader — substitutes the concrete figures the load saw into the produced
// refusal, and compares it against the golden byte for byte.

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

// v1RingRefusal drives one real load of a v1-shaped ring file through the
// daemon's own loader and returns the produced refusal text with its concrete
// client id and key size. The fixture names one client with a 32-byte key, the
// exact figures the golden's placeholders stand for.
func v1RingRefusal(t *testing.T) (produced, id, size string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.json")
	doc := `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("ab", 32) + `"}]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write v1 ring file: %v", err)
	}
	_, err := auth.LoadKeyRing(path)
	if err == nil {
		t.Fatal("LoadKeyRing on a v1 ring = nil, want refusal")
	}
	const prefix = "auth: parse key ring: "
	msg := err.Error()
	if !strings.HasPrefix(msg, prefix) {
		t.Fatalf("refusal %q lacks the load-path prefix %q", msg, prefix)
	}
	return strings.TrimPrefix(msg, prefix), "alice", "32"
}

// substituteV1GoldenPlaceholders replaces the refusal's concrete client id and
// key size with the golden's placeholders, so the produced text can be
// compared against the committed wording.
func substituteV1GoldenPlaceholders(produced, id, size string) string {
	produced = strings.ReplaceAll(produced, `"`+id+`"`, `"<id>"`)
	produced = strings.Replace(produced, size+"-byte key", "<size>-byte key", 1)
	return produced
}

// TestV1RingRefusalGoldenBoundToEmitter links the v1 refusal golden to the
// emitter: the refusal text the daemon's loader produces for a v1-shaped ring,
// with its client id and key size substituted into the golden's placeholders,
// must equal the golden byte for byte. Rewording either side reddens this
// test.
func TestV1RingRefusalGoldenBoundToEmitter(t *testing.T) {
	produced, id, size := v1RingRefusal(t)
	got := readGolden(t, "v1-ring-refusal.txt")
	if substituted := substituteV1GoldenPlaceholders(produced, id, size); substituted != got {
		t.Errorf("produced refusal after substitution =\n  %q\nwant golden\n  %q", substituted, got)
	}
}
