package main

// u10_test.go pins the command-layer cleartext gate (U10): a cleartext
// --kme-url is refused before the KME is contacted unless --insecure-http
// says the deployment accepts a cleartext key transport, and with the flag it
// works and warns.

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeedSourceCleartextKMEURL(t *testing.T) {
	material := bytes.Repeat([]byte{0x6C}, 32)
	keyID := "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
	mock := newMockETSIServer(t, material, keyID)

	// seedSource runs the qkd source against the mock KME; insecure toggles
	// the flag.
	runQKD := func(t *testing.T, out, evidence string, insecure bool) error {
		t.Helper()
		args := []string{
			"seed-source",
			"--source", "qkd",
			"--kme-url", mock.URL,
			"--sae", "sae-1",
			"--peer-sae", "sae-2",
			"--key-id", keyID,
			"--out", out,
			"--evidence-file", evidence,
		}
		if insecure {
			args = append(args, "--insecure-http")
		}
		var stderr bytes.Buffer
		err := run(args, strings.NewReader(""), io.Discard, &stderr)
		if err != nil {
			return err
		}
		if !strings.Contains(stderr.String(), "uses plain http") {
			t.Errorf("stderr missing the cleartext warning:\n%s", stderr.String())
		}
		return nil
	}

	t.Run("refused without the flag", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "seed")
		err := runQKD(t, out, filepath.Join(dir, "evidence.json"), false)
		if err == nil || !strings.Contains(err.Error(), "cleartext") ||
			!strings.Contains(err.Error(), "--insecure-http") {
			t.Fatalf("error = %v, want the cleartext refusal naming --insecure-http", err)
		}
		if paths := mock.requestPaths(); len(paths) != 0 {
			t.Errorf("the KME was contacted %d times despite the refused url: %v", len(paths), paths)
		}
		if _, statErr := os.Stat(out); statErr == nil {
			t.Errorf("the seed file was written despite the refusal: %s", out)
		}
	})

	t.Run("allowed with the flag", func(t *testing.T) {
		dir := t.TempDir()
		out := filepath.Join(dir, "seed")
		if err := runQKD(t, out, filepath.Join(dir, "evidence.json"), true); err != nil {
			t.Fatalf("seed-source with --insecure-http: %v", err)
		}
		if seed := readSeedFile(t, out); !bytes.Equal(seed, material) {
			t.Fatalf("seed = %x, want the mock material", seed)
		}
	})
}
