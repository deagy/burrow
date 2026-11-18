package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzConf drives the 866-LOC conf parser (LoadClientConf + LoadServerConf)
// with arbitrary file contents. Phase U15 added it because the hand-written
// conf_test.go table only reaches the error classes somebody thought of; the
// fuzzer reaches the ones nobody did, which on this parser means the lexer
// (section headers, `Key = value` splitting, comment trimming) and the
// address/CIDR/duration validators.
//
// The invariants checked per input:
//
//   - No panic (the fuzzer treats a panic as a failure by itself, but the
//     parser's contract is that a malformed file always returns a `conf:`
//     error, never a crash, so this is restated as an assertion).
//   - Every error is loader-branded: it must start with "conf: ". The parser
//     builds its errors as `conf: <file>:<line>: <what>`; a validator that
//     escapes with a bare wrapped error would leave operators with a message
//     that does not name the file.
//   - Determinism: parsing the same bytes twice from the same path yields the
//     same outcome (success, or the identical error string). The parser must
//     not depend on map iteration order or on anything outside the file.
//
// The seed corpus lives in testdata/fuzz/FuzzConf/: hand-written seeds for
// each structural region of the grammar (client/server happy paths, every
// lexer and validator error class from conf_test.go), so `go test` re-runs
// them for free and `go test -fuzz` keeps growing from them.
func FuzzConf(f *testing.F) {
	// f.Add seeds duplicate the richest testdata entries so the target still
	// has meaningful inputs even if the corpus directory is pruned; the
	// testdata corpus carries the full hand-written set.
	f.Add([]byte("[Server]\nEndpoint = 198.51.100.1:5000\nClientID = alice\nIdentityFile = /keys/alice.key\nServerKey = /keys/server.pub\n\n[Interface]\nTun = burrow0\n"))
	f.Add([]byte("[Daemon]\nListen = 0.0.0.0:5000\nClientKeyFile = /keys/clients.json\nServerKeyFile = /keys/server.key\n\n[Interface]\nTun = burrow0\nAddress = 10.77.0.1/24\n"))
	f.Add([]byte(""))
	f.Add([]byte("[Interface]\nTun = "))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Keep one iteration cheap: the parser caps files at 64 KiB anyway,
		// and the fuzzer happily mutates into megabyte inputs whose only
		// interesting property (the size error) is covered by a seed.
		if len(data) > 4*1024 {
			t.Skip("oversized input")
		}

		path := filepath.Join(t.TempDir(), "burrow.conf")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write conf: %v", err)
		}

		loadClient := func(path string) error {
			_, err := LoadClientConf(path)
			return err
		}
		loadServer := func(path string) error {
			_, err := LoadServerConf(path)
			return err
		}
		checkLoad(t, "LoadClientConf", path, loadClient)
		checkLoad(t, "LoadServerConf", path, loadServer)
	})
}

// checkLoad runs one loader twice over path and asserts the per-input
// invariants: conf:-branded errors and byte-identical results across calls.
func checkLoad(t *testing.T, name, path string, load func(string) error) {
	t.Helper()

	outcome := func() string {
		err := load(path)
		if err == nil {
			return "<ok>"
		}
		return err.Error()
	}

	first := outcome()
	second := outcome()
	if first != second {
		t.Fatalf("%s not deterministic:\n first: %s\nsecond: %s", name, first, second)
	}
	if first == "<ok>" {
		return
	}
	if !strings.HasPrefix(first, "conf: ") {
		t.Fatalf("%s returned a non-conf:-branded error: %s", name, first)
	}
}
