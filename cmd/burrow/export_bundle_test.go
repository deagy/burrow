package main

// export_bundle_test.go is the `burrow export` surface: the public bundle on
// stdout with the seed never echoed anywhere, the wrong-size and missing-seed
// refusals, the optional -o file write (mode, refusal, --force), and the
// dispatch gate that refuses the root tunnel flags. The command is offline:
// no daemon, no conf file, no network — every case runs against fixed seeds
// in a temp dir.
import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deagy/burrow/internal/conf"
)

// exportWriteSeed writes seed at name under dir with mode 0600 and returns
// the path.
func exportWriteSeed(t *testing.T, dir, name string, seed []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatalf("write seed %s: %v", path, err)
	}
	return path
}

// exportTestSeed is the fixed 32-byte master seed. Its bytes are printable
// ASCII ('Z'), but stdout carries lowercase hex only, so the raw seed text
// cannot appear there; the seed hex is asserted absent below.
func exportTestSeed() []byte {
	return bytes.Repeat([]byte{0x5A}, 32)
}

// TestExportPrintsBundleHexWithoutTheSeed pins the success output: stdout is
// the 5,248-character hex of the 2,624-byte public bundle plus one newline,
// and neither the seed hex nor the raw seed bytes appear anywhere in the
// output. The bundle's tail is checked against the Ed25519 public key of the
// identity seed split off the master seed under its domain-separation label,
// recomputed here independently, so the derivation is witnessed without
// leaning on the command's own output. Mutation: print or echo the seed and
// this goes red.
func TestExportPrintsBundleHexWithoutTheSeed(t *testing.T) {
	dir := t.TempDir()
	seed := exportTestSeed()
	path := exportWriteSeed(t, dir, "master.key", seed)

	var stdout, stderr bytes.Buffer
	err := run([]string{"export", "--seed-file", path}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if exitCode(err) != 0 {
		t.Errorf("exitCode = %d, want 0", exitCode(err))
	}
	out := stdout.String()
	if !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 {
		t.Fatalf("stdout is not one line: %q", out)
	}
	bundle, err := hex.DecodeString(strings.TrimSuffix(out, "\n"))
	if err != nil {
		t.Fatalf("decode stdout bundle: %v", err)
	}
	if len(bundle) != 2624 {
		t.Errorf("bundle %d bytes, want 2624 (ML-DSA-87 pub 2592 + Ed25519 pub 32)", len(bundle))
	}
	// The last 32 bytes are the Ed25519 public key of the client's identity
	// seed, which the derivation splits off the master seed under its
	// domain-separation label. Recompute that split here with the label
	// spelled out, so the bundle's tail is witnessed independently of the
	// command's own derivation.
	edSeed, err := hkdf.Key(sha512.New384, seed, nil, "burrow:identity:v4:ed25519", 32)
	if err != nil {
		t.Fatalf("recompute identity seed split: %v", err)
	}
	wantEd := ed25519.NewKeyFromSeed(edSeed).Public().(ed25519.PublicKey)
	if !bytes.Equal(bundle[2592:], wantEd) {
		t.Error("bundle tail is not the Ed25519 public key of the split identity seed")
	}
	if strings.Contains(out, hex.EncodeToString(seed)) {
		t.Error("stdout echoes the seed hex")
	}
	if strings.Contains(out, string(seed)) {
		t.Error("stdout echoes the raw seed bytes")
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

// TestExportRefusesWrongSizeSeed pins the size refusal for both sides of the
// 32-byte contract: the error names the flag, the required size, and the size
// read, exits nonzero, and prints nothing.
func TestExportRefusesWrongSizeSeed(t *testing.T) {
	for _, size := range []int{31, 33} {
		t.Run(fmt.Sprintf("seed of %d bytes", size), func(t *testing.T) {
			dir := t.TempDir()
			path := exportWriteSeed(t, dir, "master.key", bytes.Repeat([]byte{0x5A}, size))

			var stdout bytes.Buffer
			err := run([]string{"export", "--seed-file", path}, strings.NewReader(""), &stdout, io.Discard)
			if err == nil {
				t.Fatal("export on a wrong-size seed: want refusal, got nil")
			}
			if exitCode(err) != 1 {
				t.Errorf("exitCode = %d, want 1", exitCode(err))
			}
			want := fmt.Sprintf("burrow: --seed-file must hold exactly 32 bytes, got %d", size)
			if err.Error() != want {
				t.Errorf("error = %q, want %q", err.Error(), want)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty: a refused seed prints no bundle", stdout.String())
			}
		})
	}
}

// TestExportMissingSeedFile pins the missing-file refusal: it names the file
// and exits nonzero, and the error still carries fs.ErrNotExist so callers
// can test for it with errors.Is.
func TestExportMissingSeedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "no-such-master.key")

	var stdout bytes.Buffer
	err := run([]string{"export", "--seed-file", path}, strings.NewReader(""), &stdout, io.Discard)
	if err == nil {
		t.Fatal("export on a missing seed file: want refusal, got nil")
	}
	if exitCode(err) != 1 {
		t.Errorf("exitCode = %d, want 1", exitCode(err))
	}
	want := fmt.Sprintf("read seed-file %s: file does not exist", path)
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error does not carry fs.ErrNotExist: %v", err)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty", stdout.String())
	}
}

// TestExportWritesBundleFile pins the --out arm: the bundle hex lands in the
// file at mode 0644 and equals what stdout printed; an existing target is
// refused without --force and replaced with it. The shorthand -o is pinned on
// the force arm, so both registered forms are witnessed.
func TestExportWritesBundleFile(t *testing.T) {
	dir := t.TempDir()
	seed := exportTestSeed()
	seedPath := exportWriteSeed(t, dir, "master.key", seed)
	outPath := filepath.Join(dir, "bundle.hex")

	var stdout bytes.Buffer
	err := run([]string{"export", "--seed-file", seedPath, "--out", outPath}, strings.NewReader(""), &stdout, io.Discard)
	if err != nil {
		t.Fatalf("export --out: %v", err)
	}
	written, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read bundle file: %v", err)
	}
	if string(written) != strings.TrimSuffix(stdout.String(), "\n") {
		t.Error("--out file content differs from what stdout printed")
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat bundle file: %v", err)
	}
	if info.Mode() != os.FileMode(0o644) {
		t.Errorf("bundle file mode = %v, want 0644", info.Mode())
	}

	// An existing target is refused without --force.
	err = run([]string{"export", "--seed-file", seedPath, "--out", outPath}, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil {
		t.Fatal("export --out onto an existing target: want refusal, got nil")
	}
	want := fmt.Sprintf("burrow: write bundle file: %s already exists: file already exists", outPath)
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}

	// --force replaces it, through the -o shorthand.
	err = run([]string{"export", "--seed-file", seedPath, "-o", outPath, "--force"}, strings.NewReader(""), io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("export -o --force: %v", err)
	}
}

// TestExportRendersAuditWarningsOnStderr pins the plumbing that renders an
// audit warning list to stderr, the way the daemon's run path and the dial path
// render theirs. Read it as plumbing, not as observed operator output: the
// private-seed class refuses an over-exposed seed instead of warning about one,
// so a real run of this command never produces a warning line. The test
// therefore swaps the audit seam to return a warning the production audit would
// not produce, which is the only way to reach the write at all. Mutation:
// discard the warnings (call the audit seam directly and drop them) and this
// goes red.
func TestExportRendersAuditWarningsOnStderr(t *testing.T) {
	dir := t.TempDir()
	seed := exportTestSeed()
	path := exportWriteSeed(t, dir, "master.key", seed)

	warning := "burrow: advisory: private seed " + path + ": mode 0640, writable outside root owner"
	oldAudit := conf.PrivateSeedAuditBytes
	conf.PrivateSeedAuditBytes = func(root bool, paths ...string) ([]string, map[string][]byte, error) {
		return []string{warning}, map[string][]byte{paths[0]: append([]byte(nil), seed...)}, nil
	}
	t.Cleanup(func() { conf.PrivateSeedAuditBytes = oldAudit })

	var stdout, stderr bytes.Buffer
	err := run([]string{"export", "--seed-file", path}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("export with an audited seed: %v", err)
	}
	if !strings.Contains(stderr.String(), warning) {
		t.Errorf("stderr = %q, want it to carry the audit warning %q", stderr.String(), warning)
	}
	if stdout.Len() == 0 {
		t.Error("stdout empty: the bundle should still print")
	}
}

// TestExportZeroizesSeedOnRefusal pins the seed wipe on a refusal path: the
// seed buffer the private-seed audit hands the command is zeroed in place
// once the command returns an error, so the secret material never survives a
// failed export. The test swaps the audit seam to hand the command a buffer
// it owns, drives the wrong-size refusal, and asserts every byte of that
// buffer is zero afterwards. Mutation: wipe the seed only after a successful
// derivation and this goes red.
func TestExportZeroizesSeedOnRefusal(t *testing.T) {
	dir := t.TempDir()
	// The wrong-size seed keeps the fixture realistic: the command refuses
	// it on the size contract, and the refusal is the exit path that must
	// still wipe the handed buffer.
	path := exportWriteSeed(t, dir, "master.key", bytes.Repeat([]byte{0x5A}, 31))

	handed := bytes.Repeat([]byte{0x5A}, 31)
	oldAudit := conf.PrivateSeedAuditBytes
	conf.PrivateSeedAuditBytes = func(root bool, paths ...string) ([]string, map[string][]byte, error) {
		return nil, map[string][]byte{paths[0]: handed}, nil
	}
	t.Cleanup(func() { conf.PrivateSeedAuditBytes = oldAudit })

	var stdout bytes.Buffer
	err := run([]string{"export", "--seed-file", path}, strings.NewReader(""), &stdout, io.Discard)
	if err == nil {
		t.Fatal("export on a wrong-size seed: want refusal, got nil")
	}
	if exitCode(err) != 1 {
		t.Errorf("exitCode = %d, want 1", exitCode(err))
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty: a refused seed prints no bundle", stdout.String())
	}
	for i, b := range handed {
		if b != 0 {
			t.Errorf("handed seed buffer byte %d = %#02x, want 0x00: the seed survives the refusal path", i, b)
		}
	}
}

// TestExportRejectsRootPersistentFlags pins the dispatch gate: export takes
// no tunnel configuration, so a handed root persistent flag is refused by
// name instead of being silently ignored. Mutation: drop the gate wiring for
// export and this goes red.
func TestExportRejectsRootPersistentFlags(t *testing.T) {
	dir := t.TempDir()
	path := exportWriteSeed(t, dir, "master.key", exportTestSeed())

	err := run([]string{"export", "--seed", "abcd", "--seed-file", path}, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil {
		t.Fatal("export --seed: want refusal, got nil")
	}
	want := "burrow: export does not honor the global tunnel flag(s) --seed; this command takes no tunnel configuration"
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
}
