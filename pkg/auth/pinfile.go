package auth

import (
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// identityFingerprintHexLen is the rendered length of an identity fingerprint:
// SHA-384 hex over the full 2,624-byte identity bundle (contract §2). The
// fingerprint is a label for humans and pin files, never a verification key.
const identityFingerprintHexLen = sha512.Size384 * 2

// validIdentityFingerprint reports whether s is exactly 96 lowercase hex
// characters — the one spelling a fingerprint ever takes.
func validIdentityFingerprint(s string) bool {
	if len(s) != identityFingerprintHexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// PinEntry is one trusted server identity from a v2 pin file: the full
// 2,624-byte bundle (the verification key), its fingerprint (the label that
// confirms the file loaded is the file the operator meant), and an optional
// expiry.
type PinEntry struct {
	// Fingerprint is the lowercase SHA-384 hex of Bundle, checked at parse.
	Fingerprint string
	// Bundle is the pinned 2,624-byte server identity bundle.
	Bundle []byte
	// NotAfter is the expiry instant, meaningful only when HasNotAfter is set.
	NotAfter time.Time
	// HasNotAfter reports whether the line carried not_after=.
	HasNotAfter bool
}

// ValidAt reports whether the entry is still usable at t: entries without an
// expiry never expire, and an entry expires once t is strictly after its
// not_after instant.
func (e PinEntry) ValidAt(t time.Time) bool {
	return !e.HasNotAfter || !t.After(e.NotAfter)
}

// ParsePinFileBytes parses the v2 pin file format over bytes already read from
// the named path (the path is used only to name the file in errors; the caller
// owns the bounded read). Grammar — one entry per line:
//
//	<fingerprint-96hex> <bundle-5248hex>[ not_after=<RFC3339>]
//
// Blank lines and '#' comments (whole-line or trailing) are allowed. Every
// malformed line is refused loudly naming its line number, so a typo points at
// itself instead of silently dropping a trusted identity:
//
//   - the line holds something other than fingerprint, bundle and an optional
//     not_after= field;
//   - the fingerprint is not 96 lowercase hex characters;
//   - the bundle is not 5,248 hex characters (2,624 bytes);
//   - the fingerprint does not equal SHA-384 of the bundle — the fingerprint's
//     whole job is confirming the file loaded, so a mismatch is refused rather
//     than warned;
//   - not_after= is not a valid RFC 3339 instant.
//
// At least one entry is required. Duplicate fingerprints across lines are
// accepted (the same identity pinned twice is the same identity).
func ParsePinFileBytes(path string, data []byte) ([]PinEntry, error) {
	var entries []PinEntry
	for i, raw := range strings.Split(string(data), "\n") {
		lineNo := i + 1
		line := strings.TrimSuffix(raw, "\r")
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields) > 3 {
			return nil, pinLineError(path, lineNo, "want \"<fingerprint> <bundle>\" with an optional \"not_after=<RFC3339>\", got %d field(s)", len(fields))
		}
		fp := fields[0]
		if !validIdentityFingerprint(fp) {
			return nil, pinLineError(path, lineNo, "fingerprint must be %d lowercase hex characters, got %q", identityFingerprintHexLen, fp)
		}
		bundle, err := hex.DecodeString(fields[1])
		if err != nil {
			return nil, pinLineError(path, lineNo, "identity bundle is not hex: %v", err)
		}
		if len(bundle) != bundleSize {
			return nil, pinLineError(path, lineNo, "identity bundle must be %d bytes of hex, got %d bytes", bundleSize, len(bundle))
		}
		if IdentityFingerprint(bundle) != fp {
			return nil, pinLineError(path, lineNo, "fingerprint does not match the bundled identity (bundle fingerprints %s)", IdentityFingerprint(bundle))
		}
		entry := PinEntry{Fingerprint: fp, Bundle: bundle}
		if len(fields) == 3 {
			const prefix = "not_after="
			if !strings.HasPrefix(fields[2], prefix) {
				return nil, pinLineError(path, lineNo, "unknown field %q (the optional third field is not_after=<RFC3339>)", fields[2])
			}
			ts, err := time.Parse(time.RFC3339, strings.TrimPrefix(fields[2], prefix))
			if err != nil {
				return nil, pinLineError(path, lineNo, "not_after is not an RFC 3339 instant: %v", err)
			}
			entry.NotAfter, entry.HasNotAfter = ts, true
		}
		entries = append(entries, entry)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("pin file %s: no entries", path)
	}
	return entries, nil
}

// pinLineError is the shared line-numbered refusal shape: the operator's typed
// path and the offending line number, so a broken pin file names its own
// broken line.
func pinLineError(path string, lineNo int, format string, args ...any) error {
	return fmt.Errorf("pin file %s: line %d: %s", path, lineNo, fmt.Sprintf(format, args...))
}

// ValidPinBundles returns the bundles of the entries still valid at now, in
// file order. An entry whose not_after has passed is skipped; a file whose
// every entry has expired yields no bundles and an error naming the file — a
// pin file that has aged out must stop the dial, not admit it unpinned.
func ValidPinBundles(path string, entries []PinEntry, now time.Time) ([][]byte, []string, error) {
	var bundles [][]byte
	var kept []string
	for _, e := range entries {
		if !e.ValidAt(now) {
			continue
		}
		bundles = append(bundles, e.Bundle)
		kept = append(kept, e.Fingerprint)
	}
	if len(bundles) == 0 {
		return nil, nil, fmt.Errorf("pin file %s: every pinned identity has expired (last not_after %s)", path, lastNotAfter(entries))
	}
	return bundles, kept, nil
}

// lastNotAfter renders the latest expiry in the file for the all-expired
// refusal, so the operator sees when the file aged out.
func lastNotAfter(entries []PinEntry) string {
	var last time.Time
	found := false
	for _, e := range entries {
		if e.HasNotAfter && (!found || e.NotAfter.After(last)) {
			last, found = e.NotAfter, true
		}
	}
	if !found {
		return "none"
	}
	return last.Format(time.RFC3339)
}
