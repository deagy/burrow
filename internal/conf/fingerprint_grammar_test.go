package conf

// The identity-fingerprint grammar — exactly 96 lowercase hex characters —
// is enforced twice: the [Server] TrustedFingerprints CSV checks each entry
// against identityFingerprintRE so a malformed fingerprint refuses at its conf
// line, and the v2 pin-file parser (pkg/auth.ParsePinFileBytes) checks the
// same grammar before it looks at any bundle. These checks must not disagree:
// a fingerprint one path admits and the other refuses hands the operator a conf
// that loads but fails at dial time, or a pin file that never got admitted.
// This test runs each value through both gates and requires the verdicts to
// agree, so a grammar change on one side reddens here. (The conf side cannot
// check a Pin-file fingerprint itself — LoadClientConf takes the path without
// reading the file — which is exactly why the two grammars must match.)

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/auth"
)

// TestFingerprintGrammarAgreement runs each fingerprint spelling through the
// conf TrustedFingerprints check and the pin-file parser's fingerprint check
// and asserts both accept or both refuse. The fully valid case pairs the
// fingerprint with the real bundle it fingerprints, so the parser accepts the
// whole line; the other cases ride a full-size dummy bundle so any parse error
// they produce is the fingerprint grammar's own, not the bundle's.
func TestFingerprintGrammarAgreement(t *testing.T) {
	const dummyBundleHex = "ab" // decoded twice below to the full 2,624 bytes
	bundleHex := strings.Repeat(dummyBundleHex, 2624)
	bundle, err := hex.DecodeString(bundleHex)
	if err != nil {
		t.Fatalf("dummy bundle hex does not decode: %v", err)
	}
	realFP := auth.IdentityFingerprint(bundle)
	if len(realFP) != 96 {
		t.Fatalf("IdentityFingerprint rendered %d chars, want 96", len(realFP))
	}

	cases := []struct {
		name string
		// confValue is the TrustedFingerprints value under test.
		confValue string
		// pinLine is the full pin-file content handed to the parser.
		pinLine string
		// wantAccept is the grammar verdict both sides must agree on.
		wantAccept bool
		// rejectAny asserts both sides refuse without classifying either
		// refusal message: the empty value refuses on each path for its own
		// structural reason (empty CSV entry / no pin-file entries), not a
		// shared grammar message.
		rejectAny bool
		// wantParseOK additionally requires the parser to accept the whole
		// line, fingerprint-to-bundle match included.
		wantParseOK bool
	}{
		{
			name:        "valid 96 lowercase hex, line matches its bundle",
			confValue:   realFP,
			pinLine:     realFP + " " + bundleHex,
			wantAccept:  true,
			wantParseOK: true,
		},
		{
			name:       "uppercase refused by both",
			confValue:  strings.ToUpper(realFP),
			pinLine:    strings.ToUpper(realFP) + " " + bundleHex,
			wantAccept: false,
		},
		{
			name:       "95 characters refused by both",
			confValue:  realFP[:95],
			pinLine:    realFP[:95] + " " + bundleHex,
			wantAccept: false,
		},
		{
			name:       "97 characters refused by both",
			confValue:  realFP + "a",
			pinLine:    realFP + "a " + bundleHex,
			wantAccept: false,
		},
		{
			name:       "non-hex character refused by both",
			confValue:  realFP[:95] + "z",
			pinLine:    realFP[:95] + "z " + bundleHex,
			wantAccept: false,
		},
		{
			name:       "whitespace padding trimmed and accepted by both",
			confValue:  " " + realFP + " ",
			pinLine:    " " + realFP + " " + bundleHex + " ",
			wantAccept: true,
		},
		{
			name:       "empty refused by both",
			confValue:  "",
			pinLine:    "",
			rejectAny:  true,
			wantAccept: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeConf(t, "fp-grammar.conf",
				pinTestConf("TrustedFingerprints = "+tc.confValue))
			_, confErr := LoadClientConf(p)

			_, parseErr := auth.ParsePinFileBytes("fp-grammar.pin", []byte(tc.pinLine))
			// The parser's fingerprint-grammar refusal is the one naming
			// the grammar; any other outcome (accept, or a refusal about
			// the bundle or the fingerprint-to-bundle match) means the
			// grammar itself passed.
			grammarRefused := parseErr != nil &&
				strings.Contains(parseErr.Error(), "fingerprint must be")

			if tc.rejectAny {
				if confErr == nil {
					t.Errorf("conf accepted %q, want refusal", tc.confValue)
				}
				if parseErr == nil {
					t.Errorf("parser accepted %q, want refusal", tc.pinLine)
				}
				return
			}

			confAccepts := confErr == nil
			parserAccepts := !grammarRefused
			if confAccepts != parserAccepts {
				t.Errorf("grammar disagreement on %q: conf accepted = %v (err %v), parser grammar accepted = %v (err %v)",
					tc.confValue, confAccepts, confErr, parserAccepts, parseErr)
			}
			if confAccepts != tc.wantAccept {
				t.Errorf("conf verdict on %q = accept %v, want %v (err %v)",
					tc.confValue, confAccepts, tc.wantAccept, confErr)
			}
			if parserAccepts != tc.wantAccept {
				t.Errorf("parser grammar verdict on %q = accept %v, want %v (err %v)",
					tc.pinLine, parserAccepts, tc.wantAccept, parseErr)
			}
			if tc.wantParseOK && parseErr != nil {
				t.Errorf("parser refused a fully valid pin line: %v", parseErr)
			}
		})
	}
}
