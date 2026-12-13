// Codec tests for the QKD negotiation grammar (contract §3.6): the qkd_key_id
// field — id_len[1] || id[36] = 37 bytes — rides flight 3 exactly when the
// suite flags carry the QKD demand bit, inside the client's signature; both
// flag bits ride inside the signed transcript. The field's shape is the
// canonical lowercase UUID form pkg/etsi's key-id grammar carries: exactly 36
// bytes, hyphens at 8/13/18/23, lowercase hex elsewhere. Uppercase is refused
// rather than folded: the field ships exactly as minted.
package auth

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// v4FixtureQKDKeyID is the deterministic qkd_key_id fixture: a canonical
// lowercase UUID, version 4, variant 10.
const v4FixtureQKDKeyID = "f47ac10b-58cc-4372-a567-0e02b2c3d479"

// qkdFlight3 builds a full flight-3 buffer for the given flags with the
// deterministic fixtures: kemCT || xPub(X) || qkd_key_id field (iff bit 6) ||
// clientSig. The id bytes are the canonical fixture unless overridden.
func qkdFlight3(t *testing.T, suiteFlags byte, qkdKeyID []byte) []byte {
	t.Helper()
	var reply v4ClientReply
	reply.KemCiphertext = v4Fill(0x30, kemCiphertextSize)
	if suiteXWidth(suiteFlags) > 0 {
		reply.XClientPublicKey = v4Fill(0x20, x25519KeySize)
	}
	if suiteFlags&suiteFlagQKDRequest != 0 {
		if qkdKeyID == nil {
			qkdKeyID = []byte(v4FixtureQKDKeyID)
		}
		reply.QKDKeyID = qkdKeyID
	}
	reply.ClientSig = v4Fill(0x50, sigPairSize)
	buf, err := encodeV4ClientReply(reply, suiteFlags)
	if err != nil {
		t.Fatalf("encodeV4ClientReply(flags 0x%02x): %v", suiteFlags, err)
	}
	return buf
}

// TestQKDFlight3Width pins the width rule: the QKD demand bit adds exactly
// qkdKeyIDFieldWidth (37) bytes to flight 3 for every suite (contract §3.6/§6
// — the contract's size table states the delta as a literal here, not measured
// from the codec). The plain widths are unchanged: no QKD bit, no field.
func TestQKDFlight3Width(t *testing.T) {
	plain := v4Flight3Width(suiteIDMLKEM1024)
	qkd := v4Flight3Width(suiteIDMLKEM1024 | suiteFlagQKDRequest)
	if qkd-plain != qkdKeyIDFieldWidth {
		t.Errorf("suite 0x01 QKD delta = %d, want %d", qkd-plain, qkdKeyIDFieldWidth)
	}
	if plain != kemCiphertextSize+sigPairSize {
		t.Errorf("suite 0x01 plain flight-3 width = %d, want %d", plain, kemCiphertextSize+sigPairSize)
	}
	if qkd != kemCiphertextSize+qkdKeyIDFieldWidth+sigPairSize {
		t.Errorf("suite 0x01 QKD flight-3 width = %d, want %d", qkd, kemCiphertextSize+qkdKeyIDFieldWidth+sigPairSize)
	}
	hybridPlain := v4Flight3Width(suiteIDHybrid)
	hybridQKD := v4Flight3Width(suiteIDHybrid | suiteFlagQKDRequest)
	if hybridQKD-hybridPlain != qkdKeyIDFieldWidth {
		t.Errorf("suite 0x02 QKD delta = %d, want %d", hybridQKD-hybridPlain, qkdKeyIDFieldWidth)
	}
	// The field's own width is the length byte plus the id.
	if qkdKeyIDFieldWidth != 1+qkdKeyIDLen {
		t.Errorf("qkdKeyIDFieldWidth = %d, want 1+%d", qkdKeyIDFieldWidth, qkdKeyIDLen)
	}
	if qkdKeyIDLen != 36 {
		t.Errorf("qkdKeyIDLen = %d, want 36 (canonical UUID ASCII)", qkdKeyIDLen)
	}
}

// TestQKDKeyIDCanonicalShape pins validateCanonicalQKDKeyID's grammar: the
// canonical form passes; every deviation is refused by name, and the refusal
// quotes the offending value (the field is the client's own mint, so quoting
// it identifies nothing private). Uppercase hex is refused rather than folded.
func TestQKDKeyIDCanonicalShape(t *testing.T) {
	if err := validateCanonicalQKDKeyID([]byte(v4FixtureQKDKeyID)); err != nil {
		t.Fatalf("canonical fixture refused: %v", err)
	}

	refusals := []struct {
		name string
		id   string
		want string // substring the refusal must carry
	}{
		{"uppercase hex", "F47AC10B-58CC-4372-A567-0E02B2C3D479", "non-lowercase-hex"},
		{"misplaced hyphen", "f47ac10b5-8cc-4372-a567-0e02b2c3d479", "carries no hyphen at position 8"},
		{"extra hyphen", "f47ac10b-58cc-4372-a567-0e02b2c3d4799", "must be 36 bytes"},
		{"too short", "f47ac10b-58cc-4372-a567-0e02b2c3d47", "must be 36 bytes"},
		{"non-hex byte", "f47ac10b-58cc-4372-a567-0e02b2c3d47z", "non-lowercase-hex"},
		{"empty", "", "must be 36 bytes"},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			err := validateCanonicalQKDKeyID([]byte(tc.id))
			if err == nil {
				t.Fatalf("validateCanonicalQKDKeyID(%q) accepted, want refusal", tc.id)
			}
			if !errors.Is(err, ErrProtocol) {
				t.Errorf("refusal %v does not wrap ErrProtocol", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("refusal %q lacks %q", err.Error(), tc.want)
			}
			if tc.id != "" && !strings.Contains(err.Error(), tc.id) {
				t.Errorf("refusal %q does not name the offending value %q", err.Error(), tc.id)
			}
		})
	}
}

// TestQKDKeyIDParseRefusals pins flight-3 parse refusals for the QKD field:
// a wrong length byte is refused BEFORE the id bytes are read (the refusal
// names the length value, and the buffer's remaining evidence stays bounded —
// the flight buffer is priced whole by the caller), truncation inside the
// field names offset and remaining, and a malformed id is refused by name.
func TestQKDKeyIDParseRefusals(t *testing.T) {
	flags := byte(suiteIDMLKEM1024 | suiteFlagQKDRequest)
	buf := qkdFlight3(t, flags, nil)

	// The length byte sits at kemCiphertextSize (suite 0x01 carries no xPub).
	lenOffset := kemCiphertextSize

	t.Run("wrong length byte refused before id consumed", func(t *testing.T) {
		mutated := bytes.Clone(buf)
		mutated[lenOffset] = 0x10 // hostile length: 16, not 36
		_, err := parseV4ClientReply(mutated, flags)
		if err == nil {
			t.Fatal("parse accepted a qkd key id length byte of 0x10")
		}
		if !strings.Contains(err.Error(), "qkd key id length byte 0x10") {
			t.Errorf("refusal %q does not name the offending length byte", err.Error())
		}
		// The refusal must be the length-byte refusal, not a field read:
		// a parser that consumed the id bytes first would have failed on
		// the id's shape instead, so naming the length proves the order.
		if strings.Contains(err.Error(), "qkd key id wants") {
			t.Errorf("refusal %q shows the id bytes were consumed before the length refusal", err.Error())
		}
	})

	t.Run("truncated field names offset and remaining", func(t *testing.T) {
		// Cut the buffer inside the id field: the parser reads the length
		// byte fine, then refuses the id read with bounded consumed-count
		// evidence (offset + remaining) — the refusal names exactly how
		// much was consumed and how much is left (contract §3.6).
		truncated := buf[:lenOffset+1+20] // 20 of the 36 id bytes present
		_, err := parseV4ClientReply(truncated, flags)
		if err == nil {
			t.Fatal("parse accepted a truncated qkd key id field")
		}
		if !strings.Contains(err.Error(), "v4 flight truncated: qkd key id wants 36 bytes") {
			t.Errorf("refusal %q does not name the truncated field", err.Error())
		}
		if !strings.Contains(err.Error(), "only 20 remain") {
			t.Errorf("refusal %q does not carry the consumed-count evidence (only 20 remain)", err.Error())
		}
	})

	t.Run("uppercase id refused by name", func(t *testing.T) {
		mutated := bytes.Clone(buf)
		// Position lenOffset+1 is the first hex digit: uppercase it.
		mutated[lenOffset+1] = 'F'
		_, err := parseV4ClientReply(mutated, flags)
		if err == nil {
			t.Fatal("parse accepted an uppercase qkd key id")
		}
		if !strings.Contains(err.Error(), "non-lowercase-hex") {
			t.Errorf("refusal %q does not name the shape violation", err.Error())
		}
		// The refusal quotes the offending value as it sits on the wire —
		// the mutated id, not the canonical fixture.
		if !strings.Contains(err.Error(), "F47ac10b-58cc-4372-a567-0e02b2c3d479") {
			t.Errorf("refusal %q does not name the offending value", err.Error())
		}
	})

	t.Run("misplaced hyphen refused by name", func(t *testing.T) {
		mutated := bytes.Clone(buf)
		mutated[lenOffset+1+8] = 'a' // hyphen at position 8 replaced
		_, err := parseV4ClientReply(mutated, flags)
		if err == nil {
			t.Fatal("parse accepted a misplaced-hyphen qkd key id")
		}
		if !strings.Contains(err.Error(), "carries no hyphen at position 8") {
			t.Errorf("refusal %q does not name the position", err.Error())
		}
	})

	t.Run("plain grammar carries no field", func(t *testing.T) {
		plainBuf := qkdFlight3(t, suiteIDMLKEM1024, nil)
		r, err := parseV4ClientReply(plainBuf, suiteIDMLKEM1024)
		if err != nil {
			t.Fatalf("parse plain flight 3: %v", err)
		}
		if r.QKDKeyID != nil {
			t.Errorf("plain grammar parsed a qkd key id %q, want nil", string(r.QKDKeyID))
		}
	})

	t.Run("QKD grammar round trip", func(t *testing.T) {
		r, err := parseV4ClientReply(buf, flags)
		if err != nil {
			t.Fatalf("parse QKD flight 3: %v", err)
		}
		if string(r.QKDKeyID) != v4FixtureQKDKeyID {
			t.Errorf("parsed qkd key id = %q, want %q", string(r.QKDKeyID), v4FixtureQKDKeyID)
		}
		re, err := encodeV4ClientReply(r, flags)
		if err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if !bytes.Equal(re, buf) {
			t.Error("parse→encode round trip differs from the parsed buffer")
		}
	})
}

// TestQKDKeyIDEncodePresence pins encodeV4ClientReply's presence rule: the
// field rides exactly when bit 6 is set, and both contradictions — a demand
// without a value and a plain grammar carrying one — are refused by name. The
// shape is checked at encode too, so a malformed mint never reaches the wire.
func TestQKDKeyIDEncodePresence(t *testing.T) {
	kemCT := v4Fill(0x30, kemCiphertextSize)
	clientSig := v4Fill(0x50, sigPairSize)
	flags := byte(suiteIDMLKEM1024 | suiteFlagQKDRequest)

	t.Run("demand without value refused", func(t *testing.T) {
		_, err := encodeV4ClientReply(v4ClientReply{KemCiphertext: kemCT, ClientSig: clientSig}, flags)
		if err == nil {
			t.Fatal("encode accepted a QKD demand with no key id")
		}
		if !strings.Contains(err.Error(), "demand the qkd key id, but it is nil") {
			t.Errorf("refusal %q does not name the missing field", err.Error())
		}
	})

	t.Run("plain grammar carrying a value refused", func(t *testing.T) {
		_, err := encodeV4ClientReply(v4ClientReply{
			KemCiphertext: kemCT,
			QKDKeyID:      []byte(v4FixtureQKDKeyID),
			ClientSig:     clientSig,
		}, suiteIDMLKEM1024)
		if err == nil {
			t.Fatal("encode accepted a plain grammar carrying a key id")
		}
		if !strings.Contains(err.Error(), "refuse the qkd key id, but one was supplied") {
			t.Errorf("refusal %q does not name the surplus field", err.Error())
		}
	})

	t.Run("wrong-length id refused", func(t *testing.T) {
		_, err := encodeV4ClientReply(v4ClientReply{
			KemCiphertext: kemCT,
			QKDKeyID:      []byte("f47ac10b-58cc-4372-a567-0e02b2c3d47"), // 35 bytes
			ClientSig:     clientSig,
		}, flags)
		if err == nil {
			t.Fatal("encode accepted a 35-byte key id")
		}
		if !strings.Contains(err.Error(), "qkd key id must be 36 bytes") {
			t.Errorf("refusal %q does not name the width", err.Error())
		}
	})

	t.Run("malformed shape refused at encode", func(t *testing.T) {
		_, err := encodeV4ClientReply(v4ClientReply{
			KemCiphertext: kemCT,
			QKDKeyID:      []byte("F47AC10B-58CC-4372-A567-0E02B2C3D479"),
			ClientSig:     clientSig,
		}, flags)
		if err == nil {
			t.Fatal("encode accepted an uppercase key id")
		}
		if !strings.Contains(err.Error(), "non-lowercase-hex") {
			t.Errorf("refusal %q does not name the shape violation", err.Error())
		}
	})

	t.Run("valid encode carries length byte then id", func(t *testing.T) {
		buf, err := encodeV4ClientReply(v4ClientReply{
			KemCiphertext: kemCT,
			QKDKeyID:      []byte(v4FixtureQKDKeyID),
			ClientSig:     clientSig,
		}, flags)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		wantLen := kemCiphertextSize + qkdKeyIDFieldWidth + sigPairSize
		if len(buf) != wantLen {
			t.Fatalf("encoded flight 3 = %d bytes, want %d", len(buf), wantLen)
		}
		if buf[kemCiphertextSize] != qkdKeyIDLenByte {
			t.Errorf("length byte = 0x%02x, want 0x%02x", buf[kemCiphertextSize], qkdKeyIDLenByte)
		}
		id := buf[kemCiphertextSize+1 : kemCiphertextSize+1+qkdKeyIDLen]
		if string(id) != v4FixtureQKDKeyID {
			t.Errorf("id bytes = %q, want %q", string(id), v4FixtureQKDKeyID)
		}
	})
}

// TestV4QKDKeyIDMint pins the mint's output shape: 36 bytes of canonical
// lowercase UUID (version 4, variant bits set), valid against the codec's
// validator, and randomized across mints. This track ships the negotiation
// grammar only; the mint is local randomness until the KME wiring lands.
func TestV4QKDKeyIDMint(t *testing.T) {
	for i := range 8 {
		id, err := mintV4QKDKeyID()
		if err != nil {
			t.Fatalf("mint %d: %v", i, err)
		}
		if len(id) != qkdKeyIDLen {
			t.Fatalf("mint %d: id is %d bytes, want %d", i, len(id), qkdKeyIDLen)
		}
		if err := validateCanonicalQKDKeyID(id); err != nil {
			t.Fatalf("mint %d produced a non-canonical id %q: %v", i, string(id), err)
		}
		if id[14] != '4' {
			t.Errorf("mint %d: version nibble = %q, want '4'", i, rune(id[14]))
		}
		if id[19] != '8' && id[19] != '9' && id[19] != 'a' && id[19] != 'b' {
			t.Errorf("mint %d: variant nibble = %q, want one of 8/9/a/b", i, rune(id[19]))
		}
	}

	a, err := mintV4QKDKeyID()
	if err != nil {
		t.Fatalf("mint a: %v", err)
	}
	b, err := mintV4QKDKeyID()
	if err != nil {
		t.Fatalf("mint b: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Error("two mints produced identical ids: the mint is not randomized")
	}
}
