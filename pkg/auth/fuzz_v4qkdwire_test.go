package auth

import (
	"bytes"
	"testing"
)

// FuzzV4QKDWire drives the amended flight-3 grammar under the QKD demand bit:
// kemCT[1568] || xPub_client[X]† || qkd_key_id[37] || clientSig[4691]
// (contract §3, §3.6), where † follows the suite width rule and the key-id
// field is id_len[1] || id[36], present exactly when bit 6 is set in the
// negotiated flags. Flight 3 carries no suite byte, so the driver parses every
// input under both QKD grammars (0x01 and 0x02); a buffer can only succeed
// under the grammar its width was built for.
//
// The target's claims mirror FuzzWireV4's, narrowed to the QKD field:
//
//   - No input panics (the parsers read only through the bounded cursor).
//   - A successful parse carries the key id in canonical shape: 36 bytes,
//     hyphens at 8/13/18/23, lowercase hex elsewhere. Uppercase is refused
//     rather than folded: the field ships exactly as minted.
//   - A successful parse re-encodes to EXACTLY the input bytes, and every
//     proper prefix is refused by the same parser: the grammar is
//     length-exact, so a shorter buffer can only hit a truncated read.
//
// Mutation: relaxing the canonical shape to accept uppercase hex lets the
// seed corpus's uppercase crasher parse instead of refusing, so the canonical
// shape unit tests go red. Dropping the length-byte refusal lets a hostile
// length byte parse, so the parse-refusal tests go red. Widening the field
// read past 36 bytes shifts the signature offset, so the round-trip and width
// assertions fail. The seed corpus pins one crasher per refusal shape.
func FuzzV4QKDWire(f *testing.F) {
	kemCT, _, clientSig, _, _ := v4FuzzFieldPayloads()
	xClient := v4Fill(0x40, x25519KeySize)

	// The valid grammar seed: suite 0x01 with the QKD demand bit, the
	// canonical fixture id, and the field at its contract offset.
	valid := v4FuzzClientReplyQKD(kemCT, nil, []byte(v4FixtureQKDKeyID), clientSig)
	f.Add(valid)

	// One crasher per refusal shape the grammar makes: a length byte that is
	// not 0x24 (refused before the id is consumed), a zero length byte, an id
	// with a misplaced hyphen, an uppercase-hex id, a flight truncated mid-id,
	// and an empty payload.
	f.Add(qkdWireWithLenByte(valid, 0x10))
	f.Add(qkdWireWithLenByte(valid, 0x00))
	f.Add(qkdWireWithID(valid, []byte("f47ac10b5-8cc-4372-a567-0e02b2c3d479")))
	f.Add(qkdWireWithID(valid, []byte("F47AC10B-58CC-4372-A567-0E02B2C3D479")))
	// Truncated flight 3: the id field is cut short, so the fixed read fails
	// with the offset and the remaining count named.
	f.Add(valid[:kemCiphertextSize+1+10])
	f.Add([]byte{})

	// The hybrid grammar carries the x25519 public key between the
	// ciphertext and the key-id field; a valid buffer under that grammar is
	// the width counterpart of the seed above.
	validHybrid := v4FuzzClientReplyQKD(kemCT, xClient, []byte(v4FixtureQKDKeyID), clientSig)
	f.Add(validHybrid)

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, suiteFlags := range [2]byte{
			suiteIDMLKEM1024 | suiteFlagQKDRequest,
			suiteIDHybrid | suiteFlagQKDRequest,
		} {
			cr, err := parseV4ClientReply(data, suiteFlags)
			if err != nil {
				continue
			}
			assertV4ClientReplyFields(t, cr, suiteFlags)
			assertV4RoundTrip(t, "flight3-qkd", data, func() ([]byte, error) {
				return encodeV4ClientReply(cr, suiteFlags)
			})
			assertV4PrefixesRefused(t, "flight3-qkd", data, func(prefix []byte) error {
				_, err := parseV4ClientReply(prefix, suiteFlags)
				return err
			})
		}
	})
}

// qkdWireWithLenByte swaps the qkd_key_id field's length byte at its contract
// offset (right after the ciphertext, suite 0x01 carries no xPub field).
func qkdWireWithLenByte(buf []byte, b byte) []byte {
	mutated := bytes.Clone(buf)
	mutated[kemCiphertextSize] = b
	return mutated
}

// qkdWireWithID replaces the 36 id bytes of the field, keeping the length
// byte and every other field in place.
func qkdWireWithID(buf []byte, id []byte) []byte {
	mutated := bytes.Clone(buf)
	copy(mutated[kemCiphertextSize+1:kemCiphertextSize+1+qkdKeyIDLen], id)
	return mutated
}
