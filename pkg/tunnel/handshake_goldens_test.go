package tunnel

import (
	"crypto/hmac"
	"encoding/hex"
	"testing"

	"github.com/deagy/burrow/pkg/expand"
)

// handshakeGoldenInputs returns the fixed, reproducible inputs every golden
// in this file pins: a 32-byte key and nonce built from low byte values, a
// 32-byte status MAC and final MAC built from distinct low bytes, and the
// fixed policy name "aesgcm". No rand, no time — the goldens are pure
// functions of these literals, so a change to the field order, the domain
// tag, or the hashing rule turns the pin red even when both local sides of
// any new wire path change together.
type handshakeGoldenInputs struct {
	key, nonce, mac1, mac2, clientStatusMAC, finalMAC []byte
	clientName, serverName                            string
	final, clientStatus, ack                          byte
}

func fixedHandshakeInputs() handshakeGoldenInputs {
	in := handshakeGoldenInputs{
		clientName:   "aesgcm",
		serverName:   "aesgcm",
		final:        handshakeOK,
		clientStatus: handshakeOK,
		ack:          handshakeOK,
	}
	in.key = make([]byte, macSize)
	for i := 0; i < macSize; i++ {
		in.key[i] = byte(i + 1)
	}
	in.nonce = make([]byte, nonceSize)
	for i := 0; i < nonceSize; i++ {
		in.nonce[i] = byte(0xA0 + i)
	}
	in.mac1 = make([]byte, macSize)
	for i := 0; i < macSize; i++ {
		in.mac1[i] = byte(0xB1 + i)
	}
	in.mac2 = make([]byte, macSize)
	for i := 0; i < macSize; i++ {
		in.mac2[i] = byte(0xC1 + i)
	}
	in.clientStatusMAC = make([]byte, macSize)
	for i := 0; i < macSize; i++ {
		in.clientStatusMAC[i] = byte(0xD1 + i)
	}
	in.finalMAC = make([]byte, macSize)
	for i := 0; i < macSize; i++ {
		in.finalMAC[i] = byte(0xE1 + i)
	}
	return in
}

// TestHandshakeMACGoldens pins the four MAC constructors to literal hex over
// the fixed input set, so a reorder of the bound fields, a domain-tag bump,
// or a flipped byte compares red rather than re-agreeing with itself.
//
// Mutation demonstrated red: dropping mac1 from handshakeStatusMAC,
// dropping the name from mac2Input, bumping the domain tag feeding any MAC,
// or flipping a bound byte turns this pin red against HEAD.
func TestHandshakeMACGoldens(t *testing.T) {
	in := fixedHandshakeInputs()

	cases := []struct {
		name string
		got  []byte
		want string
	}{
		{"macInput(name, nonce)", macInput(in.clientName, in.nonce),
			"61657367636da0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"},
		{"mac2Input(mac1, name)", mac2Input(in.mac1, in.serverName),
			"b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd061657367636d"},
		{"handshakeStatusMAC", handshakeStatusMAC(in.key, in.clientStatus, in.clientName, in.serverName, in.mac1, in.mac2),
			"3fe0d5cf9b7ac9372a3d607ce6f93a52e45c0b5c83405e172d278b709adfb49b"},
		{"handshakeFinalMAC", handshakeFinalMAC(in.key, in.final, in.clientStatus, in.clientStatusMAC, in.mac1, in.mac2, in.clientName, in.serverName),
			"a7689dc71b3eaed4bfa7ef9184d5589674182cedfb03c847cd89626b4cfa1d71"},
		{"handshakeAckMAC", handshakeAckMAC(in.key, in.ack, in.finalMAC, in.clientStatusMAC, in.mac1, in.mac2, in.clientName, in.serverName),
			"434ca198c3910e24213cc8132856e187da42e54012a107274e11504ae219d049"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hex.EncodeToString(tc.got); got != tc.want {
				t.Fatalf("%s hex = %s, want %s", tc.name, got, tc.want)
			}
		})
	}
}

// TestHandshakeMACFieldBinding pins that each MAC binds each of its input
// fields: changing one field changes the output. Each case is a subtest, so a
// field-binding mutant (dropping the field from the HMAC input) turns exactly
// its subtest red — the four field-binding mutants that survived the last
// proctor pass each map to one subtest.
func TestHandshakeMACFieldBinding(t *testing.T) {
	in := fixedHandshakeInputs()
	statusMAC := hex.EncodeToString(handshakeStatusMAC(in.key, in.clientStatus, in.clientName, in.serverName, in.mac1, in.mac2))
	finalMAC := hex.EncodeToString(handshakeFinalMAC(in.key, in.final, in.clientStatus, in.clientStatusMAC, in.mac1, in.mac2, in.clientName, in.serverName))
	ackMAC := hex.EncodeToString(handshakeAckMAC(in.key, in.ack, in.finalMAC, in.clientStatusMAC, in.mac1, in.mac2, in.clientName, in.serverName))
	mac2Hex := hex.EncodeToString(mac2Input(in.mac1, in.serverName))
	macInputHex := hex.EncodeToString(macInput(in.clientName, in.nonce))

	t.Run("macInput binds name", func(t *testing.T) {
		mut := append([]byte(nil), in.clientName...)
		mut[0] = 'z'
		if hex.EncodeToString(macInput(string(mut), in.nonce)) == macInputHex {
			t.Fatal("macInput did not change when the name changed")
		}
	})
	t.Run("macInput binds nonce", func(t *testing.T) {
		mut := append([]byte(nil), in.nonce...)
		mut[0] ^= 0xff
		if hex.EncodeToString(macInput(in.clientName, mut)) == macInputHex {
			t.Fatal("macInput did not change when the nonce changed")
		}
	})
	t.Run("mac2Input binds mac1", func(t *testing.T) {
		mut := append([]byte(nil), in.mac1...)
		mut[0] ^= 0xff
		if hex.EncodeToString(mac2Input(mut, in.serverName)) == mac2Hex {
			t.Fatal("mac2Input did not change when mac1 changed")
		}
	})
	t.Run("mac2Input binds name", func(t *testing.T) {
		mut := "aesgcn" // one byte different from "aesgcm"
		if hex.EncodeToString(mac2Input(in.mac1, mut)) == mac2Hex {
			t.Fatal("mac2Input did not change when the name changed")
		}
	})

	t.Run("statusMAC binds status", func(t *testing.T) {
		mut := byte(in.clientStatus ^ 0x01)
		if hex.EncodeToString(handshakeStatusMAC(in.key, mut, in.clientName, in.serverName, in.mac1, in.mac2)) == statusMAC {
			t.Fatal("handshakeStatusMAC did not change when the status changed")
		}
	})
	t.Run("statusMAC binds clientName", func(t *testing.T) {
		mut := "aesgcn"
		if hex.EncodeToString(handshakeStatusMAC(in.key, in.clientStatus, mut, in.serverName, in.mac1, in.mac2)) == statusMAC {
			t.Fatal("handshakeStatusMAC did not change when the client name changed")
		}
	})
	t.Run("statusMAC binds serverName", func(t *testing.T) {
		mut := "aesgcn"
		if hex.EncodeToString(handshakeStatusMAC(in.key, in.clientStatus, in.clientName, mut, in.mac1, in.mac2)) == statusMAC {
			t.Fatal("handshakeStatusMAC did not change when the server name changed")
		}
	})
	t.Run("statusMAC binds mac1", func(t *testing.T) {
		mut := append([]byte(nil), in.mac1...)
		mut[0] ^= 0xff
		if hex.EncodeToString(handshakeStatusMAC(in.key, in.clientStatus, in.clientName, in.serverName, mut, in.mac2)) == statusMAC {
			t.Fatal("handshakeStatusMAC did not change when mac1 changed")
		}
	})
	t.Run("statusMAC binds mac2", func(t *testing.T) {
		mut := append([]byte(nil), in.mac2...)
		mut[0] ^= 0xff
		if hex.EncodeToString(handshakeStatusMAC(in.key, in.clientStatus, in.clientName, in.serverName, in.mac1, mut)) == statusMAC {
			t.Fatal("handshakeStatusMAC did not change when mac2 changed")
		}
	})

	t.Run("finalMAC binds final", func(t *testing.T) {
		mut := byte(in.final ^ 0x01)
		if hex.EncodeToString(handshakeFinalMAC(in.key, mut, in.clientStatus, in.clientStatusMAC, in.mac1, in.mac2, in.clientName, in.serverName)) == finalMAC {
			t.Fatal("handshakeFinalMAC did not change when the final status changed")
		}
	})
	t.Run("finalMAC binds clientStatus", func(t *testing.T) {
		mut := byte(in.clientStatus ^ 0x01)
		if hex.EncodeToString(handshakeFinalMAC(in.key, in.final, mut, in.clientStatusMAC, in.mac1, in.mac2, in.clientName, in.serverName)) == finalMAC {
			t.Fatal("handshakeFinalMAC did not change when the client status changed")
		}
	})
	t.Run("finalMAC binds clientStatusMAC", func(t *testing.T) {
		mut := append([]byte(nil), in.clientStatusMAC...)
		mut[0] ^= 0xff
		if hex.EncodeToString(handshakeFinalMAC(in.key, in.final, in.clientStatus, mut, in.mac1, in.mac2, in.clientName, in.serverName)) == finalMAC {
			t.Fatal("handshakeFinalMAC did not change when the client status MAC changed")
		}
	})
	t.Run("finalMAC binds mac1", func(t *testing.T) {
		mut := append([]byte(nil), in.mac1...)
		mut[0] ^= 0xff
		if hex.EncodeToString(handshakeFinalMAC(in.key, in.final, in.clientStatus, in.clientStatusMAC, mut, in.mac2, in.clientName, in.serverName)) == finalMAC {
			t.Fatal("handshakeFinalMAC did not change when mac1 changed")
		}
	})
	t.Run("finalMAC binds mac2", func(t *testing.T) {
		mut := append([]byte(nil), in.mac2...)
		mut[0] ^= 0xff
		if hex.EncodeToString(handshakeFinalMAC(in.key, in.final, in.clientStatus, in.clientStatusMAC, in.mac1, mut, in.clientName, in.serverName)) == finalMAC {
			t.Fatal("handshakeFinalMAC did not change when mac2 changed")
		}
	})
	t.Run("finalMAC binds clientName", func(t *testing.T) {
		mut := "aesgcn"
		if hex.EncodeToString(handshakeFinalMAC(in.key, in.final, in.clientStatus, in.clientStatusMAC, in.mac1, in.mac2, mut, in.serverName)) == finalMAC {
			t.Fatal("handshakeFinalMAC did not change when the client name changed")
		}
	})
	t.Run("finalMAC binds serverName", func(t *testing.T) {
		mut := "aesgcn"
		if hex.EncodeToString(handshakeFinalMAC(in.key, in.final, in.clientStatus, in.clientStatusMAC, in.mac1, in.mac2, in.clientName, mut)) == finalMAC {
			t.Fatal("handshakeFinalMAC did not change when the server name changed")
		}
	})

	t.Run("ackMAC binds ack", func(t *testing.T) {
		mut := byte(in.ack ^ 0x01)
		if hex.EncodeToString(handshakeAckMAC(in.key, mut, in.finalMAC, in.clientStatusMAC, in.mac1, in.mac2, in.clientName, in.serverName)) == ackMAC {
			t.Fatal("handshakeAckMAC did not change when the ack changed")
		}
	})
	t.Run("ackMAC binds finalMAC", func(t *testing.T) {
		mut := append([]byte(nil), in.finalMAC...)
		mut[0] ^= 0xff
		if hex.EncodeToString(handshakeAckMAC(in.key, in.ack, mut, in.clientStatusMAC, in.mac1, in.mac2, in.clientName, in.serverName)) == ackMAC {
			t.Fatal("handshakeAckMAC did not change when the final MAC changed")
		}
	})
	t.Run("ackMAC binds clientStatusMAC", func(t *testing.T) {
		mut := append([]byte(nil), in.clientStatusMAC...)
		mut[0] ^= 0xff
		if hex.EncodeToString(handshakeAckMAC(in.key, in.ack, in.finalMAC, mut, in.mac1, in.mac2, in.clientName, in.serverName)) == ackMAC {
			t.Fatal("handshakeAckMAC did not change when the client status MAC changed")
		}
	})
	t.Run("ackMAC binds mac1", func(t *testing.T) {
		mut := append([]byte(nil), in.mac1...)
		mut[0] ^= 0xff
		if hex.EncodeToString(handshakeAckMAC(in.key, in.ack, in.finalMAC, in.clientStatusMAC, mut, in.mac2, in.clientName, in.serverName)) == ackMAC {
			t.Fatal("handshakeAckMAC did not change when mac1 changed")
		}
	})
	t.Run("ackMAC binds mac2", func(t *testing.T) {
		mut := append([]byte(nil), in.mac2...)
		mut[0] ^= 0xff
		if hex.EncodeToString(handshakeAckMAC(in.key, in.ack, in.finalMAC, in.clientStatusMAC, in.mac1, mut, in.clientName, in.serverName)) == ackMAC {
			t.Fatal("handshakeAckMAC did not change when mac2 changed")
		}
	})
	t.Run("ackMAC binds clientName", func(t *testing.T) {
		mut := "aesgcn"
		if hex.EncodeToString(handshakeAckMAC(in.key, in.ack, in.finalMAC, in.clientStatusMAC, in.mac1, in.mac2, mut, in.serverName)) == ackMAC {
			t.Fatal("handshakeAckMAC did not change when the client name changed")
		}
	})
	t.Run("ackMAC binds serverName", func(t *testing.T) {
		mut := "aesgcn"
		if hex.EncodeToString(handshakeAckMAC(in.key, in.ack, in.finalMAC, in.clientStatusMAC, in.mac1, in.mac2, in.clientName, mut)) == ackMAC {
			t.Fatal("handshakeAckMAC did not change when the server name changed")
		}
	})
}

// fixedV3ServerNonce is the fixed 32-byte server liveness nonce used by the
// v3 goldens below: distinct from every fixedHandshakeInputs() field so a
// mutant that swaps the client nonce and the server nonce in mac2InputV3
// turns the pin red.
func fixedV3ServerNonce() []byte {
	n := make([]byte, nonceSize)
	for i := range n {
		n[i] = byte(0x80 + i)
	}
	return n
}

// TestHandshakeV3MACGoldens pins the v3 additions to the same fixed-input
// discipline as TestHandshakeMACGoldens: the mac2InputV3 field image
// (mac1 || serverName || serverNonce), the v3 handshake key derivation
// (expand under the burrow:handshake:v3 info label), the HMAC a v3 server
// writes as mac2V3, and the version byte. The status/final/ack constructors
// are deliberately NOT re-pinned here: v3 reuses them unchanged, and they
// bind the server nonce transitively through mac2V3 — the v2 goldens above
// already pin them to the byte.
//
// Mutation demonstrated red: dropping the server nonce from mac2InputV3,
// reordering its fields, bumping the burrow:handshake:v3 label, or reusing
// the v2 handshake key for v3 turns this pin red against HEAD.
func TestHandshakeV3MACGoldens(t *testing.T) {
	in := fixedHandshakeInputs()
	serverNonce := fixedV3ServerNonce()

	if handshakeVersionV3 != 0x03 {
		t.Fatalf("handshakeVersionV3 = 0x%02x, want 0x03", handshakeVersionV3)
	}

	wantImg := "b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd061657367636d808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
	if got := hex.EncodeToString(mac2InputV3(in.mac1, in.serverName, serverNonce)); got != wantImg {
		t.Fatalf("mac2InputV3 hex = %s, want %s", got, wantImg)
	}

	// The key pin uses seed == fixedHandshakeInputs().key (bytes 1..32):
	// key3 is what both real ends derive, and pinning it separately from
	// key2 is what proves a v2 and v3 handshake over one seed disagree.
	key3, err := expand.ExpandWithInfo(in.key, []byte(handshakeInfoV3), macSize)
	if err != nil {
		t.Fatalf("v3 handshake key: %v", err)
	}
	const wantKey3 = "b46760875aa6b323ab0eee8d8b3972fb32034ddf12a63dbe0111587ffa8ac42c"
	if got := hex.EncodeToString(key3); got != wantKey3 {
		t.Fatalf("v3 handshake key hex = %s, want %s", got, wantKey3)
	}
	key2, err := expand.ExpandWithInfo(in.key, []byte(handshakeInfo), macSize)
	if err != nil {
		t.Fatalf("v2 handshake key: %v", err)
	}
	const wantKey2 = "1dbc63e566eebe0a32bf42fc48648036df0986e0cfef7d4091fce22b1feecac4"
	if got := hex.EncodeToString(key2); got != wantKey2 {
		t.Fatalf("v2 handshake key hex = %s, want %s", got, wantKey2)
	}
	if hmac.Equal(key2, key3) {
		t.Fatal("v2 and v3 handshake keys collide: the version labels do not separate")
	}

	const wantMac2V3 = "1469331b6dd48d0b070643d2a72dff2e439532f05bc87e90b39072f14feab685"
	if got := hex.EncodeToString(hmacSHA256(key3, mac2InputV3(in.mac1, in.serverName, serverNonce))); got != wantMac2V3 {
		t.Fatalf("mac2V3 hex = %s, want %s", got, wantMac2V3)
	}
}

// TestHandshakeV3FieldBinding pins that mac2InputV3 binds each of its three
// fields in its own subtest, so a field-drop mutant reddens exactly its
// subtest. The server-nonce cases are the ones that give the v3 liveness
// control its teeth: drop the nonce and the pin below (and the relay test)
// go red while every v2 golden stays green.
func TestHandshakeV3FieldBinding(t *testing.T) {
	in := fixedHandshakeInputs()
	serverNonce := fixedV3ServerNonce()
	base := hex.EncodeToString(mac2InputV3(in.mac1, in.serverName, serverNonce))

	t.Run("mac2InputV3 binds mac1", func(t *testing.T) {
		mut := append([]byte(nil), in.mac1...)
		mut[0] ^= 0xff
		if hex.EncodeToString(mac2InputV3(mut, in.serverName, serverNonce)) == base {
			t.Fatal("mac2InputV3 did not change when mac1 changed")
		}
	})
	t.Run("mac2InputV3 binds name", func(t *testing.T) {
		if hex.EncodeToString(mac2InputV3(in.mac1, "aesgcn", serverNonce)) == base {
			t.Fatal("mac2InputV3 did not change when the name changed")
		}
	})
	t.Run("mac2InputV3 binds serverNonce", func(t *testing.T) {
		mut := append([]byte(nil), serverNonce...)
		mut[0] ^= 0xff
		if hex.EncodeToString(mac2InputV3(in.mac1, in.serverName, mut)) == base {
			t.Fatal("mac2InputV3 did not change when the server nonce changed")
		}
	})
	t.Run("mac2InputV3 orders mac1 before serverNonce", func(t *testing.T) {
		// Same multiset of bytes, different order: the concatenation must be
		// positional, not a set union.
		swapped := hex.EncodeToString(mac2InputV3(serverNonce, in.serverName, in.mac1))
		if swapped == base {
			t.Fatal("mac2InputV3 is insensitive to field order")
		}
	})
	t.Run("isZeroNonce accepts only all-zero", func(t *testing.T) {
		if !isZeroNonce(make([]byte, nonceSize)) {
			t.Fatal("isZeroNonce must accept the all-zero nonce")
		}
		mut := make([]byte, nonceSize)
		mut[nonceSize-1] = 1
		if isZeroNonce(mut) {
			t.Fatal("isZeroNonce must reject a single set byte")
		}
	})
}

// TestHandshakeKeyConsumedByExchange pins that the key-confirmation key is
// consumed by its exchange: withHandshakeKey derives the version's key (v2
// and v3 labels), hands it to the flow, and erases the derived buffer IN
// PLACE when the flow returns — observed through the slice header the flow
// itself received — while a private copy proves the bytes were live, so the
// session seed's HMAC key never outlives the exchange that needed it.
func TestHandshakeKeyConsumedByExchange(t *testing.T) {
	c1, c2 := newPair(t, "otp")
	defer func() {
		_ = c1.CloseTransport()
		_ = c2.CloseTransport()
	}()
	for _, v3 := range []bool{false, true} {
		var alias, live []byte
		err := c1.withHandshakeKey(v3, func(key []byte) error {
			alias = key
			live = append([]byte(nil), key...)
			if allZero(live) {
				t.Errorf("v3=%v: derived confirmation key is zero — the flow ran on an unseeded key", v3)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("withHandshakeKey(v3=%v): %v", v3, err)
		}
		if !allZero(alias) {
			t.Errorf("v3=%v: confirmation key still live through the flow's own header after the exchange", v3)
		}
		if allZero(live) {
			t.Errorf("v3=%v: private copy changed — the erase was not in place on the derived buffer", v3)
		}
	}
}
