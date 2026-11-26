package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deagy/burrow/pkg/auth"
)

// pubkey_test.go is the independent derivation behind the small-order fix to
// auth.ValidatePublicKey: the small-order blocklist is verified against the
// curve itself using math/big only (affine group law over the Edwards curve),
// not against remembered constants. It also pins the end-to-end consequence:
// a key-ring entry holding a non-canonical identity encoding (01…80) is
// refused at ring parse, where the pre-fix exact-match list let it through.

var (
	// xfixP is the field prime 2^255 - 19.
	xfixP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// xfixL is the base-point order l = 2^252 + 27742317777372353535851937790883648493.
	xfixL, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	// xfixD is the curve parameter d = -121665/121666 mod p.
	xfixD = func() *big.Int {
		num := new(big.Int).Neg(big.NewInt(121665))
		den := new(big.Int).ModInverse(big.NewInt(121666), xfixP)
		return new(big.Int).Mod(new(big.Int).Mul(num, den), xfixP)
	}()
)

// xfixPt is an affine point of -x^2 + y^2 = 1 + d x^2 y^2. The identity is
// (0, 1); negation is (x, y) -> (-x, y).
type xfixPt struct{ x, y *big.Int }

func xfixIdentity() xfixPt { return xfixPt{big.NewInt(0), big.NewInt(1)} }

func xfixIsIdentity(P xfixPt) bool {
	return P.x.Sign() == 0 && P.y.Cmp(big.NewInt(1)) == 0
}

func xfixMod(v *big.Int) *big.Int { return new(big.Int).Mod(v, xfixP) }

// xfixAdd is the complete twisted-Edwards addition law for a = -1: the
// denominators never vanish on this curve, so affine + affine stays affine.
func xfixAdd(P, Q xfixPt) xfixPt {
	x1, y1, x2, y2 := P.x, P.y, Q.x, Q.y
	u := xfixMod(new(big.Int).Add(new(big.Int).Mul(x1, y2), new(big.Int).Mul(y1, x2)))
	v := xfixMod(new(big.Int).Add(new(big.Int).Mul(y1, y2), new(big.Int).Mul(x1, x2)))
	dxxyy := xfixMod(new(big.Int).Mul(new(big.Int).Mul(new(big.Int).Mul(xfixD, x1), x2),
		new(big.Int).Mul(y1, y2)))
	d1 := xfixMod(new(big.Int).Add(big.NewInt(1), dxxyy))
	d2 := xfixMod(new(big.Int).Sub(big.NewInt(1), dxxyy))
	x3 := xfixMod(new(big.Int).Mul(u, new(big.Int).ModInverse(d1, xfixP)))
	y3 := xfixMod(new(big.Int).Mul(v, new(big.Int).ModInverse(d2, xfixP)))
	return xfixPt{x3, y3}
}

func xfixMul(P xfixPt, k *big.Int) xfixPt {
	R := xfixIdentity()
	Q := P
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			R = xfixAdd(R, Q)
		}
		Q = xfixAdd(Q, Q)
	}
	return R
}

// xfixSqrt returns a square root of a mod p (p = 5 mod 8), or nil.
func xfixSqrt(a *big.Int) *big.Int {
	if a.Sign() == 0 {
		return big.NewInt(0)
	}
	e := new(big.Int).Add(xfixP, big.NewInt(3))
	x := new(big.Int).Exp(a, e.Rsh(e, 3), xfixP)
	if new(big.Int).Exp(x, big.NewInt(2), xfixP).Cmp(a) != 0 {
		i := new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(xfixP, big.NewInt(1)), 2), xfixP)
		x = xfixMod(new(big.Int).Mul(x, i))
		if new(big.Int).Exp(x, big.NewInt(2), xfixP).Cmp(a) != 0 {
			return nil
		}
	}
	return x
}

// xfixDecode reduces a public-key encoding the way Go's verifier does: the
// little-endian y with the sign bit of byte 31 masked off is reduced mod p,
// and x is recovered from x^2 = (y^2 - 1) / (d y^2 + 1). The sign choice is
// irrelevant to point order (it selects x vs -x), so it is ignored here.
func xfixDecode(b []byte) (xfixPt, bool) {
	y := xfixMod(xfixMaskedY(b))
	y2 := new(big.Int).Exp(y, big.NewInt(2), xfixP)
	num := xfixMod(new(big.Int).Sub(y2, big.NewInt(1)))
	den := xfixMod(new(big.Int).Add(new(big.Int).Mul(xfixD, y2), big.NewInt(1)))
	x2 := xfixMod(new(big.Int).Mul(num, new(big.Int).ModInverse(den, xfixP)))
	x := xfixSqrt(x2)
	if x == nil {
		return xfixPt{}, false
	}
	if b[31]&0x80 == 0 {
		x = xfixMod(new(big.Int).Neg(x))
	}
	return xfixPt{x, y}, true
}

// xfixMaskedY returns the little-endian integer of b with the sign bit of
// byte 31 masked off — the value ValidatePublicKey compares.
func xfixMaskedY(b []byte) *big.Int {
	y := new(big.Int)
	for i := 31; i >= 0; i-- {
		bi := b[i]
		if i == 31 {
			bi &= 0x7f
		}
		y.Lsh(y, 8)
		y.Or(y, big.NewInt(int64(bi)))
	}
	return y
}

// xfixEncode encodes y (a canonical field element) with the given sign bit.
func xfixEncode(y *big.Int, sign bool) []byte {
	out := make([]byte, 32)
	raw := y.Bytes() // big-endian
	for i := 0; i < len(raw) && i < 32; i++ {
		out[i] = raw[len(raw)-1-i]
	}
	if sign {
		out[31] |= 0x80
	}
	return out
}

// xfixSmallOrder returns the order of P if it divides 8, else 0.
func xfixSmallOrder(P xfixPt) int {
	Q := P
	for order := 1; order <= 8; order++ {
		if xfixIsIdentity(Q) {
			return order
		}
		Q = xfixAdd(Q, P)
	}
	return 0
}

// xfixTestKeyHex returns a deterministic pseudo-random 32-byte encoding for
// iteration i, with the sign bit cleared.
func xfixTestKeyHex(i int) []byte {
	b := make([]byte, 32)
	acc := uint64(i) + 0x9E3779B97F4A7C15
	for j := range b {
		acc ^= acc << 13
		acc ^= acc >> 7
		acc ^= acc << 17
		acc += 0xA0761D6478BD642F
		b[j] = byte(acc >> ((j % 8) * 7))
	}
	b[31] &= 0x7f
	return b
}

// TestSmallOrderBlocklistDerivation derives the affine 8-torsion of the
// Ed25519 curve from the curve equation alone (multiples [l]Q of pseudo-
// random points land uniformly in the cofactor subgroup) and checks the
// production blocklist against it in both directions: nothing small-order
// slips through ValidatePublicKey, nothing it rejects is a full-order point,
// and the derived masked-y set is exactly the seven encodings auth/pubkey.go
// blocks.
func TestSmallOrderBlocklistDerivation(t *testing.T) {
	// Enumerate the non-identity 8-torsion. [l]Q has order dividing 8 for
	// every curve point Q, and is uniform over the 8-torsion for uniform Q,
	// so a few dozen decodable seeds collect all elements.
	seen := map[string]xfixPt{} // keyed by x|y
	maxY := new(big.Int).Lsh(big.NewInt(1), 255)
	for i := 0; len(seen) < 7 && i < 4096; i++ {
		Q, ok := xfixDecode(xfixTestKeyHex(i))
		if !ok {
			continue
		}
		T := xfixMul(Q, xfixL)
		if xfixIsIdentity(T) {
			continue
		}
		if ord := xfixSmallOrder(T); ord == 0 {
			t.Fatalf("[l]Q of seed %d has order > 8 (group-law bug in the test helper)", i)
		}
		seen[T.x.String()+"|"+T.y.String()] = T
	}
	if len(seen) != 7 {
		t.Fatalf("enumerated %d non-identity small-order points, want 7 (the affine 8-torsion)", len(seen))
	}

	// Derived masked-y blocklist: each torsion point's y, plus y + p when
	// that fits in the 255-bit masked range (the unreduced aliases Go's
	// verifier accepts, e.g. p and p+1). The identity itself never appears
	// as a non-identity hit above (it is y = 1), so it is added explicitly.
	derived := map[string]*big.Int{}
	addDerived := func(y *big.Int) {
		derived[y.String()] = new(big.Int).Set(y)
		alias := new(big.Int).Add(y, xfixP)
		if alias.Cmp(maxY) < 0 {
			derived[alias.String()] = alias
		}
	}
	for _, P := range seen {
		addDerived(P.y)
	}
	addDerived(big.NewInt(1))

	// The expected seven encodings, spelled out as masked hex so a change
	// to auth/pubkey.go has to be justified against this list too.
	want := map[string]string{
		"0000000000000000000000000000000000000000000000000000000000000000": "y=0 order 4",
		"0100000000000000000000000000000000000000000000000000000000000000": "identity",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05": "order 8",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a": "order 8",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": "y=p-1 order 2",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": "y=p order 4",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": "y=p+1 identity",
	}
	got := make(map[string]string, len(derived))
	for _, y := range derived {
		got[hex.EncodeToString(xfixEncode(y, false))] = ""
	}
	if len(got) != len(want) {
		t.Fatalf("derived %d masked small-order encodings, want %d: %v", len(got), len(want), keysOf(got))
	}
	for h, what := range want {
		if _, ok := got[h]; !ok {
			t.Errorf("derived set is missing %s (%s)", h, what)
		}
	}

	// Direction 1: every blocked masked encoding decodes to a small-order
	// point, with the sign bit on and off, and ValidatePublicKey rejects it.
	for h := range want {
		raw, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		for _, sign := range []bool{false, true} {
			enc := xfixEncode(xfixMaskedY(raw), sign)
			P, ok := xfixDecode(enc)
			if !ok {
				t.Fatalf("%s sign=%v does not decode to a curve point", h, sign)
			}
			if ord := xfixSmallOrder(P); ord == 0 {
				t.Errorf("%s sign=%v decodes to a point of order > 8 (blocked a real key)", h, sign)
			}
			if err := auth.ValidatePublicKey(ed25519.PublicKey(enc)); err == nil {
				t.Errorf("ValidatePublicKey accepted %s sign=%v (order <= 8)", h, sign)
			}
		}
	}

	// Direction 2 (completeness): every encoding of every enumerated
	// small-order point is rejected.
	for _, P := range seen {
		for _, sign := range []bool{false, true} {
			if err := auth.ValidatePublicKey(xfixEncode(P.y, sign)); err == nil {
				t.Errorf("ValidatePublicKey accepted an encoding of the small-order point y=%d sign=%v", P.y, sign)
			}
		}
	}

	// Direction 3: real keys and unreduced full-order encodings pass, and
	// have order > 8 under the group law.
	for i := 0; i < 32; i++ {
		seed := []byte{byte(i)}
		seed = append(seed, make([]byte, ed25519.SeedSize-1)...)
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if err := auth.ValidatePublicKey(pub); err != nil {
			t.Fatalf("ValidatePublicKey rejected a real key (seed byte %d): %v", i, err)
		}
		P, ok := xfixDecode(pub)
		if !ok {
			t.Fatalf("real key %x does not decode", pub)
		}
		if xfixSmallOrder(P) != 0 {
			t.Errorf("real key (seed byte %d) has order <= 8", i)
		}
	}

	// Unreduced encodings of FULL-order points (y = p + k, k in 2..18, the
	// only unreduced values the masked 255-bit range can hold) are valid
	// keys and stay accepted: the fix blocks small-order points, not
	// non-canonical form. At least one such y must be a curve coordinate.
	found := 0
	for k := 2; k <= 18; k++ {
		y := new(big.Int).Add(xfixP, big.NewInt(int64(k)))
		// xfixDecode reduces, so decode the canonical residue directly.
		if _, ok := xfixDecode(xfixEncode(new(big.Int).Mod(y, xfixP), false)); !ok {
			continue
		}
		found++
		for _, sign := range []bool{false, true} {
			if err := auth.ValidatePublicKey(xfixEncode(y, sign)); err != nil {
				t.Errorf("ValidatePublicKey rejected the unreduced full-order encoding y=p+%d sign=%v: %v", k, sign, err)
			}
		}
	}
	if found == 0 {
		t.Fatal("no unreduced full-order test vector exists (helper bug?)")
	}

	// The two constants the original brief quoted for "the order-8 y values" are
	// wrong — they are valid FULL-order y values (the real ones are the two
	// derived above, which match libsodium's ge_frombytes reject list). Pin
	// that the fix does not block them.
	for _, s := range []string{
		"10452884421344533972914102040628052854673248546397281212899476936732016733727",
		"27073865442901195449622327604994819222878089469391154445544125667990629849288",
	} {
		y, _ := new(big.Int).SetString(s, 10)
		P, ok := xfixDecode(xfixEncode(y, false))
		if ok && xfixSmallOrder(P) != 0 {
			t.Errorf("brief constant %s unexpectedly IS small-order", s)
		}
		if err := auth.ValidatePublicKey(xfixEncode(y, false)); err != nil {
			t.Errorf("ValidatePublicKey rejected the brief constant %s (it is not small-order): %v", s, err)
		}
	}
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestKeyRingRefusesNonCanonicalSmallOrder is the end-to-end consequence of
// the fix: a clients.json entry carrying the identity point in a form the
// old exact-match list missed (01…80, or unreduced p+1) — and an order-8
// point — is refused at ring parse, naming the client. Before the fix these
// parsed cleanly and the holder could complete an authenticated handshake
// with no secret at all.
func TestKeyRingRefusesNonCanonicalSmallOrder(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		hexKey  string
		wantErr string
	}{
		{"identity sign bit", "0100000000000000000000000000000000000000000000000000000000000080", "identity element"},
		{"identity unreduced", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "identity element"},
		{"zero unreduced", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "order 4"},
		{"order 2", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "order 2"},
		{"order 8", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "order 8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, "clients-"+tc.name+".json")
			body := `{"clients":[{"id":"alice","public_key":"` + tc.hexKey + `","tun_ip":"10.77.0.2"}]}`
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := auth.LoadKeyRing(path)
			if err == nil {
				t.Fatalf("LoadKeyRing accepted %s (%s): the forgery steals alice's tun_ip", tc.hexKey, tc.name)
			}
			if !strings.Contains(err.Error(), "alice") {
				t.Errorf("error does not name the client: %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
	// A healthy ring still parses.
	path := filepath.Join(dir, "clients-ok.json")
	body := `{"clients":[{"id":"alice","public_key":"` + hex.EncodeToString(
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x77}, ed25519.SeedSize)).Public().(ed25519.PublicKey)) + `","tun_ip":"10.77.0.2"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.LoadKeyRing(path); err != nil {
		t.Fatalf("LoadKeyRing rejected a healthy ring: %v", err)
	}
}

// Covers the command-layer small-order intakes: a pinned server public key
// file holding any encoding of a small-order point (identity element, the
// all-zero/order-4 point, the order-2 and order-8 points, canonical or
// non-canonical) is refused at load, because ed25519.Verify accepts forged
// signatures under those keys (see auth.ValidatePublicKey).

func TestLoadServerPublicKeyRejectsDegenerate(t *testing.T) {
	dir := t.TempDir()
	write := func(name, hexKey string) string {
		t.Helper()
		raw, err := hex.DecodeString(hexKey)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cases := []struct {
		name    string
		hexKey  string
		wantErr string
	}{
		{"identity element",
			"0100000000000000000000000000000000000000000000000000000000000000",
			"identity element"},
		{"identity sign bit",
			"0100000000000000000000000000000000000000000000000000000000000080",
			"identity element"},
		{"identity unreduced p+1",
			"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"identity element"},
		{"identity unreduced p+1 sign",
			"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"identity element"},
		{"all zero",
			"0000000000000000000000000000000000000000000000000000000000000000",
			"all-zero"},
		{"all zero sign bit",
			"0000000000000000000000000000000000000000000000000000000000000080",
			"all-zero"},
		{"all zero unreduced p",
			"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"order 4"},
		{"all zero unreduced p sign",
			"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"order 4"},
		{"order 2 unreduced p-1",
			"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"order 2"},
		{"order 2 unreduced p-1 sign",
			"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"order 2"},
		{"order 8 (canonical small-order point)",
			"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
			"order 8"},
		{"order 8 second y",
			"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
			"order 8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadServerPublicKey(write(tc.name, tc.hexKey))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("loadServerPublicKey error = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
	// A real key still loads unchanged.
	_, pub, err := loadServerKeySeed(write("server.seed",
		"1111111111111111111111111111111111111111111111111111111111111111"))
	if err != nil {
		t.Fatalf("loadServerKeySeed: %v", err)
	}
	pinned, err := loadServerPublicKey(write("server.pub", hex.EncodeToString(pub)))
	if err != nil {
		t.Fatalf("loadServerPublicKey: %v", err)
	}
	if !bytes.Equal(pinned, pub) {
		t.Fatalf("pinned key = %x, want %x", pinned, pub)
	}
}
