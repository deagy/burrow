// load.go is the bounded key-ring read (the cap every ring intake enforces)
// and the offline per-holder bundle export (track AGP6).
//
// The cap constant below REUSES THE VALUE of internal/conf's maxAnchorBytes
// (1 << 20 = 1048576), the cap the trust-anchor audit reads under — it does
// NOT reuse conf's enforcement point: pkg/auth must not import internal/conf
// (that would be an import cycle), so the value is carried here as a literal.
// The equality is pinned from both sides: internal/conf's refusal golden test
// pins maxAnchorBytes == 1048576, and TestMaxKeyRingBytesPinned below pins
// MaxKeyRingBytes == 1048576; together the two pins hold the constants equal.
package auth

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha512"
	"fmt"
	"io"
	"os"
)

// MaxKeyRingBytes is the byte ceiling every key-ring intake in this build
// enforces. It is the value of internal/conf's maxAnchorBytes (1 << 20),
// reused as a constant, not as conf's enforcement point: pkg/auth cannot
// import internal/conf, so the value is pinned here instead (see the package
// comment and TestMaxKeyRingBytesPinned).
const MaxKeyRingBytes = 1 << 20

// ErrKeyRingOversize is the named refusal for a key ring at or over
// MaxKeyRingBytes. It carries the path, the byte count the bounded read saw,
// and the cap, so the daemon's reload path can name all three in its failure
// line. The message is the refusal wording the golden template in
// internal/conf/testdata/goldens/oversize-ring-refusal.txt owes:
// "burrow: key ring <path>: <size> bytes, cap <cap> bytes".
//
// It is a typed error rather than a wrapped sentinel so the message carries
// exactly the named figures and nothing else; callers distinguish it with
// errors.As.
type ErrKeyRingOversize struct {
	Path  string
	Bytes int
	Cap   int
}

func (e *ErrKeyRingOversize) Error() string {
	return fmt.Sprintf("burrow: key ring %s: %d bytes, cap %d bytes", e.Path, e.Bytes, e.Cap)
}

// ReadKeyRingBounded reads the key ring at path under MaxKeyRingBytes. It
// reads cap+1 bytes so an oversize file is DETECTED, not sized: the read stops
// at the cap boundary instead of walking a larger file, so the byte count a
// refusal names is the count the read saw (cap or cap+1), never a truncation
// of the file. A file at or over the cap is refused by name — path, byte
// count, cap — and the refusal lands before any parser sees bytes. Any other
// read error (missing, unreadable, not a regular file) is returned as-is;
// callers wrap it the way auth.LoadKeyRing wraps its own reads.
func ReadKeyRingBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, int64(MaxKeyRingBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(data) >= MaxKeyRingBytes {
		return nil, &ErrKeyRingOversize{Path: path, Bytes: len(data), Cap: MaxKeyRingBytes}
	}
	return data, nil
}

// CheckKeyRingBytes refuses already-read key-ring bytes at or over
// MaxKeyRingBytes with the same named refusal the bounded read gives. It is
// the byte-based half of the cap for callers that already hold bytes: the
// daemon's audited-byte intake (startup and reload read the ring once through
// the trust-anchor audit, then hand those bytes to the loader). It must run
// BEFORE the parser sees the bytes, so an oversize ring is named, never
// parsed, never truncated.
func CheckKeyRingBytes(path string, raw []byte) error {
	if len(raw) >= MaxKeyRingBytes {
		return &ErrKeyRingOversize{Path: path, Bytes: len(raw), Cap: MaxKeyRingBytes}
	}
	return nil
}

// The identity-key split labels (pq-wire-contract §2): one 32-byte master
// seed fans out to the ML-DSA-87 and Ed25519 identity seeds under these
// domain-separation labels via crypto/hkdf and SHA-384. The split lands here
// as production code for the offline export; the known-answer pin for the same
// derivation lives in kat_identity_split_test.go (track AGP4) and is not
// edited.
const (
	identityMLDSASplitLabel   = "burrow:identity:v4:ml-dsa-87"
	identityEd25519SplitLabel = "burrow:identity:v4:ed25519"
)

// ExportClientBundle derives one client's public bundle from its master seed,
// entirely client-side: the master seed and the derived private material never
// leave the caller's host, so a client's seed never reaches a daemon host
// (PQR-03; migration is offline per holder). The bundle is the wire contract's
// public material: ML-DSA-87 pubkey[2592] || Ed25519 pubkey[32] = 2624 bytes,
// the exact bytes a v2 ring entry's public_key carries in hex. The seed
// material and the Ed25519 private key this function allocates are zeroed in
// place before it returns; only the public bundle is ever handed back. (The
// ML-DSA private key object keeps an internal copy of its seed that
// crypto/mldsa does not expose for zeroing; it is unreachable after the
// function returns and is garbage-collected.)
func ExportClientBundle(masterSeed []byte) ([]byte, error) {
	if len(masterSeed) != 32 {
		return nil, fmt.Errorf("auth: client master seed must be 32 bytes, got %d", len(masterSeed))
	}
	mlDsaSeed, err := hkdf.Key(sha512.New384, masterSeed, nil, identityMLDSASplitLabel, 32)
	if err != nil {
		return nil, fmt.Errorf("auth: derive ML-DSA identity seed: %w", err)
	}
	ed25519Seed, err := hkdf.Key(sha512.New384, masterSeed, nil, identityEd25519SplitLabel, 32)
	if err != nil {
		return nil, fmt.Errorf("auth: derive Ed25519 identity seed: %w", err)
	}
	defer zeroize(mlDsaSeed)
	defer zeroize(ed25519Seed)

	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mlDsaSeed)
	if err != nil {
		return nil, fmt.Errorf("auth: derive ML-DSA-87 private key: %w", err)
	}
	mlPub := mlPriv.Public().(*mldsa.PublicKey).Bytes()

	edPriv := ed25519.NewKeyFromSeed(ed25519Seed)
	defer zeroize(edPriv)
	edPub := edPriv.Public().(ed25519.PublicKey)

	bundle := make([]byte, 0, bundleSize)
	bundle = append(bundle, mlPub...)
	bundle = append(bundle, edPub...)
	if len(bundle) != bundleSize {
		return nil, fmt.Errorf("auth: client bundle is %d bytes, want %d", len(bundle), bundleSize)
	}
	return bundle, nil
}

// zeroize clears derived private material in place. The export never returns
// private bytes, so a zeroed copy is the only surviving residue.
func zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
