// Package seedlayer provides optional seed sources for the burrow tunnel.
//
// The layer sits above the tunnel and below the CLI: it produces a 32-byte
// tunnel seed from a QKD key, from an ML-KEM-1024 shared secret, or from a
// hybrid of both, and records where the material came from without ever
// exposing it.
//
// The rules that hold for every source:
//
//   - The seed is exactly 32 bytes. Key material shorter than 32 bytes is
//     rejected; longer material is HKDF-normalized down to 32 bytes.
//   - One key per session. A session rejects a second fetch of a key ID it has
//     already used, and the caller zeroizes the seed once the tunnel seed has
//     been derived.
//   - Fail closed. A source error stops the session; there is no silent
//     fallback to a weaker source.
//   - Never log seed material. Only the method, the key ID, and the public-key
//     fingerprint are safe to print.
//
// The package is stdlib-only: crypto/hkdf, crypto/mlkem, crypto/sha512.
package seedlayer

import (
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Method names the source a seed came from. The values are the operator-facing
// labels used in logs and in evidence records.
type Method string

const (
	// MethodQKD is key material delivered by a QKD key management entity.
	MethodQKD Method = "qkd"
	// MethodPQC is an ML-KEM-1024 shared secret.
	MethodPQC Method = "pqc(ML-KEM-1024)"
	// MethodHybrid is a QKD key and an ML-KEM-1024 shared secret combined
	// with HKDF.
	MethodHybrid Method = "hybrid(ML-KEM-1024)"
)

// SeedLen is the length in bytes of a normalized seed.
const SeedLen = 32

// Hash names selecting the HKDF hash used for seed derivation.
const (
	// HashSHA384 is the default and the CNSA-profile hash (the profile's
	// partial qualification names what runs beside it, not this hash).
	HashSHA384 = "sha384"
	// HashSHA512 selects SHA-512 instead of SHA-384.
	HashSHA512 = "sha512"
)

// seedInfo is the HKDF domain-separation label used by every derivation in
// this package.
const seedInfo = "burrow:seed-layer:v1"

// ErrShortMaterial is returned when key material is shorter than SeedLen.
var ErrShortMaterial = errors.New("seedlayer: key material must be at least 32 bytes")

// Seed is a tunnel seed plus the provenance of the key material it came from.
//
// The seed starts un-consumed. The caller owns it: it derives whatever it
// needs from Bytes and then calls Zeroize, which clears the material and
// marks the seed consumed.
type Seed struct {
	Bytes       []byte
	KeyID       string
	KeySourceID string
	Method      Method
	Fingerprint string // SHA-384 hex of the public key, when applicable
	Consumed    bool
}

// Record is the provenance record written to the evidence file. It carries no
// seed material: only identifiers, flags, and a timestamp.
type Record struct {
	Source            string    `json:"source"`
	Method            string    `json:"method"`
	KeyID             string    `json:"key_id"`
	KeySourceID       string    `json:"key_source_id"`
	SessionID         string    `json:"session_id"`
	ClientID          string    `json:"client_id,omitempty"`
	KeyFingerprint    string    `json:"key_fingerprint"`
	Consumed          bool      `json:"consumed"`
	FallbackUsed      bool      `json:"fallback_used"`
	ComplianceProfile string    `json:"compliance_profile"`
	Timestamp         time.Time `json:"timestamp"`
	// IdentityLifecycle is the identity-lifecycle truth the writer observed
	// when this record was produced: the accepted key's selector, fingerprint
	// and validity window as the daemon's one verdict reporter renders them,
	// the revocation-enforcement mode in force, and the single deciding clock
	// the verdicts were taken at. Absent when the writer had no ring verdict
	// to observe (it carries no seed material, like every other field).
	IdentityLifecycle *IdentityLifecycle `json:"identity_lifecycle,omitempty"`
	// SuiteString names the full cryptographic suite of the operation with
	// the module version it was built from, so a record names the exact
	// stack that produced it. Composed by the writer; the seed layer carries
	// the string without interpreting it.
	SuiteString string `json:"suite_string,omitempty"`
}

// IdentityLifecycle is the identity-lifecycle block of a Record. Every field
// is a value the writer could observe at record time — never a projection or
// a promise about the future.
type IdentityLifecycle struct {
	ClientID    string `json:"client_id"`
	Selector    string `json:"selector"`
	Fingerprint string `json:"fingerprint"`
	NotBefore   string `json:"not_before"`
	NotAfter    string `json:"not_after"`
	Revoked     bool   `json:"revoked"`
	State       string `json:"state"`
	EnforceMode string `json:"enforce_mode"`
	DaemonClock string `json:"daemon_clock"`
	PinAsserted bool   `json:"pin_asserted"`
}

// QKDConfig configures the QKD seed source.
//
// The key ID is passed out of band: no tunnel frame carries it. SAEID names
// the secure application entity the key came from and is recorded as the key
// source ID.
type QKDConfig struct {
	KMEURL string
	SAEID  string
	KeyID  string
	CAFile string
	// InsecureHTTP allows a cleartext http:// KME endpoint named in KMEURL.
	// Without it, an http:// endpoint is refused: the QKD key
	// transport is meant to be mutual TLS, and the flag has to say so on
	// purpose.
	InsecureHTTP bool
	Timeout      time.Duration
}

// PQCConfig configures the ML-KEM-1024 seed source.
//
// The public key and the ciphertext are exchanged out of band, as files; no
// tunnel frame carries them. Fingerprint pins the public key and is the only
// trust anchor for the client role.
type PQCConfig struct {
	Role           string // "server" or "client"
	PublicKeyFile  string
	PrivateKeyFile string
	CiphertextFile string
	Fingerprint    string // SHA-384 hex
	KEM            string // "ML-KEM-1024"
	Timeout        time.Duration
	// Force lets PQCKeygen replace existing key files. Without it the
	// keygen publish is an atomic link-refuse: a target that exists (even one
	// created after a caller's own existence check) is refused instead of
	// silently replaced, so a rerun can never swap a keypair peers pin.
	Force bool
}

// HybridConfig configures the hybrid seed source, which combines a QKD key
// with an ML-KEM-1024 shared secret.
//
// Hash selects the HKDF hash: "sha384" (the default and the CNSA-profile
// hash, partial: HMAC-SHA256 KDF/MAC, Ed25519) or "sha512". Info overrides the HKDF domain-separation label; when it
// is empty the package default is used.
type HybridConfig struct {
	QKD  QKDConfig
	PQC  PQCConfig
	Info string
	Hash string // "sha384" or "sha512"
}

// NormalizeSeed turns key material into a 32-byte seed.
//
// Material shorter than 32 bytes is rejected with ErrShortMaterial. Material
// of any longer length is HKDF-normalized down to 32 bytes with the selected
// hash: SHA-384 by default, SHA-512 when hash is "sha512". Any other hash
// name selects SHA-384.
func NormalizeSeed(material []byte, hash string) ([]byte, error) {
	if len(material) < SeedLen {
		return nil, ErrShortMaterial
	}
	return deriveBytes(hash, material, seedInfo)
}

// deriveSeedBytes turns raw key material into a seed.
//
// Material of exactly SeedLen bytes is used as it stands; longer material is
// HKDF-normalized down to SeedLen bytes. Shorter material is rejected.
func deriveSeedBytes(material []byte, hash string) ([]byte, error) {
	if len(material) < SeedLen {
		return nil, ErrShortMaterial
	}
	if len(material) == SeedLen {
		return append([]byte(nil), material...), nil
	}
	return deriveBytes(hash, material, seedInfo)
}

// deriveBytes runs HKDF over secret with the named hash.
func deriveBytes(hash string, secret []byte, info string) ([]byte, error) {
	var (
		out []byte
		err error
	)
	if hash == HashSHA512 {
		out, err = hkdf.Key(sha512.New, secret, nil, info, SeedLen)
	} else {
		out, err = hkdf.Key(sha512.New384, secret, nil, info, SeedLen)
	}
	if err != nil {
		// out may hold bytes derived from the secret even when the expansion
		// failed; it is this call's own buffer, so it is cleared rather than
		// left for the garbage collector.
		clear(out)
		return nil, fmt.Errorf("seedlayer: hkdf: %w", err)
	}
	return out, nil
}

// Zeroize clears the seed material and marks the seed consumed.
//
// It is safe to call on a nil seed and safe to call more than once.
func Zeroize(s *Seed) {
	if s == nil {
		return
	}
	for i := range s.Bytes {
		s.Bytes[i] = 0
	}
	s.Bytes = nil
	s.Consumed = true
}

// Fingerprint returns the SHA-384 hex fingerprint of a public key. It is the
// value pinned out of band for the PQC source.
func Fingerprint(publicKey []byte) string {
	sum := sha512.Sum384(publicKey)
	return hex.EncodeToString(sum[:])
}

// WriteRecord encodes rec as JSON and writes it to w.
//
// The record carries provenance only: it never carries seed material.
func WriteRecord(w io.Writer, rec Record) error {
	if w == nil {
		return fmt.Errorf("seedlayer: writer must not be nil")
	}
	if err := json.NewEncoder(w).Encode(rec); err != nil {
		return fmt.Errorf("seedlayer: encode record: %w", err)
	}
	return nil
}
