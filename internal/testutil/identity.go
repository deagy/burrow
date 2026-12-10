// Package testutil's identity fixtures are the shared Ed25519 client identity
// and clients.json key-ring helpers that cmd/burrow and internal/runner both
// need. They lived as byte-for-byte duplicates in cmd/burrow/main_test.go and
// internal/runner/identity_helpers_test.go; this file is the single source of
// truth. Like settle.go it is production-compiled but test-consumed: only
// *_test.go files import these.
//
// The fields are exported so the consuming packages, which read id.pubHex /
// id.seedPath / id.id / id.seed directly, can do so through a thin per-package
// view type (each keeps an unexported testIdentity whose fields mirror these)
// rather than the fixtures being copied again.
package testutil

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/deagy/burrow/pkg/auth"
)

// ringMLDSAPub is the process-wide fixed ML-DSA-87 public half for GRAMMAR-ONLY
// key-ring fixtures: every synthetic bundle shares it, so key generation runs
// once per test binary. BundleHex stitches it to a raw public key purely so
// reload/refusal fixtures can carry a well-formed-looking public_key without
// paying a real ML-DSA key generation; it does not verify cryptographically,
// so fixtures that authenticate live sessions must write IdentityBundle
// instead (the real derived bundle from the identity's master seed).
var ringMLDSAPub = sync.OnceValue(func() []byte {
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{0x5A}, 32))
	if err != nil {
		panic(err)
	}
	return priv.Public().(*mldsa.PublicKey).Bytes()
})

// Identity is an Ed25519 client identity materialized as a seed file.
type Identity struct {
	ID       string
	Seed     []byte
	SeedPath string
	PubHex   string
}

// MakeIdentity generates an Ed25519 identity and writes its private seed to a
// temp file. PubHex carries the raw Ed25519 element for grammar-only fixtures;
// key rings that admit live sessions use IdentityBundle (derived material).
func MakeIdentity(t *testing.T, dir, id string) Identity {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("generate identity seed: %v", err)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	seedPath := filepath.Join(dir, id+".key")
	if err := os.WriteFile(seedPath, seed, 0o600); err != nil {
		t.Fatalf("write identity seed: %v", err)
	}
	return Identity{
		ID:       id,
		Seed:     seed,
		SeedPath: seedPath,
		PubHex:   hex.EncodeToString(publicKey),
	}
}

// WriteClientsFile writes the server key ring in the clients.json format:
// v2 entries (contract §2) naming the suite and the identity bundle.
func WriteClientsFile(t *testing.T, path string, ids ...Identity) {
	t.Helper()
	type entry struct {
		ID        string `json:"id"`
		Alg       string `json:"alg"`
		PublicKey string `json:"public_key"`
	}
	file := struct {
		Clients []entry `json:"clients"`
	}{Clients: make([]entry, 0, len(ids))}
	for _, id := range ids {
		file.Clients = append(file.Clients, entry{ID: id.ID, Alg: auth.RingV2Algorithm, PublicKey: hex.EncodeToString(IdentityBundle(t, id))})
	}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("encode clients file: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write clients file: %v", err)
	}
}

// WriteTunClients writes the server key ring in the clients.json format,
// pinning each client to the given IPv4 address.
func WriteTunClients(t *testing.T, path string, ids []Identity, ips []string) {
	t.Helper()
	type entry struct {
		ID        string `json:"id"`
		Alg       string `json:"alg"`
		PublicKey string `json:"public_key"`
		TunIP     string `json:"tun_ip,omitempty"`
	}
	file := struct {
		Clients []entry `json:"clients"`
	}{}
	for i, id := range ids {
		e := entry{ID: id.ID, Alg: auth.RingV2Algorithm, PublicKey: hex.EncodeToString(IdentityBundle(t, id))}
		if i < len(ips) {
			e.TunIP = ips[i]
		}
		file.Clients = append(file.Clients, e)
	}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// IdentityBundle returns the real v4 public bundle of an identity: the
// ML-DSA-87 and Ed25519 halves derived from the identity's master seed, exactly
// as the client presents them and as a v2-schema ring entry's public_key must
// carry them. Key rings that admit live sessions must be written with this.
func IdentityBundle(t *testing.T, id Identity) []byte {
	t.Helper()
	bundle, err := auth.ExportClientBundle(id.Seed)
	if err != nil {
		t.Fatalf("derive %s identity bundle: %v", id.ID, err)
	}
	return bundle
}

// IdentityPub returns the Ed25519 component the identity presents on the wire:
// the derived element in the last 32 bytes of its bundle, the exact bytes
// KeyRing.Lookup returns for the ring entry written from IdentityBundle.
func IdentityPub(t *testing.T, id Identity) []byte {
	t.Helper()
	bundle := IdentityBundle(t, id)
	return bundle[len(bundle)-ed25519.PublicKeySize:]
}

// BundleHex returns a grammar-only synthetic bundle in hex: the shared ML-DSA-87
// public half followed by the identity's raw public key. It satisfies the ring
// entry format for reload and refusal fixtures that never authenticate a live
// session; cryptographic admission requires IdentityBundle.
func BundleHex(t *testing.T, id Identity) string {
	t.Helper()
	raw, err := hex.DecodeString(id.PubHex)
	if err != nil {
		t.Fatalf("decode %s public key: %v", id.ID, err)
	}
	bundle := append(append([]byte(nil), ringMLDSAPub()...), raw...)
	return hex.EncodeToString(bundle)
}

// Sha256HexFile reports the sha256 hex of a file's raw bytes: the value the
// key ring reports as its accepted-bytes hash.
func Sha256HexFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
