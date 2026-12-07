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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Identity is an Ed25519 client identity materialized as a seed file.
type Identity struct {
	ID       string
	Seed     []byte
	SeedPath string
	PubHex   string
}

// MakeIdentity generates an Ed25519 identity and writes its private seed to a
// temp file. The public key hex is returned for the key ring.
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

// WriteClientsFile writes the server key ring in the clients.json format.
func WriteClientsFile(t *testing.T, path string, ids ...Identity) {
	t.Helper()
	type entry struct {
		ID        string `json:"id"`
		PublicKey string `json:"public_key"`
	}
	file := struct {
		Clients []entry `json:"clients"`
	}{Clients: make([]entry, 0, len(ids))}
	for _, id := range ids {
		file.Clients = append(file.Clients, entry{ID: id.ID, PublicKey: id.PubHex})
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
		PublicKey string `json:"public_key"`
		TunIP     string `json:"tun_ip,omitempty"`
	}
	file := struct {
		Clients []entry `json:"clients"`
	}{}
	for i, id := range ids {
		e := entry{ID: id.ID, PublicKey: id.PubHex}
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

// IdentityPub returns the public key bytes of an identity.
func IdentityPub(t *testing.T, id Identity) []byte {
	t.Helper()
	key, err := hex.DecodeString(id.PubHex)
	if err != nil {
		t.Fatalf("decode %s public key: %v", id.ID, err)
	}
	return key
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
