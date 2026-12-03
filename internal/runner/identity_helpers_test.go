// Test-only helpers duplicated from the cmd/burrow package for the moved unit tests.

package runner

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

// testIdentity is an Ed25519 client identity materialized as a seed file.
type testIdentity struct {
	id       string
	seed     []byte
	seedPath string
	pubHex   string
}

// makeTestIdentity generates an Ed25519 identity and writes its private seed to
// a temp file. The public key hex is returned for the key ring.
func makeTestIdentity(t *testing.T, dir, id string) testIdentity {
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
	return testIdentity{
		id:       id,
		seed:     seed,
		seedPath: seedPath,
		pubHex:   hex.EncodeToString(publicKey),
	}
}

// writeClientsFile writes the server key ring in the clients.json format.
func writeClientsFile(t *testing.T, path string, ids ...testIdentity) {
	t.Helper()
	type entry struct {
		ID        string `json:"id"`
		PublicKey string `json:"public_key"`
	}
	file := struct {
		Clients []entry `json:"clients"`
	}{Clients: make([]entry, 0, len(ids))}
	for _, id := range ids {
		file.Clients = append(file.Clients, entry{ID: id.id, PublicKey: id.pubHex})
	}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("encode clients file: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write clients file: %v", err)
	}
}

// identityPub returns the public key of a test identity.
func identityPub(t *testing.T, id testIdentity) []byte {
	t.Helper()
	key, err := hex.DecodeString(id.pubHex)
	if err != nil {
		t.Fatalf("decode %s public key: %v", id.id, err)
	}
	return key
}

// sha256HexFile reports the sha256 hex of a file's raw bytes: the value the
// key ring reports as its accepted-bytes hash.
func sha256HexFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// writeTunClients writes the server key ring in the clients.json format,
// pinning each client to the given IPv4 address.
func writeTunClients(t *testing.T, path string, ids []testIdentity, ips []string) {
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
		e := entry{ID: id.id, PublicKey: id.pubHex}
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
