// Test-only identity fixtures for the runner suite. The generators live in
// internal/testutil (the single source of truth); this file is the package-local
// view that keeps the suite's lowercase field reads (alice.seedPath, id.pubHex,
// rotCarol.id = ...) and helper names working against that shared source.

package runner

import (
	"testing"

	"github.com/deagy/burrow/internal/testutil"
)

// testIdentity is the internal/runner view of the shared testutil identity
// fixture. Its fields mirror testutil.Identity so the suites that read an
// identity's fields directly keep compiling unchanged.
type testIdentity struct {
	id       string
	seed     []byte
	seedPath string
	pubHex   string
}

// toTestutilIDs maps the package-local view onto the shared fixture type.
func toTestutilIDs(ids []testIdentity) []testutil.Identity {
	out := make([]testutil.Identity, len(ids))
	for i, x := range ids {
		out[i] = testutil.Identity{ID: x.id, Seed: x.seed, SeedPath: x.seedPath, PubHex: x.pubHex}
	}
	return out
}

// makeTestIdentity generates an Ed25519 identity and writes its private seed to
// a temp file. The public key hex is returned for the key ring.
func makeTestIdentity(t *testing.T, dir, id string) testIdentity {
	t.Helper()
	ti := testutil.MakeIdentity(t, dir, id)
	return testIdentity{id: ti.ID, seed: ti.Seed, seedPath: ti.SeedPath, pubHex: ti.PubHex}
}

// writeClientsFile writes the server key ring in the clients.json format.
func writeClientsFile(t *testing.T, path string, ids ...testIdentity) {
	t.Helper()
	testutil.WriteClientsFile(t, path, toTestutilIDs(ids)...)
}

// identityPub returns the public key of a test identity.
func identityPub(t *testing.T, id testIdentity) []byte {
	t.Helper()
	return testutil.IdentityPub(t, testutil.Identity{ID: id.id, Seed: id.seed, SeedPath: id.seedPath, PubHex: id.pubHex})
}

// identityBundle returns the full identity bundle a live session proves: the
// ML-DSA-87 and Ed25519 halves derived from the identity's master seed — the
// bytes admission verifies against and the bytes the eviction comparison takes.
func identityBundle(t *testing.T, id testIdentity) []byte {
	t.Helper()
	return testutil.IdentityBundle(t, testutil.Identity{ID: id.id, Seed: id.seed, SeedPath: id.seedPath, PubHex: id.pubHex})
}

// sha256HexFile reports the sha256 hex of a file's raw bytes: the value the
// key ring reports as its accepted-bytes hash.
func sha256HexFile(t *testing.T, path string) string {
	t.Helper()
	return testutil.Sha256HexFile(t, path)
}

// writeTunClients writes the server key ring in the clients.json format,
// pinning each client to the given IPv4 address.
func writeTunClients(t *testing.T, path string, ids []testIdentity, ips []string) {
	t.Helper()
	testutil.WriteTunClients(t, path, toTestutilIDs(ids), ips)
}
