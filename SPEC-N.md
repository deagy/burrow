---
created: 2026-11-16
updated: 2026-11-16
status: done — implementation complete and gate-verified
project: burrow
phase: N
parent: SPEC.md
location: 04-projects/burrow
depends: SPEC-M.md, SPEC-K.md, SPEC-L.md
verification: "gofmt -l . && go vet ./... && go test -race -count=1 ./... && make fuzz"
---

# burrow — Phase N: authenticated session establishment

## North star

Make every v2 daemon session prove a client identity and use a fresh per-session seed. Phase M gave Burrow a multi-client daemon but still shares one seed across all sessions and authenticates only knowledge of that seed. Phase N adds an additive v2 session-establishment protocol:

- the client proves its identity with an Ed25519 challenge-response signature;
- both sides derive a fresh 32-byte seed from an ephemeral ML-KEM-1024 exchange, so two sessions never share a seed;
- the daemon registry records the client ID and auth method;
- v2 requires `aesgcm`, rejecting `otp`/`plain` downgrade unless `--experimental`;
- legacy v1 one-shot `serve` and `dial` behavior is unchanged.

This phase authenticates the **client**, not the server. Server identity, packet forwarding, and rekey remain later milestones.

## Scope and settled decisions

| Decision | Value |
|---|---|
| Protocol mode | `--handshake v1` (default) or `--handshake v2`; the modes are explicit and incompatible |
| v2 availability | `serve --handshake v2` requires `--daemon`; `dial --handshake v2` works on a raw dial |
| Client identity | Ed25519 challenge-response; client ID is 1–64 bytes; pinned public keys come from a server key ring |
| Session key | Ephemeral ML-KEM-1024 keypair per session; server sends its public key, client encapsulates, server decapsulates; both derive the seed with HKDF-SHA-384 |
| Seed derivation | HKDF-SHA-384, info `burrow:session:v2`, output 32 bytes |
| Server key material | No static ML-KEM key file; the server generates and discards an ephemeral keypair per session |
| Client key material | `--identity-file` holds a 32-byte Ed25519 private seed; `--client-id` names the client |
| Server key ring | `--client-key-file` JSON: `{"clients":[{"id":"alice","public_key":"<hex>"}]}` |
| Registry | `daemon.Session` gains `ClientID` and `AuthMethod`; v1 sessions have empty fields |
| Auth ordering | Authenticate before adding the session to the registry, so unauthorized clients do not consume a `--max-clients` slot |
| Policy | v2 defaults to `aesgcm`; `otp`/`plain` require `--experimental` |
| Legacy seed flags | v2 rejects `--seed`, `--seed-file`, and `SEED_ENV`; the session seed is derived from ML-KEM |
| Timeout | `--auth-timeout` (default 10 s) bounds the identity/KEM exchange |
| Provenance | Per-session evidence record carries client ID, method, fingerprint, and session ID; never the seed |
| Legacy behavior | `serve` without `--daemon`, `dial` v1, port pools, and seed-source/keygen commands unchanged |

## Non-goals for Phase N

- No server identity authentication; the client verifies the server only by the ephemeral KEM public key bound into its signature.
- No per-session QKD source; QKD remains an out-of-band seed source. QKD/PQC layering is a later quantum differentiator.
- No ML-DSA-87; Ed25519 is a stdlib identity signature and is not a CNSA signature.
- No IP or packet forwarding, TUN, NAT, or routing (packet forwarding and TUN arrived in Phase O, see [SPEC-O.md](./SPEC-O.md)).
- No heartbeat, reconnect, rekey ratchet, or anti-replay frame counter.
  *(Superseded 2026-11-17: `SPEC-P.md` ships rekey and keepalive for v2 sessions; reconnect stays out of scope.)*
- No revocation, enrollment database, or dynamic key-ring reload; the key ring is read at startup.
- No UDP transport, config file beyond the key ring, metrics, or packaging.
- No one-shot `serve --handshake v2`; v2 serving is daemon-only.

## Protocol: v2 session establishment

Every field is fixed-width; all reads use exact-length reads. The exchange runs before the existing tunnel handshake.

```
Client -> Server:
  version        1 byte   0x02
  idLen          1 byte   1..64
  clientID       idLen bytes

Server -> Client:
  kemPublicKey   1568 bytes   ephemeral ML-KEM-1024 encapsulation key
  challenge      32 bytes     random per session

Client -> Server:
  kemCiphertext  1568 bytes   ML-KEM-1024 ciphertext
  signature      64 bytes     Ed25519 signature over the transcript
```

Signature message:

```
"burrow:auth:v2" || challenge || clientID || kemPublicKey || kemCiphertext
```

Phase O amended this hello: it added a 1-byte `mode` field after `clientID` (`0x00` stdio, `0x01` packet) and bound that byte into the signature transcript; see [SPEC-O.md](./SPEC-O.md). The layout above is the Phase N original.

Server sequence:

1. Read `version`, `idLen`, and `clientID`. Reject a version other than `0x02` and an ID length outside `1..64` with `ErrProtocol`.
2. Generate an ephemeral ML-KEM-1024 keypair. Send `kemPublicKey` and a 32-byte random `challenge`.
3. Read `kemCiphertext` and `signature`.
4. Look up the client public key in the key ring. If the ID is unknown, return `ErrIdentity` after consuming the fields so the stream stays aligned.
5. Verify the signature. If it fails, return `ErrIdentity`.
6. Decapsulate the ciphertext with the ephemeral private key. On failure, return `ErrKey`.
7. Derive the 32-byte seed with HKDF-SHA-384.

Client sequence:

1. Send `version`, `idLen`, and `clientID`.
2. Read `kemPublicKey` and `challenge`.
3. Encapsulate to `kemPublicKey`, producing `kemCiphertext` and a shared secret.
4. Sign the transcript with the client's Ed25519 private key.
5. Send `kemCiphertext` and `signature`.
6. Derive the same 32-byte seed with HKDF-SHA-384.

After this exchange, both sides build a `tunnel.Conn` from the derived seed and run the existing Phase I handshake. The tunnel handshake confirms the seed and policy name; it does not authenticate identity.

## Library API: `auth`

New package `auth`, stdlib-only (`crypto/ed25519`, `crypto/hkdf`, `crypto/mlkem`, `crypto/rand`, `crypto/sha512`, `encoding/hex`, `encoding/json`).

```go
type Session struct {
    ClientID             string
    Seed                 []byte // 32 bytes, zeroized by the caller
    Method               string // "mlkem-1024"
    ServerKeyFingerprint string // SHA-384 hex of the ephemeral server public key
}

type ClientConfig struct {
    ClientID       string
    PrivateKeySeed []byte // 32 bytes
    Timeout        time.Duration
}

type ServerConfig struct {
    KeyRing *KeyRing
    Timeout time.Duration
}

type KeyRing struct {
    // contains filtered or unexported fields
}

type Entry struct {
    ID        string
    PublicKey ed25519.PublicKey // 32 bytes
}

func NewKeyRing(entries []Entry) (*KeyRing, error)
func LoadKeyRing(path string) (*KeyRing, error)
func (k *KeyRing) Lookup(id string) (ed25519.PublicKey, bool)
func (k *KeyRing) IDs() []string

func ClientEstablish(ctx context.Context, rw io.ReadWriter, cfg ClientConfig) (*Session, error)
func ServerEstablish(ctx context.Context, rw io.ReadWriter, cfg ServerConfig) (*Session, error)

func Zeroize(s *Session)
```

Rules:

- `ClientEstablish` validates `ClientID` length, the 32-byte private seed, and the ephemeral public-key length before writing.
- `ServerEstablish` validates the key ring is non-nil, the client ID is known, and the signature verifies.
- Both functions fail closed: protocol, identity, KEM, and I/O errors return an error and no usable seed.
- If `rw` is a `net.Conn` and `Timeout > 0`, each function sets a deadline for the exchange and clears it afterward.
- Both functions read and write fixed-width fields directly on `rw` without buffering, so no bytes are left behind when the tunnel `Conn` wraps the same stream afterward.
- `Zeroize` clears `Seed` bytes and sets `Seed = nil`; the caller calls it after the derived seed has been copied into the tunnel cipher.
- The package never logs seed material.

## Library API: `tunnel` raw helpers

Add raw-connection helpers beside the existing seeded helpers.

```go
func ServeRawContext(ctx context.Context, network, addr string, handler func(net.Conn) error) error
func ServeRawPoolContext(ctx context.Context, network string, addresses []string, handler func(net.Conn) error) error
func DialRawContext(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error)
func DialRawPoolContext(ctx context.Context, network string, addresses []string, timeout time.Duration) (net.Conn, error)
```

Semantics:

- `ServeRawContext` binds the listener, accepts in a loop until `ctx` is cancelled, runs `handler` in a goroutine per connection, logs handler errors, and keeps serving. The handler owns the raw connection; the loop closes it when the handler returns.
- `ServeRawPoolContext` keeps every pool listener open and accepts from any member; the pool is capped at 16 members.
- `DialRawContext` uses a `net.Dialer` bound by `timeout` and returns the raw connection.
- `DialRawPoolContext` selects a pool member with `crypto/rand` and tries each member at most once with bounded fallback, like `DialPoolContext`; the pool is capped at 64 members.
- Cancellation closes listeners and returns `nil`, matching `ServeContext`.

Add `Conn.Overhead()` so the CLI can validate `--mtu` after the session cipher is built:

```go
func (c *Conn) Overhead() int
```

## Library API: `daemon`

Extend `Session`; the registry API is unchanged.

```go
type Session struct {
    ID          string
    RemoteAddr  string
    Policy      string
    ClientID    string // empty for v1
    AuthMethod  string // empty for v1, "mlkem-1024" for v2
    StartedAt   time.Time
    LastActive  time.Time
    State       State
}
```

`Registry.Add` continues to copy sessions defensively. No new registry methods are needed.

## Library API: provenance

Extend `seedlayer.Record` with a client field:

```go
type Record struct {
    // existing fields unchanged
    ClientID string `json:"client_id,omitempty"`
}
```

`WriteRecord` writes the field unchanged. A v2 session record uses:

```go
seedlayer.Record{
    Source:            "session",
    Method:            "mlkem-1024",
    KeyID:             "",
    KeySourceID:       "",
    SessionID:         sessionID,
    ClientID:          clientID,
    KeyFingerprint:    serverKeyFingerprint,
    Consumed:          true,
    FallbackUsed:      false,
    ComplianceProfile: complianceProfile(policy),
    Timestamp:         time.Now().UTC(),
}
```

The record never carries the seed.

## CLI contract

### New flags

Persistent:

- `--handshake v1|v2` — protocol mode; default `v1`.
- `--experimental` — allow `otp`/`plain` under v2.
- `--auth-timeout D` — bound the v2 identity/KEM exchange; default 10 s.

`serve`:

- `--client-key-file PATH` — required for v2.
- `--daemon` — required for v2.

`dial`:

- `--client-id ID` — required for v2.
- `--identity-file PATH` — required for v2; holds a 32-byte Ed25519 private seed.

### Validation

- `--handshake` must be `v1` or `v2`.
- For v2, `--policy` defaults to `aesgcm` when the flag was not set. If `--policy otp` or `plain` is explicitly set, `--experimental` is required.
- For v2, `--seed`, `--seed-file`, and `SEED_ENV` must be absent; a supplied legacy seed is rejected to prevent mixing seed sources.
- `serve --handshake v2` without `--daemon` is an error.
- `serve --handshake v2` without `--client-key-file` is an error.
- `dial --handshake v2` without `--client-id` or `--identity-file` is an error.
- Auth flags supplied with `--handshake v1` are an error, so a legacy peer cannot silently ignore them.
- `--auth-timeout` must be non-negative.

### `serve --daemon --handshake v2`

1. Bind with `ServeRawContext` (single address) or `ServeRawPoolContext` (pool).
2. In the handler, run `auth.ServerEstablish` on the raw connection.
3. On auth failure, log `state=rejected err=...` and close; the daemon keeps serving.
4. Build the session cipher with `tunnel.NewConnWithPolicy(nc, policy, policyName, session.Seed, false)`.
5. Call `auth.Zeroize(session)` after the seed has been copied.
6. Validate `--mtu` against `c.Overhead()`.
7. Create a `daemon.Session` with a unique ID, `ClientID`, `AuthMethod = "mlkem-1024"`, and `StateActive`; add it to the registry.
8. Log `session=<id> client=<clientID> remote=<addr> policy=<policy> auth=mlkem-1024 fingerprint=<sha384> state=active`.
9. Run the existing handshake and stdio forwarding; on end, remove the session and log `state=stopped`.
10. Clear the `Conn` seed after the handshake with `c.SetSeed(nil)`, and zeroize any seed copy held by the session.

If the registry is at `--max-clients`, reject before adding (no slot consumed), close, and log `state=rejected`.

### `dial --handshake v2`

1. Dial raw with `DialRawContext` or `DialRawPoolContext`.
2. Run `auth.ClientEstablish` with the client ID, identity seed, and auth timeout.
3. Build the session cipher and `Conn` from the derived seed.
4. Zeroize the auth session seed, validate `--mtu` against `c.Overhead()`, and run the existing handshake and stdio forwarding.
5. Clear the `Conn` seed after the handshake.

### `identity-keygen`

New subcommand:

```bash
burrow identity-keygen --id alice --out alice.key --public-key-file alice.pub
```

- `--id` is required and must be 1–64 bytes.
- `--out` writes a 32-byte Ed25519 private seed with mode 0600.
- `--public-key-file` writes the 32-byte public key as hex with mode 0644.
- The log prints `id=... fingerprint=<sha384>` and never the seed.

The operator adds the public key hex to the server's `clients.json`.

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-N1 | `ClientEstablish` and `ServerEstablish` derive the same 32-byte seed and return the same client ID for a valid exchange | No v2 protocol | `TestAuthRoundTrip` |
| AC-N2 | An unknown client ID, a bad signature, a tampered ciphertext, or a malformed version/length fails closed with no seed | No identity | `TestAuthUnknownClient`, `TestAuthBadSignature`, `TestAuthTamperedCiphertext`, `TestAuthProtocol` |
| AC-N3 | Two v2 sessions use different seeds and different ephemeral ML-KEM keys | One seed shared by all Phase M sessions | `TestAuthFreshSessionSeed` |
| AC-N4 | `ServeRawContext` accepts many raw clients and keeps serving after a handler error or auth rejection | Seeded serve only | `TestServeRawContextMultiClient`, `TestServeRawContextHandlerError` |
| AC-N5 | `ServeRawPoolContext` keeps every pool listener open and rejects a pool larger than 16 | One-shot pool closes unused listeners | `TestServeRawPoolContextRepeated`, `TestServeRawPoolContextCap` |
| AC-N6 | `DialRawContext`/`DialRawPoolContext` connect raw connections and honor timeout and pool fallback | Seeded dial only | `TestDialRawContext`, `TestDialRawPoolContext` |
| AC-N7 | `serve --daemon --handshake v2` serves N authenticated clients concurrently and stays up after one rejection | No v2 daemon | `TestServeDaemonAuthMultiClient` |
| AC-N8 | An auth failure does not stop the daemon and does not consume a `--max-clients` slot | No auth in daemon | `TestServeDaemonAuthRejection`, `TestServeDaemonAuthMaxClients` |
| AC-N9 | v2 requires `aesgcm`; `otp`/`plain` are rejected unless `--experimental` | Default `otp` | `TestHandshakeV2PolicyDowngrade` |
| AC-N10 | Legacy seed flags and auth flags are rejected under the wrong mode | No mode separation | `TestHandshakeModeMismatch` |
| AC-N11 | `identity-keygen` writes a 0600 private seed and a 0644 public key; `LoadKeyRing` parses and validates entries | No identity tooling | `TestIdentityKeygen`, `TestKeyRingLoad` |
| AC-N12 | Session logs and provenance records name client ID, method, and fingerprint but never the seed | Phase M logs only | `TestServeDaemonAuthLogs`, `TestSessionRecordNoSeed` |
| AC-N13 | One-shot `serve` and `dial` v1 behavior is unchanged | Green tests | existing CLI tests remain green |
| AC-N14 | The final gate is green | N/A | `gofmt`/`vet`/`test -race`/`make fuzz` |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-N01 | Add `auth`: wire protocol, `KeyRing`, `ClientEstablish`, `ServerEstablish`, `Zeroize`, protocol/identity/KEM errors. | AC-N1, AC-N2, AC-N3 |
| T-N02 | Add raw tunnel helpers: `ServeRawContext`, `ServeRawPoolContext`, `DialRawContext`, `DialRawPoolContext`; add `Conn.Overhead()`. | AC-N4, AC-N5, AC-N6 |
| T-N03 | Extend `daemon.Session` with `ClientID` and `AuthMethod`; update registry tests. | AC-N7, AC-N8 |
| T-N04 | Add `--handshake`, `--experimental`, `--auth-timeout`; wire v2 daemon and dial paths; enforce mode/policy/seed validation. | AC-N7–AC-N10 |
| T-N05 | Add `identity-keygen`; add `auth.LoadKeyRing`; document `clients.json`. | AC-N11 |
| T-N06 | Add the auth, raw-transport, daemon-auth, and CLI tests. | AC-N1–AC-N12 |
| T-N07 | Extend `seedlayer.Record` with `ClientID`; add per-session evidence append in the daemon. | AC-N12 |
| T-N08 | Update `USAGE.md`, `PROJECT-OVERVIEW.md`, `SPEC.md`, `README.md`, and `tunnel/README.md`; run the final gate. | AC-N13, AC-N14 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-N1 | T-N01, T-N06 | `TestAuthRoundTrip` | verified |
| AC-N2 | T-N01, T-N06 | `TestAuthUnknownClient`, `TestAuthBadSignature`, `TestAuthTamperedCiphertext`, `TestAuthProtocol` | verified |
| AC-N3 | T-N01, T-N06 | `TestAuthFreshSessionSeed` | verified |
| AC-N4 | T-N02, T-N06 | `TestServeRawContextMultiClient`, `TestServeRawContextHandlerError` | verified |
| AC-N5 | T-N02, T-N06 | `TestServeRawPoolContextRepeated`, `TestServeRawPoolContextCap` | verified |
| AC-N6 | T-N02, T-N06 | `TestDialRawContext`, `TestDialRawPoolContext` | verified |
| AC-N7 | T-N03, T-N04, T-N06 | `TestServeDaemonAuthMultiClient` | verified |
| AC-N8 | T-N03, T-N04, T-N06 | `TestServeDaemonAuthRejection`, `TestServeDaemonAuthMaxClients` | verified |
| AC-N9 | T-N04, T-N06 | `TestHandshakeV2PolicyDowngrade` | verified |
| AC-N10 | T-N04, T-N06 | `TestHandshakeModeMismatch` | verified |
| AC-N11 | T-N05, T-N06 | `TestIdentityKeygen`, `TestKeyRingLoad` | verified |
| AC-N12 | T-N07, T-N06 | `TestServeDaemonAuthLogs`, `TestSessionRecordNoSeed` | verified |
| AC-N13 | T-N08 | existing CLI tests | verified |
| AC-N14 | T-N08 | `gofmt`/`vet`/`test -race`/`make fuzz` | verified |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| N0 | `auth` package and v2 wire protocol | AC-N1–AC-N3 | targeted `go test -race ./auth` |
| N1 | Raw tunnel serve/dial helpers and `Conn.Overhead()` | AC-N4–AC-N6 | targeted `go test -race ./tunnel` |
| N2 | `daemon.Session` fields and v2 daemon wiring | AC-N7, AC-N8 | targeted `go test -race ./daemon ./cmd/burrow` |
| N3 | CLI flags, policy/mode validation, `identity-keygen`, key ring | AC-N9–AC-N11 | targeted `go test -race ./cmd/burrow` |
| N4 | Provenance records, logs, docs, final gate | AC-N12–AC-N14 | `gofmt`, `vet`, `test -race`, `make fuzz` |

## Test plan

- `auth/auth_test.go`: round-trip seed agreement; unknown client; bad signature; tampered ciphertext; wrong protocol version; fingerprint mismatch; fresh seeds across sessions; `Zeroize`; key ring load.
- `tunnel/raw_test.go`: multi-client raw serve; handler error isolation; cancellation; pool keep-open; pool cap 16; raw dial timeout and pool fallback.
- `daemon/daemon_test.go`: registry fields for `ClientID`/`AuthMethod`; max clients; draining; concurrent access.
- `cmd/burrow/main_test.go`: v2 daemon with authenticated clients; auth rejection; max clients; v2 dial round trip; policy downgrade rejection; mode mismatch; identity keygen; logs contain client ID and no seed.

Tests should use TCP addresses from the private `20000–20099` range where practical, and `net.Pipe` for auth-only round trips.

## Risks and open questions

1. **Protocol incompatibility.** v2 and v1 are different wire formats; only explicit `--handshake` flags select one. A v1 peer against a v2 server fails closed.
2. **Client-only identity.** The server is not authenticated to the client; a MITM that replaces the ephemeral KEM public key breaks the exchange rather than silently succeeding. Server identity is a later phase.
3. **Ephemeral KEM cost.** ML-KEM-1024 key generation and encapsulation per session add CPU cost; `--max-clients` and `--auth-timeout` bound it, but rate limiting is still a later operability concern.
4. **Forward secrecy is per-session, not global.** The server discards each ephemeral ML-KEM private key, so recorded ciphertexts cannot be decapsulated later; the client's Ed25519 identity key is long-lived and a compromise of it affects identity, not the derived session seed.
5. **CNSA gap.** ML-KEM-1024 and HKDF-SHA-384 are CNSA-aligned, but Ed25519 is not a CNSA signature; a full CNSA claim needs ML-DSA-87, which is not in the stdlib.
6. **Shutdown during auth.** A raw connection blocked in auth could delay drain; `--auth-timeout` and force-closing tracked raw connections are the guards.
7. **`--mtu` validation timing.** v2 cannot build the cipher before the session seed exists; validate `--mtu` after `NewConnWithPolicy` using `Conn.Overhead()`.
8. **Zeroization limits.** `Conn` holds a seed copy for the handshake; clear it with `SetSeed(nil)` after the handshake. The cipher key remains until the session closes.
9. **Key-ring reload.** The server reads `clients.json` at startup; adding or revoking a client requires a restart. Dynamic enrollment/revocation is a later phase.

## Per-file notes

| File | Change |
|---|---|
| `auth/auth.go` | New package: `Session`, `ClientConfig`, `ServerConfig`, `ClientEstablish`, `ServerEstablish`, `Zeroize`, errors. |
| `auth/keyring.go` | `KeyRing`, `Entry`, `NewKeyRing`, `LoadKeyRing`, `Lookup`, `IDs`. |
| `auth/auth_test.go` | Auth round-trip and failure tests. |
| `tunnel/raw.go` | New raw serve/dial helpers. |
| `tunnel/raw_test.go` | Raw serve/dial tests. |
| `tunnel/conn.go` | Add `Conn.Overhead()`. |
| `daemon/daemon.go` | Add `ClientID` and `AuthMethod` to `Session`. |
| `daemon/daemon_test.go` | Update registry tests for the new fields. |
| `seedlayer/seedlayer.go` | Add `ClientID` to `Record`. |
| `cmd/burrow/main.go` | Add flags, v2 validation, raw daemon/dial wiring, and per-session evidence append. |
| `cmd/burrow/identity_keygen.go` | New `identity-keygen` subcommand. |
| `cmd/burrow/main_test.go` | Add v2 CLI tests; keep existing tests green. |
| `USAGE.md` | Add a v2 auth section and keygen instructions. |
| `PROJECT-OVERVIEW.md` | Add `auth` package and v2 status. |
| `tunnel/README.md` | Document raw serve/dial helpers and `Overhead()`. |
| `README.md` | Add `auth` to the package list and one v2 sentence. |
| `SPEC.md` | Add Phase N row and status. |

## Verification gate

```bash
gofmt -l .
go vet ./...
go test -race -count=1 ./...
make fuzz
```

Expected: `gofmt` empty; `vet` clean; tests green; fuzz PASS.
