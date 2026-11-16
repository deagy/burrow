---
created: 2026-11-16
updated: 2026-11-16
status: done — implemented and gate-verified
project: burrow
phase: K
parent: SPEC.md
location: 04-projects/burrow
depends: PRDs/prd-qkd-pqc-layering-2026-11-16.md
verification: "gofmt -l . && go vet ./... && go test -race -count=1 ./... && make fuzz"
---

# burrow — Phase K: QKD/PQC seed layering and Cobra CLI

## North star

Add an optional **seed-source layer** above the tunnel: the tunnel's shared seed can come from QKD key material, an ML-KEM-1024 shared secret, or a hybrid of both. Keep the Phase I handshake and frame protocol unchanged, use one key per session, fail closed on source failure, and record provenance without logging the seed. Expand the CLI with **Cobra** rather than ad-hoc `flag` parsing.

## Scope and settled decisions

These are taken from `PRDs/prd-qkd-pqc-layering-2026-11-16.md` v1.3:

| Decision | Value |
|---|---|
| Target | burrow Phase K, not a QSE capability |
| QKD | ETSI GS QKD 014 against a KME primary; PhioTX SKIP optional adapter |
| Key ID | Out-of-band; no pre-handshake field |
| PQC | ML-KEM-1024; out-of-band public-key file with pinned SHA-384 fingerprint |
| Hybrid | HKDF-SHA-384/512 for the CNSA profile; HKDF-SHA256 only non-CNSA |
| Session key | One key per session; Phase J pool invocation unchanged |
| Seed length | Require ≥32 bytes of key material; longer material HKDF-normalized to 32 bytes; empty/short rejected |
| Evidence | `source`, `method`, `key_id`, `key_source_id`, `session_id`, `key_fingerprint`, `consumed`, `fallback_used`, `compliance_profile`, `timestamp`; no seed |
| Compliance | FIPS 140-3 module build + CNSA `aesgcm` profile; no full CNSA 2.0 without ML-DSA-87 |
| OTP | Non-CNSA; OTP redesign is a separate Phase L item |

## Dependency decision: Cobra

**Decision:** `cmd/burrow` uses `github.com/spf13/cobra`; `expand`, `otp`, `tunnel`, and `seedlayer` remain stdlib-only.

This is a deliberate exception to the project's previous "stdlib only" claim. It conflicts with `PROJECT-OVERVIEW.md` and `README.md` if they say the whole module has no external dependencies. Those docs must be corrected to say:

> The library packages (`expand`, `otp`, `tunnel`, `seedlayer`) are stdlib-only. The CLI (`cmd/burrow`) uses Cobra.

`cobra-cli` is the scaffolding tool; the runtime dependency is Cobra itself. Pin a current Cobra version in `go.mod` and run `go mod tidy`. Phase K ships with `github.com/spf13/cobra v1.10.2`.

## Library API: `seedlayer`

New package `seedlayer`, stdlib-only except no external crypto.

```go
package seedlayer

type Method string

const (
    MethodQKD    Method = "qkd"
    MethodPQC    Method = "pqc(ML-KEM-1024)"
    MethodHybrid Method = "hybrid(ML-KEM-1024)"
)

type Seed struct {
    Bytes       []byte
    KeyID       string
    KeySourceID string
    Method      Method
    Fingerprint string // SHA-384 hex of the public key, when applicable
    Consumed    bool
}

type Record struct {
    Source            string    `json:"source"`
    Method            string    `json:"method"`
    KeyID             string    `json:"key_id"`
    KeySourceID       string    `json:"key_source_id"`
    SessionID         string    `json:"session_id"`
    KeyFingerprint    string    `json:"key_fingerprint"`
    Consumed          bool      `json:"consumed"`
    FallbackUsed      bool      `json:"fallback_used"`
    ComplianceProfile string    `json:"compliance_profile"`
    Timestamp         time.Time `json:"timestamp"`
}

type QKDConfig struct {
    KMEURL       string
    SAEID        string
    KeyID        string
    CAFile       string
    InsecureHTTP bool
    Timeout      time.Duration
}

type PQCConfig struct {
    Role           string // "server" or "client"
    PublicKeyFile  string
    PrivateKeyFile string
    CiphertextFile string
    Fingerprint    string // SHA-384 hex
    KEM            string // "ML-KEM-1024"
    Timeout        time.Duration
}

type HybridConfig struct {
    QKD  QKDConfig
    PQC  PQCConfig
    Info string
    Hash string // "sha384" or "sha512"
}

type KME interface {
    FetchKey(ctx context.Context, keyID string) ([]byte, error)
}

type Session struct{ ... }

func NewSession() *Session
func (s *Session) QKDSeed(ctx context.Context, cfg QKDConfig, kme KME) (*Seed, error)
func (s *Session) KeyUsed(keyID string) bool
func QKDSeed(ctx context.Context, cfg QKDConfig, kme KME) (*Seed, error)
func PQCKeygen(cfg PQCConfig) (publicKeyFile, fingerprint string, err error)
func PQCSeed(ctx context.Context, cfg PQCConfig) (*Seed, error)
func HybridSeed(ctx context.Context, cfg HybridConfig, qkd *Seed, pqc *Seed) (*Seed, error)
func NormalizeSeed(material []byte, hash string) ([]byte, error)
func WriteRecord(w io.Writer, rec Record) error
func Zeroize(s *Seed)
```

### QKD path

- Use ETSI GS QKD 014: request a key from the KME, obtain key material and key ID, and have the receiver fetch the same key by ID.
- The key ID is passed out-of-band: `--qkd-key-id` on both ends, or a key-ID file. No tunnel frame carries it.
- One key per session. The key is consumed and zeroized after the tunnel seed is derived.
- Mock KME tests are required before any lab hardware test.

### PQC path

- `PQCKeygen` generates an ML-KEM-1024 keypair; writes the private key to `PrivateKeyFile` and the public key to `PublicKeyFile`; returns the SHA-384 fingerprint.
- Client role: load `PublicKeyFile`, verify the fingerprint, call `EncapsulationKey1024.Encapsulate()`, write the ciphertext to `CiphertextFile`, derive the seed from the 32-byte shared key.
- Server role: load `PrivateKeyFile`, read `CiphertextFile`, call `DecapsulationKey1024.Decapsulate()`, derive the seed.
- The ciphertext and public key are out-of-band files; no tunnel frames carry them.
- The shared key is 32 bytes; it becomes the seed after `NormalizeSeed`.

### Hybrid path

- Require both a QKD seed and a PQC seed. If either is missing, return an error; do not silently downgrade.
- Combine with `crypto/hkdf`: HKDF-SHA-384/512 for the CNSA profile; HKDF-SHA256 only when the non-CNSA profile is explicitly selected.
- Domain-separate with `info = "burrow:seed-layer:v1"`.
- The result is 32 bytes.

### Seed normalization

`NormalizeSeed` rejects `len(material) < 32` and normalizes longer material to 32 bytes with the selected hash:

```go
func NormalizeSeed(material []byte, hash string) ([]byte, error) {
    if len(material) < 32 {
        return nil, errors.New("seedlayer: key material must be at least 32 bytes")
    }
    h := sha512.New384
    if hash == "sha512" {
        h = sha512.New
    }
    return hkdf.Key(h, material, nil, "burrow:seed-layer:v1", 32)
}
```

## CLI contract: Cobra

Restructure `cmd/burrow` as a Cobra root command with subcommands:

```
tunnel
  serve
  dial
  seed-source
```

### Root persistent flags

Keep existing tunnel flags as persistent flags where they apply:

- `--policy` (`plain`, `otp`, `aesgcm`; default `otp`)
- `--seed` (hex; legacy)
- `--seed-file` (raw seed)
- `--mtu`
- `--net` (`tcp` or `unix`)
- `--read-timeout`
- `--write-timeout`
- `--dial-timeout`
- `--evidence-file` (JSON record)

### `serve` and `dial`

Preserve existing flags:

- `--addr`
- `--ports`
- `--host`
- `--policy`
- seed flags
- `--mtu`, `--net`, timeouts

`serve` and `dial` consume a seed file produced by `burrow seed-source`; they do not fetch QKD/PQC material themselves in v1. This keeps the tunnel command focused and preserves the wire protocol.

### `seed-source`

```
burrow seed-source --source qkd|pqc|hybrid --out FILE [--evidence-file FILE]
```

QKD flags:

- `--kme-url` (base URL of the key management entity)
- `--sae` (secure application entity the key was issued to)
- `--key-id` (out-of-band key ID)
- `--kme-ca` (PEM file with the CA that signs the KME certificate)
- `--kme-cert` (PEM client certificate for mutual TLS)
- `--kme-key` (PEM private key for the client certificate)
- `--timeout`

A plain `http://` KME URL is accepted for lab use and reported with a stderr warning; there is no `--insecure-http` flag.

`etsiKME` implements the `seedlayer.KME` contract over one small, documented HTTP/JSON shape, not the full ETSI GS QKD 014 vendor protocol:

```
GET {kme-url}/api/1/sae/{sae}/keys/{key-id}
-> 200 OK
-> {"key_id": "<id>", "key": "<base64 of the raw key material>"}
```

When `--sae` is empty the request path drops the `sae/{sae}` segment. The old hand-rolled HTTP/JSON shape lived in a CLI-local KME client that Phase L replaced with the `etsi` package; vendor-specific adapters can still replace it without touching `seedlayer`.

PQC flags:

- `--role server|client`
- `--public-key-file`
- `--private-key-file`
- `--ciphertext-file`
- `--fingerprint` (SHA-384 hex)
- `--kem` (default `ML-KEM-1024`)
- `--timeout`

There is no `keygen` subcommand in Phase K. ML-KEM-1024 keypairs are produced out of band via `seedlayer.PQCKeygen`; the CLI tests do this directly. Phase L adds the `keygen` subcommand and a real ETSI GS QKD 014 adapter; see `SPEC-L.md`.

Hybrid flags:

- `--source hybrid` plus the QKD and PQC flags above
- `--hash sha384|sha512` (default `sha384`)

Behavior:

- `--out` is required and must be written with mode `0600`.
- `--evidence-file` is optional; it writes the `Record` JSON and never the seed.
- Logs go to stderr: `source=... method=... key_id=... fingerprint=...`; seed is redacted.
- `--source`, `--out`, and source-specific flags are validated before any network call.
- `--policy` and `--seed-source` combinations are only advisory in v1; the seed file is the actual input.
- Help and usage text go to stderr, not stdout: stdout carries the tunnel payload and nothing else.

### Cobra scaffolding

Use `cobra-cli` to scaffold the root and subcommands:

```
cobra-cli init --pkg-name burrow
cobra-cli add serve
cobra-cli add dial
cobra-cli add seed-source
```

Keep a testable wrapper:

```go
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error
```

The wrapper builds the Cobra command and executes it with the given args; `main` calls `run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)`. This preserves the existing `cmd/burrow/main_test.go` pattern.

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-K1 | QKD seed fetch works against a mock ETSI 014 KME; key ID and one-key-per-session are enforced | No QKD path | `TestQKDSeedMock`, `TestQKDKeyReuse` |
| AC-K2 | ML-KEM-1024 keygen, encapsulation, decapsulation, fingerprint verification, and seed derivation work | No PQC path | `TestPQCKeygen`, `TestPQCSeedRoundTrip`, `TestPQCFingerprintMismatch` |
| AC-K3 | Hybrid combines QKD and PQC with HKDF-SHA-384/512 and fails closed if either half is missing | No hybrid path | `TestHybridSeed`, `TestHybridMissingHalf` |
| AC-K4 | Seed normalization requires ≥32 bytes, normalizes longer material to 32 bytes, and rejects empty/short | No normalization | `TestNormalizeSeed` |
| AC-K5 | Provenance record has the required fields, contains no seed, and is written to `--evidence-file` | No record | `TestRecordFields`, `TestRecordNoSeed` |
| AC-K6 | Cobra CLI exposes `serve`, `dial`, and `seed-source`; flags validate; help text describes the pool and seed layer | Ad-hoc `flag` | `TestCobraServe`, `TestCobraDial`, `TestCobraSeedSource`, `TestCobraHelp` |
| AC-K7 | Existing `serve`/`dial` behavior is preserved: `--addr`, `--ports`, `--host`, `--net`, `--mtu`, timeouts, port pool | Existing tests | Existing `cmd/burrow` tests plus new Cobra tests |
| AC-K8 | The gate is green and the Cobra dependency is declared | N/A | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` green; `make fuzz` PASS |
| AC-K9 | Docs state the Cobra exception and the CNSA `aesgcm` profile | Stale stdlib-only claim | `PROJECT-OVERVIEW.md`, `README.md`, PRD, `SPEC-K.md` |
| AC-K10 | The evidence record and logs never expose the seed | N/A | `TestRecordNoSeed`, CLI log test |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-K01 | Add `seedlayer` package: `Seed`, `Record`, configs, `NormalizeSeed`, `Zeroize`. | AC-K1, AC-K4, AC-K5 |
| T-K02 | Implement QKD adapter against ETSI 014; mock KME; key ID and one-key-per-session rules. | AC-K1 |
| T-K03 | Implement ML-KEM-1024 keygen, encapsulation, decapsulation, fingerprint verification. | AC-K2 |
| T-K04 | Implement hybrid HKDF-SHA-384/512 and fail-closed checks. | AC-K3 |
| T-K05 | Write `Record` JSON and logs without seed material. | AC-K5, AC-K10 |
| T-K06 | Restructure `cmd/burrow` with Cobra; root and subcommands; keep `run` wrapper. | AC-K6 |
| T-K07 | Add `seed-source` subcommand and `--evidence-file`; wire seed files into `serve`/`dial`. | AC-K6, AC-K7 |
| T-K08 | Add tests for QKD, PQC, hybrid, normalization, records, Cobra flags, and existing behavior. | AC-K1–AC-K7, AC-K10 |
| T-K09 | Update docs and gate; declare Cobra dependency. | AC-K8, AC-K9 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-K1 | T-K01, T-K02, T-K08 | `TestQKDSeedMock`, `TestQKDKeyReuse` | verified |
| AC-K2 | T-K01, T-K03, T-K08 | `TestPQCKeygen`, `TestPQCSeedRoundTrip`, `TestPQCFingerprintMismatch` | verified |
| AC-K3 | T-K01, T-K04, T-K08 | `TestHybridSeed`, `TestHybridMissingHalf` | verified |
| AC-K4 | T-K01, T-K08 | `TestNormalizeSeed` | verified |
| AC-K5 | T-K01, T-K05, T-K08 | `TestRecordFields`, `TestRecordNoSeed` | verified |
| AC-K6 | T-K06, T-K07, T-K08 | `TestCobraServe`, `TestCobraDial`, `TestCobraSeedSource`, `TestCobraHelp` | verified |
| AC-K7 | T-K07, T-K08 | existing CLI tests + Cobra tests | verified |
| AC-K8 | T-K09 | `gofmt`/`vet`/`test -race`/`make fuzz` | verified |
| AC-K9 | T-K09 | doc comparisons and grep checks | verified |
| AC-K10 | T-K05, T-K08 | `TestRecordNoSeed`, CLI log test | verified |

## Verification evidence (2026-11-16)

| Command | Result |
|---|---|
| `gofmt -l .` | empty output, exit 0 |
| `go vet ./...` | exit 0, no output |
| `go test -race -count=1 ./...` | `ok burrow`, `ok burrow/cmd/burrow`, `ok burrow/otp`, `ok burrow/seedlayer`, `ok burrow/tunnel`; exit 0 |
| `make fuzz` | `FuzzExpand` PASS; `FuzzTunnelRoundTrip` PASS; exit 0 |
| `go list -deps` | 0 `spf13` packages in `.`, `./otp`, `./tunnel`, `./seedlayer`; 2 in `./cmd/burrow` (Cobra-only exception) |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| K0 | `seedlayer` types, normalization, zeroization | AC-K4, AC-K5 | targeted `go test -race` |
| K1 | QKD adapter and mock KME | AC-K1 | targeted `go test -race` |
| K2 | PQC keygen/encapsulate/decapsulate | AC-K2 | targeted `go test -race` |
| K3 | Hybrid HKDF and fail-closed checks | AC-K3 | targeted `go test -race` |
| K4 | Cobra CLI and seed-source subcommand | AC-K6, AC-K7 | targeted `go test -race` |
| K5 | Docs, Cobra dependency, final gate | AC-K8, AC-K9 | `gofmt`, `vet`, `test -race`, `make fuzz` |

## Test plan

- `seedlayer/qkd_test.go`: mock KME; key ID; one key per session; reuse rejection; empty pool; TLS/HTTP refusal.
- `seedlayer/pqc_test.go`: ML-KEM-1024 keygen; public-key fingerprint; client encapsulate/server decapsulate; mismatch.
- `seedlayer/hybrid_test.go`: HKDF-SHA-384/512; missing QKD/PQC; fail closed.
- `seedlayer/normalize_test.go`: 32-byte minimum; longer material; empty/short.
- `seedlayer/record_test.go`: required JSON fields; no seed; `--evidence-file`.
- `cmd/burrow/main_test.go`: Cobra `serve`, `dial`, `seed-source`; help; flag validation; existing `--addr`/`--ports`/`--net`/`--mtu` tests.

## Risks and open questions

1. **Cobra dependency vs stdlib-only.** Confirmed decision: CLI uses Cobra; library packages remain stdlib-only. Docs must be corrected. If the project's "no external dependencies" is absolute, `flag` must be retained.
2. **QKD KME specifics.** ETSI 014 API details, TLS auth, and key length differ by vendor; mock adapter first, lab test later.
3. **PQC key trust.** The public key is out-of-band; the fingerprint is the only trust anchor. A control channel is out of scope.
4. **Key ID delivery.** Out-of-band means operator error is possible; validate key ID before fetching.
5. **Hybrid KDF.** HKDF-SHA-384/512 is the CNSA profile; PhioTX SSKDF parity is not claimed.
6. **FIPS module build.** The seed layer does not itself make the application FIPS 140-3 validated; the build must be pinned and verified separately.
7. **OTP.** `otp` remains non-CNSA; only `aesgcm` is the compliant profile.
8. **Pool sessions.** One pool invocation serves one session; a repeated-session loop must fetch a new key per session.

## Per-file notes

| File | Change |
|---|---|
| `seedlayer/seedlayer.go` | Types, configs, `NormalizeSeed`, `Zeroize`, `WriteRecord`. |
| `seedlayer/qkd.go` | ETSI 014 adapter, key ID, mock-friendly interface. |
| `seedlayer/pqc.go` | ML-KEM-1024 keygen, encapsulate/decapsulate, fingerprint. |
| `seedlayer/hybrid.go` | HKDF-SHA-384/512 and fail-closed checks. |
| `seedlayer/*_test.go` | QKD, PQC, hybrid, normalization, record tests. |
| `cmd/burrow/main.go` | Cobra root, `serve`, `dial`, `seed-source`; keep `run` wrapper. |
| `cmd/burrow/seed_source.go` | `seed-source` subcommand: flag set, validation, qkd/pqc/hybrid fetch, 0600 seed write, evidence record, stderr log. |
| `cmd/burrow/kme.go` | Deleted in Phase L; the `etsi` package replaces it. |
| `cmd/burrow/main_test.go` | Cobra and seed-source CLI tests. |
| `go.mod` | Add `github.com/spf13/cobra`; run `go mod tidy`. |
| `go.sum` | Created by `go mod tidy`. |
| `Makefile` | No target changes; the header comment must say the library packages are stdlib-only and the CLI uses Cobra. |
| `PROJECT-OVERVIEW.md` | State the Cobra exception for `cmd/burrow`. |
| `README.md` | State library stdlib-only, CLI uses Cobra. |
| `PRDs/prd-qkd-pqc-layering-2026-11-16.md` | Reference `SPEC-K.md`; keep compliance decisions. |

## Verification gate

```bash
gofmt -l .
go vet ./...
go test -race -count=1 ./...
make fuzz
```

Expected: `gofmt` empty; `vet` clean; tests green; fuzz PASS.
