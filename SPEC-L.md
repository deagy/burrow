---
created: 2026-11-16
updated: 2026-11-16
status: done — implemented and gate-verified
project: burrow
phase: L
parent: SPEC.md
location: 04-projects/burrow
depends: SPEC-K.md
verification: "gofmt -l . && go vet ./... && go test -race -count=1 ./... && make fuzz"
---

# burrow — Phase L: keygen subcommand and ETSI GS QKD 014 adapter

## North star

Close the two Phase K operational gaps:

1. **`burrow keygen`** — generate an ML-KEM-1024 keypair from the CLI, so the PQC path no longer depends on out-of-band Go code to create keys.
2. **A real ETSI GS QKD 014 v1.1.1 adapter** — replace the old hand-rolled HTTP/JSON KME client with a package that speaks the standard's `enc_keys` and `dec_keys` routes, so a QKD key can actually be minted and fetched from a Toshiba KDI or a PhioTX ETSI service.

The tunnel protocol, the seed layer's contracts, and the Phase K CLI structure are unchanged. Cobra stays a CLI-only dependency; `etsi` is stdlib-only.

## Scope and settled decisions

| Decision | Value |
|---|---|
| Keygen | New root subcommand `burrow keygen`, backed by `seedlayer.PQCKeygen` |
| ETSI adapter | New stdlib-only package `burrow/etsi` implementing GS QKD 014 v1.1.1 |
| Request vs fetch | `--key-id` empty ⇒ request a new key (master); non-empty ⇒ fetch by ID (slave) |
| SAE IDs | `--sae` is the local SAE ID; `--peer-sae` names the other side and appears in the URL path |
| Key size | One key per request, 256 bits (32 bytes), matching the tunnel seed length |
| Transport | mTLS with `--kme-ca`, `--kme-cert`, `--kme-key`; TLS 1.2+ |
| Evidence | Same `Record` fields as Phase K; no seed material |

## ETSI GS QKD 014 v1.1.1 protocol

The standard's two key routes (ETSI GS QKD 014 V1.1.1, clause 5):

| Route | Method | URL | Purpose |
|---|---|---|---|
| Get key | POST (or GET) | `https://{KME}/api/v1/keys/{slave_SAE_ID}/enc_keys` | Master SAE mints a key for a slave |
| Get key with key IDs | POST (or GET) | `https://{KME}/api/v1/keys/{master_SAE_ID}/dec_keys` | Slave SAE fetches a key by ID |

Both sides use their **local** KME; the path names the **peer** SAE.

### Request (master)

`POST /api/v1/keys/{peer-sae}/enc_keys`

```json
{"number": 1, "size": 256}
```

`size` is in bits and must be a multiple of 8; 256 bits is the 32-byte tunnel seed. The response is:

```json
{"keys": [{"key_ID": "<uuid>", "key": "<base64 of 32 bytes>"}]}
```

Exactly one key is requested and exactly one key must come back.

### Fetch (slave)

`GET /api/v1/keys/{peer-sae}/dec_keys?key_ID=<uuid>`

The response is the same shape. The slave uses the key ID the master logged or passed out of band.

### Mutual TLS

- `--kme-ca` loads the CA that signed the KME certificate.
- `--kme-cert` / `--kme-key` present the SAE's client certificate; the certificate CN is the local SAE ID.
- TLS 1.2 or better. A plain `http://` URL is lab-only and warned.

## Library API: `burrow/etsi`

New package `etsi`, stdlib-only (`net/http`, `crypto/tls`, `encoding/json`, `encoding/base64`).

```go
package etsi

type Config struct {
    BaseURL  string        // local KME, e.g. https://alicekme
    LocalSAE string        // this side's SAE ID (certificate CN)
    PeerSAE  string        // the other side's SAE ID (URL path)
    CAFile   string
    CertFile string
    KeyFile  string
    Timeout  time.Duration
}

type Key struct {
    ID       string // UUID from the KME
    Material []byte // exactly 32 bytes
}

func New(cfg Config) (*KME, error)

// RequestKey mints one 256-bit key for the peer SAE.
func (k *KME) RequestKey(ctx context.Context) (material []byte, keyID string, err error)

// FetchKey returns the key the peer minted, by ID.
func (k *KME) FetchKey(ctx context.Context, keyID string) ([]byte, error)
```

`KME` also satisfies the fetch half of `seedlayer.KME` by adaptation in the CLI; `seedlayer` keeps its own interface and does not import `etsi`.

### seedlayer addition

`seedlayer` gains one small interface so the request path keeps the same derivation and provenance rules as the fetch path:

```go
type Requester interface {
    RequestKey(ctx context.Context) (material []byte, keyID string, err error)
}

func QKDRequest(ctx context.Context, cfg QKDConfig, r Requester) (*Seed, error)
func (s *Session) QKDRequest(ctx context.Context, cfg QKDConfig, r Requester) (*Seed, error)
```

`QKDRequest` claims no key ID up front (the KME assigns one), enforces one key per session by the returned ID, normalizes the material with `deriveSeedBytes` (SHA-384, exactly-32-byte material used as it stands so the request path and the fetch path derive the same seed from the same key), and returns a `Seed` with `Method` `MethodQKD` and the KME-assigned `KeyID`. It fails closed on a short key, a nil `Requester`, or a transport error. `etsi.KME` implements both `Requester` (via `RequestKey`) and `seedlayer.KME` (via `FetchKey`), so the CLI can use one value for both paths.

## CLI contract

### New subcommand: `burrow keygen`

```
burrow keygen --private-key-file PATH --public-key-file PATH [--kem ML-KEM-1024]
```

- Wraps `seedlayer.PQCKeygen`.
- Private key written mode `0600`, public key mode `0644`.
- Prints the SHA-384 fingerprint of the public key to stderr; never the key material.
- No network access.

### `seed-source --source qkd` (changed semantics)

```
# master side: mint a key
burrow seed-source --source qkd --kme-url https://alicekme \
    --sae enc-a --peer-sae enc-b --out seed.bin --evidence-file evidence.json

# slave side: fetch the same key by ID
burrow seed-source --source qkd --kme-url https://bobkme \
    --sae enc-b --peer-sae enc-a --key-id <uuid> \
    --out seed.bin --evidence-file evidence.json
```

- `--key-id` empty ⇒ `Request` (master) and the returned key ID is logged and recorded.
- `--key-id` non-empty ⇒ `Fetch` (slave).
- `--peer-sae` is required for the qkd and hybrid sources; `--sae` stays the local ID.
- `--key-id` remains out-of-band: the operator copies it from the master's log or evidence file.

### Hybrid

`--source hybrid` uses the same request/fetch decision for its QKD half and the existing PQC path for the other half.

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-L1 | `burrow keygen` writes an ML-KEM-1024 private key (0600) and public key (0644) and prints the SHA-384 fingerprint | No keygen subcommand | `TestCobraKeygen` |
| AC-L2 | `etsi.RequestKey` mints one 256-bit key against a mock KME implementing `/api/v1/keys/{peer}/enc_keys` | Minimal HTTP shape, no standard route | `TestETSIRequestKey` |
| AC-L3 | `etsi.FetchKey` returns the same key material by ID against a mock KME implementing `/api/v1/keys/{peer}/dec_keys` | No standard route | `TestETSIFetchKey` |
| AC-L4 | `seed-source --source qkd` with an empty `--key-id` requests a key and records the returned ID; with `--key-id` set it fetches | Only fetch by ID | `TestCobraSeedSourceQKDRequest`, `TestCobraSeedSourceQKDFetch` |
| AC-L5 | mTLS material is loaded before any request; a bad CA/cert/key pair fails closed | Loaded per request | `TestETSITLSConfig` |
| AC-L6 | Short key material, a multi-key response, a non-UUID key ID, and a non-200 status all fail closed | Not checked | `TestETSIValidation` |
| AC-L7 | Existing Phase K behavior and tests are preserved (serve/dial/seed-source, pool, policy, evidence) | Green | existing `cmd/burrow` tests plus new Phase L tests |
| AC-L8 | The final gate is green and the stdlib-only boundary holds (`etsi` and `seedlayer` have no external deps) | Green | `gofmt`/`vet`/`test -race`/`make fuzz`; `go list -deps` |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-L01 | Add `burrow/etsi` package: `Config`, `Key`, `New`, `Request`, `Fetch`, mTLS setup, JSON decode/validate. | AC-L2, AC-L3, AC-L5, AC-L6 |
| T-L02 | Add `seedlayer.Requester` and `QKDRequest`. | AC-L4 |
| T-L03 | Add `burrow keygen` subcommand backed by `seedlayer.PQCKeygen`. | AC-L1 |
| T-L04 | Rework `seed-source --source qkd` to use `etsi.Request` when `--key-id` is empty and `etsi.Fetch` when set; add `--peer-sae`. | AC-L4 |
| T-L05 | Add tests: `etsi` mock KME, request/fetch, TLS config, validation; CLI keygen, request/fetch; existing behavior. | AC-L1–AC-L7 |
| T-L06 | Update docs (`SPEC-K.md` gap note, `SPEC.md`, `PROJECT-OVERVIEW.md`, `README.md`) and run the final gate. | AC-L8 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-L1 | T-L03, T-L05 | `TestCobraKeygen` | verified |
| AC-L2 | T-L01, T-L05 | `TestETSIRequestKey` | verified |
| AC-L3 | T-L01, T-L05 | `TestETSIFetchKey` | verified |
| AC-L4 | T-L02, T-L04, T-L05 | `TestCobraSeedSourceQKDRequest`, `TestCobraSeedSourceQKDFetch` | verified |
| AC-L5 | T-L01, T-L05 | `TestETSITLSConfig` | verified |
| AC-L6 | T-L01, T-L05 | `TestETSIValidation` | verified |
| AC-L7 | T-L04, T-L05 | existing CLI tests + Phase L tests | verified |
| AC-L8 | T-L06 | `gofmt`/`vet`/`test -race`/`make fuzz`; `go list -deps` | verified |

## Verification evidence (2026-11-16)

| Command | Result |
|---|---|
| `gofmt -l .` | empty output, exit 0 |
| `go vet ./...` | exit 0, no output |
| `go test -race -count=1 ./...` | `ok burrow`, `ok burrow/cmd/burrow`, `ok burrow/etsi`, `ok burrow/otp`, `ok burrow/seedlayer`, `ok burrow/tunnel`; exit 0 |
| `make fuzz` | `FuzzExpand` PASS; `FuzzTunnelRoundTrip` PASS; exit 0 |
| `go list -deps` | `./cmd/burrow` adds only `github.com/spf13/cobra` and `github.com/spf13/pflag`; `./etsi` and `./seedlayer` add no module outside `github.com/deagy/burrow` |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| L0 | `etsi` package: request/fetch, mTLS, validation | AC-L2, AC-L3, AC-L5, AC-L6 | targeted `go test -race` |
| L1 | `seedlayer.Requester` + `QKDRequest` | AC-L4 | targeted `go test -race` |
| L2 | `burrow keygen` | AC-L1 | targeted `go test -race` |
| L3 | CLI request/fetch wiring and `--peer-sae` | AC-L4, AC-L7 | targeted `go test -race` |
| L4 | Docs and final gate | AC-L8 | `gofmt`, `vet`, `test -race`, `make fuzz` |

## Test plan

- `etsi/etsi_test.go`: mock KME with `httptest`; request and fetch round trip (`TestETSIRequestKey`, `TestETSIFetchKey`); TLS config loading; short key; multi-key response; non-UUID key ID; non-200 status; base64 decode.
- `seedlayer` tests for `Requester`/`QKDRequest`.
- `cmd/burrow/main_test.go`: `TestCobraKeygen`; `TestCobraSeedSourceQKDRequest`; `TestCobraSeedSourceQKDFetch`; existing Phase K tests remain green.

## Risks and open questions

1. **Vendor drift.** Toshiba and PhioTX both claim GS QKD 014, but field differences are possible; the mock pins the standard shape and lab runs will confirm.
2. **SAE ID discovery.** The operator must know both SAE IDs; `--peer-sae` is out-of-band like the key ID.
3. **Key size.** The standard allows other sizes; Phase L requests exactly 256 bits and rejects anything else.
4. **Keygen file modes.** Private 0600, public 0644; an existing file with wider modes is tightened.
5. **No `keygen` for QKD.** QKD keys come from the KME; `keygen` is PQC-only.

## Per-file notes

| File | Change |
|---|---|
| `etsi/etsi.go` | New package: `Config`, `Key`, `New`, `RequestKey`, `FetchKey`, mTLS, JSON decode. |
| `etsi/etsi_test.go` | Mock KME, request/fetch, TLS, validation tests. |
| `seedlayer/qkd.go` | Add `Requester` interface and `QKDRequest`. |
| `seedlayer/qkd_test.go` | Requester tests. |
| `cmd/burrow/main.go` | Add `keygen` subcommand. |
| `cmd/burrow/seed_source.go` | Use `etsi` for qkd/hybrid; `--peer-sae`; request/fetch decision. |
| `cmd/burrow/kme.go` | Deleted; the `etsi` package replaces it. |
| `cmd/burrow/main_test.go` | Keygen and request/fetch tests. |
| `SPEC-K.md` | Update the "no keygen subcommand" gap note to point at Phase L. |
| `SPEC.md`, `PROJECT-OVERVIEW.md`, `README.md` | Phase L status and package notes. |

## Verification gate

```bash
gofmt -l .
go vet ./...
go test -race -count=1 ./...
make fuzz
```

Expected: `gofmt` empty; `vet` clean; tests green; fuzz PASS.
