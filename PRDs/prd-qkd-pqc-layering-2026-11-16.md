---
type: prd
project: burrow
feature: QKD/PQC seed layering
status: implemented — SPEC-K shipped and gate-verified
author: Daniel Eagy
created: 2026-11-16 12:14
last_updated: 2026-11-16
version: "1.4"
approvers: [Daniel Eagy]
tags: ["#prd", "#product", "#burrow", "#qkd", "#pqc", "#tunnel"]
---

# PRD: QKD/PQC seed layering for burrow

> **Scope assumption.** This PRD treats the feature as a **seed-source layer for the burrow tunnel**: the tunnel's shared seed comes from QKD, PQC, or a hybrid of both instead of an operator-supplied secret. It does not implement a QKD key management system, a PQC certificate/authentication layer, or QSE governance. If the target is a QSE capability rather than burrow, the same structure applies but the implementation paths change.

## Overview

| Field | Value |
|-------|-------|
| **Author** | Daniel Eagy |
| **Status** | Implemented — SPEC-K shipped and gate-verified |
| **Created** | 2026-11-16 |
| **Target Release** | Phase K shipped (SPEC-K.md); further phases TBD |
| **Priority** | Medium — a security-layer extension to an already hardened tunnel |

burrow is a stdlib-only Go module with a deterministic seed-to-bytes library and a framed, pluggably encrypted point-to-point tunnel. Its tunnel currently takes the shared seed from `--seed`, `--seed-file`, or `SEED_ENV`. That seed is the security root: `otp` uses it as a continuous pad, and `aesgcm` derives its AES key from it. The proposal is to acquire that seed from a quantum-resistant source — QKD key material, an ML-KEM shared secret, or a hybrid of both — while leaving the Phase I handshake and frame protocol unchanged.

## 1. Problem Statement

The tunnel's seed is only as strong as how it was delivered. Today the operator supplies it as a hex string, a raw file, or an environment variable. There is no provenance, no key ID, no one-time-use rule, and no evidence that the seed came from a quantum-resistant source. A recorded session under `otp` or `aesgcm` is safe only if that seed remains secret; a seed copied from a file or pasted into an environment can be reused across sessions and survives in shell history or process tables.

QKD and PQC provide two different answers:

- **QKD** gives a key from a key management entity (KME), typically over ETSI GS QKD 014. The key is pairwise, one-time, and tied to a key ID; the receiver fetches the same key by ID.
- **PQC** gives a shared secret from ML-KEM encapsulation/decapsulation. Go 1.27 has `crypto/mlkem` in the stdlib, so ML-KEM-768/1024 is available without a third-party module.
- **Hybrid** combines a QKD key and an ML-KEM result so the seed survives if either source fails.

### Who is affected?

- **Operators** running QKD KMEs (Toshiba, PhioTX) or PQC endpoints who want tunnel traffic to inherit that protection.
- **Go developers** who want a seed with a provenance record rather than an opaque file.
- **Security reviewers** who need to know which method supplied the key, whether it was reused, and what fails closed.

### What is the current experience?

The operator runs `burrow serve --seed-file /path/seed` and `burrow dial --seed-file /path/seed`. The file is the same on both sides, and it can be reused indefinitely. There is no key ID, no method label, and no check that the seed came from QKD or PQC.

### Why now?

The tunnel is already hardened through Phase J, and the two required primitives are available: Go 1.27 stdlib has `crypto/mlkem` and `crypto/hkdf`, and the vault already documents an ETSI 014 QKD client and the PhioTX `qkd` / `pqc(ML-KEM-1024)` / `hybrid(ML-KEM-1024)` methods. Phase J's one-session-per-pool invocation also fits a one-key-per-session model.

## 2. Goals and Success Metrics

### Goals

1. Acquire the tunnel seed from QKD, PQC, or a hybrid source without changing the tunnel wire protocol.
2. Keep one key per session; reject reuse and fail closed when the source is unavailable.
3. Record the key source and method without logging seed material.
4. Keep the existing `--seed`/`--seed-file`/`SEED_ENV` path working.
5. Use the stdlib only for PQC (`crypto/mlkem`, `crypto/hkdf`); QKD uses stdlib HTTP/TLS against the KME.
6. Keep the tunnel correct under `-race` and the existing gate green.
7. Specify a FIPS 140-3 module build and a CNSA 2.0 key-establishment/symmetric profile; do not claim full CNSA 2.0 without ML-DSA-87.

### Success Metrics

| Metric | Current Baseline | Target | Measurement Method |
|--------|------------------|--------|--------------------|
| QKD seed acquisition | No path | A key is fetched from an ETSI 014 KME and used as the tunnel seed | Mock KME test; lab test when hardware is available |
| PQC seed acquisition | No path | ML-KEM-1024 encapsulation/decapsulation produces a shared seed | `crypto/mlkem` keypair test and round trip |
| Hybrid seed | No path | HKDF-SHA-384/512 combines QKD and PQC material; either half failing fails closed | Hybrid test with one successful and one failed half |
| Key reuse | Seed file can be reused | One key per session; reuse rejected | Key-ID consumption and repeat-session tests |
| Provenance | None | Logs and evidence record method and key ID, not seed | CLI log test; evidence record test |
| Existing paths | `--seed`, `--seed-file`, `SEED_ENV` work | Unchanged | Existing CLI tests remain green |
| Compliance profile | Not specified | FIPS module pinned; CNSA key-establishment/symmetric profile documented and tested | `go version -m`, `fips140`, ML-KEM/AES/SHA-384 tests |
| Gate | `gofmt`, `go vet`, `go test -race`, `make fuzz` green | Remain green | `make all` and `make fuzz` |

### Non-Goals

- Not a KME implementation; the QKD KME is an external service.
- Not a QKD hardware or Toshiba KDI integration beyond the ETSI 014 API.
- Not a PQC authentication layer: no ML-DSA certificates, no IKEv2, no TLS certificate change.
- Full CNSA 2.0 compliance is not claimed unless ML-DSA-87 signatures are added; the key-establishment/symmetric profile is the initial target.
- Not a QSE governance capability: no posture, evidence completeness, or policy enforcement.
- No mid-session rekey; a live `Conn` keeps one seed.
- No key escrow, key recovery, or multi-hop key distribution.
- No change to the Phase I handshake or frame format.
- No OTP redesign in Phase K; `otp` stays a non-CNSA mode, and redesign is a later Phase L option.

## 3. User Stories

### Primary user: operator with a QKD KME

**Story 1:** As an operator, I want the tunnel to fetch its seed from a QKD KME by key ID so that the seed is one-time key material rather than a file copied between hosts.

**Story 2:** As an operator, I want a failed QKD fetch to stop the session rather than fall back silently to a weaker seed.

### Primary user: operator with PQC endpoints

**Story 3:** As an operator, I want an ML-KEM-1024 shared secret to become the tunnel seed so that a recorded session is protected by a post-quantum key exchange.

**Story 4:** As an operator, I want a hybrid mode so that the tunnel survives if either the QKD store or the ML-KEM path fails, without claiming secrecy from a public pool.

### Secondary user: security reviewer

**Story 5:** As a security reviewer, I want the CLI to state the key source and method — `qkd`, `pqc(ML-KEM-1024)`, or `hybrid(ML-KEM-1024)` — without printing the seed.

**Story 6:** As a security reviewer, I want the evidence record to show that the seed was consumed once and not reused across sessions.

### Secondary user: developer

**Story 7:** As a developer, I want the existing `--seed-file` path to keep working so that the new layer is opt-in and does not break the current API.

## 4. Proposed Solution

### 4.1 Solution Overview

Add a seed-source layer above the tunnel. The tunnel still receives a byte slice seed and runs the Phase I handshake; the layer decides where that seed comes from.

Two implementation shapes are possible:

1. **Library package** (`seedlayer`): functions that fetch QKD key material, perform ML-KEM encapsulation/decapsulation, and combine material into a seed.
2. **CLI seed-source mode**: `cmd/burrow` flags such as `--seed-source qkd|pqc|hybrid`, with the source-specific settings; the CLI fetches the seed before constructing the tunnel.

The first shape is cleaner for tests and reuse; the second shape is easier for an operator. The PRD proposes the library package first, then a thin CLI adapter.

### 4.2 Key Features

1. **QKD seed source** — fetch key material from an ETSI GS QKD 014 SAE/KME. The client asks `enc_keys` for a key, receives key material and a key ID, and the receiver fetches the same key by ID with `dec_keys`. Key material becomes the tunnel seed. One key per session; key material is zeroized after use.
2. **PQC seed source** — use `crypto/mlkem` ML-KEM-1024. One side generates a decapsulation key and publishes the encapsulation key; the other encapsulates to a 32-byte shared secret. The shared secret becomes the seed. The public key is exchanged out-of-band in a file with a pinned SHA-384 fingerprint; no tunnel frame or control channel carries it.
3. **Hybrid seed source** — combine a QKD key and an ML-KEM shared secret with `crypto/hkdf`. Use HKDF-SHA-384/512 for the CNSA profile; HKDF-SHA256 is only a non-CNSA default. Domain-separate the inputs so the result is not just one half. Fail closed if either half fails; do not silently downgrade.
4. **Provenance** — return a struct with `Seed`, `KeyID`, `Method`, and `Source`; log the method and ID, never the seed.
5. **Opt-in CLI** — `--seed-source` selects the layer; without it, the existing seed flags behave as before.
6. **No protocol change** — the seed is still a byte slice; handshake, frames, EOF, and policies are unchanged.

### 4.3 User Flow

1. Operator configures the QKD KME URL, SAE identity, and key ID (or lets the client request a key).
2. Both ends obtain the same key: the sender fetches key material and key ID; the receiver fetches by ID. Alternatively the operator passes the key ID out-of-band.
3. `seedlayer` derives the tunnel seed; the CLI logs `source=qkd key_id=... method=qkd`.
4. The tunnel runs the existing handshake and data path.
5. When the session ends, the key is consumed; a new session needs a new key.

For PQC:

1. Server generates an ML-KEM-1024 keypair and publishes the encapsulation key.
2. Client loads the public-key file and verifies its pinned SHA-384 fingerprint.
3. Client encapsulates to a shared secret and derives the seed.
4. Server decapsulates the ciphertext to the same secret.
5. Tunnel handshake and data path run unchanged.

### 4.4 Edge Cases and Error Handling

| Scenario | Expected Behaviour |
|----------|--------------------|
| QKD pool empty | Fetch fails; session fails closed; no silent fallback. |
| QKD key ID mismatch | Receiver fetch fails; session fails. |
| Key reused across sessions | Reject or mark as reused; one key per session. |
| PQC public key mismatch | Decapsulation fails; session fails. |
| Hybrid half fails | Fail closed; the method is recorded as hybrid but the session does not run on one half alone unless policy says so. |
| Seed logging | Only method and key ID are logged; seed bytes are redacted. |
| Seed material left in memory | Zeroize after deriving the tunnel seed; avoid copies in logs and files. |
| PQC fingerprint mismatch | Reject before encapsulation; session fails. |
| Seed shorter than 32 bytes | Reject; empty seed rejected; longer material is HKDF-normalized to 32 bytes. |
| `plain` policy | Seed is ignored by the cipher and a zero MAC key is used; QKD/PQC layering is meaningful for `otp`/`aesgcm`, not `plain`. |
| `--seed-file` still supplied | Existing path wins or errors if combined with `--seed-source`; choose one to avoid ambiguity. |
| Unix transport | Seed layering is transport-independent; no port-pool constraint. |
| Pool repeated sessions | One pool invocation serves one session; a future repeated-session loop must fetch a new key per session. |

## 5. Technical Considerations

### Architecture Impact

The layer sits above the tunnel and below the CLI: it produces a seed, the tunnel consumes it. No frame or handshake change. The seed-source package is stdlib-only; QKD uses `net/http` and `crypto/tls`; PQC uses `crypto/mlkem`; hybrid uses `crypto/hkdf`.

### Dependencies

- **Go stdlib:** `crypto/mlkem` (ML-KEM-768/1024), `crypto/hkdf`, `net/http`, `crypto/tls`.
- **QKD KME:** external ETSI 014 service; not implemented by this project.
- **PQC key exchange:** out-of-band public key distribution; not implemented by this project.
- **Existing seed path:** `--seed`, `--seed-file`, `SEED_ENV` remain available.

### Technical Risks

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| QKD key distribution is pairwise and pool-limited | High | High | Fail closed; record method; do not promise availability beyond the pool. |
| QKD key ID must reach both ends | Medium | Medium | Pass key ID out-of-band or add a pre-tunnel control step; do not put it in the tunnel frames in v1. |
| PQC public key trust | Medium | Medium | Pin or verify the encapsulation key out-of-band; record the key fingerprint. |
| Hybrid KDF mismatch with vendor SSKDF | Medium | Medium | Use HKDF-SHA-384/512 for the CNSA profile; HKDF-SHA256 is FIPS-allowed but not CNSA 2.0. Do not claim parity with PhioTX SSKDF. |
| ML-KEM availability and validation | Low | Medium | Go 1.27 stdlib provides `crypto/mlkem`; pin the FIPS module version and record the validation status honestly. |
| Seed reuse | Medium | High | One key per session; consume and zeroize; reject repeated use. |
| Seed leakage in logs/files | Medium | High | Log method and key ID only; use `--seed-file` with restrictive permissions if needed. |
| QKD fetch latency | Low | Low | Bound fetch with context and a timeout; fail closed. |
| `plain` policy gives a false sense of layering | Medium | Low | Document that `plain` ignores the seed. |

### Performance Requirements

- QKD fetch: one request per session; bound by context/deadline.
- ML-KEM-1024: key generation and encapsulation are small; no measurable tunnel impact.
- Hybrid: one HKDF derivation; negligible.
- Tunnel: unchanged `MaxFrame` (16 MiB ciphertext), handshake timeout (10 s), dial attempt timeout (2 s), pool dial budget (10 s).

## 6. Design and UX

This is a CLI/library feature, not a graphical interface.

### Key UX Principles

- **Opt-in.** `--seed-source` is explicit; existing seed flags are unchanged.
- **Fail closed.** A missing QKD key or failed PQC decapsulation stops the session rather than silently using a weaker seed.
- **Provenance without leakage.** Log `source`, `method`, and `key_id`; never print `seed`.
- **One key per session.** State it in help and docs; do not imply that a key can be reused.
- **Honest method labels.** Use `qkd`, `pqc(ML-KEM-1024)`, and `hybrid(ML-KEM-1024)` exactly; do not call hybrid "quantum-safe" without naming both halves.

### Accessibility Requirements

- Help text names which flags are mutually exclusive.
- Error messages name the failing source, key ID, or public key.
- Docs state that QKD is pairwise and pool-limited, and that PQC public keys must be trusted out-of-band.

## 7. Release Strategy

### Rollout Plan

- **K0 — QKD seed source.** `seedlayer` QKD fetch, key-ID handling, zeroization, mock KME tests.
- **K1 — PQC seed source.** ML-KEM-1024 keypair, encapsulation/decapsulation, public-key exchange, tests.
- **K2 — Hybrid and CLI.** HKDF-SHA-384/512 combination for the CNSA profile, `--seed-source` flags, provenance logging, error paths.
- **K3 — Docs and gate.** README/CLI docs, evidence record, `gofmt`/`vet`/`test -race`/`make fuzz`.
- **K4 — Optional OTP redesign.** Replace the HMAC-SHA256 OTP keystream with an approved construction (e.g. HMAC-SHA-384/512) if OTP must be CNSA-compliant; not part of the Phase K seed layer.

### Feature Flags

- `--seed-source qkd|pqc|hybrid` selects the layer. No runtime feature flag beyond the CLI flag.
- Existing `--seed`, `--seed-file`, `SEED_ENV` remain the default path.

### Rollback Plan

Remove the seed-source flags and package, or revert the Phase K commit. The tunnel wire protocol is unchanged, so rollback does not affect existing sessions.

## 8. Resolved decisions

| Question | Decision | Consequence |
|---|---|---|
| Project target | **burrow Phase K**, not a QSE capability. A QSE version would be a separate PRD. | Scope stays on the seed-source layer; no governance/evidence-completeness work. |
| QKD protocol | **ETSI GS QKD 014 against a KME** is the primary path. PhioTX SKIP is an optional vendor adapter, not the base API. | Tests use a mock KME; vendor SKIP requires a separate adapter. |
| Key-ID transport | **Out-of-band in v1.** The operator passes the key ID to both ends (flag or file); no pre-handshake control field. | The Phase I handshake/frame protocol stays unchanged. |
| PQC key exchange | **Out-of-band public-key file with a pinned SHA-384 fingerprint.** No control channel. | Server publishes the ML-KEM encapsulation key; client loads and verifies the fingerprint before encapsulating. |
| Hybrid KDF | **HKDF-SHA-384/512 for the CNSA profile**; HKDF-SHA256 only as a non-CNSA default. No vendor SSKDF parity claim. | The CNSA profile uses SHA-384/512; PhioTX SSKDF remains vendor-specific. |
| One key per pool session | **One key per session.** Phase J’s one-session-per-invocation model is unchanged; a future repeated-session loop fetches a new key per session. | No key reuse; the pool does not share a seed across sessions. |
| Evidence record | **Structured record:** `source`, `method`, `key_id`, `key_source_id`, `session_id`, `key_fingerprint`, `consumed`, `fallback_used`, `compliance_profile`, `timestamp`. No seed. | CLI logs to stderr and optionally writes JSON to `--evidence-file`; no seed leakage. |
| Seed length | **Require at least 32 bytes of key material.** Longer material is HKDF-normalized to 32 bytes; empty or short material is rejected. | `expand` accepts any non-empty seed, but the layer enforces the 32-byte minimum. |
| Compliance claim wording | **FIPS 140-3 module build + CNSA 2.0 key-establishment/symmetric `aesgcm` profile.** Full CNSA 2.0 is not claimed without ML-DSA-87. | Claim is limited and testable; `otp` remains non-CNSA. |

## 9. Compliance profile: FIPS 140-3 and CNSA 2.0

Two separate claims must not be conflated:

- **FIPS 140-3** validates a cryptographic module, not an application or a protocol design.
- **CNSA 2.0** is an algorithm suite. A module can be FIPS 140-3 validated while still using algorithms CNSA 2.0 does not approve.

### CNSA 2.0 mapping

| Function | CNSA 2.0 requirement | PRD today | Verdict |
|---|---|---|---|
| Key establishment | ML-KEM-1024 (FIPS 203) | `crypto/mlkem` ML-KEM-1024 for the PQC path | ✅ for the PQC path |
| Symmetric encryption | AES-256-GCM (FIPS 197) | `aesgcm` policy uses AES-256-GCM | ✅ for `aesgcm` |
| Hashing/KDF | SHA-384 or SHA-512 (FIPS 180-4) | `expand` and handshake use HMAC-SHA256; the CNSA hybrid profile uses HKDF-SHA-384/512, with SHA-256 only as a non-CNSA default | ❌ not CNSA 2.0 until `expand`/handshake move to SHA-384/512 |
| Digital signatures | ML-DSA-87 (FIPS 204) | Not in scope; no ML-DSA certificates | ❌ unless added |
| QKD | Not a CNSA 2.0 algorithm | QKD is an additional key-distribution layer | ➖ extra layer, not CNSA credit |
| Other policies | — | `plain` is identity; `otp` is XOR with HMAC-SHA256 keystream | ❌ not CNSA 2.0 |

The tunnel's internal SHA-256 use matters: `expand` derives AES/OTP material with HMAC-SHA256, and the Phase I handshake MACs use HMAC-SHA256. Changing only the seed source does not make the tunnel CNSA 2.0 compliant. A CNSA profile needs SHA-384/512 in the KDF and MAC paths, or an explicit statement that the handshake/keystream is outside the CNSA claim.

**OTP and the layer.** `otp` is XOR with an HMAC-SHA256 keystream, so it is not FIPS/CNSA compliant on its own. QKD/PQC seed layering changes where the seed comes from, not the OTP transform; it protects seed provenance and quantum resistance, but it does not certify `otp`. A CNSA-compliant tunnel therefore needs `aesgcm` with SHA-384/512 KDF/MAC paths, or a redesigned OTP keystream using an approved hash. The layer is a seed-source improvement, not a compliance fix for OTP.

### FIPS 140-3 requirements

| Requirement | What the PRD must specify | Current state |
|---|---|---|
| Module boundary | Build with `GOFIPS140=v1.0.0…`; pin the Go Cryptographic Module version | Not specified |
| Verification | `go version -m` shows the FIPS build variant; `fips140.Version()` and `fips140.Enabled()` are checked | Not specified |
| Module certificate | Record the CMVP certificate for the Go module used | Not specified |
| Application validation | A Go application is not automatically validated just because it uses the module | Not stated |
| QKD KME | Record the KME's own CMVP/CAVP evidence | Not cited; PhioTX CMVP #4850 covers hardware 3.2.3 and lists no ML-KEM, while the vendor FIPS 203 claim is unverified |
| Entropy/self-tests | FIPS mode requires the module's self-tests and approved entropy source | Not specified |

### Required changes to make the claim defensible

1. **Pin a FIPS 140-3 build.** Add `GOFIPS140`, record the module version and certificate, and verify the build with `go version -m` and `fips140`.
2. **Use a CNSA 2.0 algorithm profile.** Keep ML-KEM-1024 and AES-256-GCM; replace HKDF-SHA256 and HMAC-SHA256 in the seed/KDF/MAC paths with SHA-384 or SHA-512 variants (e.g. HKDF-SHA-384, HMAC-SHA-384).
3. **Add ML-DSA-87 if signatures are in scope.** Otherwise state that the PRD covers key establishment and symmetric encryption only, and do not claim full CNSA 2.0.
4. **Restrict the compliant mode to `aesgcm`.** `plain` and `otp` are not CNSA 2.0; document them as non-compliant modes.

### Phase K decision

The CNSA 2.0 profile is `aesgcm` only. `otp` remains a non-CNSA mode. Redesigning the OTP keystream — HMAC-SHA-384/512 or another approved construction — is a separate Phase L item, not part of the seed-source layer. The seed layer can feed `otp`, but it does not make `otp` compliant.
5. **Record QKD validation separately.** Do not claim FIPS 203 for PhioTX without a CAVP/CMVP certificate; cite the KME's validation evidence.
6. **State the claim precisely.** Use “FIPS 140-3 module build” and “CNSA 2.0 key-establishment/symmetric profile,” not “fully FIPS/CNSA compliant.”

### Compliance acceptance criteria

| AC | Criterion | Evidence |
|---|---|---|
| AC-C1 | The build is pinned to a FIPS 140-3 Go module and verified | `GOFIPS140` set; `go version -m`; `fips140.Version()` |
| AC-C2 | ML-KEM-1024 and AES-256-GCM are used in the compliant profile | `crypto/mlkem` keypair/round-trip test; `aesgcm` round trip |
| AC-C3 | SHA-384/512 is used in KDF and MAC paths for the CNSA profile | HKDF/HMAC tests; no SHA-256 in the CNSA path |
| AC-C4 | ML-DSA-87 is present if signatures are claimed | ML-DSA key/signature test; certificate path |
| AC-C5 | QKD KME validation is cited or the claim is limited | CMVP/CAVP reference in docs |
| AC-C6 | `plain`/`otp` are documented as non-CNSA modes | Docs and CLI help |

**Verdict:** not FIPS 140-3 or CNSA 2.0 compliant as written. The PRD is partially CNSA 2.0-aligned through ML-KEM-1024 and AES-256-GCM, but SHA-256 usage, missing ML-DSA-87, and unpinned FIPS/QKD validation prevent a compliance claim.

## 10. References

- `04-projects/qse/resources/qkd-sae-demo-client-2026-10-29.md` — ETSI 014 QKD client, one key per message, key ID, HKDF-SHA256, AES-256-GCM.
- `04-projects/qse/resources/phiotx-keygen-methods-qkd-pqc-hybrid-2026-11-03.md` — `qkd`, `pqc(ML-KEM-1024)`, `hybrid(ML-KEM-1024)`, and the fail-closed/availability limits.
- `04-projects/qse/resources/spec-phiotx-pqc-key-sources-2026-11-02.md` — key-source methods and identity constraints.
- `04-projects/burrow/tunnel/README.md` — tunnel policies, handshake, frames, close, port pool.
- `04-projects/burrow/SPEC-K.md` — implementation spec for `seedlayer`, Cobra CLI, and AC-K1–K10 (implemented and gate-verified).
- `04-projects/burrow/PROJECT-OVERVIEW.md` — package overview and known limits.
- Go 1.27 stdlib: `crypto/mlkem`, `crypto/hkdf`, `crypto/fips140`.
- Go FIPS 140-3 documentation: https://go.dev/doc/security/fips140
- NSA CNSA 2.0 FAQ: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF

## Changelog

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | 2026-11-16 | Daniel Eagy | Initial draft proposing QKD/PQC seed layering for the burrow tunnel. |
| 1.1 | 2026-11-16 | Daniel Eagy | Added the FIPS 140-3 / CNSA 2.0 compliance profile, gaps, required changes, and acceptance criteria. |
| 1.2 | 2026-11-16 | Daniel Eagy | Decided the Phase K CNSA profile is `aesgcm` only; OTP redesign is a separate Phase L item. |
| 1.3 | 2026-11-16 | Daniel Eagy | Resolved the open questions: burrow target, ETSI 014 QKD, out-of-band key ID and PQC public key, HKDF-SHA-384/512, one key per session, evidence fields, and 32-byte seed minimum. |
| 1.4 | 2026-11-16 | Daniel Eagy | Phase K implemented and gate-verified per SPEC-K.md: `seedlayer` package, Cobra CLI (`serve`/`dial`/`seed-source`), and Cobra-only dependency exception. |
