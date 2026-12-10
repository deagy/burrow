---
type: prd
project: burrow
feature: Post-quantum program (Phases AG-AJ)
status: remediated per two adversarial review passes 2026-12-09 — §6 rulings applied and §6.1 confirmed, C-3 resolved as D-PQ15; round-2 decisions ruled as D-PQ16 on 2026-12-09, then **D-PQ17** reversed the FIPS compliance target to module **`v1.26.0`** with `GOFIPS140=v1.26.0` on Go >= 1.27.5 (the D-PQ16 target `v1.0.0-c2097c7c` is retired); `D-LC4`'s derived ceiling, `AH-D8`/`AH-D9`/`AH-D10`, `D-AJ3`–`D-AJ8` and the per-phase AG items stand as ruled; AG-prepare's implementation has landed (changelog 0.7), and documentation-truth remediation is recorded as 0.8
author: Daniel Eagy
created: 2026-12-09
last_updated: 2026-12-10
version: "0.8"
approvers: []
tags: ["#prd", "#product", "#burrow", "#pqc", "#quantum", "#cnsa"]
---

# PRD: post-quantum program for burrow (Phases AG-AJ)

> **Program charter.** This document is the parent of five phase documents. It owns the threat model,
> the phase sequence, and the rules that bind every phase (wire law, claims law, verification law).
> The phase PRDs own their own requirements and acceptance criteria. Where this document and a child
> PRD disagree, the child wins inside its own phase and this one wins between phases.
>
> **Byte authority.** `./pq-wire-contract-2026-12-09.md` is the single source of truth for suite
> identifiers, flight layouts, field sizes, the signed transcript, derivation inputs, and handshake
> totals. No other document in this program may restate its numbers: cite the section. An earlier
> total anywhere in the program is superseded, not to be reconciled.
>
> **Review authority.** `../../burrow-specs/REVIEW-PQ-2026-12-09.md` is the four-lane adversarial
> review (paladin, arbiter, proctor, hunter) that this revision answers, and §10 of it is the record
> of owner rulings. Findings are addressed by ID; a finding not addressed here or in a child PRD is open.

## Overview

| Field | Value |
|---|---|
| Program | Post-quantum upgrade of the burrow session and its identities |
| Phases | AG-prepare groundwork · AG-activate post-quantum authentication · AH hybrid key agreement · AI identity lifecycle · AJ QKD seed source |
| Children | `prd-pq-authentication-v4-2026-12-09.md` (AG-prepare, AG-activate) · `prd-hybrid-key-agreement-2026-12-09.md` (AH) · `prd-identity-key-lifecycle-2026-12-09.md` (AI) · `prd-qkd-session-path-2026-12-09.md` (AJ, written from review findings PQR-12, PQR-21, PQR-28, PQR-29, PQR-30 per D-PQ8) |
| Byte contract | `pq-wire-contract-2026-12-09.md` — frozen for the duration of remediation |
| Component owner | `pkg/auth` · `pkg/tunnel` (hello and rekey payload/derivation only) · `pkg/seedlayer` · `pkg/etsi` · `internal/runner` · `internal/conf` · `internal/secretfile` · `cmd/burrow` |
| Wire impact | Sanctioned: auth flights and tunnel hello version (AG-activate), `0x02` flight fields and rekey payload and derivation (AH). Frozen across the whole program: frame format, netinfo record, rekey opcodes |
| New dependencies | None. `crypto/mldsa` and `crypto/ecdh` are stdlib |
| Toolchain | Go >= 1.27.5 pinned in AG-prepare, **plus FIPS module `v1.26.0`, selected with `GOFIPS140=v1.26.0`** — CMVP certificate **#5581** (CAVP A8028), the iteration that ships from Go 1.26.12 / 1.27.5 / 1.28 and the only one with ML-DSA. Ruled by **D-PQ17**, which reverses the `v1.0.0-c2097c7c` pin of D-PQ7/D-PQ16. Asserted from the artifact via `crypto/fips140.Version()` and `go version -m`, never from a Go version string |
| Status | Spec complete and reviewed **twice**. The owner's rulings (§6) are applied, the four orchestrator decisions (§6.1) are confirmed, and C-3 is resolved as ruling **D-PQ15**. A second four-lane pass re-reviewed the SPEC set and its dispositions are in `../../burrow-specs/REVIEW-PQ-2026-12-09.md` §11; it left new owner decisions open (review §11.6); **all of them were ruled on 2026-12-09 as ruling D-PQ16**, so the spec set is dispatch-ready with no open questions. Implementation has started with Phase AG-prepare; ruling **D-PQ17** reverses the FIPS target adopted in D-PQ16 on measured evidence |
| Predecessor decision | `prd-qkd-pqc-layering-2026-11-16.md:84` deferred PQ signatures: "Full CNSA 2.0 compliance is not claimed unless ML-DSA-87 signatures are added" |

## 1. Problem statement

### 1.1 Where the crypto stands today

Read from source at HEAD on 2026-12-09, re-verified during review.

| Layer | Primitive today | Source | Post-quantum |
|---|---|---|---|
| Session key establishment | Ephemeral ML-KEM-1024 per session | `pkg/auth/auth.go:491` | Yes (FIPS 203) |
| Session seed | HKDF-SHA384 over the KEM secret, info `burrow:session:v3`, nil salt | `pkg/auth/auth.go:779` | Yes |
| Key re-derivation | Fresh ML-KEM-1024 round per rekey epoch | `pkg/tunnel/rekey.go:722` | Yes |
| Data cipher | AES-256-GCM, 32-byte key, random 12-byte nonce | `pkg/tunnel/aesgcm.go:15` | Yes (~128-bit after Grover) |
| Data keys and OTP pads | HMAC-SHA256 keystream, nonce-salted root at v3 | `pkg/tunnel/datakey_v3.go:19` | Yes (~128-bit) |
| **Client identity** | **Ed25519 proof of possession** | `pkg/auth/auth.go:334` | **No** |
| **Server identity** | **Ed25519 pinned key plus signature** | `pkg/auth/auth.go:569` | **No** |
| Handshake MAC | HMAC-SHA256 | `pkg/tunnel/handshake.go:226` | Yes (~128-bit) |
| KEM fallback | None: ML-KEM-1024 is the sole contributor | `pkg/auth/auth.go:302` | Single-primitive risk |
| Identity key derivation | `pkg/expand` homemade construction, not HKDF: `HMAC-SHA256(seed, prev ‖ info ‖ counter)`, no Extract step | `pkg/expand/expand.go:136-149` | Sound as a PRF; **not** a module-approved KDF, so it cannot carry a CNSA/FIPS key-derivation claim |

### 1.2 Who is affected?

* **Operators** running long-lived tunnels whose traffic must stay confidential past 2035.
* **Security reviewers and compliance owners** who cannot sign a CNSA 2.0 or post-quantum claim while
  the identity layer is Ed25519, and whose evidence record currently derives its profile string from
  the cipher policy alone (`internal/runner/stamp.go:172-187`).
* **Integrators** of `pkg/auth`, whose pinned key files and key rings are 32-byte Ed25519 blobs.
* **Operators with a QKD KME**, whose QKD material cannot reach a VPN session at all today, and whose
  honest options are unchanged until Phase AJ.

### 1.3 What is the current experience?

Confidentiality against a passive recorder is already post-quantum. Authentication is not, and three
secondary gaps make the claim weaker than the primitives suggest:

1. A quantum adversary able to break Ed25519 can impersonate both ends at handshake time and read that
   session live. Recorded sessions stay confidential; live sessions do not.
2. The session secret has exactly one hard assumption. If ML-KEM-1024 breaks, confidentiality is gone
   outright, with no classical or quantum fallback in the derivation.
3. `LegacyV2` admits pre-v3 clients, and an unpinned dial admits sessions with no server authentication
   at all. The posture of a fleet is the posture of its weakest admitted session class, and today's
   evidence record does not distinguish them.
4. Identity keys cannot be rotated without dropping sessions, carry no expiry, and a revocation that
   looks successful in the daemon journal fails open on the client — the tunnel exits 0 and systemd's
   `Restart=on-failure` does not restart it, so protected traffic resumes in cleartext.

### 1.4 Why now?

* **The stdlib grew the missing piece.** Go 1.27 ships `crypto/mldsa` (FIPS 204), so ML-DSA-87 needs no
  new dependency and the stdlib-only rule survives. Module v1.26.0 implemented ML-DSA (CMVP #5581).
* **The wire is still free.** Protocol v3 is untagged (`pkg/tunnel/datakey_v3.go:39`) and the `LegacyV2`
  window is already scheduled for removal at the first tag. Replacing v3 now costs one migration;
  replacing it after the first tag costs a fleet.
* **The gap is already written down.** The QKD/PQC PRD named ML-DSA-87 as the missing element and scoped
  it out. This program closes that deferral rather than opening a new argument.

## 2. Threat model

Population, per contract §8: **authenticated daemon sessions**. One-shot stdio peers and the `plain`
policy authenticate nothing and are outside the scope of every "every session" claim below.

| # | Adversary | Capability | What protects today | Residual risk | Closed by |
|---|---|---|---|---|---|
| T1 | Passive recorder, future quantum computer | Stores all ciphertext, computes later | ML-KEM-1024 plus AES-256-GCM | None material. The seed never depends on a signature | today |
| T2 | Active adversary with a cryptographically relevant QC | Breaks Ed25519, inserts at handshake | Nothing | Full plaintext of that session, live | AG-activate |
| T3 | Cryptanalyst or vendor finding an ML-KEM-1024 break | Recovers the KEM secret | Nothing, unless suite `0x02` is in use | Full plaintext of every recorded session negotiated under `0x01` | AH |
| T4 | Implementor error in one signature scheme | Forgery or key recovery | Nothing (single scheme) | Identity spoofing | AG-activate (dual signature) |
| T5 | Owner of a stale or stolen long-term identity | Connects and authenticates | Manual revocation plus `SIGHUP`, which fails open on the client | Access until an operator edits the ring; no expiry exists | AI |
| T6 | Malicious or degraded QKD KME | Returns low-entropy keys | `seedlayer` normalization only | Weak seed once QKD becomes a session input | **AJ** |
| T7 | Present-day MITM, no pin configured | Terminates the session | Nothing but a log line | Full plaintext | AG-activate (pin required, `pinned=` disclosed) |
| T8 | Present-day MITM able to watch cleartext hello | Learns which client IDs exist | Nothing: v3 makes unknown-ID and bad-signature indistinguishable | Client-ID membership oracle, plus a linkable cleartext selector once AI adds one | AG-activate (accepted risk, stated) or AI (mitigation) |

Non-goals of the threat model: a malicious or Byzantine server inside the trust boundary, traffic
analysis (burrow leaks frame lengths and the cleartext opcode), and side channels.

## 3. Program structure and sequencing

```mermaid
flowchart LR
    subgraph AGP["AG-prepare - no wire change"]
      Z1["Go >= 1.27.5 + named FIPS module pinned"]
      Z2["secretfile names the target path"]
      Z3["Offline bundle export tooling"]
      Z4["testdata/goldens fixtures"]
    end
    subgraph AGA["AG-activate - authentication"]
      A1["ML-DSA-87 + Ed25519 dual signature"]
      A2["Protocol v4, suite_flags byte"]
      A3["LegacyV2 deleted, v1 rings refused"]
    end
    subgraph AH["AH - key agreement"]
      B1["Suite 0x02: X25519 with ML-KEM-1024"]
      B2["Rekey epoch and binder preserved"]
    end
    subgraph AI["AI - lifecycle"]
      C1["Hot signer swap, no restart"]
      C2["Validity window and revocation"]
      C3["Full CNSA 2.0 claim"]
    end
    subgraph AJ["AJ - QKD"]
      D1["Two-ended QKD mode, key confirmation"]
    end
    AGP --> AGA --> AH --> AI --> AJ
```

Order rationale:

* **AG-prepare first, because everything else depends on the toolchain and the migration tooling.** A
  certified FIPS build, a bundle export an operator can run offline, and byte goldens are all
  prerequisites, and none of them touches the wire. Splitting them out means AG-activate is one
  reviewable wire change instead of a toolchain upgrade wearing a protocol costume.
* **AG-activate second.** It closes T2, the only live quantum exposure, and it owns the auth wire. AH
  then amends a wire that is already version-pinned, instead of two phases competing for one layout.
* **AH third.** Hybrid key agreement changes the seed derivation and the flight fields. Doing it after
  AG means one version carries the algorithm framing and AH's change is a field append inside a layout
  it inherits. Making `0x02` opt-in (ruling D-PQ9) is what allows a FIPS-only build to stay operable.
* **AI fourth.** Rotation and expiry extend the ring schema AG-activate introduces. The CNSA 2.0 claim
  lands here too, because it is only defensible once the lifecycle controls exist.
* **AJ last.** Review found that QKD on the session path has no protocol at all — no mode on the hello,
  no key-ID exchange, no failure agreement (PQR-12). Bolting it onto AH produced a feature whose
  two ends could disagree about which seed they held. It becomes its own phase with its own contract.

Each phase enters with an approved PRD plus `SPEC-<phase>.md` and owner rulings, and exits through the
standard `../../burrow-specs/PHASE-WORKFLOW.md` §3 gate. No phase starts while its predecessor is unmerged.

### 3.1 The suite byte is the program's structural decision

Every disagreement in this program resolves through one byte. `suite_flags` (contract §1) carries the
key-agreement construction in bits 0–3 and the key-presentation request in bit 7, the server echoes it,
and **the echo is inside the signed transcript**, so an on-path attacker cannot downgrade the suite or
flip the presentation mode without breaking a signature. Round 2 allocated two more bits (contract §1.1):
**bit 4 = rekey chaining (AH, `0x02` only)** and **bit 6 = QKD-sourced session key (AJ)**. These are
*demand* bits, not preferences: a peer that does not implement a requested bit **refuses the hello by
name** rather than clearing it, because clearing it would leave the requester believing it held a
property the wire cannot show. Bit 5 is the only reserved bit and must be zero; bit 7 stays the single
bit the echo may clear, because whether a bundle was presented is readable from the signed echo.

Two consequences bind the whole program:

* A **suite registry** and a **build-supported set** are different things. A build may support a subset —
  a `GODEBUG=fips140=only` build supports `0x01` alone, because `crypto/ecdh` refuses X25519 in FIPS-only
  mode. No deployment may claim a property of a suite it merely registers rather than runs, and a refusal
  must name the supported set.
* There is **no negotiation** anywhere in this program. Explicit, declared, fail-closed. Bits 0–3 cap the
  registry at 16 suites; a seventeenth construction is a new protocol version, which is a heavier
  decision and should stay that way.

## 4. Rules that bind every phase

**R1 Wire law.** One sanctioned amendment per phase, enumerated in contract §7 by path. Frame format,
netinfo record and rekey opcodes stay byte-identical across the whole program. Every variable-length wire
field is validated against a fixed maximum before allocation, and the proof is bytes consumed, not a
return value (precedent `pkg/packet/mtu_boundary_test.go`).

**R2 Agility law.** Every identity, key-ring entry and pin names its algorithm explicitly, on the wire
and on disk. No code path may infer an algorithm from a byte length. When a format cannot carry the
label, the correct behaviour is refusal, not inference — which is why v1 rings are refused rather than
interpreted (ruling D-PQ10).

**R3 Fail-closed law.** Unknown suite, unknown algorithm, malformed identity, expired or revoked key:
refuse, name the value, and make the refusal actionable from the peer that saw it. Precedents:
`refuseFixedSeedOTP` (`pkg/tunnel/serve.go:96`), the address-mismatch gate, `--reconnect` pin persistence.
A refusal that only the daemon's journal can see has not failed closed — it has failed quietly.

**R4 Honest-claim law.** Claims describe observed operation, never build capability. Concretely: the
evidence record is produced by `runner.ComplianceProfile` (`internal/runner/stamp.go:172-187`,
`internal/runner/daemon_run.go:628-639`) and must state, per session, the negotiated suite, the cipher
policy, whether the peer's identity was pinned and verified, the actual seed inputs used, and the module
build and runtime mode. It may not be derived from the cipher policy alone, and a claim restricted to
suite `0x02` sessions may not be made about a fleet running `0x01`. Every claim names its Go toolchain and
module iteration. `pkg/seedlayer` is not the producer of this string and `pkg/seedlayer/seedlayer_test.go:148`
must move in the same change that changes it.

**R5 Operator-surface law.** Every new failure mode is reachable from the operator's side: a named error,
a log line carrying no key material, and a `burrow status` field where the state is long-lived. Refusals
are **aggregated per source and reason** through the existing bounded queue rather than emitted per
attempt, because an aggregated line survives a flood and a per-attempt line does not (PQR-25). Long-lived
offline state gets an offline check — `burrow check <conf|ring|pin>` — because the client has no status
surface at all today (PQR-30).

**R6 Verification law.** A criterion that cannot fail is not a criterion. Each phase ships, in addition to
the standing gate: known-answer tests for every new primitive and suite; a mutation matrix run **per
signature**, asserting that each scheme independently rejects each mutated field; a fuzz target per new
codec with a seeded crasher committed under `testdata/fuzz/<Target>/`; a red witness test for every crypto
change; and byte totals asserted as literals from contract §6. **Benchmarks are documentation.** They are
recorded in the closeout and they gate nothing: the repository has no `func Benchmark`, no bench target
and no `-bench` CI step, and a mean latency is not a p99 budget.

## 5. Program acceptance criteria

Each criterion is owned by exactly one phase and is verified at that phase's gate.

| AC | Criterion | Owner | Verification |
|---|---|---|---|
| **AC-PQ-1** | No accepted **authenticated daemon session** authenticates with a classical-only signature. One-shot and `plain` sessions are outside this population and say so | AG | Live session log plus a refusal test for each rejected construction |
| **AC-PQ-2** | A session negotiated under `0x02` depends on two independent key-agreement assumptions; a session under `0x01` claims exactly one | AH | Contract §5 KAT plus the low-order refusal table. Note honestly: no test proves independence — it is a design property; the tests prove the mixing is real and correct |
| **AC-PQ-3** | An identity key rotates with zero dropped sessions **and zero process restarts** on both ends | AI | Root-gated drill that asserts no PID change and no packet loss window |
| **AC-PQ-4** | Every identity carries an algorithm label and a validity window, enforced at authentication time | AI | Gate plus key-ring fuzz |
| **AC-PQ-5** | The evidence record reports the **observed** operation: negotiated suite, cipher policy, whether the pin was verified, actual seed inputs, module build and mode. Claims stay qualified; the string is golden-tested where it is produced (`internal/runner`), and `pkg/seedlayer/seedlayer_test.go:148` moves in the same change | AG, AH | Golden over the produced string; negative profiles for `plain`, unpinned, and standalone `seed-source` |
| **AC-PQ-6** | CI asserts the shipped artifact's module iteration (asserted equal to the pinned target **`v1.26.0`**, D-PQ17) read through `crypto/fips140.Version()`, the `GOFIPS140=v1.26.0` build setting read from `runtime/debug.BuildInfo` (verifiable offline with `go version -m <binary>`, which prints the recorded settings — on the pinned toolchain `build GOFIPS140=v1.26.0-cd900eea`, `build -tags=fips140v1.26` and `build DefaultGODEBUG=fips140=on`; the toolchain appends the module hash to the recorded `GOFIPS140` value, so a bare `v1.26.0` string is a prefix match, not a full-field one), FIPS mode at runtime, and lint — all in one step, never a skipped step reported as green. **`GODEBUG=fips140=only` is not the compliance mechanism**: upstream documents it as a best-effort mode for testing, assessment and debugging, not production use, so `make fips` (`Makefile:115`) is a posture *test* and the compliance selection is the build-time `GOFIPS140` setting | AG-prepare | Build-artifact assertion |
| **AC-PQ-7** | Handshake byte totals equal contract §6 exactly, as literals in the codec tests | AG, AH | `TestSuiteSizeTableAndHandshakeBytes` |
| **AC-PQ-7b** | Signature-flood cost is measured and recorded: verify/s at admission-cap saturation, RSS, and `refusals_dropped > 0` proving the counter is reachable | AG | Documented benchmark, run at closeout |
| **AC-PQ-8** | `SECURITY.md`, `USAGE.md`, `UPGRADING.md`, `README.md` and the PRDs state the post-change posture with no stale Ed25519, LegacyV2 or hybrid-mandatory text | all | Doc-truth sweep at each closeout |
| **AC-PQ-9** | A session negotiated under `0x02` whose authenticated key expires is closed with `state=revoked` at the next rekey | AI | The one criterion AH and AI share, since AH changes the derivation and AI changes the enforcement |
| **AC-PQ-10** | Every criterion maps to a named test in `TRACEABILITY.md`. The AC-token grep runs over **`SPEC-*.md` and the PRDs only** — never `TRACEABILITY.md`, which is a generated index whose rows contain those tokens by construction — and no `AC-*` token appears in Go source | all | Traceability check plus the grep scope, so the rule cannot fail open on its own output |
| **AC-PQ-11** | An obsolete peer learns why it was refused, in bytes that peer can actually read, and does not burn its reconnect budget on a permanent refusal. Asserted **per plane and per build generation**, because the two planes carry different bytes: the auth plane uses contract §8's cleartext reason record, which a pre-AG peer cannot read (a pre-AG peer disconnects and retries with no specific reason); the tunnel plane uses `handshake.go's` cleartext `errPacket`, which the auth plane does not have. **Distinguishable-forgery clause**: every refusal asserted on either plane must be shown not to be confusable with an unrelated failure — a peer receiving the reason record must classify it as that reason and not as a network error | AG | Each row of contract §8's refusal table, driven from the plane that emits it, plus a v3 client against a v4 daemon on both planes |
| **AC-PQ-12** | A ring or pin file that fails to parse — truncated, unknown version, over the intake cap — fails **at admission, by name, before any connection is accepted**, on both the daemon and the client | AG-prepare, AI | The file-read path is the only gate, and it was unbounded when this criterion was written: the daemon read the ring with `os.ReadFile` (`internal/runner/status_server.go:262`), while the 1 MiB cap was enforced only on the anchor path (`internal/conf/audit.go:318-336`). The ceiling therefore needed a named bounded-read call site that can emit burrow's own refusal, per process, before the first accepted connection — which AG-prepare landed for the ring (`pkg/auth/load.go`, `MaxKeyRingBytes`, `ErrKeyRingOversize`); the pin-file read still awaits the identity-lifecycle phase |
| **AC-PQ-13** | A QKD-sourced key never appears **alone** in any derived key: removing it from the derivation changes every derived value, and a suite negotiated without QKD derives byte-identically to the same suite with QKD unavailable and declined | AJ | KAT pair with and without the QKD input, plus the derivation ordering rule in contract §5 |
> **Program prerequisite, added by round-2 review.** Log assertions across this program assert
> quantities a scheduler owns (how many lines arrived, in what order, through a bounded queue). The
> tree already carries the fix for exactly this class of flake — `TestRekeyFailureReconnects`
> (`cmd/burrow/dial_test.go:1269-1344`, `main_test.go:1907-1921`), where an exactly-once assertion
> became a "> 1 plus cross-check" and a `waitForLog` helper replaced fixed sleeps. That remediation
> is an in-phase failure per `PHASE-WORKFLOW.md` §4 and must land **red → green before the AG-prepare
> gate**, and every log assertion in this program uses `waitForLog` predicates rather than
> `time.Sleep`. See `burrow-specs/REVIEW-PQ-2026-12-09.md` §11.3.

## 6. Rulings

All rulings were put to the owner and decided on 2026-12-09. The full text of each decision, with
its consequences, is in `../../burrow-specs/REVIEW-PQ-2026-12-09.md` §10; this table is the index.

| ID | Question | Decision |
|---|---|---|
| **D-PQ9** | Must hybrid X25519 run under `fips140=only`? | **No.** Two suites: `0x01` FIPS-operable, `0x02` hybrid not. Hybrid becomes opt-in and AH changes shape |
| **D-PQ8** | Does QKD stay in AH? | **No.** New phase **AJ** with a two-ended QKD mode: negotiated on the hello, both ends fetch, key IDs exchanged, failure agreement |
| **D-PQ14** | Split AG at the activation boundary? | **Yes.** AG-prepare (toolchain, module pin, offline credential tooling, goldens, no wire change) then AG-activate (v4 on, `LegacyV2` gone, v1 rings refused) |
| **D-PQ10** | Read-compat for v1 rings? | **Refuse at load**, naming the client and the expected algorithm. Migration is offline, per key holder |
| **D-PQ11** | Close semantics for revocation and expiry | **Raw close, non-zero client exit, never reconnects**, reason visible client-side |
| **D-PQ12** | Rotation continuity | **True zero-downtime rotation is funded**: identity hot-swap on both ends, transport survives, no process restart. *(Owner overrode the recommendation; cost and risk accepted.)* |
| **D-PQ13** | Client `SIGHUP` collides with reload | **Distinct client reload control**; `SIGHUP` keeps its teardown meaning; a reloaded pin file must authorize the next reconnect |
| **D-PQ4** | One master seed split, or two files? | **One seed, split with `crypto/hkdf`** — not `pkg/expand`, which is not a module-approved KDF |
| **D-PQ1 / D-PQ2 / D-PQ3** | v4 vs v3; signature level; co-signature lifetime | v4 replaces v3 and `LegacyV2` is deleted; **ML-DSA-87 only**; both algorithms required until the first tag |
| **D-PQ6** | Unpinned dialing | Own **`[Server] InsecureUnpinned`** key — a *client* conf key, because a client conf refuses a `[Daemon]` section outright (`internal/conf/conf.go:914-920`) — with its own refusal line, and every session reports `pinned=true|false`. Never inherits `[Tunnel] Experimental`. (Review §10 wrote `[Daemon]`; that name is unreadable from the process that needs it.) |
| **D-PQ7** | FIPS module | Pin a **named module** in AG-prepare and assert it from the toolchain (AC-PQ-6). The earlier wording — "certified module, `GOFIPS140=v1.26.0`" — is contradicted by the toolchain: on go1.27.1, `$GOROOT/lib/fips140/certified.txt` reads `v1.0.0-c2097c7c` and `inprocess.txt` reads `v1.26.0`, so selecting `v1.26.0` selects the **in-process, uncertified** module. **The target value in this row is RETIRED by ruling D-PQ17 (2026-12-09)**: `v1.0.0-c2097c7c` cannot run ML-DSA (`crypto/mldsa` returns `mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0`, measured on go1.27.1), which is the signature the whole program ships, and leaving `GOFIPS140` unset selects **no** module at all (`fips140.Enabled()` reports false and `fips140.Version()` reports `latest`). The assertion discipline introduced with this row survives with one relaxation: assert the module from the artifact, paste the alias table rather than requiring `certified.txt` to name the pinned module (on go1.27.5 the `certified` alias resolves to `v1.0.0-c2097c7c`, which would hold the gate red forever), fail red with a named cause, never skip-green. What changed is only the literal: **`v1.26.0`**, which is CMVP-certified as of certificate #5581. Either way the build asserts the selected module name and the runtime mode; a "certified" claim requires this toolchain's `certified.txt` to name it, and CI fails red with a named cause when the host lacks the pinned toolchain — never skip-green |
| **D-PQ17** | FIPS compliance target, reversed | **Go >= 1.27.5 with `GOFIPS140=v1.26.0`** (owner ruling 2026-12-09, on the orchestrator's recommendation, reversing the value adopted in D-PQ16). Evidence, measured on go1.27.1 with a throwaway probe outside the repo: `GOFIPS140=v1.0.0` → `mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0`; `GOFIPS140` unset → `fips140.Enabled() == false`, `fips140.Version() == latest`, i.e. no approved module; `GOFIPS140=v1.26.0` → module `v1.26.0` in use and ML-DSA-87 operational. Upstream `go.dev/doc/security/fips140` records module v1.26.0 as CMVP-certified (certificate #5581, CAVP A8028), frozen from Go 1.26 and available from **Go 1.26.12, Go 1.27.5 and Go 1.28**, with "Implemented ML-DSA" first in its change list; module v1.0.0 (certificate #5247) has no ML-DSA. Go 1.27.1 ships an *earlier iteration* of v1.26.0 (`inprocess.txt` = `v1.26.0`), and Go 1.27.5 ships a newer one (`inprocess.txt` = `v1.26.0-cd900eea`), so the pin requires the patch bump to get the assessed iteration. **Measured on go1.27.5 after installing it:** `GOFIPS140=certified` → `Version() == v1.0.0` and ML-DSA **unavailable**; `GOFIPS140=inprocess` or `v1.26.0` → `Version() == v1.26.0` and ML-DSA available; `latest` → module in use, ML-DSA available, `Version()` reports the alias `latest`; unset → `Enabled() == false`. Per `$GOROOT/lib/fips140/README.md` these files only *define aliases* — `certified.txt` is what the word `certified` resolves to — and on go1.27.5 the `certified` alias still resolves to `v1.0.0-c2097c7c`. **This AC therefore cannot require `certified.txt` to name `v1.26.0`, and does not**: it asserts the selected module, the build setting, and a verbatim paste of the alias table, and records the alias gap as a named compliance caveat whose trigger is the day a Go patch resolves `certified` to `v1.26.0` — at which point the operator-facing wording upgrades and the auditor is told. The wire contract already stated this at `pq-wire-contract-2026-12-09.md:74`. Two side effects recorded because they are real: from module v1.26.0 the DRBG draws on a CPU-jitter entropy source that consumes **32 MiB of BSS**, and FIPS mode costs up to **2x** on some ephemeral key types (relevant to AH's ephemeral X25519 and rekey cost). Also corrected with this ruling: the API is `crypto/fips140.Version()` — this toolchain exports `Enabled`, `Enforced`, `Version`, `WithoutEnforcement` and **no `ModuleVersion`**, so every earlier reference to `fips140.ModuleVersion()` was naming a function that does not exist |
| **D-AG2** | What does a pinned client hold? | Pin the **full 2,624-byte bundle**. The SHA-384 fingerprint is a label, not a key. The presentation-mode bit is on the hello **and** inside the signed transcript |
| **D-AI1** | Identity selector in AG | **Deferred to AI.** AG's grammar is selector-free. AI introduces it additively and publishes the digest vector |
| **D-AG3** | Which hello do one-shot stdio peers use? | **v3.** No identity exchange, so nothing to sign. Mixed-version one-shot interop is in AG-activate's gate |
| **D-AH1-D-AH4** | QKD key ceiling, failure mode, config surface, status fields | Deferred with QKD to AJ. Only the derivation-parameterization half of PQR-05 stays in AH |
| **D-LC1** | Where expiry and revocation are enforced | Gate authentication **and** every rekey, judged at ring load, expose `enforce_after` per session; no session-killer timer |
| **D-LC2** | Clock semantics and skew | Half-open `not_before <= now < not_after`; fixed ±5-minute tolerance applied outward on both ends; the daemon wall clock is authoritative and named in every refusal; ring and pins must return one verdict per clock position |
| **D-LC3** | Does a pin carry expiry? | Pin `not_after` is checked at handshake and reported at reload, **not** re-checked at rekey |
| **D-PQ16** | Round-2 owner decisions | The owner directed the program to **proceed with the orchestrator's recommendations** on every decision round 2 left open, ruling them all on 2026-12-09: FIPS compliance target `v1.0.0-c2097c7c` (D-PQ7); `D-LC4`'s 96/48 confirmed as derived values with enforcement named as new bounded-read code (`AC-PQ-12`); `AH-D8` naming as recommended (`x25519_ephemeral`, per-dial/serve suite with `0x01` default, daemon allowlist conf key, unknown values refused by name); `AH-D9`'s `0x02` rekey layout **and** ephemeral erasure; `AH-D10` chaining on `0x02` only with `0x01` byte-identical to AG; `D-AJ3` poll 250 ms / fetch deadline 2 s; `D-AJ4` fail-closed with an explicit named degrade; `D-AJ5` reuse with `QKDKeyMaxBytes` dropped; `D-AJ6` additive at `StatusVersion = 2`; `D-AJ7` **No** (strictly two-ended); `D-AJ8` **drop** the far-side-visibility claim for v1; plus the per-phase items (AG-prepare D3/D4/D5, AG-activate D1/D2/D3) | Recorded in each owning spec's decision table with the AC that moves if a ruling is later overturned | The program had exhausted what evidence could decide on its own: every remaining item was a preference (names, numbers an operator sets, how much observability to buy), and each carries a witness AC so a reversal is a bounded edit rather than a redesign | | **D-LC4** | Ring and pin file size ceiling | **Corrected and owner-confirmed 2026-12-09 (D-PQ16); the numbers stand, the rationale behind them did not.** Documented ceilings stay **96 single-key clients / 48 overlap pairs** per file, derived from an encoded-entry cost of ~10,680 B per key and ~21,291 B per two-key overlap pair — a figure round 2 had already shown to double-count the bundle, and AG-prepare's implementation confirmed it by measuring the real intake: a canonical v2 entry is 5,346 B of compact JSON and an overlap pair 10,693 B, so the byte-derived ceilings are 196 and 98, not 98 and 49 (the hex-encoded 2,624-byte bundle is 5,248 characters per key, and the program figure for "one key" was the size of a pair). Against the 1 MiB cap the documented 96/48 therefore sit near half the byte-derived headroom and stay as the owner-confirmed **operational** ceilings; what enforcement implements is the byte cap plus a refusal that names the count, not a client count, so the correction must not be read as licence to halve the cap. What round 2 actually found is that **nothing bounded the ring read at the time**: the daemon then read it with unbounded `os.ReadFile` (`internal/runner/status_server.go:262`, also `internal/runner/keyring_holder.go:117`); the bounded reads AG-prepare landed are `internal/runner/status_server.go:264` via `auth.ReadKeyRingBounded`, the cap checked on the audited-bytes path at `:285` via `auth.CheckKeyRingBytes`, and the reload path at `internal/runner/keyring_holder.go:120`, while `maxAnchorBytes = 1 << 20` (`internal/conf/audit.go:20`) is enforced on the *anchor-governance* path via `io.LimitReader` in `openAnchorFile` (`internal/conf/audit.go:318-336`). So "reuse the existing audited cap" is a change to make, not a property to assume: AG-prepare must route the ring and pin reads through a bounded read at a named call site that can emit burrow's own refusal (byte count + cap), the ceiling is a **derived constant** with the measured per-entry cost recorded beside it rather than a literal in prose, and the boundary is asserted at ceiling−1 accepted / ceiling refused through the real intake. A refused reload retains the previous generation. Owner confirmation of 96/48 stands |
| **D-LC5** | How fast revocation takes effect | `[Daemon] RevocationEnforce = load` (default, evict at reload) or `next-rekey` |
| **D-LC6** | Expiry warning window | `--expiry-warn 30d`, warn-only, never a refusal |
| **D-PQ15** | Can rotation be zero-downtime *and* retire the old key? | **No — zero downtime wins.** "Zero downtime" is scoped to the add and hot-swap steps; retirement leaves the routine runbook and old keys age out on their own `not_after`. `--retire` stays an explicit compromise-response action that closes the sessions still on that key with the reconnectable `key rotated` reason. A knob to choose evict-on-retire is deferred, not designed | A live session's authenticated identity is fixed at its handshake, so removing a key necessarily ends the sessions using it, and a restart gap is cleartext traffic without `--reconnect` | AI's runbook loses one step and gains `AC-AI-21`; a future evict-on-retire knob is a deferred item, not a v1 requirement |

**Three of these reshaped the program.** D-PQ9 made the hybrid suite optional, which is what allows a
FIPS-operable burrow to exist at all. D-PQ8 removed a whole subsystem from AH once review showed QKD
on the session path had no protocol rather than no feature. D-PQ12 accepted a real engineering cost
to make rotation genuinely non-disruptive, which turns AI's headline metric from a hope into a
deliverable.

### 6.1 Decisions taken by the orchestrator, **confirmed by the owner on 2026-12-09**

Four questions arrived as escalations with no authority to answer them. They were decided so the spec set
could close, and the owner confirmed all four on 2026-12-09 ("confirm"), so each now stands as a ruling
rather than a proposal. None is in code.

| ID | Decision taken | Why | Cost if overturned |
|---|---|---|---|
| C-1 (`AC-AI-5`, AI §4.2) | **No wire selector.** The client picks locally among its own keys; the server tries each *valid* key of the authenticated id in ring order and records which authenticated. The 8-raw-byte selector is an operator label with published vectors | Ruling D-AI1 deferred the selector to AI, but flight 1 is `version ‖ suite_flags ‖ id_len ‖ id ‖ mode` and the transcript excludes it (contract §§3, 4). Carrying it would re-open a grammar AG has just frozen — PQR-15 calls that a regression of `AC-AG-15` | Re-opening flight 1 for 8 bytes is a contract amendment and a fresh golden set |
| C-2 (`AC-AI-15`, AI §4.3) | The revocation and expiry closes reuse **contract §8's cleartext reason record** (≤32 ASCII bytes, then a raw close), owned by AG-activate and used by AI | D-PQ11 demands a client-visible reason; the frame format is frozen for the whole program, so the reason cannot ride the frame | If §8 is judged out of scope for closes, AI's client signal degrades to exit code plus local classification |
| D-PQ6 naming | `[Server] InsecureUnpinned`, not `[Daemon]` | A client conf refuses a `[Daemon]` section outright (`internal/conf/conf.go:914-920`); review §10's name is unreadable from the only process that needs it | Naming only — no protocol effect |
| D-LC1–D-LC6 values (`AC-AI-2`, `AC-AI-16`) — **confirmed as written** | Concrete values recorded in §6 above: enforce at admission and every rekey with `enforce_after` exposed, ±5 minutes on both ends with the daemon wall clock authoritative, pin expiry checked at handshake and not re-checked at rekey, ring size ceiling 96/48 against the 1 MiB cap — values confirmed; round 2 corrected the *mechanism*, since the ring read is unbounded today and the cap lives on the anchor path, `[Daemon] RevocationEnforce = load | next-rekey`, `--expiry-warn 30d` warn-only | These are the numbers the review demanded be pinned; leaving them abstract is how ACs become unfalsifiable | Different values change tests and runbooks, not the protocol |

**The last open question is closed (C-3 → ruling D-PQ15).** D-PQ12 funds live signer replacement with no
restart, but a live session's authenticated identity is fixed at its handshake, so retiring the old key
necessarily ends the sessions still authenticated by it. The owner chose zero downtime over retirement:
*"then let's continue with zero downtime rotation for now. We may make this an option in the future if we
want the key retiring."* AI's rotation runbook therefore ends at the hot swap — retirement is out of the
routine path, old keys age out on their own `not_after`, and a session whose key aged out is refused at its
next rekey with a **reconnectable** close and re-authenticates on the new key. Explicit `--retire` remains
for compromise response and is the one action that ends sessions on purpose (`AC-AI-21`). No ruling is
outstanding anywhere in the spec set.

## 7. Program success metrics

* **Posture:** 100% of accepted authenticated daemon sessions authenticate post-quantum. Measured
  from a live fleet sample, zero classical-only acceptances (AC-PQ-1).
* **Cost:** handshake bytes equal contract §6 to the byte (AC-PQ-7), and the signature-flood cost is
  recorded rather than assumed (AC-PQ-7b). p99 latency is reported at closeout as documentation, not
  as a gate.
* **Lifecycle:** one rotation, both ends, zero dropped sessions and zero restarts, with the test
  asserting the PID (AC-PQ-3).
* **Claims:** the evidence record describes what a session actually did (AC-PQ-5), and CI proves the
  shipped artifact carries the module it claims (AC-PQ-6).
* **Review posture:** zero blocker and zero high findings open at the AI closeout.

## 8. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Auth payload grows 3.7× pinned, 5.3× presented | Slower handshakes on lossy links; higher pre-auth memory under a flood | Contract §6 makes the growth explicit and pinned by tests; admission cap and handshake budget already exist; AC-PQ-7b measures the CPU cost rather than assuming it |
| No compatibility window for v1 rings | Every operator migrates at the AG-activate upgrade | Chosen deliberately (D-PQ10): a window that cannot authenticate anything is worse than a clear refusal. `UPGRADING.md` carries the offline export procedure, and AC-AI-14 lets an operator check a ring before deploying it |
| D-PQ12 hot-swap is a new runtime mechanism | A subtle live-state bug in the middle of a security feature | AC-AI-3 asserts PID unchanged **and** no packet loss, so a restart cannot silently satisfy it |
| Two suites means two fleet populations | `0x02` sessions are opt-in, so the hybrid claim may cover few sessions | AC-PQ-5 restricts every suite claim to sessions that actually negotiated it |
| Client-ID membership oracle (T8) | An unauthenticated peer can probe ring membership and link cleartext identifiers | Accepted in AG-activate and stated in `SECURITY.md`; AI's selector design must not widen it |
| QKD deferral could read as QKD being dropped | A QKD deployment loses its expected benefit | Phase AJ is named, dated, and in the charter, not a backlog item |
| Review findings regress during implementation | A fixed contract drifts back | Remediation note in each child PRD maps every finding to the AC that now covers it; re-review before each SPEC is written |

## 9. References

**Governing documents:** `pq-wire-contract-2026-12-09.md` (bytes, fields, transcript, totals,
population, refusal) · `../../burrow-specs/REVIEW-PQ-2026-12-09.md` (findings PQR-1 to PQR-36 and the
owner rulings in §10) · `../../burrow-specs/PHASE-WORKFLOW.md` (spec, ruling, lane, gate, closeout).

**Source facts this program rests on** (all read at HEAD, 2026-12-09):

* `pkg/auth/auth.go:42-111` — v3 field sizes and domain labels; `:261` uses the seed directly as the
  Ed25519 key (the reason v1 rings cannot authenticate under AG); `:334`, `:395`, `:558`, `:569` —
  Ed25519 sign and verify; `:491` ephemeral ML-KEM-1024; `:686` `transcript()` has no nonces; `:779`
  `hkdf.Key(sha512.New384, sharedSecret, nil, "burrow:session:v3", 32)` — salt nil
* `pkg/auth/keyring.go` — `Entry` `:15-21`, `KeyRing` `:25-26` (one key per id), `ParseKeyRing` `:117`,
  `ringObjectSchema` `:188`, `IdentityFingerprint` `:683`
* `pkg/tunnel/datakey_v3.go:11-19,62-66` — the tunnel nonces salt the data-key root, a different
  derivation from the session seed
* `pkg/tunnel/rekey.go:84-85` — rekey messages carry **no** signature field; `:722` per-epoch
  ML-KEM; `:1408-1422` `deriveRekeySeed` with `info = "burrow:rekey:v1" ‖ uint32BE(epoch) ‖ binder`
  and no chaining of the previous epoch seed; `rekeyNonceSize = 32` (`:69`)
* `pkg/expand/expand.go:136-149` — `HMAC-SHA256(seed, prev ‖ info ‖ uint64BE(counter))` from counter
  0, no Extract step: a sound PRF, not a module-approved KDF
* `pkg/tunnel/aesgcm.go:15` — 32-byte AEAD key; `pkg/tunnel/serve.go:96` `refuseFixedSeedOTP`
  (fail-closed precedent); `internal/runner/evict.go:178-200` `ringEvictReason`, `:385` raw-close
  precedent; `internal/runner/daemon_lifecycle.go:319-323` installs the ring watcher (reloads the ring only);
  `internal/conf/audit.go:20` `maxAnchorBytes = 1 << 20`
* `internal/runner/stamp.go:172-187` and `internal/runner/daemon_run.go:628-639` — where the
  compliance profile is actually produced; `pkg/seedlayer/seedlayer_test.go:148` pins `"cnsa-2.0"`
* `cmd/burrow/up.go:211-216` `withClientSIGHUP` (client `SIGHUP` = teardown);
  `internal/iface/session_establish.go:140-158` (pin change refused across reconnect);
  `internal/secretfile/secretfile.go:77-79` (temp-file publish, no `MkdirAll`)
* Go standard library: `crypto/mldsa` (FIPS 204; `MLDSA87PublicKeySize` 2592,
  `MLDSA87SignatureSize` 4627, unavailable under module v1.0.0, available in v1.26.0, CMVP #5581);
  `crypto/ecdh/x25519.go:37,69,86` — X25519 refused under `fips140=only`, and the low-order guard is
  an all-zero check only
* `USAGE.md:105,115,313,320,770,838-849,865,875,1330-1332`
* `PRDs/prd-qkd-pqc-layering-2026-11-16.md:84,254,270` — the deferral this program closes

## Changelog

| Date | Version | Change |
|---|---|---|
| 2026-12-09 | 0.1 | Program charter drafted from the 2026-12-09 quantum-resistance assessment. Pre-review |
| 2026-12-09 | 0.2 | Remediated against the four-lane adversarial review and the owner's rulings. Added Phase AJ (D-PQ8) and the AG-prepare/AG-activate split (D-PQ14); made `0x01`/`0x02` optional-hybrid the structural decision (D-PQ9) and moved all byte-level definitions into the new contract; added the expand-vs-HKDF row to the crypto inventory; scoped the threat model's population and added T8 (membership oracle); rewrote R4 around the actual profile producer and R6 to forbid benchmarks as verifiers; replaced AC-PQ-5/-6/-7 with assertions that can fail and added AC-PQ-7b/-9/-10/-11; §6 replaced with the owner-ruled table, five D-LC items left open; D-PQ12 recorded as an owner override |
| 2026-12-09 | 0.3 | Owner closed the spec set: the four §6.1 orchestrator decisions were confirmed as written (no wire selector; contract §8 reason record; `[Server] InsecureUnpinned`; D-LC1–D-LC6 values), and C-3 was resolved as new ruling **D-PQ15** — zero-downtime rotation is scoped to the add and hot-swap steps, retirement leaves the routine runbook, and a future evict-on-retire option is deferred. Added the D-PQ15 row to §6, marked §6.1 confirmed, and closed the open-question note |
| 2026-12-09 | 0.4 | Round-2 re-review applied: `D-PQ7` corrected against the toolchain on this host (`certified.txt = v1.0.0-c2097c7c`, `inprocess.txt = v1.26.0`) and the FIPS compliance target left as an open owner question; `D-LC4`'s 96/48 figures kept as derived values, with the real defect named — the ring read is unbounded today (`status_server.go:262`) and the 1 MiB cap applies only to the anchor path; §3.1 records the bit-4/bit-6 demand-bit allocation; `AC-PQ-10`'s token grep scoped away from the generated `TRACEABILITY.md`; `AC-PQ-11` rewritten to assert refusal per plane and per build generation with a distinguishable-forgery clause; added `AC-PQ-12` (ring/pin parse failure at admission) and `AC-PQ-13` (a QKD key is never alone in a derivation); the `waitForLog` prerequisite recorded above §6. Owner rulings `D-PQ15` (zero-downtime rotation) closed the last open round-1 question |
| 2026-12-09 | 0.5 | Owner closed the round-2 decisions by directing the program to proceed with the recommendations, recorded as new ruling **D-PQ16**: FIPS compliance target `v1.0.0-c2097c7c` (so `GOFIPS140` stays unset and a move to `v1.26.0` is a charter amendment), `D-LC4`'s 96/48 confirmed with enforcement named as new bounded-read code, `AH-D8`/`AH-D9`/`AH-D10` and `D-AJ3`–`D-AJ8` ruled as recommended (including dropping AJ's far-side-visibility claim), and the per-phase items in `SPEC-AG-prepare.md` (D3/D4/D5) and `SPEC-AG-activate.md` (D1/D2/D3). Toolchain and status rows updated; `AC-PQ-6` now names the asserted module literal. **No open owner decisions remain and still no code has been written** |
| 2026-12-09 | 0.6 | **D-PQ17**, a reversal, applied before the first line of implementation: the FIPS compliance target moves from `v1.0.0-c2097c7c` to **module `v1.26.0` with `GOFIPS140=v1.26.0` on Go >= 1.27.5**, because module v1.0.0 refuses ML-DSA (`mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0`, measured here) and an unset `GOFIPS140` selects no module at all (`Enabled() == false`, `Version() == latest`). Module v1.26.0 is CMVP certificate #5581 and ships from Go 1.26.12 / 1.27.5 / 1.28; Go 1.27.1 carries an earlier iteration, which is what made the earlier `certified.txt` reading misleading. `AC-PQ-6` re-pointed at `v1.26.0` and given an offline witness (`go version -m` prints `GOFIPS140`, `-tags=fips140v1.26`, `DefaultGODEBUG=fips140=on`); the distinction recorded between the build-time `GOFIPS140` selection and `GODEBUG=fips140=only`, which upstream documents as a test/assessment mode; the API name corrected to `crypto/fips140.Version()` (`fips140.ModuleVersion()` does not exist); and the 32 MiB BSS jitter-entropy and up-to-2x ephemeral-key costs recorded. Round 2 and the D-PQ16 rulings were applied by the orchestrator without independent re-review because every writer lane died on provider connection errors |
| 2026-12-09 | 0.7 | AG-prepare's implementation landed (tracks AGP1-AGP6, AGP7-AGP8 alongside) and corrected one number in this charter: `D-LC4`'s ~10,680 B per key / ~21,291 B per pair per-entry cost was measured at the real intake as 5,346 B and 10,693 B, which is what the round-2 contract review had recomputed — the program figure counted the bundle hex twice, so the byte-derived ceilings are 196 and 98 clients rather than 98 and 49. The owner-confirmed documented ceilings of 96 single-key clients / 48 overlap pairs stand unchanged as operational limits, because what the code enforces is the 1 MiB byte cap with a refusal naming the count and the cap, never a client count. Also recorded: `make wire-freeze`'s filter was inert in CI (`eval` on a justification string containing prose died before `grep`, and `|| true` reported success), now repaired and self-guarding, and the retroactive sweep it made possible found no wire-byte change among the sixteen unjustified touches it named |
| 2026-12-10 | 0.8 | Documentation-truth remediation (review findings L4-6, L4-7, L4-9, L4-10): frontmatter status and version brought in line with the landed AG-prepare implementation and the D-PQ17 reversal (target `v1.26.0`, `GOFIPS140=v1.26.0` on Go >= 1.27.5); `AC-PQ-6`'s offline witness corrected to the form the toolchain records — `go version -m` prints `build GOFIPS140=v1.26.0-cd900eea`, because the toolchain appends the module hash, so a bare `v1.26.0` string is a prefix match, not a full field; `D-LC4`'s unbounded-read clause updated to the bounded reads AG-prepare landed (`status_server.go:264` via `auth.ReadKeyRingBounded`, cap checked at `:285` via `auth.CheckKeyRingBytes`, reload at `keyring_holder.go:120`); operator docs (`README.md`, `USAGE.md`, `PROJECT-OVERVIEW.md`), `SPEC-AG-prepare.md` and the v4 PRD corrected likewise |
