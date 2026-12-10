---
type: prd
project: burrow
feature: "Phase AH: hybrid key agreement"
status: remediated per adversarial review 2026-12-09 — owner rulings complete (all §6 rulings applied, §6.1 confirmed, C-3 resolved as D-PQ15); no code written
author: Daniel Eagy
created: 2026-12-09
last_updated: 2026-12-09
version: "0.3"
approvers: []
tags: ["#prd", "#burrow", "#pqc", "#hybrid", "#x25519"]
---

# PRD: hybrid key agreement (Phase AH)

> **Parent:** `prd-post-quantum-program-2026-12-09.md`. This PRD owns Phase AH and depends on Phase
> AG being merged (it rides suite `0x02` on the v4 wire AG introduces). Diagrams:
> `PRDs/diagrams-post-quantum-2026-12-09.md` §4.
>
> **Byte authority:** `./pq-wire-contract-2026-12-09.md` (frozen). This PRD cites it by section and
> never restates its figures. Where the two disagree, the contract wins.

## Overview

| Field | Value |
|---|---|
| Problem | The session secret rests on one assumption: the ML-KEM-1024 shared secret. A KEM break — cryptanalytic, implementation, or a future downgrade of FIPS 203 — means total loss of confidentiality for every recorded session, with no fallback in the derivation |
| Solution | **Opt-in suite `0x02`** combining X25519 with ML-KEM-1024 into one session seed through HKDF (contract §5), on both the initial handshake **and** every rekey epoch. Per ruling D-PQ9 the hybrid is not mandatory: suite `0x01` (ML-KEM-1024 only) stays operable under `GODEBUG=fips140=only`; `0x02` is not, because the FIPS module refuses X25519 |
| Users affected | Operators who need the secret to survive one primitive failing; operators running under a FIPS-only build, who keep `0x01` and see `0x02` refused by name |
| Component owner | `pkg/auth` (handshake derivation), `pkg/tunnel` (rekey derivation and per-suite rekey sizes), `internal/runner` (per-session compliance evidence), `cmd/burrow` |
| New dependencies | None. `crypto/ecdh` is stdlib |
| Estimated effort | **Medium.** The QKD portion moved to Phase AJ (D-PQ8); what remains is the suite `0x02` fields, the rekey KDF fix and chaining, per-suite sizes, and their goldens |
| Rollback | Reversible: suite `0x01` (AG) and `0x02` (AH) coexist. §7 defines the client suite, the server allowlist, the minimum-security policy, and the exact rollback order. A `0x02` client cannot reconnect to a rolled-back `0x01` daemon |
| Status | Remediated per two reviews; **all owner rulings decided 2026-12-09** (charter §6/§6.1, D-PQ15 on rotation, and charter D-PQ16 closing `AH-D8` naming, `AH-D9` rekey layout plus erasure, `AH-D10` chaining scope). No code written |

## 1. Problem statement

### 1.1 The single-assumption secret

Today the session seed is exactly one KEM output away from the wire:

```
sessionSeed = HKDF-Extract(salt = nil, IKM = kemSharedSecret)["burrow:session:v3"] → 32 B
```

(`pkg/auth/auth.go:779`, and the same construction inside rekey at `pkg/tunnel/rekey.go:1408`.)

The seed then feeds the whole tunnel: the handshake MAC key (`handshake.go:226`), the nonce-salted
data-key root (`pkg/tunnel/datakey_v3.go:19`), and every rekey epoch's keys. So:

* **T3 is open with no mitigation.** Whoever recovers `kemSharedSecret` — a break in ML-KEM-1024, a
  flaw in the stdlib implementation, or a future standardization reversal — recovers every session
  ever recorded under that scheme. There is nothing else in the IKM to fall back on.
* **The rekey epoch inherits it.** Each epoch runs a fresh ML-KEM round and derives from that alone.
  `deriveRekeySeed` (`pkg/tunnel/rekey.go:1408-1422`) does not chain the previous epoch's seed, so
  there is no recovery path after a session-key leak either.

### 1.2 Why a hybrid and not a replacement

"Post-quantum" alone is not the goal; surviving a single failure is. The standard construction mixes
a post-quantum KEM with a classical key exchange so that the secret requires breaking **both**:

* ML-KEM breaks → X25519 still holds (classical ECDH, ~128-bit, no known quantum attack below
  O(2¹²⁸) with a plausible gate count).
* X25519 breaks → ML-KEM-1024 still holds.

X25519 is a hedge against a **classical** break of ML-KEM, not a second quantum backstop: an adversary
with a quantum computer that can break ML-KEM-1024 can equally attack X25519. No document in this
program may describe the X25519 contribution as a quantum backstop (contract §5, PQR-16). This is the
same reasoning behind hybrid TLS deployments, and burrow already has the mixing point: HKDF takes an
IKM, and one IKM can be a concatenation.

## 2. Goals and success metrics

### Goals

1. **G-AH-1.** The session seed depends on two key-agreement contributions in the fixed order the
   contract fixes (contract §5). KDF sensitivity is proven by KAT; session acceptance requires a valid
   ECDH exchange. These are separate tests, and neither a KAT nor a substitution test proves
   independence, so no claim here says one does.
2. **G-AH-2.** Every rekey epoch is hybrid too, derived through the same parameterized helper as the
   handshake (contract §5, AC-AH-4/4b).
3. **G-AH-3.** *retired by ruling D-PQ8 — QKD leaves AH and becomes Phase AJ.*
4. **G-AH-4.** The change is a suite value, not a protocol version: v4 stays the version, `0x02`
   carries the layout (R1, R2; contract §1).
5. **G-AH-5.** Handshake and rekey stay within the contract's byte budgets, asserted as codec-test
   literals (contract §6), not measured by a benchmark — the repository has zero `func Benchmark`, no
   bench target, and no `-bench` CI step (PQR-22). Latency is closeout documentation only.

### Success metrics

* A KDF-sensitivity KAT: zeroing either contribution of `0x02` changes the session seed; session
  acceptance is tested separately and demands a valid ECDH exchange.
* Every observed `0x02` session reports two shared inputs; hybrid claims are restricted to observed
  `0x02` sessions (contract §1, rule R4).
* Under `GODEBUG=fips140=only`: a real handshake **and** a real rekey succeed on `0x01`, and `0x02`
  is refused by name. `0x02` handshake and rekey are exercised in the mode that suite claims.
* Rekey growth per suite asserted by per-suite goldens (contract §5), never by a stopwatch.

### Non-Goals

* Replacing ML-KEM-1024 with something else, or adding ML-KEM-768.
* Signatures and identity (AG) and lifecycle (AI).
* Making the hybrid mandatory (ruling D-PQ9 says otherwise).
* QKD in any form — source selection, fail mode, key caps, status fields, and the session-path QKD
  protocol all belong to Phase AJ (§4.3).
* Multi-round or continuous key agreement beyond the existing rekey cadence.

## 3. User stories

* **Long-horizon operator.** As an operator whose traffic must stay secret for 20 years, I want the
  session secret to survive an ML-KEM break, so that a bad Tuesday in cryptanalysis is not a total
  loss of every recording.
* **FIPS-only operator.** As an operator running `GODEBUG=fips140=only`, I want suite `0x01` to keep
  working and `0x02` refused by name with the mode named, so a compliance build never silently
  downgrades to a suite it cannot run.
* **Security reviewer.** As a reviewer, I want the derivation written as one contract table with
  domain labels and exact byte order, and goldens pinned to it, so that I can prove both inputs
  really reach the seed rather than being accepted and dropped.
* **Developer.** As a developer, I want the rekey path to share the derivation code with the
  handshake, so that the two cannot drift into different hybrid constructions.

## 4. Proposed solution

### 4.1 Suite `0x02`: what changes on the wire

v4 framing and the AG signature scheme are untouched. The field layout of all four auth flights,
including the per-suite X25519 public values, is contract §3; this PRD does not restate it. Two
requirements belong to AH itself:

* **Per-suite sizes, not single globals.** `rekeyMsgInitSize` and `rekeyMsgReplySize` are single
  global constants today, so per-suite sizing has no home in the code. They must become per-suite
  values so one build can rekey a `0x01` and a `0x02` peer concurrently (PQR-06, contract §5).
* **The old figures were wrong.** `rekeyNonceSize` is 32, not 16 (`pkg/tunnel/rekey.go:70`, formulas
  at `:84-86`, pinned by `TestRekeyMessageSizes`), so the 0.1 draft's 1589/1621 rekey numbers were
  arithmetically wrong. The correct per-suite figures are the contract §5 table; cite it, do not
  copy it.

Sizes come from the suite table, never from a length constant at a call site (R2).

### 4.2 Derivation

All derivation inputs — session-seed IKM order and salt, rekey salt, info shape — are contract §5.
AH's obligations on top of the contract:

* **One shared derivation helper, explicitly parameterized.** The helper serves both session and
  rekey derivation and takes `epoch` and `binder` explicitly. The rekey info string keeps its current
  shape, `info = "burrow:rekey:v1" ‖ uint32BE(epoch) ‖ binder`
  (`pkg/tunnel/rekey.go:1408-1422`), and the salt stays `nonceI ‖ nonceR`. A helper that flattens the
  info string still satisfies "identical output for identical inputs" while making epoch-N and
  epoch-M keys collide for equal nonces and stopping the binder from binding anything — which is why
  AC-AH-4 alone is insufficient and AC-AH-4b exists (PQR-05).
* **Forward-recovery chaining is a real derivation change.** `deriveRekeySeed` today derives from the
  KEM secret alone and does **not** chain the previous epoch's seed. Chaining it (contract §5) changes
  derivation semantics in `pkg/tunnel` even though no wire byte changes. Say so plainly in the
  closeout: this is not a no-op refactor.
* **The rationale for hybrid rekey, stated correctly.** Rekey messages are already sealed under the
  session key in force (`pkg/tunnel/rekey.go:9-11`), so a hybrid **first** handshake already
  protects every later epoch from a passive recorder — "otherwise epoch N is weaker than epoch 0" is
  false as written. The real gain is recovery **after** a session-key leak, which the chaining above
  provides (review §5).
* **Low-order refusal enumerates all eight values.** `crypto/ecdh` errors only on an all-zero shared
  secret, so six of the seven low-order u-coordinates return a **nonzero** secret drawn from at most
  eight values; a check limited to the all-zero vector silently degrades the hybrid to ML-KEM plus
  three bits (PQR-16, contract §5). AC-AH-3 is the full eight-value table.

### 4.3 Out of scope → Phase AJ

Per ruling D-PQ8, QKD leaves AH entirely and becomes its own phase, **AJ**, which will specify a
two-ended QKD mode, key-ID exchange, key confirmation, and failure agreement. Nothing here is
silently lost; each deferred item is named:

* **PQR-12** — QKD on the session path has no protocol at all (no mode field, no key-ID exchange, no
  key confirmation; a one-sided timeout leaves peers deriving from different IKMs). AJ owns the fix.
* **The QKD halves of PQR-30** — client-side visibility of QKD state moves with the phase.
* **Configuration surface** — `[Tunnel] QKDSource` / `--qkd-source`, `[Tunnel] QKDFailMode` /
  `--qkd-fail-mode`, `QKDKeyMaxBytes`, `--qkd-file`, `--qkd-api`, `--qkd-channel`: deleted from this
  PRD (rulings D-AH1–4 deferred with D-PQ8, except the PQR-05 KDF parameterization, which stays in AH
  and is binding via contract §5).
* **Status fields** — `qkd_channel`, `qkd_key_id`, `qkd_failures` move to AJ (ruling D-PQ8).
* **The ETSI 32-byte-cap finding** — the ETSI adapter hard-caps a key at 32 bytes
  (`pkg/etsi/etsi.go:49-58`), so the proposed 64 KiB cap was unreachable; AJ must design intake
  against the real adapter limit.
* **Threat T6** moves to AJ with the rest of the QKD threat surface (review §0).
* **AC-AH-6 through AC-AH-9** are retired below, ID kept.

### 4.4 Alternatives considered

| Option | Why not |
|---|---|
| Wait for ML-KEM breaks to matter and do nothing | T3 has no mitigation today, and recordings made now are the ones at risk later |
| Replace ML-KEM with X25519 | Loses post-quantum confidentiality — a step back from the current posture |
| Concatenate seeds after the fact (two HKDFs, XOR the outputs) | Two derivations to keep in sync and no single-extract binding; one IKM is simpler and standard |
| TLS-style hybrid KeyShare in a negotiation | burrow has no negotiation by design (contract §1); a fixed suite byte buys the same safety for less surface |
| Make the hybrid mandatory (D-AH1, as drafted in 0.1) | Rejected by ruling D-PQ9: the FIPS module refuses X25519 — `crypto/ecdh` `GenerateKey`, `NewPrivateKey` and `NewPublicKey` each return "use of X25519 is not allowed in FIPS 140-only mode" when `fips140only.Enforced()` (`$GOROOT/src/crypto/ecdh/x25519.go:38-40,50-52,70-72`), so a mandatory hybrid would fail the standing `make fips` gate |

## 5. Technical considerations

### Architecture impact

| Package | Change |
|---|---|
| `pkg/auth` | Suite `0x02` entries per contract §3; X25519 via `crypto/ecdh`; combined IKM per contract §5; eight-value low-order refusal; the X25519 contribution gets its own named evidence field (PQR-28) |
| `pkg/tunnel` | Shared derivation helper taking `epoch` and `binder` explicitly (contract §5); previous-epoch chaining; per-suite rekey size constants replacing the single globals; rekey wire tests regenerated |
| `internal/runner` | Compliance evidence comes from `runner.ComplianceProfile` (`internal/runner/stamp.go:172-187`, reported at `internal/runner/daemon_run.go:628-639`) — never from `pkg/seedlayer`, and never a profile inferred from cipher policy alone; it reports the per-session observed suite (PQR-13) |
| `internal/conf` | Client suite selection, server suite allowlist, and the minimum-security policy; unknown values refused at intake |
| `cmd/burrow` | Suite advertisement on `serve`/`dial`; refusal text names the suite and the mode, never key material |

### Dependencies

`crypto/ecdh` (stdlib, X25519), `crypto/hkdf` and `crypto/sha512` (already used). No new modules, no
new third-party code. `pkg/etsi` is no longer an AH dependency (QKD moved to AJ).

### Performance impact

No acceptance criterion depends on a benchmark (PQR-22): the repository has zero `func Benchmark`
declarations, no bench target, and no `-bench` CI step, so a benchmark result is a number in a log and
nothing fails when it drifts. Byte budgets are structural assertions — codec-test literals equal to
the contract §6 table. Latency is closeout documentation with environment and raw output. The
qualitative expectation stands: X25519 is roughly an order of magnitude cheaper than ML-KEM-1024
encapsulation, so the handshake cost delta is small. Rekey remains bounded by the existing
`rekeyMaxDuration` and `rekeyMaxBytes`.

### Technical risks

| Risk | Mitigation |
|---|---|
| Low-order X25519 point silently reduces the hybrid to one assumption plus three bits | Eight-value refusal table (AC-AH-3), hostile-peer test, stdlib error propagated where it fires |
| Rekey drifts from the handshake derivation, or flattens epoch/binder | One explicitly parameterized shared helper; AC-AH-4 (identical output for identical inputs) plus AC-AH-4b (seed varies with epoch and binder) |
| Suite `0x02` accepted by a peer that mishandles the extra fields | Per-suite goldens; strict fixed-width reads; a `0x01`-only daemon refuses `0x02` by name (AC-AH-14) |
| FIPS-only build advertises `0x02` it cannot run | Refusal names the suite and the mode; real handshake and rekey per suite in the mode that suite claims (contract §1, D-PQ9) |

## 6. Design and UX

* **Two compliance claims, stated separately** (contract §1, rule R4): `0x01` is the suite that stays
  operable under `GODEBUG=fips140=only`, and its compliance wording is **exactly** the string the
  daemon already produces — `runner.ComplianceProfile` returns
  `"CNSA 2.0 key-establishment/symmetric (partial: HMAC-SHA256 KDF/MAC, Ed25519)"` for the `aesgcm`
  policy (`internal/runner/stamp.go:179-182`, verified). The suite is therefore **not** a "CNSA 2.0
  suite": the KDF and the signatures are outside the claim, and the KDF in the data-key path is
  burrow's own `expand` construction (`pkg/expand/expand.go:136-149`, feeding `pkg/tunnel/aesgcm.go:190`,
  `handshake.go:636`, `rekey.go:1435`) rather than an approved one — moving it to `crypto/hkdf` is a
  named, separate piece of work, not something AH claims. No module-validated claim is made by either
  suite until charter D-PQ7's open question (which FIPS module is the compliance target) is answered.
  `0x02` carries the hybrid claim, classical hedge included, with no module claim asserted, and a
  deployment may claim the hybrid property only for observed `0x02` sessions.
* **Evidence fields stay distinct** (PQR-28): the X25519 contribution has its own named evidence
  field, separate from the ephemeral KEM fingerprint (`pkg/auth/auth.go:169-176,409-416`) and from
  the long-term identity fingerprints. One test populates all fields with deliberately different
  values and asserts each output line reports the right one.
* **Status reports what was observed** (PQR-13): the per-session observed suite comes from
  `runner.ComplianceProfile`, not from cipher policy alone and not from `pkg/seedlayer`.
* **Error text names the failure and the remedy.** A FIPS-only build asked for `0x02` refuses per
  contract §1, naming the suite and the mode, and does not fall back.
* **No surprises in the defaults.** `0x02` is opt-in; a build that does not advertise it behaves as
  AG.

### Accessibility requirements

No GUI. All new state is exposed as plain-text status fields and one-line log messages without key
material (R5).

## 7. Release strategy

### Rollout plan

1. `SPEC-AH.md` reissued with the decided rulings (review §10) — binding, not to be re-litigated.
2. Suite `0x02` sizes and X25519 helpers with KATs (no wire change beyond contract §3).
3. Handshake derivation with combined IKM, goldens, fuzz.
4. Rekey amendment — the highest-risk step, done separately: parameterized helper, previous-epoch
   chaining, per-suite size constants, rekey goldens regenerated.
5. Compliance evidence: `runner.ComplianceProfile` reports the per-session observed suite; negative
   profiles tested (plain, unpinned, standalone `seed-source`, build without a validated module).

### Feature flags

Suite `0x02` is the flag: a build that does not advertise it behaves as AG. A FIPS-only build
refuses `0x02` by name (contract §1).

### Rollback plan

Define, before any rollback: the **client suite** each client offers, the **server allowlist** of
admitted suites, the **minimum-security policy**, and the **exact rollback order** (review §5). Test
all four old/new pairings — `0x01` and `0x02` clients against `0x01` and `0x02` daemons. Hybrid
claims are restricted to observed `0x02` sessions. Note plainly: a `0x02` client **cannot reconnect**
to a rolled-back `0x01` daemon, so the daemon rolls back only after `0x02` clients are retired or
re-pointed at `0x01`. Each step is a config change, not a migration.

## 8. Resolved decisions

| Question | Decision | Rationale | Impact |
|---|---|---|---|
| Hybrid partner | X25519 via `crypto/ecdh` | Classical, cheap, stdlib, well-characterised | Adds per-suite fields, one scalar multiply |
| Suite posture | `0x02` is opt-in, `0x01` stays mandatory-operable (D-PQ9) | The FIPS module refuses X25519; a mandatory hybrid fails the standing gate | Two suites, two compliance claims, tested separately |
| Combination point | One HKDF over a concatenated IKM, fixed order (contract §5) | Standard, single extract, keeps the AG salt binding | Fixed byte order becomes part of the spec |
| Rekey | Hybrid too, same parameterized helper, plus previous-epoch chaining | Rekey messages are already sealed under the session key in force (`rekey.go:9-11`), so the gain is recovery after a session-key leak, not epoch-N-vs-epoch-0 strength | Derivation change in `pkg/tunnel`; no wire change |
| Protocol version | Stay on v4, new suite `0x02` | The agility mechanism AG built is doing its job | Two suites to test, one version to document |
| QKD role | Deferred to Phase AJ (D-PQ8) | No session-path QKD protocol exists (PQR-12); a two-ended design is its own phase | All QKD surface removed from this PRD (§4.3) |

## 9. Owner rulings — decided 2026-12-09 (review §10; binding)

| ID | Ruling as it lands on AH |
|---|---|
| D-PQ9 | Two advertised suites with distinct claims. `0x01` = ML-KEM-1024 only, operable under `fips140=only`; `0x02` = ML-KEM-1024 + X25519, not operable in that mode. Hybrid is no longer mandatory. A FIPS-only build refuses `0x02` by name. Require a real handshake **and** a real rekey for each advertised suite, in the mode that suite claims |
| D-PQ8 | QKD leaves AH and becomes Phase AJ (two-ended mode, key-ID exchange, key confirmation, failure agreement). `AC-AH-6..9` and the QKD configuration and status surface move with it; threat T6 moves with it |
| D-AH1–4 | Deferred with D-PQ8 — **except** the PQR-05 KDF parameterization, which stays in AH and is binding via contract §5 |
| D-PQ5 | Deferred with D-PQ8 (`qkd-fail-mode` belongs to AJ's failure agreement) |

## 10. Acceptance criteria

| AC | Criterion | Verification |
|---|---|---|
| AC-AH-1 | Suite `0x02` emits exactly the contract §3 bytes, both directions, handshake and rekey | Byte goldens in `pkg/*/testdata/goldens/*.hex` inside `WIRE_PKGS`, so `make wire-freeze BASE=<main tip>` fails without a `JUSTIFIED` entry (PQR-32, contract §7). Deterministic codec fixtures only — production signatures are randomized and are not byte goldens |
| AC-AH-2 | KDF-sensitivity KAT: the session seed changes when *either* shared secret changes (contract §5). Session acceptance is a separate test demanding a valid ECDH exchange; an invalid exchange is refused. No criterion claims that a KAT or substitution test proves independence | Split KAT and acceptance tests; the 0.1 claim "zeroing one still yields a session" is removed (review §5) |
| AC-AH-3 | A peer sending any of the eight low-order X25519 values is refused by name — the full eight-value table, including the six whose shared secret is nonzero and predictable; the stdlib error is propagated where it fires | `TestX25519LowOrderPeerKeysRefused` (review §9 item 1); red witness recorded first |
| AC-AH-4 | Every rekey epoch derives through the one shared helper, which takes `epoch` and `binder` explicitly; identical derivation output for identical inputs | Unit test plus rekey goldens (contract §5) |
| AC-AH-4b | The rekey seed varies with epoch **and** with binder for identical IKM and nonces | `TestRekeySeedEpochAndBinderSeparation` (review §9 item 4); a helper that flattens the info string fails this |
| AC-AH-5 | X25519 public keys are inside the signed transcript (contract §4): mutating either breaks verification, per signature | Per-signature mutation matrix over the signed message |
| AC-AH-6 | *retired by ruling D-PQ8 — QKD source selection moved to Phase AJ* | — |
| AC-AH-7 | *retired by ruling D-PQ8 — QKD fail mode moved to Phase AJ* | — |
| AC-AH-8 | *retired by ruling D-PQ8 — the QKD key cap moved to Phase AJ* | — |
| AC-AH-9 | *retired by ruling D-PQ8 — the QKD fetch deadline moved to Phase AJ* | — |
| AC-AH-10 | `burrow status` reports the per-session observed suite and the seed inputs on a live session, produced by `runner.ComplianceProfile` (`stamp.go:172-187`, `daemon_run.go:628-639`), not by cipher policy alone and not from `pkg/seedlayer` (PQR-13). The QKD status fields are retired by ruling D-PQ8 | Status socket test; negative profiles (plain, unpinned, standalone `seed-source`) |
| AC-AH-11 | Handshake and rekey cost is documented at closeout with environment and raw output; no criterion depends on a benchmark, since the repository has zero `func Benchmark`, no bench target, and no `-bench` CI step (PQR-22). Byte budgets are codec-test literals equal to the contract §6 table | Size-table test (review §9 item 6); closeout note |
| AC-AH-12 | Program gate green, including `make fips` and `make fuzz`. Per D-PQ9: a real handshake **and** a real rekey succeed on `0x01` under `GODEBUG=fips140=only`, and on `0x02` in the mode that suite claims; the FIPS-only build refuses `0x02` by name | `PHASE-WORKFLOW.md` §3, verbatim; two-suite matrix run in both modes |
| AC-AH-13 | `USAGE.md`, `SECURITY.md`, `PROJECT-OVERVIEW.md`, `README.md` describe the hybrid derivation accurately, cite the contract rather than restating its figures, restrict hybrid claims to observed `0x02` sessions, and never call X25519 a quantum backstop | Doc-truth sweep plus citation gate |
| AC-AH-14 | One build handshakes and rekeys a `0x01` and a `0x02` peer concurrently with per-suite message sizes; a `0x01`-only daemon refuses `0x02` by name (PQR-06, PQR-21) | `TestRekeyUnderBothSuitesInOneBuild` (review §9 item 5); refusal test |
| AC-AH-15 | Bounded reads prove refusal-before-allocation: bytes consumed ≤ cap + slack, asserted as consumed-byte evidence, not a return value (PQR-21) | `io.LimitReader` bound; precedent `pkg/packet/mtu_boundary_test.go` |

## 11. References

* `./pq-wire-contract-2026-12-09.md` §1–§7 — the frozen wire and derivation contract; every figure cited, never restated
* `../../burrow-specs/REVIEW-PQ-2026-12-09.md` §0, §2 (PQR-04/05/06/12/16), §4 (PQR-13/21/22/28/32), §5, §10
* `pkg/auth/auth.go:779` (the current single-IKM derivation); `:169-176,409-416` (ephemeral KEM fingerprint — PQR-28)
* `pkg/tunnel/rekey.go:70,84-86` (`rekeyNonceSize` and the size formulas); `:9-11` (rekey messages sealed under the session key in force); `:1408-1422` (`deriveRekeySeed`, no previous-epoch chaining)
* `pkg/tunnel/datakey_v3.go:19` (seed → data-key binding, unchanged by AH)
* `internal/runner/stamp.go:172-187`, `internal/runner/daemon_run.go:628-639` (`runner.ComplianceProfile` production and reporting — PQR-13)
* `pkg/packet/mtu_boundary_test.go` (bounded-read precedent — PQR-21)
* `$GOROOT/src/crypto/ecdh/x25519.go:38-40,50-52,70-72` (X25519 refused under FIPS 140-only mode — PQR-04)
* `pkg/etsi/etsi.go:49-58` (the 32-byte ETSI key cap that made the old `QKDKeyMaxBytes` unreachable — deferred to AJ)
* `PRDs/diagrams-post-quantum-2026-12-09.md` §4 derivation before/after

## Changelog

| Date | Version | Change |
|---|---|---|
| 2026-12-09 | 0.1 | Phase AH drafted, including the rekey-hybrid requirement found while reading `rekey.go:84-85`. Pre-review |
| 2026-12-09 | 0.2 | Remediated per adversarial review 2026-12-09 and owner rulings (review §10). Hybrid became opt-in suite `0x02` with two separate compliance claims (D-PQ9, PQR-04); the QKD configuration surface, status fields, AC-AH-6..9 and the ETSI-cap finding were retired to Phase AJ (D-PQ8, PQR-12) behind a named out-of-scope section; the rekey KDF is now one explicitly parameterized helper with epoch and binder retained, plus AC-AH-4b (PQR-05); per-suite rekey sizes replace the wrong 1589/1621 figures and gain AC-AH-14 (PQR-06); the low-order AC now enumerates all eight values (PQR-16); false claims from review §5 were removed (session-acceptance vs KAT split, rekey rationale rewritten, fleet rollback defined with all four pairings); benchmarks were replaced by codec-test literals (PQR-22); compliance evidence now cites `runner.ComplianceProfile` (PQR-13); goldens moved to `testdata/goldens/*.hex` with randomized signatures excluded (PQR-32); the X25519 evidence field is named and distinct (PQR-28); bounded-read refusal-before-allocation added as AC-AH-15 (PQR-21). All figures now cite the frozen contract instead of being restated |
| 2026-12-09 | 0.4 | §6 compliance wording corrected: `0x01` is **not** described as carrying a CNSA 2.0 / validated-module claim. Its wording is now exactly what `runner.ComplianceProfile` returns — `CNSA 2.0 key-establishment/symmetric (partial: HMAC-SHA256 KDF/MAC, Ed25519)` (`internal/runner/stamp.go:179-182`) — with the data-key KDF named as burrow's own `expand` construction (`pkg/expand/expand.go:136-149` → `pkg/tunnel/aesgcm.go:190`, `handshake.go:636`, `rekey.go:1435`), a `crypto/hkdf` migration named as separate work, and no module-validated claim until charter D-PQ7's module question is answered. Rekey's "same stdlib `crypto/hkdf` construction" claim at §2 was **verified true** (`pkg/tunnel/rekey.go:1411-1423`) and left alone. Aligned with `SPEC-AH.md` 0.3 |
| 2026-12-09 | 0.3 | Owner closed the program rulings (charter §6.1 confirmed as written; C-3 resolved as D-PQ15). AH's scope is unchanged by both — the opt-in `0x02` suite and the derivation parameterization stand as written; QKD remains in Phase AJ |
| 2026-12-09 | 0.5 | Owner ruled the three AH items via charter **D-PQ16**: `AH-D8` — the naming surface as recommended (suite selected per dial/serve with `0x01` default, daemon allowlist conf key, unknown values refused at intake naming the value, evidence field `x25519_ephemeral`); `AH-D9` — the `0x02` rekey carries `encap(1568) ‖ x25519_pub(32)` / `ciphertext(1568) ‖ x25519_shared(32)` and the received ephemeral plus derived shared secret are erased once the epoch key exists, on both planes; `AH-D10` — previous-epoch chaining applies to `0x02` only, leaving `0x01` byte- and semantics-identical to AG with an AG-build ↔ AH-build interop test as the witness. AH's tracks are therefore all dispatchable. Aligned with `SPEC-AH.md` 0.4. **No code written** |
