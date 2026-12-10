---
type: prd
project: burrow
feature: "Phase AG: post-quantum authentication (protocol v4)"
status: remediated per adversarial review 2026-12-09 — owner rulings decided
author: Daniel Eagy
created: 2026-12-09
last_updated: 2026-12-09
version: "0.2"
approvers: [Daniel Eagy]
tags: ["#prd", "#burrow", "#pqc", "#mldsa", "#protocol-v4", "#auth"]
---

# PRD: post-quantum authentication, protocol v4 (Phase AG)

> **Parent:** `prd-post-quantum-program-2026-12-09.md`. This PRD owns Phase AG. Program rules
> R1–R6 and threat rows T1–T8 live there and bind this document (T8, the client-ID membership
> oracle, was added in the program PRD's 0.2 remediation). Diagrams:
> `PRDs/diagrams-post-quantum-2026-12-09.md` §2 and §3.
>
> **Binding source of truth:** `PRDs/pq-wire-contract-2026-12-09.md` — the frozen wire and
> derivation contract. It supersedes every byte count, field order, transcript field list, tag
> string and derivation that previously appeared in this document; this PRD **cites** it by
> section and never restates its numbers. Owner rulings are decided in
> `../../burrow-specs/REVIEW-PQ-2026-12-09.md` §10 and bind this document.

## Overview

| Field | Value |
|---|---|
| Problem | Client and server identity rest on Ed25519, which a cryptographically relevant quantum computer breaks. An active quantum adversary can impersonate either end at handshake time and read that session live |
| Solution | Protocol **v4**: the Ed25519-only exchange is replaced by the dual-signature identity of the frozen contract (contract §1–§2), suite `0x01` only, `LegacyV2` deleted, and the presentation-mode discriminator signed (D-AG2). Phase AG splits at the activation boundary into **AG-prepare** and **AG-activate** (D-PQ14), each independently green and rollbackable |
| Users affected | Every operator running authenticated `serve`/`dial`; integrators of `pkg/auth`; anyone with a key ring or a pin file |
| Component owner | `pkg/auth` (wire, crypto, key ring), `pkg/tunnel` (hello version only), `internal/runner`, `internal/secretfile`, `internal/conf`, `cmd/burrow` |
| New dependencies | None. `crypto/mldsa` and `crypto/hkdf` are stdlib (Go 1.27). `crypto/fips140` is already used |
| Estimated effort | **Medium–large: 12–18 focused AI hours, 3–5 sessions.** Largest share is the v4 codec plus goldens and the ring-schema migration |
| Rollback | Fully reversible **before the first tag**: v4 replaces v3 and v2 outright, so reverting the merge restores both. After the first tag this is a breaking change |
| Status | Remediated per the 2026-12-09 adversarial review; owner rulings decided. No code written |

## 1. Problem statement

### 1.1 Current state, read from source

The authenticated exchange (`pkg/auth/auth.go`, version byte 3) is:

| Step | Direction | Fields today |
|---|---|---|
| 1 | client → server | version 1 + id_len 1 + id + mode 1 |
| 2 | server → client | kemPub 1568 + challenge 32 + server identity key 32 |
| 3 | client → server | kemCT 1568 + client signature 64 |
| 4 | server → client | server identity key 32 + server signature 64 |

v3 totals are quoted only as the comparison baseline in contract §6; this document computes no
totals of its own (PQR-35). Every signature in that exchange is Ed25519 (`pkg/auth/auth.go:334,395,558`;
`:569` signs the server proof — pinning is a different site, `:382-395`). The client's proof of
possession is its signature over the transcript, verified against the ring key for its ID; the
server proves itself with the key it presents in step 2 and the signature in step 4.

Consequences:

* **T2 is open.** Ed25519 falls to Shor. A quantum-active adversary at handshake time forges either
  direction, terminates both KEM exchanges, and reads that session live. Recordings stay
  confidential because the seed never depends on a signature; live sessions do not.
* **The claim is already qualified in public.** The evidence record prints the partial-CNSA string
  (`internal/runner/stamp.go:172-187`, reported at `internal/runner/daemon_run.go:628-639`; the
  literal is pinned by `pkg/seedlayer/seedlayer_test.go:148`), and the QKD/PQC PRD states that full
  CNSA 2.0 is not claimed without ML-DSA-87 (`PRDs/prd-qkd-pqc-layering-2026-11-16.md:84,270`).
* **Two soft doors sit beside it.** `[Daemon] LegacyV2 = true` admits pre-v3 clients with no server
  liveness nonce and no identity binding in the client signature, and `dial --insecure-unpinned`
  admits sessions with no server authentication at all (T7).
* **No agility exists.** `Entry.PublicKey` is `ed25519.PublicKey` (`pkg/auth/keyring.go:19`; `:16`
  is a comment), the in-memory holder is one key per ID (`:25`), the on-disk schema permits only
  `id/public_key/tun_ip/tun6_ip` (`:121-128,188-196`), and the parser hard-codes the 32-byte length
  (guard `:151`, error `:152`). The algorithm is inferred from byte length, so the next migration
  would repeat this one (R2).

### 1.2 Why now

* **The primitive is in the stdlib.** Go 1.27 ships `crypto/mldsa` (FIPS 204), so the stdlib-only
  rule holds. Under module v1.0.0 `crypto/mldsa` returns errors, so the FIPS pin matters
  (ruling D-PQ7): certified module v1.26.0, Go ≥ 1.27.5, asserted as a build artifact (AC-AG-12).
* **v3 is untagged.** No released burrow pins v3 (`pkg/tunnel/datakey_v3.go:39`). Replacing v3 today
  is a spec change; after the first tag it is a fleet migration. LegacyV2's removal is already
  scheduled for that same first tag, so the two windows are the same window (D-PQ1).

## 2. Goals and success metrics

### Population rule (D-AG3) — stated once, binding everywhere

**v4 applies to authenticated daemon sessions only.** One-shot stdio seed-file peers have no
identity exchange and **keep the v3 tunnel hello**; mixed-version one-shot interop tests are part
of the AG-activate gate. Every phrase "accepted session" in this document means *accepted
authenticated daemon session* unless it says otherwise.

### Goals

1. **G-AG-1.** Every accepted authenticated daemon session authenticates with the contract's dual
   signature: both algorithms must verify; there is no either-of mode (contract §2, rule R3).
   Ed25519 remains as a co-signature (D-PQ3), never as the sole proof.
2. **G-AG-2.** The algorithm set is named explicitly on the wire and in every key file, and unknown
   identifiers are refused. Nothing infers an algorithm from a byte length (R2).
3. **G-AG-3.** `LegacyV2` is gone (D-PQ1). Unpinned dialing is an explicit, named client-side
   opt-in (`[Server] InsecureUnpinned`, D-PQ6), and **every session reports `pinned=true|false`**
   in the startup line and in status — the daemon cannot know whether a client pinned, so this
   document never says "the daemon requires a pin" (PQR-24).
4. **G-AG-4.** One identity master seed still produces every long-lived key, split with
   **`crypto/hkdf`** (D-PQ4, contract §2). `pkg/expand.ExpandWithInfo` is a homemade construction
   (`pkg/expand/expand.go:136-149`), not a module-approved KDF; deriving an ML-DSA seed through it
   would void the compliance claim (review §5).
5. **G-AG-5.** Handshake payload bytes equal the per-suite byte table of contract §6, asserted as
   literals in a codec test. Latency (p99) is closeout documentation only: the repository has zero
   `func Benchmark`, no bench target, and no `-bench` CI step, so no benchmark can be an acceptance
   control (PQR-22).

### Success metrics

* 100 % of accepted authenticated daemon sessions report `sig_alg` naming both algorithms in
  `burrow status`.
* Explicit v2 and v3 peers are driven against the daemon on both the auth plane and the tunnel
  hello and refused by name — a v4-only soak proves nothing about refusal (review §5).
* Handshake byte counts asserted against contract §6 in tests; measured latency recorded in the
  closeout with environment and raw output (documentation, not acceptance).
* `make fips` green with `GOFIPS140=v1.26.0` and `GODEBUG=fips140=only`.
* Every new failure mode carries a red witness test observed before the fix went green (R6).

### Non-Goals

* Suite `0x02` (the X25519 hybrid) — Phase AH. AG implements `0x01` and **refuses `0x02` by name**
  (D-PQ9). `0x01` is the suite a `GODEBUG=fips140=only` build will accept; `0x02` is not operable
  in that mode and no AG text may describe X25519 as anything but a classical hedge (PQR-04,
  PQR-16, contract §1).
* The identity selector — deferred to Phase AI (D-AI1). AG's grammar is selector-free; PQR-15 and
  PQR-31 are retired for this phase.
* Key rotation, expiry, and the full-suite CNSA claim — Phase AI. QKD — deferred to its own phase
  AJ (D-PQ8).
* Changing the frame format, netinfo record, or rekey opcodes (contract §7). Rekey keeps its
  session-MAC protection and carries **no** identity signature (`pkg/tunnel/rekey.go:9-11,80-83`),
  so AG leaves the rekey wire byte-identical.
* Post-quantum confidentiality, which is already provided by ML-KEM-1024.
* Negotiation. One declared suite, refused on mismatch; a client never retries at a lower suite
  (contract §1, D-PQ1, R2).
* Migrating one-shot stdio peers — they keep the v3 tunnel hello (D-AG3).

## 3. User stories

* **Security-conscious operator.** As an operator protecting traffic past 2035, I want every
  authenticated daemon session proved by a post-quantum signature, so that a future quantum
  adversary cannot impersonate my server into my client.
* **Compliance owner.** As a reviewer, I want the algorithm named in the config and the evidence
  record, so that I can verify the CNSA 2.0 statement instead of trusting a README.
* **Operator mid-upgrade.** As an operator with 40 clients, I want the ring migration to be an
  offline, per-holder, scripted step with a named error for every mistake, so that an upgrade does
  not turn into 40 simultaneous failed handshakes and no client seed ever reaches the daemon host
  (D-PQ10, PQR-03).
* **Developer.** As a developer, I want one place that maps a suite identifier to key, signature,
  and message sizes, so that adding a suite later is a registry entry rather than another protocol
  version (contract §1; review PQR-14).
* **Reviewer.** As a reviewer, I want the v3 and v2 paths deleted rather than kept behind a flag, so
  that the "weaker admitted session class" cannot silently persist (R4).

## 4. Proposed solution

### 4.1 Suite identifier: the agility mechanism

The suite byte, its echo, and the `suite_flags` discriminator are defined by **contract §1** and
are not restated here. AG's obligations:

* **AG implements suite `0x01` only** (D-PQ9). `0x01` is the default and the only suite a
  `GODEBUG=fips140=only` build will accept; a FIPS-only build asked for `0x02` refuses with the
  mode named and does not fall back (contract §1).
* **A daemon refuses a suite it does not implement by name** (contract §1); there is no ordering,
  preference list, or fallback.
* **Registry vs build-supported set** (contract §1; review PQR-14): the suite *registry* (documented
  identifiers) is separate from the set a build supports. `suite_flags` bits 0–3 cap the registry
  at 16 suites; a 17th suite requires a new version byte. Because AH's change lands on a new suite
  rather than a new version, v4 is the last auth protocol version this program needs — later
  algorithm changes are registry entries, which is what R2 exists to buy.

### 4.2 One master seed, two algorithm keys

Ruling **D-PQ4** (decided): the identity stays **one master seed**, split into the two algorithm
keys with **`crypto/hkdf`** exactly as contract §2 specifies (domain labels and call shapes are in
the contract; this document does not restate the derivation). `pkg/expand` is ruled out: it is a
homemade PRF construction (`pkg/expand/expand.go:136-149`), not a module-approved KDF, so an
ML-DSA seed derived through it would not come from an approved RBG or KDF and would void the
compliance claim (review §5).

Consequences the operator sees:

* `identity-keygen --out` and `server-keygen --out` keep writing the unchanged master-seed file,
  mode 0600, published through `internal/secretfile`, with the unchanged `sha384sum` out-of-band
  check (contract §2). The rotation story does not grow.
* The `.pub` file becomes the **public bundle** (contract §2), with a sidecar line naming the
  suite. The identity fingerprint is SHA-384 over the bundle — a **human-readable label only**, not
  a verification key (D-AG2).
* Losing the one seed compromises both schemes at once — which is one rotation either way, and the
  reason AI's overlap window matters more than splitting the file.

### 4.3 v4 handshake — pointer to the frozen contract

The auth flights, their field order, and the signed transcript are defined by **contract §3 and
§4** and are deliberately not reproduced here (PQR-01, PQR-35). What this PRD binds:

* **The transcript signs only values that exist at signing time.** The earlier draft signed the
  tunnel handshake nonces, which the tunnel handshake produces *after* authentication — at signing
  time they do not exist, so v4 had no implementable first message (PQR-01). Contract §4 lists what
  is in `T` and what is explicitly not (no tunnel nonces, no session seed, no selector).
* **Both peers sign the same string with role-separated domain tags** (contract §4), preserving the
  client/server signer separation v3 already has (`pkg/auth/auth.go:105-107`). A single shared tag
  would discard that separation (PQR-14).
* **Presentation mode is authenticated.** The client asserts key-presentation-requested via
  `suite_flags` bit 7 on the hello, the server echoes the flags in its first reply, and the echo is
  inside the signed transcript; when presentation is omitted, the transcript binds
  `SHA-384(bundle)` computed from the client's own pin file, so an on-path attacker cannot flip the
  bit without breaking both signatures (contract §1, §4; D-AG2; PQR-02). The pin file holds the
  **full bundle**, so a pinned client always has a verification key (D-AG2).
* **The grammar is selector-free** (D-AI1): no `key_id` field on the wire, none in the transcript,
  and no selector-dependent mutation case in AG. AI owns the selector, its width, and its test
  vector.
* **Byte budgets** are the literals of contract §6, asserted in a codec test (AC-AG-1, AC-AG-11).
  Pinning saves exactly two bundle presentations (contract §6); any document quoting a different
  saving has counted one presentation (PQR-35).

### 4.4 Key ring schema v2, and v1 rings refused at load

```json
{
  "clients": [
    {
      "id": "laptop",
      "alg": "ml-dsa-87+ed25519",
      "public_key": "<hex-encoded public bundle, contract §2>",
      "tun_ip": "10.66.0.2",
      "tun6_ip": "fd66::2"
    }
  ]
}
```

* `alg` is **required**; a missing or unknown value refuses the ring, naming the client ID and the
  value. `Entry` gains an algorithm field and `ed25519.PublicKey` becomes an opaque byte slice plus
  a suite (`pkg/auth/keyring.go:17-22`).
* **A v1 ring is refused at load** (D-PQ10, decided), naming the client, the expected algorithm,
  and the expected size. There is **no read-compat window** — ruling D-AG1 (one-release read
  compat) is deleted. A compat loader would have to infer the algorithm from a 32-byte length (R2
  forbids it) and would authenticate nothing: the v1 Ed25519 key is not the key a v4 build derives
  from the same seed, and the v1 ring holds no ML-DSA keys at all (`pkg/auth/keyring.go:26`,
  schema `:188-196`) — a clean startup banner followed by a 100 % failure rate (PQR-03).
* **Migration is per-holder and OFFLINE** (D-PQ10): each client exports its public bundle from its
  own seed using the offline credential tooling (AG-prepare), the operator collects the bundles,
  and rebuilds the ring. **Client seeds never reach the daemon host** (PQR-03).
* **Ring-version × build compatibility matrix** (PQR-21). The ring has no `version` field, so shape
  is detected by field absence — which is why every cell below gets a defined verdict and a test,
  including the undefined combinations. Rows are the detected ring shape; columns are the build:

| Detected ring shape | Pre-AG build (v3 auth) | AG-activate build | AI build |
|---|---|---|---|
| **v1** — 32-byte Ed25519 keys, no `alg` | loads; Ed25519-only auth (today's behavior) | **refused at load**: `client "<id>": v1 ring — expected alg "ml-dsa-87+ed25519", expected 2,624-byte bundle, got <size>-byte key` (D-PQ10) | refused at load — same text; AI does not reintroduce a compat window |
| **v2** — current schema (`id/public_key/tun_ip/tun6_ip`), no `alg` | loads (today's schema) | **refused at load**: `client "<id>": ring entry missing required "alg"; this build admits only "ml-dsa-87+ed25519"` (R2 — no inference from length) | refused at load — same text |
| **v3** — carries `alg`, contract-§2 bundle | **refused at load**: strict parser rejects the unknown `alg` field, naming the field and the client (`pkg/auth/keyring.go:121-132`) | loads; authenticates with the named algorithm | loads; AI adds validity fields additively without breaking it |

  Undefined combinations are pinned, not left open: a **v1-shaped ring carrying an `alg`** is
  refused by AG at component validation — the label says `ml-dsa-87+ed25519` but the key is a
  32-byte Ed25519 key, so the refusal names the client and the size/algorithm mismatch (PQR-21's
  "undefined and unfuzzed" case becomes a table-driven test with a seeded crasher). A **v2 ring
  read by an AI build** is the same refusal as the AG column: AI extends validity, it does not
  relax the `alg` requirement.
* **Enrollment validation is the stdlib public-key parser plus per-component validation, never a
  known-answer test** (PQR-18): a ring holds a key, not a signature from its private counterpart,
  so a test-vector signature verifies only under the vector's own key and would reject legitimate
  clients in production. KATs belong in tests (AC-AG-4), not in enrollment.
* **Production signatures are randomized and are not byte goldens**; only deterministic codec
  fixtures are (PQR-32, contract §7).
* The strict parser keeps its guarantees and learns the new key names: unknown fields, duplicate
  keys, and case variants stay refused (`pkg/auth/keyring.go:121-132`), so the property that a
  reviewer reading the file sees exactly what the daemon authenticates survives the schema change.
* **Ring growth has a stated ceiling** (PQR-27): audited reads of governance and pin files are
  capped at `maxAnchorBytes = 1 << 20` (`internal/conf/audit.go:20`). A 40-client ring with
  contract-§2 bundles is ≈ 209,920 B of hex before JSON overhead, and full overlap doubles it to
  ≈ 419,840 (PQR-27). Those are **hex-only** bounds and overstate what intake actually counts: a
  ring entry also carries its selector, algorithm, validity fields and TUN addresses, ≈ 10,680 B of
  compact JSON per key and ≈ 21,291 B per overlap pair (AI PRD §4.1) — **measured at implementation as 5,346 B and
  10,693 B**, the program figures having counted the bundle hex twice, so the byte-derived headroom is 196 and 98
  clients; what intake enforces is the 1 MiB byte cap with a refusal naming the count and the cap, and the
  operational ceiling stays
  **96 single-key clients or 48 overlapping pairs** (ruling D-LC4, confirmed by the owner
  2026-12-09) — the one number the preflight and the refusal text print. AG states that maxima,
  runs the migration preflight **through the
  daemon's own audited intake** and reports the exact byte count it will see, and refuses oversize
  with a named error naming the byte count and the cap (AC-AG-17).

### 4.5 Policy changes in the same cut

* **Delete `LegacyV2`** (D-PQ1) — the conf key, the daemon field, the flag, the v2 code path, and
  the docs. A client speaking v2 or v3 gets a named refusal with the peer's version; the refusal is
  not configurable. A stale `LegacyV2` key in a conf is refused at load naming the key; the
  refusal-message grep gate is scoped to exclude the did-you-mean/retired-key hint table
  (`internal/conf/conf.go:367-382`, review PQR-21).
* **Unpinned dialing is a client-side opt-in** (D-PQ6, decided): `[Server] InsecureUnpinned` — its
  own conf key and its own refusal line. It must **not** ride on `[Tunnel] Experimental`, which
  already unlocks `otp`/`plain` (`internal/conf/conf.go:745-749,782`; PQR-24): a cipher exception
  silently granting an unauthenticated server identity is exactly the weakest-admitted-class
  problem R4 exists to prevent. It is a `[Server]` key because client `up` reads `[Server]` and
  requires `ServerKey` today (`internal/conf/conf.go:983-989,1131-1135`), and a client conf refuses
  a `[Daemon]` section outright (`internal/conf/conf.go:914-920`). **Every session reports
  `pinned=true|false`** in the startup line and in status; the daemon cannot know whether a client
  pinned, so no document says "the daemon requires a pin" (PQR-24).
  RESOLVED by the orchestrator, 2026-12-09: **`[Server] InsecureUnpinned` binds.** Review §10's
  `[Daemon] InsecureUnpinned` wording contradicts the code it cites — a client conf refuses a `[Daemon]`
  section outright (`internal/conf/conf.go:914-920`), so that name is unreadable from the only process
  that needs it. The program PRD §6 row carries the same correction.
* **Refusal volume policy** (PQR-25): every new refusal class states who sees it, once per what,
  and whether it is terminal. Version refusals aggregate per source and reason through the bounded,
  droppable queue — e.g. `peer version=3 refused x41, first=…, last=…` — rather than one inline
  line per peer (`internal/runner/auth_admission.go:236-240,254-258`). `refusals_dropped` stays
  visible in status (`internal/runner/status_server.go:105-109`), and a documented line states what
  a dropped refusal record means for the operator.
* **Evidence record** (PQR-13): the compliance profile is produced by `runner.ComplianceProfile`
  (`internal/runner/stamp.go:172-187`, reported at `internal/runner/daemon_run.go:628-639` and by
  `cmd/burrow/seed_source.go:176-186`) — **not** by `pkg/seedlayer` (the previously cited
  `seedlayer.go:53,92` are a comment and a struct field). The profile must reflect **observed
  operation**: the operation performed, the negotiated suite, the cipher policy, whether the peer
  identity was verified against a configured pin, the actual seed inputs, and the module build and
  mode — never cipher policy alone (a standalone `seed-source` run establishes no session). Each
  suite carries its own compliance claim (rule R4; contract §1): the hybrid property may be claimed
  only for observed `0x02` sessions, which AG never runs. `pkg/seedlayer/seedlayer_test.go:148`
  pins the exact literal `"cnsa-2.0"` and is updated inside the same AC that changes the profile
  (AC-AG-16).
* **Client-visible version refusal** (contract §8; PQR-20): AG-activate sends up to 32 bytes
  of cleartext ASCII reason, then a raw close, before any v4 parsing. A client charges zero
  reconnect attempts **only** when it understood the refusal record; an unknown close stays
  classified `rejected` and keeps charging the budget. The AC covers the full matrix: v3 client ×
  v4 daemon, v4 client × v3 daemon, and both downgrade directions.

### 4.6 Alternatives considered

| Option | Why not |
|---|---|
| Keep v3, add ML-DSA behind a flag | Two auth wire layouts alive at once, and the weaker class is still admitted (R4) |
| One-release v1-ring read-compat window (old ruling D-AG1) | Deleted by D-PQ10: the v1 Ed25519 key is not a v4-derived key, so a compat window admits sessions that cannot authenticate (PQR-03) |
| ML-DSA-87 alone, drop Ed25519 | Loses the T4 hedge: a single implementation break ends authentication. The co-signature is the cheapest insurance in the program (D-PQ3 keeps it until the first tag) |
| Hybrid Ed25519 + ML-DSA *key* (one combined key, one signature) | Non-standard, unverifiable against FIPS 204, and no cheaper than two signatures |
| Negotiate the suite | Adds a downgrade surface for a fleet of one algorithm; explicit-but-static covers the agility need (R2, contract §1) |
| Hash-based signatures (SPHINCS+) | Larger signatures and keys for a smaller win; ML-DSA-87 is the CNSA 2.0 Level V choice and is in the stdlib (D-PQ2) |

## 5. Technical considerations

### Phase split (D-PQ14, decided)

| Phase | Scope | Wire behavior |
|---|---|---|
| **AG-prepare** | Go ≥ 1.27.5 toolchain + `GOFIPS140=v1.26.0` pin (module iteration, build metadata, runtime mode, and lint asserted in **one** CI step — D-PQ7); the `internal/secretfile` error-text fix; offline per-holder credential tooling; `pkg/*/testdata/goldens/*.hex` fixtures | **None.** No default wire change (contract §7) |
| **AG-activate** | v4 on; `LegacyV2` deleted; v1 rings refused at load; docs switched; mixed-version one-shot interop tests (D-AG3) | Auth flights 1–4, tunnel hello version byte (authenticated daemon sessions only), key-ring schema (contract §7) |

### Architecture impact

| Package | Change |
|---|---|
| `pkg/auth` | Suite table (sizes, domain labels, verify functions — all per contract); v4 codec; one-master-seed split via `crypto/hkdf`; ring schema v2; delete the v2 path |
| `pkg/tunnel` | Hello version byte for **authenticated daemon sessions only**; one-shot stdio seed-file peers keep the v3 tunnel hello (D-AG3); `datakey_v3.go` keeps its v3 binding for the seed → data-key path (unchanged by AG; contract §5 keeps session seed and data-key derivation separate) |
| `internal/runner` | Drop LegacyV2 wiring; `pinned=true|false` reporting; aggregated refusal lines through the bounded queue; status fields `sig_alg`, `suite`, `handshake_bytes`, distinct fingerprint fields |
| `internal/secretfile` | Error-text fix (AG-prepare): a publish failure names the **target path**, not the hidden temp file — the ENOENT class that already cost an operator time on `server-keygen` (PQR-36; publish sites `internal/secretfile/secretfile.go:121-138`). Computed-selector error text moves to AI (D-AI1) |
| `cmd/burrow` | `[Server] InsecureUnpinned` handling; offline per-holder bundle-export tooling; version refusal messages; keygen output naming |
| `internal/conf` | `[Daemon] LegacyV2` removal — a stale key is refused at load naming the key (`internal/conf/conf.go:367-382` hint path); `[Server] InsecureUnpinned` key; ring/pin intake preflight |

### Dependencies

`crypto/mldsa` (stdlib, module v1.26.0 required for FIPS builds), `crypto/hkdf` (stdlib),
`crypto/mlkem` (already used), `crypto/fips140` (already used). No third-party anything.

### Performance impact and pricing (PQR-22, PQR-26)

No benchmark may be an acceptance control: the repository has zero `func Benchmark` declarations,
`make` has no benchmark target, and CI has no `-bench` step (PQR-22). The named controls are not
the existing ones either — `TestAuthHandshakeThroughput` measures full TCP dial plus handshake
plus close, `MaxHandshakes` is an admission cap, and `rekeyMaxDuration`/`rekeyMaxBytes` bound rekey
messages, not handshake cost.

What AG must price instead:

* **Intake.** Every unauthenticated arrival that reaches the client signature flight forces intake
  of one signature pair (contract §3, flight 3; ≈ 4.6 KB per PQR-26) before any verification.
  Intake is bounded by the contract's fixed widths via `io.LimitReader` with bytes-consumed
  evidence (precedent `pkg/packet/mtu_boundary_test.go`; review PQR-21), not by a return value.
* **Verification cost.** Every admitted session costs the server verification of the client's dual
  signature pair (contract §2: both algorithms must verify), and every refused arrival that reaches
  the flight can make the same demand before refusal. ML-DSA-87 verify cost is recorded in the
  closeout with observed numbers under `--max-handshakes` saturation — documentation, not an
  acceptance gate.
* **Dropped evidence.** Over-budget refusals increment `refusals_dropped`
  (`internal/runner/daemon_lifecycle.go:154-160`, exposed at `internal/runner/status_server.go:109`),
  so the log an operator would use to see a signature flood is the first thing the flood removes;
  the counter stays visible and a documented line states what a dropped refusal record means.
* The `MaxHandshakes` cap and the budget are re-derived in the closeout against the contract §6
  figures; pre-auth memory under a handshake flood grows with the larger buffers.

### Technical risks

| Risk | Mitigation |
|---|---|
| ML-DSA-87 sizes break fixed-width read assumptions in four places | The contract is the only source of sizes; grep gate for `ed25519.PublicKeySize` outside the suite table |
| `crypto/mldsa` unavailable under module v1.0.0 | Ruling D-PQ7: certified module pin asserted as a build artifact, not a version string (AC-AG-12). This install ships an earlier v1.26.0 snapshot selected as `inprocess` (review §5, AC-PQ-6 row): the certified iteration needs Go ≥ 1.27.5; never present a selectable snapshot as the certified one |
| Membership oracle (T8, program PRD §2): an early ring check tells an unauthenticated peer which client IDs exist | The ring lookup and algorithm validation happen **after** the client's signature flight is read and both signatures verified — v3 already reads ciphertext and signature before the identity check (`pkg/auth/auth.go:528-541`), so unknown-ID and bad-signature were indistinguishable on the wire; AG preserves that (AC-AG-18). The identity selector is deferred (D-AI1), so AG adds no linkable cleartext identifier of its own (review §5, Diagrams §2 row) |
| 40-client ring migration is a big-bang edit | Offline per-holder export tooling (AG-prepare) + a ring preflight through the daemon's own audited intake that reports the exact byte count and refuses oversize by name (AC-AG-17) |
| Dual signature doubles the signing code paths under review | One sign/verify pair per scheme, exercised by KATs per algorithm and the per-signature mutation matrix (AC-AG-3, AC-AG-5) |
| Larger hello widens a DoS surface | Sizes validated against the contract's fixed widths before allocation; per-source cap and budget unchanged and re-tested; refusal aggregation bounds the journal (PQR-25) |

## 6. Design and UX

* **Failure text is the product.** Every refusal names the value: `client "laptop": unknown alg
  "ml-dsa-65", this build accepts "ml-dsa-87+ed25519"`, `peer used protocol version 3, this daemon
  speaks 4`, `no server identity pinned`. A v1-ring refusal names the client, the expected
  algorithm, and the expected size (D-PQ10).
* **Client-visible refusal** (contract §8): up to 32 bytes of cleartext ASCII reason, then a
  raw close, before any v4 parsing; zero reconnect charging only when the client understood the
  record; an unknown close stays `rejected` and keeps charging the budget (PQR-20). The
  `USAGE.md` reconnect classification table gains v4 rows (cited by section, not line number —
  PQR-33).
* **No silent algorithm inference anywhere** (R2), including in tooling: `burrow status` prints the
  suite and the fingerprints for the session, and the server prints its own identity fingerprint at
  startup so an operator can eyeball the pin.
* **Names that cannot be confused** (PQR-28): the ephemeral KEM fingerprint (per-session; precedent
  `Session.ServerKeyFingerprint`, `pkg/auth/auth.go:169-176`), the server identity fingerprint, and
  the client identity fingerprint each get distinct names and JSON fields. A test populates all
  three with deliberately different values and asserts each output line reports the right one. The
  identity selector (AI) and QKD key ID (AJ) are not named here.
* **`burrow status` additions:** `suite`, `sig_alg`, the three distinct fingerprint fields,
  `pinned`, `handshake_bytes` (a byte count, not a measured figure). Field scope, absence
  semantics, and ordering follow the existing status compatibility contract
  (`internal/runner/status_server.go:40-54,67-113`).
* **Error text names the target path, not the hidden temp file** (PQR-36): the `internal/secretfile`
  publish-failure fix lands in AG-prepare. Computed-selector/fingerprint-of-rejected-bytes text is
  an AI concern (D-AI1); AG's key-error text names the client ID and the size/algorithm problem.

### Accessibility requirements

No GUI. Terminal output stays parseable and free of key material; the full public bundle is never
printed — fingerprint only, and the fingerprint is a human label, not a verification key (R5,
D-AG2).

## 7. Release strategy

### Rollout plan

1. Owner rulings recorded in `SPEC-AG.md` (review §10, decided).
2. **AG-prepare** (D-PQ14): toolchain ≥ 1.27.5 and `GOFIPS140=v1.26.0` pin (one CI step asserting
   module iteration, build metadata, runtime mode, lint); `internal/secretfile` error-text fix;
   offline per-holder credential tooling; golden fixtures under `pkg/*/testdata/goldens/*.hex`.
   No wire behavior change.
3. Suite table + one-master-seed derivation + KATs, no wire change.
4. v4 codec + goldens + fuzz target with seeded crasher.
5. Ring schema v2 + migration tooling + ring-growth preflight.
6. **AG-activate**: v4 on, `LegacyV2` deletion, v1 rings refused at load, `[Server]
   InsecureUnpinned`, client-visible refusal record, docs switched (the policy cut, last, because
   it is the visible break). Mixed-version one-shot interop tests run in this gate (D-AG3).
7. Docs: `USAGE.md`, `SECURITY.md`, `UPGRADING.md`, `README.md`, `CHANGELOG.md`.

### Migration (offline, per-holder — D-PQ10)

Each client exports its public bundle from its own seed; the operator collects the bundles and
rebuilds the ring; client seeds never reach the daemon host (PQR-03). The preflight runs through
the daemon's own audited intake (`internal/conf/audit.go:20`) and reports the exact byte count;
oversize rings are refused by name (AC-AG-17). There is no read-compat window: a v1 ring is
refused at load naming the client, the expected algorithm, and the size.

### Feature flags

None on the wire by design (D-PQ1, contract §1). The read-compat switch is retired with D-AG1. The
one operator switch is `[Server] InsecureUnpinned` (client-side, its own refusal line, D-PQ6).

### Rollback plan

Before the first tag: revert the merge; v3 and v2 come back together. Because AG-activate refuses
v1 rings at load, rollback to a pre-AG build requires the original v1 ring, so `UPGRADING.md` must
keep a copy of the pre-migration ring. After the first tag: rollback requires a v3-capable build
*and* the pre-migration ring.

## 8. Resolved decisions

| Question | Decision | Rationale | Impact |
|---|---|---|---|
| ML-DSA level | 87 only (D-PQ2) | CNSA 2.0 Level V for long-lived identities; one level keeps the registry small | Larger keys and signatures than 65 |
| Negotiation | None; suite declared, refused on mismatch (contract §1) | Downgrade surface is not worth it for one algorithm | New algorithms need a registry entry; a 17th suite needs a new version byte (contract §1; review PQR-14) |
| v2/v3 fate | Deleted, not gated (D-PQ1) | v3 is untagged; a weaker admitted class invalidates the claim | Breaking change, before the first tag |
| Identity seed | One master seed, split with `crypto/hkdf` (D-PQ4, contract §2) | One secret to protect, one fingerprint, one rotation; `expand` is not a module-approved KDF | Single seed loss hits both schemes |
| Pinned-mode optimization | Pin file holds the full bundle; fingerprint is a label; discriminator on the hello **and** inside the signed transcript (D-AG2, contract §1/§4) | A pinned client can verify; an on-path attacker cannot force downgrade; the saving (two bundle presentations, contract §6) survives | Presentation-mode branch on the wire |
| v1 rings | Refused at load; offline per-holder migration (D-PQ10) | A compat window would admit sessions that cannot authenticate (PQR-03) | D-AG1 deleted; migration tooling in AG-prepare |
| Identity selector | Deferred to AI (D-AI1) | AG freezes a selector-free grammar | PQR-15/PQR-31 retired for this phase; AC-AG-15 retired |
| Unpinned dialing | `[Server] InsecureUnpinned`, own refusal line (D-PQ6) | `[Tunnel] Experimental` already unlocks `otp`/`plain` (PQR-24); client `up` reads `[Server]` | `pinned=true|false` reported per session |
| Suite split | `0x01` AG (FIPS-only operable), `0x02` AH (D-PQ9) | `crypto/ecdh` refuses X25519 under `fips140=only` (PQR-04) | AG refuses `0x02` by name |
| Phase split | AG-prepare / AG-activate (D-PQ14) | Two gates, each independently green and rollbackable | Prepare carries no wire change |

## 9. Rulings — decided (review §10, binding)

| Ruling | What it decided | Where it lands in this PRD |
|---|---|---|
| D-PQ14 | AG splits into AG-prepare and AG-activate, separate gates | §5 phase-split table; §7 rollout |
| D-PQ9 | Suite `0x01` (ML-KEM-1024 only) is AG's suite; `0x02` (+X25519) belongs to AH; AG refuses `0x02` by name | §4.1; AC-AG-2, AC-AG-12 |
| D-PQ10 | v1 rings refused at load; no read-compat window; migration per-holder and offline | §4.4, §7; AC-AG-8, AC-AG-17. **D-AG1 deleted** |
| D-AG2 | Pin file holds the full bundle; fingerprint is a label; discriminator on hello and in the signed transcript | §4.2, §4.3; AC-AG-1, AC-AG-5 |
| D-AI1 | Selector deferred to AI; AG grammar is selector-free | §4.3; AC-AG-15 retired (PQR-15/PQR-31 retired for this phase) |
| D-PQ6 | Unpinned dialing is a client-side `[Server] InsecureUnpinned` key; every session reports `pinned=true|false` | §4.5, §6; AC-AG-7 |
| D-PQ4 | Identity keys split with `crypto/hkdf`, never `pkg/expand` | §4.2; AC-AG-4 |
| D-AG3 | One-shot stdio seed-file peers keep the v3 tunnel hello; v4 applies to authenticated daemon sessions only | §2 population rule; stated wherever "accepted session" appears |
| Contract §8 / PQR-20 | Client-visible refusal record; zero charging only when understood | §4.5, §6; AC-AG-6b |
| Contract §1 / PQR-14 | Registry vs build-supported set; 16-suite cap | §4.1 |
| D-PQ1 / D-PQ2 / D-PQ3 | v4 replaces v3 outright, `LegacyV2` deleted; ML-DSA-87 only; Ed25519 co-signature until the first tag | §4.5, §8 |
| D-PQ7 | Certified FIPS module: Go ≥ 1.27.5 + `GOFIPS140=v1.26.0`, one CI step | §5, AC-AG-12 |

## 10. Acceptance criteria

**Remediation note — AC mapping (v0.2).** `AC-AG-1` remains the codec/golden criterion (goldens
moved from inline hex literals to files, PQR-32). `AC-AG-8` keeps its ID but its meaning is
overturned: it was "read a v1 ring with a per-client warning" (D-AG1 era) and is now "v1 ring
refused at load" (D-PQ10); the warning-golden case is retired, not silently deleted. `AC-AG-15` is
**retired** by D-AI1 (selector deferred to AI) and is kept as a retired marker row. New criteria
are numbered AC-AG-16..19; AC-AG-6b follows the review's own suffix convention. Every AC below is
written so that a conforming implementation of the *pre-remediation* draft would FAIL it.

| AC | Criterion | Verification |
|---|---|---|
| AC-AG-1 | The v4 codec emits exactly the bytes of contract §3 for suite `0x01`, in both presentation modes and both directions; handshake payload bytes equal the per-suite literals of contract §6 | Deterministic codec fixtures as files under `pkg/auth/testdata/goldens/*.hex` (inside `WIRE_PKGS`, `Makefile:169,173-174`), so `make wire-freeze BASE=<main tip>` fails without a `JUSTIFIED` entry for the touched paths; byte totals asserted as literals in a codec test, not measured (PQR-22); production signatures are randomized and are not byte goldens — only deterministic fixtures are (PQR-32) |
| AC-AG-2 | Unknown suite — including suite `0x02`, refused by name (D-PQ9) — unknown `alg`, truncated fixed-width field, and oversized variable field are each refused with the value named, before allocation | Table-driven tests; every "refused before allocation" case carries an `io.LimitReader` bound plus bytes-consumed evidence (precedent `pkg/packet/mtu_boundary_test.go`; review PQR-21), not a return value; a fuzz target over the v4 codec ships a seeded crasher under `testdata/fuzz/<Target>/` (R6 — green-with-no-proof-of-failure is decoration) |
| AC-AG-3 | Both signatures are load-bearing: each of the four corruptions (client-side ML-DSA, client-side Ed25519, server-side ML-DSA, server-side Ed25519) alone refuses the session | A build that discards either verify result fails this (contract §4 obligation 1); red witness recorded before the fix went green (R6) |
| AC-AG-4 | Known-answer tests per primitive **and per protocol version** (R6): ML-DSA-87 sign/verify, Ed25519, the identity-key split (contract §2 labels), the session-seed derivation (contract §5), and the retained v3 transcript for the kept one-shot path | KATs live in tests only; enrollment validates with the stdlib parser and per-component checks, never against a KAT vector (PQR-18) |
| AC-AG-5 | Per-signature mutation matrix (PQR-14): every field of the contract §4 transcript, mutated, is rejected by **each** scheme separately — two copies of every field, each asserting *that* scheme rejects; `suite_flags` mutated in both directions, including bit 7 alone; a signature generated under the peer's domain tag is rejected | Mutation-matrix test (review §9 item 3); a matrix that only asserts "verification failed" passes when one scheme is verified over a stale or shorter message, so it cannot be the bar; no nonce field exists to mutate — the transcript is contract §4's, and the nonces the old draft signed do not exist at signing time (PQR-01) |
| AC-AG-6 | v2 and v3 peers are refused with a named error on both the auth plane and the tunnel hello; explicit peers are driven, not soaked (`grep -rn "LegacyV2\|legacyV2\|version 3" --include=*.go` scoped to exclude the did-you-mean/retired-key hint table); a stale `LegacyV2` conf key is refused at load naming the key; refusal lines aggregate per source and reason through the bounded queue (`peer version=3 refused x41, first=…, last=…`) | Live refusal tests for explicit v2/v3 peers; grep gate with the hint-table exclusion (`internal/conf/conf.go:367-382`); queue-through test (`internal/runner/auth_admission.go:236-240,254-258`); aggregation asserted with a 40-peer refusal storm |
| AC-AG-6b | Client-visible refusal matrix (contract §8; PQR-20): v3 client × v4 daemon, v4 client × v3 daemon, and both downgrade directions; the daemon sends up to 32 bytes of cleartext ASCII reason then a raw close, before any v4 parsing; a client charges zero reconnect attempts **only** when it understood the refusal record; an unknown close stays classified `rejected` and keeps charging the budget | Four-pairing tests; reconnect-budget assertion per pairing; `USAGE.md` reconnect table gains v4 rows (cited by section, not line — PQR-33) |
| AC-AG-7 | Unpinned dialing: a dial without a pin fails unless `[Server] InsecureUnpinned` is set (D-PQ6), with its own refusal line; it does not ride on `[Tunnel] Experimental` (PQR-24); every session reports `pinned=true|false` in the startup line and in status | CLI/conf tests for both paths; status and startup-line assertions; a test proving `[Tunnel] Experimental` still unlocks only `otp`/`plain` (`internal/conf/conf.go:745-749,782`) |
| AC-AG-8 | A v1 ring is refused **at load**, naming the client, the expected algorithm, and the expected size (D-PQ10); a v2 ring with a missing or unknown `alg` is refused; there is no read-compat window (D-AG1 deleted) | Ring parse tests; refusal-text golden; the old warning-golden case is retired (mapping note above) |
| AC-AG-9 | Ring schema fuzz and enrollment: the stdlib parser plus per-component validation accepts enrolled bundles and refuses wrong-length and degenerate keys per suite; no KAT vector is used in enrollment (PQR-18) | Fuzz target with the new schema (bundle-length key, wrong length) and a seeded crasher under `testdata/fuzz/<Target>/` (R6); the review's `FuzzKeyRing` defect is fixed — it treats every rejection as acceptable and hard-codes 32-byte successes, so "fuzz passes" must prove something about the new grammar |
| AC-AG-10 | `burrow status` reports `suite`, `sig_alg`, the three distinct fingerprint fields (ephemeral KEM, server identity, client identity — PQR-28), `pinned`, and `handshake_bytes` for a live session; field scope/ordering follow the existing status compatibility contract | Status socket test against a real session; a naming test populates all three fingerprints with deliberately different values and asserts each output line reports the right one |
| AC-AG-11 | Handshake byte budgets: payload bytes equal the per-suite/mode literals of contract §6, asserted as constants in a codec test — **no benchmark-based acceptance** (the repo has zero `func Benchmark`, no bench target, no `-bench` CI step, PQR-22); p99 latency is closeout documentation only, with environment and raw output | Size-table test (review §9 item 6): the constants **are** the budget; closeout documentation requirement recorded as an AC obligation |
| AC-AG-12 | FIPS artifact assertion (D-PQ7): Go ≥ 1.27.5 with `GOFIPS140=v1.26.0`; module iteration, build metadata, runtime mode, and lint asserted in **one** CI step; the build-artifact assertion distinguishes the certified iteration from the selectable `inprocess` snapshot (review §5 AC-PQ-6 row); `0x01` is the only suite a `fips140=only` build accepts, and `0x02` is refused by name with the mode named (contract §1) | CI step asserting the artifact, not a version string; a FIPS-mode refusal test for `0x02`; `make fips` green (`Makefile:134-135`) |
| AC-AG-13 | Program gate: re-copied verbatim from `.github/workflows/ci.yml` at the gate commit — the `test` job (gofmt, go vet, citation grep, wire-freeze BASE ancestor check, wire-freeze, golangci-lint, cross-build matrix, `go test -race`, reconnect/gap/admission `-count=2`, seedlayer `-count=2`, `make fips`, end-shape `-count=20`, `make fuzz`) plus `root-axis` with `BURROW_REQUIRE_ROOT=1`. The stale `PHASE-WORKFLOW.md` §3 block is **not** copied verbatim: it documented five fuzz targets while `make fuzz` then ran nine; the v4 codec target makes ten today (`Makefile:152-162`) | Gate block copied from `ci.yml` at the gate commit into `SPEC-AG`; the new v4 codec fuzz target joins `make fuzz`, pinned by the fuzz-surface test (`TestFuzzSurface`, `pkg/expand/fuzz_surface_test.go:52`, run by the race-suite step; `make fuzz` is its own step at `ci.yml:478-484`) |
| AC-AG-14 | Docs truthful: no stale Ed25519/LegacyV2/v3 text; citation hygiene per PQR-33/34 — corrected anchors (`keyring.go:17-22`, verified — neither `:16` nor `:19`; auth step-2/proof/derive sites; `seedlayer.go:19-21` is not the QKD adapter, `pkg/seedlayer/qkd.go:77-107` is; `prd-qkd-pqc-layering` spelling), `USAGE.md` cited by section not line number, and criteria mapped in `TRACEABILITY.md` rather than Go comments (the `ci.yml` citation grep forbids AC-style tokens in `*.go`, `ci.yml:108-129`) | Doc-truth sweep; TRACEABILITY mapping; every cited passage verified independently, not only path existence |
| AC-AG-15 | **Retired by D-AI1.** The identity selector is deferred to Phase AI; AG's grammar is selector-free. This row is kept as a retired marker so review §10 and this PRD agree | No verification — the criterion no longer exists; PQR-15 and PQR-31 are retired for this phase |
| AC-AG-16 | The compliance profile reflects observed operation (PQR-13): the operation performed, negotiated suite, cipher policy, whether the peer identity was verified against a configured pin, the actual seed inputs, and the module build and mode — never cipher policy alone. Negative profiles: `plain`, unpinned sessions, a standalone `seed-source` run, and a build without a validated module | Profile produced by `runner.ComplianceProfile` (`internal/runner/stamp.go:172-187`, reported at `internal/runner/daemon_run.go:628-639`); the runner-produced string is goldened; `pkg/seedlayer/seedlayer_test.go:148` (literal `"cnsa-2.0"`) is updated inside the same AC that changes the profile |
| AC-AG-17 | Migration preflight and ring-growth ceiling (PQR-27, D-PQ10): offline per-holder bundle export (client seeds never reach the daemon, PQR-03); the preflight reports the exact byte count the intake will see, and the ceiling is enforced at a **named bounded-read site** — `maxAnchorBytes = 1 << 20` (`internal/conf/audit.go:20`) is enforced only on the anchor path (`internal/conf/audit.go:318-336`), while the ring read is bounded today — `internal/runner/status_server.go:264` reads through `auth.ReadKeyRingBounded` and the audited-bytes path checks the cap at `:285` via `auth.CheckKeyRingBytes`, with the reload path carrying the same bounded read at `internal/runner/keyring_holder.go:120`; the unbounded `os.ReadFile` was the pre-AGP6 defect — **96 single-key clients or 48 overlapping pairs**, computed on the full encoded entry, not the hex-only bound of ≈200/≈100 (PQR-27, ruling D-LC4); oversize is refused with a named error naming the byte count and the cap | Tooling tests; a 40-client overlap test at the real intake boundary (≈ 209,920 B single-key hex, ≈ 419,840 B overlapped, PQR-27); refusal-text test |
| AC-AG-18 | Membership-oracle posture (T8, program PRD §2; review §5): the ring lookup and algorithm validation happen only after the client's signature flight is read and both signatures verified — an early ring check would tell an unauthenticated peer which client IDs exist, so the check moves after signature verification (v3 precedent: `pkg/auth/auth.go:528-541` reads ciphertext and signature before the identity check). The selector is deferred (D-AI1), so AG adds no linkable cleartext identifier | Wire-indistinguishability test: unknown client ID and bad signature produce the same observable close, so an unauthenticated peer cannot enumerate enrolled IDs |
| AC-AG-19 | Signature intake and verification are priced (PQR-26): intake per unauthenticated arrival is bounded by the contract's fixed widths with `io.LimitReader` plus bytes-consumed evidence; ML-DSA-87 verify cost is recorded in the closeout under `--max-handshakes` saturation (observed numbers, documentation — not an acceptance gate); `refusals_dropped` stays visible in status and a documented line states what a dropped refusal record means for the operator | Intake-bound test; status counter assertion (`internal/runner/status_server.go:105-109`, `internal/runner/daemon_lifecycle.go:154-160`); closeout documentation requirement |

## 11. References

* `PRDs/pq-wire-contract-2026-12-09.md` — the frozen byte-level contract; §1 suites, §2 identity
  material, §3 auth flights, §4 signed transcript, §5 derivation, §6 byte totals, §7 frozen paths
  and golden placement. Cited by section; never restated here.
* `../../burrow-specs/REVIEW-PQ-2026-12-09.md` — §0 verdict, §2 Tier 1, §4 Tier 3, §5 false claims, §6
  rulings, §10 owner rulings (binding).
* `pkg/auth/auth.go:42-111` (v3 wire layout and sizes; signer-separation labels `:105-107`),
  `:266-296` (server reply), `:378-395` (pinning and proof verification), `:306,400,779` (the
  sole-input KDF; salt nil at `:779`), `:569` (server signs), `:528-541` (ciphertext and signature
  read before the identity check), `:169-176` (ephemeral KEM fingerprint vs identity fingerprint),
  `:334,395,558` (Ed25519 sites)
* `pkg/auth/keyring.go:17-22` (entry shape; field at `:19`), `:25` (in-memory holder),
  `:121-128,188-196` (on-disk schema), `:151-152` (length guard and error)
* `pkg/expand/expand.go:136-149` (the homemade construction ruled out by D-PQ4)
* `pkg/tunnel/rekey.go:80-86` (rekey message sizes — proves rekey carries no identity signature)
* `pkg/tunnel/datakey_v3.go:39` (v3 untagged)
* `internal/runner/stamp.go:172-187` and `internal/runner/daemon_run.go:628-639` (the compliance
  profile is produced and reported here — PQR-13); `pkg/seedlayer/seedlayer_test.go:148` (pins the
  literal `"cnsa-2.0"`)
* `internal/conf/audit.go:20` (`maxAnchorBytes`), `internal/conf/conf.go:367-382` (unknown-key
  refusal with hint), `:745-749,782` (`[Tunnel] Experimental`), `:914-920` (client conf refuses a
  `[Daemon]` section), `:983-989,1131-1135` (client `up` reads `[Server]`, requires `ServerKey`)
* `internal/runner/auth_admission.go:236-240,254-258` (bounded refusal queue),
  `internal/runner/daemon_lifecycle.go:154-160` (refusal counters),
  `internal/runner/status_server.go:40-54,67-113,105-109` (status contract and counters)
* `internal/runner/evict.go:385` (raw-close precedent), `internal/secretfile/secretfile.go:121-138`
  (publish sites the error-text fix targets)
* `Makefile:169` (`WIRE_PKGS`), `:134-135` (`make fips`), `:152-161` (`make fuzz` — nine
  targets); `.github/workflows/ci.yml` (the gate; citation grep `:108-129`, fuzz step `:426-431`)
* `PRDs/prd-qkd-pqc-layering-2026-11-16.md:84,270` (the ML-DSA-87 deferral AG closes)
* Go `crypto/mldsa` docs: unavailable under FIPS module v1.0.0, available from v1.26.0
* `PRDs/diagrams-post-quantum-2026-12-09.md` §2 handshake, §3 size math — remediated against the
  contract, not against this PRD

## Changelog

| Date | Version | Change |
|---|---|---|
| 2026-12-09 | 0.1 | Phase AG drafted. Pre-review |
| 2026-12-09 | 0.2 | Remediated per adversarial review 2026-12-09: owner rulings decided (review §10). Byte totals, flights, transcript, and derivations delegated to the frozen wire contract; transcript nonces removed (PQR-01); selector retired (D-AI1); v1-ring read-compat retired (D-PQ10); benchmark budgets replaced with contract §6 byte assertions (PQR-22); client-visible refusal matrix, refusal aggregation, intake pricing, ring-growth preflight, fingerprint naming, membership-oracle posture, and compliance-profile criteria added. Refinements: ring-version × build compatibility matrix added (PQR-21); membership-oracle row cited to T8; ungrounded "conflict ruling" labels replaced with contract §1/§8 and review citations; conf hint-table anchor corrected to `:367-382`; D-PQ6 key-name conflict recorded in §4.5 |