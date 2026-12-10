---
type: prd
project: burrow
feature: "Phase AJ: QKD session path"
status: amended 2026-12-09 against adversarial review round 2 — one-key model per contract §3.6, cap re-attributed to our adapter,
  sequence window withdrawn, D-AJ8 added; no code written
author: Daniel Eagy
created: 2026-12-09
last_updated: 2026-12-09
version: "0.2"
approvers: []
tags: ["#prd", "#burrow", "#pqc", "#qkd", "#etsi"]
---

# PRD: QKD session path (Phase AJ)

> **Parent:** `prd-post-quantum-program-2026-12-09.md`. This PRD owns Phase AJ, the last phase of the
> program (charter §3: AG-prepare → AG-activate → AH → AI → AJ; "No phase starts while its predecessor is
> unmerged"). Companion spec: `../../burrow-specs/SPEC-AJ.md`.
>
> **Byte authority:** `./pq-wire-contract-2026-12-09.md` (frozen). This PRD cites it by section and never
> restates its figures. Where the two disagree, the contract wins.
>
> **AC namespaces:** this PRD owns the `AC-AJ-n` (hyphenated) namespace. `SPEC-AJ.md` owns the `AC-AJ<n>`
> (unhyphenated) track-AC namespace. The two namespaces are deliberately distinct and must not collide.

## Overview

| Field | Value |
|---|---|
| Problem | QKD on the session path has no protocol at all (PQR-12): no mode on the hello, no key-ID exchange, no failure agreement. A one-sided KME timeout under the old `degrade` idea leaves two peers deriving from **different** IKMs — the session fails to make sense rather than failing cleanly. The old design also carried two fictions: a 64 KiB `QKDKeyMaxBytes` that this adapter's own hard 32-byte cap makes unreachable, and a conf surface with no home for KME credentials |
| Solution | A negotiated QKD mode (D-PQ8), specified on the wire in contract §3.6: the client requests it with `suite_flags` bit 6, the server echoes, the client mints **one** key and carries its ID in flight 3 under its own signature, the server fetches that ID only after the signature verifies, and confirmation rides the existing tunnel handshake. Fail-closed failure agreement with an explicit operator-visible choice |
| Users affected | Operators with ETSI GS QKD 014 KME infrastructure who want physical-layer key material on the session path. Operators without QKD hardware are unaffected — AJ is optional and gated on real hardware |
| Component owner | `pkg/auth` (negotiation, flight fields), `pkg/seedlayer` (fetch orchestration, consumed-ID store), `pkg/etsi` (KME client hardening), `internal/conf` (mode and credential surface), `internal/runner` + `cmd/burrow` (status and CLI) |
| New dependencies | None. The ETSI client, the seed-layer `KME` interface, and the hybrid mixing pattern all exist at HEAD |
| Estimated effort | **Large.** Six tracks (SPEC-AJ AJ1–AJ6): contract alignment, fetch orchestration, adapter hardening plus a simulated ETSI peer, conf/CLI surface, failure agreement and status, docs |
| Rollback | Reversible: QKD mode is additive. A daemon that never enables the mode behaves byte-identically to today; §7's AJ row confines the wire change to auth-flight QKD fields and a new mode |
| Status | Draft. Written from review findings; **every design choice in §6 is now ruled** (D-AJ1/D-AJ2 by the contract, D-AJ3–D-AJ8 by the owner on 2026-12-09, charter D-PQ16). No code written |

## 1. Problem statement

### 1.1 QKD on the session path has no protocol (PQR-12)

The review's P0 finding, verbatim in substance (`REVIEW-PQ-2026-12-09.md:215-225`): the hello is
unchanged, so there is no QKD mode field. The KME mints a key ID on one side only, and neither the ID
nor the outcome is exchanged — so under a degrade posture, a one-sided timeout leaves the two peers
deriving from **different** IKMs, and the session fails to make sense rather than failing cleanly.

Today the only QKD path is the one-shot `burrow seed-source` command
(`cmd/burrow/seed_source.go:64,101-115`): an operator mints a key at one KME, fetches it at the other,
and hands a seed file to `serve`/`dial` (`USAGE.md` §"Where the seed can come from"). That path works because a human is the
exchange. It does not scale to a daemon session, and it proves nothing about what a two-ended protocol
would have to say: who fetches, who confirms, what happens when one end's KME is down.

### 1.2 Two fictions the old design carried

Both are load-bearing in earlier phase documents and both are dead against the code:

1. **The 64 KiB key cap was unreachable — and the cap is ours, not ETSI's.** This adapter asks each KME for
   256 bits (`pkg/etsi/etsi.go:6` sends `{"size":256}`) and then rejects any decoded key that is not exactly 32
   bytes (`KeySize`/`KeyLen`, `pkg/etsi/etsi.go:49-55`). ETSI GS QKD 014 does **not** cap a key at 32 bytes; the
   32-byte figure is this implementation's choice, and calling it an ETSI limit is a doc-sweep failure. A proposed
   `QKDKeyMaxBytes = 64 KiB` could therefore never be reached by a key this adapter accepts. AJ designs intake
   against the real cap and drops the knob (§4.5), and any future wider key is a change **here**, with a named
   decision — not a knob an operator can raise.
2. **There was no conf home for KME credentials.** `[Tunnel]` accepts only `writetimeout`, `reconnect`,
   and `experimental` (`internal/conf/conf.go:745-749`), and no QKD or KME key exists anywhere in
   `internal/conf` (grep-verified). PQR-12: "there is nowhere to put KME credentials." AJ designs the
   surface (§4.4, track AJ4).

### 1.3 The threat that moves with the phase

Charter threat T6 (`prd-post-quantum-program-2026-12-09.md:112`): a malicious or degraded QKD KME
returns low-entropy keys; today the only mitigation is `seedlayer` normalization (short material
rejected, long material HKDF-normalized to 32 bytes — `pkg/seedlayer/seedlayer.go:10-11,153`). That is a
floor, not a protocol. D-PQ8 moves T6's mitigation into AJ along with the rest of the QKD surface.

## 2. Goals and success metrics

### Goals

1. **A negotiated mode, one key.** A QKD session mode requested on the hello (`suite_flags` bit 6), echoed, and
   agreed before any key material moves: the client mints one key, the server fetches it, and both provably hold
   the same key before any traffic flows (§4.1, contract §3.6).
2. **Key-ID exchange with reuse rejection.** The key ID crosses the wire in flight 3 under the client's signature
   and is a member of the signed transcript; a consumed ID is refused by name. There is no sequence counter on the
   wire and therefore no skew window to tune (§4.2).
3. **Key confirmation before traffic.** The existing mutual key-confirmation handshake proves both ends
   derived the same seed from the same key; failure is a named refusal, never a confusing session
   (§4.3).
4. **Failure agreement.** Fail closed by default; any degradation is an explicit, operator-visible
   choice; no silent fallback, ever (§4.4, R3/R5).
5. **Honest key-size math.** State what a 32-byte ETSI key adds and what it cannot replace (§4.5).

### Success metrics

- A negotiated QKD session against a **simulated ETSI peer** (httptest; precedent
  `pkg/etsi/etsi_test.go`) completes negotiation, fetch, exchange, and confirmation with zero hardware.
- Every failure mode in §4.4 has a named test and an operator-visible surface (error text, log line
  without key material, `burrow status` field).
- Non-QKD sessions are byte-identical to pre-AJ behavior (wire-freeze clean without AJ fields).

### Non-Goals

- **AJ is optional.** A deployment without QKD hardware runs the program (AG–AI) unchanged. AJ adds a
  mode; it never adds a requirement. The charter's risk row is explicit that the deferral must not read
  as QKD being dropped — this PRD and SPEC-AJ are that commitment, named and dated.
- **AJ is gated on real hardware for its full claims.** Everything in this PRD is provable against a
  simulated ETSI peer and the `seedlayer.KME` mock interface (`pkg/seedlayer/qkd.go:26-28`). What
  remains **unproven without hardware** — and is stated as unproven at closeout, never silently claimed:
  real KME mint/fetch latency and availability behavior, vendor mTLS certificate chains and CA
  pinning against real KMEs, real KME key-lifecycle semantics (expiration, revocation, re-mint), and
  any QSE governance claim.
- **AJ must not complicate AG–AI.** No merged AG–AI behavior changes. Wire changes are confined to the
  contract's §7 AJ row (auth-flight QKD fields, new QKD mode). No new protocol version byte unless
  D-AJ1 rules otherwise. A non-QKD session's bytes are untouched.
- No QKD key management system, no QSE governance, no posture/evidence enforcement (carried from
  `prd-qkd-pqc-layering-2026-11-16.md:16,85`).
- No mid-session QKD re-fetch: a session holds one key set for its lifetime (the layering PRD's
  one-key-per-session model, `prd-qkd-pqc-layering-2026-11-16.md:59,86`).

## 3. User stories

1. **As an operator with KMEs at both ends**, I want a tunnel session to negotiate QKD mode on the
   hello, have the peer fetch the key my KME minted, and see the key ID in `burrow status` — so I can
   prove the session used my QKD infrastructure and audit which keys served it.
2. **As an operator with one KME down**, I want the session refused by name with the failing end and
   reason visible in status — not a session that silently derives from a different secret at each end.
3. **As an operator without QKD hardware**, I want AJ to be invisible: my conf unchanged, my sessions
   byte-identical, and documentation that says plainly QKD mode is unavailable to me without KMEs.
4. **As an auditor**, I want one key per session enforced and testable (`TestQKDKeyNeverReusedAcrossSessions`,
   PQR-21), and key IDs named distinctly from every other fingerprint in the program (PQR-28).

## 4. Proposed solution

### 4.1 Negotiated mode, one key

**Negotiation (D-PQ8: "negotiated on the hello").** QKD mode is a demand carried by `suite_flags` **bit 6** in flight 1 and echoed in
flight 2, both inside the signed transcript (contract §1.1, §3.6). A peer whose build does not implement it, or whose KME is not configured,
**refuses the hello by name**; it does not clear the bit and continue, because the requesting peer would then believe it held a property it
does not have. The mode is strictly two-ended in the sense that matters — both ends must agree before any key material moves:

- **One key per session, minted by the client.** The client's KME mints the key (the `enc_keys` route,
  `pkg/etsi/etsi.go:6`); the server fetches it by ID (the `dec_keys` route, `:7`). The earlier "each end mints for
  the peer, both ends hold {k_A→B, k_B→A}" model is **withdrawn**: it means four KME calls and two key-management
  entities trusted on one link, which is not a stronger position than one key, and it doubles the number of fetches
  that can fail asymmetrically — the exact failure PQR-12 is about. The single key ID is carried in flight 3 under
  the client's signature and is a member of the signed transcript `T` (contract §4), so an on-path change fails both
  signatures. Mixing uses that one key (contract §5, mixed last).
- **Asymmetric deployment behavior.** An end with no KME configured cannot participate in QKD mode.
  Two cases, both specified:
  - QKD mode **requested** by one end and not supported by the peer → refusal, named, per R3
    (contract §8 refusal text law: ≤32 ASCII bytes cleartext, then raw close). No silent downgrade.
  - QKD mode **not requested** by either end → the session proceeds as a normal (non-QKD) session,
    byte-identical to pre-AJ behavior. This is the absence of the mode, not a fallback from it.
- **Where the mode lives on the wire** is **RULED** (D-AJ1, contract §1.1): a flag bit inside the existing flights,
  not a suite id. A QKD *suite* would consume one of the sixteen registry slots and potentially a version byte, for
  a property that is not a key-agreement construction. Because the flag and its echo are both inside `T`, flipping
  the demand in transit is a signature failure, not a downgrade.

### 4.2 Key-ID exchange and reuse rejection

- **The key ID on the wire — RULED** (D-AJ2, contract §3.6): `id_len[1] ‖ id[36]`, 36 bytes of lowercase UUID
  ASCII with hyphens, the form the adapter already puts in the `dec_keys?key_ID=` query and already validates
  (`pkg/etsi/etsi.go:7,13-15`). Present only when bit 6 is set in the echo, so a non-QKD negotiation is
  byte-identical to one where QKD was never offered. Wire cost: **37 bytes**, in flight 3, asserted as a literal in a
  codec test; the §6 totals already carry the delta (cite, never restate).
- **No sequence counter, so no window.** A replayed flight 3 already fails on the fresh ML-KEM ciphertext and the
  challenge inside `T` (`pkg/auth/auth.go:491-501,717-727`), so a wire counter would add a synchronisation problem and an
  operator-tunable value without adding a defence. The earlier "bounded sequence-skew window, value left to the owner"
  is withdrawn, and with it the `ReconnectBudgetMax = 1000` precedent hunt. **D-AJ3 is re-scoped**, not closed: the
  values are **ruled** (charter **D-PQ16**, owner 2026-12-09): the KME **poll interval is 250 ms** and the **fetch deadline is 2 s**, both conf-bounded
  — how long a session waits for a KME before it refuses — which bound a real failure path instead of a fictitious one.
- **Reuse, and the store that enforces it.** One key per session: a key ID consumed by a prior session is refused
  (`TestQKDKeyNeverReusedAcrossSessions`, PQR-21). Burrow does **not** rely on the KME's own consumption semantics —
  PQR-12's finding is that one-sided consumption leaves peers disagreeing, and the KME may be polling a peer that
  has not consumed anything yet. The control is therefore **local state**, and this PRD must state its properties
  rather than name a mechanism: scope (per daemon process), a bound, an eviction rule, and behaviour across a
  restart. An unbounded in-memory set is a slow leak on a busy tunnel; a set that is empty on restart reopens a
  replay window for as long as a KME keeps handing out old IDs. Both edges are asserted in `SPEC-AJ.md`.
- **Naming (PQR-28).** The program already carries four values called "fingerprint" or "key ID"
  (`REVIEW-PQ-2026-12-09.md:382-388`). AJ's value is named for what it is — a QKD key-ID pair bound to
  one session — and appears in status, logs, and error text under that one name, distinct from the
  ephemeral KEM fingerprint and the seed-provenance `KeyID`.

### 4.3 Key confirmation before traffic

The tunnel handshake **already is** a mutual key-confirmation exchange: both ends prove they can derive
the shared keystream from the seed and compare the advertised name to the cipher installed, with fresh
nonces in both directions (`pkg/tunnel/handshake.go:22-33`), and on success bind nonce-bound data keys
before any frame is sealed (`:223-234`). AJ does not invent a second confirmation protocol; it makes
the existing one carry the QKD proof:

1. The QKD key material enters the session seed derivation in the contract §5 shape (HKDF-SHA-512/384,
   fixed field order — the same shape `pkg/auth/auth.go:778-779` already uses), mixed per the AH
   hybrid pattern (`pkg/seedlayer/hybrid.go:54`).
2. The exchanged key IDs enter the signed auth transcript (contract §4), so a mismatch is caught by
   signature, not just by MAC failure.
3. Consequently, divergent IKMs — PQR-12's failure shape — fail the existing handshake as a **named**
   confirmation failure with the key IDs visible operator-side, instead of producing a session that
   "fails to make sense."

**Failure path:** confirmation failure → raw close per contract §8, named error, no session, no
traffic, counters incremented (R3, R5). The refusal names which end's key IDs disagreed.

### 4.4 Failure and degradation agreement

**Fail closed by default (R3).** Any of these refuses the session, named:

- KME unreachable, timeout, or non-200 at either end (the adapter already fails closed on all three,
  `pkg/etsi/etsi.go:13-15`);
- key material not exactly 32 bytes (inline rejection at `pkg/etsi/etsi.go:654-655`) or seed material under 32 bytes (`ErrShortMaterial`,
  `pkg/seedlayer/seedlayer.go:64`);
- key-ID mismatch between the ID the client signed and the material the server fetched;
- reuse of a consumed key ID (local consumed-ID store);
- handshake confirmation failure (§4.3).

**Explicit operator-visible choice, never silent (R5).** The failure mode is a conf value
(`QKDFailMode`-shaped, name per D-AJ5; D-PQ5 deferred it here). The default is fail-closed. Any
non-fail-closed behavior must be: (a) explicitly set in conf, (b) rendered in `burrow status`, and
(c) recorded per refusal — aggregated per source and reason through the bounded queue, per R5 and
PQR-25's lesson that an aggregated line survives a flood. "A refusal that only the daemon's journal
can see has not failed closed — it has failed quietly" (charter R3).

**Zero-session scope (PQR-29).** A QKD failure can happen with zero sessions (daemon startup, mode
enabled, KME down). The status document reports it at daemon scope, not only per-session; the status
schema grows additively (`StatusVersion = 2` today, `internal/runner/status_server.go:40-45` — a
version bump is only required when a field changes meaning or is removed; AJ adds fields, so it stays at 2
(ruled, D-AJ6, owner 2026-12-09).

**Client-side visibility (PQR-30).** The QKD configuration and its pre-flight state belong in the
offline `burrow check <conf|ring|pin>` surface PQR-30 proposes, so a client operator sees the QKD
posture before connecting, not after a refusal.

### 4.5 Key-size math: what 32 bytes add, what they cannot replace

**The cap is real, fixed, and ours.** This adapter asks for 256 bits (`pkg/etsi/etsi.go:6`) and rejects any decoded
key that is not exactly 32 bytes (`pkg/etsi/etsi.go:49-55`). It is **not** an ETSI GS QKD 014 limit — the standard
does not fix a key at 256 bits — so the sentence 'the ETSI cap is a constant' is retired, and with it the implication
that burrow could not accept a longer key if it wanted one. The old `QKDKeyMaxBytes` (64 KiB) was fiction because no
key this adapter admits can reach it. AJ drops the knob: the cap is a constant in this implementation, a wider key is
a named change here rather than a conf value, and a KME that answers with 33 bytes is refused with the byte count named (`pkg/etsi/etsi.go:654-655`).
**No AC may attribute the cap to ETSI.**

**What 32 bytes add.** An independent physical-layer entropy contributor to the session IKM. Mixed
through the contract §5 derivation alongside the KEM output, a KEM break alone no longer compromises
the session seed: the QKD key's secrecy rests on the QKD link (physics), the KEM output's on a
computational assumption, and the session needs both. This is the T6 mitigation the charter moves
here, and it is the same mixing pattern AH builds for X25519+ML-KEM (`pkg/seedlayer/hybrid.go:54`).

**What 32 bytes cannot replace.**

- **A standalone post-quantum secret.** A 32-byte symmetric key carries 256 bits of *symmetric*
  strength. It makes no post-quantum claim on its own, cannot carry a CNSA 2.0 or module claim (those
  rest on the KEM suite, per the program's compliance model), and cannot be the sole session
  contributor at the program's security targets.
- **A substitute for the KEM suite.** QKD mode is additive to suites `0x01`/`0x02`; it never replaces
  them, and a FIPS-only deployment's claims are unchanged by AJ.
- **A reason to relax intake.** Normalization stays: short material rejected, long material
  HKDF-normalized (`pkg/seedlayer/seedlayer.go:10-11`). The 32-byte cap is the floor of the design,
  not a ceiling to grow.

### 4.6 Wire-contract alignment (scope finding, stated accurately)

The contract's treatment of AJ is thinner than its title suggests, and both halves must be said:

- The contract now **carries AJ's wire section**: §1.1 allocates `suite_flags` bit 6 to the QKD demand (bit 4 to AH
  chaining, bit 5 reserved-zero), §3.6 fixes the flag/echo positions, the `qkd_key_id` width and the one-key model,
  §4 makes the key ID a member of `T`, §5 places the QKD input last in the derivation, and §6 records the +37-byte
  delta on flight 3. Its frontmatter scope reads "Phases AG-AJ".
- **Consequence for the AJ lane: it does not amend the contract in flight.** AJ implements against §3.6 and §4 as
  written, and its §7 row authorises only the `qkd_key_id` field and the derivation position. Any further width or
  position change is an amendment to the contract, shown with its byte delta, before code — which is exactly what the
  round-1 review found missing when six documents each carried their own totals.

### 4.7 Alternatives considered

| Alternative | Why not |
|---|---|
| Keep QKD as a fetch-at-startup seed source inside AH (the pre-D-PQ8 shape) | PQR-12: no protocol, one-sided mint, divergent IKMs on degrade. D-PQ8 ruled it out |
| A new QKD **suite ID** in the §1 registry | Consumes one of 16 registry slots for what is a mode, not a key-agreement construction; may force a protocol version byte. Kept as the fallback if D-AJ1 rules it |
| A second confirmation protocol on top of the tunnel handshake | The handshake already is mutual key confirmation (`handshake.go:22-33`); a second one doubles the failure surface for no added proof |
| Rely on the KME's key consumption as the replay defense | PQR-12's finding: one-sided consumption leaves peers disagreeing. Burrow enforces one-key-per-session itself |
| `QKDKeyMaxBytes` as a tunable cap | Unreachable fiction (§4.5): this adapter admits only 32-byte keys, so no knob above that cap can ever bind |

## 5. Technical considerations

### Architecture impact

- `pkg/auth`: mode negotiation and flight-field encode/decode (the §7 AJ row's first path).
- `pkg/seedlayer`: fetch orchestration over the existing `KME` interface (`pkg/seedlayer/qkd.go:26-28`), the
  consumed-ID store and its bounds, and the refusal when a fetch misses the deadline. **`HybridSeed`
  (`pkg/seedlayer/hybrid.go:54`) stays off the session path**: AJ mixes its key into the contract §5 chain directly,
  last, so a QKD session and a hybrid session do not silently redefine each other's derivation.
- `pkg/etsi`: conf-driven client construction, fetch deadline budget, simulated-peer harness. The
  client itself (mTLS, fail-closed decode, UUID validation) exists and is fuzz-covered
  (`fuzz_keyresponse_test.go:11`).
- `internal/conf`: the mode and credential surface (§4.4, D-AJ5); `[Tunnel]`'s key-set pattern
  (`conf.go:720-749`) is the precedent; bounded knobs follow `ReconnectBudgetMax` (`:170-172`).
- `internal/runner` + `cmd/burrow`: status fields (daemon scope, PQR-29), `burrow check` surface
  (PQR-30), flags. These paths are **not** in the §7 AJ row — they carry no wire bytes, so no contract
  amendment is needed for them; the row governs wire-adjacent paths only.

### Dependencies

- Predecessors: AG-prepare, AG-activate, AH, AI all merged (charter §3). Their specs exist as
  proposed documents (`SPEC-AG-prepare.md`, `SPEC-AG-activate.md`, `SPEC-AH.md`, `SPEC-AI.md`, all
  "proposed, all owner rulings recorded 2026-12-09, no code written"); no phase code has landed, and AJ
  starts last.
- The contract amendment (§4.6) lands in the AJ lane, before wire bytes freeze.

### Technical risks

| Risk | Mitigation |
|---|---|
| Simulated-peer tests prove the protocol but not the hardware | Stated as unproven at closeout (§2 Non-Goals); the `KME` interface keeps the vendor surface outside the proof |
| Wire-field addition breaks wire-freeze | AJ fields land with a `JUSTIFIED` entry in the same landing (ci.yml convention, `Makefile:173-174`); non-QKD flights stay byte-identical and are frozen-tested |
| Status schema churn across AG–AJ | Additive growth only; the version-bump question is D-AJ6, decided once, with the consumer contract PQR-29 demands |
| Key-ID naming collapse (PQR-28) | One name for AJ's value, used in status, logs, and error text; named in the AC |

## 6. Decisions

Binding rulings from the charter (§6) are listed first; everything else is a real choice awaiting the
owner. **No ruling is invented here.**

| ID | Question | Recommendation | Ruling |
|---|---|---|---|
| D-PQ8 | Does QKD stay in AH? | No — its own phase with two-ended mode, key-ID exchange, key confirmation, failure agreement | **RULED** (charter §6; binding) |
| D-PQ5 | `qkd-fail-mode` placement | Belongs to AJ's failure agreement | **Deferred with D-PQ8** → resolved as D-AJ4 below |
| D-AJ1 | Does QKD mode ride existing flight fields or take a new suite ID (registry slot, possibly a version byte)? | Ride existing fields; the mode is not a key-agreement construction | **RULED** (contract §1.1, §3.6: `suite_flags` bit 6, echoed, both inside `T`) |
| D-AJ2 | Key-ID wire encoding: UUID ASCII (as the KME speaks) or compact binary? | UUID ASCII — consistent with `dec_keys?key_ID=` and the existing validator | **RULED** (contract §3.6: `id_len[1] ‖ id[36]`, 37 bytes) |
| D-AJ3 | **Re-scoped by review.** The wire counter and its skew window are withdrawn (§4.2). Still owed: the KME poll interval (if polling is used) and the fetch deadline — how long a session waits on a KME before refusing | Small bounded deadline, status-visible, no default invented in a spec | **RULED — owner 2026-12-09, adopted the recommendation** — poll interval 250 ms, fetch deadline 2 s, both conf-bounded; `AC-AJ-3` is now writable as a boundary test |
| D-AJ4 | Failure-mode enumeration: fail-closed only, or fail-closed plus an explicit named degrade option? | Fail-closed default; degrade only as an explicit conf value, status-visible, aggregated per R5 | **RULED — owner 2026-12-09, adopted the recommendation** |
| D-AJ5 | Conf surface: reuse AH §4.3's retired names (`QKDSource`/`QKDFailMode`/`QKDKeyMaxBytes`, `--qkd-file`/`--qkd-api`/`--qkd-channel`)? | Reuse the names that still fit; **drop `QKDKeyMaxBytes`** (unreachable fiction, §4.5) | **RULED — owner 2026-12-09, adopted the recommendation** |
| D-AJ6 | Status fields `qkd_channel`/`qkd_key_id`/`qkd_failures` (AH §4.3's retired list) and the schema-version question (`StatusVersion` is 2; additive growth precedent at `status_server.go:40-45`) | Add the three fields at daemon scope (PQR-29); version bump only if a field changes meaning | **RULED — owner 2026-12-09, adopted the recommendation** — additive at `StatusVersion = 2` |
| D-AJ7 | Asymmetric operation: may a QKD-configured end talk to a non-QKD end in QKD mode? | No — one-sided request is a named refusal (§4.1); no silent downgrade | **RULED — owner 2026-12-09, adopted the recommendation** — **No** |
| D-AJ8 | **New, from review.** Key confirmation proves locally that a session cannot establish on differing keys, but the far side sees only the generic `ErrHandshake` (`pkg/tunnel/handshake.go:29-31`), and `errPacket` runs server→client only. So 'the disagreeing end sees the truth' is not deliverable as written. Either carry `HMAC(k_qkd, T)` in flight 3 so both ends can name the disagreement, or drop the claim | Drop the claim for v1: the local failure is already fail-closed and named, and a new confirm field costs transcript bytes and a second confirmation path | **RULED — owner 2026-12-09, adopted the recommendation** — claim dropped; §4.4's wording and every AC are written to it |

## 7. Acceptance criteria

Namespace note: `AC-AJ-n` (this PRD). `SPEC-AJ.md` owns `AC-AJ<n>` (no hyphen).

| AC | Criterion | Verification |
|---|---|---|
| AC-AJ-1 | QKD mode is negotiated per contract §3.6: bit 6 in flight 1, echoed in flight 2, key ID in flight 3. A one-sided request, a peer with no KME, a flipped flag, and a hello carrying reserved bit 5 are each refused **by name** — no silent clearing, no divergent-IKM session | Negotiation matrix (both/one/neither); each refusal text asserted as a golden; mutation: accept a one-sided request → red |
| AC-AJ-2 | The key ID crosses in flight 3 exactly as §3.6 defines it (37 bytes, present iff bit 6 is set in the echo) and is a member of `T`; byte goldens live inside `WIRE_PKGS` | Golden codec fixtures; the literal command `git diff --diff-filter=D --numstat <base>..HEAD -- '*golden*_test.go' '*/testdata/goldens/*'` prints no deletions; a `qkd_key_id` mutation is refused by each scheme separately (contract §4 obligation 5) |
| AC-AJ-3 | One key per session. A consumed key ID is refused; a replayed flight is refused on the fresh KEM key and challenge, not on a counter; the consumed-ID store's scope, bound, eviction rule and restart behaviour are each asserted | `TestQKDKeyNeverReusedAcrossSessions` (PQR-21); replay test; store tests at the bound and across a simulated restart; fetch-deadline test at the D-AJ3 value |
| AC-AJ-4 | Key confirmation precedes traffic: the handshake proves both ends derived the same seed from the same key; a divergent key fails the handshake as a named confirmation failure. **Which cause each side can see is bounded by D-AJ8** — no AC may claim the far end names the disagreement unless D-AJ8 is ruled to carry a confirmation value | Handshake-level test with asymmetric key sets; asserts `handshake.go`'s MAC path fires, not a later frame error; asserts that what the far side observes is exactly what D-AJ8 decided |
| AC-AJ-5 | Fail closed by default: every failure in §4.4 refuses the session with a named error, a log line carrying no key material, and a status counter. Aggregated per source and reason (R5, PQR-25) | Per-failure-mode test; log-line content assertion (no key material); refusal-aggregation test |
| AC-AJ-6 | Key-size math enforced: a 33-byte KME answer is refused with the byte count named (inline rejection at `pkg/etsi/etsi.go:654-655`), sub-32-byte material with `ErrShortMaterial`; no knob above the cap exists anywhere, and no document calls the cap an ETSI limit | Key-size refusal test (byte count named) / `ErrShortMaterial` test; a conf gate that rejects any `QKDKeyMaxBytes`-shaped key; a doc-sweep grep for the retired ETSI attribution |
| AC-AJ-7 | A simulated ETSI peer (httptest) drives mint, fetch, timeout, malformed-response, and mTLS-failure paths with zero hardware; the amended auth-flight codec has its own fuzz target with a seeded crasher per new refusal shape; a canary key never appears in any log | `pkg/etsi` httptest suite + `pkg/seedlayer` mock-KME suite; new `Fuzz*` target with `testdata/fuzz/<Target>/` seeds; canary test asserting the fixed key's hex and base64 absent from stdout/stderr/status (extends `assertNoKeyMaterialInErr`, `pkg/etsi/fuzz_keyresponse_test.go:38-41`) |
| AC-AJ-8 | Status reports the QKD fields at daemon scope, including failure with zero sessions (PQR-29); old CLI against new daemon behaves per the declared consumer contract | Status-socket test; zero-session test; table-mode rendering test |
| AC-AJ-9 | Non-QKD sessions are byte-identical to pre-AJ: wire-freeze proves no AJ bytes on a non-QKD flight; conf without QKD keys changes nothing | Wire-freeze clean run; byte-golden comparison against the pre-AJ tip |
| AC-AJ-10 | `burrow check` reports the QKD configuration and its pre-flight state offline (PQR-30) | `burrow check` test with QKD conf present and absent |
| AC-AJ-11 | Docs truth: `USAGE.md`, `SECURITY.md`, `PROJECT-OVERVIEW.md`, `README.md` describe the mode accurately, cite the contract rather than restating figures, state the unproven-without-hardware list, and never call a 32-byte QKD key post-quantum on its own | Doc-truth sweep plus the citation gate (PHASE-WORKFLOW §3 grep) |
| AC-AJ-12 | Program gate green at the AJ landing, commands copied verbatim from ci.yml at the gate commit (PHASE-WORKFLOW §3), including `make fips`, `make fuzz` (nine targets at HEAD; re-counted at gate commit), and the rooted wave | `SPEC-AJ.md` gate AC |

## 8. Dependencies and ordering

1. **Predecessors must be merged.** Charter §3: "No phase starts while its predecessor is unmerged."
   Order: AG-prepare → AG-activate → AH → AI → **AJ**. As of this writing the predecessor specs exist
   as proposed documents with all owner rulings recorded and no phase code has landed; AJ is the last phase
   and starts last.
2. **The contract amendment lands first in the lane.** §4.6: AJ is outside the contract's declared
   scope; the §7 AJ row is the only commitment. The amendment (scope line, flight fields, and §1
   registry only if D-AJ1 rules a suite ID) is recorded in the contract's changelog in the same lane.
3. **AH's mixing pattern is a dependency, not a blocker.** AJ reuses the contract §5 derivation shape
   and `pkg/seedlayer/hybrid.go`'s pattern; if AH lands differently than its PRD says, AJ follows the
   merged code, not the PRD.
4. **AI's `burrow check` surface is shared.** PQR-30's offline check command is AI-adjacent; AJ adds
   its QKD section to whatever AI lands, or lands the section's slot if AI has not.

## 9. References

* `./pq-wire-contract-2026-12-09.md` — the frozen wire and derivation contract; §1 (suite registry,
  16-suite cap), §3 (flights), §4 (transcript), §5 (derivation shape), §7 (AJ row at `:197`; scope
  finding at `:4,:16`), §8 (refusal text law). Cited by section; never restated.
* `../../burrow-specs/REVIEW-PQ-2026-12-09.md` — PQR-12 (`:215-225`), PQR-21, PQR-25, PQR-28
  (`:382-388`), PQR-29 (`:395-401`), PQR-30 (`:408-414`), PQR-32; §10 rulings.
* `prd-post-quantum-program-2026-12-09.md` — charter: §3 (ordering, "AJ last" at `:162-165`), §6
  (D-PQ8 at `:269`), T6 (`:112`), R3 (`:203-206`), R5 (`:217-222`).
* `prd-hybrid-key-agreement-2026-12-09.md` — §4.3 (the surface AJ inherits: config names, status
  fields, retired AC-AH-6..9), §8–§9 (D-PQ8/D-PQ5 deferrals).
* `pkg/etsi/etsi.go:1-22,51-58` — the ETSI GS QKD 014 v1.1.1 client; `KeySize = 256`, `KeyLen = 32`;
  fail-closed decode; mTLS. `pkg/etsi/fuzz_keyresponse_test.go:11` — fuzz coverage.
* `pkg/seedlayer/qkd.go:12-42` — the `KME` interface and `Requester`; `seedlayer.go:10-11,49,64,153` —
  the 32-byte seed law; `hybrid.go:54` — the mixing pattern AJ reuses.
* `pkg/tunnel/handshake.go:22-33,223-234` — the existing mutual key-confirmation handshake AJ builds on.
* `pkg/auth/auth.go:778-779` — the HKDF-SHA-512/384 derivation shape.
* `internal/conf/conf.go:720-749,170-172` — the conf key-set pattern and the bounded-knob precedent.
* `internal/runner/status_server.go:40-45` — status schema versioning (additive growth).
* `cmd/burrow/seed_source.go:64,89-90,101-115` — the existing one-shot QKD seed path.
* `USAGE.md` §"Where the seed can come from" — serve/dial read seed files; authenticated sessions reject fixed seeds.
* `../../burrow-specs/SPEC-AJ.md` — the implementation spec (tracks AJ1–AJ6, gate AC).
* `/tmp/opencode/phase-aj-research.md` — the evidence file: every `file:line` above, re-verified at
  draft time, with claim → source → what the source says.

## Changelog

| Date | Version | Change |
|---|---|---|
| 2026-12-09 | 0.2 | Remediated against adversarial review round 2. **One key, not two**: the two-key {k_A→B, k_B→A} model is withdrawn (four KME calls and two trusted key-management entities on one link is not a stronger position, and it doubles the asymmetric-failure surface PQR-12 names); the client mints, carries `qkd_key_id` in flight 3 under its signature, and the server fetches only after that signature verifies, witnessed by a mock-KME call counter. The wire section is now **in the contract** (§1.1 bit 6, §3.6, §4 transcript membership, §5 ordering, §6 +37 bytes), so the lane implements rather than amends. D-AJ1 and D-AJ2 recorded **RULED**. The sequence counter and its skew window are withdrawn — a replayed flight already fails on the fresh KEM key and challenge — and **D-AJ3 is re-scoped** to the KME poll interval and fetch deadline, which bound a real failure path. The 32-byte cap is re-attributed to this adapter (`pkg/etsi/etsi.go:6,49-55`), not to ETSI GS QKD 014; attributing it to ETSI is now a doc-sweep failure. **D-AJ8 added**: the far side sees only `ErrHandshake` (`pkg/tunnel/handshake.go:29-31`), so 'the disagreeing end sees the truth' is withdrawn unless a confirmation value is carried. Verification additions: auth-flight fuzz target with a seeded crasher per new refusal shape, a canary-key log test, the consumed-ID store's bound/eviction/restart edges, and the literal golden-deletion diff. No code written |
| 2026-12-09 | 0.1 | Phase AJ drafted from review findings PQR-12, PQR-21, PQR-28, PQR-29, PQR-30 per ruling D-PQ8. Two-ended mode, key-ID/sequence exchange, key confirmation through the existing handshake, fail-closed failure agreement, and the 32-byte key-size math specified normatively. Contract scope finding stated accurately (§4.6: §7 has a one-line AJ row; the contract's declared scope is AG–AI). Nine `OPEN — owner` decisions recorded in §6; no ruling invented. Charter names no AJ filename (`:36`), so the assigned name stands; no rename needed. Pre-review; no code written |
| 2026-12-09 | 0.3 | Owner ruled `D-AJ3`–`D-AJ8` through charter **D-PQ16**: KME poll interval 250 ms and fetch deadline 2 s (both conf-bounded, both asserted as boundary tests, which is what makes `AC-AJ-3` falsifiable); fail-closed default with an explicit, status-visible named degrade; conf names reused with `QKDKeyMaxBytes` dropped; status fields added at `StatusVersion = 2` with the zero-session failure reported at daemon scope; asymmetric operation refused (**No** — a one-sided request is a named refusal); and the far-side key-confirmation claim **dropped for v1**, so §4.4 no longer promises that a disagreeing peer can name the cause and `HMAC(k_qkd, T)` in flight 3 stands as the named upgrade path. Aligned with `SPEC-AJ.md` and contract §3.6. **No code written** |
