---
type: prd
project: burrow
feature: "Phase AI: identity key lifecycle"
status: draft — remediated against the adversarial review; owner rulings complete (D-LC1–D-LC6 and C-1/C-2 confirmed, C-3 resolved as ruling D-PQ15); no code written
author: Daniel Eagy
created: 2026-12-09
last_updated: 2026-12-09
version: "0.3"
approvers: []
tags: ["#prd", "#burrow", "#pqc", "#key-lifecycle", "#rotation", "#cnsa"]
---

# PRD: identity key lifecycle (Phase AI)

> **Parent:** `prd-post-quantum-program-2026-12-09.md`. This PRD owns Phase AI and depends on AG
> (ring schema v2, suite on the wire) and AH (rekey as an enforcement point). Diagrams:
> `PRDs/diagrams-post-quantum-2026-12-09.md` §5. Identity material, flights, transcript, and amendment
> rights are **not** restated here: they are frozen in `PRDs/pq-wire-contract-2026-12-09.md` (§2, §3, §4,
> §7). Findings closed: PQR-07, PQR-08, PQR-09, PQR-10, PQR-14b, PQR-19, PQR-23, PQR-27, PQR-29, PQR-30,
> PQR-31, PQR-36 against `../../burrow-specs/REVIEW-PQ-2026-12-09.md`. Rulings implemented: **D-PQ11, D-PQ12,
> D-PQ13, D-AI1**. Three contradictions between the frozen contract and the owner rulings are escalated
> in §9.2 and are **not** resolved inside this document.

## Overview

| Field | Value |
|---|---|
| Problem | After AG the only long-lived secrets in burrow are the identity keys, and they have no expiry, no overlap window, and no rotation protocol. Rotating one means regenerating, redeploying the daemon seed **and** every client pin, and restarting both ends — and the restart gap leaks protected traffic in cleartext (`USAGE.md:865`) |
| Solution | Ring schema v3 with per-key validity and revocation, judged **at load**; multiple valid keys per identity with membership-based session retention; rekey as an in-session enforcement point; a **distinct client reload control** that also authorizes the next reconnect; true zero-downtime rotation by hot-swapping the signer generation in place on both ends with **no restart**; expiry visibility on both ends; then the full CNSA 2.0 claim |
| Users affected | Every operator, and especially anyone with more than a handful of clients or a compliance rotation policy |
| Component owner | `pkg/auth` (ring schema, validity checks, selector), `internal/runner` (reload, enforcement, status, eviction), `internal/iface` (client pin generations, reconnect authorization), `cmd/burrow` (keygen, pin handling, `check`) |
| New dependencies | None |
| Estimated effort | **Medium-high: 12–16 focused AI hours, 3–4 sessions.** The live signer swap and the audited pin-generation work are what the review added; neither is optional under D-PQ12/D-PQ13 |
| Rollback | Additive: ring v2 remains readable for one release; removing validity fields yields AG behaviour exactly |
| Status | Draft. No code written |

## 1. Problem statement

### 1.1 What the docs already admit

`USAGE.md:320` states the current rule plainly: rotation is manual — generate a new pair with
`server-keygen`, redeploy the daemon's seed file and every client's pin file, restart both — and
*"There is no rotation protocol and no overlapping keys."* `SIGHUP` on the daemon reloads the **key ring
only**, never the server identity (`internal/runner/daemon_lifecycle.go:280-323`), and on the client
`SIGHUP` already means **teardown**: it joins the client cancel set so a dropped terminal drains and
tears down like `SIGINT` (`cmd/burrow/up.go:205-216`).

Revocation, by contrast, already works — and its failure mode is the reason D-PQ11 exists: removing a
key from the ring and reloading closes that client with a **clean, authenticated EOF**, which the client
treats as *terminal, exit 0* (`USAGE.md:838`). Under the shipped unit's `Restart=on-failure`
(`contrib/burrow@.service:11-12`) a zero exit is not a failure, so nothing restarts, the TUN device and
routes go away, and protected traffic resumes in cleartext through the physical default route
(`USAGE.md:770,521`). A revoked client is indistinguishable from a finished session (PQR-09).

### 1.2 Why this becomes urgent in AG

AG removes every other long-lived secret from the picture: the KEM keypair is ephemeral per session and
per rekey epoch (`pkg/tunnel/rekey.go:722`), and the session seed is derived fresh each epoch. What
survives is the identity seed — one secret that signs forever, on both sides (`PRDs/pq-wire-contract-2026-12-09.md` §2). Consequences:

* **T5 stays open indefinitely.** A stolen client identity key authenticates forever, and the only
  response is an operator editing a ring file and sending `SIGHUP`. Nothing in burrow can say "this
  key was not meant to be valid any more".
* **A rotation is an outage-shaped event.** With no overlap, switching a server identity means every
  client's pin changes at the same moment the server's key does; with `--reconnect` off — the default —
  the metric-9100 blackhole that keeps the gap from leaking does not exist (`USAGE.md:865`), so the
  restart gap is cleartext traffic (PQR-11).
* **AG makes the cost of getting it wrong larger, not smaller.** The identity now carries ML-DSA-87
  keys, so a botched manual rotation is harder to eyeball than comparing two 32-byte hex strings, and
  the enrolled value an operator proofreads is a 5,248-character hex string (PQR-36).
* **The compliance claim needs it.** CNSA 2.0 assumes governed key management. Publishing a full-suite
  claim while keys have no defined lifetime would overstate the posture, which program rule R4 forbids.

### 1.3 What "enough" looks like

An operator must be able to answer, from the machine — **on both ends** — which identity keys are in
use, until when, which expire soon, and whether a reload actually took effect. Must be able to rotate a
key without an outage **and without a restart**, and revoke one without waiting for the session to end
on its own, without the revoking machine silently reverting to cleartext.

## 2. Goals and success metrics

### Goals

1. **G-AI-1.** Every identity key carries an optional validity window, judged **at ring load** and
   enforced at authentication and at every rekey (AC-AI-2, AC-AI-2b, AC-PQ-4).
2. **G-AI-2.** A client identity rotates with zero dropped packets and **zero restarts on either end**
   (ruling D-PQ12), using an overlap window where two keys are valid at once and retention that is
   membership-based so the overlap does not itself evict the fleet (AC-AI-3, AC-AI-3b, AC-PQ-3).
3. **G-AI-3.** A server identity rotates without a simultaneous pin change on every client: clients pin
   more than one key and reload the pin file on a **dedicated reload control** without dropping a live
   session, and the reloaded file authorizes the **next reconnect** (ruling D-PQ13, AC-AI-14).
4. **G-AI-4.** Expiry and revocation state are visible on both ends: `burrow status` on the daemon, an
   offline `burrow check` on the client, a startup warning for keys expiring soon, and one line per key
   event in the log (AC-AI-9, AC-AI-17, AC-AI-18).
5. **G-AI-5.** A revocation is unmissable: raw close, non-zero exit, terminal, and a `USAGE.md`
   reconnect row that never reconnects and never exits 0 (ruling D-PQ11, AC-AI-15).
6. **G-AI-6.** The full CNSA 2.0 key-establishment and symmetric claim becomes defensible and is
   published with the module version (AC-PQ-5).

### Success metrics

* Rotation drill in CI (root-gated): 0 dropped packets across a client identity rotation with overlap,
  with **no restart of either process** in the drill steps (AC-AI-3).
* Two-key ring reload evicts **zero** live sessions of that ID (AC-AI-3b).
* A revoked client's exit status is non-zero **and** does not produce a systemd restart loop (AC-AI-15).
* Mean operator steps to rotate a client identity, before and after: from "regenerate, redeploy seed,
  edit every pin, restart both" to "add the new key with a validity window, reload both ends, retire the
  old key when no session uses it" — no restart anywhere.
* Zero ring entries without an `alg`; zero accepted sessions on an expired key; zero *whole-ring*
  refusals caused by one expired identity (AC-AI-1, AC-AI-7).
* `burrow status` answers the daemon's audit question with one read; `burrow check` answers the client's
  (AC-AI-9, AC-AI-18). No log digging.

### Non-Goals

* Certificate authorities, CSRs, OCSP, or any PKI. burrow's model is pinned keys and a ring; AI keeps
  it, with validity and overlap added.
* Automatic key agreement-driven ratchet between sessions (the session already ratchets via rekey).
* Hardware security modules for identity seeds.
* In-band *trust-on-first-use* enrollment. A new client still needs its key in the ring; the
  observation-log variant is **deferred** (§4.7, PQR-31).
* Carrying a selector on the auth wire. AG froze a selector-free grammar and AI may not amend the
  flights (§9.2 C-1).

## 3. User stories

* **Fleet operator.** As an operator with 40 clients, I want to add a client's new key next to its old
  one and have both work during a window, so that rotation is a plan rather than an outage — and I want
  adding that key to **not** disconnect the client I am trying not to disconnect (PQR-07).
* **Security officer.** As the person who owns the rotation policy, I want every key to carry an expiry
  that the daemon enforces, so that "we rotate annually" is a machine-checked fact and not a spreadsheet
  cell — and I want that fact to survive a daemon restored from an old snapshot (PQR-23).
* **Incident responder.** As a responder revoking a compromised laptop key, I want the session closed
  within one rekey interval even if the operator misses the immediate `SIGHUP`, and I want the revoked
  laptop to **stop** rather than exit 0 and leave its traffic on the physical default route (PQR-09).
* **Auditor.** As an auditor, I want `burrow status` to print each identity's algorithm, fingerprint,
  selector, and validity, and the evidence record to name the FIPS module, so that I do not have to
  trust the README's claim about CNSA 2.0.
* **Client operator on a long-lived tunnel.** As someone whose `up` has run for weeks, I want to add a
  new server pin and signal the client **without dropping the tunnel**, and I want the next reconnect —
  not just the current session — to accept that new pin (PQR-14b).

## 4. Proposed solution

### 4.1 Ring schema v3: per-key validity and multiple keys per ID

AG introduces `alg` on ring entries. AI extends the same strict parser so an entry carries a list of
keys (shape unchanged from v0.1: `clients[].keys[]` with `alg`, `public_key` as hex, and optional
`not_before` / `not_after` / `note`, plus `revoked: true`):

* `keys` is required in v3; a v2 entry (a single `alg` + `public_key` at the entry level) is read for
  one release with a warning, exactly as AG does for v1. The strict parser keeps every guarantee it has
  today: unknown fields, duplicate keys, and case-variant keys stay refused (`pkg/auth/keyring.go:110-133`).
* `not_before` / `not_after` are optional RFC 3339 UTC. Omitted means unbounded in that direction.
* **A structurally valid but inactive identity is accepted at load, not refused** (PQR-19, replaces the
  v0.1 rule). v0.1 refused the whole ring when one ID had only expired keys; a refused reload retains
  the previous generation — including the key an operator was trying to revoke in the same edit
  (`internal/runner/keyring_holder.go:50-74`) — so one forgotten lab key silently blocks an unrelated
  emergency revocation, and a cold start with that ring fails for every client. v3 accepts the ring,
  denies that ID's authentications individually with the named expiry, and warns at load naming the ID
  and the latest expiry (AC-AI-1, AC-AI-7).
* A `revoked: true` key is refused at authentication while staying in the file, so the revocation is
  visible in the ring the reviewer reads instead of being an absence.
* **The reload diff judges validity and revocation, not just membership** (PQR-08, AC-AI-2b). Today the
  eviction comparison looks at ID presence, key bytes, and TUN assignment
  (`internal/runner/evict.go:178-200`); an in-place `revoked: true` or a `not_after` that quietly passed
  leaves the session running for up to a full `--rekey 1h` while the operator sees
  `daemon keyring reloaded … sha384=…` and reasonably believes the cutoff happened. Load-time judgment
  makes the log line true.
* **Size is a named limit, not a surprise** (PQR-27, AC-AI-16). Audited reads of governance and pin
  files are capped at `maxAnchorBytes = 1 << 20` (`internal/conf/audit.go:20`) — but that cap is enforced
  only on the anchor-governance path, through `io.LimitReader` in `openAnchorFile`
  (`internal/conf/audit.go:318-336`). **Nothing bounds the ring read today**: the daemon takes it with an
  unbounded `os.ReadFile` (`internal/runner/status_server.go:262`, and `internal/runner/keyring_holder.go:117`
  reads it again). Routing ring and pin reads through a bounded read at the same cap, at a named call site
  that can emit burrow's own refusal, is work this phase does, not a gate it inherits. A client entry with both validity fields and both TUN addresses is
  ~10,680 bytes of compact JSON for one key and ~21,291 for a two-key overlap pair (the hex encoding of
  the bundle is the bulk of it, 5,248 characters per key). AG-prepare measured the entry at 5,346 B and the pair at 10,693 B at the real
  intake — the two figures quoted above double-count the bundle hex — which puts the byte-derived ceiling at **196
  single-key clients or 98 overlap pairs** per file; the documented, recommended ceilings are **96 and 48** (§9.1
  D-LC4). Oversize is refused with a named error naming the byte count and the cap; it is never
  truncated and never parsed as a prefix.

### 4.2 Which key: the identity selector, derived, never secret (ruling D-AI1)

The client hello carries `clientID`; a server holding two valid keys for one ID still needs to know
which one the client means. Ruling D-AI1 defers the selector to AI: AG freezes a selector-free grammar
(`PRDs/pq-wire-contract-2026-12-09.md` §3, §4), so AI owns its width, its meaning, and its test vectors.

* **Definition.** The selector is the first **8 raw bytes** of `SHA-384(bundle)`, where `bundle` is the
  identity public bundle defined in the contract §2. `auth.IdentityFingerprint`
  (`pkg/auth/auth.go:683`) is the **hex rendering** of that same digest, so:
  `selector == digest[:8]` and `fingerprint == hex(digest)`. The two are not interchangeable prefixes:
  taking the first 8 **characters** of the fingerprint yields 4 digest bytes, not 8 — the exact 4-byte
  truncation D-AI1 warns about. Any comparison is on raw bytes, never on a hex-string prefix
  (the same class of bug as `keyID`-vs-`raw` in `internal/runner/evict.go:178-200`).
* **Published test vectors** (normative; a unit test asserts both rows exactly, and the second row is
  the regression test for the hex-truncation trap):

  | Input | SHA-384 (hex) | Selector (8 raw bytes, hex) | First 8 hex chars (the trap) |
  |---|---|---|---|
  | bundle of all zero bytes | `dc01efef3b12b8e9a70b88b7e7d03ce8aaa459df73bb1b98de87ab5ca9fbabd2974d464caf275510b79342f9ea3a2be3` | `dc01efef3b12b8e9` | `dc01efef` |
  | bundle of all `0xff` bytes | `27ee4a52c430b637b48bfba809b51bd48e2f54402f03b1d5176ffc3ff245368cf25afb90dd815e19842431ca60529841` | `27ee4a52c430b637` | `27ee4a52` |

* **Where it is used in AI.** Everywhere a human or a machine reads: refusal text (§6), `burrow status`,
  `burrow check`, the rotation and eviction log lines, and the client's own record of which of its keys
  it is presenting. It is computed from the packed bundle bytes, never from a hex or base64 rendering.
* **Where it is NOT used in AI.** It is not a wire field. The frozen transcript excludes the selector
  (`PRDs/pq-wire-contract-2026-12-09.md` §4: *"Explicitly not in the transcript: … the identity
  selector"*), flight 1 carries only `version ‖ suite_flags ‖ id_len ‖ id ‖ mode` (§3), and AI's
  amendment rights are "pin file and ring schema, session close semantics" (§7) — not the flights. So AI
  **cannot** put the selector on the wire, and §9.2 C-1 resolves how the gap is closed: **option (b)**.
  The client picks locally among its own keys; the server resolves ambiguity by trying each *valid* key of
  the authenticated id in ring order and recording which one authenticated. The selector is an operator
  label — log lines, status, `burrow check`, error text — carrying the two vectors above as its fixture.
  Nothing on the wire carries it, so AG's selector-free grammar stays intact.

### 4.3 Enforcement points

| Moment | Check | Failure |
|---|---|---|
| Ring load (`startup`, `burrow reload`, `SIGHUP`) | Schema and shape; `alg` present; size within the AC-AI-16 ceiling; selector uniqueness per ID (PQR-28 naming: selector, never "key_id"); **validity and revocation of every entry** | Structural failure: reload refused, previous generation retained (§4.3; AC-AI-16). Inactive-but-valid identity: accepted, denied per ID, warned (AC-AI-1) |
| Authentication (handshake) | Selected key present, not revoked, `not_before ≤ now < not_after` | Session refused, named error with computed selector and fingerprint (§6), one log line |
| Every rekey | Peer key still present, not revoked, still valid | Rekey refused, session closed; the close class depends on the reason (AC-AI-15), **not** a uniform clean EOF |
| Client reload control (AC-AI-14) | Pin file parses, every entry valid, generations swapped atomically | Reload refused with the offending line number; previous pin generation stays live and is reported |
| `burrow status` / `burrow check` | Reported, never enforced | — |

Two rules the review forced into the open:

* **A refused reload must never swallow the operator's intent** (PQR-19). When a load is refused for a
  *structural* reason the daemon keeps the previous generation, logs at Error naming the path, the
  error, and the retained generation, and reports the retained generation in `status`
  (`internal/runner/keyring_holder.go:50-74`). At a cold start, where there is nothing to retain, the
  daemon refuses to start rather than serving an empty ring and silently accepting nobody.
* **"Enforce at every rekey" cannot see a disk edit** (PQR-08). Enforcement reads the in-memory
  generation (`internal/runner/keyring_holder.go:50-74,95-105`), so a missed reload means nothing
  changed, and `--rekey 0` disables the timer entirely while the server's ask is conditional and its
  timeout is a transport deadline, not an authorization deadline. So every session carries an
  **authorization deadline**: `enforce_after`, exposed per session in `status`, computed as the later of
  the next rekey and the last successful load. When a revocation lands on a live session that cannot be
  cut immediately, the daemon logs `client=<id> key revoked enforcement=next-rekey enforce_after=<d>`
  instead of leaving the operator to infer it (AC-AI-2b).

### 4.4 Client pin handling and the reload control (rulings D-PQ13, closes PQR-10 and PQR-14b)

* `--server-key` becomes repeatable, and the pin file accepts multiple entries — one fingerprint per
  line, optionally `fingerprint not_after=2027-12-09T00:00:00Z`. AG's fingerprint binding is unchanged;
  a presented server identity matches if it equals **any** valid pinned entry.
* **`SIGHUP` keeps its meaning: teardown.** The client handler
  (`cmd/burrow/up.go:205-216`) exists so a dropped terminal drains and tears down like `SIGINT`; the
  daemon keeps SIGHUP-as-reload precisely because the client is not wrapped. v0.1's
  "reload the pin file on `SIGHUP` without touching a live session" is therefore **retired by ruling
  D-PQ13** (AC-AI-4), not reworded.
* **`SIGUSR1` is the client reload control.** It re-reads and re-validates the pin file and swaps the
  client's pin generation **in place**, leaving the live session untouched, and logs the new entry count
  and fingerprints. `SIGUSR1` is unused anywhere in the tree today, so it carries no legacy contract.
  `contrib/burrow@.service` gains `ExecReload=/bin/kill -USR1 $MAINPID`. `burrow@.service` is one
  template serving both roles — the client instance (`Description=burrow VPN client`,
  `ExecStart=… burrow up <conf>`) and the server instance, "the same shape with
  `ExecStart=/usr/local/bin/burrow up /etc/burrow/server.conf`" (`contrib/burrow@.service:3-12`,
  `USAGE.md:696-724`) — which is exactly why the reload control is one role-independent signal: USR1
  means "reload whatever you are", `SIGHUP` keeps its per-role meaning. Neither instance has an
  `ExecReload` today.
* **The reloaded file must authorize the next reconnect** (PQR-14b). Both client paths read audited pin
  bytes **before** their reconnect loops (`cmd/burrow/dial.go:87-97`, `internal/iface/upclient.go`), and
  the flag path additionally rejects any change from the fingerprint of its first successful connection
  (`internal/iface/session_establish.go:140-158`): a valid key B sitting on disk next to A still fails.
  AI therefore (a) makes pin state an atomic audited **generation** the reconnect path re-reads instead
  of a value captured at startup, and (b) states when an authorized reload supersedes the process pin —
  the pinned-mismatch refusal stays terminal, because that is revocation truth (`USAGE.md:838`).
  Tested: A→B authorized reload reconnects; an unauthorized C still refuses; a malformed reload keeps
  the previous generation and says so.
* Pin-file errors are refused loudly, with the offending line number.

### 4.5 Rotation procedures (product, not appendix)

Ruling D-PQ12 funds true zero-downtime rotation, so **these drills contain no restart step on either
end** (v0.1 had one in each, and each one terminated the transport — PQR-11). The mechanism that makes
this possible already exists in the daemon: the key-ring holder swaps a whole generation under a write
lock while readers hold the generation they snapshotted
(`internal/runner/keyring_holder.go:31,50,62,95`). AI gives the client and the identity signer the same
discipline.

**In-flight packets during the swap** (AC-AI-3). Neither end binds a signing identity to the connection:
a signature uses whatever generation is current at the instant of signing, read under the holder's lock,
so a swap between two packets of one flight cannot produce a mixed-generation flight. A receiver keeps
the generation it verified for the lifetime of the flight it is verifying and never re-resolves
mid-flight. Rekeying continues on the existing session — there is no re-handshake and no wire change,
because the rekey carries no identity signature (ruling D-PQ12). A packet in flight across the swap
verifies because both generations are valid at that moment (AC-AI-9); that guarantee is exactly what an
early retirement removes, which is why retirement — held outside the routine runbook by ruling D-PQ15 — is
the only step allowed to end sessions.

**Client identity, with overlap.**

```
1. burrow identity-keygen --rotate --validity 365d    → prints new fingerprint + selector, writes the
   new seed atomically (temp + fsync + rename), keeps the previous seed as <path>.bak
2. add the new key to clients.json under the same id, not_before now, not_after now+30d
3. systemctl reload burrow@<iface>     → daemon hot-swaps its verifier generation: both keys valid,
   zero evictions (AC-AI-3b), no restart, live sessions untouched
4. kill -USR1 <client>                 → client hot-swaps its signer generation and pin generation:
   no restart, no reconnect, live session untouched; the next signing event uses the new key
5. burrow check pin            (client) and burrow status --json   (daemon): both keys present,
   live_sessions_on_old_key reported
6. (no step)  → retirement is NOT part of this runbook (ruling D-PQ15). K1 stays in the ring until past
   its not_after and ages out on its own validity window; nothing is removed and nothing is dropped
   --  early retirement is a compromise-response action only:
   burrow identity-keygen --retire --id <id> + reload  → prints the live-session count first, then closes
   those sessions with reason="key rotated" (reconnectable), NOT the terminal revocation close of D-PQ11
```

Steps 1-5 are what "zero downtime" claims, per ruling **D-PQ15**: the add and the hot swap drop nothing,
and neither process restarts. The honest edge is the ageing boundary, not a runbook step — a live
session's *authenticated* identity is fixed at its handshake, so when K1 passes `not_after` the session is
refused at its next rekey and the client re-authenticates on K2. That re-authentication is scheduled,
predictable, and covered by the retained metric-9100 metric only when the client runs with `--reconnect`
(`USAGE.md:865`); without it the gap is cleartext traffic, and the drill says so rather than claiming zero
drops forever. Early `--retire` deliberately sits outside this runbook: it is how an operator responds to a
suspected compromise, and it is the one action that ends sessions on purpose (§9.2 C-3, resolved by D-PQ15).

**Server identity, with overlap.**

```
1. burrow server-keygen --rotate --validity 365d      → new seed + new fingerprint + selector
2. every client adds the new fingerprint to its pin file; kill -USR1 each client (no reconnect)
3. systemctl reload burrow@<iface>   → daemon hot-swaps its identity signer generation in place: new
   handshakes present the new bundle, live sessions keep running on the identity they authenticated
   with, no restart, no dropped session
4. after every client has reconnected at least once (burrow status reports the per-key live session
   count), remove the old fingerprint from pins; the old seed stays readable but unused
```

### 4.6 Expiry visibility

* `burrow status`: per-client `keys[]` with `alg`, selector, `not_after`, `revoked`; per-session
  `client_selector`, `server_identity_fingerprint`, `enforce_after`; daemon-level
  `expiring_within_30d`, `daemon_clock`, `max_seen_clock`, `keyring_bytes`, `keyring_clients`,
  `keyring_load_error`. Every field obeys the consumer contract in §4.9 (PQR-29).
* Startup and every reload: one warning line per key expiring inside `--expiry-warn D` (recommended
  default **30d**, §9.1 D-LC6), naming ID, selector, and fingerprint, never key material.
* `burrow check` on the **client** (PQR-30, §4.9): the client's own key, its remaining validity, the pin
  generation it loaded, and whether the last reload took effect.
* Evidence record: `identity_lifecycle` block plus the full suite string with the module version (AC-PQ-5).
* **Clock authority is named: the daemon's clock** decides admission; the client's clock decides only
  whether it dials. Ring and pin share one verdict per clock position across `not_before`, `not_after`,
  and each ±5-minute edge (PQR-23, AC-AI-8, AC-AI-19). A backward wall-clock step larger than the
  tolerance warns and is reported (`daemon_clock` vs `max_seen_clock`), and the daemon clock appears in
  refusal text: a VM restored from a snapshot a year behind silently extends every expired key, which
  turns "we rotate annually" silently false.

### 4.7 Deferred: observation-based enrollment (ruling D-LC2, PQR-31)

The v0.1 `KeyUpdate = observe` idea is **deferred out of AI**, not made optional. An unknown client
sends `version ‖ suite_flags ‖ id_len ‖ id ‖ mode` (contract §3) — not the identity bundle, and not even
a selector while AG's grammar is selector-free — so the daemon cannot reconstruct the key it just
refused, and unrestricted pre-auth logging has no stated size or rate bound. **Never promote a
fingerprint-only observation into an accepted identity** (R3). If enrollment is wanted later it needs a
separate bounded, authenticated administrative intake that retrieves the bundle. AC-AI-11 is retired
accordingly, and §4.5 keeps the ring edit as the one enrollment path.

### 4.8 Alternatives considered

| Option | Why not |
|---|---|
| Short-lived certificates with a CA | Imports a PKI, clock discipline, and a revocation protocol to replace two fields and one rekey check |
| Try every ring key for an ID until one verifies | Multiplies verification cost, blurs the refusal message, and hides a wrong-key configuration — but it is one of the three answers to §9.2 C-1, so it is not dismissed here |
| Enforce expiry by tearing down live sessions on a timer | Needs a validity watcher and a new close reason for something the rekey check already covers |
| Rotate by ratcheting the identity inside the session | Signing keys cannot ratchet silently — the pin or ring must change somewhere, or the property is fake |
| Require expiry (no unbounded keys) | Breaks existing deployments and lab uses for a policy preference; optional-with-visibility gets the same outcome |
| Restart-based rotation with a documented gap | v0.1's implicit choice; the owner rejected it (D-PQ12) because with `--reconnect` off the gap is cleartext traffic |
| Refuse the whole ring when any ID is fully expired | v0.1's choice; rejected by PQR-19 because the refused reload retains the key under revocation |
| AI carries the selector on the wire | Outside AI's amendment rights (contract §7: pin file, ring schema, close semantics) against a frozen flight grammar |

### 4.9 Operational surfaces the review requires

* **Status consumer contract** (PQR-29, AC-AI-17). `internal/runner/status_server.go` already manages
  compatibility: schema version 2, fixed field order, a `handshake` field frozen at the historical
  literal, and table mode rejecting an unknown version (`internal/runner/status_server.go:40-45`,
  `cmd/burrow/status.go`). Every field AI adds MUST state: daemon or session scope; what absence means;
  how table and JSON modes render it; position in the fixed order; the response size bound; and whether
  it bumps `StatusVersion` or is additive. Old CLI against a new daemon is a required test. A field that
  can be non-zero with **zero live sessions** (a refused revocation, a load error) lives at daemon scope,
  not on a session row. Names stay distinct per PQR-28: ephemeral KEM fingerprint, server identity
  fingerprint, client identity fingerprint, identity selector, QKD key ID — five values, five names, one
  test that fills all five with different values and asserts each output line.
* **Client lifecycle surface** (PQR-30, AC-AI-18). Status is daemon-only and off by default
  (`USAGE.md:875`), so everything AI tells a client operator to watch is invisible exactly where
  rotation is noticed. AI adds an **offline** `burrow check <conf|ring|pin>` printing algorithm,
  identity fingerprint, selector, `not_after`, revoked state, loaded pin generation, and clock skew,
  exiting non-zero for expired or soon-expiring material and for a pin file whose last reload did not
  take effect. No long-lived service, no new trust boundary.
* **Error text is part of the design** (PQR-36, AC-AI-20). A single wrong character in an enrolled key
  must fail with something an operator can diff: `client=<id> computed_selector=<16 hex>
  fingerprint=sha384:<hex>` for the **rejected** bytes — never a truncated key prefix. Refusals of AI's
  own new classes go through the bounded, droppable refusal queue, aggregated per source and reason, so
  a 40-client fleet under `Restart=on-failure RestartSec=5` cannot write journal floods. Separately, AI
  adds three writes through `internal/secretfile`, whose atomic-publish error names the hidden temp file
  rather than the target — the ENOENT class that already cost an operator time on `server-keygen`. Fix
  it in AI, or state in `UPGRADING.md` that a rotation failure names the target path and wrote nothing.

## 5. Technical considerations

### Architecture impact

| Package | Change |
|---|---|
| `pkg/auth` | Ring schema v3 with `keys[]`; **load-time** validity/revocation judgment; selector derivation and uniqueness; size ceiling enforcement; ring fuzz extended |
| `pkg/tunnel` | Nothing on the wire; rekey gains a "peer key still valid" callback supplied by the runner |
| `internal/runner` | Generation-swapped signer/verifier holder for the identity (same discipline as `keyring_holder.go`); rekey-time enforcement hook with `enforce_after`; raw-close revocation path; expiry warnings; new status fields with the §4.9 contract |
| `internal/iface` | Atomic audited **pin generations**; reconnect path re-reads the pin generation instead of the startup value; client signer holder; `SIGUSR1` reload wired beside the existing `SIGHUP` handler |
| `internal/conf` | `--expiry-warn`, `[Daemon] RevocationEnforce`. **No `KeyUpdate`** (§4.7) |
| `internal/secretfile` | Atomic-publish error names the target path, not the temp file (PQR-36) |
| `cmd/burrow` | `identity-keygen`/`server-keygen --rotate/--retire --validity`; repeatable `--server-key`; pin-file parser; `burrow check <conf\|ring\|pin>`; ring-check output |
| `contrib/` | `ExecReload=/bin/kill -USR1 $MAINPID` on the `burrow@.service` template (one template, both roles, `USAGE.md:724`); `RestartPreventExitStatus=<revocation exit>` so D-PQ11's non-zero exit cannot restart-loop under `Restart=on-failure` |

### Dependencies

None new. Time handling stays in `time.Time` with UTC RFC 3339 on disk. HKDF usage follows the contract
§2 call form, which returns an error alongside the key; AI's identity-material code propagates that error
rather than discarding it.

### Performance impact

Per handshake: one selector comparison and one map lookup, so no measurable change. Per rekey: one
validity check. Ring load with N keys per client is O(total keys) and now also O(bytes) for the ceiling
check, unchanged in kind. `crypto/mldsa` verify cost dominates and is untouched.

### Technical risks

| Risk | Mitigation |
|---|---|
| A wrong clock expires a fleet (or keeps it alive) | ±5-minute tolerance; named clock authority; backward-step warning with `daemon_clock`/`max_seen_clock`; daemon clock in refusal text (AC-AI-19) |
| Overlap windows silently become permanent | `expiring_within_30d`, `live_sessions_on_old_key`, and a ring-check line printing every window still open past `not_after` |
| The hot swap corrupts an in-flight flight | Signer read at the signing instant under the holder lock; receiver pins the generation per flight (AC-AI-3) |
| Retirement silently drops sessions | Retirement is a separate operator step that prints the live-session count first and closes them with the reconnectable `key rotated` reason (AC-AI-3b, §4.5) |
| D-PQ11's non-zero exit becomes a restart loop | `RestartPreventExitStatus` on the client unit; reconnect table row; test asserts no respawn (AC-AI-15) |
| Selector implemented as a hex prefix, halving to 4 bytes | Published vectors in §4.2 with the trap column as the regression test (AC-AI-5) |
| Ring grows past the audited intake cap mid-rotation | Documented ceilings, preflight byte count, named oversize refusal, retained generation (AC-AI-16) |
| Ring schema churn across three versions | One strict parser, one version-detection point, one read-compat release per version, `burrow check ring` prints the detected version |

## 6. Design and UX

* **Fingerprints and selectors, never blobs.** Every new message and status field uses the identity
  fingerprint and the 8-byte selector, because nobody proofreads 5,248 hex characters (R5, PQR-36).
* **Rotation is a documented drill with tooling**, and the drill contains no restart; the commands in
  §4.5 are the ones `USAGE.md` and `UPGRADING.md` carry verbatim.
* **A refusal tells you which key you meant**: `client "laptop": selector dc01efef3b12b8e9 is not in the
  ring (valid: dc01efef…, 27ee4a52…), revocation is not the issue; daemon clock=2026-12-09T12:00:00Z`.
* **A reload answers whether it worked.** Every reload path — daemon `SIGHUP`, client `SIGUSR1` — logs
  the generation it adopted, or the generation it retained and why. "It looked like it reloaded" is the
  failure PQR-08 describes.

### Accessibility requirements

No GUI. All lifecycle state is plain text in `burrow status`, `burrow check`, and one-line logs.

## 7. Release strategy

### Rollout plan

1. Rulings D-PQ11/D-PQ12/D-PQ13/D-AI1 recorded in `SPEC-AI.md`; §9.1 values confirmed; §9.2 conflicts
   answered by the owner before the relevant step starts.
2. Ring schema v3: validity, revocation, **load-time judgment**, selector, size ceiling; fuzz extended;
   read-compat for v2.
3. Membership-based eviction (AC-AI-3b) — land this **before** anything encourages a two-key ring.
4. Identity signer/verifier holders on both ends + rekey-time enforcement hook with `enforce_after`.
5. Client pin generations + `SIGUSR1` reload + next-reconnect authorization + the unit `ExecReload`
   and `RestartPreventExitStatus` hooks.
6. Raw-close revocation with the non-zero terminal exit and `RestartPreventExitStatus`, plus the
   `USAGE.md` reconnect row.
7. Status fields to the §4.9 contract, `burrow check`, expiry warnings, clock reporting.
8. Full CNSA 2.0 claim in the evidence record, `SECURITY.md`, `USAGE.md`, `UPGRADING.md`, `README.md`.

### Feature flags

Validity fields are optional, so a ring that does not use them behaves exactly as in AG.
`[Daemon] RevocationEnforce` defaults to `load` (§9.1 D-LC5). No `KeyUpdate` flag ships (§4.7).

### Rollback plan

Remove the `keys[]` fields to return to a v2 ring; the read-compat path means no file rewrite is required
to roll back within one release. Enforcement is a code revert, not a data migration. The pin file gains
entries but keeps the single-entry format readable, so a rolled-back client still reads its pin file.

## 8. Resolved decisions

| Question | Decision | Rationale | Impact |
|---|---|---|---|
| Expiry semantics | Gate authentication and rekey, judged at load; no session-killer timer | One enforcement point with teeth, no watcher | A session can outlive its key by up to one rekey interval; `enforce_after` makes that visible instead of implicit |
| Whole-ring refusal on an expired ID | **No** (changed in 0.2) | A refused reload retains the key under revocation | Expired IDs are accepted, denied individually, warned |
| Multiple keys per ID | Yes, with overlap as the intended use | The only way rotation avoids an outage | Ring load asserts selector uniqueness per ID; eviction must be membership-based |
| Session retention during overlap | **Membership-based** (added in 0.2) | A single-key lookup evicted the fleet the moment the second key was added (PQR-07) | `ringEvictReason` compares against every key of the ID |
| Continuity target | **True zero-downtime, no restart** (ruling D-PQ12, overrode the smaller recommendation) | A restart gap is cleartext traffic with `--reconnect` off | Signer hot-swap on both ends; "zero downtime" is scoped to the add and swap steps by ruling D-PQ15, so early retirement is the one action that ends sessions (§9.2 C-3) |
| Key selection | Client-side among its own keys; the server tries each *valid* key of the id in ring order and records which one authenticated (ruling D-AI1, §9.2 C-1 option (b)) | Deterministic, cheap, honest refusals, no wire change | The 8-**raw**-byte selector is an operator label with published vectors, not a transmitted field |
| Client reload | **`SIGUSR1`**, with `SIGHUP` keeping teardown (ruling D-PQ13) | `SIGHUP` already means "dropped terminal, tear down" | The `burrow@` template gains `ExecReload=… -USR1`; reconnect path re-reads pin generations |
| Revocation close | **Raw close, non-zero terminal exit, never reconnects** (ruling D-PQ11) | A clean EOF exits 0, so nothing restarts and traffic leaks in cleartext | `USAGE.md` gains a revocation row; unit gains `RestartPreventExitStatus` |
| Trust-on-first-use | **Deferred** (PQR-31) | The refused arrival does not carry the bundle | Ring edit stays the only enrollment path |

## 9. Rulings required from the owner

### 9.1 D-LC1–D-LC6 reissued (values **confirmed by the owner, 2026-12-09**)

D-PQ11, D-PQ12, and D-PQ13 changed what enforcement means, so the v0.1 D-LC table is reissued with
concrete values. Item titles are renumbered from v0.1 and are given explicitly here to keep the IDs
unambiguous; the v0.1 `KeyUpdate` item is resolved as **deferred** (§4.7) and needs no value.

| ID | Parameter | Recommended value | Why |
|---|---|---|---|
| D-LC1 | Expiry enforcement point | Gate authentication and every rekey, judged at load; expose `enforce_after`; no session-killer timer | A hard timer cuts live tunnels at midnight; the rekey bound alone cannot see a disk edit (PQR-08) |
| D-LC2 | Clock-skew tolerance | Fixed **±5 minutes**, ring and pin sharing one verdict per clock position | Two half-implemented grace windows are worse than one named one (PQR-23) |
| D-LC3 | Pin expiry semantics | A pin's `not_after` is checked at handshake and reported at reload; **not** re-checked at rekey | Pins authorize an admission; tearing down a live session for a pin that aged out re-imports the timer D-LC1 rejects |
| D-LC4 | Ring/pin size ceiling | Apply the 1 MiB cap to ring and pin files as a **new** bounded read — the cap exists only on the anchor path (`internal/conf/audit.go:318-336`) and the ring read is unbounded today (`internal/runner/status_server.go:262`) — as the documented maximum; **96 single-key clients or 48 overlap pairs** per file; oversize refused by name, never truncated | Computed ceilings are 98 and 49 with both validity fields and both TUN addresses; the review's ~200-keys figure counted hex only (PQR-27) |
| D-LC5 | Revocation enforcement point | `[Daemon] RevocationEnforce = load` (default) or `next-rekey` | `load` makes the log line true and does not depend on a rekey the client may have disabled with `--rekey 0` |
| D-LC6 | Expiry-warning window | `--expiry-warn 30d`, warn-only, never enforced | Matches the existing 30-day warning; mandatory expiry breaks lab and CI keys |

### 9.2 Conflicts escalated during drafting — **all three resolved** (C-1 and C-2 by the orchestrator, confirmed by the owner; C-3 by the owner as ruling D-PQ15)

**C-1 — the selector had no transport that AI is allowed to use.** Ruling D-AI1 defers the
selector to AI and AG freezes a selector-free grammar, but flight 1 carries only
`version ‖ suite_flags ‖ id_len ‖ id ‖ mode` (contract §3), the transcript explicitly excludes the
selector (contract §4), and AI's amendment rights are "pin file and ring schema, session close
semantics" (contract §7). So AI may define and *display* the selector but may not *transmit* it.
Options: (a) AG re-opens flight 1 to carry the reserved 8 raw bytes with these vectors; (b) AI adopts
per-ID try-every-key verification and uses the selector for operator text only; (c) the selector is
carried inside a channel AI already owns. **RESOLVED by the orchestrator, 2026-12-09: option (b)** — **confirmed by the owner, 2026-12-09.** There is
no wire selector. The client chooses locally among its own keys; the server resolves ambiguity by trying each
*valid* key of the authenticated id in ring order and recording which one authenticated. Option (a) is
rejected because it re-opens a grammar AG has just frozen (PQR-15 calls that a regression of `AC-AG-15`), and
option (c) has no home — AI owns no channel that could carry it. The selector keeps its published vectors as
an operator label only.

**C-2 — D-PQ11 demands a client-visible reason that the frozen frame format cannot carry.**
D-PQ11 requires the revocation reason to be observable on the client; the frame format is frozen for the
whole program (contract §7), and today the reason vocabulary (`key removed from ring`, `key rotated`,
`assignment changed`, `internal/runner/evict.go:47-53`) exists only in the **daemon's** close line, while
the client sees either an authenticated EOF or raw transport death. AI can deliver the raw close, the
non-zero exit, and the terminal no-reconnect behavior inside "session close semantics"; it cannot deliver
a reason *string*. **RESOLVED by the orchestrator, 2026-12-09** — **confirmed by the owner, 2026-12-09:** the mechanism is **contract §8's cleartext
reason record** — up to 32 ASCII bytes of readable text, then a raw close — owned by AG-activate and used by
AI for the revocation and expiry closes. The reason therefore *is* client-observable, through a channel that
requires no frame-format change: the client classifies `revoked`, exits non-zero, and never reconnects.
AC-AI-15 names the reason string and its source in §8 rather than relying on the exit code alone.

**C-3 — "zero downtime" and the retirement step.** D-PQ12 funds live signer replacement with no
restart, but a live session's *authenticated* identity is fixed at its handshake, so removing the old key
necessarily ends the sessions still authenticated by it. Either those sessions close with the
reconnectable `key rotated` reason (a sub-second gap each, cleartext unless `--reconnect` is active), or
retirement is deferred out of the rotation runbook entirely until a session's key ages out.
**RESOLVED by the owner, 2026-12-09 — ruling D-PQ15, second option.** Owner's words: *"then let's continue
with zero downtime rotation for now. We may make this an option in the future if we want the key
retiring."* Zero downtime is therefore scoped to the add and swap steps (drill steps 1-5, AC-AI-3,
AC-AI-3b); retirement leaves the routine runbook, old keys age out on their own `not_after`, and the
session still on such a key is refused at its next rekey with a **reconnectable** close so it
re-authenticates on the new key. `--retire` survives as an explicit compromise-response action that prints
the live-session count and then closes the remainder with `key rotated`. A knob that lets an operator choose
evict-on-retire is **deferred to the `SPEC-AI.md` deferred list**, not designed now — the owner asked for zero downtime, not for a
second rotation mode.

## 10. Acceptance criteria

| AC | Criterion | Verification |
|---|---|---|
| AC-AI-1 | Ring v3 parses `keys[]` with validity and revocation; unknown fields, duplicates, and case variants stay refused; a structurally valid but fully expired ID is **accepted** with a warning naming the ID and latest expiry | Ring parse tests, plus the extended ring fuzz target shipping a seeded crasher under `testdata/fuzz/<Target>/` — `FuzzKeyRing` today treats every rejection as acceptable (`pkg/auth/fuzz_keyring_test.go:22-36,66-75`), so a green run alone proves nothing — and one edit containing an expired ID and a revoked ID (PQR-19) |
| AC-AI-2 | An expired or revoked key is refused at authentication and at the next rekey, with a named error; the close class follows AC-AI-15; `enforce_after` is exposed per session | Table-driven auth tests, live-session rekey on an injected clock, and a `--rekey 0` case |
| AC-AI-2b | The reload diff judges validity and revocation at load: immediate eviction, or `client=<id> key revoked enforcement=next-rekey enforce_after=<d>` plus the `enforce_after` status field | Missed-reload test and disabled-rekey test, judged separately (PQR-08) |
| AC-AI-3 | A client identity rotates with **zero** dropped packets, **no restart of either process**, using the §4.5 drill: signer read at the signing instant, receiver generation fixed per flight, no re-handshake | Root-gated packet continuity (AC-PQ-3), a swap-mid-flight test, and a doc gate asserting neither drill invokes a restart command |
| AC-AI-3b | Retention is membership-based: a session survives while its authenticated key matches **any** key of its ID | Eviction unit tests plus a two-key reload with zero evictions (PQR-07) |
| AC-AI-4 | *retired by ruling D-PQ13* — client pin reload on `SIGHUP`; replaced by AC-AI-14 | — |
| AC-AI-5 | With two valid keys for one id the server authenticates by trying each valid key in ring order and records which one authenticated, in the session record and the startup line; a duplicate selector per ID is refused at ring load; no wire field carries a selector | Two-valid-key auth tests, ring load tests, the §4.2 vector test, and a golden asserting flight 1 is byte-identical to AG's grammar |
| AC-AI-6 | *retired by the frozen contract §4 and ruling D-AI1* — `key_id` inside the signed transcript; the transcript excludes the selector, and AI adds no transcript field (see C-1) | Contract §4 mutation matrix owns this ground |
| AC-AI-7 | A fully expired ID is accepted at load, denied individually at authentication naming the expiry, and warned — never a whole-ring refusal | Ring load plus auth test asserting an unrelated revocation in the same file still lands |
| AC-AI-8 | One verdict per clock position for ring **and** pin at `not_before`, `not_after`, and each ±5-minute edge; skew inside ±5 minutes changes nothing | Boundary table on an injected clock (PQR-23) |
| AC-AI-9 | `burrow status` reports per-key `alg`, selector, `not_after`, `revoked`, per-session `enforce_after`, and daemon-level `expiring_within_30d`, `daemon_clock`, `max_seen_clock`, `keyring_bytes`, `keyring_clients`, `keyring_load_error`; ephemeral KEM fingerprint, server identity fingerprint, client identity fingerprint, selector, and QKD key ID are five distinct names; the evidence record carries the full suite string with the module version | Status and evidence goldens plus a test filling all five names with different values (PQR-28, PQR-29) |
| AC-AI-10 | Ring v2 (single `alg`/`public_key`) is read with a per-client warning naming each, for one release; `burrow check ring` prints the detected version | Parse test plus warning golden |
| AC-AI-11 | *retired by PQR-31* — observation-based enrollment deferred; no `KeyUpdate` key ships, and a fingerprint-only observation is never promoted into an accepted identity | Conf-key absence gate plus §4.7 doc check |
| AC-AI-12 | Program gate green, including `make fuzz`, `make fips`, `-race` ×2, and the rooted wave, **plus a 40-client overlap test through the real audited file intake** | `PHASE-WORKFLOW.md` §3, verbatim |
| AC-AI-13 | Docs carry the §4.5 drills verbatim with no restart step, `SECURITY.md` states the lifecycle and enforced windows, the `USAGE.md` reconnect table gains the revocation row, and no stale "no rotation protocol" text remains | Doc-truth sweep against `USAGE.md:320` and `:838` plus citation gate |
| AC-AI-14 | `SIGUSR1` reloads the client pin generation in place leaving a live session untouched; `SIGHUP` still tears down a client (terminal-loss cleanup intact); the reloaded generation authorizes the **next** reconnect; `burrow@.service` carries `ExecReload=/bin/kill -USR1 $MAINPID`; a malformed reload retains the previous generation and says so | A→B authorized reload reconnects; unauthorized C still refuses; malformed reload keeps the old generation; HUP teardown test (PQR-10, PQR-14b) |
| AC-AI-15 | A revoked live session is closed **raw** (no authenticated EOF), the client exits **non-zero**, does not reconnect, and does not restart-loop under the shipped unit; the `USAGE.md` row states "never reconnects, never exit 0"; protected traffic never returns to the physical default route unnoticed | Live revoke asserting exit code ≠ 0, no reconnect, no respawn, and a routing check (D-PQ11, PQR-09) |
| AC-AI-16 | The ring/pin size ceiling is named and enforced through the daemon's own audited intake: oversize refused with a named error giving byte count and cap, migration preflight reports the exact count, nothing is truncated, and a refused reload retains the previous generation | 96/48-boundary tests, 40-client overlap at the real intake, retained-generation test (PQR-27) |
| AC-AI-17 | Every new status field declares daemon-or-session scope, absence semantics, table and JSON rendering, ordering, the response size bound, and its `StatusVersion` policy; conditions possible with zero live sessions are daemon-scoped | §4.9 contract in `SPEC-AI.md`, old-CLI-against-new-daemon test, zero-session test (PQR-29) |
| AC-AI-18 | Offline `burrow check <conf\|ring\|pin>` prints algorithm, identity fingerprint, selector, `not_after`, revoked state, loaded pin generation, and clock skew, with defined non-zero exit classes for expired, soon-expiring, and reload-did-not-take-effect | CLI goldens plus exit-code tests (PQR-30) |
| AC-AI-19 | The clock authority is named in docs; a backward wall-clock step larger than the tolerance warns and is reported; the daemon clock appears in refusal text | Injected-clock tests including a snapshot-restore simulation (PQR-23) |
| AC-AI-20 | Refusals name the computed selector and the fingerprint of the **rejected** bytes, never a key prefix; AI's new refusal classes aggregate through the bounded queue; `internal/secretfile` publish errors name the target path | Error-text goldens, a refusal-flood aggregation test, and a rotation-failure message test (PQR-36) |
| AC-AI-21 | Retirement is **not** a step in the routine rotation runbook (ruling D-PQ15): a rotation ends with both keys present and the older one ageing out on its own `not_after`; a key past `not_after` is refused at authentication and at the next rekey with a **reconnectable** close, and the client re-authenticates on its new key. Explicit `--retire` prints the live-session count first and closes the remainder with `key rotated`, never with the terminal revocation close of D-PQ11 | Drill doc gate (steps 1-5 name no removal), an injected-clock test crossing `not_after` mid-session asserting a reconnectable close plus a successful re-auth on the new key, and a `--retire` test asserting the printed count and the reason string (D-PQ15) |

## 11. References

* `USAGE.md:320` ("There is no rotation protocol and no overlapping keys"), `:776` (`--rekey 1h`),
  `:838` (reconnect table: a clean close including a revocation eviction is terminal, exit 0), `:770,521`
  (physical default route), `:865` (metric-9100 gap coverage only with a reconnect budget), `:875`
  (status is daemon-only and off by default)
* `PRDs/pq-wire-contract-2026-12-09.md` §2 (identity material, fingerprint), §3 (flights — no selector),
  §4 (transcript — selector explicitly excluded), §7 (amendment rights by phase)
* `../../burrow-specs/REVIEW-PQ-2026-12-09.md` PQR-07, -08, -09, -10, -14b, -19, -23, -27, -29, -30, -31, -36;
  §10 owner rulings D-PQ11, D-PQ12, D-PQ13, D-AI1, and the D-LC1–5 reissue row
* `cmd/burrow/up.go:205-216` (`withClientSIGHUP`: client SIGHUP = teardown),
  `cmd/burrow/dial.go:87-97` (pin bytes read before the reconnect loop), `cmd/burrow/main.go:74-79`
  (`exitCode` mapping the revocation exit must reuse)
* `internal/iface/session_establish.go:140-158` (a changed daemon identity never reconnects on its own),
  `internal/iface/upclient.go` (client reconnect path consuming the startup pin value)
* `internal/runner/daemon_lifecycle.go:280-323` (daemon-mode SIGHUP watcher: ring reload only),
  `internal/runner/keyring_holder.go:31,50,62,95` (generation swap discipline AI reuses),
  `internal/runner/evict.go:47-53,178-200,381-398` (reason vocabulary, single-key comparison, raw-close
  precedent), `internal/runner/status_server.go:40-45,109` (schema version 2; `refusals_dropped`)
* `internal/conf/audit.go:20` (`maxAnchorBytes = 1 << 20`), `pkg/auth/keyring.go:110-133` (strict parser),
  `pkg/auth/auth.go:683` (`IdentityFingerprint`), `pkg/tunnel/rekey.go:722`
* `contrib/burrow@.service:9-12` (`ExecStart`, `Restart=on-failure`, `RestartSec=5`, no `ExecReload`)
* `PRDs/prd-post-quantum-program-2026-12-09.md` §4 R3/R4, AC-PQ-3/4/5;
  `PRDs/diagrams-post-quantum-2026-12-09.md` §5 rotation overlap timeline

## Changelog

| Date | Version | Change |
|---|---|---|
| 2026-12-09 | 0.1 | Phase AI drafted, including the rekey-time enforcement point and the client-side pin reload. Pre-review |
| 2026-12-09 | 0.2 | Remediated against `../../burrow-specs/REVIEW-PQ-2026-12-09.md`: implemented D-PQ11 (raw close, non-zero terminal exit, no restart loop), D-PQ12 (restart steps removed from both drills; signer hot-swap in place with in-flight packet rules), D-PQ13 (`SIGUSR1` reload control; `SIGHUP` keeps teardown; reloaded pin generation authorizes the next reconnect), D-AI1 (8-**raw**-byte selector with published SHA-384 test vectors). Retired AC-AI-4 (D-PQ13), AC-AI-6 (contract §4), AC-AI-11 (PQR-31); reversed the whole-ring refusal on an expired ID (PQR-19); added AC-AI-2b, AC-AI-3b, AC-AI-14–AC-AI-20 covering PQR-07, -08, -09, -10, -14b, -19, -23, -27, -29, -30, -31, -36. Reissued D-LC1–D-LC6 with concrete recommended values pending owner confirmation; escalated C-1/C-2/C-3 in §9.2 rather than silently resolving them. Corrected citations to `internal/iface/*` and `daemon_lifecycle.go:280-323` |
| 2026-12-09 | 0.3 | Owner rulings applied: D-LC1–D-LC6 values **confirmed**; the two orchestrator resolutions C-1 and C-2 **confirmed**; C-3 resolved by new ruling **D-PQ15** (owner: continue with zero-downtime rotation; retirement leaves the routine runbook; a future retire-evicts option is possible but deferred). §4.5 step 6 and its caveat rewritten, the §4.1 in-flight caveat reworded, the §8 continuity row scoped to add + swap, AC-AI-21 added, §9.1 restated as confirmed |
