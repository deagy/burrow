---
type: diagram-set
project: burrow
feature: "Post-quantum program (Phases AG-AI)"
status: draft — accompanies the PRDs, awaiting adversarial review
author: Daniel Eagy
created: 2026-12-09
last_updated: 2026-12-09
tags: ["#burrow", "#diagram", "#pqc", "#cnsa"]
---

# Post-quantum program: diagrams and size math

Superseded by `./pq-wire-contract-2026-12-09.md` — the frozen contract is the authority for every number in this document.

Companion to `prd-post-quantum-program-2026-12-09.md` and the three phase PRDs. Facts marked *today*
are read from source at HEAD 2026-12-09; everything else is proposed.

## 1. Crypto inventory: what is post-quantum today, and what AG/AH change

```
                       TODAY                          AFTER AG            AFTER AH
                   (read from source)                 (proposed)          (proposed)
 ──────────────────────────────────────────────────────────────────────────────────────
 session key
 establishment   ML-KEM-1024, ephemeral        ML-KEM-1024            ML-KEM-1024 ⊕ X25519
                 auth.go:491                   (unchanged)                              [PQ+classical]

 session seed      HKDF-SHA384(kemSS)            same shape           HKDF over
                  "burrow:session:v3"                                 kemSS‖xSS[‖qkd]
                  auth.go:779                                         "burrow:session:v4"

 rekey seed       HKDF(kemSS'), rekey.go:1408   unchanged             hybrid too         [phase AH]

 data cipher      AES-256-GCM, aesgcm.go:15     unchanged            unchanged          [~128-bit post-Grover]
 data keys /      HMAC-SHA256 expand            unchanged            unchanged          [~128-bit post-Grover]
   OTP pads      datakey_v3.go:19
 handshake MAC    HMAC-SHA256, handshake.go:226 unchanged           unchanged

 CLIENT IDENTITY  Ed25519  auth.go:334          ML-DSA-87 + Ed25519                 [CLOSES T2, T4]
 SERVER IDENTITY  Ed25519  auth.go:569   ──────► both required,
                                               suite-named on wire
                                               and in every key file

 QKD              stdio one-shot path only      (unchanged)          joins the session IKM
                  USAGE.md §"Where the seed can come from"                                          [CLOSES the QKD gap]
 ──────────────────────────────────────────────────────────────────────────────────────
                └─ the only non-post-quantum row in the "today" column is identity ─┘
```

## 2. v4 handshake, suite `0x01` (Phase AG)

Contract §3, transcribed verbatim in field order and size. Symbols per the contract: `K = 2624` (public
bundle), `S = 4691` (signature pair), `P = 0` when presentation is omitted and `K` when it is presented,
`X = 0` for suite `0x01` and `32` for suite `0x02`, `n` = client-ID length.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant S as Server
    Note over C,S: "suite_flags bit 7 (0x80) = key-presentation-requested, asserted by the client"
    C->>S: "flight 1 (4 + n) · version[1] ‖ suite_flags[1] ‖ id_len[1] ‖ id[n] ‖ mode[1]"
    Note over S: "ring lookup is a server-internal decision — unknown-ID and bad-signature<br/>stay indistinguishable on the wire (PQR §5(g))"
    alt pinned — bundle omitted, P = 0
        S->>C: "flight 2 (1601 + X) · suite_flags_echo[1] ‖ kemPub[1568] ‖ xPub_server[X] ‖ challenge[32]"
    else presented — bundle carried, P = K
        S->>C: "flight 2 (1601 + X + K) · suite_flags_echo[1] ‖ kemPub[1568] ‖ xPub_server[X] ‖ challenge[32] ‖ serverBundle[K]"
    end
    Note over C: "fresh ML-KEM-1024 keypair per session · encapsulate · derive ikm per suite (§4a)"
    C->>S: "flight 3 (1568 + X + S) · kemCT[1568] ‖ xPub_client[X] ‖ clientSig[S]"
    Note over C,S: "flight 3 is signed with tag burrow:auth:v4:client — clientSig[S] is one<br/>4,691-byte pair, ML-DSA-87 sig[4627] ‖ Ed25519 sig[64], both-or-nothing"
    S->>C: "flight 4 (S + P) · serverSig[S] ‖ serverBundle[K]"
    Note over C,S: "flight 4 is signed with tag burrow:auth:v4:server — same pair shape,<br/>both algorithms must verify against the ring key over the whole transcript"
    Note over C,S: "suite_flags and suite_flags_echo are BOTH inside the signed transcript (§4)"
```

Four rules make this more than a key-size swap:

* **Both-or-nothing.** `S = 4691` is one pair over one identical transcript. A session in which either
  signature fails is refused; there is no "either-of" mode (rule R3, AC-AG-3). The Ed25519 half is a hedge
  against an implementation break in ML-DSA, not decoration.
* **Two presentation modes.** Pinned: the client asserts `suite_flags` bit 7 (`0x80`), the server omits the
  bundle and answers with `P = 0`; the transcript binds `SHA-384(bundle)` instead of the raw 2,624 bytes.
  Presented: the bundle rides in flight 2 and flight 4 — a session either carries it twice or not at all
  (flight 4 presents exactly when flight 2 did). Pinning saves exactly 5,248 bytes (two 2,624-byte
  presentations; ruling D-AG2 — the discriminator rides on the hello *and* inside the signed transcript).
* **The echo is signed.** `suite_flags` and its echo are both inside the signed transcript, so an on-path
  attacker cannot flip bit 7 without breaking both signatures.
* **Ring lookup stays server-internal.** The ring is consulted only after flight 3's ciphertext and signature
  are read (as v3 does, `auth.go:529-541`); a pre-flight-2 membership check would create a client-ID
  oracle, so unknown-ID and bad-signature must remain indistinguishable on the wire (PQR §5(g)).

## 3. Handshake size math

Contract §6 is the authority; these are its literals, asserted as a codec-test budget (PQR-22), not
benchmark measurements.

| Suite | Mode | Bytes | vs v3 (`3363 + n`) |
|---|---|---|---|
| `0x01` | pinned (bundle omitted) | `12555 + n` | 3.7× |
| `0x01` | bundle presented | `17803 + n` | 5.3× |
| `0x02` | pinned | `12619 + n` | 3.8× |
| `0x02` | bundle presented | `17867 + n` | 5.3× |

v3 baseline: `3363 + n`. Pinning saves exactly 5,248 bytes: two 2,624-byte bundle presentations. Any figure
quoting a different saving has counted one presentation.

These are payload bytes of the auth exchange only — not frames, not rekey epochs, not memory. Frame
overhead and the tunnel handshake that follows are unchanged.

Consequence to check in AG's closeout, not assume: `MaxHandshakes`, the handshake budget, and
`--auth-timeout` were sized against v3-era payloads; re-check them against the contract §6 totals.

Rekey is unaffected by AG (it carries no identity signature — `pkg/tunnel/rekey.go:80-83`), and suite
`0x02` grows it by exactly 32 bytes per direction in AH (§4b).

## 4. Session seed derivation (Phase AH)

PQR-01: two separate derivations — the earlier panel merged them into one. The tunnel handshake nonces do
not exist when the auth signatures are made; the tunnel handshake produces them *after* authentication.

```
 (a) SESSION SEED — computed at auth time

   suite 0x01:  ikm = kemSS[32]
   suite 0x02:  ikm = kemSS[32] ‖ xSS[32]        fixed order, no separators

   sessionSeed = hkdf.Key(sha512.New384, ikm, nil, "burrow:session:v4", 32)

   salt nil, as in v3 (pkg/auth/auth.go:779)
   NO tunnel nonces anywhere in this derivation

 (b) DATA-KEY ROOT — computed at tunnel time, unchanged from v3

   salted by the two tunnel handshake nonces (clientNonce ‖ serverNonce)
   pkg/tunnel/datakey_v3.go:11-19,62-66   →   data keys and OTP pads

   explicitly a DIFFERENT derivation from (a); AG and AH do not alter it
```

QKD contributes to the session IKM only from Phase AJ onward (ruling D-PQ8) — the v4 construction above
carries no `qkdKey`. Where AJ does contribute one, the QKD key is the **last** input to the chain and the
hash stays SHA-384 (§7); whether it joins the session IKM at all is open owner item D-AJ4.

Zeroing either contribution of `0x02` must change the output — that is a KAT, not a claim about security;
neither a KAT nor a substitution test proves independence (PQR-05). `0x02` refuses hostile peers by
enumerating the low-order encodings listed in contract §5: `crypto/ecdh` clamps the scalar before the
multiply, so every scalar is a multiple of 8 and any input of order dividing 8 lands on the identity,
producing the all-zero secret that `crypto/ecdh` refuses — and it refuses **nothing else**. An earlier draft
of this document claimed six of seven low-order vectors survive with a usable secret; that was wrong and is
withdrawn, together with the "degrades to ML-KEM plus three bits" consequence that rested on it. What
remains true is why the enumeration is still required: the refusal must be explicit, naming the suite and
the value, not a coincidence of which inputs happen to zero out. X25519 is a hedge against a classical
break of ML-KEM, not a second quantum backstop.

Three properties are routinely conflated and are kept apart here (contract §5; SPEC-AH AH3):

* **Protecting later epochs from a passive recorder** — already true, because rekey messages are encrypted
  under the current session key (`pkg/tunnel/rekey.go:9-11`).
* **Recovery after a session-key leak** — already true before AH, because each epoch is sealed under the
  pre-rekey keys and every rekey already mints a **fresh ML-KEM pair** (`rekey.go:81-82,1408-1422`). AH may
  not claim this as its own gain.
* **Chaining the previous epoch's seed into the rekey IKM** — the one thing AH adds. It bounds exposure to
  one weak epoch rather than the session, and it is proposed for suite `0x02` only, because chaining `0x01`
  changes what an AG build and an AH build agree on (open owner item **AH-D10**).

### 4b. Rekey seed

```
 one shared helper serves session and rekey derivation

   info = "burrow:rekey:v1" ‖ uint32BE(epoch) ‖ binder     (pkg/tunnel/rekey.go:1414-1422)

   epoch and binder must survive into the shared helper — flattening the info string
   makes epoch-N and epoch-M keys collide for equal nonces; AC-AH-4 alone is insufficient,
   AC-AH-4b is the KAT that the rekey seed varies with epoch and binder

   per-suite sizes (INIT / REPLY / CONFIRM):
     suite 0x01:   1605 / 1637 / 37
     suite 0x02:   1637 / 1669 / 37      (+32 B of xPub per direction)

   rekeyNonceSize = 32, not 16 (pkg/tunnel/rekey.go:70,84-85, pinned by TestRekeyMessageSizes)

   suite 0x02 also carries the X25519 contribution in the rekey payload and erases the received
   ephemeral and the derived shared secret once the epoch key exists; the payload layout is open
   owner item AH-D9, and its widths belong to the contract, not to this panel
```

## 5. Rotation with overlap (Phase AI)

Rotation is a hot swap with no process restart (ruling D-PQ12): the signer is replaced in place on both
ends. Two keys are valid per ID through the overlap, and the runbook retires nothing (ruling D-PQ15): the
old key ages out on its own `not_after`, and a session still on it is refused at its next rekey with a
reconnectable close so it re-authenticates on the new key. Early `--retire` is a compromise-response action
that closes those sessions deliberately.

```
 client identity rotation — zero dropped sessions, zero daemon restarts

 ring for "laptop"          │ K1 valid          │ K1,K2 valid       │ K2 valid        │
                            │                   │  ← overlap →      │                 │
 ───────────────────────────┼───────────────────┼───────────────────┼─────────────────┼──▶ time
 client signer (hot swap)   │ K1                │ K1 → K2, in place │ K2              │
 packet loss                │        0          │ 0                 │ 0               │

 enforcement, no matter what the operator forgets:
   handshake        → selected key must be present, unrevoked, not_before ≤ now < not_after
   every rekey      → re-check; on failure close with state=revoked
                      default --rekey 1h ⇒ bounded exposure, not session-lifetime exposure
```

```
 server identity rotation — clients adopt the new key BEFORE the server switches

 every client pin file      │ pin A             │ pin A + B (client │ pin A or B      │ B
                            │                   │  reload control,  │                 │
                            │                   │  session survives)│                 │
 daemon signer (hot swap)   │ A                 │ A                 │ B, in place     │ B
                            └── no handshake in this window can fail because a client
                                has not yet seen B: B is pinned first, then used
```

The client reload control is distinct from SIGHUP, which keeps its teardown meaning on the client
(ruling D-PQ13); daemon-side SIGHUP reloads only the ring today (`USAGE.md` §"Server identity") and AI extends it to the
server signer, hot-swapped in place.

## 5b. QKD on the session path (Phase AJ)

The wire facts — flag position, widths, where the key ID rides — are the contract's (§1 and its AJ
section); this panel shows only who asks the KME when, and why the order matters. Ruling D-PQ8 moved QKD
out of AH precisely because the earlier design had no two-ended protocol: one side held a key the other
could not know about.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant S as Server
    participant K as KME (HTTP)
    Note over C,S: "the QKD-requested flag is set in flight 1 and echoed in flight 2; both are inside<br/>the signed transcript, so neither end can quietly drop QKD on the other"
    C->>S: "flight 1 · flags (QKD requested)"
    S->>C: "flight 2 · flags echoed (accept or refuse)"
    Note over C: "client mints ONE session key at the KME, once, for this session"
    C->>K: "GET /v1/key (HTTPS)"
    K-->>C: "32-byte key + key id"
    C->>S: "flight 3 · kemCT ‖ sig ‖ key id — the id is covered by the client signature"
    Note over S: "the server fetches ONLY after the client signature verifies — a<br/>pre-verification fetch lets an unauthenticated peer drain the KME"
    S->>K: "GET /v1/key?id"
    K-->>S: "same 32-byte key"
    Note over C,S: "one key, both ends, no second KME call in the session path.<br/>It is the last input to the §5 derivation chain (open item D-AJ4)"
```

Four things this panel is asserting, each of which was a defect in an earlier draft:

* **One key, not two.** Earlier text had each end fetching its own key and both contributing, which means
  four KME round-trips per session and two KMEs trusted on one link for no additional secrecy.
* **Fetch after verification.** The key ID is meaningless until the signature over flight 3 checks out;
  fetching first turns the KME into a rate-limited oracle reachable by anyone on-path.
* **No replay counter on the wire.** Replay of an old flight 3 already fails: the ML-KEM ciphertext is
  bound to this session's fresh keypair and the challenge is inside `T`. The consumed-key-ID state is a
  local store (scope, bound, eviction, behaviour across restart), not a sequence number.
* **What a KME failure means is an owner decision (D-AJ1), not an implementation detail.** Degrade to
  post-quantum-but-no-QKD with an operator-visible record, or fail the handshake; the two are different
  products. The related claim that a *disagreeing* end can see the truth is not deliverable as written —
  a client that cannot decrypt exits with the generic handshake error (`pkg/tunnel/handshake.go:29-31`) —
  so whether to carry an `HMAC(k_qkd, T)` confirmation in flight 3 is open owner item **D-AJ8**.

Nothing above needs hardware to test: the KME is reached over HTTP at a configurable base URL
(`pkg/etsi/etsi.go`), so an `httptest` server drives every branch including timeouts, short bodies, and
an id the KME does not recognise. The 32-byte ceiling is **our adapter's own choice** — the request asks
for `"size": 256` (`etsi.go:6`) — and not a limit imposed by ETSI GS QKD 014, which the earlier text
cited incorrectly.

## 6. Requirement traceability

| Threat | Open today | Closed by | Evidence |
|---|---|---|---|
| T1 passive quantum recorder | No | — already closed | ML-KEM-1024 + AES-256; seed never depends on a signature |
| T2 active quantum adversary | **Yes** | AG | AC-AG-1/3/5, AC-PQ-1 |
| T3 ML-KEM break | **Yes** | AH | AC-AH-2/3/4, AC-PQ-2 |
| T4 single-scheme implementation break | **Yes** | AG (dual signature) | AC-AG-3 |
| T5 stale or stolen long-term identity | **Yes** | AI | AC-AI-2/3/5, AC-PQ-3/4 |
| T6 degraded or failed QKD KME | n/a today | AJ (moved out of AH by ruling D-PQ8) | AC-AJ-7/8/9 |
| T7 unpinned MITM | **Yes** | AG (pin required) | AC-AG-7 |
| Suite `0x02` session whose key expires mid-session | **Yes** | AI (enforcement reissued after D-PQ11/12/13) | next rekey closes with `state=revoked`; raw close, non-zero client exit (D-PQ11) |
| Honest claims | Qualified | AI (full claim), AG (interim string) | AC-PQ-5/6, AC-AI-9, D-LC5 |

## Changelog

| Date | Change |
|---|---|
| 2026-12-09 | Set drafted with the program and the three phase PRDs. Size math derived from stdlib fixed widths and the v3 layout in `pkg/auth/auth.go:42-111` |
| 2026-12-09 | Revised against the frozen wire contract `pq-wire-contract-2026-12-09.md`: §2 transcribes contract §3's four flights with the ring-lookup annotation (PQR §5(g)); §3 replaces the totals with contract §6 literals; §4 splits session-seed and data-key derivations (PQR-01) and adds the rekey sub-panel (§4b); §5 removes restart steps (D-PQ12 hot swap); §6 moves QKD to AJ and adds the suite-`0x02` + expired-key row |
| 2026-12-09 | Round-2 corrections: §4 withdraws the "six of seven low-order vectors survive" and "ML-KEM plus three bits" claims (crypto lane) and states the three recovery properties separately; §4b notes the `0x02` rekey payload and erasure pending AH-D9; new §5b gives the Phase AJ QKD sequence (one key, fetch-after-verification, no replay counter, D-AJ1/D-AJ4/D-AJ8 open) and re-attributes the 32-byte cap to our adapter rather than to ETSI GS QKD 014 |
