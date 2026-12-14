---
type: spec
project: burrow
feature: Post-quantum program (Phases AG-AJ) — frozen wire and derivation contract
status: frozen for remediation — supersedes every earlier byte total
created: 2026-12-09
approvers: [Daniel Eagy]
tags: ["#spec", "#burrow", "#pqc", "#wire", "#contract"]
---

# Post-quantum wire and derivation contract

This is the single authoritative byte-level table for the post-quantum program. AG, AH, AI, AJ, and the diagram
document **cite** it and never restate its numbers independently. Where a phase document and this file disagree,
this file wins, and the phase document is wrong.

It exists because the review found six documents each carrying their own totals (`REVIEW-PQ-2026-12-09.md` PQR-06,
PQR-14, PQR-35), two of which were arithmetically wrong and one of which signed data that does not exist yet at
signing time (PQR-01).

## 1. Suites

One byte on the client hello declares the suite. There is **no negotiation**: a build that does not support the
requested suite refuses by name, and a client never retries at a lower suite. The first wire byte remains the
protocol version (`0x04` for v4); the suite is a separate field so a future version can carry a new suite set without
a new version byte.

Two sets must not be conflated. The **suite registry** is the list of identifiers this document defines. The
**process-supported set** is what one running process will actually accept, and it is what a refusal names. A process may support a
strict subset of the registry — a `GODEBUG=fips140=only` build supports `0x01` alone — and no deployment may claim a
property of a suite it merely registers rather than runs. Because bits 0–3 carry the identifier, the registry holds at
most **16 suites**; a seventeenth key-agreement construction requires a new protocol version byte, not a new
identifier.

| Suite | Key agreement | Identity | FIPS 140-only operable | Introduced |
|---|---|---|---|---|
| `0x01` | ML-KEM-1024 | ML-DSA-87 **and** Ed25519, both required | **Yes** | AG |
| `0x02` | ML-KEM-1024 + X25519 | ML-DSA-87 **and** Ed25519, both required | **No** — `crypto/ecdh` refuses X25519 under `fips140=only` | AH |
| `0x03`–`0x0F` | reserved — 4-bit id field, 16 constructions maximum | — | — | — |

`0x01` is the default and the only suite a `GODEBUG=fips140=only` process will accept. The supported set is derived once at startup on the main goroutine from `crypto/fips140.Enforced()` -- exported, and already used this way in this repository (`pkg/expand/expand.go:38`) -- never from a build tag, because `GODEBUG` is chosen when the process starts. `crypto/fips140.WithoutEnforcement` (`crypto/fips140/enforcement.go:21-29`) can re-open X25519 for one goroutine and those it spawns, so `0x02`-in-FIPS-only is a *policy* this program enforces: a gate step greps the tree for `WithoutEnforcement` and fails if it appears. A FIPS-only build asked for
`0x02` refuses with `suite 0x02 unavailable in fips140-only mode`, names the mode, and does not fall back. Each suite
carries its own compliance claim (rule R4): a deployment may claim the hybrid property only for observed `0x02`
sessions.

`suite_flags` is one byte: bits 0–3 carry the suite id, bit 7 (`0x80`) is **key-presentation-requested** — the client
asserts it holds a full pinned server identity key and asks the server to omit presenting it. The server echoes
`suite_flags` in its first reply with bit 7 cleared if it refused the omission. Bits 4 and 6 are **demands**, not preferences: bit 4 (`0x10`) requests rekey **chaining** (Phase AH, `0x02` only, §5) and bit 6 (`0x40`) requests a **QKD-sourced** session key (Phase AJ, §3.6). A peer whose build does not
implement a requested bit **refuses the hello by name**; it does not clear the bit and carry on, because the requesting peer would then believe it held a property it does not have, and the loss would be invisible on the wire. The
same refusal covers a hello that sets bit 4 against a suite that does not support chaining (`0x01`) or bit 6 against a peer with no KME configured. Bit 5 (`0x20`) is reserved and **must** be zero: a hello carrying it is refused,
because a reserved bit accepted silently becomes a compatibility obligation the first time a peer sets it. Bit 7 is the one flag the echo may clear, because clearing it changes only whether a bundle is presented, a fact the client
can read from the signed echo; bits 4 and 6 are echoed exactly as accepted. The echo is inside the signed
transcript, so an on-path attacker cannot flip any of these bits without breaking both signatures.

**Amendment 2026-12-11 (owner ruling, zero byte delta) -- omitting bit 4 in a `0x02` hello.** A demand governs the
demander: its absence is "no demand", never a refusal condition. A peer that declares `0x02` without bit 4 is admitted
by a capable, admitting server, which echoes `0x02` with the bit clear, and the session's rekeys are still chained --
chaining is inherent to `0x02`'s §5 derivation and there is no non-chained `0x02` mode. Bit 4 is therefore a client-side
protection (its build chains, so it demands, and treats a silently cleared demand as protocol death), not a mode
selector: a server never refuses an omitted bit 4 and never derives an unchained session from it.

## 2. Identity material

One 32-byte master seed per identity, split into two algorithm keys with **`crypto/hkdf`** (not
`expand.ExpandWithInfo`, which is not a module-approved KDF):

```
ml_dsa_seed = hkdf.Key(sha512.New384, masterSeed, nil, "burrow:identity:v4:ml-dsa-87", 32)
ed25519_seed = hkdf.Key(sha512.New384, masterSeed, nil, "burrow:identity:v4:ed25519", 32)
```

| Object | Size | Notes |
|---|---|---|
| Master seed (`identity-keygen --out`, `server-keygen --out`) | 32 B | Unchanged format, unchanged `sha384sum` out-of-band check |
| Public bundle (`.pub`) | 2,624 B | `ML-DSA-87 pubkey[2592] ‖ Ed25519 pubkey[32]` |
| Signature pair | 4,691 B | `ML-DSA-87 sig[4627] ‖ Ed25519 sig[64]`, over one identical transcript |
| Identity fingerprint | 96 hex chars | SHA-384 over the 2,624-byte bundle. A **label for humans**, not a verification key |
| Pin file entry | full bundle | The client verifies with the pinned 2,624-byte key; the fingerprint only confirms the file it loaded |

Both algorithms must verify. A session in which either signature fails is refused; there is no "either-of" mode
(rule R3). `crypto/mldsa` returns errors under FIPS module v1.0.0, so `GOFIPS140=v1.26.0` is a prerequisite of AG, not
an option (D-PQ7).

## 3. Auth flights, by suite

`K = 2624` (public bundle), `S = 4691` (signature pair), `P = 0` when presentation is omitted and `K` when it is
presented, `X = 0` for suite `0x01` and `32` for suite `0x02`. `n` is the client ID length.

| # | Direction | Fields | Bytes |
|---|---|---|---|
| 1 | client → server | `version[1] ‖ suite_flags[1] ‖ id_len[1] ‖ id[n] ‖ mode[1]` | `4 + n` |
| 2 | server → client | `suite_flags_echo[1] ‖ kemPub[1568] ‖ xPub_server[X] ‖ challenge[32] ‖ serverBundle[K]†` | `1601 + X + P` |
| 3 | client → server | `kemCT[1568] ‖ xPub_client[X] ‖ clientSig[S]` | `1568 + X + S` |
| 4 | server → client | `serverSig[S] ‖ serverBundle[K]‡` | `S + P` |

`†` present only when presentation was requested-and-refused or the client holds no pin.
`‡` present exactly when step 2 presented it, so a session either carries the bundle twice or not at all.

Ordering is normative because it is what makes the transcript signable: every value a signature covers must have
already been transmitted when that signature is computed. This is the correction to PQR-01 — the earlier draft signed
`serverNonce ‖ clientNonce`, and those nonces are produced by the **tunnel** handshake that runs after authentication,
so at signing time they do not exist.

### 3.6 QKD fields on the session path (Phase AJ)

One key per session, minted by the client. The server contributes no key material on this path, so the earlier
"each end mints for the peer, both ends hold {k_A→B, k_B→A}" model is withdrawn: two minted keys per session means
four KME calls and two key-management entities trusted on one link, which is not a stronger position than one.

| Field | Flight | Width | Present when |
|---|---|---|---|
| `suite_flags` bit 6 (client request) | 1 | 1 bit of an existing byte | client wants a QKD-sourced key |
| `suite_flags_echo` bit 6 (server echo) | 2 | 1 bit of an existing byte | server accepts, and its KME is configured |
| `qkd_key_id` | 3 | `id_len[1] ‖ id[36]` = **37** | bit 6 set in the **echo** |

`id_len` is `0x24`; `id` is the KME's key ID as 36 bytes of lowercase UUID ASCII with its hyphens, the form the
adapter already puts in the `dec_keys?key_ID=` query and already validates (`pkg/etsi/etsi.go:7,13-15`). A width that
the adapter cannot produce is refused rather than re-encoded. The field is **absent** when bit 6 is clear in the echo,
so a non-QKD negotiation is byte-identical to the same negotiation with QKD never offered (charter `AC-PQ-13`).

Ordering follows §4's rule — a signature covers only bytes already transmitted. The client mints its key before
flight 1, places the ID in flight 3 **under its own signature**, and the server fetches that ID from its KME only
**after the client signature verifies**; a fetch before verification turns an off-path attacker who can inject a
flight 3 into a drain on the KME. The ID is also a member of `T` (§4), so the server's flight 4 signature covers the
same bytes: the two ends cannot end up holding different keys without one of the four signatures failing.

No replay counter rides the wire. A replayed flight 3 already fails on the fresh ML-KEM ciphertext and the challenge
inside `T` (`pkg/auth/auth.go:491-501,717-727`), so a counter would add a synchronisation problem without adding a defence.
Replay of a **key ID** is instead a local-state property: each daemon keeps a bounded set of consumed IDs, and the AJ
spec must state its scope, bound, eviction rule, and what it holds after a restart (empty-on-restart reopens a
replay window; an unbounded in-memory set is a leak).

In §5's derivation chain the QKD input is mixed **last**, after `kemSS` (and `xSS` for `0x02`), and the hash stays
SHA-384. `pkg/seedlayer`'s `HybridSeed` does not enter the session path.

## 4. Signed transcript

Both peers sign one byte string and both algorithms sign the **same** string. Role separation is preserved by
distinct domain tags on the pre-message, matching the client/server signer separation v3 already has
(`pkg/auth/auth.go:105-107`):

```
client: "burrow:auth:v4:client" ‖ T
server: "burrow:auth:v4:server" ‖ T

T = suite_flags ‖ suite_flags_echo ‖ mode ‖ clientID ‖ challenge
  ‖ kemPub_server ‖ kemCT_client
  ‖ xPub_server ‖ xPub_client            (both, only for suite 0x02)
  ‖ qkd_key_id                      (only when suite_flags bit 6 is set in the echo, §3.6)
  ‖ serverIdentityBinding
```

`serverIdentityBinding` is the full 2,624-byte bundle when presentation is on, and `SHA-384(bundle)` when it is
omitted. Binding the digest is what makes the pinned optimization safe: the client computes the digest from its own
pin file, so an on-path attacker who flips `suite_flags` bit 7 cannot substitute a key without failing both
signatures (PQR-02, ruling D-AG2).

Explicitly **not** in the transcript: the tunnel handshake nonces, the session seed, anything derived from either, and
the identity selector, which AG does not carry at all (ruling D-AI1).

`qkd_key_id` is the single field AJ adds to `T`, and it is in `T` for a reason: the client signs a key ID it minted and the server signs the
same bytes after fetching that ID, so an on-path change to the ID fails **both** signatures rather than costing a round trip. AJ adds no other
field and reorders nothing.

Verification obligations, each of which must be independently falsifiable (PQR-14, PQR-16):

1. Four corruptions, each alone: client-side ML-DSA, client-side Ed25519, server-side ML-DSA, server-side Ed25519.
   Every one must refuse the session. A build that discards either result must fail this.
2. A per-signature mutation matrix: every field of `T`, mutated, rejected by **each** scheme separately. A matrix
   that only asserts "verification failed" passes when one scheme is verified over a stale or shorter message.
3. `suite_flags` mutation, in both directions, including bit 7 alone.
   A hello setting bit 4 or bit 6 against a peer that does not implement it is refused **by name**, not silently cleared (§1).
4. Client/server signature swap: a signature generated under the peer's domain tag must be rejected.
5. `qkd_key_id` mutation, on a QKD session: mutated alone, it must be rejected by each scheme separately (§3.6). A QKD session and a
   non-QKD session of the same suite share every other byte of `T`, so this is also the test that the field is not being skipped.

## 5. Derivation

**Session seed.** One HKDF call, one input order, per suite:

```
0x01: ikm = kemSS[32]
0x02: ikm = kemSS[32] ‖ xSS[32]          fixed order, no separators
sessionSeed = hkdf.Key(sha512.New384, ikm, nil, "burrow:session:v4", 32)
```

The salt stays `nil`, as in v3 (`pkg/auth/auth.go:779`). Zeroing either contribution of `0x02` must change the output
— that is a KAT, not a claim about security. Neither a KAT nor a substitution test proves independence, so no document
may claim that it does (PQR-05).

When Phase AJ is negotiated (bit 6, §3.6) one further input is appended **last**: `ikm = … ‖ qkdKey[≤32]`, same HKDF call, same
`sha512.New384`, same nil salt, so the `0x01`/`0x02` lines above are unchanged for every session that does not request QKD. A QKD-sourced key never appears alone in a derived value — removing it must change every derived key
(charter `AC-PQ-13`), which is what makes the mixing observable rather than aspirational.

`0x02` refuses hostile X25519 peers, but the reason the stdlib check suffices must be stated correctly.
`crypto/ecdh` clamps the scalar (`e[0] &= 248`, `e[31] &= 127`, `e[31] |= 64`, `crypto/ecdh/x25519.go:95-97`), so the
multiplier is always a multiple of 8, and every input of order dividing 8 on the curve or the twist maps to the
identity, whose output is all zero (`:138-140`). `ecdh` refuses exactly that output (`:85-86`). There is therefore **no**
low-order input that yields a nonzero, predictable shared secret: the earlier claim of "six of seven returning a nonzero
secret drawn from at most eight values", and the "ML-KEM plus three bits" consequence drawn from it, are withdrawn
(PQR-16 restated). The criterion is instead that each of the 14 low-order encodings is refused with burrow's named error
wrapping the stdlib error: `0`, `1`, `p-1`, the two order-8 u-coordinates, `p` and `p+1`, each with and without bit 255,
which the field reduction discards. An explicit table check before the ECDH call is defence in depth, not the primary
refusal. The refusal point is the ECDH call itself, since `NewPublicKey` accepts any 32 bytes: the client refuses after
reading step 2 and before signing, the server after verifying the client signature, and a refusal during rekey is a
rekey failure, which ends the session (`pkg/tunnel/rekey.go:47-49`). X25519 remains a hedge against a classical break of
ML-KEM, not a second quantum backstop, and no document may describe it as one.

**Data keys.** Unchanged from v3. The tunnel handshake nonces salt the data-key root
(`pkg/tunnel/datakey_v3.go:11-19,62-66`); AG and AH do not alter that derivation, and it is a **different** derivation
from the session seed. Diagrams §4 must show two derivations, not one (PQR-01).

**Rekey seed.** One shared helper serves both session and rekey derivation, with the signature
`derive(ikm, salt, label, suffix)`. The session call passes an empty suffix -- the session seed has no epoch and no
binder, and the binder exists only after the tunnel handshake (`pkg/tunnel/rekey.go:471-492`) -- and the rekey call
passes `uint32BE(epoch) binder` to the suffix (`pkg/tunnel/rekey.go:1414-1422`). Padding the session call with zeros
instead changes the session KAT, so it is forbidden. AC-AH-4 is therefore two KATs: the session call reproduces the
session vector above, and the rekey call reproduces today's `0x01` rekey vector before any chaining change. The phrase
"identical output for identical inputs" is true of every deterministic function and is not an acceptance criterion on
its own. AC-AH-4b remains the vector in which the rekey seed varies with epoch and with binder for identical IKM and
nonces.

Three properties must be stated separately, because the earlier sentence conflated them (PQR-05 restated):

* **Recovery after a passive session-key leak** comes from the fresh ML-KEM run in every rekey: INIT carries a new
  `kemPub` (`pkg/tunnel/rekey.go:81-82`) and the new seed derives from the new shared secret (`:1408-1422`). Chaining
  adds nothing here -- an attacker who leaked seed N already holds the chained input.
* **Chaining** buys resilience to one weak epoch exchange: seed N+1 stays secret if *either* seed N *or* the new
  exchange is secret.
* **The `0x02` hybrid** buys recovery even against an attacker who can also break ML-KEM.

Chaining layout, so it cannot be improvised: `ikm' = kemSS' [xSS'] seed_N`, approved secret first per SP 800-56C.
`seed_N` is the *previous* epoch's seed, retained under `rekeyMu` and erased when epoch N+1 is adopted. The only seed
retained today is the epoch-0 `c.seed`, held until the transport closes (`pkg/tunnel/rekey.go:220-227` via
`pkg/tunnel/conn.go:1732`), which invites chaining from epoch 0; an erase test is required.

**Chaining applies to suite `0x02` only.** Chaining changes the derivation without changing any byte, so a `0x01`
session between an AG-era build and an AH-era build completes its handshake and then dies at the first rekey proof check
(`pkg/tunnel/rekey.go:1380-1381`). Leaving `0x01` derivation untouched keeps the two phases independently deployable on
the default suite; an AG-build to AH-build `0x01` rekey interop test is part of the AH gate. Chaining is a property of
the suite, not of the §1 bit-4 demand: a `0x02` session whose hello omitted bit 4 chains exactly like one that demanded
it (amendment 2026-12-11, §1).

Hybrid rekey for `0x02` adds 32 bytes of `xPub` per direction, and the field order is normative:

```
INIT   = sub epoch kemPub xPub_I nonceI
REPLY  = sub epoch kemCT xPub_R nonceR proofR
```

CONFIRM keeps its `0x01` content and size: no `xPub` travels in it. The `0x02` rekey proof message appends
`xPub_I xPub_R` to the covered bytes (the `0x01` proof message is `pkg/tunnel/rekey.go:1442-1458`). X25519 rekey
ephemerals are fresh per rekey and erased once the ciphers are built.

| Direction | Suite `0x01` | Suite `0x02` |
|---|---|---|
| INIT | 1605 | 1637 |
| REPLY | 1637 | 1669 |
| CONFIRM | 37 | 37 |

`rekeyNonceSize` is 32, not 16 (`pkg/tunnel/rekey.go:70,84-85`, pinned by `TestRekeyMessageSizes`), which is why the
earlier 1589/1621/1653 figures were wrong. The sizes must become per-suite values, not the current single global
constants, so that one build can rekey a `0x01` and a `0x02` peer concurrently.

**AJ appends to this section, it does not reinterpret it.** A QKD key goes *after* the suite's own contributions --
`ikm = kemSS [xSS] qkdKey[32]`, label `burrow:session:v4:qkd`, SHA-384 fixed -- so the approved secret stays first,
as SP 800-56C requires. `pkg/seedlayer`'s `HybridSeed` (`pkg/seedlayer/hybrid.go:81-93`) is not used on the session
path: it puts the non-KEM secret first and labels with `burrow:seed-layer:v1`. The key reaches the system over HTTPS
with a TLS 1.2 floor (`pkg/etsi/etsi.go:17-20`), and both key managers are trusted nodes on one link, so no document
may attribute the key's secrecy to physics alone.

## 6. Handshake byte totals

Payload bytes of the auth exchange only. They exclude the tunnel handshake, frame overhead, and every rekey epoch, and
they are not a memory figure. These supersede the earlier 12,563 / 17,811 pair.

| Suite | Mode | Bytes | vs v3 (`3363 + n`) |
|---|---|---|---|
| `0x01` | pinned (bundle omitted) | `12555 + n` | 3.7× |
| `0x01` | bundle presented | `17803 + n` | 5.3× |
| `0x02` | pinned | `12619 + n` | 3.8× |
| `0x02` | bundle presented | `17867 + n` | 5.3× |

A QKD session (§3.6) adds exactly **37 bytes** to flight 3 and changes nothing else; the table is the no-QKD baseline. Pinning saves exactly 5,248 bytes: two 2,624-byte bundle presentations. Any document quoting a different saving has
counted one presentation. These numbers **are** the acceptance budget, asserted as literals in a codec test — not
measured by a benchmark, since the repository has no `func Benchmark`, no bench target, and no `-bench` CI step
(PQR-22).

## 7. Frozen, and amendable by whom

Frozen for the whole program: frame format, netinfo record, rekey opcodes.

| Phase | May amend | Paths |
|---|---|---|
| AG-prepare | nothing on the wire | toolchain and module pin, `internal/secretfile`, offline credential tooling, `pkg/*/testdata/goldens/` |
| AG-activate | auth flights 1–4, tunnel hello version byte, key-ring schema | `pkg/auth`, `pkg/tunnel` (hello only), `internal/conf` |
| AH | auth flight fields for `0x02`, rekey payload sizes, **and rekey seed derivation semantics** (previous-epoch chaining per §5) | `pkg/auth`, `pkg/tunnel` (rekey payload and rekey derivation) |
| AI | pin file and ring schema, session close semantics, reload control | `pkg/auth` (ring, pins, validity), `internal/runner` (multi-key eviction, enforcement, hot-swap), `cmd/burrow` (pin handling, reload control, `burrow check`), `contrib/` (client unit `ExecReload`) |
| AJ | the `qkd_key_id` field in flight 3 and its width (§3.6), the derivation input's position (§5) | `pkg/auth`, `pkg/seedlayer`, `pkg/etsi`, `internal/conf` |

AJ may **not** amend §1's flag allocation in its own lane: bit 6 and the flag/echo positions are frozen here, and AJ implements against them. Its
only change to §4's transcript grammar is the single `qkd_key_id` member already specified there. Any further AJ change to a width in §3.6 or a
position in §5 is an amendment to this document, shown with its byte delta.

**What the Paths column bounds.** The column lists where *wire-affecting* edits may land. Non-wire work inside a phase's
own scope -- conf keys, status fields, error text, tooling, docs -- is bounded by that phase's PRD write-scope instead.
That is why AG-prepare may add a `internal/conf` hint-validation test while the refusal texts it eventually prints are
owned and pinned by AG-activate: a track that pins text another phase has not yet emitted is not landable, and moves to
the phase that emits it. Anything wire-affecting outside the row stops and escalates rather than editing anyway.

Byte goldens live in `pkg/*/testdata/goldens/*.hex`, inside `WIRE_PKGS` (`Makefile:169,173-174`), so
`make wire-freeze BASE=<main tip>` fails without a `JUSTIFIED` entry. Production signatures are randomized and are not
byte goldens; only deterministic codec fixtures are (PQR-32).

## 8. Who this applies to, how refusal is signalled, and what an error may say

**Population (ruling D-AG3).** The v4 flights above apply to **authenticated daemon sessions only**. A one-shot stdio
peer using `--seed` or `--seed-file` performs no identity exchange and therefore keeps the **v3** tunnel hello in
AG-activate: moving it to v4 would relocate its data-key derivation and invalidate the stdio goldens for no
authentication gain. Consequences that every claim must respect:

* "No session authenticates with a classical-only signature" is a statement about daemon sessions. It is **not** true
  of one-shot peers, which authenticate nothing, and not true of `plain`, which authenticates nothing either.
* Mixed-version one-shot interop is part of the AG-activate gate: a v4 build must still complete a v3 one-shot session
  in both directions.
* A `0x01`-versus-`0x02` fleet statement is a statement about observed sessions, never about a build's capability.

**Refusal signalling.** Two records, because two audiences exist. A **v4** peer is refused with an unambiguous record:
the single byte `0x00` (no valid `suite_flags` echo begins with `0x00`, since suite id `0x00` is unassigned), one length
byte, then at most 32 bytes of ASCII reason. A **pre-v4** peer -- `LegacyV2`-era or v3 -- reads a version byte it does not
know, so the daemon writes **up to 32 bytes of cleartext ASCII reason, then a raw close**, before attempting any v4 parse:
no frame, no length prefix, nothing that requires the peer to understand v4.

Two limits the earlier text missed. The cap is binding: the previously suggested text
`burrow: need protocol v4 (suite 0x01)` is 37 bytes and does not fit, so the shipped texts are
`burrow: need protocol v4` (24 bytes) and `burrow: suite 0x02 not in fips` (30 bytes), each pinned as a golden and
asserted at most 32 ASCII bytes. And a v3 client reads step 2 field-by-field with a separate `io.ReadFull` per field
(`pkg/auth/auth.go:270-279`), so a short cleartext write reaches it as `unexpected EOF`: **no already-deployed peer can
classify the record.** The zero-charge rule below therefore binds builds from AG-prepare onward, which ship the
recognizer; a deployed v3 client charges one reconnect, meets the same deterministic refusal, and stops when its budget is
spent. AG-prepare owns the recognizer, AG-activate owns the emission, and no claim about an old client's exit message may
be stated more strongly than that.

Client-side accounting follows from that, and the two cases must not be merged:

| What the client saw | Classification | Reconnect attempts charged |
|---|---|---|
| Understood refusal record | `unsupported-version` or `refused-suite` | **zero** — terminal, retrying cannot help |
| Unrecognized close or EOF mid-exchange | `rejected` | charged, per the existing budget |

A generic EOF may not silently inherit the zero-charge rule: it is the same bytes an actual network fault produces, and
treating it as terminal would mask real ones (`internal/runner/reconnect.go`, `pkg/auth/auth.go:466`).

**What an error may say.** A rejected identity is reported as the client id, the validation that failed, and the
**bundle fingerprint of the rejected bytes** when they decode at all — never a truncated key prefix, which in a
5,248-hex-character field identifies nothing (PQR-36). File errors must name the target path the operator typed, not
`internal/secretfile`'s hidden temporary file (fixed in AG-prepare). The computed `key_id` selector appears in error
text only from Phase AI onward, because AG's grammar carries no selector (ruling D-AI1) and an unexpected-but-valid key
cannot be identified as the wrong identity without an expected value.

**Unpinned dialing is a client decision.** `[Server] InsecureUnpinned` is a client conf key; the server cannot observe
whether the client verified anything, so the daemon's obligation is disclosure, not enforcement: every session reports
`pinned=true|false` in its startup line and in status. `internal/conf/conf.go:983-989,1130-1135` is where the client
requirement for `ServerKey` lives today. Neither side may inherit `[Tunnel] Experimental`, which already governs the
`otp` and `plain` cipher policies (`internal/conf/conf.go:748,782`).

## 9. Amendment 2026-12-13 (owner ruling) -- kernel ESP data plane

Recorded per the owner's ruling of 2026-12-13, before any code. One row per §7-frozen surface stating its fate, plus
the pinned ESP suite. Kernel-owned ESP bytes are **outside** this contract's byte authority: the contract governs
burrow's own wire surfaces, not what the kernel writes on the wire.

| §7 surface | Fate |
|---|---|
| Frame format (`opData=0x00` and friends) | UNCHANGED -- ESP replaces the record frame on the data plane; the opcode byte itself does not move |
| netinfo (28 B frozen record) | UNCHANGED -- SPI + key material travel in a new sealed control-channel keying record, not netinfo |
| Rekey opcodes | UNCHANGED -- control plane stays TCP-sealed |
| §3 auth flight bytes | UNCHANGED -- the sealed keying record rides inside the sealed control channel; zero new flight bytes |
| §5 derivation | UNAMENDED -- AK adds a parallel third derivation (ESP SA keys from the session seed); control-plane keys unchanged |
| §6 handshake byte totals | UNCHANGED -- they total the auth exchange only; ESP per-packet overhead is a new surface §6 does not govern, pinned here instead |
| §1 no-negotiation rule | PRESERVED -- ESP capability is fail-closed inferred via the sealed keying record, never negotiated |
| §8 population | EXTENDS the daemon-only ruling -- mixed-version named-refuse on both ends, zero reconnect charge |

**Pinned ESP suite.** AES-256-GCM with `rfc4106(gcm16)` (ICV 128-bit, overriding the kernel's 64-bit default), ESN
off with a legacy replay window of 32 packets, random 32-bit SPIs (ownership carried by reqid/mark, not SPI
versioning). Per-packet overhead, worst case IPv4 tunnel + ESP-in-UDP + GCM-128:

| Component | Bytes |
|---|---|
| ESP header (SPI 4 B + seq 4 B) | 8 |
| GCM ICV | 16 |
| Outer IPv4 header (tunnel mode) | 20 |
| UDP header (ESP-in-UDP, port 4500) | 8 |
| Encap marker | 8 |
| ESN (off for this amendment) | 0 |
| **Worst case** | **≈ 52 B plus padding** |

The sealed keying record is a control-channel payload that carries IDs only -- the sender's outbound SPI and its kind
(announce or confirm); SA key material, lifetimes, and the replay window are derived or installed locally and never
travel on the wire. Its exact byte layout is pinned in §9.1 below and byte-frozen by golden.

### 9.1 Sealed keying record -- exact byte layout

Pinned per the owner's ruling of 2026-12-13. A fixed 8-octet sealed control-channel payload, encoded and decoded
inside `pkg/tunnel` (`espkey.go`), byte-frozen by golden (`pkg/tunnel/testdata/goldens/esp-key-*.hex`):

| Byte | Field | Width | Rule |
|---|---|---|---|
| 0 | version | 1 B | `0x01`; any other value is hard-rejected (mirrors the netinfo record's version discipline) |
| 1 | kind | 1 B | `0x01` announce, `0x02` confirm, or `0x03` switched; any other value is hard-rejected |
| 2-3 | reserved | 2 B | MUST-BE-ZERO; nonzero is hard-rejected |
| 4-7 | SPI | 4 B | uint32, big-endian; the sender's outbound SA security parameter index |

Semantics: each side generates its own outbound SPI and sends an announce carrying it; the peer answers a confirm
carrying its own outbound SPI. After both ends have installed the new pair and flipped their outbound policy, each
side sends a switched record carrying the SPI it switched to (the owner's ruling of 2026-12-13): one end's own switch
plus the peer's switched record is the both-ends-switched signal that lets that end delete the old SA pair, and until
then the old pair stays live. Ownership selectors (reqid, mark, interface id) are LOCAL to each end and deliberately
never travel -- the kernel's XFRM state carries them, not the wire. The record rides inside already-encrypted frames,
so key material never appears on it: SA keys are derived locally from the session seed and installed into the kernel,
and the wire carries only the IDs that bind them. Random SPI generation stays with the caller; the codec holds no
randomness.

Why width 8 is provably unambiguous:

| Comparison | Disjointness |
|---|---|
| Tunneled IP packets | The TUN carries only IPv4 and IPv6. A minimum IPv4 packet is 20 octets and a minimum IPv6 packet is 40 -- neither has width 8 -- and every IP packet begins with version nibble 4 or 6, never `0x01`, so no packet decodes as a record and no record reads as a packet header |
| netinfo record (28 B frozen) | Widths differ (8 vs 28) and version bytes differ (`0x01` vs `0x02`) -- the two records are disjoint on both axes |
