---
created: 2026-11-17
updated: 2026-11-17
status: done — shipped 2026-11-17 (see Traceability and Landed deviations)
project: burrow
phase: P
parent: SPEC.md
depends: SPEC-N.md, SPEC-O.md, SPEC-M.md
verification: "gofmt -l . && go vet ./... && go test -race -count=1 ./... && make fuzz"
---

# burrow — Phase P: session rekey and keepalive

## North star

Close roadmap milestone M4: a long-lived v2 session rotates its AEAD session keys without
reconnecting, and both ends detect a dead peer instead of hanging forever. Phase O shipped
the packet data plane and flagged the long-lived VPN session as the strongest argument for
this milestone (`SPEC-O.md:430-432`); rekey and keepalive were deferred together in the
same breath (`SPEC-O.md:69-70`, `SPEC-N.md:53`). Phase P adds:

- an in-session rekey protocol: a fresh ML-KEM-1024 round trip carried inside the encrypted
  tunnel as authenticated control frames, deriving a new 32-byte session seed, with
  bidirectional key confirmation and atomic cipher switch at frame boundaries;
- split send/receive cipher state on `tunnel.Conn` so each direction's key changes inside
  the single goroutine that uses it — no cross-goroutine cipher race, no lock held across
  the exchange beyond one mutex per direction;
- keepalive: client-initiated ping/pong control frames, client-side dead-tunnel detection,
  server-side idle timeout, and server-enforced key-age policy (rekey-ask, then a bounded
  grace, then disconnect);
- CLI `--rekey`, `--rekey-max`, `--keepalive`, `--dead-timeout`, `--idle-timeout` flags on
  the v2 daemon paths, on by default, with strict validation;
- per-rekey log lines and close-log counters, never key material.

Rekey is default-on for v2 sessions (`--rekey 0` disables client initiation). The session
key is now time-bounded: one hour (or 2^28 frames) by default, not "until the session
ends." v1 is untouched: it has no client identity or session seed freshness story, so v2
is the only profile that rekeys or keepalives.

## Scope and settled decisions

| Decision | Value |
|---|---|
| Milestone | Roadmap M4 "lifecycle": rekey **and** keepalive/heartbeat in one phase (both were deferred together at `SPEC-O.md:69-70`); auto-reconnect stays a later milestone |
| Profiles | Rekey and keepalive are v2-only; v1 sessions never send or expect the new opcodes; passing a lifecycle flag on a v1 path is a validation error |
| New opcodes | `0x02` rekey (sealed payload, subtype byte inside), `0x03` rekey-ask (empty sealed payload), `0x04` ping, `0x05` pong (empty sealed payload, like `opEOF` at `tunnel/conn.go:57`); `0x06+` stay unallocated |
| Frame treatment | Control frames travel over the existing frame codec: payload is sealed with the *current* cipher exactly like data (so OTP keystream discipline is preserved for free), opcode lives in the authenticated header (AAD), and the reader dispatches by opcode so control frames never surface to user `Read` |
| Empty control payloads | `0x03/0x04/0x05` use the `opEOF` pattern: ciphertext length = `cipher.Overhead()`, sealing of empty plaintext; the AEAD/AAD-authenticated header makes them unforgeable without the current key, and a holder of the current key has no reason to forge them |
| Initiator | The **client** is the only rekey initiator (no simultaneous-initiation races). The server expresses need with `0x03` rekey-ask and enforces with a bounded grace then disconnect |
| Rekey transport | New `0x02` opcode, not DATA-framed: DATA must stay stream-transparent (stdio bytes are indistinguishable from a rekey payload), while opcode dispatch inside `readFrame` keeps rekey invisible to both planes. Unknown opcodes remain fatal `ErrProtocol` (`tunnel/conn.go:413-419`); v2 has no deployed peers, so the opcode set ships without a capability negotiation (Phase O precedent) |
| Key agreement | Mirrors `auth`'s v2 pattern: initiator generates an ephemeral `mlkem.GenerateKey1024()` pair, publishes the 1568-byte encapsulation key in INIT; responder encapsulates, returns the 1568-byte ciphertext in REPLY; both derive from the 32-byte shared secret. Fresh KEM round per rekey (no ratchet over the old seed — the old seed is zeroized post-handshake and must not be resurrected) |
| New-seed derivation | `newSeed = HKDF-SHA384(ikm = kemSharedSecret, salt = nonceI‖nonceR, info = "burrow:rekey:v1" ‖ uint32(newEpoch) ‖ binder, 32)` — same stdlib `crypto/hkdf` construction as `auth.deriveSeed` (`auth/auth.go:334-340`), new domain label |
| Binder | 32-byte `SHA-384("burrow:rekey:v1:binder" ‖ ServerKeyFingerprint ‖ ClientID ‖ Mode)`; both ends hold these values from the signed auth transcript (`auth/auth.go:323-332`) and set them on the Conn via `SetRekeyBinder` after the v1-style handshake, replacing today's bare `SetSeed(nil)` call sites (`cmd/burrow/main.go:1056,1130,1382`). Defense-in-depth: AEAD sealing under the current key is the real channel binding; the binder pins rekey to the session identity in case a future change weakens per-session key independence |
| Cipher derivation | New cipher built by the existing `Policy.MakeFor(newSeed, role)` — same policy name as the session (rekey never changes policy), same labels (`tunnel:aesgcm:v1`, `tunnel:otp:c2s/s2c`), so `Overhead()` and the cached `frameOverhead` are unchanged; an overhead change fails closed at derivation time |
| Key confirmation | Two HMAC proofs computed from a proof key `ExpandWithInfo(newSeed, "tunnel:rekey:proof", 32)` over the full rekey handshake (role, new epoch, `nonceI`, `nonceR`, `kemPub`, `kemCT`): `proofR` rides inside REPLY (initiator verifies on decrypt, before adopting), `proofI` rides inside CONFIRM (responder verifies on decrypt, before adopting). The rekey frames themselves are sealed under the *old* keys; possession of the *new* keys is proven inside the sealed payload, so a corrupted ciphertext becomes a clean fail-closed rejection instead of a silent mid-stream cipher mismatch |
| Switch discipline | The cipher field is split: `sendCipher` touched only by the goroutine writing under `writeMu`, `recvCipher` touched only by the single reader goroutine under `readMu`. Four switch points, all at frame boundaries, each performed by the goroutine that owns that direction: initiator switches send *after writing CONFIRM*, initiator switches recv *after dispatching REPLY in its read loop*; responder switches send *after writing REPLY (holding `writeMu` so no old-key frame can queue behind it)*, responder switches recv *after dispatching CONFIRM in its read loop*. Wire order per direction is therefore `[old data] [rekey frames] [new data…]` with no interleaved ambiguity |
| Quiesce | The initiator's exchange holds `writeMu` from INIT through CONFIRM (one RTT of frozen send); the responder's REPLY-write-and-switch holds `writeMu` briefly inside its reader. Reader pumps keep flowing across the window. This reuses the existing mutex pair rather than the full `Handshake` quiesce (`tunnel/conn.go:616-621`), which cannot be acquired mid-session because a blocked reader holds `readMu` indefinitely (`tunnel/conn.go:320-331`) |
| Epoch | Per-Conn `rekeyEpoch uint32` starting at 0, incremented on each completed rekey, echoed in every sealed payload; a stale INIT (epoch mismatch after AEAD decrypt) is a fatal `ErrProtocol` — only a current-key holder can deliver a sealed frame, so staleness means bug or replay, and fail-closed is the cheap answer |
| Rekey failure | Any rekey failure (timeout, proof mismatch, AEAD failure, stale epoch) terminates the session cleanly (`state=rekey-failed` log); there is no soft-abort state machine in this phase. Reconnect is operator/supervisor territory (non-goal) |
| Rekey triggers (client) | Timer: `--rekey` interval (default `1h`, `0` disables initiation); frame volume: `rekeyFrameLimit = 1<<28` total frames sealed+opened under the current key (conservative against the ~2^32 random-96-bit-nonce birthday bound, `tunnel/aesgcm.go:40-47`); ask: an incoming `0x03` triggers an immediate rekey |
| Rekey policy (server) | `--rekey-max` (default `1h`, `0` disables): when a session's key age exceeds it, or its frame counter exceeds `rekeyFrameLimit`, the server sends one rekey-ask (at most one per 15 s); if the client has not rekeyed by **2×** `--rekey-max`, the server disconnects the session (`state=rekey-timeout`) |
| Keepalive | Client sends ping (`0x04`) every `--keepalive` (default `30s`, `0` disables); the server's reader answers pong (`0x05`) inline, no policy logic, invisible to user streams in both stdio and packet planes |
| Dead-tunnel detection | Client closes the session when no frame of any kind has been *received* for `--dead-timeout`; default `0` derives `3 × keepalive`; if `--keepalive 0` and `--dead-timeout 0`, detection is off |
| Idle timeout (server) | `--idle-timeout` (default `0` = off): a session that has *received* no frame for the timeout is disconnected (`state=idle-timeout`); the daemon keeps serving. With client keepalive on (default), a session never idles out; the flag is for operators who disable keepalive or want an explicit policy |
| Timing constants | Rekey exchange timeout 10 s; server policy monitor tick 15 s; ask rate limit 15 s. Constants, not flags |
| Observability | Per rekey: `session=<id> client=<id> rekey epoch=<n> reason=<timer|ask|frames> duration=<d>`; close log gains `rekeys=<n>`; liveness closes log `state=liveness-timeout` / `state=idle-timeout` / `state=rekey-timeout` / `state=rekey-failed`. No seed or key material ever |
| Wire sizes | INIT 1605 B sealed plaintext (`subtype│epoch│kemPub│nonceI`), REPLY 1637 B (`subtype│epoch│kemCT│nonceR│proofR`), CONFIRM 37 B (`subtype│epoch│proofI`) — all far below `MaxFrame` (16 MiB, `tunnel/conn.go:42-45`); a unit test pins the exact sizes |
| Packet plane | Unchanged code paths: the rekey send-pause (one RTT) is absorbed by the bounded per-client queue and its counted drops (`SPEC-O.md` decision table); ping/pong overhead is ~4 packets/minute |
| Zeroization | `newSeed`, the ephemeral KEM key pair, and the proof key are zeroized after the cipher is built or the exchange fails, mirroring `auth.Zeroize` discipline |
| Legacy behavior | v1 one-shot `serve`/`dial`, v1 daemon, port pools, seed sources, key ring, `--tun` hooks, and the v2 handshake/auth wire formats are all unchanged; no wire change to the v2 hello or the Ed25519 transcript |

### Alternatives considered

| Option | Why not |
|---|---|
| Hash ratchet over the old seed | The old seed is deliberately destroyed after cipher install (`auth.Zeroize`, `SetSeed(nil)`); reviving a ratchet root either keeps key material alive past its job or adds a second hidden root. KEM matches the existing auth pattern and gives fresh independent entropy per epoch |
| DATA-framed rekey under aesgcm | Indistinguishable from stdio payload bytes — the Conn could not tell a rekey from user data, and both planes' data paths would need out-of-band sync points. Opcode dispatch is strictly simpler and OTP-safe |
| Newkeys-style switch with no proofs | Under `--experimental otp` (stateful keystreams) a derivation mismatch desynchronizes the stream invisibly; HMAC proofs make every mismatch fail closed at a known point |
| Full `Handshake`-style quiesce (both mutexes) mid-session | Unattainable: the reader goroutine holds `readMu` while blocked in `readFrame` with no deadline by default; the split `sendCipher`/`recvCipher` + single-writer-switch design achieves the same atomicity at frame boundaries without waking the reader |
| Either-side initiation with collision rules | Extra tie-break states for no operational gain; server-ask + client-initiation gives the server full policy control with one state machine |
| Anti-replay window in this phase | Kept out per `SPEC-N.md:53`; per-epoch keys plus sealed control frames bound replay to the current epoch; a sliding window is an independent later feature |

## Non-goals for Phase P

- No auto-reconnect: a session that dies (liveness, rekey failure, idle) stays dead;
  the operator restarts (systemd/`--up-cmd` counterpart already exists for TUN state).
- No anti-replay frame window; `SPEC-N.md:53`'s non-goal stands, amended only in that
  control frames carry epoch checks.
- No server identity (still the later milestone from `SPEC-N.md:25`); rekey inherits
  whatever trust the v2 session has.
- No policy change on rekey: a session keeps its policy (`aesgcm`, or `otp` under
  `--experimental`) for its whole life.
- No rekey/keepalive on v1 paths; no negotiation, no capability bytes.
- No metrics endpoint, no jitter/backoff tuning flags, no middlebox/UDP timeout work
  (the TCP underlay already dies visibly on breakage).
- No client-initiated session close reason codes beyond the logged states above.

## Protocol amendments (v2 control plane)

The v2 session profile gains four opcodes. The v2 hello, the Ed25519 transcript, and the
v1 tunnel handshake are untouched.

```
Opcode  Name         Payload (sealed plaintext)
0x02    rekey        subtype 1 │ message fields (see below)
0x03    rekey-ask    empty (length = cipher.Overhead(), opEOF pattern)
0x04    ping         empty (opEOF pattern)
0x05    pong         empty (opEOF pattern)
```

Rekey message payloads (after AEAD open with the current key):

```
INIT     subtype=0 │ epoch uint32 │ kemPub 1568 │ nonceI 32      (1605 B)
REPLY    subtype=1 │ epoch uint32 │ kemCT 1568 │ nonceR 32 │ proofR 32  (1637 B)
CONFIRM  subtype=2 │ epoch uint32 (new) │ proofI 32              (37 B)
```

Rules:

- All three messages are sealed with the key in force before the rekey; new-key possession
  is proven by `proofR`/`proofI` inside the payload (HMAC-SHA384 over
  `"burrow:rekey:v1:proof" ‖ role ‖ newEpoch ‖ nonceI ‖ nonceR ‖ kemPub ‖ kemCT`, key
  `ExpandWithInfo(newSeed, "tunnel:rekey:proof", 32)`).
- `epoch` in INIT/REPLY is the epoch in force when INIT was sent (initiator's local value);
  `CONFIRM` carries `epoch+1`. Both ends adopt `epoch+1` atomically with the cipher switch.
- A REPLY arriving without a locally-initiated rekey, a second INIT while one is in
  flight, or an out-of-order CONFIRM: fatal `ErrProtocol`.
- Only the client may send `0x02`; only the server may send `0x03/0x05`; only the client
  sends `0x04` — enforced in the daemon CLI paths and in the Conn's role-agnostic state
  machine (the state machine checks sequence, the CLI enforces direction).
- A v1 peer receiving `0x02..0x05` hits the existing unknown-opcode `ErrProtocol`; v1
  peers are never sent these frames.

## Library API: `tunnel`

No new packages. `tunnel.Conn` changes:

- Internal: `cipher` splits into `sendCipher`/`recvCipher`; rekey state machine (epoch,
  pending-initiator state, responder dispatch); control-frame dispatch in `readFrame`;
  `lastRecv` (any opcode) and `framesSinceKey` counters; `lastKeyChange`.
- Exported surface (daemon-facing, policy-free):
  - `(*Conn) SetRekeyBinder(b []byte)` — 32-byte binder, valid before user traffic starts;
    a second call or wrong length returns an error.
  - `(*Conn) Rekey(ctx context.Context) error` — runs the full initiator exchange;
    returns after CONFIRM is written and both ciphers are staged; the recv switch happens
    in the reader when it dispatches CONFIRM's counterpart (REPLY for the initiator).
    Callers: the CLI rekey loop only.
  - `(*Conn) RekeyAsk() error` — sends `0x03`.
  - `(*Conn) Ping(ctx) error` — sends `0x04`.
  - `(*Conn) SetOnRekeyAsk(fn func())` — invoked on the reader goroutine when `0x03`
    arrives; the CLI turns it into "rekey now".
  - `(*Conn) LastKeyChange() time.Time`, `(*Conn) FramesSinceKey() uint64`,
    `(*Conn) KeyEpoch() uint32`, `(*Conn) LastActivity() time.Time`.
- Pong answering stays fully internal (no callback): the reader writes `0x05` on `0x04`.
- `NewConn`/`NewConnWithPolicy` unchanged; `SetSeed` unchanged for v1.

`tunnel.Conn` still owns no timers, durations, or policy — the CLI drives all clocks.

## CLI contract

### New flags

| Flag | Side | Default | Meaning |
|---|---|---|---|
| `--rekey <dur>` | `dial --handshake v2` | `1h` | Client rekey interval; `0` = no timer (asks still trigger) |
| `--keepalive <dur>` | `dial --handshake v2` | `30s` | Ping interval; `0` = no pings |
| `--dead-timeout <dur>` | `dial --handshake v2` | `0` | Dead-tunnel close; `0` = derive `3 × keepalive`; explicit value must exceed `keepalive` |
| `--rekey-max <dur>` | `serve --daemon --handshake v2` | `1h` | Key-age/frames ask threshold; `0` = server imposes no rekey policy |
| `--idle-timeout <dur>` | `serve --daemon --handshake v2` | `0` | Disconnect silent sessions; `0` = off |

### Validation

- All five are Go durations; negative values and `--dead-timeout ≤ --keepalive` (when both
  set) fail validation before dial/serve, matching the Phase O hook-flag pattern.
- Any lifecycle flag on a v1 path (`serve` one-shot, v1 daemon, `dial` without
  `--handshake v2`) is rejected: `lifecycle flags require --handshake v2`.
- `--idle-timeout` below the default client keepalive×3 is accepted but the daemon logs a
  warning once at startup (silent-client defaults would evict honest keepalive-free peers).

### Session loops

- **Client (stdio and packet, v2):** one lifecycle goroutine per session:
  ticker(`keepalive`) → `Ping`; on ask-callback or ticker(`rekey`) or
  `FramesSinceKey() > 1<<28` → `Rekey(10s ctx)` in the same goroutine (serialized);
  dead-timeout check on each tick and after each ping failure — no receive activity for
  `deadTimeout` → close the Conn (EOF path, packet plane detaches TUN and runs
  `--down-cmd` as today).
- **Server (daemon, v2 sessions):** one monitor goroutine per session on a 15 s tick:
  ask policy, 2× grace enforcement, idle timeout; shutdown joins it. Reused unchanged for
  packet and stdio planes because both ride the same `Conn`.
- v1 daemon sessions get no lifecycle goroutine at all.

### Operator recipe (documentation, not code)

`USAGE.md` gains a "Key rotation and liveness" section: defaults table, the
`--rekey 0 --rekey-max 24h` long-lived-tunnel recipe, the
`--keepalive 10 --dead-timeout 60` lossy-underlay recipe, and the systemd note that
auto-reconnect means `Restart=always` on `dial`.

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-P1 | `Conn.Rekey` rotates keys mid-session: before/after streams round-trip, epoch increments, zero user-visible loss or corruption under continuous concurrent I/O | No rekey | `TestRekeyRoundTrip`, `TestRekeyUnderTraffic` (`-race`) |
| AC-P2 | Switch discipline is exact: wire order per direction is old-frames → rekey frames → new-frames under both policies; a byte-exact session survives ≥3 back-to-back rekeys | No split ciphers | `TestRekeySequence`, `TestRekeyRepeatedOTP` |
| AC-P3 | Sealing and epoch: rekey frames under a wrong key fail AEAD; a replayed stale-epoch INIT or duplicate in-flight INIT is fatal `ErrProtocol` | Opcodes 0x02+ fatal today | `TestRekeyStaleEpoch`, `TestRekeyDuplicateInit` |
| AC-P4 | Key confirmation: tampered `kemCT`, wrong `proofR`/`proofI`, or binder mismatch fail closed (`rekey-failed`), never a silently desynced stream | No proofs | `TestRekeyBadProof`, `TestRekeyBinderMismatch` |
| AC-P5 | Ask→rekey path: `0x03` triggers client rekey; pong answers ping inline; ask/ping/pong payloads are zero-length sealed (opEOF pattern) | No control frames | `TestRekeyAskPath`, `TestPingPongInline` |
| AC-P6 | Rekey invisible to planes: stdio payload bytes never see control frames and are not perturbed by a mid-stream rekey; packet plane keeps forwarding across a rekey (queue absorbs the RTT) | n/a | `TestRekeyStdioTransparency`, `TestTunRekeyUnderTraffic` |
| AC-P7 | Defaults: v2 sessions rekey on `--rekey` timer and on `1<<28` frames; `--rekey 0` disables only the timer; server asks past `--rekey-max` and disconnects at 2× with `state=rekey-timeout` | No timers | `TestRekeyTimer`, `TestRekeyAskEnforcement` |
| AC-P8 | Keepalive: default-30s pings keep an idle session alive past a set `--idle-timeout`; silent client idles out exactly once with `state=idle-timeout`, daemon keeps serving | No heartbeat | `TestIdleTimeoutKeepsAlive`, `TestIdleTimeoutEvicts` |
| AC-P9 | Liveness: a client whose server disappears closes within `dead-timeout` (default 3×keepalive), logs `state=liveness-timeout`; packet plane fires `--down-cmd` | Sessions hang forever | `TestDeadTunnelDetection` |
| AC-P10 | Lifecycle flag validation table (v1 rejection, negative, `dead ≤ keepalive`) fails before network I/O | n/a | `TestLifecycleFlagValidation` |
| AC-P11 | Logs: rekey lines carry epoch/reason/duration; close lines carry `rekeys=<n>`; no seed/key/fingerprint bytes in any log | Phase O logs | `TestRekeyLogs` |
| AC-P12 | v1 and existing v2 suites unchanged and green; v2 hello and Ed25519 transcript formats untouched (no test-constant edits outside rekey additions) | Green tests | existing suites green |
| AC-P13 | The final gate is green | N/A | `gofmt`/`vet`/`test -race`/`make fuzz` |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-P01 | `tunnel`: split `sendCipher`/`recvCipher`, control-opcode dispatch, rekey state machine (INIT/REPLY/CONFIRM, proofs, epoch, binder), inline pong, counters, exported primitives | AC-P1–P5 |
| T-P02 | CLI: five flags + validation, client lifecycle goroutine (ping/rekey/dead), server session monitor (ask/2×-grace/idle), `SetRekeyBinder` at the three `SetSeed(nil)` sites, logs with rekey counters | AC-P6–P11 |
| T-P03 | Tests per the test plan, incl. size-pinning unit test and fuzz-target extension for opcodes 0x02–0x05 | AC-P1–P5, AC-P10, AC-P13 |
| T-P04 | Docs: `USAGE.md` key-rotation/liveness section + recipes, `PROJECT-OVERVIEW.md` status + "Known limits" update (one-key-per-seed note becomes epoch-bounded), `README.md` one line, `SPEC.md` Phase P row, pointer notes at `SPEC-N.md:53` and `SPEC-O.md:69-70` (this phase resolves them), final gate | AC-P12, AC-P13 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-P1 | T-P01, T-P03 | PASS 2026-11-17: `TestRekeyRoundTrip`, `TestRekeyUnderTraffic` green `-race` (tunnel suite 5× full + targeted runs) | verified |
| AC-P2 | T-P01, T-P03 | PASS 2026-11-17: `TestRekeySequence`, `TestRekeyRepeatedOTP` green `-race` | verified |
| AC-P3 | T-P01, T-P03 | PASS 2026-11-17: `TestRekeyStaleEpoch`, `TestRekeyDuplicateInit` green `-race` | verified |
| AC-P4 | T-P01, T-P03 | PASS 2026-11-17: `TestRekeyBadProof`, `TestRekeyBinderMismatch` green `-race` | verified |
| AC-P5 | T-P01, T-P03 | PASS 2026-11-17: `TestRekeyAskPath`, `TestPingPongInline` green `-race`; pong is best-effort off-reader (see Landed deviations #4) | verified |
| AC-P6 | T-P02, T-P03 | PASS 2026-11-17: `TestRekeyStdioTransparency`, `TestTunRekeyUnderTraffic` green `-race` (cmd/burrow ok 10.2s, downlink serialized; Phase O aliasing fixed separately) | verified |
| AC-P7 | T-P02, T-P03 | PASS 2026-11-17: `TestRekeyTimer`, `TestRekeyAskEnforcement` green `-race` | verified |
| AC-P8 | T-P02, T-P03 | PASS 2026-11-17: `TestIdleTimeoutKeepsAlive`, `TestIdleTimeoutEvicts` green `-race` | verified |
| AC-P9 | T-P02, T-P03 | PASS 2026-11-17: `TestDeadTunnelDetection` green `-race` | verified |
| AC-P10 | T-P02, T-P03 | PASS 2026-11-17: `TestLifecycleFlagValidation` green `-race` | verified |
| AC-P11 | T-P02, T-P03 | PASS 2026-11-17: `TestRekeyLogs` green `-race` | verified |
| AC-P12 | T-P04 | PASS 2026-11-17: full `go test -race -count=1 ./...` all packages ok | verified |
| AC-P13 | T-P04 | PASS 2026-11-17: final gate — `gofmt -l .` empty, `go vet ./...` clean, race suite green, `make fuzz` (FuzzExpand, FuzzTunnelRoundTrip, FuzzControlFrame) all pass | verified |

## Landed deviations

Recorded during implementation; all wire-neutral relative to this spec.

1. **`writeMu` released during the REPLY wait** (initiator holds it INIT→CONFIRM per
   spec would deadlock the peer's reader on synchronous transports and single-reader
   CLI processes; the cipher bridge already tolerates interleaved frames).
2. **Two fresh per-direction ciphers per epoch** (`makeSessionCipher(seed)` for each
   direction) instead of one shared cipher, fixing OTP keystream reuse across directions.
3. **Lock order in `conn.go` data paths is `readMu`/`writeMu` first, `handshakeMu`
   only for handoff checks** — the reverse of the handshake-time order, required so a
   rotating writer cannot deadlock a blocked reader.
4. **The reader goroutine never blocks on a transport write** (fixed 2026-11-17 under
   fuzz-suite stress: `TestPingDuringRekeyNoDeadlock` hung intermittently, ~1 in 1200
   runs, in a genuine two-parked-readers cycle — c1's reader writing pong inline while
   c2's reader writing REPLY inline, each write waiting for the reader that stopped
   reading; reachable on synchronous transports and on TCP when send buffers fill).
   `answerPing` and `handleRekeyInit` now hand their writes to one-shot writer
   goroutines serialized under `writeMu` (cipher-bridge order preserved: the one-shot
   writer holds `writeMu` across write+switch; CONFIRM dispatch stays race-free by
   wire causality plus the same-reader invariant). `Rekey` additionally arms the
   transport write deadline from ctx for INIT and CONFIRM (`writeControlAt`), so a
   stalled peer cannot park the CLI monitor goroutine past its 10 s ctx.
5. **Phase O latent bug found by this phase's TUN test** (fixed, out of Phase P scope
   but in the data path): `packet/server.go` `readTUN` reuses one read buffer and
   `push` enqueued the aliased slice into the per-client queue, so a concurrent
   downlink burst could overwrite a still-queued packet. `push` now enqueues an owned
   copy; pinned by `TestServerTunQueueCopy` (mutation-checked: reverting the copy fails
   the test).
6. **`make fuzz` now runs `FuzzControlFrame`** (the Phase P fuzz target existed but
   was never wired into the Makefile).

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| P0 | `tunnel` core: split ciphers, opcode dispatch, rekey state machine, primitives | AC-P1–P5 | targeted `go test -race ./tunnel` |
| P1 | CLI flags, client/server lifecycle loops, binder sites, logs | AC-P6–P11 | targeted `go test -race ./cmd/burrow` |
| P2 | Docs, status rows, gate | AC-P12, AC-P13 | `gofmt`, `vet`, `test -race`, `make fuzz` |

Lanes: P0 is one lane (`tunnel/` only). P1 depends on P0's exported surface; start no
earlier than P0's API freeze. P1 owns `cmd/burrow/` only. Docs lane touches only `*.md`.
Phase N/O code is read-only baseline: no modification of Phase N auth wire behavior or
Phase O packet/TUN code except the three `SetSeed(nil)` sites gaining a binder call.

## Test plan

- `tunnel/rekey_test.go` (net.Pipe pairs, both policies):
  happy-path rotation with stream-continuity assertion across 3+ rekeys; continuous
  concurrent writers/readers under `-race` through a rekey storm; wire-order pinning via a
  spy `ReadWriter` (old→rekey→new byte check per direction); stale epoch, duplicate INIT,
  out-of-order CONFIRM; tampered ciphertext → AEAD fail; bad `proofR`/`proofI`; binder
  mismatch; `Rekey` before handshake completes → error; exact payload sizes (1605/1637/37);
  `FramesSinceKey`/`KeyEpoch`/`LastKeyChange` transitions; OTP-direction test proving both
  keystream cursors move to the new seed atomically (old-key ciphertext of frame N+1 must
  fail, new-key must succeed, no intermediate state observable).
- `tunnel/control_test.go`: ping → inline pong with zero-length sealed payload; ask
  callback fires on reader goroutine; unknown opcode 0x06 still fatal; pings interleaved
  mid-payload keep stdio bytes intact (byte-exact echo across 10 pings + 2 rekeys).
- `cmd/burrow/main_test.go`: lifecycle flag validation table (v1 rejection, ranges,
  `dead ≤ keepalive`); daemon ask→client rekey over real TCP v2 sessions with short
  `--rekey-max` and forced 2× eviction (`state=rekey-timeout`); `--idle-timeout` evicts a
  silent raw-socket client while a keepalive client survives the same timeout; dead-tunnel
  detection with a killed server listener; `TestTunRekeyUnderTraffic` packet-plane
  continuity with the fake device (packets during rekey window absorbed or counted, none
  corrupted); log-line assertions (`rekey epoch=1 reason=timer`, `rekeys=<n>`,
  no hex-64 blobs).
- Fuzz: extend the frame target to emit opcodes 0x00–0x05 with short/garbage sealed
  payloads; the rekey state machine must panic-free reject or absorb any byte soup
  (post-open payloads are still attacker-influenced across a rekey boundary).
- Timing tests use injected short durations (ms-scale flags), never sleeps >200 ms.

Tests use TCP addresses from the private `20200–20299` range (new range; `20000–20099` is
Phase N, `20100–20199` is Phase O, verified unbound), and `net.Pipe` plus fake devices for
everything that is not a real-socket CLI test.

## Risks and open questions

1. **Send-pause per rekey.** The initiator holds `writeMu` for one RTT (~ms on LAN,
   possibly ~100 ms on lossy WAN), and under a full TCP window a queued `Write` can delay
   the INIT further (the writer pump is frame-atomic). Mitigation: bounded by the 10 s
   exchange timeout; drops surface through Phase O counters; per-hour event cost is
   negligible.
2. **REPLY behind a stuck consumer.** If the responder's peer application stops reading,
   the responder's `Write` blocks and REPLY queues behind bulk data until the 10 s
   timeout kills the session. That case is already a wedged connection (backpressure), so
   teardown is the honest answer; documented, not fixed.
3. **Rekey death = session death.** No soft-abort: any proof/timeout failure ends the
   connection. With auto-reconnect deferred, an operator's hourly rekey has a small
   (bug-proportional) chance of dropping the tunnel; tests must keep that chance ~zero,
   and `USAGE.md` recommends `Restart=always` as the stopgap.
4. **Epoch is per-Conn, not persisted.** A client reconnecting mid-policy starts epoch 0
   again — correct, since a fresh KEM session resets everything. No cross-session replay
   exposure (per-session random keys).
5. **OTP control-frame keystream cost.** Sealing empty payloads under `otp` consumes
   keystream blocks symmetrically on both ends; harmless at keepalive rates, but fuzz and
   the OTP rekey test must prove keystream alignment survives opcode interleave.
6. **`--idle-timeout` vs keepalive defaults.** A server with `--idle-timeout 30s` and a
   client with `--keepalive 0` evicts an idle-but-healthy tunnel every 30 s; the startup
   warning covers the common case, and the pairing rule is documented in the recipe table.
7. **Nonce budget on hostile fast paths.** `1<<28` frames ≈ 1/16 of the ~2^32 birthday
   bound; a malicious peer can force rekey churn by demanding frames, but each rekey costs
   it a KEM operation, so churn is self-limiting.
8. **Dead-timeout on stdio with `--rekey 0 --keepalive 0`.** Fully manual mode keeps the
   pre-Phase-P hang behavior; accepted as the explicit opt-out.

## Per-file notes

| File | Change |
|---|---|
| `tunnel/conn.go` | `sendCipher`/`recvCipher` split; opcodes 0x02–0x05; control dispatch in `readFrame` incl. inline pong; counters (`lastRecv`, `framesSinceKey`, `lastKeyChange`, `rekeyEpoch`); exported `Rekey`/`RekeyAsk`/`Ping`/`SetRekeyBinder`/`SetOnRekeyAsk`/`LastActivity`/`FramesSinceKey`/`KeyEpoch`/`LastKeyChange` |
| `tunnel/rekey.go` | New: initiator + responder state machines, HKDF/HMAC derivation helpers, payload encode/decode, size constants |
| `tunnel/cipher.go` | No public change; `MakeFor` reuse documented |
| `tunnel/rekey_test.go`, `tunnel/control_test.go` | New: per test plan |
| `tunnel/conn_test.go`, `tunnel/fuzz_test.go` | Frame fuzz opcode extension; no existing assertions changed except opcode-set docs |
| `cmd/burrow/main.go` | Five flags + validation; `lifecycleClient` and `lifecycleServer` goroutines; binder composition at the three `SetSeed(nil)` sites; rekey/ask/idle/dead log lines; close-log `rekeys=<n>` |
| `cmd/burrow/lifecycle.go` | New: flag types/validation, client/server monitor loops, duration derivation (`dead = 3×keepalive`) — kept out of `main.go` for lane hygiene |
| `cmd/burrow/main_test.go` | Validation table; daemon/dial integration per test plan; log assertions; packet-plane rekey continuity |
| `USAGE.md` | "Key rotation and liveness" section, recipes, systemd note |
| `PROJECT-OVERVIEW.md` | Phase P status; revise "Known limits": one-key-per-seed becomes "one key per epoch, rekeyed hourly or at 2^28 frames" |
| `README.md` | One lifecycle sentence + flag list |
| `SPEC.md` | Phase P row + status |
| `SPEC-N.md`, `SPEC-O.md` | Pointer notes at the deferred-rekey/keepalive lines: superseded by SPEC-P |

## Verification gate

```bash
gofmt -l .
go vet ./...
go test -race -count=1 ./...
make fuzz
```

Expected: `gofmt` empty; `vet` clean; tests green (all new tests non-root, no TUN
capability needed except the existing skips); fuzz PASS on both targets with the opcode
extension.
