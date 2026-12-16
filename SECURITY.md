# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| Current tip of `main` (no release tags have been cut yet) | security fixes |
| Anything older | not supported |

burrow is **pre-1.0**. Two consequences are deliberate and worth reading
before you depend on it:

- Fixes land on the current tip only. There is no backport branch and no
  maintained older release, so an older build carries known fixes you have not
  taken.
- Compatibility promises are scoped, not global. The wire format and the CLI
  surface can change between tags; when they do, `CHANGELOG.md` says so and
  says what breaks. The promises that *are* kept inside a release are the
  pinned log-line prefixes, the exit-code contract (0 clean end or operator
  stop, 1 failure and every non-identity terminal refusal, 2 the terminal
  revoked-identity refusal the supervisor must not restart, and 3/4/5 for the
  offline `burrow check` classes — expired-or-revoked identity material,
  material live now but refused inside the warning window, and a reload that
  did not, or cannot, take effect), the `version: 2` status document
  (additive: fields are only ever added at version 2, never repurposed; an
  unknown version is refused, an unknown field is ignored), and the fail-closed
  parsing rules below.

## What burrow assumes and what it refuses

The threat model is an on-path attacker on the transport and an untrusted peer
identity. Within that:

- **Crypto.** AES-256-GCM data plane with per-direction keys, ephemeral
  ML-KEM-1024 key exchange, post-quantum identities on both sides (ML-DSA-87
  hybrid signatures with the Ed25519 element kept for the legacy pin shape). The
  exchange declares its suite: `0x01` (ML-KEM-1024) is always admitted; the opt-in
  hybrid suite `0x02` adds an X25519 shared secret as a hedge against a classical
  break of ML-KEM — not a second quantum backstop — and is admitted only within the
  daemon's allowlist and minimum-security policy, refused by name in FIPS 140-only
  builds at start-up.
  Every userspace session re-keys its data cipher to keys extracted with the
  handshake nonces as salt (`pkg/tunnel/datakey_v3.go`, the binding the v4 flow
  keeps), so a frame recorded from one session on a static seed fails
  authentication in the next session on that seed. An optional kernel-ESP data
  plane — `[Tunnel] DataPlane = esp` on the conf path, daemon packet sessions
  only; stdio never reads it — carries TUN traffic in kernel XFRM state instead:
  AES-256-GCM in the RFC 4106 gcm16 form (the suite the wire contract §9 pins),
  per-SA direction keys derived from the fresh per-session epoch seed under the
  domain-separated labels `burrow:esp:v1:key:c2s` / `burrow:esp:v1:key:s2c`
  (`pkg/auth/esp_sa_key.go`), each SA carrying a fresh random SPI. An ESP session
  pins the sealed hybrid suite `0x02` at establishment regardless of the
  operator's suite selection (`cmd/burrow/dial.go`), and a daemon that does not
  admit hybrid refuses the session by name. Library
  packages use the standard library only; `make fips` gates that the `aesgcm`
  policy stays operable under `GODEBUG=fips140=only` — it witnesses the library
  packages, not the daemon's kernel-ESP data path, which sits outside the Go FIPS
  module's scope.
  The daemon's terminal refusals reach a client as cleartext refusal records
  (wire contract §8) — unauthenticated in-band signalling — and treating an
  understood refusal class as terminal with zero reconnect charge is deliberate
  within this threat model: an on-path injector can use such a record to stop a
  client's retries, but it cannot silently downgrade the suite, because the
  client declares the suite and pins the server identity.
- **Fail closed by default.** An unknown client id, a bad signature, a tampered
  ciphertext, a malformed field, an unexpected frame from either direction, and
  a peer that dies without an authenticated close all end the session with a
  non-zero exit. One qualification for the kernel-ESP data plane: a tampered or
  replayed TUN frame is dropped by the kernel XFRM stack and counted
  (`esp_failed`/`esp_replay`) rather than ending the session — the plane is
  lossy and the TCP control channel keeps reliability — while auth-stage and
  control-channel faults still end the session. An ESP session also ends under
  two named classes: `sa-expired` (the kernel state expired and reprogramming
  could not rescue it) and `esp-path-dead` (the in-band echo probe found the
  data path dead). Conf and key-ring parsing refuse unknown keys, unknown
  sections, and duplicate keys instead of ignoring them. An explicit `otp` or
  `plain` policy on an authenticated session is refused on both the flag path
  (`--experimental`) and the conf path (`[Tunnel] Experimental = true`) — the
  conf path was warn-only before this was pinned, and is now fail-closed on
  the `up` path.
- **Pinned server identity.** An authenticated `dial` requires a pin
  (`--server-key`, or `[Server].ServerKey` on the conf path); the pin is the
  trust anchor against an on-path impersonator. `--insecure-unpinned` opts out
  and says so in the log line (`server identity=unpinned`).
- **Trust-anchor governance.** Running as root, burrow refuses to authenticate
  against a key ring, server identity key, or pinned server key that is writable
  by anyone outside root, and warns when one is group- or other-readable beyond
  `0600`. Root-run `up` refuses a conf that is writable outside root — hooks or
  not — and warns when one is group- or other-readable but root-owned.
- **Private-seed governance.** A private seed — the server key file and the
  client identity file — is refused when it is group/other-readable or writable
  outside root; this is a distinct class from the public-anchor warn rule,
  because the seed is the key itself, not public material.
- **Identity lifecycle, enforced — not advisory.** Client identities and the
  server identity carry optional validity windows (`not_before`/`not_after` on
  a ring key). The window is **judged at load** (a malformed window refuses the
  ring), **enforced at every authentication** (the pre-session gate refuses a
  hello whose identity the live ring rejects, with the refusal record of
  `PRDs/pq-wire-contract-2026-12-09.md` §8 and no session created), and
  **enforced at every rekey** of a live session. `enforce_after` (conf knob
  `RevocationEnforce`): `load` (default) evicts a live session whose
  authenticated key the new ring generation makes inactive at the reload;
  `next-rekey` lets it flow until its next rekey, which is refused. Every
  window is judged with a fixed ±5-minute clock-skew tolerance applied outward
  on both ends, by **one deciding daemon clock** — all identity verdicts come
  from a single clock authority that remembers the furthest instant it has
  believed and warns (and counts `clock_backward_steps`) when the clock steps
  backward beyond the tolerance, so a VM restored from a stale snapshot cannot
  silently re-admit an already-expired key. A key marked `revoked` is the
  terminal class: its session is force-closed with the raw transport death (no
  authenticated EOF frame — a revoked peer must never receive the clean-close
  answer), its next hello is refused before the session exists, and the client
  exits 2, which the shipped unit lists in `RestartPreventExitStatus`, so no
  supervisor respawns it into cleartext traffic. Age is not revocation: a key
  merely past `not_after` closes in the reconnectable `key rotated` class and
  the client comes back on the id's other key. Rotation itself is a documented
  no-restart drill: `SIGHUP` hot-swaps the daemon's client-verifier and
  server-identity signer generations in place, client `SIGUSR1` hot-swaps its
  signer and pin generations, live sessions ride through on the generations
  they authenticated with.
- **Honest exits.** A non-zero exit means the session failed for a named
  reason; a clean end or an operator signal exits 0. `state=`/`reason=` values
  are listed in `CHANGELOG.md` and `USAGE.md`.

## Reporting a vulnerability

- Non-sensitive reports: open an issue on the module repository
  (`github.com/deagy/burrow`).
- Something exploitable in a default deployment and not yet fixed: contact the
  maintainer privately first (the contact on the repository profile). Include
  the output of `burrow --version` — an unstamped build reports `version dev`,
  which tells us you are running an unstamped build rather than a release.

There is no formal disclosure embargo or bug-bounty program; expect the same
handling as any other issue, with the fix landing on the current tip.

## Out of scope

- Attacks that require reading a file the operator protected as root-owned
  `0600` (or that require writing one), including a root-compromised host.
- Traffic analysis over the tunnel: packet sizes and timing are not padded, and
  the packet plane does not hide which client a packet belongs to beyond the
  tunnel boundary. On an ESP session an on-path observer additionally sees ESP
  packets on UDP/4500 (or protocol 50) with the SPI and sequence number in the
  clear — sizes are still not padded.
- Side-channel resistance on general-purpose hardware; nothing here has been
  evaluated against local cache or power measurement.
- Replay of a whole, captured handshake over the static-seed one-shot
  handshake: the tunnel handshake carries a server liveness nonce bound
  into its confirmation MAC, and the client refuses an all-zero or
  self-echoed nonce (`pkg/tunnel/handshake.go`), so a recorded handshake
  confirmation replayed against a peer that has gone away and returned
  fails on the stale nonce. The pre-v4 (v2/v3) handshake shapes are retired
  history: no live path reaches them, so their weaker replay posture is gone
  with them — the missing control there was a server liveness nonce, not
  forward secrecy. The data stream is bound to
  the same exchange: at key confirmation both sides re-key to data keys whose
  HKDF root is extracted with the handshake nonces as salt, so frames (or an
  `otp` pad) recorded from one session on a static seed fail to open in a
  later session on that seed — the cross-session splice stays accepted design
  only for sessions that never run the handshake at all, ciphers built
  directly on a seed (`TestAEADCrossSessionReplay` pins both
  directions). On an ESP session the same cross-session property holds by a
  different mechanism: the fresh per-session epoch seed, per-SA direction keys
  derived under domain-separated labels with a fresh random SPI, and a fresh
  per-SA kernel replay state — so a frame recorded from one session fails to
  open in another. Authenticated sessions (the identity exchange) are not covered
  here. A long-lived server identity key
  is a rotation responsibility of the operator, and rotation is a documented
  no-restart drill with overlapping generations (see
  `USAGE.md`, "Rotating a server identity with overlap").

## CNSA 2.0 posture (what the claim covers)

The shipped default `aesgcm` session on suite `0x01` composes CNSA 2.0
pieces: ML-KEM-1024 key establishment, AES-256-GCM, SHA-384 identity
digests, and ML-DSA-87 identity signatures hybridized with Ed25519. An ESP
session runs the sealed hybrid suite `0x02` instead — pinned at establishment —
and its kernel data plane sits outside the Go FIPS module (see the kernel-ESP
section below). The evidence record each session writes states its own posture
from what that session actually observed — negotiated suite, cipher policy,
identity verification and pin assertion, seed input, toolchain — and the claim
is worded no stronger than that record. The record carries observed userspace
evidence, and on an ESP session additionally carries a kernel data path clause —
algorithm, key bits, ICV bits, replay window, ESN off, kernel release, the kernel
FIPS knob, and lockdown state — every value the kernel's own read-back at record
time, recorded verbatim-whatever-the-kernel-reports and never asserted equal to
any expected kernel. The `kernel-fips` and lockdown values are separate kernel-knob
observations, distinct from the Go-module FIPS mode; the wording never lets one
imply the other. Where a kernel knob file does not exist the value is the literal
`absent`. Where this phase deliberately stops short, in plain words:

- `SIGUSR1` reload is **client-side only**. The daemon does not install a
  `SIGUSR1` handler (the Go default would kill it); the daemon's reload
  signal is `SIGHUP`.
- That reload signal is a unix-family signal. Where it does not exist the
  client watches no reload signal at all, says so once at start, and keeps
  the pin generation it loaded at start until it is started again: a pin
  change there needs a new run, not a signal. No shutdown signal is
  substituted — a reload firing on termination would be worse than none.
- The contract §8 refusal record exists **only at the cleartext handshake
  position**. A live session revoked mid-flight is closed by raw transport
  death with no record — the reason reaches the peer in writing at its next
  authentication, and reaches the operator immediately in the daemon log.
- The terminal exit code 2 covers the **revoked-identity** refusal reason
  specifically. Version and suite refusals stay exit 1: they are final for
  the configuration, not for the identity.
- Supervisor behavior is pinned by the shipped unit file's text
  (`RestartPreventExitStatus=2`) plus a recipe test that reads it — not by
  running systemd in the test suite.
- Compliance is a **posture claim, not a certification**: no FIPS 140 or
  CNSA module validation is asserted. `make fips` gates that the `aesgcm`
  policy stays operable under `GODEBUG=fips140=only` across the library
  packages; it does not witness the daemon's kernel-ESP data path, which sits
  outside the Go FIPS module's scope. Kernel ESP is stated as **uncertified**:
  no FIPS 140 validation exists in-tree for kernel AES-GCM ESP. Deployment
  evidence that the kernel carries ESP is a `modprobe`/`modinfo` check that
  `CONFIG_XFRM_ESP`/`CONFIG_INET_ESP` are present — presence evidence, not a
  certification claim. Any "kernel crypto = FIPS" statement is
  vendor-module-scoped and unverified. The compliance record's `kernel-fips`
  value is a separate kernel-knob observation (`/proc/sys/crypto/fips_enabled`),
  recorded verbatim, or the literal `absent` when the knob file does not exist;
  it never implies the Go-module FIPS observation, and the Go-module observation
  never implies the kernel's.

## Kernel-ESP data plane: what it adds and what it cannot claim

The optional kernel-ESP data plane — `[Tunnel] DataPlane = esp` on the conf
path, daemon packet sessions only; stdio never reads it — carries TUN traffic in
kernel XFRM state over UDP/4500 instead of the userspace sealing path. The TCP
control channel (auth, rekey, liveness) stays on TCP and keeps reliability; the
data plane does not: ESP/UDP gives datagram semantics, so drops are lost. The
kernel anti-replay window is 32; replayed packets are observably dropped and ESN
is off; reorder tolerance above the 32-window is not claimed. Per-packet overhead
is pinned in the wire contract §9 and is not restated here.

What it adds: a standards-shaped data plane (RFC 4303 ESP, RFC 4106 AES-GCM) an
auditor can observe with standard tooling. What it does not add: any reliability
above ESP, any kernel FIPS certification, or any hardware claim.

Auditability and key exposure, stated honestly: `ip xfrm state` shows the
installed config and counters but **leaks live keys** to root/CAP_NET_ADMIN
readers — read the config and counters via `burrow status` (which carries the
`esp_*` counters, never key material) instead, or run `ip xfrm state` only under
kernel lockdown, which redacts the AEAD dumps. Kernel-installed SA key material
lives outside burrow's userspace zeroization discipline: it is readable by any
process with CAP_NET_ADMIN, exposure extends to `/proc/kcore` and vmcore, and no
kernel-side zeroization is proven. The privilege posture is narrowed to
**capabilities**: XFRM netlink requires CAP_NET_ADMIN. A crashed daemon leaves its
kernel objects alive; on restart, reconciliation deletes stale burrow-range
objects by ownership (reqid and if_id) and refuses foreign objects, never
deleting them. A leftover burrow interface from the crashed instance is deleted on
reopen so a fresh carrier binds, and the re-established session carries fresh
SPIs. When one end's kernel state is lost while its link and socket stay alive,
the peer's in-band liveness probe names the `esp-path-dead` end within the dead
timeout; reconnect rebuilds both sides.

What remains unproven without hardware is stated as unproven, never silently
claimed: kernel XFRM/ESP behavior on real hardware (offload engines);
kernel-version variance; ESP-in-kernel vs ESP-in-userspace differences.

## QKD session path: what it adds and what it cannot claim

The optional QKD session path carries ETSI GS QKD 014 key material on the
authenticated session path: the connecting side mints one key and presents its
canonical key ID in flight 3 under its own signature pair, the daemon fetches
that key by ID only after the signature verifies, and both sides mix the
fetched key last into the session keying material under the label
`burrow:session:v4:qkd` (`PRDs/pq-wire-contract-2026-12-09.md` §3.6, §5).

What it adds: an independent physical-layer entropy contributor beside the
ML-KEM-1024 exchange, so a KEM break alone no longer compromises the session
seed. What it does not add: a post-quantum claim of its own. The session's
post-quantum strength comes from the ML-KEM-1024 exchange and the hybrid
identities; a QKD key alone is never called post-quantum.

The mode is optional and gated on real hardware for its full claims: a
deployment without QKD hardware runs unchanged — the path adds a mode, never a
requirement — and everything provable against a simulated ETSI peer and the
`seedlayer.KME` mock interface is proven. What remains unproven without
hardware is stated as unproven, never silently claimed: real KME mint/fetch
latency and availability behavior; vendor mTLS certificate chains and CA
pinning against real KMEs; real KME key-lifecycle semantics (expiration,
revocation, re-mint); any QSE governance claim.

Two attribution rules hold for this surface. The fixed key width is burrow's
adapter choice under the owner's ruling of 2026-12-09 — the ETSI GS QKD 014
standard permits longer keys — and no document may attribute the cap to the
standard. And the key reaches the system over HTTPS with a TLS 1.2 floor to
trusted key management entities, so no document may attribute the key's secrecy
to physics alone (contract §5).
