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
  pinned log-line prefixes, the exit-code contract (0 clean, 1 failure), the
  frozen `version: 1` status document, and the fail-closed parsing rules below.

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
  Every session re-keys its data cipher to keys extracted with the handshake
  nonces as salt (`pkg/tunnel/datakey_v3.go`, the binding the v4 flow keeps),
  so a frame recorded from one session on a static seed fails authentication in
  the next session on that seed. Library
  packages use the standard library only; `make fips` gates that the `aesgcm`
  policy stays operable under `GODEBUG=fips140=only`.
  The daemon's terminal refusals reach a client as cleartext refusal records
  (wire contract §8) — unauthenticated in-band signalling — and treating an
  understood refusal class as terminal with zero reconnect charge is deliberate
  within this threat model: an on-path injector can use such a record to stop a
  client's retries, but it cannot silently downgrade the suite, because the
  client declares the suite and pins the server identity.
- **Fail closed by default.** An unknown client id, a bad signature, a tampered
  ciphertext, a malformed field, an unexpected frame from either direction, and
  a peer that dies without an authenticated close all end the session with a
  non-zero exit. Conf and key-ring parsing refuse unknown keys, unknown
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
  tunnel boundary.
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
  directions). Authenticated sessions (the identity exchange) are not covered
  here. A long-lived server identity key
  is a rotation responsibility of the operator (see `USAGE.md`).
