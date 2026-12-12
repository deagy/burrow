# Upgrading a deployed burrow

Operator-visible breaking changes across the recent era, written for someone
who runs a tunnel today and is planning the upgrade. The burrow security posture
is pre-1.0: a build from before an incompatible cycle does not interoperate
with a build after it — restart the whole path, not one end.

## Post-quantum v4: hybrid identities and the suite byte (wire version byte 0x04)

The current cycle replaces the authenticated protocol. Both stages of an
authenticated session — the auth exchange and the tunnel key-confirmation
hello — now speak protocol version 4, and the auth hello carries a suite-flags
byte besides the version: suite `0x01` (ML-KEM-1024 key establishment with
ML-DSA-87 + Ed25519 hybrid identities) is always admitted, and suite `0x02` —
the opt-in hybrid suite, ML-KEM-1024 plus X25519 — is admitted only within the
daemon's own policy (suite allowlist and minimum-security floor). Any other
value is refused. The suite is declared, not negotiated: there is no handshake
that settles on a lower suite, and an echo that mismatches or clears a demanded
chaining bit ends the session. What an operator has to know:

- **Identities changed shape.** A client identity is now a post-quantum bundle:
  an ML-DSA-87 public key plus an Ed25519 public key (2,624 bytes), derived from
  one 32-byte master seed. `burrow identity-keygen` mints a new one; for an
  existing client seed file, `burrow export --seed-file <seed>` prints the
  bundle its current build derives from that seed. Proof possession is a hybrid
  signature pair (4,691 bytes) over the session transcript. The server proves
  the same way; `burrow server-keygen` mints the server's bundle from a 32-byte
  master seed, and the `.pub` file holds the bundle's 32-byte Ed25519 element —
  what `--server-key` and `[Server] ServerKey` pin.
- **The client key ring moved to schema v2**: a `clients.json` entry now carries
  `"alg":"ml-dsa-87+ed25519"` and a `public_key` holding the full bundle as hex.
  A pre-v4 (v1) ring document refuses at load by name:
  `auth: parse key ring: client "<id>": v1 ring — expected alg "ml-dsa-87+ed25519", expected 2,624-byte bundle, got <size>-byte key`.
  `burrow preflight clients.json` checks the ring before the daemon starts.
- **Pin sources are mutually exclusive** on the client: `[Server] ServerKey`
  (the 32-byte element), `[Server] Pin` (a v2 pin file whose lines read
  `<fingerprint> <bundle-hex>[ not_after=<RFC3339>]`, fingerprint = SHA-384 of
  the bundle), or `[Server] TrustedFingerprints` (fingerprints inline). Setting
  two refuses at load (`[Server] pin sources ServerKey, Pin are mutually
  exclusive; set at most one`), and so does combining any pin with
  `[Server] InsecureUnpinned = true`. A dial configured with no pin source at all refuses before connecting: `burrow: an authenticated dial requires a pinned server identity: pass --server-key PATH, or --insecure-unpinned, or set [Server] InsecureUnpinned = true in the client conf`.
- **Fingerprints are different numbers now.** A fingerprint is the SHA-384 of
  the server's full 2,624-byte bundle, not of the 32-byte element a pre-v4 build
  fingerprinted, so every fingerprint written down before this upgrade is stale:
  re-read the value from the keygen output or from `burrow status` and update
  `[Server] TrustedFingerprints`, the pin-file lines, and any runbook or alert
  that matches on the old value.
- **The `LegacyV2` migration window is retired.** The key refuses at load:
  `conf: <path>:<line>: unknown key LegacyV2 in [Daemon] (retired: the LegacyV2 handshake window was removed when the post-quantum v4 handshake became the only one; delete the key)`.
  There is no switch that admits a pre-v4 client.
- **Mixed versions do not interoperate.** A pre-v4 client hitting a current
  daemon is refused on the auth stage with the cleartext line
  `burrow: need protocol v4` (raw close after the reason) and on the tunnel
  stage with `burrow: need tunnel protocol v4` (FIN then close after draining
  the rest of the hello). A daemon that predates v4 cannot read the `0x04`
  hello and the client ends at EOF mid-exchange. A peer demanding a suite
  the daemon has not admitted is refused with
  `auth: protocol violation: suite 0x02 not admitted by this server's allowlist policy`;
  a declared suite below the daemon's minimum-security floor is refused with
  `burrow: below minimum security` (the reason names the policy, not the
  suite); a FIPS-mode build refuses the hybrid suite value with
  `burrow: suite 0x02 not in fips`, and a FIPS-only build whose configuration
  selects the hybrid suite — client suite, allowlist entry, or minimum-security
  floor — refuses at start-up, before any socket opens, naming suite and mode:
  `burrow: suite 0x02 (hybrid) is not available in fips140-only mode`.
- **The one-shot stdio `serve`/`dial` pair does not change**: it permanently
  keeps its v3 seed-protocol shape and runs no identity exchange.
- **Status gained additive per-session fields** — `suite`, `sig_alg`, three
  separately named fingerprints (`kem_fingerprint`,
  `server_identity_fingerprint`, `client_identity_fingerprint`), `pinned`, and
  `handshake_bytes` — plus `x25519_ephemeral` on observed hybrid (`0x02`)
  sessions only, and the summary line reports `handshake=v4`. The document
  `version` stays `2`: every change is additive, and the pinned/identity fields
  are disclosure (they report what the handshake showed), not enforcement.

**Upgrade sequence**: regenerate the artifacts (client bundles via
`identity-keygen`/`export`, the v2 `clients.json`, the server seed via
`server-keygen`, client pin files/pin keys), stop the path, deploy the new
binary plus the new ring plus the new pins together, and start. A v4 client
against a pre-v4 server, or the reverse, fails at the hello — an upgrade is a
whole-path restart, not a rolling swap.

**Rollback restores the binary AND both files.** A rolled-back (pre-activation)
binary cannot read the artifacts a current build produces: pointed at a v2
`clients.json` it refuses with `burrow: auth: parse key ring: unknown key "alg"`,
and a v2 pin file passed as `--server-key` refuses with
`burrow: server public key file <path>: expected 32 bytes, got <size>` (it wants
the raw 32-byte key). Rehearsed against a pre-activation build, both refusals
fire with exit 1. Rollback therefore means: restore the previous binary, restore
the pre-activation ring document, and restore the pre-activation pinned server
key — all three together, before starting. Keep a copy of the pre-activation
`clients.json` and server public key before the cutover; the v2 artifacts cannot
be down-converted in place.

**Hybrid-suite rollback (`0x02` back to `0x01`).** Suite selection is config,
not migration: every knob below is a conf or flag change with no on-disk
artifact to convert, and the repo's suite-pairing tests cover all four
old/new pairings (`0x01` and `0x02` clients against `0x01` and `0x02`
daemons). Define all four before any rollback:

- **The client suite each client offers** — `[Server] Suite` in the client conf
  or `--suite ml-kem|hybrid` on the dial (default `ml-kem`, suite `0x01`).
- **The server allowlist of admitted suites** — `[Daemon] AllowedSuites` or
  `--allow-suite` (comma-separated `ml-kem|hybrid` names; `ml-kem` is always
  admitted, so it never needs listing).
- **The minimum-security floor** — `[Daemon] MinimumSecurity` or
  `--minimum-security` (`ml-kem` admits any suite the allowlist admits;
  `hybrid` admits only `0x02`).
- **The exact rollback order** — retire every client off `0x02` first (point
  its conf back at `ml-kem`, or re-point it at an `0x01` daemon), then drop
  `hybrid` from the daemon allowlist, and only then roll the binary back.

Note plainly: a `0x02` client **cannot reconnect** to a rolled-back
`0x01`-only daemon — the daemon refuses the declared suite by name
(`auth: protocol violation: suite 0x02 not admitted by this server's allowlist
policy`), the refusal is understood, and the client treats it as terminal with
zero reconnect charge, so a reconnect loop ends immediately. Recovery is an
operator action: roll each client's suite back to `ml-kem` too. Hybrid claims
are restricted to observed `0x02` sessions, so after the rollback the status
document reports no `x25519_ephemeral` value on any row.

## Protocol v3 (historical on the authenticated plane): auth intake and handshake (wire version byte 0x03)

The cycle that moved the auth intake and the tunnel key-confirmation handshake
to protocol version 3. This was a wire change on both sides. The one-shot stdio
`serve`/`dial` pair permanently keeps this v3 shape (no identity exchange runs
there), so the section below is history for authenticated daemons and still
describes the live stdio wire:

- The auth hello's first byte is `0x03`, and the auth step-2 reply gained a
  32-byte server identity element right after the challenge. The client now
  signs a transcript hash that **includes that element**, so its proof of
  possession is valid only in a session with that exact server identity —
  this closes the v2 unknown-key-share exposure (a relay could previously
  complete a session between a client and a server that never chose each
  other; `TestAuthRelayIdentityBinding` shows the v2 exposure and the v3
  refusal). The server's proof signs over the same bound material.
- The tunnel handshake hello is prefixed `0x03` and the server reply carries
  a fresh 32-byte liveness nonce bound into its confirmation MAC. The client
  refuses an all-zero or self-echoed nonce, which is the replay control
  `SECURITY.md` previously listed as missing.
- **Cipher substitution refused at the v3 binding.** The binding refuses a
  silent name-only cipher substitution: a caller-supplied cipher advertising
  a registry-known name fails the handshake clearly instead of being silently
  rebuilt as the built-in, and the same rule holds on rekey. Genuine built-ins
  and unresolved-name skips are unchanged.

**Mixed versions did not interoperate by default**: a pre-v3 client hitting a
current-at-the-time daemon was refused on both stages, and the refusal lines
named the observed version and the exact remedy. There was no negotiation — the
first wire byte declared the version.

**Migration window (later retired)**: that cycle shipped `[Daemon] LegacyV2 =
true` in the daemon conf to admit pre-v3 clients while the fleet upgraded. It
was conf-only (no flag; the flag path stayed v3-only) so it was visible in the
conf document you audit. While it was on, the daemon logged one startup warning
and one `handshake=legacy-v2 client=...` line per legacy session. Every session
admitted through the window ran without the v3 protections (no transcript
binding, no liveness nonce), so the switch was a deliberate, countable
exposure, not a steady state. The window was removed when the post-quantum v4
handshake became the only one — see the retirement refusal above.

**Amendment (2026-12-06): data keys bound to the handshake nonces.** The v3
aesgcm data keys and otp pads began deriving from a nonce-salted extract of the
session seed (both handshake nonces, client nonce first): every session on one
static seed derives fresh keys and pads, and frames recorded from one session
are refused in a later session on that seed. The rule is kept by the v4 flow;
the v2 and `LegacyV2` shapes that stayed byte-identical through it are retired
with it. A v3 build from before the amendment does not interoperate
with one after it — restart both ends together, as at any version boundary.

## Exit-code contract

Two changes in this cycle reshape how a session end reaches the exit code —
both breaking for anything that read "exit 0" as "everything was fine":

- **Teardown and down-hook failures promote the exit.** A clean session end
  whose teardown could not finish — a failing `--down-cmd`/`DownCmd` hook, a
  teardown command that could not complete — exits non-zero carrying that
  cause, on every plane, including the `up` server conf and the `serve`
  daemon. The teardown still completes; only the exit changes. `down` alone
  keeps its `ExecStopPost` contract: a teardown whose every failure is a
  gone-device or gone-route class is complete and exits 0, and any other
  failure (no permission, no `ip` on PATH, a rejected or timed-out command)
  adds `down: incomplete teardown` and exits non-zero. Scripts wrapping
  `down` can now branch on the exit status.
- **Health-timeout eviction is no longer a clean end.** A client evicted for
  its idle or rekey health timeout observes a truncation instead of a clean
  EOF: it exits non-zero or reconnects per its `--reconnect` posture. Under
  systemd, the shipped `Restart=on-failure` unit now restarts a client evicted
  for a health timeout — previously that end exited 0 and the unit left the
  client stopped with its tunnel lost. Revocation and shutdown keep their
  intentional EOF and exit 0.

## Sequence-bound v2 frames (aesgcm)

A v2 authenticated session now derives implicit per-direction sequence numbers
and binds each into the GCM AAD (`hdr || seqBE64`, never sent on the wire) on
top of the per-direction data keys (`tunnel:aesgcm:c2s` / `tunnel:aesgcm:s2c`,
see "Wire change" in `CHANGELOG.md`). Old↔new sessions do not interoperate: a peer
built against the pre-binding frame cannot pass the AEAD open and the session is
killed. Frame bytes are unchanged, so a frozen wire freeze still holds — but
session continuity across an upgrade does not. During upgrade, restart the
server and every client together; a mixed fleet will be refused, not patched up.

## Status document v2

The status document moved to `version: 2`: the version-1 fields are
byte-identical and in the same order, and three refusal counters are appended
after `sessions` — `refusals` (every connection the daemon turned away:
pre-auth budget and hello-deadline refusals), `refusals_dropped` (refusal lines
that did not reach the refuse queue), and `accept_retries` (temporary accept
retries across the serve loops). `--json` consumers that tolerate added fields
keep working; table mode refuses a document whose `version` is not `2`. If you
pinned the v1 summary-line shape, re-pin against a current build.

**History:** before this move the socket stayed at `version: 1`, and table mode
refused a document whose `version` was not `1`. If your monitoring parses table
output, treat a version refusal as the alert, not a rendering glitch — the
error names the refused version and the expected one. `--json` has passed bytes
through verbatim across the move, so those consumers keep working.

## Conf renames and refusals

- **Negative durations are refused at load**: `time.ParseDuration` accepted
  values like `-5m`, which silently disabled the write deadline or put the
  drain deadline in the past. The conf path now refuses them with
  `must be non-negative, got <d>` at the offending line — every duration key
  (`WriteTimeout`, `ShutdownTimeout`, lifecycle durations) is at flag-path
  parity with `burrow`'s own validation.
- **Strict key-ring grammar**: the client key ring is parsed strictly — an
  unknown field, a duplicate key, or a key differing from a known one only in
  case is refused outright, duplicates are refused, and `tun_ip` / `tun6_ip`
  must be canonical IPv4/IPv6 (true IPv6, not IPv4-mapped, unspecified,
  loopback, link-local, or multicast). An entry that "works" against the old
  lenient parser now refuses the run — fix the file rather than bypass it.
- Unknown-key hints: a misspelled or retired key in a conf now names the
  closest candidate (`did you mean "listen"?`), but the refusal is unchanged.

## Pinned identities, everywhere

- **Every authenticated `dial` requires a pinned server identity**, not only a
  `--tun` dial: pass `--server-key PATH`, or `--insecure-unpinned` to accept an
  unauthenticated identity on the path. A conf path always pins (`[Daemon].ServerKey`
  is required). Pre-upgrade scripts that dialed unpinned now fail closed.
- **Reconnect keeps the first pin**: within one client process, the first
  session's server fingerprint is the pin for every later attempt. A reconnect
  that presents a different fingerprint ends the client — do not paper over it
  by restarting into the same broken state. Verify the fingerprint out of band
  before trusting a key swap.

## `--handshake` v1 removal

The `--handshake` flag and the unauthenticated daemon mode it selected are gone.
Every daemon path is authenticated v2-only; the frame-layer handshake used by
v2 sessions is untouched. An old conf key in the server conf's `[Daemon]` block
(e.g. `Handshake`) is rejected at load with the removal explained. Operators
who scripted around `--handshake v1` must restart the daemon with the current
v2 configuration — do not attempt to run a mixed-version fleet.

## Reconnect flag and conf key introduction

`--reconnect N` (an integer `0..1000`, default `0` = off) and
`[Tunnel] Reconnect = <n>` in the client conf are new and additive — nothing
breaks, but anything that relies on a fixed `dial` lifecycle should know the
new default behavior:

- The default is off: the client keeps its previous terminal-session behavior.
- `0..1000` is the only accepted range; a larger value is refused pre-dial.
- `--reconnect` on a server-side or unauthenticated path is refused; the conf
  key is a client key only, so a `[Daemon]` conf that sets it is rejected.
- Flag and conf key must be equal when both are present, or the run fails
  before dialing.
- Exhaustion exits 1 carrying the last session's failure (`reconnect exhausted
  attempts=<n> last=<state>`), the same shape as a terminal failure without the
  flag; a signal during a backoff wait interrupts the wait and exits 0.

## Single stdio session by default (`--stdio-multi`)

On the stdio plane a daemon previously accepted any number of concurrent stdio
sessions, each reading the shared stdin and writing the shared stdout — which
cross-injected every byte into every other session's stream. Since ruling D3 the
default is **one** concurrent stdio session: a second one is refused with
`state=rejected reason=stdio-single-session` before any keygen or handshake, and
the refusal is counted in the status `refusals` counter. A refused session still
closes the socket cleanly, and the first session's flow is unaffected.

- `--stdio-multi` (flag path only) restores the pre-D3 multi-session behavior.
  It is refused without `--daemon`, and the conf path (`up`) has no `[Daemon]`
  key for it — it keeps the single-session default.
- Packet-plane sessions are unaffected: `--stdio-multi` only governs the stdio
  admission gate.
- A deployment relying on concurrent stdio sessions must pass `--stdio-multi`
  on the flag path (or accept the single-session default on the conf path).

## Client-to-client bridge flag (`--client-to-client` / `[Daemon] client_to_client`)

`--client-to-client` (flag path) and `[Daemon] client_to_client` (conf path) are
new and additive — nothing breaks. Default is off (ruling D1): a client-to-client
packet is written to the server TUN like any other routed packet, so host
netfilter/routing decides — the peer is never reached without the operator
opting in. When the switch is on, the packet is forwarded straight into the
destination client's bounded queue, the same path a TUN-routed packet takes.

- The switch is refused without `--daemon` on the flag path — the bridge only
  reaches a second peer, which only a daemon serves — and the conf key is a
  `[Daemon]`-only key, refused on a client conf.
- Flag and conf key must be equal when both are present, or the run fails
  before anything starts; an unset flag leaves the conf's own value.
- An out-of-set value (`client_to_client = maybe`) refuses at conf load; an
  explicit `true`/`false` loads.
- The off path carries the same accounting as any other routed packet: a
  failed TUN write increments the sending session's `dropped`; a successful
  write is not counted at all and ends no session.
