# Upgrading a deployed burrow

Operator-visible breaking changes across the recent era, written for someone
who runs a tunnel today and is planning the upgrade. The burrow security posture
is pre-1.0: a build from before an incompatible cycle does not interoperate
with a build after it — restart the whole path, not one end.

## Protocol v3: auth intake and handshake (wire version byte 0x03)

The auth intake and the tunnel key-confirmation handshake both moved to
protocol version 3. This is a wire change on both sides:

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

**Mixed versions do not interoperate by default**: a pre-v3 client hitting a
current daemon is refused on both stages, and the refusal lines name the
observed version and the exact remedy. There is no negotiation — the first
wire byte declares the version.

**Migration window**: set `[Daemon] LegacyV2 = true` in the daemon conf to
admit pre-v3 clients while the fleet upgrades. It is conf-only (no flag; the
flag path stays v3-only) so it is visible in the conf document you audit.
While it is on, the daemon logs one startup warning and one
`handshake=legacy-v2 client=...` line per legacy session — set the key back
to `false` when that line stops appearing. Every session admitted through
the window runs without the v3 protections (no transcript binding, no
liveness nonce), so the switch is a deliberate, countable exposure, not a
steady state. Clients need no per-session action: a v3 client always speaks
v3, even to a legacy-window server.

**Amendment (2026-12-06): data keys bound to the handshake nonces.** The v3
aesgcm data keys and otp pads now derive from a nonce-salted extract of the
session seed (both handshake nonces, client nonce first): every session on one
static seed derives fresh keys and pads, and frames recorded from one session
are refused in a later session on that seed. v2 and `LegacyV2` stay
byte-identical. A v3 build from before the amendment does not interoperate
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
