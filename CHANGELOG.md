# Changelog

What changed, written for the person operating burrow. This file walks
newest-first: the recent phases at the top, down through Phase AD and Phase AA
to the Phase Z era under the generic Wire change / Added / Changed / Fixed
headings. Everything before Phase Z is in the git log and the per-phase specs
in the source vault (`04-projects/burrow-specs/`).

## Unreleased

burrow is pre-1.0 (see `SECURITY.md`). The authenticated wire changed again in
this cycle (post-quantum v4, below), so a build from before it does not
interoperate with a build after it; the `[Daemon] LegacyV2` migration window is
retired and leaving that key in a conf refuses at load. The upgrade and
rollback sequence is in `UPGRADING.md`.

### Post-quantum activation (v4)

The authenticated protocol moved to version 4 on both stages: an auth hello
first byte of `0x04` plus a suite-flags byte admitting suite `0x01` only
(ML-KEM-1024 key establishment with ML-DSA-87 + Ed25519 hybrid identities), and
a tunnel hello prefixed `0x04`. Operator-visible changes:

- **Hybrid identities.** Client and server identities are now 2,624-byte
  bundles (ML-DSA-87 public key + Ed25519 public key) derived from one 32-byte
  master seed; proof possession is a 4,691-byte hybrid signature pair over the
  session transcript. `identity-keygen` mints a client master seed and writes
  the bundle as hex for the ring; `server-keygen` mints the server seed and
  writes the bundle's 32-byte Ed25519 element to `.pub`; `export` derives a
  client's bundle from an existing master seed. The daemon startup and pin
  fingerprints are SHA-384 of the whole bundle.
- **Client key ring schema v2.** `clients.json` entries carry
  `"alg":"ml-dsa-87+ed25519"` and the full bundle as hex `public_key`; a v1
  document refuses at load by name, and `preflight` validates the ring before
  the daemon starts.
- **Server pins, mutually exclusive.** `[Server] ServerKey` (the raw 32-byte
  element), `[Server] Pin` (a v2 pin file of `<fingerprint> <bundle-hex>[
  not_after=<RFC3339>]` lines), or `[Server] TrustedFingerprints` (fingerprints
  inline); setting two refuses at load, and any pin combined with
  `[Server] InsecureUnpinned = true` refuses.
- **The `LegacyV2` migration window is retired.** The key refuses at load with
  a note naming the removal and the fix (delete the key). There is no switch
  that admits a pre-v4 client; the wire refusals name the version
  (`burrow: need protocol v4`, `burrow: need tunnel protocol v4`).
- **Session seed and key domains.** The session seed derives under
  `burrow:session:v4` (HKDF-SHA-384, domain-separated per version); the tunnel
  confirmation key keeps the `burrow:handshake:v3` domain label shared by the
  v3 and v4 flows.
- **Status gained additive per-session fields.** `suite`, `sig_alg`,
  `kem_fingerprint`, `server_identity_fingerprint`,
  `client_identity_fingerprint`, `pinned`, and `handshake_bytes`; the summary
  line reports `handshake=v4`. The document `version` stays `2`; the
  `pinned=` field is disclosure (the handshake's presentation answer), not
  enforcement.
- **The one-shot stdio `serve`/`dial` pair is unchanged.** It permanently
  keeps its v3 seed-protocol shape and runs no identity exchange.

### Phase AF

- **Health-timeout eviction is no longer a clean instruction.** A session the
  daemon evicts for its idle or rekey health timeout is retired raw: no
  authenticated EOF frame is written, so the client observes a truncation and
  either reconnects per its reconnect posture or exits non-zero — instead of
  the clean EOF and exit 0 that used to drop its kill-switch routes with the
  tunnel still lost. Revocation and shutdown keep their intentional EOF, and
  the evicted close line stays byte-identical. No wire byte-format change in
  this phase.
- **Netconf lines always carry their duration.** The `duration=` field is
  appended whenever a netconf line carries a `reason=`, including the
  zero-elapsed case (`duration=0s`).
- **Endpoint pins torn down by resolved address, blackholes first.** `down`
  deletes the blackhole halves before resolving the endpoint, then applies the
  same containment predicate `up` used, computed from the resolved address —
  a hostname endpoint behind a split default converges after a hard kill, and
  a DNS rotation after the kill cannot strand pins. Re-pin keeps a correct
  non-default egress (derived excluding Burrow-owned routes, so the operator's
  own route survives), and reconnect re-resolves the endpoint when resolution
  is possible, falling back to the last-good address when it is not.
- **v3 cipher substitution refused, rekey control writes bounded, post-EOF
  framing violations fatal, buffered tail delivered.** The v3 binding refuses
  a silent name-only cipher substitution — a caller-supplied cipher without a
  rebuild path fails the binding clearly, same rule on rekey. The initiator's
  rekey INIT and CONFIRM writes arm the earlier of the context deadline and
  the configured write bound, so a configured `--write-timeout` actually
  bounds them. A framing violation on the post-EOF control pump kills the
  session with the fatal recorded instead of exiting silently behind the
  sticky EOF. `Read` delivers the still-buffered authenticated tail before
  returning the sticky error instead of stranding it.
- **Docs and tests only.** AF6 aligned `USAGE.md` with the landed behavior;
  AF7 observation-gated two load-window test witnesses. No production code
  changed.

### Post-AE hardening

The batch that landed between the AE landing and Phase AF (2026-12-05/06),
recorded here because each is operator-visible:

- **Teardown and down-hook failures exit non-zero.** A teardown command that
  fails for a real reason — no permission, no `ip` on PATH, a rejected or
  timed-out command — is named on stderr, adds `down: incomplete teardown`,
  and exits non-zero; a teardown whose every failure is a gone-device or
  gone-route class is still complete and exits 0 (the `ExecStopPost`
  contract). A failing `--down-cmd` hook on an otherwise-clean session end is
  a terminal local fault that exits 1 instead of a clean end, and the daemon's
  orderly shutdown with a failing down hook exits non-zero. The teardown still
  completes in every case.
- **v3 data keys and pads bound to the handshake nonces.** The v3 aesgcm data
  keys and otp pads derive from a nonce-salted extract of the session seed
  (both handshake nonces, client nonce first), so two sessions on one static
  seed no longer share keys or pads, and frames recorded from one session are
  refused in a later session on that seed. v2 and `LegacyV2` stay
  byte-identical. A v3 build from before this change does not interoperate
  with one after it.
- **Core dumps refused at startup; session secrets erased at last use.** On
  Linux the daemon, both dial paths, and the up client make the process
  non-dumpable and lower the core-file soft limit to zero at startup —
  best-effort, each refusal logged but never fatal, with one outcome line per
  started process naming both controls and their results. Every secret the
  handshake and record layer derive is consumed by its last use and erased in
  place.
- **Shutdown serve errors logged; audit-skipped anchors refused.** A serve
  error concurrent with shutdown, or a serve loop that never returned within
  the shutdown wait, is now logged on the daemon log — visibility only, the
  exit verdict is unchanged. An anchor the governance audit skipped is
  refused at startup with the not-exist error instead of being re-loaded by
  name: a file planted between the audit and the load no longer gets trusted.
- **Gap pins narrowed to the socket-carried address; unused legs pruned.**
  Once a session authenticates, the retained gap exception keeps only the
  endpoint address that session's socket actually carried and prunes the
  endpoint's other resolved legs no session used — a dual-stack endpoint holds
  both families only when its sessions actually used both. Pruning is
  best-effort: a failed delete is named and never ends a healthy session.
- **Server-plane teardown failures promoted like the client twin.** A
  successful server-plane `up` run whose teardown could not finish — a
  link-down failure (other than the benign gone-interface class), a
  packet-server close error, a TUN close error — now reaches the exit status
  instead of exiting 0 silently.
- **Timeout and signal kills named on netconf and hook lines.** A netconf
  command killed by its deadline logs `reason=timeout` with a bounded
  `duration=`, and a signaled death logs `reason=signaled` — the two classes
  that used to conflate as bare `exit=-1`. A hook whose own deadline fired
  appends `reason=timeout`. Every other line stays byte-identical.

### Phase AE

- **Protocol v3 on both stages.** The auth intake and the tunnel
  key-confirmation handshake now run at wire version 3 (first byte `0x03`).
  The data-plane framing is untouched; this is intake and key-confirmation
  only. See "Protocol v3" in `UPGRADING.md` for the operator path.
- **Unknown-key-share closed at auth (v3 auth).** Auth step 2 now presents
  the server's long-lived identity element before the client signs, and the
  client's signature is over a SHA-384 transcript hash that includes it; the
  proof must carry that exact key. A relay can no longer talk a client into
  a session with a server neither side chose (`TestAuthRelayIdentityBinding`
  demonstrates the v2 exposure and the v3 refusal). The client validates the
  presented element and refuses a pin mismatch before it signs anything.
- **Server liveness nonce (v3 handshake).** The handshake server reply
  carries a fresh 32-byte nonce bound into its confirmation MAC, and the
  client refuses an all-zero or self-echoed nonce — the replay control
  `SECURITY.md` previously named as missing is now present and pinned.
- **`LegacyV2` migration switch (conf-only, daemon).** `[Daemon] LegacyV2 =
  true` admits pre-v3 clients: the auth intake accepts the `0x02` hello and
  the matching session confirms under the unchanged pre-v3 handshake.
  Default false, fail-closed — a v2 hello is refused with a line naming the
  version and the key. While on: one startup warning, one
  `handshake=legacy-v2` line per legacy session, and the sessions run
  without the v3 protections. No flag equivalent (the flag path is
  v3-only); no negotiation; a v3 client never downgrades.
- **Amendment (2026-12-06): v3 data keys bound to the handshake nonces.**
  The v3 aesgcm data keys and otp pads now derive from a nonce-salted extract
  of the session seed, so every session on one static seed derives fresh keys
  and pads — recorded frames no longer splice across sessions on one seed.
  v2 and `LegacyV2` stay byte-identical. A v3 build from before the amendment
  does not interoperate with one after it (entry in the post-AE hardening
  batch above).

### Phase AD

- **Single stdio session by default.** A daemon serving stdio now holds one
  concurrent stdio session by default (ruling D3): a second one is refused with
  `state=rejected reason=stdio-single-session` before any keygen, and the refusal
  is counted in the status `refusals` counter. `--stdio-multi` opts into the
  pre-D3 multi-session behavior — the same flag/conf reconciliation convention as
  `--client-to-client`: flag-only, refused without `--daemon`, and the conf path
  has no key for it (it keeps the single-session default). Refusal surfacing:
  counted via the same bounded refuse queue the pre-auth refusals use.
- **Client-to-client bridge flag, default off.** `--client-to-client` (flag
  path) and `[Daemon] client_to_client` (conf path) gate the client-to-client
  bridge, per ruling D1: off (the default), a peer-addressed packet is written
  to the server TUN like any other routed packet, so host netfilter/routing
  decides — no queue push, no wire change. The flag is refused without
  `--daemon`; the conf key is a `[Daemon]`-only key, refused on a client conf,
  and flag/conf must be equal when both are present.
- **Status document moved to version 2.** The status socket writes
  `version: 2`: the version-1 fields are byte-identical and in the same
  order, and three counters are appended after `sessions` — `refusals` (every
  connection the daemon turned away), `refusals_dropped` (refusal lines that
  did not reach the refuse queue), and `accept_retries` (temporary accept
  retries across the serve loops). Table mode refuses a document whose
  `version` is not `2`; `--json` still passes bytes through verbatim.

### Phase AA

- **Compliance claim qualified.** The `CNSA 2.0` marker in the evidence record
  now names the half it actually covers: key-establishment/symmetric only
  (HMAC-SHA256 KDF/MAC, Ed25519), explicitly partial.
- **Systemd unit hardened.** `contrib/burrow@.service` now carries `Type=exec`,
  `NoNewPrivileges=yes`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW`,
  `DeviceAllow=/dev/net/tun rw`, `ProtectSystem=strict` with
  `RuntimeDirectory=burrow` (`RuntimeDirectoryMode=0700`), and
  `Restart=on-failure` (was `always`); `ExecStart`/`ExecStopPost` use the
  `%i.conf` template instance. No `ReadWritePaths` line is shipped — the runtime
  directory covers the one writable path the unit needs.
- **Inert flags refused.** `up`, `down`, `status`, `identity-keygen`,
  `server-keygen`, and `keygen` reject root persistent tunnel flags they silently
  ignored (`--evidence-file`, `--policy`, `--seed-file`, …); the error names
  each flag and points to the conf equivalent where one exists.
- **Build stamp on the up-path serving lines.** `daemon serving on|pool …`
  lines now carry ` version=… commit=…` appended at line end, same as the
  flag-path serving lines.
- **`--version` prints to stdout.** It no longer writes to stderr; a redirect
  captures the line.
- **Out-of-set policy rejected.** A policy value outside `plain|otp|aesgcm` is
  refused both at conf load (`[Server].Policy`/`[Daemon].Policy`, with line
  number) and in `runTunnel` before any network I/O.
- **Status table mode refuses version != 1 documents** with the documented
  unreadable-document wording; `--json` still passes bytes through verbatim.
- **Private seeds refuse instead of warning.** `IdentityFile` and
  `ServerKeyFile` (and the other private seeds the daemon loads) that are
  group/other-readable or writable outside root now refuse the run — a late
  loose seed is a terminal error, not a warning that startup continues past.
- **The status socket leaves a lock file.** The daemon next to the configured
  status socket creates and holds `<socket>.lock` (root-owned, mode 0600) for
  the whole lifetime of the socket — it is the lock file the flock rides on,
  not a socket, and it is never removed.
- **A conf that cannot be inspected is refused.** A conf that fails stat — a
  symlink loop, a missing file — refuses the run with the underlying errno
  named, rather than being assumed safe.
- **Assignment-changed eviction reason.** A session whose server-assigned
  address changes (after a key-ring edit) closes with
  `reason=assignment changed` in its close line, distinct from the
  rotated-key or removed-client evictions.

### Wire change

- **Per-direction aesgcm data keys.** An authenticated `aesgcm` session now
  derives two data keys — `tunnel:aesgcm:c2s` and `tunnel:aesgcm:s2c` — instead
  of one key for both directions, and each direction's frames are authenticated
  under its own key. The reason is a reflection attack that the shared key
  allowed: an on-path peer that echoes your own frame back at you produced a
  frame that authenticated correctly under the shared key, so a reflected EOF
  frame ended the session as a *clean, exit-0* close and a reflected ping
  refreshed the liveness clock with traffic the peer never sent. Reflected
  frames now fail authentication, which is the outcome the strict-EOF and
  honest-exit rules already assumed. This is a sanctioned pre-1.0 wire break.

### Added

- **Build identity.** `burrow --version` prints the version and commit stamped
  at link time (`make build` / `make dist`, or your own
  `-ldflags "-X main.version=… -X main.commit=…"`). A build that was not
  stamped says `version dev` and names no commit.
- **The same stamp on the daemon's startup lines.** `daemon serving on …` and
  `daemon serving pool …` carry ` version=… commit=…` appended at line end;
  every byte before it is the line the docs already describe, so anything
  matching the documented prefix keeps matching.
- **`contrib/burrow@.service`**, the systemd unit from the
  [Running under systemd](USAGE.md#running-under-systemd) recipe, shipped in
  the repo and pinned to that recipe by a test.
- **A "did you mean" hint on conf parse errors.** An unknown key that is close
  to a real one, or that was retired, names the candidate
  (`did you mean "listen"?`). Strictness is unchanged: an unknown key is still
  fatal, the hint only points at the fix.
- `CHANGELOG.md` and `SECURITY.md`.

### Changed

- **One-shot `serve`/`dial` default policy is `aesgcm`** (was `otp`). The one-shot
  stdio path with a static seed now defaults to the authenticated cipher;
  `otp` and `plain` stay available explicitly. An explicit `--policy otp` on
  that path prints a warning, because a static seed with `otp` means the same
  keystream pad on every run against that seed: the seed file is single-use per
  pad, so a pad reused across sessions is the failure the one-time pad cannot
  survive. Derive a fresh seed per session with `burrow seed-source`.
- **Every authenticated `dial` requires a pinned server identity**, not only a
  `--tun` dial: pass `--server-key PATH`, or `--insecure-unpinned` to accept an
  unauthenticated server identity on the path. The conf path always pinned
  (`[Server].ServerKey` is required) and is unchanged.
- **A reconnect onto a different server identity is terminal.** Within one
  process, the first session's server identity fingerprint is the pin for the
  rest of the process's life: an attempt that presents a different fingerprint
  ends the client with a named error instead of reconnecting onto a different
  server.
- **Trust-anchor governance.** Running as root, `up`, `serve --daemon`, `dial`,
  and the `SIGHUP` key-ring reload audit the files they authenticate against —
  the client key ring, the server identity key, and a pinned server key — and
  refuse to trust any of them that is writable outside root. A mode looser than
  `0600` on an anchor that is only group/other-*readable* warns instead. A
  reload whose ring fails the audit keeps the running ring in service.
- **`up` keeps its routing promises across a reconnect.** Protected prefixes
  stay blackholed for the whole gap between sessions instead of only inside a
  session; the default-route halves `up` installs are verified to win route
  selection after apply; the endpoint guard builds its pin in the address family
  of the endpoint it protects; and teardown destroys only the interface this
  process opened, never a same-named interface someone else created.
- **End-of-session truth.** A session that ends is classified by what actually
  happened on this side and on the wire: this side's packet device dying under
  a live session is `state=device-failure` (not the peer's truncation), an
  established session that broke here is `local-failure`, and a kernel that
  gave up on the socket (timed out, no route, network unreachable, broken pipe)
  is named as the cause of a truncated end. Status and exit codes follow the
  table below.

### Fixed

- A reconnecting client no longer leaks one cancellation watcher goroutine per
  attempt: the watcher that force-closes the transport on shutdown now retires
  when its own session ends.
- The daemon no longer panics when a stdio client is removed while a delivery
  to it is in flight (a stale index in the multi-subscriber fan-out), which
  previously took every session on the daemon down with it.
- Every wait on the shared send path is bounded by the session context or
  `--write-timeout`, so `--dead-timeout`, rekey, and liveness fire on schedule
  against a stalled peer instead of parking behind an unbounded write.
- Eviction and forwarding race windows: a session that registers during a
  key-ring reload is judged against the ring the daemon now serves; a packet
  never commits after its address has been reassigned; a client cannot be
  activated twice.
- Admission capacity is reserved before the assignment record is written, so an
  over-capacity client leaves no assignment side effect behind.
- Secret files are written with the mode applied before the content is visible
  (`fchmod` before close), a publish refuses to follow a hard link, and
  `--seed` on the command line warns that other local users can read it.
- Reads after an EOF frame return `io.EOF` immediately and consistently, the
  way the README already described them.

## Session end vocabulary

The `state=` and `reason=` values a current build emits. The full triggers and
exit classes are in
[Bounded reconnect](USAGE.md#bounded-reconnect) and
[Key rotation and liveness](USAGE.md#key-rotation-and-liveness).

Client-side end states (`state=`): `rekey-failed`, `liveness-timeout`,
`truncated`, `device-failure`, `local-failure`, `rejected`, `evicted`,
`draining`, `stopped`.

The reconnect engine's `reason=` values on
`reconnect attempt=<k>/<n> in=<delay>s reason=<state>` are exactly the
reconnectable subset:

| `reason=` | what it names |
|---|---|
| `rekey-failed` | the session's rekey failed; recovery is a fresh session |
| `liveness-timeout` | no frame arrived inside `--dead-timeout` |
| `truncated` | the peer died without an authenticated EOF frame |
| `connect-failed` | dial, handshake, or record never came through |
| `device-failure` | this side's packet device went away under a live session |
| `local-failure` | an established session broke on this side, not truncated by the peer |
| `rejected` | the server refused the auth exchange (unknown id, bad signature, admission) |
| `evicted` | the daemon closed the session (key removed or rotated on reload) |

An end the table does not name is terminal: the process exits non-zero with the
cause, and a clean end or an operator signal exits 0 — unless a teardown
command or a down-hook failure promotes it to non-zero carrying that cause.
