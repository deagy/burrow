# burrow — Project Overview

Module `github.com/deagy/burrow` · Go 1.27 · library packages under `pkg/` stdlib-only
except seedlayer's in-module `internal/secretfile` publish-helper import; `cmd/burrow` uses
Cobra (a CLI-only dependency exception) · no external dependencies in the library packages.

`burrow` is two things:

1. A **deterministic seed→bytes library** (`expand`, plus the `otp` XOR transform
   built on it).
2. A **framed, pluggably-encrypted point-to-point stream tunnel** (`tunnel`, with a
   `cmd/burrow` stdio forwarder).
3. A **packet data plane** (the `tun` and `packet` packages) that carries IPv4 and IPv6 packets from a
   Linux TUN interface through the authenticated v4 tunnel.

For how to run the CLI end to end, see [`USAGE.md`](./USAGE.md).

The `expand` keystream is a pure function of its inputs: the same seed (and
length/info) always produces the same bytes, on any machine or Go version. The
tunnel is stateful per connection: the `otp` policy advances a continuous pad, and
`aesgcm` uses random per-frame nonces.

## Packages

The module splits into three layers. The library packages (`pkg/*`) take no
external dependencies and carry the wire format, the session machinery, and the
deterministic key material; their only in-module import is seedlayer's
`internal/secretfile` publish helper. The
internal support packages (`internal/*`) hold the CLI's session lifecycle, network
configuration, governance audits, the platform seams the audits share, the atomic
publish helper, and the status-socket plumbing. The CLI (`cmd/burrow`)
is a Cobra tree that composes the two. See each subsection below for the package's
files; the `internal/*` subsections list the moved-file inventory from the slim-down
stages.

### `expand` — the seed→bytes core

`pkg/expand/expand.go` derives pseudo-random bytes from a seed. The output is a pure function of
`(seed[, info], length)`; `Expand`/`ExpandWithInfo`/`ExpandString` all share one
implementation.

| Function | Returns | Notes |
|---|---|---|
| `Expand(seed []byte, length int) ([]byte, error)` | `length` bytes | pure in `(seed, length)` |
| `ExpandWithInfo(seed, info []byte, length int) ([]byte, error)` | `length` bytes | `info` is domain separation — same seed, different `info` ⇒ different bytes |
| `ExpandString(seed []byte, length int) (string, error)` | `string` | wrapper over `Expand` |
| `ExpandInto(w io.Writer, seed []byte, length int) error` | writes to `w` | streaming counterpart to `Expand`; emits in `BlockSize` chunks so deriving ~1 GiB never needs one 1 GiB allocation (memory stays O(BlockSize)) |

- **Construction:** `block(i) = HMAC-SHA256(key = seed, msg = prev || info || BE(i))`,
  where `prev` is the previous block (empty for the first) and `BE(i)` is the big-endian
  counter. Blocks are concatenated and truncated to `length`.
- `BlockSize = sha256.Size` (32). `ExpandInto` writes the *identical* bytes `Expand`
  would return — only the allocation pattern differs.
- **Errors:** `length < 0` and empty `seed` are errors on all four. `Expand`/`ExpandString`
  return an error; `ExpandInto` returns it from the first failed write.
- **Auth:** the bytes are a keystream, not authenticated — wrap the writer or append a
  checksum if you need integrity.
- **`Keystream`:** `Keystream`/`NewKeystream(seed)`/`NewKeystreamWithInfo(seed, info)`/
  `Next(n)` expose the same block construction as a continuous stateful stream, so
  successive calls form one pad instead of restarting at offset 0.

### `otp` — XOR one-time-pad transform

`pkg/otp/otp.go`. The package offers both stateless one-shot transforms and a continuous
stream:

- `Transform(seed, data []byte) []byte` — XORs `data` with `Expand(seed, len(data))`;
  panics if `seed` is empty.
- `SafeTransform(seed, data []byte) ([]byte, error)` — the error-returning variant.
- `Encrypt(seed, plaintext []byte) []byte` and `Decrypt(seed, ciphertext []byte) []byte`
  are thin wrappers over `Transform`. OTP is self-inverse.
- `NewStream(seed)` / `Stream.Transform(data)` — a continuous keystream: each call
  advances the pad. The tunnel's `otp` policy uses one stream per direction so
  `Encrypt` and `Decrypt` do not reuse the same pad prefix.

### `tunnel` — framed, pluggably-encrypted stream connection

`pkg/tunnel/*.go`. A `Conn` is a framed `io.Reader`/`io.Writer` over any `io.ReadWriter`
(TCP, `net.Pipe`, a file, …) with a swappable `Cipher` policy. The Conn and its frame
I/O live in `pkg/tunnel/conn.go`; the handshake codec and its MAC helpers live in
`pkg/tunnel/handshake.go`, and the single-endpoint listen/dial factories in
`pkg/tunnel/endpoint.go` (behavior-neutral ownership splits, file moves only). See
[`pkg/tunnel/README.md`](./pkg/tunnel/README.md) for the focused package docs.

Raw-connection helpers — `ServeRawContext`, `ServeRawPoolContext`,
`DialRawContext`, `DialRawPoolContext` — hand a `net.Conn` to an auth exchange before a
`Conn` is built, plus `Conn.Overhead()` so the CLI can validate `--mtu` after the session
cipher exists. The raw helpers and `Conn.Overhead()` are in `pkg/tunnel/raw.go` and
`pkg/tunnel/conn.go`; the `auth` package is in `pkg/auth/auth.go`, `pkg/auth/auth_v4.go` and `pkg/auth/keyring.go`, and the
v4 CLI wiring (auth intake, key-confirmation handshake) is complete. Raw serve pools are
capped at 16 members and raw dial pools at 64.

### `daemon` — session registry for the multi-session daemon

`internal/daemon/*.go`. A stdlib-only package behind `burrow serve --daemon`. It tracks the
live sessions of a running daemon and enforces the client cap.

- `Session` — one accepted connection: `ID`, `RemoteAddr`, `Policy`, `ClientID`,
  `AuthMethod`, `StartedAt`, `State`. Every session the authenticated daemon admits carries
  `ClientID` and `AuthMethod = "mlkem-1024"`.
- `State` — `StateActive` or `StateDraining`.
- `Registry` — a concurrent-safe set of sessions: `Add`, `Remove` (idempotent),
  `Get`, `Count`.

`NewRegistry(maxClients)` bounds the registry: `Add` fails closed once the registry is
at the cap, so an over-cap daemon refuses the connection instead of growing without
bound. `SetDraining` moves every active session to `StateDraining` when shutdown
starts. The status-socket work reads the package without changing it: the status document is
built from `Count` (the live total, draining sessions included) plus one `Get` per
tracked session, which is what keeps a `draining` session visible in `burrow status`.
A later cleanup reduced the package's surface to exactly what the CLI and the status document
use: `NewRegistry`, `Add`, `Remove`, `Get`, `Count`, `SetDraining`, the two states, and
`ErrMaxClients` — the test-only `Active()` accessor and the unused `Session.LastActive`
field are gone, and `ClientID`/`AuthMethod` are always populated because the v1 daemon
mode that left them empty was removed in the same phase.

### `seedlayer` — optional QKD/PQC/hybrid seed sources

`pkg/seedlayer/*.go`. An optional layer above the tunnel that derives a 32-byte shared
seed from a QKD key (ETSI 014 via an injectable `KME` interface), an ML-KEM-1024
shared secret, or a hybrid of both, and records provenance without ever exposing
the seed. The same package carries the session-path QKD orchestration
(`sessionqkd.go`): fetch-after-verification for authenticated daemon sessions and
the daemon-scoped consumed-ID store that refuses a replayed key ID before the KME
is contacted — distinct from the one-shot `seed-source` derivation. The API, the one-key-per-session rule, and the
SHA-384 fingerprint key pin — a pin, not an authenticator: the out-of-band key and
ciphertext channel carries no integrity tag of its own, an accepted-low boundary
recorded in the 2026-11-18 full-codebase review and re-affirmed by the one-handshake round.

### `etsi` — ETSI GS QKD 014 key management entity client

`pkg/etsi/*.go`. A stdlib-only client for the standard's two key routes
(`enc_keys` and `dec_keys`) over mutual TLS. It requests exactly one 256-bit
key per call, requires a UUID key ID, and fails closed on any deviation. A
cleartext `http://` base URL is refused unless `Config.InsecureHTTP` is set, and a
redirect that would land on `http://` from an `https://` request is refused the same
way as a downgrade. It backs `seed-source --source qkd` and, on the session path,
the daemon's api fetch route that retrieves a client-minted key by ID.
`seedlayer` keeps its own interface and `etsi` satisfies it structurally, so
the two packages stay decoupled.

### `auth` — client and server identity and per-session seed

`pkg/auth/*.go`. A stdlib-only package (`crypto/ed25519`, `crypto/hkdf`, `crypto/mlkem`, `crypto/mldsa`) for
v4 session establishment: the auth hello's first byte is `0x04` and its second byte declares the
key-agreement suite — suite `0x01` (ML-KEM-1024 with the ML-DSA-87 + Ed25519 hybrid identity
pair) is always admitted, and the opt-in hybrid suite `0x02` (ML-KEM-1024 plus X25519) is
admitted only within the daemon's allowlist and minimum-security policy; anything else is
refused — the suite is declared, never negotiated. The client's signature pair covers the
SHA-384 digest of a transcript that includes the server's presented identity, and both sides confirm
and derive per protocol version. The client
proves its identity with a hybrid challenge-response signature pair — an ML-DSA-87 signature and an
Ed25519 signature, 4,691 bytes — over the transcript, derived from one 32-byte master seed
(`crypto/mldsa` seed splitting via HKDF-SHA-384); the server sends an ephemeral ML-KEM-1024 encapsulation key
and a 32-byte challenge, the client encapsulates and signs, and both derive a fresh 32-byte
seed with HKDF-SHA-384 (info `burrow:session:v4`; the derivation is domain-separated per version,
so one shared secret never yields the same seed under different version labels). The server discards its ephemeral keypair
per session, so two sessions never share a seed. Under suite `0x02` the handshake secret is
accompanied by an X25519 shared secret in the fixed order and assembly specified by
`PRDs/pq-wire-contract-2026-12-09.md` §5, and chained rekeys extend that assembly with the
previous session seed; the X25519 member hedges a classical break of ML-KEM — it is not a
second quantum backstop. The hello's suite-flag byte can additionally carry the QKD demand
(contract §3.6): a QKD-sourced session derives under `burrow:session:v4:qkd` with the
fetched key appended last (contract §5), and the daemon fetches the client-minted key only
after the client's flight-3 signature verifies; a demand against a server that does not
serve QKD is refused by name, never cleared and carried on.

- `Session` — `ClientID`, `Seed` (32 bytes), `Method` (`"mlkem-1024"`), and
  `ServerKeyFingerprint` (SHA-384 hex of the ephemeral server key). The packet-plane work adds `Mode` (`"stdio"` or `"packet"`).
  The server-identity work adds three separately named fingerprints: `ServerIdentityFingerprint` (SHA-384 hex of the presented server identity bundle), `ClientIdentityFingerprint` (SHA-384 hex of the client's identity bundle), and `ServerIdentityVerified` (`true` only when a configured pin matched and the
  signature pair verified; the server side always reports `false` with its own fingerprint).
- Packet-plane extensions: the auth hello carries a 1-byte mode (`0x00` stdio, `0x01` packet; the field is shared by both protocol versions) bound
  into the signature transcript; `ServerConfig.Plane` and `ClientConfig.Mode` select the
  plane, and a mismatch fails closed with `ErrProtocol`. Key ring entries gain an optional
  IPv4 `tun_ip` (`Entry.TunIP`); `LoadKeyRing` rejects non-IPv4, non-canonical, and
  duplicate values.
- Server-identity extensions: `ServerConfig.ServerPrivateKeySeed` (required
  32-byte identity master seed, split into the ML-DSA-87 and Ed25519 halves) makes `ServerEstablish` write a 4,691-byte proof — a hybrid signature pair (ML-DSA-87 + Ed25519) over the SHA-384 digest of the domain-tagged v4
  transcript (`"burrow:auth:v4:server"`) — only after the client's signature pair verifies; when the presentation travels it arrives as the server's full 2,624-byte identity bundle, and the client checks the bundle against its pin and verifies the pair against it, so
  the identity the client bound is exactly the identity the server proved.
  `ClientConfig` carries three mutually exclusive pin shapes — `ServerBundlePins` (full 2,624-byte bundles; exactly one pin asks the server to omit its presentation), `TrustedFingerprintPins` (SHA-384 hex fingerprints; presentation stays on), and `ServerPublicKey` (the raw 32-byte Ed25519 element; the legacy shape, still fully supported) — and a pinless client verifies self-consistency only. A pin mismatch makes `ClientEstablish` fail closed
  before returning a `Session`: `auth: server identity mismatch: ...`, `auth: server identity element mismatch: ...`, `... signature invalid (ML-DSA-87)` / `... (Ed25519)`,
  `... proof truncated ...`, `auth: server closed before identity proof` — no session. `IdentityFingerprint(bundle)` is the shared SHA-384-hex helper over a full bundle. The proof
  does not feed the seed derivation. See the "Server identity" section of `USAGE.md`.
- IPv6 extensions: key ring entries gain an optional `tun6_ip`
  (`Entry.Tun6IP`) with the same strictness as `tun_ip` for IPv6 — canonical, true
  IPv6 (not IPv4, IPv4-mapped, unspecified, loopback, link-local, or multicast) and
  unique across the ring (v4 and v6 assignments never collide).
- `ClientConfig` / `ServerConfig` — client ID, 32-byte identity master seed, one of three mutually
  exclusive server-identity pin shapes (full-bundle, fingerprint, or element) or no pin, and timeout; key ring, server identity master seed, and
  timeout. Suite selection lives here too: `ClientConfig.Suite` declares the suite (`0x01`
  by default, `0x02` hybrid), `ServerConfig.AllowedSuites` extends the admission allowlist
  beyond the always-admitted `0x01`, and `ServerConfig.MinimumSecurity` sets the floor
  (empty or `ml-kem` admits any allowed suite, `hybrid` admits only `0x02`).
- `KeyRing` — `NewKeyRing`, `LoadKeyRing` from
  the v2 schema `{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"<hex>"}]}`
  (each `public_key` a 2,624-byte identity bundle in hex; a pre-v4 v1 document is refused by name), `Lookup`, `IDs`.
- `ClientEstablish` / `ServerEstablish` — fixed-width reads and writes on the raw
  `io.ReadWriter`; fail closed on protocol, identity, KEM, or I/O errors with no usable seed.
- `Zeroize` — clears `Seed`; the caller zeroizes after copying the seed into the tunnel cipher.

No static ML-KEM key file, and no reload of its own — `auth` loads a ring with
`LoadKeyRing` and never re-reads it, and there is no revocation protocol. The
daemon's hot reload is a CLI-side concern: `cmd/burrow` re-runs
`LoadKeyRing` validation over the file's bytes on `SIGHUP` and swaps the generation
in a holder, so a ring edit takes effect for new sessions without a restart;
sessions of clients the new ring still lists keep the generation they authenticated
against, and the one-handshake round added the other half of revoke — a client the new ring no longer
lists has its live sessions force-closed (`state=evicted reason=key removed from
ring`). Server identity
authentication verifies the pinned server proof before any session state exists; unpinned clients get self-consistency plus the
fingerprint log line only. The package is in `pkg/auth/auth.go`, `pkg/auth/auth_v4.go` and `pkg/auth/keyring.go`, and
the v4 CLI wiring (auth intake, key-confirmation handshake) is complete.

### `tun` — Linux TUN device

`pkg/tun/*.go`. A stdlib-only package (`syscall`, `unsafe`) that opens a Linux TUN interface
through `/dev/net/tun` (`TUNSETIFF`, `IFF_TUN | IFF_NO_PI`). `Open(name)` returns a `Device`
with `Read` and `Write` (one packet per call), `Name`, and an idempotent `Close`. On other
operating systems `Open` returns an error wrapping `ErrUnsupported`. Opening the device needs
`CAP_NET_ADMIN`. The package does not set addresses or routes.

### `packet` — packet framing and forwarding engine

`pkg/packet/*.go`. A stdlib-only package that imports neither `tun` nor `tunnel`; both ends are
plain `io.ReadWriter` values.

- `Stream` — frames packets over the tunnel byte stream as a 2-byte big-endian length
  (`1..65535`) plus the raw IP packet (IPv4 or IPv6), one `Write` per packet; `SetMTU`
  caps packet size.
- `Server` — one server TUN shared by all sessions.
  `Register(clientID, ip, ip6, stream)` claims the client's IPv4 address and, when
  `ip6` is valid, its IPv6 address (`ErrDuplicate` if either is active) and starts the
  per-client pumps. The routing switch is the packet's version nibble: frames from the
  TUN go to the client owning the destination in that family's table (v4 table or v6
  table), client packets for another client's address (either family) go direct to that
  client, and any other client packet goes to the TUN as uplink. Each client has a
  bounded send queue (`QueueSize`, default 256); a full queue, a non-IP packet, an
  oversized packet, or an unroutable packet is a counted drop (`Stats`: `Sent`, `Recv`,
  `Dropped`).
- `ForwardClient` — the client side: TUN to stream and stream to TUN until either ends.
- `ParseIPv4Dest` — destination address of an IPv4 packet.
  `ParseIPv6Dest` — destination address of an IPv6 packet.

### `internal/conf` — governance audits and INI parsing

`internal/conf/*.go`. The wg-quick-style INI conf parser and its governance audits,
split out of the CLI during stage 2a. Files moved from `cmd/burrow`: `conf.go` (moved in
the earlier stages), `audit.go` (from `cmd/burrow/conf_audit.go`, plus `audit_test.go`,
`audit_unix_test.go`), and `conf.go` (`checkKeys`, `LoadClientConf`, `LoadServerConf`,
`ValidateLifecycle`, `ValidateDeviceMTU`). The open-flag and stat-metadata build-tag
pairs `audit.go` used to carry (`nofollow_other.go`, `nofollow_unix.go`,
`statowner_other.go`, `statowner_unix.go`) now live in `internal/plat` (below), shared
with the runner's governance opens. The CLI imports the package directly — there is no
shim file; `cmd/burrow` reads `conf.Tun`/`conf.Lifecycle` and the audit entry points
from it.

### `internal/iface` — the network-configuration route engine

`internal/iface/*.go`. The `up`/`down` route-configuration engine, split out of the CLI
during stage 3 and decomposed further since. Files moved from `cmd/burrow`: `engine.go`
(the engine core — the conf-mode up/down entry points and their teardown; `up.go` keeps
only the CLI surface), `netconf.go` (the network-configuration command runner with LIFO
rollback), `helpers.go` (the identity and close-logging helpers shared with the runner
imports). Decomposed out of `engine.go` in the December split: `netplan.go` (the netplan
machinery the engine applies around a session — egress-route parsing, the policy-table
endpoint pin, the command plan and its apply/undo walk, the device open, and the
post-apply default-route selection verification), `gapguard.go` (the default-route guard
that keeps the endpoint reachable and the tunnel's prefixes blackholed across the whole
reconnect gap — retained deny coverage, endpoint pins re-derived from kernel truth, and
the family-aware coverage), `session_establish.go` (the client-session establish sequence
the flag-path dial and the conf-path up client share — dial, auth exchange, the server-
identity line, the tunnel Conn, the dial line, the tunnel handshake, and the rekey
binder, in that order, with byte-identical operator-visible lines), and `upclient.go`
(the client side of the up flow: the `UpClient` entry point and the reconnecting session
loop). Tests: `engine_test.go`, `netconf_test.go`, `fallback_test.go` (the pushed-prefix
floor rule), `gapguard_test.go` (the LPM derivation, the policy-rule ambiguity warning,
and the pre-dial endpoint re-resolution), `upclient_test.go` (the endpoint-pin ownership
machinery), and `root_helpers_test.go` — the fail-closed root gate
(`rootAxisEnv = "BURROW_REQUIRE_ROOT"`) the two root-gated netns scenarios in
`engine_test.go` (gap-repin and root-undo) run through. The CLI imports the package
directly — there is no shim file.

### `internal/runner` — the daemon runtime and session machinery

`internal/runner/*.go`. The session/daemon lifecycle cluster, split out of the CLI during
stage 2b; `daemon_run.go` was later decomposed further (the lifecycle pieces and the
stream plumbing moved out into their own files). Files moved from `cmd/burrow`:
`daemon_run.go` (the daemon runtime — `ServeDaemonAuth`, `HandlerAuth`, `runSession`,
session admission, packet-plane session setup), `daemon_lifecycle.go` (the runner state
and its counters, the plane watcher that turns a TUN plane death into an orderly
non-zero stop, `startDaemonServices` — the single SIGHUP-watcher install site — and
`RunDaemonLifecycle`, the single serve-loop/drain implementation every daemon entry
point calls), `streams.go` (the locked stdio wrappers, the stdin hub that fans one input
stream out to per-session subscribers, and the hello-window connection wrapper that
bounds the version/hello exchange), `assignment.go`, `auth_admission.go`, `cancelconn.go`,
`evict.go`, `lifecycle.go` (the rekey/keepalive/idle CLI layer and its session
goroutines), `netinfo.go` (the network-info record codec), `reconnect.go` (the bounded
reconnect), `keyring_holder.go` (the SIGHUP-reloadable client key ring), `tun_hook.go`
(the TUN device seam and `--up-cmd`/`--down-cmd` hooks), `server_keygen.go`, `stamp.go`,
`client_to_client.go`, `status_server.go` (the status-socket document build and serve),
`qkd_server.go` (the daemon's QKD server posture — the options the composition layer
hands the auth exchange, the start-up validation, the seed-layer units, and the fetch
hook that runs after the client's flight-3 signature verifies), and the platform seams `hookproc_unix.go`/`hookproc_other.go` (hook process-group attr
and group kill), `status_flock_unix.go`/`status_flock_other.go` (the status-socket
exclusive flock), `status_umask_unix.go`/`status_umask_other.go` (socket-mode hide and
restore around the bind window). `compat.go` is the runner-side seam the split created:
it re-exports the conf constants the tun-hook validator and reconnect loop share
(`reconnectBudgetMax = conf.ReconnectBudgetMax`, `tunNameRE = conf.TunNameRE`) — not a
CLI shim; the CLI imports this package directly. Tests: `assignment_test.go`,
`auth_admission_test.go`, `daemon_test.go` (pins the plane-watcher wiring),
`daemon_unix_test.go` (the session-end classification contract table
`TestSessionEndClassificationMatrix` plus the unix daemon witnesses), `evict_test.go`,
`fuzz_netinfo_test.go`, `identity_helpers_test.go` (the package-local view of the shared
`internal/testutil` identity fixtures), `keyring_unix_test.go`, `lifecycle_test.go`,
`netinfo_test.go`, `netinfo_validation_test.go`, `reconnect_test.go`,
`runner_helpers_test.go`, `stamp_test.go`, `status_server_test.go`, `tun_hook_test.go`,
`tun_hook_unix_test.go`. The platform seams this package used to carry
(`nofollow_unix.go`/`nofollow_other.go`, `statowner_unix.go`/`statowner_other.go`) now
live in `internal/plat` (below).

### `internal/plat` — platform seams for file governance

`internal/plat/*.go`. One implementation per platform fact Burrow's file governance
asks about, replacing the near-clone build-tag pairs `internal/conf` and
`internal/runner` each carried: `nofollow_unix.go`/`nofollow_other.go` (`NoFollow`,
`Nonblock` — the open flags that refuse trailing symlinks and wedging FIFOs, zero off
unix where the caller's regular-file fstat is the remaining guard) and
`statowner_unix.go`/`statowner_other.go` (`FileOwnerUID`, `SameFileIdentity` — the
`st_dev`/`st_ino` ownership proof, failing closed on `ErrUnprovableIdentity` from
`plat.go` — `FileNlink`, `IsConnectionRefused`). Users: the conf trust-anchor audit,
the runner evidence-file and status-lock opens, and the ownership-aware status-socket
cleanup. The seam constants are pinned next to them (`nofollow_unix_test.go`,
`nofollow_other_test.go`); the behavioral refusal witnesses stay with their callers
(`TestEvidenceFileRefusesSymlink`, `TestEvidenceFileRefusesHardlink` in
`internal/runner`, `TestAnchorSymlinkRefused` in `internal/conf`).

The package also carries the startup core-dump suppression seam: `coredump.go` (the
`CoreDumpPosture` contract and the one outcome line —
`core-dump suppression: PR_SET_DUMPABLE=%s RLIMIT_CORE=%s` — every call site prints
byte-identically), `coredump_linux.go`/`coredump_other.go` (`SuppressCoreDump`:
`PR_SET_DUMPABLE=0` via prctl plus the `RLIMIT_CORE` soft limit lowered to zero; a
no-op off linux that renders as unsupported rather than implying a guard), and
`coredump_test.go` (the real posture read back through `PR_GET_DUMPABLE` and
`getrlimit`). Best-effort by contract: a kernel that refuses the posture leaves the
process running and says so on the line. User: `cmd/burrow`'s `installCoreDumpPosture`,
called once by every secret-holding command before it touches keys or sockets — the
daemon, both dial paths, and the up client.

### `internal/hybrid` — the shared hybrid-suite mechanisms

`internal/hybrid/hybrid.go`, `internal/hybrid/x25519.go`. The one HKDF-SHA-384
derivation shared by the session seed and every rekey epoch (the byte contract
requires one derivation, not two that merely agree today), and the one X25519
peer-key guard both the handshake and rekey reach the curve through: width,
decode, the implementation's own low-order refusal wrapped not replaced, and
burrow's own reduced-into-the-field low-order table as defence in depth. Pure
helpers, stdlib-only, no caller buffer written or erased.

### `internal/secretfile` — the atomic publish helper

`internal/secretfile/secretfile.go`. The single implementation of the atomic publish
the keygens and seed writers publish through, folded from the drifting near-clone
copies `cmd/burrow/secretfile.go` and `pkg/seedlayer/secretfile.go` each carried:
bytes go to a 0600 sibling temp and are fsynced, a mode looser than 0600 is applied
by fchmod on the temp's own descriptor before it closes, the publish is
`os.Rename` with force or an `os.Link` refuse without it (the target is never created
twice, never truncated in place, and a symlink at the path is replaced, not
followed), and the published inode must be the inode that was written.
`WriteSecret` pins the secret mode (0600); `Write` publishes a non-secret mode (the
0644 public-key targets). Users: `burrow keygen`, `identity-keygen` and
`server-keygen` (with the `keypair.go` staged restore), the `seed-source` seed sink,
and seedlayer's PQC keygen and encap. The unix suite
`internal/secretfile/secretfile_unix_test.go` pins the refuse, the force replace,
the mode at publish (asserted via stat), fchmod-before-close under a swapped temp
name, the identity refusal, and that a failed publish leaves the old file intact
with no artifact behind.

### `internal/testutil` — shared test-support helpers

`internal/testutil/*.go`. Two fixtures, both production-compiled but test-consumed —
every importer is a `_test.go` file. `settle.go`: the single goroutine-settle helper the
leak witnesses share: `Mark` snapshots the live goroutine count, `Settle` waits a
bounded window for the count to fall back within a slack of a baseline, and
`Check`/`CheckSince` fail the test with a full stack dump when it does not. Stdlib-only
(`runtime.NumGoroutine` behind a bounded retry loop); no external leak-detection
dependency. `identity.go`: the shared identity fixtures (Ed25519 seeds for grammar-only cases, derived
v4 identity bundles for rings that admit live sessions) and clients.json key-ring
helpers `cmd/burrow` and `internal/runner` both need — folded from the byte-for-byte
duplicates the two packages carried (`MakeIdentity`, `WriteClientsFile`,
`WriteTunClients`, `IdentityPub`, `Sha256HexFile`); the consuming packages read the
exported fields through a thin per-package view type rather than copying the fixtures
again.

### `internal/xfrm` — the kernel-XFRM control surface

`internal/xfrm/*.go`. The netlink control surface the kernel-ESP data path is
programmed through: `sa.go` holds the SA-material types the install consumes (no
dependencies, no netlink); `installer.go` installs and reprograms the session's
SA pair and policies on its xfrmi interface with add-or-fail semantics,
exact-identity delete during the rekey grace window, and GETSA read-back;
`monitor.go` subscribes to the kernel's EXPIRE/ACQUIRE multicast groups and
types the events the expiry watchers reconcile against; `enumerate.go` lists
the session's own states and policies; `stats.go` reads the per-SA counters the
kernel carries inline on state lists (the source behind the cumulative
counters that survive an SA delete); `probe.go` answers the startup capability
question before the daemon binds, so an unsupported kernel is a named refusal
rather than a half-started daemon. Pinned to `github.com/vishvananda/netlink`
v1.3.1 (with `netns` and `golang.org/x/sys/unix`) — the deliberate
kernel-interface dependency exception, named in `README.md` — and Linux-only.

### `cmd/burrow` — stdio and packet-plane CLI on Cobra

One package, split by ownership so the CLI is thin and the support packages carry the
logic (file moves only, same package for the CLI half, no new interfaces):
`main.go` (the Cobra root command, the shared `tunnelFlags`, `runContext`), `serve.go` (the
one-shot listening side), `dial.go` (the connecting side — the legacy stdio dial and the
authenticated dial — and the client packet plane), `up.go` (`burrow up` / `burrow down`),
`status.go` (`burrow status`), `seed_source.go` (`seed-source`), `qkd.go` (the
session-path QKD flag surface — flag validation, the up reconciliation, the check
posture report, and the daemon server-options build), `qkdfile.go` (the client
key-file loader), `keygen.go`, `identity_keygen.go`,
`server_keygen.go` (the three generators), `helpers_test.go`, `status_unix_test.go`,
`main_linux_test.go`, `main_unix_test.go`, `main_test.go`, `keypair.go`,
`client_to_client_test.go`, `dial_test.go`, `keygen_test.go`, `identity_keygen_test.go` (in
`helpers_test.go`), `seed_source_test.go`, `server_identity_test.go`, `status_test.go`, `up_test.go`
(the root-gated up-flow test), `writeconf_test.go`, `seed_source_unix_test.go`,
`conf_governance_up_test.go`, `coredump_test.go` (the posture installed by
`installCoreDumpPosture`)
— each with its own `*_test.go`. The daemon runtime, the client-side session machinery and the
packet-plane helpers live in the `internal/` support packages (listed above), not in this package.
The `etsi` package backs `seed-source` and the daemon's api fetch route on the session path. The CLI is a Cobra tree
with eleven subcommands: `burrow serve`, `burrow dial`, `burrow seed-source`,
`burrow keygen`, `burrow identity-keygen`, `burrow server-keygen`,
`burrow up`/`burrow down`, `burrow status`, `burrow preflight`, and
`burrow export`. `serve` and `dial`
run one side of the tunnel with the same `--policy` and seed; `seed-source` derives a
seed from QKD/PQC/hybrid material and writes a 0600 seed file plus an optional evidence
record; `keygen` generates an ML-KEM-1024 keypair (private 0600, public 0644) and prints
its SHA-384 fingerprint; `identity-keygen` writes a 32-byte identity master seed (0600)
and the derived v4 identity bundle (2,624 bytes) as hex (0644) and prints the bundle's
SHA-384 fingerprint; `server-keygen` writes the server identity master seed as a
32-byte seed (0600) and the bundle's raw 32-byte Ed25519 element (0644, default `<out>.pub`)
and prints the whole bundle's SHA-384 fingerprint; `status` dials a daemon's status socket, reads the one JSON document it
answers with, and prints it as a session table (`--json` writes the daemon's bytes
verbatim).

- Persistent flags: `--policy`, `--seed`, `--seed-file`, `--mtu`, `--net`,
  `--read-timeout`, `--write-timeout`, `--dial-timeout`, `--evidence-file`,
  `--experimental`, and `--auth-timeout` (default 10 s).
- `serve`/`dial` local flags: `--addr`, `--ports`, `--host`.
- Auth flags: `serve` gains `--client-key-file`; `dial` gains
  `--client-id` and `--identity-file`. A daemon is always authenticated
  (`serve --daemon` requires `--client-key-file`); an authenticated `dial` requires
  `--client-id` and `--identity-file`. Authenticated sessions default to `aesgcm`;
  `otp`/`plain` require `--experimental`, and `--seed`, `--seed-file`, and `SEED_ENV`
  are rejected. The authenticated mode shipped behind a `--handshake` flag (default `v1`);
  a later round removed the flag and the v1 daemon mode it selected, so exactly one
  authenticated handshake exists and the mode is inferred from the auth flags.
- Server-identity flags: `serve` gains `--server-key-file` (required on the
  authenticated daemon, validated before bind); `dial` gains `--server-key`
  (required for an authenticated `dial`, stdio or `--tun`; `--insecure-unpinned`
  opts out; refused on an unauthenticated `dial`). The daemon logs
  `daemon server-key fingerprint=<hex>` once after load; each authenticated client session logs
  `server identity=verified|unpinned fingerprint=<hex>`. The conf path requires
  `[Server].ServerKey` and `[Daemon].ServerKeyFile`. No key material appears in any log.
- Packet-plane flags: `--tun NAME` on `serve` and `dial` (requires an
  authenticated session; `serve` also requires `--daemon` and `--client-key-file`),
  `--tun-queue` on `serve`
  (`16..4096`, default 256), and `--up-cmd`/`--down-cmd` on both (operator hooks run through
  `/bin/sh -c` with `BURROW_TUN_NAME` set, 30 s timeout). Packet mode defaults `--mtu` to
  1420 and rejects `--mtu 0`.
- `serve` daemon flags: `--daemon`, `--max-clients` (default 64; `0` means
  unlimited), `--shutdown-timeout` (default 10 s), and `--status-socket`
  (Unix control socket path; requires `--daemon`, and
  `[Daemon].StatusSocket` is its conf-path equivalent).
- `serve --daemon` runs a long-running daemon: it keeps its listeners open, accepts
  many clients concurrently with one goroutine per session, tracks every session in
  the `daemon` registry, and on `SIGTERM` stops accepting, drains the active sessions
  within `--shutdown-timeout`, then closes the listeners. Without `--daemon`, `serve`
  stays one-shot. A port pool in daemon mode keeps every listener open and is capped
  at 16 members.
- Daemon operability (`internal/runner/status_server.go`, `internal/runner/keyring_holder.go`,
  `cmd/burrow/status.go`): the
  daemon binds its status socket before the listener serves (mode `0600`; a path that
  answers a dial is a live daemon and startup fails `status socket %q already in use`,
  anything else at that path is a stale file it removes and re-binds; paths over 108
  bytes are rejected with a clear message), and every connection gets exactly one
  newline-terminated `version: 2` JSON document and EOF — a read, never a mutation.
  The socket runs on its own context so it keeps answering with `state=draining` rows
  through the drain window, and is closed and unlinked when the daemon exits. The
  document joins `daemon.Registry` (`Count`, `Get` — identity, state, timing) with a
  cmd-local live-session tracker (plane, packet counters, rekey epoch), which is why
  the join lives in `cmd/burrow` and the frozen packages stay untouched. Its
  `handshake` field is the constant `"v4"` since the flag and the mode it used
  to select were removed — the value names the wire protocol the daemon speaks on
  authenticated sessions (the one-shot stdio path permanently speaks v3). `SIGHUP` is
  installed by the two daemon paths only — `serve --daemon` and the `up` server conf
  (a grep-driven test pins the sites and
  confines the `syscall.SIGHUP` symbol to `internal/runner/keyring_holder.go`) — and re-reads the client
  key ring into a mutex-guarded holder that hands each session a generation snapshot:
  new sessions authenticate and resolve `tun_ip`/`tun6_ip` against the new ring,
  sessions of retained clients keep theirs, and a failed read/parse/validation keeps
  the running ring and logs. The one-handshake round added eviction to the same reload: the holder
  diffs the old and new client-id sets and the runner force-closes the sessions of
  every vanished client through the daemon's connection seam, with
  `state=evicted` and a line-end `reason=key removed from ring` on that session's
  close line; a reload that removes nobody logs nothing new. Session close lines end
  with `duration=%ds`.
- `seed-source` flags: `--source qkd|pqc|hybrid`, `--out`, `--evidence-file`, plus the QKD
  (`--kme-url`, `--sae`, `--peer-sae`, `--key-id`, `--kme-ca`, `--kme-cert`, `--kme-key`,
  `--kme-system-roots`, `--insecure-http`, `--timeout`) and
  PQC (`--role`, `--public-key-file`, `--private-key-file`, `--ciphertext-file`,
  `--fingerprint`, `--kem`) and hybrid (`--hash`) flags. `--kme-ca` is required for an
  https KME URL unless `--kme-system-roots` is set; the two must not be combined — the
  system trust store is an explicit opt-in, not a default, and a pinned CA plus the
  opt-in is a contradiction the operator must resolve.
- A port pool is TCP-only: `--net unix` with `--ports` is rejected, and `--addr` plus
  `--ports` is mutually exclusive.
- `otp`/`aesgcm` require a non-empty seed; `plain` does not.
- `--mtu 0` means no explicit per-frame cap (`io.Copy` chunking); a positive `--mtu`
  frames plaintext in at most that many bytes. `--mtu` is validated against
  `MaxFrame − cipher.Overhead()`.
- `serve`/`dial` start a cancellation goroutine before `Handshake`, so a signal can
  `CloseTransport` and unblock a stuck handshake; then `ForwardChunked(conn, stdin, mtu)`
  runs in a goroutine and `io.Copy(stdout, conn)` in the main path. Forwarder and
  `CloseWrite` errors are returned rather than discarded.
- Cobra is a deliberate **CLI-only dependency exception**; the library packages
  (`expand`, `otp`, `tunnel`, `seedlayer`, `tun`, `packet`) carry no external
  dependencies.

## The `Cipher` policy model

A `Cipher` is the pluggable encryption unit:

```go
type Cipher interface {
	Name() string
	Encrypt(pt, aad []byte) ([]byte, error)
	Decrypt(ct, aad []byte) ([]byte, error)
	Overhead() int
}
```

`Encrypt` returns the **full self-delimiting ciphertext** — for `aesgcm` that includes
the per-frame nonce and tag — so framing sizes reads on `len(ct)`, not `len(pt)`.
`Overhead()` is mandatory and reports how many bytes `Encrypt` adds beyond the
plaintext. The optional `aad` lets a policy authenticate header bytes that framing
keeps in the clear (`aesgcm` authenticates the 9-byte frame header; `plain`/`otp`
ignore it).

Three built-in policies, registered by `NewPolicy()`:

| Name | Constructor | Behaviour | Overhead |
|---|---|---|---|
| `plain` | `NewPlain(seed)` | identity — returns input unchanged, ignores seed | 0 |
| `otp` | `NewOTPWithRole(seed, isClient)` | XOR with a continuous, role-aware `otp.Stream` (`tunnel:otp:c2s` / `tunnel:otp:s2c`); non-empty seed required | 0 |
| `aesgcm` | `NewAESGCM(seed)` | AES-256-GCM, random 12-byte per-frame nonce + 16-byte tag; non-empty seed required | 28 |

`Policy` also exposes `Register(name, ctor)`, `Make(name, seed)` (client/default
convenience), `MakeFor(name, seed, isClient)` (role-aware; `otp` uses the requested role,
others delegate to `Make`), and `Names()` (sorted). `Register` rejects an empty name and
names longer than the 8-byte handshake field.

**`MaxFrame = 16 << 20` (16 MiB)** bounds `ct` (not plaintext). An oversized frame is
detected *before* the allocation, so a peer can't force a huge `make`/`Read` with a
malicious 64-bit length field (framing DoS); the receiver drains the oversized body and
returns `ErrFrameTooLarge`. On a `net.Conn` the drain is bounded by `drainTimeout`
(default 2 s); generic `io.ReadWriter` values remain caller-bounded. `Write` also enforces
the cap before emitting bytes (`len(p) + Overhead() > MaxFrame` ⇒ `ErrFrameTooLarge`).
Under `aesgcm` the plaintext budget is `16 MiB − 28`.

`NewConnWithPolicy(rw, policy, name, seed, isClient)` builds the cipher and the
handshake seed from one seed. `NewConn` is the low-level constructor and requires the
caller to build the cipher from the same seed used for the handshake.

## Wire format

```
DATA frame:  [8-byte big-endian length][0x00 opData][len(ct) bytes of ct]
EOF  frame:  [8-byte big-endian length = cipher.Overhead()][0x01 opEOF][ct of empty plaintext]
```

- `length` counts only the bytes after the opcode, so it means `len(ct)`.
- For `plain`/`otp` the overhead is 0, so the EOF frame is `[00×8][0x01]` (9 bytes).
  For `aesgcm` the overhead is 28, so the EOF frame is 37 bytes.
- The opcode lives in the clear (one byte after the length). For `aesgcm` the 9-byte
  header is the GCM AAD, so flipping the opcode byte fails authentication rather than
  returning garbled plaintext.
- The EOF frame is authenticated as an empty-plaintext frame under `aesgcm`; a forged
  `[0, opEOF]` is rejected. For `plain`/`otp` the opcode is cleartext because there is
  no key material to authenticate it.
- A `DATA` frame with `length == 0` (empty payload) is distinct from an `EOF` frame.

## Handshake

The handshake is a mutual key confirmation over a symmetric fixed-width name exchange
with authenticated status and acknowledgment messages. The version byte names the session
kind and is never negotiated: an authenticated daemon session opens with `0x04` on both
stages (the post-quantum v4 handshake), and the one-shot stdio session permanently speaks
`0x03`; within v4 the auth hello's second byte likewise declares — never negotiates — the
key-agreement suite (`0x01`, or the opt-in hybrid `0x02`), and the tunnel confirmation stage
carries no suite knob; the server's reply carries a fresh liveness nonce bound into the
confirmation MAC in both flows:

```
Client -> Server: [1B version][8B client name][32B client nonce][32B mac1 = HMAC(key, name || nonce)]
Server -> Client: [1B version][8B server name][32B server nonce][32B mac2V3 = HMAC(key, mac1 || server name || server nonce)]
Client -> Server: [1B client status][32B status MAC]
Server -> Client: [1B final status][32B final MAC]
Client -> Server: [1B ack status][32B ack MAC]
```

The first byte declares the session kind; nothing negotiates it. The client opens with its
own version byte and the server's reply repeats it (the client refuses any other value). A
pre-v4 hello instead begins with the first byte of the fixed-width policy name field — no
policy name starts with `0x04` or `0x03` — so that byte is unambiguous. The server learns
the version from it *before deriving any key* (confirmations are domain-separated per
version), and an authenticated daemon meeting a pre-v4 hello refuses on the wire: it drains
the rest of the peer's hello, writes the cleartext line `burrow: need tunnel protocol v4`,
then closes the transport raw so the close sends a FIN — the peer reads its reason before
the stream dies. The old `LegacyV2` migration switch is gone: there is no version-window
key, and a conf that still carries `[Daemon] LegacyV2` refuses at load with a note telling
the operator to delete it (see "The retired LegacyV2 key" in `USAGE.md`). Every other
version mismatch keeps the failure dance, so a refused client terminates on its own
`ErrHandshake` instead of parking on the reply it is owed; the local error names the
observed byte: `handshake version 0x%02x is not v%d: upgrade the peer to v%d`.

Names are 8-byte fixed-width fields padded with zero bytes, so a corrupted name byte is a
name mismatch rather than a malformed-length deadlock. The server writes its fresh
liveness nonce before checking the client's `mac1` (the no-parking rule both versions
share). The client requires the server nonce to be non-zero and different from its own:
a reply copied off the wire — the whole-session replay — fails the gate instead of
looking alive. On confirmation success BOTH ends re-key the data cipher to keys bound
to this exchange's nonces (`bindDataKeysV3`): the direction keys and pads expand from
`HKDF-Extract(salt = clientNonce || serverNonce, IKM = seed)` instead of the raw seed,
so a frame recorded from another session on a static seed no longer opens here and
static `otp` stops repeating its pads. The binding refuses to substitute a
caller-supplied cipher with the registry built-in. The status/final/ack frames keep
their v2 constructors and bind the server nonce transitively through `mac2V3`: the
status MAC binds the status, `mac1`, `mac2V3`, and both names; the final MAC binds the
final status, client status, status MAC, `mac1`, `mac2V3`, and names; the ack MAC
binds the ack, final MAC, status MAC, `mac1`, `mac2V3`, and names. Both sides compare
the advertised name to the cipher they installed and return `ErrHandshake` on a policy
mismatch. A corrupted client status, final status, or final MAC makes both ends fail;
the server waits for the client's authenticated ack before declaring success. A
corrupted ack can make the server fail while the client returns `nil` (low residual).
On a malformed/truncated client field read, the server writes its fields and a failure
final/status, reads the client status/ack, and returns `ErrHandshake`. The confirmation
key is `expand.ExpandWithInfo(seed, "burrow:handshake:v3", 32)` — shared by the v3 and v4
confirmation flows, which differ only in the version byte — and
domain-separated from the OTP pads and AES key. `plain` ignores
the seed and always uses a fixed zero MAC key in both versions, so two `plain` peers
with different seeds still handshake; `otp`/`aesgcm` require a seed. The v2 data-cipher
derivation stays seed-only and byte-identical. Replay of a whole captured handshake
still dies at the MAC gate, and the nonce check gives the client a positive liveness
witness. `Handshake` is bounded by a configurable timeout (default 10 s) on a
`net.Conn`, and `CloseTransport` force-closes the transport to unblock it. This
fixed-width-name handshake revision is incompatible with peers that predate it; the
version byte makes that boundary explicit rather than negotiated.

## Build / test / lint

Use the `Makefile` or the Go toolchain directly:

```
go test -race ./...     # full suite under the race detector
go vet ./...            # static analysis
gofmt -l .              # list unformatted files (empty == clean)
make lint               # golangci-lint with staticcheck enabled inside it per .golangci.yml (the static half of the gate)
make fuzz               # thirteen fuzz targets: FuzzExpand (./pkg/expand), FuzzPacketRoute
                        # (./pkg/packet), FuzzTunnelRoundTrip and FuzzControlFrame (./pkg/tunnel),
                        # FuzzConf (internal/conf), FuzzHybridSeed (./pkg/seedlayer),
                        # FuzzNetinfoRecord and FuzzEspDrainClassifier (internal/runner), FuzzKeyRing, FuzzKeyRingV2,
                        # FuzzWireV4 and FuzzV4QKDWire (./pkg/auth), and FuzzETSIKeyResponse (./pkg/etsi)
```

The fuzz target set and corpus are generated claims. The tree holds a
seed corpus of 514 files (pinned by TestFuzzSurface), and that test re-counts
the Makefile, the tree and `testdata/fuzz/` on every run, failing if any of
them — or this file, or README.md — disagrees.

**What the platform matrix actually proves.** Behavior is *tested* on exactly
one platform: linux/amd64 (ubuntu-latest). That single runner executes the
race suite, the fuzz targets, and the rooted six-package wave (`cmd/burrow`,
`internal/iface`, `internal/runner`, `internal/xfrm`, `pkg/tun`, `pkg/packet` under sudo with
`BURROW_REQUIRE_ROOT=1`, which turns non-execution red; `internal/iface` joined
when the gap-repin root scenario moved there with the December decomposition —
without it that test would run its root path nowhere in CI; `internal/runner`
and `internal/xfrm` joined with the kernel-ESP data plane, whose namespace and
XFRM witnesses live in them). Every other
platform entry proves *compilation and vet only*: `make cross` builds
windows/386, windows/amd64, and windows/arm64 (vet runs on the first two) and
builds — never tests — linux/ppc64le, s390x, mips64le, arm, and 386. `pkg/tun` is
linux-only by build tags, and the TUN ABI fixture (`pkg/tun/tun_abi_test.go`)
pins the per-target `TUNSETIFF` constant and netlink byte order statically on
the native runner rather than executing on each target. Read "portability
matrix" as "the code compiles and vets everywhere, the semantics are proven on
linux/amd64."

### Makefile targets

| Target | Command(s) |
|---|---|
| `all` | `vet test fmt-check` (in order) |
| `build` | `go build -trimpath -ldflags "$(LDFLAGS)" -o burrow ./cmd/burrow`; `VERSION` (git description) and `COMMIT` (short sha) are stamped into the binary through `main.version`/`main.commit` |
| `test` | depends on `traceability`, then `go test -race ./...` |
| `vet` | `go vet ./...` |
| `fmt` | `gofmt -w .` — the writing half |
| `fmt-check` | `gofmt -l .`; exits 1 listing any unformatted file — the gate half `all` runs |
| `fuzz` | thirteen fuzz targets, 10 s each: `FuzzExpand` (./pkg/expand), `FuzzPacketRoute` (./pkg/packet), `FuzzTunnelRoundTrip` and `FuzzControlFrame` (`./pkg/tunnel`), `FuzzConf` (`internal/conf`, added during post-review hardening), `FuzzHybridSeed` (`./pkg/seedlayer`), `FuzzNetinfoRecord` and `FuzzEspDrainClassifier` (`internal/runner`), `FuzzKeyRing`, `FuzzKeyRingV2`, `FuzzWireV4` and `FuzzV4QKDWire` (`./pkg/auth`) and `FuzzETSIKeyResponse` (`./pkg/etsi`) |
| `lint` | `golangci-lint run ./...` with staticcheck enabled inside it per `.golangci.yml`; the standalone staticcheck binary was removed from the gate (`ci.yml` documents it) so CI and the local gate run one command |
| `fips` | `GODEBUG=fips140=only go test -race ./pkg/tunnel/ ./pkg/auth/ ./pkg/expand/` — FIPS 140-only mode; `cipher.NewGCM` (caller-supplied IV) is refused outright in this mode, so a revert fails the aesgcm suites here, and auth/expand are locked into the posture |
| `dist` | three `CGO_ENABLED=0` stamped builds: `dist/burrow-$(VERSION)-linux-amd64`, `-linux-arm64`, `-windows-amd64.exe` |
| `cross` | depends on `traceability`; builds windows/386, windows/amd64, windows/arm64 (vet on the first two), and linux/ppc64le, s390x, mips64le, arm, 386 — builds, never tests |
| `wire-freeze` | requires `BASE` (no branch-base default); fails if any wire package (`pkg/tunnel pkg/auth pkg/packet pkg/seedlayer pkg/tun pkg/otp pkg/etsi pkg/expand`) changed under `BASE..HEAD` — only docs may ride a phase; intentional changes are justified via `JUSTIFIED` |
| `traceability` | re-resolves every file and test citation in the review matrix against the live tree (`./scripts/traceability-check.py`); skips with an explicit line when no adjacent `burrow-specs` vault is present (the published mirror does not carry the matrix) |

## Status

The chronological per-phase build ledger lives in `CHANGELOG.md` (one entry per
phase, each pointing back at its spec); the full record is not repeated here. Current state:

- **Current phase.** burrow ships the tunnel, the authenticated daemon, the packet plane
  (IPv4+IPv6), the `up`/`down` automated interface setup, the status socket, and the
  optional QKD session path (an authenticated session can carry ETSI GS QKD 014 key
  material; see `USAGE.md`, "QKD session path"). The
  post-quantum activation is landed: authenticated sessions speak v4 on both stages —
  declared suite `0x01` by default (ML-KEM-1024 with ML-DSA-87 + Ed25519 hybrid identities),
  or the opt-in hybrid suite `0x02` (ML-KEM-1024 plus X25519) within the daemon's admission
  policy — and the v2/v3
  migration machinery is retired. Before that, the behavior-only round of 2026-12-08
  (closed 2026-12-09) landed: health-timeout eviction retires a session raw (the client observes a truncation and
  reconnects per its posture or exits non-zero, instead of the old clean EOF), netconf
  lines always carry their duration, `down` tears endpoint pins down by resolved address
  with the blackhole halves first, and the data-key binding refuses cipher substitution
  (the rule the v4 flow keeps). No byte-format change landed anywhere in that round; the
  incompatible change of this cycle is the post-quantum v4 wire itself, shipped with the
  upgrade and rollback notes in `UPGRADING.md`, including the hybrid-suite (`0x02`) rollback
  order. The entry for that round is
  recorded in the `CHANGELOG.md` ledger.
- **Layout.** `pkg/` (library), `internal/` (conf/iface/runner/daemon/xfrm/plat/secretfile/testutil), `cmd/burrow` (CLI).
  See `CHANGELOG.md` for the dated per-phase record of what shipped when and which
  specs each phase closed.
- **Verification.** `gofmt` clean, `go vet` clean, `go test -race -count=1 ./...` green,
  `make fuzz` green (thirteen targets), the CI wire-freeze gate and citation-grep gate clean.
  The per-phase history of gate runs is in `CHANGELOG.md`.

### Known limits (not bugs, by design)

- **One key per seed — per session, and now per epoch.** `aesgcm` derives its AES key
  from the seed only, so a frame captured in one session decrypts in another on the same
  seed (no forward secrecy). Sessions carry a fresh ephemeral ML-KEM-1024 seed from the
  admitted suite, and
  session rekeying rotates it: one key per epoch, rekeyed hourly or at 2^28 frames by default, so
  the per-frame random 96-bit nonces stay far inside their birthday bound within any one
  key window. A captured frame still decrypts in another session that shares a seed.
  Rekey failure ends the session rather than retrying inside it — in-session rekey retry
  is a standing non-goal — and recovery is a fresh full session:
  an opt-in bounded reconnect (`--reconnect <n>` on `dial`/`up`,
  `[Tunnel] Reconnect` on the client conf) that re-establishes fresh sessions with
  jittered backoff after a failure end and exits non-zero when the budget is spent, while
  a pinned server-identity mismatch stays terminal (fail closed). See "Key rotation and
  liveness" in `USAGE.md`.
- **Opcode in the clear for plain/otp.** An on-path attacker can flip `opData`↔`opEOF`
  under `plain`/`otp`; the data itself is not authenticated. Under `aesgcm` the header
  and the EOF frame are authenticated, so a forged EOF is rejected.
- **Single framed connection per `Conn`.** `Read` and `Write` run concurrently
  under separate direction guards (`readMu` for the read side, the one-slot
  send slot for the write side), but `Handshake` serializes against data
  operations; callers should handshake before starting data.
- **The client ID travels in cleartext at authentication.** The CLI's
  authentication transcript presents the client identity before the session's
  cipher is in force, so an on-path observer learns which client is
  connecting (identity disclosure, and the ID-enumeration timing behaviour
  unchanged since it was first recorded). The v4 wire keeps the ID in the authenticated
  cleartext transcript for this release, so this is accepted risk, not a defect: the ID is not a
  secret — authentication rests on the ring signature, and no forged ID
  authenticates without the key. Privacy against a path observer is the
  deployment's job (run the control channel where the identities are already
  visible, or front it with transport you control).
- **Port hopping is obscurity, not secrecy.** A pool defeats a sniffer watching one port
  only; an attacker watching every member still sees the session, and bound listeners are
  discoverable. One pool invocation serves one session in one-shot mode — daemon mode
  keeps the listeners open across sessions — and a live `Conn` never migrates ports
  mid-stream.
- **The status socket is a `0600` boundary, nothing more.** Anyone who can open it
  (same uid, or root) reads client ids, peer addresses, and traffic counters, and the
  socket answers during the drain window like it answers at any other time. There is no
  per-connection authentication, no request verb, and no TLS: it is a local file-mode
  trust boundary, not an API surface.
- **`SIGHUP` reload evicts, but nothing else changes at runtime.** Removing a client from
  the ring is the revoke: the reload force-closes that client's live sessions
  (`state=evicted reason=key removed from ring`) and releases its `tun_ip`/`tun6_ip`, and
  new sessions authenticate against the new ring. Replacing a retained client's
  `public_key` is a revoke too: that client's live sessions are force-closed with
  `reason=key rotated`. Sessions of *retained-and-unchanged*
  clients are never re-authenticated — they keep the ring generation they authenticated
  against, and a rekey on such a session still succeeds after the file changed around
  it. Everything else stays a start-time value: the server identity key, the listen
  address, the policy, the MTU, and the lifecycle knobs (`RekeyMax`, `IdleTimeout`).
  There is no revocation protocol and no per-client expiry (see "Status and reload" in
  `USAGE.md`).
- **The out-of-band seed material carries no integrity tag.** The `seed-source` PQC path
  writes a 1568-byte mode-`0600` ML-KEM ciphertext file that is unauthenticated: a local
  writer can substitute a ciphertext, and ML-KEM implicit rejection then yields a *different*
  seed with no error — under `aesgcm` the session simply fails to come up, under `otp`/`plain`
  it silently mis-decrypts. A keyed tag would sit beside the ciphertext under the same write
  access, so the documented requirement to carry the material over a channel you already
  trust is the control. Recorded as an accepted low in the 2026-11-18 full-codebase review and re-affirmed by
  the one-handshake round; see "Seed sources" in `USAGE.md`.

## Handshake and rekey cost (closeout record)

These numbers are a record, not a gate: no acceptance criterion depends on a benchmark
number, and nothing in the test suite asserts on them. They exist so a later reader can see
what the two declared suites cost on the same host at the same moment, the way
`closeout/ag-activate-numbers-2026-12-10.md` recorded the activation measurements.

**What was measured.**

- `BenchmarkV4HandshakeRound` (`pkg/auth`): the established 64-concurrent client/server
  establishment round over `net.Pipe` at the admission floor, run per declared suite. The
  `0x01`/`0x02` suite cells were added for this closeout — the established benchmark ran the
  default suite only — with the `0x02` cell admitting hybrid through
  `ServerConfig.AllowedSuites` exactly as an operator's allowlist does.
- `BenchmarkV4RekeyEpoch` (`pkg/tunnel`): new for this closeout; no rekey benchmark existed.
  One iteration performs one rekey epoch's cryptographic work on both planes — initiator
  ML-KEM-1024 key generation and decapsulation, responder encapsulation, and both sides'
  seed derivation over the `PRDs/pq-wire-contract-2026-12-09.md` §5 assembly — with the two
  X25519 agreements added in the `0x02` cell. It measures the epoch's crypto, not the wire
  round-trip (the sealed rekey exchange adds only frame transport around these operations).
- `BenchmarkMLDSA87Verify`, `BenchmarkV4SignaturePairVerify`, and
  `BenchmarkV4VerifyUnderSaturatedLoad` re-run for reference. They are suite-independent:
  the identity signature pair is identical under both suites.

**Results.**

| Measurement | Suite `0x01` | Suite `0x02` (hybrid) |
| --- | --- | --- |
| Handshake, mean latency at depth 64 (20 rounds) | 18.718 ms | 19.462 ms |
| Handshake, per-round p99 | 29.852 ms | 31.973 ms |
| Handshake, round wall time | 31.022 ms | 33.466 ms |
| Handshake throughput at depth 64 | 2063.0 /s | 1912.4 /s |
| Rekey epoch, both planes, per iteration | 195,756 ns/op (30,772 B, 46 allocs) | 298,101 ns/op (31,986 B, 70 allocs) |

**Reading the numbers.** The hybrid handshake costs a few percent of mean latency at this
depth (the extra work is one X25519 agreement per side of a handshake already dominated by
two 4,691-byte signature pairs). The hybrid rekey epoch costs about half again as much
crypto per epoch — two X25519 agreements and the longer HKDF input of the §5 assembly,
previous session seed included. Rekeys are scheduled hourly or at 2^28 frames, so the epoch
cost is amortised to noise on any deployment clock. Host load average at run time (1.21) was
lower than the 2026-12-10 activation record's (3.09), so do not read cross-run comparisons
from these figures; compare within this table only.

**Environment.** Collected on the measurement host at run time; the raw output below is
verbatim, including the environment block. Toolchain pinned per the repo law (`go1.27.5`,
`GOTOOLCHAIN=local`); `GOFLAGS=-buildvcs=false`, `GODEBUG` unset, FIPS mode not enforced on
this host.

### Raw command output

```text
=== ENVIRONMENT ===
Sat Dec 12 02:14:11 UTC 2026
Linux 6.18.33.1-microsoft-standard-WSL2 aarch64
CPU(s):                                  8
Model name:                              -
Core(s) per socket:                      8
Socket(s):                               1
--- /proc/cpuinfo (arm64: no model name line; relevant identification lines) ---
processor	: 0
BogoMIPS	: 38.40
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm uscat ilrcpc flagm ssbs sb paca pacg dcpodp sve2 sveaes svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 rng ecv afp rpres sme smei8i32 smef16f32 smeb16f32 smef32f32 lrcpc3
CPU implementer	: 0x51
CPU architecture: 8
CPU part	: 0x002
processor	: 1
BogoMIPS	: 38.40
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm uscat ilrcpc flagm ssbs sb paca pacg dcpodp sve2 sveaes svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 rng ecv afp rpres sme smei8i32 smef16f32 smeb16f32 smef32f32 lrcpc3
CPU implementer	: 0x51
CPU architecture: 8
CPU part	: 0x002
8
go version go1.27.5 linux/arm64
GOFLAGS=-buildvcs=false
GODEBUG=
 19:14:11 up 16:52,  1 user,  load average: 1.21, 1.29, 1.34
```

### `go test -run NONE -v -bench "BenchmarkMLDSA87Verify$|BenchmarkV4SignaturePairVerify$" -benchtime=3s -benchmem ./pkg/auth`

```text
goos: linux
goarch: arm64
pkg: github.com/deagy/burrow/pkg/auth
BenchmarkMLDSA87Verify
BenchmarkMLDSA87Verify-8           	   21902	    162450 ns/op	       0 B/op	       0 allocs/op
BenchmarkV4SignaturePairVerify
BenchmarkV4SignaturePairVerify-8   	   18950	    190338 ns/op	       0 B/op	       0 allocs/op
PASS
ok  	github.com/deagy/burrow/pkg/auth	7.195s
exit=0
```

### `go test -run NONE -v -bench "BenchmarkV4HandshakeRound" -benchtime=20x ./pkg/auth`

```text
goos: linux
goarch: arm64
pkg: github.com/deagy/burrow/pkg/auth
BenchmarkV4HandshakeRound
BenchmarkV4HandshakeRound/0x01
    handshake_bench_test.go:286: rounds: 20
    handshake_bench_test.go:287: mean handshake latency: 18.718 ms
    handshake_bench_test.go:288: mean per-round p99 (worst handshake of the round): 29.852 ms
    handshake_bench_test.go:289: mean round wall time: 31.022 ms
    handshake_bench_test.go:290: handshake throughput at depth 64: 2063.0 handshakes/s
BenchmarkV4HandshakeRound/0x01-8         	      20	  31028396 ns/op
BenchmarkV4HandshakeRound/0x02
    handshake_bench_test.go:286: rounds: 20
    handshake_bench_test.go:287: mean handshake latency: 19.462 ms
    handshake_bench_test.go:288: mean per-round p99 (worst handshake of the round): 31.973 ms
    handshake_bench_test.go:289: mean round wall time: 33.466 ms
    handshake_bench_test.go:290: handshake throughput at depth 64: 1912.4 handshakes/s
BenchmarkV4HandshakeRound/0x02-8         	      20	  33471861 ns/op
PASS
ok  	github.com/deagy/burrow/pkg/auth	1.316s
exit=0
```

### `go test -run NONE -v -bench "BenchmarkV4VerifyUnderSaturatedLoad$" -benchtime=5s ./pkg/auth`

```text
goos: linux
goarch: arm64
pkg: github.com/deagy/burrow/pkg/auth
BenchmarkV4VerifyUnderSaturatedLoad
BenchmarkV4VerifyUnderSaturatedLoad-8   	   22806	    268737 ns/op
PASS
ok  	github.com/deagy/burrow/pkg/auth	8.177s
exit=0
```

### `go test -run NONE -v -bench "BenchmarkV4RekeyEpoch" -benchtime=1s -benchmem ./pkg/tunnel`

```text
goos: linux
goarch: arm64
pkg: github.com/deagy/burrow/pkg/tunnel
BenchmarkV4RekeyEpoch
BenchmarkV4RekeyEpoch/0x01
BenchmarkV4RekeyEpoch/0x01-8         	    6128	    195756 ns/op	   30772 B/op	      46 allocs/op
BenchmarkV4RekeyEpoch/0x02
BenchmarkV4RekeyEpoch/0x02-8         	    3655	    298101 ns/op	   31986 B/op	      70 allocs/op
PASS
ok  	github.com/deagy/burrow/pkg/tunnel	2.296s
exit=0
```
