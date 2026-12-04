# burrow — Project Overview

Module `github.com/deagy/burrow` · Go 1.27 · library packages under `pkg/` stdlib-only; `cmd/burrow` uses
Cobra (a CLI-only dependency exception) · no external dependencies in the library packages.

`burrow` is two things:

1. A **deterministic seed→bytes library** (`expand`, plus the `otp` XOR transform
   built on it).
2. A **framed, pluggably-encrypted point-to-point stream tunnel** (`tunnel`, with a
   `cmd/burrow` stdio forwarder).
3. A **packet data plane** (the `tun` and `packet` packages) that carries IPv4 and IPv6 packets from a
   Linux TUN interface through the authenticated v2 tunnel.

For how to run the CLI end to end, see [`USAGE.md`](./USAGE.md).

The `expand` keystream is a pure function of its inputs: the same seed (and
length/info) always produces the same bytes, on any machine or Go version. The
tunnel is stateful per connection: the `otp` policy advances a continuous pad, and
`aesgcm` uses random per-frame nonces.

## Packages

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
`pkg/tunnel/conn.go`; the `auth` package is in `pkg/auth/auth.go` and `pkg/auth/keyring.go`, and the
v2 CLI wiring is complete. Raw serve pools are
capped at 16 members and raw dial pools at 64.

### `daemon` — session registry for the multi-session daemon

`pkg/daemon/*.go`. A stdlib-only package behind `burrow serve --daemon`. It tracks the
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
the seed. The API, the one-key-per-session rule, and the
SHA-384 fingerprint key pin — a pin, not an authenticator: the out-of-band key and
ciphertext channel carries no integrity tag of its own, an accepted-low boundary
recorded in the 2026-11-18 full-codebase review and re-affirmed by the one-handshake round.

### `etsi` — ETSI GS QKD 014 key management entity client

`pkg/etsi/*.go`. A stdlib-only client for the standard's two key routes
(`enc_keys` and `dec_keys`) over mutual TLS. It requests exactly one 256-bit
key per call, requires a UUID key ID, and fails closed on any deviation. A
cleartext `http://` base URL is refused unless `Config.InsecureHTTP` is set, and a
redirect that would land on `http://` from an `https://` request is refused the same
way as a downgrade.
`seedlayer` keeps its own interface and `etsi` satisfies it structurally, so
the two packages stay decoupled.

### `auth` — client and server identity and per-session seed

`pkg/auth/*.go`. A stdlib-only package (`crypto/ed25519`, `crypto/hkdf`, `crypto/mlkem`) for
v2 session establishment. The client proves its identity with an Ed25519 challenge-response
signature over the transcript; the server sends an ephemeral ML-KEM-1024 encapsulation key
and a 32-byte challenge, the client encapsulates and signs, and both derive a fresh 32-byte
seed with HKDF-SHA-384 (info `burrow:session:v2`). The server discards its ephemeral keypair
per session, so two sessions never share a seed.

- `Session` — `ClientID`, `Seed` (32 bytes), `Method` (`"mlkem-1024"`), and
  `ServerKeyFingerprint` (SHA-384 hex). The packet-plane work adds `Mode` (`"stdio"` or `"packet"`).
  The server-identity work adds `ServerIdentityFingerprint` (SHA-384 hex of the presented server identity
  key) and `ServerIdentityVerified` (`true` only when a configured pin matched and the
  signature verified; the server side always reports `false` with its own fingerprint).
- Packet-plane extensions: the v2 hello carries a 1-byte mode (`0x00` stdio, `0x01` packet) bound
  into the signature transcript; `ServerConfig.Plane` and `ClientConfig.Mode` select the
  plane, and a mismatch fails closed with `ErrProtocol`. Key ring entries gain an optional
  IPv4 `tun_ip` (`Entry.TunIP`); `LoadKeyRing` rejects non-IPv4, non-canonical, and
  duplicate values.
- Server-identity extensions: `ServerConfig.ServerPrivateKeySeed` (required
  32-byte Ed25519 seed) makes `ServerEstablish` write a 96-byte proof — identity public
  key plus an Ed25519 signature over the domain-tagged `serverTranscript`
  (`"burrow:auth:v2:server"`) — only after the client's signature verifies;
  `ClientConfig.ServerPublicKey` (optional pin) makes `ClientEstablish` verify that proof
  before returning a `Session`: key-equality-before-signature in pinned mode, and
  `ErrServerIdentity` (`auth: server identity mismatch: ...`, `... signature invalid`,
  `... proof truncated ...`, `auth: server closed before identity proof`) fail closed with
  no session. `IdentityFingerprint(publicKey)` is the shared SHA-384-hex helper. The proof
  does not feed `deriveSeed`. See the "Server identity" section of `USAGE.md`.
- IPv6 extensions: key ring entries gain an optional `tun6_ip`
  (`Entry.Tun6IP`) with the same strictness as `tun_ip` for IPv6 — canonical, true
  IPv6 (not IPv4, IPv4-mapped, unspecified, loopback, link-local, or multicast) and
  unique across the ring (v4 and v6 assignments never collide).
- `ClientConfig` / `ServerConfig` — client ID, 32-byte private seed, optional pinned
  server identity public key, and timeout; key ring, server identity private seed, and
  timeout.
- `KeyRing` — `NewKeyRing`, `LoadKeyRing` from
  `{"clients":[{"id":"alice","public_key":"<hex>"}]}`, `Lookup`, `IDs`.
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
fingerprint log line only. The package is in `pkg/auth/auth.go` and `pkg/auth/keyring.go`, and
the v2 CLI wiring is complete.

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

### `cmd/burrow` — stdio and packet-plane CLI on Cobra

One package, split by ownership during the first post-review hardening round (file moves only, same package, no
new interfaces): `main.go` (the Cobra root command, the shared `tunnelFlags`, `runContext`),
`daemon_run.go` (the daemon runtime and its session handlers), `serve.go` (the one-shot
listening side), `dial.go` (the connecting side — the legacy stdio dial and the
authenticated dial — and the client packet plane), `up.go` (`burrow up` / `burrow down`), `conf.go` (the wg-quick-style INI conf parser),
`netconf.go` (the network-configuration command runner with LIFO rollback), `netinfo.go`
(the network-info record codec), `lifecycle.go` (the rekey/keepalive/idle CLI layer and its
session goroutines), `reconnect.go` (the bounded reconnect: jittered attempt
schedule with the 600 s survival reset, the reconnect trigger table and session-loop wiring the
authenticated client paths drive, and the three pinned `reconnect …` log lines),
`tun_hook.go` (packet-plane flag validation, the TUN device seam, the
`--up-cmd`/`--down-cmd` hooks), `keyring_holder.go` (the SIGHUP-reloadable client key ring),
`seed_source.go` (`seed-source`), `keygen.go`, `identity_keygen.go`, `server_keygen.go` (the
three generators), and `status.go` (the daemon status socket and `burrow status`) — each with
its own `*_test.go`, including the root-gated `up_root_test.go`. The `etsi` package backs
`seed-source`. The CLI is a Cobra tree
with nine subcommands: `burrow serve`, `burrow dial`, `burrow seed-source`,
`burrow keygen`, `burrow identity-keygen`, `burrow server-keygen`,
`burrow up`/`burrow down`, and `burrow status`. `serve` and `dial`
run one side of the tunnel with the same `--policy` and seed; `seed-source` derives a
seed from QKD/PQC/hybrid material and writes a 0600 seed file plus an optional evidence
record; `keygen` generates an ML-KEM-1024 keypair (private 0600, public 0644) and prints
its SHA-384 fingerprint; `identity-keygen` writes a 32-byte Ed25519 private seed (0600)
and its public key as hex (0644) and prints the public-key SHA-384 fingerprint;
`server-keygen` writes the server identity as a 32-byte Ed25519 private seed (0600) and
its raw 32-byte public key (0644, default `<out>.pub`) and prints the public-key SHA-384
fingerprint; `status` dials a daemon's status socket, reads the one JSON document it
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
- Daemon operability (`cmd/burrow/status.go`, `cmd/burrow/keyring_holder.go`): the
  daemon binds its status socket before the listener serves (mode `0600`; a path that
  answers a dial is a live daemon and startup fails `status socket %q already in use`,
  anything else at that path is a stale file it removes and re-binds; paths over 108
  bytes are rejected with a clear message), and every connection gets exactly one
  newline-terminated `version: 1` JSON document and EOF — a read, never a mutation.
  The socket runs on its own context so it keeps answering with `state=draining` rows
  through the drain window, and is closed and unlinked when the daemon exits. The
  document joins `daemon.Registry` (`Count`, `Get` — identity, state, timing) with a
  cmd-local live-session tracker (plane, packet counters, rekey epoch), which is why
  the join lives in `cmd/burrow` and the frozen packages stay untouched. Its
  `handshake` field is the constant `"v2"` since the flag and the mode it used
  to select were removed (schema `version: 1` and the field set are unchanged). `SIGHUP` is
  installed by the two daemon paths only — `serve --daemon` and the `up` server conf
  (a grep-driven test pins the sites and
  confines the `syscall.SIGHUP` symbol to `keyring_holder.go`) — and re-reads the client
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
  `--insecure-http`, `--timeout`) and
  PQC (`--role`, `--public-key-file`, `--private-key-file`, `--ciphertext-file`,
  `--fingerprint`, `--kem`) and hybrid (`--hash`) flags.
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
  (`expand`, `otp`, `tunnel`, `seedlayer`, `tun`, `packet`) remain stdlib-only.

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

The handshake is a symmetric fixed-width name exchange with authenticated status and
acknowledgment messages:

```
Client -> Server: [8B client name][32B nonce][32B mac1 = HMAC(key, name || nonce)]
Server -> Client: [8B server name][32B mac2 = HMAC(key, mac1 || server name)]
Client -> Server: [1B client status][32B status MAC]
Server -> Client: [1B final status][32B final MAC]
Client -> Server: [1B ack status][32B ack MAC]
```

Names are 8-byte fixed-width fields padded with zero bytes, so a corrupted name byte is a
name mismatch rather than a malformed-length deadlock. The status MAC binds the status,
`mac1`, `mac2`, and both names; the final MAC binds the final status, client status,
status MAC, `mac1`, `mac2`, and names; the ack MAC binds the ack, final MAC, status MAC,
`mac1`, `mac2`, and names. Both sides compare the advertised name to the cipher they
installed and return `ErrHandshake` on a policy mismatch. A corrupted client status, final
status, or final MAC makes both ends fail; the server waits for the client's authenticated
ack before declaring success. A corrupted ack can make the server fail while the client
returns `nil` (low residual). On a malformed/truncated client field read, the server writes
its fields and a failure final/status, reads the client status/ack, and returns
`ErrHandshake`. The handshake key is `expand.ExpandWithInfo(seed, "tunnel:handshake:v1", 32)`
for `otp`/`aesgcm`, domain-separated from the OTP pads and AES key. `plain` ignores the seed
and always uses a fixed zero MAC key, so two `plain` peers with different seeds still
handshake; `otp`/`aesgcm` require a seed. `Handshake` is bounded by a configurable timeout
(default 10 s) on a `net.Conn`, and `CloseTransport` force-closes the transport to unblock
it. This fixed-width-name handshake revision is incompatible with peers that predate it; there is no version
negotiation.

## Build / test / lint

Use the `Makefile` or the Go toolchain directly:

```
go test -race ./...     # full suite under the race detector
go vet ./...            # static analysis
gofmt -l .              # list unformatted files (empty == clean)
make lint               # staticcheck + golangci-lint (the static half of the gate)
make fuzz               # six fuzz targets: FuzzExpand (./pkg/expand), FuzzPacketRoute
                        # (./pkg/packet), FuzzTunnelRoundTrip and FuzzControlFrame (./pkg/tunnel),
                        # FuzzConf (internal/conf), and FuzzHybridSeed (./pkg/seedlayer)
```

The fuzz target set and corpus are generated claims. The tree holds a
seed corpus of 428 files (pinned by TestFuzzSurface), and that test re-counts
the Makefile, the tree and `testdata/fuzz/` on every run, failing if any of
them — or this file, or README.md — disagrees.

**What the platform matrix actually proves.** Behavior is *tested* on exactly
one platform: linux/amd64 (ubuntu-latest). That single runner executes the
race suite, the fuzz targets, and the rooted trio (`cmd/burrow`, `pkg/tun`,
`pkg/packet` under sudo with `BURROW_REQUIRE_ROOT=1`, which turns
non-execution red). Every other platform entry proves *compilation and vet
only*: `make cross` builds windows/386, windows/amd64, and windows/arm64 (vet
runs on the first two) and builds — never tests — linux/ppc64le, s390x, arm,
and 386. `pkg/tun` is linux-only by build tags, and the TUN ABI fixture
(`pkg/tun/tun_abi_test.go`) pins the per-target `TUNSETIFF` constant and
netlink byte order statically on the native runner rather than executing on
each target. Read "portability matrix" as "the code compiles and vets
everywhere, the semantics are proven on linux/amd64."

### Makefile targets

| Target | Command(s) |
|---|---|
| `all` | `vet test fmt` (in order) |
| `test` | `go test -race ./...` |
| `vet` | `go vet ./...` |
| `fmt` | `gofmt -l .` then `gofmt -w .` |
| `fuzz` | six fuzz targets, 10 s each: `FuzzExpand` (./pkg/expand), `FuzzPacketRoute` (./pkg/packet), `FuzzTunnelRoundTrip` and `FuzzControlFrame` (`./pkg/tunnel`), `FuzzConf` (`internal/conf`, added during post-review hardening), `FuzzHybridSeed` (`./pkg/seedlayer`) |
| `lint` | `staticcheck ./...` then `golangci-lint run ./...` (added during the consolidated-review verification lane so CI and the local gate run one command list) |

## Status

Work was tracked in per-phase design specs kept in the source vault (`dw-sb`,
`04-projects/burrow-specs/`) and not shipped in this repo; the criterion-to-test links
are in that folder's `TRACEABILITY.md`. The record below keeps the work in chronological
order. Current state:

- **P0 hardening (done).** Frame-DoS fix (`readFrame` checks `length` before
  allocating), `gofmt` clean, `Conn` concurrency guard (split `readMu`/`writeMu`),
  `otp.SafeTransform` non-panicking path. `go test -race ./...` green, `go vet` clean.
- **aesgcm + EOF frame (done).** `aesgcm` AEAD policy registered and
  round-tripping under `-race`; random per-frame nonce inside `ct`; `CloseWrite`/`Close`
  with sticky EOF; the 9-byte header authenticated as GCM AAD; `Overhead` cached on
  `Conn`.
- **Streaming expand + cmd flags + fuzz + determinism + docs (done).**
  `expand.ExpandInto` streaming API and the `cmd/burrow` CLI are present; fuzz targets,
  a cross-version determinism test, and this documentation are present.
- **Hardening (done).** Four fix sets: the first corrects hostile `readName` lengths,
  oversized-frame drains, plain-policy empty seeds, and symmetric policy-mismatch
  detection. The second makes `Overhead()` mandatory, verifies exact `len(ct)` framing,
  authenticates the EOF frame, and makes `otp` continuous per direction. The third adds
  `NewConnWithPolicy`, policy-name length validation, handshake locking, exported
  `MaxFrame`, `--mtu` validation, error propagation, and `flag.ContinueOnError`. The
  fourth corrects docs/status and splits the fuzz
  targets. Final gate: `gofmt`/`vet` clean, `go test -race ./...` green, `make fuzz`
  exits 0.
- **First residual-hardening round (done).** Domain-separated OTP pads and handshake
  MAC key, consistent `plain` zero-key semantics, handshake timeout/force close,
  EOF-writer resilience (direct raw write, retryable `closeSent`, zero-length body
  skipped), sender-side `MaxFrame` cap, bounded oversized drains, `chunkWriter` error
  handling, corrected CLI help/cancellation, and the remaining test/documentation gaps.
  Final gate: `gofmt` clean, `go vet` clean, `go test -race ./...` green, `make fuzz`
  exits 0.
- **Second residual-hardening round (done).** Reject `Write` after
  `CloseWrite` (`ErrWriteAfterEOF`), make the EOF frame atomic and treat partial writes
  as fatal, check the `closed` transport state in `Read`/`Write`/`CloseWrite`, add
  `ListenContext`/`DialContext`, make CLI cancellation start before setup and select on
  `ctx.Done()` instead of blocking on the stdin forwarder, add optional frame read/write
  deadlines, preserve `ErrProtocol` on drain failures, close accepted/dialed connections
  on constructor errors, support role-aware policy registration for custom `otp`,
  validate `ForwardChunked` `mtu`, and clean up stale comments/docs/test names. Final
  gate: `gofmt` clean, `go vet` clean, `go test -race ./...` green, `make fuzz` exits 0.
- **Third residual-hardening round (done).** Closed the second round's review
  residuals: cancellation wins over a completed forwarder, `CloseTransport`
  races return `ErrTransportClosed`, `chunkWriter` detects short writes,
  negative timeout setters are disabled, `Names()` includes role-only
  registrations, zero-byte EOF writes are retryable, the remaining acceptance-criterion
  and CLI test gaps are covered, and stale doc claims are corrected. Final gate: `gofmt`
  clean, `go vet` clean, `go test -race ./...` green, `make fuzz` exits 0.
- **Full-review residual hardening (done).** `ExpandInto` detects
  short writes and nil writers; the handshake exchanges status bytes so both
  ends agree on success/failure; `chunkWriter` reports delivered bytes and
  surfaces short flushes; `Read` drains pending plaintext before
  `ErrTransportClosed`; `NewConn` rejects nil `ReadWriter`; seed/timeout setters
  are lock-protected; `CloseWrite` marks a flush failure as fatal; and the
  stale doc/test claims are corrected. Final gate: `gofmt` clean, `go vet`
  clean, `go test -race ./...` green, `make fuzz` exits 0.
- **Handshake wire revision (done).** The handshake uses fixed-width policy
  names and HMAC-authenticated client status, final status, and client ack bytes; a
  corrupted final status fails on both ends. Malformed/truncated client fields get a server
  failure frame so a generic `io.ReadWriter` peer does not deadlock; `Forward` rejects nil
  inputs; `expand`/`otp` constructors copy caller seed/info slices; cancellation during
  `Handshake` returns `nil` from the CLI; docs and tests are corrected. Final gate:
  `gofmt` clean, `go vet` clean, `go test -race ./...` green, `make fuzz` exits 0.
- **Port-pool hopping (done).** `pkg/tunnel/portpool.go` adds optional TCP
  port-pool transport: validated pool parsing (unique ports `1..65535`, ≤64 members),
  `ListenPoolContext` binds every member and accepts the first connection then closes
  unused listeners, `DialPoolContext` selects a member with `crypto/rand` and tries each
  member at most once with bounded fallback, and `ListenPool`/`DialPool` provide
  background-context conveniences. The CLI adds `--ports`, `--host`, and `--dial-timeout`,
  rejects `--addr`+`--ports` and Unix pools, and logs the pool plus the selected member or
  accepted listener without the seed. `Conn.LocalAddr`/`RemoteAddr` expose the underlying
  transport address. The fixed-width-name handshake and frame protocol are unchanged. Final gate:
  `gofmt` clean, `go vet` clean, `go test -race ./...` green, `make fuzz` exits 0.
- **QKD/PQC seed layering and Cobra CLI (done).** `seedlayer`
  adds ETSI 014 QKD via an injectable `KME` interface, ML-KEM-1024 PQC, and hybrid
  HKDF-SHA-384/512 seed sources with normalization, zeroization, and provenance
  records that never carry seed material. `cmd/burrow` is now a Cobra tree with
  `serve`, `dial`, and `seed-source` subcommands; Cobra is a CLI-only dependency
  exception while the library packages stay stdlib-only. The tunnel protocol is
  unchanged; one key per session; provenance is recorded without the seed.
  Final gate: `gofmt` clean, `go vet` clean, `go test -race ./...` green,
  `make fuzz` exits 0.
- **Keygen subcommand and ETSI GS QKD 014 adapter (done).**
  `etsi` speaks the standard's `enc_keys` and `dec_keys` routes over mTLS with
  exactly-one-key validation and UUID key IDs; `seedlayer` gains `Requester`
  and `QKDRequest` so the master side can mint a key and the request path
  derives the same seed as the fetch path. `cmd/burrow` adds a `keygen`
  subcommand (private 0600, public 0644, SHA-384 fingerprint to stderr) and
  request/fetch wiring for the QKD source with `--peer-sae`. Final gate:
  `gofmt` clean, `go vet` clean, `go test -race ./...` green, `make fuzz`
  exits 0.
- **Multi-session daemon (done).**
  `tunnel` gains `ServeContext` and `ServePoolContext` that keep listeners
  open and accept in a loop; a new `daemon` package adds a concurrent-safe
  session registry with max-clients and draining; and `burrow serve --daemon`
  runs as a long-running daemon with graceful shutdown. The one-shot `serve`
  path is unchanged. Final gate: `gofmt` clean, `go vet` clean,
  `go test -race ./...` green, `make fuzz` exits 0. Packet forwarding and
  rekey came in later work rounds.
- **Authenticated session establishment (done).**
  The `auth` package (`pkg/auth/auth.go` and `pkg/auth/keyring.go`) authenticates each
  client with an Ed25519 challenge-response signature and derives a fresh
  32-byte seed from an ephemeral ML-KEM-1024 exchange per session; the raw
  `tunnel` serve/dial helpers (`pkg/tunnel/raw.go`) let the daemon authenticate
  before building a `Conn`; `daemon.Session` gains `ClientID` and `AuthMethod`;
  and the authenticated handshake requires `aesgcm` unless `--experimental`. Per-session
  provenance records carry client ID, method, fingerprint, and session ID, never
  the seed. The one-shot stdio `serve` and `dial` paths are untouched.
  The authenticated mode shipped behind a `--handshake` flag (default `v1`,
  config-selected, no negotiation); the one-handshake round removed the flag and the v1 daemon mode,
  leaving one authenticated handshake. Final gate:
  `gofmt` clean, `go vet` clean, `go test -race ./...` green, `make fuzz`
  exits 0.
- **Packet data plane (done, shipped).**
  New `tun` and `packet` packages; the v2 hello gains a mode byte bound into the
  transcript; key ring entries gain `tun_ip`; `serve --daemon --tun` and
  `dial --tun` move IPv4 packets between a Linux TUN device and the
  encrypted tunnel with destination-based demux, bounded per-client queues with counted
  drops, and operator `--up-cmd`/`--down-cmd` hooks. Addressing, routes, and NAT stay
  with the operator. Rekey and keepalive, automated interface configuration (the
  `burrow up`/`down` conf path), server identity, and IPv6 dual-stack all shipped in
  later rounds. See the VPN section of `USAGE.md`.
- **Session rekey and keepalive (done, shipped).**
  Four control opcodes ride the existing frame codec (`0x02` rekey, `0x03` rekey-ask,
  `0x04` ping, `0x05` pong), each authenticated under the keys in force. A rekey is a
  fresh ephemeral ML-KEM-1024 round trip sealed under the old keys with HMAC-SHA-384
  possession proofs of the new keys, so a derivation mismatch fails closed instead of
  desynchronizing the stream; cipher switches happen only at frame boundaries. Five
  v2-only flags drive it: `--rekey` (default `1h`) and `--keepalive` (default `30s`) on
  `dial`, `--dead-timeout` (default `0`, derives `3x --keepalive`) on `dial`, and
  `--rekey-max` (default `1h`) and `--idle-timeout` (default `0`, off) on
  `serve --daemon`. The client is the only rekey initiator; the daemon asks at key age
  past `--rekey-max` or a 2^28-frame budget and evicts at twice that age
  (`state=rekey-timeout`) or on idle past `--idle-timeout`. Any rekey failure ends the
  session (`state=rekey-failed`); there is no soft abort and no retry inside the session
  (in-session rekey retry remains a non-goal; an opt-in bounded reconnect, added
  later, recovers with a fresh session). Completed
  rotations log an epoch line on each side and total on the close line as `rekeys=<n>`.
  The one-shot stdio paths are untouched. Final gate: `gofmt` clean, `go vet` clean,
  `go test -race ./...` green, `make fuzz` exits 0. See
  "Key rotation and liveness" in `USAGE.md`.
- **Automated interface configuration (done).** wg-quick-style `up`/`down`:
  the server sends a network-info record (assigned `tun_ip`, prefix, MTU) as the first
  sealed packet-mode downlink frame; `burrow up CONF` reads a wg-quick-flavored INI
  conf, runs the v2 client, and applies address/MTU/routes itself through a logged
  `ip` command runner with LIFO rollback on teardown; `burrow down CONF` deletes the
  interface idempotently (exactly one `ip` command); `up --dry-run` preflights the
  full handshake without touching the system. NAT/forwarding/DNS stay in hooks. The
  flag path is unchanged apart from the record emit and log. Root-gated
  `TestUpRealIPCommands` exercises the real `ip`/TUN path. Final gate: `gofmt` clean,
  `go vet` clean, `go test -race ./...` green, `make fuzz` exits 0. See
  "Automated VPN: up and down" in `USAGE.md`.
- **Server identity (done).** `burrow server-keygen` mints the long-lived
  Ed25519 server identity (32-byte seed
  `0600`, raw public key `0644` default `<out>.pub`, SHA-384 fingerprint to stderr, never
  the seed). The v2 auth exchange carries a 96-byte server proof (`serverPK || serverSig`
  over the domain-tagged `"burrow:auth:v2:server"` transcript), written only after the
  client's signature verifies; `ClientEstablish` verifies it before the tunnel handshake
  and before any session state — pinned mode (`--server-key`, or the required
  `[Server].ServerKey` conf key) fails closed with `auth: server identity mismatch:
  pinned <fp>, presented <fp>`, unpinned mode logs `server identity=unpinned
  fingerprint=<hex>` and is self-consistency only. The authenticated daemon now requires
  `--server-key-file`, validated before bind; the daemon logs `daemon server-key
  fingerprint=<hex>` once. Rotation is redeploy-and-restart; the one-shot stdio paths are byte-identical. Final
  gate: `gofmt` clean, `go vet` clean, `go test -race ./...` green, `make fuzz` exits 0
  (orchestrator, 2026-11-18). See "Server identity" in `USAGE.md`.
- **IPv6 dual-stack (done).** The key ring gains an
  optional `tun6_ip` per entry (canonical true-IPv6, unique across the ring, same
  strictness as `tun_ip`); the network-info record is amended in place to a 28-byte
  v2 message (`tun6_ip` 16 bytes all-zero = v6 off, `prefix6`, 3 reserved bytes; v1
  is rejected outright — no compat shim); the server demux becomes a family switch
  (`ParseIPv6Dest`, a v6 table in `Register(clientID, ip, ip6, stream)`); conf keys
  `Address6`/`AllowedIPs6` drive both roles, with `up` applying the client's v6
  `/128` and routes plus a v6 default-route guard for v6-literal endpoints and the
  server's `Address6` step before bind; the session log line always shows both
  families (`ip6=none prefix6=none` when off). The flag path and the stdio mode are
  unchanged apart from the widened record and log fields. The dual-stack end-to-end case
  is verified on
  real hardware: the root-gated `TestUpRealIPCommands` now runs the dual-stack flow
  and pins one real `ping6` through both TUN devices (client-device TX and
  server-device RX counters confirm the request rode the tunnel, not a host-local
  route). Final gate: `gofmt` clean, `go vet` clean, `go test -race ./...` green,
  `make fuzz` exits 0, rooted dual-stack test green. See
  "IPv6 dual-stack" in `USAGE.md`.
- **Operability (done).** Two operator
  surfaces for a running daemon, and no wire change. `serve --daemon --status-socket` /
  `[Daemon].StatusSocket` binds a Unix control socket — mode `0600`, bound before the
  listener serves, a stale file dial-probed and replaced, `status socket %q already in
  use` when a live daemon owns the path, the 108-byte `sun_path` limit reported as a
  clear error, still answering with `state=draining` rows through the drain window, and
  unlinked when the daemon exits — that replies to every connection with exactly one
  newline-terminated `version: 1` JSON document: server fingerprint, listening address,
  handshake, policy, client cap and count, uptime, the key ring's path, client count and
  `sha256` of the accepted bytes, and one row per session (plane, state, age, rekeys,
  plus `sent`/`recv`/`dropped` on packet rows only). `burrow status <socket>` renders it
  as a `text/tabwriter` table, `--json` passes the daemon's bytes through, and the
  unreachable-socket, undecodable-body, and over-4-MiB-body cases each print a pinned
  message and exit 1. `SIGHUP`, installed by the daemon paths only, re-reads the
  client key ring into a mutex-guarded holder: new sessions authenticate against the new
  ring and take `tun_ip`/`tun6_ip` from it, sessions of retained clients keep the
  generation they authenticated against, and a broken edit keeps the running ring and logs
  instead of killing the daemon; the `sha256` marker ties every reload line to what
  `burrow status` reports. The operability round shipped reload as new-sessions-only with no eviction;
  the one-handshake round added eviction.
  Session close lines gained `duration=<n>s`. The server identity key stays start-time
  (the server identity redeploy-and-restart rule stands), as do listen/policy/MTU/lifecycle
  knobs. Final gate (2026-11-18): `gofmt -l .` empty, `go vet ./...` clean,
  `go test -race -timeout 900s -count=1 ./...` green in every package, `make fuzz` exits
  0, `-count=3` stress over the operability suites
  (`TestStatus|TestKeyRingReload|TestSIGHUP|TestServe|TestUp|TestConf|TestDial|TestStdio`) green,
  and the root-gated `TestUpRealIPCommands` re-run green against the widened close lines.
  See "Status and reload" in `USAGE.md`.
- **Post-review hardening (done).** The 8-lane full-codebase review
  (2026-11-18) drove fifteen work items in four tracks: control frames survive a
  half-closed session, close errors stop vanishing (line-end ` err=`/` stream_err=`
  appends), `burrow up` honors its exit-code contract, accept loops survive transient
  errors, server TUN plane death is terminal and loud, dead packet sessions die honestly,
  the discarded-error sweep, uplink source-address binding (`spoofed=` counting),
  degenerate Ed25519 public keys refused, seedlayer truth (the `InsecureHTTP` gate is
  actually read and an https→http redirect is refused as a downgrade), the
  one-daemon-lifecycle package split (`cmd/burrow` split by ownership — file moves only),
  test-sufficiency fixes, CI, a hygiene pass, and deeper fuzz targets. Final gate:
  `gofmt -l .` empty, `go vet ./...` clean, `go test -race ./...` green, the rooted
  `cmd/burrow`/`tun`/`packet` run green, and `make fuzz` (4 targets) exits 0.
- **One handshake, honest exits, a service that notices (done).** The items
  shipped 2026-11-18, closed out by the phase gate. The v1 daemon auth mode and the
  `--handshake` flag are removed, so exactly one authenticated handshake exists and the
  mode is inferred from the auth flags (the retired `[Daemon].Handshake` conf key is
  rejected with a named `conf:` error; the status document keeps its `handshake` field at
  the constant `"v2"`, schema version unchanged). `completion()` no longer lets a signal
  erase an end that already happened: the shared classifier makes stdio `dial`/`serve`
  exit non-zero with the lifecycle reason or `state=truncated` when a forwarder error is
  pending, while a clean signal-stop still exits 0. Removing a client from the key ring
  now evicts: the reload diffs the ring generations and force-closes the vanished
  client's sessions with `state=evicted reason=key removed from ring`, releasing the
  transport with the authenticated EOF frame so the client exits clean. The `daemon`
  package shed its test-only `Active()` and `Session.LastActive`. Rulings closed the rest
  of the deferred list: version negotiation is declined (one version by construction), and
  the unauthenticated ML-KEM ciphertext channel stays a documented boundary rather than a
  tag an attacker with the same write access could rewrite.
- **Review outcomes landed, end to end (done, shipped 2026-11-18).** The
  gate command's review findings became tracks: bounded end-to-end `Close` and the
  shared `[Tunnel] WriteTimeout` conf key (default `0`); revocation made truthful — the
  eviction hook registers at auth success and every session re-checks the live ring
  after registering, the reload diff is keyed by the authenticated (id, key) pair so a
  rotated key evicts with `reason=key rotated` beside the removal reason, and the
  force-closes are dispatched, never serial (the eviction surface moved out of
  `daemon_run.go` into `cmd/burrow/evict.go`); secret writes became atomic `0600`
  publishes with keygen `--force` guards; the rekey/serve state machines were settled
  under one lock order (`handshakeMu → readMu → writeMu`), with rekey reservation before
  key generation, one proof-key owner, per-direction frame counters, and the pinned
  policy key; `seedlayer`/`etsi` got their conformance and identity-discipline fixes;
  ops surfaces hardened — inter-client traffic through the bounded queue, `up` route
  truth, `O_CLOEXEC` TUN fds, the status socket refusing a non-socket path, root
  conf/secret governance with hook process groups, pinned `--tun` dials
  (`--insecure-unpinned` as the escape), and the pre-auth admission budget
  `max(2×max-clients, 64)` with its counted `overloaded=` refusal line. The lane closed
  with the sanctioned file splits (`pkg/tunnel/handshake.go`, `pkg/tunnel/endpoint.go` out of
  `conn.go`), the docs-truth pass, and the lint sweep.
- **Session recovery: bounded client reconnect (shipped 2026-11-19).** The
  gate for this work landed first: the exit classifier now reads the lifecycle reason at the
  terminal decision (a session whose peer half-closed first used to log
  `state=liveness-timeout` and still exit 0), suppression is attributed per part of the
  session end so a published local failure survives a later signal, and the terminal
  rekey-failure path got real observation-gated coverage. On top of it, an opt-in
  bounded reconnect: `--reconnect <n>` (`0..1000`, default `0` is byte-identical to the
  old terminal-session behavior) and `[Tunnel] Reconnect` on the client conf, with
  flag/conf disagreement refused pre-dial and unauthenticated paths rejected; every
  reconnect is a complete fresh v2 session — auth, pin verification, handshake, and a
  new network-info record, no session-state carryover and no wire change. One
  enforcement point classifies every end: rekey failure, liveness timeout, truncated
  transport, connect failures including the *first* dial (so `up` can start before its
  server), auth refusals (logged per burned attempt), and eviction re-dial; a clean
  server EOF or an operator signal exits 0; a pinned server-identity mismatch is
  terminal, fail closed. Backoff is fully jittered 1 s to 30 s with the consecutive
  counter reset by any session that survives 600 s, and exhaustion exits 1 carrying the
  last failure. The packet plane tears the interface down with the existing LIFO
  rollback and rebuilds it from the new record between sessions (absent during the gap,
  so a reassigned `tun_ip` is correct by construction); stdio suspends stdin draining
  across the gap so the upstream pipe sees backpressure, not swallowed bytes. The three
  `reconnect …` log lines are byte-pinned and key-material-free. Final gate:
  `gofmt -l .` empty, `go vet ./...` clean, `go test -race -count=1 ./...` green twice,
  `cmd/burrow -count=2`, the rooted `cmd/burrow`/`tun`/`packet` trio at `-count=2`,
  `make fuzz` (5 targets) exits 0; the wire-freeze sweep shows only sanctioned
  non-byte changes (`auth` acceptance blocklist, `packet` internal typed atomics).

- **Review-driven hardening in seven lanes (shipped 2026-11-19).** The
  consolidated review (73 findings) was triaged into buckets; seven lanes closed
  the hardening bucket in dependency-ordered waves, each reconciled under a merged gate.
  The first lane rebuilt packet admission — reserve, decide, activate — so capacity, duplicate-IP,
  and eviction decisions are final before the netinfo record is written; a downlink
  stream-write failure now ends the session while packet-local framing failures stay
  counted drops; detached readers lose routing authority before their table claim is
  reusable; queue retirement is serialized against producer admission with final counters
  before the close line; MTU is bounded 1..65535 pre-bind and the netinfo version byte is
  validated before record width (a real v1 record refuses promptly, writer intact). The
  second lane
  gave the daemon one termination owner: a single daemon-owned stdin reader with
  cancellable per-session delivery, a stop-accepting/forced-cancel context split that
  makes `--shutdown-timeout` real, cancellation priority through monitor join, an explicit
  handshake-completion marker so evictors pick the sanctioned close, SIGHUP consumed
  through teardown, ring swap + eviction dispatch recorded before any log write, and
  key-age advancing only on completed epochs. The third lane pinned state identity: TUN links are
  deleted by ifindex so a same-name replacement survives an old handle, stop-I/O is
  separated from destroy so `--down-cmd` runs against a live interface and only after
  setup completed, route guards carry the next hop and the connected socket's resolved
  endpoint, and the status socket binds an abstract-namespace ownership token before
  touching the path. The fourth lane hardened the tunnel core: fixed-seed OTP listeners refuse at
  config time, graceful close is bounded independently of the mutable write deadline,
  zero-progress retries happen only at header start, incomplete drains are terminal, the
  volume rekey limit is scheduled independently of keepalive, `Rekey` reports success only
  on committed reservation, abort paths erase owned secret buffers, and close completion
  is published separately from close start. The fifth lane made the tree portable: per-arch
  `TUNSETIFF`, `binary.NativeEndian` netlink encoding, compiler-proven unix/non-unix
  splits, identity-based fd-inheritance pins, and a `make cross` + CI matrix. The sixth lane unified
  configuration: strict ring grammar (duplicate/case-variant/unknown keys) fed to one
  byte-based loader shared by startup and reload — read-only ring dirs now reload —
  negative conf durations refused, auth/status cancellation on the raw socket, evidence
  files refuse symlinks and special files, https KME requires a pinned CA unless system
  roots are explicitly opted into, and keypair staging rolls the second publish back. The seventh lane
  closed verification: `make lint` + CI lint steps, a CI root axis that fails when it did
  not run (`BURROW_REQUIRE_ROOT=1`), fuzz target/corpus counts generated from the tree with
  a real `FuzzExpand` oracle, a skip→fail audit, a timing-free exit-class e2e subtest,
  multi-block `expand` goldens in the freeze list, and an eviction pin that accepts both
  sanctioned close shapes with an exactly-one-line assertion — which resolved the last
  known load flake (root cause: under load the eviction of a still-handshaking session
  legitimately emits the handshake-interrupt close shape). Final gate at `dd6f916`:
  `make lint` and `make cross` exit 0, `go test -race -count=1 ./...` green twice,
  `cmd/burrow -count=2`, the rooted trio at `-count=2` plus a `BURROW_REQUIRE_ROOT=1`
  proof, `make fuzz` fully green, and 30× keyring-reload plus the full rooted race trio
  passing under full spinner load; the wire-freeze sweep (incl. `pkg/expand/expand.go`) is
  byte-format-clean.

### Known limits (not bugs, by design)

- **One key per seed — per session, and now per epoch.** `aesgcm` derives its AES key
  from the seed only, so a frame captured in one session decrypts in another on the same
  seed (no forward secrecy). v2 sessions carry a fresh ephemeral ML-KEM-1024 seed, and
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
  unchanged since it was first recorded). The wire format is frozen for
  compatibility, so this is accepted risk, not a defect: the ID is not a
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
