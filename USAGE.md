---
type: usage-guide
project: burrow
created: 2026-11-16
updated: 2026-12-12
status: current as of 2026-12-12
tags: ["#burrow", "#usage", "#cli", "#qkd", "#pqc", "#tunnel"]
---

# burrow usage

burrow is a Go module with two halves:

- A **library**: deterministic seed expansion (`expand`), a one-time-pad transform (`otp`), a framed encrypted tunnel (`tunnel`), optional seed sources (`seedlayer`), an ETSI GS QKD 014 client (`etsi`), client authentication and server identity (`auth`), a Linux TUN device (`tun`), and an IPv4 packet framing and forwarding engine (`packet`).
- A **CLI**: `burrow`, a Cobra command that forwards stdio through an encrypted point-to-point connection and derives its seed from a file, a QKD key, an ML-KEM-1024 shared secret, or a hybrid of both. With `--tun` it also carries IPv4 packets from a Linux TUN device (see [VPN / packet plane](#vpn--packet-plane)).

This guide covers the CLI end to end. For package internals, see `README.md`, `pkg/tunnel/README.md`, and `PROJECT-OVERVIEW.md`.

## Build

From the repository root:

```bash
make build          # stamped build -> ./burrow (version and commit from git)
```

Or with the plain toolchain:

```bash
go build -o burrow ./cmd/burrow
```

The binary is `burrow`. `go run ./cmd/burrow` works too. `make dist`
cross-compiles the same stamped build into `dist/`, and `make build` passes
`-trimpath` so the recorded file paths do not depend on the build machine.

`burrow --version` reports the stamp:

```
$ burrow --version
burrow version 1a2b3c4 (commit 1a2b3c4)
```

The version is `git describe --tags --always --dirty`. The repository has no
release tags yet, so that resolves to the short commit sha and both halves
show the same value until the first tag is cut; a tree with uncommitted changes
adds `-dirty`. A build made with a bare `go build` (or `go test`) carries no
stamp at all and says `burrow version dev`. The daemon writes the same stamp at
the end of its `daemon serving …` startup line, so a log line identifies the
build that produced it.

The library packages (`expand`, `otp`, `tunnel`, `daemon`, `seedlayer`, `etsi`, `auth`, `tun`, `packet`) are stdlib-only. The CLI uses Cobra, a deliberate CLI-only dependency exception.

## Command tree

```
burrow
  serve        Listen for a tunnel connection
  dial         Connect to a tunnel and forward stdio
  seed-source  Derive a seed from QKD, PQC, or hybrid material
  keygen       Generate an ML-KEM-1024 keypair
  identity-keygen  Generate a client identity for the v4 handshake
  server-keygen    Generate the Ed25519 server identity
  up           Bring up a VPN from a conf file (client or daemon, foreground)
  down         Take the conf's TUN interface down
  status       Ask a running daemon who is connected (reads its status socket)
  preflight    Validate a client key ring before a daemon loads it (read-only)
  check        Read-only offline check of a conf, key ring, or pin file (exit classes 3/4/5)
  export       Export a client's public bundle from its master seed (offline)
```

Help goes to stderr. `burrow --help` and `<command> --help` print the flags.

## Quickstart: a static seed over TCP

1. Put 32 random bytes in a file:

```bash
head -c 32 /dev/urandom > seed.bin
chmod 600 seed.bin
```

2. Start the server:

```bash
./burrow serve --addr 127.0.0.1:9000 --policy aesgcm --seed-file seed.bin
```

3. Start the client on another terminal or host:

```bash
./burrow dial --addr 127.0.0.1:9000 --policy aesgcm --seed-file seed.bin
```

Both sides need the same policy and the same seed. `serve` listens, `dial` connects, and each forwards its stdin through the tunnel to the peer's stdout.

### Where the seed can come from

| Source | Flag | Notes |
|---|---|---|
| Raw file | `--seed-file PATH` | preferred; mode 0600 recommended |
| Hex string | `--seed HEX` | legacy; visible in the process table |
| Environment | `SEED_ENV` | raw bytes; overrides `--seed` |
| QKD key | `burrow seed-source --source qkd` | ETSI GS QKD 014 |
| PQC shared secret | `burrow seed-source --source pqc` | ML-KEM-1024 |
| Hybrid | `burrow seed-source --source hybrid` | QKD + PQC through HKDF |

On the one-shot stdio path, `serve` and `dial` never fetch QKD or PQC material themselves. They read a seed file produced by `seed-source`. That is the one-shot stdio path: an authenticated session (`serve --daemon`, or a `dial` with an identity) takes its seed from the per-session exchange and rejects `--seed`, `--seed-file`, and `SEED_ENV` outright. An authenticated session can additionally run the optional QKD session path (see [QKD session path](#qkd-session-path)): the connecting side mints its key from a key file (`dial --qkd-file`) and the daemon fetches it by key ID (`serve --qkd-api`). That path is independent of the one-shot `seed-source` surface above — it carries QKD material inside an authenticated exchange, not a seed file.

## Choose a policy

| Policy | Cipher | Overhead | Seed required |
|---|---|---|---|
| `plain` | identity | 0 | no |
| `otp` | XOR with a continuous role-aware pad | 0 | yes |
| `aesgcm` | AES-256-GCM, random 12-byte nonce per frame | 28 | yes |

`--policy` selects the cipher; the default is `aesgcm`, on the one-shot stdio path as well as on authenticated sessions. `aesgcm` is the only CNSA 2.0 profile, and a partial one: it is the CNSA 2.0 key-establishment/symmetric profile only — the HMAC-SHA256 tunnel-key expansion and the ML-DSA-87/Ed25519 hybrid signatures are outside the CNSA 2.0 claim. `otp` and `plain` are not CNSA 2.0 at all. The opcode byte is authenticated under `aesgcm`; under `plain` and `otp` it is cleartext. On the one-shot path an explicit `--policy otp` warns at startup: the seed file is single-use material — the pad is one-time, so two sessions on one pad are two-time-pad on the same key material. The replay cost is historical: every handshake this build performs — a v4 daemon session and the one-shot stdio hello alike — expands its pads from a root salted with both handshake nonces, so sessions against one seed get distinct pads, and a fresh seed from `burrow seed-source` remains good practice rather than a correctness requirement.

`--mtu N` caps plaintext per frame. `0` means no explicit cap (`io.Copy` chunking). A positive value is validated against `MaxFrame` minus the cipher overhead.

## Single address or port pool

### Single address

```bash
./burrow serve --addr 127.0.0.1:9000 --policy aesgcm --seed-file seed.bin
./burrow dial  --addr 127.0.0.1:9000 --policy aesgcm --seed-file seed.bin
```

### TCP port pool

```bash
./burrow serve --ports 4000,4001,4002 --host 127.0.0.1 --policy aesgcm --seed-file seed.bin
./burrow dial  --ports 4000,4001,4002 --host 127.0.0.1 --policy aesgcm --seed-file seed.bin
```

Rules:

- `--addr` and `--ports` are mutually exclusive.
- `--ports` requires `--net tcp`; `--net unix` rejects a pool.
- Ports must be unique, in `1..65535`, and the pool is capped at 64 members (16 in daemon mode).
- The server binds every member, accepts the first connection, then closes the unused listeners.
- The client picks a member with `crypto/rand` and tries each member at most once, bounded by `--dial-timeout` (default 10 s).
- A pool is obscurity against a one-port sniffer, not cryptographic secrecy. An attacker watching every member still sees the session.
- One pool invocation serves one session. A repeated-session loop needs a new key per session.
- In daemon mode the pool keeps every listener open and serves repeated sessions; see [Daemon mode](#daemon-mode).

### Unix transport

```bash
./burrow serve --net unix --addr /tmp/tunnel.sock --policy aesgcm --seed-file seed.bin
./burrow dial  --net unix --addr /tmp/tunnel.sock --policy aesgcm --seed-file seed.bin
```

`--ports` is rejected with `--net unix` because Unix transports use paths, not ports.

## Daemon mode

`serve` is one-shot by default: it accepts one connection, forwards it, and exits.
`--daemon` turns `serve` into a long-running service that accepts many clients at
once, keeps its listeners open, and shuts down gracefully.

```bash
./burrow serve --daemon --addr 127.0.0.1:9000 \
  --client-key-file clients.json --server-key-file /etc/burrow/server.key
```

A daemon is always authenticated: `serve --daemon` requires `--client-key-file` and
`--server-key-file`, and rejects `--seed`, `--seed-file`, and `SEED_ENV` (see
[Authenticated sessions](#authenticated-sessions-v4)).

| Flag | Default | Meaning |
|---|---|---|
| `--daemon` | off | run as a long-running daemon instead of a one-shot serve |
| `--max-clients N` | 64 | maximum concurrent sessions; `0` means unlimited |
| `--shutdown-timeout D` | 10 s | how long to wait for active sessions to drain before force-closing them |
| `--status-socket PATH` | unset (off) | Unix control socket that answers `burrow status`; requires `--daemon` (see [Status and reload](#status-and-reload)) |
| `--client-to-client` | off | forward client-to-client packets straight to the destination client's queue instead of writing them to the server TUN (netfilter/routing decides); requires `--daemon` (see [VPN / packet plane](#vpn--packet-plane)) |
| `--stdio-multi` | off | allow more than one concurrent stdio session; the default refuses the second with `reason=stdio-single-session` (see [Daemon mode](#daemon-mode)); requires `--daemon` |

In daemon mode the daemon binds the listener (or pool), accepts in a loop, and runs
each accepted connection in its own goroutine. A session that ends or fails is closed
and logged; the daemon keeps serving the other clients.

Every accepted connection runs a full ML-KEM-1024 handshake *before* `--max-clients`
can apply, so the daemon also bounds the pre-auth work: at most
`max(2×--max-clients, 64)` handshakes are in flight at once. Past that budget a connection is refused before the server spends a
keygen on it — one counted log line and the socket closes:

```
session=<id> remote=<addr> policy=<policy> state=rejected overloaded=pre-auth handshake budget pending=<n> limit=<n>
```

The slot is released the moment the session is admitted to the registry, so
steady-state sessions hold no handshake slot: `--max-clients` bounds live sessions,
the budget bounds only in-flight handshakes, and a refused connection costs neither
a keygen nor a `--max-clients` slot. Because `--auth-timeout 0` would remove the only
timer that retires a stalled pre-auth handshake, a daemon refuses it; the one-shot
stdio `serve`/`dial` still allow `0`, where there is no accept flood.

Two bounds sit on top of that budget. The **per-source cap** (4 pending handshakes
per remote /32 in the v4 family and /64 in the v6 family) keeps a single flooding
host from freezing the global budget: a source over its cap is refused as
`reason=per-source` without consuming a global slot, and the global default stays
64. The **hello deadline** (~2 s) bounds only the client's hello — version/idLen/
clientID/mode — before the exchange begins; after the server's first write the
socket runs on the operator-configured `--auth-timeout`, so the hello window is
distinct from and tighter than the overall exchange bound. An idle connection past
the hello window is refused as `reason=hello-deadline`.

**Stdio tenancy.** A daemon serving stdio sessions holds **one** stdio session at
a time by default (the 2026-12 review ruling on stdio tenancy): a second concurrent stdio session is refused with
`state=rejected reason=stdio-single-session` before any keygen, and the refusal is
counted in the `refusals` counter. Both sessions would share one stdin and one
stdout, so an accidental second session would cross-inject every byte into every
other session's stream. `--stdio-multi` opts into the prior behavior: concurrent
stdio sessions flow as they did before (no new accounting). The flag is refused
without `--daemon`. Note `--stdio-multi` is a flag-only knob: the conf path (`up`)
has no equivalent key and always runs the single-session default.

On `SIGTERM` (or cancellation) the daemon stops accepting, marks its sessions as
draining, waits up to `--shutdown-timeout` for them to finish, then closes the
listeners and exits. Sessions still running when the timeout expires are closed.

Session lifecycle is logged to stderr: a line on session start, a line on session
stop, and a line when a session moves to draining. The logs carry the session ID; they
never carry the seed. Every stop line ends with `duration=<n>s`, the handler lifetime
in whole seconds including the handshake, so connection churn is readable from the log
alone. The start line also carries `pinned=<true|false>` — the daemon's observation
that the client asked for its identity presentation to be omitted (a full-bundle pin);
an element-pin, fingerprint-pin, or unpinned client reads `pinned=false` (disclosure,
not enforcement). A daemon started with `--status-socket` also answers `burrow status` while it
runs, and stays answerable throughout the drain window (see [Status and reload](#status-and-reload)).

A port pool in daemon mode keeps every pool listener open across sessions and accepts
from any of them, instead of closing the unused listeners after the first session.
Such a pool is capped at 16 members to bound file descriptors.

Without `--daemon`, `serve` is unchanged: one connection, one session, then exit.

## Authenticated sessions (v4)

`serve --daemon` is the authenticated daemon: the client proves a post-quantum identity — an ML-DSA-87 + Ed25519 hybrid bundle derived from one 32-byte master seed — and the server presents its own full identity bundle, which the client verifies against its pin. The legacy `--handshake` flag was removed: a daemon is always authenticated. The one-shot (non-`--daemon`) `serve`/`dial` stdio path keeps its legacy seed-protocol behavior and permanently speaks protocol v3 there; the identity exchange never runs on that path.

Authenticated sessions speak protocol **v4**, on both stages: the auth hello's first byte is `0x04` and its suite-flags byte declares the key-agreement suite — `0x01` by default (ML-KEM-1024 with the ML-DSA-87 + Ed25519 hybrid identity pair; always admitted), or `0x02` when the client opts into the hybrid suite (ML-KEM-1024 plus X25519, admitted only within the daemon's own policy: the suite allowlist and the minimum-security floor) — the tunnel key-confirmation hello is prefixed `0x04`, the client's signature pair covers a transcript that includes the server's presented identity, and the session seed derives under the info label `burrow:session:v4`. There is no negotiation anywhere on this path: the first wire byte declares the version and the suite byte declares the suite, so a v4 client never downgrades and never retries at a lower suite — an echo that mismatches the declared suite flags, or one that clears a demanded chaining bit, ends the session as a protocol violation. The per-version derivation is strict: a shared secret never yields the same handshake key or seed under different version labels.

Protocols **v2** and **v3** are the historical authenticated protocols: v3 remains the permanent protocol of the one-shot stdio `serve`/`dial` seed path (there is no identity exchange there), and v2 exists only in past tense and in migration history. A current daemon refuses a pre-v4 hello on the auth stage with the cleartext line `burrow: need protocol v4` (raw close after the reason) and on the tunnel handshake stage with `burrow: need tunnel protocol v4` (FIN then close after draining the rest of the peer's hello). The old `[Daemon] LegacyV2` migration window is gone: see [The retired LegacyV2 key](#the-retired-legacyv2-key). A peer that demands an unregistered suite (any suite-flags value other than `0x01` or `0x02`, including reserved or demand bits) is refused locally with `auth: protocol violation: suite 0x03 not implemented, want 0x01` naming the observed byte; the hybrid suite `0x02` is admitted only within the daemon's own policy (an unadmitted suite is refused with the reason `burrow: suite not on allowlist`, and a declared suite below the daemon's minimum-security floor with the reason `burrow: below minimum security`, which names the policy rather than the suite); a build running with FIPS 140 mode enforced refuses the hybrid suite on the wire with `burrow: suite 0x02 not in fips` and refuses hybrid configuration at start-up — a client `Suite = hybrid`, an allowlist entry, or a minimum-security floor selecting it — before any socket opens, naming suite and mode: `burrow: suite 0x02 (hybrid) is not available in fips140-only mode`. See [`UPGRADING.md`](./UPGRADING.md) for the operator upgrade and rollback sequence.

The two planes differ in what they authenticate, and there is no middle ground. The one-shot stdio `serve`/`dial` pair runs on a seed both sides hold in advance: there is no identity exchange, no server proof, and no key negotiation — a peer that has the seed *is* the peer, and nothing on the wire says more than that. `otp` and `plain` add no integrity on top of that: `otp` is XOR with a derived pad and `plain` is the identity transform, so under both the frame opcode is cleartext and an on-path attacker can flip or replay frames without either side noticing (`aesgcm` is the only policy that authenticates every byte it carries).

| Flag | Default | Meaning |
|---|---|---|
| `--experimental` | off | allow `otp`/`plain` on authenticated sessions |
| `--auth-timeout D` | 10 s | bounds the identity/KEM exchange after the hello window (~2 s, always on); `0` disables the bound and is refused in daemon mode |
| `--client-key-file PATH` | — | server key ring; required for `serve --daemon` |
| `--server-key-file PATH` | — | path to the 32-byte server identity seed produced by `server-keygen`; the daemon derives its full v4 identity bundle (ML-DSA-87 + Ed25519) from it; required for `serve --daemon` |
| `--client-id ID` | — | client identity; required for an authenticated `dial` |
| `--identity-file PATH` | — | path to the 32-byte client identity master seed produced by `identity-keygen`; the client derives its v4 identity bundle (ML-DSA-87 + Ed25519) and its hybrid signature pair from it; required for an authenticated `dial` |
| `--server-key PATH` | — | pinned server identity: a file holding the raw 32-byte Ed25519 element of the server's v4 identity bundle (the `server.key.pub` that `server-keygen` writes); required for an authenticated `dial`, stdio or `--tun` (or pass `--insecure-unpinned`) |
| `--insecure-unpinned` | off | allow an authenticated dial without `--server-key`, trusting an unauthenticated server identity on the path |
| `--reconnect N` | `0` | after a failure end, establish up to N fresh sessions with 1s..30s jittered backoff; `0` ends the process on the first failure. Flag path: `dial` (authenticated) only; the conf path is `up` ([Bounded reconnect](#bounded-reconnect)) |

Rules (each is a validator in `runTunnel`, run before any network I/O). The quoted text below is the validator's message; these errors carry the `burrow: ` prefix inside themselves, so the terminal line reads `burrow: burrow: <message>`:

- A session is authenticated when `--daemon` is set, or the side supplies `--client-key-file`, `--client-id`, or `--identity-file`; a `dial` with none of them stays a legacy stdio dial.
- An authenticated `dial` needs both halves of the client identity: without `--client-id` it fails with `authenticated dial requires --client-id`, without `--identity-file` with `authenticated dial requires --identity-file`.
- `serve --daemon` requires `--client-key-file` and `--server-key-file` (`serve --daemon requires --client-key-file`, `serve --daemon requires --server-key-file`); the requirement is checked before the listener binds, so a missing key never leaves a half-started daemon (see [Server identity](#server-identity)).
- Auth flags on a one-shot `serve` are an error, so a legacy peer cannot silently ignore them: `auth flags (--client-key-file, --client-id, --identity-file) require --daemon`.
- The server-identity flags name themselves: `--server-key-file requires --daemon` on a one-shot `serve`, and `--server-key requires --client-id and --identity-file` on an unauthenticated `dial`.
- Authenticated sessions default to `aesgcm` when `--policy` is not set. An explicit `otp` or `plain` fails with `policy "otp" requires --experimental with authenticated sessions` until `--experimental` is given.
- Authenticated sessions reject a static seed: `--seed is not allowed with authenticated sessions`, likewise `--seed-file` and `SEED_ENV`; the session seed comes from the exchange.
- The five lifecycle flags (`--rekey`, `--keepalive`, `--dead-timeout`, `--rekey-max`, `--idle-timeout`) also require an authenticated session: `lifecycle flags require authenticated sessions (--rekey --keepalive --dead-timeout --rekey-max --idle-timeout)`.
- `--auth-timeout` must be non-negative.
- A daemon must keep its pre-auth bound: `--daemon` with `--auth-timeout 0` is refused, by the CLI validator and again inside the daemon constructor with byte-identical text: `burrow: --daemon requires --auth-timeout > 0: a zero timeout removes the only bound on pre-auth handshakes (stdio serve/dial still allow 0)`.
- `--reconnect` requires an authenticated client: on an unauthenticated `dial` it fails with `burrow: --reconnect requires an authenticated session`, and the flag is registered on `dial` and `up` only — `up` with a `[Daemon]` conf takes the listening role and is refused with `burrow: --reconnect requires a client role (dial with auth, or up with a [Server] conf)`. The value must be in `0..1000`: `burrow: --reconnect must be 0..1000, got <n>`. All of these are refused before any network I/O (see [Bounded reconnect](#bounded-reconnect)).

### Client identity and the server key ring

The client proves identity with a hybrid challenge-response signature — an ML-DSA-87 signature and an Ed25519 signature sent as one pair (4,691 bytes) — over the SHA-384 digest of a transcript that includes the server's presented identity, tagged `burrow:auth:v4:client`, so the proof of possession is valid only in a session with that exact server identity. A client ID is 1–64 bytes. The server pins the client's identity bundle in a JSON key ring (shape v2):

```json
{"clients":[{"id":"alice","alg":"ml-dsa-87+ed25519","public_key":"<hex>"}]}
```

`public_key` holds the client's full 2,624-byte v4 identity bundle as 5,248 lowercase hex characters, and `alg` must read `ml-dsa-87+ed25519`: an entry missing it is refused (`auth: v2 key ring entry "<id>": missing required "alg"; this build admits only "ml-dsa-87+ed25519"`), and an entry naming any other algorithm is refused the same way, naming the entry. A pre-v4 (v1) ring document is refused too, by name (`auth: parse key ring: client "<id>": v1 ring — expected alg "ml-dsa-87+ed25519", expected 2,624-byte bundle, got <size>-byte key`). `burrow preflight clients.json` checks the ring's shape and keys before a daemon loads it.

Create a client identity:

```bash
burrow identity-keygen --id alice --out alice.key --public-key-file alice.pub
```

`--out` holds the 32-byte identity master seed (mode 0600, never printed); `--public-key-file` holds the derived v4 identity bundle — ML-DSA-87 public key + Ed25519 public key, 2,624 bytes — as 5,248 lowercase hex characters (mode 0644). That bundle hex is exactly the `public_key` value for `clients.json`. The command is offline: it fetches nothing and opens no socket. The SHA-384 fingerprint of the bundle prints to stderr as `id=<id> fingerprint=<hex>`. The daemon loads the ring at startup and re-reads it on `SIGHUP`, so adding or revoking a client is an edit plus `kill -HUP` — no restart (see [Reloading the key ring with SIGHUP](#reloading-the-key-ring-with-sighup)). The assignments an entry carries (`tun_ip`, `tun6_ip`) follow the same rule: a new session reads them from the ring generation it authenticated against, and a session already running keeps the address it was given.

All three keygens — `identity-keygen`, `server-keygen`, and `keygen` — refuse to overwrite an existing target without `--force`: `burrow: <path> already exists; pass --force to overwrite`. `identity-keygen` names what is at stake when it can — over a readable existing seed the refusal prints the identity that would be destroyed: `burrow: <path> already holds identity fingerprint=<hex>; pass --force to overwrite`. Every generator also requires its output destinations to differ: two targets that name the same file — the same cleaned path, or, when both exist, the same inode, which catches symlink and hardlink aliases — are refused before anything is generated or fetched, so a refused run generates no key and leaves every file untouched: `burrow: <flagA> and <flagB> name the same file ("<pathA>" and "<pathB>"); the destinations must differ`. `seed-source` enforces the same rule over its whole write plan: `--out` and `--evidence-file` may not name each other or any file the invocation reads for its role (the ML-KEM key or ciphertext the seed is derived from), and the check runs before the fetch — a refusal neither reaches the key management entity nor truncates a file. The writes themselves are atomic and mode-safe: the seed lands at `0600` through a sibling temp file in the target's directory with no write-then-chmod window, and the publish refuses rather than follows an existing symlink. `identity-keygen` and `server-keygen` also carry a sanctioned in-place path: `--rotate` generates a new key, publishes it to the same destinations, and keeps each previous file as `<path>.bak` — the backup is taken before anything is written, so a rotation that cannot back up destroys nothing — and `--rotate` with `--force` is refused because rotation already owns the in-place path. `--validity` takes a Go duration, the same grammar the conf file documents (`8760h` is one year; there is no `d` suffix), and prints the resulting `not_after=<RFC3339>` on the keygen result line: generation is offline and writes no ring entry, so that timestamp is what the operator records as the new entry's `not_after`.

### Per-session key

Each session runs an ephemeral ML-KEM-1024 exchange: the server sends a fresh encapsulation key and a 32-byte challenge, the client encapsulates and signs with its hybrid pair, and both derive a fresh 32-byte session seed with HKDF-SHA-384 under the info label `burrow:session:v4`. The derivation is domain-separated per protocol version, so sessions under different version labels can never share a seed or a handshake key from the same shared secret. On suite `0x02` (the opt-in hybrid) the seed's input keying material is the ML-KEM-1024 handshake secret followed by the X25519 shared secret in the fixed order, with no separators, specified by [`PRDs/pq-wire-contract-2026-12-09.md`](./PRDs/pq-wire-contract-2026-12-09.md) §5 — the same assembly, extended with the previous session seed, feeds every chained rekey of a hybrid session. The X25519 member is a hedge against a classical break of ML-KEM, not a second quantum backstop. There is no static ML-KEM key file; the server discards its ephemeral keypair per session. Two sessions never share a seed. A QKD-sourced session derives under a distinct label (`burrow:session:v4:qkd`) with the fetched QKD key appended last (contract §5); see [QKD session path](#qkd-session-path).

### Server identity

The v4 exchange also proves *which machine* is on the server end. After the server verifies the client's signature pair, it sends a 4,691-byte identity proof — a hybrid signature pair (ML-DSA-87 signature + Ed25519 signature) over the SHA-384 digest of the server-tagged v4 transcript (tag `burrow:auth:v4:server`) — inside the auth exchange, and when the identity presentation travels it arrives as the server's full 2,624-byte bundle (ML-DSA-87 public key + Ed25519 public key): the client checks that bundle against its pin and verifies both signatures against it, so the identity a client bound is exactly the identity the server proved. The proof is verified **before the tunnel handshake and before any session state exists**: a server that cannot prove its pinned identity never gets a session. The one case where the bundle does not travel is a client holding exactly one full-bundle pin: it asks the server to omit the presentation, and the same bundle then binds the transcript hash without touching the wire (see [Server identity](#server-identity) pin shapes below). The proof never feeds seed derivation; it authenticates, it does not encrypt.

Create the server identity once on the daemon host (the command is offline):

```bash
burrow server-keygen --out /etc/burrow/server.key
```

`--out` holds the 32-byte private master seed (mode 0600, never printed); the v4 public bundle (ML-DSA-87 public key + Ed25519 element, derived from the seed) is what the daemon presents and clients verify. The bundle's 32-byte Ed25519 element is written next to it as `/etc/burrow/server.key.pub` (raw 32 bytes, mode 0644; override the path with `--public-key-file`) — that element is what `--server-key`/`[Server] ServerKey` pins. The SHA-384 fingerprint of the whole bundle is printed to stderr as `server-key fingerprint=<hex>` — the same value the daemon logs and the client verifies; existing files are refused without `--force`.

The daemon supplies the seed on every authenticated path: `serve --daemon` requires `--server-key-file /etc/burrow/server.key`, and `[Daemon].ServerKeyFile` is a required conf key. At startup the daemon logs `daemon server-key fingerprint=<hex>` once.

Pin semantics on the client — the client holds its trust anchor in exactly one of four shapes:

- **Element pin** (`dial --server-key /etc/burrow/server.key.pub`, or `[Server] ServerKey` in the conf): the pinned file holds the raw 32-byte Ed25519 element of the server's bundle. The server presents its full identity bundle on the wire (an element-pin client never asks for omission — the bundle must travel for the element to be checked against it); the presented bundle's Ed25519 half must equal the pinned element, and the hybrid signature pair must verify against the presented bundle. A different key with a valid signature is still a mismatch: the client exits with `auth: server identity element mismatch: pinned <fp>, presented <fp>` before the tunnel handshake, where both values are SHA-384 fingerprints of the respective Ed25519 elements. Every session logs `server identity=verified fingerprint=<hex>`. There is no known-hosts file.
- **Bundle pin file** (`[Server] Pin = /etc/burrow/server.pins`, conf path only): a file of full server identity bundles, verified byte-for-byte against every live entry (format below). With exactly one live entry the client asks the server to *omit* the identity presentation from the handshake and verifies the handshake binding against that one pinned bundle — a smaller handshake and no wire exposure of the identity. With several live entries the presentation stays on and the presented bundle must equal any one entry byte-for-byte (a rotation window: pin the old and the new bundle together and either server answers). Expired entries are skipped; a file whose every entry has expired is refused by name.
- **Fingerprint pin** (`[Server] TrustedFingerprints = <96-hex>[, <96-hex>...]`, conf path only): inline SHA-384 fingerprints of accepted bundles, no bundle bytes on the client. The presentation is therefore required on the wire, and the presented bundle's fingerprint must equal one of the listed fingerprints (the bundle itself is then trusted for the signature check the same way the element pin trusts its element).
- **Explicit opt-out** (`dial --insecure-unpinned`, or `[Server] InsecureUnpinned = true` in the conf): the client only checks that the signature is valid for the key *presented* — self-consistency. A MITM with its own identity key terminates the session and the client cannot tell. Each session logs `server identity=unpinned fingerprint=<hex>` so an operator can notice; that log line is the whole detection affordance, not an authentication guarantee.

The three pin sources (`ServerKey`, `Pin`, `TrustedFingerprints`) are mutually exclusive: a conf setting two of them refuses at load with `conf: <file>: [Server] pin sources <a> and <b> are mutually exclusive; set at most one`. `InsecureUnpinned = true` cannot ride on a pin either — combining the opt-out with any pin source is a load-time refusal, so a conf never claims both postures at once.

- **Required for every authenticated dial**: an unpinned authenticated dial — stdio or `--tun` — is refused at dial time — `burrow: an authenticated dial requires a pinned server identity: pass --server-key PATH, or --insecure-unpinned, or set [Server] InsecureUnpinned = true in the client conf`. On the conf path the same rule holds at load: a client conf with no pin source and no opt-out is refused before anything dials. The packet plane was the original reason (a stranger assigns the client's addresses and carries all of its traffic), but an unpinned stdio session is just as exposed: every byte goes to whoever answered. The flag opts out for one dial; the conf key opts out as a standing decision.
- **What the daemon can see (`pinned=`)**: a daemon observes only what the handshake shows, not what the client verified. `pinned=true` in the daemon's startup line and status document means the client asked for the identity presentation to be omitted — which only a full-bundle pin does. An element-pin, fingerprint-pin, or unpinned client is all reported `pinned=false`, because none of them lets the server see a verification. It is disclosure of the daemon's observation, never an enforcement or a security verdict.
- **Reconnect keeps the first pin**: within one client process the first session's server fingerprint is the pin for every later attempt. A reconnect attempt that presents a different fingerprint ends the client with `burrow: server identity changed between sessions: first session saw <fp>, this attempt presented <fp>` (exit 1) instead of tunnelling onto a different machine. With `--server-key` the pin file is loaded once at the first session, so a pin-file swap mid-run cannot fire this check — it only fires when a reconnect attempt presents a different server fingerprint than the first session did. With `--insecure-unpinned` it is the trust-on-first-use bound that pins an otherwise unpinned process. This in-process cross-session pin is specific to the `dial` flag path, which otherwise learns the server's identity only from what each session presents; the conf path (`up`) verifies every session against whichever pin source the conf names (`ServerKey`, `Pin`, or `TrustedFingerprints`) and trusts the configured pin. That asymmetry is intentional (ruled): on the conf path the configured pin is the source of truth for each session, so no in-process memory is needed to enforce it.
- **DNS-resolved endpoints pin the fingerprint, not the name**: an `Endpoint` written as a hostname is resolved at dial time, and the pin is the SHA-384 of the server's presented identity bundle — never the name. A later attempt (a reconnect, or a fresh process) may resolve the name to a different machine; the fingerprint check is what refuses that re-resolve, by ending the client with the identity-changed error rather than tunnelling onto a new host. An operator who relies on a hostname is trusting the resolver's freshness, not the pin — the pin only survives a re-resolve when the new endpoint presents the same fingerprint, which is exactly why the fingerprint must be verified out of band. On the `up` conf path, later attempts do re-resolve the name: a reconnect redial re-resolves the endpoint and re-derives the gap-coverage exception from the fresh answer, installing the exception before the dial so the redial itself keeps its path, and falls back to the last good address when the resolver cannot answer. A failed re-resolution or redial re-pin is logged (`up: gap coverage: endpoint re-resolution: <err>` or `up: gap coverage: redial re-pin: <err>`) and does not stop the dial.

To check a fingerprint out of band, compare the daemon's startup line `daemon server-key fingerprint=<hex>` with the fingerprint your client pins. That startup fingerprint is the SHA-384 of the server's whole 2,624-byte identity bundle — `sha384sum /etc/burrow/server.key.pub` does not print it, because the `.pub` file holds only the 32-byte Ed25519 element; the bundle fingerprint is what `server-keygen` prints to stderr, what the pin file lists as each line's first field, and what every client-side log names. A mismatch between daemon and pin file means the client pins a different identity than the daemon serves.

#### The bundle pin file format (`[Server] Pin`)

One entry per line, whitespace-separated:

```
<fingerprint> <bundle>[ not_after=<RFC3339>]
```

- `<fingerprint>` is 96 lowercase hex characters — the SHA-384 of `<bundle>`.
- `<bundle>` is 5,248 lowercase hex characters — the full server identity bundle.
- `not_after=<RFC3339>` is optional: an expiry instant. An entry past its `not_after` is skipped (never matched), and a file whose every entry has expired refuses at load, naming the path.
- `#` comment lines and blank lines are allowed.

A line whose fingerprint does not equal the SHA-384 of its own bundle is a parse error, and a malformed line names the path and line number (`pin file <path>: line N: <what>`). A duplicate fingerprint is accepted — it changes nothing; the client matches against any live entry. The whole file is capped at 1 MiB (the same audit ceiling the public-anchor governance check applies), so a pin file cannot be a memory bomb.

Rotation with a bundle pin file: append the new bundle (keeping the old one until the fleet has reconnected) and drop the old line afterwards. With two live entries the client keeps the identity presentation on and accepts either bundle; with one live entry it switches to the smaller presentation-omission handshake automatically.

Failed proofs fail closed with no session and no tunnel handshake: `auth: server closed before identity proof` (the stream ended before the proof arrived — a daemon that predates the exchange, or the client itself was rejected), `auth: server identity proof truncated (got <n> of <total> bytes)` (the flight was sized from the echo byte and arrived short), `auth: server identity signature invalid (ML-DSA-87)` / `auth: server identity signature invalid (Ed25519)` (a half of the pair failed verification), and the pin-mismatch lines named under each pin shape above.

Rotation is a protocol, not a redeploy: `server-keygen --rotate` writes a new generation in place (keeping each previous file as `<path>.bak`), every client adds the new fingerprint to its pin file and reloads with `SIGUSR1` (no reconnect), and the daemon's `SIGHUP` reload hot-swaps its identity signer generation in place — new handshakes present the new bundle while live sessions keep running on the identity they authenticated with. No end restarts. The full procedure is [Rotating a server identity with overlap](#rotating-a-server-identity-with-overlap).

### The retired LegacyV2 key

There is no migration window any more. The `[Daemon] LegacyV2` switch that admitted pre-v3 clients was removed when the post-quantum handshake became the only one, and leaving the key in a daemon conf is now a load-time refusal that explains itself:

```
conf: /etc/burrow/server.conf:12: unknown key LegacyV2 in [Daemon] (retired: the LegacyV2 handshake window was removed when the post-quantum v4 handshake became the only one; delete the key)
```

A v2-era client dialing a current daemon gets a version-named refusal on the wire (`burrow: need protocol v4`), not a window: upgrade both ends. The one-shot stdio `serve`/`dial` pair is unaffected — it never used the key and keeps speaking its seed-protocol shape.

[`UPGRADING.md`](./UPGRADING.md) carries the full operator upgrade sequence.

### End-to-end example

First create the server identity on the daemon host (once) and copy `/etc/burrow/server.key.pub` to the client:

```bash
burrow server-keygen --out /etc/burrow/server.key
```

Server:

```bash
./burrow serve --daemon \
  --addr 127.0.0.1:9000 --policy aesgcm --client-key-file clients.json \
  --server-key-file /etc/burrow/server.key
```

Client:

```bash
./burrow dial \
  --addr 127.0.0.1:9000 --policy aesgcm --client-id alice --identity-file alice.key \
  --server-key /etc/burrow/server.key.pub
```

An unknown client ID, a bad signature, a tampered ciphertext, or a malformed field fails closed. The daemon keeps serving, and a rejected client does not consume a `--max-clients` slot. Session logs carry the session ID, client ID, method `mlkem-1024` (`mlkem-1024+x25519` on ESP sessions, which pin the hybrid suite at establishment), and the SHA-384 fingerprint of the ephemeral server key, plus one `server identity=...` line per session; they never carry the seed. The per-session evidence record adds `client_id`.

The server's identity is verified before the tunnel handshake: a pinned client (and every conf-path client) refuses a session whose server proof does not match its pin (see [Server identity](#server-identity)). A flag-path `dial` without `--server-key` still has no server authentication beyond self-consistency and the unpinned log line. Revoking a client is a key-ring edit plus `SIGHUP`: the reload authenticates new sessions against the new ring and force-closes the live sessions of a removed client or of a client whose `public_key` was replaced — revocation takes effect at reload time, not on the client's next connection (see [Reloading the key ring with SIGHUP](#reloading-the-key-ring-with-sighup)). There is still no revocation protocol and no per-client expiry.

## QKD session path

An authenticated session can additionally carry ETSI GS QKD 014 key material on the session path: an optional mode, demanded on the hello's suite-flag byte ([`PRDs/pq-wire-contract-2026-12-09.md`](./PRDs/pq-wire-contract-2026-12-09.md) §3.6), agreed before any key material moves. The mode is optional — a deployment without QKD hardware runs unchanged; it adds a mode, never a requirement — and it is gated on real hardware for its full claims. What remains unproven without hardware is stated below, never silently claimed.

The one-key model (contract §3.6): the connecting side mints one key from its key file and carries the canonical UUID key ID in flight 3 under its own signature pair; the daemon fetches its own copy of that key from the key management entity by that ID, and only after the client's flight-3 signature verifies — a corrupted signature costs zero KME requests. Both sides then mix the fetched key last into the session keying material under the label `burrow:session:v4:qkd` (contract §5), so a KEM break alone no longer compromises the session seed, and the existing mutual key confirmation proves both ends hold the same key before any traffic flows. There is no mid-session re-fetch: one key set per session lifetime.

### Flags

| Side | Flag | Meaning |
|---|---|---|
| `dial` | `--qkd-file PATH` | mint the session key from the key-material file; the key ID rides flight 3 under the client's signature |
| `serve --daemon` | `--qkd-api URL` | fetch the client-minted key by ID from the named KME endpoint |
| `serve --daemon` | `--qkd-channel NAME` | name a key channel instead of a KME endpoint — passes flag validation, but is refused at start-up by name: only the api source has a daemon fetch route |

The sources are role-gated and validated before any socket opens: a file source on the listening side, or an api/channel source on the connecting side, is refused; a credential without its source is refused by name; a listening-side source requires `--daemon` (a one-shot serve has no peer to fetch a key for). QKD mode defaults off. The key file carries the canonical UUID key ID and the key material together in the contract §3.6 flight-3 framing (one length byte, the ID, the material); a wrong width, a wrong length byte, or an unreadable file is a named local error before any byte leaves.

### Conf keys

The `[Tunnel]` section carries the same surface for conf-path runs (see [The conf file](#the-conf-file)):

| Key | Values | Notes |
|---|---|---|
| `QKDSource` | `off` \| `file` \| `api` \| `channel` | default `off`; role-gated — `file` is a connecting-side source, `api`/`channel` listening-side |
| `QKDFile` / `QKDAPI` / `QKDChannel` | path / URL / name | the credential for the named source; refused when the source does not match it, and refused with the mode off |
| `QKDFailMode` | `fail-closed` \| `degrade` | default `fail-closed`; `degrade` is an explicit opt-out |
| `QKDPollInterval` / `QKDFetchDeadline` | Go durations | bounded around the defaults (250 ms / 2 s; bounds 1 ms–30 s); values outside the bounds refuse by name |

The daemon fetches under the secure application entity name `burrow-peer` — a documented constant; the conf surface has no SAE key yet. `up` reconciles its `--qkd-*` flags against the loaded conf on the equal-or-fatal rule the house applies to `--reconnect`: flag-only adopts the flag, conf-only keeps the conf, both set must agree, and a disagreement is fatal rather than silently won by either side.

### Failure behaviour

Fail-closed is the default on both sides: a dial whose key file cannot be read refuses locally before any byte leaves; a daemon whose fetch fails refuses the session. `degrade` is an explicit, client-side-only choice — the dial proceeds plain and prints `burrow: QKD degrade: <cause>; proceeding without a QKD-sourced session key` to stderr, recording the fact on the session outcome; the server treats the failure mode as inert. A client that demands QKD against a server that does not serve it is refused by name (`burrow: QKD not served`), never cleared and carried on.

The daemon keeps a file-backed consumed-ID store (`qkd-consumed.ids`) beside its own state files: a replayed key ID is refused by name before the KME is contacted, and the store survives a restart, so a replayed ID is refused across sessions. Refusals log one aggregate line per source and reason — `qkd reason=consumed-id`, `qkd reason=key-size`, or `qkd reason=fetch-failure` — with the key ID deliberately excluded from the subject.

### Observation

`burrow check` reports the QKD posture of a conf offline: the source mode, the credential's presence (never its contents), the bounded knobs, and the failure mode; an api source states the endpoint it would fetch from without probing it (`state=not-probed`). `burrow status` prints one `qkd: channel=<source> key_id=<id> failures=<n>` line — daemon-scope facts of the posture itself, absent entirely when the posture is off — and the status document gains `qkd_channel`, `qkd_key_id`, and `qkd_failures` as additive fields at version 2 (absent when off; an older reader sees them as unknown keys and never rejects the document).

### What the key does and does not claim

The QKD key is an independent physical-layer entropy contributor to the session keying material, mixed through the contract §5 derivation alongside the KEM output — a KEM break alone no longer compromises the session seed. It is not a post-quantum claim on its own: the session's post-quantum strength comes from the ML-KEM-1024 exchange and the hybrid identities, and the QKD key adds an independent contributor beside them. The fixed key width is burrow's adapter choice under the owner's ruling of 2026-12-09 — the ETSI GS QKD 014 standard permits longer keys — and no document may attribute the cap to the standard. The key reaches the system over HTTPS with a TLS 1.2 floor to trusted key management entities, so no document may attribute the key's secrecy to physics alone (contract §5).

What remains unproven without hardware, stated as unproven, never silently claimed: real KME mint/fetch latency and availability behavior; vendor mTLS certificate chains and CA pinning against real KMEs; real KME key-lifecycle semantics (expiration, revocation, re-mint); any QSE governance claim.

## VPN / packet plane

`--tun` turns an authenticated v4 session into an IPv4 packet tunnel. burrow opens the TUN device and moves packets. It does not set addresses, routes, or NAT, and it runs no network binaries itself. You do that with `ip`, `sysctl`, and `iptables`, either by hand or through the `--up-cmd` and `--down-cmd` hooks. The server's demux routes IPv4 and IPv6 by the packet's own version nibble; IPv6 addresses are assigned only on the `up`/`down` conf path (see [IPv6 dual-stack](#ipv6-dual-stack)), and the flag path below stays IPv4-only in assignment while still counting IPv6 frames it cannot route as drops.

### Prerequisites

- Linux with `/dev/net/tun`. Other operating systems fail at startup with an unsupported error.
- `CAP_NET_ADMIN` (or root) for the burrow process, on both server and client. Without it the device open fails with a message naming `/dev/net/tun` and `CAP_NET_ADMIN`.
- An authenticated session: `serve --daemon` on the server, `--client-id` and `--identity-file` on the `dial`. `--tun` on a legacy one-shot stdio session is an error.
- A key ring in which every entry carries a `tun_ip`, an IPv4 address in canonical form. `serve --tun` refuses to start if any entry lacks one. A non-IPv4 value or two entries with the same `tun_ip` fail key ring load. Entries may also carry an optional `tun6_ip`, the client's IPv6 assignment (see [IPv6 dual-stack](#ipv6-dual-stack)).

```json
{"clients":[
  {"id":"alice","public_key":"<hex>","tun_ip":"10.77.0.2","tun6_ip":"fd00:b0::2"},
  {"id":"bob","public_key":"<hex>","tun_ip":"10.77.0.3"}
]}
```

Create each client identity with `burrow identity-keygen` as in [Client identity and the server key ring](#client-identity-and-the-server-key-ring).

### Flags

| Flag | Applies to | Default | Meaning |
|---|---|---|---|
| `--tun NAME` | `serve`, `dial` | — | enable the packet plane on a TUN device named `NAME` (1..15 bytes of `[a-zA-Z0-9._-]`) |
| `--tun-queue N` | `serve` | 256 | per-client send queue in packets, `16..4096` |
| `--up-cmd CMD` | `serve`, `dial` | — | shell command run after the TUN opens and before traffic |
| `--down-cmd CMD` | `serve`, `dial` | — | shell command run when the device goes quiet, before it closes |
| `--mtu N` | `serve`, `dial` | 1420 with `--tun` | must be positive in packet mode; `--mtu 0` is an error |

Rules:

- `serve --tun` requires `--daemon`, `--client-key-file`, and `--server-key-file`.
- Every authenticated `dial` requires a pinned server identity, stdio or `--tun`: `--server-key` (or `ServerKey` on the conf path, which is required there), or `--insecure-unpinned` to opt out (see [Server identity](#server-identity)).
- `--up-cmd`, `--down-cmd`, and `--tun-queue` without `--tun` are errors. An empty hook string counts as unset.
- A server started with `--tun` accepts only packet-mode clients. A server started without `--tun` accepts only stdio clients. A mismatch is rejected and the daemon keeps serving.
- `--mtu` is validated against `MaxFrame` minus the cipher overhead minus 2 (the packet length prefix) once the session cipher exists.
- stdin and stdout are not used in packet mode.

### Serve

```bash
sudo ./burrow serve --daemon \
  --addr 0.0.0.0:9000 --policy aesgcm \
  --client-key-file clients.json \
  --server-key-file /etc/burrow/server.key \
  --tun burrow0 --tun-queue 256
```

The server opens `burrow0`, binds the listener, and accepts clients. Configure `burrow0` yourself, either before clients connect or with `--up-cmd` (see [Hook recipes](#hook-recipes)).

### Dial

```bash
sudo ./burrow dial \
  --addr 203.0.113.10:9000 --policy aesgcm \
  --client-id alice --identity-file alice.key \
  --server-key /etc/burrow/server.key.pub \
  --tun burrow0
```

The client opens its own `burrow0`, runs the session, and forwards packets until the session ends. The TUN device closes when the session ends. The end is terminal by default; `--reconnect <n>` recovers from failure ends by establishing fresh sessions until the budget runs out ([Bounded reconnect](#bounded-reconnect)).

### Addressing model

- Each client has one IPv4 address, the `tun_ip` from its key ring entry. The server has one TUN device shared by all sessions, and you give it an address in the same subnet (for example `10.77.0.1/24`).
- Packets read from the server TUN go to the client whose assigned address equals the packet's destination in the packet's own family: version nibble 4 resolves against the IPv4 table (`tun_ip`), nibble 6 against the IPv6 table (`tun6_ip`, assigned only on the conf path, see [IPv6 dual-stack](#ipv6-dual-stack)). A packet whose nibble is neither 4 nor 6, or too short for that family's header, is dropped and counted; one that parses but matches no client is also dropped and counted.
- A packet from a client whose destination is another client's assigned address (either family) goes directly to that client and never reaches the server TUN.
- Any other client packet is written to the server TUN (the uplink). The kernel then routes it, and with forwarding and NAT enabled it leaves through the uplink interface.
- On the flag path no client receives a `tun6_ip` (assignment is conf-path only), so the IPv6 table is empty there: an IPv6 frame read from the server TUN parses, matches no client, and is a counted drop.
- A second session that presents a `tun_ip` already held by an active session is rejected after authentication. It logs `state=rejected reason=duplicate-ip`, uses no `--max-clients` slot, and the daemon keeps serving.

Because client-to-client packets bypass the server TUN when the switch is on, firewall rules or captures on the server TUN do not see them. With the switch off (the default), a peer-addressed packet is written to the server TUN like any other routed packet — host netfilter/routing decides — and does not reach the peer's queue. `--client-to-client` / `[Daemon] client_to_client` turns the bridge on: the packet then takes the peer's bounded queue, exactly like a TUN-routed packet, and bypasses the TUN write entirely.

### MTU and drops

Set the device MTU to the same number as `--mtu` (1420 in the recipes below). burrow checks packet length, not the device attribute, so a device MTU above `--mtu` turns oversized packets into counted drops. burrow never fragments.

Drops are counted per session: a full client queue, an oversized packet, a non-IP packet, and an unroutable packet. A drop does not end the session. Each session logs one line when it closes:

```
session=<id> client=<id> plane=packets sent=<n> recv=<n> dropped=<n> state=stopped rekeys=<n> duration=<n>s
```

Uplink packets are bound to the session's assigned addresses: an IPv4 frame must carry the session's `tun_ip` as its source, and an IPv6 frame its `tun6_ip` (an IPv6 frame from a session without `tun6_ip` is a violation too). A violating frame is dropped, counted in the session's `spoofed` total — never in `dropped` — and the daemon warns once per session:

```
spoofed source dropped: client=<id> src=<claimed> assigned=<assigned or none>
```

A session with no spoofed packets keeps the close line unchanged; one with any appends ` spoofed=<n>` at line end.

If drops from a full queue climb under bursty traffic, raise `--tun-queue`. The session key rotates during the session (see [Key rotation and liveness](#key-rotation-and-liveness)); the close line also carries `rekeys=<n>`, the number of completed key rotations, and `duration=<n>s`, the session's whole lifetime in seconds including the handshake (every session close line on every plane ends with it).

### Kernel-ESP data plane

`[Tunnel] DataPlane = esp` on the conf path moves packet-session TUN traffic into kernel XFRM state over UDP/4500 instead of the userspace sealing path. stdio never reads it. The default stays `userspace`, and an ESP-incapable peer is refused by name (`burrow: ESP unavailable`), never silently re-run in userspace. Requires `CAP_NET_ADMIN` and kernel ESP (`CONFIG_XFRM_ESP`/`CONFIG_INET_ESP`).

#### MTU budget

ESP encapsulation adds bytes to every frame, so the tunnel MTU cannot be the full outer path MTU. Each peer computes its own budget locally from a netlink FIB route lookup to the outer peer address:

```
TUN MTU = outer path MTU − (8B ESP header + 16B ICV + 16B pad budget + outer IP 20B IPv4 / 40B IPv6 + UDP 8B + 8B marker when UDP-encap + ESN 0)
```

The pad term is the kernel's observed bound for `rfc4106(gcm(aes))` (16B, the cipher's block-size alignment). RFC 4303's theoretical worst case of 257B is the protocol's outer bound and is documented but not budgeted. On the default topology (outer path MTU 1500) the budgets are:

| Shape | Budget |
|---|---|
| IPv4, UDP-encap | 1424 |
| IPv4, no encap | 1440 |
| IPv6, UDP-encap | 1404 |
| IPv6, no encap | 1420 |

The effective MTU is the configured `--mtu` bounded by this budget. On the client it lands on the TUN device; on the daemon it lands on the per-session assignment (the netinfo record and the userspace stream cap). The xfrm interface itself carries no MTU. A budget below the device floor is refused by name, never clamped.

The budget is computed at session open and reopen only. There is no live listener on outer-link MTU changes, so a budget does not recompute when the outer path MTU changes mid-session; it recomputes at the next open or reopen.

#### Outer-MTU override

For paths a route lookup cannot see (tunnels under tunnels), the outer path MTU can be overridden. Both forms feed the same override setting:

- Conf key `[Tunnel] esp_outer_mtu` (integer, validated 68..65535).
- Flag `--esp-outer-mtu` (root persistent flag; `0` = live route lookup at session open).

A configured override that yields a budget below the device floor is refused by name, never clamped.

#### Anti-replay and ESN

The kernel anti-replay window is 32. Replayed packets are observably dropped: the inner delivery count stays unchanged, the kernel's `XfrmInStateSeqError` counter advances by one, and the per-SA replay statistic advances by one. ESN is off. Reorder tolerance above the 32-window is not claimed.

#### Crash and asymmetric state loss

A daemon process crash leaves its kernel objects alive; the kernel does not delete them when the process dies. On restart, reconciliation deletes stale burrow-range objects by ownership (reqid AND if_id); foreign objects are refused and never deleted. A leftover burrow xfrm interface from the crashed instance is deleted on reopen so a fresh carrier binds; a foreign link under that name is refused and never deleted. The re-established session carries fresh random SPIs, disjoint from the pre-crash set.

When one end's kernel state is lost while its link and socket stay alive (an asymmetric reboot), the peer's in-band liveness probe fails and names the `esp-path-dead` end within the dead timeout. Reconnect rebuilds both sides through shipped mechanisms alone.

### Manual recipe

Server:

```bash
sudo ip addr add 10.77.0.1/24 dev burrow0
sudo ip link set burrow0 up mtu 1420
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
```

Client:

```bash
sudo ip addr add 10.77.0.2/32 dev burrow0
sudo ip link set burrow0 up mtu 1420
sudo ip route add 10.77.0.1/32 dev burrow0
```

Replace `eth0` with the server's uplink interface. To reach other clients, also route `10.77.0.0/24` through `burrow0` on the client. To send all client traffic through the server, add a default route through `burrow0` and keep a host route to the server address on the original interface.

### Hook recipes

`--up-cmd` and `--down-cmd` run the same commands for you. Each value is passed whole to `/bin/sh -c`. The child inherits burrow's environment plus `BURROW_TUN_NAME`, set to the TUN interface name. No positional arguments are supplied.

Server:

```bash
sudo ./burrow serve --daemon \
  --addr 0.0.0.0:9000 --policy aesgcm --client-key-file clients.json \
  --server-key-file /etc/burrow/server.key \
  --tun burrow0 \
  --up-cmd 'ip addr add 10.77.0.1/24 dev "$BURROW_TUN_NAME" && ip link set "$BURROW_TUN_NAME" up mtu 1420 && sysctl -w net.ipv4.ip_forward=1 && iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE' \
  --down-cmd 'iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE'
```

Client:

```bash
sudo ./burrow dial \
  --addr 203.0.113.10:9000 --policy aesgcm \
  --client-id alice --identity-file alice.key \
  --server-key /etc/burrow/server.key.pub \
  --tun burrow0 \
  --up-cmd 'ip addr add 10.77.0.2/32 dev "$BURROW_TUN_NAME" && ip link set "$BURROW_TUN_NAME" up mtu 1420 && ip route add 10.77.0.1/32 dev "$BURROW_TUN_NAME"'
```

Hook semantics:

- `--up-cmd` runs after the TUN opens and before traffic can reach the device: before the listener binds on `serve`, before packet forwarding starts on `dial`.
- A non-zero exit or a timeout of an up hook aborts startup. burrow logs the failure, closes the TUN, and exits without serving.
- `--down-cmd` runs after sessions have drained and stopped, before the server closes the TUN. On `dial` it runs after forwarding ends, before the client closes the TUN. A failing down hook is logged and shutdown continues.
- Every hook has a fixed 30 s timeout. There is no flag to change it.
- Hook stdout and stderr go to burrow's stderr. burrow logs one line per hook in the form `hook=<up|down> tun=<name> exit=<n> duration=<d>`.
- Hooks run with burrow's own uid and capabilities. Use `sudo` inside the hook if the commands need more.
- Hooks run through `/bin/sh -c <hook>`, and burrow itself never execs `iptables` — it runs only `ip` commands and your hook. A hook that calls `iptables-legacy` can be blocked under the shipped systemd unit's `ProtectSystem=strict`: `/run/xtables.lock` is read-only there, and the legacy backend may then neither see nor modify the effective ruleset. `iptables-nft`, the distro default, is unaffected. Verify your hook's iptables status under systemd, or manage those rules yourself; the shipped unit file is unchanged.
- Undo your address, route, and firewall changes in `--down-cmd` if you want a clean state.

## Automated VPN: up and down

`up` and `down` are a conf-file layer over the `serve --daemon` and `dial` VPN flows: one file holds everything the flag path spells out on two command lines plus your own `ip` setup, and burrow applies that setup itself. The `up`/`down` conf path is the only place burrow runs `ip` commands (`down` runs the link-down command plus deletes the conf's non-TUN routes); the `serve`/`dial` flag path never touches network state (see [Hook recipes](#hook-recipes) for doing it yourself on the flag path).

`up` runs in the foreground and needs root (or `CAP_NET_ADMIN`): it opens the TUN and runs `ip` commands until the session ends. Every command it applies is logged to stderr (`netconf cmd="ip ..." exit=<n>`), and every applied step is undone when a later step fails, when `SIGINT`/`SIGTERM`/`SIGHUP` arrives, or when the session ends. On a client conf, `SIGHUP` is in the cancel set (a dropped terminal or SSH session tears the tunnel down instead of taking Go's default disposition and stranding the routes); the daemon's `[Daemon]` conf keeps `SIGHUP` as its key-ring reload. Non-TUN routes are applied with `ip route replace`, so an `up` that re-enters a host still carrying its earlier leftovers converges instead of failing `File exists`. Exit codes mirror `serve`/`dial`, and on a client conf `--reconnect` / `[Tunnel] Reconnect` opts the process into bounded in-process recovery ([Bounded reconnect](#bounded-reconnect)).

`down CONF` runs `ip link set <tun> down`, then deletes the non-TUN routes the conf's `up` can install in two phases: the retained gap coverage at metric 9100 first — for a reconnect-budget client, the blackhole halves and the endpoint host-route exception — because after a hard kill those blackholes can block the endpoint resolution, so the deletes that unblock it precede the resolution itself; then the endpoint pins (`<endpoint>/32`, or `/128` for IPv6, on the physical egress), resolved now and deleted per the address the resolver answers. The endpoint deletes are ownership-gated: the kernel matches a bare delete on prefix and priority alone, so a delete that would reach a foreign route — a lowest metric other than 0 or 9100 — is withheld and that route left in place. A missing interface or an absent route is the normal case: `up` closes the TUN when it exits, which deletes the interface with its addresses and routes, so `down` logs `down: interface <name> not present` (or simply nothing further) and still exits 0. That is the contract, stated whole: `down` exits 0 for the absent-interface and absent-route cases — the idempotent teardown this command exists for — and exits 1 on a genuine failure: when an `ip` teardown command fails for any other reason it logs the summary line `down: incomplete teardown` and exits non-zero carrying every real cause. `down` runs no hooks; down-hook failures belong to the `up`/`dial`/`serve` exit contract below. Safe to run twice, and after `kill -9` — that is the case `ExecStopPost` exists for. A DNS endpoint is resolved to name its pinned legs; if the resolver cannot answer, `down` logs `endpoint "<name>" unresolved: <err>; endpoint pins not re-derived, owned-route markers deleted instead` (printed as `down: <note>`) and deletes the owned-route markers instead of the conf-derived pins. A rotation away from a literal endpoint can leave a metric-0 pin at the stale address: no marker names a metric-0 line, and a bare delete there could reach a foreign route, so the stale pin stays, documented rather than deleted.

**Cleartext-path warnings on the `up`/`down` conf path.** Every flow that does not match a tunnel route — a v6 flow with no `tun6_ip` or no `AllowedIPs6` coverage, a v6 flow in a gap where the retained denies are absent (the default-off reconnect budget), or any flow the conf does not route — leaves through the physical default interface in plaintext, outside the encrypted tunnel entirely. A conf that sets `Policy` to `otp` or `plain` carries no integrity: an on-path attacker can flip or replay frames. The flag path needs `--experimental` to allow `otp`/`plain` on an authenticated session (`burrow: policy "otp" requires --experimental with authenticated sessions`), and the conf path carries the same boundary: an explicit `Policy` of `otp` or `plain` in a conf is refused before anything opens unless `[Tunnel] Experimental = true` is set, on either side — `burrow: up: policy "otp" requires experimental = true; set experimental=true in <path> to run policy=otp`. An explicit one-shot `--policy otp` warns at startup for the static-seed pad-reuse reason (see [Choose a policy](#choose-a-policy)). Run `aesgcm` (the default) and make sure every family you rely on has an assignment and a route or an explicit gap-coverage story before trusting the tunnel.

### The conf file

Mode comes from the conf, not argv: an `[Server]` section makes this side a client, a `[Daemon]` section makes it the daemon. `[Interface]` is required on both; two mode sections or none is fatal. Keys are case-insensitive; values run verbatim to end of line; full-line `#`/`;` comments only (no inline comments, because `UpCmd` may contain `#`). Lists are comma-separated; durations are Go durations (`1h`, `10m30s`). Paths are taken verbatim, relative to the current directory. An unknown or duplicate key, an unknown section, or a bad value is fatal with `conf: <file>:<line>: <what>` before anything opens.

Client conf — dials a daemon and configures the local device from the server's assignment:

```ini
# /etc/burrow/alice.conf
[Interface]
Tun = burrow0
# Address is an optional override; it must equal the server-assigned IP.
# Address = 10.77.0.2
# Routes to add; with no AllowedIPs the default is the assigned ip/prefix.
AllowedIPs = 0.0.0.0/0
# IPv6 dual-stack (optional): must equal the tun6_ip in your key-ring entry;
# the server sends the assignment in the session record.
# Address6 = fd00:b0::2
# v6 routes to add; with no AllowedIPs6 the default is the assigned
# ip6/prefix6, or ip6/128 when the server sends no prefix6.
# AllowedIPs6 = ::/0
# Optional hooks, same semantics as --up-cmd/--down-cmd.
# UpCmd = /etc/burrow/up.sh
# DownCmd = /etc/burrow/down.sh

[Server]
# Or split it: Ports = 9000,9443 with Host = 203.0.113.10
Endpoint = 203.0.113.10:9000
ClientID = alice
IdentityFile = /etc/burrow/alice.key
# Pin sources — set AT MOST ONE (two at once refuses at load), and none at
# all unless InsecureUnpinned = true below is set:
#  1. Element pin: the raw 32-byte Ed25519 element of the server's identity
#     bundle (the server.key.pub that burrow server-keygen writes).
ServerKey = /etc/burrow/server.key.pub
#  2. Bundle pin file (see "The bundle pin file format" above):
# Pin = /etc/burrow/server.pins
#  3. Inline accepted-bundle fingerprints, comma-separated 96-hex:
# TrustedFingerprints = 3a7f...c19e
# Standing opt-out (bool; default false): dial without any pin. Cannot be
# combined with a pin source. A conf with no pin source and no opt-out is
# refused at load.
# InsecureUnpinned = false
# Policy defaults to aesgcm; an explicit otp/plain policy is refused
# unless [Tunnel] Experimental = true is set.
# Lifecycle defaults match the dial flags.
# Rekey = 15m
# Keepalive = 10s
# DeadTimeout = 75s
# Key-agreement suite (optional; default ml-kem). "hybrid" asks every
# authenticated session in this conf for the hybrid suite. An out-of-set
# value refuses at load.
# Suite = hybrid

[Tunnel]
# Optional shared transport tuning; most confs omit the section entirely.
# Per-frame write deadline (a Go duration); default 0 = no write deadline.
# WriteTimeout = 10s
# otp/plain opt-in (bool); default false; an explicit otp/plain Policy is
# refused without it (see the Policy comment above).
# Experimental = true
# Kernel-ESP data plane (optional; default userspace): esp carries packet-session
# TUN traffic in kernel XFRM state over UDP/4500 instead of the userspace sealing
# path; stdio never reads it. An ESP client demands the inner-address record: a
# daemon that does not send it ends the dial with a named error and zero kernel
# objects — never a silent userspace fallback. Requires CAP_NET_ADMIN and kernel
# ESP (CONFIG_XFRM_ESP/CONFIG_INET_ESP).
# DataPlane = esp
# Client reconnect budget (integer 0..1000), same meaning and default (0 = off)
# as --reconnect. Must equal --reconnect when the flag is also given.
# Reconnect = 10
# QKD session path (optional; default off). file is a connecting-side source;
# api and channel are listening-side sources and are refused in a client conf.
# The credential key must match the source, and any QKD key written with the
# mode off is refused (see "QKD session path").
# QKDSource = file
# QKDFile = /etc/burrow/client-qkd.key
# QKDFailMode = fail-closed   # fail-closed | degrade; degrade is client-side only
# QKDPollInterval = 250ms     # bounded 1ms..30s
# QKDFetchDeadline = 2s       # bounded 1ms..30s
```

Server (daemon) conf — the authenticated daemon, configured device included:

```ini
# /etc/burrow/server.conf
[Interface]
Tun = burrow0
# The device address; its prefix goes to every client in the record.
Address = 10.77.0.1/24
# IPv6 dual-stack (optional): the device's v6 address; its prefix goes to
# every client whose key-ring entry carries a tun6_ip.
# Address6 = fd00:b0::1/64
# MTU defaults to 1420, same validation as --mtu.
# UpCmd / DownCmd as for the client.

[Daemon]
# Or split it: Ports = 9000,9443 with Host
Listen = 0.0.0.0:9000
ClientKeyFile = /etc/burrow/clients.json
# Server identity seed (burrow server-keygen); required. Its fingerprint is
# logged at startup as daemon server-key fingerprint=<hex>.
ServerKeyFile = /etc/burrow/server.key
# Control socket that answers `burrow status /run/burrow/burrow.sock`. Optional;
# absent = no socket. It is a path, not an ip command, so it never appears in
# up --dry-run output. Edits to ClientKeyFile take effect via SIGHUP.
# Under the shipped unit, use /run/burrow/burrow.sock — the `RuntimeDirectory`
# (mode 0700) that the unit creates.
StatusSocket = /run/burrow/burrow.sock
# When an identity the live ring no longer accepts is taken away from a LIVE
# session: load (the default, and any unrecognised value) evicts at the reload
# that makes the identity inactive; next-rekey lets the session flow until its
# next rekey, which is refused. New authentications are refused under both.
# An invalid value refuses at load, naming the line that carried it.
# RevocationEnforce = load
# How far ahead of the instant a key stops being accepted the daemon warns that
# the key is about to age out. At startup and at every reload, each key inside
# the window logs one line naming client, selector, fingerprint, and the refusal
# instant. A warning only: it never fails a load. Negative switches it off.
# ExpiryWarn = 720h
# Forward client-to-client packets straight to the destination client's queue
# instead of writing them to the server TUN. Optional; absent = false (off, the
# default). A bool (true or false); an out-of-set value refuses at load.
# client_to_client = false
# There is no version-window key any more: LegacyV2 was retired when the
# post-quantum handshake became the only one, and leaving it in the conf
# refuses at load with a note telling you to delete it (see "The retired
# LegacyV2 key" above).
# Policy = aesgcm
# TunQueue = 256
# MaxClients = 64
# ShutdownTimeout = 10s
# RekeyMax = 30m
# IdleTimeout = 0
# Extra admitted key-agreement suites (optional; comma-separated ml-kem|hybrid
# names, deduped in order). ml-kem is always admitted, so it never needs
# listing; "hybrid" admits the hybrid suite. An out-of-set entry refuses at
# load.
# AllowedSuites = hybrid
# Minimum-security floor (optional; ml-kem|hybrid): a client that declares a
# suite below the floor is refused with the reason
# `burrow: below minimum security`, which names the policy, not the suite.
# MinimumSecurity = ml-kem

[Tunnel]
# Same optional shared section as the client conf, except Reconnect: it is a
# client key and a [Daemon] conf that sets it is refused.
# WriteTimeout = 10s
# otp/plain opt-in (bool); default false; an explicit otp/plain Policy is
# refused without it.
# Experimental = true
# Kernel-ESP data plane (optional; default userspace): esp carries packet-session
# TUN traffic in kernel XFRM state over UDP/4500 instead of the userspace sealing
# path; stdio never reads it. An ESP-mode daemon probes the kernel once before
# binding and refuses by name (`burrow: ESP unavailable`) when the kernel cannot
# carry the plane, and refuses a client that does not complete the ESP exchange
# by name — it never silently runs a userspace plane for it. Requires
# CAP_NET_ADMIN and kernel ESP (CONFIG_XFRM_ESP/CONFIG_INET_ESP).
# DataPlane = esp
# QKD session path (optional; default off). api and channel are listening-side
# sources; file is a connecting-side source and is refused in a [Daemon] conf.
# The credential key must match the source (see "QKD session path").
# QKDSource = api
# QKDAPI = https://alicekme
```

The optional `[Tunnel]` section carries transport tuning shared by both sides; most confs have no `[Tunnel]` section at all. Its keys are `WriteTimeout`: the per-frame write deadline on the tunnel connection — the control-plane writes of the rekey exchange and the ping/rekey-ask sends are bounded by it too — a Go duration with the same meaning as the `--write-timeout` flag and the same default `0` — no per-frame write deadline; `Experimental`: the otp/plain opt-in, a bool with the same meaning as the `--experimental` flag and the same default (`false`) — an explicit `otp`/`plain` `Policy` in a conf is refused unless this is `true` —; `DataPlane`: the data-plane mode, a string `userspace|esp` with the default `userspace` — `esp` carries packet-session TUN traffic in kernel XFRM state over UDP/4500 instead of the userspace sealing path; stdio sessions never read it, there is no flag for it, and an ESP-incapable peer is refused by name rather than silently re-run in userspace —; and `Reconnect`: the client reconnect budget, an integer `0..1000` with the same meaning and the same default (`0` = off) as the `--reconnect` flag. `Reconnect` is a client key: a `[Daemon]` conf that sets it is refused — `conf: <path>: [Tunnel] Reconnect is a client key; the listening side never reconnects` — and when `up` is given both the flag and the key they must be equal, or the run fails before dialing with `burrow: --reconnect 5 conflicts with [Tunnel] Reconnect 2 in <path>`. A bad value is fatal before anything opens, like every other value: `conf: /etc/burrow/server.conf:14: WriteTimeout "banana": time: invalid duration "banana"`. An unknown or duplicate key inside `[Tunnel]` is fatal under the same rule as in any other section. The section also carries the optional QKD session-key surface — `QKDSource` and its credential keys, `QKDFailMode`, and the two bounded interaction knobs — role-gated like `Reconnect`: see [QKD session path](#qkd-session-path).

### Running as root: conf and secret governance

`up` runs `UpCmd`/`DownCmd` through `/bin/sh -c` as the invoking user — as root under systemd or sudo, which is the normal deployment. That makes two files trust-bearing: the conf (it names the hooks) and the identity/seed files it names. When burrow runs with effective uid 0, `up` audits both before the client or daemon starts:

- A conf **writable outside root** — a group/other write bit, or an owner who is neither root nor the effective user — that **names hooks** is refused outright: `burrow: conf <path>: mode <mmmm> owned by uid <n>, writable outside root; refusing to run root hooks`. A non-root user who could rewrite a root-run conf could otherwise silently rewrite the hook lines and run arbitrary code as root.
- The same conf looseness **without hooks** is a warning line, and startup continues: `burrow: conf <path>: mode <mmmm> owned by uid <n>, writable outside root`.
- A private seed the conf names (`IdentityFile`, `ServerKeyFile`) that is **readable by group or other** or writable outside root is refused outright: `burrow: private seed <path>: mode <mmmm> readable by group or other; refusing to use it`. Both of those files are seeds, so a loose read is a refusal — distinct from the public trust anchor (the pinned server key, the client key ring) whose loose read is an advisory warning.
- A conf or trust anchor that cannot be inspected (a symlink loop, a stat failure) is refused rather than assumed safe — the refusal names the underlying errno, e.g. `too many levels of symbolic links`.
- Off-root the whole audit is a no-op: a non-privileged process grants nothing it does not already hold. `down` is never refused by it — teardown must always work — but it does surface the same looseness as a warning: `burrow: conf <path>: mode <mmmm> owned by uid <n>, writable outside root`. `up --dry-run` skips it, since no hook runs there.

The same rule holds the keys at the other end, when they are written: `server-keygen`, `identity-keygen`, and the `seed-source` seed file publish **atomically** at mode `0600` through a sibling temp file in the target directory — no write-then-chmod window. All three keygens (`keygen` included) refuse an existing target (symlinks included, never followed) unless you pass `--force`; `seed-source` regenerates its seed file each run, so its publish replaces unconditionally.

### What up applies, and in which order

Client, in apply order (each command logged, each undone in reverse on later failure or at teardown). The IPv6 block runs only when the session's record carries an IPv6 assignment (see [IPv6 dual-stack](#ipv6-dual-stack)); without one, the plan is the IPv4-only sequence:

```
ip addr add 10.77.0.2/32 dev burrow0
ip link set burrow0 up mtu 1420
ip route add 10.99.0.0/24 dev burrow0         # one per AllowedIPs entry other than
                                              # the default request, in conf order
ip route add 203.0.113.10/32 dev eth0         # only when AllowedIPs has 0.0.0.0/0:
ip route add 0.0.0.0/1 dev burrow0            # the endpoint kept reachable via the
ip route add 128.0.0.0/1 dev burrow0          # old egress; the default request lands
                                              # as the two /1 halves, never a literal
                                              # default
ip -6 addr add fd00:b0::2/128 dev burrow0     # the assigned IPv6, point-to-point /128
ip -6 route add fd00:b0::2/64 dev burrow0     # one per AllowedIPs6 entry, conf order; with
                                              # AllowedIPs6 unset, the assigned ip6/prefix6
ip -6 route add ::/1 dev burrow0              # only when AllowedIPs6 has ::/0, again
ip -6 route add 8000::/1 dev burrow0          # as the two /1 halves
```

The endpoint pin and the two halves are the default-route guard: when `AllowedIPs` contains `0.0.0.0/0`, burrow first pins the endpoint host's address to the interface that routes it *before* the VPN starts (resolved with `ip -o route get`; a failure aborts before the device opens), so taking over the default route cannot cut off the tunnel's own path. The pin install is ownership-gated: before installing, the kernel is read for the endpoint host route (`ip -o route show exact <endpoint>/32`), and a suitable operator route — a normal route with a device that already reaches the endpoint and is not Burrow's own gap coverage at metric 9100 — makes the pin redundant: it is left in place, no undo is registered for it, and burrow logs `up: endpoint pin: operator route to <endpoint> already reaches the endpoint; left in place, no undo registered`. A failed or dry-run read falls through to the historic install. Otherwise the pin installs as `ip route replace <endpoint>/32` (or `ip -6 route replace <endpoint>/128`) with the kernel's next hop reproduced when the endpoint is off-link (`via <gateway>`), at metric 0 — Burrow's replacement slot; the kernel omits the metric field at metric 0. Teardown is gated the same way: a foreign route that has taken over the pin's replacement is never deleted — the undo is skipped and logged `up: endpoint pin: foreign route at <endpoint> left in place; undo skipped` — and the saved prior state is restored only while Burrow still owns the replacement and the destroyed prior state is still owed; a failed restore is logged `up: endpoint pin restore: err=<err>`. The default itself is installed as the two `/1` halves (`0.0.0.0/1` + `128.0.0.0/1`) instead of a literal `default`: a pre-existing default route on the machine — from your gateway, NetworkManager, or a crashed previous tunnel — loses the selection to a longer prefix no matter its metric, and a literal default would instead fight it on metrics and can silently lose. The same applies to `::/1` + `8000::/1` for IPv6, where a literal `ip -6 route add default` installs at metric 1024 and routinely loses. After the plan applies, burrow verifies the selection it claims: `ip route get` for one probe address in each half must name the tunnel device, retried briefly to let the kernel settle; a lost selection aborts the session — everything rolls back through the same teardown and the run exits non-zero — rather than leaving a half-applied tunnel that silently carries nothing. The guard resolves the endpoint to one address, so an `Endpoint` whose name resolves to several addresses gets the first one pinned; with `Ports`, the guard pins the address resolved from the first pool attempt. Each guard belongs to the address family of the endpoint address it protects, and it is formatted from that parsed address — not from the conf string: the IPv4 guard fires only when the endpoint has an IPv4 the IPv4 routes would carry, and the IPv6 guard — probe `ip -6 -o route get <endpoint>`, then `ip -6 route add <endpoint>/128 dev <egress>` before the default — only when the endpoint has an IPv6 the IPv6 routes would carry. So an IPv6-literal endpoint under a v4 default ships no v4 pin at all (an IPv6 address formatted `/32` is an IPv6 route the kernel installs through the physical egress, a slice of v6 space bypassing the tunnel and outranking its halves), and an IPv4 or name endpoint applies the v6 default unguarded — the documented limitation, because the v4 guard already keeps the tunnel's own path out of the tunnel. An endpoint written in IPv4-mapped form (`[::ffff:203.0.113.10]:443`) is an IPv4 endpoint wearing IPv6 syntax and is pinned as `203.0.113.10/32`.

Server: `ip addr add 10.77.0.1/24 dev burrow0`, then `ip addr add fd00:b0::1/64 dev burrow0` when the conf sets `Address6`, then `ip link set burrow0 up mtu 1420`. The server applies no routes; NAT and forwarding are yours (see below).

Teardown reverses everything — `DownCmd`, `ip route del` / `ip -6 route del` per added route, `ip addr del` / `ip -6 addr del`, `ip link set <tun> down` — then closes the device, which deletes the interface outright. The undo walk is family-agnostic; a v6-only teardown never appears because the v6 steps only exist when the v6 block ran. A teardown failure is logged and does not stop the rest.

### Dry-run first

`up --dry-run CONF` is the root-free check to run before anything touches the host. For a client conf it dials, handshakes, reads the assignment record, prints the resolved state and the exact command sequence, closes the session (it consumes one session slot), and exits 0 without opening a device or running any `ip` command. For a server conf it prints the device commands from the conf values without binding:

```
up[dry-run]: tun=burrow0 address=10.77.0.2/32 mtu=1420 prefix=24 routes=0.0.0.0/0
up[dry-run]: ip addr add 10.77.0.2/32 dev burrow0
up[dry-run]: ip link set burrow0 up mtu 1420
up[dry-run]: ip route add 203.0.113.10/32 dev <egress>
up[dry-run]: ip route add 0.0.0.0/1 dev burrow0
up[dry-run]: ip route add 128.0.0.0/1 dev burrow0
```

The `<egress>` placeholder is the pre-session egress interface, which a dry run cannot know because no command runs. When the record carries IPv6, the summary line appends ` ip6=<assigned> prefix6=<n>` (`prefix6=none` when the server sent no prefix), and the plan continues with the v6 steps — including the `ip -6 -o route get` probe and the endpoint `/128` pin when the v6 guard applies (a v6-literal endpoint):

```
up[dry-run]: tun=burrow0 address=10.77.0.2/32 mtu=1420 prefix=24 routes=0.0.0.0/0 ip6=fd00:b0::2 prefix6=64
up[dry-run]: ip addr add 10.77.0.2/32 dev burrow0
up[dry-run]: ip link set burrow0 up mtu 1420
up[dry-run]: ip route add 203.0.113.10/32 dev <egress>
up[dry-run]: ip route add 0.0.0.0/1 dev burrow0
up[dry-run]: ip route add 128.0.0.0/1 dev burrow0
up[dry-run]: ip -6 addr add fd00:b0::2/128 dev burrow0
up[dry-run]: ip -6 route add fd00:b0::2/64 dev burrow0
```

For a server conf the summary shows the v4 address only, and `Address6` appears as the `ip addr add <addr6>/<bits>` plan step after the v4 address step.

### Running under systemd

`up` stays in the foreground, so a unit is a plain `Type=exec` service. For recovery you have two mechanisms: `Restart=on-failure` lets systemd restart the process — the supervision [Key rotation and liveness](#key-rotation-and-liveness) relies on when no reconnect budget is set — or the client recovers inside the process with a bounded budget, `up --reconnect <n>` or `[Tunnel] Reconnect` ([Bounded reconnect](#bounded-reconnect)). Either way the exit classes hold: a rekey failure, dead-tunnel detection, or a truncated transport — a peer that died without a clean close, logged as `state=truncated` — ends the client with a non-zero exit; a clean session end exits 0 and systemd leaves it down:

```ini
# /etc/systemd/system/burrow@.service
[Unit]
Description=burrow VPN client
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
ExecStart=/usr/local/bin/burrow up /etc/burrow/%i.conf
# Reload re-reads the server pin generation under governance (SIGUSR1 is the
# client reload signal); the live session keeps flowing and only the next
# handshake authorizes against the reloaded generation. SIGHUP keeps its
# full-teardown meaning, so reload never restarts the unit: Type=exec makes
# $MAINPID the ExecStart process, and KillMode is unset (control group), so
# the signal reaches exactly the client.
ExecReload=/bin/kill -USR1 $MAINPID
ExecStopPost=/usr/local/bin/burrow down /etc/burrow/%i.conf
Restart=on-failure
RestartSec=5
# The revocation refusal — the daemon named the reason and the client read it —
# exits 2, and a restart cannot change that answer: the peer was told why it was
# turned away. Restarted anyway the unit loops on the same refusal, and every
# window between attempts is traffic on the physical default route.
RestartPreventExitStatus=2
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
DeviceAllow=/dev/net/tun rw
ProtectSystem=strict
RuntimeDirectory=burrow
RuntimeDirectoryMode=0700

[Install]
WantedBy=multi-user.target
```

`ExecStopPost` covers the `kill -9` case: the process is dead, but the non-TUN routes it installed (the endpoint pin, and the retained gap coverage for a reconnect-budget client) are still in the routing table — `down` deletes them, and a subsequent `up` finds a clean host. On a normal stop the interface is already gone and `down` exits 0. The server unit is the same shape with `ExecStart=/usr/local/bin/burrow up /etc/burrow/server.conf` (a `burrow@server` template instance) — but do not carry the `ExecReload` line into it: the daemon does not handle SIGUSR1, so Go's default disposition would terminate it and `Restart=on-failure` would restart it; the daemon's reload path is SIGHUP (the key-ring and server-identity reload), so use `systemctl kill -s HUP <server-unit>` there. `ExecReload=/bin/kill -USR1 $MAINPID` gives `systemctl reload` a path on the client unit: SIGUSR1 is the client reload signal — it re-reads the server pin generation under governance and swaps it as one unit (the audit runs before the bytes are trusted, including on reload), leaving the live session untouched; only the next handshake authorizes against the reloaded generation. SIGHUP keeps its full-teardown meaning — `kill -HUP` (or `systemctl kill -s HUP <unit>`) still tears the client down completely — and `systemctl restart` remains the path for everything else. Because the unit is `Type=exec`, `$MAINPID` is the ExecStart process, and `KillMode` is unset (the control-group default), so the reload signal reaches exactly the client. With a reconnect budget in place — `ExecStart=/usr/local/bin/burrow up --reconnect 100 /etc/burrow/alice.conf`, or `Reconnect` in the conf — ordinary failures never reach systemd at all, and because the first dial is retried like any other failure, `up` can start before the daemon exists and simply connects when the daemon comes up; `Restart=on-failure` then remains only as the outer net for budget exhaustion. The unit is hardened: it carries no capabilities beyond `CAP_NET_ADMIN` and `CAP_NET_RAW`, forbids privilege escalation (`NoNewPrivileges=yes`), grants access only to `/dev/net/tun`, and makes the filesystem read-only except the runtime directory (`RuntimeDirectory=burrow`, mode 0700) that holds the status socket and its lock, so a compromised client cannot write the conf, the binary, or the key ring. The shipped unit's status socket is `/run/burrow/burrow.sock` (see `[Daemon].StatusSocket`).

### What up does NOT touch

`up` configures only the TUN interface itself. Everything else stays operator-owned, exactly as in the [manual recipe](#manual-recipe):

- `net.ipv4.ip_forward` / `net.ipv6.conf.all.forwarding` — the daemon enables neither.
- NAT / masquerade / firewall rules — nothing is added to `nat` or `filter`; use `UpCmd`/`DownCmd` hooks (see [Hook recipes](#hook-recipes)).
- DNS — no resolver configuration; routing `0.0.0.0/0` sends DNS queries into the tunnel, but what resolves them is your setup.
- The old default route — the default-route guard adds and removes its own `/1` halves but never deletes your existing gateway route; while the tunnel is up the halves beat it on prefix length, and teardown removes only what `up` added, leaving your default exactly where it was. `down` additionally removes the non-TUN routes the conf's `up` owns (the endpoint pin and the metric-9100 gap coverage), which no teardown can run after a hard kill — your existing gateway route is never one of them.

### Addressing

The client's device address is always the `tun_ip` from its key-ring entry on the server, delivered in the session's network-info record — the same assignment the [addressing model](#addressing-model) describes. The client conf's optional `Address` is an override that must equal the assigned IP: if it disagrees, `up` exits before opening any device with `address mismatch: conf <a>, server assigned <b>`. The server's `Address` carries the prefix that clients use for their default route set, and its host bits are free (wg-quick semantics: only the prefix travels in the record).

The IPv6 assignment follows the same shape from the other side: it is the `tun6_ip` from the key-ring entry, delivered in the same record together with the server `Address6`'s prefix length. The client conf's optional `Address6` must equal the assigned address — same `address mismatch: conf <a6>, server assigned <b6>` message — and a conf that sets `Address6`, or an explicit `AllowedIPs6`, against a record with no IPv6 assignment exits before any command with `up: conf sets Address6 but server assigned no IPv6` or `up: conf sets AllowedIPs6 but server assigned no IPv6` (fail-closed, no silent v6-off). A record that carries IPv6 while the conf stays silent gets IPv6 applied anyway: the server knows best, same as v4. See [IPv6 dual-stack](#ipv6-dual-stack).

### IPv6 dual-stack

IPv6 on the packet plane is opt-in per client and configured entirely on the `up`/`down` conf path. Two switches, one on each side of the assignment:

- The daemon conf's `[Interface].Address6` (a strict IPv6 CIDR, host bits must be zero) gives the server device its v6 address and puts its prefix length into every session record as `prefix6`.
- A key-ring entry's optional `tun6_ip` gives that one client its v6 assignment. A client whose entry lacks `tun6_ip` is served a v6-off record even on a v6-enabled daemon — dual-stack per client, not per daemon.

`tun6_ip` is validated with the same strictness as `tun_ip`: a true, canonical IPv6 — not IPv4 or IPv4-mapped, not unspecified, loopback, link-local, or multicast — and unique across the ring (v4 and v6 assignments never collide with each other). A bad or duplicate value fails key-ring load, before the daemon binds.

The record is the single point where the assignment crosses the wire. It was amended in place from 10 to 28 bytes and its version bumped to `0x02`: the v4 fields are unchanged, then `tun6_ip` (16 bytes, all-zero means v6 off, which forces `prefix6` to 0), `prefix6`, and three reserved zero bytes. The decoder accepts `0x02` only — a v1 record ends the session with `netinfo: unsupported version 1` — so a client that predates the record change cannot talk to a current daemon. The flag path (`serve`/`dial`) and stdio mode send no v6 and are unaffected apart from the log line, which now always shows both families: `netinfo client=alice ip=10.77.0.2 prefix=24 mtu=1420 ip6=fd00:b0::2 prefix6=64`, or `ip6=none prefix6=none` when the session is v4-only.

On the wire the demux is a family switch: a packet's version nibble picks the table — 4 against `tun_ip`, 6 against `tun6_ip`. Client-to-client delivery in both families is gated by the same `--client-to-client` / `[Daemon] client_to_client` switch, off by default: off, a peer-addressed packet is written to the server TUN like any other routed packet and host netfilter/routing decides; on, the packet takes the peer's bounded queue and bypasses the TUN write, exactly as v4 does.

Return traffic needs no extra route on the daemon. The client's assigned address sits inside the daemon's `Address6` prefix, so the daemon's own device-prefix route (`fd00:b0::/64 dev burrow0`) is what hands a reply to the TUN, where the v6 table finishes the delivery — the v4 mirror of how `Address`'s prefix serves v4. The root-gated test (`TestUpRealIPCommands`) proves the full path with a real `ping6` through two live TUN devices.

On the client side the assignment is applied as a point-to-point `/128` (the tunnel network is routed, not on-link), mirroring the v4 `/32`, and routes come from `AllowedIPs6` — or, when unset, from the assigned address at the record's `prefix6` (`/128` when the server sent no prefix). A `::/0` in `AllowedIPs6` takes the v6 default route; it is guarded against cutting off the tunnel only when the endpoint is an IPv6 literal, because with an IPv4 or name endpoint the v4 guard already pins the pre-session path (an IPv6-literal endpoint with no v6 route to it fails at the guard probe before the device opens, like the v4 guard).

The address families are enforced on both sides of that rule:

- **What refuses.** `AllowedIPs6` is a promise that v6 flows get tunnel routes, and the whole IPv6 block — address and routes — runs only when the session's record carries an IPv6 assignment. A conf that sets `AllowedIPs6` against a record with no v6 assignment therefore exits before its first command with `up: conf sets AllowedIPs6 but server assigned no IPv6`, the same fail-closed boundary as `Address6`: the alternative was applying none of the promised routes in silence and leaving every v6 flow on the physical default in cleartext. Nothing has run when it fires, so the refusal mutates no state.
- **Cleartext warning.** Beyond the refusal boundary, every v6 flow this path does not route leaves through the physical default interface — unencrypted: no `tun6_ip` in the client's ring entry (per-client v6 off), no `AllowedIPs6`, a v6-literal endpoint with no v6 route coverage. If your workload needs v6 inside the tunnel, audit the ring entry, the record, and the conf together; a v6 flow that misses the tunnel is visible to any on-path observer regardless of the session's policy.
- **What gets guarded.** Each endpoint pin belongs to the family of the endpoint address it protects and is formatted from the parsed address: the v4 `/32` fires exactly when the endpoint has an IPv4 the v4 route set would carry, the v6 `/128` exactly when it has an IPv6 the v6 set would carry (IPv4-mapped syntax counts as IPv4). A v6-literal endpoint under a v4-only route set therefore ships no pin at all, and a v4 or name endpoint takes the v6 default unguarded (see [What up applies](#what-up-applies-and-in-which-order)).

What stays operator-owned for v6, same as v4: `net.ipv6.conf.all.forwarding=1` on the daemon, NAT66 or a public prefix for outbound client v6 (`ip6tables -t nat -A POSTROUTING -o eth0 -j MASQUERADE`), and firewall rules. A minimal dual-stack session from the conf examples above: daemon with `Address6 = fd00:b0::1/64`, alice's ring entry with `"tun6_ip":"fd00:b0::2"`, client conf with `AllowedIPs6 = ::/0` — then `ping6 fd00:b0::1` from the client reaches the tunnel, and outbound v6 reaches the internet once the daemon forwards and masquerades.

## Key rotation and liveness

Authenticated sessions rotate their session keys and detect dead tunnels while they run. All five flags below require an authenticated session; giving any of them on a legacy one-shot stdio path is an error. Either side may initiate a rekey (a duplicate INIT from the other side terminates the session, per the simultaneous-initiation guard in `pkg/tunnel`). A rekey is a short exchange on the control plane (10 s reply deadline); during it, packets in flight keep flowing on both ends. The exchange's control writes — the INIT and CONFIRM frames, and the Ping/RekeyAsk sends — are bounded by the earliest of the exchange's context deadline and the configured write bound (`--write-timeout` / `[Tunnel] WriteTimeout`): a configured write timeout bounds the socket write even when the context allows a longer wait, so a stalled peer cannot park a control write for the whole context window.

How those ends reach the exit code is the same on every plane: a session that died of a failed rekey (`state=rekey-failed`), a dead tunnel (`state=liveness-timeout`), a truncated transport (`state=truncated`, a peer that vanished without an authenticated EOF frame), or a packet device that disappeared under the client (`state=device-failure`, this side's own interface gone while its session was still live) exits `dial` non-zero naming that reason — even when a signal lands in the same instant, which used to swallow the end and exit 0. A genuinely clean end still exits 0: the peer's EOF frame, or a signal that stopped a healthy session — including the moment a signal's own teardown closes the device under a pump that was reading from it. A supervisor therefore restarts a client that actually lost its tunnel and leaves down one you stopped on purpose. A signal that stopped a healthy session still exits 0, but a cleanup fault on an otherwise-clean end is not silent: a teardown command that failed after the session end, or a failing `--down-cmd`/`DownCmd` hook, promotes the exit to non-zero carrying that cause — on every plane, including the `up` server conf and the `serve` daemon — mirroring the rule that a failed teardown on a clean session is not a clean end. What stays log-only is cleanup noise that cannot change the outcome: a close error on a transport already dead, a retained gap pin the kernel refused to delete. An opt-in alternative to the supervisor restart is `--reconnect`: it recovers from those failure ends inside the process with fresh full sessions, on the same exit contract — exit 0 exactly when the last session ended clean or a signal stopped it, exit 1 with the last recorded reason when the budget is spent ([Bounded reconnect](#bounded-reconnect)).

Client (`dial`):

| Flag | Default | Meaning |
|---|---|---|
| `--rekey D` | `1h` | client rekey interval; `0` disables the timer, so keys rotate only on a server ask |
| `--keepalive D` | `30s` | ping interval; `0` disables pings (and with them the derived dead timeout) |
| `--dead-timeout D` | `0` | close the session when no frame arrives within this; `0` derives `3x --keepalive`, an explicit value must exceed it |

Server (`serve --daemon`):

| Flag | Default | Meaning |
|---|---|---|
| `--rekey-max D` | `1h` | ask a client to rekey when its key ages past this or passes 2^28 frames; evict at twice this age (`state=rekey-timeout`) |
| `--idle-timeout D` | `0` | evict a session whose traffic and pings idle past this (`state=idle-timeout`); `0` disables eviction |

What each clock measures:

- The client pings every `--keepalive`; the daemon answers each ping with a pong. Pings are what keep the daemon's `--idle-timeout` clock from evicting a quiet-but-alive client. Pongs are what keep the client's `--dead-timeout` clock from declaring a dead tunnel.
- The `--rekey` timer rotates keys on schedule. Even at `--rekey 0`, a daemon ask still triggers a rotation, so `--rekey 0` alone does not freeze the key.
- `--dead-timeout 0` means "derive `3x --keepalive`", not "off". Both clocks are off only with `--keepalive 0 --dead-timeout 0`: no pings, no liveness detection, a silent tunnel stays open until one side's transport fails.
- A rekey that fails for any non-trivial reason kills the session: the client logs `client=<id> state=rekey-failed` and closes. There is no soft abort and no retry inside the session — recovery is always a fresh session, either supplied by a supervisor (see the systemd recipe below, and the complete unit for `up` in [Running under systemd](#running-under-systemd)) or driven by the client itself with an explicit reconnect budget, `--reconnect` ([Bounded reconnect](#bounded-reconnect)).
- The daemon checks each session at most every 15 s, so asks and evictions fire within 15 s of crossing a threshold.

A successful rekey logs one line on each side:

```
client=<id> rekey epoch=<n> reason=<timer|ask|frames> duration=<d>
session=<id> client=<id> rekey epoch=<n> reason=ask duration=<d>
```

The daemon line appears only for rekeys it asked for; client-timer rekeys are logged by the client alone. The session close line carries the total as `rekeys=<n>`.

`--idle-timeout` below `90s` (3x the default client keepalive) is usually a misconfiguration: a client pinging at the default 30 s can still be evicted as idle. The daemon warns once at startup when you set it that low.

Recipes:

```bash
# long-lived keys: only the daemon rotates (the client opts out) at 24h
sudo ./burrow serve --daemon ... --rekey-max 24h
sudo ./burrow dial ... --rekey 0

# fast loss detection on an unreliable link
sudo ./burrow dial ... --keepalive 10s --dead-timeout 60s

# fully manual: no rotations, no pings, no liveness clock
sudo ./burrow dial ... --rekey 0 --keepalive 0
```

Because a failed rekey or a liveness timeout ends the session instead of retrying inside it, run the client under a supervisor — or give the process its own bounded recovery budget instead ([Bounded reconnect](#bounded-reconnect)):

```ini
[Service]
ExecStart=/usr/local/bin/burrow dial ...
Restart=always
RestartSec=5
```

### Bounded reconnect

By default every session end is terminal for the client process. `--reconnect <n>` — on `dial` (authenticated) and on `up` with a client conf, or `[Tunnel] Reconnect = <n>` in that conf — opts into a bounded recovery budget: after a failure end the client tears the session down completely and establishes a fresh, full v4 session — TCP/pool dial, v4 auth with a new ephemeral ML-KEM-1024 and the usual identity-pin verification, tunnel handshake, a fresh network-info record consumed. There is no session resumption and no state carryover across a reconnect. The value is `0..1000`; `0` — the default — is off, and the client behaves exactly as before the flag existed. Where flag and conf key are both present they must be equal, or the run fails before dialing: `burrow: --reconnect 5 conflicts with [Tunnel] Reconnect 2 in /etc/burrow/alice.conf`.

What earns a fresh session, and what stays terminal:

| How the last session ended | Behavior with `--reconnect` |
|---|---|
| Operator signal (`SIGINT`/`SIGTERM`) | never reconnects; exit class as today (a signal that stopped a healthy session exits 0, a failure recorded in the same instant keeps its non-zero class). A signal during a backoff wait interrupts the wait and exits 0 with no attempt charged |
| Clean server close — the peer's authenticated EOF frame, including a revocation eviction close (key removed from the ring or rotated) | terminal, exit 0: a clean close is an instruction, not a failure |
| Local config/validation error (bad identity file, conf address disagreeing with the record, refused `ip` command) | terminal, exit 1: a retry cannot change the answer |
| Pinned server identity mismatch | terminal, exit 1, zero attempts charged: the mismatch is revocation truth and is never retried — fail closed |
| `state=rekey-failed` | reconnect |
| `state=liveness-timeout` | reconnect |
| Truncated transport (`state=truncated`) — the peer died without an authenticated EOF frame; a kernel that gave up on the socket (`connection timed out`, `no route to host`, `network is unreachable`, `broken pipe`) is that class and is named as the cause | reconnect |
| This side's packet device ended while its session was live (`state=device-failure`) — the interface went away under a running tunnel | reconnect, burning an attempt: every attempt opens its own device |
| An established session that broke on this side for any other reason (`local-failure`) — a desynchronized frame stream, a refused device write | reconnect |
| A local end this process cannot repair — a broken pipe on the stdout burrow was piped into | terminal, exit 1 naming which end died: every retry would fail the same way |
| Dial failure — timeout, connection refused, including the very first dial | reconnect |
| Auth refused by the server — unknown client, bad signature, `overloaded=` admission | reconnect, burning an attempt; each refusal logs `client=<id> state=rejected err=…` |
| Auth refusal the client read and understood — the daemon answered with a refusal record naming its reason (`burrow: need protocol v4`, `burrow: suite 0x02 not in fips`) | terminal, exit 1, zero attempts charged: the answer is known, so a fresh session would be told the same thing. The version reason logs `client=<id> state=unsupported-version err=…`, the suite reason `state=refused-suite err=…`; neither reaches the attempt or exhausted lines |
| Auth refusal the client read naming a **revoked identity** — the record's reason is `identity revoked`, because the ring marks that bundle revoked and the daemon refuses the hello before the session exists | terminal, exit **2**, zero attempts charged, logs `client=<id> state=refused err=…identity revoked`: never reconnects and never exits 0, because the answer is final for the identity rather than for the session — not on a retry, not on a reload, not on a fresh session. The shipped unit lists exit 2 in `RestartPreventExitStatus`, so `Restart=on-failure` cannot cycle a revoked client back into cleartext traffic on the physical default route |
| Auth refusal the client could not read — a pre-v4 daemon's bare cleartext reason, or a bare close/EOF mid-exchange | reconnect, burning an attempt like any auth refusal: these are the same bytes a network fault produces, so they never inherit the zero-charge rule of a record the client understood |
| Eviction (key removed from the ring or rotated) — including a key that simply **aged out**: past its `not_after` the daemon refuses it at authentication and at the session's next rekey, and closes the live session in this same `key rotated` class | the closed session is the clean-close row above; a fresh dial that the server refuses burns attempts until the budget ends — the server is the source of truth. Age is routine lifecycle, so it is never the revoked class above: the client is expected to come back on the id's other key |
| Eviction (assignment changed, `tun_ip`/`tun6_ip` moved in the new ring generation) | the closed session's transport is killed raw, so the client classifies it as truncated and reconnects at the new address |
| Eviction (health timeout — the daemon's `--rekey-max` age or `--idle-timeout` clock fires; the daemon logs `state=rekey-timeout` or `state=idle-timeout`) | the client is still authorized, so the eviction is not an instruction: the transport is killed raw, the client classifies the end as truncated, and it reconnects |

Backoff between attempts is `min(1s × 2^(k-1), 30s)` — doubling, capped at 30 s — fully jittered: each delay is a uniform draw from `crypto/rand` in `[0, cap]` at millisecond precision. `k` counts consecutive failed attempts since the last session that worked: a session that stays active for at least 600 s clears the counter, so the budget bounds consecutive failures, not the process lifetime. When the budget is exhausted the process exits 1 carrying the last session's failure — the same shape as a terminal failure without the flag.

Three lines are added to the client log stream — one per scheduled attempt, per successful reconnect, and per exhaustion:

```
reconnect attempt=<k>/<n> in=<delay>s reason=<state>
reconnect ok attempt=<k>/<n> session=<id> ip=<v4> ip6=<v6|none>
reconnect exhausted attempts=<n> last=<state>
```

`<state>` reuses the close-reason vocabulary (`rekey-failed`, `liveness-timeout`, `truncated`, `rejected`, `evicted`) plus the values the client names itself: `connect-failed` for dial-level failures, `device-failure` when this side's own packet device ended under a live session, `local-failure` when an established session broke here rather than being truncated by the peer, `sa-expired` when the kernel SA state expired and reprogramming could not rescue it, `esp-path-dead` when the in-band echo probe found the ESP data path dead while the TCP control channel stayed healthy (both ESP-session classes, reconnectable like the rest of this vocabulary), and `unsupported-version` / `refused-suite` for the two refusals the server named by record — those two are terminal and charge nothing, while every refusal the client could not read stays `rejected` and stays charged. The two local values exist so a run is never sent to diagnose the server for the loss of its own machine's interface or of a pipe it was writing into. `<delay>` renders like `1s`, `0.5s`, or `30s`. The `ok` line names the attempt it satisfies and the addresses from that session's own record — the first session of a run never logs one. No reconnect line carries seed or key material.

The gap on the packet plane matters: before each attempt the reconnect runs the same LIFO `netconf` teardown a normal stop runs — the interface is destroyed through the device's own descriptor-derived identity (never a delete by name, which could kill a renamed or recreated interface wearing the old name) — and the fresh session then applies addresses, MTU, and routes from **the new session's record** through the same logged `ip` runner. A session's routes die with its interface, so while a reconnect budget is active burrow keeps coverage **outside** the per-session teardown: when the run starts it installs a retained `blackhole` deny route for every protected prefix (a default request expands to the two `/1` halves) at metric 9100, plus a host-route exception pinning the transport endpoint so the redial itself keeps its path. Through the gap between sessions that coverage is what the routing table holds: tunnel traffic silently dies at the deny instead of leaking through the physical default in cleartext, and the endpoint stays reachable. The coverage is widened after each session to whatever that session actually routed, survives every per-session undo, and is removed — in exact reverse order — only when the reconnect loop truly ends. The retained coverage is applied with `ip route replace`, so a restart against a host that still holds a stranded exception or blackhole converges instead of failing `File exists`, and `burrow down` removes the same set after a hard kill. The retained set is family-exact, and it follows delivery rather than request: what installs before the first dial is the conf's IPv4 policy (the family every run applies), and the IPv6 halves join with the session whose record actually delivered an IPv6 assignment — the same rule that makes a v6-less record refuse a conf with `AllowedIPs6` rather than apply no v6 route in silence — so no run ever holds a v6 deny over a v6 path the tunnel never carried. Each endpoint exception belongs to the family of the address it protects and is formatted from the parsed address (an IPv4-mapped endpoint is pinned as the v4 `/32` the v4 denies swallow), and for an `Endpoint` that is a name, the pre-dial install pins every leg the resolver returns as soon as coverage of that family exists — a dual-stack name whose v6 leg stayed unpinned could not redial after the v6 denies landed. Each session then narrows the retained set to what the tunnel actually uses: the exception that survives is the address the authenticated socket carried, and legs that never authenticated are deleted from metric 9100 (a refused delete is logged and the leg is kept for a later session to retry). A spoofed answer to the endpoint's lookup therefore cannot leave a permanent cleartext exception route behind: only the address that passed the session's authentication is retained. The re-pin derives the endpoint exception from the main routing table only: when `ip rule` shows a policy rule that looks up a table other than main or local at a priority consulted before main, burrow warns once per address `up: gap coverage: policy rules may change the route answer for <address>: the re-pin derives the exception from the main table only` — policy routing can send the endpoint somewhere the main-table answer does not, and the re-pin follows the main table regardless. With the budget off (the default) nothing changes: the gap behaves exactly as a manual restart, and the command list is byte-for-byte what it has always been. A reassigned `tun_ip`/`tun6_ip` (after a server key-ring edit) lands correctly because the interface is rebuilt from the new record; a stale address from the dead session is never kept. On the stdio plane, stdin forwarding is suspended during the gap — the upstream pipe sees backpressure, and bytes already buffered for the dead transport are lost exactly as they are on any transport death — and stdout is not reset: the server's stream continues into the same stdout.

The operational upshot for systemd: `up` with a reconnect budget can start before the daemon exists — the first dial is retried like any other failure — and the teardown/rebuild between sessions logs exactly what a manual restart logs.

### Rotating a client identity with overlap

Neither end restarts. Each end reloads: the **daemon** takes `SIGHUP` (where your unit maps reload to `HUP`, `systemctl reload burrow@<iface>`; otherwise `systemctl kill -s HUP burrow@<iface>`, or `kill -HUP <daemon pid>` — the shipped contrib unit's `ExecReload` is the *client's* `SIGUSR1` hook, so carry an `HUP` reload hook on a daemon unit if you want `systemctl reload` there), and the **client** takes `SIGUSR1` (`kill -USR1 <client>`, the shipped unit's `ExecReload`).

Step 1's flags: `--rotate` is the in-place path — the new seed lands atomically at the existing destinations and each previous file is kept as `<path>.bak`, with the backup taken before any write, so a rotation that cannot back up refuses and destroys nothing (`--rotate` replaces `--force`; the two together are refused). `--validity` is a Go duration — the same grammar the conf documents, so one year is `8760h`, not `365d` — and the command prints the resulting `not_after=<RFC3339>` on its result line; keygen writes no ring entry, so that instant is exactly what step 2 records as the new entry's `not_after`.

Neither end binds a signing identity to the connection: a signature uses whatever generation is current at the instant of signing, read under the holder's lock, so a swap between two packets of one flight cannot produce a mixed-generation flight. A receiver keeps the generation it verified for the lifetime of the flight it is verifying and never re-resolves mid-flight. Rekeying continues on the existing session — there is no re-handshake and no wire change, because the rekey carries no identity signature. A packet in flight across the swap verifies because both generations are valid at that moment; that guarantee is exactly what an early retirement removes, which is why retirement — held outside the routine runbook — is the only step allowed to end sessions.

```
1. burrow identity-keygen --rotate --validity 8760h   → prints new fingerprint + selector, writes the
   new seed atomically (temp + fsync + rename), keeps the previous seed as <path>.bak
2. add the new key to clients.json under the same id, not_before now, not_after now+30d
3. systemctl reload burrow@<iface>     → daemon hot-swaps its verifier generation: both keys valid,
   zero evictions, no restart, live sessions untouched
4. kill -USR1 <client>                 → client hot-swaps its signer generation and pin generation:
   no restart, no reconnect, live session untouched; the next signing event uses the new key
5. burrow check pin            (client) and burrow status --json   (daemon): both keys present; live
   sessions still on the old key = count the sessions whose client_identity_fingerprint equals the old
   fingerprint (status prints no dedicated counter; the keys[] rows name every fingerprint in the ring)
6. (no step)  → retirement is NOT part of this runbook. K1 stays in the ring until past
   its not_after and ages out on its own validity window; nothing is removed and nothing is dropped
   --  early retirement is a compromise-response action only:
   burrow identity-keygen --retire --id <id> + reload  → prints the live-session count first, then closes
   those sessions with reason="key rotated" (reconnectable), NOT the terminal revocation close
```

Steps 1-5 are what "zero downtime" claims: the add and the hot swap drop nothing, and neither process restarts. The honest edge is the ageing boundary, not a runbook step — a live session's *authenticated* identity is fixed at its handshake, so when K1 passes `not_after` the session is refused at its next rekey and the client re-authenticates on K2. That re-authentication is scheduled, predictable, and covered by the retained [metric-9100 coverage](#bounded-reconnect) only when the client runs with `--reconnect`; without it the gap is cleartext traffic, and this drill says so rather than claiming zero drops forever. Early `--retire` deliberately sits outside this runbook: it is how an operator responds to a suspected compromise, and it is the one action that ends sessions on purpose.

### Rotating a server identity with overlap

The daemon's identity signer generation reloads in place on `SIGHUP` (`ReloadServerIdentity` re-reads `ServerKeyFile`); clients reload their pin generations on `SIGUSR1`. No end restarts. `server-keygen --rotate --validity` behaves exactly as in the client drill: an in-place publish with `<path>.bak` backups of both destinations, and a `not_after=<RFC3339>` print for whatever validity record the deployment keeps (a Go duration — `8760h` is one year).

```
1. burrow server-keygen --rotate --validity 8760h     → new seed + new fingerprint + selector
2. every client adds the new fingerprint to its pin file; kill -USR1 each client (no reconnect)
3. systemctl reload burrow@<iface>   → daemon hot-swaps its identity signer generation in place: new
   handshakes present the new bundle, live sessions keep running on the identity they authenticated
   with, no restart, no dropped session
4. after every client has reconnected at least once (count the sessions in burrow status whose
   server_identity_fingerprint still equals the old fingerprint), remove the old fingerprint from pins;
   the old seed stays readable but unused
```

## Status and reload

A running daemon has two operator surfaces: a Unix **status control socket** that `burrow status` reads, and **`SIGHUP`**, which re-reads the client key ring. Neither one touches the wire — no frame, record, or handshake changes — and `status` is a pure read: nothing on the socket mutates the daemon, so asking about a session cannot disturb it.

### Enabling the status socket

The socket is off unless you ask for it, and it exists only in daemon mode: the `serve --daemon` flag path, or an `up` server conf. It binds **before** the listener starts serving, so it is present exactly when sessions can be, and a bind failure fails daemon startup rather than announcing a daemon nobody can query.

Flag path:

```bash
burrow serve --daemon --addr 0.0.0.0:9000 \
  --client-key-file /etc/burrow/clients.json \
  --server-key-file /etc/burrow/server.key \
  --status-socket /run/burrow.sock
```

Conf path — one optional key in the server conf's `[Daemon]` section (the same block shown in [The conf file](#the-conf-file)):

```ini
[Daemon]
Listen = 0.0.0.0:9000
ClientKeyFile = /etc/burrow/clients.json
ServerKeyFile = /etc/burrow/server.key
StatusSocket = /run/burrow.sock
```

What the socket does:

| Situation | Behavior |
|---|---|
| `--status-socket` without `--daemon` | `--status-socket requires --daemon`, checked before anything binds, so a refused flag leaves no socket file behind |
| File mode | `0600`, applied immediately after bind; the short window between bind and chmod carries the umask default |
| Path exists and something is listening | startup fails with `status socket "/run/burrow.sock" already in use` — another daemon owns that socket, and taking it over would silently split status traffic |
| Path exists and nothing is listening | the file is stale (a `kill -9`ed daemon, a stray `touch`): the next start dials it, the dial fails, the file is removed, and the bind proceeds. No manual cleanup after a hard kill |
| Path exists and is *not a socket* (a regular file, a directory, a FIFO) | startup fails with `status socket path exists and is not a socket: <path>` — burrow removes only a stale socket it could recreate; any other object at that path is not its file to delete, so it refuses and names it instead of silently destroying someone else's |
| Path longer than 108 bytes | `status socket path "<p>" too long (<n> bytes, max 108)` — Linux's `sun_path` limit, reported as a clear message instead of a raw syscall error |
| The protocol | no request parsing: accept → exactly one newline-terminated JSON document → EOF. Concurrent readers are fine; each gets a whole document |
| During and after shutdown | the socket keeps answering through the entire drain window, with `state=draining` session rows; when the daemon exits (clean, or after a drain-then-force) the listener closes and the socket file is removed |

### `burrow status`

```bash
burrow status /run/burrow.sock
burrow status --json /run/burrow.sock | jq '.sessions[] | {client, plane, state, sent}'
```

The default output is a `text/tabwriter` table, one row per live session. This is the transcript the CLI golden test pins, verbatim:

```
burrow daemon 127.0.0.1:20600 handshake=v4 policy=aesgcm clients=2/64 uptime=1h16m7s fingerprint=abababababababababababababababababababababababababababababababababababababababababababababababab
keyring: /etc/burrow/clients.json (5 clients, sha256 cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd)
identity: enforce= clock=- max_seen_clock=- backward_steps=0 expiry_warn=- expiring_soon=0 keyring_bytes=0
CLIENT  ID  PLANE    STATE   REMOTE             AGE   REKEYS  SENT  RECV  DROPPED
alice   s3  packets  active  203.0.113.7:52112  2m3s  1       120   98    2
-       s5  stdio    active  203.0.113.9:40123  40s   0       -     -     -
```

Reading it:

- The summary line is the daemon itself: what it listens on (the single address, or the pool joined exactly as the `daemon serving pool …` startup line joins it), the handshake (always `v4` — the authenticated wire protocol the daemon speaks; the field stayed in the schema as a constant when the unauthenticated daemon mode and the `--handshake` flag that used to vary it were removed), the policy, `clients=<current>/<max>`, uptime, and the server identity fingerprint — the SHA-384 of the daemon's long-lived identity bundle, exactly what clients pin — which is empty only in the defensive no-identity case (every daemon path requires `--server-key-file`).
- The `keyring` line names the file the daemon loaded, how many clients it holds, and `sha256 <hex>`: the SHA-256 of the **exact ring bytes the daemon accepted**. It prints `keyring: none` (JSON `null`) for a daemon that holds no ring; since the v1 daemon mode was removed every daemon path loads one, so this is the defensive case only.
- The `identity` line is daemon-scope identity-lifecycle truth — it is complete with zero live sessions. `enforce` is the revocation-enforcement mode in force (`load` or `next-rekey`; `-` only in the pinned synthetic fixtures, a live daemon always reports one); `clock` is the daemon's deciding clock for identity validity (RFC3339 UTC) and `max_seen_clock` the furthest instant it has ever believed; `backward_steps` counts clock corrections larger than the five-minute window tolerance the identity layer itself grants — a VM restored from an old snapshot raises it instead of silently re-admitting a key that had already expired; `expiry_warn` is the expiry-warning window in force (`-` when switched off); `expiring_soon` is how many loaded keys the daemon will refuse inside that window; `keyring_bytes` is the size of the accepted ring bytes (the figure the ring size ceiling is judged against; `-` with no ring). A `keyring load error:` line appears below it when the last reload was refused — the generation above is then still in service.
- `AGE` is the session's age in `time.Duration` form, derived from its start time. There is no per-packet activity clock, so age is all the daemon reports.
- `SENT`/`RECV`/`DROPPED` are packet-plane counters. A `plane=stdio` row prints `-` in all three, and its JSON omits `sent`/`recv`/`dropped` entirely rather than zero-filling them.
- `CLIENT` prints `-` when the session carries no client id (JSON `auth` is `""` for the same reason). Every session the authenticated daemon admits has one, so `-` appears only in the pinned no-identity fixture rows below.
- Rows are ordered oldest-first (`startedAt` ascending). `STATE` is `active`, or `draining` while the daemon is shutting down and the socket still answers.

The no-ring/no-identity form the same CLI golden test pins — a synthetic snapshot with an empty registry, since a live authenticated daemon always has a ring and an identity key — prints the header with no rows:

```
burrow daemon 127.0.0.1:20600 handshake=v4 policy=plain clients=2/0 uptime=1h16m7s fingerprint=
keyring: none
identity: enforce= clock=- max_seen_clock=- backward_steps=0 expiry_warn=- expiring_soon=0 keyring_bytes=-
CLIENT  ID  PLANE  STATE  REMOTE  AGE  REKEYS  SENT  RECV  DROPPED
```

The `draining` state is what the socket answers with after `SIGTERM`, live from a daemon asked to shut down while a stdio session was still up:

```
CLIENT  ID                                PLANE  STATE     REMOTE  AGE  REKEYS  SENT  RECV  DROPPED
alice   47b09e3625fdb39c7361c274161fd2d3  stdio  draining  @       1s   0       -     -     -
```

`--json` writes the daemon's bytes verbatim — the form for scripts and `jq`. The document is `version: 2`:

| Field | Notes |
|---|---|
| `version` | always `2` (the version 1 document, minus the refusal counters, is the additive superset — readers tolerate unknown fields) |
| `fingerprint` | server identity fingerprint; `""` only in the defensive no-identity case (every daemon path requires `--server-key-file`) |
| `listening`, `handshake`, `policy` | the same values as the summary line; `handshake` is the constant `"v4"` — the authenticated wire protocol the daemon speaks, kept as a constant since the flag and the mode it used to select were removed |
| `maxClients`, `clients` | the cap (`0` = unlimited) and the current registry count; a draining session still holds its slot until it leaves |
| `startedAt`, `uptimeSeconds` | daemon start (RFC3339 UTC) and uptime |
| `keyring` | `{"path": "...", "clients": <n>, "sha256": "<hex of the accepted bytes>", "keyring_bytes": <n>}`, or `null` with no ring |
| `sessions[]` | `id`, `client`, `remote`, `plane` (`packets` or `stdio`), `policy`, `state`, `auth`, `startedAt`, `ageSeconds`, `rekeys` — plus `sent`, `recv`, `dropped` on `plane=packets` rows only — plus, on ESP rows, the kernel XFRM counters `esp_bytes`, `esp_packets`, `esp_replay_window`, `esp_replay`, `esp_failed` (live) and `esp_cum_bytes`, `esp_cum_packets`, `esp_cum_replay_window`, `esp_cum_replay`, `esp_cum_failed` (cumulative) — plus the session-truth block below, always present on every row |
| Session truth (every row) | `suite` (the declared, echoed cipher suite as `0xNN`), `sig_alg` (the identity signature pair, `ml-dsa-87+ed25519`), `kem_fingerprint` (SHA-384 of this session's ephemeral KEM public key), `server_identity_fingerprint` (SHA-384 of the daemon's own identity bundle — what clients pin), `client_identity_fingerprint` (SHA-384 of the admitted client's key-ring bundle), `pinned` (bool), `handshake_bytes` (int, bytes moved during the auth exchange), `x25519_ephemeral` (SHA-384 hex of the daemon's local X25519 ephemeral public value, same fingerprint convention as `kem_fingerprint`; present only on observed suite-`0x02` rows) |
| `refusals` | every connection the daemon turned away (pre-auth budget and hello-deadline refusals); a cumulative counter |
| `refusals_dropped` | refusal lines that did not reach the daemon's bounded refuse queue (the silent-drop count); a cumulative counter. What a dropped refusal record means for the operator: `refusals` stays exact either way — it is counted when the connection is turned away, not when the line drains — so a non-zero value means the per-peer refusal detail (who, when, why) was under-reported in the refuse log while the totals stayed authoritative. Nothing on the peer side needs remedying; sustained growth across polls says the refuse queue's bound deserves a look |
| `accept_retries` | temporary accept retries across every tunnel serve loop since process start (capped-backoff retries on transient accept errors); a cumulative counter |
| Identity lifecycle (daemon scope, additive at `version: 2`) | `daemon_clock` (RFC3339 UTC the daemon decides identity validity with), `max_seen_clock` (furthest instant ever believed; absent until the first verdict), `clock_backward_steps` (corrections larger than the window tolerance), `revocation_enforce` (`load` or `next-rekey`), `expiry_warn_seconds` (warning window in force; `0` = off), `expiring_within_30d` (keys the daemon will refuse inside the window; the key is named for the default window, the window beside it is the truth), `keyring_load_error` (absent unless the last load was refused; then the refusal text — the older generation stays in service), `keys[]` (per-key `id`, `alg`, `selector` (16 hex), `fingerprint` (`sha384:<hex>`), `not_before`/`not_after` (`unbounded` when the key carries no bound), `revoked`, `state` (`active`/`revoked`/`expired`/`not-yet-valid`), `refuses_at` (the instant the refusal lands, absent when unbounded), `expiring_soon` — the ring's own verdicts at `daemon_clock`, present whenever a ring is loaded, with or without sessions) |

The session-truth keys are **always emitted on every row** — consumers can bind to the key set alone and never need an existence check. An absent *observation* is reported as the field's zero value, never as a missing key: `""` means the daemon did not observe that value for this session (a legacy-v1-era row, or a client whose identity the ring cannot resolve for `client_identity_fingerprint`), `false`/`0` likewise. The three always-present fingerprints are three distinct values with three distinct meanings and never share a value: the ephemeral KEM key is per-handshake and changes on every reconnect (it is the same value as the startup line's `fingerprint=`), the server identity fingerprint is long-lived and stable across restarts, the client identity fingerprint identifies the ring entry that was admitted. `pinned` is the daemon's *observation of the handshake* — true only when the client asked for the identity presentation to be omitted, which a full-bundle pin does — not a statement that the client verified anything (see pin semantics above); an element-pin or unpinned client reads `pinned=false`. This block is additive growth on the version 2 document: `version` stays `2` because no existing field changed meaning, so readers that tolerate unknown fields (all do) keep working across the change. `x25519_ephemeral` is the one exception to the always-present rule: the emitter omits the key entirely on rows that are not observed suite-`0x02` sessions, so its absence means "this session did not run the hybrid suite", not "unobserved". The ESP counters carry the same omission discipline keyed on the data plane rather than the suite: all ten `esp_*` keys are absent on non-ESP rows and present — even at zero — on ESP rows. The live counters (`esp_bytes` … `esp_failed`) are the kernel XFRM statistics of this session's installed SA pair, read at snapshot time: they move with live traffic and reset when the SA pair is rekeyed or torn down. The cumulative counters (`esp_cum_*`) accumulate across every SA the session deleted, so deleting an SA never loses its counts. `sent`/`recv`/`dropped` keep their userspace source, and `version` stays `2`.

### Scraping and alerting

The socket is a one-shot server: every connection gets exactly one newline-terminated JSON document and EOF, so the idiomatic consumer is a per-poll `burrow status --json /run/burrow.sock | jq ...` in a cron/systemd timer/monitoring agent, never an opened stream. Each poll is independent and carries a whole snapshot: do not diff the previous document to infer liveness — each one is complete. Available headline fields: `version` (always `2`), `listening`, `handshake` (`v4`), `policy`, `maxClients` (`0` = unlimited), `clients` (current registry count), `startedAt`/`uptimeSeconds`, `keyring` (path, clients, sha256 of the accepted bytes — or `null`), `sessions[]`, and the refusal counters `refusals` (every connection the daemon turned away: pre-auth budget and hello-deadline refusals) and `refusals_dropped` (refusal lines that did not reach the daemon's bounded refuse queue — the silent-drop count). A non-zero `refusals_dropped` means the daemon turned away more peers than the refuse log recorded: the `refusals` total is counted at refusal time and stays exact, while some per-peer detail lines (who, when, why) never reached the log — treat the totals as authoritative and the detail as under-reported; nothing on the peer side needs remedying, but sustained growth across polls means the refuse queue's bound deserves a look, plus `accept_retries` (temporary accept retries across every tunnel serve loop since process start). On an ESP-serving daemon the document also carries `esp_refusals` (daemon-side ESP session refusals — a named refusal at the keying exchange or an ownership-range exhaustion) and `esp_install_failures` (kernel install failures at the keying exchange): both cumulative across every session served, present with zero live sessions and present even at zero on an ESP daemon, absent when the daemon never engaged ESP (the userspace posture). The document also carries `esp_oversize_drops` and `esp_cum_oversize_drops`, the oversize-drop counters: outbound packets whose post-encapsulation size exceeds the outer path MTU, observed through the netns-scoped `/proc/net/xfrm_stat` oversize counter. `esp_oversize_drops` is the live delta since the previous snapshot; `esp_cum_oversize_drops` is the cumulative total since the sampler's first observation, restarting from the reset reading when the netns counter resets. Both carry the same absence semantics: present even at zero on an ESP daemon, absent when the daemon never engaged ESP. Per-session counters `sent`/`recv`/`dropped` are per-session, not cumulative: a row re-appears with a fresh counter set when the session is re-established, and there is no history — a session that existed between two polls and is gone by the next does not leave residue. `state` is `active` or `draining`; a stale `active` row after the daemon should have exited means the socket is stale or the daemon is hung — check the lock file, the journal, and the process, and do not alert on the counters themselves. Note also that `status` exits 1 (not a partial document) on a transport failure or an unreadable answer — a cron job should treat exit 1 as the alert trigger, not parse stdout.

Security: the socket is unauthenticated apart from its `0600` mode. Anything that can open it — same uid, or root — sees client ids, peer addresses, and traffic counters. There is no access control beyond the file mode.

By-name refusals (a pre-v4 hello, a demanded suite, an identity the ring refuses) reach the refuse log as aggregate lines: `peer source=v4:203.0.113.7 version=3 refused x4, first=<ts>, last=<ts>, refusals_dropped=<n>` — one line per (source bucket, reason) per flush window, where the reason is `version=<byte>`, `suite=0x<byte>`, or an identity refusal naming the rejected key (`id="<client>" key=<revoked|expired|not-yet-valid> computed_selector=<16 hex> fingerprint=sha384:<hex> not_after=<ts> daemon_clock=<ts>` — the computed selector and fingerprint of the bytes that were refused, never a truncated key prefix), emitted by a 30-second periodic prune and once more when the daemon retires. The source bucket is `/32` for an IPv4 source and `/64` for an IPv6 source (`unknown` for an unparseable remote) — the same scope the pre-authentication cap is defined against — so a line attributes refusals without naming each source port. Because a flush prunes the bucket, summed `x` counts cover only the window since the previous line, not the process lifetime: the authoritative totals are the cumulative `refusals` and `refusals_dropped` in the status document.

A failing `status` exits 1, and its message arrives after burrow's usual `burrow:` error prefix:

- `burrow: status: cannot reach daemon at "/run/burrow.sock": <err>` — wrong path, or the daemon is not running (this also covers a socket file left behind by a `kill -9`ed daemon: it dials, nothing answers)
- `burrow: status: daemon sent an unreadable document: <err>` — the socket answered with something that is not the version 2 document
- `burrow: status: daemon response too large` — the answer exceeded the 4 MiB read cap; the cap applies to `--json` too, because it is a read limit, not a rendering one

### `burrow check`

```bash
burrow check conf /etc/burrow/burrow.conf     # the whole deployment's identity posture
burrow check ring /etc/burrow/clients.json    # one key ring
burrow check pin  /etc/burrow/server.pin      # one server pin file
burrow check ring /etc/burrow/clients.json --expiry-warn 168h
```

Read-only and fully offline: no daemon, no sockets, no new trust boundary — the same readers the daemon itself uses (the ring is read through the same bounded, ceiling-enforced path, so an oversized ring is refused with its byte count and the cap, before parsing), and the same validity rules, including the five-minute clock-skew tolerance applied outward on both ends of every validity window. `check ring` prints the document shape and version the classifier detected, then one line per key with algorithm, selector, fingerprint, validity window, revoked state, and the instant the daemon will refuse it. `check conf` prints the effective revocation-enforce mode and expiry-warning window, then checks the ring the conf points at. `check pin` prints how many pin generations load and each generation's fingerprint and expiry.

Exit classes (0 for everything else, 1 for usage/parse refusals):

| Exit | Means |
|---|---|
| 3 | an identity key (or pin generation) is refused **now**: revoked, expired past its tolerance, or not yet valid — the fix is the ring or the pin, not a restart |
| 4 | a key is accepted now but falls inside the expiry-warning window (`--expiry-warn`, default 30 days; negative switches it off) — rotate before it lands |
| 5 | `check conf`: the ring the conf names cannot load (unreadable, oversized, malformed), so the next `SIGHUP` reload will not take effect and the daemon keeps serving its previous generation; the refusal text names why |

### Reloading the key ring with `SIGHUP`

Edit `/etc/burrow/clients.json` and send `SIGHUP` to the daemon. It re-reads the ring from the path it loaded at start (`--client-key-file`, or `[Daemon].ClientKeyFile` on the conf path). No restart.

- **Retained-and-unchanged clients notice nothing.** A new connection authenticates against the new ring and takes its `tun_ip`/`tun6_ip` from it. Sessions of clients whose entry is *unchanged* keep the ring generation they authenticated with: they are never re-authenticated, never dropped, and a rekey on an old session still succeeds after the file changed around them.
- **Revocation takes effect immediately.** The reload diffs the two ring generations by each session's authenticated **(id, key) pair**, not just the id: an id that vanished is force-closed with a line-end ` reason=key removed from ring`, a retained id whose `public_key` was replaced — the stolen-device response — is force-closed with ` reason=key rotated`, a retained client whose `tun_ip`/`tun6_ip` moved in the new ring generation is force-closed with ` reason=assignment changed`, and a session whose authenticated bundle is marked **revoked** in the new generation is force-closed with ` reason=key revoked`. All four log `state=evicted` and all four release the session's `tun_ip`/`tun6_ip` claim when they close so the address can be reassigned on the next reload. The two classes are not interchangeable. The removal- and rotation-evictions are the reconnectable class: age and rotation are routine lifecycle, so the client is expected to come back on a live key (the removal- and rotation-evictions end the client process clean — exit 0, the authenticated EOF frame, the same exit class as any peer-side close; a session still carrying live stream traffic has its transport killed, so that client sees the truncated class and redials). The `key revoked` eviction is the terminal class: its transport is killed raw exactly like the assignment-change one — an EOF frame would tell the client "the server closed it cleanly, exit 0", which is the answer a revoked peer must never get — and the same reason is what refuses that client's next hello before its session exists, answered with the refusal record that names `identity revoked`, which the client exits 2 on and never retries (see [Bounded reconnect](#bounded-reconnect)). A key that merely aged out — past `not_after`, still listed — is **not** the revoked class: it is refused at authentication and at the live session's next rekey in the `key rotated` class, so the client re-authenticates on the id's other key instead of dying. The force-closes are **dispatched**, not serial: one victim parked behind a backpressured writer delays neither the next eviction nor the `SIGHUP` watcher.
- **A session mid-handshake cannot slip through the swap.** Each session re-checks the live ring exactly once, immediately after it registers its eviction hook at auth success: a client that authenticated against the previous generation and is admitted only after the reload lands is refused or evicted on the spot, through the same primitive and with the same close line.
- **A broken edit cannot kill the daemon.** Malformed JSON, a duplicate `tun_ip`/`tun6_ip`, an unreadable or missing file: the running ring stays in place, the daemon keeps serving and authenticating with it, and the failure is one log line. Fix the file and send `SIGHUP` again.
- **Every daemon has a ring to reload.** Both daemon paths require their key ring at start (`--client-key-file`, `[Daemon].ClientKeyFile`), so `SIGHUP` always reloads; the old v1 no-ring skipped line is gone with the v1 daemon mode.
- **Daemon mode only.** `SIGHUP` is registered by the two daemon paths (`serve --daemon` and the `up` server conf); every other command — a one-shot `serve`, `dial`, a client `up` — keeps Go's default disposition, where `SIGHUP` terminates. `SIGINT`/`SIGTERM` handling is unchanged everywhere.
- **The server identity key is not reloaded.** `ServerKeyFile`/`--server-key-file` rotation stays redeploy-and-restart on the daemon and on every client's pin. Only the client ring is hot.
- A `SIGHUP` that lands during the drain window may still reload; it is harmless (there are no new sessions left to serve) and it is logged.

The two lines a reload logs, as pinned by the tests:

```
daemon keyring reloaded path=/etc/burrow/clients.json clients=2 sha256=<64 hex>
daemon keyring reload failed path=/etc/burrow/clients.json: auth: parse key ring: unexpected end of JSON input
```

Everything after `: ` on a failure line is the same error text `serve` would have printed at startup for the same bytes, so a line you already know how to read is the only thing that changes. `sha256=` on the success line — 64 lowercase hex characters — is the tie between the log and reality: it is the same value `burrow status` prints on its `keyring` line, so the daemon's journal (`journalctl -u <daemon-unit> | grep keyring`) plus `burrow status` tell you exactly which bytes are live and when they changed — after a restart, too, since the startup load computes the same hash and reports it in the document.

Worked example — revoking a client (the shape `TestKeyRingReloadEvictsClientProcess` pins). The daemon serves `alice` and `bob`. Remove alice's entry from `/etc/burrow/clients.json` and send `SIGHUP`:

```bash
# clients.json now holds bob only
kill -HUP "$(pidof burrow)"
```

The daemon logs the reload line, then alice's close line — the state field reads `evicted` and the reason is appended at line end:

```
daemon keyring reloaded path=/etc/burrow/clients.json clients=1 sha256=<64 hex>
session=<session id> client=alice policy=aesgcm auth=mlkem-1024 fingerprint=<64 hex> state=evicted rekeys=<n> duration=<n>s reason=key removed from ring
```

What each side does next:

- **The evicted client exits clean, not truncated.** The daemon releases the session with the authenticated EOF frame (a raw transport death would read as truncation), so alice's `burrow dial` sees the same end class as any peer-side close: stdout hits EOF and the process exits **0** with no `state=` line of its own. Under the exit-code contract a non-zero exit means the transport died, and it didn't — the operator closed it. Exception: an assignment-change eviction closes the transport raw, so the client's end class is truncated — the client is expected to reconnect at the new address. A health-timeout eviction (the daemon's rekey-age or idle clock) is not an instruction to a still-authorized client either: that transport is killed raw as well, and the client likewise sees truncation and exits non-zero naming it (or reconnects, under a reconnect budget).
- **The daemon stays up.** Its status row for alice disappears (`burrow status` prints one row less), alice's `tun_ip`/`tun6_ip` claim is released for reassignment, and a fresh dial from alice is refused from this moment: her id is no longer in the ring.
- **`bob` notices nothing.** His session keeps the ring generation he authenticated against, his close line is byte-identical to any other session's, and a reload that removes nobody logs nothing beyond the single reload line.

On the packet plane the eviction is identical (the same seam serves both): the evicted session's `plane=packets` close line carries `state=evicted` in the state field and the same ` reason=key removed from ring` appended at line end, after its counters.

A **key rotation** reads exactly the same except for the reason. Replace alice's `public_key` in the ring (her id stays) and send `SIGHUP`: her live session is force-closed with the identical close-line shape and ` reason=key rotated` instead. The honest client re-dials on the new key and is never told duplicate-ip: the evicted session released her `tun_ip` claim on its way out.

Recipe:

```bash
burrow identity-keygen --id carol --out /etc/burrow/carol.key --public-key-file /etc/burrow/carol.pub
# add carol's public key hex to /etc/burrow/clients.json, then:
kill -HUP "$(pidof burrow)"                    # or: systemctl kill -s SIGHUP <daemon-unit>
burrow status /run/burrow.sock | sed -n 2p     # keyring line: new sha256, clients=6
```

## Seed sources

`seed-source` writes a 32-byte seed file (mode 0600) and, optionally, a JSON evidence record. The seed material is never logged.

```bash
burrow seed-source --source qkd|pqc|hybrid --out PATH [--evidence-file PATH]
```

### QKD: ETSI GS QKD 014

The QKD source speaks the standard's two routes over mutual TLS:

| Route | Method | URL |
|---|---|---|
| Get key | POST | `https://{KME}/api/v1/keys/{peer_sae}/enc_keys` |
| Get key with key ID | GET | `https://{KME}/api/v1/keys/{peer_sae}/dec_keys?key_ID={uuid}` |

Request body:

```json
{"number": 1, "size": 256}
```

`size` is in bits; 256 bits is the 32-byte tunnel seed. The response is:

```json
{"keys": [{"key_ID": "<uuid>", "key": "<base64 of 32 bytes>"}]}
```

Exactly one key is requested and exactly one key must come back. A count other than one, a key ID that is not a UUID, material that is not exactly 32 bytes, and any status other than 200 all fail closed.

#### Flags

| Flag | Meaning |
|---|---|
| `--kme-url` | local KME base URL, e.g. `https://alicekme` |
| `--sae` | local SAE ID, the CN of the client certificate |
| `--peer-sae` | peer SAE ID, named in the URL path |
| `--key-id` | key ID to fetch; empty asks the KME to mint a new key |
| `--kme-ca` | PEM file with the CA that signs the KME certificate |
| `--kme-system-roots` | verify the https KME against the operating system trust store instead of a pinned `--kme-ca` (explicit opt-in; not combined with `--kme-ca`) |
| `--kme-cert` | PEM client certificate |
| `--kme-key` | PEM private key for the client certificate |
| `--insecure-http` | allow a cleartext `http://` KME endpoint (lab only; off by default) |
| `--timeout` | per-request timeout (default 10 s) |

`--peer-sae` is required. `--kme-cert` and `--kme-key` must be given together; an `https://` URL requires them. A plain `http://` URL is lab-only: it is refused unless `--insecure-http` is passed, and then warned about. The refusal is `burrow: --kme-url "..." is cleartext (http); pass --insecure-http to allow a cleartext key transport`, and the seed layer repeats the gate as `seedlayer: QKD endpoint "..." is cleartext; set InsecureHTTP to allow`. A redirect from `https://` that would land on `http://` is a downgrade and is refused the same way (`etsi: redirect to "..." is cleartext; set InsecureHTTP to allow`); redirects that stay on `https://` are followed.

#### Request a new key (master side)

```bash
burrow seed-source --source qkd \
  --kme-url https://alicekme \
  --kme-ca ca.pem --kme-cert enc-a.pem --kme-key enc-a.key \
  --sae enc-a --peer-sae enc-b \
  --out seed.bin --evidence-file evidence.json
```

The KME assigns the key ID. It appears in the log line and in the evidence record.

#### Fetch the same key (slave side)

```bash
burrow seed-source --source qkd \
  --kme-url https://bobkme \
  --kme-ca ca.pem --kme-cert enc-b.pem --kme-key enc-b.key \
  --sae enc-b --peer-sae enc-a \
  --key-id 550e8400-e29b-41d4-a716-446655440000 \
  --out seed.bin --evidence-file evidence.json
```

The key ID is out of band: copy it from the master's log or evidence file.

One key serves one session. The layer rejects a second fetch of the same key ID and zeroizes the seed material once the tunnel seed is derived.

### PQC: ML-KEM-1024

Generate a keypair first:

```bash
burrow keygen --private-key-file server.private --public-key-file server.public
```

The private key is written mode 0600, the public key mode 0644, and the SHA-384 fingerprint of the public key is printed to stderr. The key material is never printed. Existing targets are refused without `--force`, and the two targets must name different files — both checks run before the keypair is generated, like every keygen ([Client identity and the server key ring](#client-identity-and-the-server-key-ring)).

The client side then encapsulates against the server's public key:

```bash
burrow seed-source --source pqc \
  --role client \
  --public-key-file server.public \
  --fingerprint <sha384 hex from keygen> \
  --ciphertext-file client.ct \
  --out seed.bin --evidence-file evidence.json
```

The server side decapsulates the ciphertext:

```bash
burrow seed-source --source pqc \
  --role server \
  --private-key-file server.private \
  --ciphertext-file client.ct \
  --out seed.bin --evidence-file evidence.json
```

The public key, private key, and ciphertext are exchanged out of band, and the seed file they produce feeds the one-shot stdio paths (`serve`/`dial` with `--seed-file`). `--fingerprint` is a key pin, not an authenticator: the client refuses to encapsulate against a public key whose SHA-384 hex does not match. The property that buys is confidentiality of the shared secret against a peer that follows the protocol, and nothing more — the ciphertext channel itself is unauthenticated. Anyone who can write `--ciphertext-file` can substitute a ciphertext, decapsulating a foreign ciphertext yields a different secret with no error (ML-KEM implicit rejection), and neither the fingerprint nor the encapsulation puts an integrity or authenticity tag on the seed payload. The integrity that does exist lives in the tunnel: under `aesgcm` the AEAD tag covers every stream byte, so a mismatched seed shows up as a session that will not come up rather than as silent corruption. Under `otp` and `plain` there is no tag, so carry the ciphertext over a channel you already trust. That documented channel requirement *is* the control here: the 2026-11-18 full-codebase review recorded the unauthenticated ciphertext boundary as an accepted low, and the one-handshake round re-affirmed it rather than adding a tag key an attacker with write access to the same directory could rewrite alongside the ciphertext.

### Hybrid: QKD + PQC

```bash
burrow seed-source --source hybrid \
  --kme-url https://alicekme \
  --kme-ca ca.pem --kme-cert enc-a.pem --kme-key enc-a.key \
  --sae enc-a --peer-sae enc-b \
  --role server \
  --private-key-file server.private \
  --ciphertext-file client.ct \
  --hash sha384 \
  --out seed.bin --evidence-file evidence.json
```

Both halves are required. A missing QKD or PQC half is an error; the source never silently downgrades. The halves are combined with HKDF (`--hash sha384` or `sha512`, default `sha384`) over the concatenated material.

## Evidence records

`--evidence-file PATH` writes a JSON record beside the seed:

```json
{
  "source": "qkd",
  "method": "qkd",
  "key_id": "550e8400-e29b-41d4-a716-446655440000",
  "key_source_id": "enc-a",
  "session_id": "e5f1c2d3-4a5b-4c6d-8e9f-0a1b2c3d4e5f",
  "key_fingerprint": "d0dc7aa8b6c94f1a2b3c4d5e6f708192a3b4c5d6e7f80912a3b4c5d6e7f80912",
  "consumed": true,
  "fallback_used": false,
  "compliance_profile": "no cipher operation performed (observed: operation seed-source, negotiated suite none, configured cipher policy aesgcm, no peer identity, seed input source qkd, method qkd, FIPS 140-3 mode not enforced)",
  "timestamp": "2026-11-16T22:00:00Z"
}
```

The record never carries seed material. `compliance_profile` is built per run from what the run actually did, never from the configured policy alone: a claim head — `CNSA 2.0 key-establishment/symmetric` for an `aesgcm` tunnel session, `non-CNSA` for `otp`, `none` for `plain`, and `no cipher operation performed` for a standalone seed-source run, which performs no cipher and shows its policy only as `configured cipher policy X` — qualified by a `partial:` list and an `observed:` tail that names what that run actually saw (the operation, the negotiated suite, the cipher policy, the peer-identity status, the seed inputs with the record-layer derivation rewritten to follow the policy in force, the FIPS mode). The `aesgcm` head is deliberately qualified: the key establishment (ML-KEM-1024) and the symmetric cipher (AES-256-GCM) are CNSA 2.0, but the HMAC-SHA256 tunnel-key expansion is not, and in authenticated sessions the ML-DSA-87/Ed25519 hybrid signature pair is not either — so the record never claims full CNSA 2.0. On an ESP session the record additionally carries a kernel data path clause, `kernel data path observed: <alg> key <kbits>-bit icv <n>-bit replay window <w> esn off on kernel <release>, kernel-fips <value>, lockdown <value>`. Every value is the kernel's own read-back at record time, recorded verbatim-whatever-the-kernel-reports and never asserted equal to any expected kernel. The `kernel-fips` and `lockdown` values are separate kernel-knob observations, distinct from the Go-module FIPS mode already named in the observed tail; the wording never lets one imply the other. When `/proc/sys/crypto/fips_enabled` or `/sys/kernel/security/lockdown` does not exist, the value is the literal `absent`.

## Timeouts

| Flag | Bounds |
|---|---|
| `--read-timeout` | per-frame read deadline |
| `--write-timeout` | per-frame write deadline |
| `--dial-timeout` | overall pool dial budget (default 10 s) |
| `--timeout` (seed-source) | one KME or key request |

Zero disables a timeout. `--dial-timeout` bounds the pool attempt, not the session. On the conf paths the per-frame write deadline is the `[Tunnel] WriteTimeout` key (see [The conf file](#the-conf-file)), default `0`. A daemon keeps one more bound that is not a timeout: the pre-auth handshake budget (see [Daemon mode](#daemon-mode)).

## Security notes

- `aesgcm` is the CNSA 2.0 key-establishment/symmetric profile, partial: the HMAC-SHA256 tunnel-key expansion — and in authenticated sessions the ML-DSA-87/Ed25519 hybrid signatures — are outside the CNSA 2.0 claim. `otp` and `plain` are not CNSA 2.0.
- A port pool defeats a one-port sniffer only. It is obscurity, not secrecy.
- A live `Conn` never hops ports mid-session.
- QKD keys are one per session. On the `seed-source` path the seed material is zeroized once the tunnel seed is derived; on the session path the assembled derivation input is erased, and the caller's key slices — the client's key-file material and the daemon's fetched material — are left to their owners: burrow does not zeroize them.
- v4 server identity: a pinned client verifies the server's hybrid identity proof (ML-DSA-87 + Ed25519 signatures over the server-tagged v4 transcript) and the presented identity bundle against its pin, before the tunnel handshake, and fails closed on mismatch; an unpinned `dial` only checks self-consistency and logs `server identity=unpinned fingerprint=...` — treat it as unauthenticated.
- The evidence record and logs name the source, method, key ID, and fingerprint. They never name the seed.
- The daemon's status socket is unauthenticated apart from its `0600` mode: anyone who can open it — same uid, or root — reads client ids, peer addresses, and traffic counters. It never exposes seed or key material; the key-ring `sha256` is a change marker, not a secret.
- `plain` ignores the seed for the cipher and uses a zero MAC key; two `plain` peers with different seeds still handshake.

## Library usage

### expand

```go
key, _ := expand.Expand([]byte("my-passphrase"), 32)
enc, _ := expand.ExpandWithInfo(seed, []byte("encryption-key"), 32)
```

### tunnel

```go
c, err := tunnel.NewConnWithPolicy(rw, tunnel.NewPolicy(), "aesgcm", seed, true)
err = c.Handshake()
```

Session ciphers are rebuilt on rekey through the constructor captured at construction: a `Conn` built by `NewConnWithPolicy` rebuilds through that captured constructor, so a later `Policy.Register` under the same name cannot change what a live session rotates to. A low-level `NewConn` rebuilds only when its epoch-0 cipher was one of the package's built-in policies; rebuilding a caller-supplied cipher through its name would silently substitute the registry built-in for the caller's implementation, so that shape fails clearly instead — `tunnel: cannot rebuild caller-supplied cipher "<name>": the session has no rebuild path for it`. The v3 data-key binding carries the same rule: a caller-supplied cipher that advertises a name the registry knows is refused — `tunnel: v3 data-key binding refuses to substitute caller-supplied cipher "<name>" with the registry built-in` — while a name the registry does not know leaves the session on the caller's epoch-0 cipher.

### daemon

```go
reg := daemon.NewRegistry(64)           // concurrent-safe session registry
err := reg.Add(&daemon.Session{ID: id}) // fails closed at the cap
reg.SetDraining()                       // mark every active session draining
```

### seedlayer

```go
session := seedlayer.NewSession() // one key id per session; create one per tunnel session
seed, err := session.QKDRequest(ctx, cfg, requester)
seed, err := session.QKDSeed(ctx, cfg, kme)
seed, err := seedlayer.PQCSeed(ctx, pqcCfg)
seed, err := seedlayer.HybridSeed(ctx, hybridCfg, qkdSeed, pqcSeed)
```

### etsi

```go
kme, err := etsi.New(etsi.Config{
    BaseURL:  "https://alicekme",
    LocalSAE: "enc-a",
    PeerSAE:  "enc-b",
    CAFile:   "ca.pem",
    CertFile: "enc-a.pem",
    KeyFile:  "enc-a.key",
})
material, keyID, err := kme.RequestKey(ctx)
material, err := kme.FetchKey(ctx, keyID)
```

## Upgrade notes

What changes when you move from a pre-Phase-Z build to this one, in the order
it can bite you. The bullets below are the earlier incompatible cycles in
historical order; for the operator run-book of the current post-quantum (v4)
switch, see [`UPGRADING.md`](./UPGRADING.md).

- **Protocol v3 (historical; superseded by v4): the authenticated wire changed,
  and v2 became a refusal by default.** The auth intake and the tunnel key-confirmation
  handshake spoke version 3 (`0x03`): the client signature was bound to the
  server's presented identity element, the proof's key had to equal the identity
  the client signed for, and the handshake reply carried a server liveness
  nonce. There was no negotiation — the first wire byte declared the version —
  and a v3 client never downgraded. The `[Daemon] LegacyV2` migration window
  that admitted v2 clients during that switch has since been retired; see
  [The retired LegacyV2 key](#the-retired-legacyv2-key). The one-shot stdio
  `serve`/`dial` seed path still rides the v3 handshake — it is that path's
  permanent protocol — and its data keys and pads bind to each exchange's
  nonces; both ends are the same burrow binary, so there is no fleet issue
  there.
- **The authenticated wire changed; there is no compatibility shim.** An
  authenticated `aesgcm` session now derives per-direction data keys
  (`tunnel:aesgcm:c2s` / `tunnel:aesgcm:s2c`) instead of one key for both
  directions, which closes a frame-reflection attack. A pre-Z peer and a
  post-Z peer cannot run a session together at all: the proof or the first
  frames fail authentication. Upgrade **both sides** before restarting the
  tunnel. (`otp`, `plain`, and the one-shot stdio path are unaffected.)
- **One-shot `serve`/`dial` now default to `aesgcm`, not `otp`.** A script that
  relied on the old default keeps working (both paths take a seed), but it now
  gets an AEAD session. If it genuinely needs the old behavior, pass
  `--policy otp` explicitly — and expect the startup warning: the seed file is
  single-use material, so two sessions on one pad are two-time-pad on the same
  key material. The replay cost is historical: every handshake this build
  performs expands its pads from a root salted with both handshake nonces, so
  sessions against one seed get distinct pads, and a fresh seed from
  `burrow seed-source` remains good practice rather than a correctness
  requirement.
- **Every authenticated `dial` now requires a pinned server identity.** A dial
  with `--client-id`/`--identity-file` and no `--server-key` is refused with
  `an authenticated dial requires a pinned server identity`. Fix the script by
  pointing `--server-key` at the daemon's `server.key.pub`, or pass
  `--insecure-unpinned` where you deliberately accept an unauthenticated
  identity. The conf path already required `[Server].ServerKey` and is
  unchanged. Related: a `--reconnect` attempt that reaches a server with a
  different identity than the first session saw is terminal (exit 1, zero
  attempts charged) instead of tunnelling onto the new machine — the
  `server identity changed between sessions` line. That cross-session pin
  within one process belongs to the `dial` flag path; `up` verifies every
  session against `[Server].ServerKey` and trusts the configured key. The
  asymmetry is intentional (ruled): the conf path's required key is enforced
  per session, so no in-process memory is needed to enforce it.
- **The exit-code vocabulary is what supervisors should key on.** A close
  prints its end on the line end as ` state=<...>` (with ` reason=<...>` for
  evictions), and the process exit follows it honestly: exit 0 exactly when
  the session ended clean (the peer's authenticated EOF frame, a revocation
  eviction close — key removed from the ring or rotated — or a signal that
  stopped a healthy session); exit 1 naming the
  failure for `state=rekey-failed`, `state=liveness-timeout`,
  `state=truncated`, `state=device-failure`, a terminal config or pin error,
  or a spent reconnect budget (which carries the last session's failure).
  Pre-Z builds could swallow a same-instant failure under a signal and exit 0;
  a supervisor written against the old behavior may see a non-zero exit where
  it previously saw success — that non-zero is the bug fixed, not a new one.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `--addr and --ports are mutually exclusive` | supply one, not both |
| `port pool requires --net tcp` | a pool is TCP only |
| `seed required for "otp" policy` | `otp` and `aesgcm` need a non-empty seed |
| `--peer-sae is required for the qkd source` | add `--peer-sae` |
| `--kme-cert and --kme-key must be given together` | supply both or neither |
| `an https base url requires a client certificate pair` | add `--kme-cert` and `--kme-key` |
| `key id ... already used in this session` | one key per session; fetch a new key |
| `key material must be at least 32 bytes` | the KME returned short material |
| `the kme returned key id ...` | the response key ID did not match the request |
| `serve --daemon requires --server-key-file` | add `--server-key-file`; create the key first with `burrow server-keygen` |
| `server key file ...: expected 32 bytes` | the file is not the raw 32-byte output of `server-keygen` |
| `auth: server identity mismatch: pinned <fp>, presented <fp>` | the daemon serves a different server key than the client pins; redeploy the pin or the daemon key and restart |
| `auth: server closed before identity proof` | the daemon predates server identity and sends no proof, or this client was rejected by it |
| daemon log: `burrow: need protocol v4` | a pre-v4 client is dialing a current daemon, which refuses the pre-v4 hello on the auth stage; upgrade both ends — there is no migration window any more, and the retired `LegacyV2` key refuses at load (see [The retired LegacyV2 key](#the-retired-legacyv2-key)) |
| daemon log: `burrow: need tunnel protocol v4` | the same refusal on the tunnel handshake stage (the daemon drains the rest of the peer's hello, writes this line, then closes); same fix |
| an authenticated `dial` against a pre-v4 daemon ends at EOF mid-exchange (reconnect classifies it `rejected`) with no version-named refusal | the server predates protocol v4 and cannot read the `0x04` hello; named refusals run on the current-daemon side only. Upgrade the server |
| `conf: ...: [Server] requires one pin source: ServerKey, Pin, or TrustedFingerprints` | the client conf names no pin source: set one of the three (multi-entry pinning means the `Pin` file), or `InsecureUnpinned = true` to dial unpinned as a disclosure (see [Server identity](#server-identity)) |
| `conf: ...: [Daemon].ServerKeyFile is required` | add the key to the conf |
| `netinfo: unsupported version 1` | the peer predates the 28-byte v2 record (it still sends a v1 record); the v2 record has no compat shim — upgrade both sides |
| `auth: duplicate key ring tun6_ip ...` / `key ring "...": tun6_ip ...` | two entries share one `tun6_ip`, or the value is not a canonical true-IPv6 (not IPv4-mapped, unspecified, loopback, link-local, or multicast); fix the ring |
| `up: conf sets Address6 but server assigned no IPv6` / `up: conf sets AllowedIPs6 but server assigned no IPv6` | the daemon's conf lacks `Address6` or this client's ring entry lacks `tun6_ip`; add the missing side. Both refuse before the first command, so nothing is applied (see [IPv6 dual-stack](#ipv6-dual-stack)) |
| `address mismatch: conf <a6>, server assigned <b6>` | the client conf's `Address6` disagrees with the ring's `tun6_ip`; make them equal or drop the override |
| IPv6 never applied although the daemon has `Address6` | per-client opt-in: this client's ring entry has no `tun6_ip`, so the record shows `ip6=none prefix6=none` |
| the v6 default route taken without pinning the endpoint | by design when the endpoint is IPv4 or a name; the v4 guard keeps the tunnel path out of the tunnel (see [IPv6 dual-stack](#ipv6-dual-stack)) |
| no endpoint pin in one family | by design: a pin belongs to the family of the address it protects, so a v6-literal endpoint under a v4-only route set ships no v4 pin, and an IPv4 endpoint ships no v6 pin |
| `status socket "/run/burrow.sock" already in use` at daemon startup | another daemon is live on that path (the startup dial answered). Point `--status-socket`/`[Daemon].StatusSocket` at a different path, or stop the other daemon. A file left by a `kill -9`ed daemon is *not* this error — a path that refuses the dial is removed and re-bound at the next start |
| `--status-socket requires --daemon` | the status socket only exists on the daemon paths; add `--daemon`, or drop the flag. Nothing binds before this check, so no socket file is left behind |
| `--client-to-client requires --daemon` | the bridge only reaches a second peer, which only a daemon serves; add `--daemon`, or drop the flag. Nothing binds before this check |
| `status: cannot reach daemon at "<path>": ...` | wrong socket path, or the daemon is not running, or a stale socket file from a `kill -9` that nothing has replaced yet. Check the path against the daemon's `--status-socket`/`[Daemon].StatusSocket`, and that the process is up |
| `status: daemon sent an unreadable document` / `status: daemon response too large` | something other than a burrow daemon answered that path (a stray `socat`/`nc` listener, a recycled socket), or the answer passed the 4 MiB read cap |
| `status socket path exists and is not a socket: <path>` at daemon startup | the configured path is an object burrow does not own — a regular file, a directory, a FIFO. Unlike a stale *socket* file it is never removed automatically. Clear the path, or point `--status-socket`/`[Daemon].StatusSocket` at another one |
| `burrow: --daemon requires --auth-timeout > 0: a zero timeout removes the only bound on pre-auth handshakes (stdio serve/dial still allow 0)` | a daemon with no pre-auth timer lets a handshake flood sit forever. Give `--auth-timeout` a positive duration (the default is 10 s); `0` remains valid on the one-shot stdio paths |
| `burrow: an authenticated dial requires a pinned server identity: pass --server-key PATH, or --insecure-unpinned to dial without a pin` | an unpinned authenticated dial lets anyone on the path pose as the server — assign your addresses, see all your traffic. Point `--server-key` at the daemon's `server.key.pub`, or pass `--insecure-unpinned` deliberately |
| `burrow: server identity changed between sessions: first session saw <fp>, this attempt presented <fp>` | a reconnect attempt reached a server with a different identity than the one the first session verified (key swapped on the endpoint, or an attacker on an `--insecure-unpinned` path). The client refuses to reconnect onto it; verify the endpoint's current fingerprint out of band, then restart |
| `burrow: conf ...: mode ... owned by uid ..., writable outside root; refusing to run root hooks` | running as root, you are about to run `UpCmd`/`DownCmd` from a conf someone other than root could rewrite. Chown the conf to root and drop group/other write bits (or move the hooks), see [Running as root](#running-as-root-conf-and-secret-governance) |
| `burrow: --reconnect requires an authenticated session` | `--reconnect` on a one-shot stdio `dial` (no `--client-id`/`--identity-file`): there is no authenticated session to reconnect. Add the auth flags or drop the flag — the legacy stdio path never reconnects |
| `burrow: --reconnect requires a client role (dial with auth, or up with a [Server] conf)` | `--reconnect` given to `up` with a `[Daemon]` conf: the listening side is reconnected to, it never reconnects. Drop the flag; a `[Tunnel] Reconnect` key in a `[Daemon]` conf is refused for the same reason — `conf: ...: [Tunnel] Reconnect is a client key; the listening side never reconnects` |
| `burrow: --reconnect must be 0..1000, got <n>` / `conf: ...: Reconnect must be 0..1000, got <n>` | a budget above 1000 is read as a typo, not a policy, and both spellings share the bound. Bring the value into `0..1000` |
| `burrow: --reconnect 5 conflicts with [Tunnel] Reconnect 2 in <path>` | the flag and the conf key disagree and the run refuses to guess which you meant: flag-only, conf-only, or both equal. Make them equal or drop one (see [Bounded reconnect](#bounded-reconnect)) |
| `daemon keyring reload failed path=<p>: <err>` after `SIGHUP` | the edit is bad (unreadable file, malformed JSON, duplicate or invalid `tun_ip`/`tun6_ip`) or the daemon cannot read it. **The daemon stayed up and is still running the previous ring** — `burrow status` shows which: its `keyring` line still prints the old `sha256`, and `status socket` clients keep authenticating. reproduce it offline with `up --dry-run <server.conf>`, which loads and validates the ring before it prints anything, or read it off the daemon's journal line; check the file's permissions and ownership for the daemon's user, fix it, and send `SIGHUP` again |
| `burrow status` prints a `sha256` you do not recognize | the daemon is running bytes that are not your current file — you edited without `SIGHUP`, or the file changed after the reload. Compare `sha256sum /etc/burrow/clients.json` with the `keyring` line; the journal's `daemon keyring reloaded` lines tell you when it last changed |
| A client you removed from the ring was disconnected on the next `SIGHUP` | by design: removal is the revoke gesture, so the reload force-closes that client's live sessions with `state=evicted reason=key removed from ring`, and its `tun_ip`/`tun6_ip` is released. The client process ends clean (exit 0). Sessions of clients still in the ring *with the same public key* run on untouched; a client whose `public_key` you replaced is evicted the same way with `reason=key rotated` (see [Reloading the key ring with SIGHUP](#reloading-the-key-ring-with-sighup)); a client whose `tun_ip`/`tun6_ip` you moved is evicted with the same reason shape and `reason=assignment changed` — it ends truncated and reconnects at the new address |
| A client's live session was cut with `state=evicted reason=key revoked` and that client now exits 2 and stays down | by design, and the two facts are the same event: a bundle flagged revoked in the ring is the terminal class, so the session's transport is killed raw (never the clean EOF frame that would let the client exit 0) and the client's next hello is refused before its session exists with the refusal record `identity revoked`. Exit 2 means "this identity will not be accepted again", so the shipped unit lists it in `RestartPreventExitStatus` and the client must be redeployed with a live key — a restart, a reload, or a larger `--reconnect` budget changes nothing |
| A client whose key simply passed its `not_after` was disconnected with `reason=key rotated` and came back on its own | by design: age is routine lifecycle, not revocation. Past `not_after` the daemon refuses that bundle at authentication and at the live session's next rekey, but closes the session in the reconnectable rotation class precisely so the client re-authenticates on the id's other listed key instead of staying down |

## More documentation

Design documents covering the work above live in the source vault (`dw-sb`,
`04-projects/burrow-specs/`); they are not shipped in this repo.

- `README.md`: the `expand` package.
- `pkg/tunnel/README.md`: the tunnel wire format, handshake, close semantics, port pool, serve loops.
- `PROJECT-OVERVIEW.md`: package map and phase history.
- `UPGRADING.md`: the operator upgrade run-book for each incompatible cycle, including the current post-quantum (v4) switch and its rollback procedure.
- `CHANGELOG.md`: the dated per-phase record of what shipped when.
- `TRACEABILITY.md`: maps each spec criterion to the test that covers it — the reference replacing inline criterion tags in these docs. It lives in the spec vault (`04-projects/burrow-specs/TRACEABILITY.md`), not in this repo: `make traceability` runs its citation gate only when that vault sits adjacent to this one, and skips with an explicit line otherwise.
