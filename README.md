# burrow

A point-to-point encrypted stream tunnel and a Linux TUN-based VPN: `burrow serve`
runs the daemon, `burrow dial` the client, and `burrow up`/`down` the automated
interface. Both directions (initiator and responder) drive key rotation, and the
CLI is a stdlib-only Go module with one deliberate exception: the CLI itself uses Cobra.
The encryption, handshake and wire formats are in `pkg/tunnel`; the seed→bytes core
is in `pkg/expand` (below).

The library packages (`pkg/expand`, `pkg/otp`, `pkg/tunnel`, `internal/daemon`, `pkg/seedlayer`, `pkg/etsi`, `pkg/auth`, `pkg/tun`, `pkg/packet`) and the
internal support packages (`internal/conf`, `internal/hybrid`, `internal/iface`, `internal/runner`, `internal/xfrm`, `internal/plat`, `internal/secretfile`, `internal/testutil`) are stdlib-only — except `internal/xfrm`, the kernel-XFRM control surface, which is pinned to `github.com/vishvananda/netlink` v1.3.1 (with `netns` and `golang.org/x/sys/unix`) and is Linux-only, like the kernel-ESP data path it drives.
The CLI (`cmd/burrow`) uses Cobra, a deliberate CLI-only dependency exception.

This README covers the `burrow` tunnel/VPN product end to end. The library packages live under `pkg/` —
`pkg/expand`, `pkg/otp`, `pkg/tunnel`, `internal/daemon`, `pkg/seedlayer`, `pkg/etsi`, `pkg/auth`, `pkg/tun`,
`pkg/packet` — alongside `cmd/burrow` and the `internal/` support packages; see `USAGE.md` for the CLI
end to end, and `PROJECT-OVERVIEW.md` and `pkg/tunnel/README.md` for those packages. The per-phase design
specs and the spec-criterion-to-test traceability map are kept in the source vault
(`dw-sb`, `04-projects/burrow-specs/`) and are not shipped in this repo.

`burrow serve --daemon` runs the tunnel as a long-running multi-session daemon: it keeps
its listeners open, serves many clients at once under a client cap, and shuts down
gracefully.

`burrow serve --daemon` is always authenticated (the `--handshake` flag was
removed): the client proves a post-quantum identity — an ML-DSA-87 + Ed25519
hybrid bundle derived from one 32-byte master seed — the server presents its own
long-lived identity bundle under a client-side pin (described below), and both sides
derive a fresh per-session seed from an ephemeral ML-KEM-1024 exchange. The exchange
declares its suite: `0x01` (ML-KEM-1024) by default, always admitted, or the opt-in
hybrid suite `0x02` (ML-KEM-1024 plus X25519), admitted only within the daemon's
allowlist and minimum-security policy — the X25519 member hedges a classical break of
ML-KEM; it is not a quantum backstop.

`burrow serve --daemon --tun NAME` and `burrow dial --tun NAME`
run the packet plane: IPv4 and IPv6 packets move between a Linux TUN interface and
the encrypted tunnel, and the server routes them to clients by destination address in the
packet's own family. An optional kernel-ESP data plane — `[Tunnel] DataPlane = esp`
on the conf path, daemon packet sessions only; stdio never reads it — carries TUN
traffic in kernel XFRM state over UDP/4500 instead of the userspace sealing path;
the default stays `userspace`, and an ESP-incapable peer is refused by name, never
silently re-run in userspace. TUN is Linux-only, and the `tun` and `packet` packages
are stdlib-only.
Addressing, routes, and NAT stay with the operator on the flag path; see the VPN section of
`USAGE.md`.

Authenticated sessions rotate their session keys and detect dead tunnels while they run:
five authenticated-session-only flags — `--rekey` (default `1h`) and `--keepalive` (default `30s`) and
`--dead-timeout` (default `0`, derives `3x --keepalive`) on `dial`, `--rekey-max`
(default `1h`) and `--idle-timeout` (default `0`, off) on `serve --daemon` — with either side
initiating a rekey and each rotation a fresh sealed ML-KEM-1024 exchange (on suite `0x02`
the rotation also carries the X25519 member and chains on the previous session seed —
`PRDs/pq-wire-contract-2026-12-09.md` §5); simultaneous
initiation terminates the session (see the simultaneous-initiation guard in
`pkg/tunnel/rekey_test.go`); on an ESP session the same rotation reprograms the
kernel SAs — a fresh epoch-chain derivation under the domain-separated labels and
a fresh random SPI per SA (`internal/runner/esp_rekey.go`) — while the TCP control
channel keeps the exchange itself;
a failed rekey closes the session and recovery is always a fresh one — either a supervisor
that restarts `dial`, or the opt-in bounded reconnect budget (`--reconnect` /
`[Tunnel] Reconnect`) that re-establishes fresh sessions in-process (see
"Key rotation and liveness" in `USAGE.md`).

`burrow up CONF` and `burrow down CONF` automate the interface setup: one
wg-quick-flavored conf file per role. `up` applies address, MTU, and routes through a
logged `ip` command runner and undoes them in reverse order; `down` brings the interface
down. The `serve`/`dial` flag path stays hands-off. See "Automated VPN: up and down" in
`USAGE.md`.

`burrow server-keygen --out /etc/burrow/server.key` mints the server identity and
`burrow serve --daemon --server-key-file /etc/burrow/server.key` uses it:
the daemon proves the identity per session with a hybrid ML-DSA-87 + Ed25519
signature pair over the session transcript,
and a client that pins the server — the raw 32-byte Ed25519 element via
`burrow dial ... --server-key /etc/burrow/server.key.pub` or `ServerKey` in the conf, or a
full-bundle/fingerprint pin via the conf pin keys — verifies the presented bundle and the
proof before the
tunnel handshake and fails closed with `auth: server identity element mismatch` (element pin)
or `auth: server identity mismatch` (bundle or fingerprint pin) on the wrong
server. Authenticated sessions speak protocol v4 on both stages; the one-shot
stdio `serve`/`dial` pair permanently keeps its v3 seed-protocol shape. See the "Server identity"
section of `USAGE.md`.

IPv6 is live on the packet plane: the key ring gains an optional `tun6_ip` per
client, the network-info record is a 28-byte v2 message carrying the v6 assignment and the
daemon's `Address6` prefix, the server demux routes both families, and `up` applies v6
addresses and routes with a v6 default-route guard (`Address6`/`AllowedIPs6` conf keys).
Assignment is conf-path and per-client: the flag path stays v4-only in assignment, and a v1
record is rejected outright (`netinfo: unsupported version 1`). See the "IPv6 dual-stack"
section of `USAGE.md`.

A running daemon can be inspected and reconfigured without restarting it:
`burrow serve --daemon --status-socket /run/burrow.sock` — or `[Daemon].StatusSocket`
in the server conf — binds a Unix control socket that answers every connection with
exactly one JSON status document, and `burrow status /run/burrow.sock` renders it as a
table (`--json` passes the daemon's bytes through for `jq`), while `SIGHUP` re-reads the
client key ring and the server identity signer in place so adding a client needs no
restart and drops no session — and removing one
revokes it: the reload force-closes that client's live sessions with
`state=evicted reason=key removed from ring`, and force-closes a retained client whose
`public_key` was replaced with `reason=key rotated`.
A row reads `alice s3 packets active 203.0.113.7:52112 2m3s 1 120 98 2`, and session
close lines now end with `duration=<n>s`; the wire is untouched. See "Status and reload"
in `USAGE.md`. Key rotation itself is a no-restart drill with overlapping generations —
"Rotating a client identity with overlap" and "Rotating a server identity with overlap"
in `USAGE.md`.

An authenticated session can additionally carry ETSI GS QKD 014 key material on the
session path: an optional mode, never a requirement — a deployment without QKD
hardware runs unchanged — gated on real hardware for its full claims. The connecting
side mints one key (`dial --qkd-file`) and carries its canonical key ID in flight 3
under its own signature pair; the daemon fetches its copy by that ID only after the
signature verifies (`serve --daemon --qkd-api`), and both sides mix the fetched key
last into the session keying material under the label `burrow:session:v4:qkd`
(`PRDs/pq-wire-contract-2026-12-09.md` §3.6, §5). The mode is off by default,
fail-closed by default, and a QKD key alone is never called post-quantum — the
session's post-quantum strength comes from the ML-KEM-1024 exchange and the hybrid
identities. See "QKD session path" in `USAGE.md`.

## Exit codes and session end truth

Every client session end classifies one of three ways (see "Key rotation and
liveness" in `USAGE.md`):

- **Truncated transport** — the peer died without an authenticated EOF frame:
  exit 1 with `state=truncated` and the kernel cause named where known.
- **Lifecycle end** — rekey failure or liveness timeout: exit 1 naming the
  recorded reason (`state=rekey-failed`, `state=liveness-timeout`); the packet
  plane also names a device that went away under a live session
  (`state=device-failure`). An ESP session adds two named reconnectable ends:
  `sa-expired` (the kernel SA state expired and reprogramming could not rescue
  it) and `esp-path-dead` (the in-band echo probe found the data path dead while
  the TCP control channel stayed healthy).
- **Clean** — the peer's authenticated EOF frame, or an operator signal that
  stopped a healthy session (including a signal whose own teardown closed the
  device): exit 0. A teardown that *fails* on an otherwise-clean session
  (link-down or device-close error) is not clean: it exits 1 carrying the
  cleanup error as the last cause.

A refused identity is not a session end at all. A hello the ring refuses as
**revoked** never becomes a session: the client exits 2, never reconnects (no
reconnect budget applies — the answer is final for the identity), and the
shipped unit lists exit 2 in `RestartPreventExitStatus` so no supervisor
respawns it into cleartext traffic. The offline `burrow check` classes use
their own codes: 3 expired-or-revoked identity material, 4 live now but
refused inside the warning window, 5 a reload the operator believes happened
did not, or cannot, take effect.

Exit 0 is reserved for the clean class — a failure recorded in the same instant
still exits non-zero, so the class is decided by what actually happened on this
side, never by the signal alone.

Bounded reconnect: `--reconnect N` (`0..1000`, default `0` = off) on an
authenticated `dial`/`up` re-establishes fresh full sessions in-process on a
failure end — new dial, new identity proof, new tunnel handshake — with
`min(1s × 2^(k-1), 30s)` jittered backoff, and 600 s of survival clearing the
counter. When the budget is exhausted the process exits 1 carrying the last
session's failure, the same shape as a terminal failure without the flag. A
signal during a backoff wait interrupts the wait and exits 0 with no attempt
charged.

Close timing: `Conn.CloseWrite` bounds the EOF-frame half of the send path by
the configured per-frame write deadline (`--write-timeout` / `[Tunnel] WriteTimeout`),
with the same semantics as a data write — with no deadline configured the wait
and the write are unbounded. The internal 200 ms bound belongs to `Close`'s
graceful half only; a standalone `CloseWrite` never uses it.

## The seed-expansion library (`pkg/expand`)

The `pkg/expand` package is the burrow module's stdlib-only seed→bytes core.
It exists for callers that want a deterministic pseudo-random byte stream from
a seed: the daemon derives its per-session seeds from it, and any other
caller can reuse it directly.

### Why

You have a seed (a passphrase, a mnemonic, a key, an ID) and you need to derive
a fixed or variable number of pseudo-random bytes from it — for keys, nonces,
tokens, or addresses — and you need it to be **reproducible**: seed `X` + length
`N` must always give back the same `N` bytes.

### Install

```
go get github.com/deagy/burrow
```

```go
import "github.com/deagy/burrow/pkg/expand"
```

### API

```go
// Expand returns length bytes deterministically derived from seed.
func Expand(seed []byte, length int) ([]byte, error)

// ExpandWithInfo returns length bytes derived from seed, with info as
// domain separation (same seed, different info -> different output).
func ExpandWithInfo(seed, info []byte, length int) ([]byte, error)

// ExpandString is a convenience wrapper returning string(Expand(...)).
func ExpandString(seed []byte, length int) (string, error)

// ExpandInto streams the same bytes to w in BlockSize chunks.
func ExpandInto(w io.Writer, seed []byte, length int) error

// Keystream is a continuous stateful stream: NewKeystream(seed) /
// NewKeystreamWithInfo(seed, info) and Next(n) advance one pad.
func NewKeystream(seed []byte) (*Keystream, error)
func NewKeystreamWithInfo(seed, info []byte) (*Keystream, error)
func (k *Keystream) Next(n int) ([]byte, error)
```

- `length < 0` → error. `length == 0` → non-nil empty slice. `seed` empty → error.
- All four expand functions are pure functions of `(seed[, info], length)`.
- `ExpandInto` streams in `BlockSize` chunks, so it does not allocate the whole
  output. `Keystream.Next(n)` allocates an `n`-byte output buffer but keeps only
  one pending block between calls, so its state is O(BlockSize).

### Construction

A **HKDF-style HMAC-SHA256 keystream** (RFC 5869, the "expand" step generalized
to a counter mode). Each 32-byte block is:

```
block(i) = HMAC-SHA256(key = seed, msg = prev || info || big-endian(i))
```

where `prev` is the previous block (empty for the first). Blocks are concatenated
and truncated to `length`. Stdlib only — no external modules.

The output is a cryptographically secure pseudo-random byte stream when the seed
carries enough entropy.

### Usage

```go
key, _ := expand.Expand([]byte("my-passphrase"), 32) // 32-byte key

// Domain-separate purposes from one seed:
enc, _ := expand.ExpandWithInfo(seed, []byte("encryption-key"), 32)
auth, _ := expand.ExpandWithInfo(seed, []byte("auth-key"),    32)

// Text output:
token, _ := expand.ExpandString([]byte("session-seed"), 16)
```

### Determinism

```go
a, _ := expand.Expand([]byte("seed"), 32)
b, _ := expand.Expand([]byte("seed"), 32)
// a == b  (always)
```

## Build & test

```
go vet ./...
go test -race ./...
make lint   # golangci-lint run ./... — staticcheck runs inside it per .golangci.yml (the static half of the gate)
make fips   # GOFIPS140=$(FIPS_MODULE) GODEBUG=fips140=only go test -race ./pkg/tunnel/ ./pkg/auth/ ./pkg/expand/ ./pkg/etsi/ ./pkg/seedlayer/ ./internal/runner/ ./cmd/burrow/
            # — the aesgcm policy must run under FIPS 140-only mode, not merely claim to;
            # GOFIPS140 selects the pinned module (v1.26.0), GODEBUG makes it enforce;
            # the gate witnesses the library packages, not the daemon's kernel-ESP data path
make fuzz   # thirteen fuzz targets: FuzzExpand (./pkg/expand), FuzzPacketRoute (./pkg/packet),
            # FuzzTunnelRoundTrip and FuzzControlFrame (./pkg/tunnel), FuzzConf (internal/conf),
            # FuzzHybridSeed (./pkg/seedlayer), FuzzNetinfoRecord and FuzzEspDrainClassifier (internal/runner),
            # FuzzKeyRing, FuzzKeyRingV2, FuzzWireV4 and FuzzV4QKDWire (./pkg/auth), FuzzETSIKeyResponse (./pkg/etsi).
            # Target count and corpus size are generated claims:
            # seed corpus of 514 files (pinned by TestFuzzSurface)
```

CI (`.github/workflows/ci.yml`) runs `gofmt`, `go vet`, `make lint`, the
cross-build matrix, the race suite and `make fuzz` on every push and pull
request, plus a `root-axis` job that runs the four root-axis packages
(`cmd/burrow`, `internal/iface`, `pkg/tun`, `pkg/packet`) under
`BURROW_REQUIRE_ROOT=1` so the root axis fails when it did not run instead of
skipping green.

## License

MIT — see [LICENSE](LICENSE).

## Further reading

Design documents covering this work live in the source vault (`dw-sb`,
`04-projects/burrow-specs/`); they are not shipped in this repo.

- [`../burrow-specs/TRACEABILITY.md`](../burrow-specs/TRACEABILITY.md): maps each spec
  criterion to the test that covers it — the reference for anything the docs describe.
