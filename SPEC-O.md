---
created: 2026-11-16
updated: 2026-11-17
status: done — implemented and gate-verified 2026-11-17 (gofmt/vet/test -race/make fuzz all green)
project: burrow
phase: O
parent: SPEC.md
depends: SPEC-N.md, SPEC-M.md
verification: "gofmt -l . && go vet ./... && go test -race -count=1 ./... && make fuzz"
---

# burrow — Phase O: packet data plane

## North star

Turn the authenticated v2 session into a VPN data plane: move IPv4 packets between a Linux
TUN interface and the encrypted tunnel, with destination-based demultiplexing across
sessions and explicit MTU discipline. Phase N made every daemon session prove a client
identity and use a fresh per-session seed, but a session still only forwards a stdio byte
stream. Phase O adds:

- a `tun` package that opens a Linux TUN interface through `/dev/net/tun` with stdlib
  `syscall` only;
- a `packet` package that frames packets over the tunnel stream (the `tunnel.Conn` is a
  byte stream and does not preserve message boundaries), forwards client packets to a
  server TUN uplink, and demultiplexes server-side packets to the owning client by
  destination IPv4;
- a plane selector in the v2 hello (stdio or packet), bound into the Ed25519 transcript;
- per-client TUN IP assignment in the key ring, duplicate-assignment rejection, and
  bounded per-client send queues with counted drops;
- CLI `--tun` / `--tun-queue` flags with strict validation, and an MTU contract for packet
  mode.

Interface addressing, routes, and NAT stay operator-controlled: burrow creates the TUN
device and moves packets; it does not touch routing tables itself, so there is no netlink
dependency and no silent network mutation. An optional `--up-cmd`/`--down-cmd` hook pair
gives one-command UX using the operator's own scripts.
*(Superseded in part 2026-11-17: `SPEC-Q.md` adds the `up`/`down` conf path, which runs
`ip` commands itself with full logging and reverse-order undo; the `serve`/`dial` flag
path keeps the no-mutation rule above unchanged.)*

This phase ships a routed IPv4 point-to-multipoint data plane. Rekey, keepalive,
server identity, IPv6, and automatic interface configuration remain later milestones.

## Scope and settled decisions

| Decision | Value |
|---|---|
| Platform | Linux only via `/dev/net/tun` (`syscall` open + `TUNSETIFF` ioctl, `IFF_TUN \| IFF_NO_PI`); every other OS returns a clear unsupported error at startup |
| Packages | New `tun` (device) and `packet` (framing + forwarding engine); both stdlib-only; `packet` does not import `tun` — both ends are plain `io.ReadWriter` |
| Plane selection | v2 hello gains a 1-byte `mode` field: `0x00` stdio, `0x01` packet; the byte is bound into the Ed25519 signature transcript (SPEC-N wire-format amendment) |
| Server plane policy | `serve --daemon --handshake v2` started with `--tun` accepts only mode `0x01`; started without `--tun` accepts only mode `0x00`; a mismatch is an `ErrProtocol` rejection and the daemon keeps serving |
| Packet framing over `Conn` | 2-byte big-endian length (`1..65535`) + raw IPv4 packet, written as one `Conn.Write` per packet; the read side consumes the prefix because `Conn.Read` coalesces frames |
| Address family | IPv4 only; any non-IPv4 packet (first nibble ≠ 4) is dropped with a counted drop |
| Client IP assignment | Optional `tun_ip` string per key-ring entry; required for every entry when the server runs `--tun`; an invalid, duplicate-within-file, or non-IPv4 value fails key-ring load |
| Server topology | One server TUN device shared by all sessions; client→server packets with a destination matching another client's `tun_ip` go direct to that client; any other client→server destination goes to the server TUN (uplink); server TUN→packets that match a client assignment go to that client, everything else is dropped |
| Interface configuration | burrow creates the TUN interface and nothing else; the operator runs `ip link set`, `ip addr add`, `ip route`, and iptables/nftables (documented recipes in `USAGE.md`); no netlink, and burrow runs no network binaries of its own *(Superseded in part 2026-11-17 for the `up`/`down` conf path: `SPEC-Q.md`. The flag path is unchanged.)* |
| Hook commands | `--up-cmd`/`--down-cmd` are operator-supplied strings run through `/bin/sh -c` with the interface name in `BURROW_TUN_NAME`; an up-hook failure aborts startup, a down-hook failure is logged and shutdown continues; fixed 30 s timeout; accepted only with `--tun` |
| NAT | Operator-managed masquerade on the uplink interface; burrow performs no NAT itself |
| Backpressure | Bounded per-client send queue, default 256 packets (`--tun-queue 16..4096`); a full queue drops the packet and increments a counter; the tunnel stream itself blocks |
| Duplicate assignment | A second session whose `tun_ip` already has an active session is rejected after auth (`state=rejected`), consumes no `--max-clients` slot, and the daemon keeps serving |
| MTU | Packet mode requires a positive `--mtu`; default 1420; maximum `MaxFrame - Conn.Overhead() - 2` (length prefix), validated after the cipher exists exactly as in Phase N; an oversized packet read from a TUN is dropped and counted, never fragmented |
| TUN device MTU | Set by the operator to the same value as `--mtu`; burrow checks packet length, not the device attribute |
| Device writes | One packet per `write` syscall; concurrent one-packet writes from several goroutines to the TUN fd are atomic per packet |
| Lifecycle | Session close (EOF, error, or shutdown) detaches the client from the demux table and drains its queue; the server TUN closes only at daemon shutdown; the client TUN closes when its session ends |
| Observability | One per-session log line at close: `session=<id> client=<id> plane=packets sent=<n> recv=<n> dropped=<n> state=stopped`; no metrics endpoint |
| Evidence | Existing v2 session evidence records are unchanged; packets add no new record fields |
| Legacy behavior | v1 one-shot `serve`/`dial`, v2 stdio daemon, port pools, and seed-source commands unchanged |

## Non-goals for Phase O

- No rekey, ratchet, keepalive, or heartbeat; long-lived sessions keep the Phase N session
  key until the lifecycle milestone adds rekey.
  *(Superseded 2026-11-17: `SPEC-P.md` ships rekey + keepalive for v2 sessions.)*
- No automatic interface addressing, routes, proxy ARP, or DNS: no netlink, and burrow
  itself runs no network binaries; automation is delegated to operator `--up-cmd` and
  `--down-cmd` scripts.
  *(Superseded in part 2026-11-17: `SPEC-Q.md`'s `up`/`down` conf path applies addressing and
  routes itself via `ip` binaries. Still true here: no netlink in the flag path, no proxy
  ARP, no DNS handling, and NAT stays operator-owned.)*
- No NAT, firewall, or forwarding code in burrow; documented operator recipes only.
- No IPv6, no non-IP ethertypes, no bridging (TAP), no multi-device setups.
- No Windows or macOS TUN backends; the API returns an error there, not a stub panic.
- No UDP underlay; the data plane rides the same TCP (or pool) transport as stdio mode.
- No anti-replay window beyond the existing per-frame ordering; no packet-level MAC change.
- No client-side gateway push, enrollment, or key-ring reload.
- No metrics, dashboards, or an operability surface beyond counted drops and one log line.

## Protocol amendments (v2 hello, mode byte)

The Phase N v2 exchange gains one byte. Everything else is unchanged.

```
Client -> Server:
  version        1 byte   0x02
  idLen          1 byte   1..64
  clientID       idLen bytes
  mode           1 byte   0x00 stdio, 0x01 packet
```

Signature message becomes:

```
"burrow:auth:v2" || mode || challenge || clientID || kemPublicKey || kemCiphertext
```

Rules:

- A `mode` byte outside `{0x00, 0x01}` fails closed with `ErrProtocol` and no seed.
- `ServerConfig` gains `Plane string` (`"stdio"` or `"packet"`, default `"stdio"` when
  empty); a client mode that does not match the server plane fails closed with
  `ErrProtocol` after signature verification, so an unknown key cannot probe the plane.
- `auth.Session` gains `Mode string` (`"stdio"` or `"packet"`) so the CLI can pick the
  forwarding plane.
- v1 is untouched; it has no mode concept and stays stdio-only.

v2 has no deployed peers yet (introduced one phase ago), so the hello change ships without
a compatibility shim; SPEC-N transcript tests are updated in the same commit.

### Hook commands

- The command string runs through `/bin/sh -c`; burrow does not parse or quote it beyond
  passing it whole. The string is operator-supplied config, not user data, so there is no
  injection boundary to defend.
- The child inherits burrow's environment plus `BURROW_TUN_NAME=<interface name>`. No
  positional arguments are supplied.
- `--up-cmd` runs after `tun.Open` succeeds and before any traffic can reach the device:
  before the listener bind on `serve`, before `ForwardClient` starts on `dial`. A non-zero
  exit or a 30 s timeout is a fatal startup error: log `hook=up tun=<name> exit=<n> duration=<d>`,
  close the TUN, and exit without serving.
- `--down-cmd` runs when the device goes quiescent: after drain and session stop, before
  the server closes the TUN; after `ForwardClient` returns, before the client closes it.
  A failure is logged (`hook=down tun=<name> exit=<n> duration=<d>`) and never blocks or
  reopens shutdown. An absent `--down-cmd` is normal.
- Hooks run with burrow's own uid and capabilities; if the script needs more, `sudo` inside
  the script is the operator's choice, not burrow's.
- Hook stdout/stderr pass through to burrow's stderr; burrow logs one line per hook with
  name, exit code, and duration. The fixed 30 s timeout has no flag in this phase.

## Library API: `tun`

New package `tun`, Linux-only implementation, stdlib-only (`syscall`, `unsafe`).

```go
type Device struct {
    // fd, name, closed flag; contains filtered or unexported fields
}

// Open creates a TUN interface named name (IFF_TUN | IFF_NO_PI).
// name must be a non-empty interface name of at most 15 bytes.
// On non-Linux systems it returns an error wrapping ErrUnsupported.
func Open(name string) (*Device, error)

var ErrUnsupported error   // returned on non-Linux platforms

func (d *Device) Read(p []byte) (int, error)   // one packet per call
func (d *Device) Write(p []byte) (int, error)  // one packet per call
func (d *Device) Name() string
func (d *Device) Close() error
```

Semantics:

- `Read` returns exactly one packet per call and never a partial packet; a buffer shorter
  than the packet returns `0, ErrShortBuffer` (callers size buffers to 65535).
- `Write` is one `write(2)` per call; concurrent one-packet writes from multiple goroutines
  are safe (the kernel queues each write atomically).
- `Close` is idempotent and unblocks a pending `Read` with an error (device fd close wakes
  the reader; the engine treats a read error after close as clean end).
- Files: `tun/tun.go` (doc, `Device`, shared errors), `tun/tun_linux.go` (`Open` via
  `syscall.Open("/dev/net/tun")` + `TUNSETIFF`), `tun/tun_other.go` (`Open` returns
  `ErrUnsupported`).

## Library API: `packet`

New package `packet`, stdlib-only (`net/netip`, `errors`, `io`, `sync`, `context`).
It never imports `tun` or `tunnel`; both transports are `io.ReadWriter` values, so every
test runs on `net.Pipe` and in-memory fakes.

### Framing

```go
const MaxPacket = 65535

type Stream struct { /* rw, mu for writes, mtu, counters */ }

func NewStream(rw io.ReadWriter) *Stream
func (s *Stream) SetMTU(n int)              // n in 1..MaxPacket; 0 disables the cap
func (s *Stream) WritePacket(pkt []byte) error // ErrEmpty, ErrTooLarge, or I/O error
func (s *Stream) ReadPacket(buf []byte) ([]byte, error) // ErrProtocol on 0 length or short read

var ErrProtocol, ErrEmpty, ErrTooLarge error
```

- On the wire: `len_hi len_lo || payload`, `len` in `1..65535`, written as one `Write` so
  the `tunnel.Conn` frames a packet per frame when `--mtu` is set.
- `ReadPacket` never returns more than `len(buf)` bytes; `buf` is sized `MaxPacket` by the
  engine.
- A declared length of 0 is `ErrProtocol`; the stream is then unusable and the session
  ends.

### Demux and forwarding

```go
type Stats struct { Sent, Recv, Dropped int }

type ServerOptions struct {
    QueueSize int          // per-client send queue; default 256
    Log       func(event string, kv ...any) // nil = no logging
}

type Server struct { /* tun rw, table map[netip.Addr]*client, goroutines */ }

func NewServer(tunRW io.ReadWriter, opts ServerOptions) *Server
// Register starts the pumps for one authenticated client and claims ip.
// ErrDuplicate if ip is already active.
func (s *Server) Register(clientID string, ip netip.Addr, st *Stream) (*ServerSession, error)
func (s *Server) Close() error // stops pumps, closes tunRW

type ServerSession struct { /* ... */ }
func (ss *ServerSession) Stats() Stats
func (ss *ServerSession) Detach() // idempotent; drains the queue

// ForwardClient runs the client side: tun -> stream and stream -> tun until
// either direction ends, ctx is done, or a fatal error occurs.
func ForwardClient(ctx context.Context, tunRW io.ReadWriter, st *Stream) error

func ParseIPv4Dest(pkt []byte) (netip.Addr, bool)
```

Server rules:

- One goroutine reads the server TUN: `ParseIPv4Dest` on each packet; a matching table
  entry gets a non-blocking queue push (full queue → `Dropped++`, counted); no match →
  counted drop.
- One goroutine per client drains its queue and writes to that client's `Stream` (single
  writer per stream).
- One goroutine per client reads its stream: non-IPv4 → counted drop; destination matching
  another active client → direct forward (no uplink); otherwise write to the server TUN.
- `Register` is the only writer of the table (guarded by a mutex); `Detach` removes the
  entry only if it still points at the same session, so a reconnect of the same IP cannot
  be detached by the old session's cleanup.
- All counters are per-session and surface through `Stats`.

Client rules:

- `ForwardClient` runs exactly two pumps; the first error in either direction ends both
  and returns it (a clean peer EOF returns `nil`).
- Oversized packets (over the stream MTU) are counted drops, never fragmented.

## CLI contract

### New flags

`serve` (with the existing v2 rules still required: `--daemon`, `--client-key-file`):

- `--tun NAME` — enables the packet plane on a TUN named `NAME` (1..15 bytes, `^[a-zA-Z0-9._-]+$`).
- `--tun-queue N` — per-client queue in packets, `16..4096`, default 256.
- `--up-cmd CMD` / `--down-cmd CMD` — operator scripts run around the TUN device
  lifecycle (Hook commands).

`dial`:

- `--tun NAME` — client TUN interface name; implies mode `packet`.
- `--up-cmd CMD` / `--down-cmd CMD` — same hooks as `serve`.

### Validation

- `--tun` with `--handshake v1` is an error (stdio-only protocol).
- `serve --tun` without `--daemon` or without `--client-key-file` is an error (the v2
  daemon rules already cover this; the message must name `--tun`).
- `--tun-queue` outside `16..4096` is an error, and on `dial` it is an error entirely
  (the queue is a server-side setting; `--tun-queue` without `--tun` is also an error).
- `--up-cmd` or `--down-cmd` without `--tun` is an error; empty strings are treated as
  unset.
- Packet mode requires a positive `--mtu`: `--mtu 0` with `--tun` is an error; default
  `--mtu 1420` applies when unset with `--tun`. The `MaxFrame - Conn.Overhead() - 2` bound
  applies after the cipher exists, same as Phase N.
- `serve --daemon --handshake v2 --tun` requires every key-ring entry to carry a valid
  `tun_ip`; a missing or invalid value fails at startup, before binding.

### Key ring extension

`clients.json` entries gain an optional IPv4 address:

```json
{"clients":[{"id":"alice","public_key":"<hex>","tun_ip":"10.77.0.2"}]}
```

`auth.LoadKeyRing` rejects: non-IPv4 or non-canonical `tun_ip` text, and two entries with
the same `tun_ip`. `auth.Entry` gains `TunIP netip.Addr` (zero value = unset).

### `serve --daemon --handshake v2 --tun`

1. Load the key ring and validate every entry has `tun_ip` (before binding).
2. `tun.Open(NAME)`; on failure (missing `/dev/net/tun`, no `CAP_NET_ADMIN`, non-Linux),
   exit with a message naming the device and the capability.
3. Run `--up-cmd` if set; a non-zero exit or timeout closes the TUN and exits (see Hook
   commands).
4. `packet.NewServer(device, ...)`; `ServeRawContext`/`ServeRawPoolContext` as in Phase N.
5. Handler: `auth.ServerEstablish` with `Plane: "packet"`; then the existing cipher,
   handshake, registry, and evidence steps of Phase N, unchanged.
6. Validate `--mtu` against `Conn.Overhead() - 2`, then `Stream.SetMTU(mtu)`.
7. `Register(clientID, tunIP, stream)`; `ErrDuplicate` → log `state=rejected
   reason=duplicate-ip` and close without consuming a slot.
8. Block until the session's stream ends, `ctx` is cancelled, or drain force-closes the
   `Conn`; then `Detach`, remove the registry session, and log the close line with stats.
9. On shutdown, drain closes sessions as in Phase M/N, run `--down-cmd` if set, then
   `Server.Close()` closes the TUN.

### `dial --handshake v2 --tun`

1. Dial raw (single or pool) and `auth.ClientEstablish` with `Mode: "packet"`.
2. Build the cipher, run the handshake, validate `--mtu`, `SetMTU`, as in Phase N.
3. `tun.Open(NAME)`; run `--up-cmd` if set (same failure rules as serve).
4. Run `packet.ForwardClient` until the session ends; run `--down-cmd` if set; close both.
5. No stdio involvement: stdin/stdout are not touched in packet mode.

### Operator recipe (documentation, not code)

`USAGE.md` gains a VPN quickstart with the exact commands, for example:

```bash
# server
sudo ip addr add 10.77.0.1/24 dev burrow-srv
sudo ip link set burrow-srv up mtu 1420
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE

# client
sudo ip addr add 10.77.0.2/32 dev burrow-cli
sudo ip link set burrow-cli up mtu 1420
sudo ip route add 10.77.0.1/32 dev burrow-cli
```

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-O1 | `tun.Open` creates a named Linux TUN and round-trips a packet; non-Linux returns `ErrUnsupported` | No TUN code | `TestTunOpenRoundTrip` (skips without `CAP_NET_ADMIN`) |
| AC-O2 | Stream codec round-trips packets; zero declared length fails `ErrProtocol`; oversize writes fail `ErrTooLarge` without partial frames | Stream-only framing | `TestStreamCodec`, `TestStreamMTUDrop` |
| AC-O3 | Server demux: TUN packet to an assigned client goes to that client; unmatched goes to uplink; no-IPv4 and unroutable packets are counted drops | No packet plane | `TestServerDemux`, `TestServerClientToClient`, `TestServerDropNoRoute` |
| AC-O4 | A second session with an active `tun_ip` is rejected; the daemon keeps serving and the slot is not consumed | No assignment table | `TestTunDuplicateAssignment` |
| AC-O5 | The mode byte is bound into the signature; an unknown mode or a plane mismatch fails `ErrProtocol` without a seed and without stopping the daemon | v2 hello has no mode | `TestAuthModeBinding`, `TestTunModeMismatch` |
| AC-O6 | Queue-full and oversized-packet drops are counted and do not kill the session or the daemon | No queues | `TestServerQueueDrop`, `TestStreamMTUDrop` |
| AC-O7 | Packet mode rejects `--mtu 0`, enforces `MaxFrame - Overhead() - 2`, and defaults to 1420 | stdio MTU rules only | `TestTunMTUValidation` |
| AC-O8 | End-to-end: `serve --daemon --handshake v2 --tun` plus `dial --handshake v2 --tun` move packets in both directions (fake device in tests) | stdio only | `TestTunEndToEnd` |
| AC-O9 | Session close detaches the client and drains the queue; other clients and the server TUN are unaffected; the TUN closes at shutdown | No detach path | `TestTunSessionDetach` |
| AC-O10 | v1, v2 stdio, pool, and seed-source behavior is unchanged | Green tests | existing suites remain green |
| AC-O11 | Close logs carry plane, client ID, and counters but never seed material | Phase N logs | `TestTunLogs` |
| AC-O12 | `--up-cmd` runs after device open and before traffic with `BURROW_TUN_NAME` set; its failure aborts startup; `--down-cmd` runs before device close and its failure never wedges shutdown; hook flags without `--tun` are rejected | No hooks | `TestTunHookLifecycle`, `TestTunHookValidation` |
| AC-O13 | The final gate is green | N/A | `gofmt`/`vet`/`test -race`/`make fuzz` |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-O01 | Add `tun`: `Device`, `Open`, `Read`/`Write`/`Close`, Linux syscall impl, non-Linux stub, `ErrUnsupported`. | AC-O1 |
| T-O02 | Add `packet` framing: `Stream`, `SetMTU`, `WritePacket`/`ReadPacket`, errors. | AC-O2, AC-O6 |
| T-O03 | Add `packet` engine: `Server`, `Register`/`Detach`, demux and uplink pumps, `ForwardClient`, `ParseIPv4Dest`, `Stats`. | AC-O3, AC-O4, AC-O6, AC-O9 |
| T-O04 | Amend `auth`: mode byte in hello and transcript, `Session.Mode`, `ServerConfig.Plane`, `ClientConfig.Mode`; add `Entry.TunIP` and key-ring validation. | AC-O4, AC-O5 |
| T-O05 | Wire the CLI: `--tun`, `--tun-queue`, `--up-cmd`/`--down-cmd` hook exec, validation rules, `serveDaemonAuth` packet branch, `dialAuth` packet branch, close logs. | AC-O4, AC-O7–AC-O9, AC-O11, AC-O12 |
| T-O06 | Add tests: `tun`, `packet`, updated `auth` transcript tests, CLI integration with fake devices, hook lifecycle with fake scripts. | AC-O1–AC-O9, AC-O11, AC-O12 |
| T-O07 | Update `USAGE.md` (VPN quickstart, operator recipes, hook recipes), `PROJECT-OVERVIEW.md`, `README.md`, `SPEC.md`; run the final gate. | AC-O10, AC-O13 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-O1 | T-O01, T-O06 | `TestTunOpenRoundTrip` (5 subtests, incl. real TUNSETIFF as root) | verified |
| AC-O2 | T-O02, T-O06 | `TestStreamCodec`, `TestStreamMTUCap` | verified |
| AC-O3 | T-O03, T-O06 | `TestServerDemux`, `TestServerClientToClient`, `TestServerDropNoRoute` | verified |
| AC-O4 | T-O03, T-O04, T-O05, T-O06 | `TestTunDuplicateAssignment`, `TestServerDuplicateRegister` | verified |
| AC-O5 | T-O04, T-O05, T-O06 | `TestAuthModeBinding`, `TestAuthUnknownMode`, `TestAuthPlaneMismatch`, `TestTunModeMismatch` | verified |
| AC-O6 | T-O02, T-O03, T-O06 | `TestServerQueueDrop`, `TestForwardClientMTUDrop`, `TestStreamMTUCap` | verified |
| AC-O7 | T-O05, T-O06 | `TestTunMTUValidation` | verified |
| AC-O8 | T-O05, T-O06 | `TestTunEndToEnd` | verified |
| AC-O9 | T-O03, T-O05, T-O06 | `TestTunSessionDetach`, `TestServerDetachRacesReconnect` | verified |
| AC-O10 | T-O07 | existing CLI suites green under `-race` after packet branches landed | verified |
| AC-O11 | T-O05, T-O06 | `TestTunLogs` | verified |
| AC-O12 | T-O05, T-O06 | `TestTunHookLifecycle`, `TestTunHookValidation` | verified |
| AC-O13 | T-O07 | 2026-11-17: `gofmt -l .` empty; `go vet ./...` 0; `go test -race -count=1 ./...` all ok; `make fuzz` both targets PASS | verified |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| O0 | `tun` package (Linux syscall, non-Linux stub) | AC-O1 | `go test -race ./tun` (root-skip is a pass) |
| O1 | `packet` framing and engine | AC-O2, AC-O3, AC-O4, AC-O6, AC-O9 | targeted `go test -race ./packet` |
| O2 | `auth` mode byte, plane fields, key-ring `tun_ip` | AC-O5 | targeted `go test -race ./auth` |
| O3 | CLI flags, validation, hook exec, daemon/dial packet wiring, logs | AC-O4–AC-O9, AC-O11, AC-O12 | targeted `go test -race ./cmd/burrow` |
| O4 | Docs, SPEC status, final gate | AC-O10, AC-O13 | `gofmt`, `vet`, `test -race`, `make fuzz` |

## Test plan

- `tun/tun_test.go` (`//go:build linux`): open a `burrow-o-test*` device, write a crafted
  IPv4 packet, read it back via a second open or the interface route table; `t.Skip` when
  `tun.Open` returns `EPERM`/`EACCES`. Buffer-too-small and idempotent `Close` cases.
- `packet/frame_test.go`: round trip; interleaved reads and writes; zero length; oversize
  `SetMTU`; concurrent writers on one stream.
- `packet/server_test.go`: fake in-memory TUN (`io.ReadWriter`); demux by destination;
  client-to-client direct; uplink fallback; no-IPv4 and unroutable drops; queue-full drops
  with exact counts; duplicate `Register`; `Detach` races a reconnect; `Close` idempotence.
- `packet/client_test.go`: pump symmetry; either-direction EOF ends both; MTU drops
  counted.
- `auth/auth_test.go`: mode bound into the transcript (a tampered mode byte fails
  `ErrIdentity`); unknown mode byte fails `ErrProtocol`; plane mismatch fails closed;
  existing tests updated for the new transcript constant; key ring rejects bad or
  duplicate `tun_ip`.
- `cmd/burrow/main_test.go`: mode mismatch rejection keeps the daemon up; duplicate IP
  rejection keeps its slot free; packet-mode MTU validation table; end-to-end packet
  movement over real auth+conn with fake device; close logs carry counters and no seed;
  `--tun` validation errors (v1, queue range, key ring without `tun_ip`).
- Hook lifecycle (`cmd/burrow/main_test.go`): fake `--up-cmd`/`--down-cmd` scripts in a temp
  directory; the up hook records `BURROW_TUN_NAME` and its ordering (before traffic); an
  up-hook non-zero exit aborts startup and closes the device; a down-hook failure logs and
  shutdown completes; hook flags without `--tun` fail validation.

Tests use TCP addresses from the private `20100–20199` range (new range, no collision with
Phase N's `20000–20099`), and `net.Pipe` plus fake devices for everything that is not a
real-socket CLI test.

## Risks and open questions

1. **Privileges.** `/dev/net/tun` needs `CAP_NET_ADMIN` (or root). Without it `Open` fails
   at startup with a named-capability message; real-device CI tests skip rather than fail.
2. **Operator misconfiguration.** Because burrow does not configure addressing, routes, or
   NAT, a wrong recipe is a silent black hole. Mitigation is the documented quickstart, the
   `--up-cmd` hook so the recipe runs automatically at startup, the MTU contract, and
   per-session drop counters; full automation (`burrow` running `ip` itself) stays a later
   decision.
3. **Mode byte breaks v2 wire compatibility.** v2 is one phase old with no deployed peers;
   the hello and transcript change ship without a shim. SPEC-N tests update in the same
   commit; this is recorded here as the accepted cost.
4. **No rekey yet.** A data-plane session keeps its Phase N key indefinitely; a long-lived
   VPN session is the strongest argument for the lifecycle milestone (M4) to land soon
   after this phase.
5. **Queue drops are the only congestion response.** UDP-heavy flows can overflow a 256
   packet queue under lossy underlay; counted drops are the signal, tuning is `--tun-queue`.
6. **Client-to-client traffic bypasses the uplink.** Direct demux means host-based firewall
   or capture on the server TUN does not see it; documented so operators do not assume
   full-visibility.
7. **TUN MTU vs `--mtu` drift.** If the operator sets a device MTU above burrow's `--mtu`,
   oversized packets become counted drops instead of flowing. The recipe pins both to the
   same number; auto-detecting the device MTU would need netlink and is deferred.
8. **Concurrent TUN writes.** Multiple client pumps may `write` to one TUN fd
   concurrently; one syscall per packet keeps writes atomic, but the behavior rests on the
   kernel's per-write queuing, which the round-trip test covers when run as root.
9. **Force-close wakeups.** Drain relies on closing the `Conn` to unblock `ReadPacket`; a
   stream blocked reading the TUN (client side) unblocks when `ForwardClient` closes its
   side — tests must cover both directions.

## Per-file notes

| File | Change |
|---|---|
| `tun/tun.go` | New: `Device`, `Open` doc, `ErrUnsupported`, `ErrShortBuffer`. |
| `tun/tun_linux.go` | New: `/dev/net/tun` open + `TUNSETIFF` via `syscall`; read/write/close. |
| `tun/tun_other.go` | New: `Open` returns `ErrUnsupported` wrapped with the OS name. |
| `tun/tun_test.go` | New: root-gated round trip; stub behavior on non-Linux. |
| `packet/frame.go` | New: `Stream`, `SetMTU`, `WritePacket`, `ReadPacket`, errors, `MaxPacket`. |
| `packet/server.go` | New: `Server`, `ServerOptions`, `ServerSession`, table, pumps, demux, stats. |
| `packet/client.go` | New: `ForwardClient`; `ParseIPv4Dest`. |
| `packet/*_test.go` | New: framing, server, and client tests on fake devices. |
| `auth/auth.go` | Mode byte in hello and transcript; `Session.Mode`; `ClientConfig.Mode`; `ServerConfig.Plane`. |
| `auth/keyring.go` | `Entry.TunIP`; parse/validate/duplicate-check `tun_ip`. |
| `auth/auth_test.go` | Update transcript constants; add mode/plane/duplicate-IP cases. |
| `cmd/burrow/main.go` | `--tun`, `--tun-queue`, `--up-cmd`, `--down-cmd`; validation; packet branches in `serveDaemonAuth` and `dialAuth`; hook calls at the device lifecycle points; close logs with stats. |
| `cmd/burrow/tun_hook.go` | New: hook exec helper — `/bin/sh -c`, `BURROW_TUN_NAME` env, 30 s timeout, exit-code and duration logging. |
| `cmd/burrow/main_test.go` | CLI packet tests on fake devices; validation table; log assertions; hook lifecycle with fake scripts. |
| `USAGE.md` | VPN quickstart, operator `ip`/iptables recipes, hook (`--up-cmd`/`--down-cmd`) recipes, MTU contract, drop counters. |
| `PROJECT-OVERVIEW.md` | Add `tun` and `packet` packages and Phase O status. |
| `README.md` | Add the two packages to the list and one data-plane sentence. |
| `SPEC.md` | Add the Phase O row; status text. |
| `SPEC-N.md` | Note the amended hello/transcript in the protocol section (pointer to SPEC-O). |

## Verification gate

```bash
gofmt -l .
go vet ./...
go test -race -count=1 ./...
make fuzz
```

Expected: `gofmt` empty; `vet` clean; tests green (the `tun` round-trip may report `SKIP`
without `CAP_NET_ADMIN`, never `FAIL`); fuzz PASS.
