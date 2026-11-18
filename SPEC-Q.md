---
created: 2026-11-17
updated: 2026-11-17
status: done — shipped 2026-11-18 (see Traceability and Landed deviations)
project: burrow
phase: Q
parent: SPEC.md
depends: SPEC-N.md, SPEC-O.md, SPEC-P.md, SPEC-M.md
verification: "gofmt -l . && go vet ./... && go test -race -count=1 ./... && make fuzz"
---

# burrow — Phase Q: automated interface configuration (roadmap M3.5, wg-quick style)

## North star

Close roadmap milestone M3.5: running a burrow VPN stops being a shell-script project.
Today `--tun` moves packets but touches no network state — the operator writes `ip addr`,
`ip link`, `ip route`, sysctl, and iptables themselves, by hand or through `--up-cmd`
(`SPEC-O.md:36`, `:73-74`, "automated interface configuration remain later milestones",
`SPEC-O.md:40`), and the client must be manually configured with the same IPv4 its key-ring
entry carries: a mismatch means silent counted drops (`USAGE.md` Addressing model). Phase Q adds:

- a **network-info record**: the server's first packet-mode downlink write after the v2
  handshake carries the client's assigned `tun_ip`, the server interface prefix, and the
  effective MTU, so the client configures its device from the authenticated session itself
  (approved amendment: wire change, no compat shim, both binaries ship together);
- a **wg-quick-style INI config file** per node (client and server shapes), with every key
  mapping 1:1 onto existing v2 packet-plane flags and no new behavior of its own;
- **`burrow up CONF` / `burrow down CONF`**: `up` runs the session in the foreground and
  applies device state itself (address, MTU, link, routes) through an explicit, logged
  `ip` command runner with LIFO rollback; `down` tears the interface down idempotently;
- **`up --dry-run`**: full dial + handshake + record read on the client, printing the exact
  commands it would run, touching nothing — the root-free validation path and the test seam;
- the flag path (`serve/dial --tun`) stays behavior-identical except that servers now also
  send the record and flag-path clients read and log it without running `ip`.

The Phase O decision that burrow "itself runs no network binaries" is **superseded for the
conf path only**: `up`/`down` are explicit operator requests — the no-silent-mutation rule
survives as "nothing network-mutating happens unless you type `up` or `down`". NAT,
forwarding, and firewall stay operator territory (wg-quick automates neither): the existing
`--up-cmd`/`--down-cmd` hooks (conf keys `UpCmd`/`DownCmd`) remain the extension point.

## Scope and settled decisions

| Topic | Decision |
|---|---|
| Milestone | Roadmap M3.5 "wg-quick style automation": conf files + `up`/`down` + device auto-config. Lands after Phase P; numbered Phase Q because phases are chronological. Auto-reconnect, server identity, NAT, DNS, IPv6 stay later milestones |
| Wire surface | One addition: the network-info record (below). v1, stdio plane, handshake bytes, and every Phase O/N/P wire frame are byte-unchanged. Packet-mode sessions gain a mandatory first downlink record; a pre-Q binary on either side breaks — accepted (v2 amendments ship without compat shims) |
| Record placement | cmd layer, on the `tunnel.Conn` as an ordinary sealed data frame, written before `packet.Server.Register` starts the session pumps and consumed by the client before `packet.ForwardClient` starts. The `packet` codec and its zero-length-is-violation rule stay untouched; `tunnel`, `auth`, `packet` gain no new public API |
| Record direction | Server → client only, once per session. The client's source-address correctness comes from configuring its device to the assigned IP; no client→server source check (matches Phase O demux, which routes by destination only) |
| Process model | `up` is foreground, supervised externally (`systemd Restart=always`, already the `USAGE.md` stopgap for rekey death). No detach, pidfile, or control socket in this phase |
| Config format | wg-quick-flavored INI: `[Section]`, `Key = value`, full-line `#`/`;` comments, no quotes/escapes/continuations. JSON was the alternative; INI wins for per-node operational files and comment ergonomics. No secret values inline — identity is a file path, like every key file in the tool |
| Command surface | `burrow up CONF`, `burrow down CONF`. No flag overrides on the conf path (single source of truth); `--dry-run` is the only flag. `serve`/`dial` flags are unchanged |
| What `up` automates | Exactly: `ip addr add`, `ip link set up mtu`, `ip route add` (AllowedIPs + optional default route with endpoint host-route guard). Nothing else — no sysctl, no iptables, no DNS (wg-quick scope line, honored) |
| Command execution | Every mutation is a real `/usr/sbin/ip` (PATH-resolved) child process, logged one line per command with exit code; no netlink. A runner interface makes the whole flow testable without root |
| Failure model | Conf parse failure → exit before any I/O. Record violation (bad version/prefix/reserved/MTU) → session death, fail-closed. Conf `Address` ≠ assigned IP → exit before the device opens. Any `ip` failure during apply → undo applied steps LIFO, then hook/device teardown, non-zero exit. Teardown errors are logged, never fatal |
| Server assignment | Server sends `prefix` = its `[Interface].Address` prefix length; a flag-path `serve --tun` server sends `prefix = 0` meaning "no subnet guidance". Client `AllowedIPs` default: assigned `ip/prefix` when `prefix > 0`, else assigned `ip/32`; with `prefix = 0` an operator wanting peer reachability lists AllowedIPs explicitly |
| Client MTU | No client MTU key: the device MTU **is** the assigned MTU (server is the capacity authority). Server conf `MTU` maps to the existing `--mtu` validation |
| Server conf policy | `[Daemon].Policy` defaults to `aesgcm` (VPN over a network wants authenticated encryption; the flag default `otp` is wrong for this surface); explicit `otp`/`plain` accepted with a startup warning |
| Hooks unchanged | `UpCmd` runs after device state is applied and before traffic, with `BURROW_TUN_NAME`; failure → rollback. `DownCmd` runs first in teardown. Same 30 s timeout and logging as Phase O (`USAGE.md` Hook semantics) |
| Test isolation | New TCP port range **20300–20399** (`20200–20299` is Phase P). Logic tests inject a command recorder (no root); exactly one root-gated end-to-end applies real `ip` commands to a real TUN via the established `sudo -n` pattern |

### Alternatives considered

- **Assignment inside the packet codec as a zero-length frame** — rejected: the codec
  currently treats length 0 as a protocol violation (`packet/frame.go:135`); carving an
  exception into the framing would complicate every `ReadPacket` consumer to save ten cmd-layer lines.
- **Assignment as a new `tunnel` control opcode** — rejected: the control plane is
  session-wide (rekey/keepalive), while this record is packet-plane-specific and must not
  exist on stdio sessions; a data frame before the codec starts is strictly smaller.
- **TOML/YAML conf** — rejected: heavier parser surface for a format that is flat sections of
  `key = value`; INI keeps the whole conf parser hand-rolled and testable, like everything else here.
- **`serve --conf` / `dial --conf` instead of `up`/`down`** — rejected: `up`/`down` name the
  apply/undo pair wg-quick made the operational idiom, and `down` must exist independently of the
  session process (teardown after a kill).
- **Auto-NAT (`Masquerade`)** — rejected for this phase: iptables policy is operator
  surface, wg-quick doesn't do it either, and the hook pair already covers it.

## Non-goals for Phase Q

- No NAT, forwarding sysctl, firewall, or DNS management (hooks; documented recipes).
- No server identity or key pinning (later milestone, `SPEC-N.md:25`); the record rides an
  already-authenticated channel, so it needs none beyond what the session itself has.
- No auto-reconnect, no `status` subcommand, no detach/supervision of our own.
- No IPv6, no multi-peer mesh conf, no policy routing/fwmark, no `Persist` TUN semantics.
- No conf keys for seed sources (`seedlayer` flags stay flag-only), `--ports` pool keys
  included for the client ([Server].Ports) but the host-pool key is optional and simple.
- No change to v1, stdio mode, one-shot paths, or the Phase P lifecycle machinery.

## Protocol amendment: the network-info record (v2 packet plane)

A fixed **10-byte payload** written by the server through `tunnel.Conn.Write` (sealed like
any data frame) as the first packet-mode downlink write, before the session's packet pumps
start, and read by the client with `io.ReadFull` before `packet.ForwardClient` starts:

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 1 | version | `0x01`; anything else → client kills the session: `netinfo: unsupported version <n>` |
| 1 | 4 | tun_ip | the client's assigned IPv4 from the key ring; must be a valid, non-zero, non-broadcast IPv4 (key-ring validation already guarantees this; client re-checks defensively) |
| 5 | 1 | prefix_len | server `[Interface].Address` prefix length, `0..32`; `0` = no guidance (flag-path server) |
| 6 | 2 | mtu | BE uint16; the server's effective per-session MTU, `1..65535` (packet-mode servers always have a positive validated MTU) |
| 8 | 2 | reserved | zero-filled; non-zero → client kills the session (strict, no-compat-shim rule) |

- The record is written **before** `packet.Server.Register` starts the session's pumps, so
  no downlink packet can precede it; the daemon's monitor/ask machinery likewise starts
  after it, so no rekey-ask can race it (control frames are consumed inside `tunnel` and
  could interleave harmlessly, but ordering is simpler than reasoning requires).
- A clean EOF before a full record = "server closed before assignment"; the client
  maps it to that error string and the session ends. A partial record then EOF is a
  truncated-frame error. Duplicate-IP rejection happens at `Register`, i.e. **after**
  the record write: the rejected client receives the record, then a clean close, so it
  exits the same way any session ends rather than with an assignment error (pinned by
  `TestNetinfoRejectPaths/duplicate-ip_rejection_closes_after_the_record`).
- Both the flag path and the conf path **always** send it on packet-mode v2 sessions; both
  client paths **always** consume it. Flag-path clients log
  `netinfo client=<id> ip=<a> prefix=<n|none> mtu=<n>` and touch no device state.
- stdio plane and v1 never see the record (the server knows the plane from the handshake
  mode byte before any of this code runs).
- Server-side write failure is session death (it precedes any recoverable state).

## CLI contract

### `burrow up CONF`

Reads a conf file; runs in the foreground; exit codes mirror `serve`/`dial`. Mode comes from
the conf section present, not from argv.

**Client flow:**

1. Parse + validate conf (any error exits before any socket opens).
2. Dial (`Endpoint`, or `Ports`/`Host` pool), v2 handshake with `plane=packet`.
3. `io.ReadFull` the 10-byte record; validate; resolve device config:
   device address = conf `Address` if set (must equal the assigned IP, else
   `address mismatch: conf <a>, server assigned <b>` and exit before the device opens),
   else the assigned IP; device MTU = assigned MTU; route set = `AllowedIPs` if set
   (each entry a CIDR; `0.0.0.0/0` allowed), else assigned `ip/prefix` (or `/32` when
   `prefix = 0`).
4. Resolve the pre-session egress for default-route guarding (only when AllowedIPs
   contains `0.0.0.0/0`): `ip -o route get <endpoint-host>` → the egress interface at that
   moment; capture failure → abort before device open.
5. `tun.Open(Tun)`.
6. Apply in order (each logged, each undone on failure): `ip addr add <ip>/32 dev <tun>`;
   `ip link set <tun> up mtu <mtu>`; `ip route add <cidr> dev <tun>` per AllowedIPs entry
   in conf order; if default-routed: `ip route add <endpoint-ip>/32 dev <egress>` then
   `ip route add default dev <tun>`.
7. Run `UpCmd` if set (Phase O semantics; failure → step-6 undo, then device close).
8. Start the Phase P client lifecycle monitor and `packet.ForwardClient`; run to session end.
9. Teardown (deferred, LIFO, errors logged not fatal): `DownCmd`; `ip route del` for each
   added route; `ip addr del`; `ip link set <tun> down`; device close.

**Server flow:** parse → `tun.Open` → `ip addr add <address> dev <tun>` (conf `Address`
carries the prefix) → `ip link set <tun> up mtu <mtu>` → `UpCmd` → daemon serve loop
identical to the flag path (record `prefix` = the conf `Address` prefix) → teardown
(`DownCmd`, route dels, addr del, link down, close).

`SIGINT`/`SIGTERM` trigger the normal drain → teardown path. `--max-clients`-equivalent
conf keys flow into the same daemon settings.

### `burrow down CONF`

Parses conf, requires `[Interface].Tun`; runs `ip link set <tun> down` and exits 0. A
missing interface (the usual case: burrow owns the TUN fd and device deletion destroyed its
addresses and routes when the process ended) logs `down: interface <name> not present` and
still exits 0. Idempotent by construction: safe to run twice, and after `kill -9`.

### `burrow up --dry-run CONF`

Client conf: dial, handshake, read the record, print the exact command sequence with the
resolved values (`up[dry-run]: ip ...` lines on stdout) plus the resolved
address/prefix/routes, close the session, exit 0. No TUN open, no mutation, no hooks.
Server conf: no listener bind and no device; parse, print the device commands with conf
values, exit 0. This is the root-free check operators run first and the test seam for the
whole apply sequence.

### Conf file

Mode sections: `[Interface]` required always; exactly one of `[Server]` (client) or
`[Daemon]` (server); two or neither is fatal. Full-line `#`/`;` comments only; no inline
comments (values like `UpCmd` legitimately contain `#`). One `Key = value` per line,
whitespace around `=` trimmed, keys case-insensitive, values verbatim to end of line.
Duplicate key, unknown key or section, or bad value type: fatal with
`conf: <file>:<line>: <what>`. Paths used verbatim (relative to CWD). No inline secrets.

**Client keys:**

| Section.Key | Type | Maps to | Notes |
|---|---|---|---|
| `Server.Endpoint` | host:port | `--addr` | required (or Ports) |
| `Server.Ports`, `Server.Host` | pool CSV / host | `--ports`, `--host` | optional, mutually exclusive with Endpoint (same rule as flags) |
| `Server.Policy` | plain\|otp\|aesgcm | `--policy` | default `aesgcm`; otp/plain warn at startup |
| `Server.ClientID`, `Server.IdentityFile` | string / path | `--client-id`, `--identity-file` | both required |
| `Server.Rekey`, `Server.Keepalive`, `Server.DeadTimeout` | durations | `--rekey`, `--keepalive`, `--dead-timeout` | defaults identical to flags; same validation |
| `Interface.Tun` | name | `--tun` | required (`up` is packet-only) |
| `Interface.Address` | bare IPv4 | override | optional; must equal the server-assigned IP |
| `Interface.AllowedIPs` | CSV CIDRs | route set | optional; see default rule above |
| `Interface.UpCmd`, `Interface.DownCmd` | shell | `--up-cmd`, `--down-cmd` | optional |

**Server keys:**

| Section.Key | Type | Maps to | Notes |
|---|---|---|---|
| `Daemon.Listen` | host:port | `--addr` | required |
| `Daemon.Ports`, `Daemon.Host` | pool CSV / host | `--ports`, `--host` | optional |
| `Daemon.Policy` | as client | `--policy` | default `aesgcm` |
| `Daemon.ClientKeyFile` | path | `--client-key-file` | required |
| `Daemon.TunQueue` | 16..4096 | `--tun-queue` | default 256 |
| `Daemon.MaxClients`, `Daemon.ShutdownTimeout` | int / duration | `--max-clients`, `--shutdown-timeout` | optional, flag defaults |
| `Daemon.RekeyMax`, `Daemon.IdleTimeout` | durations | `--rekey-max`, `--idle-timeout` | defaults identical to flags |
| `Interface.Tun` | name | `--tun` | required |
| `Interface.Address` | CIDR | device address | required; its prefix goes into the record |
| `Interface.MTU` | int | `--mtu` | default 1420; same validation as flags |
| `Interface.UpCmd`, `Interface.DownCmd` | shell | hooks | optional |

The conf→flag mapping goes through the **same structs and `validate*` functions the flags
fill** (shared policy/daemon/tun/lifecycle flag structs in `cmd/burrow/main.go`), so every
Phase O/P validation rule holds on the conf path by construction.

## Library API

No changes to `tunnel`, `auth`, `packet`, `tun`, `daemon`, `seedlayer`. The record codec and
the `ip` runner live in `cmd/burrow` (`netinfo.go`, `netconf.go`): this is CLI protocol
surface, and `packet`'s "stdlib-only, imports no tunnel/auth/daemon/tun" rule and its
framing contract stay exactly as shipped. Stdlib-only discipline holds (`os/exec` is
stdlib); the Cobra exception is unchanged.

## Acceptance criteria

| AC | Statement | Today | Pinned by |
|---|---|---|---|
| AC-Q1 | Conf parser: both shapes, all keys/types/defaults per tables above; unknown/duplicate key or section, missing required key, bad type/duration, mode-section rule, and comment rules are fatal with file:line; mapped values land in the existing flag structs with identical validation | No parser | `TestConfParse` (table), `TestConfValidation` |
| AC-Q2 | Record: both server paths write the exact 10-byte record as the first packet-mode downlink frame before Register; both client paths consume it before forwarding; bad version/prefix/reserved/MTU, and EOF-before-record, end the session with the specified messages | No record | `TestNetinfoCodec`, `TestNetinfoWireOrder` (spy stream), `TestNetinfoRejectPaths` |
| AC-Q3 | Wire discipline: stdio sessions and v1 see zero added bytes; flag-path packet clients log `netinfo client=... ip=... prefix=... mtu=...` and run no `ip`; stdio byte-transparency suites pass byte-unchanged | — | existing stdio tests + `TestTunFlagPathLogsNetinfo` |
| AC-Q4 | Client `up` auto-config: address/MTU/routes from the record per the flow above (incl. `prefix = 0` → /32 and explicit AllowedIPs); conf `Address` mismatch exits before the device opens | Manual recipe | `TestUpClientAppliesCommands` (recorder), `TestUpClientMismatch` |
| AC-Q5 | Server `up`: device address/link/MTU from conf, foreground daemon identical to the flag path, record carries the conf `Address` prefix | Manual recipe | `TestUpServerLoopback` (fake device), `TestUpServerSendsPrefix` |
| AC-Q6 | Default route: AllowedIPs containing `0.0.0.0/0` adds the endpoint `/32` via the pre-session egress first, then `default dev <tun>`; both torn down; egress-resolution failure aborts before device open | Manual | `TestUpDefaultRouteGuard` (recorder pins order) |
| AC-Q7 | Failure + rollback: any applied-command failure undoes applied steps LIFO and exits non-zero; UpCmd/DownCmd keep Phase O semantics, ordering, timeout, and log lines | — | `TestUpRollback`, existing `TestTunHookLifecycle` still green |
| AC-Q8 | `down CONF`: idempotent; missing interface logs and exits 0; runs no other commands | — | `TestDownIdempotent` |
| AC-Q9 | `up --dry-run`: client path completes handshake and prints the exact resolved sequence without opening a device or running a single command; server path prints from conf without binding; exit 0 | — | `TestUpDryRunClient` (real loopback daemon), `TestUpDryRunServer` |
| AC-Q10 | Lifecycle through conf: `Rekey`/`Keepalive`/`DeadTimeout`/`RekeyMax`/`IdleTimeout` drive the Phase P monitor unchanged; session close lines keep `rekeys=` and eviction-state fields | — | `TestUpLifecycleKeys` (short windows, ms-scale) |
| AC-Q11 | Docs: `USAGE.md` gains "Automated VPN: up and down" (conf examples for both modes, systemd unit recipe, dry-run guidance, what up does NOT touch: NAT/forwarding/DNS); supersession notes at `SPEC-O.md:36` and `SPEC-O.md:73-74`; `PROJECT-OVERVIEW.md` + `README.md` lines; `SPEC.md` Phase Q row | — | review |
| AC-Q12 | Gate: `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` green incl. updated Phase O/P packet + CLI suites; `make fuzz` all three targets PASS; no import-rule violations | — | the gate itself |

## Tasks

| Task | Scope | AC |
|---|---|---|
| T-Q01 | `cmd/burrow/netinfo.go`: record codec + errors; wire into server session path (pre-Register write) and client dial path (pre-forward read) for **both** flag and conf flows; log line on flag path; update existing packet-mode CLI tests to consume/emit the record | AC-Q2, Q3 |
| T-Q02 | `cmd/burrow/conf.go`: INI parser + typed conf structs + validation reusing flag validators; unit tables | AC-Q1 |
| T-Q03 | `cmd/burrow/netconf.go`: command runner interface + `ip` exec impl + logging + LIFO undo list; dry-run printer impl | AC-Q6, Q7 (runner part) |
| T-Q04 | `cmd/burrow/up.go`: `up`, `down`, `--dry-run`; client and server flows; mismatch gate; rollback wiring; teardown deferral; lifecycle + hook wiring through existing code paths | AC-Q4–Q10 |
| T-Q05 | Docs pass (AC-Q11), root-gated real-`ip` end-to-end test, spec status rows, full gate | AC-Q9 (root case), Q11, Q12 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-Q1 | T-Q02 | `TestConfParse`/`TestConfValidation`/`TestConfErrorFormat`/`TestConfComments`/`TestConfCaseInsensitive` green under `-race`, orchestrator re-run | verified |
| AC-Q2 | T-Q01 | `TestNetinfoCodec`/`TestNetinfoRejectPaths`/`TestNetinfoWireOrder` green under `-race`, orchestrator re-run | verified |
| AC-Q3 | T-Q01 | `TestStdioNoNetinfoRecord` + `TestTunFlagPathLogsNetinfo` (both prefix forms) green, full suite re-run | verified |
| AC-Q4 | T-Q04 | `TestUpClientAppliesCommands` (6-command apply + teardown sequence pinned) + `TestUpClientMismatch` (0 opens, 0 commands) green under `-race`, orchestrator re-run 3× | verified |
| AC-Q5 | T-Q04 | `TestUpServerLoopback` (two v2 clients, exact apply sequence) + `TestUpServerSendsPrefix` (prefix=24 client-side) green, orchestrator re-run | verified |
| AC-Q6 | T-Q03, T-Q04 | `TestUpDefaultRouteGuard` both subtests (order pinned; malformed route-get aborts before device open) green, orchestrator re-run | verified |
| AC-Q7 | T-Q03, T-Q04 | `TestUpRollback` (step-2 failure → LIFO undo walk + link down + device closed) green; `TestTunHookLifecycle` still green in full suite | verified |
| AC-Q8 | T-Q04 | `TestDownIdempotent` (3 subtests, exactly one command, exit 0) green, orchestrator re-run | verified |
| AC-Q9 | T-Q04, T-Q05 | `TestUpDryRunClient` (real loopback daemon, applyCount()==0) + `TestUpDryRunServer` (unbound Listen, exit 0) green; root case landed: `TestUpRealIPCommands` (`cmd/burrow/up_root_test.go`) runs server + client `up` flows over loopback with production seams (`newExecRunner`, `openTunDevice`, `defaultEgress`) and real `ip`/TUN devices, verifying applied state as an artifact via `ip -j addr show` (address/prefix/MTU/UP flags), teardown by interface disappearance, and idempotent `down` ×2 (exit 0); PASS under `sudo -n env PATH=... go test -race -count=1 -run TestUpRealIPCommands ./cmd/burrow/`; unrooted it skips via a `tun.Open` probe | verified |
| AC-Q10 | T-Q04 | `TestUpLifecycleKeys` (`state=rekey-timeout` eviction at 150 ms conf `RekeyMax`) green, orchestrator re-run | verified |
| AC-Q11 | T-Q05 | `USAGE.md` "Automated VPN: up and down" (conf examples both modes, apply/teardown order, dry-run, systemd unit, what-up-does-NOT-touch, addressing); supersession notes at `SPEC-O.md` (intro, decision table, non-goals); `README.md` + `PROJECT-OVERVIEW.md` mentions; `SPEC.md` Phase Q row → implemented | verified |
| AC-Q12 | T-Q05 | lane evidence 2026-11-17: `gofmt -l .` empty; `go vet ./...` clean; `go test -race -timeout 300s -count=1 ./cmd/burrow/` green; rooted `TestUpRealIPCommands` green; `./tun/ ./packet/` suites green rooted and unrooted. Orchestrator final gate 2026-11-18: `gofmt -l .` empty, `go vet ./...` clean, `go test -race -count=1 ./...` all 10 packages ok, `make fuzz` all three targets PASS, rooted `TestUpRealIPCommands`/`TestTunOpenRoundTrip` ×2 PASS with zero `burrow*` link debris | verified (full gate: orchestrator) |

## Landed deviations

Recorded during implementation; all wire-neutral relative to this spec.

1. **Teardown follows the spec's step-9 enumeration (route dels → addr del → link down
   last), not a strict LIFO of the undo stack.** The `ip link set up` command registers a
   nil undo; the teardown runs the link-down itself after unwinding the stack, matching
   the wg-quick delete idiom the spec names.
2. **The egress probe execs `ip -o route get` twice on the live path** — once through the
   logging runner (so the probe appears in the apply/undo transcript), once through the
   resolver (whose parsed output is the actual egress value). The runner never sees the
   resolver's output. Cheap, deterministic, and keeps dry-run output a pure preview.
3. **`DownCmd` runs only when the `UpCmd` phase was reached.** A failure before `UpCmd`
   (conf validation, handshake, an early apply step) tears down commands only; running a
   down hook for an up hook that never ran would surprise undo scripts.
4. **Conf section headers are matched case-insensitively**, like keys, so `[INTERFACE]`
   parses.
5. **Server conf `Address` accepts non-zero host bits** (e.g. `10.77.0.5/24`): wg-quick
   semantics — only the prefix travels in the record — and the device takes the full
   address as given.
6. **The conf path substitutes the 10 s flag defaults for the auth and dial timeouts**
   (`upAuthTimeout`/`upDialTimeout`) when the conf sets none; the conf has no keys for
   them, and the flows need a finite value to match the flag path's behavior.
7. **`--dry-run` prints `<egress>` where the default-route guard's egress interface
   would be.** A dry run applies no commands, so `ip -o route get` never runs and the
   real egress is unknowable; the placeholder keeps the printed sequence otherwise exact.
8. **Duplicate-IP session rejection still happens after the record write** (the record
   is written pre-Register per AC-Q2; the duplicate check follows in Register). The
   rejected client briefly reads one sealed record frame before the session closes —
   harmless, and the wire order stays as specified.
9. **`tun.Device.Close` now issues `RTM_DELLINK` before closing the fd on Linux**
   (production bug found by the root-gated test, fixed in `tun/tun_linux.go`): a blocked
   `read` on a tun fd pins the open file, so closing the fd does not destroy the
   interface and the reader hangs forever — verified against the kernel: fd-close no,
   `ip link set down` no, `RTM_DELLINK` yes (the blocked read returns `EBADF`). `Close`
   best-effort deletes the name-matched link over a stdlib netlink socket (ENOENT counts
   as success) before the fd close, which also removes the kernel-side device, its
   addresses, and its routes — the behavior `down` and the docs already described.
   Fake-`io` tests are unaffected: the change is Linux `Close` internals only.
10. **`packet.ForwardClient` gained a ctx-cancel watchdog** (`packet/client.go`):
    `closeResources` ran only after a pump returned, so with real TUN devices a stopped
    ticker or idle forward left a blocked reader holding the session open — the same
    deadlock as #9 seen from the other side. A watchdog goroutine now calls
    `closeResources` on `ctx.Done()`.
11. **`TestRunDialTimeoutPool` de-flaked** (`cmd/burrow/main_test.go`): the no-live-members
    pool now points at TEST-NET-1 (RFC 5737, black-holed) instead of a probed-then-closed
    loopback port, which ephemeral-port reuse could occasionally accept and turn into a
    broken-pipe error the assertion missed.
12. **`TestDialPoolFallback` de-flaked the same way** (`tunnel/portpool_test.go`, found by
    the final gate): its "dead" member was a probed-then-closed loopback port; when an
    unrelated process rebound it mid-dial, `DialPoolContext` (which falls back only on
    *connect* failures) returned the squatter and the handshake broke with a pipe error.
    The member is now `192.0.2.1:<port>`, where no local process can ever accept.

## Phase plan

| Lane | Contents | AC | Validation |
|---|---|---|---|
| Q0 | T-Q01 and T-Q02 in parallel (disjoint files; T-Q01 touches main.go + packet-mode tests only) | Q1, Q2, Q3 | targeted `go test -race ./cmd/burrow/` + full suite by orchestrator |
| Q1 | T-Q03 | Q6, Q7 (runner) | targeted tests + orchestrator suite |
| Q2 | T-Q04 (depends on Q0+Q1) | Q4–Q10 | targeted tests + orchestrator full suite |
| Q3 | T-Q05: docs, root test, gate | Q9, Q11, Q12 | full gate incl. `make fuzz` |

## Test plan

- `cmd/burrow/conf_test.go`: full key-table round-trip for both shapes; unknown/dup/missing
  key, bad CIDR/duration/int, mode-section rule (both/neither), comments (`#`, `;`, value
  containing `#`), CRLF tolerance, oversized file guard.
- `cmd/burrow/netinfo_test.go`: codec golden bytes; each field-rejection; EOF-before-record
  message; wire order via a spy ReadWriter (record frame precedes every packet frame);
  duplicate-IP rejection (post-record at Register) exits cleanly after consuming the
  record; stdio sessions assert zero record
  bytes.
- `cmd/burrow/netconf_test.go`: recorder runner; LIFO undo on step-N failure including
  partial-undo exit-code logging; `ip` missing from PATH fails with a named error; dry-run
  printer golden sequences for: default conf, explicit AllowedIPs, default route, prefix-0
  server.
- `cmd/burrow/up_test.go`: client `up` against a real loopback daemon (fake device injection,
  recorder runner) — applied-command sequence pinned, lifecycle keys honored
  (`state=rekey-timeout` eviction through conf `RekeyMax`), teardown order pinned;
  mismatch fail-closed asserts the device was never opened; `down` idempotent on a
  never-created device; server `up` loopback with two clients (record prefix value asserted
  from conf `Address`).
- Root-gated (`sudo -n env PATH=...` pattern, exactly one test): real TUN + real `ip` addr/
  link commands applied by `up`, then `down`, state verified via `ip -j addr show`.
- Ports: `20300–20399` via a `phaseQAddr` helper (same allocation pattern as Phases N/O/P).
- Timing: ms-scale durations through conf, never sleeps >200 ms (house rule).

## Risks and open questions

1. **Packet-mode wire breaks pre-Q peers.** The mandatory record changes first-byte
   expectations for packet-mode clients. Accepted (both binaries ship together; no compat
   shim per house rule). stdio/v1 unaffected — that is what the suites pin.
2. **`ip route get` output parsing** for the default-route egress guard is format-dependent
   (`dev <iface>` field extraction). Mitigation: minimal substring parse + fail-closed abort
   before any mutation if unparseable; the recorder tests pin the happy path and one
   malformed-output abort.
3. **Dry-run consumes a real session slot** on the server and performs one KEM round. Fine
   for preflight; documented. A conf typo found post-handshake wastes nothing else.
4. **Persistent TUN devices** (`ip tuntap add ... persist`) left by an operator mean
   `tun.Open` attaches to a device that may already carry addresses; `ip addr add` then
   fails and rollback applies. Documented as "up expects a clean device; `down` cleans it".
5. **Assigned-IP trust**: the record arrives sealed under the fresh session key derived
   partly from the client's own KEM round, so an off-path attacker cannot inject it; a
   malicious server can still assign a surprising IP — the client validates it is a
   unicast-capable IPv4 and applies it only to its own /32, so blast radius is the client's
   own routing decision. Server identity (later milestone) closes the rest.
6. **No flag overrides**: an operator wanting one-off changes edits the conf. Accepted for
   single-source-of-truth; `down` deliberately reads only `[Interface].Tun`.
7. **Server conf without `Address`** is required (unlike the flag path, where the operator
   owns the device) because the prefix is load-bearing for clients' default AllowedIPs.

## Per-file notes

| File | Change |
|---|---|
| `cmd/burrow/netinfo.go` | New: record encode/decode, constants, error strings (`netinfo: ...`) |
| `cmd/burrow/conf.go` | New: INI lexer-lite, section/key tables, typed conf structs feeding existing flag structs + validators |
| `cmd/burrow/netconf.go` | New: runner interface, `ip` impl (exec, log), recorder, dry-run printer, undo stack |
| `cmd/burrow/up.go` | New: `up`/`down` Cobra commands, client + server flows, teardown/rollback, dry-run |
| `cmd/burrow/main.go` | Register `up`/`down`; server session path: record write before Register; client packet path: record read before ForwardClient; flag-path log line; expose a runner seam used by flows (flag path keeps a nil/no-op runner) |
| `cmd/burrow/lifecycle.go` | No behavior change; monitor start points reused by `up` flows |
| `cmd/burrow/tun_hook.go` | Reused unchanged by up flows (same run helper) |
| `cmd/burrow/{main_test,packet-path tests}` | Consume/emit record; new test files per Test plan |
| `USAGE.md` | New "Automated VPN: up and down" section; note record in Addressing model; systemd unit recipe |
| `SPEC.md` | Phase Q row |
| `SPEC-O.md:36`, `:73-74` | Supersession notes (conf path runs `ip`; flag path unchanged) |
| `PROJECT-OVERVIEW.md`, `README.md` | One-line mentions |
| `tunnel`, `auth`, `packet`, `tun`, `daemon` | **No changes** |

## Verification gate

```
gofmt -l . && go vet ./... && go test -race -count=1 ./... && make fuzz
```

plus the root-gated real-`ip` test via `sudo -n env PATH=$PATH go test -race -run TestUpRealIPCommands ./cmd/burrow/`,
and a manual dry-run transcript recorded in the docs PR body.
