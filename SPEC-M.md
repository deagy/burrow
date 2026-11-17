---
created: 2026-11-16
updated: 2026-11-16
status: proposed — spec drafted, implementation pending
project: burrow
phase: M
parent: SPEC.md
location: 04-projects/burrow
depends: SPEC-K.md, SPEC-L.md
verification: "gofmt -l . && go vet ./... && go test -race -count=1 ./... && make fuzz"
---

# burrow — Phase M: multi-session daemon

## North star

Turn `burrow serve` from a one-shot point-to-point pipe into a long-running daemon that accepts many concurrent clients, keeps its listeners open, runs one session goroutine per client, tracks every session in a registry, enforces a client cap, and shuts down gracefully. This is the data-plane foundation for a VPN service. Packet forwarding, identity, and rekey are later milestones.

## Scope and settled decisions

| Decision | Value |
|---|---|
| Daemon mode | `burrow serve --daemon` opts in; without it, `serve` stays one-shot for backward compatibility |
| Listener API | New `tunnel.ServeContext` and `tunnel.ServePoolContext` that keep listeners open and accept in a loop |
| Port pool in daemon mode | All bound listeners stay open; a pool cap of 16 bounds file descriptors |
| Session model | One `*tunnel.Conn` per accepted connection; one goroutine per session |
| Registry | New package `daemon` with a session registry and lifecycle |
| Client cap | `--max-clients N`, default 64 in daemon mode |
| Graceful shutdown | Stop accepting, drain active sessions, then close listeners |
| Protocol | Phase I handshake and frame format unchanged |
| Identity | Out of scope; the registry tracks the remote address only |

## Non-goals for Phase M

- No IP or packet forwarding.
- No TUN device, NAT, or routing.
- No per-client identity or authorization.
- No per-session key derivation or rekey.
- No UDP transport.
- No config file; CLI flags only.
- No metrics beyond structured logs.

## Library API: `tunnel`

Add two serve loops beside the existing one-shot listeners.

```go
func ServeContext(
    ctx context.Context,
    network, addr, policyName string,
    seed []byte,
    handler func(*Conn) error,
) error

func ServePoolContext(
    ctx context.Context,
    network string,
    addresses []string,
    policyName string,
    seed []byte,
    handler func(*Conn) error,
) error
```

Semantics:

- Bind the listener or listeners, then accept in a loop until `ctx` is cancelled.
- For each accepted connection, build a `*Conn` with `newConnFromNet`, then run `handler` in a goroutine.
- `handler` errors are logged and the session is closed; the daemon keeps serving.
- `ServePoolContext` keeps every pool listener open across sessions and accepts from any of them.
- Cancellation stops accepting and closes the listeners.
- A pool in daemon mode is capped at 16 members to bound file descriptors.

## Library API: `daemon`

New package `daemon`, stdlib-only.

```go
type State string

const (
    StateActive State = "active"
    StateDraining State = "draining"
)

type Session struct {
    ID          string
    RemoteAddr  string
    Policy      string
    StartedAt   time.Time
    LastActive  time.Time
    State       State
}

type Registry struct {
    // contains filtered or unexported fields
}

func NewRegistry(maxClients int) *Registry

func (r *Registry) Add(s *Session) error
func (r *Registry) Remove(id string)
func (r *Registry) Get(id string) (*Session, bool)
func (r *Registry) Active() []*Session
func (r *Registry) Count() int
func (r *Registry) SetDraining()
```

Rules:

- `Add` fails closed when the registry is at `maxClients`.
- `Remove` is idempotent.
- `Active` returns sessions in `StateActive`.
- `SetDraining` marks every active session `StateDraining` for shutdown.
- The registry is safe for concurrent use.

## CLI contract

### `burrow serve --daemon`

New flags on `serve`:

- `--daemon` — run as a long-running daemon.
- `--max-clients N` — maximum concurrent sessions (default 64; 0 means unlimited).
- `--shutdown-timeout D` — how long to wait for active sessions to drain before force-closing (default 10 s).

Behavior in daemon mode:

1. Bind the listener or pool.
2. Accept connections in a loop.
3. For each connection, create a session, add it to the registry, and run the session handler in a goroutine.
4. Log session start and stop to stderr.
5. On SIGTERM or cancellation, stop accepting, mark sessions draining, wait for the shutdown timeout, then close the listeners and return.

The one-shot `serve` path stays exactly as it is today. `--daemon` is additive.

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-M1 | `ServeContext` accepts many concurrent clients and keeps serving after any single session ends or errors | One-shot `ListenContext` | `TestServeContextMultiClient` |
| AC-M2 | `ServePoolContext` keeps every pool listener open across sessions and accepts from any member | Pool closes unused listeners after one session | `TestServePoolContextRepeatedSessions` |
| AC-M3 | The session registry adds, removes, and lists sessions and is safe for concurrent use | No registry | `TestRegistryAddRemove`, `TestRegistryConcurrent` |
| AC-M4 | The registry enforces `--max-clients` and fails closed | No cap | `TestRegistryMaxClients` |
| AC-M5 | `burrow serve --daemon` serves N clients concurrently and stays up after one client disconnects or errors | `serve` exits after one session | `TestServeDaemonMultiClient` |
| AC-M6 | Daemon shutdown stops accepting, drains or times out active sessions, and returns cleanly | No daemon shutdown path | `TestServeDaemonShutdown` |
| AC-M7 | One session error does not stop the daemon or other sessions | One-shot serve returns on error | `TestServeDaemonSessionIsolation` |
| AC-M8 | The existing one-shot `serve` and `dial` behavior is unchanged | Green tests | existing CLI tests remain green |
| AC-M9 | Structured logs name session start, stop, and drain state, and never the seed | Terse stderr lines only | `TestServeDaemonLogs` |
| AC-M10 | The final gate is green | N/A | `gofmt`/`vet`/`test -race`/`make fuzz` |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-M01 | Add `tunnel.ServeContext` and `tunnel.ServePoolContext` with keep-open listeners and per-connection goroutines. | AC-M1, AC-M2 |
| T-M02 | Add the `daemon` package: `Session`, `State`, `Registry`, and concurrent-safe add/remove/list. | AC-M3, AC-M4 |
| T-M03 | Add `serve --daemon`, `--max-clients`, and `--shutdown-timeout`; wire the registry and serve loops into the CLI. | AC-M5, AC-M6 |
| T-M04 | Add structured session logs for start, stop, and drain. | AC-M9 |
| T-M05 | Add tests for multi-client serve, pool keep-open, registry concurrency, max clients, shutdown, and session isolation. | AC-M1–AC-M7 |
| T-M06 | Update `USAGE.md`, `PROJECT-OVERVIEW.md`, `SPEC.md`, and `tunnel/README.md`; run the final gate. | AC-M8, AC-M10 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-M1 | T-M01, T-M05 | `TestServeContextMultiClient` | pending |
| AC-M2 | T-M01, T-M05 | `TestServePoolContextRepeatedSessions` | pending |
| AC-M3 | T-M02, T-M05 | `TestRegistryAddRemove`, `TestRegistryConcurrent` | pending |
| AC-M4 | T-M02, T-M05 | `TestRegistryMaxClients` | pending |
| AC-M5 | T-M03, T-M05 | `TestServeDaemonMultiClient` | pending |
| AC-M6 | T-M03, T-M05 | `TestServeDaemonShutdown` | pending |
| AC-M7 | T-M03, T-M05 | `TestServeDaemonSessionIsolation` | pending |
| AC-M8 | T-M06 | existing CLI tests | pending |
| AC-M9 | T-M04, T-M05 | `TestServeDaemonLogs` | pending |
| AC-M10 | T-M06 | `gofmt`/`vet`/`test -race`/`make fuzz` | pending |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| M0 | `tunnel.ServeContext` and `ServePoolContext` | AC-M1, AC-M2 | targeted `go test -race` |
| M1 | `daemon` package and registry | AC-M3, AC-M4 | targeted `go test -race` |
| M2 | CLI daemon mode and shutdown | AC-M5, AC-M6 | targeted `go test -race` |
| M3 | Logs and tests | AC-M7, AC-M9 | targeted `go test -race` |
| M4 | Docs and final gate | AC-M8, AC-M10 | `gofmt`, `vet`, `test -race`, `make fuzz` |

## Test plan

- `tunnel/serve_test.go`: many clients against `ServeContext`; repeated sessions against `ServePoolContext`; pool listeners stay open.
- `daemon/registry_test.go`: add/remove/list; concurrent add/remove; max clients; draining.
- `cmd/burrow/main_test.go`: `serve --daemon` with multiple clients; one client error; shutdown; max clients; logs contain session IDs and no seed.

## Risks and open questions

1. **Backward compatibility.** `serve` without `--daemon` must stay one-shot; the daemon path is additive.
2. **Pool size in daemon mode.** 16 members bounds file descriptors; a larger pool needs a separate decision.
3. **Session identity.** The registry tracks the remote address only; real identity is Phase N.
4. **Graceful shutdown timeout.** 10 s default; a longer timeout needs a flag.
5. **Goroutine leaks.** Every handler goroutine must exit on cancellation; the shutdown path is the guard.

## Per-file notes

| File | Change |
|---|---|
| `tunnel/serve.go` | New `ServeContext` and `ServePoolContext`. |
| `tunnel/serve_test.go` | Multi-client and pool keep-open tests. |
| `daemon/daemon.go` | New package: `Session`, `State`, `Registry`. |
| `daemon/daemon_test.go` | Registry tests. |
| `cmd/burrow/main.go` | `serve --daemon`, `--max-clients`, `--shutdown-timeout`; daemon wiring. |
| `cmd/burrow/main_test.go` | Daemon CLI tests. |
| `USAGE.md` | Daemon section and flags. |
| `PROJECT-OVERVIEW.md` | Phase M status. |
| `SPEC.md` | Phase M row and status. |
| `tunnel/README.md` | Serve loop APIs. |

## Verification gate

```bash
gofmt -l .
go vet ./...
go test -race -count=1 ./...
make fuzz
```

Expected: `gofmt` empty; `vet` clean; tests green; fuzz PASS.
