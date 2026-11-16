---
created: 2026-11-16
updated: 2026-11-16
status: done — implemented and gate-verified
project: burrow
phase: J
parent: SPEC.md
location: 04-projects/burrow
verification: "gofmt -l . && go vet ./... && go test -race -count=1 ./... && make fuzz"
---

# burrow — Phase J: port-pool hopping

## North star

Add an **optional TCP port-pool transport** so a tunnel session can be established on one of several listening ports chosen unpredictably. An attacker sniffing a single port therefore sees only the sessions that happened to select that port; traffic is a moving target across the pool. Keep the existing single-port APIs and the Phase I frame/handshake wire protocol unchanged. Stdlib only.

## Grounding: current transport

The tunnel is currently a single point-to-point connection:

- `serve` calls `ListenContext` once; `net.Listen` binds one `--addr`, and `acceptOnce` accepts exactly one connection (`tunnel/conn.go:872-889`, `:950-955`).
- `dial` calls `DialContext` once and connects to that one `--addr` (`tunnel/conn.go:907-913`).
- There is no retry, reconnect, listener pool, or per-session port change.
- The CLI forwards stdin into the one tunnel and tunnel output to stdout (`cmd/burrow/main.go:149-260`).

Port hopping is therefore a **transport-layer feature**, not a frame or cipher change.

## Decisions

### D-J1 — Connection-level pool, not per-frame hopping

The first version hops **per session**: the server binds a pool of ports, the client chooses one member for the session, and the session runs on that one `Conn`. It does not migrate an existing `Conn` between frames. Per-frame or mid-session hopping is a later option because it would require reconnection, handshake, and stream-continuity semantics.

### D-J2 — Server binds the pool; client selects unpredictably

`ListenPoolContext` binds every address in the pool and accepts the first connection on any of them. `DialPoolContext` selects one pool member uniformly at random with `crypto/rand`, then dials it. If the chosen member fails, it may try other members with a bounded per-try timeout. The server does not need to know the client's choice because it listens on all members.

This creates a moving target at session establishment: an attacker sniffing one port only captures sessions that select that port. It does **not** defeat an attacker sniffing every port in the pool.

### D-J3 — Pool validation and scope

- Addresses are full `host:port` strings.
- TCP only; `--net unix` rejects a port pool because Unix transports use socket paths, not ports.
- Ports must be unique, in `1..65535`, and the pool size is capped (e.g. 64) to bound listener and file-descriptor use.
- A pool of one address is allowed and behaves like the existing single-port path.

### D-J4 — Library API

```go
func ListenPoolContext(ctx context.Context, network string, addresses []string,
    policyName string, seed []byte) (*Conn, error)

func DialPoolContext(ctx context.Context, network string, addresses []string,
    policyName string, seed []byte) (*Conn, error)

func ListenPool(addresses []string, policyName string, seed []byte) (*Conn, error)
func DialPool(addresses []string, policyName string, seed []byte) (*Conn, error)
```

`ListenPoolContext` binds all members, waits for the first accepted connection, then closes the unused listeners. If any bind fails, it closes the already-bound listeners and returns the error. Cancellation closes all listeners so `Accept` returns promptly.

`DialPoolContext` selects a member, dials it, and returns the `Conn`. A single pool invocation serves one session; callers that want repeated sessions re-invoke the pool. A future `ServePool` loop can accept multiple sessions by keeping the listeners open.

### D-J5 — CLI flags

Add:

- `--ports` — comma-separated port list, e.g. `4000,4001,4002`.
- `--host` — host for the pool, default `127.0.0.1` (or the host part of `--addr`).

Rules:

- `--ports` is used with `--host`; `--addr` remains the single-port path.
- Supplying both `--addr` and `--ports` is an error, or `--addr` is explicitly ignored; prefer error to avoid ambiguity.
- `--net unix` with `--ports` is an error.
- `serve` prints the pool and the selected listener; `dial` prints the pool and selected member.
- Existing `--mtu`, `--read-timeout`, `--write-timeout`, seed sources, and policy selection are unchanged.

### D-J6 — No wire-protocol change

The Phase I handshake and frame protocol stay the same. Port hopping only changes which `net.Conn` is used. `Conn`, `Cipher`, `Forward`, `ForwardChunked`, `CloseWrite`, and `Close` keep their current contracts.

### D-J7 — Tests and docs

Add tests for pool parsing/validation, duplicate ports, invalid ports, Unix rejection, pool binding, first-accept behavior, unused-listener cleanup, random member selection, TCP round trip through the pool, cancellation, and multi-member dial fallback. Update `tunnel/README.md`, `PROJECT-OVERVIEW.md`, `SPEC.md`, CLI help, and `cmd/burrow/main_test.go`.

### D-J8 — Pool is public configuration, not a secret

Treat the pool as a known transport parameter. Port hopping is **obscurity against a single-port sniffer**, not cryptographic secrecy. A scanner can discover bound ports, so a secret pool does not hide the listeners. Random selection only makes a one-port sniffer incomplete; an all-port sniffer still sees the session. Do not advertise the feature as secrecy.

### D-J9 — Fallback is bounded, not infinite

`DialPoolContext` tries each member at most once, in shuffled order. Use a per-attempt timeout (e.g. 2 s) and an overall `--dial-timeout` (default 10 s). Return the first successful `Conn`; if all attempts fail, return the last error (or an `errors.Join` of attempts). No infinite retry. Because the server binds all members, fallback is mainly for pool mismatch or transient dial errors.

### D-J10 — One session per pool invocation in v1

`ListenPoolContext` accepts one connection and then closes unused listeners. The CLI `serve` therefore serves one session per invocation. If repeated sessions are required, add a future `ServePoolContext` loop that keeps listeners open; cap that loop's pool (e.g. 16 ports) to bound file descriptors. Do not keep all 64 listeners open indefinitely.

### D-J11 — No mid-session hopping in v1

A live `Conn` stays on one `net.Conn`. Hopping between frames would require reconnection, a new handshake, buffering, and a resume/sequence mechanism. That is a later protocol revision, not part of Phase J. Phase J hops only at session establishment.

### D-J12 — Logging excludes the seed

The CLI prints the pool and the selected member to stderr, never the seed. If the pool is treated as sensitive, add a `--quiet` or redaction option; by default the pool is public configuration.

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-J1 | `--ports` and `ListenPoolContext`/`DialPoolContext` accept a validated TCP pool; invalid, duplicate, empty, or out-of-range ports are rejected. | Single fixed `--addr`. | `TestPortPoolParse`, `TestPortPoolValidation`. |
| AC-J2 | The server binds every pool member and accepts the first connection; unused listeners are closed afterward. | One listener only. | `TestListenPoolBinding`, `TestListenPoolClosesUnused`. |
| AC-J3 | The client selects one pool member unpredictably and can fall back to another member on dial failure. | One fixed dial. | `TestDialPoolSelectsMember`, `TestDialPoolFallback`. |
| AC-J4 | A TCP round trip works through the port pool with the existing policies and handshake. | Single-port round trip only. | `TestPortPoolTCPRoundTrip`, `TestRunPortPoolRoundTrip`. |
| AC-J5 | Unix transports reject a port pool. | N/A | `TestPortPoolRejectsUnix`, `TestRunPortPoolUnixError`. |
| AC-J6 | Cancellation during pool bind/accept/dial returns promptly and closes listeners. | Existing single-listener cancellation only. | `TestPortPoolCancelBind`, `TestPortPoolCancelAccept`. |
| AC-J7 | CLI help and docs describe the pool, selection, and limits. | Stale single-port docs. | `tunnel/README.md`, `PROJECT-OVERVIEW.md`, `cmd/burrow/main.go` help, grep checks. |
| AC-J8 | Final gate is green. | N/A | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` green; `make fuzz` PASS. |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-J01 | Add `tunnel/portpool.go`: pool parsing/validation, `ListenPoolContext`, `DialPoolContext`, `ListenPool`, `DialPool`. | AC-J1, AC-J2, AC-J3 |
| T-J02 | Implement pool binding and first-accept cleanup; ensure cancellation closes all listeners. | AC-J2, AC-J6 |
| T-J03 | Implement random member selection and bounded fallback across pool members. | AC-J3 |
| T-J04 | Add `--ports`/`--host` to `cmd/burrow`; reject `--addr` + `--ports` and Unix + `--ports`; route `serve`/`dial` through pool APIs. | AC-J4, AC-J5 |
| T-J05 | Add tests for validation, binding, cleanup, selection, fallback, TCP round trip, Unix rejection, cancellation, and CLI flags. | AC-J1–AC-J6 |
| T-J06 | Update docs and status. | AC-J7 |
| T-J07 | Run the final gate and record evidence. | AC-J8 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-J1 | T-J01, T-J05 | `TestPortPoolParse`, `TestPortPoolValidation` | verified |
| AC-J2 | T-J01, T-J02, T-J05 | `TestListenPoolBinding`, `TestListenPoolClosesUnused` | verified |
| AC-J3 | T-J01, T-J03, T-J05 | `TestDialPoolSelectsMember`, `TestDialPoolFallback` | verified |
| AC-J4 | T-J01, T-J04, T-J05 | `TestPortPoolTCPRoundTrip`, `TestRunPortPoolRoundTrip` | verified |
| AC-J5 | T-J04, T-J05 | `TestPortPoolRejectsUnix`, `TestRunPortPoolUnixError` | verified |
| AC-J6 | T-J02, T-J05 | `TestPortPoolCancelBind`, `TestPortPoolCancelAccept` | verified |
| AC-J7 | T-J06 | doc comparisons and grep checks | verified |
| AC-J8 | T-J07 | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` PASS; `make fuzz` PASS | verified |

## Verification evidence (2026-11-16)

| Command | Result |
|---|---|
| `gofmt -l .` | empty output, exit 0 |
| `go vet ./...` | exit 0, no output |
| `go test -race -count=1 ./...` | `ok burrow`, `ok burrow/cmd/burrow`, `ok burrow/otp`, `ok burrow/tunnel`; exit 0 |
| `make fuzz` | `FuzzExpand` PASS; `FuzzTunnelRoundTrip` PASS; exit 0 |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| J0 | Pool validation and APIs | AC-J1 | targeted `go test -race` |
| J1 | Server bind/accept/cleanup | AC-J2, AC-J6 | targeted `go test -race` |
| J2 | Client selection and fallback | AC-J3 | targeted `go test -race` |
| J3 | CLI flags and routing | AC-J4, AC-J5 | targeted `go test -race` |
| J4 | Tests and docs | AC-J7 | targeted tests + grep checks |
| J5 | Final gate | AC-J8 | `gofmt`, `vet`, `test -race`, `make fuzz` |

## Resolved answers and remaining risks

1. **Attacker scope — resolved.** The pool defeats a single-port sniffer only. An all-port sniffer still sees the session; pool size, randomness, and firewall exposure determine the benefit. This is obscurity, not secrecy.
2. **Pool secrecy — resolved.** The pool is public configuration. A scanner can discover bound ports, so a secret pool does not hide listeners. Random per-session selection is the moving-target mechanism.
3. **Resource use — resolved.** Cap the pool (e.g. 64 for a one-session pool; e.g. 16 for a repeated-session `ServePool`) and close unused listeners after one session.
4. **One session per pool invocation — resolved.** v1 accepts one connection per `ListenPoolContext`; repeated sessions need a future `ServePoolContext` loop.
5. **Fallback semantics — resolved.** Try each member at most once, shuffled, with a per-attempt timeout and an overall `--dial-timeout`; return the first success, and the last/joined error if all fail. No infinite retry.
6. **Unix sockets — resolved.** Port hopping is TCP-only; `--net unix` with `--ports` is rejected.
7. **Mid-session hopping — resolved as out of scope.** A live `Conn` stays on one transport; per-frame hopping would require reconnection, handshake, buffering, and resume/sequence semantics.
8. **Logging — resolved.** Print the pool and selected member to stderr, never the seed; add a quiet/redaction option only if the pool is treated as sensitive.

## Per-file notes

| File | Change |
|---|---|
| `tunnel/portpool.go` | New pool parsing, validation, listen/dial APIs. |
| `tunnel/portpool_test.go` | New pool tests. |
| `cmd/burrow/main.go` | `--ports`/`--host`; pool routing; validation. |
| `cmd/burrow/main_test.go` | Pool CLI round trip and error tests. |
| `tunnel/README.md` | Port-pool section and limits. |
| `PROJECT-OVERVIEW.md` | Phase J status and transport description. |
| `SPEC.md` | Phase J row and status. |
