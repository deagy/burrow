---
type: prd
project: burrow
feature: deterministic seed expansion and framed encrypted stream tunnel
status: draft
author: Daniel Eagy
created: 2026-11-16 11:39
last_updated: 2026-11-16
version: "1.0"
approvers: [Daniel Eagy]
tags: ["#prd", "#product", "#burrow", "#go", "#tunnel"]
---

# PRD: burrow

## Overview

| Field | Value |
|-------|-------|
| **Author** | Daniel Eagy |
| **Status** | Draft |
| **Created** | 2026-11-16 |
| **Target Release** | Phase J shipped (`acda03a`); further phases TBD |
| **Priority** | Medium — personal side project with a hardened core |

burrow is a small Go module (`github.com/deagy/burrow`) with two parts:

1. A deterministic seed-to-bytes library (`expand`, plus the `otp` XOR transform).
2. A framed, pluggably encrypted point-to-point stream tunnel (`tunnel`, plus the `cmd/burrow` stdio forwarder).

It is stdlib-only, has no external dependencies, and its current phase chain (A through J) is implemented and gate-verified. The project is a side project, not a served product, so success is measured by correctness, test evidence, and documentation quality rather than user or revenue metrics.

---

## 1. Problem Statement

A developer who needs deterministic bytes from a seed and a simple encrypted stream between two processes currently has two common choices:

- Pull in a third-party crypto or keystream library.
- Build the framing and handshake by hand, which is where the subtle failures live: oversized-frame allocation, desynchronized drains, EOF forgery, policy mismatch, and half-close races.

burrow exists to make that choice unnecessary. It provides one dependency-free module that derives bytes from a seed, offers a pluggable cipher policy, and wraps any `io.ReadWriter` in a length-prefixed, authenticated-handshake tunnel with explicit close and EOF semantics.

### Who is affected?

- **Go developers** who need a deterministic keystream or a small encrypted stream without external dependencies.
- **Operators and engineers** who use `burrow serve` / `burrow dial` to move stdin and stdout across TCP or Unix transports.
- **Security reviewers** who need to know what is authenticated and what is not.

### What is the current experience?

The project already exposes the library and CLI described above. A caller builds a `Conn`, runs `Handshake()`, then reads and writes frames. The CLI forwards stdin into the tunnel and tunnel output to stdout, using one connection per invocation. Port-pool hopping was added in Phase J: a validated TCP pool can be bound on the server and selected unpredictably by the client, so a single-port sniffer sees only the sessions that chose its port.

### Why now?

The hardening phases closed correctness and framing residuals, and Phase J adds a transport-level moving target without changing the wire protocol. The remaining work is documentation, release discipline, and the open design questions listed below.

---

## 2. Goals & Success Metrics

### Goals

1. Keep the library deterministic: the same seed, length, and info always produce the same bytes.
2. Keep the tunnel correct under concurrency: `Read`/`Write`, handshake, and close paths pass under the race detector.
3. Make framing safe: reject oversized frames before allocation, bound drains, and authenticate EOF under `aesgcm`.
4. Keep encryption pluggable: `plain`, `otp`, and `aesgcm` share one `Cipher` interface, and custom policies can be registered.
5. Make transport choice explicit: single address, Unix socket, or validated TCP port pool.
6. Document the limits honestly, especially where the feature is obscurity rather than cryptographic secrecy.

### Success Metrics

| Metric | Current Baseline | Target | Measurement Method |
|--------|------------------|--------|--------------------|
| Determinism | Same-seed vectors stable across seeds and lengths | No drift across Go versions or machines | Golden-vector and 256-seed sweep tests |
| Concurrency safety | `go test -race ./...` green | Remain green on every phase gate | `go test -race -count=1 ./...` |
| Framing safety | Oversized frames rejected before allocation; drains bounded on `net.Conn` | Same behaviour after any frame change | Oversize/drain tests and fuzz |
| Policy round trips | `plain`, `otp`, `aesgcm` round-trip under `-race` | All three remain round-trip clean | Parametrized handshake and round-trip tests |
| Port pool | Validated pool binds, accepts one session, closes unused listeners; client selects randomly with bounded fallback | Pool tests and CLI round trip stay green | `tunnel/portpool_test.go`, `cmd/burrow/main_test.go` |
| Documentation | `README.md`, `tunnel/README.md`, `PROJECT-OVERVIEW.md`, `SPEC*.md` present | Docs match code and current phase status | Gate plus doc grep checks |
| Gate | `gofmt` clean, `go vet` clean, `go test -race` green, `make fuzz` PASS | Gate remains green at each release | `make all` and `make fuzz` |

### Non-Goals

- Not a TLS/mTLS replacement, and not a general multi-hop routing library.
- No forward secrecy: `aesgcm` derives one AES key from the seed.
- No version negotiation: the Phase I handshake is incompatible with pre-I peers.
- No mid-session port hopping: a live `Conn` stays on one transport.
- No identity or authorization layer; the seed is the shared secret.
- No HTTP API surface in the current scope.

---

## 3. User Stories

### Primary user: Go developer

**Story 1:** As a Go developer, I want deterministic seed-to-bytes expansion so that I can reproduce the same keystream on any machine without a third-party library.

**Story 2:** As a Go developer, I want a pluggable `Cipher` interface so that I can swap `plain`, `otp`, or `aesgcm` without changing framing or close semantics.

**Story 3:** As a Go developer, I want a `Conn` that wraps any `io.ReadWriter` so that the same tunnel works over TCP, Unix sockets, and in-memory pipes.

### Primary user: operator

**Story 4:** As an operator, I want `burrow serve` and `burrow dial` to forward stdin and stdout over an encrypted transport so that I can move data between processes with one command on each side.

**Story 5:** As an operator, I want an optional TCP port pool so that a session is established on an unpredictable member and a sniffer watching one port does not see every session.

### Secondary user: security reviewer

**Story 6:** As a security reviewer, I want the header and EOF frame authenticated under `aesgcm` so that an on-path attacker cannot flip the opcode or forge a clean EOF.

**Story 7:** As a security reviewer, I want the docs to state that the port pool is obscurity against a single-port sniffer, not cryptographic secrecy, so that the feature is not oversold.

---

## 4. Proposed Solution

### 4.1 Solution Overview

The module stays stdlib-only and splits into four packages:

- `expand`: HMAC-SHA256 counter-mode expansion; pure in `(seed[, info], length)`.
- `otp`: XOR transform and continuous role-aware stream over `expand`.
- `tunnel`: framed `Conn`, `Cipher` policy registry, symmetric authenticated handshake, close/EOF semantics, and port-pool factories.
- `cmd/burrow`: stdio forwarder CLI with policy, seed, MTU, timeout, network, and pool flags.

### 4.2 Key Features

1. **Deterministic expansion** — `Expand`, `ExpandWithInfo`, `ExpandString`, `ExpandInto`, and `Keystream`. Same seed and info produce the same bytes; `ExpandInto` streams in 32-byte blocks so large outputs stay O(BlockSize) in memory.
2. **Three built-in policies** — `plain` (identity), `otp` (continuous XOR pad), `aesgcm` (AES-256-GCM with a random 12-byte per-frame nonce and 16-byte tag). `Overhead()` is mandatory and cached at construction.
3. **Frame protocol** — `[8-byte big-endian length][opcode][ciphertext]`. `length` counts ciphertext bytes after the opcode. `MaxFrame` is 16 MiB and is checked before allocation. `Write` also enforces the cap before emitting.
4. **Authenticated handshake** — fixed-width policy names, a 32-byte nonce, `mac1`, `mac2`, client status, server final status, and client ack. Both ends compare the advertised name and verify MACs; failure returns `ErrHandshake`.
5. **Explicit close semantics** — `CloseWrite` emits an authenticated EOF frame (empty plaintext) and leaves the transport open for reading; `Close` emits EOF then closes; `CloseTransport` force-closes without EOF; sticky EOF and write-after-EOF errors are defined.
6. **Port pool** — `ParsePortPool`, `ListenPoolContext`, `DialPoolContext`, `ListenPool`, `DialPool`. Server binds every member, accepts the first connection, closes unused listeners. Client selects a member with `crypto/rand` and tries each member at most once with a bounded per-attempt timeout and an overall dial budget.
7. **CLI** — `--addr`, `--ports`, `--host`, `--policy`, `--seed`, `--seed-file`, `SEED_ENV`, `--mtu`, `--net`, `--read-timeout`, `--write-timeout`, `--dial-timeout`. `--addr` and `--ports` are mutually exclusive; Unix rejects a pool.

### 4.3 User Flow

1. Operator starts the server: `burrow serve --ports 4000,4001,4002 --policy aesgcm --seed-file /path/seed`.
2. Operator starts the client: `burrow dial --ports 4000,4001,4002 --policy aesgcm --seed-file /path/seed`.
3. Server binds all pool members and waits for the first connection.
4. Client selects one member unpredictably, dials it, and runs the handshake.
5. Both ends verify policy names and MACs; the session starts only after mutual confirmation.
6. Stdin is forwarded into the tunnel; tunnel output is copied to stdout.
7. `CloseWrite` signals EOF; the peer reads the authenticated EOF frame and exits.

### 4.4 Edge Cases and Error Handling

| Scenario | Expected Behaviour |
|----------|--------------------|
| Oversized frame | Rejected as `ErrFrameTooLarge` before allocation; body drained with a bounded deadline on a `net.Conn`. |
| Truncated or forged EOF | Under `aesgcm`, the header is AAD and the EOF frame is an authenticated empty plaintext, so a forged EOF fails authentication. Under `plain`/`otp`, the opcode is cleartext. |
| Policy mismatch | Both ends compare the advertised name to the installed cipher and return `ErrHandshake`. |
| Write after `CloseWrite` | `ErrWriteAfterEOF`; no bytes are emitted. |
| Closed transport | `ErrTransportClosed` on `Read`/`Write`/`CloseWrite`, except a sticky `io.EOF` after a seen EOF. |
| Duplicate or out-of-range pool ports | `ParsePortPool` rejects duplicates, empty entries, ports outside `1..65535`, and pools over 64 members. |
| Pool bind failure | Already-bound listeners are closed and the bind error is returned. |
| Pool cancellation | All listeners are closed so `Accept` returns promptly. |
| Pool dial failure | Each member is tried at most once; the last error is returned if all fail. |
| Unix plus pool | Rejected because Unix transports use paths, not ports. |
| Seed omitted for `otp`/`aesgcm` | CLI returns a seed-required error; `plain` runs without a seed. |

---

## 5. Technical Considerations

### Architecture Impact

The module is standalone and has no external dependencies. The tunnel sits above any `io.ReadWriter`; framing and handshake are transport-independent. Port pooling changes only which `net.Conn` backs a session, not the frame or handshake protocol.

### Dependencies

- Go stdlib only: `crypto/hmac`, `crypto/sha256`, `crypto/aes`, `crypto/cipher`, `crypto/rand`, `net`, `bufio`, `flag`.
- No third-party modules. Go 1.27.

### Technical Risks

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| One AES key per seed, no forward secrecy | Medium | Medium | Document the limit; a per-connection rekey is a later phase. |
| Cleartext opcode under `plain`/`otp` | Medium | Medium | Document that only `aesgcm` authenticates the header; prefer `aesgcm` when opcode integrity matters. |
| Handshake incompatible with pre-I peers | Medium | Medium | State it in docs; version negotiation is an open question. |
| Corrupted client ack can make the server fail while the client returns nil | Low | Low | Recorded as a residual; a stricter ack exchange is possible. |
| Port pool oversold as secrecy | Medium | Medium | Say plainly that it defeats a one-port sniffer only. |
| Many listeners consume ports and file descriptors | Medium | Low | Cap pools at 64 for one session; a repeated-session loop should use a smaller cap. |
| Generic `io.ReadWriter` drains have no deadline | Low | Low | Document that only `net.Conn` has bounded drains. |

### Performance Requirements

- `MaxFrame` is 16 MiB of ciphertext; under `aesgcm` the plaintext budget is `16 MiB − 28`.
- Handshake default timeout is 10 s on a `net.Conn`.
- Drain timeout is 2 s; dial attempt timeout is 2 s; CLI pool dial budget defaults to 10 s.
- `ExpandInto` keeps memory at O(32 bytes) per block rather than allocating the whole output.

---

## 6. Design and UX

This project has a CLI and a library API, not a graphical interface.

### Key UX Principles

- **One command per side.** `serve` and `dial` use the same policy and seed; the operator does not configure a separate protocol.
- **Explicit flags.** `--ports` and `--addr` are mutually exclusive; `--net unix` rejects a pool; `--mtu` is validated against the cipher overhead.
- **Honest logs.** The CLI prints the pool and the selected member or accepted listener to stderr, never the seed.
- **Predictable errors.** Oversized frames, policy mismatch, write-after-EOF, and pool validation return named errors rather than silent truncation.

### Accessibility Requirements

- Help text explains `--mtu 0` as no explicit cap, not “one frame”.
- Pool limits and the obscurity caveat are stated in CLI help and `tunnel/README.md`.
- Error messages name the offending flag or port.

---

## 7. Release Strategy

### Rollout Plan

- **Phase A–C:** correctness, AEAD, EOF, streaming expansion, fuzz, determinism, and docs.
- **Phase D–I:** hardening residuals: frame DoS, concurrency, authenticated handshake, close semantics, CLI cancellation, and doc/test corrections.
- **Phase J:** optional TCP port-pool hopping, CLI pool flags, pool tests, and docs.

### Feature Flags

None. Port pooling is opt-in through `--ports`; single-port and Unix paths remain unchanged.

### Rollback Plan

Revert the Phase J commit `acda03a` and return to the single-address path. The wire protocol is unchanged, so rollback does not affect existing sessions.

---

## 8. Open Questions

- [ ] **Version negotiation.** The Phase I handshake is incompatible with pre-I peers. Should the tunnel advertise a protocol version? — Owner: Daniel
- [ ] **Per-connection rekey.** `aesgcm` has one key per seed. Is a per-connection rekey worth the complexity? — Owner: Daniel
- [ ] **Repeated-session pool.** `ListenPoolContext` serves one session per invocation. Should a `ServePoolContext` loop keep listeners open, and what pool cap is safe? — Owner: Daniel
- [ ] **Mid-session hopping.** A live `Conn` stays on one transport. Is per-frame hopping wanted, and what resume semantics would it need? — Owner: Daniel
- [ ] **Pool secrecy.** The pool is public configuration. Is a quiet or redacted logging mode needed when the pool is treated as sensitive? — Owner: Daniel
- [ ] **Ack residual.** A corrupted client ack can make the server fail while the client returns `nil`. Should the client require the server’s final status to be success before sending a success ack? — Owner: Daniel
- [ ] **HTTP surface.** The profile preference says public-facing APIs ship an OpenAPI spec. The current project has no HTTP API; if one is added, pair it with a conformance test. — Owner: Daniel

---

## 9. References

- `04-projects/burrow/SPEC.md` — phase index and hardening backlog.
- `04-projects/burrow/SPEC-J.md` — port-pool spec, AC-J1–J8, evidence.
- `04-projects/burrow/PROJECT-OVERVIEW.md` — package and CLI overview.
- `04-projects/burrow/tunnel/README.md` — tunnel API, wire format, handshake, close, pool.
- `04-projects/burrow/README.md`, `otp/README.md` — package docs.
- Commit `acda03a` — Phase J implementation.

---

## Changelog

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | 2026-11-16 | Daniel Eagy | Initial draft covering the project through Phase J. |
