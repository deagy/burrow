---
created: 2026-11-11
status: done — Phase A–O implemented and gate-verified (SPEC-D.md through SPEC-O.md)
project: burrow
module: burrow
location: 04-projects/burrow
verification: "gofmt -l . && go vet ./... && go test -race ./... && make fuzz"
---

# burrow — Improvements Spec

## North star

A small, dependency-free, deterministic seed→bytes library plus a framed,
pluggably-encrypted point-to-point tunnel that is **correct under `-race`**,
**safe against framing DoS**, **optionally authenticated (AEAD)**, and
**documented end to end** — with a test + fuzz suite that proves determinism and
round-trips every policy.

## Current state (grounded in code, 2026-11-14)

- **Packages:** `expand` (HKDF-style HMAC-SHA256 keystream, RFC 5869 "expand"
  generalized to counter mode), `otp` (XOR via `expand`, plus `Stream`),
  `tunnel` (length-prefixed `Conn`, pluggable `Cipher`, mutual-key-handshake),
  `cmd/burrow` (TCP/unix stdio forwarder).
- **Module** `github.com/deagy/burrow`, `go 1.27`, stdlib only.
- **Tests:** `gofmt -l .` empty; `go vet ./...` clean; `go test -race ./...`
  green; `make fuzz` passes both targets. `TestConnHandshake` is a positive
  parametrized assertion over `plain`/`otp`/`aesgcm`; `TestConnHandshakeFail`
  asserts `ErrHandshake` on both ends.
- **Hardened (Phases A–F):**
  1. `readFrame` validates `length <= MaxFrame` before allocating, and drains
     oversized bodies with a bounded read deadline on a `net.Conn`.
  2. `Conn` concurrency is split into `readMu`/`writeMu`, with `Handshake`
     serializing against both; `CloseTransport` can force-close without
     `handshakeMu`.
  3. `Cipher.Overhead()` is mandatory; `Write` verifies `len(ct) == len(p) +
     Overhead()` and enforces `MaxFrame` sender-side.
  4. `otp` is continuous and role-aware (`tunnel:otp:c2s` / `tunnel:otp:s2c`),
     and `SafeTransform` is the error-returning one-shot path.
  5. `aesgcm` is registered with per-frame random nonces; the 9-byte header and
     the EOF frame are authenticated as AAD/empty plaintext.
  6. The handshake key is `expand.ExpandWithInfo(seed, "tunnel:handshake:v1",
     32)`; `plain` uses a fixed zero MAC key regardless of seed.
  7. `CloseWrite` writes the EOF frame directly to the raw connection, flushes
     pending data first, sets `closeSent` after a full or partial EOF write,
     stores a fatal partial-write error, and leaves a zero-byte error-free write
     retryable.
  8. Docs (`README.md`, `tunnel/README.md`, `otp/README.md`,
     `PROJECT-OVERVIEW.md`), fuzz targets, and a cross-version determinism test
     are present.
  9. Phase F adds `ErrWriteAfterEOF`/`ErrTransportClosed`, an atomic EOF frame
     with partial-write fatal handling, `ListenContext`/`DialContext`, optional
     per-frame read/write deadlines, `ErrProtocol` joins on drain failures,
     constructor cleanup, role-aware `RegisterRole`, cached-overhead consistency,
     and `ForwardChunked` `mtu` validation.
- **Remaining design limits (by design):** one key per seed for `aesgcm` (no
  forward secrecy); the opcode is cleartext for `plain`/`otp`; no version
  negotiation; generic `io.ReadWriter` drains have no deadline.
- **Phase G (done):** closes the post-F review residuals:
  cancellation precedence over a completed forwarder, `CloseTransport`
  check-then-act races, `chunkWriter` short writes, negative timeout setters,
  `Names()` role-only registrations, zero-byte EOF retry, the AC-F3/F7 and CLI
  test gaps, and stale doc claims. See `SPEC-G.md`.
- **Phase H (done):** closes the full-review residuals: `ExpandInto` short
  writes and nil writers, symmetric handshake status exchange, `chunkWriter`
  delivered-count accounting and flush short writes, pending plaintext after
  `CloseTransport`, nil-`ReadWriter` rejection, config setter locks, `CloseWrite`
  flush-failure state, and stale doc/test claims. See `SPEC-H.md`.
- **Phase I (done):** closes the post-H residuals: fixed-width handshake names,
  HMAC-authenticated client status/final status/client ack bytes, a server failure
  frame for malformed/truncated handshake reads, nil `Forward` guards, copied
  seed/info slices in `expand`/`otp` constructors, cancellation during `Handshake`
  returning `nil` from the CLI, and corrected docs/tests. See `SPEC-I.md`.

## Improvement backlog (prioritized)

### P0 — correctness / safety
- **1. Frame DoS fix** in `readFrame`: validate `length <= maxFrame` (and cap the
  allocation, e.g. reject lengths that would allocate > some bound) *before*
  `make`/`Read`.
- **2. gofmt** every package (`main.go`, `conn_test.go`).
- **3. Conn concurrency**: add a `sync.Mutex` around `Read`/`Write`, or give the
  Conn separate read/write buffers, and document the rule.
- **4. otp error path**: add `SafeTransform(seed, data) ([]byte, error)` (or make
  `Transform` return an error); keep `Transform` for the panic-fast path.

### P1 — hardening + features
- **5. AEAD policy** (`aesgcm`): per-frame random nonce prepended by the cipher
  (`ct = nonce || ctext || tag`); the `Cipher` contract becomes "return the full
  ciphertext incl. any nonce/tag so `len(ct)` is what gets framed." This also adds
  per-frame replay/randomness strength.
- **6. EOF/close frame**: send a short close frame on `Close`/stream end so the
  peer's `Read` returns `io.EOF` promptly instead of blocking on a half-closed
  pipe.
- **7. Streaming expand**: add a chunked/large-output API so deriving, say, 1 GiB
  does not require one `make([]byte, 1GiB)` — e.g. `ExpandInto` over a writer or a
  block iterator.
- **8. cmd/burrow**: `--seed-file`/`SEED_ENV` (secret hygiene vs hex argv),
  `--mtu` (per-frame cap), clean SIGINT/SIGTERM shutdown, and a `unix` transport
  option alongside `tcp`.

### P2 — assurance + docs
- **9. Fuzz tests**: `FuzzExpand` (seed + length) and `FuzzTunnelRoundTrip`
  (random payloads across policies).
- **10. Determinism**: cross-version golden-vector test; assert `Expand` is a pure
  function of `(seed[, info], length)`.
- **11. Docs/packaging**: `tunnel/README.md`, top-level `PROJECT-OVERVIEW.md`, and
  a `Makefile` (`test`, `vet`, `fmt`, `fuzz`).

## Acceptance criteria

| ID | Criterion | PARTIAL means | Verify method |
|---|---|---|---|
| AC-1 | `readFrame` rejects oversized frames *before* allocating | Checks after `make`/`Read` | unit test with `length = 1<<40` returns fast, no big alloc |
| AC-2 | `gofmt -l .` is empty | Only some files formatted | `gofmt -l .` |
| AC-3 | `Conn` is safe for concurrent Read+Write (or clearly documented single-buffered) | Builds, no mutex | `go test -race` with a concurrent R/W test |
| AC-4 | `otp` has a non-panicking path | `Transform` still panics | `SafeTransform(nil, p)` returns `(nil, err)` |
| AC-5 | A `aesgcm` policy round-trips and is registered under its name | Exists but no test | `Make("aesgcm", seed)` + tunnel round-trip under `-race` |
| AC-6 | Close on one side delivers EOF to the other | Pipe stays half-open | test: `c1.Close()` → `io.ReadFull(c2, …)` returns `io.EOF` |
| AC-7 | Fuzz targets build and run clean | Present but never run | `go test -fuzz Fuzz` completes |
| AC-8 | Determinism holds across seeds/lengths/info | Same-seed stable only | golden-vector + 256-seed sweep test |

## Phases

| Phase | Scope | Covers | Exit | Status |
|---|---|---|---|---|
| A | P0: frame DoS fix, gofmt, Conn concurrency guard, otp error path | AC-1, AC-2, AC-3, AC-4 | `gofmt -l .` empty; `go test -race ./...` green; `go vet ./...` clean | done (`b9f8cd9`) |
| B | P1 AEAD + EOF frame + per-frame nonce | AC-5, AC-6 | `aesgcm` round-trip test; close/EOF test under `-race` | done (`979ba26`) |
| C | P1 streaming expand + cmd flags; P2 fuzz + determinism + docs | AC-7, AC-8, 9–11 | fuzz targets run; determinism test; README/PROJECT-OVERVIEW/Makefile present | done (`e91220d`) |
| D | Hardening fixes: hostile `readName`, oversized drain, plain seed, symmetric handshake, authenticated EOF, continuous OTP, exact `len(ct)` framing, CLI `--mtu`/errors, docs/status | AC-D1–D12 | `SPEC-D.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-D.md`) |
| E | Residual hardening: OTP direction/MAC separation, `plain` zero key, handshake timeout/force close, EOF writer resilience, `Write` MaxFrame cap, bounded drain, `chunkWriter` errors, CLI/docs/test gaps | AC-E1–E11 | `SPEC-E.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-E.md`) |
| F | Post-E residual hardening: `Write` after EOF, atomic EOF frame, closed-state checks, context-aware `Listen`/`Dial`, CLI cancellation/help exit, frame deadlines, `ErrProtocol` joins, constructor cleanup, role-aware policy registration, overhead cache, `mtu` validation, docs/test cleanup | AC-F1–F14 | `SPEC-F.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-F.md`) |
| G | Post-F residual hardening: cancellation precedence, `CloseTransport` races, `chunkWriter` short writes, negative timeout setters, `Names()` role-only, zero-byte EOF retry, AC-F3/F7 and CLI test gaps, doc cleanup | AC-G1–G9 | `SPEC-G.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-G.md`) |
| H | Full-review residual hardening: `ExpandInto` short writes, symmetric handshake status exchange, `chunkWriter` delivered counts, pending-buffer `Read`, nil-`ReadWriter` guards, config setter locks, `CloseWrite` flush failure, docs/tests | AC-H1–H10 | `SPEC-H.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-H.md`) |
| I | Post-H residual hardening: fixed-width handshake names, HMAC-authenticated status/final/ack bytes, server failure frame, nil `Forward` guards, copied seed/info slices, cancellation during `Handshake` | AC-I1–I11 | `SPEC-I.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-I.md`) |
| J | Port-pool hopping: validated TCP pool, pool listen/accept with unused-listener cleanup, random client member selection with bounded fallback, CLI `--ports`/`--host`/`--dial-timeout`, docs/tests | AC-J1–J8 | `SPEC-J.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-J.md`) |
| K | QKD/PQC seed layering: `seedlayer` QKD/PQC/hybrid seed sources, normalization, provenance, Cobra CLI (`serve`/`dial`/`seed-source`), docs/tests | AC-K1–K10 | `SPEC-K.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-K.md`) |
| L | keygen subcommand and ETSI GS QKD 014 adapter: `etsi` package, `seedlayer.Requester`/`QKDRequest`, CLI `keygen` and request/fetch wiring | AC-L1–L8 | `SPEC-L.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-L.md`) |
| M | Multi-session daemon: `tunnel.ServeContext`/`ServePoolContext`, `daemon` package with session registry, CLI `serve --daemon` with `--max-clients` and `--shutdown-timeout`, graceful shutdown | AC-M1–M10 | `SPEC-M.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-M.md`) |
| N | Authenticated session establishment: `auth` package (Ed25519 challenge-response + ephemeral ML-KEM-1024 per-session seed), raw `tunnel` serve/dial helpers, `daemon.Session` client fields, CLI `--handshake v2` with `aesgcm` and `--experimental` downgrade gate | AC-N1–N14 | `SPEC-N.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-N.md`) |
| O | Packet data plane: `tun` package (Linux `/dev/net/tun`, stdlib syscall), `packet` framing/forwarding engine (IPv4 demux, uplink, bounded queues, counted drops), v2 hello mode byte bound into the auth transcript, key-ring `tun_ip` assignment, CLI `--tun`/`--tun-queue` with packet-mode MTU discipline and `--up-cmd`/`--down-cmd` operator hooks; operator-managed addressing and NAT | AC-O1–O13 | `SPEC-O.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done (`SPEC-O.md`) |
| P | Session lifecycle (M4): in-tunnel rekey (ephemeral ML-KEM-1024 round as authenticated control opcodes 0x02–0x05, HMAC-confirmed key switch at frame boundaries, per-Conn epoch), keepalive ping/pong with client dead-tunnel detection and server idle timeout, server key-age ask/evict policy, split `sendCipher`/`recvCipher` on `tunnel.Conn`, CLI `--rekey`/`--rekey-max`/`--keepalive`/`--dead-timeout`/`--idle-timeout` (v2, on by default) | AC-P1–P13 | `SPEC-P.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | done 2026-11-17 (`SPEC-P.md` traceability) |
| Q | Automated interface configuration (M3.5, wg-quick style): network-info record (server→client assigned `tun_ip`/prefix/MTU as the first sealed packet-mode downlink frame), wg-quick-flavored INI conf files for both roles, `burrow up`/`burrow down` with self-applied address/MTU/routes through a logged `ip` command runner with LIFO rollback, `up --dry-run` preflight; flag path unchanged apart from record emit/log; NAT/forwarding/DNS stay in hooks | AC-Q1–Q12 | `SPEC-Q.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0; root-gated real-`ip` test | done 2026-11-18 (`SPEC-Q.md` traceability) |
| R | Server identity (M5): long-lived Ed25519 server signing key; 96-byte server proof (`serverPK||serverSig` over a domain-tagged server transcript) inside the v2 auth exchange after client verification; client-side pin verification before the tunnel handshake (`auth: server identity mismatch` fail-closed); mandatory pin on the conf path, optional on the flag path with `server identity=unpinned fingerprint=...` logging; `burrow server-keygen`; v2 amended in place, v1 untouched | AC-R1–R10 | `SPEC-R.md` gate: gofmt/vet clean; `go test -race ./...` green; `make fuzz` exits 0 | drafted (`SPEC-R.md`) |

## Non-goals

- Not a general TLS/mTLS or multi-hop routing library.
- `expand`/`otp`/`tunnel`/`seedlayer` stay stdlib-only (AEAD uses `crypto/aes` +
  `crypto/cipher`, already in the stdlib).
- Phase K's `cmd/burrow` CLI uses Cobra; this is a deliberate CLI-only dependency
  exception, not a change to the library packages.
