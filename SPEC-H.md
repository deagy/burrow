---
created: 2026-11-15
updated: 2026-11-15
status: done — implemented and gate-verified
project: burrow
phase: H
parent: SPEC.md
location: 04-projects/burrow
verification: "gofmt -l . && go vet ./... && go test -race ./... && make fuzz"
---

# burrow — Phase H: full-review residual hardening

## North star

Close the residual defects found in the full-project review **without changing** the `expand` determinism contract, the stdlib-only constraint, or the `plain`/`otp`/`aesgcm` policy model. Phase H fixes the medium correctness gaps and the low/doc/test gaps that the green gate did not cover: short writes in `ExpandInto` and `chunkWriter`, one-sided handshake success, pending plaintext discarded after `CloseTransport`, nil-`ReadWriter` panics, timeout/seed setter races, a sticky `CloseWrite` flush failure, and stale documentation/test assertions. The only wire-level change is a handshake status-byte exchange that makes both ends agree on success or failure.

## Grounding: full-review findings (verified 2026-11-15)

The review at commit `2692523` found no blocker or high-severity defect. The confirmed medium items were:

1. **`ExpandInto` ignores short writes.** `expand.go:157` checks only the error from `w.Write(chunk)`, not `n`. A writer returning `n < len(chunk), nil` reports success while losing bytes.
2. **Handshake can succeed on one side and fail on the other.** The client verifies `mac2` and returns `nil` (`tunnel/conn.go:559-569`); the server verifies `mac1` after writing `mac2` (`tunnel/conn.go:586-597`). A corrupted client name/nonce makes the server fail while the client accepts. `tunnel/README.md:133` overclaims both ends return `ErrHandshake`.
3. **`chunkWriter`/`ForwardChunked` overcount delivered bytes on short writes.** `tunnel/chunk.go:39` and `:45` return consumed bytes (`start`), not the wrapped writer's actual `n`; `ForwardChunked` then returns `io.Copy`'s consumed count. Tests assert consumed counts at `tunnel/chunk_test.go:112`, `:136`, `:184`, `:202`.
4. **`Read` after `CloseTransport` discards pending decrypted `c.buf`.** `tunnel/conn.go:229-230` checks `isClosed()` before draining `c.buf`, so already-decrypted bytes are lost.
5. **`NewConn(nil, cipher, true)` accepts a nil `rw` and panics later.** `tunnel/conn.go:126-150` has no nil check; `Write` dereferences `c.rw` at `:363`/`:366`.
6. **Timeout/seed setters race with concurrent operations.** `SetReadTimeout` writes `readTimeout` at `conn.go:170`, read by `readFrame` at `:255`; `SetWriteTimeout` writes at `:179`, read by `Write` at `:359`; `SetSeed`, `SetHandshakeTimeout`, and `SetDrainTimeout` have the same pattern.

Low items:

7. **`CloseWrite` retry after a buffered flush failure is sticky.** `writeControlEOF` flushes at `conn.go:433-435`; a failure returns without setting `closeSent`, so retries hit the same sticky buffered error.
8. **`CloseTransport` only physically closes if `rw` implements `io.Closer`.** `conn.go:493-495` returns `nil` when `closer == nil` but sets `closed`; `tunnel/README.md:162-164` says it closes the underlying connection.
9. **Nil writers.** `ExpandInto(nil, ...)`, `ForwardChunked(nil, ...)`, and `chunkWriter{w:nil}` panic.
10. **Doc/test drift.** `README.md:52-53` claims `Keystream` avoids a length-sized allocation; `SPEC.md:3` says `draft` while Phase G is done; `SPEC-B.md:290` says `closed` is guarded by `writeMu` (actual `closeMu`); `PROJECT-OVERVIEW.md:70-73` omits `--read-timeout`/`--write-timeout`; `tunnel/cipher.go:64-65` omits `aesgcm`; `SPEC-G.md:48` and `SPEC-F.md:60` carry stale `TestFrameTooLarge` references; test gaps remain for short writes, corrupted handshake fields, pending buffers, nil constructors, concurrent setters, and flush failures; several tests rely on fixed sleeps.

## Decisions

### D-H1 — `ExpandInto` detects short writes and rejects nil writers

Check `n != len(chunk)` and return `io.ErrShortWrite`. Reject a nil `w` before deriving. `ExpandInto` remains streaming and deterministic.

### D-H2 — Symmetric handshake completion

Add a two-step status exchange after the current name/nonce/mac exchange:

- Client sends `[name][nonce][mac1]`, reads `[serverName][mac2]`, computes `clientOK`, writes a status byte (`0x00` success, `0x01` failure), flushes, and reads the server's final status byte.
- Server reads `[name][nonce][mac1]`, writes `[serverName][mac2]`, flushes, reads the client's status byte, computes `serverOK`, writes the final status byte (`serverOK && clientOK`), flushes, and returns.
- Both ends return `nil` only when the final status is success. A corrupted field on either side therefore makes both ends return `ErrHandshake`.

This adds two one-byte status fields to the handshake. It does not change the data-frame protocol, `expand`, or any cipher. Phase I (`SPEC-I.md`) supersedes this exchange with fixed-width names and MAC-authenticated status/final/ack messages.

### D-H3 — `chunkWriter` tracks delivered bytes

Add a `delivered int64` field to `chunkWriter`. It increments by the wrapped writer's actual `n` on every frame write and on `Flush`. `Write` still returns `len(p)` on success so `io.Copy` accounting is correct; on an error/short write it returns the bytes from `p` that were actually delivered, accounting for any bytes already buffered from a previous call. `ForwardChunked` returns `cw.delivered` for the framed path, so a short `Flush` is not overcounted.

### D-H4 — `Read` drains pending plaintext before closed-state errors

Move the `c.buf` check before the `isClosed()`/`eofSeen` checks. If buffered plaintext exists, return it even after `CloseTransport`; only when the buffer is empty does `Read` return sticky `io.EOF` or `ErrTransportClosed`.

### D-H5 — `NewConn` rejects nil `rw`; nil writers are validated

`NewConn(nil, ...)` returns an error instead of panicking. `ForwardChunked` rejects nil `dst`/`src`; `chunkWriter.Write` rejects a nil wrapped writer. These are API guards, not behavior changes for valid callers.

### D-H6 — Config setters are lock-protected

Add `configMu sync.RWMutex` guarding `seed`, `handshakeTimeout`, `drainTimeout`, `readTimeout`, and `writeTimeout`. Setters lock; readers (`handshakeKey`, `Handshake`, `readFrame`, `Write`, `boundedDrain`) take a local snapshot under `RLock`. `SetSeed` copies the seed so later caller mutation does not race.

### D-H7 — `CloseWrite` flush-failure state

If `c.rw.Flush()` fails before the EOF frame, set `closeSent = true` and `closeErr = transportState(err)`, then return the stored error. This makes retries idempotent instead of repeatedly hitting a sticky buffered error. The EOF frame was not emitted, so callers must `CloseTransport` and reconnect; document this.

### D-H8 — `CloseTransport` closer semantics

Keep the behavior (physically close only when `rw` implements `io.Closer`) but make the documentation explicit: a generic `io.ReadWriter` is marked closed and returns `ErrTransportClosed` on subsequent operations, not physically closed.

### D-H9 — Tests and docs

Add tests for `ExpandInto` short writes and nil writers, `chunkWriter` delivered counts and flush short writes, symmetric handshake under corrupted client/server fields, pending `c.buf` after `CloseTransport`, `NewConn(nil)`, concurrent timeout setters, `CloseWrite` after a flush failure, and nil `ForwardChunked` inputs. Correct the stale docs and assertions. Replace fixed sleeps where a wait-for-file/retry helper is practical; leave fixed deadline-based waits where they are the tested behavior.

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-H1 | `ExpandInto` returns `io.ErrShortWrite` when a writer returns `n < len(chunk), nil`; it rejects a nil writer without panicking. | Silent byte loss / panic. | `TestExpandIntoShortWrite`, `TestExpandIntoNilWriter`. |
| AC-H2 | The handshake is symmetric: a corrupted client name/nonce or server name makes both ends return `ErrHandshake`; a valid handshake returns `nil` on both ends. | Client can return `nil` while server fails. | `TestConnHandshakeCorruptedClientField`, `TestConnHandshakeCorruptedServerField`; existing `TestConnHandshake`, `TestConnHandshakeFail`. |
| AC-H3 | `chunkWriter` reports actual delivered bytes and `ForwardChunked` surfaces short writes without overcounting; a short `Flush` is visible. | Consumed counts reported as delivered. | `TestChunkWriterShortWrite`, `TestChunkWriterShortWriteWithPending`, `TestForwardChunkedShortWrite`, `TestForwardChunkedFlushShortWrite`. |
| AC-H4 | `Read` returns pending decrypted bytes after `CloseTransport`; only an empty buffer yields `ErrTransportClosed`/sticky EOF. | Pending plaintext dropped. | `TestClosedTransportPendingBuffer`. |
| AC-H5 | `NewConn(nil)` and nil writer inputs return errors, not panics. | Later nil dereference. | `TestNewConnNilRW`, `TestForwardChunkedNilInputs`. |
| AC-H6 | Concurrent `SetReadTimeout`/`SetWriteTimeout` and `SetSeed` do not race with reads/writes/handshake under `-race`. | Data races. | `TestSetReadTimeoutRace`, `TestSetWriteTimeoutRace`, `TestSetSeedRace`. |
| AC-H7 | A `CloseWrite` flush failure marks `closeSent`/`closeErr` and retries return the stored error without re-emitting bytes. | Sticky retry. | `TestCloseWriteFlushFailure`. |
| AC-H8 | `CloseTransport` with a generic `io.ReadWriter` marks the Conn closed, and docs say it may not physically close. | Doc overclaim. | `TestCloseTransportGenericRW` plus verified text. |
| AC-H9 | Stale doc/test claims are corrected; missing coverage is added. | Drift. | `README.md`, `SPEC.md`, `SPEC-B.md`, `SPEC-G.md`, `SPEC-F.md`, `PROJECT-OVERVIEW.md`, `tunnel/README.md`, `tunnel/cipher.go`, and the named tests. |
| AC-H10 | Final gate is green. | N/A | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` green; `make fuzz` exits 0. |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-H01 | `ExpandInto`: nil-writer check and short-write check. | AC-H1 |
| T-H02 | `Handshake`: status-byte exchange; final status decides success on both ends. | AC-H2 |
| T-H03 | `chunkWriter`: delivered counter; error/short-write return accounting; `ForwardChunked` returns delivered count. | AC-H3 |
| T-H04 | `Read`: drain `c.buf` before closed/EOF checks. | AC-H4 |
| T-H05 | `NewConn` nil-`rw` guard; `ForwardChunked`/`chunkWriter` nil guards. | AC-H5 |
| T-H06 | `configMu` locking for seed/timeout setters and snapshot reads. | AC-H6 |
| T-H07 | `writeControlEOF`/`CloseWrite` flush-failure state. | AC-H7 |
| T-H08 | `CloseTransport` docs; generic-RW test. | AC-H8 |
| T-H09 | Add tests and correct stale docs/assertions. | AC-H9 |
| T-H10 | Run the final gate and record evidence. | AC-H10 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-H1 | T-H01 | `TestExpandIntoShortWrite`, `TestExpandIntoNilWriter` | verified |
| AC-H2 | T-H02 | `TestConnHandshakeCorruptedClientField`, `TestConnHandshakeCorruptedServerField`, `TestConnHandshake`, `TestConnHandshakeFail` | verified |
| AC-H3 | T-H03 | `TestChunkWriterShortWrite`, `TestChunkWriterShortWriteWithPending`, `TestForwardChunkedShortWrite`, `TestForwardChunkedFlushShortWrite` | verified |
| AC-H4 | T-H04 | `TestClosedTransportPendingBuffer` | verified |
| AC-H5 | T-H05 | `TestNewConnNilRW`, `TestForwardChunkedNilInputs` | verified |
| AC-H6 | T-H06 | `TestSetReadTimeoutRace`, `TestSetWriteTimeoutRace`, `TestSetSeedRace` | verified |
| AC-H7 | T-H07 | `TestCloseWriteFlushFailure` | verified |
| AC-H8 | T-H08 | `TestCloseTransportGenericRW`; verified `tunnel/README.md` wording | verified |
| AC-H9 | T-H09 | doc comparisons and named tests | verified |
| AC-H10 | T-H10 | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` PASS; `make fuzz` PASS | verified |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| H0 | `expand`/`chunk`: short writes, nil writers, delivered counts | AC-H1, AC-H3, AC-H5 | targeted `go test -race` |
| H1 | Handshake symmetry and status exchange | AC-H2 | targeted `go test -race` |
| H2 | Conn state: pending buffer, config locks, flush failure, closer docs | AC-H4, AC-H6, AC-H7, AC-H8 | targeted `go test -race` |
| H3 | Tests and doc corrections | AC-H9 | targeted tests + grep checks |
| H4 | Final gate | AC-H10 | `gofmt`, `vet`, `test -race`, `make fuzz` |

All phases H0–H4 are done; the gate commands passed on 2026-11-15.

## Risks and open questions

1. **Handshake protocol change.** Adding status bytes is a wire change; peers built from the pre-H protocol are incompatible. The project has no version negotiation, so this is a local protocol revision. Document it.
2. **Handshake failure reason.** The final status byte carries only success/failure. The code can still wrap local mismatch reasons, but the authoritative decision is the final byte.
3. **`chunkWriter` delivered accounting.** `io.Copy` expects `Write` to return the consumed count on success; the delivered counter is separate. `ForwardChunked` must return `cw.delivered`, not `io.Copy`'s count.
4. **Short `Flush`.** A writer returning `n < len(frame), nil` clears the buffer and reports `io.ErrShortWrite`; the remaining bytes are lost and the caller must treat the stream as broken.
5. **Config locking.** `SetSeed` copies the seed; callers that want to mutate a seed after setting it must call `SetSeed` again.
6. **`CloseWrite` flush failure.** Marking `closeSent` on a flush failure makes retries idempotent but means the EOF frame was never emitted. Callers must reconnect.
7. **Fixed sleeps.** Replacing sleeps with readiness polling reduces flakiness but can add complexity; keep deadline-based waits where the test is about deadlines.

## Per-file notes

| File | Change |
|---|---|
| `expand.go` | `ExpandInto` nil-writer and short-write checks. |
| `tunnel/conn.go` | `configMu`; snapshot helpers; nil-`rw` guard; `Read` buffer ordering; handshake status exchange; `CloseWrite` flush state; `transportState` unchanged. |
| `tunnel/chunk.go` | `delivered` counter; short-write accounting; `ForwardChunked` returns delivered count; nil guards. |
| `tunnel/cipher.go` | `NewPolicy` comment includes `aesgcm`. |
| `tunnel/conn_test.go` | New handshake-corruption, pending-buffer, nil-`rw`, setter-race, flush-failure, generic-RW tests. |
| `tunnel/chunk_test.go` | Assert delivered counts, not consumed counts; add pending-buffer and flush-short-write tests. |
| `expand_test.go` | Short-write and nil-writer tests. |
| `cmd/burrow/main_test.go` | Optional: replace fixed sleeps with readiness helpers where practical. |
| `tunnel/transport_test.go` | Optional: readiness helpers for socket/file waits. |
| `README.md` | Correct `Keystream` allocation claim. |
| `SPEC.md` | Status and Phase H row. |
| `SPEC-B.md` | `closed` guarded by `closeMu`, not `writeMu`. |
| `SPEC-F.md` | Remove stale `TestFrameTooLarge` wording. |
| `SPEC-G.md` | Update stale `TestFrameTooLarge` reference. |
| `PROJECT-OVERVIEW.md` | Add `--read-timeout`/`--write-timeout`; record Phase H. |
| `tunnel/README.md` | Handshake status exchange; `CloseTransport` closer caveat; flush-failure wording. |
