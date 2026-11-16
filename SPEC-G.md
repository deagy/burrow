---
created: 2026-11-14
updated: 2026-11-14
status: done — implemented and gate-verified
project: burrow
phase: G
parent: SPEC.md
location: 04-projects/burrow
verification: "gofmt -l . && go vet ./... && go test -race ./... && make fuzz"
---

# burrow — Phase G: post-F residual hardening

## North star

Close the residual defects found in the post-Phase-F review **without changing** the wire protocol, the `expand` determinism contract, the stdlib-only constraint, or the `plain`/`otp`/`aesgcm` policy model. Phase G is a small correctness-and-API-hardening pass: make CLI cancellation take precedence over a completed forwarder, make `CloseTransport` races deterministic, detect short writes in `chunkWriter`, make negative timeout setters safe, include role-only policy names, make zero-byte EOF writes retryable, and close the remaining test/doc gaps.

## Grounding: post-F review findings (verified 2026-11-14)

The commit `4c287df` was reviewed read-only against the actual code and tests. The gate is green: `gofmt -l .` empty, `go vet ./...` clean, and `go test -race -count=1 ./...` passed. **No blocker was found.** The confirmed residual items are:

1. **CLI cancellation can return an error instead of `nil`.**
   `cmd/burrow/main.go:185-193` and `:252-260` use an unordered `select` over `forwardDone` and `ctx.Done()`. If cancellation closes the transport and the forwarder also finishes, the `forwardDone` case can be selected and return `forwardErr` or `copyErr` (often `ErrTransportClosed`), contradicting the D-F11 rule that cancellation returns `nil`.

2. **`CloseTransport` races the `isClosed` check-then-act in `Write`/`Read`.**
   `tunnel/conn.go:454-469` sets `closed` under `closeMu`, then closes the underlying connection after unlocking. `Write` checks `isClosed()` at `:310-312`, `Read` at `:208-210`, and `isClosed()` locks `closeMu` only briefly (`:174-178`). If `CloseTransport` runs between the check and the raw operation, the operation returns the underlying error (`io.ErrClosedPipe`, connection reset), not `ErrTransportClosed`.

3. **`chunkWriter` ignores short writes from the wrapped writer.**
   `tunnel/chunk.go:34-40` and `:51-53` check only the error, not the returned byte count. A `dst.Write` returning `n < len(frame), nil` clears the buffer and reports success; `ForwardChunked` then returns the full consumed count while bytes are silently lost. This predates Phase F; Phase F only added the `n <= 0` guard.

4. **Negative timeout setters set deadlines in the past.**
   `tunnel/conn.go:166` (`SetReadTimeout`) and `:170` (`SetWriteTimeout`) accept negative durations. The next read/write fails immediately. The CLI rejects negatives (`cmd/burrow/main.go:99-101`), but the API does not.

5. **`Policy.Names()` omits role-only registrations.**
   `tunnel/cipher.go:145-154` iterates only `ctors`. A policy registered only via `RegisterRole` (`:98-112`) is usable by `MakeFor` (`:130-142`) but invisible to `Names()`.

6. **Zero-byte EOF write is treated as fatal/retry-blocked.**
   `tunnel/conn.go:432-438` sets `closeSent = true` and returns `io.ErrShortWrite` for `n == 0, werr == nil`. No bytes were emitted, so a retry is safe, but `CloseWrite` retry returns the stored error instead of re-emitting the frame.

7. **Full-frame-with-error EOF write contradicts the Phase F spec.**
   `tunnel/conn.go:419-425` sets `closeErr = werr` and returns `werr` when `n == len(frame)`. `SPEC-F.md:75-80` says a full frame stores `closeErr = nil`. The code behavior is defensible (the frame was emitted, so retrying would duplicate it), but the spec wording and the test expectation should agree.

8. **Test and documentation gaps remain.**
   - `SPEC-F.md:153` (AC-F3) promises sticky `io.EOF` after `eofSeen`, but `TestClosedTransportRead` (`tunnel/conn_test.go:2054-2063`) only tests the no-EOF case.
   - `SPEC-F.md:157` (AC-F7) promises deadlines are cleared and a subsequent frame succeeds, but `TestFrameReadTimeout` and `TestFrameWriteTimeout` only test the timeout.
   - `SPEC-F.md:145` (AC-F13) promises TCP and end-to-end `--seed-file`/`SEED_ENV` coverage; the CLI tests have OTP/AESGCM and unix round trips but no TCP round trip, no end-to-end seed-source test, and no `CloseWrite` error-propagation test.
   - `SPEC.md:45-46` still says `CloseWrite` “sets `closeSent` only on success”; Phase F sets it on a partial EOF write.
   - `SPEC-B.md:283` was corrected to `TestWriteTooLarge`; the actual test is `TestWriteTooLarge`.

## Decisions

### D-G1 — Cancellation wins over a completed forwarder

Add a completion helper used by `serve` and `dial`:

```go
func completion(ctx context.Context, forwardDone <-chan struct{}, forwardErr *error, copyErr error) error {
    if ctx.Err() != nil {
        return nil
    }
    select {
    case <-ctx.Done():
        return nil
    case <-forwardDone:
        if ctx.Err() != nil {
            return nil
        }
        if *forwardErr != nil {
            return *forwardErr
        }
        return copyErr
    }
}
```

The `forwardErr` pointer is read only after `forwardDone` is received, so it does not race the forwarder goroutine's assignment. The pre-check and the re-check inside `forwardDone` make cancellation deterministic when both channels are ready. `serve`/`dial` call this helper and still defer `c.Close()`.

### D-G2 — CloseTransport races return `ErrTransportClosed`

Add a small helper:

```go
func (c *Conn) transportState(err error) error {
    if c.isClosed() {
        return ErrTransportClosed
    }
    return err
}
```

Apply it to the raw header/body/flush errors in `Write`, to `readFrame` errors in `Read`, and to `writeControlEOF` errors in `CloseWrite`. The sequential closed-state checks remain first. This keeps the “forced close” contract deterministic under concurrent cancellation, while preserving `io.EOF` when `eofSeen` is already set.

### D-G3 — `chunkWriter` detects short writes

In `chunkWriter.Write` and `chunkWriter.Flush`, check the returned count:

- If `err != nil`, clear the buffer and return the consumed count and error (as now).
- If `n != len(frame)` with `err == nil`, clear the buffer and return `io.ErrShortWrite`. Do not report the frame as fully emitted.

`ForwardChunked` continues to return the `io.Copy` count and the error; a short-write error makes the loss visible to the caller.

### D-G4 — Negative timeouts are disabled, not past deadlines

`SetReadTimeout` and `SetWriteTimeout` clamp negative durations to `0`:

```go
if d < 0 {
    d = 0
}
```

Document that a non-positive value disables the deadline. The CLI rejection of negative values remains, so the API and CLI agree.

### D-G5 — `Names()` includes role-only registrations

Build a set from both `ctors` and `roleCtors`, dedupe, and sort. Built-in `otp` appears once. A policy registered only via `RegisterRole` becomes visible to `Names()` and to `MakeFor`.

### D-G6 — Zero-byte EOF retry and full-frame-with-error semantics

In `writeControlEOF`:

- `n == len(frame), werr == nil`: success; `closeSent = true`, `closeErr = nil`.
- `n == len(frame), werr != nil`: the frame was emitted; `closeSent = true`, `closeErr = werr`, return `werr`. Retrying returns `werr` instead of duplicating the frame. Update `SPEC-F.md` to say `closeErr = werr`, not `nil`.
- `0 < n < len(frame)`: partial; `closeSent = true`, `closeErr` is the short-write error, return it; retry returns it.
- `n == 0, werr != nil`: no bytes emitted; `closeSent` stays false; return `werr`; retry is safe.
- `n == 0, werr == nil`: no bytes emitted but no error; return `io.ErrShortWrite` and leave `closeSent` false so a retry can re-emit the frame. If `len(frame) == 0`, treat as success.

### D-G7 — Close the test and documentation gaps

- Add `TestClosedTransportStickyEOF` for AC-F3.
- Add `TestDeadlineClearedAfterFrame` (or equivalent read/write tests) for AC-F7.
- Add CLI tests for TCP round trips, end-to-end `--seed-file`/`SEED_ENV`, and `CloseWrite` error propagation.
- Correct `SPEC.md:45-46`, `SPEC-B.md:283`, and `SPEC-F.md:75-80`.
- Correct `SPEC-F.md` AC-F13 claims to match the tests actually added, or add the promised tests.

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-G1 | When the context is cancelled, `serve`/`dial` return `nil` even if the forwarder has also completed with an error. | Unordered select can return `forwardErr`/`copyErr`. | `TestCompletionCancellationPriority`; `TestRunContextCancelForwarder` still passes. |
| AC-G2 | Concurrent `Write`/`Read`/`CloseWrite` around `CloseTransport` deterministically returns `ErrTransportClosed`. | Raw `io.ErrClosedPipe` / reset error can leak. | `TestCloseTransportRaceWrite`, `TestCloseTransportRaceRead`, `TestCloseTransportRaceCloseWrite` under `-race`. |
| AC-G3 | `chunkWriter` treats `n < len(frame), err == nil` as `io.ErrShortWrite`; `ForwardChunked` reports the error. | Buffer cleared and success reported. | `TestChunkWriterShortWrite`, `TestForwardChunkedShortWrite`. |
| AC-G4 | Negative read/write timeout setters disable the deadline instead of setting a past deadline. | Next read/write fails immediately. | `TestNegativeTimeoutDisables`. |
| AC-G5 | `Policy.Names()` includes role-only registrations and dedupes names. | Role-only policy invisible. | `TestPolicyNamesIncludesRoleOnly`. |
| AC-G6 | Zero-byte EOF writes are retryable; full-frame-with-error writes store and return the writer error. | Retry blocked / spec inconsistency. | `TestEOFZeroNilWriteRetry`, `TestEOFFullWriteWithError`. |
| AC-G7 | AC-F3 sticky EOF, AC-F7 deadline clearing, and CLI TCP/seed-source/CloseWrite coverage are tested. | Tests only cover the negative case. | `TestClosedTransportStickyEOF`, `TestDeadlineClearedAfterFrame`, `TestWriteDeadlineClearedAfterFrame`, `TestRunTCPRoundTrip`, `TestRunSeedFileEndToEnd`, `TestRunSEEDENVEndToEnd`, `TestRunCloseWriteError`. |
| AC-G8 | Stale doc claims are corrected. | `SPEC.md:45-46`, `SPEC-B.md:283`, `SPEC-F.md:75-80` mismatch code. | grep checks plus verified text. |
| AC-G9 | Final gate is green. | N/A | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` green; `make fuzz` exits 0. |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-G01 | Add `completion` helper; use it in `serve`/`dial`; prioritize `ctx.Err()`. | AC-G1 |
| T-G02 | Add `transportState` helper; use it on `Write`/`Read`/`CloseWrite` error paths. | AC-G2 |
| T-G03 | Check returned counts in `chunkWriter.Write`/`Flush`; return `io.ErrShortWrite`. | AC-G3 |
| T-G04 | Clamp negative durations in timeout setters; document. | AC-G4 |
| T-G05 | Merge `ctors` and `roleCtors` in `Names()`. | AC-G5 |
| T-G06 | Fix zero-byte EOF retry and full-frame-with-error semantics; update spec. | AC-G6 |
| T-G07 | Add AC-F3/F7 and CLI tests; add seed-source/TCP/CloseWrite coverage. | AC-G7 |
| T-G08 | Correct `SPEC.md`, `SPEC-B.md`, `SPEC-F.md` stale claims. | AC-G8 |
| T-G09 | Run the final gate and record evidence. | AC-G9 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-G1 | T-G01 | `TestCompletionCancellationPriority`; `TestRunContextCancelForwarder` | verified |
| AC-G2 | T-G02 | `TestCloseTransportRaceWrite`, `TestCloseTransportRaceRead`, `TestCloseTransportRaceCloseWrite` | verified |
| AC-G3 | T-G03 | `TestChunkWriterShortWrite`, `TestForwardChunkedShortWrite` | verified |
| AC-G4 | T-G04 | `TestNegativeTimeoutDisables` | verified |
| AC-G5 | T-G05 | `TestPolicyNamesIncludesRoleOnly` | verified |
| AC-G6 | T-G06 | `TestEOFZeroNilWriteRetry`, `TestEOFFullWriteWithError` | verified |
| AC-G7 | T-G07 | `TestClosedTransportStickyEOF`, `TestDeadlineClearedAfterFrame`, `TestWriteDeadlineClearedAfterFrame`, `TestRunTCPRoundTrip`, `TestRunSeedFileEndToEnd`, `TestRunSEEDENVEndToEnd`, `TestRunCloseWriteError` | verified |
| AC-G8 | T-G08 | `SPEC.md`, `SPEC-B.md`, `SPEC-F.md` corrected; grep checks | verified |
| AC-G9 | T-G09 | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` PASS; `make fuzz` PASS | verified |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| G0 | Conn/API semantics: cancellation helper, transport-state races, zero-byte EOF, timeout setters, `Names()` | AC-G1–G6 | targeted `go test -race` |
| G1 | `chunkWriter` short-write handling | AC-G3 | targeted tests |
| G2 | AC-F3/F7 and CLI coverage tests | AC-G7 | targeted `go test -race` |
| G3 | Spec/doc corrections | AC-G8 | grep checks |
| G4 | Final gate | AC-G9 | `gofmt`, `vet`, `test -race`, `make fuzz` |

All phases G0–G4 are done; the gate commands passed on 2026-11-14.

## Risks and open questions

1. **`CloseTransport` race mapping can mask genuine I/O errors.** If the transport is closed after a real network error, the caller sees `ErrTransportClosed`. That is the intended forced-close contract, but callers should use `CloseTransport` deliberately rather than as a generic cleanup.
2. **Short-write detection depends on a well-behaved `io.Writer`.** The `io.Writer` contract says `n < len(p)` must come with a non-nil error, but `chunkWriter` now enforces it. This is defensive; `*Conn.Write` returns the full length.
3. **Zero-byte EOF retry.** Leaving `closeSent` false for `n == 0, werr == nil` allows a retry. A writer that always returns `0, nil` will loop on retry; the caller must treat repeated short writes as fatal.
4. **Negative timeout clamping.** `SetReadTimeout(-1)` now disables the deadline. This is a behavior choice; document it so callers do not assume an immediate timeout.
5. **`Names()` merge.** A role-only policy now appears in `Names()`. Callers that assume `Names()` lists only `Make`-usable policies should use `Make` and check the error instead.
6. **Full-frame-with-error EOF.** Returning the writer error after a full frame is a deliberate signal; the stream is at the frame boundary, so retrying duplicates it. Update the spec to match.
7. **CLI cancellation helper.** The helper returns `nil` whenever `ctx.Err() != nil`, including when a genuine forwarder error occurred at the same moment. This is the specified cancellation contract; callers outside CLI cancellation still see the error.

## Per-file notes

| File | Change |
|---|---|
| `cmd/burrow/main.go` | `completion` helper; cancellation precedence in both `serve` and `dial`. |
| `tunnel/conn.go` | `transportState` helper; apply to `Read`/`Write`/`CloseWrite` error paths; zero-byte EOF retry; full-frame-with-error `closeErr = werr`; clamp negative timeout setters. |
| `tunnel/cipher.go` | `Names()` merges `ctors` and `roleCtors`. |
| `tunnel/chunk.go` | Check `n` in `chunkWriter.Write` and `Flush`; return `io.ErrShortWrite`. |
| `tunnel/conn_test.go` | Race tests around `CloseTransport`; sticky EOF; deadline clearing; zero-byte EOF retry; full-frame-with-error. |
| `cmd/burrow/main_test.go` | `completion` cancellation test; TCP round trip; end-to-end seed-file/`SEED_ENV`; `CloseWrite` error propagation. |
| `tunnel/chunk_test.go` | Short-write tests for `chunkWriter` and `ForwardChunked`. |
| `SPEC.md` | Correct `CloseWrite` claim and record Phase G. |
| `SPEC-B.md` | Rename `TestFrameTooLarge` to `TestWriteTooLarge`. |
| `SPEC-F.md` | Correct full-frame `closeErr` wording and AC-F13 coverage claims. |
| `PROJECT-OVERVIEW.md` | Record Phase G status and final gate. |
