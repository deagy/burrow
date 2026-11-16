---
created: 2026-11-14
updated: 2026-11-14
status: done — implemented and gate-verified
project: burrow
phase: F
parent: SPEC.md
location: 04-projects/burrow
verification: "gofmt -l . && go vet ./... && go test -race ./... && make fuzz"
---

# burrow — Phase F: post-E residual hardening

## North star

Close the residual defects found in the post-Phase-E review **without changing** the wire protocol, the `expand` determinism contract, the stdlib-only constraint, or the `plain`/`otp`/`aesgcm` policy model. Phase F is a small correctness-and-API-hardening pass: reject writes after a tunnel EOF, make the EOF frame atomic, make connection setup and CLI cancellation context-aware, add optional frame-level deadlines, preserve `ErrProtocol` identity on drain failures, close connections on constructor errors, support role-aware policy registration, and clean up the stale comments/docs/tests.

## Grounding: post-E review findings (verified 2026-11-14)

1. **`Write` accepts writes after `CloseWrite`; the peer discards them.**
   `tunnel/conn.go:260-296` checks only `MaxFrame`, never `closeSent` (`:96`, set at `:311`). After `CloseWrite`, `Write` emits a DATA frame; the peer’s `Read` already has `eofSeen` (`:179-181`) and returns `io.EOF` without consuming it. `Write` reports success while the data is lost.

2. **A partial EOF write followed by a retry desynchronizes the stream.**
   `tunnel/conn.go:322-358` writes the header and ciphertext as two separate raw writes. If the header succeeds and the body fails, `closeSent` stays false, so a retry writes the header again. The peer sees a duplicate/partial frame.

3. **`writeControlEOF` bypasses pending buffered data.**
   Data writes go through `c.rw` and flush (`:286-294`), but `writeControlEOF` writes directly to `c.raw` (`:347-357`) without flushing `c.rw` first. If a prior `Write` left buffered bytes, the EOF frame can reach the peer before those bytes.

4. **`CloseTransport` state is not checked by `Read`/`Write`/`CloseWrite`.**
   `CloseTransport` sets `closed` (`:374-390`), but `Read` (`:171-189`) and `Write` (`:260-296`) do not inspect it. Behavior after a forced close is undefined (buffered read / raw write error) rather than deterministic.

5. **CLI signal handling starts after `Listen`/`Dial`.**
   `cmd/burrow/main.go:107-131`, `:170-193` call `Listen`/`Dial` before the `ctx.Done()` goroutine starts. `Listen` can block in `Accept` and `Dial` can block in `net.Dial`; SIGINT cannot unblock either.

6. **CLI waits unconditionally for the forwarder.**
   `cmd/burrow/main.go:158-167`, `:220-228` block on `<-forwardDone`. If the peer half-closes while local stdin is still open/blocking, `io.Copy(stdout, c)` returns but the process waits for `ForwardChunked` to finish reading stdin. `CloseTransport` unblocks tunnel I/O, not the stdin read.

7. **Normal frame reads/writes are unbounded on `net.Conn`.**
   `tunnel/conn.go:199-201` (header read), `:241-243` (body read), `:286-292` (data write). Phase E bounded oversized drains and the EOF write, but a peer can send a header declaring a body and then stall; `Read` blocks indefinitely. `Write` can also block on a slow peer. No frame read/write deadline exists.

8. **Malformed-control drain failures lose `ErrProtocol` identity.**
   `tunnel/conn.go:221-223`, `:252-254` return the drain error alone when `drainBody` fails. `errors.Is(err, ErrProtocol)` is false, so callers cannot identify a protocol violation.

9. **Constructor failure leaks the accepted/dialed connection.**
   `tunnel/conn.go:511-523`, `:537-543` do not close `nc` when `newConnFromNet` fails.

10. **`Policy.MakeFor` hardcodes `"otp"`.**
    `tunnel/cipher.go:103-108` bypasses the registered constructor for `"otp"`, so a custom `Policy.Register("otp", ...)` is ignored by `MakeFor`.

11. **Cached vs live overhead.**
    `Write` uses `c.cipher.Overhead()` (`:272`) and `writeControlEOF` uses `c.cipher.Overhead()` (`:323`), while `readFrame` uses the cached `c.frameOverhead` (`:218`). A cipher whose `Overhead()` changes after construction desynchronizes framing.

12. **`ForwardChunked` does not validate `mtu`.**
    `tunnel/chunk.go:55-65` accepts a negative `mtu` (falls through to unbounded copy) and an `mtu` larger than `MaxFrame` (emits frames the receiver rejects). `chunkWriter` also assumes `n > 0` (`:21-39`).

13. **CLI `--help` exits 1.**
    `cmd/burrow/main.go:20-25`, `:68-70`: `flag.ErrHelp` propagates to `main`, which prints and exits 1.

14. **Documentation/test drift.**
    `tunnel/aesgcm.go:17-19` says the handshake key is `expand.Expand(seed, 32)`; `:35` says one instance can back both ends “matching plain/otp”; `tunnel/conn.go:362` says close is guarded by `writeMu` (actual `closeMu`); `conn_test.go:398-402` says `Conn.mu` (actual `readMu`/`writeMu`). `SPEC-B.md:259`, `:296` still describe `Write` as permissive. `PROJECT-OVERVIEW.md` omits `SPEC-E.md` from the status list and omits `NewKeystreamWithInfo` at `:41`; root `README.md` omits `ExpandInto`/`Keystream`; `otp/README.md` omits `SafeTransform` from the API block. `SPEC-E.md:56`, `:217` and `SPEC-D.md:85`, `:122` mention `TestFrameTooLarge` only as the pre-rename name; the current test is `TestWriteTooLarge`. `SPEC-E.md` carries a 2026-11-13 gate date while implementation was reported 2026-11-14.

15. **Weak tests and CLI gaps.**
    `otp/otp_test.go:128-132` asserts nothing; `chunk_test.go:56` ignores the `Write` error; `chunk_test.go:76` ignores the `CloseWrite` error; the fuzz target ignores `io.Copy`/`Close` errors (valid skip points but unchecked); the CLI lacks OTP/AESGCM round trips, cancellation, seed-file/`SEED_ENV`, TCP, help-exit, and `CloseWrite`-error tests.

## Decisions

### D-F1 — Reject writes after EOF

Add `ErrWriteAfterEOF = errors.New("tunnel: write after EOF")`. In `Write`, after taking `handshakeMu`/`writeMu`, check `c.closeSent` and return `(0, ErrWriteAfterEOF)` before encryption. The peer therefore never receives a frame it would discard.

`CloseWrite` remains idempotent: a successful EOF write sets `closeSent` and returns nil; a repeat returns nil. A write after a successful `CloseWrite` is an error, not silently accepted.

### D-F2 — Atomic EOF frame, fatal partial write

Build the EOF frame as one buffer (`hdr[:] + ct`) and issue one `raw.Write(frame)`. Check `n == len(frame)`:
- `n == len(frame)`: the frame was emitted; set `closeSent`, store `closeErr = werr` (nil when the writer reports no error). If `werr != nil`, retrying returns the stored error instead of duplicating the frame.
- `0 < n < len(frame)`: partial frame; set `closeSent`, store `closeErr = fmt.Errorf("%w: EOF frame short write (%d/%d)", io.ErrShortWrite, n, len(frame))`; return it. Retrying `CloseWrite` returns the stored error instead of duplicating the header; the stream is desynchronized, so the caller must `CloseTransport` and reconnect.
- `n == 0` with an error: no bytes emitted, so `closeSent` stays false and a retry is safe.
- `n == 0`, no error (legal but odd): treat as success only if `len(frame) == 0`; otherwise report `io.ErrShortWrite` and leave `closeSent` false so a retry can re-emit the frame.

Before writing the EOF frame, flush `c.rw` so any pending data frame precedes EOF. If the flush fails, return that error and do not emit EOF.

### D-F3 — Deterministic behavior after `CloseTransport`

Add `ErrTransportClosed = errors.New("tunnel: transport closed")`.
- `Read`: if `c.closed` and `!c.eofSeen`, return `(0, ErrTransportClosed)`. If `eofSeen`, keep the sticky `io.EOF` contract.
- `Write`: if `c.closed`, return `(0, ErrTransportClosed)` before the `closeSent` check.
- `CloseWrite`: if `c.closed`, return `ErrTransportClosed` (unless `closeSent` already succeeded; then return nil for idempotency). `Close()` intentionally ignores the `CloseWrite` error and then calls `CloseTransport`, so `Close` stays idempotent.

### D-F4 — Context-aware connection setup

Add:
```go
func ListenContext(ctx context.Context, network, addr, policyName string, seed []byte) (*Conn, error)
func DialContext(ctx context.Context, network, addr, policyName string, seed []byte) (*Conn, error)
```
`DialContext` uses `net.Dialer{}.DialContext(ctx, network, addr)`. `ListenContext` opens the listener, installs `context.AfterFunc(ctx, ...)` to close it on cancellation, accepts one connection, and returns `ctx.Err()` (wrapped) if cancellation caused the accept failure. Existing `Listen`, `ListenUnix`, `Dial`, `DialUnix` become wrappers around `context.Background()` so their public behavior is unchanged.

### D-F5 — Frame-level deadlines

Add:
```go
func (c *Conn) SetReadTimeout(d time.Duration)  // per-frame header/body read; 0 disables
func (c *Conn) SetWriteTimeout(d time.Duration) // per-frame data write; 0 disables
```
In `readFrame`, set a read deadline on `c.nc` before the header read and again before the body read when `readTimeout > 0`; clear it on exit. In `Write`, set a write deadline before the header/body write when `writeTimeout > 0`; clear it on exit. Defaults are `0` (disabled) to preserve idle full-duplex streams. `CloseWrite` keeps its existing bounded `closeWriteTimeout`; oversized/malformed drains keep `drainTimeout`. The CLI exposes `--read-timeout` and `--write-timeout` durations (default `0`); negative values are rejected.

### D-F6 — Preserve `ErrProtocol` on drain failure

In both malformed-control branches (`writeControlEOF` length mismatch and unknown opcode), return `errors.Join(ErrProtocol, drainErr)` when `drainBody` fails. The stream remains aligned only if the drain succeeds; if it fails, callers can still identify `ErrProtocol` but must close and retry.

### D-F7 — Close connections on constructor failure

`newConnFromNet` closes `nc` if `NewConnWithPolicy` fails. `ListenContext` and `DialContext` both use `newConnFromNet`, so an accepted or dialed connection is never leaked when cipher/Conn construction fails.

### D-F8 — Role-aware policy registration

Add `RegisterRole(name string, ctor func(seed []byte, isClient bool) (Cipher, error))` and a `roleCtors` map. `MakeFor` checks `roleCtors` first, then `ctors`. Register the built-in `otp` in both maps: `Register("otp", NewOTP)` for `Make`/`MakeFor` fallback, and `RegisterRole("otp", NewOTPWithRole)` so `MakeFor("otp", seed, isClient)` uses the role-aware constructor. A custom `Register("otp", ...)` remains a one-argument registration used by `Make`; `MakeFor` prefers any role-specific constructor for that name. Document that precedence.

### D-F9 — Use cached overhead consistently

Replace `c.cipher.Overhead()` in `Write` and `writeControlEOF` with `c.frameOverhead`. Document that `Cipher.Overhead()` must be stable for the lifetime of a `Conn`; the cache is fixed at construction.

### D-F10 — Validate `--mtu` in `ForwardChunked`

Reject `mtu < 0` and `mtu > MaxFrame` with a clear error. Keep the policy-overhead caveat documented: a caller using `aesgcm` must pass `mtu <= MaxFrame - overhead`; the CLI already validates this. Guard `chunkWriter` against `n <= 0` (return an error) so a direct `chunkWriter` use cannot divide by zero or loop incorrectly.

### D-F11 — CLI help and cancellation

- `main` treats `flag.ErrHelp` as success: `exitCode(err)` returns `0` for `flag.ErrHelp`, `1` otherwise; `main` calls it.
- Add `runContext(ctx, args, stdin, stdout, stderr)` so tests can cancel. `run` wraps `signal.NotifyContext`.
- `serve`/`dial` use `ListenContext`/`DialContext` before starting the cancellation goroutine, so SIGINT can unblock setup.
- After `io.Copy(stdout, c)`, wait with `select { case <-forwardDone: ...; case <-ctx.Done(): return nil }`. On cancellation, return nil and let the deferred `Close` run. Do not block unconditionally on `<-forwardDone`.
- Forwarder and `CloseWrite` errors are still returned when the forwarder completes normally.

### D-F12 — Documentation and test cleanup

- Update stale comments in `tunnel/aesgcm.go` (handshake key is `tunnel:handshake:v1`; one instance backs one side, not both), `tunnel/conn.go:362` (`closeMu`), and `conn_test.go` (`readMu`/`writeMu`).
- Update `SPEC-B.md:259`, `:296` to say `Write` is bounded by `MaxFrame` and rejects writes after EOF (superseded by Phases E/F).
- Update `PROJECT-OVERVIEW.md` status list to include `SPEC-E.md` and `SPEC-F.md`; add `NewKeystreamWithInfo` to the keystream API note.
- Update root `README.md` to mention `ExpandInto` and `Keystream`; update `otp/README.md` to include `SafeTransform` in the API block.
- Rename references: `SPEC-E.md:56`, `:217`, `SPEC-D.md:85`, `:122` use `TestFrameTooLarge`; the test is `TestWriteTooLarge`.
- Update `SPEC-E.md` dates to the actual 2026-11-14 gate.
- Strengthen tests: `TestExpandErrorPropagates` should assert `Transform` does not panic on the given call (or remove it); `chunk_test.go:56` should check the `Write` result and error; `:76` should check `CloseWrite`; fuzz should keep skip points but check `io.Copy`/`Close` errors are either nil or expected.
- Add CLI tests: OTP and AESGCM round trips; `--seed-file` and `SEED_ENV` precedence; TCP and unix transports; `runContext` cancellation during setup; cancellation while stdin is blocked; `CloseWrite` error propagation; `exitCode(flag.ErrHelp) == 0`.

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-F1 | `Write` after a successful `CloseWrite` returns `ErrWriteAfterEOF` and emits zero bytes; the peer does not silently discard a frame. | `Write` succeeds and the peer’s sticky EOF discards it. | `TestWriteAfterCloseWrite` for `plain`/`otp`/`aesgcm`; `errors.Is(err, ErrWriteAfterEOF)`. |
| AC-F2 | The EOF frame is one atomic write; pending buffered data is flushed first; a short EOF write is fatal and a retry does not duplicate the header. | Header and body are separate writes; retry can duplicate the header. | `TestEOFAtomicShortWrite`, `TestCloseWriteRetryAfterZeroWrite`, `TestEOFFlushesPendingData`. |
| AC-F3 | `Read`/`Write`/`CloseWrite` on a `CloseTransport`ed connection return `ErrTransportClosed` (or sticky `io.EOF` for `Read` when `eofSeen` is set). | Behavior is undefined. | `TestClosedTransportWrite`, `TestClosedTransportRead`, `TestClosedTransportCloseWrite`, `TestClosedTransportStickyEOF`. |
| AC-F4 | `ListenContext` and `DialContext` honor cancellation; existing `Listen`/`Dial` wrappers preserve behavior. | `Listen`/`Dial` block without context. | `TestListenContextCancel`, `TestDialContextCancel`; existing CLI/round-trip tests still pass. |
| AC-F5 | The CLI exits 0 for `--help`, and nonzero for real errors. | `--help` exits 1. | `TestExitCodeHelp`; `TestRunHelpText`. |
| AC-F6 | SIGINT during setup, handshake, or a blocked stdin forwarder leads to prompt exit without an unconditional `<-forwardDone` wait. | Cancellation starts after setup; forwarder wait blocks. | `TestRunContextCancelSetup`, `TestRunContextCancelForwarder`, `TestCompletionCancellationPriority`. |
| AC-F7 | Per-frame read/write deadlines are configurable on `net.Conn` and cleared after each frame; defaults preserve idle streams. | Normal reads/writes are unbounded. | `TestFrameReadTimeout`, `TestFrameWriteTimeout`, `TestDeadlineClearedAfterFrame`, `TestWriteDeadlineClearedAfterFrame`. |
| AC-F8 | Drain failures on malformed control frames still satisfy `errors.Is(err, ErrProtocol)`. | Drain error replaces `ErrProtocol`. | `TestProtocolDrainErrorJoins`, `TestUnknownOpcodeDrainError`. |
| AC-F9 | Accepted/dialed connections are closed when cipher/Conn construction fails. | `nc` leaks. | `TestConstructorClosesConn` (covers `newConnFromNet`, used by `ListenContext`/`DialContext`), `TestDialConstructorCloses` (policy-name error). |
| AC-F10 | `MakeFor` uses a custom role-aware constructor for `"otp"`, and built-in `otp` is registered as role-aware. | Hardcoded `"otp"` bypasses custom registration. | `TestPolicyMakeForCustomRole`; built-in `otp` registered in both `ctors` and `roleCtors`. |
| AC-F11 | `Write` and `writeControlEOF` use the cached `frameOverhead`, matching `readFrame`. | Live `Overhead()` can disagree with the cache. | `TestOverheadCacheConsistent` with a cipher whose `Overhead()` changes after construction. |
| AC-F12 | `ForwardChunked` rejects negative and oversized `mtu`; `chunkWriter` rejects `n <= 0`. | Negative `mtu` silently becomes unbounded; oversized `mtu` emits rejected frames. | `TestForwardChunkedInvalidMTU`, `TestChunkWriterZeroN`. |
| AC-F13 | Stale comments/docs/test names/dates are corrected; weak tests assert; CLI gaps are covered. | Docs/tests drift. | grep checks plus `TestRunTCPRoundTrip`, `TestRunSeedFileEndToEnd`, `TestRunSEEDENVEndToEnd`, `TestRunCloseWriteError`, and the strengthened tests. |
| AC-F14 | Final gate is green. | N/A | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` green; `make fuzz` exits 0. |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-F01 | Add `ErrWriteAfterEOF`; check `closeSent` in `Write`; add `TestWriteAfterCloseWrite`. | AC-F1 |
| T-F02 | Build EOF frame as one buffer; flush `c.rw`; check short write; store `closeErr`; set `closeSent` only on success or partial; add tests. | AC-F2 |
| T-F03 | Add `ErrTransportClosed` and `closed` checks in `Read`/`Write`/`CloseWrite`. | AC-F3 |
| T-F04 | Add `ListenContext`/`DialContext`; wrap existing APIs; close listener/dialed conn on cancellation/error. | AC-F4, AC-F9 |
| T-F05 | Add `SetReadTimeout`/`SetWriteTimeout`; apply and clear deadlines in `readFrame`/`Write`; add CLI flags. | AC-F7 |
| T-F06 | Join `ErrProtocol` on `drainBody` failures in both malformed branches. | AC-F8 |
| T-F07 | Add `RegisterRole` and `roleCtors`; register built-in `otp` in both maps; update `MakeFor`. | AC-F10 |
| T-F08 | Use `c.frameOverhead` in `Write` and `writeControlEOF`; document stability. | AC-F11 |
| T-F09 | Validate `mtu` in `ForwardChunked`; guard `chunkWriter` `n <= 0`. | AC-F12 |
| T-F10 | Add `runContext`; `exitCode`; use context APIs; select on `ctx.Done()`/`forwardDone`; add tests. | AC-F5, AC-F6 |
| T-F11 | Clean comments/docs/test names/dates; strengthen weak tests; add CLI coverage. | AC-F13 |
| T-F12 | Run the final gate and record evidence. | AC-F14 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-F1 | T-F01 | `TestWriteAfterCloseWrite`; `go test -race ./...` PASS | verified |
| AC-F2 | T-F02 | `TestEOFAtomicShortWrite`, `TestCloseWriteRetryAfterZeroWrite`, `TestEOFFlushesPendingData` | verified |
| AC-F3 | T-F03 | `TestClosedTransportWrite`, `TestClosedTransportRead`, `TestClosedTransportCloseWrite`, `TestClosedTransportStickyEOF` | verified |
| AC-F4 | T-F04 | `TestListenContextCancel`, `TestDialContextCancel` | verified |
| AC-F5 | T-F10 | `TestExitCodeHelp`, `TestRunHelpText` | verified |
| AC-F6 | T-F10 | `TestRunContextCancelSetup`, `TestRunContextCancelForwarder`, `TestCompletionCancellationPriority` | verified |
| AC-F7 | T-F05 | `TestFrameReadTimeout`, `TestFrameWriteTimeout`, `TestDeadlineClearedAfterFrame`, `TestWriteDeadlineClearedAfterFrame`; CLI `--read-timeout`/`--write-timeout` | verified |
| AC-F8 | T-F06 | `TestProtocolDrainErrorJoins`, `TestUnknownOpcodeDrainError` | verified |
| AC-F9 | T-F04 | `TestConstructorClosesConn`, `TestDialConstructorCloses` (covers `newConnFromNet` used by `ListenContext`/`DialContext`) | verified |
| AC-F10 | T-F07 | `TestPolicyMakeForCustomRole`; built-in `otp` registered in both maps | verified |
| AC-F11 | T-F08 | `TestOverheadCacheConsistent` | verified |
| AC-F12 | T-F09 | `TestForwardChunkedInvalidMTU`, `TestChunkWriterZeroN` | verified |
| AC-F13 | T-F11 | stale comments/docs/test names/dates corrected; weak tests strengthened; CLI OTP/AESGCM/help/cancellation, TCP, seed-file/`SEED_ENV`, and CloseWrite-error tests added | verified |
| AC-F14 | T-F12 | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` PASS; `make fuzz` PASS | verified |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| F0 | Conn semantics: write-after-EOF, atomic EOF, closed state, overhead cache, `ErrProtocol` joins | AC-F1–F3, F8, F11 | targeted `go test -race` for the new Conn tests |
| F1 | Connection setup and deadlines: context APIs, constructor cleanup, frame timeouts, `mtu` validation | AC-F4, F7, F9, F12 | targeted tests plus existing round trips |
| F2 | CLI: `runContext`, help exit, cancellation, forwarder select, timeout flags | AC-F5, F6 | CLI tests under `-race` |
| F3 | Docs/tests cleanup | AC-F13 | grep checks and strengthened tests |
| F4 | Final gate | AC-F14 | `gofmt`, `vet`, `test -race`, `make fuzz` |

All phases F0–F4 are done; the gate commands passed on 2026-11-14.

## Risks and open questions

1. **Behavior change for `Write` after `CloseWrite`.** `cmd/burrow` writes then half-closes, so it is unaffected. Callers that deliberately write after `CloseWrite` now get an error instead of silent loss; document this in `tunnel/README.md`.
2. **Partial EOF write semantics.** A short write is treated as fatal because retrying would duplicate the header. `Close()` still swallows the `CloseWrite` error and closes the transport; callers relying on `Close()` for cleanup are unaffected.
3. **`ErrTransportClosed` vs `io.EOF`.** `Read` on a closed transport returns `ErrTransportClosed` unless `eofSeen` is set, preserving the sticky EOF contract. This is a deliberate API choice; document it.
4. **Frame deadlines default to 0.** Enabling them on an idle full-duplex stream would turn silence into an error. The CLI exposes flags; callers opt in. The existing handshake, drain, and EOF deadlines remain bounded.
5. **`ListenContext` cancellation race.** Closing the listener while `Accept` is blocked returns an error; `ListenContext` should return `ctx.Err()` when cancellation is the cause, not a raw “listener closed” error.
6. **`RegisterRole` precedence.** A custom `Register("otp", ...)` is used by `Make` but ignored by `MakeFor` if a built-in role constructor exists. Document the precedence; consider requiring `RegisterRole` for role-dependent policies.
7. **`ForwardChunked` overhead caveat.** `ForwardChunked` validates `mtu <= MaxFrame`, but `aesgcm` needs `mtu <= MaxFrame - overhead`; the CLI already enforces the tighter bound. Document this for direct callers.
8. **Direct raw EOF write with a nested buffered `io.ReadWriter`.** Flushing `c.rw` first fixes ordering, but if the underlying `raw` is itself buffered, direct writes still bypass that buffer. Document that `raw` should not be an independent buffered writer.
9. **Fuzz skip points.** The fuzz target intentionally skips handshake and oversized-frame failures. Phase F should not turn them into failures; it should only check that unexpected `io.Copy`/`Close` errors are not silently ignored.

## Per-file notes

| File | Change |
|---|---|
| `tunnel/conn.go` | `ErrWriteAfterEOF`, `ErrTransportClosed`; `Write`/`Read`/`CloseWrite` state checks; atomic EOF frame; flush before EOF; cached overhead; context constructors; deadlines; drain joins; constructor cleanup. |
| `tunnel/cipher.go` | `RegisterRole`, `roleCtors`, `MakeFor` precedence; built-in `otp` role registration. |
| `tunnel/chunk.go` | `mtu` validation in `ForwardChunked`; `n <= 0` guard in `chunkWriter`. |
| `cmd/burrow/main.go` | `runContext`; `exitCode`; `ListenContext`/`DialContext`; select on `ctx.Done()`/`forwardDone`; `--read-timeout`/`--write-timeout`. |
| `cmd/burrow/main_test.go` | CLI tests for OTP/AESGCM, seed sources, transports, cancellation, help exit, `CloseWrite` errors. |
| `tunnel/conn_test.go` | New tests for AC-F1–F3, F8, F11; fix stale `Conn.mu` comment. |
| `tunnel/chunk_test.go` | Check `Write`/`CloseWrite` errors; add invalid-`mtu` and zero-`n` tests. |
| `otp/otp_test.go` | Make `TestExpandErrorPropagates` assert something or remove it. |
| `tunnel/aesgcm.go` | Correct handshake-key and instance-sharing comments. |
| `SPEC-B.md`, `SPEC-D.md`, `SPEC-E.md` | Supersede permissive `Write` text; fix test-name references and dates. |
| `PROJECT-OVERVIEW.md`, `README.md`, `otp/README.md`, `tunnel/README.md` | Add missing APIs and Phase F status; document new semantics. |
