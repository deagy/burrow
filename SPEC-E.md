---
created: 2026-11-13
updated: 2026-11-14
status: done — implemented and gate-verified
project: burrow
phase: E
parent: SPEC.md
location: 04-projects/burrow
verification: "gofmt -l . && go vet ./... && go test -race ./... && make fuzz"
---

# burrow — Phase E: residual hardening

## North star

Close the residual gaps found in the post-D review **without changing** the `expand` determinism contract, the stdlib-only constraint, or the `plain`/`otp`/`aesgcm` policy model. The fixes are: separate OTP direction pads and the handshake MAC key, make `plain` seed semantics consistent, bound the handshake and oversized drain, make EOF writes non-poisoning, cap `Write` at `MaxFrame`, fix `chunkWriter` error handling, and close the test/documentation gaps.

## Grounding: post-D review findings (verified 2026-11-13)

1. **OTP pad and MAC-key reuse** — `tunnel/otp.go:21-34` builds `enc` and `dec` from the same seed and both start at offset 0; `tunnel/conn.go:525-532` derives the handshake key with `expand.Expand(seed, 32)`, which is the first 32 bytes of that same keystream. The two directions reuse the same pad prefix, and a known first-frame plaintext can recover the MAC key.
2. **`plain` seed mismatch** — `conn.go:525-532` uses a zero MAC key only when the seed is empty. A non-empty `plain` seed changes the key, so two `plain` peers with different seeds fail the handshake even though `plain` ignores the seed for data. This contradicts `SPEC-D.md:36` and the docs.
3. **Handshake timeout / Close blocking** — `conn.go:269-273` and `345-354`: `Close` calls `CloseWrite`, which takes `handshakeMu`; `Handshake` has no read deadline. `cmd/burrow/main.go:126`, `149-152` starts the signal-close goroutine after `Handshake`.
4. **EOF write can poison the buffered writer** — `conn.go:288-316`: a timed-out EOF write leaves `bufio.Writer` with a sticky error; clearing the write deadline does not clear that error. `closeSent` is set before the write.
5. **`Write` does not enforce `MaxFrame`** — `conn.go:232-264`: the sender can report success while the receiver rejects the frame with `ErrFrameTooLarge`.
6. **Oversized drain can block** — `conn.go:171-187`, `504-509`: `drainOversized` has no read deadline; a hostile `1<<40` header can block while draining.
7. **`chunkWriter` can re-send a failed frame** — `chunk.go:21-37`, `52-62`: on a write error, `c.buf` is not cleared, so `Flush` may write the retained buffer again.
8. **CLI help drift** — `cmd/burrow/main.go:66` says `--mtu 0 = one frame`; `mtu == 0` uses `io.Copy` chunking.
9. **Docs/test gaps** — `SPEC.md:20-45` still describes the pre-Phase-A state; `otp/README.md:7-24` omits `Stream` and misstates seed errors; `SPEC-D.md:90` AC-D7 wording is stale; `SPEC-B.md:293-294` says `newPair` is one-cipher-per-side but `TestConnHandshakeFail` still shares one cipher. Several tests do not assert the behavior their names claim.

## Decisions

### E-1. Domain-separate OTP pads and the handshake MAC key

- Handshake MAC key: `expand.ExpandWithInfo(seed, []byte("tunnel:handshake:v1"), macSize)`.
- Client→server OTP pad: `expand.ExpandWithInfo(seed, []byte("tunnel:otp:c2s"), n)`.
- Server→client OTP pad: `expand.ExpandWithInfo(seed, []byte("tunnel:otp:s2c"), n)`.

Add `expand.NewKeystreamWithInfo(seed, info)` and `otp.NewStreamWithInfo(seed, info)`; `NewStream(seed)` remains the no-info convenience. Make the tunnel `otpCipher` role-aware: client `Encrypt` uses the c2s pad, server `Encrypt` uses the s2c pad, and each side's `Decrypt` uses the opposite direction's pad. Add `Policy.MakeFor(name, seed, isClient)` (or an equivalent role-aware constructor) and have `NewConnWithPolicy` use it; `Policy.Make` remains the client/default convenience.

### E-2. `plain` uses a fixed zero MAC key

`plain` ignores the seed entirely: `handshakeKey` returns `make([]byte, macSize)` for `plain` regardless of whether `seed` is empty or non-empty. `otp` and `aesgcm` still require a non-empty seed. This makes two `plain` peers with different seeds handshake successfully.

### E-3. Bound the handshake and provide a force-close path

- Add a configurable handshake timeout (default 10s) and a `SetHandshakeTimeout` method. When the underlying connection is a `net.Conn`, `Handshake` sets a read deadline and clears it on exit.
- Add `CloseTransport()` that closes the underlying `closer` without writing an EOF frame and without taking `handshakeMu`, so it can unblock a stuck `Handshake`.
- In `cmd/burrow`, start the signal/ctx goroutine **before** `Handshake` and use `CloseTransport` on cancellation.

### E-4. Make EOF writes non-poisoning

Store the original `io.ReadWriter` on `Conn` as `raw`. `writeControlEOF` writes the header and ciphertext directly to `raw` (or resets `c.rw.Writer` after an error) rather than relying on the shared `bufio.Writer`. Set `closeSent` only after a successful write, so a failed `CloseWrite` can be retried; `Close` remains best-effort.

### E-5. `Write` enforces `MaxFrame`

`Write` computes `hdrLen = len(p) + cipher.Overhead()` and returns `ErrFrameTooLarge` when `hdrLen > c.maxFrame`, before calling `Encrypt` or writing anything. `readFrame` still rejects malicious oversized frames from a peer. Update `TestWriteTooLarge` (renamed from `TestFrameTooLarge`) and `TestMaxFrameBoundary` to match the sender-side error.

### E-6. Bound oversized drains

`drainOversized` returns an error and, when `c.nc != nil`, sets a read deadline (default 2s) before draining and clears it afterward. A timeout leaves the stream desynchronized, so `readFrame` returns `ErrFrameTooLarge` and the caller must close/retry. Generic `io.ReadWriter` has no deadline; document that.

### E-7. Fix `chunkWriter` error handling

On `c.w.Write(c.buf)` failure, clear `c.buf` before returning the error so `ForwardChunked`’s `Flush` does not re-send the retained bytes. Add a failing-writer test and make `TestForwardChunkedRoundTrip` check the forwarder error.

### E-8. Correct the CLI help

Change `--mtu` help to `per-frame plaintext cap in bytes (0 = no explicit cap; io.Copy chunking)` and update `PROJECT-OVERVIEW.md` accordingly.

### E-9. Correct docs and status

- `SPEC.md`: replace the stale "Current state" section with the Phase A–D state.
- `otp/README.md`: document `NewStream`/`Stream.Transform`, and distinguish `NewStream`’s error from `Transform`’s panic.
- `SPEC-D.md`: correct AC-D7 wording to “a cipher whose `Overhead()` is 0 but whose `Encrypt` returns extra bytes.”
- `SPEC-B.md`: reconcile the “one cipher per side” statement with `TestConnHandshakeFail`.
- `tunnel/README.md`/`PROJECT-OVERVIEW.md`: document OTP direction separation, `plain` zero-key behavior, `CloseTransport`, `Write`’s `MaxFrame` cap, and drain deadlines.

### E-10. Close test gaps

Add or tighten tests for:

- OTP direction separation and handshake-key separation.
- `plain` peers with empty vs non-empty seeds.
- Handshake timeout and `CloseTransport` unblocking.
- EOF write timeout not poisoning later writes.
- Sender-side `Write` too large, plus receiver-side oversized frame.
- Oversized drain deadline.
- `chunkWriter`/`ForwardChunked` failing writer.
- `TestEOFAfterData` and `TestEOFDistinctFromEmpty` across all policies.
- Payload equality in the concurrent-read test.
- Raw `readName` length `9` and short/truncated payloads.
- Empty-name `Register` rejection.
- Stateful custom cipher framing.
- Direct `otp.Stream` tests.
- Fuzz handshake skip behavior (return on failure, not `t.Fatalf`).

## Acceptance criteria

| ID | Criterion | PARTIAL means | Verify method |
|---|---|---|---|
| AC-E1 | OTP client→server and server→client pads differ, and neither equals the handshake MAC key; same plaintext encrypted on both sides produces different ciphertext; both directions round-trip. | Only the MAC key is separated; direction pads still share a prefix. | `TestOTPDirectionSeparation`, `TestOTPHandshakeKeySeparation`, existing `TestOTPStreamRoundTrip`. |
| AC-E2 | `plain` handshake succeeds with empty and non-empty seeds, and uses a fixed zero MAC key; `otp`/`aesgcm` still reject empty seeds. | Empty seed works, but a non-empty seed changes the key. | `TestPlainHandshakeDifferentSeeds`; `TestPlainHandshakeNoSeed`; seed-required tests for otp/aesgcm. |
| AC-E3 | `Handshake` can be bounded by a timeout on a `net.Conn`; `CloseTransport` unblocks a stuck handshake; CLI signal handling runs before handshake. | Timeout exists but signal handling is still after handshake, or `Close` blocks on `handshakeMu`. | `TestHandshakeTimeout`, `TestCloseTransportUnblocksHandshake`, CLI signal test. |
| AC-E4 | A timed-out EOF write does not poison subsequent `Write`; `CloseWrite` can be retried after a failed write; `Close` remains best-effort. | Deadline is cleared but the buffered writer error remains. | `TestEOFWriteTimeoutDoesNotPoisonWriter`, `TestCloseWriteRetry`. |
| AC-E5 | `Write` returns `ErrFrameTooLarge` before emitting bytes when `len(p)+Overhead() > MaxFrame`; `readFrame` still rejects oversized peer frames. | Only the receiver rejects; sender reports success. | `TestWriteTooLarge`, `TestReceiverOversizedFrame`, updated `TestMaxFrameBoundary`. |
| AC-E6 | Oversized drains on a `net.Conn` are bounded by a read deadline; a slow/partial body returns `ErrFrameTooLarge` within the deadline rather than blocking forever. | Header-only test; drain can still block. | `TestOversizedDrainDeadline` with a blocking/stub `net.Conn`. |
| AC-E7 | `chunkWriter` does not re-send retained bytes after a wrapped-writer error; `ForwardChunked` returns the error. | Error is returned but `Flush` duplicates the buffer. | `TestChunkWriterWriteError`, `TestForwardChunkedFailingWriter`. |
| AC-E8 | CLI `--mtu 0` help and docs say “no explicit cap / io.Copy chunking,” not “one frame.” | Help still says one frame. | grep `main.go`/`PROJECT-OVERVIEW.md`; `TestRunHelpText` if added. |
| AC-E9 | `SPEC.md`, `otp/README.md`, `SPEC-D.md`, `SPEC-B.md`, `PROJECT-OVERVIEW.md`, and `tunnel/README.md` match the implemented behavior. | Some files updated; stale statements remain. | grep/checklist; doc review. |
| AC-E10 | The listed test gaps are closed and the named tests assert the stated behavior. | Some tests added but still only check errors. | targeted `go test -race` runs for the new tests. |
| AC-E11 | Final gate: `gofmt -l .` empty, `go vet ./...` clean, `go test -race ./...` green, `make fuzz` exits 0. | Code green but docs/fuzz broken. | `gofmt -l .`, `go vet ./...`, `go test -race ./...`, `make fuzz`. |

## Tasks

| ID | Task | Covers |
|---|---|---|
| T-E01 | Add `expand.NewKeystreamWithInfo` and `otp.NewStreamWithInfo`; derive handshake key with `tunnel:handshake:v1`. | AC-E1 |
| T-E02 | Make `otpCipher` role-aware; add `Policy.MakeFor`/`NewOTPWithRole`; update `NewConnWithPolicy` and tests/fuzz. | AC-E1 |
| T-E03 | Make `plain` always use a zero MAC key; update docs and tests. | AC-E2 |
| T-E04 | Add handshake timeout and `CloseTransport`; move CLI signal handling before `Handshake`. | AC-E3 |
| T-E05 | Write EOF directly to `raw` or reset the buffered writer; set `closeSent` after success. | AC-E4 |
| T-E06 | Enforce `MaxFrame` in `Write`; update boundary tests. | AC-E5 |
| T-E07 | Add a deadline to `drainOversized`; document generic `io.ReadWriter` limits. | AC-E6 |
| T-E08 | Clear `chunkWriter.buf` on error; add failing-writer tests. | AC-E7 |
| T-E09 | Fix `--mtu` help and `PROJECT-OVERVIEW.md` wording. | AC-E8 |
| T-E10 | Correct docs/status and AC-D7/SPEC-B wording. | AC-E9 |
| T-E11 | Add the missing tests listed in E-10. | AC-E10 |
| T-E12 | Run the final gate and record evidence. | AC-E11 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-E1 | T-E01, T-E02 | `TestOTPDirectionSeparation`, `TestOTPHandshakeKeySeparation`, `TestOTPCipher`; `go test -race ./...` PASS | verified |
| AC-E2 | T-E03 | `TestPlainHandshakeDifferentSeeds`, `TestPlainHandshakeNoSeed`; `go test -race ./...` PASS | verified |
| AC-E3 | T-E04 | `TestHandshakeTimeout`, `TestCloseTransportUnblocksHandshake`; CLI cancellation goroutine precedes `Handshake` in `cmd/burrow/main.go` | verified |
| AC-E4 | T-E05 | `TestEOFWriteTimeoutDoesNotPoisonWriter`, `TestCloseWriteRetry` | verified |
| AC-E5 | T-E06 | `TestWriteTooLarge`, `TestReceiverOversizedFrame`, updated `TestMaxFrameBoundary` | verified |
| AC-E6 | T-E07 | `TestReceiverOversizedFrame`, `TestOversizedDrainDeadline` | verified |
| AC-E7 | T-E08 | `TestChunkWriterWriteError`, `TestForwardChunkedFailingWriter`; `TestForwardChunkedRoundTrip` checks the forwarder error | verified |
| AC-E8 | T-E09 | `TestRunHelpText`; `--mtu` help says `0 = no explicit cap; io.Copy chunking`; `PROJECT-OVERVIEW.md` matches | verified |
| AC-E9 | T-E10 | `SPEC.md`, `otp/README.md`, `SPEC-D.md`, `SPEC-B.md`, `PROJECT-OVERVIEW.md`, `tunnel/README.md` updated | verified |
| AC-E10 | T-E11 | new/tightened tests run under `-race`; `TestReadName` includes raw 9 and short payloads; `TestRegisterLongName` includes empty-name rejection; `TestCustomCipherFramingStateful` added; `otp.Stream` tests added; fuzz handshake failures skip | verified |
| AC-E11 | T-E12 | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` PASS; `make fuzz` PASS | verified |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| E0 | Crypto/semantics: OTP domain separation, `plain` zero key | AC-E1–E2 | `TestOTPDirectionSeparation`, `TestOTPHandshakeKeySeparation`, `TestPlainHandshakeDifferentSeeds` pass under `-race`. |
| E1 | Lifecycle/framing: handshake timeout/force close, EOF write resilience, `Write` cap, bounded drain | AC-E3–E6 | timeout/close/EOF/oversize tests pass under `-race`. |
| E2 | Chunk/CLI/docs/tests | AC-E7–E10 | failing-writer test, help/doc checks, test gaps closed. |
| E3 | Final gate | AC-E11 | `gofmt`/`vet`/`test -race` clean; `make fuzz` exits 0. |

All phases E0–E3 are done; the gate commands passed on 2026-11-14.

## Per-file implementation notes

### `expand.go`

- Add `NewKeystreamWithInfo(seed, info []byte) (*Keystream, error)`; keep `NewKeystream(seed)` as `newKeystream(seed, nil)`.
- Keep `Expand`/`ExpandWithInfo`/`ExpandInto` determinism unchanged.

### `otp/otp.go`

- Add `NewStreamWithInfo(seed, info []byte) (*Stream, error)`.
- `NewStream(seed)` calls `NewStreamWithInfo(seed, nil)`.
- Keep `Transform`/`Encrypt`/`Decrypt` stateless.

### `tunnel/otp.go`

- Add role-aware construction (`NewOTPWithRole` or `NewOTP(seed, isClient)`).
- `otpCipher.Encrypt` uses the outgoing direction pad; `Decrypt` uses the incoming direction pad.
- Do not share one `otpCipher` across both Conn sides.

### `tunnel/cipher.go`

- Add `Policy.MakeFor(name, seed, isClient)`; keep `Make(name, seed)` as the client/default convenience.
- `Register` still rejects empty names and names longer than 8 bytes.

### `tunnel/conn.go`

- `handshakeKey`: `plain` → zero key; otherwise `expand.ExpandWithInfo(seed, []byte("tunnel:handshake:v1"), macSize)`.
- Add `handshakeTimeout`, `SetHandshakeTimeout`, and read-deadline handling in `Handshake`.
- Add `CloseTransport()`.
- Store `raw io.ReadWriter`; `writeControlEOF` writes to `raw` or resets the buffered writer.
- `Write`: reject `hdrLen > c.maxFrame` before encryption.
- `drainOversized`: return an error, set/clear a read deadline when `nc != nil`.
- Keep `newConnFromNet` using `NewConnWithPolicy` and role-aware `MakeFor`.

### `cmd/burrow/main.go`

- Start the `ctx.Done()` close goroutine before `Handshake`; use `CloseTransport`.
- Fix `--mtu` help.
- Keep forwarder/`CloseWrite` error propagation.

### `tunnel/chunk.go`

- On wrapped-writer error, clear `c.buf` before returning.
- Add failing-writer tests.

### Docs

- `SPEC.md`: update the current-state section.
- `otp/README.md`: add `Stream` API and correct seed-error wording.
- `SPEC-D.md`: fix AC-D7 wording.
- `SPEC-B.md`: reconcile the `newPair`/`TestConnHandshakeFail` statement.
- `tunnel/README.md` and `PROJECT-OVERVIEW.md`: document OTP direction separation, `plain` zero key, `CloseTransport`, `Write` cap, and drain deadlines.

## Risks and open questions

1. **API change for role-aware OTP.** `Policy.MakeFor`/`NewOTPWithRole` is new surface; existing `Make("otp", seed)` becomes client/default-oriented. Update docs/tests or keep `Make` role-neutral and require `NewConnWithPolicy`.
2. **Wire/derivation compatibility.** Domain separation changes the handshake key and OTP pads; old and new peers fail the handshake or decrypt differently. The tool is undeployed, so this is acceptable, but a version byte remains an open question.
3. **`plain` zero key.** This removes seed-based key confirmation for `plain`; that is consistent with `plain` having no security boundary. If matching `plain` seeds should matter, choose that instead and document it.
4. **`Write` cap changes behavior.** Enforcing `MaxFrame` in `Write` means the sender errors instead of silently succeeding; update `TestWriteTooLarge`/`TestMaxFrameBoundary`. If receiver-side rejection is preferred, document it explicitly instead.
5. **Deadlines on generic `io.ReadWriter`.** `SetReadDeadline`/`SetWriteDeadline` only work on `net.Conn`; generic readers remain caller-bounded. Document this.
6. **`CloseTransport` bypasses EOF.** On cancellation the peer sees a physical close, not a clean tunnel EOF. Acceptable for signal handling; callers wanting a clean close should use `Close()`.
7. **Stateful custom ciphers.** `Write` calls `Encrypt` before framing validation; if `Overhead()` is wrong, a stateful cipher may advance before returning `ErrCipherFraming`. Add a `FrameSize(ptLen)` extension later if variable overhead is needed.

## Non-goals

- TLS/mTLS, multi-hop routing, forward secrecy, or per-connection rekey.
- Version negotiation.
- Compression or variable-overhead cipher framing.
- Changing the `expand` determinism contract or the stdlib-only constraint.
- Authenticated opcode for `plain`/`otp` (no key material); `aesgcm` already authenticates the header and EOF frame.
